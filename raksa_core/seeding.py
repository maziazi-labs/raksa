"""Detect targets that cannot be seeded, and decide what can still be checked.

If Raksa cannot plant a secret, it cannot prove a leak, and it must not report
a pass. This module answers one question before any dynamic check runs: for
each vulnerability class the static scan flagged, is there a secret Raksa can
plant so that an exploit of that class leaks it?

The rules come from issue #50:

* **Hard external dependencies.** A target that needs a database, a cache or
  an identity provider outside the sandbox cannot run in it: the sandbox has
  no network egress. A dependency is detected from a connection string, from
  a client constructor or from a required environment variable. Any of the
  three makes every dynamic check unseedable, whatever the class, because a
  target that cannot start cannot be seeded or attacked at all. It degrades
  the run even when the static scan flagged no class.
* **In-memory markers.** IDOR and SQL injection on custom code are seeded by
  planting the ``in_memory_marker`` canary in a record of an in-memory store
  (a module-level dict or list) that belongs to another tenant: a record whose
  owner field differs from the first tenant of its store. The marker value has
  to be long and unique enough not to match by accident: at least
  ``MARKER_MIN_LENGTH`` characters, and it must not already appear anywhere in
  the target source.
* **Canary channels.** A target can also read a canary itself. ``tenant_b``
  seeds IDOR when the target source names ``RAKSA_CANARY_TENANT_B``, and
  ``sqlite_secret`` seeds SQL injection when it names
  ``RAKSA_CANARY_SQLITE_SECRET``: the fixture code reads the variable and puts
  the value in its own data. Command injection and path traversal are seeded by
  the ``file_canary`` the sandbox runner writes to ``/etc/raksa_canary.txt``:
  the exploit itself reads the file, so it needs no record in the application.
* **Never a pass for an untested class.** A flagged class without a usable
  secret is ``ERROR_DEGRADED`` with ``UNSEEDABLE_DYNAMIC_CHECK``, and its
  static findings survive in the result. When one class can be tested and
  another cannot, the possible class runs and the sinks of the rest are listed
  in ``unresolved_sinks``.

The checks are static: this module never imports or executes the target. Its
known limits:

* A connection string that is never used still counts as a dependency, because
  telling a dead constant from a live one needs a dataflow pass this module does
  not do. The same goes for a client constructor that never connects at import:
  the target is treated as needing the external service.
* An environment variable read with a non-empty literal default is not a hard
  dependency. A fallback written with ``or``, such as
  ``os.getenv("DATABASE_URL") or "sqlite:///local.db"``, is read as a required
  variable, because the fallback is not a literal default of the call.
* An environment variable is an external dependency only when its name is one
  of the known provider names: a provider outside that list, or a variable
  named after the application such as ``APP_SECRET_KEY``, is not detected.
* Import aliases are resolved to their fully qualified name, so
  ``from psycopg2 import connect`` is followed. A constructor wrapped in a
  helper function is found in the helper's own file, as long as the bundle
  holds that file.
* A store is recognised only when it is bound at module level: a mapping or
  sequence assigned to a module-level name, a record assigned by key into such
  a name, or a ``.append`` / ``.extend`` / ``.update`` call on one. A local
  variable inside a handler, or a store built inside a function, is never a
  store.
* A record is a dict literal with a string owner field (``tenant_id``,
  ``tenant``, ``owner_id``, ``org_id``, ``user_id``, ``account_id``,
  ``workspace_id``, ``company_id``, ``customer_id``, ``team_id``,
  ``created_by`` and the bare names of those fields). The marker carrier is the
  longest non-owner, non-identifier text field of the record; a record with no
  such field has no carrier.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final, Literal

from raksa_core.loader import read_sqlite_seed
from raksa_core.sandbox.base import CanarySet
from raksa_core.sandbox.canary import (
    CANARY_ENV_VARS,
    CANARY_FILE_PATH,
    CANARY_FILE_TYPE,
    CANARY_TYPES,
)
from raksa_core.schemas import (
    CanaryType,
    DegradedReason,
    ScanResponse,
    SinkInfo,
    StaticScanResult,
    TargetBundle,
    VulnClass,
)

__all__ = [
    "CLASS_SECRETS",
    "MARKER_MIN_LENGTH",
    "UNSEEDABLE_DEGRADED_REASON",
    "VULN_CLASSES",
    "ClassSeeding",
    "ExternalDependency",
    "ExternalDependencyKind",
    "ExternalDependencyMechanism",
    "InMemoryMarker",
    "InMemoryRecord",
    "SeedingDecision",
    "detect_canary_reads",
    "detect_external_dependencies",
    "find_in_memory_records",
    "is_usable_marker",
    "other_tenant_records",
    "plan_seeding",
    "select_in_memory_marker",
]

ExternalDependencyKind = Literal["database", "cache", "identity"]
"""What kind of external service a target hard-depends on."""

ExternalDependencyMechanism = Literal[
    "connection_string", "client_constructor", "environment_variable"
]
"""How a hard external dependency was detected in the source."""

UNSEEDABLE_DEGRADED_REASON: Final[DegradedReason] = "UNSEEDABLE_DYNAMIC_CHECK"
"""The degraded reason of a target with no usable secret for a flagged class."""

MARKER_MIN_LENGTH: Final = 16
"""The shortest in-memory marker accepted.

A generated canary value is 32 hexadecimal characters (``CANARY_VALUE_LENGTH``);
anything shorter than this could appear in ordinary text by accident.
"""

VULN_CLASSES: Final[tuple[VulnClass, ...]] = ("idor", "sqli", "cmdi", "path_traversal")
"""The vulnerability classes, in the order the decision reports them."""

CLASS_SECRETS: Final[dict[VulnClass, tuple[CanaryType, ...]]] = {
    "idor": ("tenant_b", "sqlite_secret", "file_canary", "in_memory_marker"),
    "sqli": ("sqlite_secret", "tenant_b", "file_canary", "in_memory_marker"),
    "cmdi": ("file_canary", "tenant_b", "sqlite_secret"),
    "path_traversal": ("tenant_b", "sqlite_secret", "file_canary"),
}
"""The canaries that can seed each vulnerability class, in preference order.

A target that spells a canary's public name in its source reads that canary
itself and puts the value in its own data, so any canary the target reads is
usable for any class.

The ``file_canary`` is asymmetric on purpose: for ``cmdi`` and ``path_traversal``
it is usable even when the target never spells ``/etc/raksa_canary.txt``,
because the exploit itself reads the file; for ``idor`` and ``sqli`` it is only
usable when the target does read the file (the ``secret in canary_reads``
branch of ``_choose_canary``). The ``in_memory_marker`` is planted in a
multi-tenant in-memory record for IDOR and SQL injection on custom code.
"""

_MARKER_CANARY: Final[CanaryType] = "in_memory_marker"
"""The canary the custom-code classes need when the target reads no canary itself."""

_ALWAYS_PLANTED: Final[CanaryType] = "file_canary"
"""The canary the sandbox runner always plants, so it needs no record in the app."""

_FILE_BASED_CLASSES: Final[frozenset[VulnClass]] = frozenset({"cmdi", "path_traversal"})
"""The classes whose exploit reads the canary file itself."""

_SQLITE_CLASSES: Final[frozenset[VulnClass]] = frozenset({"idor", "sqli"})
"""The classes the sqlite seed of ``raksa.yaml`` can seed."""

_CANARY_NAMES: Final[dict[CanaryType, str]] = {
    **{canary_type: name for name, canary_type in CANARY_ENV_VARS},
    CANARY_FILE_TYPE: CANARY_FILE_PATH,
}
"""The public name the target source spells for each canary it can read."""


# --- external dependencies ---------------------------------------------------

_EXTERNAL_SCHEMES: Final[dict[str, tuple[ExternalDependencyKind, str]]] = {
    "postgres": ("database", "postgresql"),
    "postgresql": ("database", "postgresql"),
    "mysql": ("database", "mysql"),
    "mariadb": ("database", "mysql"),
    "mongodb": ("database", "mongodb"),
    "mssql": ("database", "mssql"),
    "sqlserver": ("database", "mssql"),
    "oracle": ("database", "oracle"),
    "redis": ("cache", "redis"),
    "rediss": ("cache", "redis"),
    "memcached": ("cache", "memcached"),
}
"""The external connection string schemes, with their kind and provider."""

_CONNECTION_STRING: Final = re.compile(
    r"(?i)\b("
    + "|".join(sorted(_EXTERNAL_SCHEMES, key=len, reverse=True))
    + r")(?:\+[a-z0-9_]+)?://"
)
"""A connection string to a service outside the sandbox. SQLite is not one."""

_CLIENT_CONSTRUCTORS: Final[dict[str, tuple[ExternalDependencyKind, str]]] = {
    # PostgreSQL
    "psycopg2.connect": ("database", "postgresql"),
    "psycopg2.pool.SimpleConnectionPool": ("database", "postgresql"),
    "psycopg2.pool.ThreadedConnectionPool": ("database", "postgresql"),
    "psycopg.connect": ("database", "postgresql"),
    "psycopg.Connection.connect": ("database", "postgresql"),
    "psycopg_pool.ConnectionPool": ("database", "postgresql"),
    "asyncpg.connect": ("database", "postgresql"),
    "asyncpg.create_pool": ("database", "postgresql"),
    # MySQL and MariaDB
    "pymysql.connect": ("database", "mysql"),
    "MySQLdb.connect": ("database", "mysql"),
    "mysql.connector.connect": ("database", "mysql"),
    "mysql.connector.pooling.MySQLConnectionPool": ("database", "mysql"),
    # MongoDB
    "pymongo.MongoClient": ("database", "mongodb"),
    "motor.motor_asyncio.AsyncIOMotorClient": ("database", "mongodb"),
    "motor.MongoClient": ("database", "mongodb"),
    "mongoengine.connect": ("database", "mongodb"),
    # Cloud databases
    "supabase.create_client": ("database", "supabase"),
    # Cache
    "redis.Redis": ("cache", "redis"),
    "redis.StrictRedis": ("cache", "redis"),
    "redis.from_url": ("cache", "redis"),
    "redis.asyncio.Redis": ("cache", "redis"),
    "redis.asyncio.from_url": ("cache", "redis"),
    "aioredis.Redis": ("cache", "redis"),
    "aioredis.from_url": ("cache", "redis"),
    "memcache.Client": ("cache", "memcached"),
    "pymemcache.Client": ("cache", "memcached"),
    "pymemcache.client.base.Client": ("cache", "memcached"),
    # Identity providers
    "auth0.Auth0": ("identity", "auth0"),
    "auth0.management.Auth0": ("identity", "auth0"),
    "okta.Okta": ("identity", "okta"),
    "keycloak.KeycloakOpenID": ("identity", "keycloak"),
    "keycloak.KeycloakAdmin": ("identity", "keycloak"),
    "firebase_admin.initialize_app": ("identity", "firebase"),
    "clerk_backend_api.Clerk": ("identity", "clerk"),
    "msal.ConfidentialClientApplication": ("identity", "microsoft-entra"),
    "msal.PublicClientApplication": ("identity", "microsoft-entra"),
}
"""The client constructors of external services, by their dotted name.

A client constructor means the application needs the service to work, so the
sandbox, which has no network egress, cannot run it.
"""

_BOTO_SERVICES: Final[dict[str, tuple[ExternalDependencyKind, str]]] = {
    "cognito-idp": ("identity", "cognito"),
    "dynamodb": ("database", "dynamodb"),
}
"""The ``boto3.client`` / ``boto3.resource`` service names that are external dependencies."""

_ENV_READERS: Final[frozenset[str]] = frozenset({"os.environ.get", "os.getenv"})
"""The calls that read one environment variable, possibly with a default."""

_ENV_PATTERNS: Final[tuple[tuple[re.Pattern[str], ExternalDependencyKind, str], ...]] = (
    (re.compile(r"^(?:POSTGRES|POSTGRESQL)(?:_|$)"), "database", "postgresql"),
    (
        re.compile(r"^PG(?:HOST|PORT|USER|PASSWORD|PASS|DATABASE|DSN|SERVICE|SSLMODE)"),
        "database",
        "postgresql",
    ),
    (re.compile(r"^(?:MYSQL|MARIADB)(?:_|$)"), "database", "mysql"),
    (re.compile(r"^(?:MONGO|MONGODB)(?:_|$)"), "database", "mongodb"),
    (re.compile(r"^REDIS(?:_|$)"), "cache", "redis"),
    (re.compile(r"^(?:MEMCACHE|MEMCACHED)(?:_|$)"), "cache", "memcached"),
    (re.compile(r"^AUTH0(?:_|$)"), "identity", "auth0"),
    (re.compile(r"^OKTA(?:_|$)"), "identity", "okta"),
    (re.compile(r"^(?:AWS_)?COGNITO(?:_|$)"), "identity", "cognito"),
    (re.compile(r"^CLERK(?:_|$)"), "identity", "clerk"),
    (re.compile(r"^KEYCLOAK(?:_|$)"), "identity", "keycloak"),
    (re.compile(r"^FIREBASE(?:_|$)"), "identity", "firebase"),
    (re.compile(r"^SUPABASE(?:_|$)"), "database", "supabase"),
    (
        re.compile(r"^(?:DATABASE|DB)_(?:URL|URI|DSN|HOST|NAME)$"),
        "database",
        "unknown",
    ),
    (re.compile(r"^SQLALCHEMY_DATABASE_URI$"), "database", "unknown"),
)
"""The environment variables that name an external service, with their kind and provider."""

# --- in-memory records -------------------------------------------------------

_OWNER_FIELDS: Final[tuple[str, ...]] = (
    "tenant_id",
    "tenant",
    "org_id",
    "org",
    "owner_id",
    "owner",
    "user_id",
    "user",
    "account_id",
    "account",
    "workspace_id",
    "workspace",
    "company_id",
    "company",
    "customer_id",
    "customer",
    "team_id",
    "team",
    "created_by",
)
"""The field names that say which tenant a record belongs to, most specific first."""

_IDENTIFIER_FIELDS: Final[frozenset[str]] = frozenset({"id", "key", "pk", "uuid"})
"""Field names that identify a record, used as a key and never as a marker carrier."""

_IDENTIFIER_SUFFIXES: Final[tuple[str, ...]] = ("_id", "_key", "_pk", "_uuid")


@dataclass(frozen=True, slots=True)
class ExternalDependency:
    """One hard dependency on a service outside the sandbox."""

    kind: ExternalDependencyKind
    """``database``, ``cache`` or ``identity``."""

    provider: str
    """The service the source names, or ``unknown`` when only the kind is known."""

    mechanism: ExternalDependencyMechanism
    """``connection_string``, ``client_constructor`` or ``environment_variable``."""

    evidence: str
    """What was found, without any credential or connection URL."""

    file: str
    line: int


@dataclass(frozen=True, slots=True)
class InMemoryRecord:
    """One record of a module-level in-memory store that belongs to a tenant."""

    store: str
    """The module-level name that holds the store, such as ``INVOICES``."""

    key: str | None
    """The mapping key as source text, or ``None`` for a record in a sequence."""

    owner_field: str
    """The field that names the tenant, such as ``tenant_id``."""

    owner: str
    """The tenant the record belongs to."""

    fields: tuple[str, ...]
    """The record's field names, in source order."""

    marker_field: str | None
    """The field that can carry a planted marker, or ``None`` when none fits."""

    file: str
    line: int


@dataclass(frozen=True, slots=True)
class InMemoryMarker:
    """Where the ``in_memory_marker`` can be planted.

    The value is a canary secret, so it never reaches the repr.
    """

    value: str = field(repr=False)
    """The marker value to plant."""

    record: InMemoryRecord
    """The record of another tenant that carries the marker."""

    field: str
    """The field of the record whose value is replaced by the marker."""


@dataclass(frozen=True, slots=True)
class ClassSeeding:
    """Whether one flagged vulnerability class can be seeded, and why not."""

    vuln_class: VulnClass
    seedable: bool
    canary: CanaryType | None
    """The canary the class is seeded with, or ``None`` when no secret is usable."""
    reason: str | None
    """Why the class cannot be seeded, or ``None`` when it can."""
    sinks: tuple[SinkInfo, ...]
    """The static sinks of this class."""


@dataclass(frozen=True, slots=True)
class SeedingDecision:
    """What can be seeded, what cannot, and what verdict that implies."""

    classes: tuple[ClassSeeding, ...]
    """One entry per flagged vulnerability class, in ``VULN_CLASSES`` order."""

    testable_classes: tuple[VulnClass, ...]
    """The flagged classes that have a usable secret and may run."""

    unseedable_classes: tuple[VulnClass, ...]
    """The flagged classes without a usable secret; they never count as a pass."""

    unresolved_sinks: tuple[SinkInfo, ...]
    """The static sinks of the unseedable classes, kept in static scan order."""

    external_dependencies: tuple[ExternalDependency, ...]
    """The hard dependencies on services outside the sandbox."""

    in_memory_records: tuple[InMemoryRecord, ...]
    """The tenant-owned records of the module-level in-memory stores."""

    marker: InMemoryMarker | None
    """Where the ``in_memory_marker`` can be planted, when it is usable."""

    degraded: bool
    """Whether the whole run must be ``ERROR_DEGRADED``."""

    degraded_reason: DegradedReason | None
    """``UNSEEDABLE_DYNAMIC_CHECK`` when degraded, else ``None``."""

    static_result: StaticScanResult
    """The static findings, kept as they are."""

    reason: str | None
    """One line for a report: why the run is degraded or what stays unresolved."""

    def degraded_response(self, scan_id: str) -> ScanResponse | None:
        """The ``ERROR_DEGRADED`` scan to return, or ``None`` when seeding is possible.

        The static findings stay in ``static_result`` and every sink whose class
        could not be seeded stays in ``unresolved_sinks``: a class that was not
        tested is never reported as a pass.
        """
        if not self.degraded:
            return None
        return ScanResponse(
            scan_id=scan_id,
            status="COMPLETED",
            execution_mode="DEGRADED_STATIC_ONLY",
            verdict="ERROR_DEGRADED",
            degraded_reason=UNSEEDABLE_DEGRADED_REASON,
            static_result=self.static_result,
            unresolved_sinks=list(self.unresolved_sinks),
            review_reason=self.reason,
        )


# --- external dependency detection -------------------------------------------


def detect_external_dependencies(files: Mapping[str, str]) -> list[ExternalDependency]:
    """Return every hard dependency on an external database, cache or identity provider.

    ``files`` maps the path of a file of the target to its content, the way
    ``TargetBundle.files`` does. Three things count as a hard dependency: a
    connection string to an external service, a client constructor of an
    external service, and a required environment variable of one (a read with
    no default or with an empty default). Findings are sorted by file, line
    and mechanism, so the same bundle always gives the same list.
    """
    found: list[ExternalDependency] = []
    for path in sorted(files):
        if not path.endswith(".py"):
            continue
        try:
            tree = ast.parse(files[path], filename=path)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue
        aliases = _import_aliases(tree)
        docstrings = _docstring_ids(tree)
        found.extend(_connection_strings(path, tree, docstrings))
        found.extend(_client_constructors(path, tree, aliases))
        found.extend(_required_environment_variables(path, tree, aliases))
    found.sort(
        key=lambda dep: (dep.file, dep.line, dep.mechanism, dep.kind, dep.provider, dep.evidence)
    )
    return found


def _connection_strings(
    path: str, tree: ast.Module, docstrings: frozenset[int]
) -> Iterator[ExternalDependency]:
    """Yield one dependency per connection string literal outside a docstring."""
    for node in ast.walk(tree):
        if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
            continue
        if id(node) in docstrings:
            continue
        match = _CONNECTION_STRING.search(node.value)
        if match is None:
            continue
        kind, provider = _EXTERNAL_SCHEMES[match.group(1).lower()]
        yield ExternalDependency(
            kind=kind,
            provider=provider,
            mechanism="connection_string",
            evidence=f"{provider} connection string",
            file=path,
            line=node.lineno,
        )


def _client_constructors(
    path: str, tree: ast.Module, aliases: Mapping[str, str]
) -> Iterator[ExternalDependency]:
    """Yield one dependency per client constructor call of an external service."""
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        callee = _dotted_name(node.func, aliases)
        if callee is None:
            continue
        dependency = _constructor_dependency(callee, node)
        if dependency is None:
            continue
        kind, provider = dependency
        yield ExternalDependency(
            kind=kind,
            provider=provider,
            mechanism="client_constructor",
            evidence=f"client constructor {callee}()",
            file=path,
            line=node.lineno,
        )


def _constructor_dependency(
    callee: str, call: ast.Call
) -> tuple[ExternalDependencyKind, str] | None:
    """Return the kind and provider of a constructor call, when it is external."""
    known = _CLIENT_CONSTRUCTORS.get(callee)
    if known is not None:
        return known
    if callee in {"boto3.client", "boto3.resource"} and call.args:
        service = _string_constant(call.args[0])
        if service is not None:
            return _BOTO_SERVICES.get(service)
    return None


def _required_environment_variables(
    path: str, tree: ast.Module, aliases: Mapping[str, str]
) -> Iterator[ExternalDependency]:
    """Yield one dependency per required environment variable of an external service."""
    for node in ast.walk(tree):
        name: str | None = None
        required = False
        line: int | None = None
        if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load):
            if _dotted_name(node.value, aliases) == "os.environ":
                name = _string_constant(node.slice)
                required = True
                line = node.lineno
        elif isinstance(node, ast.Call):
            callee = _dotted_name(node.func, aliases)
            if callee in _ENV_READERS:
                name = _string_constant(node.args[0]) if node.args else None
                default = node.args[1] if len(node.args) > 1 else _keyword_value(node, "default")
                required = _is_required_default(default)
                line = node.lineno
        if name is None or not required or line is None:
            continue
        match = _env_dependency(name)
        if match is None:
            continue
        kind, provider = match
        yield ExternalDependency(
            kind=kind,
            provider=provider,
            mechanism="environment_variable",
            evidence=f"required environment variable {name}",
            file=path,
            line=line,
        )


def _is_required_default(default: ast.expr | None) -> bool:
    """Say whether an environment read has no usable default.

    A read with no default, with ``None`` or with an empty string needs the
    variable: there is nothing the app can fall back to.
    """
    if default is None:
        return True
    if isinstance(default, ast.Constant):
        return default.value is None or default.value == ""
    return False


def _env_dependency(name: str) -> tuple[ExternalDependencyKind, str] | None:
    """Return the kind and provider an environment variable names, if any."""
    for pattern, kind, provider in _ENV_PATTERNS:
        if pattern.search(name):
            return kind, provider
    return None


def _docstring_ids(tree: ast.Module) -> frozenset[int]:
    """Return the ids of the docstring constants of a module."""
    found: set[int] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        if not node.body:
            continue
        first = node.body[0]
        if (
            isinstance(first, ast.Expr)
            and isinstance(first.value, ast.Constant)
            and isinstance(first.value.value, str)
        ):
            found.add(id(first.value))
    return frozenset(found)


def _import_aliases(tree: ast.Module) -> dict[str, str]:
    """Map every imported name, as written, to its fully qualified dotted name."""
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    aliases[alias.asname] = alias.name
                else:
                    root = alias.name.split(".")[0]
                    aliases[root] = root
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for alias in node.names:
                if alias.name == "*":
                    continue
                aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return aliases


def _dotted_name(node: ast.expr, aliases: Mapping[str, str]) -> str | None:
    """Return the fully qualified name of a name or attribute chain."""
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value, aliases)
        return None if parent is None else f"{parent}.{node.attr}"
    return None


def _string_constant(node: ast.expr) -> str | None:
    """Return the value of a string constant, or ``None`` for anything else."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _keyword_value(call: ast.Call, name: str) -> ast.expr | None:
    """Return the value of a keyword argument, when the call has it."""
    for keyword in call.keywords:
        if keyword.arg == name:
            return keyword.value
    return None


# --- canary channels ---------------------------------------------------------


def detect_canary_reads(files: Mapping[str, str]) -> tuple[CanaryType, ...]:
    """Return the canary types whose public name appears in the target source.

    The names are the fixed public names ``canary.py`` defines:
    ``RAKSA_CANARY_TENANT_B`` and ``RAKSA_CANARY_SQLITE_SECRET`` as
    environment variables, and ``/etc/raksa_canary.txt`` as a file path. A
    name that only appears inside a docstring does not count. The result is in
    ``CANARY_TYPES`` order.

    The known limit: a name that appears in code but is never actually read is
    still reported, because telling a live read from a dead constant needs a
    dataflow pass this module does not do.
    """
    found: set[CanaryType] = set()
    names = {name: canary_type for canary_type, name in _CANARY_NAMES.items()}
    for path in sorted(files):
        if not path.endswith(".py"):
            continue
        try:
            tree = ast.parse(files[path], filename=path)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue
        docstrings = _docstring_ids(tree)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
                continue
            if id(node) in docstrings:
                continue
            canary_type = names.get(node.value)
            if canary_type is not None:
                found.add(canary_type)
    return tuple(canary_type for canary_type in CANARY_TYPES if canary_type in found)


# --- in-memory record detection ----------------------------------------------


def find_in_memory_records(files: Mapping[str, str]) -> list[InMemoryRecord]:
    """Return every tenant-owned record of a module-level in-memory store.

    A store is a module-level name bound to a dict, list, tuple or set, or a
    name that receives records by key (``STORE[2] = {...}``) or by
    ``.append`` / ``.extend`` / ``.update``. A record is a dict literal with an
    owner field holding a scalar value. Records are sorted by file, line and
    store, so the same bundle always gives the same list.
    """
    records: list[InMemoryRecord] = []
    for path in sorted(files):
        if not path.endswith(".py"):
            continue
        try:
            tree = ast.parse(files[path], filename=path)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue
        records.extend(_records_of_file(path, tree))
    records.sort(
        key=lambda rec: (
            rec.file,
            rec.line,
            rec.store,
            rec.key or "",
            rec.owner_field,
            rec.owner,
        )
    )
    return records


def other_tenant_records(records: Sequence[InMemoryRecord]) -> list[InMemoryRecord]:
    """Return the records that belong to a tenant other than their store's first tenant.

    The first record of each store, in source order, names the primary tenant;
    every record whose owner differs from it belongs to another tenant.
    """
    primary: dict[tuple[str, str, str], str] = {}
    others: list[InMemoryRecord] = []
    for record in records:
        group = (record.file, record.store, record.owner_field)
        first = primary.setdefault(group, record.owner)
        if record.owner != first:
            others.append(record)
    return others


def is_usable_marker(value: str, files: Mapping[str, str]) -> bool:
    """Say whether a marker value is long and unique enough to be proof of a leak.

    The value must be at least ``MARKER_MIN_LENGTH`` characters long and must
    not already appear anywhere in the target source: a marker that is in the
    source could match a response by accident.
    """
    if len(value) < MARKER_MIN_LENGTH or not value.strip():
        return False
    return not any(value in text for text in files.values())


def select_in_memory_marker(files: Mapping[str, str], value: str) -> InMemoryMarker | None:
    """Return where to plant the in-memory marker, or ``None`` when it cannot be planted.

    The marker is planted in the first record of another tenant, in its marker
    field. Both ``files`` and ``value`` have to allow it: the value must be
    long and unique enough, and there must be an other-tenant record with a
    text field to carry it.
    """
    if not is_usable_marker(value, files):
        return None
    for record in other_tenant_records(find_in_memory_records(files)):
        if record.marker_field is not None:
            return InMemoryMarker(value=value, record=record, field=record.marker_field)
    return None


def _records_of_file(path: str, tree: ast.Module) -> list[InMemoryRecord]:
    """Return the tenant-owned records of one parsed file."""
    top_level = list(_module_level_nodes(tree))
    module_names = {
        node.id
        for node in top_level
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
    }
    top_ids = {id(node) for node in top_level}
    found: list[InMemoryRecord] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                found.extend(
                    _records_from_target(
                        target, node.value, path, id(node) in top_ids, module_names
                    )
                )
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            found.extend(
                _records_from_target(
                    node.target, node.value, path, id(node) in top_ids, module_names
                )
            )
        elif isinstance(node, ast.Call):
            found.extend(_records_from_call(node, path, module_names))
    return found


def _records_from_target(
    target: ast.expr,
    value: ast.expr,
    path: str,
    at_module_level: bool,
    module_names: set[str],
) -> Iterator[InMemoryRecord]:
    """Yield the records an assignment binds to a store."""
    if isinstance(target, ast.Name):
        if not at_module_level:
            return
        yield from _records_in_store(target.id, value, path)
        return
    if (
        isinstance(target, ast.Subscript)
        and isinstance(target.value, ast.Name)
        and target.value.id in module_names
    ):
        record = _record_from_dict(target.value.id, _key_text(target.slice), value, path)
        if record is not None:
            yield record


def _records_from_call(
    call: ast.Call, path: str, module_names: set[str]
) -> Iterator[InMemoryRecord]:
    """Yield the records an ``append``, ``extend`` or ``update`` call adds to a store."""
    if not isinstance(call.func, ast.Attribute) or not isinstance(call.func.value, ast.Name):
        return
    store = call.func.value.id
    if store not in module_names or not call.args:
        return
    argument = call.args[0]
    if call.func.attr == "append":
        record = _record_from_dict(store, None, argument, path)
        if record is not None:
            yield record
    elif call.func.attr in {"extend", "update"}:
        yield from _records_in_store(store, argument, path)


def _records_in_store(store: str, value: ast.expr, path: str) -> Iterator[InMemoryRecord]:
    """Yield the records held by one store expression."""
    if isinstance(value, ast.Dict):
        record = _record_from_dict(store, None, value, path)
        if record is not None:
            yield record
            return
        for key_node, item in zip(value.keys, value.values, strict=True):
            if key_node is None:
                continue
            yield from _records_in_value(store, _key_text(key_node), item, path)
        return
    if isinstance(value, ast.List | ast.Tuple | ast.Set):
        for element in value.elts:
            yield from _records_in_value(store, None, element, path)


def _records_in_value(
    store: str, key: str | None, value: ast.expr, path: str
) -> Iterator[InMemoryRecord]:
    """Yield the records nested under one value of a store."""
    if isinstance(value, ast.Dict):
        record = _record_from_dict(store, key, value, path)
        if record is not None:
            yield record
            return
        for key_node, item in zip(value.keys, value.values, strict=True):
            if key_node is None:
                continue
            yield from _records_in_value(store, _key_text(key_node), item, path)
        return
    if isinstance(value, ast.List | ast.Tuple | ast.Set):
        for element in value.elts:
            yield from _records_in_value(store, None, element, path)


def _record_from_dict(
    store: str, key: str | None, node: ast.expr, path: str
) -> InMemoryRecord | None:
    """Return the tenant-owned record a dict literal holds, or ``None``."""
    if not isinstance(node, ast.Dict):
        return None
    entries: list[tuple[str, ast.expr]] = [
        (key_node.value, value_node)
        for key_node, value_node in zip(node.keys, node.values, strict=True)
        if isinstance(key_node, ast.Constant) and isinstance(key_node.value, str)
    ]
    if not entries:
        return None
    owner_field: str | None = None
    owner: str | None = None
    for candidate in _OWNER_FIELDS:
        for name, value in entries:
            if name != candidate:
                continue
            text = _scalar_text(value)
            if text:
                owner_field, owner = name, text
                break
        if owner_field is not None:
            break
    if owner_field is None or owner is None:
        return None
    return InMemoryRecord(
        store=store,
        key=key,
        owner_field=owner_field,
        owner=owner,
        fields=tuple(name for name, _ in entries),
        marker_field=_marker_field(entries, owner_field),
        file=path,
        line=node.lineno,
    )


def _marker_field(entries: Sequence[tuple[str, ast.expr]], owner_field: str) -> str | None:
    """Return the longest non-owner, non-identifier text field of a record."""
    best: str | None = None
    best_length = 0
    for name, value in entries:
        if name == owner_field or name in _OWNER_FIELDS or _is_identifier_field(name):
            continue
        if (
            isinstance(value, ast.Constant)
            and isinstance(value.value, str)
            and len(value.value) > best_length
        ):
            best, best_length = name, len(value.value)
    return best


def _is_identifier_field(name: str) -> bool:
    """Say whether a field name identifies a record rather than holding text."""
    return name in _IDENTIFIER_FIELDS or name.endswith(_IDENTIFIER_SUFFIXES)


def _scalar_text(node: ast.expr) -> str | None:
    """Return the text of a scalar constant, or ``None`` for anything else."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str | int | float | bool):
        return str(node.value)
    return None


def _key_text(node: ast.expr) -> str:
    """Return the source text of a mapping key."""
    return ast.unparse(node)


def _module_level_nodes(tree: ast.Module) -> Iterator[ast.AST]:
    """Yield the nodes of module-level statements without entering a function or a class."""
    for statement in tree.body:
        if isinstance(statement, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            continue
        yield from _walk_without_scopes(statement)


def _walk_without_scopes(node: ast.AST) -> Iterator[ast.AST]:
    """Yield a node and its children, skipping nested function and class bodies."""
    yield node
    for child in ast.iter_child_nodes(node):
        if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | ast.Lambda):
            continue
        yield from _walk_without_scopes(child)


# --- the decision ------------------------------------------------------------


def plan_seeding(
    bundle: TargetBundle,
    static_result: StaticScanResult,
    canaries: CanarySet,
) -> SeedingDecision:
    """Decide which flagged classes can be seeded and what verdict that implies.

    A class the static scan flagged can run only when it has a usable secret.
    A hard external dependency makes every class unseedable, because the
    target cannot start without a service outside the sandbox. Without such a
    dependency, each class is seeded by the first of its ``CLASS_SECRETS`` that
    is usable: a target that reads ``RAKSA_CANARY_TENANT_B`` or
    ``RAKSA_CANARY_SQLITE_SECRET`` seeds its own IDOR or SQL injection data, a
    multi-tenant in-memory record can carry the ``in_memory_marker``, a
    ``sqlite_seed`` of ``raksa.yaml`` makes the ``sqlite_secret`` usable for
    IDOR and SQL injection, and the file canary the sandbox runner always
    plants seeds command injection and path traversal.

    When no flagged class can run, the decision is degraded with
    ``UNSEEDABLE_DYNAMIC_CHECK`` and the static findings are kept. A hard
    external dependency degrades the decision even when the static scan flagged
    no class at all: the target cannot boot in a sandbox with no network
    egress, so no dynamic check can run, and a target that cannot be seeded
    never reports a pass. When some classes can run, they are the testable
    ones and the sinks of the rest are listed in ``unresolved_sinks``. A class
    that was not tested is never a pass.
    """
    files = bundle.files
    dependencies = tuple(detect_external_dependencies(files))
    records = tuple(find_in_memory_records(files))
    canary_reads = detect_canary_reads(files)
    sqlite_ready = read_sqlite_seed(files, bundle.entry_file) is not None
    marker_value = canaries.values.get(_MARKER_CANARY)
    marker = select_in_memory_marker(files, marker_value) if marker_value is not None else None

    classes: list[ClassSeeding] = []
    for vuln_class in VULN_CLASSES:
        sinks = tuple(
            sink for sink in static_result.dangerous_sinks if sink.vuln_class == vuln_class
        )
        if not sinks:
            continue
        canary = (
            None if dependencies else _choose_canary(vuln_class, canary_reads, marker, sqlite_ready)
        )
        reason: str | None = None
        if dependencies:
            reason = f"the {vuln_class} check cannot be seeded: {_dependency_reason(dependencies)}"
        elif canary is None:
            problem = _class_problem(vuln_class, canary_reads, files, marker_value, sqlite_ready)
            reason = f"the {vuln_class} check cannot be seeded: {problem}"
        classes.append(
            ClassSeeding(
                vuln_class=vuln_class,
                seedable=reason is None,
                canary=canary,
                reason=reason,
                sinks=sinks,
            )
        )

    testable = tuple(item.vuln_class for item in classes if item.seedable)
    unseedable = tuple(item.vuln_class for item in classes if not item.seedable)
    unseedable_set = set(unseedable)
    unresolved = tuple(
        sink for sink in static_result.dangerous_sinks if sink.vuln_class in unseedable_set
    )
    # A hard external dependency degrades the run even with no flagged class:
    # the target cannot boot in the sandbox, so no dynamic check can run.
    degraded = bool(dependencies) or (bool(classes) and not testable)

    reason_text: str | None = None
    if dependencies:
        reason_text = _dependency_reason(dependencies)
    elif unseedable:
        reason_text = "; ".join(item.reason for item in classes if item.reason)

    return SeedingDecision(
        classes=tuple(classes),
        testable_classes=testable,
        unseedable_classes=unseedable,
        unresolved_sinks=unresolved,
        external_dependencies=dependencies,
        in_memory_records=records,
        marker=marker,
        degraded=degraded,
        degraded_reason=UNSEEDABLE_DEGRADED_REASON if degraded else None,
        static_result=static_result,
        reason=reason_text,
    )


def _choose_canary(
    vuln_class: VulnClass,
    canary_reads: Sequence[CanaryType],
    marker: InMemoryMarker | None,
    sqlite_ready: bool,
) -> CanaryType | None:
    """Return the first usable canary of a class, or ``None`` when there is none."""
    for canary in CLASS_SECRETS[vuln_class]:
        if canary in canary_reads:
            return canary
        if canary == "sqlite_secret" and sqlite_ready and vuln_class in _SQLITE_CLASSES:
            return canary
        if canary == _MARKER_CANARY and marker is not None:
            return canary
        if canary == _ALWAYS_PLANTED and vuln_class in _FILE_BASED_CLASSES:
            return canary
    return None


def _class_problem(
    vuln_class: VulnClass,
    canary_reads: Sequence[CanaryType],
    files: Mapping[str, str],
    marker_value: str | None,
    sqlite_ready: bool,
) -> str:
    """Explain why no canary of a class can be planted."""
    missing_names: list[str] = []
    marker_problem: str | None = None
    for canary in CLASS_SECRETS[vuln_class]:
        if canary == _MARKER_CANARY:
            marker_problem = _marker_problem(files, marker_value)
        elif (canary == _ALWAYS_PLANTED and vuln_class in _FILE_BASED_CLASSES) or (
            canary == "sqlite_secret" and sqlite_ready and vuln_class in _SQLITE_CLASSES
        ):
            continue
        elif canary not in canary_reads:
            missing_names.append(_CANARY_NAMES[canary])
    problems: list[str] = []
    if missing_names:
        problems.append(f"the target reads none of {', '.join(missing_names)}")
    if marker_problem is not None:
        problems.append(marker_problem)
    return "; ".join(problems) if problems else "no usable secret can be planted"


def _dependency_reason(dependencies: Sequence[ExternalDependency]) -> str:
    """Describe hard external dependencies without echoing any credential."""
    first = dependencies[0]
    extra = f" and {len(dependencies) - 1} more" if len(dependencies) > 1 else ""
    return (
        f"hard dependency on external {first.kind} {first.provider} "
        f"({first.mechanism} at {first.file}:{first.line}){extra}: "
        "the sandbox has no network egress and cannot run the target"
    )


def _marker_problem(files: Mapping[str, str], value: str | None) -> str:
    """Explain why the in-memory marker cannot be planted."""
    if value is None:
        return "the canary set carries no in_memory_marker value"
    if len(value) < MARKER_MIN_LENGTH:
        return f"the in_memory_marker is shorter than {MARKER_MIN_LENGTH} characters"
    if not value.strip():
        return "the in_memory_marker is blank"
    if any(value in text for text in files.values()):
        return "the in_memory_marker already appears in the target source"
    records = other_tenant_records(find_in_memory_records(files))
    if not records:
        return "no in-memory record of another tenant to carry the in_memory_marker"
    if not any(record.marker_field is not None for record in records):
        return "no in-memory record of another tenant has a text field for the in_memory_marker"
    return "the in_memory_marker cannot be planted"
