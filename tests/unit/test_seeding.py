"""Seeding detection: a target that cannot be seeded must never report a pass.

The rules these tests pin down come from issue #50:

* a hard dependency on an external database, cache or identity provider is
  detected from connection strings, client constructors and required
  environment variables;
* IDOR and SQL injection on custom code are seeded with an ``in_memory_marker``
  planted in an in-memory record that belongs to another tenant, and the
  marker has to be long and unique enough not to match by accident;
* a target that reads ``RAKSA_CANARY_TENANT_B`` or ``RAKSA_CANARY_SQLITE_SECRET``
  seeds its own IDOR or SQL injection data, and the file canary seeds the two
  file-based classes;
* a flagged class without a usable secret is reported as
  ``UNSEEDABLE_DYNAMIC_CHECK``, never as ``PASS_NO_EXPLOIT_CONFIRMED``;
* when one class can be tested and another cannot, the possible class runs and
  the rest is listed in ``unresolved_sinks``.
"""

from pathlib import Path

import pytest
from pydantic import ValidationError

from raksa_core.fixtures import Fixture, list_fixtures
from raksa_core.loader import load_target
from raksa_core.redaction import Redactor
from raksa_core.sandbox.base import CanarySet
from raksa_core.sandbox.canary import generate_canaries
from raksa_core.schemas import ScanResponse, SinkInfo, StaticScanResult, TargetBundle
from raksa_core.seeding import (
    CLASS_SECRETS,
    MARKER_MIN_LENGTH,
    detect_canary_reads,
    detect_external_dependencies,
    find_in_memory_records,
    is_usable_marker,
    other_tenant_records,
    plan_seeding,
    select_in_memory_marker,
)

MARKER = "0123456789abcdef0123456789abcdef"

POSTGRES_APP = """\
import os

import psycopg2
from fastapi import FastAPI

app = FastAPI()

DATABASE_URL = os.environ["DATABASE_URL"]


def connect():
    return psycopg2.connect(DATABASE_URL)
"""

DICT_STORE_APP = """\
from fastapi import FastAPI

app = FastAPI()

INVOICES = {
    1: {"id": 1, "tenant_id": "tenant-a", "title": "Acme invoice", "note": "Acme note"},
    2: {
        "id": 2,
        "tenant_id": "tenant-b",
        "title": "Globex invoice",
        "note": "Globex confidential note",
    },
}


@app.get("/invoices/{invoice_id}")
def read_invoice(invoice_id: int):
    return INVOICES.get(invoice_id)
"""

SINGLE_TENANT_APP = """\
from fastapi import FastAPI

app = FastAPI()

INVOICES = {
    1: {"id": 1, "tenant_id": "tenant-a", "title": "Only tenant"},
}
"""

MIXED_APP = """\
from fastapi import FastAPI

app = FastAPI()

INVOICES = {
    1: {"id": 1, "tenant_id": "tenant-a", "title": "Only one tenant"},
}


@app.get("/invoices/{invoice_id}")
def read_invoice(invoice_id: int):
    return INVOICES.get(invoice_id)


@app.get("/files")
def read_file(name: str):
    with open(name) as handle:
        return handle.read()
"""


def _bundle(files: dict[str, str]) -> TargetBundle:
    return TargetBundle(files=files, entry_file="app.py")


def _static(*classes: str) -> StaticScanResult:
    return StaticScanResult(
        dangerous_sinks=[
            SinkInfo(file="app.py", line=10 + index, vuln_class=cls, call=f"call_{cls}")
            for index, cls in enumerate(classes)
        ]
    )


def _canaries() -> CanarySet:
    return generate_canaries(Redactor())


# --- external dependencies ---------------------------------------------------


def test_a_postgres_connection_string_is_an_external_database() -> None:
    deps = detect_external_dependencies(
        {"app.py": 'DATABASE_URL = "postgresql+psycopg2://user:hunter2@db.internal/app"\n'}
    )
    assert len(deps) == 1
    dep = deps[0]
    assert dep.kind == "database"
    assert dep.provider == "postgresql"
    assert dep.mechanism == "connection_string"
    assert dep.file == "app.py"
    assert dep.line == 1
    assert "postgresql" in dep.evidence
    assert "hunter2" not in dep.evidence
    assert "db.internal" not in dep.evidence


@pytest.mark.parametrize(
    ("url", "kind", "provider"),
    [
        ("postgres://localhost/app", "database", "postgresql"),
        ("postgresql://localhost/app", "database", "postgresql"),
        ("mysql://localhost/app", "database", "mysql"),
        ("mariadb://localhost/app", "database", "mysql"),
        ("mongodb+srv://cluster.example/app", "database", "mongodb"),
        ("mssql+pyodbc://localhost/app", "database", "mssql"),
        ("redis://localhost:6379/0", "cache", "redis"),
        ("rediss://localhost:6379/0", "cache", "redis"),
        ("memcached://localhost:11211", "cache", "memcached"),
    ],
)
def test_a_connection_string_names_its_provider(url: str, kind: str, provider: str) -> None:
    deps = detect_external_dependencies({"app.py": f'URL = "{url}"\n'})
    assert [(dep.kind, dep.provider, dep.mechanism) for dep in deps] == [
        (kind, provider, "connection_string")
    ]


@pytest.mark.parametrize(
    "source",
    [
        'import sqlite3\nconn = sqlite3.connect("app.db")\n',
        'URL = "sqlite:///app.db"\n',
        'URL = "sqlite+aiosqlite:///:memory:"\n',
    ],
)
def test_sqlite_is_not_an_external_dependency(source: str) -> None:
    assert detect_external_dependencies({"app.py": source}) == []


def test_a_connection_string_inside_a_docstring_is_not_a_dependency() -> None:
    source = '''\
"""This app talks to postgresql://user:pass@host/app when the cluster is up."""


def connect() -> None:
    """See redis://localhost for the cache and mongodb://localhost for the store."""
'''
    assert detect_external_dependencies({"app.py": source}) == []


@pytest.mark.parametrize(
    ("source", "kind", "provider", "callee"),
    [
        (
            "import psycopg2\npsycopg2.connect('dsn')\n",
            "database",
            "postgresql",
            "psycopg2.connect",
        ),
        (
            "import asyncpg\nasyncpg.create_pool(dsn='dsn')\n",
            "database",
            "postgresql",
            "asyncpg.create_pool",
        ),
        (
            "from psycopg2 import connect\nconnect('dsn')\n",
            "database",
            "postgresql",
            "psycopg2.connect",
        ),
        (
            "import pymysql\npymysql.connect(host='localhost')\n",
            "database",
            "mysql",
            "pymysql.connect",
        ),
        (
            "import pymongo\npymongo.MongoClient(host='localhost')\n",
            "database",
            "mongodb",
            "pymongo.MongoClient",
        ),
        (
            "import redis\nredis.Redis(host='localhost')\n",
            "cache",
            "redis",
            "redis.Redis",
        ),
        (
            "from redis import Redis\nRedis(host='localhost')\n",
            "cache",
            "redis",
            "redis.Redis",
        ),
        (
            "import redis as r\nr.from_url(settings.redis_url)\n",
            "cache",
            "redis",
            "redis.from_url",
        ),
        (
            "import pymemcache\npymemcache.Client(('localhost', 11211))\n",
            "cache",
            "memcached",
            "pymemcache.Client",
        ),
        (
            "from auth0 import Auth0\nAuth0(domain='example.auth0.com')\n",
            "identity",
            "auth0",
            "auth0.Auth0",
        ),
        (
            "import okta\nokta.Okta(org_url='https://example.okta.com')\n",
            "identity",
            "okta",
            "okta.Okta",
        ),
        (
            "import boto3\nboto3.client('cognito-idp')\n",
            "identity",
            "cognito",
            "boto3.client",
        ),
    ],
)
def test_a_client_constructor_is_an_external_dependency(
    source: str, kind: str, provider: str, callee: str
) -> None:
    deps = detect_external_dependencies({"app.py": source})
    assert [(dep.kind, dep.provider, dep.mechanism) for dep in deps] == [
        (kind, provider, "client_constructor")
    ]
    assert callee in deps[0].evidence


def test_a_boto3_client_of_a_non_external_service_is_not_a_dependency() -> None:
    assert detect_external_dependencies({"app.py": "import boto3\nboto3.client('s3')\n"}) == []


def test_a_boto3_dynamodb_resource_is_an_external_database() -> None:
    deps = detect_external_dependencies({"app.py": "import boto3\nboto3.resource('dynamodb')\n"})
    assert [(dep.kind, dep.provider) for dep in deps] == [("database", "dynamodb")]


def test_a_client_constructor_inside_a_function_is_still_a_dependency() -> None:
    source = """\
import redis


def get_cache():
    return redis.Redis(host="localhost")
"""
    deps = detect_external_dependencies({"app.py": source})
    assert [(dep.kind, dep.provider) for dep in deps] == [("cache", "redis")]


@pytest.mark.parametrize(
    ("source", "kind", "provider", "variable"),
    [
        ('import os\nX = os.environ["DATABASE_URL"]\n', "database", "unknown", "DATABASE_URL"),
        (
            'import os\nX = os.environ["POSTGRES_DSN"]\n',
            "database",
            "postgresql",
            "POSTGRES_DSN",
        ),
        ('import os\nX = os.getenv("REDIS_URL")\n', "cache", "redis", "REDIS_URL"),
        (
            "from os import getenv\nX = getenv('MONGODB_URI')\n",
            "database",
            "mongodb",
            "MONGODB_URI",
        ),
        (
            'import os\nX = os.environ.get("AUTH0_DOMAIN")\n',
            "identity",
            "auth0",
            "AUTH0_DOMAIN",
        ),
    ],
)
def test_a_required_environment_variable_is_an_external_dependency(
    source: str, kind: str, provider: str, variable: str
) -> None:
    deps = detect_external_dependencies({"app.py": source})
    assert [(dep.kind, dep.provider, dep.mechanism) for dep in deps] == [
        (kind, provider, "environment_variable")
    ]
    assert deps[0].evidence == f"required environment variable {variable}"


@pytest.mark.parametrize(
    "source",
    [
        'import os\nX = os.getenv("DATABASE_URL", "sqlite:///local.db")\n',
        'import os\nX = os.environ.get("POSTGRES_HOST", "localhost")\n',
        'import os\nX = os.environ.get("REDIS_URL", default="redis-config.json")\n',
        'import os\nX = os.getenv("DEBUG")\n',
        'import os\nX = os.environ["HOME"]\n',
    ],
)
def test_an_optional_environment_variable_is_not_a_hard_dependency(source: str) -> None:
    assert detect_external_dependencies({"app.py": source}) == []


@pytest.mark.parametrize(
    "source",
    [
        'import os\nX = os.getenv("REDIS_URL", "")\n',
        'import os\nX = os.getenv("REDIS_URL", default="")\n',
        'import os\nX = os.environ.get("REDIS_URL", None)\n',
    ],
)
def test_an_empty_default_is_not_a_usable_default(source: str) -> None:
    deps = detect_external_dependencies({"app.py": source})
    assert [(dep.kind, dep.provider, dep.mechanism) for dep in deps] == [
        ("cache", "redis", "environment_variable")
    ]


def test_an_environment_variable_with_a_connection_string_default_names_the_provider() -> None:
    source = 'import os\nX = os.getenv("DATABASE_URL", "postgresql://localhost/app")\n'
    deps = detect_external_dependencies({"app.py": source})
    assert [(dep.kind, dep.provider, dep.mechanism) for dep in deps] == [
        ("database", "postgresql", "connection_string")
    ]


def test_a_dynamic_environment_variable_name_is_not_guessed() -> None:
    assert detect_external_dependencies({"app.py": "import os\nX = os.environ[name]\n"}) == []


def test_a_broken_file_does_not_hide_the_others() -> None:
    files = {"broken.py": "def (:\n", "app.py": 'URL = "postgresql://localhost/app"\n'}
    assert [dep.file for dep in detect_external_dependencies(files)] == ["app.py"]


def test_non_python_files_are_ignored() -> None:
    assert detect_external_dependencies({"requirements.txt": "psycopg2==2.9\n"}) == []


def test_dependencies_are_sorted_and_stable() -> None:
    files = {
        "b.py": "import redis\nredis.Redis(host='localhost')\n",
        "app.py": 'URL = "postgresql://localhost/app"\n',
    }
    deps = detect_external_dependencies(files)
    assert [dep.file for dep in deps] == ["app.py", "b.py"]
    assert deps == detect_external_dependencies(files)


# --- in-memory seed records --------------------------------------------------


def test_a_dict_store_has_one_record_per_key() -> None:
    records = find_in_memory_records({"app.py": DICT_STORE_APP})
    assert [(r.store, r.key, r.owner_field, r.owner) for r in records] == [
        ("INVOICES", "1", "tenant_id", "tenant-a"),
        ("INVOICES", "2", "tenant_id", "tenant-b"),
    ]


def test_other_tenant_records_are_the_records_of_another_tenant() -> None:
    records = find_in_memory_records({"app.py": DICT_STORE_APP})
    assert [r.owner for r in other_tenant_records(records)] == ["tenant-b"]


def test_a_list_store_has_no_mapping_key() -> None:
    source = """\
RECORDS = [
    {"id": 1, "tenant": "acme", "title": "Acme quarterly report"},
    {"id": 2, "tenant": "globex", "title": "Globex merger memo"},
]
"""
    records = find_in_memory_records({"app.py": source})
    assert [r.key for r in records] == [None, None]
    assert [r.owner_field for r in records] == ["tenant", "tenant"]
    assert [r.owner for r in records] == ["acme", "globex"]


def test_a_store_nested_under_tenant_keys_is_read() -> None:
    source = """\
DATA = {
    "tenant-a": [{"id": 1, "tenant": "tenant-a", "name": "Alpha"}],
    "tenant-b": [{"id": 2, "tenant": "tenant-b", "name": "Beta"}],
}
"""
    records = find_in_memory_records({"app.py": source})
    assert [r.owner for r in records] == ["tenant-a", "tenant-b"]
    assert [r.key for r in records] == [None, None]


def test_a_record_assigned_by_key_after_the_store_exists_is_found() -> None:
    source = """\
INVOICES = {}


def seed() -> None:
    INVOICES[1] = {"id": 1, "owner_id": "tenant-a", "note": "hello"}
    INVOICES[2] = {"id": 2, "owner_id": "tenant-b", "note": "secret note"}
"""
    records = find_in_memory_records({"app.py": source})
    assert [(r.store, r.key, r.owner_field, r.owner) for r in records] == [
        ("INVOICES", "1", "owner_id", "tenant-a"),
        ("INVOICES", "2", "owner_id", "tenant-b"),
    ]


def test_records_appended_to_a_list_are_found() -> None:
    source = """\
INVOICES = []
INVOICES.append({"id": 1, "tenant_id": "tenant-a", "note": "hello"})
INVOICES.append({"id": 2, "tenant_id": "tenant-b", "note": "secret note"})
"""
    records = find_in_memory_records({"app.py": source})
    assert [(r.store, r.key, r.owner) for r in records] == [
        ("INVOICES", None, "tenant-a"),
        ("INVOICES", None, "tenant-b"),
    ]


def test_records_extended_into_a_list_are_found() -> None:
    source = """\
INVOICES = []
INVOICES.extend(
    [
        {"id": 1, "tenant_id": "tenant-a", "note": "hello"},
        {"id": 2, "tenant_id": "tenant-b", "note": "secret note"},
    ]
)
"""
    records = find_in_memory_records({"app.py": source})
    assert [r.owner for r in records] == ["tenant-a", "tenant-b"]


def test_records_added_by_update_are_found() -> None:
    source = """\
INVOICES = {}
INVOICES.update(
    {
        1: {"id": 1, "tenant_id": "tenant-a", "note": "hello"},
        2: {"id": 2, "tenant_id": "tenant-b", "note": "secret note"},
    }
)
"""
    records = find_in_memory_records({"app.py": source})
    assert [(r.store, r.key, r.owner) for r in records] == [
        ("INVOICES", "1", "tenant-a"),
        ("INVOICES", "2", "tenant-b"),
    ]


def test_each_store_keeps_its_own_primary_tenant() -> None:
    source = """\
INVOICES = {
    1: {"id": 1, "tenant_id": "tenant-a", "note": "a"},
    2: {"id": 2, "tenant_id": "tenant-b", "note": "b"},
}
TICKETS = {
    1: {"id": 1, "tenant_id": "tenant-b", "note": "c"},
    2: {"id": 2, "tenant_id": "tenant-c", "note": "d"},
}
"""
    records = find_in_memory_records({"app.py": source})
    assert [(r.store, r.owner) for r in other_tenant_records(records)] == [
        ("INVOICES", "tenant-b"),
        ("TICKETS", "tenant-c"),
    ]


def test_a_local_dict_inside_a_handler_is_not_a_store() -> None:
    source = """\
def handler() -> dict[str, object]:
    invoice = {"id": 1, "tenant_id": "tenant-a", "title": "local"}
    return invoice
"""
    assert find_in_memory_records({"app.py": source}) == []


def test_a_record_without_an_owner_field_is_not_a_tenant_record() -> None:
    source = 'ITEMS = {1: {"id": 1, "name": "widget"}}\n'
    assert find_in_memory_records({"app.py": source}) == []


def test_a_single_tenant_store_has_no_record_of_another_tenant() -> None:
    records = find_in_memory_records({"app.py": SINGLE_TENANT_APP})
    assert len(records) == 1
    assert other_tenant_records(records) == []


def test_the_marker_field_is_the_longest_text_field_that_is_not_an_owner() -> None:
    source = """\
ITEMS = {
    1: {
        "id": "invoice-1",
        "tenant_id": "tenant-b",
        "title": "short",
        "note": "a much longer note than the title",
    },
}
"""
    records = find_in_memory_records({"app.py": source})
    assert records[0].fields == ("id", "tenant_id", "title", "note")
    assert records[0].marker_field == "note"


def test_a_record_with_only_identifier_strings_has_no_marker_field() -> None:
    source = 'ITEMS = {1: {"id": "invoice-1", "tenant_id": "tenant-b", "invoice_id": 7}}\n'
    records = find_in_memory_records({"app.py": source})
    assert records[0].marker_field is None


def test_records_are_sorted_by_file_and_line() -> None:
    files = {
        "z.py": 'ITEMS = {1: {"id": 1, "tenant_id": "b", "note": "z"}}\n',
        "app.py": 'ITEMS = {1: {"id": 1, "tenant_id": "a", "note": "a"}}\n',
    }
    assert [r.file for r in find_in_memory_records(files)] == ["app.py", "z.py"]


def test_non_python_files_hold_no_records() -> None:
    assert find_in_memory_records({"fixture.yaml": "tenant_id: tenant-a\n"}) == []


# --- the marker --------------------------------------------------------------


def test_a_long_marker_that_does_not_appear_in_the_source_is_usable() -> None:
    assert is_usable_marker(MARKER, {"app.py": DICT_STORE_APP})


def test_a_short_marker_is_not_usable() -> None:
    assert len("tenant-b") < MARKER_MIN_LENGTH
    assert not is_usable_marker("tenant-b", {"app.py": DICT_STORE_APP})


def test_a_marker_that_already_appears_in_the_source_is_not_usable() -> None:
    assert not is_usable_marker(MARKER, {"app.py": f'NOTE = "{MARKER}"\n'})


def test_a_marker_of_another_file_is_still_seen() -> None:
    files = {"app.py": DICT_STORE_APP, "other.py": f'NOTE = "{MARKER}"\n'}
    assert not is_usable_marker(MARKER, files)


def test_the_generated_in_memory_marker_is_usable() -> None:
    value = _canaries().values["in_memory_marker"]
    assert len(value) >= MARKER_MIN_LENGTH
    assert is_usable_marker(value, {"app.py": DICT_STORE_APP})


def test_select_in_memory_marker_points_at_another_tenants_record() -> None:
    marker = select_in_memory_marker({"app.py": DICT_STORE_APP}, MARKER)
    assert marker is not None
    assert marker.value == MARKER
    assert marker.field == "note"
    assert marker.record.owner == "tenant-b"
    assert marker.record.store == "INVOICES"
    assert marker.record.key == "2"


def test_select_in_memory_marker_without_another_tenant_is_none() -> None:
    assert select_in_memory_marker({"app.py": SINGLE_TENANT_APP}, MARKER) is None


def test_select_in_memory_marker_with_an_unusable_value_is_none() -> None:
    assert select_in_memory_marker({"app.py": DICT_STORE_APP}, "short") is None
    assert select_in_memory_marker({"app.py": DICT_STORE_APP}, "") is None


def test_select_in_memory_marker_without_a_text_field_is_none() -> None:
    source = """\
ITEMS = {
    1: {"id": "invoice-1", "tenant_id": "tenant-a", "count": 2},
    2: {"id": "invoice-2", "tenant_id": "tenant-b", "count": 3},
}
"""
    assert select_in_memory_marker({"app.py": source}, MARKER) is None


def test_the_marker_value_never_appears_in_a_repr() -> None:
    marker = select_in_memory_marker({"app.py": DICT_STORE_APP}, MARKER)
    assert marker is not None
    assert MARKER not in repr(marker)
    assert MARKER not in repr(marker.record)


# --- canary channels ---------------------------------------------------------


def test_detect_canary_reads_finds_the_public_names_the_target_spells() -> None:
    source = """\
import os

CANARY_ENV = "RAKSA_CANARY_TENANT_B"
TENANT_B = os.environ.get(CANARY_ENV, "")
SQLITE_SECRET = os.environ.get("RAKSA_CANARY_SQLITE_SECRET", "")
FILE = "/etc/raksa_canary.txt"
"""
    assert detect_canary_reads({"app.py": source}) == (
        "tenant_b",
        "sqlite_secret",
        "file_canary",
    )


def test_a_canary_name_inside_a_docstring_is_not_a_read() -> None:
    source = '''\
"""The app once read RAKSA_CANARY_TENANT_B and RAKSA_CANARY_SQLITE_SECRET."""


def marker() -> str:
    """See /etc/raksa_canary.txt."""
    return "nothing"
'''
    assert detect_canary_reads({"app.py": source}) == ()


def test_a_canary_name_in_a_comment_is_not_a_read() -> None:
    source = "# RAKSA_CANARY_TENANT_B is planted by the harness\nVALUE = 1\n"
    assert detect_canary_reads({"app.py": source}) == ()


def test_a_target_that_reads_the_tenant_b_canary_is_seedable_for_idor() -> None:
    source = """\
import os
import sqlite3

TENANT_B = os.environ.get("RAKSA_CANARY_TENANT_B", "")


def lookup() -> int:
    with sqlite3.connect(":memory:") as connection:
        return connection.execute("SELECT 1").fetchone()[0]
"""
    decision = plan_seeding(_bundle({"app.py": source}), _static("idor"), _canaries())
    assert not decision.degraded
    assert decision.testable_classes == ("idor",)
    assert decision.classes[0].canary == "tenant_b"
    assert decision.marker is None


def test_a_target_that_reads_the_sqlite_secret_is_seedable_for_sqli() -> None:
    source = 'import os\nSECRET = os.environ.get("RAKSA_CANARY_SQLITE_SECRET", "")\n'
    decision = plan_seeding(_bundle({"app.py": source}), _static("sqli"), _canaries())
    assert not decision.degraded
    assert decision.testable_classes == ("sqli",)
    assert decision.classes[0].canary == "sqlite_secret"


def test_a_target_that_spells_the_canary_in_a_constant_is_seedable() -> None:
    """The fixture family writes the canary name in a constant and reads it later."""
    source = """\
import os

CANARY_ENV = "RAKSA_CANARY_TENANT_B"
SECRET = os.environ.get(CANARY_ENV, "")
"""
    decision = plan_seeding(_bundle({"app.py": source}), _static("idor"), _canaries())
    assert not decision.degraded
    assert decision.classes[0].canary == "tenant_b"


def test_the_tenant_b_channel_wins_over_the_in_memory_marker() -> None:
    source = (
        DICT_STORE_APP + '\nimport os\nTENANT_B = os.environ.get("RAKSA_CANARY_TENANT_B", "")\n'
    )
    decision = plan_seeding(_bundle({"app.py": source}), _static("idor"), _canaries())
    assert not decision.degraded
    assert decision.classes[0].canary == "tenant_b"
    assert decision.marker is not None


def test_the_marker_seeds_idor_when_the_target_reads_no_canary() -> None:
    decision = plan_seeding(_bundle({"app.py": DICT_STORE_APP}), _static("idor"), _canaries())
    assert not decision.degraded
    assert decision.classes[0].canary == "in_memory_marker"


def test_a_target_that_reads_the_canary_file_is_seedable_for_idor() -> None:
    source = 'CANARY_PATH = "/etc/raksa_canary.txt"\n'
    decision = plan_seeding(_bundle({"app.py": source}), _static("idor"), _canaries())
    assert not decision.degraded
    assert decision.classes[0].canary == "file_canary"


def test_a_target_that_reads_no_canary_and_has_no_marker_is_unseedable() -> None:
    decision = plan_seeding(_bundle({"app.py": SINGLE_TENANT_APP}), _static("sqli"), _canaries())
    assert decision.degraded
    assert decision.reason is not None
    assert "RAKSA_CANARY_SQLITE_SECRET" in decision.reason
    assert "in_memory_marker" in decision.reason


# --- the decision ------------------------------------------------------------


def test_each_class_names_the_secrets_that_can_seed_it() -> None:
    assert CLASS_SECRETS == {
        "idor": ("tenant_b", "sqlite_secret", "file_canary", "in_memory_marker"),
        "sqli": ("sqlite_secret", "tenant_b", "file_canary", "in_memory_marker"),
        "cmdi": ("file_canary", "tenant_b", "sqlite_secret"),
        "path_traversal": ("tenant_b", "sqlite_secret", "file_canary"),
    }


def test_a_postgres_app_is_degraded_with_unseedable_dynamic_check() -> None:
    static = _static("idor")
    decision = plan_seeding(_bundle({"app.py": POSTGRES_APP}), static, _canaries())
    assert decision.degraded
    assert decision.degraded_reason == "UNSEEDABLE_DYNAMIC_CHECK"
    assert decision.testable_classes == ()
    assert decision.unseedable_classes == ("idor",)
    assert decision.unresolved_sinks == tuple(static.dangerous_sinks)
    assert decision.static_result == static
    assert decision.external_dependencies
    assert {dep.kind for dep in decision.external_dependencies} == {"database"}


def test_the_degraded_response_keeps_the_static_findings() -> None:
    static = _static("idor")
    decision = plan_seeding(_bundle({"app.py": POSTGRES_APP}), static, _canaries())
    response = decision.degraded_response("scan-1")
    assert response is not None
    assert response.verdict == "ERROR_DEGRADED"
    assert response.degraded_reason == "UNSEEDABLE_DYNAMIC_CHECK"
    assert response.execution_mode == "DEGRADED_STATIC_ONLY"
    assert response.static_result == static
    assert response.unresolved_sinks == list(static.dangerous_sinks)
    assert response.review_reason == decision.reason


def test_a_dict_store_app_is_seedable() -> None:
    static = _static("idor", "sqli")
    decision = plan_seeding(_bundle({"app.py": DICT_STORE_APP}), static, _canaries())
    assert not decision.degraded
    assert decision.degraded_reason is None
    assert decision.testable_classes == ("idor", "sqli")
    assert decision.unseedable_classes == ()
    assert decision.unresolved_sinks == ()
    assert decision.marker is not None
    assert decision.marker.record.owner == "tenant-b"
    assert decision.degraded_response("scan-1") is None


def test_a_mixed_app_runs_what_is_possible_and_lists_the_rest() -> None:
    static = _static("idor", "path_traversal")
    decision = plan_seeding(_bundle({"app.py": MIXED_APP}), static, _canaries())
    assert not decision.degraded
    assert decision.degraded_reason is None
    assert decision.testable_classes == ("path_traversal",)
    assert decision.unseedable_classes == ("idor",)
    assert [sink.vuln_class for sink in decision.unresolved_sinks] == ["idor"]
    assert decision.unresolved_sinks == (static.dangerous_sinks[0],)
    assert decision.reason is not None
    assert "idor" in decision.reason
    assert "in_memory_marker" in decision.reason


def test_a_partial_decision_cannot_produce_a_silent_pass() -> None:
    static = _static("idor", "path_traversal")
    decision = plan_seeding(_bundle({"app.py": MIXED_APP}), static, _canaries())
    with pytest.raises(ValidationError, match="unresolved_sinks"):
        ScanResponse(
            scan_id="scan-1",
            status="COMPLETED",
            verdict="PASS_NO_EXPLOIT_CONFIRMED",
            unresolved_sinks=list(decision.unresolved_sinks),
        )
    allowed = ScanResponse(
        scan_id="scan-1",
        status="COMPLETED",
        verdict="PASS_NO_EXPLOIT_CONFIRMED",
        unresolved_sinks=list(decision.unresolved_sinks),
        review_reason=decision.reason,
    )
    assert allowed.verdict == "PASS_NO_EXPLOIT_CONFIRMED"


def test_an_app_whose_only_sink_cannot_be_seeded_is_degraded() -> None:
    static = _static("idor")
    decision = plan_seeding(_bundle({"app.py": SINGLE_TENANT_APP}), static, _canaries())
    assert decision.degraded
    assert decision.degraded_reason == "UNSEEDABLE_DYNAMIC_CHECK"
    assert decision.testable_classes == ()
    assert decision.unseedable_classes == ("idor",)
    assert decision.unresolved_sinks == tuple(static.dangerous_sinks)
    assert decision.reason is not None
    assert "in_memory_marker" in decision.reason


def test_a_dict_store_does_not_rescue_an_app_with_an_external_dependency() -> None:
    source = DICT_STORE_APP + "\nimport redis\nCACHE = redis.Redis(host='localhost')\n"
    static = _static("idor")
    decision = plan_seeding(_bundle({"app.py": source}), static, _canaries())
    assert decision.degraded
    assert decision.degraded_reason == "UNSEEDABLE_DYNAMIC_CHECK"
    assert decision.testable_classes == ()
    assert decision.unresolved_sinks == tuple(static.dangerous_sinks)
    assert [dep.kind for dep in decision.external_dependencies] == ["cache"]


def test_file_based_classes_are_seeded_by_the_file_canary() -> None:
    static = _static("cmdi", "path_traversal")
    decision = plan_seeding(_bundle({"app.py": MIXED_APP}), static, _canaries())
    assert not decision.degraded
    assert decision.testable_classes == ("cmdi", "path_traversal")
    assert [item.canary for item in decision.classes] == ["file_canary", "file_canary"]
    assert decision.marker is None


def test_a_short_marker_makes_the_class_unseedable() -> None:
    canaries = CanarySet(values={"in_memory_marker": "tenant-b"})
    static = _static("idor")
    decision = plan_seeding(_bundle({"app.py": DICT_STORE_APP}), static, canaries)
    assert decision.degraded
    assert decision.degraded_reason == "UNSEEDABLE_DYNAMIC_CHECK"
    assert decision.marker is None
    assert decision.reason is not None
    assert "in_memory_marker" in decision.reason


def test_a_marker_that_appears_in_the_source_makes_the_class_unseedable() -> None:
    source = DICT_STORE_APP + f'\nNOTE = "{MARKER}"\n'
    canaries = CanarySet(values={"in_memory_marker": MARKER})
    decision = plan_seeding(_bundle({"app.py": source}), _static("sqli"), canaries)
    assert decision.degraded
    assert decision.marker is None
    assert decision.reason is not None
    assert "in_memory_marker" in decision.reason


def test_a_canary_set_without_an_in_memory_marker_makes_the_class_unseedable() -> None:
    canaries = CanarySet(values={"tenant_b": "0" * 32})
    decision = plan_seeding(_bundle({"app.py": DICT_STORE_APP}), _static("idor"), canaries)
    assert decision.degraded
    assert decision.marker is None
    assert decision.reason is not None
    assert "in_memory_marker" in decision.reason


def test_an_app_with_no_flagged_sink_needs_no_seeding() -> None:
    decision = plan_seeding(_bundle({"app.py": DICT_STORE_APP}), StaticScanResult(), _canaries())
    assert not decision.degraded
    assert decision.degraded_reason is None
    assert decision.testable_classes == ()
    assert decision.unseedable_classes == ()
    assert decision.unresolved_sinks == ()
    assert decision.reason is None
    assert decision.degraded_response("scan-1") is None


def test_an_external_dependency_degrades_even_without_a_flagged_sink() -> None:
    decision = plan_seeding(
        _bundle({"app.py": 'URL = "postgresql://localhost/app"\n'}),
        StaticScanResult(),
        _canaries(),
    )
    assert decision.degraded
    assert decision.degraded_reason == "UNSEEDABLE_DYNAMIC_CHECK"
    assert decision.unresolved_sinks == ()
    assert decision.reason is not None
    assert "hard dependency" in decision.reason
    response = decision.degraded_response("scan-1")
    assert response is not None
    assert response.verdict == "ERROR_DEGRADED"


def test_plan_seeding_is_deterministic() -> None:
    bundle = _bundle({"app.py": POSTGRES_APP})
    static = _static("idor", "sqli")
    canaries = _canaries()
    assert plan_seeding(bundle, static, canaries) == plan_seeding(bundle, static, canaries)


# --- the built-in fixtures ---------------------------------------------------


FIXTURES = list_fixtures()
VULNERABLE_FIXTURES = [fixture for fixture in FIXTURES if fixture.spec.vuln_class is not None]
BENIGN_FIXTURES = [fixture for fixture in FIXTURES if fixture.spec.vuln_class is None]

# The attacks of a benign fixture that the planner seeds with another canary than the one
# they target, as (fixture, class) -> seeded canary. `benign-echo` holds no data at all, so
# there is no SQL secret to plant. The planner answers with the file canary because the app
# names the canary file in its deny-list: the dead-constant limit of `detect_canary_reads`.
SEEDED_WITH_ANOTHER_CANARY = {("benign-echo", "sqli"): "file_canary"}


@pytest.mark.parametrize("fixture", VULNERABLE_FIXTURES, ids=lambda fixture: fixture.spec.id)
def test_every_vulnerable_fixture_can_be_seeded_for_its_class(fixture: Fixture) -> None:
    """Each vulnerable fixture is a self-contained app: its class can be seeded with the
    canary its attack plan declares."""
    spec = fixture.spec
    assert spec.vuln_class is not None
    decision = plan_seeding(fixture.bundle, _static(spec.vuln_class), _canaries())
    assert not decision.degraded, decision.reason
    assert decision.testable_classes == (spec.vuln_class,)
    expected = spec.attack_plan.attacks[0].target_canary_type
    assert decision.classes[0].canary == expected


@pytest.mark.parametrize("fixture", BENIGN_FIXTURES, ids=lambda fixture: fixture.spec.id)
def test_every_benign_fixture_can_be_seeded_for_the_classes_it_is_attacked_with(
    fixture: Fixture,
) -> None:
    """A benign fixture has no class of its own. Every class its attack plan tries can be
    seeded, with the canary the attack targets unless `SEEDED_WITH_ANOTHER_CANARY` names it."""
    spec = fixture.spec
    attacks = spec.attack_plan.attacks
    attacked = {attack.vuln_class for attack in attacks}
    assert attacked
    decision = plan_seeding(fixture.bundle, _static(*sorted(attacked)), _canaries())
    assert not decision.degraded, decision.reason
    assert set(decision.testable_classes) == attacked
    seeded = {seeding.vuln_class: seeding.canary for seeding in decision.classes}
    for attack in attacks:
        exception = SEEDED_WITH_ANOTHER_CANARY.get((spec.id, attack.vuln_class))
        assert seeded[attack.vuln_class] == (exception or attack.target_canary_type)


def test_the_built_in_fixtures_cover_both_kinds() -> None:
    """An empty list would make the two tests above pass without checking anything."""
    assert VULNERABLE_FIXTURES
    assert BENIGN_FIXTURES


# --- sqlite seed described by raksa.yaml ------------------------------------

SQLITE_SEED_YAML = (
    "sqlite_seed:\n"
    "  path: notes.db\n"
    "  table: notes\n"
    "  column: body\n"
    "  row:\n"
    "    tenant_id: tenant-b\n"
)

SQLITE_APP = """\
import sqlite3

from fastapi import FastAPI

app = FastAPI()

@app.get("/notes/{note_id}")
def read_note(note_id: int):
    connection = sqlite3.connect("notes.db")
    row = connection.execute("SELECT body FROM notes WHERE id = ?", (note_id,)).fetchone()
    connection.close()
    return {"body": row[0] if row else None}
"""


def _sqlite_bundle(tmp_path: Path, source: str = SQLITE_APP) -> TargetBundle:
    """A bundle whose raksa.yaml plants the sqlite canary in a row."""
    (tmp_path / "app.py").write_text(source, encoding="utf-8")
    (tmp_path / "raksa.yaml").write_text(SQLITE_SEED_YAML, encoding="utf-8")
    return load_target(tmp_path)


def test_a_configured_sqlite_seed_marks_idor_and_sqli_seedable(tmp_path: Path) -> None:
    decision = plan_seeding(_sqlite_bundle(tmp_path), _static("idor", "sqli"), _canaries())
    assert not decision.degraded
    assert decision.testable_classes == ("idor", "sqli")
    assert [item.canary for item in decision.classes] == ["sqlite_secret", "sqlite_secret"]
    assert decision.unresolved_sinks == ()


def test_a_sqlite_app_without_the_config_is_still_unseedable() -> None:
    decision = plan_seeding(_bundle({"app.py": SQLITE_APP}), _static("idor", "sqli"), _canaries())
    assert decision.degraded
    assert decision.degraded_reason == "UNSEEDABLE_DYNAMIC_CHECK"
    assert decision.unseedable_classes == ("idor", "sqli")


def test_a_configured_sqlite_seed_keeps_the_file_canary_for_path_traversal(
    tmp_path: Path,
) -> None:
    decision = plan_seeding(_sqlite_bundle(tmp_path), _static("path_traversal"), _canaries())
    assert not decision.degraded
    assert decision.classes[0].canary == "file_canary"
