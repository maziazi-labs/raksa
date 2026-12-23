"""IDOR sinks: record lookups that a route returns without an ownership check.

The scanner is deterministic: it reads the AST of one file, it never executes
the target, and it never calls an LLM.

A candidate is a route handler that takes an object identifier in its path or
query, looks up a record by that identifier and returns it, while the handler
never compares an owner field with the caller. This is a heuristic, so every
finding is a hint that starts with ``possible IDOR:``; only the sandbox can
confirm whether another tenant can read the record.

Owner fields are recognised by name: the ``*_id`` fields ``tenant_id``,
``org_id``, ``owner_id``, ``user_id``, ``account_id``, ``workspace_id``,
``company_id``, ``customer_id`` and ``team_id``, the field ``created_by``, and
the bare names ``tenant``, ``org``, ``owner``, ``user``, ``account``,
``workspace``, ``company``, ``customer`` and ``team``. A handler counts as
checked when an owner field is filtered inside the lookup query (an ORM
comparison, a ``filter_by`` keyword, an owner column compared in the SQL
string) or compared after the lookup against a value that does not come from
the request itself (a comparison in the handler body).

The known limits: only the handler body is read, so an ownership check hidden
in a helper function is not seen and the lookup is reported. Only the lookup
shapes listed below are recognised: session and query lookups with
``get``/``first``/``one``/``scalar``/``fetch*`` terminals, Django-style
``objects`` and ``get_object_or_404`` calls, and mapping ``get`` or subscript
lookups. A lookup in a helper function that never sees a route parameter is
not a candidate, a lookup whose result is not returned is not a candidate, and
an identifier is a parameter named ``id``, ``pk`` or ending in ``_id``,
``_pk`` or ``_uuid``. An owner field compared with a literal or with a value
from the request is not a check, and an owner field the handler names
differently (such as ``author_id``) is not recognised.
"""

from __future__ import annotations

import ast
import itertools
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Final

from raksa_core.schemas import SinkInfo

__all__ = ["find_idor_sinks"]

#: The vulnerability class every finding of this module carries.
VULN_CLASS: Final = "idor"

#: The prefix every hint carries, because the scan only proposes a candidate.
_POSSIBLE_PREFIX: Final = "possible IDOR: "

#: Owner field names a lookup may be filtered or compared by.
_OWNER_FIELDS: Final = frozenset(
    {
        "account",
        "account_id",
        "company",
        "company_id",
        "created_by",
        "customer",
        "customer_id",
        "org",
        "org_id",
        "owner",
        "owner_id",
        "team",
        "team_id",
        "tenant",
        "tenant_id",
        "user",
        "user_id",
        "workspace",
        "workspace_id",
    }
)

#: Owner field names that a bare local name can carry.
_OWNER_NAME_FIELDS: Final = frozenset(
    {
        "account_id",
        "company_id",
        "created_by",
        "customer_id",
        "org_id",
        "owner_id",
        "team_id",
        "tenant_id",
        "user_id",
        "workspace_id",
    }
)

#: The SQL filter that proves a lookup was narrowed by an owner column.
_SQL_OWNER_FILTER: Final = re.compile(
    r"\b(?:"
    + "|".join(sorted(_OWNER_FIELDS))
    + r")\b\s*(?:=|!=|<>|\bin\b|\bis\b|\blike\b|\bilike\b|\bbetween\b)",
    re.IGNORECASE,
)

#: Decorators that turn a function into a route handler.
_ROUTE_DECORATORS: Final = frozenset(
    {
        "api_route",
        "delete",
        "get",
        "head",
        "options",
        "patch",
        "post",
        "put",
        "route",
        "websocket",
    }
)

#: FastAPI parameters that are not a path or query parameter.
_EXCLUDED_PARAM_CALLS: Final = frozenset(
    {
        "Body",
        "Cookie",
        "Depends",
        "File",
        "Form",
        "Header",
        "Security",
        "UploadFile",
    }
)

#: Annotations that mark a parameter that is not a path or query parameter.
_EXCLUDED_ANNOTATIONS: Final = frozenset(
    {
        "BackgroundTasks",
        "Body",
        "Cookie",
        "File",
        "Form",
        "Header",
        "Request",
        "Response",
        "UploadFile",
        "WebSocket",
    }
)

#: Calls that return a record by name, independent of a receiver.
_LOOKUP_FUNCTIONS: Final = frozenset({"get_object_or_404", "get_or_404"})

#: Methods that fetch a record from a query or a cursor.
_FETCH_METHODS: Final = frozenset(
    {
        "all",
        "fetchall",
        "fetchmany",
        "fetchone",
        "first",
        "first_or_404",
        "one",
        "one_or_none",
        "scalar",
        "scalar_one",
        "scalar_one_or_none",
        "scalars",
    }
)

#: Variables that hold a database session or query builder.
_SESSION_RECEIVERS: Final = frozenset(
    {"conn", "connection", "cur", "cursor", "db", "repo", "repository", "sess", "session"}
)

#: Receivers whose `get` reads a request, a header or an HTTP response.
_NON_LOOKUP_RECEIVERS: Final = frozenset(
    {
        "args",
        "client",
        "cookies",
        "environ",
        "headers",
        "http",
        "httpx",
        "logging",
        "logger",
        "os",
        "path_params",
        "query_params",
        "request",
        "requests",
        "state",
        "sys",
    }
)

#: Attribute names that belong to a database query.
_DB_VERBS: Final = frozenset(
    {
        "all",
        "execute",
        "executemany",
        "executescript",
        "fetchall",
        "fetchmany",
        "fetchone",
        "filter",
        "filter_by",
        "first",
        "first_or_404",
        "objects",
        "one",
        "one_or_none",
        "query",
        "raw",
        "scalar",
        "scalar_one",
        "scalar_one_or_none",
        "scalars",
        "select",
        "where",
    }
)

#: Functions that build a database query or a SQL text clause.
_DB_FUNCTIONS: Final = frozenset({"col", "func", "literal_column", "select", "text"})

#: Method names that compare an owner column of the receiver.
_OWNER_METHODS: Final = frozenset(
    {
        "between",
        "contains",
        "endswith",
        "has",
        "ilike",
        "in_",
        "is_",
        "is_not",
        "like",
        "match",
        "not_in",
        "notin_",
        "op",
        "startswith",
    }
)

#: Calls that accept an owner filter as a keyword argument.
_FILTER_CALLS: Final = frozenset(
    {
        "exclude",
        "filter",
        "filter_by",
        "first",
        "first_or_404",
        "get",
        "get_object_or_404",
        "get_or_404",
        "one",
        "one_or_none",
        "where",
    }
)

#: How many variables may point at another variable before a lookup stops.
_MAX_DEPTH: Final = 64

#: A path template parameter, with an optional FastAPI converter.
_PATH_PARAM: Final = re.compile(r"{([^{}:]+)(?::[^{}]*)?}")

#: The bindings of one handler, each name mapped to every value it was given.
_Bindings = dict[str, list[ast.expr]]


@dataclass(frozen=True, slots=True)
class _Handler:
    """One route handler with its qualified name and its literal path templates."""

    name: str
    function: ast.FunctionDef | ast.AsyncFunctionDef
    paths: tuple[str, ...]


def find_idor_sinks(file: str, tree: ast.Module) -> list[SinkInfo]:
    """Return the possible IDOR hints of one parsed file.

    The caller parses the file, so a scan parses every file once and shares
    the tree between the sink finders.

    A hint is reported for a route handler that takes an object identifier in
    its path or query, looks up a record by that identifier and returns it,
    while the handler never compares or filters an owner field. The reported
    call starts with ``possible IDOR:`` because only the sandbox confirms that
    the lookup crosses a tenant.
    """
    aliases = _import_aliases(tree)
    sinks: list[SinkInfo] = []
    for handler in _handlers(tree):
        identifiers = _identifiers(handler, aliases)
        if not identifiers:
            continue
        nodes = list(_scope_nodes(handler.function.body))
        bindings = _collect_bindings(nodes)
        roots = _lookup_roots(nodes, bindings, identifiers)
        if not roots:
            continue
        if _has_ownership_check(nodes, bindings, roots, identifiers):
            continue
        returned = _returned_roots(nodes, roots, bindings)
        for root in roots:
            if id(root) not in returned:
                continue
            sinks.append(
                SinkInfo(
                    file=file,
                    line=root.lineno,
                    vuln_class=VULN_CLASS,
                    call=f"{_POSSIBLE_PREFIX}{ast.unparse(root)}",
                    handler=handler.name,
                )
            )
    sinks.sort(key=lambda sink: (sink.line, sink.call))
    return sinks


# --- handlers and their parameters -------------------------------------------


def _handlers(tree: ast.Module) -> Iterator[_Handler]:
    """Yield every route handler of a module with its literal path templates."""
    registered = _add_api_route_paths(tree)
    yield from _walk_handlers(tree, "", registered)


def _walk_handlers(
    node: ast.AST, prefix: str, registered: dict[str, list[str]]
) -> Iterator[_Handler]:
    """Walk a module and yield its route handlers with their qualified name."""
    for child in ast.iter_child_nodes(node):
        if isinstance(child, ast.ClassDef):
            yield from _walk_handlers(child, f"{prefix}{child.name}.", registered)
        elif isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef):
            decorators = [item for item in child.decorator_list if _is_route_decorator(item)]
            extra = registered.get(child.name, [])
            if not decorators and not extra:
                continue
            paths = tuple(
                path
                for decorator in decorators
                if isinstance(decorator, ast.Call)
                and (path := _path_argument(decorator)) is not None
            )
            yield _Handler(f"{prefix}{child.name}", child, paths + tuple(extra))
        else:
            yield from _walk_handlers(child, prefix, registered)


def _add_api_route_paths(tree: ast.Module) -> dict[str, list[str]]:
    """Map handler names registered by `add_api_route` to their path templates."""
    paths: dict[str, list[str]] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        if node.func.attr != "add_api_route":
            continue
        path = _path_argument(node)
        if path is None:
            continue
        endpoint = node.args[1] if len(node.args) > 1 else _keyword_value(node, "endpoint")
        if isinstance(endpoint, ast.Name):
            paths.setdefault(endpoint.id, []).append(path)
    return paths


def _is_route_decorator(decorator: ast.expr) -> bool:
    """Say whether a decorator registers the function as a route handler."""
    if not isinstance(decorator, ast.Call):
        return False
    function = decorator.func
    return isinstance(function, ast.Attribute) and function.attr in _ROUTE_DECORATORS


def _path_argument(call: ast.Call) -> str | None:
    """Return the literal path of a route decorator or `add_api_route` call."""
    value = call.args[0] if call.args else _keyword_value(call, "path")
    if isinstance(value, ast.Constant) and isinstance(value.value, str):
        return value.value
    return None


def _keyword_value(call: ast.Call, name: str) -> ast.expr | None:
    """Return the value of a keyword argument, when the call has it."""
    for keyword in call.keywords:
        if keyword.arg == name:
            return keyword.value
    return None


def _identifiers(handler: _Handler, aliases: dict[str, str]) -> set[str]:
    """Return the object identifier parameters of a handler.

    A parameter counts when it is named like an identifier and is read from
    the path or the query, not from a dependency, a header, a cookie or a
    body model.
    """
    names: set[str] = set()
    for path in handler.paths:
        names.update(
            match.group(1)
            for match in _PATH_PARAM.finditer(path)
            if _is_identifier_name(match.group(1))
        )
    arguments = handler.function.args
    positional = [*arguments.posonlyargs, *arguments.args]
    positional_defaults = [None] * (len(positional) - len(arguments.defaults)) + list(
        arguments.defaults
    )
    for argument, default in zip(positional, positional_defaults, strict=True):
        if _is_route_identifier(argument, default, aliases):
            names.add(argument.arg)
    for argument, default in zip(arguments.kwonlyargs, arguments.kw_defaults, strict=True):
        if _is_route_identifier(argument, default, aliases):
            names.add(argument.arg)
    return names


def _is_route_identifier(
    argument: ast.arg, default: ast.expr | None, aliases: dict[str, str]
) -> bool:
    """Say whether an argument is an object identifier from the path or query."""
    if argument.arg in {"self", "cls"} or not _is_identifier_name(argument.arg):
        return False
    return not _is_excluded_param(argument, default, aliases)


def _is_identifier_name(name: str) -> bool:
    """Say whether a name identifies an object rather than carrying a value."""
    return name in {"id", "pk"} or name.endswith(("_id", "_pk", "_uuid"))


def _is_excluded_param(
    argument: ast.arg, default: ast.expr | None, aliases: dict[str, str]
) -> bool:
    """Say whether a parameter is a dependency, a header, a cookie or a body."""
    if argument.annotation is not None and _annotation_excluded(argument.annotation, aliases):
        return True
    if isinstance(default, ast.Call):
        name = _callee_name(default.func, aliases)
        return name in _EXCLUDED_PARAM_CALLS
    return False


def _annotation_excluded(annotation: ast.expr, aliases: dict[str, str]) -> bool:
    """Say whether an annotation marks a parameter outside the path or query."""
    if isinstance(annotation, ast.Name | ast.Attribute):
        return _callee_name(annotation, aliases) in _EXCLUDED_ANNOTATIONS
    if isinstance(annotation, ast.Subscript):
        name = _callee_name(annotation.value, aliases)
        if name != "Annotated":
            return False
        elements = annotation.slice.elts if isinstance(annotation.slice, ast.Tuple) else []
        for element in elements[1:]:
            if isinstance(element, ast.Call) and _callee_name(element.func, aliases) in (
                _EXCLUDED_PARAM_CALLS
            ):
                return True
            if (
                isinstance(element, ast.Name | ast.Attribute)
                and _callee_name(element, aliases) in _EXCLUDED_ANNOTATIONS
            ):
                return True
    return False


def _callee_name(node: ast.expr, aliases: dict[str, str]) -> str:
    """Return the name a call or annotation spells, through import aliases."""
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _import_aliases(tree: ast.Module) -> dict[str, str]:
    """Map every `from mod import name as alias` of this file to its real name."""
    return {
        alias.asname: alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
        if alias.asname is not None
    }


# --- the handler body --------------------------------------------------------


def _scope_nodes(body: list[ast.stmt]) -> Iterator[ast.AST]:
    """Yield the nodes of a handler body, skipping nested scopes."""
    for statement in body:
        yield from _descend(statement)


def _descend(node: ast.AST) -> Iterator[ast.AST]:
    """Yield a node and its children, without entering a nested function."""
    yield node
    for child in ast.iter_child_nodes(node):
        if isinstance(
            child,
            ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | ast.Lambda,
        ):
            continue
        yield from _descend(child)


def _collect_bindings(nodes: list[ast.AST]) -> _Bindings:
    """Collect the values every local name of a handler was bound to."""
    bindings: _Bindings = {}

    def bind(target: ast.expr, value: ast.expr) -> None:
        if isinstance(target, ast.Name):
            bindings.setdefault(target.id, []).append(value)
        elif isinstance(target, ast.Tuple | ast.List):
            if isinstance(value, ast.Tuple | ast.List) and len(value.elts) == len(target.elts):
                for element, element_value in zip(target.elts, value.elts, strict=True):
                    bind(element, element_value)
            else:
                for element in target.elts:
                    bind(element, value)
        elif isinstance(target, ast.Starred):
            bind(target.value, value)

    for node in nodes:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                bind(target, node.value)
        elif isinstance(node, ast.AnnAssign | ast.NamedExpr) and node.value is not None:
            bind(node.target, node.value)
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            combined = ast.BinOp(left=node.target, op=node.op, right=node.value)
            bindings.setdefault(node.target.id, []).append(combined)
        elif isinstance(node, ast.For | ast.AsyncFor):
            bind(node.target, node.iter)
        elif isinstance(node, ast.With | ast.AsyncWith):
            for item in node.items:
                if item.optional_vars is not None:
                    bind(item.optional_vars, item.context_expr)
    return bindings


# --- the lookups ---------------------------------------------------------------


def _lookup_roots(
    nodes: list[ast.AST], bindings: _Bindings, identifiers: set[str]
) -> list[ast.Call | ast.Subscript]:
    """Return the outermost lookup calls of a handler, in source order."""
    candidates = [
        node
        for node in nodes
        if isinstance(node, ast.Call | ast.Subscript)
        and _is_lookup_root(node, bindings, identifiers)
    ]
    return [
        node
        for node in candidates
        if not any(other is not node and _contains(other, node) for other in candidates)
    ]


def _contains(outer: ast.AST, inner: ast.AST) -> bool:
    """Say whether one node is inside another."""
    return any(node is inner for node in ast.walk(outer))


def _is_lookup_root(
    node: ast.Call | ast.Subscript, bindings: _Bindings, identifiers: set[str]
) -> bool:
    """Say whether a call or a subscript looks up a record by an identifier."""
    if isinstance(node, ast.Subscript):
        return _is_subscript_lookup(node, bindings, identifiers)
    if not _references_identifier(node, identifiers, bindings):
        return False
    function = node.func
    if isinstance(function, ast.Name):
        return function.id in _LOOKUP_FUNCTIONS
    if not isinstance(function, ast.Attribute) or _is_excluded_receiver(function.value):
        return False
    if function.attr in _LOOKUP_FUNCTIONS:
        return True
    if function.attr in _FETCH_METHODS:
        return _is_db_expression(function.value, bindings) or any(
            _is_db_expression(argument, bindings)
            for argument in (*node.args, *(keyword.value for keyword in node.keywords))
        )
    if function.attr == "get":
        return _is_get_lookup(node, function, bindings)
    return False


def _is_subscript_lookup(node: ast.Subscript, bindings: _Bindings, identifiers: set[str]) -> bool:
    """Say whether a subscript reads a record by an identifier."""
    if not isinstance(node.ctx, ast.Load):
        return False
    if _is_excluded_receiver(node.value):
        return False
    if not isinstance(node.value, ast.Name | ast.Attribute | ast.Subscript):
        return False
    return _references_identifier(node.slice, identifiers, bindings)


def _is_get_lookup(node: ast.Call, function: ast.Attribute, bindings: _Bindings) -> bool:
    """Say whether a `.get(...)` call looks up a record."""
    receiver = function.value
    if node.args and isinstance(node.args[0], ast.Constant | ast.JoinedStr):
        return False
    if _root_name(receiver) in _SESSION_RECEIVERS:
        return True
    if any(
        keyword.arg is not None and _is_identifier_name(keyword.arg) for keyword in node.keywords
    ):
        return True
    if _is_db_expression(receiver, bindings):
        return True
    if _receiver_has_segment(receiver, "objects"):
        return True
    if len(node.args) >= 2 and _is_model_like(node.args[0]):
        return True
    if node.args and isinstance(node.args[0], ast.Compare) and _is_model_like(receiver):
        return True
    if len(node.args) == 1 and not isinstance(node.args[0], ast.Constant | ast.JoinedStr):
        return _is_model_like(receiver) or isinstance(
            receiver, ast.Name | ast.Attribute | ast.Subscript
        )
    return False


def _is_db_expression(
    expr: ast.expr, bindings: _Bindings, visited: set[str] | None = None, depth: int = 0
) -> bool:
    """Say whether an expression builds or runs a database query."""
    if visited is None:
        visited = set()
    if isinstance(expr, ast.Name):
        if expr.id in _SESSION_RECEIVERS or expr.id in _DB_FUNCTIONS:
            return True
        if expr.id in visited or depth >= _MAX_DEPTH:
            return False
        visited.add(expr.id)
        return any(
            _is_db_expression(bound, bindings, visited, depth + 1)
            for bound in bindings.get(expr.id, ())
        )
    if isinstance(expr, ast.Attribute):
        if expr.attr in _DB_VERBS:
            return True
        return _is_db_expression(expr.value, bindings, visited, depth)
    if isinstance(expr, ast.Call):
        return (
            _is_db_expression(expr.func, bindings, visited, depth)
            or any(_is_db_expression(argument, bindings, visited, depth) for argument in expr.args)
            or any(
                _is_db_expression(keyword.value, bindings, visited, depth)
                for keyword in expr.keywords
            )
        )
    if isinstance(expr, ast.Subscript):
        return _is_db_expression(expr.value, bindings, visited, depth)
    for child in ast.iter_child_nodes(expr):
        if isinstance(child, ast.expr) and _is_db_expression(child, bindings, visited, depth):
            return True
    return False


def _is_model_like(expr: ast.expr) -> bool:
    """Say whether an expression reads like a model class, such as `Item`."""
    if isinstance(expr, ast.Name):
        return expr.id[:1].isupper()
    if isinstance(expr, ast.Attribute):
        return expr.attr[:1].isupper()
    return False


def _is_excluded_receiver(expr: ast.expr) -> bool:
    """Say whether a receiver reads a request, a header or an HTTP response."""
    return any(segment in _NON_LOOKUP_RECEIVERS for segment in _receiver_segments(expr))


def _receiver_segments(expr: ast.expr) -> Iterator[str]:
    """Yield the names and attributes of a receiver chain."""
    while True:
        if isinstance(expr, ast.Attribute):
            yield expr.attr
            expr = expr.value
        elif isinstance(expr, ast.Await | ast.Subscript):
            expr = expr.value
        elif isinstance(expr, ast.Name):
            yield expr.id
            return
        else:
            return


def _receiver_has_segment(expr: ast.expr, segment: str) -> bool:
    """Say whether a receiver chain carries a named segment."""
    return any(item == segment for item in _receiver_segments(expr))


def _root_name(expr: ast.expr) -> str | None:
    """Return the variable a receiver chain starts from."""
    while isinstance(expr, ast.Attribute | ast.Await | ast.Subscript):
        expr = expr.value
    return expr.id if isinstance(expr, ast.Name) else None


def _references_identifier(
    expr: ast.expr,
    identifiers: set[str],
    bindings: _Bindings,
    visited: set[str] | None = None,
    depth: int = 0,
) -> bool:
    """Say whether an expression reads an object identifier parameter."""
    if visited is None:
        visited = set()
    if isinstance(expr, ast.Name):
        if expr.id in identifiers:
            return True
        if expr.id in visited or depth >= _MAX_DEPTH:
            return False
        visited.add(expr.id)
        return any(
            _references_identifier(bound, identifiers, bindings, visited, depth + 1)
            for bound in bindings.get(expr.id, ())
        )
    if isinstance(expr, ast.Constant):
        return isinstance(expr.value, str) and expr.value in identifiers
    for child in ast.iter_child_nodes(expr):
        if isinstance(child, ast.keyword):
            if _references_identifier(child.value, identifiers, bindings, visited, depth):
                return True
        elif isinstance(child, ast.expr) and _references_identifier(
            child, identifiers, bindings, visited, depth
        ):
            return True
    return False


# --- what is returned ----------------------------------------------------------


def _returned_roots(
    nodes: list[ast.AST],
    roots: list[ast.Call | ast.Subscript],
    bindings: _Bindings,
) -> set[int]:
    """Return the lookup roots whose record flows to a return statement."""
    roots_by_id = {id(root): root for root in roots}
    returned: set[int] = set()
    for node in nodes:
        if isinstance(node, ast.Return) and node.value is not None:
            returned |= _roots_in_value(node.value, roots_by_id, bindings)
    return returned


def _roots_in_value(
    expr: ast.expr,
    roots_by_id: dict[int, ast.Call | ast.Subscript],
    bindings: _Bindings,
    visited: set[str] | None = None,
    depth: int = 0,
) -> set[int]:
    """Return the lookup roots that contribute to a returned value."""
    if visited is None:
        visited = set()
    found: set[int] = set()
    for node in _value_nodes(expr):
        if id(node) in roots_by_id:
            found.add(id(node))
        elif isinstance(node, ast.Name) and node.id not in visited and depth < _MAX_DEPTH:
            visited.add(node.id)
            for bound in bindings.get(node.id, ()):
                found |= _roots_in_value(bound, roots_by_id, bindings, visited, depth + 1)
    return found


def _value_nodes(expr: ast.expr) -> Iterator[ast.expr]:
    """Yield the expressions that make up a value, skipping boolean tests."""
    yield expr
    if isinstance(expr, ast.Compare | ast.Lambda | ast.Constant | ast.Name):
        return
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
        return
    if isinstance(expr, ast.IfExp):
        yield from _value_nodes(expr.body)
        yield from _value_nodes(expr.orelse)
        return
    if isinstance(expr, ast.Call):
        if isinstance(expr.func, ast.Name) and expr.func.id in {"bool", "len"}:
            return
        if isinstance(expr.func, ast.Attribute):
            yield from _value_nodes(expr.func.value)
        for argument in expr.args:
            yield from _value_nodes(argument)
        for keyword in expr.keywords:
            yield from _value_nodes(keyword.value)
        return
    for child in ast.iter_child_nodes(expr):
        if isinstance(child, ast.expr):
            yield from _value_nodes(child)


# --- the ownership check -------------------------------------------------------


def _has_ownership_check(
    nodes: list[ast.AST],
    bindings: _Bindings,
    roots: list[ast.Call | ast.Subscript],
    identifiers: set[str],
) -> bool:
    """Say whether the handler filters or compares an owner field.

    A filter inside the lookup query counts wherever the query is built. A
    comparison after the lookup counts only when it reads the looked-up
    record, so a comparison between the caller and a request value alone is
    not mistaken for a check of the record.
    """
    roots_by_id = {id(root): root for root in roots}
    for root in roots:
        if _strings_filter_owner(root, bindings):
            return True
        for node in _query_nodes(root, bindings):
            if isinstance(node, ast.Compare) and _compare_checks_owner(
                node, identifiers, bindings, roots_by_id
            ):
                return True
            if isinstance(node, ast.Call) and _call_checks_owner(node, identifiers):
                return True
    for node in nodes:
        if (
            isinstance(node, ast.Compare)
            and _compare_checks_owner(node, identifiers, bindings, roots_by_id)
            and _compare_reads_record(node, roots_by_id, bindings)
        ):
            return True
    return False


def _query_nodes(
    node: ast.AST, bindings: _Bindings, visited: set[str] | None = None, depth: int = 0
) -> Iterator[ast.AST]:
    """Yield the nodes of a lookup query, following the names it reads."""
    if visited is None:
        visited = set()
    yield node
    if isinstance(node, ast.Name):
        if node.id in visited or depth >= _MAX_DEPTH:
            return
        visited.add(node.id)
        for bound in bindings.get(node.id, ()):
            yield from _query_nodes(bound, bindings, visited, depth + 1)
        return
    for child in ast.iter_child_nodes(node):
        if isinstance(child, ast.keyword):
            yield from _query_nodes(child.value, bindings, visited, depth)
        elif isinstance(child, ast.expr):
            yield from _query_nodes(child, bindings, visited, depth)


def _compare_reads_record(
    node: ast.Compare,
    roots_by_id: dict[int, ast.Call | ast.Subscript],
    bindings: _Bindings,
) -> bool:
    """Say whether a comparison reads a value looked up by the handler."""
    operands = [node.left, *node.comparators]
    return any(_roots_in_value(operand, roots_by_id, bindings) for operand in operands)


def _compare_checks_owner(
    node: ast.Compare,
    identifiers: set[str],
    bindings: _Bindings,
    roots_by_id: dict[int, ast.Call | ast.Subscript],
) -> bool:
    """Say whether a comparison pairs an owner field with the caller.

    A value that comes from the request itself, such as a path or query
    identifier, is not the caller.
    """
    operands = [node.left, *node.comparators]
    return any(
        (
            (
                _mentions_owner(left, identifiers)
                and not _is_literal(right)
                and not _is_request_identifier(right, identifiers, bindings, roots_by_id)
            )
            or (
                _mentions_owner(right, identifiers)
                and not _is_literal(left)
                and not _is_request_identifier(left, identifiers, bindings, roots_by_id)
            )
        )
        for left, right in itertools.pairwise(operands)
    )


def _is_request_identifier(
    expr: ast.expr,
    identifiers: set[str],
    bindings: _Bindings,
    roots_by_id: dict[int, ast.Call | ast.Subscript],
    visited: set[str] | None = None,
    depth: int = 0,
) -> bool:
    """Say whether an expression reads an identifier supplied by the request."""
    if visited is None:
        visited = set()
    if isinstance(expr, ast.Name):
        if expr.id in identifiers:
            return True
        if expr.id in visited or depth >= _MAX_DEPTH:
            return False
        visited.add(expr.id)
        return any(
            _is_request_identifier(bound, identifiers, bindings, roots_by_id, visited, depth + 1)
            for bound in bindings.get(expr.id, ())
            if not _roots_in_value(bound, roots_by_id, bindings)
        )
    if isinstance(expr, ast.Constant):
        return isinstance(expr.value, str) and expr.value in identifiers
    for child in ast.iter_child_nodes(expr):
        if isinstance(child, ast.keyword):
            if _is_request_identifier(
                child.value, identifiers, bindings, roots_by_id, visited, depth
            ):
                return True
        elif isinstance(child, ast.expr) and _is_request_identifier(
            child, identifiers, bindings, roots_by_id, visited, depth
        ):
            return True
    return False


def _mentions_owner(expr: ast.expr, identifiers: set[str]) -> bool:
    """Say whether an expression reads an owner field."""
    if isinstance(expr, ast.Attribute):
        if expr.attr in _OWNER_FIELDS:
            return True
        return _mentions_owner(expr.value, identifiers)
    if isinstance(expr, ast.Name):
        return expr.id in _OWNER_NAME_FIELDS and expr.id not in identifiers
    if isinstance(expr, ast.Constant):
        return isinstance(expr.value, str) and expr.value in _OWNER_FIELDS
    if isinstance(expr, ast.Subscript):
        return _mentions_owner(expr.value, identifiers) or _mentions_owner(expr.slice, identifiers)
    for child in ast.iter_child_nodes(expr):
        if isinstance(child, ast.expr) and _mentions_owner(child, identifiers):
            return True
        if isinstance(child, ast.keyword) and _mentions_owner(child.value, identifiers):
            return True
    return False


def _call_checks_owner(node: ast.Call, identifiers: set[str]) -> bool:
    """Say whether a call filters or compares an owner field."""
    function = node.func
    if isinstance(function, ast.Name):
        name = function.id
    elif isinstance(function, ast.Attribute):
        name = function.attr
    else:
        return False
    if name in _FILTER_CALLS and any(keyword.arg in _OWNER_FIELDS for keyword in node.keywords):
        return True
    return (
        isinstance(function, ast.Attribute)
        and name in _OWNER_METHODS
        and _mentions_owner(function.value, identifiers)
    )


def _is_literal(expr: ast.expr) -> bool:
    """Say whether an expression is a literal, which is never the caller."""
    if isinstance(expr, ast.Constant):
        return True
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.USub | ast.UAdd):
        return isinstance(expr.operand, ast.Constant)
    return False


def _strings_filter_owner(root: ast.Call | ast.Subscript, bindings: _Bindings) -> bool:
    """Say whether a lookup query filters an owner column in its SQL text."""
    return any(_SQL_OWNER_FILTER.search(text) for text in _strings_in(root, bindings))


def _strings_in(
    expr: ast.expr, bindings: _Bindings, visited: set[str] | None = None, depth: int = 0
) -> Iterator[str]:
    """Yield the string constants an expression carries, following names."""
    if visited is None:
        visited = set()
    if isinstance(expr, ast.Constant):
        if isinstance(expr.value, str):
            yield expr.value
        return
    if isinstance(expr, ast.Name):
        if expr.id in visited or depth >= _MAX_DEPTH:
            return
        visited.add(expr.id)
        for bound in bindings.get(expr.id, ()):
            yield from _strings_in(bound, bindings, visited, depth + 1)
        return
    for child in ast.iter_child_nodes(expr):
        if isinstance(child, ast.keyword):
            yield from _strings_in(child.value, bindings, visited, depth)
        elif isinstance(child, ast.expr):
            yield from _strings_in(child, bindings, visited, depth)
