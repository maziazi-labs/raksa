"""Stage 1: FastAPI route extraction from the AST. The target is never imported."""

from __future__ import annotations

import ast
import re

from raksa_core.logging import get_logger
from raksa_core.schemas import EndpointInfo

LOGGER = get_logger("core.recon")

# ponytail: routers are identified by variable name across the whole bundle;
# two files defining the same router name would collide. Upgrade path: resolve
# per-file imports when a real bundle needs it.
_DYNAMIC = "<dynamic>"
_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})
_PATH_PARAM = re.compile(r"{([^{}:]+)(?::[^{}]*)?}")


def extract_routes(files: dict[str, str]) -> list[EndpointInfo]:
    """Return every route of the bundle with its fully resolved path.

    A file with a syntax error is reported as a finding and skipped; it never
    stops the scan. A path that is not a string literal is reported as
    `<dynamic>` and never dropped.
    """
    parsed: dict[str, ast.Module] = {}
    for name in sorted(files):
        try:
            parsed[name] = ast.parse(files[name])
        except SyntaxError as exc:
            LOGGER.warning("syntax error in %s at line %s: %s", name, exc.lineno, exc.msg)

    own_prefixes: dict[str, str] = {}
    parents: dict[str, list[tuple[str, str]]] = {}
    for tree in parsed.values():
        _collect_routers(tree, own_prefixes, parents)

    endpoints: list[EndpointInfo] = []
    for name in sorted(parsed):
        tree = parsed[name]
        functions = {
            node.name: node
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        }
        endpoints.extend(_collect_routes(tree, name, functions, own_prefixes, parents))
    return endpoints


def _collect_routers(
    tree: ast.Module,
    own_prefixes: dict[str, str],
    parents: dict[str, list[tuple[str, str]]],
) -> None:
    """Record `X = APIRouter(prefix=...)` and every `X.include_router(Y, prefix=...)`."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign | ast.AnnAssign):
            target = node.targets[0] if isinstance(node, ast.Assign) else node.target
            if isinstance(target, ast.Name) and isinstance(node.value, ast.Call):
                callee = _dotted_name(node.value.func)
                if callee is not None and callee.rsplit(".", 1)[-1] == "APIRouter":
                    own_prefixes.setdefault(target.id, _string_kwarg(node.value, "prefix"))
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr == "include_router" and node.args:
                parent = _dotted_name(func.value)
                child = _dotted_name(node.args[0])
                if parent is not None and child is not None:
                    parents.setdefault(child, []).append((parent, _string_kwarg(node, "prefix")))


def _collect_routes(
    tree: ast.Module,
    file: str,
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
    own_prefixes: dict[str, str],
    parents: dict[str, list[tuple[str, str]]],
) -> list[EndpointInfo]:
    memo: dict[str, list[str]] = {}
    visiting: set[str] = set()
    endpoints: list[EndpointInfo] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            for decorator in node.decorator_list:
                endpoints.extend(
                    _routes_of_decorator(
                        node, decorator, file, own_prefixes, parents, memo, visiting
                    )
                )
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            endpoints.extend(
                _route_of_add_api_route(
                    node.value, file, functions, own_prefixes, parents, memo, visiting
                )
            )
    return endpoints


def _routes_of_decorator(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    decorator: ast.expr,
    file: str,
    own_prefixes: dict[str, str],
    parents: dict[str, list[tuple[str, str]]],
    memo: dict[str, list[str]],
    visiting: set[str],
) -> list[EndpointInfo]:
    if not isinstance(decorator, ast.Call):
        return []
    func = decorator.func
    if not isinstance(func, ast.Attribute) or not isinstance(func.value, ast.Name):
        return []
    if func.attr in _HTTP_METHODS:
        methods = [func.attr.upper()]
    elif func.attr == "api_route":
        methods = _methods_of(decorator, positional_index=1)
    else:
        return []
    if not methods:
        LOGGER.warning(
            "route decorator in %s at line %s has no constant methods", file, decorator.lineno
        )
        return []
    raw_path = decorator.args[0] if decorator.args else None
    path = _literal_str(raw_path)
    params = _params_of(path, fn)
    return [
        EndpointInfo(
            file=file,
            line=decorator.lineno,
            method=method,
            path=_combine(prefix, path) if path is not None else _DYNAMIC,
            handler=fn.name,
            params=params,
        )
        for prefix in _full_prefixes(func.value.id, own_prefixes, parents, memo, visiting)
        for method in methods
    ]


def _route_of_add_api_route(
    call: ast.Call,
    file: str,
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
    own_prefixes: dict[str, str],
    parents: dict[str, list[tuple[str, str]]],
    memo: dict[str, list[str]],
    visiting: set[str],
) -> list[EndpointInfo]:
    func = call.func
    if (
        not isinstance(func, ast.Attribute)
        or func.attr != "add_api_route"
        or not isinstance(func.value, ast.Name)
        or len(call.args) < 2
    ):
        return []
    methods = _methods_of(call, positional_index=2)
    if not methods:
        LOGGER.warning("add_api_route in %s at line %s has no constant methods", file, call.lineno)
        return []
    path = _literal_str(call.args[0])
    handler_node = call.args[1]
    handler = handler_node.id if isinstance(handler_node, ast.Name) else _DYNAMIC
    params = _params_of(path, functions.get(handler) if handler != _DYNAMIC else None)
    return [
        EndpointInfo(
            file=file,
            line=call.lineno,
            method=method,
            path=_combine(prefix, path),
            handler=handler,
            params=params,
        )
        for prefix in _full_prefixes(func.value.id, own_prefixes, parents, memo, visiting)
        for method in methods
    ]


def _literal_str(node: ast.expr | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _full_prefixes(
    var: str,
    own_prefixes: dict[str, str],
    parents: dict[str, list[tuple[str, str]]],
    memo: dict[str, list[str]],
    visiting: set[str],
) -> list[str]:
    """Every full prefix a route of `var` can end up with, through the include chain."""
    if var in memo:
        return memo[var]
    if var in visiting:  # a cycle in the include graph cannot loop forever
        return [""]
    visiting.add(var)
    own = own_prefixes.get(var, "")
    result: list[str] = []
    for parent, prefix in parents.get(var, []):
        for base in _full_prefixes(parent, own_prefixes, parents, memo, visiting):
            result.append(_join(base, prefix, own))
    if not result:
        result = [own]
    visiting.discard(var)
    memo[var] = result
    return result


def _methods_of(call: ast.Call, *, positional_index: int) -> list[str]:
    value: ast.expr | None = None
    for keyword in call.keywords:
        if keyword.arg == "methods":
            value = keyword.value
    if value is None and len(call.args) > positional_index:
        value = call.args[positional_index]
    if isinstance(value, ast.Constant) and isinstance(value.value, str):
        return [value.value]
    if not isinstance(value, ast.List | ast.Tuple | ast.Set):
        return []
    return [
        element.value
        for element in value.elts
        if isinstance(element, ast.Constant) and isinstance(element.value, str)
    ]


def _params_of(path: str | None, fn: ast.FunctionDef | ast.AsyncFunctionDef | None) -> list[str]:
    """Path parameters first, then the handler arguments, without duplicates."""
    names = _PATH_PARAM.findall(path) if path is not None else []
    if fn is not None:
        args = fn.args
        names += [
            arg.arg
            for arg in [*args.posonlyargs, *args.args, *args.kwonlyargs]
            if arg.arg != "self"
        ]
    return list(dict.fromkeys(names))


def _dotted_name(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted_name(node.value)
        return f"{base}.{node.attr}" if base is not None else None
    return None


def _string_kwarg(call: ast.Call, name: str) -> str:
    for keyword in call.keywords:
        if (
            keyword.arg == name
            and isinstance(keyword.value, ast.Constant)
            and isinstance(keyword.value.value, str)
        ):
            return keyword.value.value
    return ""


def _join(*parts: str) -> str:
    return "/" + "/".join(part.strip("/") for part in parts if part.strip("/"))


def _combine(prefix: str, path: str | None) -> str:
    if path is None:
        return _DYNAMIC
    if not prefix:
        return path
    return f"{prefix.rstrip('/')}/{path.lstrip('/')}"
