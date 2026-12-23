"""Stage 1: detect the authentication dependencies of each route.

The target is read as source only: nothing is imported or executed. Every entry
in `EndpointInfo.auth_dependencies` names a credential source that a dependency
of the route reads: ``"header:<name>"``, ``"cookie:<name>"`` or ``"bearer"``.

An empty list means that no dependency was recognised, not that the route is
public. A dependency defined outside the bundle or inside a factory function,
or a scheme this scanner does not recognise (such as `HTTPBasic`), is invisible
to static analysis.
"""

from __future__ import annotations

import ast
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from raksa_core.schemas import EndpointInfo

from .routes import extract_routes

_DEPENDENCY_CALLS = frozenset({"Depends", "Security"})
_BEARER_SCHEMES = frozenset({"HTTPBearer", "OAuth2PasswordBearer", "OAuth2AuthorizationCodeBearer"})
_HEADER_SCHEMES = frozenset({"Header", "APIKeyHeader"})
_COOKIE_SCHEMES = frozenset({"Cookie", "APIKeyCookie"})
_CONTAINER_CALLS = frozenset({"APIRouter", "FastAPI"})
_ROUTE_METHODS = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "api_route"}
)

# ponytail: functions, assignments, routers and apps are resolved by short name
# across the whole bundle, the way routes.py resolves prefixes. Two modules
# defining the same helper name still collide. Upgrade path: per-file module
# resolution with import aliases.


@dataclass(frozen=True, slots=True)
class _Declaration:
    """The declaration a route came from."""

    owner: str
    """The router or app variable the route is registered on."""

    call: ast.Call
    """The decorator or `add_api_route` call."""

    fn: ast.FunctionDef | ast.AsyncFunctionDef | None
    """The handler, when it is defined in the bundle."""


@dataclass(slots=True)
class _Bundle:
    """The AST facts of the bundle needed to resolve authentication."""

    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = field(default_factory=dict)
    assignments: dict[str, ast.expr] = field(default_factory=dict)
    own_dependencies: dict[str, set[str]] = field(default_factory=dict)
    includes: dict[str, list[tuple[str, ast.Call]]] = field(default_factory=dict)
    declarations: dict[tuple[str, int], _Declaration] = field(default_factory=dict)


def extract_auth_dependencies(
    files: dict[str, str],
    endpoints: Iterable[EndpointInfo] | None = None,
) -> list[EndpointInfo]:
    """Return the endpoints with their recognised authentication dependencies.

    When `endpoints` is omitted, the routes of `files` are extracted first.
    Files that do not parse are skipped; a syntax error is reported by
    `extract_routes` and never stops this scan.
    """
    bundle = _build_bundle(files)
    routes = list(extract_routes(files)) if endpoints is None else list(endpoints)
    return [
        route.model_copy(update={"auth_dependencies": _route_dependencies(route, bundle)})
        for route in routes
    ]


def _build_bundle(files: Mapping[str, str]) -> _Bundle:
    """Index the definitions, dependencies and route declarations of the bundle."""
    bundle = _Bundle()
    trees: dict[str, ast.Module] = {}
    for path in sorted(files):
        if not path.endswith(".py"):
            continue
        try:
            trees[path] = ast.parse(files[path])
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue

    var_calls: list[tuple[str, ast.Call]] = []
    for tree in trees.values():
        for node in tree.body:
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                bundle.functions.setdefault(node.name, node)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    name = _short_name(_dotted_name(target))
                    if name is not None:
                        bundle.assignments.setdefault(name, node.value)
                    if isinstance(node.value, ast.Call) and name is not None:
                        var_calls.append((name, node.value))
            elif isinstance(node, ast.AnnAssign):
                name = _short_name(_dotted_name(node.target))
                if name is not None:
                    if node.value is not None:
                        bundle.assignments.setdefault(name, node.value)
                    if isinstance(node.value, ast.Call):
                        var_calls.append((name, node.value))

    for path, tree in trees.items():
        _collect_declarations(tree, path, bundle)

    # Resolved after the whole bundle is indexed so a router or app can name a
    # dependency function defined in another file.
    for name, call in var_calls:
        if _short_name(_dotted_name(call.func)) in _CONTAINER_CALLS:
            bundle.own_dependencies.setdefault(name, set())
            bundle.own_dependencies[name] |= _dependencies_kwarg(call, bundle, follow=True)
    return bundle


def _collect_declarations(tree: ast.Module, path: str, bundle: _Bundle) -> None:
    """Collect `include_router` edges and the declaration behind each route line."""
    aliases = {
        alias.asname: alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
        if alias.asname is not None
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            for decorator in node.decorator_list:
                if not isinstance(decorator, ast.Call):
                    continue
                func = decorator.func
                if (
                    isinstance(func, ast.Attribute)
                    and isinstance(func.value, ast.Name)
                    and func.attr in _ROUTE_METHODS
                ):
                    bundle.declarations[(path, decorator.lineno)] = _Declaration(
                        owner=func.value.id, call=decorator, fn=node
                    )
        elif isinstance(node, ast.Call):
            func = node.func
            if not isinstance(func, ast.Attribute):
                continue
            parent = _short_name(_dotted_name(func.value))
            if parent is None:
                continue
            if func.attr == "include_router" and node.args:
                child = _short_name(_dotted_name(node.args[0]))
                if child is not None:
                    bundle.includes.setdefault(aliases.get(child, child), []).append((parent, node))
            elif func.attr == "add_api_route":
                handler_node = _arg_or_keyword(node, 1, "endpoint")
                handler = handler_node.id if isinstance(handler_node, ast.Name) else None
                bundle.declarations[(path, node.lineno)] = _Declaration(
                    owner=parent,
                    call=node,
                    fn=bundle.functions.get(handler) if handler is not None else None,
                )


def _route_dependencies(route: EndpointInfo, bundle: _Bundle) -> list[str]:
    """Every credential source read by the dependencies of one route."""
    found: set[str] = set()
    declaration = bundle.declarations.get((route.file, route.line))
    if declaration is not None:
        if declaration.fn is not None:
            found |= _signature_dependencies(declaration.fn.args, bundle, follow=True)
        found |= _dependencies_kwarg(declaration.call, bundle, follow=True)
        found |= _owner_dependencies(declaration.owner, bundle)
    else:
        fn = bundle.functions.get(route.handler)
        if fn is not None:
            found |= _signature_dependencies(fn.args, bundle, follow=True)
    return sorted(found)


def _owner_dependencies(owner: str, bundle: _Bundle) -> set[str]:
    """Dependencies of the router, its parent routers and its app."""
    found: set[str] = set()
    visited: set[str] = set()
    stack = [owner]
    while stack:
        var = stack.pop()
        if var in visited:
            continue
        visited.add(var)
        found |= bundle.own_dependencies.get(var, set())
        for parent, call in bundle.includes.get(var, []):
            found |= _dependencies_kwarg(call, bundle, follow=True)
            stack.append(parent)
    return found


def _signature_dependencies(args: ast.arguments, bundle: _Bundle, *, follow: bool) -> set[str]:
    """Dependencies declared in a function's parameters and `Annotated` metadata."""
    found: set[str] = set()
    positional = [*args.posonlyargs, *args.args]
    defaults: list[ast.expr | None] = [
        *(None for _ in range(len(positional) - len(args.defaults))),
        *args.defaults,
    ]
    pairs = [
        *zip(positional, defaults, strict=True),
        *zip(args.kwonlyargs, args.kw_defaults, strict=True),
    ]
    for arg, default in pairs:
        found |= _expr_dependencies(default, arg.arg, bundle, follow=follow)
        found |= _expr_dependencies(arg.annotation, arg.arg, bundle, follow=follow)
    for extra in (args.vararg, args.kwarg):
        if extra is not None:
            found |= _expr_dependencies(extra.annotation, extra.arg, bundle, follow=follow)
    return found


def _dependencies_kwarg(call: ast.Call, bundle: _Bundle, *, follow: bool) -> set[str]:
    """The `dependencies=[...]` argument of a decorator, router, app or include."""
    found: set[str] = set()
    for keyword in call.keywords:
        if keyword.arg == "dependencies":
            found |= _expr_dependencies(keyword.value, None, bundle, follow=follow)
    return found


def _expr_dependencies(
    expr: ast.expr | None,
    param_name: str | None,
    bundle: _Bundle,
    *,
    follow: bool,
    seen: frozenset[str] = frozenset(),
) -> set[str]:
    """Credential sources an expression reads, following a dependency one level.

    `follow` allows following a `Depends`/`Security` name into its function
    definition. Inside that function, `follow=False` allows resolving module
    level scheme assignments but not a second dependency function.
    """
    if expr is None:
        return set()
    if isinstance(expr, ast.Call):
        if _short_name(_dotted_name(expr.func)) in _DEPENDENCY_CALLS:
            return _expr_dependencies(
                _dependency_expr(expr), param_name, bundle, follow=follow, seen=seen
            )
        credential = _credential_from_call(expr, param_name)
        return {credential} if credential is not None else set()
    if isinstance(expr, ast.List | ast.Tuple):
        found: set[str] = set()
        for element in expr.elts:
            found |= _expr_dependencies(element, param_name, bundle, follow=follow, seen=seen)
        return found
    if isinstance(expr, ast.Subscript) and _short_name(_dotted_name(expr.value)) == "Annotated":
        elements = expr.slice.elts if isinstance(expr.slice, ast.Tuple) else [expr.slice]
        found = set()
        for element in elements:
            found |= _expr_dependencies(element, param_name, bundle, follow=follow, seen=seen)
        return found
    if isinstance(expr, ast.Name | ast.Attribute):
        name = _short_name(_dotted_name(expr))
        if name is not None and name not in seen:
            next_seen = seen | {name}
            assigned = bundle.assignments.get(name)
            if assigned is not None:
                return _expr_dependencies(
                    assigned, param_name, bundle, follow=follow, seen=next_seen
                )
            if follow:
                fn = bundle.functions.get(name)
                if fn is not None:
                    return _signature_dependencies(fn.args, bundle, follow=False)
    return set()


def _dependency_expr(call: ast.Call) -> ast.expr | None:
    """The callable a `Depends(...)` or `Security(...)` names."""
    if call.args:
        return call.args[0]
    for keyword in call.keywords:
        if keyword.arg == "dependency":
            return keyword.value
    return None


def _credential_from_call(call: ast.Call, param_name: str | None) -> str | None:
    """The credential source a FastAPI security scheme reads."""
    scheme = _short_name(_dotted_name(call.func))
    if scheme in _BEARER_SCHEMES:
        return "bearer"
    if scheme in _HEADER_SCHEMES:
        return f"header:{_scheme_name(call, param_name, 'header')}"
    if scheme in _COOKIE_SCHEMES:
        return f"cookie:{_scheme_name(call, param_name, 'cookie')}"
    return None


def _scheme_name(call: ast.Call, param_name: str | None, default: str) -> str:
    """The HTTP header or cookie name a scheme reads."""
    for keyword in call.keywords:
        if keyword.arg in {"name", "alias"}:
            literal = _literal_str(keyword.value)
            if literal is not None:
                return literal
    name = param_name if param_name is not None else default
    # FastAPI converts underscores in Header parameter names to hyphens unless
    # the call opts out; Cookie names are never converted.
    if _short_name(_dotted_name(call.func)) == "Header" and not _disables_convert_underscores(call):
        return name.replace("_", "-")
    return name


def _disables_convert_underscores(call: ast.Call) -> bool:
    """Whether the `Header` call sets `convert_underscores=False`."""
    return any(
        keyword.arg == "convert_underscores"
        and isinstance(keyword.value, ast.Constant)
        and keyword.value.value is False
        for keyword in call.keywords
    )


def _arg_or_keyword(call: ast.Call, index: int, name: str) -> ast.expr | None:
    if len(call.args) > index:
        return call.args[index]
    for keyword in call.keywords:
        if keyword.arg == name:
            return keyword.value
    return None


def _literal_str(node: ast.expr | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _dotted_name(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted_name(node.value)
        return f"{base}.{node.attr}" if base is not None else None
    return None


def _short_name(node: ast.expr | str | None) -> str | None:
    if isinstance(node, ast.expr):
        node = _dotted_name(node)
    return node.rsplit(".", 1)[-1] if node is not None else None
