"""SQL injection sinks: the database is handed a query that was built from strings.

A sink is a call that hands a *string-built* query to the database:
`execute`, `executemany`, `executescript` or the SQLAlchemy `text()` helper.
A constant query is not a sink, even when it carries bound parameters:
`execute("SELECT * FROM users WHERE id = ?", (user_id,))` gives the database a
value as data, not as syntax.

Four shapes build a query:

* an f-string, `f"SELECT * FROM users WHERE id = {user_id}"`;
* a `%` substitution, `"SELECT * FROM users WHERE id = %s" % user_id`;
* a `.format()` call, `"SELECT * FROM users WHERE id = {}".format(user_id)`;
* a concatenation with a value that is not a constant,
  `"SELECT * FROM users WHERE id = " + user_id`.

A query that is bound to a variable is followed, so a query built two lines
above the call is reported at the call.

The known limits: an f-string without an interpolated value is reported even
though it never changes, a `%` substitution of a constant is reported too, a
query that a function call builds is not followed, and a variable that belongs
to another function is never read.
"""

from __future__ import annotations

import ast
from enum import Enum
from typing import Final

from raksa_core.schemas import SinkInfo

__all__ = ["find_sqli_sinks"]

#: The vulnerability class every finding of this module carries.
VULN_CLASS: Final = "sqli"

#: The methods that send a query to a database.
_EXECUTE_METHODS: Final = frozenset({"execute", "executemany", "executescript"})

#: The SQLAlchemy helper that carries a raw query.
_TEXT_FUNCTION: Final = "text"

#: The keyword arguments that carry the query of a database call.
_QUERY_KEYWORDS: Final = frozenset({"query", "sql", "statement"})

#: How many variables may point at another variable before the lookup stops.
_MAX_LOOKUP_DEPTH: Final = 8

#: How a variable was bound: a plain assignment, an `+=` or a `%=`.
_PLAIN: Final = ""
_ADDED: Final = "add"
_SUBSTITUTED: Final = "mod"


class _Kind(Enum):
    """What a piece of source says about the query it carries."""

    BUILT = "built"
    CONSTANT = "constant"
    UNKNOWN = "unknown"


#: The variables of one scope, each bound to every value it ever had, with the
#: way every value was bound.
_Scope = dict[str, list[tuple[int, ast.expr, str]]]


def find_sqli_sinks(file: str, tree: ast.Module) -> list[SinkInfo]:
    """Return the SQL injection sinks of one parsed file.

    The caller parses the file, so a scan parses every file once and shares
    the tree between the sink finders.
    """
    finder = _SinkFinder(file, _scope_env(tree.body))
    finder.visit(tree)
    return finder.sinks


class _SinkFinder(ast.NodeVisitor):
    """Collect the SQL injection sinks of one file."""

    def __init__(self, file: str, module_env: _Scope) -> None:
        self.file = file
        self._scopes: list[_Scope] = [module_env]
        self._handlers: list[str] = []
        self._found: list[tuple[int, int, SinkInfo]] = []

    @property
    def sinks(self) -> list[SinkInfo]:
        """The sinks of the file, in the order they appear in the source."""
        return [sink for _, _, sink in sorted(self._found, key=lambda item: item[:2])]

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._enter(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._enter(node)

    def visit_Call(self, node: ast.Call) -> None:
        argument = _query_argument(node) if _is_sink_call(node) else None
        if (
            argument is not None
            and _classify(argument, self._envs(), frozenset(), 0) is _Kind.BUILT
        ):
            self._found.append(
                (
                    node.lineno,
                    node.col_offset,
                    SinkInfo(
                        file=self.file,
                        line=node.lineno,
                        vuln_class=VULN_CLASS,
                        call=ast.unparse(node),
                        handler=self._handlers[-1] if self._handlers else None,
                    ),
                )
            )
        self.generic_visit(node)

    def _enter(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        """Walk a function with its own variables and its own name."""
        self._handlers.append(node.name)
        self._scopes.append(_scope_env(node.body))
        self.generic_visit(node)
        self._scopes.pop()
        self._handlers.pop()

    def _envs(self) -> list[_Scope]:
        """The scopes that surround the call, the innermost one first."""
        return list(reversed(self._scopes))


# --- the variables of a scope -------------------------------------------------


def _scope_env(body: list[ast.stmt]) -> _Scope:
    """The variables that a block of statements binds, in order."""
    env: _Scope = {}
    for statement in body:
        _collect(statement, env)
    return env


def _collect(node: ast.AST, env: _Scope) -> None:
    """Record the bindings of one statement and of the blocks inside it."""
    if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | ast.Lambda):
        # A nested scope owns its own variables; they never leak into this one.
        return
    if isinstance(node, ast.Assign):
        for target in node.targets:
            _bind(target, node.value, node.lineno, env)
    elif isinstance(node, ast.AnnAssign) and node.value is not None:
        _bind(node.target, node.value, node.lineno, env)
    elif (
        isinstance(node, ast.AugAssign)
        and isinstance(node.target, ast.Name)
        and isinstance(node.op, ast.Add | ast.Mod)
    ):
        # `query += " AND id = ?"` builds a query too.
        _bind(
            node.target,
            node.value,
            node.lineno,
            env,
            _ADDED if isinstance(node.op, ast.Add) else _SUBSTITUTED,
        )
    elif isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
        # `(query := f"SELECT * FROM users WHERE id = {user_id}")`
        _bind(node.target, node.value, node.lineno, env)
    for child in ast.iter_child_nodes(node):
        _collect(child, env)


def _bind(target: ast.expr, value: ast.expr, line: int, env: _Scope, kind: str = _PLAIN) -> None:
    """Bind a value to a name, or to every name of an unpacked target."""
    if isinstance(target, ast.Name):
        env.setdefault(target.id, []).append((line, value, kind))
    elif isinstance(target, ast.Tuple | ast.List):
        if isinstance(value, ast.Tuple | ast.List) and len(value.elts) == len(target.elts):
            # `query, other = f"SELECT * FROM users WHERE id = {user_id}", 1`
            for element, part in zip(target.elts, value.elts, strict=True):
                _bind(element, part, line, env, kind)
            return
        for element in target.elts:
            _bind(element, value, line, env, kind)


# --- the shape of the query ---------------------------------------------------


def _is_sink_call(call: ast.Call) -> bool:
    """Whether a call sends a query to a database."""
    name = _attribute_name(call.func)
    return name in _EXECUTE_METHODS or name == _TEXT_FUNCTION


def _query_argument(call: ast.Call) -> ast.expr | None:
    """The argument of a database call that carries the query."""
    if call.args:
        return call.args[0]
    for keyword in call.keywords:
        if keyword.arg in _QUERY_KEYWORDS:
            return keyword.value
    return None


def _classify(node: ast.expr, envs: list[_Scope], seen: frozenset[str], depth: int) -> _Kind:
    """Say whether an expression carries a query that was built from strings."""
    if depth > _MAX_LOOKUP_DEPTH:
        return _Kind.UNKNOWN
    if isinstance(node, ast.Constant):
        return _Kind.CONSTANT if isinstance(node.value, str) else _Kind.UNKNOWN
    if isinstance(node, ast.JoinedStr):
        return _Kind.BUILT
    if isinstance(node, ast.BinOp):
        if isinstance(node.op, ast.Mod):
            return _Kind.BUILT
        if isinstance(node.op, ast.Add):
            left = _classify(node.left, envs, seen, depth + 1)
            right = _classify(node.right, envs, seen, depth + 1)
            if left is _Kind.CONSTANT and right is _Kind.CONSTANT:
                return _Kind.CONSTANT
            # A concatenation with anything that is not a constant builds a query.
            return _Kind.BUILT
        return _Kind.UNKNOWN
    if isinstance(node, ast.Call):
        if _attribute_name(node.func) == "format":
            return _Kind.BUILT if node.args or node.keywords else _Kind.CONSTANT
        return _Kind.UNKNOWN
    if isinstance(node, ast.Name):
        if node.id in seen:
            return _Kind.UNKNOWN
        found = _lookup(node.id, envs, node.lineno)
        if found is None:
            return _Kind.UNKNOWN
        value, kind, previous = found
        if kind == _SUBSTITUTED:
            # `query %= user_id` always substitutes a value into the query.
            return _Kind.BUILT
        bound = _classify(value, envs, seen | {node.id}, depth + 1)
        if kind == _PLAIN:
            return bound
        if bound is not _Kind.CONSTANT:
            # `query += user_id` adds a value that is not a constant.
            return _Kind.BUILT
        if previous is None:
            return _Kind.CONSTANT
        # `query += " AND id = ?"` only stays constant while the query was.
        before = _classify(previous, envs, seen | {node.id}, depth + 1)
        return _Kind.CONSTANT if before is _Kind.CONSTANT else _Kind.BUILT
    return _Kind.UNKNOWN


def _lookup(
    name: str, envs: list[_Scope], line: int
) -> tuple[ast.expr, str, ast.expr | None] | None:
    """The value a name holds, from the innermost scope that binds it.

    The value that the name held before the binding is returned with it: an
    `+=` statement builds on the value that came before it.
    """
    for env in envs:
        bound = env.get(name)
        if not bound:
            continue
        visible = [entry for entry in bound if entry[0] <= line]
        if not visible:
            continue
        _, value, kind = visible[-1]
        previous = visible[-2][1] if len(visible) >= 2 else None
        return value, kind, previous
    return None


def _attribute_name(node: ast.expr) -> str | None:
    """The last name of a call target, `cursor.execute` gives `execute`."""
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return None
