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
above the call is reported at the call. The whole chain of bindings of that
variable is read: a query that was built once stays a query, no matter how
many constant pieces are added to it later.

The known limits: an f-string without an interpolated value is reported even
though it never changes, a `%` substitution written inline is reported even
when the value is a constant, a query that a function call builds is not
followed, and a variable that belongs to another function is never read. A
`%=` assignment is read like an addition, so a constant operand keeps the
query a constant one. The sinks are recognised by the name of the call, so a
`text()` or an `execute()` of the target that is not a database is reported as
well. The lookup reads the bindings in the order of the lines, so a query that
is bound in two branches is the one of the last branch, and a parameter of a
function that hides a variable of the same name is not seen.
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
_MAX_LOOKUP_DEPTH: Final = 16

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
        if argument is not None:
            resolver = _Resolver(self._envs())
            if resolver.classify(argument, node.lineno, {}, 0) is _Kind.BUILT:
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


class _Resolver:
    """Read the variables of a scope and say what the query they carry is."""

    def __init__(self, envs: list[_Scope]) -> None:
        self.envs = envs
        self._chains: dict[str, _Kind] = {}

    def classify(self, node: ast.expr, limit: int, seen: dict[str, int], depth: int) -> _Kind:
        """Say whether an expression carries a query that was built from strings.

        The limit is the line the expression is read at: a name inside it
        holds the value it had before that line.
        """
        if depth > _MAX_LOOKUP_DEPTH:
            return _Kind.UNKNOWN
        if isinstance(node, ast.Constant):
            return _Kind.CONSTANT if isinstance(node.value, str) else _Kind.UNKNOWN
        if isinstance(node, ast.Tuple | ast.List):
            # A tuple or a list of constants holds no value that changes.
            return _Kind.CONSTANT if _is_constant(node) else _Kind.UNKNOWN
        if isinstance(node, ast.JoinedStr):
            return _Kind.BUILT
        if isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Mod):
                return _Kind.BUILT
            if isinstance(node.op, ast.Add):
                left = self.classify(node.left, limit, seen, depth + 1)
                right = self.classify(node.right, limit, seen, depth + 1)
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
            chained = self._chains.get(node.id)
            if chained is not None:
                # The name is the one whose chain is being read: it holds the
                # value it had before the binding that is read.
                return chained
            return self.resolve(node.id, limit, seen, depth)
        return _Kind.UNKNOWN

    def resolve(self, name: str, limit: int, seen: dict[str, int], depth: int) -> _Kind:
        """Say what the value a name holds says about the query it carries."""
        if depth > _MAX_LOOKUP_DEPTH:
            return _Kind.UNKNOWN
        known = seen.get(name)
        if known is not None and limit >= known:
            # The name points at itself and the chain does not move forward.
            return _Kind.UNKNOWN
        bindings = self._bindings(name, limit)
        if bindings is None:
            return _Kind.UNKNOWN
        return self._chain(name, bindings, seen | {name: limit}, depth + 1)

    def _bindings(self, name: str, limit: int) -> list[tuple[int, ast.expr, str]] | None:
        """The bindings of a name that are visible at a line, in order."""
        for env in self.envs:
            bound = env.get(name)
            if not bound:
                continue
            visible = [entry for entry in bound if entry[0] <= limit]
            if visible:
                return visible
        return None

    def _chain(
        self,
        name: str,
        bindings: list[tuple[int, ast.expr, str]],
        seen: dict[str, int],
        depth: int,
    ) -> _Kind:
        """Say what the whole chain of bindings of a name carries.

        The bindings are read one after the other, so the length of the chain
        costs no depth: a query that is written over hundreds of lines is
        read as well as a query that is written over two.
        """
        result = _Kind.UNKNOWN
        first = True
        for line, value, kind in bindings:
            own = self._read(name, result, value, line, seen, depth)
            if kind == _SUBSTITUTED:
                # `query %= user_id` substitutes a value into the query; a
                # constant operand keeps the query the constant it was.
                result = self._grown(result, own, first)
            elif kind == _ADDED:
                # `query += ...` builds on the value the name held before it.
                result = self._grown(result, own, first)
            else:
                result = own
            first = False
        return result

    def _grown(self, result: _Kind, own: _Kind, first: bool) -> _Kind:
        """Say what the query carries after a piece was added to it."""
        if first:
            # Nothing was held before it, so the query is unknown.
            return _Kind.UNKNOWN if own is _Kind.CONSTANT else _Kind.BUILT
        if result is _Kind.CONSTANT and own is _Kind.CONSTANT:
            return _Kind.CONSTANT
        return _Kind.BUILT

    def _read(
        self,
        name: str,
        held: _Kind,
        value: ast.expr,
        line: int,
        seen: dict[str, int],
        depth: int,
    ) -> _Kind:
        """Say what the value of one binding carries, with the name held open."""
        previous = self._chains.get(name)
        self._chains[name] = held
        try:
            return self.classify(value, line - 1, seen, depth)
        finally:
            if previous is None:
                self._chains.pop(name, None)
            else:
                self._chains[name] = previous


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


def _attribute_name(node: ast.expr) -> str | None:
    """The last name of a call target, `cursor.execute` gives `execute`."""
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return None


def _is_constant(node: ast.expr) -> bool:
    """Whether an expression holds a value that never changes.

    A tuple or a list of constants holds constants too, however deep they
    are nested.
    """
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.Tuple | ast.List):
        return all(_is_constant(element) for element in node.elts)
    return False
