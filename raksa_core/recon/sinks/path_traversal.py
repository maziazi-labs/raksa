"""Path traversal sinks: file access whose path comes from a request.

The scanner is deterministic. It reads the AST of one file, it never executes
the target, and it never calls an LLM.

A sink is reported only when a route parameter reaches the path inside the
same function. A path built from a constant is not a sink, and a file access
in a helper that never sees a route parameter is not a sink either.

A guard lowers nothing. A path that is resolved and checked with
`is_relative_to()` is still reported: the sandbox decides whether the guard
holds, not this scanner.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator

from raksa_core.schemas import SinkInfo

# The names a scan knows: the tainted names and the path names.
_State = tuple[set[str], set[str]]

# Decorators that turn a function into a route handler. Their parameters come
# from the request, so a parameter of such a function is a route parameter.
_ROUTE_DECORATORS = frozenset(
    {
        "add_api_route",
        "add_route",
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

# Methods that keep a `pathlib.Path` a path, so the result is still a path.
_PATH_METHODS = frozenset(
    {"absolute", "expanduser", "joinpath", "parent", "resolve", "with_name", "with_suffix"}
)

# Methods that read a file through a `pathlib.Path`.
_PATH_READ_METHODS = frozenset({"open", "read_bytes", "read_text"})

# Response helpers that send a file to the client.
_FILE_RESPONSE_NAMES = frozenset({"FileResponse"})

# Framework helpers that send a file to the client.
_SEND_FILE_NAMES = frozenset({"download_file", "send_file", "send_from_directory", "serve_file"})

# `shutil` calls that read, copy, move or delete a file by path.
_SHUTIL_FUNCTIONS = frozenset(
    {
        "copy",
        "copy2",
        "copyfile",
        "copystat",
        "copytree",
        "make_archive",
        "move",
        "rmtree",
        "unpack_archive",
    }
)

# `os` calls that read, move or delete a file by path. The `os.path` helpers
# are left out on purpose: they join or inspect a path, they do not open a
# file.
_OS_FILE_FUNCTIONS = frozenset(
    {
        "access",
        "chdir",
        "chmod",
        "chown",
        "link",
        "listdir",
        "lstat",
        "makedirs",
        "mkdir",
        "open",
        "readlink",
        "remove",
        "removedirs",
        "rename",
        "renames",
        "replace",
        "rmdir",
        "scandir",
        "stat",
        "symlink",
        "truncate",
        "unlink",
        "walk",
    }
)

# Modules whose functions take a path as an argument.
_FILE_MODULES = frozenset({"os", "io"})

# Keyword arguments that carry a path.
_PATH_KEYWORDS = frozenset(
    {
        "destination",
        "directory",
        "dst",
        "dst_dir",
        "filename",
        "path",
        "source",
        "src",
        "src_dir",
    }
)


class _Imports:
    """The module level imports of one file.

    They tell an aliased call apart from an unrelated one: `sh.copy` is a
    `shutil` call when the file imported `shutil as sh`, and `cp` is a
    `shutil.copy` call when the file imported `copy as cp`.
    """

    def __init__(self) -> None:
        self.modules: dict[str, str] = {}
        self.from_modules: dict[str, tuple[str, str]] = {}

    def dotted(self, node: ast.expr) -> str | None:
        """Return the dotted path of a name or an attribute chain."""
        if isinstance(node, ast.Name):
            return self.modules.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            owner = self.dotted(node.value)
            if owner is None:
                return None
            return f"{owner}.{node.attr}"
        return None

    def is_imported_module(self, node: ast.expr) -> bool:
        """Say whether a name refers to a module the file imported."""
        if not isinstance(node, ast.Name):
            return False
        return node.id in self.modules

    def is_path_constructor(self, name: str) -> bool:
        """Say whether a name builds a `pathlib.Path`."""
        if name == "Path":
            return True
        imported = self.from_modules.get(name)
        return imported is not None and imported == ("pathlib", "Path")


def _collect_imports(tree: ast.Module) -> _Imports:
    """Read the imports of a module."""
    imports = _Imports()
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    imports.modules[alias.asname] = alias.name
                else:
                    root = alias.name.split(".")[0]
                    imports.modules[root] = root
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            for alias in node.names:
                local = alias.asname or alias.name
                imports.from_modules[local] = (module, alias.name)
    return imports


def _own_nodes(node: ast.AST) -> Iterator[ast.AST]:
    """Yield the nodes of a statement without entering a nested block or scope.

    A nested block is read on its own, in the order it runs. A nested scope
    has its own parameters and its own names, so the values that reach it are
    not the values of the function that is being read.
    """
    for child in ast.iter_child_nodes(node):
        if isinstance(
            child,
            ast.stmt
            | ast.FunctionDef
            | ast.AsyncFunctionDef
            | ast.ClassDef
            | ast.Lambda
            | ast.ExceptHandler
            | ast.match_case,
        ):
            continue
        yield child
        yield from _own_nodes(child)


def _is_path_expression(node: ast.expr, known: set[str], imports: _Imports) -> bool:
    """Say whether an expression builds a path, given the paths it may use."""
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name) and imports.is_path_constructor(node.func.id):
            return True
        if isinstance(node.func, ast.Attribute) and node.func.attr == "Path":
            return True
        if isinstance(node.func, ast.Attribute) and node.func.attr in _PATH_METHODS:
            return _is_path_expression(node.func.value, known, imports)
        return False
    if isinstance(node, ast.Attribute) and node.attr in _PATH_METHODS:
        return _is_path_expression(node.value, known, imports)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return _is_path_expression(node.left, known, imports)
    if isinstance(node, ast.Name):
        return node.id in known
    return False


def _collect_module_paths(tree: ast.Module, imports: _Imports) -> set[str]:
    """Return the names of the module level constants that hold a path."""
    assignments: list[tuple[list[ast.expr], ast.expr]] = []
    for statement in tree.body:
        if isinstance(statement, ast.Assign):
            assignments.append((statement.targets, statement.value))
        elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
            assignments.append(([statement.target], statement.value))
    names: set[str] = set()
    changed = True
    while changed:
        changed = False
        for targets, value in assignments:
            if not _is_path_expression(value, names, imports):
                continue
            for target in targets:
                if isinstance(target, ast.Name) and target.id not in names:
                    names.add(target.id)
                    changed = True
    return names


def _is_route_decorator(node: ast.expr) -> bool:
    """Say whether a decorator turns a function into a route handler."""
    target = node.func if isinstance(node, ast.Call) else node
    return isinstance(target, ast.Attribute) and target.attr in _ROUTE_DECORATORS


def _is_route_handler(function: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Say whether a function is a route handler.

    A handler is a function that a router calls with the values of a request:
    it carries a route decorator, or it takes the request itself.
    """
    if any(_is_route_decorator(decorator) for decorator in function.decorator_list):
        return True
    return _takes_request(function)


def _takes_request(function: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Say whether a function takes the request object itself."""
    arguments = function.args
    for argument in (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs):
        annotation = argument.annotation
        if isinstance(annotation, ast.Name) and annotation.id == "Request":
            return True
        if isinstance(annotation, ast.Attribute) and annotation.attr == "Request":
            return True
    return False


def _route_handlers(
    tree: ast.Module,
) -> Iterator[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]]:
    """Yield the name and the body of every route handler of a module."""
    yield from _walk_for_handlers(tree, "")


def _walk_for_handlers(
    node: ast.AST, prefix: str
) -> Iterator[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]]:
    """Walk a module and yield its route handlers with their qualified name."""
    for child in ast.iter_child_nodes(node):
        if isinstance(child, ast.ClassDef):
            yield from _walk_for_handlers(child, f"{prefix}{child.name}.")
        elif isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef):
            if _is_route_handler(child):
                yield (f"{prefix}{child.name}", child)
        else:
            yield from _walk_for_handlers(child, prefix)


class _HandlerScan:
    """Read one route handler and collect the file accesses it makes.

    The scan keeps two sets of names. The tainted names hold a value that
    comes from the request. The path names hold a `pathlib.Path`. A name in
    both is a path that comes from the request.

    A block that rebinds a name does not always clear it. The name stays
    tainted when any path through the block leaves it tainted, because the
    branch that does not rebind it still runs. A block that always runs, such
    as the body of a `with`, leaves exactly the state it leaves behind.
    """

    def __init__(self, file: str, handler: str, imports: _Imports, module_paths: set[str]) -> None:
        self.file = file
        self.handler = handler
        self.imports = imports
        self.tainted: set[str] = set()
        self.paths: set[str] = set(module_paths)
        self.sinks: list[SinkInfo] = []

    # --- the scan ------------------------------------------------------------

    def run(self, function: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        """Read one handler from its parameters to its last statement."""
        arguments = function.args
        for argument in (
            *arguments.posonlyargs,
            *arguments.args,
            *arguments.kwonlyargs,
        ):
            if argument.arg not in {"self", "cls"}:
                self.tainted.add(argument.arg)
        if arguments.vararg is not None:
            self.tainted.add(arguments.vararg.arg)
        if arguments.kwarg is not None:
            self.tainted.add(arguments.kwarg.arg)
        self._read_body(function.body)

    def _read_body(self, body: list[ast.stmt]) -> None:
        """Read the statements of a block, in the order they run."""
        for statement in body:
            self._read_statement(statement)

    def _state(self) -> _State:
        """Return the names the scan knows right now."""
        return (set(self.tainted), set(self.paths))

    def _restore(self, state: _State) -> None:
        """Set the names the scan knows."""
        self.tainted = set(state[0])
        self.paths = set(state[1])

    def _run(self, body: list[ast.stmt], start: _State) -> _State:
        """Read a block from a state and return the state it leaves behind."""
        self._restore(start)
        self._read_body(body)
        return self._state()

    @staticmethod
    def _union(states: list[_State]) -> _State:
        """Merge the states that the parts of a statement can leave behind."""
        tainted: set[str] = set()
        paths: set[str] = set()
        for state in states:
            tainted |= state[0]
            paths |= state[1]
        return (tainted, paths)

    @staticmethod
    def _join(first: _State, second: _State) -> _State:
        """Merge two states."""
        return (first[0] | second[0], first[1] | second[1])

    def _read_statement(self, statement: ast.stmt) -> None:
        """Read one statement and everything it contains."""
        if isinstance(statement, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            # A nested scope has its own names. The values that reach it are
            # not the values of the handler that is being read.
            return
        self._read_walrus(statement)
        self._read_comprehensions(statement)
        self._read_sinks(statement)
        if isinstance(statement, ast.Assign):
            tainted = self._is_tainted(statement.value)
            is_path = self._is_path(statement.value)
            for target in statement.targets:
                self._bind(target, tainted, is_path)
        elif isinstance(statement, ast.AnnAssign):
            tainted = statement.value is not None and self._is_tainted(statement.value)
            is_path = statement.value is not None and self._is_path(statement.value)
            self._bind(statement.target, tainted, is_path)
        elif isinstance(statement, ast.AugAssign):
            tainted = self._is_tainted(statement.value) or self._is_tainted(statement.target)
            self._bind(statement.target, tainted, False)
        elif isinstance(statement, ast.For | ast.AsyncFor):
            tainted = self._is_tainted(statement.iter)
            is_path = self._is_path(statement.iter)
            self._bind(statement.target, tainted, is_path)
            self._read_loop(statement)
        elif isinstance(statement, ast.If):
            self._read_if(statement)
        elif isinstance(statement, ast.While):
            self._read_loop(statement)
        elif isinstance(statement, ast.With | ast.AsyncWith):
            for item in statement.items:
                if item.optional_vars is not None:
                    tainted = self._is_tainted(item.context_expr)
                    is_path = self._is_path(item.context_expr)
                    self._bind(item.optional_vars, tainted, is_path)
            # The body of a `with` always runs, so it leaves the state it
            # leaves behind.
            self._restore(self._run(statement.body, self._state()))
        elif isinstance(statement, ast.Try | ast.TryStar):
            self._read_try(statement)
        elif isinstance(statement, ast.Match):
            self._read_match(statement)

    def _read_if(self, statement: ast.If) -> None:
        """Read an `if` and merge what its two branches leave behind.

        The branches are alternatives, so they start from the same state. A
        name stays tainted after the block when any branch leaves it tainted:
        the branch that does not rebind it still runs.
        """
        before = self._state()
        body_exit = self._run(statement.body, before)
        else_exit = self._run(statement.orelse, before)
        self._restore(self._union([body_exit, else_exit]))

    def _read_loop(self, statement: ast.For | ast.AsyncFor | ast.While) -> None:
        """Read a loop and merge what its body and its `else` leave behind.

        The `else` of a loop runs after the body, so it starts from the state
        the body leaves behind as well.
        """
        before = self._state()
        body_exit = self._run(statement.body, before)
        else_exit = self._run(statement.orelse, self._join(before, body_exit))
        self._restore(self._union([else_exit, body_exit]))

    def _read_try(self, statement: ast.Try | ast.TryStar) -> None:
        """Read a `try` in the order its parts run.

        The body runs first. A handler runs after the body raised, so it sees
        the names the body bound. The `else` runs after the body finished
        without raising. The `finally` runs after every one of them.
        """
        before = self._state()
        body_exit = self._run(statement.body, before)
        handler_exits = [
            self._run(handler.body, self._join(before, body_exit)) for handler in statement.handlers
        ]
        else_exit = self._run(statement.orelse, body_exit)
        exits = self._union([self._join(before, body_exit), else_exit, *handler_exits])
        self._restore(self._run(statement.finalbody, exits))

    def _read_match(self, statement: ast.Match) -> None:
        """Read a `match` and merge what its cases leave behind.

        A `match` that matches no case leaves the state it found, so the
        state before the statement is part of the merge.
        """
        before = self._state()
        case_exits = [self._run(case.body, before) for case in statement.cases]
        self._restore(self._union([before, *case_exits]))

    def _read_walrus(self, statement: ast.stmt) -> None:
        """Bind the names that a walrus operator creates inside a statement."""
        for node in _own_nodes(statement):
            if isinstance(node, ast.NamedExpr):
                self._bind(node.target, self._is_tainted(node.value), self._is_path(node.value))

    def _read_comprehensions(self, statement: ast.stmt) -> None:
        """Bind the names that a comprehension creates inside a statement."""
        for node in _own_nodes(statement):
            if isinstance(node, ast.comprehension):
                tainted = self._is_tainted(node.iter)
                is_path = self._is_path(node.iter)
                self._bind(node.target, tainted, is_path)

    def _read_sinks(self, statement: ast.stmt) -> None:
        """Report the file accesses of one statement that a route parameter reaches."""
        for node in _own_nodes(statement):
            if not isinstance(node, ast.Call):
                continue
            sink = self._sink_for(node)
            if sink is None:
                continue
            call, paths = sink
            if any(self._is_tainted(path) for path in paths):
                self.sinks.append(
                    SinkInfo(
                        file=self.file,
                        line=node.lineno,
                        vuln_class="path_traversal",
                        call=call,
                        handler=self.handler,
                    )
                )

    def _bind(self, target: ast.expr, tainted: bool, is_path: bool) -> None:
        """Bind a name to a value that is tainted, a path, or both."""
        if isinstance(target, ast.Name):
            if tainted:
                self.tainted.add(target.id)
            else:
                self.tainted.discard(target.id)
            if is_path:
                self.paths.add(target.id)
            else:
                self.paths.discard(target.id)
        elif isinstance(target, ast.Tuple | ast.List):
            for element in target.elts:
                self._bind(element, tainted, is_path)
        elif isinstance(target, ast.Starred):
            self._bind(target.value, tainted, is_path)

    # --- what reaches a path -------------------------------------------------

    def _is_tainted(self, node: ast.expr) -> bool:
        """Say whether a value carries a name that comes from the request."""
        if isinstance(node, ast.Name):
            return node.id in self.tainted
        if isinstance(node, ast.Attribute):
            return self._is_tainted(node.value)
        if isinstance(node, ast.Call):
            return (
                self._is_tainted(node.func)
                or any(self._is_tainted(argument) for argument in node.args)
                or any(self._is_tainted(keyword.value) for keyword in node.keywords)
            )
        if isinstance(node, ast.BinOp):
            return self._is_tainted(node.left) or self._is_tainted(node.right)
        if isinstance(node, ast.JoinedStr):
            return any(
                self._is_tainted(part.value) if isinstance(part, ast.FormattedValue) else False
                for part in node.values
            )
        if isinstance(node, ast.FormattedValue):
            return self._is_tainted(node.value)
        if isinstance(node, ast.Subscript):
            return self._is_tainted(node.value)
        if isinstance(node, ast.BoolOp):
            return any(self._is_tainted(value) for value in node.values)
        if isinstance(node, ast.Compare):
            return any(self._is_tainted(value) for value in [node.left, *node.comparators])
        if isinstance(node, ast.IfExp):
            return self._is_tainted(node.body) or self._is_tainted(node.orelse)
        if isinstance(node, ast.List | ast.Tuple | ast.Set):
            return any(self._is_tainted(element) for element in node.elts)
        if isinstance(node, ast.Dict):
            return any(self._is_tainted(key) for key in node.keys if key is not None) or any(
                self._is_tainted(value) for value in node.values
            )
        if isinstance(node, ast.Starred):
            return self._is_tainted(node.value)
        if isinstance(node, ast.Await):
            return self._is_tainted(node.value)
        if isinstance(node, ast.NamedExpr):
            return self._is_tainted(node.value)
        return False

    def _is_path(self, node: ast.expr) -> bool:
        """Say whether a value is a `pathlib.Path`."""
        if isinstance(node, ast.Call):
            if self._is_path_constructor(node.func):
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr in _PATH_METHODS:
                return self._is_path(node.func.value)
            return False
        if isinstance(node, ast.Name):
            return node.id in self.paths
        if isinstance(node, ast.Attribute) and node.attr in _PATH_METHODS:
            return self._is_path(node.value)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            return self._is_path(node.left)
        return False

    def _is_path_constructor(self, node: ast.expr) -> bool:
        """Say whether a call builds a `pathlib.Path`."""
        if isinstance(node, ast.Name):
            return self.imports.is_path_constructor(node.id)
        if isinstance(node, ast.Attribute):
            return node.attr == "Path"
        return False

    # --- the sinks -----------------------------------------------------------

    def _sink_for(self, call: ast.Call) -> tuple[str, list[ast.expr]] | None:
        """Return the name and the path arguments of a call, if it is a sink."""
        function = call.func
        if isinstance(function, ast.Name):
            return self._sink_for_name(call, function.id)
        if isinstance(function, ast.Attribute):
            return self._sink_for_attribute(call, function)
        return None

    def _sink_for_name(self, call: ast.Call, name: str) -> tuple[str, list[ast.expr]] | None:
        """Return the sink of a call that is made by name."""
        imported = self.imports.from_modules.get(name)
        module = imported[0] if imported is not None else None
        original = imported[1] if imported is not None else name
        if name == "open":
            return ("open", self._argument(call, 0, ("file",)))
        if module == "shutil" and original in _SHUTIL_FUNCTIONS:
            return (f"shutil.{original}", self._all_paths(call))
        if module == "os" and original in _OS_FILE_FUNCTIONS:
            return (f"os.{original}", self._all_paths(call))
        if name in _FILE_RESPONSE_NAMES:
            return (name, self._argument(call, 0, ("path", "filename")))
        if name in _SEND_FILE_NAMES:
            return (name, self._send_file_paths(call, name))
        return None

    def _sink_for_attribute(
        self, call: ast.Call, function: ast.Attribute
    ) -> tuple[str, list[ast.expr]] | None:
        """Return the sink of a call that is made on an object."""
        name = function.attr
        if name in _PATH_READ_METHODS and self._is_path(function.value):
            return (f"Path.{name}", [function.value])
        if name in _SEND_FILE_NAMES and self.imports.is_imported_module(function.value):
            return (name, self._send_file_paths(call, name))
        owner = self.imports.dotted(function.value)
        if owner == "shutil" and name in _SHUTIL_FUNCTIONS:
            return (f"shutil.{name}", self._all_paths(call))
        if owner in _FILE_MODULES and name in _OS_FILE_FUNCTIONS:
            return (f"{owner}.{name}", self._all_paths(call))
        return None

    def _argument(self, call: ast.Call, index: int, keywords: tuple[str, ...]) -> list[ast.expr]:
        """Return the argument at a position and the path keywords of a call."""
        found: list[ast.expr] = []
        if len(call.args) > index:
            found.append(call.args[index])
        found.extend(keyword.value for keyword in call.keywords if keyword.arg in keywords)
        return found

    def _all_paths(self, call: ast.Call) -> list[ast.expr]:
        """Return every argument of a call that can carry a path."""
        found = list(call.args)
        found.extend(keyword.value for keyword in call.keywords if keyword.arg in _PATH_KEYWORDS)
        return found

    def _send_file_paths(self, call: ast.Call, name: str) -> list[ast.expr]:
        """Return the path arguments of a helper that sends a file."""
        index = 1 if name == "send_from_directory" else 0
        return self._argument(call, index, ("path", "filename"))


def find_path_traversal_sinks(file: str, tree: ast.Module) -> list[SinkInfo]:
    """Return the path traversal sinks of one parsed file.

    The caller parses the file, so a scan parses every file once and shares
    the tree between the sink finders.

    A sink is a file access whose path comes from a route parameter of the
    same function. A path built from a constant is not reported, and a file
    access in a function that never sees a route parameter is not reported
    either.

    A guard does not lower a sink. A path that is resolved and checked with
    `is_relative_to()` is still reported, because only the sandbox can say
    whether the guard holds.
    """
    imports = _collect_imports(tree)
    module_paths = _collect_module_paths(tree, imports)
    sinks: list[SinkInfo] = []
    for handler, function in _route_handlers(tree):
        scan = _HandlerScan(file=file, handler=handler, imports=imports, module_paths=module_paths)
        scan.run(function)
        sinks.extend(scan.sinks)
    sinks.sort(key=lambda sink: (sink.line, sink.call))
    return sinks
