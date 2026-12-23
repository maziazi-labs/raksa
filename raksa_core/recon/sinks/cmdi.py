"""Command injection sinks: the process calls a request can influence.

A sink is a call that hands a string to a shell, or hands a string to `eval`
or `exec`, where that string can be influenced by a request. A constant
argument cannot be influenced, so `os.system("ls -la")` is not a sink, and
neither is `subprocess.run(["ls", name])`, whose argument list never reaches
a shell.

Import aliases are resolved before a call is judged, so `import subprocess as
sp` and `from os import system` are found under the names the code uses. A
module that the file does not import is never a sink, and a relative import
names a module of the package under test, never a standard library module.

The known limits: a command stored in a module-level constant is reported as a
sink even when the constant never changes, a local name that shadows an
import is still read as that import, and a star import is not resolved.
Telling the first two apart needs a dataflow pass that this module does not
do.
"""

import ast
from typing import Final

from raksa_core.schemas import SinkInfo

__all__ = ["find_cmdi_sinks"]

#: The vulnerability class every finding of this module carries.
VULN_CLASS: Final = "cmdi"

# Calls that always hand their argument to a shell, with the names their
# command argument can carry.
_SHELL_SINKS: Final = {
    "asyncio.create_subprocess_shell": ("cmd",),
    "asyncio.subprocess.create_subprocess_shell": ("cmd",),
    "os.popen": ("cmd",),
    "os.system": ("command",),
    "subprocess.getoutput": (),
    "subprocess.getstatusoutput": (),
}

# Calls that execute their argument as Python code.
_CODE_SINKS: Final = frozenset({"eval", "exec"})

# The same calls, reached through the builtins module.
_BUILTINS_SINKS: Final = frozenset({"builtins.eval", "builtins.exec"})

# The module whose calls reach a shell only when they ask for one.
_SUBPROCESS_MODULE: Final = "subprocess"


def find_cmdi_sinks(file: str, tree: ast.AST) -> list[SinkInfo]:
    """Return the command injection sinks of one parsed file.

    The caller parses the file, so a scan parses every file once and shares the
    tree between the sink finders.
    """
    collector = _AliasCollector()
    collector.visit(tree)
    finder = _SinkFinder(file, collector.aliases, collector.modules)
    finder.visit(tree)
    return finder.sinks


class _AliasCollector(ast.NodeVisitor):
    """Map every name an import binds, and the modules a file imports."""

    def __init__(self) -> None:
        self.aliases: dict[str, str] = {}
        self.modules: set[str] = set()

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.asname:
                self.aliases[alias.asname] = alias.name
            else:
                # `import a.b` binds the top-level package name.
                root = alias.name.split(".")[0]
                self.aliases[root] = root
            self.modules.add(alias.name.split(".")[0])
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        if node.level > 0:
            # A relative import names a module of the package under test, so
            # it never matches a standard library module.
            module = f"{'.' * node.level}{module}"
        elif module:
            self.modules.add(module.split(".")[0])
        for alias in node.names:
            if alias.name == "*":
                continue
            name = alias.asname or alias.name
            self.aliases[name] = f"{module}.{alias.name}" if module else alias.name
        self.generic_visit(node)


class _SinkFinder(ast.NodeVisitor):
    """Collect the command injection sinks of one file."""

    def __init__(self, file: str, aliases: dict[str, str], modules: set[str]) -> None:
        self.file = file
        self.aliases = aliases
        self.modules = modules
        self._found: list[tuple[int, int, SinkInfo]] = []
        self._functions: list[str] = []

    @property
    def sinks(self) -> list[SinkInfo]:
        """The sinks of the file, in the order they appear in the source."""
        return [sink for _, _, sink in sorted(self._found, key=lambda item: item[:2])]

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._functions.append(node.name)
        self.generic_visit(node)
        self._functions.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._functions.append(node.name)
        self.generic_visit(node)
        self._functions.pop()

    def visit_Call(self, node: ast.Call) -> None:
        path = _dotted_path(node.func)
        if path is not None and _is_sink(_resolve(path, self.aliases), node, self.modules):
            self._found.append(
                (
                    node.lineno,
                    node.col_offset,
                    SinkInfo(
                        file=self.file,
                        line=node.lineno,
                        vuln_class=VULN_CLASS,
                        call=ast.unparse(node),
                        handler=self._functions[-1] if self._functions else None,
                    ),
                )
            )
        self.generic_visit(node)


def _dotted_path(node: ast.expr) -> str | None:
    """Return the dotted path a call spells, or None when it is not a path."""
    parts: list[str] = []
    current: ast.expr = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if not isinstance(current, ast.Name):
        return None
    parts.append(current.id)
    return ".".join(reversed(parts))


def _resolve(path: str, aliases: dict[str, str]) -> str:
    """Resolve the first name of a path through the imports of the file."""
    head, _, tail = path.partition(".")
    root = aliases.get(head, head)
    return f"{root}.{tail}" if tail else root


def _is_sink(resolved: str, call: ast.Call, modules: set[str]) -> bool:
    """Say whether a call hands an influenceable string to a shell or to Python."""
    if resolved in _CODE_SINKS:
        command = _first_argument(call)
    elif resolved in _BUILTINS_SINKS:
        if not _is_imported(resolved, modules):
            return False
        command = _first_argument(call)
    elif resolved in _SHELL_SINKS:
        if not _is_imported(resolved, modules):
            return False
        command = _first_argument(call, *_SHELL_SINKS[resolved])
    elif resolved.startswith(f"{_SUBPROCESS_MODULE}."):
        if not _is_imported(resolved, modules) or not _uses_shell(call):
            return False
        command = _first_argument(call, "args")
    else:
        return False
    return command is not None and _is_influenceable(command)


def _is_imported(resolved: str, modules: set[str]) -> bool:
    """Say whether the file imported the module a resolved path starts with."""
    return resolved.partition(".")[0] in modules


def _first_argument(call: ast.Call, *names: str) -> ast.expr | None:
    """Return the argument a command or a piece of code comes from."""
    if call.args:
        return call.args[0]
    for keyword in call.keywords:
        if keyword.arg in names:
            return keyword.value
    return None


def _uses_shell(call: ast.Call) -> bool:
    """Say whether a subprocess call can reach a shell.

    `shell=False` proves that it cannot. Any other value, a variable for
    example, may turn the shell on, and this module fails closed.
    """
    for keyword in call.keywords:
        if keyword.arg != "shell":
            continue
        if isinstance(keyword.value, ast.Constant):
            return bool(keyword.value.value)
        return True
    return False


def _is_influenceable(node: ast.expr) -> bool:
    """Say whether a request can change what an expression produces."""
    return not _is_constant(node)


def _is_constant(node: ast.expr) -> bool:
    """Say whether an expression always produces the same value."""
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.Tuple | ast.List | ast.Set):
        return all(_is_constant(element) for element in node.elts)
    if isinstance(node, ast.Dict):
        return all(
            key is not None and _is_constant(key) and _is_constant(value)
            for key, value in zip(node.keys, node.values, strict=True)
        )
    if isinstance(node, ast.BinOp):
        return _is_constant(node.left) and _is_constant(node.right)
    if isinstance(node, ast.UnaryOp):
        return _is_constant(node.operand)
    if isinstance(node, ast.JoinedStr):
        return all(_is_constant(value) for value in node.values)
    if isinstance(node, ast.FormattedValue):
        spec = node.format_spec
        return _is_constant(node.value) and (spec is None or _is_constant(spec))
    return False
