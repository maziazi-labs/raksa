"""Command injection sinks: the process calls a request can influence.

A sink is a call that hands a string to a shell, or hands a string to `eval`
or `exec`, where that string can be influenced by a request. A constant
argument cannot be influenced, so `os.system("ls -la")` is not a sink, and
neither is `subprocess.run(["ls", name])`, whose argument list never reaches
a shell.

Import aliases are resolved before a call is judged, so `import subprocess as
sp` and `from os import system` are found under the names the code uses.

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

# Calls that always hand their argument to a shell.
_SHELL_SINKS: Final = frozenset({"asyncio.create_subprocess_shell", "os.popen", "os.system"})

# Calls that execute their argument as Python code.
_CODE_SINKS: Final = frozenset({"builtins.eval", "builtins.exec", "eval", "exec"})

# The module whose calls reach a shell only when they ask for one.
_SUBPROCESS_MODULE: Final = "subprocess"


def find_cmdi_sinks(file: str, tree: ast.AST) -> list[SinkInfo]:
    """Return the command injection sinks of one parsed file.

    The caller parses the file, so a scan parses every file once and shares the
    tree between the sink finders.
    """
    finder = _SinkFinder(file, _collect_aliases(tree))
    finder.visit(tree)
    return finder.sinks


class _AliasCollector(ast.NodeVisitor):
    """Map every name an import binds to the dotted path it refers to."""

    def __init__(self) -> None:
        self.aliases: dict[str, str] = {}

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.asname:
                self.aliases[alias.asname] = alias.name
            else:
                # `import a.b` binds the top-level package name.
                root = alias.name.split(".")[0]
                self.aliases[root] = root
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        for alias in node.names:
            if alias.name == "*":
                continue
            name = alias.asname or alias.name
            self.aliases[name] = f"{module}.{alias.name}" if module else alias.name
        self.generic_visit(node)


class _SinkFinder(ast.NodeVisitor):
    """Collect the command injection sinks of one file."""

    def __init__(self, file: str, aliases: dict[str, str]) -> None:
        self.file = file
        self.aliases = aliases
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
        if path is not None and _is_sink(_resolve(path, self.aliases), node):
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


def _collect_aliases(tree: ast.AST) -> dict[str, str]:
    """Return the names the imports of a file bind, and what they refer to."""
    collector = _AliasCollector()
    collector.visit(tree)
    return collector.aliases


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


def _is_sink(resolved: str, call: ast.Call) -> bool:
    """Say whether a call hands an influenceable string to a shell or to Python."""
    if resolved in _SHELL_SINKS or resolved in _CODE_SINKS:
        command = _first_argument(call)
    elif resolved.startswith(f"{_SUBPROCESS_MODULE}."):
        if not _uses_shell(call):
            return False
        command = _first_argument(call, "args")
    else:
        return False
    return command is not None and _is_influenceable(command)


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
        return _is_constant(node.value)
    return False
