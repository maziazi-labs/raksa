"""Plain-English hints for static findings.

Every hint comes from a fixed template, never from an LLM. A static finding is
only a possibility: the text always says "possible" until the sandbox confirms
that the issue is real. The text avoids security codes, scores and jargon so
that a developer without a security background can read it and know what to do
next.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from raksa_core.schemas import SinkInfo, VulnClass

__all__ = ["Hint", "MissingHintError", "hint_for", "render_hint"]


@dataclass(frozen=True, slots=True)
class Hint:
    """The plain-English explanation of one vulnerability class."""

    title: str
    """A short description that starts with "possible"."""

    what_can_happen: str
    """The harm a caller could cause, in everyday words."""

    why_this_line: str
    """Why this kind of line can lead to the harm."""

    next_step: str
    """What the developer should change."""

    safe_example: str
    """One short, safe piece of Python code."""


class MissingHintError(KeyError):
    """Raised when a vulnerability class has no plain-English template."""


_HINTS: Mapping[VulnClass, Hint] = {
    "idor": Hint(
        title="A possible way for one customer to read another customer's data",
        what_can_happen=(
            "Someone signed in to the service could ask for a record that belongs to "
            "a different customer and see or change it."
        ),
        why_this_line=(
            "This line looks up a record using a number or name from the request, "
            "without checking that the record belongs to the signed-in caller."
        ),
        next_step=(
            "Filter the lookup by the caller's tenant or owner, or compare the "
            "record's owner with the caller before sending the record back."
        ),
        safe_example=(
            "item = db.query(Item).filter(\n"
            "    Item.id == item_id,\n"
            "    Item.tenant_id == current_user.tenant_id,\n"
            ").first()\n"
            "if item is None:\n"
            "    raise HTTPException(status_code=404)"
        ),
    ),
    "sqli": Hint(
        title="A possible way to change the database query from a request",
        what_can_happen=(
            "Someone could put their own instructions into the request and make the "
            "database reveal, change or delete data they should not touch."
        ),
        why_this_line=(
            "This line builds a database query by joining text from the request "
            "straight into the query, so the database reads that text as an instruction."
        ),
        next_step=(
            "Keep the query fixed and pass request values separately as parameters, "
            "so the database treats them only as data."
        ),
        safe_example='cursor.execute("SELECT * FROM items WHERE id = ?", (item_id,))',
    ),
    "cmdi": Hint(
        title="A possible way to make the server run a command from a request",
        what_can_happen=(
            "Someone could make the server run a command or Python code they chose, "
            "which can read files, change files or take over the server."
        ),
        why_this_line=(
            "This line gives text from the request to a shell or to Python's code "
            "runner, where that text is treated as something to execute."
        ),
        next_step=(
            "Run a fixed program with a list of separate arguments, keep the shell "
            "off, and do not pass request text to a code runner."
        ),
        safe_example='subprocess.run(["ls", safe_directory], shell=False, check=True)',
    ),
    "path_traversal": Hint(
        title="A possible way to reach files outside the intended folder",
        what_can_happen=(
            "Someone could ask for a file name that points outside the folder you "
            "allow, and read, change or delete files elsewhere on the server."
        ),
        why_this_line=(
            "This line builds a file path using text from the request and then "
            "opens, sends or changes that file."
        ),
        next_step=(
            "Resolve the full path and check that it stays inside the folder you "
            "allow before doing anything with the file."
        ),
        safe_example=(
            'BASE = Path("/srv/uploads").resolve()\n'
            "target = (BASE / name).resolve()\n"
            "if not target.is_relative_to(BASE):\n"
            "    raise HTTPException(status_code=404)\n"
            "return target.read_bytes()"
        ),
    ),
}


def hint_for(vuln_class: VulnClass) -> Hint:
    """Return the template for one vulnerability class.

    Raises `MissingHintError` when the class has no text, so a new class cannot
    silently reach a report without an explanation.
    """
    try:
        return _HINTS[vuln_class]
    except KeyError as exc:
        raise MissingHintError(f"no plain-English hint for {vuln_class!r}") from exc


def render_hint(sink: SinkInfo) -> str:
    """Render the plain-English explanation of one static finding."""
    hint = hint_for(sink.vuln_class)
    where = f"{sink.file}:{sink.line}"
    in_handler = f" in {sink.handler}" if sink.handler else ""
    return (
        f"{hint.title} ({where}{in_handler})\n"
        "\n"
        "What can happen\n"
        f"{hint.what_can_happen}\n"
        "\n"
        "Why this line\n"
        f"{hint.why_this_line} The reported call is `{sink.call}`.\n"
        "\n"
        "What to do next\n"
        f"{hint.next_step}\n"
        "\n"
        "A safe example\n"
        "```python\n"
        f"{hint.safe_example}\n"
        "```"
    )
