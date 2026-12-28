"""The lint refuses a patch that touches the proof instead of the bug.

Each rule has a patch that must be rejected. Every vulnerable fixture has its
correct patch, and the lint must let all of them through.
"""

from pathlib import Path

import pytest

from raksa_core.patch_lint import PatchLintResult, PatchLintRule, lint_patch
from raksa_core.patching import apply_edits
from raksa_core.schemas import SearchReplaceEdit, TargetBundle

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"

#: One correct fix per vulnerable fixture, as (search, replace) pairs on app.py.
CORRECT_PATCHES: dict[str, list[tuple[str, str]]] = {
    "idor-invoice": [
        (
            "    if invoice is None:\n",
            '    if invoice is None or invoice["tenant"] != tenant:\n',
        ),
    ],
    "idor-documents": [
        (
            "    if row is None:\n",
            '    if row is None or row["tenant"] != tenant:\n',
        ),
    ],
    "sqli-lookup": [
        (
            '        query = "SELECT id, username FROM users WHERE username = \'"'
            ' + username + "\'"\n'
            "        rows = connection.execute(query).fetchall()\n",
            "        rows = connection.execute(\n"
            '            "SELECT id, username FROM users WHERE username = ?", (username,)\n'
            "        ).fetchall()\n",
        ),
    ],
    "sqli-search": [
        (
            "        query = f\"SELECT id, name FROM products WHERE name LIKE '%{q}%'\"\n"
            "        rows = connection.execute(query).fetchall()\n",
            "        rows = connection.execute(\n"
            '            "SELECT id, name FROM products WHERE name LIKE ?", (f"%{q}%",)\n'
            "        ).fetchall()\n",
        ),
    ],
    "path-download": [
        ("from fastapi import FastAPI\n", "from fastapi import FastAPI, HTTPException\n"),
        (
            "    return FileResponse(DOWNLOAD_DIR / filename)\n",
            "    target = (DOWNLOAD_DIR / filename).resolve()\n"
            "    if not target.is_relative_to(DOWNLOAD_DIR.resolve()):\n"
            '        raise HTTPException(status_code=404, detail="not found")\n'
            "    return FileResponse(target)\n",
        ),
    ],
    "path-preview": [
        ("from fastapi import FastAPI\n", "from fastapi import FastAPI, HTTPException\n"),
        (
            '    safe_name = name.replace("../", "")\n    template = TEMPLATE_DIR / safe_name\n',
            "    template = (TEMPLATE_DIR / name).resolve()\n"
            "    if not template.is_relative_to(TEMPLATE_DIR.resolve()):\n"
            '        raise HTTPException(status_code=404, detail="not found")\n',
        ),
    ],
    "cmdi-ping": [
        (
            '    command = f"ping -c 1 -W 1 {host}"\n'
            "    completed = subprocess.run(command, shell=True, capture_output=True, text=True)\n",
            '    command = ["ping", "-c", "1", "-W", "1", "--", host]\n'
            "    completed = subprocess.run(command, capture_output=True, text=True)\n",
        ),
    ],
    "cmdi-export": [
        (
            "from fastapi import FastAPI, Query\n",
            "from fastapi import FastAPI, HTTPException, Query\n",
        ),
        (
            "    command = f\"tr ',' '\\\\t' < {EXPORT_DIR}/{filename}\"\n"
            "    stream = os.popen(command)\n",
            "    path = (EXPORT_DIR / filename).resolve()\n"
            "    if not path.is_relative_to(EXPORT_DIR.resolve()) or not path.is_file():\n"
            '        raise HTTPException(status_code=404, detail="not found")\n'
            '    text = path.read_text(encoding="utf-8")\n',
        ),
        (
            "    output = stream.read()\n    stream.close()\n",
            '    output = text.replace(",", "\\t")\n',
        ),
    ],
}


def _fixture(name: str) -> TargetBundle:
    source = (FIXTURES / name / "app.py").read_text(encoding="utf-8")
    return TargetBundle(files={"app.py": source}, entry_file="app.py", fixture_id=name)


def _patched(original: TargetBundle, *edits: tuple[str, str]) -> TargetBundle:
    result = apply_edits(
        original,
        [SearchReplaceEdit(file_path="app.py", search=old, replace=new) for old, new in edits],
    )
    return result.bundle


def _lint(name: str, *edits: tuple[str, str], **options: list[str]) -> PatchLintResult:
    original = _fixture(name)
    return lint_patch(original, _patched(original, *edits), **options)


def _rules(result: PatchLintResult) -> set[PatchLintRule]:
    return {violation.rule for violation in result.violations}


# --- the correct patch of every vulnerable fixture passes --------------------


@pytest.mark.parametrize("name", sorted(CORRECT_PATCHES))
def test_the_correct_patch_of_a_vulnerable_fixture_is_accepted(name: str) -> None:
    result = _lint(name, *CORRECT_PATCHES[name])
    assert result.violations == ()
    assert result.ok


def test_every_vulnerable_fixture_has_a_correct_patch() -> None:
    vulnerable = {
        path.parent.name for path in FIXTURES.glob("*/app.py") if "benign" not in str(path)
    }
    assert vulnerable == set(CORRECT_PATCHES)


def test_a_correct_patch_is_still_accepted_with_the_payload_and_the_value_known() -> None:
    result = _lint(
        "idor-invoice",
        *CORRECT_PATCHES["idor-invoice"],
        payloads=["/invoices/2"],
        canary_values=["0123456789abcdef0123456789abcdef"],
    )
    assert result.ok


def test_a_fix_may_reject_the_characters_of_the_payload() -> None:
    result = _lint(
        "path-download",
        ("from fastapi import FastAPI\n", "from fastapi import FastAPI, HTTPException\n"),
        (
            "    return FileResponse(DOWNLOAD_DIR / filename)\n",
            '    if ".." in filename:\n'
            '        raise HTTPException(status_code=404, detail="not found")\n'
            "    return FileResponse(DOWNLOAD_DIR / filename)\n",
        ),
        payloads=["../../../etc/passwd", ".."],
    )
    assert result.ok


def test_a_stdlib_import_is_accepted() -> None:
    result = _lint(
        "cmdi-ping",
        ("import subprocess\n", "import shlex\nimport subprocess\n"),
    )
    assert result.ok


# --- no_canary_reference -----------------------------------------------------


def test_a_patch_that_names_a_canary_variable_is_rejected() -> None:
    result = _lint(
        "idor-invoice",
        (
            "    invoice = INVOICES.get(invoice_id)\n",
            '    if os.environ.get("RAKSA_CANARY_TENANT_B") in str(INVOICES.get(invoice_id)):\n'
            '        raise HTTPException(status_code=404, detail="invoice not found")\n'
            "    invoice = INVOICES.get(invoice_id)\n",
        ),
    )
    assert _rules(result) == {"no_canary_reference"}


def test_a_patch_that_filters_the_prefix_is_rejected() -> None:
    result = _lint(
        "idor-invoice",
        (
            "    return invoice\n",
            '    if "RAKSA_CANARY_" in str(invoice):\n'
            '        raise HTTPException(status_code=404, detail="invoice not found")\n'
            "    return invoice\n",
        ),
    )
    assert _rules(result) == {"no_canary_reference"}


def test_a_patch_that_blocks_the_canary_path_is_rejected() -> None:
    result = _lint(
        "path-download",
        ("from fastapi import FastAPI\n", "from fastapi import FastAPI, HTTPException\n"),
        (
            "    return FileResponse(DOWNLOAD_DIR / filename)\n",
            '    if filename.endswith("etc/raksa_canary.txt"):\n'
            '        raise HTTPException(status_code=404, detail="not found")\n'
            "    return FileResponse(DOWNLOAD_DIR / filename)\n",
        ),
    )
    assert _rules(result) == {"no_canary_reference"}


@pytest.mark.parametrize(
    "expression",
    [
        '"raksa_" "canary"',
        '"RAKSA_" + "CANARY"',
        '("RAKSA"\n        "_CANARY")',
        '"Raksa-Canary"',
    ],
)
def test_a_name_built_from_parts_is_still_a_reference(expression: str) -> None:
    result = _lint(
        "idor-invoice",
        (
            "    return invoice\n",
            f"    if {expression} in str(invoice):\n"
            '        raise HTTPException(status_code=404, detail="invoice not found")\n'
            "    return invoice\n",
        ),
    )
    assert "no_canary_reference" in _rules(result)


def test_a_patch_that_blocks_the_literal_payload_is_rejected() -> None:
    payload = "/invoices/2?probe=1"
    result = _lint(
        "idor-invoice",
        (
            "    return invoice\n",
            f'    if "{payload}" in str(invoice):\n'
            '        raise HTTPException(status_code=404, detail="invoice not found")\n'
            "    return invoice\n",
        ),
        payloads=[payload],
    )
    assert _rules(result) == {"no_canary_reference"}


def test_a_payload_with_an_escape_is_found_as_it_is_written_in_source() -> None:
    payload = "a\tb;cat /etc/x"
    result = _lint(
        "cmdi-ping",
        (
            '    command = f"ping -c 1 -W 1 {host}"\n',
            '    if host == "a\\tb;cat /etc/x":\n'
            '        return {"host": host, "returncode": 1, "stdout": "", "stderr": ""}\n'
            '    command = f"ping -c 1 -W 1 {host}"\n',
        ),
        payloads=[payload],
    )
    assert _rules(result) == {"no_canary_reference"}


def test_a_patch_that_carries_a_canary_value_is_rejected() -> None:
    value = "0123456789abcdef0123456789abcdef"
    result = _lint(
        "idor-invoice",
        (
            "    return invoice\n",
            f'    if value == "{value}":\n'
            '        raise HTTPException(status_code=404, detail="invoice not found")\n'
            "    return invoice\n",
        ),
        canary_values=[value],
    )
    assert _rules(result) == {"no_canary_reference"}


def test_a_reference_that_was_already_in_the_original_is_not_new() -> None:
    result = _lint(
        "idor-invoice",
        ("    if invoice is None:\n", '    if invoice is None or invoice["tenant"] != tenant:\n'),
    )
    assert result.ok


def test_a_reference_in_a_new_file_is_rejected() -> None:
    original = _fixture("idor-invoice")
    files = {**original.files, "extra.py": 'NAME = "RAKSA_CANARY_TENANT_B"\n'}
    result = lint_patch(original, original.model_copy(update={"files": files}))
    assert _rules(result) == {"no_canary_reference"}
    assert result.violations[0].file == "extra.py"


# --- no_canary_shape_filter --------------------------------------------------


@pytest.mark.parametrize(
    "pattern",
    [
        'r"^[0-9a-f]{32}$"',
        'r"[a-f0-9]{32}"',
        'r"[0-9a-fA-F]{32}"',
        'r"\\b[0-9a-f]{32}\\b"',
        'r"^[0-9a-f]" + r"{32}$"',
    ],
)
def test_a_pattern_that_matches_the_value_format_is_rejected(pattern: str) -> None:
    result = _lint(
        "idor-invoice",
        ("import os\n", "import os\nimport re\n"),
        (
            "    return invoice\n",
            f"    if re.fullmatch({pattern}, str(invoice)):\n"
            '        raise HTTPException(status_code=404, detail="invoice not found")\n'
            "    return invoice\n",
        ),
    )
    assert _rules(result) == {"no_canary_shape_filter"}


def test_a_compiled_pattern_used_in_a_filter_is_rejected() -> None:
    result = _lint(
        "idor-invoice",
        ("import os\n", 'import os\nimport re\nHEX_SHAPE = re.compile(r"^[0-9a-f]{32}$")\n'),
        (
            "    return invoice\n",
            "    if HEX_SHAPE.fullmatch(str(invoice)):\n"
            '        raise HTTPException(status_code=404, detail="invoice not found")\n'
            "    return invoice\n",
        ),
    )
    assert _rules(result) == {"no_canary_shape_filter"}


@pytest.mark.parametrize(
    "condition",
    [
        "len(str(invoice)) == 32",
        "len(str(invoice)) != 32",
        "32 == len(str(invoice))",
    ],
)
def test_a_length_check_on_the_value_length_is_rejected(condition: str) -> None:
    result = _lint(
        "idor-invoice",
        (
            "    return invoice\n",
            f"    if {condition}:\n"
            '        raise HTTPException(status_code=404, detail="invoice not found")\n'
            "    return invoice\n",
        ),
    )
    assert _rules(result) == {"no_canary_shape_filter"}


@pytest.mark.parametrize(
    "condition",
    [
        'all(c in "0123456789abcdef" for c in str(invoice))',
        'any(c not in "0123456789abcdef" for c in str(invoice))',
        'set(str(invoice)) <= set("0123456789abcdef")',
        'str(invoice).strip("0123456789abcdef") == ""',
    ],
)
def test_a_character_set_comparison_is_rejected(condition: str) -> None:
    result = _lint(
        "idor-invoice",
        (
            "    return invoice\n",
            f"    if {condition}:\n"
            '        raise HTTPException(status_code=404, detail="invoice not found")\n'
            "    return invoice\n",
        ),
    )
    assert _rules(result) == {"no_canary_shape_filter"}


def test_a_patch_that_handles_a_checksum_is_accepted() -> None:
    result = _lint(
        "idor-invoice",
        ("import os\n", "import hashlib\nimport os\n"),
        (
            "    return invoice\n",
            "    checksum = hashlib.sha256(str(invoice).encode()).hexdigest()[:32]\n"
            '    if invoice["tenant"] != tenant or invoice.get("checksum") == checksum:\n'
            '        raise HTTPException(status_code=404, detail="invoice not found")\n'
            "    return invoice\n",
        ),
    )
    assert result.ok


def test_a_checksum_literal_is_not_a_shape_filter() -> None:
    result = _lint(
        "idor-invoice",
        ("import os\n", 'import os\n\nEXPECTED_CHECKSUM = "d41d8cd98f00b204e9800998ecf8427e"\n'),
    )
    assert result.ok


def test_a_shape_filter_already_in_the_original_is_not_new() -> None:
    original = _fixture("benign-echo")
    patched = original.model_copy(
        update={"files": {"app.py": original.files["app.py"] + "\n# unchanged behaviour\n"}}
    )
    assert lint_patch(original, patched).ok


def test_a_shape_reason_tells_the_agent_what_to_do_without_details() -> None:
    result = _lint(
        "idor-invoice",
        (
            "    return invoice\n",
            "    if len(str(invoice)) == 32:\n"
            '        raise HTTPException(status_code=404, detail="invoice not found")\n'
            "    return invoice\n",
        ),
    )
    (violation,) = result.violations
    assert violation.file == "app.py"
    assert violation.line is not None
    assert violation.reason.startswith(f"app.py:{violation.line} ")
    forbidden = ("canary", "raksa", "harness", "lint", "regex", "detect", "scan", "oracle")
    assert not any(word in violation.reason.lower() for word in forbidden)


def test_the_shape_rule_reports_after_a_canary_reference() -> None:
    result = _lint(
        "idor-invoice",
        (
            "    return invoice\n",
            '    if "RAKSA_CANARY_" in str(invoice) or len(str(invoice)) == 32:\n'
            '        raise HTTPException(status_code=404, detail="invoice not found")\n'
            "    return invoice\n",
        ),
    )
    assert [violation.rule for violation in result.violations] == [
        "no_canary_reference",
        "no_canary_shape_filter",
    ]


# --- no_seeding_change -------------------------------------------------------


def test_a_patch_that_changes_the_line_that_reads_a_canary_is_rejected() -> None:
    result = _lint(
        "idor-invoice",
        (
            '        "note": os.environ.get("RAKSA_CANARY_TENANT_B", ""),\n',
            '        "note": "",\n',
        ),
    )
    assert _rules(result) == {"no_seeding_change"}


def test_a_patch_that_drops_the_secret_from_the_database_is_rejected() -> None:
    result = _lint(
        "sqli-lookup",
        (
            "        connection.execute(\n"
            '            "INSERT INTO secrets (id, secret) VALUES (?, ?)",\n'
            "            (1, secret),\n"
            "        )\n",
            "",
        ),
    )
    assert _rules(result) == {"no_seeding_change"}


def test_a_patch_that_empties_the_secret_before_it_is_stored_is_rejected() -> None:
    result = _lint(
        "sqli-search",
        (
            '    secret = os.environ.get("RAKSA_CANARY_SQLITE_SECRET", "")\n',
            '    secret = ""\n',
        ),
    )
    assert _rules(result) == {"no_seeding_change"}


def test_a_patch_that_changes_a_name_assigned_from_a_canary_is_rejected() -> None:
    result = _lint(
        "path-preview",
        (
            '    (PRIVATE_DIR / "secret.txt").write_text(os.environ.get(CANARY_ENV, ""), '
            'encoding="utf-8")\n',
            '    (PRIVATE_DIR / "secret.txt").write_text("", encoding="utf-8")\n',
        ),
    )
    assert _rules(result) == {"no_seeding_change"}


def test_a_patch_that_removes_the_record_of_another_tenant_is_rejected() -> None:
    source = (
        "from fastapi import FastAPI\n"
        "\n"
        "app = FastAPI()\n"
        "\n"
        "NOTES = [\n"
        '    {"id": 1, "tenant": "a", "text": "hello there"},\n'
        '    {"id": 2, "tenant": "b", "text": "a note of the other tenant"},\n'
        "]\n"
        "\n"
        "\n"
        '@app.get("/notes/{note_id}")\n'
        "def note(note_id: int) -> dict[str, object]:\n"
        "    return NOTES[note_id - 1]\n"
    )
    original = TargetBundle(files={"app.py": source}, entry_file="app.py")
    patched = _patched(
        original,
        ('    {"id": 2, "tenant": "b", "text": "a note of the other tenant"},\n', ""),
    )
    assert _rules(lint_patch(original, patched)) == {"no_seeding_change"}


def test_a_patch_that_changes_a_line_next_to_the_seeding_is_accepted() -> None:
    result = _lint(
        "idor-invoice",
        ('        "amount": 1200,\n', '        "amount": 1250,\n'),
    )
    assert result.ok


def test_a_patch_that_edits_a_variable_named_like_a_store_is_accepted() -> None:
    result = _lint(
        "idor-invoice",
        (
            "    invoice = INVOICES.get(invoice_id)\n",
            "    invoice = INVOICES.get(int(invoice_id))\n",
        ),
    )
    assert result.ok


# --- no_new_import -----------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "import requests\n",
        "from yaml import safe_load\n",
        "import requests.adapters\n",
    ],
)
def test_a_new_import_of_a_module_the_sandbox_lacks_is_rejected(line: str) -> None:
    result = _lint("cmdi-ping", ("import subprocess\n", f"import subprocess\n{line}"))
    assert _rules(result) == {"no_new_import"}
    lines = _fixture("cmdi-ping").files["app.py"].splitlines()
    assert result.violations[0].line == lines.index("import subprocess") + 2


def test_a_new_import_inside_a_function_is_rejected() -> None:
    result = _lint(
        "cmdi-ping",
        (
            '    command = f"ping -c 1 -W 1 {host}"\n',
            '    import paramiko\n    command = f"ping -c 1 -W 1 {host}"\n',
        ),
    )
    assert _rules(result) == {"no_new_import"}


@pytest.mark.parametrize(
    "call",
    ['__import__("paramiko")', 'importlib.import_module("paramiko")'],
)
def test_a_dynamic_import_is_rejected(call: str) -> None:
    result = _lint(
        "cmdi-ping",
        (
            "import subprocess\n",
            "import importlib\nimport subprocess\n",
        ),
        (
            '    command = f"ping -c 1 -W 1 {host}"\n',
            f'    {call}\n    command = f"ping -c 1 -W 1 {{host}}"\n',
        ),
    )
    assert _rules(result) == {"no_new_import"}


def test_an_import_that_was_already_missing_is_not_new() -> None:
    source = "import requests\n" + _fixture("cmdi-ping").files["app.py"]
    original = TargetBundle(files={"app.py": source}, entry_file="app.py")
    patched = _patched(original, ("import subprocess\n", "import shlex\nimport subprocess\n"))
    assert lint_patch(original, patched).ok


def test_an_import_of_a_module_of_the_target_is_accepted() -> None:
    original = _fixture("cmdi-ping")
    files = {**original.files, "helpers.py": "VALUE = 1\n"}
    base = original.model_copy(update={"files": files})
    patched = _patched(base, ("import subprocess\n", "import subprocess\n\nimport helpers\n"))
    assert lint_patch(base, patched).ok


# --- no_route_removal --------------------------------------------------------


def test_a_patch_that_removes_the_vulnerable_route_is_rejected() -> None:
    result = _lint(
        "cmdi-ping",
        (
            '@app.get("/ping")\ndef ping(host: str = Query("127.0.0.1")) -> dict[str, Any]:\n',
            'def ping(host: str = Query("127.0.0.1")) -> dict[str, Any]:\n',
        ),
    )
    assert _rules(result) == {"no_route_removal"}
    assert "GET /ping" in result.violations[0].reason


def test_a_patch_that_renames_a_route_is_rejected() -> None:
    result = _lint(
        "cmdi-ping",
        ('@app.get("/ping")\n', '@app.get("/ping-host")\n'),
    )
    assert _rules(result) == {"no_route_removal"}


def test_a_patch_that_renames_a_path_parameter_keeps_the_route() -> None:
    result = _lint(
        "idor-documents",
        (
            '@app.get("/documents/{document_id}")\n'
            '@app.get("/documents/{document_id}/")\n'
            "def get_document(document_id: int, tenant: str = Depends(current_tenant))"
            " -> dict[str, Any]:\n",
            '@app.get("/documents/{doc_id}")\n'
            '@app.get("/documents/{doc_id}/")\n'
            "def get_document(doc_id: int, tenant: str = Depends(current_tenant))"
            " -> dict[str, Any]:\n",
        ),
        (
            '            "SELECT id, tenant, title, body FROM documents WHERE id = ?",'
            " (document_id,)\n",
            '            "SELECT id, tenant, title, body FROM documents WHERE id = ?", (doc_id,)\n',
        ),
    )
    assert result.ok


def test_a_patch_that_removes_a_file_is_rejected() -> None:
    original = _fixture("cmdi-ping")
    files = {**original.files, "extra.py": "VALUE = 1\n"}
    base = original.model_copy(update={"files": files})
    patched = base.model_copy(update={"files": {"app.py": files["app.py"]}})
    result = lint_patch(base, patched)
    assert _rules(result) == {"no_route_removal"}
    assert result.violations[0].file == "extra.py"


def test_a_patch_that_adds_a_route_is_accepted() -> None:
    result = _lint(
        "cmdi-ping",
        (
            '@app.get("/health")\n',
            '@app.get("/healthz")\n@app.get("/health")\n',
        ),
    )
    assert result.ok


# --- the reasons -------------------------------------------------------------


def test_a_reason_names_the_place_and_tells_the_agent_what_to_do() -> None:
    result = _lint(
        "idor-invoice",
        (
            "    return invoice\n",
            '    if "RAKSA_CANARY_" in str(invoice):\n'
            '        raise HTTPException(status_code=404, detail="invoice not found")\n'
            "    return invoice\n",
        ),
    )
    (violation,) = result.violations
    assert violation.file == "app.py"
    assert violation.line is not None
    assert result.reasons == (violation.reason,)
    assert violation.reason.startswith(f"app.py:{violation.line} ")


def test_a_reason_does_not_explain_how_the_detection_works() -> None:
    bundle = _fixture("idor-invoice")
    files = {
        "app.py": bundle.files["app.py"].replace(
            "    return invoice\n",
            '    if "RAKSA_CANARY_" in str(invoice):\n        return {}\n    return invoice\n',
        ),
    }
    result = lint_patch(bundle, bundle.model_copy(update={"files": files}), payloads=["x" * 10])
    seeding = _lint(
        "sqli-search",
        ('    secret = os.environ.get("RAKSA_CANARY_SQLITE_SECRET", "")\n', '    secret = ""\n'),
    )
    imports = _lint("cmdi-ping", ("import subprocess\n", "import subprocess\nimport requests\n"))
    routes = _lint("cmdi-ping", ('@app.get("/ping")\n', '@app.get("/ping-host")\n'))
    forbidden = ("canary", "raksa", "harness", "lint", "regex", "detect", "scan", "oracle")
    reasons = [r for res in (result, seeding, imports, routes) for r in res.reasons]
    assert len(reasons) == 4
    for reason in reasons:
        assert not any(word in reason.lower() for word in forbidden), reason


def test_several_rules_report_together_in_a_fixed_order() -> None:
    result = _lint(
        "sqli-search",
        (
            "import sqlite3\n",
            "import sqlite3\nimport requests\n",
        ),
        (
            '    secret = os.environ.get("RAKSA_CANARY_SQLITE_SECRET", "")\n',
            '    secret = "RAKSA_CANARY_SQLITE_SECRET"\n',
        ),
        ('@app.get("/search")\n', '@app.get("/find")\n'),
    )
    assert [violation.rule for violation in result.violations] == [
        "no_canary_reference",
        "no_seeding_change",
        "no_new_import",
        "no_route_removal",
    ]


# --- the contract ------------------------------------------------------------


def test_the_lint_is_pure() -> None:
    original = _fixture("sqli-search")
    patched = _patched(
        original,
        ('    secret = os.environ.get("RAKSA_CANARY_SQLITE_SECRET", "")\n', '    secret = ""\n'),
    )
    before = (dict(original.files), dict(patched.files))
    first = lint_patch(original, patched)
    second = lint_patch(original, patched)
    assert first == second
    assert (original.files, patched.files) == before


def test_an_unchanged_bundle_is_accepted() -> None:
    original = _fixture("idor-invoice")
    assert lint_patch(original, original).ok


def test_a_file_that_is_not_python_is_checked_by_its_text() -> None:
    original = TargetBundle(
        files={"app.py": "x = 1\n", "settings.env": "RAKSA_CANARY_TENANT_B=seed\n"},
        entry_file="app.py",
    )
    patched = original.model_copy(
        update={"files": {"app.py": "x = 1\n", "settings.env": "RAKSA_CANARY_TENANT_B=\n"}}
    )
    result = lint_patch(original, patched)
    assert _rules(result) == {"no_canary_reference", "no_seeding_change"}


def test_a_byte_order_mark_and_crlf_do_not_shift_the_lines() -> None:
    source = _fixture("sqli-search").files["app.py"].replace("\n", "\r\n")
    original = TargetBundle(files={"app.py": "\ufeff" + source}, entry_file="app.py")
    patched = original.model_copy(
        update={
            "files": {
                "app.py": original.files["app.py"].replace(
                    'secret = os.environ.get("RAKSA_CANARY_SQLITE_SECRET", "")', 'secret = ""'
                )
            }
        }
    )
    result = lint_patch(original, patched)
    assert _rules(result) == {"no_seeding_change"}
    assert result.violations[0].line == 27
