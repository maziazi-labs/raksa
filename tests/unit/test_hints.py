"""Tests for the plain-English hint templates."""

from typing import cast, get_args

import pytest

from raksa_core.hints import Hint, MissingHintError, hint_for, render_hint
from raksa_core.schemas import SinkInfo, VulnClass

CLASSES = get_args(VulnClass)


def _sink(vuln_class: VulnClass) -> SinkInfo:
    return SinkInfo(
        file="app/main.py",
        line=42,
        vuln_class=vuln_class,
        call="db.get(Item, item_id)",
        handler="get_item",
    )


@pytest.mark.parametrize("vuln_class", CLASSES)
def test_every_vulnerability_class_renders_a_hint(vuln_class: VulnClass) -> None:
    hint = hint_for(vuln_class)

    assert isinstance(hint, Hint)
    for field in ("title", "what_can_happen", "why_this_line", "next_step", "safe_example"):
        assert getattr(hint, field).strip()
    assert hint.title.lower().startswith("a possible")

    text = render_hint(_sink(vuln_class))
    assert text
    assert "possible" in text.lower()
    assert "What can happen" in text
    assert "Why this line" in text
    assert "What to do next" in text
    assert "A safe example" in text
    assert "```python" in text


@pytest.mark.parametrize("vuln_class", CLASSES)
def test_the_main_text_has_no_codes_scores_or_jargon(vuln_class: VulnClass) -> None:
    main_text = render_hint(_sink(vuln_class)).split("```python", 1)[0].lower()

    assert "cwe" not in main_text
    assert "cvss" not in main_text
    for jargon in ("idor", "sqli", "rce", "ssrf", "orm", "sql injection"):
        assert jargon not in main_text


def test_a_class_without_a_template_fails() -> None:
    with pytest.raises(MissingHintError):
        hint_for(cast("VulnClass", "unknown"))


def test_the_hint_names_the_location_and_call() -> None:
    text = render_hint(_sink("idor"))

    assert "app/main.py:42" in text
    assert "in get_item" in text
    assert "`db.get(Item, item_id)`" in text


def test_a_finding_without_a_handler_has_no_placeholder() -> None:
    sink = SinkInfo(
        file="app.py", line=7, vuln_class="sqli", call="cursor.execute(query)", handler=None
    )

    text = render_hint(sink)

    assert "app.py:7" in text
    assert " in None" not in text
