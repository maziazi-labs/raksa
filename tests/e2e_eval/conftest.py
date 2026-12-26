"""Keep the paid live evaluation behind ``-m live``.

Running ``pytest tests/e2e_eval`` without the marker still runs the offline
tests, but never calls a paid provider or starts a sandbox.
"""

from __future__ import annotations

import pytest


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    expression = (config.getoption("markexpr") or "").strip()
    if "live" in expression and "not live" not in expression:
        return
    skip = pytest.mark.skip(reason="live evaluation: select it with -m live")
    for item in items:
        if "live" in item.keywords:
            item.add_marker(skip)
