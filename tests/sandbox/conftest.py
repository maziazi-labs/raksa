"""Make the sibling sandbox test modules importable under importlib import mode.

`pyproject.toml` sets `--import-mode=importlib` (needed by the unit suite), which
does not put `tests/sandbox` on `sys.path`; several sandbox tests import each
other by module name (`from test_docker_runner import image`).
"""

import sys
from pathlib import Path

SANDBOX_DIR = str(Path(__file__).resolve().parent)
if SANDBOX_DIR not in sys.path:
    sys.path.insert(0, SANDBOX_DIR)
