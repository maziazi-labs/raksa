"""Write the FastAPI OpenAPI schema to web/src/api/openapi.json.

Run from anywhere after `uv sync --locked --all-extras`:

    uv run --all-extras python web/src/api/export_openapi.py
    npm --prefix web run api:types
"""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path

# The script lives three levels below the repository root, which is the
# package root of `api`.
ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUTPUT = Path(__file__).with_name("openapi.json")


def main() -> None:
    app = importlib.import_module("api.main").app
    OUTPUT.write_text(json.dumps(app.openapi(), indent=2) + "\n", encoding="utf-8")
    print(f"wrote {OUTPUT}")


if __name__ == "__main__":
    main()
