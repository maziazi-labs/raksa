"""Record the answers of `scripts/dev_api.py` for the web tests.

Each state of the dev API is started on its own loopback port, a fixture scan
of `idor-invoice` is submitted, and the final `ScanResponse` is saved to
`web/src/test/responses/<state>.json` with the commit and the command that
made it. Nothing is written by hand.

    uv run python scripts/record_responses.py
    uv run python scripts/record_responses.py --state patched
"""

from __future__ import annotations

import argparse
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Final

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import httpx  # noqa: E402
from dev_api import FIXTURE_ID, STATES  # noqa: E402

from raksa_core.schemas import ScanResponse  # noqa: E402

DEV_API: Final = ROOT / "scripts" / "dev_api.py"
OUTPUT_DIR: Final = ROOT / "web" / "src" / "test" / "responses"
START_TIMEOUT_SECONDS: Final = 30.0
SCAN_TIMEOUT_SECONDS: Final = 180.0


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _commit() -> str:
    git = shutil.which("git")
    if git is None:
        raise RuntimeError("git is not on this machine")
    result = subprocess.run(  # noqa: S603
        [git, "rev-parse", "HEAD"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


def _wait_for_health(client: httpx.Client) -> None:
    deadline = time.monotonic() + START_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        try:
            if client.get("/api/v1/health").status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.1)
    raise TimeoutError("the dev API did not answer on /api/v1/health")


def _scan(client: httpx.Client) -> dict[str, Any]:
    response = client.post("/api/v1/scans", json={"fixture_id": FIXTURE_ID})
    if response.status_code == 200:
        body: dict[str, Any] = response.json()
        return body
    if response.status_code != 202:
        raise RuntimeError(f"POST /api/v1/scans answered {response.status_code}: {response.text}")
    scan_id = response.json()["scan_id"]
    deadline = time.monotonic() + SCAN_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        polled = client.get(f"/api/v1/scans/{scan_id}")
        polled.raise_for_status()
        body = polled.json()
        if body["status"] in {"COMPLETED", "FAILED"}:
            return body
        time.sleep(0.5)
    raise TimeoutError(f"scan {scan_id} did not finish in {SCAN_TIMEOUT_SECONDS} seconds")


def record(state: str, commit: str, output_dir: Path) -> Path:
    port = _free_port()
    with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as log:
        process = subprocess.Popen(  # noqa: S603
            [sys.executable, str(DEV_API), "--state", state, "--port", str(port)],
            cwd=ROOT,
            stdout=log,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            base_url = f"http://127.0.0.1:{port}"
            with httpx.Client(base_url=base_url, timeout=10.0) as client:
                _wait_for_health(client)
                body = _scan(client)
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            log.seek(0)
            output = log.read()
        if process.returncode not in (0, -15):
            raise RuntimeError(f"dev API for {state} exited {process.returncode}:\n{output}")
    ScanResponse.model_validate(body)
    document = {
        "commit": commit,
        "command": f"uv run python scripts/record_responses.py --state {state}",
        "response": body,
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / f"{state}.json"
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--state", choices=STATES, action="append")
    args = parser.parse_args()
    states = args.state or list(STATES)
    commit = _commit()
    for state in states:
        path = record(state, commit, OUTPUT_DIR)
        print(f"wrote {path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
