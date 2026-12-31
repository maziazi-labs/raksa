"""The [gate] extra must boot the CLI; the base install stays Flow 1 only."""

from __future__ import annotations

import os
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _run(*args: str, env: dict[str, str] | None = None) -> str:
    result = subprocess.run(  # noqa: S603
        args, cwd=ROOT, env=env, capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr
    return result.stdout


def _project() -> dict:
    return tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]


def _lock_raksa() -> dict:
    lock = tomllib.loads((ROOT / "uv.lock").read_text())
    return next(package for package in lock["package"] if package["name"] == "raksa")


def test_fastapi_is_in_gate_and_api_extras_but_not_base() -> None:
    project = _project()
    assert not any(dep.lower().startswith("fastapi") for dep in project["dependencies"])
    for extra in ("gate", "api"):
        assert any(
            dep.lower().startswith("fastapi>=") for dep in project["optional-dependencies"][extra]
        )


def test_lock_matches_gate_extra() -> None:
    raksa = _lock_raksa()
    assert {"name": "fastapi"} in raksa["optional-dependencies"]["gate"]
    assert {"name": "fastapi"} in raksa["optional-dependencies"]["api"]
    assert any(
        req["name"] == "fastapi" and "extra == 'gate'" in req.get("marker", "")
        for req in raksa["metadata"]["requires-dist"]
    )


@pytest.mark.skipif(shutil.which("uv") is None, reason="uv is not installed")
@pytest.mark.parametrize("extra", ["gate", "base"])
def test_clean_env_import_chain(tmp_path: Path, extra: str) -> None:
    """A clean [gate] install imports the CLI; a base install works without fastapi."""
    env = tmp_path / ".venv"
    extra_args = (
        ("--extra", "gate") if extra == "gate" else ("--no-extra", "gate", "--no-extra", "api")
    )
    _run(
        shutil.which("uv") or "uv",
        "sync",
        "--locked",
        "--no-dev",
        *extra_args,
        env={**os.environ, "UV_PROJECT_ENVIRONMENT": str(env)},
    )
    python = str(env / "bin" / "python")
    cli = str(env / "bin" / "raksa")
    if extra == "gate":
        _run(
            python,
            "-c",
            "import importlib.util; "
            "import raksa_cli.main, raksa_core.orchestrator; "
            "assert importlib.util.find_spec('fastapi')",
        )
        _run(cli, "version")
    else:
        _run(
            python,
            "-c",
            "import importlib.util; assert importlib.util.find_spec('fastapi') is None",
        )
        target = tmp_path / "app.py"
        target.write_text("from fastapi import FastAPI\n\napp = FastAPI()\n")
        _run(cli, "check", str(target))
