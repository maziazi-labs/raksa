"""Tests for the target bundle loader."""

import os
import subprocess
from pathlib import Path

import pytest

from raksa_core.loader import (
    DEFAULT_MAX_TOTAL_BYTES,
    LoaderError,
    load_config,
    load_target,
)

APP_SOURCE = """\
from fastapi import FastAPI

app = FastAPI()


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
"""


def _write_app(directory: Path, name: str = "main.py", source: str = APP_SOURCE) -> Path:
    path = directory / name
    path.write_text(source, encoding="utf-8")
    return path


def test_a_single_file_becomes_a_one_file_bundle(tmp_path: Path) -> None:
    app = _write_app(tmp_path)

    bundle = load_target(app)

    assert bundle.entry_file == "main.py"
    assert bundle.files == {"main.py": APP_SOURCE}


def test_a_directory_is_read_recursively(tmp_path: Path) -> None:
    _write_app(tmp_path)
    package = tmp_path / "app"
    package.mkdir()
    (package / "routes.py").write_text("ROUTES = 1\n", encoding="utf-8")

    bundle = load_target(tmp_path)

    assert bundle.entry_file == "main.py"
    assert set(bundle.files) == {"main.py", "app/routes.py"}


def test_the_entry_file_is_the_only_one_that_creates_a_fastapi(tmp_path: Path) -> None:
    (tmp_path / "helper.py").write_text("def helper() -> None: ...\n", encoding="utf-8")
    _write_app(tmp_path, name="service.py")

    bundle = load_target(tmp_path)

    assert bundle.entry_file == "service.py"


def test_two_candidate_entry_files_are_an_error(tmp_path: Path) -> None:
    _write_app(tmp_path, name="main.py")
    _write_app(tmp_path, name="api.py")

    with pytest.raises(LoaderError) as error:
        load_target(tmp_path)

    message = str(error.value)
    assert "api.py" in message
    assert "main.py" in message


def test_main_py_and_app_py_are_both_an_error(tmp_path: Path) -> None:
    (tmp_path / "main.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("y = 2\n", encoding="utf-8")

    with pytest.raises(LoaderError) as error:
        load_target(tmp_path)

    assert "main.py" in str(error.value)
    assert "app.py" in str(error.value)


def test_raksa_yaml_declares_the_entry_file(tmp_path: Path) -> None:
    (tmp_path / "main.py").write_text("x = 1\n", encoding="utf-8")
    _write_app(tmp_path, name="service.py")
    (tmp_path / "raksa.yaml").write_text("entry: service.py\n", encoding="utf-8")

    bundle = load_target(tmp_path)

    assert bundle.entry_file == "service.py"


def test_raksa_yaml_is_not_part_of_the_bundle(tmp_path: Path) -> None:
    _write_app(tmp_path)
    (tmp_path / "raksa.yaml").write_text("entry: main.py\n", encoding="utf-8")

    bundle = load_target(tmp_path)

    assert "raksa.yaml" not in bundle.files


def test_an_invalid_raksa_yaml_is_an_error(tmp_path: Path) -> None:
    _write_app(tmp_path)
    (tmp_path / "raksa.yaml").write_text("entry: [unclosed\n", encoding="utf-8")

    with pytest.raises(LoaderError):
        load_target(tmp_path)


def test_an_unknown_key_in_raksa_yaml_is_an_error(tmp_path: Path) -> None:
    _write_app(tmp_path)
    (tmp_path / "raksa.yaml").write_text("unknown_key: 1\n", encoding="utf-8")

    with pytest.raises(LoaderError):
        load_target(tmp_path)


def test_a_valid_raksa_yaml_is_read(tmp_path: Path) -> None:
    _write_app(tmp_path)
    (tmp_path / "raksa.yaml").write_text(
        "entry: main.py\n"
        "env:\n"
        "  PORT: 8000\n"
        "seed: fixed\n"
        "smoke_requests:\n"
        "  - method: GET\n"
        "    path: /health\n"
        "tenant_a_headers:\n"
        "  X-Tenant: a\n",
        encoding="utf-8",
    )

    config = load_config(tmp_path)

    assert config.entry == "main.py"
    assert config.env == {"PORT": "8000"}
    assert config.seed == "fixed"
    assert config.smoke_requests[0].path == "/health"
    assert config.tenant_a_headers == {"X-Tenant": "a"}


def test_a_symlink_that_leaves_the_root_is_not_followed(tmp_path: Path) -> None:
    outside = tmp_path.parent / "outside"
    outside.mkdir(exist_ok=True)
    secret = outside / "secret.py"
    secret.write_text("SECRET = 1\n", encoding="utf-8")
    target = tmp_path / "target"
    target.mkdir()
    _write_app(target)
    os.symlink(secret, target / "linked.py")

    bundle = load_target(target)

    assert "linked.py" not in bundle.files
    assert all("SECRET" not in content for content in bundle.files.values())


def test_an_oversized_target_is_an_error(tmp_path: Path) -> None:
    _write_app(tmp_path)
    (tmp_path / "big.py").write_text("x = 1\n" * 200_000, encoding="utf-8")

    with pytest.raises(LoaderError) as error:
        load_target(tmp_path)

    assert "limit" in str(error.value)


def test_the_size_limit_can_be_raised(tmp_path: Path) -> None:
    _write_app(tmp_path)
    (tmp_path / "big.py").write_text("x = 1\n" * 200_000, encoding="utf-8")

    bundle = load_target(tmp_path, max_total_bytes=None)

    assert "big.py" in bundle.files


def test_the_default_limit_is_one_megabyte() -> None:
    assert DEFAULT_MAX_TOTAL_BYTES == 1_048_576


def test_virtual_environments_and_caches_are_skipped(tmp_path: Path) -> None:
    _write_app(tmp_path)
    venv = tmp_path / ".venv"
    venv.mkdir()
    (venv / "lib.py").write_text("LIB = 1\n", encoding="utf-8")
    cache = tmp_path / "__pycache__"
    cache.mkdir()
    (cache / "main.cpython-312.pyc").write_bytes(b"\x00\x01\x02")
    hidden = tmp_path / ".hidden"
    hidden.mkdir()
    (hidden / "secret.py").write_text("SECRET = 1\n", encoding="utf-8")

    bundle = load_target(tmp_path)

    assert set(bundle.files) == {"main.py"}


def test_binary_files_are_skipped(tmp_path: Path) -> None:
    _write_app(tmp_path)
    (tmp_path / "image.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00")

    bundle = load_target(tmp_path)

    assert set(bundle.files) == {"main.py"}


def test_git_ignored_files_are_skipped(tmp_path: Path) -> None:
    _write_app(tmp_path)
    ignored = tmp_path / "secret.py"
    ignored.write_text("SECRET = 1\n", encoding="utf-8")

    subprocess.run(  # noqa: S603 - fixed argv, no shell
        ["git", "init", "-q", str(tmp_path)],  # noqa: S607
        check=True,
    )
    (tmp_path / ".gitignore").write_text("secret.py\n", encoding="utf-8")

    bundle = load_target(tmp_path)

    assert "secret.py" not in bundle.files


def test_a_missing_target_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(LoaderError):
        load_target(tmp_path / "nothing.py")
