"""Tests for the target bundle loader."""

import os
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
    (tmp_path / "big.py").write_text("x = 1\n" * 100, encoding="utf-8")

    with pytest.raises(LoaderError) as error:
        load_target(tmp_path, max_total_bytes=256)

    assert "limit" in str(error.value)


def test_the_size_limit_can_be_raised(tmp_path: Path) -> None:
    _write_app(tmp_path)
    (tmp_path / "big.py").write_text("x = 1\n" * 100, encoding="utf-8")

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
    (tmp_path / "secret.py").write_text("SECRET = 1\n", encoding="utf-8")
    (tmp_path / ".gitignore").write_text("secret.py\n", encoding="utf-8")

    bundle = load_target(tmp_path)

    assert "secret.py" not in bundle.files


def test_the_ignore_rules_of_a_nested_directory_apply_to_it(tmp_path: Path) -> None:
    _write_app(tmp_path)
    package = tmp_path / "app"
    package.mkdir()
    (package / "secret.py").write_text("SECRET = 1\n", encoding="utf-8")
    (package / ".gitignore").write_text("secret.py\n", encoding="utf-8")

    bundle = load_target(tmp_path)

    assert "app/secret.py" not in bundle.files


def test_the_ignore_rules_do_not_reach_outside_the_target(tmp_path: Path) -> None:
    _write_app(tmp_path)
    (tmp_path / "keep.py").write_text("KEEP = 1\n", encoding="utf-8")
    (tmp_path / ".gitignore").write_text("keep.py\n", encoding="utf-8")

    bundle = load_target(tmp_path)

    assert "keep.py" not in bundle.files


def test_the_ignore_rules_of_the_repository_root_apply_to_a_subdirectory(
    tmp_path: Path,
) -> None:
    repository = tmp_path / "repository"
    repository.mkdir()
    (repository / ".git").mkdir()
    target = repository / "svc"
    target.mkdir()
    _write_app(target)
    (target / "notes.log").write_text("x = 1\n", encoding="utf-8")
    (repository / ".gitignore").write_text("*.log\n", encoding="utf-8")

    bundle = load_target(target)

    assert "notes.log" not in bundle.files


def test_a_rule_anchored_outside_the_target_does_not_reach_it(tmp_path: Path) -> None:
    repository = tmp_path / "repository"
    repository.mkdir()
    (repository / ".git").mkdir()
    target = repository / "svc"
    target.mkdir()
    _write_app(target)
    build = target / "build"
    build.mkdir()
    (build / "keep.py").write_text("KEEP = 1\n", encoding="utf-8")
    (repository / ".gitignore").write_text("/build/\n", encoding="utf-8")

    bundle = load_target(target)

    assert "build/keep.py" in bundle.files


@pytest.mark.parametrize(
    ("rule", "ignored", "kept"),
    [
        ("/svc/models.py", {"models.py"}, {"pkg/models.py"}),
        ("svc/models.py", {"models.py"}, {"pkg/models.py"}),
        ("/svc/*.py", {"main.py"}, {"pkg/models.py", "secrets/key.py"}),
        ("**/key.py", {"secrets/key.py"}, {"pkg/models.py"}),
        ("**/secrets/", {"secrets/key.py"}, {"pkg/models.py"}),
    ],
)
def test_ancestor_ignore_rules_keep_git_semantics(
    tmp_path: Path, rule: str, ignored: set[str], kept: set[str]
) -> None:
    repository = tmp_path / "repository"
    repository.mkdir()
    (repository / ".git").mkdir()
    target = repository / "svc"
    target.mkdir()
    _write_app(target)
    (target / "models.py").write_text("M = 1\n", encoding="utf-8")
    package = target / "pkg"
    package.mkdir()
    (package / "models.py").write_text("M = 2\n", encoding="utf-8")
    secrets = target / "secrets"
    secrets.mkdir()
    (secrets / "key.py").write_text("KEY = 1\n", encoding="utf-8")
    (target / "raksa.yaml").write_text("entry: pkg/models.py\n", encoding="utf-8")
    (repository / ".gitignore").write_text(f"{rule}\n", encoding="utf-8")

    bundle = load_target(target)

    for relative in ignored:
        assert relative not in bundle.files
    for relative in kept:
        assert relative in bundle.files


def test_a_directory_rule_ignores_nested_directories(tmp_path: Path) -> None:
    _write_app(tmp_path)
    secrets = tmp_path / "app" / "secrets"
    secrets.mkdir(parents=True)
    (secrets / "key.py").write_text("KEY = 1\n", encoding="utf-8")
    (tmp_path / ".gitignore").write_text("secrets/\n", encoding="utf-8")

    bundle = load_target(tmp_path)

    assert "app/secrets/key.py" not in bundle.files


def test_an_anchored_rule_without_a_slash_ignores_only_the_root_file(tmp_path: Path) -> None:
    _write_app(tmp_path)
    (tmp_path / "models.py").write_text("M = 1\n", encoding="utf-8")
    package = tmp_path / "pkg"
    package.mkdir()
    (package / "models.py").write_text("M = 2\n", encoding="utf-8")
    (tmp_path / ".gitignore").write_text("/models.py\n", encoding="utf-8")

    bundle = load_target(tmp_path)

    assert "models.py" not in bundle.files
    assert "pkg/models.py" in bundle.files


def test_nested_ignore_rules_respect_directory_and_anchoring(tmp_path: Path) -> None:
    _write_app(tmp_path)
    app = tmp_path / "app"
    app.mkdir()
    (app / "models.py").write_text("M = 1\n", encoding="utf-8")
    (app / "pkg").mkdir()
    (app / "pkg" / "models.py").write_text("M = 2\n", encoding="utf-8")
    (app / "secrets").mkdir()
    (app / "secrets" / "key.py").write_text("KEY = 1\n", encoding="utf-8")
    (app / ".gitignore").write_text("secrets/\n/models.py\n", encoding="utf-8")

    bundle = load_target(tmp_path)

    assert "app/secrets/key.py" not in bundle.files
    assert "app/models.py" not in bundle.files
    assert "app/pkg/models.py" in bundle.files


def test_a_negation_cannot_reinclude_a_file_under_an_ignored_directory(tmp_path: Path) -> None:
    _write_app(tmp_path)
    directory = tmp_path / "d"
    directory.mkdir()
    (directory / "keep.py").write_text("KEEP = 1\n", encoding="utf-8")
    (directory / "other.py").write_text("OTHER = 1\n", encoding="utf-8")
    (tmp_path / ".gitignore").write_text("d/\n!d/keep.py\n", encoding="utf-8")

    bundle = load_target(tmp_path)

    assert "d/keep.py" not in bundle.files
    assert "d/other.py" not in bundle.files


def test_a_secret_in_raksa_yaml_does_not_reach_an_error(tmp_path: Path) -> None:
    _write_app(tmp_path)
    (tmp_path / "raksa.yaml").write_text(
        "smoke_requests:\n"
        "  - method: GET\n"
        "    headers:\n"
        "      Authorization: Bearer CANARYSECRET123\n",
        encoding="utf-8",
    )

    with pytest.raises(LoaderError) as error:
        load_target(tmp_path)

    assert "CANARYSECRET123" not in str(error.value)


def test_a_secret_in_a_broken_raksa_yaml_does_not_reach_an_error(tmp_path: Path) -> None:
    _write_app(tmp_path)
    (tmp_path / "raksa.yaml").write_text(
        "env:\n  API_KEY: CANARYSECRET123: broken\n", encoding="utf-8"
    )

    with pytest.raises(LoaderError) as error:
        load_target(tmp_path)

    assert "CANARYSECRET123" not in str(error.value)


def test_a_symlink_to_a_hidden_file_is_not_followed(tmp_path: Path) -> None:
    _write_app(tmp_path)
    (tmp_path / ".env").write_text("SECRET = 1\n", encoding="utf-8")
    os.symlink(tmp_path / ".env", tmp_path / "config.py")

    bundle = load_target(tmp_path)

    assert "config.py" not in bundle.files


def test_a_symlink_to_a_virtual_environment_is_not_followed(tmp_path: Path) -> None:
    _write_app(tmp_path)
    venv = tmp_path / ".venv"
    venv.mkdir()
    (venv / "lib.py").write_text("LIB = 1\n", encoding="utf-8")
    os.symlink(venv, tmp_path / "deps")

    bundle = load_target(tmp_path)

    assert "deps/lib.py" not in bundle.files


def test_a_fastapi_in_a_comment_is_not_an_entry_candidate(tmp_path: Path) -> None:
    _write_app(tmp_path)
    (tmp_path / "notes.py").write_text("# this file used to call FastAPI()\n", encoding="utf-8")

    bundle = load_target(tmp_path)

    assert bundle.entry_file == "main.py"


def test_a_null_value_in_raksa_yaml_is_an_error(tmp_path: Path) -> None:
    _write_app(tmp_path)
    (tmp_path / "raksa.yaml").write_text("env:\n  PORT:\n", encoding="utf-8")

    with pytest.raises(LoaderError):
        load_target(tmp_path)


def test_a_missing_target_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(LoaderError):
        load_target(tmp_path / "nothing.py")


SQLITE_SEED_YAML = (
    "sqlite_seed:\n"
    "  path: notes.db\n"
    "  table: notes\n"
    "  column: body\n"
    "  row:\n"
    "    tenant_id: tenant-b\n"
)


def test_raksa_yaml_declares_a_sqlite_seed(tmp_path: Path) -> None:
    _write_app(tmp_path)
    (tmp_path / "raksa.yaml").write_text(SQLITE_SEED_YAML, encoding="utf-8")

    config = load_config(tmp_path)

    assert config.sqlite_seed is not None
    assert config.sqlite_seed.path == "notes.db"
    assert config.sqlite_seed.table == "notes"
    assert config.sqlite_seed.column == "body"
    assert config.sqlite_seed.row == {"tenant_id": "tenant-b"}


def test_the_sqlite_seed_travels_next_to_the_entry_file_not_raksa_yaml(tmp_path: Path) -> None:
    package = tmp_path / "app"
    package.mkdir()
    _write_app(package)
    (tmp_path / "raksa.yaml").write_text(
        "entry: app/main.py\n" + SQLITE_SEED_YAML, encoding="utf-8"
    )

    bundle = load_target(tmp_path)

    assert "raksa.yaml" not in bundle.files
    assert ".raksa_sqlite.json" not in bundle.files
    assert bundle.files["app/.raksa_sqlite.json"] == (
        '{"column": "body", "path": "notes.db", "row": {"tenant_id": "tenant-b"}, "table": "notes"}'
    )


def test_a_raksa_yaml_without_a_sqlite_seed_adds_no_file_to_the_bundle(tmp_path: Path) -> None:
    _write_app(tmp_path)
    (tmp_path / "raksa.yaml").write_text("seed: fixed\n", encoding="utf-8")

    bundle = load_target(tmp_path)

    assert set(bundle.files) == {"main.py"}


def test_sqlite_seed_row_values_are_kept_as_text(tmp_path: Path) -> None:
    _write_app(tmp_path)
    (tmp_path / "raksa.yaml").write_text(
        SQLITE_SEED_YAML.replace("    tenant_id: tenant-b", "    tenant_id: 2"),
        encoding="utf-8",
    )

    config = load_config(tmp_path)

    assert config.sqlite_seed is not None
    assert config.sqlite_seed.row == {"tenant_id": "2"}


@pytest.mark.parametrize(
    "line",
    [
        "  table: notes; DROP TABLE notes",
        "  table: 1notes",
        "  table: notes--",
        "  table: ''",
        "  column: body, secret",
        "  column: body; DROP TABLE notes",
    ],
)
def test_a_sqlite_seed_name_that_is_not_an_identifier_is_rejected(
    tmp_path: Path, line: str
) -> None:
    _write_app(tmp_path)
    field = line.split(":", 1)[0].strip()
    lines = {
        "table": "  table: notes",
        "column": "  column: body",
    }
    lines[field] = line
    (tmp_path / "raksa.yaml").write_text(
        "sqlite_seed:\n"
        "  path: notes.db\n" + lines["table"] + "\n" + lines["column"] + "\n"
        "  row:\n"
        "    tenant_id: tenant-b\n",
        encoding="utf-8",
    )

    with pytest.raises(LoaderError) as error:
        load_config(tmp_path)

    assert f"sqlite_seed.{field}" in str(error.value)
    assert "identifier" in str(error.value)
    assert "DROP" not in str(error.value)


def test_a_sqlite_seed_row_column_that_is_not_an_identifier_is_rejected(tmp_path: Path) -> None:
    _write_app(tmp_path)
    (tmp_path / "raksa.yaml").write_text(
        "sqlite_seed:\n"
        "  path: notes.db\n"
        "  table: notes\n"
        "  column: body\n"
        "  row:\n"
        "    tenant_id or 1=1: tenant-b\n",
        encoding="utf-8",
    )

    with pytest.raises(LoaderError) as error:
        load_config(tmp_path)

    assert "sqlite_seed.row" in str(error.value)
    assert "identifier" in str(error.value)


@pytest.mark.parametrize(
    "path",
    ["../outside.db", "/etc/notes.db", "data/../../notes.db", "..", "."],
)
def test_a_sqlite_seed_path_must_stay_inside_the_sandbox(tmp_path: Path, path: str) -> None:
    _write_app(tmp_path)
    (tmp_path / "raksa.yaml").write_text(
        SQLITE_SEED_YAML.replace("  path: notes.db", f"  path: {path}"), encoding="utf-8"
    )

    with pytest.raises(LoaderError) as error:
        load_config(tmp_path)

    assert "sqlite_seed.path" in str(error.value)


def test_a_sqlite_seed_must_name_a_row(tmp_path: Path) -> None:
    _write_app(tmp_path)
    (tmp_path / "raksa.yaml").write_text(
        "sqlite_seed:\n  path: notes.db\n  table: notes\n  column: body\n  row: {}\n",
        encoding="utf-8",
    )

    with pytest.raises(LoaderError) as error:
        load_config(tmp_path)

    assert "sqlite_seed.row" in str(error.value)
