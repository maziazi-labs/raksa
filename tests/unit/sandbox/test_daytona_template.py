"""The Daytona snapshot installs the allowlist and holds no secrets.

The shared contract of the issue: the package list equals the import allowlist
in ``raksa_core/recon/imports.py``, and one dependency list is shared by the
Daytona and Docker sandbox images.
"""

import re
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from daytona.v0 import DaytonaError, DaytonaNotFoundError

from raksa_core.recon.imports import sandbox_requirements
from raksa_core.sandbox import daytona_template
from raksa_core.sandbox.daytona_template import (
    SnapshotBuildError,
    build_snapshot,
    snapshot_params,
)
from raksa_core.sandbox.snapshot import SNAPSHOT_FILES, snapshot_name
from raksa_core.settings import Settings

SANDBOX_DIR = Path(__file__).resolve().parents[3] / "raksa_core" / "sandbox"
DOCKERFILE = SANDBOX_DIR / "daytona.Dockerfile"
REQUIREMENTS = SANDBOX_DIR / "requirements.txt"
UV_LOCK = SANDBOX_DIR.parents[1] / "uv.lock"
SELF_HOSTING_DOC = SANDBOX_DIR.parents[1] / "docs" / "public" / "self-hosting.md"


def _requirements() -> dict[str, str]:
    """The pinned requirements, as name -> version."""
    packages: dict[str, str] = {}
    for line in REQUIREMENTS.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name, separator, version = line.partition("==")
        assert separator == "==", f"not pinned to one exact version: {line!r}"
        packages[name] = version
    return packages


def _locked_versions() -> dict[str, str]:
    """The versions in uv.lock, as name -> version."""
    text = UV_LOCK.read_text(encoding="utf-8")
    return dict(re.findall(r'^name = "([^"]+)"\nversion = "([^"]+)"', text, re.MULTILINE))


def test_the_package_list_is_the_import_allowlist() -> None:
    assert sorted(_requirements()) == sandbox_requirements()


def test_every_package_is_pinned_to_one_exact_version() -> None:
    for name, version in _requirements().items():
        assert re.fullmatch(r"\d+(\.\d+)*", version), f"{name} has no version: {version!r}"


def test_the_package_versions_are_the_versions_of_uv_lock() -> None:
    locked = _locked_versions()
    requirements = _requirements()

    # uv.lock has no sqlalchemy entry because nothing in the host project
    # depends on it. The template still installs it; every package that exists
    # in uv.lock must match it exactly.
    assert set(requirements) - set(locked) == {"sqlalchemy"}

    for name, version in requirements.items():
        if name in locked:
            assert version == locked[name], f"{name}: {version} != uv.lock {locked[name]}"


def test_the_dockerfile_installs_the_shared_requirements() -> None:
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")

    assert "COPY requirements.txt /opt/raksa/requirements.txt" in dockerfile
    assert (
        "python -m pip install --no-cache-dir --requirement /opt/raksa/requirements.txt"
        in dockerfile
    )
    for name in _requirements():
        assert f"{name}==" not in dockerfile, f"{name} is pinned outside requirements.txt"


def test_the_dockerfile_copies_the_boot_and_probe_scripts() -> None:
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")

    assert "COPY _raksa_boot.py /opt/raksa/_raksa_boot.py" in dockerfile
    assert "COPY _raksa_probe.py /opt/raksa/_raksa_probe.py" in dockerfile


def test_the_base_image_is_pinned_and_uses_python_3_12() -> None:
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")
    base = re.search(r"^FROM\s+(\S+)", dockerfile, re.MULTILINE)

    assert base is not None
    image = base.group(1)
    assert image.startswith("python:3.12")
    assert re.search(r"@sha256:[0-9a-f]{64}$", image), f"base image is not pinned: {image}"


def test_the_template_runs_as_user_and_group_1000() -> None:
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")
    users = re.findall(r"^USER\s+(\S+)", dockerfile, re.MULTILINE)

    assert users == ["1000:1000"]
    assert "useradd --uid 1000 --gid 1000" in dockerfile


def test_the_image_holds_no_canary() -> None:
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")

    assert "canary" not in dockerfile.lower()
    assert "raksa_canary" not in dockerfile.lower()


def test_the_docs_name_the_dependency_list() -> None:
    docs = SELF_HOSTING_DOC.read_text(encoding="utf-8")

    assert "raksa_core/sandbox/requirements.txt" in docs


def test_the_dockerfile_names_the_build_command() -> None:
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")

    assert f"python -m {daytona_template.__name__}" in dockerfile


# --- the name of the snapshot ------------------------------------------------


@pytest.fixture
def context(tmp_path: Path) -> Path:
    """A copy of the files the snapshot is built from."""
    for name in SNAPSHOT_FILES:
        shutil.copy(SANDBOX_DIR / name, tmp_path / name)
    return tmp_path


def test_the_snapshot_name_is_a_prefix_and_twelve_hex_digits() -> None:
    assert re.fullmatch(r"raksa-sandbox-[0-9a-f]{12}", snapshot_name())


def test_the_same_files_give_the_same_name(context: Path) -> None:
    assert snapshot_name(context) == snapshot_name()


def test_the_name_covers_every_file_the_dockerfile_copies() -> None:
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")
    copied = re.findall(r"^COPY\s+(\S+)", dockerfile, re.MULTILINE)

    assert {DOCKERFILE.name, *copied} == set(SNAPSHOT_FILES)


@pytest.mark.parametrize("name", SNAPSHOT_FILES)
def test_a_change_to_any_file_gives_a_new_name(context: Path, name: str) -> None:
    with (context / name).open("ab") as handle:
        handle.write(b"\n")

    assert snapshot_name(context) != snapshot_name()


@pytest.mark.parametrize(
    ("constant", "value"),
    [
        ("EXTRA_COMMANDS", ("USER 1000:1000",)),
        ("ENTRYPOINT", ("sleep", "1")),
        ("CPU_CORES", 2),
        ("MEMORY_GIB", 4),
        ("DISK_GIB", 4),
    ],
)
def test_a_change_to_the_recipe_gives_a_new_name(
    monkeypatch: pytest.MonkeyPatch, constant: str, value: object
) -> None:
    before = snapshot_name()
    monkeypatch.setattr(f"raksa_core.sandbox.snapshot.{constant}", value)

    assert snapshot_name() != before


# --- the build ---------------------------------------------------------------


class FakeSnapshots:
    """The snapshot service of the SDK, without a network."""

    def __init__(
        self, state: str | None, built_state: str = "active", later: tuple[str, ...] = ()
    ) -> None:
        self.state = state
        self.later = list(later)
        self.built_state = built_state
        self.reads = 0
        self.created: list[Any] = []
        self.activated: list[str] = []

    def get(self, name: str) -> SimpleNamespace:
        if self.state is None:
            raise DaytonaNotFoundError(f"{name} not found")
        answer = SimpleNamespace(state=self.state)
        if self.reads and self.later:
            answer.state = self.state = self.later.pop(0)
        self.reads += 1
        return answer

    def create(self, params: Any, *, on_logs: Any) -> SimpleNamespace:
        self.created.append(params)
        return SimpleNamespace(state=self.built_state)

    def activate(self, name: str) -> SimpleNamespace:
        self.activated.append(name)
        if self.later:
            self.state = self.built_state
        return SimpleNamespace(state=self.built_state)


def _client(snapshots: FakeSnapshots) -> SimpleNamespace:
    return SimpleNamespace(snapshot=snapshots)


def test_the_build_uses_the_dockerfile_and_ends_as_root() -> None:
    params = snapshot_params()

    assert params.name == snapshot_name()
    assert not isinstance(params.image, str)
    built = params.image.dockerfile()
    assert built.startswith(DOCKERFILE.read_text(encoding="utf-8"))
    assert re.findall(r"^USER\s+(\S+)", built, re.MULTILINE)[-1] == "root"
    assert params.entrypoint == ["sleep", "infinity"]
    assert params.resources is not None
    assert (params.resources.cpu, params.resources.memory, params.resources.disk) == (1, 2, 3)


def test_a_missing_snapshot_is_built_once() -> None:
    snapshots = FakeSnapshots(state=None)

    assert build_snapshot(_client(snapshots), lambda _: None) == snapshot_name()
    assert [params.name for params in snapshots.created] == [snapshot_name()]


def test_a_snapshot_that_is_ready_is_not_built_again() -> None:
    snapshots = FakeSnapshots(state="active")

    build_snapshot(_client(snapshots), lambda _: None)

    assert snapshots.created == []
    assert snapshots.activated == []


def test_a_snapshot_that_sleeps_is_activated_and_not_built_again() -> None:
    snapshots = FakeSnapshots(state="inactive")

    assert build_snapshot(_client(snapshots), lambda _: None) == snapshot_name()
    assert snapshots.activated == [snapshot_name()]
    assert snapshots.created == []


@pytest.mark.parametrize("state", ["inactive", "building"])
def test_the_build_waits_for_a_snapshot_that_is_on_its_way(
    monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    monkeypatch.setattr(daytona_template, "POLL_INTERVAL", 0)
    snapshots = FakeSnapshots(state, "pending", later=("pulling", "active"))

    assert build_snapshot(_client(snapshots), lambda _: None) == snapshot_name()
    assert snapshots.later == []
    assert snapshots.created == []


def test_a_snapshot_that_fails_on_its_way_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(daytona_template, "POLL_INTERVAL", 0)
    snapshots = FakeSnapshots("inactive", "pending", later=("error",))

    with pytest.raises(SnapshotBuildError, match="delete it"):
        build_snapshot(_client(snapshots), lambda _: None)


def test_the_wait_ends_and_does_not_advise_to_delete(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(daytona_template, "WAIT_LIMIT", 0)

    with pytest.raises(SnapshotBuildError, match="run this command again") as caught:
        build_snapshot(_client(FakeSnapshots("inactive", "pending")), lambda _: None)
    assert "delete" not in str(caught.value)


@pytest.mark.parametrize(
    ("state", "built"), [("build_failed", "active"), (None, "error"), ("inactive", "error")]
)
def test_a_snapshot_that_is_not_active_is_an_error(state: str | None, built: str) -> None:
    with pytest.raises(SnapshotBuildError, match=snapshot_name()):
        build_snapshot(_client(FakeSnapshots(state, built)), lambda _: None)


def test_the_build_needs_an_api_key(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    settings = Settings(_env_file=None, daytona_api_key="")
    monkeypatch.setattr(daytona_template, "get_settings", lambda: settings)

    assert daytona_template.main() == 1
    assert "DAYTONA_API_KEY" in capsys.readouterr().err


def test_a_failed_build_is_reported_without_the_api_key(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    key = "dtn-test-5b1e-do-not-leak"

    class FailingSnapshots(FakeSnapshots):
        def get(self, name: str) -> SimpleNamespace:
            raise DaytonaError(f"the key {key} was refused")

    class FakeDaytona:
        def __init__(self, config: Any) -> None:
            assert config.api_key == key
            self.v0 = _client(FailingSnapshots(state=None))

        def __enter__(self) -> "FakeDaytona":
            return self

        def __exit__(self, *_: object) -> None:
            return None

    monkeypatch.setattr("daytona.Daytona", FakeDaytona)
    settings = Settings(_env_file=None, daytona_api_key=key)
    monkeypatch.setattr(daytona_template, "get_settings", lambda: settings)

    assert daytona_template.main() == 1
    captured = capsys.readouterr()
    assert "[REDACTED]" in captured.err
    assert key not in captured.out + captured.err
