"""The E2B template installs the allowlist and holds no secrets.

The shared contract of the issue: the package list equals the import allowlist
in ``raksa_core/recon/imports.py``, and one dependency list is shared by the
E2B and Docker sandbox images.
"""

import re
from pathlib import Path

from raksa_core.recon.imports import sandbox_requirements
from raksa_core.sandbox.e2b_template import TEMPLATE_NAME

SANDBOX_DIR = Path(__file__).resolve().parents[3] / "raksa_core" / "sandbox"
DOCKERFILE = SANDBOX_DIR / "e2b.Dockerfile"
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


def test_the_docs_name_the_build_command_and_the_template_alias() -> None:
    docs = SELF_HOSTING_DOC.read_text(encoding="utf-8")

    assert TEMPLATE_NAME == "raksa-sandbox"
    assert f"e2b template create {TEMPLATE_NAME}" in docs
    assert "raksa_core/sandbox/e2b.Dockerfile" in docs
    assert "raksa_core/sandbox/requirements.txt" in docs
    assert "E2B_API_KEY" in docs
