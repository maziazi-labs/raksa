"""Tests for the dependency manifest parser."""

from pathlib import Path

import pytest

from raksa_core.deps.manifest import (
    ManifestError,
    parse_manifests,
    parse_pyproject,
    parse_requirements,
)


def _write(directory: Path, name: str, content: str) -> Path:
    path = directory / name
    path.write_text(content, encoding="utf-8")
    return path


def test_a_plain_requirement_is_a_package(tmp_path: Path) -> None:
    path = _write(tmp_path, "requirements.txt", "requests\n")

    result = parse_requirements(path)

    assert result.packages == ["requests"]
    assert result.skipped == []


def test_a_version_an_extra_a_marker_and_a_hash_keep_the_name(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "requirements.txt",
        "\n".join(
            [
                "fastapi==0.121.0",
                "uvicorn[standard]>=0.38",
                'httpx ; python_version >= "3.12"',
                "pydantic==2.12 --hash=sha256:abcdef",
                "typer~=0.20",
            ]
        ),
    )

    result = parse_requirements(path)

    assert result.packages == ["fastapi", "httpx", "pydantic", "typer", "uvicorn"]


def test_names_are_normalised_the_way_pep_503_asks_for(tmp_path: Path) -> None:
    path = _write(tmp_path, "requirements.txt", "Foo.Bar\nfoo_bar\nfoo-bar\n")

    result = parse_requirements(path)

    assert result.packages == ["foo-bar"]


def test_a_comment_and_a_blank_line_are_ignored(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "requirements.txt",
        "# a comment\n\nrequests  # the same line\n",
    )

    result = parse_requirements(path)

    assert result.packages == ["requests"]


def test_an_editable_entry_is_skipped(tmp_path: Path) -> None:
    path = _write(tmp_path, "requirements.txt", "-e ./libs/Local_Pkg\n")

    result = parse_requirements(path)

    assert result.packages == []
    assert [(entry.name, entry.kind) for entry in result.skipped] == [("local-pkg", "editable")]


def test_a_vcs_entry_is_skipped(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "requirements.txt",
        "git+https://github.com/example/repo.git@v1.2.3#egg=repo\n",
    )

    result = parse_requirements(path)

    assert result.packages == []
    assert [(entry.name, entry.kind) for entry in result.skipped] == [("repo", "vcs")]


def test_a_url_entry_is_skipped(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "requirements.txt",
        "https://example.com/packages/demo-1.0.tar.gz\n",
    )

    result = parse_requirements(path)

    assert result.packages == []
    assert [(entry.name, entry.kind) for entry in result.skipped] == [("demo", "url")]


def test_a_local_entry_is_skipped(tmp_path: Path) -> None:
    path = _write(tmp_path, "requirements.txt", "./libs/demo\n")

    result = parse_requirements(path)

    assert result.packages == []
    assert [(entry.name, entry.kind) for entry in result.skipped] == [("demo", "local")]


def test_a_direct_reference_is_skipped(tmp_path: Path) -> None:
    path = _write(tmp_path, "requirements.txt", "demo @ https://example.com/demo-1.0.whl\n")

    result = parse_requirements(path)

    assert result.packages == []
    assert [(entry.name, entry.kind) for entry in result.skipped] == [("demo", "url")]


def test_an_included_file_inside_the_workspace_is_read(tmp_path: Path) -> None:
    _write(tmp_path, "base.txt", "requests\n")
    path = _write(tmp_path, "requirements.txt", "-r base.txt\n")

    result = parse_requirements(path)

    assert result.packages == ["requests"]
    assert result.ignored_includes == []


def test_an_include_outside_the_workspace_is_never_read(tmp_path: Path) -> None:
    outside = tmp_path.parent / "outside.txt"
    outside.write_text("secret-package\n", encoding="utf-8")
    path = _write(tmp_path, "requirements.txt", "-r ../../etc/passwd\n")

    result = parse_requirements(path)

    assert result.packages == []
    assert result.ignored_includes == ["../../etc/passwd"]
    assert outside.read_text(encoding="utf-8") == "secret-package\n"


def test_an_absolute_include_outside_the_workspace_is_never_read(tmp_path: Path) -> None:
    path = _write(tmp_path, "requirements.txt", "-r /etc/passwd\n")

    result = parse_requirements(path)

    assert result.packages == []
    assert result.ignored_includes == ["/etc/passwd"]


def test_two_files_that_include_each_other_do_not_loop(tmp_path: Path) -> None:
    _write(tmp_path, "a.txt", "-r b.txt\n")
    path = _write(tmp_path, "b.txt", "-r a.txt\nrequests\n")

    result = parse_requirements(path)

    assert result.packages == ["requests"]


def test_a_constraint_file_is_read(tmp_path: Path) -> None:
    _write(tmp_path, "constraints.txt", "requests==2.32.0\n")
    path = _write(tmp_path, "requirements.txt", "-c constraints.txt\n")

    result = parse_requirements(path)

    assert result.packages == ["requests"]


def test_the_options_of_a_requirements_file_name_no_package(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "requirements.txt",
        "--index-url https://example.com/simple\n--find-links ./wheels\n",
    )

    result = parse_requirements(path)

    assert result.packages == []
    assert result.skipped == []


def test_pyproject_reads_the_project_dependencies(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "pyproject.toml",
        "\n".join(
            [
                "[project]",
                'name = "demo"',
                'dependencies = ["fastapi>=0.121", "httpx ; python_version >= \'3.12\'"]',
                "",
                "[project.optional-dependencies]",
                'gate = ["openai>=2.8"]',
                "",
                "[dependency-groups]",
                'dev = ["pytest>=9", {include-group = "gate"}]',
            ]
        ),
    )

    result = parse_pyproject(path)

    assert result.packages == ["fastapi", "httpx", "openai", "pytest"]


def test_pyproject_reads_the_poetry_tables(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "pyproject.toml",
        "\n".join(
            [
                "[tool.poetry.dependencies]",
                'python = "^3.12"',
                'fastapi = "^0.121"',
                'httpx = { version = "^0.28", optional = true }',
                'mydep = { git = "https://github.com/example/demo.git" }',
                'other = { url = "https://example.com/other.tar.gz" }',
                'localdep = { path = "../other" }',
                "",
                "[tool.poetry.group.dev.dependencies]",
                'pytest = "^9"',
            ]
        ),
    )

    result = parse_pyproject(path)

    assert result.packages == ["fastapi", "httpx", "pytest"]
    assert [(entry.name, entry.kind) for entry in result.skipped] == [
        ("localdep", "local"),
        ("other", "url"),
        ("mydep", "vcs"),
    ]


def test_a_pyproject_that_is_not_valid_toml_is_an_error(tmp_path: Path) -> None:
    path = _write(tmp_path, "pyproject.toml", "[project\nname = 'demo'\n")

    with pytest.raises(ManifestError) as error:
        parse_pyproject(path)

    assert "pyproject.toml" in str(error.value)


def test_every_manifest_of_the_workspace_is_read(tmp_path: Path) -> None:
    _write(tmp_path, "pyproject.toml", '[project]\ndependencies = ["fastapi"]\n')
    _write(tmp_path, "requirements.txt", "requests\n")
    _write(tmp_path, "requirements-dev.txt", "pytest\n")

    result = parse_manifests(tmp_path)

    assert result.packages == ["fastapi", "pytest", "requests"]


def test_a_workspace_without_a_manifest_has_no_package(tmp_path: Path) -> None:
    result = parse_manifests(tmp_path)

    assert result.packages == []
    assert result.skipped == []


def test_the_result_is_stable(tmp_path: Path) -> None:
    _write(tmp_path, "pyproject.toml", '[project]\ndependencies = ["fastapi", "httpx"]\n')
    _write(tmp_path, "requirements.txt", "requests\n")

    first = parse_manifests(tmp_path)
    second = parse_manifests(tmp_path)

    assert first == second


def test_a_backslash_continuation_joins_hash_and_marker_lines(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "requirements.txt",
        "\n".join(
            [
                "pydantic==2.12 \\",
                "    --hash=sha256:aa \\",
                "    --hash=sha256:bb",
                "httpx>=0.28 \\",
                "    ; python_version >= '3.12'",
            ]
        ),
    )

    result = parse_requirements(path)

    assert result.packages == ["httpx", "pydantic"]
    assert result.skipped == []


def test_a_utf8_bom_does_not_hide_the_first_package(tmp_path: Path) -> None:
    requirements = _write(tmp_path, "requirements.txt", "fastapi\nrequests\n")
    requirements.write_bytes(b"\xef\xbb\xbf" + requirements.read_bytes())
    pyproject = _write(tmp_path, "pyproject.toml", '[project]\ndependencies = ["httpx"]\n')
    pyproject.write_bytes(b"\xef\xbb\xbf" + pyproject.read_bytes())

    result = parse_manifests(tmp_path)

    assert result.packages == ["fastapi", "httpx", "requests"]


def test_a_symlink_leaving_the_workspace_is_never_read(tmp_path: Path) -> None:
    outside = tmp_path.parent / "outside-requirements.txt"
    outside.write_text("leaked-package\n", encoding="utf-8")
    (tmp_path / "requirements.txt").symlink_to(outside)
    outside_pyproject = tmp_path.parent / "outside-pyproject.toml"
    outside_pyproject.write_text('[project]\ndependencies = ["leaked-too"]\n', encoding="utf-8")
    (tmp_path / "pyproject.toml").symlink_to(outside_pyproject)

    result = parse_manifests(tmp_path)

    assert result.packages == []
    assert result.ignored_includes == ["pyproject.toml", "requirements.txt"]


def test_an_editable_dot_names_the_manifest_directory(tmp_path: Path) -> None:
    path = _write(tmp_path, "requirements.txt", "-e .\n.\n")

    result = parse_requirements(path)

    assert result.packages == []
    assert [(entry.name, entry.kind) for entry in result.skipped] == [
        (tmp_path.name.lower().replace("_", "-"), "editable")
    ]


def test_a_missing_include_is_recorded(tmp_path: Path) -> None:
    path = _write(tmp_path, "requirements.txt", "-r nope.txt\n")

    result = parse_requirements(path)

    assert result.packages == []
    assert result.ignored_includes == ["nope.txt"]


def test_prose_lines_name_no_package(tmp_path: Path) -> None:
    path = _write(tmp_path, "requirements.txt", "weird line here\n???\n")

    result = parse_requirements(path)

    assert result.packages == []
    assert result.skipped == []


def _swap_symlink_after_containment_check(
    monkeypatch: pytest.MonkeyPatch, path: Path, outside: Path
) -> None:
    """Point ``path`` at ``outside`` right after its first ``resolve``.

    The first resolve returns the inside target, so the containment check sees
    a file inside the workspace while the next open of the symlink would reach
    the outside file.
    """
    original_resolve = Path.resolve
    swapped = False

    def resolve(self: Path, strict: bool = False) -> Path:
        nonlocal swapped
        resolved = original_resolve(self, strict)
        if self == path and not swapped:
            swapped = True
            path.unlink()
            path.symlink_to(outside)
        return resolved

    monkeypatch.setattr(Path, "resolve", resolve)


def test_a_pyproject_symlink_swapped_after_the_check_is_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    inside = _write(tmp_path, "inside.toml", '[project]\ndependencies = ["inside-pkg"]\n')
    path = tmp_path / "pyproject.toml"
    path.symlink_to(inside)
    outside = tmp_path.parent / "outside-swapped.toml"
    outside.write_text('[project]\ndependencies = ["leaked-pkg"]\n', encoding="utf-8")
    _swap_symlink_after_containment_check(monkeypatch, path, outside)

    result = parse_pyproject(path)

    assert result.packages == ["inside-pkg"]


def test_a_requirements_symlink_swapped_after_the_check_is_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    inside = _write(tmp_path, "inside.txt", "inside-pkg\n")
    path = tmp_path / "requirements.txt"
    path.symlink_to(inside)
    outside = tmp_path.parent / "outside-swapped.txt"
    outside.write_text("leaked-pkg\n", encoding="utf-8")
    _swap_symlink_after_containment_check(monkeypatch, path, outside)

    result = parse_requirements(path)

    assert result.packages == ["inside-pkg"]
