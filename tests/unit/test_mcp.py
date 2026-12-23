"""Tests for the read-only MCP server and its workspace boundary."""

from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client
from fastmcp.client.client import CallToolResult
from mcp.types import TextContent
from typer.testing import CliRunner

from raksa_cli.main import app as cli_app
from raksa_core.schemas import DependencyCheckResult, PackageStatus, StaticScanResult
from raksa_mcp import server as mcp_server
from raksa_mcp.server import create_server, resolve_workspace

APP = """\
from fastapi import FastAPI

app = FastAPI()


@app.get("/items/{item_id}")
def read_item(item_id: int):
    return {"item_id": item_id}
"""


def _write(path: Path, content: str = APP) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _error_text(result: CallToolResult) -> str:
    assert result.is_error
    block = result.content[0]
    assert isinstance(block, TextContent)
    return block.text


def _structured(result: CallToolResult) -> dict[str, Any]:
    assert not result.is_error
    assert result.structured_content is not None
    return result.structured_content


async def test_exposes_exactly_the_two_tools_and_both_are_read_only(
    tmp_path: Path,
) -> None:
    server = create_server(tmp_path)

    async with Client(server) as client:
        tools = await client.list_tools()

    assert sorted(tool.name for tool in tools) == [
        "raksa_check_dependencies",
        "raksa_scan_file",
    ]
    assert all(tool.annotations is not None for tool in tools)
    assert all(tool.annotations.read_only_hint is True for tool in tools if tool.annotations)


async def test_scan_file_returns_a_static_scan_result(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    _write(workspace / "app.py")
    server = create_server(workspace)

    async with Client(server) as client:
        result = await client.call_tool("raksa_scan_file", {"path": "app.py"})

    scan = StaticScanResult.model_validate(_structured(result))
    assert [endpoint.path for endpoint in scan.endpoints] == ["/items/{item_id}"]
    assert scan.endpoints[0].file == "app.py"
    assert result.data is not None


async def test_check_dependencies_returns_a_dependency_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = tmp_path / "ws"
    manifest = _write(workspace / "requirements.txt", "requests\n")
    seen: list[Path] = []
    expected = DependencyCheckResult(packages=[PackageStatus(name="requests", status="VERIFIED")])

    async def fake_check(manifest_path: Path) -> DependencyCheckResult:
        seen.append(manifest_path)
        return expected

    monkeypatch.setattr(mcp_server, "check_dependencies", fake_check)
    server = create_server(workspace)

    async with Client(server) as client:
        result = await client.call_tool(
            "raksa_check_dependencies", {"manifest_path": "requirements.txt"}
        )

    assert DependencyCheckResult.model_validate(_structured(result)) == expected
    assert seen == [manifest.resolve()]


@pytest.mark.parametrize(
    ("tool_name", "argument"),
    [
        ("raksa_scan_file", "path"),
        ("raksa_check_dependencies", "manifest_path"),
    ],
)
@pytest.mark.parametrize("escape", ["traversal", "absolute", "symlink"])
async def test_a_path_outside_the_workspace_is_refused_before_reading(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    tool_name: str,
    argument: str,
    escape: str,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    file_text = "SECRET_FILE_CONTENT_DO_NOT_ECHO"
    outside = _write(tmp_path / "outside.py", file_text)
    link = workspace / "escape.py"
    link.symlink_to(outside)
    requests = {
        "traversal": "../outside.py",
        "absolute": str(outside),
        "symlink": "escape.py",
    }
    read_calls: list[object] = []

    def spy_load(*args: object, **kwargs: object) -> object:
        read_calls.append((args, kwargs))
        raise AssertionError("the file was read before the path was checked")

    async def spy_check(*args: object, **kwargs: object) -> object:
        read_calls.append((args, kwargs))
        raise AssertionError("the manifest was read before the path was checked")

    monkeypatch.setattr(mcp_server, "load_target", spy_load)
    monkeypatch.setattr(mcp_server, "check_dependencies", spy_check)
    server = create_server(workspace)

    async with Client(server) as client:
        result = await client.call_tool(
            tool_name, {argument: requests[escape]}, raise_on_error=False
        )

    text = _error_text(result)
    assert "outside the workspace" in text
    assert "Pass a path inside the workspace." in text
    assert file_text not in text
    assert read_calls == []


async def test_a_symlink_that_stays_inside_the_workspace_is_allowed(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws"
    real = _write(workspace / "app.py")
    (workspace / "link.py").symlink_to(real)
    server = create_server(workspace)

    async with Client(server) as client:
        result = await client.call_tool("raksa_scan_file", {"path": "link.py"})

    assert StaticScanResult.model_validate(_structured(result)).endpoints


async def test_a_missing_path_tells_the_agent_what_to_do(tmp_path: Path) -> None:
    server = create_server(tmp_path)

    async with Client(server) as client:
        result = await client.call_tool(
            "raksa_scan_file", {"path": "missing.py"}, raise_on_error=False
        )

    text = _error_text(result)
    assert "does not exist inside the workspace" in text
    assert "Pass a path to an existing file or directory" in text


def test_workspace_comes_from_the_flag_then_the_env_then_the_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    explicit = tmp_path / "explicit"
    from_env = tmp_path / "from-env"
    cwd = tmp_path / "cwd"
    for directory in (explicit, from_env, cwd):
        directory.mkdir()

    monkeypatch.setenv("RAKSA_WORKSPACE_ROOT", str(from_env))
    assert resolve_workspace(explicit) == explicit.resolve()
    assert resolve_workspace() == from_env.resolve()

    monkeypatch.setenv("RAKSA_WORKSPACE_ROOT", "")
    monkeypatch.chdir(cwd)
    assert resolve_workspace() == cwd.resolve()

    monkeypatch.delenv("RAKSA_WORKSPACE_ROOT", raising=False)
    assert resolve_workspace() == cwd.resolve()


async def test_the_workspace_is_resolved_once_when_the_server_starts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.mkdir()
    target = _write(second / "app.py")
    _write(first / "other.py")
    link = tmp_path / "link"
    link.symlink_to(first, target_is_directory=True)
    monkeypatch.setenv("RAKSA_WORKSPACE_ROOT", str(link))

    assert resolve_workspace() == first.resolve()

    server = create_server()
    monkeypatch.setenv("RAKSA_WORKSPACE_ROOT", str(second))

    async with Client(server) as client:
        allowed = await client.call_tool("raksa_scan_file", {"path": "other.py"})
        refused = await client.call_tool(
            "raksa_scan_file", {"path": str(target)}, raise_on_error=False
        )

    assert StaticScanResult.model_validate(_structured(allowed)).endpoints
    assert f"outside the workspace {first.resolve()}" in _error_text(refused)


def test_cli_mcp_passes_the_workspace_to_the_stdio_server(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    seen: list[Path] = []

    def fake_serve(root: Path | str | None = None) -> bool:
        assert root is not None
        seen.append(Path(root))
        return True

    monkeypatch.setattr(mcp_server, "serve_stdio", fake_serve)

    result = CliRunner().invoke(cli_app, ["mcp", "--workspace", str(workspace)])

    assert result.exit_code == 0
    assert seen == [workspace.resolve()]


def test_cli_mcp_reports_nothing_checked_when_no_tool_ran(tmp_path: Path) -> None:
    result = CliRunner().invoke(cli_app, ["mcp", "--workspace", str(tmp_path)])

    assert result.exit_code == 2
    assert "nothing was checked" in result.stderr
    assert result.stdout == ""


def test_cli_mcp_refuses_a_workspace_that_is_not_a_directory(tmp_path: Path) -> None:
    missing = tmp_path / "missing"

    result = CliRunner().invoke(cli_app, ["mcp", "--workspace", str(missing)])

    assert result.exit_code == 2
    assert "is not a directory" in result.stderr
    assert result.stdout == ""
