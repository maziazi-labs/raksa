"""Route extraction resolves prefixes across files and never drops a route."""

import logging
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from raksa_core.recon.routes import extract_routes
from raksa_core.schemas import EndpointInfo


def _by_path(endpoints: list[EndpointInfo]) -> dict[str, EndpointInfo]:
    return {endpoint.path: endpoint for endpoint in endpoints}


@contextmanager
def _captured_recon_logs() -> Iterator[list[logging.LogRecord]]:
    """Capture the recon logger directly: another test may set propagate=False."""
    logger = logging.getLogger("raksa.core.recon")
    records: list[logging.LogRecord] = []

    class _Capture(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record)

    handler = _Capture()
    logger.addHandler(handler)
    previous_level = logger.level
    logger.setLevel(logging.WARNING)
    try:
        yield records
    finally:
        logger.removeHandler(handler)
        logger.setLevel(previous_level)


def test_every_http_decorator_is_recognised() -> None:
    files = {
        "main.py": """
from fastapi import FastAPI

app = FastAPI()

@app.get("/get")
def get_item() -> None: ...

@app.post("/post")
def post_item() -> None: ...

@app.put("/put")
def put_item() -> None: ...

@app.patch("/patch")
def patch_item() -> None: ...

@app.delete("/delete")
def delete_item() -> None: ...

@app.head("/head")
def head_item() -> None: ...

@app.options("/options")
def options_item() -> None: ...
""",
    }
    endpoints = extract_routes(files)
    assert {e.path: e.method for e in endpoints} == {
        "/get": "GET",
        "/post": "POST",
        "/put": "PUT",
        "/patch": "PATCH",
        "/delete": "DELETE",
        "/head": "HEAD",
        "/options": "OPTIONS",
    }
    assert all(e.file == "main.py" for e in endpoints)


def test_nested_routers_across_two_files_resolve_their_prefixes() -> None:
    files = {
        "users.py": """
from fastapi import APIRouter

router = APIRouter(prefix="/users")

@router.get("/")
def list_users() -> None: ...

@router.get("/{user_id}")
def get_user(user_id: int) -> None: ...
""",
        "main.py": """
from fastapi import FastAPI

from users import router

app = FastAPI()
app.include_router(router, prefix="/api")
""",
    }
    endpoints = _by_path(extract_routes(files))
    assert set(endpoints) == {"/api/users/", "/api/users/{user_id}"}
    assert endpoints["/api/users/{user_id}"].handler == "get_user"
    assert endpoints["/api/users/{user_id}"].params == ["user_id"]


def test_router_included_without_a_prefix_keeps_its_own() -> None:
    files = {
        "items.py": """
from fastapi import APIRouter

router = APIRouter(prefix="/items")

@router.get("/")
def list_items() -> None: ...
""",
        "main.py": """
from fastapi import FastAPI

from items import router

app = FastAPI()
app.include_router(router)
""",
    }
    endpoints = extract_routes(files)
    assert [e.path for e in endpoints] == ["/items/"]


def test_api_route_with_two_methods_yields_one_endpoint_per_method() -> None:
    files = {
        "main.py": """
from fastapi import FastAPI

app = FastAPI()

@app.api_route("/thing", methods=["GET", "POST"])
def thing() -> None: ...
""",
    }
    endpoints = extract_routes(files)
    assert [(e.path, e.method) for e in endpoints] == [("/thing", "GET"), ("/thing", "POST")]


def test_add_api_route_is_recognised() -> None:
    files = {
        "main.py": """
from fastapi import FastAPI

app = FastAPI()

async def handler() -> None: ...

app.add_api_route("/added", handler, methods=["DELETE"])
""",
    }
    endpoints = extract_routes(files)
    assert len(endpoints) == 1
    assert endpoints[0].path == "/added"
    assert endpoints[0].method == "DELETE"
    assert endpoints[0].handler == "handler"


def test_a_dynamic_path_is_reported_and_never_dropped() -> None:
    files = {
        "main.py": """
from fastapi import FastAPI

app = FastAPI()
prefix = "/tenants"

@app.get(prefix + "/{id}")
def get_tenant(id: int) -> None: ...
""",
    }
    endpoints = extract_routes(files)
    assert len(endpoints) == 1
    assert endpoints[0].path == "<dynamic>"
    assert endpoints[0].handler == "get_tenant"


def test_params_collect_path_query_and_body_names() -> None:
    files = {
        "main.py": """
from fastapi import FastAPI

app = FastAPI()

@app.put("/{invoice_id}")
def update(invoice_id: int, dry_run: bool = False, payload: dict = None) -> None: ...
""",
    }
    endpoints = extract_routes(files)
    assert endpoints[0].params == ["invoice_id", "dry_run", "payload"]


def test_a_syntax_error_is_a_finding_and_does_not_crash_the_scan() -> None:
    files = {
        "broken.py": "x = 1\ndef oops(:\n    pass\n",
        "main.py": """
from fastapi import FastAPI

app = FastAPI()

@app.get("/ok")
def ok() -> None: ...
""",
    }
    with _captured_recon_logs() as records:
        endpoints = extract_routes(files)
    assert [e.path for e in endpoints] == ["/ok"]
    assert any("broken.py" in record.getMessage() for record in records)
    assert any("line 2" in record.getMessage() for record in records)


def test_an_empty_bundle_returns_no_endpoints() -> None:
    assert extract_routes({"main.py": "x = 1\n"}) == []


def test_include_router_resolves_a_dotted_child_and_an_import_alias() -> None:
    files = {
        "users.py": """
from fastapi import APIRouter

router = APIRouter(prefix="/users")

@router.get("/")
def list_users() -> None: ...
""",
        "main.py": """
import users
from fastapi import FastAPI
from users import router as users_router

app = FastAPI()
app.include_router(users_router, prefix="/api")
app.include_router(users.router, prefix="/v2")
""",
    }
    endpoints = _by_path(extract_routes(files))
    assert set(endpoints) == {"/api/users/", "/v2/users/"}


def test_missing_methods_default_to_get() -> None:
    files = {
        "main.py": """
from fastapi import FastAPI

app = FastAPI()

@app.api_route("/no-methods")
def no_methods() -> None: ...

async def other() -> None: ...

app.add_api_route("/added-no-methods", other)
""",
    }
    endpoints = extract_routes(files)
    assert {e.path: e.method for e in endpoints} == {
        "/no-methods": "GET",
        "/added-no-methods": "GET",
    }


def test_non_constant_methods_are_dynamic_and_warned() -> None:
    files = {
        "main.py": """
from fastapi import FastAPI

app = FastAPI()
METHODS = ["POST"]

@app.api_route("/x", methods=METHODS)
def x() -> None: ...
""",
    }
    with _captured_recon_logs() as records:
        endpoints = extract_routes(files)
    assert len(endpoints) == 1
    assert endpoints[0].method == "<dynamic>"
    assert any("main.py" in record.getMessage() for record in records)


def test_path_and_endpoint_keywords_are_read() -> None:
    files = {
        "main.py": """
from fastapi import FastAPI

app = FastAPI()

@app.get(path="/keyword")
def keyword_route() -> None: ...

async def handler() -> None: ...

app.add_api_route(path="/kw-added", endpoint=handler, methods=["POST"])
""",
    }
    endpoints = _by_path(extract_routes(files))
    assert set(endpoints) == {"/keyword", "/kw-added"}
    assert endpoints["/kw-added"].method == "POST"
    assert endpoints["/kw-added"].handler == "handler"


def test_methods_are_uppercased() -> None:
    files = {
        "main.py": """
from fastapi import FastAPI

app = FastAPI()

@app.api_route("/x", methods=["get", "POST"])
def x() -> None: ...
""",
    }
    endpoints = extract_routes(files)
    assert [e.method for e in endpoints] == ["GET", "POST"]


def test_request_and_dependency_parameters_are_not_route_params() -> None:
    files = {
        "main.py": """
from fastapi import Depends, FastAPI, Request
from typing import Annotated

app = FastAPI()

def get_token() -> str: ...

@app.get("/me")
def me(
    request: Request,
    token: str = Depends(get_token),
    page: Annotated[int, Depends(get_token)] = 1,
    q: str = "",
) -> None: ...
""",
    }
    endpoints = extract_routes(files)
    assert endpoints[0].params == ["q"]


def test_non_python_files_are_skipped_without_a_syntax_warning() -> None:
    files = {
        "README.md": "# Demo\n\n```python\nnot valid python here(\n",
        "app/static/app.js": "const x = {a: 1};\nfunction f( {\n",
        "main.py": """
from fastapi import FastAPI

app = FastAPI()

@app.get("/health")
def health() -> None: ...
""",
    }
    with _captured_recon_logs() as records:
        endpoints = extract_routes(files)
    assert [e.path for e in endpoints] == ["/health"]
    assert not any("syntax error" in record.getMessage() for record in records)


def test_check_on_a_bundle_with_readme_prints_no_syntax_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from typer.testing import CliRunner

    from raksa_cli import main
    from raksa_cli.main import app
    from raksa_core.schemas import DependencyCheckResult

    async def fake(manifest: Path) -> DependencyCheckResult:
        return DependencyCheckResult()

    monkeypatch.setattr(main, "_check_dependencies", fake)
    (tmp_path / "README.md").write_text("# Demo\n\n```python\nnot valid python here(\n")
    (tmp_path / "main.py").write_text("from fastapi import FastAPI\n\napp = FastAPI()\n")

    with _captured_recon_logs() as records:
        result = CliRunner().invoke(app, ["check", str(tmp_path)])

    assert result.exit_code == 0
    assert not any("syntax error" in record.getMessage() for record in records)
    assert "syntax error" not in result.stdout
    assert "syntax error" not in result.stderr
