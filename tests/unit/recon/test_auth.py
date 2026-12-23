"""Authentication dependencies are resolved from the AST, one level deep."""

from raksa_core.recon.auth import extract_auth_dependencies
from raksa_core.recon.routes import extract_routes
from raksa_core.schemas import EndpointInfo


def _deps(source: str) -> list[str]:
    files = {"main.py": source}
    endpoints = extract_auth_dependencies(files)
    assert len(endpoints) == 1
    return endpoints[0].auth_dependencies


def test_depends_and_security_in_parameters() -> None:
    source = """
from fastapi import APIRouter, Cookie, Depends, FastAPI, Header, Security

app = FastAPI()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

@app.get("/me")
def me(
    token: str = Depends(oauth2_scheme),
    session: str = Cookie(),
    key: str = Security(APIKeyHeader(name="X-API-Key")),
) -> None: ...
"""
    assert _deps(source) == ["bearer", "cookie:session", "header:X-API-Key"]


def test_annotated_dependencies_and_named_aliases() -> None:
    source = """
from fastapi import Depends, FastAPI, Header
from typing import Annotated

app = FastAPI()
CurrentUser = Annotated[str, Depends(get_current_user)]

def get_current_user(session: Annotated[str, Cookie()]) -> str: ...

@app.get("/me")
def me(
    user: CurrentUser,
    key: Annotated[str, Header(alias="X-API-Key")],
) -> None: ...
"""
    assert _deps(source) == ["cookie:session", "header:X-API-Key"]


def test_header_underscores_become_hyphens_but_cookie_names_do_not() -> None:
    source = """
from fastapi import Cookie, Depends, FastAPI, Header

app = FastAPI()

def get_user(x_api_key: str = Header()) -> str: ...

@app.get("/me")
def me(
    user: str = Depends(get_user),
    x_token: str = Header(convert_underscores=False),
    session_id: str = Cookie(),
) -> None: ...
"""
    assert _deps(source) == ["cookie:session_id", "header:x-api-key", "header:x_token"]


def test_decorator_dependencies() -> None:
    source = """
from fastapi import Depends, FastAPI, Security

app = FastAPI()

def get_user(session: str = Cookie()) -> str: ...

@app.get("/me", dependencies=[Depends(get_user)])
def me() -> None: ...

app.add_api_route(
    "/other",
    lambda: None,
    methods=["POST"],
    dependencies=[Security(APIKeyCookie(name="sid"))],
)
"""
    files = {"main.py": source}
    endpoints = {e.path: e.auth_dependencies for e in extract_auth_dependencies(files)}
    assert endpoints == {"/me": ["cookie:session"], "/other": ["cookie:sid"]}


def test_router_dependencies_and_inherited_include_dependencies() -> None:
    source = """
from fastapi import APIRouter, Depends, FastAPI, Security

app = FastAPI()
api = APIRouter(prefix="/api")
router = APIRouter(dependencies=[Depends(get_user)])

def get_user(session: str = Cookie()) -> str: ...

@router.get("/me")
def me() -> None: ...

api.include_router(router, dependencies=[Security(APIKeyHeader(name="X-Key"))])
app.include_router(api)
"""
    assert _deps(source) == ["cookie:session", "header:X-Key"]


def test_aliased_include_router_inherits_dependencies() -> None:
    files = {
        "users.py": """
from fastapi import APIRouter, Depends

router = APIRouter(dependencies=[Depends(get_user)])

def get_user(session: str = Cookie()) -> str: ...

@router.get("/me")
def me() -> None: ...
""",
        "main.py": """
from fastapi import FastAPI
from users import router as users_router

app = FastAPI()
app.include_router(users_router, prefix="/api")
""",
    }
    assert extract_auth_dependencies(files)[0].auth_dependencies == ["cookie:session"]


def test_app_dependencies() -> None:
    source = """
from fastapi import Depends, FastAPI

def get_user(token: str = Depends(oauth2_scheme)) -> str: ...

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")
app = FastAPI(dependencies=[Depends(get_user)])

@app.get("/me")
def me() -> None: ...
"""
    assert _deps(source) == ["bearer"]


def test_follows_dependency_one_level_to_header_cookie_or_bearer() -> None:
    bearer = """
from fastapi import Depends, FastAPI

app = FastAPI()
scheme = HTTPBearer()

def get_user(token: str = Depends(scheme)) -> str: ...

@app.get("/me")
def me(user: str = Depends(get_user)) -> None: ...
"""
    cookie = """
from fastapi import Depends, FastAPI

app = FastAPI()

def get_user(session: str = Cookie()) -> str: ...

@app.get("/me")
def me(user: str = Depends(get_user)) -> None: ...
"""
    assert _deps(bearer) == ["bearer"]
    assert _deps(cookie) == ["cookie:session"]


def test_does_not_follow_a_second_dependency_function() -> None:
    source = """
from fastapi import Depends, FastAPI, Header

app = FastAPI()

def get_token(authorization: str = Header()) -> str: ...

def get_user(token: str = Depends(get_token)) -> str: ...

@app.get("/me")
def me(user: str = Depends(get_user)) -> None: ...
"""
    assert _deps(source) == []


def test_no_dependency_found_keeps_an_empty_list() -> None:
    source = """
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/public")
def public() -> None: ...

@app.get("/external")
def external(user: str = Depends(external_auth)) -> None: ...
"""
    files = {"main.py": source}
    endpoints = {e.path: e.auth_dependencies for e in extract_auth_dependencies(files)}
    assert endpoints == {"/public": [], "/external": []}


def test_resolves_a_dependency_defined_in_another_file() -> None:
    files = {
        "auth.py": """
from fastapi import Header

def get_current_user(authorization: str = Header()) -> str: ...
""",
        "main.py": """
from auth import get_current_user
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/me")
def me(user: str = Depends(get_current_user)) -> None: ...
""",
    }
    assert extract_auth_dependencies(files)[0].auth_dependencies == ["header:authorization"]


def test_accepts_existing_endpoints_without_changing_other_fields() -> None:
    source = """
from fastapi import Depends, FastAPI

app = FastAPI()

def get_user(session: str = Cookie()) -> str: ...

@app.get("/me")
def me(user: str = Depends(get_user)) -> None: ...
"""
    files = {"main.py": source}
    routes = extract_routes(files)
    result = extract_auth_dependencies(files, routes)
    assert result[0] == EndpointInfo(
        file="main.py",
        line=8,
        method="GET",
        path="/me",
        handler="me",
        params=[],
        auth_dependencies=["cookie:session"],
    )
    assert routes[0].auth_dependencies == []


def test_syntax_errors_and_assignment_cycles_do_not_crash_the_scan() -> None:
    files = {
        "broken.py": "def oops(:\n    pass\n",
        "main.py": """
from fastapi import Depends, FastAPI

app = FastAPI()
a = b
b = a

@app.get("/me")
def me(user: str = Depends(a)) -> None: ...
""",
    }
    result = extract_auth_dependencies(files)
    assert [e.path for e in result] == ["/me"]
    assert result[0].auth_dependencies == []


def test_dependencies_are_sorted_and_deduplicated() -> None:
    source = """
from fastapi import Depends, FastAPI, Security

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")
app = FastAPI()

def get_user(session: str = Cookie()) -> str: ...

@app.get("/me", dependencies=[Depends(get_user), Security(get_user)])
def me(
    bearer: str = Depends(oauth2_scheme),
    cookie: str = Depends(get_user),
) -> None: ...
"""
    assert _deps(source) == ["bearer", "cookie:session"]
