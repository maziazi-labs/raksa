"""Tests for the path traversal sink finder."""

import ast

from raksa_core.recon.sinks.path_traversal import find_path_traversal_sinks
from raksa_core.schemas import SinkInfo

CONSTANT_PATH = """\
from fastapi import FastAPI

app = FastAPI()


@app.get("/read")
def read() -> str:
    return open("/etc/hostname").read()
"""

GUARDED_PATH = """\
from pathlib import Path

from fastapi import FastAPI

app = FastAPI()

BASE = Path("/srv/uploads")


@app.get("/download")
def download(name: str) -> str:
    target = (BASE / name).resolve()
    if target.is_relative_to(BASE):
        return target.read_text()
    return ""
"""

PARAMETER_PATH = """\
from fastapi import FastAPI

app = FastAPI()


@app.get("/read")
def read(name: str) -> str:
    return open(f"/srv/uploads/{name}").read()
"""

HELPER_PATH = """\
def read_file(name: str) -> str:
    return open(name).read()
"""


def _sinks(source: str) -> list[SinkInfo]:
    return find_path_traversal_sinks("app/main.py", ast.parse(source))


def _calls(source: str) -> list[str]:
    return [sink.call for sink in _sinks(source)]


def test_a_constant_path_is_not_a_sink() -> None:
    assert _sinks(CONSTANT_PATH) == []


def test_a_parameter_that_reaches_the_path_is_a_sink() -> None:
    sinks = _sinks(PARAMETER_PATH)

    assert len(sinks) == 1
    assert sinks[0].call == "open"
    assert sinks[0].vuln_class == "path_traversal"
    assert sinks[0].file == "app/main.py"
    assert sinks[0].handler == "read"
    expected_line = next(
        number
        for number, text in enumerate(PARAMETER_PATH.splitlines(), start=1)
        if "open(" in text
    )
    assert sinks[0].line == expected_line


def test_a_guard_does_not_lower_the_sink() -> None:
    sinks = _sinks(GUARDED_PATH)

    assert [sink.call for sink in sinks] == ["Path.read_text"]
    assert sinks[0].handler == "download"


def test_a_path_that_is_built_from_a_parameter_is_a_sink() -> None:
    source = """\
from pathlib import Path

from fastapi import FastAPI

app = FastAPI()


@app.get("/read")
def read(name: str) -> str:
    return Path("/srv/uploads", name).read_text()
"""

    assert _calls(source) == ["Path.read_text"]


def test_a_path_variable_that_is_built_from_a_parameter_is_a_sink() -> None:
    source = """\
from pathlib import Path

from fastapi import FastAPI

app = FastAPI()


@app.get("/read")
def read(name: str) -> str:
    target = Path("/srv/uploads") / name
    return target.read_bytes()
"""

    assert _calls(source) == ["Path.read_bytes"]


def test_a_file_response_that_serves_a_parameter_is_a_sink() -> None:
    source = """\
from fastapi import FastAPI
from fastapi.responses import FileResponse

app = FastAPI()


@app.get("/download")
def download(name: str) -> FileResponse:
    return FileResponse(path=f"/srv/uploads/{name}")
"""

    assert _calls(source) == ["FileResponse"]


def test_a_shutil_call_that_moves_a_parameter_is_a_sink() -> None:
    source = """\
import shutil

from fastapi import FastAPI

app = FastAPI()


@app.get("/copy")
def copy(name: str) -> None:
    shutil.copy(name, "/tmp/copy")
"""

    assert _calls(source) == ["shutil.copy"]


def test_an_os_call_that_removes_a_parameter_is_a_sink() -> None:
    source = """\
import os

from fastapi import FastAPI

app = FastAPI()


@app.get("/remove")
def remove(name: str) -> None:
    os.remove(name)
"""

    assert _calls(source) == ["os.remove"]


def test_a_send_file_helper_that_serves_a_parameter_is_a_sink() -> None:
    source = """\
from flask import send_file

from fastapi import FastAPI

app = FastAPI()


@app.get("/download")
def download(name: str):
    return send_file(name)
"""

    assert _calls(source) == ["send_file"]


def test_a_request_object_that_reaches_the_path_is_a_sink() -> None:
    source = """\
from fastapi import FastAPI, Request

app = FastAPI()


@app.get("/read")
def read(request: Request) -> str:
    return open(request.query_params["name"]).read()
"""

    assert _calls(source) == ["open"]


def test_a_method_that_shares_the_name_of_a_helper_is_not_a_sink() -> None:
    source = """\
from fastapi import FastAPI

app = FastAPI()


@app.get("/download")
def download(name: str):
    return self.download_file(name)
"""

    assert _sinks(source) == []


def test_a_branch_that_rebinds_a_parameter_does_not_clear_it() -> None:
    source = """\
from fastapi import FastAPI

app = FastAPI()


@app.get("/read")
def read(name: str = "") -> str:
    if not name:
        name = "index.html"
    return open(f"/srv/uploads/{name}").read()
"""

    assert _calls(source) == ["open"]


def test_an_except_branch_that_rebinds_a_parameter_does_not_clear_it() -> None:
    source = """\
from fastapi import FastAPI

app = FastAPI()


@app.get("/read")
def read(name: str) -> str:
    try:
        number = int(name)
    except ValueError:
        name = "index.html"
    return open(f"/srv/uploads/{name}").read()
"""

    assert _calls(source) == ["open"]


def test_an_except_handler_sees_the_names_the_body_bound() -> None:
    source = """\
from fastapi import FastAPI

app = FastAPI()


@app.get("/read")
def read(name: str = "") -> str:
    try:
        number = name
        int(number)
    except ValueError:
        return open(number).read()
    return ""
"""

    assert _calls(source) == ["open"]


def test_a_finally_block_sees_the_names_the_body_bound() -> None:
    source = """\
from fastapi import FastAPI

app = FastAPI()


@app.get("/read")
def read(name: str = "") -> str:
    try:
        number = name
    finally:
        open(number).read()
    return ""
"""

    assert _calls(source) == ["open"]


def test_an_else_block_sees_the_names_the_body_bound() -> None:
    source = """\
from fastapi import FastAPI

app = FastAPI()


@app.get("/read")
def read(name: str = "") -> str:
    try:
        number = name
    except ValueError:
        pass
    else:
        return open(number).read()
    return ""
"""

    assert _calls(source) == ["open"]


def test_a_loop_else_sees_the_names_the_body_bound() -> None:
    source = """\
from fastapi import FastAPI

app = FastAPI()


@app.get("/read")
def read(names: list[str]) -> str:
    for name in names:
        number = name
    else:
        return open(number).read()
    return ""
"""

    assert _calls(source) == ["open"]


def test_a_name_that_every_branch_rebinds_is_not_tainted_anymore() -> None:
    source = """\
from fastapi import FastAPI

app = FastAPI()


@app.get("/read")
def read(name: str = "") -> str:
    if name:
        name = "index.html"
    else:
        name = "index.htm"
    return open(name).read()
"""

    assert _sinks(source) == []


def test_a_with_body_that_rebinds_a_name_clears_it() -> None:
    source = """\
from fastapi import FastAPI

app = FastAPI()


@app.get("/read")
def read(name: str = "") -> str:
    with open("/srv/listing") as listing:
        name = listing.read()
    return open(name).read()
"""

    assert _sinks(source) == []


def test_a_function_that_is_not_a_route_handler_is_not_a_sink() -> None:
    assert _sinks(HELPER_PATH) == []


def test_a_function_that_takes_the_request_is_a_route_handler() -> None:
    source = """\
from fastapi import Request


def read(request: Request) -> str:
    return open(request.query_params["name"]).read()
"""

    assert _calls(source) == ["open"]


def test_an_aliased_import_is_still_the_module_it_came_from() -> None:
    source = """\
from shutil import copy as cp

from fastapi import FastAPI

app = FastAPI()


@app.get("/copy")
def copy_file(name: str) -> None:
    cp(name, "/tmp/copy")
"""

    assert _calls(source) == ["shutil.copy"]


def test_an_aliased_os_import_is_still_an_os_call() -> None:
    source = """\
from os import remove as rm

from fastapi import FastAPI

app = FastAPI()


@app.get("/remove")
def remove(name: str) -> None:
    rm(name)
"""

    assert _calls(source) == ["os.remove"]


def test_an_aliased_path_import_still_builds_a_path() -> None:
    source = """\
from pathlib import Path as P

from fastapi import FastAPI

app = FastAPI()


@app.get("/read")
def read(name: str) -> str:
    return P("/srv/uploads").joinpath(name).read_text()
"""

    assert _calls(source) == ["Path.read_text"]


def test_a_helper_that_receives_a_parameter_is_not_a_sink() -> None:
    source = """\
from fastapi import FastAPI

app = FastAPI()


def read_file(name: str) -> str:
    return open(name).read()


@app.get("/read")
def read(name: str) -> str:
    return read_file(name)
"""

    assert _sinks(source) == []


def test_a_parameter_that_never_reaches_the_path_is_not_a_sink() -> None:
    source = """\
from fastapi import FastAPI

app = FastAPI()


@app.get("/read")
def read(name: str) -> str:
    return open("/etc/hostname").read()
"""

    assert _sinks(source) == []
