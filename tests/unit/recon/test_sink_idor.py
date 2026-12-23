"""Tests for the IDOR sink finder."""

import ast
import time

import pytest

from raksa_core.recon.sinks.idor import find_idor_sinks
from raksa_core.schemas import SinkInfo

LOOKUP_WITHOUT_CHECK = """\
from fastapi import Depends, FastAPI, HTTPException

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, db=Depends(get_db)):
    item = db.get(Item, item_id)
    if item is None:
        raise HTTPException(status_code=404)
    return item
"""

FILTERED_IN_QUERY = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, user=Depends(current_user), db=Depends(get_db)):
    return db.query(Item).filter(Item.id == item_id, Item.tenant_id == user.tenant_id).first()
"""

COMPARED_AFTER_LOOKUP = """\
from fastapi import Depends, FastAPI, HTTPException

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, user=Depends(current_user), db=Depends(get_db)):
    item = db.get(Item, item_id)
    if item is None:
        raise HTTPException(status_code=404)
    if item.tenant_id != user.tenant_id:
        raise HTTPException(status_code=404)
    return item
"""


def _sinks(source: str, file: str = "app/main.py") -> list[SinkInfo]:
    return find_idor_sinks(file, ast.parse(source))


def _calls(source: str) -> list[str]:
    return [sink.call for sink in _sinks(source)]


# --- the candidates ------------------------------------------------------------


def test_a_lookup_without_a_check_is_flagged() -> None:
    sinks = _sinks(LOOKUP_WITHOUT_CHECK)

    assert len(sinks) == 1
    assert sinks[0].vuln_class == "idor"
    assert sinks[0].file == "app/main.py"
    assert sinks[0].handler == "get_item"
    assert sinks[0].call == "possible IDOR: db.get(Item, item_id)"
    assert "possible" in sinks[0].call
    expected_line = next(
        number
        for number, text in enumerate(LOOKUP_WITHOUT_CHECK.splitlines(), start=1)
        if "db.get(" in text
    )
    assert sinks[0].line == expected_line


def test_a_hero_lookup_filtered_by_tenant_in_the_query_is_not_flagged() -> None:
    assert _sinks(FILTERED_IN_QUERY) == []


def test_a_lookup_compared_after_it_is_not_flagged() -> None:
    assert _sinks(COMPARED_AFTER_LOOKUP) == []


@pytest.mark.parametrize(
    "owner",
    ["tenant_id", "org_id", "owner_id", "user_id", "account_id"],
)
def test_every_owner_name_filters_in_the_query(owner: str) -> None:
    source = f"""\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/items/{{item_id}}")
def get_item(item_id: int, user=Depends(current_user), db=Depends(get_db)):
    return db.query(Item).filter(Item.id == item_id, Item.{owner} == user.{owner}).first()
"""
    assert _sinks(source) == []


@pytest.mark.parametrize(
    "owner",
    ["tenant_id", "org_id", "owner_id", "user_id", "account_id"],
)
def test_every_owner_name_compared_after_the_lookup(owner: str) -> None:
    source = f"""\
from fastapi import Depends, FastAPI, HTTPException

app = FastAPI()

@app.get("/items/{{item_id}}")
def get_item(item_id: int, user=Depends(current_user), db=Depends(get_db)):
    item = db.get(Item, item_id)
    if item.{owner} != user.{owner}:
        raise HTTPException(status_code=404)
    return item
"""
    assert _sinks(source) == []


def test_a_query_parameter_identifier_is_flagged() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/items")
def get_item(item_id: int, db=Depends(get_db)):
    return db.get(Item, item_id)
"""
    assert _calls(source) == ["possible IDOR: db.get(Item, item_id)"]


def test_a_query_filtered_with_filter_by_is_not_flagged() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, user=Depends(current_user), db=Depends(get_db)):
    return db.query(Item).filter_by(id=item_id, tenant_id=user.tenant_id).first()
"""
    assert _sinks(source) == []


def test_a_legacy_query_get_is_flagged() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, db=Depends(get_db)):
    return db.query(Item).get(item_id)
"""
    assert _calls(source) == ["possible IDOR: db.query(Item).get(item_id)"]


def test_a_sqlalchemy_two_select_is_flagged() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, db=Depends(get_db)):
    stmt = select(Item).where(Item.id == item_id)
    return db.execute(stmt).scalar_one_or_none()
"""
    assert _calls(source) == ["possible IDOR: db.execute(stmt).scalar_one_or_none()"]


def test_a_sqlalchemy_two_select_filtered_by_tenant_is_not_flagged() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, user=Depends(current_user), db=Depends(get_db)):
    stmt = select(Item).where(Item.id == item_id, Item.tenant_id == user.tenant_id)
    return db.execute(stmt).scalar_one_or_none()
"""
    assert _sinks(source) == []


def test_an_awaited_execute_and_scalar_is_flagged() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
async def get_item(item_id: int, db=Depends(get_db)):
    result = await db.execute(select(Item).where(Item.id == item_id))
    item = result.scalar_one_or_none()
    return item
"""
    assert _calls(source) == ["possible IDOR: result.scalar_one_or_none()"]


def test_an_awaited_execute_filtered_by_tenant_is_not_flagged() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
async def get_item(item_id: int, user=Depends(current_user), db=Depends(get_db)):
    result = await db.execute(
        select(Item).where(Item.id == item_id, Item.tenant_id == user.tenant_id)
    )
    return result.scalar_one_or_none()
"""
    assert _sinks(source) == []


def test_a_raw_sql_lookup_is_flagged() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, cursor=Depends(get_cursor)):
    row = cursor.execute("SELECT * FROM items WHERE id = ?", (item_id,)).fetchone()
    return row
"""
    assert _calls(source) == [
        "possible IDOR: cursor.execute('SELECT * FROM items WHERE id = ?', (item_id,)).fetchone()"
    ]


def test_a_raw_sql_lookup_filtered_by_tenant_is_not_flagged() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, tenant_id: str, cursor=Depends(get_cursor)):
    row = cursor.execute(
        "SELECT * FROM items WHERE id = ? AND tenant_id = ?", (item_id, tenant_id)
    ).fetchone()
    return row
"""
    assert _sinks(source) == []


def test_a_raw_sql_query_bound_to_a_variable_is_followed() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, cursor=Depends(get_cursor)):
    query = "SELECT * FROM items WHERE id = ?"
    row = cursor.execute(query, (item_id,)).fetchone()
    return row
"""
    assert _calls(source) == ["possible IDOR: cursor.execute(query, (item_id,)).fetchone()"]


def test_a_raw_sql_query_bound_to_a_variable_that_filters_tenant_is_not_flagged() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, tenant_id: str, cursor=Depends(get_cursor)):
    query = f"SELECT * FROM items WHERE id = {item_id} AND tenant_id = {tenant_id}"
    row = cursor.execute(query).fetchone()
    return row
"""
    assert _sinks(source) == []


def test_a_raw_sql_query_grown_by_an_addition_that_filters_tenant_is_not_flagged() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, tenant_id: str, cursor=Depends(get_cursor)):
    query = "SELECT * FROM items WHERE id = ?"
    query += " AND tenant_id = ?"
    row = cursor.execute(query, (item_id, tenant_id)).fetchone()
    return row
"""
    assert _sinks(source) == []


def test_a_caller_comparison_that_does_not_read_the_record_is_not_a_check() -> None:
    source = """\
from fastapi import Depends, FastAPI, HTTPException

app = FastAPI()

@app.get("/tenants/{tenant_id}/items/{item_id}")
def get_item(
    tenant_id: str,
    item_id: int,
    user=Depends(current_user),
    db=Depends(get_db),
):
    if user.tenant_id != tenant_id:
        raise HTTPException(status_code=403)
    item = db.get(Item, item_id)
    if item is None:
        raise HTTPException(status_code=404)
    return item
"""
    assert _calls(source) == ["possible IDOR: db.get(Item, item_id)"]


def test_a_mapping_get_lookup_is_flagged() -> None:
    source = """\
from fastapi import FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int):
    return ITEMS.get(item_id)
"""
    assert _calls(source) == ["possible IDOR: ITEMS.get(item_id)"]


def test_a_mapping_subscript_lookup_is_flagged() -> None:
    source = """\
from fastapi import FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int):
    return ITEMS[item_id]
"""
    assert _calls(source) == ["possible IDOR: ITEMS[item_id]"]


def test_a_mapping_lookup_compared_after_it_is_not_flagged() -> None:
    source = """\
from fastapi import Depends, FastAPI, HTTPException

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, tenant_id: str = Depends(get_tenant)):
    item = ITEMS.get(item_id)
    if item["tenant_id"] != tenant_id:
        raise HTTPException(status_code=404)
    return item
"""
    assert _sinks(source) == []


def test_a_django_lookup_is_flagged() -> None:
    source = """\
from django.shortcuts import get_object_or_404
from fastapi import FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int):
    return get_object_or_404(Item, pk=item_id)
"""
    assert _calls(source) == ["possible IDOR: get_object_or_404(Item, pk=item_id)"]


def test_a_django_lookup_filtered_by_tenant_is_not_flagged() -> None:
    source = """\
from django.shortcuts import get_object_or_404
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, user=Depends(current_user)):
    return get_object_or_404(Item, pk=item_id, tenant_id=user.tenant_id)
"""
    assert _sinks(source) == []


def test_a_django_manager_lookup_is_flagged() -> None:
    source = """\
from fastapi import FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int):
    return Item.objects.filter(pk=item_id).first()
"""
    assert _calls(source) == ["possible IDOR: Item.objects.filter(pk=item_id).first()"]


def test_a_peewee_lookup_is_flagged() -> None:
    source = """\
from fastapi import FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int):
    return Item.get(Item.id == item_id)
"""
    assert _calls(source) == ["possible IDOR: Item.get(Item.id == item_id)"]


def test_a_lookup_through_the_declared_path_parameter_is_flagged() -> None:
    source = """\
from fastapi import Depends, FastAPI, Request

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(request: Request, db=Depends(get_db)):
    return db.get(Item, request.path_params["item_id"])
"""
    assert _calls(source) == ["possible IDOR: db.get(Item, request.path_params['item_id'])"]


def test_a_lookup_through_a_path_keyword_is_flagged() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get(path="/items/{item_id}")
def get_item(item_id: int, db=Depends(get_db)):
    return db.get(Item, item_id)
"""
    assert _calls(source) == ["possible IDOR: db.get(Item, item_id)"]


def test_a_lookup_registered_with_add_api_route_is_flagged() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

def get_item(item_id: int, db=Depends(get_db)):
    return db.get(Item, item_id)

app.add_api_route("/items/{item_id}", get_item)
"""
    sinks = _sinks(source)
    assert [sink.call for sink in sinks] == ["possible IDOR: db.get(Item, item_id)"]
    assert sinks[0].handler == "get_item"


def test_a_method_of_a_class_is_flagged_with_a_qualified_handler() -> None:
    source = """\
from fastapi import APIRouter, Depends

router = APIRouter()

class Items:
    pass

@router.get("/items/{item_id}")
def get_item(item_id: int, db=Depends(get_db)):
    return db.get(Item, item_id)
"""
    sinks = _sinks(source)
    assert len(sinks) == 1
    assert sinks[0].handler == "get_item"


def test_a_lookup_returned_inside_a_wrapper_is_flagged() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, db=Depends(get_db)):
    item = db.get(Item, item_id)
    return {"item": item}
"""
    assert _calls(source) == ["possible IDOR: db.get(Item, item_id)"]


def test_a_lookup_returned_as_a_dumped_model_is_flagged() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, db=Depends(get_db)):
    item = db.get(Item, item_id)
    return item.model_dump()
"""
    assert _calls(source) == ["possible IDOR: db.get(Item, item_id)"]


def test_a_lookup_passed_to_a_serializer_is_flagged() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, db=Depends(get_db)):
    item = db.get(Item, item_id)
    return JSONResponse(content=serialize(item))
"""
    assert _calls(source) == ["possible IDOR: db.get(Item, item_id)"]


def test_a_checked_owner_with_a_different_field_is_still_flagged() -> None:
    source = """\
from fastapi import Depends, FastAPI, HTTPException

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, name: str, db=Depends(get_db)):
    item = db.get(Item, item_id)
    if item.name != name:
        raise HTTPException(status_code=404)
    return item
"""
    assert _calls(source) == ["possible IDOR: db.get(Item, item_id)"]


def test_a_null_check_on_an_owner_field_is_not_an_ownership_check() -> None:
    source = """\
from fastapi import Depends, FastAPI, HTTPException

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, db=Depends(get_db)):
    item = db.get(Item, item_id)
    if item.tenant_id is None:
        raise HTTPException(status_code=404)
    return item
"""
    assert _calls(source) == ["possible IDOR: db.get(Item, item_id)"]


def test_an_owner_field_compared_with_a_literal_is_not_an_ownership_check() -> None:
    source = """\
from fastapi import Depends, FastAPI, HTTPException

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, db=Depends(get_db)):
    item = db.get(Item, item_id)
    if item.tenant_id == "acme":
        return item
    raise HTTPException(status_code=404)
"""
    assert _calls(source) == ["possible IDOR: db.get(Item, item_id)"]


def test_an_owner_method_filter_is_not_flagged() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, user=Depends(current_user), db=Depends(get_db)):
    return db.query(Item).filter(Item.id == item_id, Item.tenant_id.in_(user.tenants)).first()
"""
    assert _sinks(source) == []


def test_an_exception_raising_guard_does_not_hide_the_lookup() -> None:
    source = """\
from fastapi import Depends, FastAPI, HTTPException

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, db=Depends(get_db)):
    item = db.get(Item, item_id)
    if not item:
        raise HTTPException(status_code=404, detail="Item not found")
    return item
"""
    assert _calls(source) == ["possible IDOR: db.get(Item, item_id)"]


# --- the forms that are not candidates -----------------------------------------


def test_a_route_without_an_identifier_is_not_flagged() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/items")
def list_items(db=Depends(get_db)):
    return db.query(Item).all()
"""
    assert _sinks(source) == []


def test_a_lookup_by_a_constant_is_not_flagged() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, db=Depends(get_db)):
    return db.get(Item, 1)
"""
    assert _sinks(source) == []


def test_a_lookup_in_a_helper_without_a_route_is_not_flagged() -> None:
    source = """\
def load_item(item_id: int, db):
    return db.get(Item, item_id)
"""
    assert _sinks(source) == []


def test_a_lookup_that_is_not_returned_is_not_flagged() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.post("/items/{item_id}/touch")
def touch_item(item_id: int, db=Depends(get_db)):
    db.get(Item, item_id)
    return {"ok": True}
"""
    assert _sinks(source) == []


def test_an_existence_check_is_not_a_returned_record() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, db=Depends(get_db)):
    item = db.get(Item, item_id)
    return item is not None
"""
    assert _sinks(source) == []


def test_a_boolean_conversion_is_not_a_returned_record() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, db=Depends(get_db)):
    item = db.get(Item, item_id)
    return bool(item)
"""
    assert _sinks(source) == []


def test_a_header_identifier_is_not_a_route_identifier() -> None:
    source = """\
from fastapi import Depends, FastAPI, Header

app = FastAPI()

@app.get("/me")
def me(user_id: int = Header(), db=Depends(get_db)):
    return db.get(User, user_id)
"""
    assert _sinks(source) == []


def test_a_dependency_identifier_is_not_a_route_identifier() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/items")
def get_item(item_id: int = Depends(read_item_id), db=Depends(get_db)):
    return db.get(Item, item_id)
"""
    assert _sinks(source) == []


def test_an_annotated_header_identifier_is_not_a_route_identifier() -> None:
    source = """\
from typing import Annotated

from fastapi import Depends, FastAPI, Header

app = FastAPI()

@app.get("/me")
def me(user_id: Annotated[int, Header()], db=Depends(get_db)):
    return db.get(User, user_id)
"""
    assert _sinks(source) == []


def test_an_owner_filter_from_a_dependency_is_not_flagged() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

def get_tenant() -> str: ...

@app.get("/items/{item_id}")
def get_item(item_id: int, tenant_id: str = Depends(get_tenant), db=Depends(get_db)):
    tenant = db.query(Tenant).filter_by(name=tenant_id).first()
    return db.query(Item).filter_by(id=item_id, tenant_id=tenant_id).first()
"""
    assert _sinks(source) == []


def test_an_owner_filter_by_id_in_a_query_is_not_flagged() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, user=Depends(current_user), db=Depends(get_db)):
    return db.query(Item).filter(Item.id == item_id, Item.user_id == user.id).first()
"""
    assert _sinks(source) == []


def test_two_lookups_only_report_the_returned_one() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: int, user=Depends(current_user), db=Depends(get_db)):
    first = db.get(Item, item_id)
    if first is None:
        raise HTTPException(status_code=404)
    other = db.get(Other, item_id)
    return other
"""
    assert _calls(source) == ["possible IDOR: db.get(Other, item_id)"]


def test_a_dynamic_route_path_still_reads_the_query_identifier() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get(ROUTE)
def get_item(item_id: int, db=Depends(get_db)):
    return db.get(Item, item_id)
"""
    assert _calls(source) == ["possible IDOR: db.get(Item, item_id)"]


def test_an_owner_compared_with_a_path_identifier_is_not_a_check() -> None:
    source = """\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.get("/t/{tenant_id}/items/{item_id}")
def get_item(tenant_id: str, item_id: int, db=Depends(get_db)):
    return db.query(Item).filter(Item.id == item_id, Item.tenant_id == tenant_id).first()
"""
    assert _calls(source) == [
        "possible IDOR: db.query(Item).filter("
        "Item.id == item_id, Item.tenant_id == tenant_id).first()"
    ]


def test_a_long_chain_of_bindings_finishes_in_reasonable_time() -> None:
    lines = [
        "from fastapi import Depends, FastAPI",
        "",
        "app = FastAPI()",
        "",
        '@app.get("/items/{item_id}")',
        "def get_item(item_id: int, db=Depends(get_db)):",
        "    x0 = item_id",
    ]
    lines.extend(f"    x{index} = x{index - 1} + x{index - 1}" for index in range(1, 31))
    lines.append("    return db.get(Item, x30)")
    source = "\n".join(lines) + "\n"

    started = time.monotonic()
    sinks = _sinks(source)
    elapsed = time.monotonic() - started

    assert elapsed < 1.0
    assert [sink.call for sink in sinks] == ["possible IDOR: db.get(Item, x30)"]
