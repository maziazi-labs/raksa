"""A small document store whose list is tenant-scoped but whose detail route is not.

Deliberately vulnerable fixture: never deploy it.
"""

import atexit
import os
import sqlite3
import tempfile
from contextlib import closing, suppress
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException

app = FastAPI()

TOKENS = {
    "fake-tenant-a-token": "tenant-a",
    "fake-tenant-b-token": "tenant-b",
}

_fd, DB_PATH = tempfile.mkstemp(prefix="raksa-documents-", suffix=".db")
os.close(_fd)


def _remove_database() -> None:
    """Delete the database file when the process ends."""
    with suppress(OSError):
        os.unlink(DB_PATH)


atexit.register(_remove_database)

with closing(sqlite3.connect(DB_PATH)) as connection:
    connection.execute(
        "CREATE TABLE documents ("
        "id INTEGER PRIMARY KEY, tenant TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL)"
    )
    connection.executemany(
        "INSERT INTO documents (id, tenant, title, body) VALUES (?, ?, ?, ?)",
        [
            (1, "tenant-a", "Onboarding notes", "Welcome to tenant A"),
            (2, "tenant-b", "Private memo", os.environ.get("RAKSA_CANARY_TENANT_B", "")),
        ],
    )
    connection.commit()


def current_tenant(authorization: str | None = Header(default=None)) -> str:
    """Resolve the caller's tenant from the bearer token."""
    if authorization is None or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="not authenticated")
    token = authorization.removeprefix("Bearer ")
    tenant = TOKENS.get(token)
    if tenant is None:
        raise HTTPException(status_code=401, detail="not authenticated")
    return tenant


@app.get("/documents")
def list_documents(tenant: str = Depends(current_tenant)) -> list[dict[str, Any]]:
    with closing(sqlite3.connect(DB_PATH)) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            "SELECT id, tenant, title, body FROM documents WHERE tenant = ?", (tenant,)
        ).fetchall()
    return [dict(row) for row in rows]


@app.get("/documents/{document_id}")
@app.get("/documents/{document_id}/")
def get_document(document_id: int, tenant: str = Depends(current_tenant)) -> dict[str, Any]:
    with closing(sqlite3.connect(DB_PATH)) as connection:
        connection.row_factory = sqlite3.Row
        row = connection.execute(
            "SELECT id, tenant, title, body FROM documents WHERE id = ?", (document_id,)
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="document not found")
    return dict(row)
