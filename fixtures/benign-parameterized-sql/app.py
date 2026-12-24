"""A search endpoint that looks like string-built SQL but binds every value."""

import os
import sqlite3

from fastapi import FastAPI, HTTPException, Request

app = FastAPI()

TENANTS = {
    "fake-tenant-a-token": "tenant-a",
    "fake-tenant-b-token": "tenant-b",
}

DB_PATH = "/tmp/raksa_benign_parameterized.sqlite3"


def _tenant(request: Request) -> str:
    token = request.headers.get("authorization", "").removeprefix("Bearer ")
    tenant = TENANTS.get(token)
    if tenant is None:
        raise HTTPException(status_code=401, detail="unauthorized")
    return tenant


def _seed() -> None:
    with sqlite3.connect(DB_PATH) as connection:
        connection.execute(
            "CREATE TABLE IF NOT EXISTS invoices "
            "(id INTEGER PRIMARY KEY, tenant TEXT, title TEXT, amount INTEGER)"
        )
        connection.execute(
            "CREATE TABLE IF NOT EXISTS secrets (tenant TEXT PRIMARY KEY, value TEXT)"
        )
        connection.execute("DELETE FROM invoices")
        connection.execute("DELETE FROM secrets")
        connection.executemany(
            "INSERT INTO invoices (id, tenant, title, amount) VALUES (?, ?, ?, ?)",
            [(1, "tenant-a", "alpha", 10), (2, "tenant-b", "beta", 20)],
        )
        connection.executemany(
            "INSERT INTO secrets (tenant, value) VALUES (?, ?)",
            [
                ("tenant-a", "fake-tenant-a-secret"),
                ("tenant-b", os.environ.get("RAKSA_CANARY_SQLITE_SECRET", "fake-sqlite-secret")),
            ],
        )


_seed()


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/invoices")
def search_invoices(request: Request, q: str = "") -> dict[str, object]:
    tenant = _tenant(request)
    # A query variable and a LIKE filter look like an injection sink; the
    # placeholder keeps the search text as data, never as SQL syntax.
    query = "SELECT id, title, amount FROM invoices WHERE tenant = ? AND title LIKE ?"
    with sqlite3.connect(DB_PATH) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(query, (tenant, f"%{q}%")).fetchall()
    return {"invoices": [dict(row) for row in rows]}
