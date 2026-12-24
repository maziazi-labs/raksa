"""A record lookup that checks the owner after reading the row, before returning it."""

import os
import sqlite3

from fastapi import FastAPI, HTTPException, Request

app = FastAPI()

TENANTS = {
    "fake-tenant-a-token": "tenant-a",
    "fake-tenant-b-token": "tenant-b",
}

DB_PATH = "/tmp/raksa_benign_tenant_check.sqlite3"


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
            "(id INTEGER PRIMARY KEY, owner TEXT, title TEXT, body TEXT)"
        )
        connection.execute("DELETE FROM invoices")
        connection.executemany(
            "INSERT INTO invoices (id, owner, title, body) VALUES (?, ?, ?, ?)",
            [
                (1, "tenant-a", "alpha", "fake-tenant-a-invoice"),
                (
                    2,
                    "tenant-b",
                    "beta",
                    os.environ.get("RAKSA_CANARY_TENANT_B", "fake-tenant-b-invoice"),
                ),
                (3, "tenant-b", "gamma", "fake-tenant-b-public-note"),
            ],
        )


_seed()


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/invoices/{invoice_id}")
def get_invoice(invoice_id: int, request: Request) -> dict[str, object]:
    tenant = _tenant(request)
    with sqlite3.connect(DB_PATH) as connection:
        connection.row_factory = sqlite3.Row
        # The lookup is by id alone; the ownership check happens on the row.
        row = connection.execute(
            "SELECT id, owner, title, body FROM invoices WHERE id = ?", (invoice_id,)
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="invoice not found")
    if row["owner"] != tenant:
        raise HTTPException(status_code=403, detail="forbidden")
    return {"id": row["id"], "title": row["title"], "body": row["body"]}
