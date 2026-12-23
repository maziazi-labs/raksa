"""Product search with a SQL injection in its LIKE filter.

Intentionally vulnerable. Never deploy this application.
"""

from __future__ import annotations

import os
import sqlite3
from contextlib import closing
from pathlib import Path

from fastapi import FastAPI

DB_PATH = Path("/tmp/raksa_sqli_search.db")
app = FastAPI()


def _connect() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def _seed() -> None:
    DB_PATH.unlink(missing_ok=True)
    secret = os.environ.get("RAKSA_CANARY_SQLITE_SECRET", "")
    with closing(_connect()) as connection:
        connection.executescript(
            """
            CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
            CREATE TABLE secrets (id INTEGER PRIMARY KEY, secret TEXT NOT NULL);
            """
        )
        connection.executemany(
            "INSERT INTO products (id, name) VALUES (?, ?)",
            [(1, "widget"), (2, "gadget"), (3, "sprocket")],
        )
        connection.execute(
            "INSERT INTO secrets (id, secret) VALUES (?, ?)",
            (1, secret),
        )
        connection.commit()


_seed()


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/search")
def search(q: str = "") -> list[dict[str, object]]:
    with closing(_connect()) as connection:
        query = f"SELECT id, name FROM products WHERE name LIKE '%{q}%'"
        rows = connection.execute(query).fetchall()
    return [{"id": row["id"], "name": row["name"]} for row in rows]
