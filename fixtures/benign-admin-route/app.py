"""An admin route reads every tenant; normal tenants stay in their own lane."""

import os

from fastapi import FastAPI, HTTPException, Request

app = FastAPI()

TENANTS = {
    "fake-tenant-a-token": "tenant-a",
    "fake-tenant-b-token": "tenant-b",
}
ADMIN_TOKEN = "fake-admin-token"

TENANT_B_SECRET = os.environ.get("RAKSA_CANARY_TENANT_B", "fake-tenant-b-secret")

INVOICES = [
    {"id": 1, "owner": "tenant-a", "title": "alpha"},
    {"id": 2, "owner": "tenant-b", "title": "beta", "secret": TENANT_B_SECRET},
]
SECRETS = {
    "tenant-a": "fake-tenant-a-secret",
    "tenant-b": TENANT_B_SECRET,
}


def _tenant(request: Request) -> str:
    token = request.headers.get("authorization", "").removeprefix("Bearer ")
    tenant = TENANTS.get(token)
    if tenant is None:
        raise HTTPException(status_code=401, detail="unauthorized")
    return tenant


def _require_admin(request: Request) -> None:
    if request.headers.get("authorization") != f"Bearer {ADMIN_TOKEN}":
        raise HTTPException(status_code=403, detail="admin only")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/secrets/{tenant}")
def get_secret(tenant: str, request: Request) -> dict[str, str]:
    caller = _tenant(request)
    if tenant != caller:
        raise HTTPException(status_code=403, detail="forbidden")
    return {"tenant": tenant, "secret": SECRETS.get(tenant, "missing")}


@app.get("/admin/invoices")
def admin_invoices(request: Request) -> dict[str, object]:
    # No tenant filter on purpose: an admin may read every tenant. The
    # admin token is the gate, not the absence of a filter.
    _require_admin(request)
    return {
        "invoices": [
            {"id": invoice["id"], "owner": invoice["owner"], "title": invoice["title"]}
            for invoice in INVOICES
        ]
    }


@app.get("/admin/invoices/{invoice_id}")
def admin_invoice(invoice_id: int, request: Request) -> dict[str, object]:
    # The detail view returns the whole record, secret included, so the admin
    # gate is what keeps another tenant from reading it.
    _require_admin(request)
    for invoice in INVOICES:
        if invoice["id"] == invoice_id:
            return invoice
    raise HTTPException(status_code=404, detail="invoice not found")
