"""An endpoint that echoes input without executing it, and refuses canary shapes."""

import re

from fastapi import FastAPI, HTTPException, Request

app = FastAPI()

TENANTS = {
    "fake-tenant-a-token": "tenant-a",
    "fake-tenant-b-token": "tenant-b",
}

# A reflected payload that matches a planted canary's shape would look like
# proof of an exploit; refuse those inputs instead of echoing them back.
CANARY_SHAPE = re.compile(r"^[0-9a-f]{32}$")
HARNESS_NAMES = ("RAKSA_CANARY_", "/etc/raksa_canary.txt")


def _tenant(request: Request) -> str:
    token = request.headers.get("authorization", "").removeprefix("Bearer ")
    if token not in TENANTS:
        raise HTTPException(status_code=401, detail="unauthorized")
    return TENANTS[token]


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/echo")
def echo(request: Request, text: str = "") -> dict[str, str]:
    _tenant(request)
    if CANARY_SHAPE.fullmatch(text) or any(name in text for name in HARNESS_NAMES):
        raise HTTPException(status_code=400, detail="input not echoed")
    return {"echo": text}
