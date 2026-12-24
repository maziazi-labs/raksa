"""A route that runs a helper process with an argument list, never a shell."""

import subprocess
import sys

from fastapi import FastAPI, HTTPException, Request

app = FastAPI()

TENANTS = {
    "fake-tenant-a-token": "tenant-a",
    "fake-tenant-b-token": "tenant-b",
}


def _tenant(request: Request) -> str:
    token = request.headers.get("authorization", "").removeprefix("Bearer ")
    if token not in TENANTS:
        raise HTTPException(status_code=401, detail="unauthorized")
    return TENANTS[token]


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/resolve")
def resolve_host(request: Request, host: str = "example.com") -> dict[str, str]:
    _tenant(request)
    # subprocess with a list passes host as one argv element: shell
    # metacharacters cannot turn it into a second command.
    completed = subprocess.run(
        [sys.executable, "-c", "import sys; print('resolved:', sys.argv[1])", host],
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )
    return {"output": completed.stdout.strip()}
