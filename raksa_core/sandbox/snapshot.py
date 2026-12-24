"""The recipe of the Daytona snapshot, and the name that identifies it.

The name carries a hash of everything that decides what the snapshot holds: the
Dockerfile, the files it copies, and what Daytona adds on top of them. A change
to any of them gives a new name, so a scan can never run on a snapshot that was
built from other files. The runner asks for the name and never builds: a name
that does not exist yet is a sandbox that is not available.

The Daytona SDK is not imported here: the runner needs the name and not the
builder.
"""

import hashlib
import json
from pathlib import Path
from typing import Final

SANDBOX_DIR: Final = Path(__file__).resolve().parent
"""The build context: the directory of the Dockerfile and the files it copies."""

DOCKERFILE_NAME: Final = "daytona.Dockerfile"

SNAPSHOT_FILES: Final = (
    DOCKERFILE_NAME,
    "requirements.txt",
    "_raksa_boot.py",
    "_raksa_probe.py",
)
"""The files the snapshot is built from, in the order they are hashed."""

EXTRA_COMMANDS: Final = ("USER root",)
"""The Dockerfile lines that Daytona needs on top of `daytona.Dockerfile`.

The launcher makes a network namespace, so it starts as root. It drops to the
user of the image before it runs a line of the target.
"""

ENTRYPOINT: Final = ("sleep", "infinity")
"""The main process of the sandbox. It only keeps the sandbox running."""

CPU_CORES: Final = 1
MEMORY_GIB: Final = 2
DISK_GIB: Final = 3
"""The resources of every sandbox that starts from the snapshot."""

SNAPSHOT_PREFIX: Final = "raksa-sandbox-"
HASH_LENGTH: Final = 12


def snapshot_name(directory: Path = SANDBOX_DIR) -> str:
    """The name of the snapshot that the files in `directory` build."""
    digest = hashlib.sha256()
    for name in SNAPSHOT_FILES:
        content = (directory / name).read_bytes()
        # The length keeps the end of one file apart from the start of the next.
        digest.update(f"{name}:{len(content)}\n".encode())
        digest.update(content)
    recipe = {
        "commands": EXTRA_COMMANDS,
        "entrypoint": ENTRYPOINT,
        "cpu": CPU_CORES,
        "memory": MEMORY_GIB,
        "disk": DISK_GIB,
    }
    digest.update(json.dumps(recipe, sort_keys=True).encode())
    return f"{SNAPSHOT_PREFIX}{digest.hexdigest()[:HASH_LENGTH]}"
