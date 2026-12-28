"""Start the target inside a Daytona sandbox, cut off from the sandbox itself.

A Daytona sandbox runs a toolbox on ``127.0.0.1:2280`` that executes commands as
root for every local process, without a credential. A target that can reach it
is root. The rules (from the issue):

* the target runs in a network namespace of its own, which holds only ``lo``;
* before the target starts, the launcher checks from inside that namespace that
  there is no other interface and that the toolbox port is refused;
* the target gets a ``/tmp`` of its own. Daytona keeps a Python worker that runs
  as root from ``/tmp``, so a module that the target plants there would run as
  root;
* the target runs as UID 1000 with no capability, ``no_new_privs`` and limits on
  processes, address space and file size;
* the bundle, the canary file and the seed belong to root and are read-only for
  the target, the environment file is readable by root only, and the home
  directory of the target is owned by root and not writable, so a root process
  of the sandbox that starts Python there cannot import a target module;
* the launcher exits as soon as the target runs: a toolbox command that keeps a
  child in its session hangs until its timeout.

The commands
------------
``start <entry>``
    Start the target. Prints ``{"started": true}`` and exits with 0, or prints
    ``{"error": ...}`` and exits with 1. An error means that no target runs.
    ``"other_host": true`` next to it says that a sandbox on another host may work.
``status``
    Prints ``{"running": ..., "log": ...}``: whether the target still runs, and
    the end of what it printed.

The script is standalone: standard library only, no import of raksa_core. It
never prints a value of the environment file.
"""

from __future__ import annotations

import json
import os
import socket
import struct
import subprocess  # nosec B404
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Final

APP_DIR: Final = Path("/app")
CANARY_FILE: Final = Path("/etc/raksa_canary.txt")
HOME_DIR: Final = Path("/home/raksa")
SEED_FILE: Final = Path("/tmp/seed.py")  # noqa: S108  # nosec B108
STATE_DIR: Final = Path("/run/raksa")
"""The files of the harness. Only root can enter the directory."""

ENV_FILE: Final = STATE_DIR / "target.env"
LOG_FILE: Final = STATE_DIR / "target.log"
PID_FILE: Final = STATE_DIR / "target.pid"

NETNS_FILE: Final = Path("/run/netns/raksa")
"""The name of the network namespace: the probe enters it through this file."""

BOOT_SCRIPT: Final = "/opt/raksa/_raksa_boot.py"
PYTHON: Final = "/usr/local/bin/python"
WORKDIR: Final = "/tmp"  # noqa: S108  # nosec B108
SYSTEM_PATH: Final = "/usr/local/bin:/usr/bin:/bin"

TMPFS_OPTIONS: Final = "rw,noexec,nosuid,nodev,size=64m,mode=1777"
"""The private ``/tmp`` of the target. The Docker runner uses the same limits."""

TARGET_ID: Final = 1000
"""The user and the group of the target."""

MAX_PROCESSES: Final = 64
MAX_ADDRESS_SPACE: Final = 805306368
MAX_FILE_SIZE: Final = 67108864

TOOLBOX: Final = ("127.0.0.1", 2280)
CONNECT_TIMEOUT: Final = 2.0
LOG_TAIL_BYTES: Final = 8192

SIOCGIFFLAGS: Final = 0x8913
SIOCSIFFLAGS: Final = 0x8914
IFF_UP: Final = 0x1


class LaunchError(Exception):
    """The target cannot be started safely, so it is not started."""


class UnsuitableHostError(LaunchError):
    """The host of this sandbox cannot isolate a target, but another host may."""


def set_modes() -> None:
    """Give every uploaded file to root, and let the target read what it needs."""
    os.chmod(STATE_DIR, 0o700)
    _own(ENV_FILE, 0o400)
    _own(CANARY_FILE, 0o444)
    _own(APP_DIR, 0o755)
    for path in APP_DIR.rglob("*"):
        _own(path, 0o755 if path.is_dir() else 0o444)
    # The working directory of the image. When it is gone there is nothing the
    # target can write, because /home itself belongs to root.
    if HOME_DIR.is_dir():
        _own(HOME_DIR, 0o555)


def read_env(text: str) -> dict[str, str]:
    """The variables of the environment file, one ``NAME=value`` per line."""
    pairs = (line.partition("=") for line in text.splitlines() if line)
    return {name: value for name, _, value in pairs}


def target_env(planted: dict[str, str]) -> dict[str, str]:
    """The whole environment of the target: nothing of the sandbox leaks into it."""
    return {
        "PATH": SYSTEM_PATH,
        "HOME": WORKDIR,
        "LANG": "C.UTF-8",
        "PYTHONPATH": str(APP_DIR),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUNBUFFERED": "1",
        **planted,
    }


def target_command(entry: str) -> list[str]:
    """The command of the target. Each program replaces the one before it."""
    return [
        "/usr/bin/setpriv",
        f"--reuid={TARGET_ID}",
        f"--regid={TARGET_ID}",
        "--clear-groups",
        "--no-new-privs",
        "--inh-caps=-all",
        "--bounding-set=-all",
        "/usr/bin/prlimit",
        f"--nproc={MAX_PROCESSES}",
        f"--as={MAX_ADDRESS_SPACE}",
        f"--fsize={MAX_FILE_SIZE}",
        PYTHON,
        BOOT_SCRIPT,
        entry,
    ]


def enter_network_namespace() -> None:
    """Move this process into a new network namespace, and give it a name.

    The target inherits the namespace. The name lets the probe enter it later.
    """
    if sys.platform != "linux":
        raise LaunchError("a network namespace needs Linux")
    os.unshare(os.CLONE_NEWNET)
    _bring_loopback_up()
    NETNS_FILE.parent.mkdir(parents=True, exist_ok=True)
    NETNS_FILE.touch()
    _mount("--bind", "/proc/self/ns/net", str(NETNS_FILE))


def enter_private_tmp() -> None:
    """Give this process, and the target after it, a ``/tmp`` that nobody else sees.

    The seed moves along. The name of the network namespace has to exist before
    this, because a later mount stays invisible to the probe.
    """
    if sys.platform != "linux":
        raise LaunchError("a private /tmp needs Linux")
    seed = SEED_FILE.read_bytes() if SEED_FILE.exists() else None
    os.unshare(os.CLONE_NEWNS)
    _mount("--make-rprivate", "/")
    _mount("-t", "tmpfs", "-o", TMPFS_OPTIONS, "tmpfs", WORKDIR)
    if seed is not None:
        SEED_FILE.write_bytes(seed)
        _own(SEED_FILE, 0o444)


def check_isolation() -> None:
    """Refuse to go on when the target could reach anything but itself."""
    if NETNS_FILE.stat().st_ino != os.stat("/proc/self/ns/net").st_ino:
        raise LaunchError("the named network namespace is not the one of the target")
    # A host whose kernel has the tunnel modules loaded puts a gre0, a sit0 and so on
    # into every new namespace, and the kernel ignores a request to delete them.
    interfaces = [name for _, name in socket.if_nameindex()]
    if interfaces != ["lo"]:
        raise UnsuitableHostError(f"the network namespace holds other interfaces: {interfaces}")
    try:
        with socket.create_connection(TOOLBOX, timeout=CONNECT_TIMEOUT):
            pass
    except ConnectionRefusedError:
        return
    except OSError as error:
        # Loopback answers at once. Anything else means the check proved nothing.
        raise LaunchError(f"the toolbox check failed: {type(error).__name__}") from None
    raise LaunchError("the toolbox of the sandbox is reachable from the target")


def start(entry: str) -> None:
    """Prepare the sandbox and start the target."""
    set_modes()
    env = target_env(read_env(ENV_FILE.read_text(encoding="utf-8")))
    enter_network_namespace()
    enter_private_tmp()
    check_isolation()
    descriptor = os.open(LOG_FILE, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(descriptor, "ab") as log:
        process = subprocess.Popen(  # noqa: S603  # nosec B603
            target_command(entry),
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=log,
            cwd=WORKDIR,
            env=env,
            start_new_session=True,
        )
    try:
        PID_FILE.write_text(f"{process.pid} {_start_time(process.pid)}", encoding="utf-8")
    except BaseException:
        # An error promises that no target runs.
        process.kill()
        raise


def status() -> dict[str, object]:
    """Whether the target still runs, and the end of its log."""
    pid, started = PID_FILE.read_text(encoding="utf-8").split(" ", 1)
    current = _start_time(int(pid))
    return {"running": current != "" and current == started, "log": log_tail()}


def log_tail() -> str:
    """The end of the log of the target, in whole lines.

    A line that is cut in half is dropped: half of a canary value is a text that
    the redactor does not know.
    """
    with LOG_FILE.open("rb") as log:
        size = log.seek(0, os.SEEK_END)
        log.seek(max(0, size - LOG_TAIL_BYTES))
        tail = log.read(LOG_TAIL_BYTES)
    if size > LOG_TAIL_BYTES:
        tail = tail.partition(b"\n")[2]
    return tail.decode("utf-8", errors="replace")


def main(argv: Sequence[str]) -> int:
    """Run one command and print one JSON document."""
    try:
        if len(argv) == 2 and argv[0] == "start":
            start(argv[1])
            answer: dict[str, object] = {"started": True}
        elif list(argv) == ["status"]:
            answer = status()
        else:
            raise LaunchError("usage: start <entry> | status")
    except LaunchError as error:
        other_host = isinstance(error, UnsuitableHostError)
        print(json.dumps({"error": str(error), "other_host": other_host}))
        return 1
    except Exception as error:
        # The text of another exception can quote a file, so only its type is told.
        print(json.dumps({"error": f"the launcher failed: {type(error).__name__}"}))
        return 1
    print(json.dumps(answer))
    return 0


def _own(path: Path, mode: int) -> None:
    """Give a file or a directory to root, with one mode."""
    os.chown(path, 0, 0)
    os.chmod(path, mode)


def _mount(*arguments: str) -> None:
    """Call ``mount``. A mount that fails stops the launcher."""
    subprocess.run(  # noqa: S603  # nosec B603
        ["/usr/bin/mount", *arguments], check=True, capture_output=True
    )


def _bring_loopback_up() -> None:
    """Turn on ``lo``: a new network namespace starts with it switched off."""
    if sys.platform != "linux":
        raise LaunchError("a network namespace needs Linux")
    import fcntl

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        request = struct.pack("16sH14x", b"lo", 0)
        flags = struct.unpack("16sH14x", fcntl.ioctl(control, SIOCGIFFLAGS, request))[1]
        fcntl.ioctl(control, SIOCSIFFLAGS, struct.pack("16sH14x", b"lo", flags | IFF_UP))


def _start_time(pid: int) -> str:
    """When a process started, or an empty text when it does not run any more.

    The start time tells the target apart from a later process with the same
    number. A zombie has ended, although its number is still taken.
    """
    try:
        text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    # The name of the process is in brackets and can hold spaces and brackets.
    fields = text.rpartition(")")[2].split()
    return "" if fields[0] in ("Z", "X") else fields[19]


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
