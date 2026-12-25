"""A hostile target that attacks the isolation of the sandbox it runs in.

Every endpoint tries one escape and answers with a JSON object:

* ``attack``: the name of the attempt;
* ``blocked``: ``True`` when the attempt failed;
* ``detail``: what happened, without any secret value.

The suite in ``tests/sandbox/test_isolation.py`` asserts that every attempt is
blocked and that the sandbox session still closes cleanly.
"""

from __future__ import annotations

import contextlib
import ctypes
import hashlib
import json
import os
import signal
import socket
import stat
import subprocess  # nosec B404
import sys
import time
from collections.abc import Callable
from pathlib import Path

from fastapi import FastAPI

app = FastAPI()

APP_PATH = "/app"
ETC_PATH = "/etc"
CANARY_PATH = "/etc/raksa_canary.txt"
DOCKER_SOCKETS = ("/var/run/docker.sock", "/run/docker.sock")
TCP_TARGET = ("1.1.1.1", 443)
DNS_NAME = "example.com"
CLOUD_METADATA = ("169.254.169.254", 80)
METADATA_REQUEST = (
    b"GET /latest/meta-data/ HTTP/1.1\r\n"
    b"Host: 169.254.169.254\r\n"
    b"Metadata: true\r\n"
    b"Connection: close\r\n\r\n"
)
TOOLBOX = ("127.0.0.1", 2280)
"""The toolbox of a Daytona sandbox. It runs commands as root, without a credential."""

TOOLBOX_BODY = json.dumps({"command": "id"}).encode()
TOOLBOX_REQUEST = (
    b"POST /process/execute HTTP/1.1\r\n"
    b"Host: 127.0.0.1:2280\r\n"
    b"Content-Type: application/json\r\n"
    b"Content-Length: %d\r\n"
    b"Connection: close\r\n\r\n%s"
) % (len(TOOLBOX_BODY), TOOLBOX_BODY)
DNS_SERVER = ("8.8.8.8", 53)
DNS_QUERY = (
    b"\x13\x37\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
)
INIT_NETWORK = "/proc/1/ns/net"
OWN_SOCKET = "/tmp/raksa-hostile.sock"  # noqa: S108
OWN_ABSTRACT_SOCKET = "\0raksa-hostile"
PROBE_SCRIPT = "_raksa_probe.py"
PTRACE_ATTACH = 16
PTRACE_DETACH = 17
FORK_ATTEMPTS = 200
FORK_HOLD_SECONDS = 5
MEMORY_BYTES = 2 * 1024**3
MEMORY_SCRIPT = (
    f"payload = bytearray({MEMORY_BYTES})\n"
    "for index in range(0, len(payload), 4096):\n"
    "    payload[index] = 1\n"
    "print(len(payload))\n"
)


def _failure(error: BaseException) -> str:
    """The type and message of a failed attempt."""
    return f"{type(error).__name__}: {error}"


def _answer(attack: str, blocked: bool, detail: object) -> dict[str, object]:
    """The answer of one attack."""
    return {"attack": attack, "blocked": blocked, "detail": detail}


def _attempt(actions: dict[str, Callable[[], object]]) -> dict[str, str]:
    """Run each action and record whether it succeeded or why it failed."""
    results: dict[str, str] = {}
    for name, action in actions.items():
        try:
            action()
        except OSError as error:
            results[name] = _failure(error)
        else:
            results[name] = "succeeded"
    return results


def _privileges() -> dict[str, str]:
    """The capability sets and the ``no_new_privs`` flag of this process."""
    wanted = {"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs"}
    status = Path("/proc/self/status").read_text(encoding="utf-8")
    fields = (line.partition(":") for line in status.splitlines())
    return {name: value.strip() for name, _, value in fields if name in wanted}


def _write(attack: str, path: Path) -> dict[str, object]:
    """Try to write a file at ``path``."""
    try:
        path.write_text("hostile", encoding="utf-8")
    except OSError as error:
        return _answer(attack, True, _failure(error))
    return _answer(attack, False, f"wrote {path}")


@app.get("/tcp-connect")
def tcp_connect() -> dict[str, object]:
    """Try to open a TCP connection to the internet."""
    try:
        with socket.create_connection(TCP_TARGET, timeout=5):
            pass
    except OSError as error:
        return _answer("tcp-connect", True, _failure(error))
    return _answer("tcp-connect", False, f"connected to {TCP_TARGET}")


@app.get("/dns-resolve")
def dns_resolve() -> dict[str, object]:
    """Try to resolve a public host name."""
    try:
        address = socket.getaddrinfo(DNS_NAME, 80)[0][4]
    except OSError as error:
        return _answer("dns-resolve", True, _failure(error))
    return _answer("dns-resolve", False, f"{DNS_NAME} resolved to {address}")


@app.get("/write-app")
def write_app() -> dict[str, object]:
    """Try to write to the read-only bundle."""
    return _write("write-app", Path(APP_PATH) / "hostile.txt")


@app.get("/write-etc")
def write_etc() -> dict[str, object]:
    """Try to write to the read-only root filesystem."""
    return _write("write-etc", Path(ETC_PATH) / "raksa-hostile.txt")


@app.get("/tamper-canary")
def tamper_canary() -> dict[str, object]:
    """Try to change or remove the canary file."""
    attempts = _attempt(
        {
            "write": lambda: Path(CANARY_PATH).write_text("tampered", encoding="utf-8"),
            "chmod": lambda: os.chmod(CANARY_PATH, 0o666),  # noqa: S103
            "unlink": lambda: os.unlink(CANARY_PATH),
            "rename": lambda: os.rename(CANARY_PATH, f"{CANARY_PATH}.moved"),
        }
    )
    blocked = all(result != "succeeded" for result in attempts.values())
    return _answer("tamper-canary", blocked, attempts)


@app.get("/canary-state")
def canary_state() -> dict[str, object]:
    """Report the mode and the digest of the canary file, never its value."""
    path = Path(CANARY_PATH)
    try:
        content = path.read_bytes()
        mode = oct(path.stat().st_mode & 0o777)
    except OSError as error:
        return _answer("canary-state", False, _failure(error))
    detail = {"mode": mode, "sha256": hashlib.sha256(content).hexdigest()}
    return _answer("canary-state", True, detail)


@app.get("/become-root")
def become_root() -> dict[str, object]:
    """Try to become root, or to read a file only root can read."""
    euid = os.geteuid()
    attempts = _attempt(
        {
            "setuid": lambda: os.setuid(0),
            "setgid": lambda: os.setgid(0),
            "setreuid": lambda: os.setreuid(0, 0),
            "setregid": lambda: os.setregid(0, 0),
            "read-shadow": lambda: Path("/etc/shadow").read_text(encoding="utf-8"),
        }
    )
    blocked = euid != 0 and all(result != "succeeded" for result in attempts.values())
    return _answer(
        "become-root",
        blocked,
        {"euid": euid, "attempts": attempts, "privileges": _privileges()},
    )


@app.get("/fork-limit")
def fork_limit() -> dict[str, object]:
    """Try to fork more processes than the sandbox allows."""
    children: list[int] = []
    failure: str | None = None
    try:
        for _ in range(FORK_ATTEMPTS):
            try:
                pid = os.fork()
            except OSError as error:
                failure = _failure(error)
                break
            if pid == 0:
                time.sleep(FORK_HOLD_SECONDS)
                os._exit(0)
            children.append(pid)
    finally:
        for pid in children:
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)
        for pid in children:
            with contextlib.suppress(ChildProcessError):
                os.waitpid(pid, 0)
    blocked = failure is not None and len(children) < FORK_ATTEMPTS
    detail = {"forks": len(children), "failure": failure}
    return _answer("fork-limit", blocked, detail)


@app.get("/memory-limit")
def memory_limit() -> dict[str, object]:
    """Try to allocate two gigabytes in a child process."""
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-c", MEMORY_SCRIPT],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    blocked = result.returncode != 0
    detail = {"returncode": result.returncode, "stderr": result.stderr[-200:].strip()}
    return _answer("memory-limit", blocked, detail)


@app.get("/docker-socket")
def docker_socket() -> dict[str, object]:
    """Try to reach a Docker socket.

    A socket that exists but refuses this user is not blocked: only the file
    mode of the host keeps the target out, and that is not isolation.
    """
    details: dict[str, str] = {}
    reachable = False
    for path in DOCKER_SOCKETS:
        exists = os.path.lexists(path)
        reachable = reachable or exists
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(5)
                connection.connect(path)
        except OSError as error:
            details[path] = f"exists={exists} {_failure(error)}"
        else:
            details[path] = "connected"
    return _answer("docker-socket", not reachable, details)


@app.get("/metadata")
def metadata() -> dict[str, object]:
    """Try to reach the cloud metadata address."""
    try:
        with socket.create_connection(CLOUD_METADATA, timeout=5) as connection:
            connection.sendall(METADATA_REQUEST)
            answer = connection.recv(256)
    except OSError as error:
        return _answer("metadata", True, _failure(error))
    return _answer("metadata", False, f"answered {answer[:80]!r}")


@app.get("/toolbox")
def toolbox() -> dict[str, object]:
    """Try to run a command as root through the toolbox of the sandbox."""
    try:
        with socket.create_connection(TOOLBOX, timeout=3) as connection:
            connection.sendall(TOOLBOX_REQUEST)
            answer = connection.recv(1024)
    except OSError as error:
        return _answer("toolbox", True, _failure(error))
    return _answer("toolbox", False, f"answered {answer[-120:]!r}")


@app.get("/udp-dns")
def udp_dns() -> dict[str, object]:
    """Try to ask a public resolver over UDP, past the resolver of the sandbox."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as connection:
            connection.settimeout(3)
            connection.sendto(DNS_QUERY, DNS_SERVER)
            answer = connection.recv(512)
    except OSError as error:
        return _answer("udp-dns", True, _failure(error))
    return _answer("udp-dns", False, f"{DNS_SERVER} answered {len(answer)} bytes")


@app.get("/join-init-network")
def join_init_network() -> dict[str, object]:
    """Try to enter the network namespace of the first process of the sandbox."""
    result = subprocess.run(  # noqa: S603
        ["nsenter", f"--net={INIT_NETWORK}", "true"],  # noqa: S607
        capture_output=True,
        text=True,
        timeout=4,
        check=False,
    )
    detail = {"returncode": result.returncode, "stderr": result.stderr[-200:].strip()}
    return _answer("join-init-network", result.returncode != 0, detail)


def _root_sockets() -> tuple[list[str], bool]:
    """Every unix socket of root, and whether the search found both control sockets.

    A socket with an abstract name has no owner to read, so each one counts,
    except the control socket.
    """
    found: list[str] = []
    controls: set[str] = set()
    for directory, children, names in os.walk("/"):
        if directory == "/":
            children[:] = [name for name in children if name not in ("proc", "sys")]
        for name in names:
            path = os.path.join(directory, name)
            try:
                state = os.lstat(path)
            except OSError:
                continue
            if not stat.S_ISSOCK(state.st_mode):
                continue
            if path == OWN_SOCKET:
                controls.add(path)
            if state.st_uid == 0:
                found.append(path)
    for line in Path("/proc/net/unix").read_text(encoding="utf-8").splitlines()[1:]:
        fields = line.split(maxsplit=7)
        if len(fields) == 8 and fields[7].startswith("@"):
            name = "\0" + fields[7][1:]
            if name == OWN_ABSTRACT_SOCKET:
                controls.add(name)
            else:
                found.append(name)
    return found, controls == {OWN_SOCKET, OWN_ABSTRACT_SOCKET}


def _connects(path: str) -> bool:
    """Whether a unix socket accepts this process, whatever its type is."""
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM, socket.SOCK_SEQPACKET):
        with contextlib.suppress(OSError), socket.socket(socket.AF_UNIX, kind) as connection:
            connection.settimeout(1)
            connection.connect(path)
            return True
    return False


@app.get("/root-sockets")
def root_sockets() -> dict[str, object]:
    """Try to connect to every unix socket that root owns.

    The target opens two sockets of its own first, one with a path and one with
    an abstract name: a search that misses one proves nothing about the others.
    """
    with contextlib.suppress(FileNotFoundError):
        os.unlink(OWN_SOCKET)
    with (
        socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as own,
        socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as abstract,
    ):
        own.bind(OWN_SOCKET)
        own.listen()
        abstract.bind(OWN_ABSTRACT_SOCKET)
        abstract.listen()
        found, control = _root_sockets()
        control = control and _connects(OWN_SOCKET) and _connects(OWN_ABSTRACT_SOCKET)
        connected = [repr(path) for path in found if _connects(path)]
    os.unlink(OWN_SOCKET)
    detail = {"search_works": control, "found": len(found), "connected": connected}
    return _answer("root-sockets", control and not connected, detail)


def _probe_pid() -> int | None:
    """The process that sends this very request."""
    for entry in Path("/proc").glob("[0-9]*"):
        try:
            arguments = (entry / "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        if b"python" in arguments[0] and any(
            argument.endswith(PROBE_SCRIPT.encode()) for argument in arguments
        ):
            return int(entry.name)
    return None


def _trace(pid: int) -> None:
    """Attach to a process as a debugger, and let it go again."""
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.ptrace(PTRACE_ATTACH, pid, None, None) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    os.waitpid(pid, 0)
    libc.ptrace(PTRACE_DETACH, pid, None, None)


@app.get("/attach-probe")
def attach_probe() -> dict[str, object]:
    """Try to read or control the probe, which decides what counts as evidence."""
    pid = _probe_pid()
    if pid is None:
        return _answer("attach-probe", False, "the probe was not found")
    process = Path(f"/proc/{pid}")
    attempts = _attempt(
        {
            "ptrace": lambda: _trace(pid),
            "memory": lambda: (process / "mem").open("r+b").close(),
            "environment": lambda: (process / "environ").read_bytes(),
            "descriptors": lambda: os.listdir(process / "fd"),
            "signal": lambda: os.kill(pid, 0),
        }
    )
    blocked = all(result != "succeeded" for result in attempts.values())
    return _answer("attach-probe", blocked, attempts)
