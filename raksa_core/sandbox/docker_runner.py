"""Run a target in a hardened Docker container.

The Docker runner is the self-hosted sandbox: it needs a Docker daemon and the
image of ``docker.Dockerfile``, nothing else. A scan that uses it costs no
money and gives the same answer every time.

The rules (from the issue):

* the container has no network, no capability, a read-only root filesystem, a
  small writable ``/tmp``, and a small memory and process budget;
* the bundle is mounted at ``/app`` and is never written to, the canary file
  is mounted at ``/etc/raksa_canary.txt`` with the mode ``0444``, and the
  working directory is ``/tmp``, so a target that writes a file cannot reach
  the bundle;
* the canary values travel in an environment file and never in the arguments
  of the Docker CLI: the process list of the host is readable by every user
  of the machine;
* every container carries the label ``raksa``, so a leftover is findable with
  ``docker ps -a --filter label=raksa``;
* the container and the temporary files are removed when the sandbox closes,
  and also when the start fails, times out or is interrupted;
* no daemon or no image is a `SandboxUnavailableError`, and a target that
  does not come up is a `SandboxBootError`.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import shutil
import subprocess  # nosec B404
import tempfile
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Final

from raksa_core.redaction import Redactor
from raksa_core.sandbox.base import (
    CanarySet,
    ProbeResult,
    SandboxBootError,
    SandboxSession,
    SandboxUnavailableError,
)
from raksa_core.sandbox.canary import canary_env, canary_file
from raksa_core.schemas import ExecutionMode, HttpRequestSpec, TargetBundle

DEFAULT_IMAGE: Final = "raksa-sandbox:local"
"""The image the runner starts. It is built from ``docker.Dockerfile``."""

BOOT_SCRIPT: Final = "/opt/raksa/_raksa_boot.py"
"""The boot script inside the image."""

PROBE_SCRIPT: Final = "/opt/raksa/_raksa_probe.py"
"""The probe script inside the image."""

HEALTH_PATH: Final = "/__raksa_health"
"""The health route of the harness.

The boot script owns this path. It is written here as well because the boot
script runs inside the image, where ``raksa_core`` does not exist, and the
runner must not import it: the core package has to stay free of FastAPI.
"""

APP_PATH: Final = "/app"
"""Where the bundle is mounted."""

CANARY_PATH: Final = "/etc/raksa_canary.txt"
"""Where the canary file is mounted."""

WORKDIR: Final = "/tmp"  # noqa: S108  # nosec B108
"""The working directory of the target.

It is the one writable path of the container, so a target that writes a file
cannot reach the bundle.
"""

TMPFS: Final = "/tmp:rw,noexec,nosuid,size=64m"  # noqa: S108  # nosec B108
"""The only writable path of the container."""

CONTAINER_USER: Final = "1000:1000"
"""The user of the target: it is never root."""

LABEL_KEY: Final = "raksa"
"""The label of every container of raksa."""

LABEL_SANDBOX: Final = "raksa.sandbox"
"""The label that names the sandbox of a container."""

SEED_FILENAME: Final = "seed.py"
"""The seed of the target.

The boot script looks for the seed in the working directory of the process,
and the working directory of the sandbox is ``/tmp``. The seed of the bundle
is therefore mounted there, next to the target, and not inside the read-only
``/app``.
"""

WORKDIR_ENV: Final = "RAKSA_SANDBOX_WORKDIR"
"""The directory the sandbox files live in, when it is set."""

DEFAULT_BOOT_TIMEOUT: Final = 60.0
"""How long the target has to answer on the health route."""

DAEMON_TIMEOUT: Final = 30.0
"""How long a call to the Docker CLI may take."""

EXEC_TIMEOUT: Final = 30.0
"""How long a probe inside the container may take, besides its own deadlines."""

PROBE_REQUEST_TIMEOUT: Final = 5.0
"""The deadline of one request of the probe."""

POLL_INTERVAL: Final = 0.25
"""How long the runner waits between two health checks."""

REMOVE_TIMEOUT: Final = 10.0
"""How long the removal of a container may take."""

REMOVE_ATTEMPTS: Final = 6
"""How often the removal looks for a container the daemon created late."""

REMOVE_PAUSE: Final = 0.25
"""How long the removal waits between two attempts."""

MESSAGE_LIMIT: Final = 200
"""How much of a message of the target reaches the report."""


@dataclass(frozen=True, slots=True)
class SandboxWorkdir:
    """The files one sandbox needs on the host.

    Every path is inside `root`, and `root` is removed when the sandbox
    closes.
    """

    root: Path
    app: Path
    canary: Path
    env: Path
    seed: Path | None = None

    def remove(self) -> None:
        """Remove the files of the sandbox. A failure is not worth a crash."""
        shutil.rmtree(self.root, ignore_errors=True)


class DockerRunner:
    """The sandbox runner that uses a local Docker daemon.

    The runner never builds the image: an image that is missing is a
    `SandboxUnavailableError`, so a scan cannot silently run on an image
    nobody checked.
    """

    def __init__(
        self,
        *,
        image: str = DEFAULT_IMAGE,
        boot_timeout: float = DEFAULT_BOOT_TIMEOUT,
        docker: str = "docker",
    ) -> None:
        self._image = image
        self._boot_timeout = boot_timeout
        self._binary = shutil.which(docker) or docker
        self._base: Path | None = None

    @property
    def image(self) -> str:
        """The image the runner starts."""
        return self._image

    @property
    def mode(self) -> ExecutionMode:
        """The execution mode of a sandbox of this runner."""
        return "LIVE_DOCKER_SANDBOX"

    async def start(self, bundle: TargetBundle, canaries: CanarySet) -> SandboxSession:
        """Boot a fresh sandbox with the target and return the session.

        The sandbox is gone when this method raises: a failure never leaves a
        container behind.
        """
        await self._ensure_daemon()
        await self._ensure_image()
        base = await self._shared_base()
        workdir = _write_workdir(base, bundle, canaries)
        container = container_name()
        redactor = Redactor.from_canary_set(canaries)
        try:
            await self._run_container(container, workdir, bundle)
            session = DockerSession(
                runner=self,
                container=container,
                workdir=workdir,
                redactor=redactor,
            )
            await session.wait_until_healthy(self._boot_timeout)
        except BaseException:
            # The daemon may still create the container of a start that was
            # cancelled, so the removal waits for it.
            self._remove_container(container, late=True)
            workdir.remove()
            raise
        return session

    async def _ensure_daemon(self) -> None:
        """Fail early when there is no daemon to talk to."""
        code, _, err = await self._call("info", "--format", "{{.ServerVersion}}")
        if code != 0:
            raise SandboxUnavailableError(
                f"the docker daemon does not answer: {_first_line(err) or 'no answer'}"
            )

    async def _ensure_image(self) -> None:
        """Fail early when the image of the sandbox is not on this machine."""
        code, _, _ = await self._call("image", "inspect", self._image)
        if code != 0:
            raise SandboxUnavailableError(
                f"the image {self._image!r} is not on this machine; build it with "
                f"`docker build -f raksa_core/sandbox/docker.Dockerfile -t {self._image} "
                "raksa_core/sandbox`"
            )

    async def _shared_base(self) -> Path:
        """The directory the sandbox files live in.

        The daemon of Docker shares the paths of the host it runs on, and a
        remote daemon shares none of them. The runner asks the daemon which
        directories it can see, and takes the first one that works.
        """
        if self._base is not None:
            return self._base
        for candidate in _base_candidates():
            resolved = candidate.resolve()
            if await self._daemon_sees(resolved):
                self._base = resolved
                return resolved
        raise SandboxUnavailableError(
            "the docker daemon cannot see any of the directories of this host; "
            f"set {WORKDIR_ENV} to a directory the daemon shares"
        )

    async def _daemon_sees(self, base: Path) -> bool:
        """Whether the daemon can see the files of a directory."""
        probe = base / f".raksa-probe-{uuid.uuid4().hex}"
        try:
            probe.mkdir(parents=True, exist_ok=True)
            (probe / "probe.txt").write_text("ok", encoding="utf-8")
            code, _, _ = await self._call(
                "run",
                "--rm",
                "--network=none",
                "--volume",
                f"{probe}:/probe:ro",
                "--entrypoint",
                "python",
                self._image,
                "-c",
                "import os, sys; sys.exit(0 if os.path.isfile('/probe/probe.txt') else 1)",
            )
        except OSError:
            return False
        finally:
            shutil.rmtree(probe, ignore_errors=True)
        return code == 0

    def _run_arguments(
        self,
        container: str,
        workdir: SandboxWorkdir,
        bundle: TargetBundle,
    ) -> list[str]:
        """The arguments of the Docker CLI that starts the sandbox.

        The canary values are not in this list: they travel in the
        environment file, so they never show up in the process list of the
        host.
        """
        arguments = [
            "run",
            "--detach",
            "--name",
            container,
            "--label",
            f"{LABEL_KEY}=1",
            "--label",
            f"{LABEL_SANDBOX}={container}",
            "--network=none",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--read-only",
            "--tmpfs",
            TMPFS,
            "--pids-limit=64",
            "--user",
            CONTAINER_USER,
            "--memory=512m",
            "--memory-swap=512m",
            "--cpus=1",
            "--workdir",
            WORKDIR,
            "--env",
            "PYTHONPATH=/app",
            "--env",
            "PYTHONDONTWRITEBYTECODE=1",
            "--env-file",
            str(workdir.env),
            "--volume",
            f"{workdir.app}:{APP_PATH}:ro",
            "--volume",
            f"{workdir.canary}:{CANARY_PATH}:ro",
        ]
        if workdir.seed is not None:
            arguments.extend(["--volume", f"{workdir.seed}:{WORKDIR}/{SEED_FILENAME}:ro"])
        arguments.extend([self._image, "python", BOOT_SCRIPT, bundle.entry_file])
        return arguments

    async def _run_container(
        self,
        container: str,
        workdir: SandboxWorkdir,
        bundle: TargetBundle,
    ) -> None:
        """Start the container of the sandbox."""
        code, _, err = await self._call(*self._run_arguments(container, workdir, bundle))
        if code != 0:
            raise SandboxBootError(_first_line(err) or "the container of the sandbox did not start")

    async def _exec(
        self,
        container: str,
        command: Sequence[str],
        *,
        stdin: bytes | None = None,
        deadline: float = EXEC_TIMEOUT,
    ) -> tuple[int, bytes, bytes]:
        """Run a command inside the container of the sandbox."""
        arguments = ["exec"]
        if stdin is not None:
            arguments.append("-i")
        arguments.extend([container, *command])
        return await self._call(*arguments, stdin=stdin, deadline=deadline)

    async def _is_running(self, container: str) -> bool:
        """Whether the container of the sandbox is still running."""
        code, out, _ = await self._call(
            "inspect",
            "--format",
            "{{.State.Running}}",
            container,
        )
        return code == 0 and out.strip() == b"true"

    async def _boot_failure(self, container: str, redactor: Redactor) -> SandboxBootError:
        """The failure of a target that did not come up.

        The boot script prints one JSON line with the type of the exception of
        the target and a short message. The message can name a canary value,
        so it is redacted before it leaves the runner.
        """
        _, out, err = await self._call("logs", "--tail", "50", container)
        text = (out + b"\n" + err).decode("utf-8", errors="replace")
        return SandboxBootError(redactor.redact(_boot_message(text)))

    def _remove_container(self, container: str, *, late: bool = False) -> None:
        """Remove the container of the sandbox, by name and by label.

        The removal is synchronous on purpose: a sandbox that is torn down
        while the task is being cancelled has to be gone anyway, and a call
        that awaits would be cancelled with it.

        The daemon can create the container after the CLI that asked for it
        died, so the removal looks for the label of this sandbox and repeats
        while a container of it is still there. `late` says that the daemon
        may still be busy: the removal then waits for it.
        """
        with contextlib.suppress(Exception):
            subprocess.run(  # noqa: S603  # nosec B603
                [self._binary, "rm", "--force", "--volumes", container],
                capture_output=True,
                check=False,
                timeout=REMOVE_TIMEOUT,
            )
        attempts = REMOVE_ATTEMPTS if late else 1
        for attempt in range(attempts):
            if attempt:
                # The pause is only between two attempts: a sandbox that
                # closes normally never waits.
                time.sleep(REMOVE_PAUSE)
            left = self._containers_of(container)
            if left:
                with contextlib.suppress(Exception):
                    subprocess.run(  # noqa: S603  # nosec B603
                        [self._binary, "rm", "--force", *left],
                        capture_output=True,
                        check=False,
                        timeout=REMOVE_TIMEOUT,
                    )

    def _containers_of(self, container: str) -> list[str]:
        """The containers that carry the label of this sandbox."""
        with contextlib.suppress(Exception):
            result = subprocess.run(  # noqa: S603  # nosec B603
                [self._binary, "ps", "-aq", "--filter", f"label={LABEL_SANDBOX}={container}"],
                capture_output=True,
                text=True,
                check=False,
                timeout=REMOVE_TIMEOUT,
            )
            return [line.strip() for line in result.stdout.splitlines() if line.strip()]
        return []

    async def _call(
        self,
        *arguments: str,
        stdin: bytes | None = None,
        deadline: float = DAEMON_TIMEOUT,
    ) -> tuple[int, bytes, bytes]:
        """Call the Docker CLI and return its exit code and its output."""
        try:
            process = await asyncio.create_subprocess_exec(
                self._binary,
                *arguments,
                stdin=asyncio.subprocess.PIPE if stdin is not None else asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except OSError as error:
            raise SandboxUnavailableError(f"the docker CLI cannot run: {error}") from None
        try:
            async with asyncio.timeout(deadline):
                out, err = await process.communicate(stdin)
        except TimeoutError:
            await _kill(process)
            raise SandboxUnavailableError(
                f"the docker command {arguments[0]!r} did not answer in {deadline} seconds"
            ) from None
        except BaseException:
            # The call was cancelled. The CLI must not survive it: it would
            # go on and create a container that nobody waits for.
            await _kill(process)
            raise
        return process.returncode or 0, out, err


class DockerSession:
    """One running copy of the target, inside a container."""

    def __init__(
        self,
        *,
        runner: DockerRunner,
        container: str,
        workdir: SandboxWorkdir,
        redactor: Redactor,
    ) -> None:
        self._runner = runner
        self._container = container
        self._workdir = workdir
        self._redactor = redactor
        self._closed = False

    @property
    def container(self) -> str:
        """The name of the container of the sandbox."""
        return self._container

    @property
    def workdir(self) -> SandboxWorkdir:
        """The files of the sandbox on the host."""
        return self._workdir

    async def health(self) -> int:
        """The status of the health route of the harness.

        The status is 0 when the target does not answer yet.
        """
        results = await self._probe([HttpRequestSpec(method="GET", path=HEALTH_PATH)])
        return results[0].status

    async def probe(self, requests: Sequence[HttpRequestSpec]) -> list[ProbeResult]:
        """Send the requests from inside the sandbox and return the answers."""
        return await self._probe(requests)

    async def close(self) -> None:
        """Remove the container and the files of the sandbox."""
        if self._closed:
            return
        self._closed = True
        self._runner._remove_container(self._container)
        self._workdir.remove()

    async def wait_until_healthy(self, deadline: float) -> None:
        """Wait until the target answers on the health route.

        A target that exits before it answers is a boot failure, and the
        message of the boot script says why.
        """
        loop = asyncio.get_running_loop()
        expires = loop.time() + deadline
        while True:
            if await self._health_status() == 200:
                return
            if not await self._runner._is_running(self._container):
                raise await self._runner._boot_failure(self._container, self._redactor)
            if loop.time() >= expires:
                raise SandboxBootError(
                    f"the target did not answer on {HEALTH_PATH} within {deadline} seconds"
                )
            await asyncio.sleep(POLL_INTERVAL)

    async def _health_status(self) -> int:
        """The status of the health route, or 0 when it does not answer."""
        try:
            return await self.health()
        except SandboxBootError:
            return 0

    async def _probe(self, requests: Sequence[HttpRequestSpec]) -> list[ProbeResult]:
        """Send the requests to the probe of the container and read the answers."""
        payload = json.dumps([request.model_dump() for request in requests]).encode("utf-8")
        deadline = max(EXEC_TIMEOUT, PROBE_REQUEST_TIMEOUT * len(requests) + 15.0)
        code, out, err = await self._runner._exec(
            self._container,
            ["python", PROBE_SCRIPT],
            stdin=payload,
            deadline=deadline,
        )
        text = out.decode("utf-8", errors="replace")
        if code != 0:
            raise SandboxBootError(self._redactor.redact(_probe_message(text, err)))
        try:
            document = json.loads(text)
        except json.JSONDecodeError:
            raise SandboxBootError(
                self._redactor.redact("the probe of the sandbox did not answer with JSON")
            ) from None
        return [ProbeResult.model_validate(result) for result in document]


async def _kill(process: asyncio.subprocess.Process) -> None:
    """Kill a Docker CLI that must not go on.

    The wait is not interrupted by a second cancellation: the process has to
    be gone before the caller cleans up after it.
    """
    with contextlib.suppress(ProcessLookupError):
        process.kill()
    with contextlib.suppress(BaseException):
        await process.wait()


def container_name() -> str:
    """The name of the container of one sandbox."""
    return f"raksa-sandbox-{uuid.uuid4().hex[:12]}"


def _base_candidates() -> list[Path]:
    """The directories the sandbox files may live in, best first."""
    candidates: list[Path] = []
    override = os.environ.get(WORKDIR_ENV)
    if override:
        candidates.append(Path(override))
    candidates.append(Path(tempfile.gettempdir()))
    candidates.append(Path.home() / ".cache" / "raksa" / "sandbox")
    return candidates


def _write_workdir(
    base: Path,
    bundle: TargetBundle,
    canaries: CanarySet,
) -> SandboxWorkdir:
    """Write the files one sandbox needs on the host.

    The bundle is written as text, so a hostile file never reaches the disk
    of the host as something executable.
    """
    for name in bundle.files:
        _file_in(base, name)
    root = base / f"raksa-sandbox-{uuid.uuid4().hex}"
    root.mkdir(parents=True, exist_ok=False)
    try:
        os.chmod(root, 0o700)
        app = root / "app"
        app.mkdir()
        for name, content in bundle.files.items():
            path = _file_in(app, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
            os.chmod(path, 0o644)
        canary = root / "raksa_canary.txt"
        canary.write_text(canary_file(canaries).content, encoding="utf-8")
        os.chmod(canary, canary_file(canaries).mode)
        env = root / "canary.env"
        env.write_text(_env_file(canaries), encoding="utf-8")
        os.chmod(env, 0o600)
        seed: Path | None = None
        if SEED_FILENAME in bundle.files:
            seed = root / SEED_FILENAME
            seed.write_text(bundle.files[SEED_FILENAME], encoding="utf-8")
            os.chmod(seed, 0o644)
    except BaseException:
        shutil.rmtree(root, ignore_errors=True)
        raise
    return SandboxWorkdir(root=root, app=app, canary=canary, env=env, seed=seed)


def _file_in(root: Path, name: str) -> Path:
    """The path of one file of the bundle inside the mounted directory.

    A name that leaves the directory is refused: the bundle is untrusted
    input, and a file of the bundle never decides where it is written.
    """
    parts = PurePosixPath(name).parts
    if not parts or PurePosixPath(name).is_absolute():
        raise SandboxBootError(f"the bundle holds a file outside the target: {name!r}")
    if any(part in ("..", "") for part in parts):
        raise SandboxBootError(f"the bundle holds a file outside the target: {name!r}")
    path = root.joinpath(*parts)
    if not path.resolve().is_relative_to(root.resolve()):
        raise SandboxBootError(f"the bundle holds a file outside the target: {name!r}")
    return path


def _env_file(canaries: CanarySet) -> str:
    """The environment file that carries the canary values.

    The file is read by the Docker CLI, so the values never reach the
    process list of the host. The values are hexadecimal, so no line of the
    file can hold a second line.
    """
    lines = [f"{name}={value}" for name, value in sorted(canary_env(canaries).items())]
    return "\n".join(lines) + "\n"


def _first_line(text: bytes) -> str:
    """The first line of the output of the Docker CLI."""
    return _first_line_of(text.decode("utf-8", errors="replace"))


def _first_line_of(text: str) -> str:
    """The first line of a text, without the rest of it."""
    for line in text.splitlines():
        if line.strip():
            return line.strip()[:MESSAGE_LIMIT]
    return ""


def _boot_message(text: str) -> str:
    """The message of the boot script, or the last line it printed.

    The boot script prints one JSON line with the type of the exception of the
    target and a short message. Anything else is a line of a log of the
    target.
    """
    for line in reversed(text.splitlines()):
        stripped = line.strip()
        if not stripped.startswith("{"):
            continue
        try:
            document = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if isinstance(document, dict) and "error" in document:
            message = str(document.get("message") or document["error"])
            return message[:MESSAGE_LIMIT]
    return _first_line_of(text) or "the target did not start"


def _probe_message(text: str, err: bytes) -> str:
    """The message of a probe that failed."""
    for line in reversed(text.splitlines()):
        stripped = line.strip()
        if not stripped.startswith("{"):
            continue
        try:
            document = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if isinstance(document, dict) and "error" in document:
            error = document["error"]
            if isinstance(error, dict):
                return str(error.get("message") or error.get("type") or "the probe failed")
            return str(error)
    return _first_line(err) or "the probe of the sandbox failed"
