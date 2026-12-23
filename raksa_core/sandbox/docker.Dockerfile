# The image of the Docker sandbox runner.
#
# Build it from the repository root:
#
#   docker build -f raksa_core/sandbox/docker.Dockerfile \
#     -t raksa-sandbox:local raksa_core/sandbox
#
# The build context is the directory of this file, so the image never carries
# a line of the target it will scan.
#
# The image holds the packages of the import allowlist of the scanner
# (`raksa_core/recon/imports.py`), at the versions of `uv.lock`, and the two
# scripts of the harness: the boot script and the probe. It holds no canary
# value: every sandbox plants its own.

FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp

# The allowlist of the scanner, and nothing else: a target that imports
# anything else cannot run in the sandbox, and the scanner says so before a
# sandbox starts.
RUN pip install --no-cache-dir \
        aiosqlite==0.22.1 \
        fastapi==0.168.4 \
        httpx==0.29.0 \
        pydantic==2.14.4 \
        pyjwt==2.15.1 \
        python-multipart==0.0.37 \
        sqlalchemy==2.1.10 \
        starlette==1.11.2 \
        uvicorn==0.58.0

# The scripts of the harness. They live outside the working directory of the
# target, so a target file never shadows them.
WORKDIR /opt/raksa
COPY _raksa_boot.py /opt/raksa/_raksa_boot.py
COPY _raksa_probe.py /opt/raksa/_raksa_probe.py

# The user of the sandbox: the runner passes `--user 1000:1000` as well, so
# the image is safe to run on its own.
RUN useradd --uid 1000 --user-group --no-create-home --shell /usr/sbin/nologin raksa

# The target writes here. The runner mounts a tmpfs on the same path.
WORKDIR /tmp

CMD ["python", "/opt/raksa/_raksa_boot.py"]
