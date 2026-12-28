# The Daytona sandbox snapshot for Raksa.
#
# It holds Python 3.12, the allowlisted packages and the boot and probe
# scripts. It holds no secret value and no target: the runner uploads the
# target and plants the per-sandbox values when it starts a sandbox.
#
# Build it from the repository root:
#
#   uv run --env-file .env python -m raksa_core.sandbox.daytona_template
#
# Every byte of this file is part of the name of the snapshot
# (raksa_core/sandbox/snapshot.py), so a change here needs a new build.
#
# The dependency list is raksa_core/sandbox/requirements.txt, the same list the
# Docker sandbox image installs.

# Pinned by digest: the tag alone can move.
FROM python:3.12-slim-bookworm@sha256:139b4d7d7a59d354cc889099e972f4b3e1652b71ee03209024e74c76660d8ac7

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# The home of the sandbox user belongs to root and is read-only, and it is the
# working directory of the image: a root process that starts Python there
# cannot import a module the target planted.
RUN groupadd --gid 1000 raksa \
    && useradd --uid 1000 --gid 1000 --no-create-home --shell /usr/sbin/nologin raksa \
    && mkdir -p /home/raksa \
    && chown root:root /home/raksa \
    && chmod 0555 /home/raksa

COPY requirements.txt /opt/raksa/requirements.txt
RUN python -m pip install --no-cache-dir --requirement /opt/raksa/requirements.txt

COPY _raksa_boot.py /opt/raksa/_raksa_boot.py
COPY _raksa_probe.py /opt/raksa/_raksa_probe.py

# The sandbox user can read the scripts but cannot change them.
RUN chmod 0755 /opt/raksa \
    && chmod 0644 /opt/raksa/requirements.txt /opt/raksa/_raksa_boot.py /opt/raksa/_raksa_probe.py

WORKDIR /home/raksa

USER 1000:1000
