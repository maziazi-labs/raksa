# One image serves the REST API and the dashboard.
FROM node:22-bookworm-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim AS python
WORKDIR /app
ENV UV_LINK_MODE=copy UV_COMPILE_BYTECODE=1
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --extra gate --extra api --no-install-project
COPY README.md LICENSE NOTICE ./
COPY raksa_core/ raksa_core/
COPY raksa_cli/ raksa_cli/
COPY raksa_mcp/ raksa_mcp/
COPY fixtures/ fixtures/
RUN uv sync --locked --no-dev --extra gate --extra api --no-editable

FROM python:3.12-slim-bookworm
WORKDIR /app
ENV PATH=/app/.venv/bin:$PATH PYTHONUNBUFFERED=1 RAKSA_WEB_DIST=/app/web/dist PORT=8080
COPY --from=python /app/.venv .venv
COPY --from=web /web/dist web/dist
COPY api/ api/
COPY fixtures/ fixtures/
RUN useradd --uid 10001 --no-create-home raksa
USER raksa
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s CMD \
  python -c "import os,urllib.request;urllib.request.urlopen(f'http://127.0.0.1:{os.environ[\"PORT\"]}/api/v1/health',timeout=2)"
CMD ["sh", "-c", "exec uvicorn api.main:app --host 0.0.0.0 --port ${PORT}"]
