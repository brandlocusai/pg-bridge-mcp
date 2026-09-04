# syntax=docker/dockerfile:1.7

# Multi-stage build. The builder carries uv and the full dependency resolution; the
# runtime image gets only the virtualenv and the application, so neither uv nor any
# build tooling ships to production.
#
# No compiler is needed at any point: asyncpg publishes manylinux wheels for CPython
# 3.13, which is why this stays on the slim base rather than needing build-essential.

# --- builder -----------------------------------------------------------------------------

FROM python:3.13-slim-bookworm AS builder

COPY --from=ghcr.io/astral-sh/uv:0.11.12 /uv /usr/local/bin/uv

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

# Dependencies are installed from the lockfile before the source is copied, so editing
# application code does not invalidate the (slow) dependency layer.
COPY pyproject.toml uv.lock README.md ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-install-project

COPY app/ ./app/

# Install the project itself. --no-editable so the venv holds real files rather than a
# path link into a source tree the runtime image does not have.
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable

# --- runtime ------------------------------------------------------------------------------

FROM python:3.13-slim-bookworm AS runtime

# Recorded in /health so a Dockploy rollback can be confirmed from outside the container.
ARG GIT_SHA=unknown

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONFAULTHANDLER=1 \
    PATH="/app/.venv/bin:$PATH" \
    GIT_SHA=${GIT_SHA}

# A fixed high UID/GID, so a bind-mounted volume has predictable ownership and the
# container never runs as root.
RUN groupadd --gid 10001 app \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin app

WORKDIR /app

COPY --from=builder --chown=10001:10001 /app/.venv /app/.venv
COPY --chown=10001:10001 app/ /app/app/

USER 10001:10001

EXPOSE 8000

# Liveness only: this endpoint deliberately does not touch PostgreSQL. If it did, a
# database blip would fail the healthcheck, Docker would restart the container, and a
# short database outage would become an availability outage plus a reconnect storm.
# Use /health/ready for a database-verified probe (from a load balancer, not from here).
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4).status == 200 else 1)"]

# Exec form, so Python is PID 1 and receives SIGTERM directly. With the shell form, the
# signal would go to /bin/sh, uvicorn would never shut down gracefully, and Docker would
# SIGKILL the container after its timeout - dropping in-flight queries and leaving
# connections for PostgreSQL to reap.
CMD ["python", "-m", "app.main"]
