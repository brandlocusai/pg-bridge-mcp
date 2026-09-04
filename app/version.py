"""Build identity (L0).

Surfaced on ``/health`` so that "did my Dockploy rollback actually take?" is answerable
without shelling into the container. ``GIT_SHA`` is injected as a build arg by the
Dockerfile; it is absent in local development, which is fine.
"""

from __future__ import annotations

import os

__all__ = ["APP_NAME", "GIT_SHA", "VERSION", "build_info"]

APP_NAME = "postgres-mcp"
VERSION = "1.0.0"
GIT_SHA = os.getenv("GIT_SHA", "unknown")


def build_info() -> dict[str, str]:
    return {"name": APP_NAME, "version": VERSION, "commit": GIT_SHA}
