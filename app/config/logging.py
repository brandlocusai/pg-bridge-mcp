"""structlog configuration (L1).

JSON by default so a log shipper can parse it; ``console`` is available for local
development. The redaction processor is installed first in the chain that touches
values, so nothing downstream can render a secret.
"""

from __future__ import annotations

import logging
import sys
from typing import Any

import structlog

from app.config.settings import Settings
from app.observability.redact import Redactor


def configure_logging(settings: Settings) -> None:
    """Install structlog and route stdlib logging through it.

    Third-party libraries (uvicorn, asyncpg) log via stdlib; routing them through the
    same processor chain means their output is also redacted and also JSON.
    """
    redactor = Redactor(settings.redaction_targets())
    level = getattr(logging, settings.log_level)

    shared: list[Any] = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.UnicodeDecoder(),
        # Must run after everything that adds values and before any renderer.
        redactor,
    ]

    if settings.log_format == "json":
        renderer: Any = structlog.processors.JSONRenderer()
    else:
        renderer = structlog.dev.ConsoleRenderer(colors=False)

    structlog.configure(
        processors=[
            *shared,
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.make_filtering_bound_logger(level),
        cache_logger_on_first_use=True,
    )

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(
        structlog.stdlib.ProcessorFormatter(
            foreign_pre_chain=shared,
            processors=[
                structlog.stdlib.ProcessorFormatter.remove_processors_meta,
                renderer,
            ],
        )
    )

    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level)

    # uvicorn installs its own handlers and would otherwise double-print every line.
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        noisy = logging.getLogger(name)
        noisy.handlers.clear()
        noisy.propagate = True

    # asyncpg logs connection churn at INFO, which is noise in normal operation.
    logging.getLogger("asyncpg").setLevel(max(level, logging.WARNING))


def get_logger(name: str) -> structlog.stdlib.BoundLogger:
    return structlog.stdlib.get_logger(name)
