"""Connections to the Brandlocus platform database (Neon), shared by the platform modules."""

from __future__ import annotations

import ssl

import asyncpg


def platform_ssl_context(dsn: str) -> ssl.SSLContext | None:
    """TLS for the platform database.

    Neon requires TLS; its pooled endpoints present certificates that do not match the
    hostname asyncpg dials, so verification is relaxed exactly as it always has been here.
    """
    if "neon.tech" in dsn or "sslmode=require" in dsn:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return None


async def connect_platform(dsn: str, *, connect_timeout: float = 10.0) -> asyncpg.Connection:
    # statement_cache_size=0: the platform database is commonly a transaction pooler.
    return await asyncpg.connect(
        dsn, timeout=connect_timeout, ssl=platform_ssl_context(dsn), statement_cache_size=0
    )
