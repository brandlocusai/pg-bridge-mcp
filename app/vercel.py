"""Vercel ASGI entrypoint.

Vercel imports the top-level ``app`` object and serves every request through it.  Keep
this module intentionally small: the normal container entrypoint remains ``app.main``
and both deployment targets construct the exact same application.
"""

from app.main import create_app

app = create_app()
