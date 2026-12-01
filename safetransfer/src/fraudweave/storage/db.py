"""Database engine and session helpers (T-14).

Nothing here connects at import time. The URL comes from the caller or from `DATABASE_URL`;
secrets live only in the environment (see `.env.example`).
"""

import os
from collections.abc import Mapping

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

URL_ENV = "DATABASE_URL"
_DRIVER_PREFIX = "postgresql+psycopg://"


class DatabaseUrlError(RuntimeError):
    """DATABASE_URL is missing or is not a Postgres URL."""


def to_sqlalchemy_url(url: str) -> str:
    """Return a SQLAlchemy URL on the psycopg 3 driver.

    `.env.example` uses the plain `postgresql://` form that Supabase and libpq also accept;
    SQLAlchemy would pick psycopg2 for it, which this project does not install.
    """
    for plain in ("postgresql://", "postgres://"):
        if url.startswith(plain):
            return _DRIVER_PREFIX + url[len(plain) :]
    if url.startswith(_DRIVER_PREFIX):
        return url
    raise DatabaseUrlError("expected a postgresql:// URL")


def database_url_from_env(environ: Mapping[str, str] | None = None) -> str:
    """Read DATABASE_URL; the message never echoes the value (it holds a password)."""
    value = (environ if environ is not None else os.environ).get(URL_ENV, "").strip()
    if not value:
        raise DatabaseUrlError(f"{URL_ENV} is not set")
    return to_sqlalchemy_url(value)


CONNECT_TIMEOUT_SECONDS = 3


def make_engine(url: str | None = None, *, statement_timeout_ms: int | None = None) -> Engine:
    """Create an engine; `pool_pre_ping` keeps a dropped connection from surfacing as a verdict.

    A hung database must fail fast (the API then answers 503) instead of holding the request until
    the TCP timeout: connecting gives up after a few seconds, and `statement_timeout_ms`, if set,
    stops a slow query on the server side.
    """
    connect_args: dict[str, object] = {"connect_timeout": CONNECT_TIMEOUT_SECONDS}
    if statement_timeout_ms is not None:
        connect_args["options"] = f"-c statement_timeout={int(statement_timeout_ms)}"
    return create_engine(
        to_sqlalchemy_url(url) if url else database_url_from_env(),
        pool_pre_ping=True,
        connect_args=connect_args,
    )


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(engine, expire_on_commit=False)
