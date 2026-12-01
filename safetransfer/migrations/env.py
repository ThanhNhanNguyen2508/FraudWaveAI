"""Alembic environment: URL from the caller or DATABASE_URL, metadata from the models."""

from alembic import context
from sqlalchemy import create_engine

from fraudweave.storage.db import database_url_from_env, to_sqlalchemy_url
from fraudweave.storage.models import Base

config = context.config
target_metadata = Base.metadata


def _url() -> str:
    explicit = config.get_main_option("sqlalchemy.url")
    return to_sqlalchemy_url(explicit) if explicit else database_url_from_env()


def run_migrations_online() -> None:
    engine = create_engine(_url())
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()


run_migrations_online()
