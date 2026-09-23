"""Alembic environment, wired for SQLAlchemy 2.0 async engines."""

from __future__ import annotations

import asyncio
from logging.config import fileConfig

# Import every model module so its tables are registered on ``Base.metadata``
# before autogenerate compares the schema.
import app.features.users.models  # noqa: F401,E402
from alembic import context
from app.core.config import settings
from app.db.base import Base
from sqlalchemy import pool
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import async_engine_from_config

config = context.config

# ``python -m app`` runs migrations in-process right before starting the server;
# it sets ``configure_logger`` to False so alembic.ini does not replace the app's
# logging. Existing loggers are never disabled either way.
if config.config_file_name is not None and config.attributes.get("configure_logger", True):
    fileConfig(config.config_file_name, disable_existing_loggers=False)

# Inject the application's database URL rather than hard-coding it in alembic.ini.
# The config object is a ConfigParser with interpolation, so a percent-encoded
# password (``p%40ss`` for ``p@ss``) must have its "%" doubled or Alembic crashes.
config.set_main_option("sqlalchemy.url", settings.database.url.replace("%", "%%"))

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    """Emit SQL to stdout without a live connection."""

    context.configure(
        url=config.get_main_option("sqlalchemy.url"),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        render_as_batch=settings.database.is_sqlite,
    )
    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
        render_as_batch=settings.database.is_sqlite,
    )
    with context.begin_transaction():
        context.run_migrations()


async def run_migrations_online() -> None:
    """Run migrations against a live async engine."""

    section = config.get_section(config.config_ini_section, {})
    connectable = async_engine_from_config(
        section,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
        future=True,
    )
    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)
    await connectable.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    asyncio.run(run_migrations_online())
