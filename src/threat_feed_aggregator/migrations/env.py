"""Alembic runs this file for every command that needs the database."""

from typing import Any, Literal

from alembic import context
from alembic.autogenerate.api import AutogenContext
from sqlalchemy import Connection

from threat_feed_aggregator.database import create_database_engine
from threat_feed_aggregator.models import Base, UtcDateTime
from threat_feed_aggregator.settings import load_settings


def render_item(kind: str, item: Any, _context: AutogenContext) -> str | Literal[False]:
    """Write our own types as the plain ones they store, so old migrations never need our code."""
    if kind == "type" and isinstance(item, UtcDateTime):
        return "sa.DateTime()"
    return False


def run(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=Base.metadata,
        # True for the connections of create_database_engine. Alembic assumes it is not.
        transactional_ddl=True,
        # SQLite cannot alter most of a table in place; batch mode copies it instead.
        render_as_batch=True,
        render_item=render_item,
    )
    with context.begin_transaction():
        context.run_migrations()


# `tfa migrate` passes its connection. The alembic command, used to write a migration, does not.
if (connection := context.config.attributes.get("connection")) is not None:
    run(connection)
else:
    with create_database_engine(load_settings()).begin() as connection:
        run(connection)
