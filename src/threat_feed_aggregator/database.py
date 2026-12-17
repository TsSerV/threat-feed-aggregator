"""The SQLite database: one file in the data directory (ADR-006)."""

import sqlite3

import structlog
from alembic import command
from alembic.config import Config
from sqlalchemy import URL, Engine, create_engine, event
from sqlalchemy.pool import ConnectionPoolEntry

from threat_feed_aggregator.settings import Settings

DATABASE_FILE = "tfa.db"

log = structlog.stdlib.get_logger()


def create_database_engine(settings: Settings) -> Engine:
    url = URL.create("sqlite", database=str(settings.data_dir / DATABASE_FILE))
    # autocommit=False is the sqlite3 module's standard transaction mode. Its default commits
    # every CREATE and ALTER at once, and a failed migration would stay half applied.
    engine = create_engine(url, connect_args={"autocommit": False})
    event.listen(engine, "connect", _set_up_connection)
    return engine


def _set_up_connection(connection: sqlite3.Connection, _entry: ConnectionPoolEntry) -> None:
    # SQLite ignores both pragmas inside a transaction, and autocommit=False is always in one.
    connection.autocommit = True
    # WAL: web reads while worker writes.
    connection.execute("PRAGMA journal_mode = WAL")
    connection.execute("PRAGMA foreign_keys = ON")
    connection.autocommit = False


def migrate(settings: Settings) -> None:
    """Bring the schema up to date, in one transaction: a failure leaves the database as it was."""
    config = Config()
    config.set_main_option("script_location", "threat_feed_aggregator:migrations")
    engine = create_database_engine(settings)
    try:
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "head")
    finally:
        engine.dispose()
    log.info("database is up to date")
