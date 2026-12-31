"""The SQLite database: one file in the data directory (ADR-006)."""

import sqlite3

import structlog
from alembic import command
from alembic.config import Config
from sqlalchemy import URL, Connection, Engine, create_engine, event
from sqlalchemy.exc import OperationalError
from sqlalchemy.pool import ConnectionPoolEntry

from threat_feed_aggregator import search
from threat_feed_aggregator.settings import Settings

DATABASE_FILE = "tfa.db"

log = structlog.stdlib.get_logger()


# How long a statement waits for a lock that another process holds before it fails. The
# longest holder is the worker's pass over every item: about 4 s at the size this is built
# for.
BUSY_SECONDS = 10.0


def create_database_engine(
    settings: Settings, *, write_lock_at_begin: bool = True, wait_for_lock: bool = True
) -> Engine:
    """The engine of a process that writes, or with `write_lock_at_begin=False` of the
    dashboard.

    Two processes write to the file: the worker, and the dashboard with what the reader
    marks. SQLite refuses a write at once, without waiting, in a transaction that has read
    before another process wrote: what it read is out of date. So a transaction of the
    worker takes the write lock when it begins, and a write of the dashboard waits for it.
    The dashboard takes no lock at the start, or every page would wait for the worker. A
    write of the dashboard is therefore one statement that reads nothing before it.

    With `wait_for_lock=False` a statement that finds the lock taken fails at once. That is
    for a write of the dashboard that can be left out and made up for later, so that no
    page waits for it.
    """
    url = URL.create("sqlite", database=str(settings.data_dir / DATABASE_FILE))
    engine = create_engine(
        url,
        # An error of a statement names the statement and not the values it was given. Its
        # message is logged, and the values are what the reader searched for, the text of a
        # feed, and the reasons of a score, which name the operator's stack.
        hide_parameters=True,
        connect_args={
            # The driver begins no transaction by itself: the hook below does, so that it can
            # say how. Left to itself the driver begins none before a CREATE or an ALTER, and
            # a failed migration would stay half applied. Both are said in full, because the
            # default of `autocommit` is due to change.
            "autocommit": sqlite3.LEGACY_TRANSACTION_CONTROL,
            "isolation_level": None,
            "timeout": BUSY_SECONDS if wait_for_lock else 0,
        },
    )
    event.listen(engine, "connect", _set_up_connection)
    event.listen(engine, "begin", _begin_with_write_lock if write_lock_at_begin else _begin)
    return engine


def is_busy(error: OperationalError) -> bool:
    """Whether a statement failed because another process held a lock for longer than
    BUSY_SECONDS.
    """
    return getattr(error.orig, "sqlite_errorcode", None) == sqlite3.SQLITE_BUSY


def _set_up_connection(connection: sqlite3.Connection, _entry: ConnectionPoolEntry) -> None:
    # WAL: web reads while worker writes.
    connection.execute("PRAGMA journal_mode = WAL")
    connection.execute("PRAGMA foreign_keys = ON")
    # What the search of the Feed view asks SQLite for is a function of the package.
    search.register(connection)


def _begin_with_write_lock(connection: Connection) -> None:
    connection.exec_driver_sql("BEGIN IMMEDIATE")


def _begin(connection: Connection) -> None:
    connection.exec_driver_sql("BEGIN")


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
