from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import Engine, inspect, text
from sqlalchemy.exc import OperationalError

from threat_feed_aggregator.database import create_database_engine, migrate
from threat_feed_aggregator.models import Base
from threat_feed_aggregator.settings import Settings, load_settings


@pytest.fixture
def settings() -> Settings:
    return load_settings()


@pytest.fixture
def engine(settings: Settings) -> Iterator[Engine]:
    engine = create_database_engine(settings)
    yield engine
    engine.dispose()


def test_the_database_is_one_file_in_the_data_directory(settings: Settings, tmp_path: Path) -> None:
    migrate(settings)

    assert [path.name for path in tmp_path.glob("*.db")] == ["tfa.db"]


def test_connections_use_wal_and_enforce_foreign_keys(engine: Engine) -> None:
    with engine.connect() as connection:
        assert connection.scalar(text("PRAGMA journal_mode")) == "wal"
        assert connection.scalar(text("PRAGMA foreign_keys")) == 1


def test_creating_a_table_is_rolled_back_with_its_transaction(engine: Engine) -> None:
    # The sqlite3 module commits DDL at once unless it is told not to.
    with engine.connect() as connection:
        connection.execute(text("CREATE TABLE half_done (id INTEGER)"))
        connection.rollback()

    assert inspect(engine).get_table_names() == []


def test_migrations_build_what_the_models_describe(settings: Settings, engine: Engine) -> None:
    migrate(settings)

    assert {"items", "source_state"} <= set(inspect(engine).get_table_names())
    with engine.connect() as connection:
        assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []


def test_migrating_again_keeps_the_data(settings: Settings, engine: Engine) -> None:
    migrate(settings)
    with engine.begin() as connection:
        connection.execute(
            text("INSERT INTO source_state (source_id, consecutive_failures) VALUES ('a', 0)")
        )

    migrate(settings)

    with engine.connect() as connection:
        assert connection.scalar(text("SELECT count(*) FROM source_state")) == 1


def test_a_failed_migration_changes_nothing(settings: Settings, engine: Engine) -> None:
    # The first migration creates items, then fails on a source_state that is already there.
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE source_state (id INTEGER)"))

    with pytest.raises(OperationalError, match="source_state"):
        migrate(settings)

    assert inspect(engine).get_table_names() == ["source_state"]
