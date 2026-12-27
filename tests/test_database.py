from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import Engine, inspect, text
from sqlalchemy.exc import IntegrityError, OperationalError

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

    tables = {
        "epss_scores",
        "items",
        "item_cves",
        "kev_entries",
        "nvd_lookups",
        "nvd_records",
        "source_state",
    }
    assert tables <= set(inspect(engine).get_table_names())
    with engine.connect() as connection:
        assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []
    # The comparison above does not look at names, and a later migration finds a constraint
    # by the name the models give it.
    for table in Base.metadata.tables.values():
        built = {key["name"] for key in inspect(engine).get_foreign_keys(table.name)}
        assert built == {key.name for key in table.foreign_key_constraints}
        # Nor does it notice a table that was built without its primary key.
        primary = inspect(engine).get_pk_constraint(table.name)
        assert primary["name"] == table.primary_key.name
        assert primary["constrained_columns"] == [column.name for column in table.primary_key]


def test_migrating_again_keeps_the_data(settings: Settings, engine: Engine) -> None:
    migrate(settings)
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO source_state (source_id, consecutive_failures, kind)"
                " VALUES ('a', 0, 'items')"
            )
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


def migrate_to(engine: Engine, revision: str) -> None:
    """Bring the schema to an earlier revision, as a release of that time left it."""
    config = Config()
    config.set_main_option("script_location", "threat_feed_aggregator:migrations")
    with engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, revision)


def add_item(engine: Engine, name: str, title: str, excerpt: str = "") -> None:
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO items VALUES (:id, 'news', 'news', :title, :url, :excerpt,"
                " '2026-12-18 09:00:00', '2026-12-18 09:00:00')"
            ),
            {"id": name, "title": title, "url": f"https://example.com/{name}", "excerpt": excerpt},
        )


def mentions(engine: Engine) -> list[tuple[str, str]]:
    with engine.connect() as connection:
        rows = connection.execute(
            text("SELECT item_id, cve_id FROM item_cves ORDER BY item_id, position")
        )
        return [(row.item_id, row.cve_id) for row in rows]


def test_items_stored_before_mentions_existed_get_theirs(
    settings: Settings, engine: Engine
) -> None:
    migrate_to(engine, "0001")
    add_item(engine, "plain", "Nothing to patch this week", "A quiet week.")
    add_item(engine, "title", "Patch for CVE-2026-2000 is out", "It was exploited.")
    add_item(engine, "both", "CVE-2026-3000 again", "cve\u20132026\u20133000 and CVE-2025-1000.")
    add_item(engine, "many", " ".join(f"CVE-2026-{number}" for number in range(1000, 1080)))
    add_item(engine, "written", "No id", "Cve-2026-4000, cve\u20112026\u20115000, CVE-2026-01234.")

    migrate(settings)

    found = mentions(engine)
    # In the order the item names them, the title first.
    assert found[:2] == [("both", "CVE-2026-3000"), ("both", "CVE-2025-1000")]
    assert found[2:-3] == [("many", f"CVE-2026-{number}") for number in range(1000, 1050)]
    assert found[-3:] == [
        ("title", "CVE-2026-2000"),
        # In one form, however they were written, and nothing that only looks like an id.
        ("written", "CVE-2026-4000"),
        ("written", "CVE-2026-5000"),
    ]
    with engine.connect() as connection:
        positions = connection.scalars(
            text("SELECT position FROM item_cves WHERE item_id = 'many' ORDER BY position")
        ).all()
    assert positions == list(range(50))


def test_an_id_that_was_cut_off_with_the_text_is_not_guessed(
    settings: Settings, engine: Engine
) -> None:
    # A stored text that is exactly as long as its limit was cut in the middle of a word. What
    # stands before the mark can be the start of a longer id, which is another vulnerability.
    cut_title = "a" * 285 + "/CVE-2026-1234\u2026"
    cut_excerpt = "CVE-2026-5555 " + "a" * 471 + "/CVE-2026-1234\u2026"
    assert (len(cut_title), len(cut_excerpt)) == (300, 500)
    migrate_to(engine, "0001")
    add_item(engine, "cut-excerpt", "A title", cut_excerpt)
    add_item(engine, "cut-title", cut_title, "No id here.")
    # Shorter than the limit: cut after a whole word, or written this way by the author.
    add_item(engine, "whole", "Details of CVE-2026-1234\u2026", "Fixed in CVE-2026-7777\u2026")

    migrate(settings)

    assert mentions(engine) == [
        ("cut-excerpt", "CVE-2026-5555"),
        ("whole", "CVE-2026-1234"),
        ("whole", "CVE-2026-7777"),
    ]


def test_sources_polled_before_there_were_kinds_are_feeds(
    settings: Settings, engine: Engine
) -> None:
    # Until then the only adapter was rss.
    migrate_to(engine, "0003")
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO source_state (source_id, etag, consecutive_failures)"
                " VALUES ('cert-ua', '\"abc\"', 2)"
            )
        )

    migrate(settings)

    with engine.connect() as connection:
        row = connection.execute(text("SELECT * FROM source_state")).one()
    assert (row.source_id, row.etag, row.consecutive_failures, row.kind) == (
        "cert-ua",
        '"abc"',
        2,
        "items",
    )


def test_a_source_state_has_to_say_its_kind(settings: Settings, engine: Engine) -> None:
    # The filled-in value was for the rows that were there. A new row gets none by itself.
    migrate(settings)

    with pytest.raises(IntegrityError, match="kind"), engine.begin() as connection:
        connection.execute(
            text("INSERT INTO source_state (source_id, consecutive_failures) VALUES ('a', 0)")
        )


def test_the_scores_are_kept_in_one_tree_keyed_by_cve(settings: Settings, engine: Engine) -> None:
    # A table of 400,000 short rows that is only ever asked by its key: without a row id it
    # takes 17 MB where it would take 27.
    migrate(settings)

    with engine.connect() as connection:
        built = connection.scalar(text("SELECT sql FROM sqlite_master WHERE name = 'epss_scores'"))
        plan = connection.execute(
            text("EXPLAIN QUERY PLAN SELECT epss FROM epss_scores WHERE cve_id = 'CVE-2026-1000'")
        ).all()

    assert built.rstrip().endswith("WITHOUT ROWID")
    assert "PRIMARY KEY" in plan[0].detail
    assert Base.metadata.tables["epss_scores"].dialect_options["sqlite"]["with_rowid"] is False


def test_an_item_takes_its_mentions_with_it(settings: Settings, engine: Engine) -> None:
    migrate_to(engine, "0001")
    add_item(engine, "gone", "CVE-2026-1000")
    add_item(engine, "kept", "CVE-2026-1000")
    migrate(settings)

    with engine.begin() as connection:
        connection.execute(text("DELETE FROM items WHERE id = 'gone'"))

    assert mentions(engine) == [("kept", "CVE-2026-1000")]


def test_a_mention_needs_its_item_and_is_kept_once(settings: Settings, engine: Engine) -> None:
    migrate(settings)
    add_item(engine, "a", "No id")
    insert = text(
        "INSERT INTO item_cves (item_id, cve_id, position) VALUES (:item, 'CVE-2026-1000', 0)"
    )

    with engine.begin() as connection:
        connection.execute(insert, {"item": "a"})
    for item in ("a", "no-such-item"):
        with pytest.raises(IntegrityError), engine.begin() as connection:
            connection.execute(insert, {"item": item})

    assert mentions(engine) == [("a", "CVE-2026-1000")]


def test_the_mentions_of_a_cve_are_found_through_an_index(
    settings: Settings, engine: Engine
) -> None:
    migrate(settings)

    with engine.connect() as connection:
        plan = connection.execute(
            text("EXPLAIN QUERY PLAN SELECT item_id FROM item_cves WHERE cve_id = 'CVE-2026-1000'")
        ).all()

    assert "USING" in plan[0].detail
    assert "INDEX" in plan[0].detail
    assert "SCAN" not in plan[0].detail
