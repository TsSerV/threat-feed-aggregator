import json
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import Engine, inspect, text
from sqlalchemy.exc import IntegrityError, OperationalError

from threat_feed_aggregator import database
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


# Two processes on one file: the worker, and the dashboard that writes what the reader marks


@pytest.fixture
def dashboard(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> Iterator[Engine]:
    """The engine of the dashboard, which gives up on a lock sooner than it does for real."""
    monkeypatch.setattr(database, "BUSY_SECONDS", 0.2)
    engine = create_database_engine(settings, write_lock_at_begin=False)
    yield engine
    engine.dispose()


@pytest.fixture
def tables(engine: Engine) -> None:
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE scores (id INTEGER PRIMARY KEY, score INTEGER)"))
        connection.execute(text("CREATE TABLE marks (id INTEGER PRIMARY KEY)"))
        connection.execute(text("INSERT INTO scores VALUES (1, 0)"))


@pytest.mark.usefixtures("tables")
def test_a_transaction_that_reads_and_then_writes_cannot_be_failed_by_another_writer(
    engine: Engine, dashboard: Engine
) -> None:
    with engine.begin() as worker:
        assert worker.scalar(text("SELECT score FROM scores")) == 0
        # Had this write gone through, SQLite would refuse the next one of the worker at
        # once: what it read would be out of date. So the worker takes the write lock when
        # its transaction begins, and the other writer waits and here gives up.
        with pytest.raises(OperationalError, match="database is locked"), dashboard.begin() as web:
            web.execute(text("INSERT INTO marks VALUES (1)"))
        worker.execute(text("UPDATE scores SET score = 40"))

    with dashboard.connect() as web:
        assert web.scalar(text("SELECT score FROM scores")) == 40
        assert web.scalar(text("SELECT count(*) FROM marks")) == 0


@pytest.mark.usefixtures("tables")
def test_a_write_of_the_dashboard_waits_for_the_worker_and_goes_through(
    settings: Settings, engine: Engine
) -> None:
    # With the patience it has for real: the worker lets go after a moment.
    dashboard = create_database_engine(settings, write_lock_at_begin=False)
    worker = engine.connect()
    worker.execute(text("UPDATE scores SET score = 40"))
    timer = threading.Timer(0.3, worker.commit)
    timer.start()
    started = time.monotonic()
    try:
        with dashboard.begin() as web:
            web.execute(text("INSERT INTO marks VALUES (1)"))
        waited = time.monotonic() - started
    finally:
        timer.join()
        worker.close()
        dashboard.dispose()

    assert waited >= 0.25
    with engine.connect() as connection:
        assert connection.scalar(text("SELECT count(*) FROM marks")) == 1
        assert connection.scalar(text("SELECT score FROM scores")) == 40


@pytest.mark.usefixtures("tables")
def test_the_dashboard_reads_while_the_worker_writes(engine: Engine, dashboard: Engine) -> None:
    with engine.begin() as worker:
        worker.execute(text("UPDATE scores SET score = 40"))
        started = time.monotonic()
        with dashboard.connect() as web:
            # At once, and what was committed last: a page never waits for the worker.
            assert web.scalar(text("SELECT score FROM scores")) == 0
        assert time.monotonic() - started < 0.15


@pytest.mark.usefixtures("tables")
def test_two_pages_are_read_at_the_same_time(dashboard: Engine) -> None:
    with dashboard.connect() as first, dashboard.connect() as second:
        assert first.scalar(text("SELECT score FROM scores")) == 0
        # A transaction of the dashboard takes no lock that another would wait for.
        assert second.scalar(text("SELECT score FROM scores")) == 0


def test_a_statement_waits_ten_seconds_for_a_lock(engine: Engine) -> None:
    assert database.BUSY_SECONDS == 10
    with engine.connect() as connection:
        assert connection.scalar(text("PRAGMA busy_timeout")) == 10_000


@pytest.mark.usefixtures("tables")
def test_an_engine_can_be_told_not_to_wait_for_a_lock(settings: Settings, engine: Engine) -> None:
    # For a write that can be left out when the worker is busy, and made up for later.
    impatient = create_database_engine(settings, write_lock_at_begin=False, wait_for_lock=False)
    try:
        with impatient.connect() as connection:
            assert connection.scalar(text("PRAGMA busy_timeout")) == 0
        with engine.begin() as worker:
            worker.execute(text("INSERT INTO marks VALUES (1)"))
            started = time.monotonic()
            with pytest.raises(OperationalError) as refusal, impatient.begin() as connection:
                connection.execute(text("INSERT INTO marks VALUES (2)"))
            waited = time.monotonic() - started
    finally:
        impatient.dispose()

    assert database.is_busy(refusal.value)
    assert waited < 1


@pytest.mark.parametrize("write_lock_at_begin", [True, False])
def test_an_error_of_the_database_does_not_repeat_what_a_statement_was_given(
    write_lock_at_begin: bool, settings: Settings
) -> None:
    # The message of an error is logged. What the reader searched for, the text of a feed
    # and the reasons of a score are values of statements, and none of them belongs there.
    engine = create_database_engine(settings, write_lock_at_begin=write_lock_at_begin)
    try:
        with engine.connect() as connection, pytest.raises(OperationalError) as failure:
            connection.execute(
                text("SELECT * FROM no_such_table WHERE a = :a AND b = :b"),
                {"a": "what-was-searched-for", "b": 4242424242},
            )
    finally:
        engine.dispose()

    said = str(failure.value) + repr(failure.value)
    assert "no such table" in said
    assert "no_such_table" in said
    assert "what-was-searched-for" not in said
    assert "4242424242" not in said


def test_migrations_build_what_the_models_describe(settings: Settings, engine: Engine) -> None:
    migrate(settings)

    tables = {
        "deleted_items",
        "epss_scores",
        "items",
        "item_cves",
        "item_state",
        "kev_entries",
        "nvd_lookups",
        "nvd_records",
        "sessions",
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
                "INSERT INTO items (id, source_id, category, title, url, excerpt, published_at,"
                " first_seen_at) VALUES (:id, 'news', 'news', :title, :url, :excerpt,"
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


def test_sources_polled_before_there_was_a_view_of_them_are_switched_on(
    settings: Settings, engine: Engine
) -> None:
    migrate_to(engine, "0013")
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO source_state (source_id, etag, consecutive_failures, kind)"
                " VALUES ('cert-ua', '\"abc\"', 2, 'items')"
            )
        )

    migrate(settings)

    with engine.connect() as connection:
        row = connection.execute(text("SELECT * FROM source_state")).one()
    # What was remembered is kept. The category is the worker's to say when it starts,
    # and no reason was ever written down for a failure of that time.
    assert (row.source_id, row.etag, row.consecutive_failures, row.kind) == (
        "cert-ua",
        '"abc"',
        2,
        "items",
    )
    assert (row.category, row.enabled, row.last_failure) == ("", 1, None)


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


def tags_of(engine: Engine) -> dict[str, list[str]]:
    with engine.connect() as connection:
        rows = connection.execute(text("SELECT id, tags FROM items ORDER BY id"))
        return {row.id: json.loads(row.tags) for row in rows}


def test_items_stored_before_tags_existed_get_theirs(settings: Settings, engine: Engine) -> None:
    migrate_to(engine, "0007")
    add_item(engine, "plain", "Nothing to patch this week", "A quiet week.")
    add_item(engine, "kind", "Post-mortem of the outage", "It took three hours.")
    add_item(engine, "weakness", "An injection in Example", "cwe\u201189 and CWE-20, then CWE-89.")
    add_item(engine, "both", "Root cause: CWE-79 in the portal", "CWE-079, CWE-12345 and CWE-352.")
    add_item(engine, "text-only", "An update", "A post-mortem will follow.")
    add_item(engine, "written", "No id", "CWE-7\u0669, Cwe\u201322 and XCWE-5.")
    add_item(engine, "many", "Top", " ".join(f"CWE-{number}" for number in range(100, 180)))

    migrate(settings)

    found = tags_of(engine)
    assert found.pop("many") == [f"CWE-{number}" for number in range(100, 130)]
    assert found == {
        "plain": [],
        "kind": ["postmortem"],
        # In one form, however they were written, each once, in the order of the item.
        "weakness": ["CWE-89", "CWE-20"],
        # What the title says the article is, then the ids, those of the title first.
        "both": ["postmortem", "CWE-79", "CWE-352"],
        # The text alone does not make a post-mortem.
        "text-only": [],
        # A digit of another script ends an id, and a longer word holds none.
        "written": ["CWE-7", "CWE-22"],
    }


def test_a_tag_that_was_cut_off_with_the_text_is_not_guessed(
    settings: Settings, engine: Engine
) -> None:
    # A stored text that is exactly as long as its limit was cut in the middle of a word. What
    # stands before the mark can be the start of something longer: CWE-79 of CWE-798, and
    # "incident report" of "incident reporting".
    cut_title = "a" * 283 + " incident report\u2026"
    cut_excerpt = "CWE-20 " + "a" * 485 + " CWE-79\u2026"
    assert (len(cut_title), len(cut_excerpt)) == (300, 500)
    migrate_to(engine, "0007")
    add_item(engine, "cut-excerpt", "A title", cut_excerpt)
    add_item(engine, "cut-title", cut_title, "No id here.")
    # Shorter than the limit: cut after a whole word, or written this way by the author.
    add_item(engine, "whole", "The incident report\u2026", "It was CWE-79\u2026")

    migrate(settings)

    assert tags_of(engine) == {
        "cut-excerpt": ["CWE-20"],
        "cut-title": [],
        "whole": ["postmortem", "CWE-79"],
    }


def test_an_item_stored_without_tags_has_none(settings: Settings, engine: Engine) -> None:
    migrate(settings)
    add_item(engine, "a", "Post-mortem of the outage", "CWE-79")

    # Never a missing value, and nothing is found for a row that the worker did not store.
    assert tags_of(engine) == {"a": []}
    with pytest.raises(IntegrityError, match="tags"), engine.begin() as connection:
        connection.execute(text("UPDATE items SET tags = NULL"))


def test_an_item_keeps_its_mentions_when_tags_arrive(settings: Settings, engine: Engine) -> None:
    # A table that is built anew to get a column loses what points at its rows: SQLite
    # empties it before dropping it, and the mentions go with their items.
    migrate_to(engine, "0007")
    add_item(engine, "a", "Patch for CVE-2026-1000", "CWE-79")
    with engine.begin() as connection:
        connection.execute(text("INSERT INTO item_cves VALUES ('a', 'CVE-2026-1000', 0)"))

    migrate(settings)

    assert mentions(engine) == [("a", "CVE-2026-1000")]
    assert tags_of(engine) == {"a": ["CWE-79"]}
    with engine.begin() as connection:
        connection.execute(text("DELETE FROM items"))
    assert mentions(engine) == []


def scores_of(engine: Engine) -> dict[str, tuple[int, str, str, int]]:
    with engine.connect() as connection:
        rows = connection.execute(text("SELECT id, score, reasons, band, stack FROM items"))
        return {row.id: (row.score, row.reasons, row.band, row.stack) for row in rows}


def test_items_stored_before_scores_existed_stay_in_the_feed(
    settings: Settings, engine: Engine
) -> None:
    # The migration cannot read the profile, so it scores nothing. Until the worker has, an
    # item is shown as it was before: in the feed, with no score and no reason.
    migrate_to(engine, "0008")
    add_item(engine, "a", "Patch for CVE-2026-1000", "CWE-79")
    add_item(engine, "b", "Nothing to patch this week")
    with engine.begin() as connection:
        connection.execute(text("INSERT INTO item_cves VALUES ('a', 'CVE-2026-1000', 0)"))

    migrate(settings)

    assert scores_of(engine) == {"a": (0, "[]", "feed", 0), "b": (0, "[]", "feed", 0)}
    # Added in place: the mentions and the tags are what they were.
    assert mentions(engine) == [("a", "CVE-2026-1000")]
    assert tags_of(engine) == {"a": [], "b": []}


def test_an_item_stored_without_a_score_has_the_score_of_nothing(
    settings: Settings, engine: Engine
) -> None:
    migrate(settings)
    add_item(engine, "a", "A title")

    assert scores_of(engine) == {"a": (0, "[]", "feed", 0)}


@pytest.mark.parametrize("column", ["score", "reasons", "band", "stack"])
def test_what_an_item_scores_is_never_missing(
    column: str, settings: Settings, engine: Engine
) -> None:
    migrate(settings)
    add_item(engine, "a", "A title")

    with pytest.raises(IntegrityError, match=column), engine.begin() as connection:
        connection.execute(text(f"UPDATE items SET {column} = NULL"))  # noqa: S608 - a name from the list above


def test_the_items_with_the_highest_score_are_found_through_an_index(
    settings: Settings, engine: Engine
) -> None:
    migrate(settings)

    with engine.connect() as connection:
        plan = connection.execute(
            text("EXPLAIN QUERY PLAN SELECT id FROM items ORDER BY score DESC LIMIT 10")
        ).all()

    assert "ix_items_score" in str(plan)


def test_items_stored_before_clusters_existed_have_none_until_the_worker_runs(
    settings: Settings, engine: Engine
) -> None:
    # The rule is the worker's. The migration makes the place and assigns nothing.
    migrate_to(engine, "0009")
    add_item(engine, "a", "Patch for CVE-2026-1000")
    with engine.begin() as connection:
        connection.execute(text("INSERT INTO item_cves VALUES ('a', 'CVE-2026-1000', 0)"))

    migrate(settings)

    with engine.connect() as connection:
        assert connection.execute(text("SELECT id, cluster_id FROM items")).all() == [("a", None)]
    # Added in place: the mentions and the scores are what they were.
    assert mentions(engine) == [("a", "CVE-2026-1000")]
    assert scores_of(engine) == {"a": (0, "[]", "feed", 0)}


def test_the_items_of_a_cluster_are_found_through_an_index(
    settings: Settings, engine: Engine
) -> None:
    migrate(settings)

    with engine.connect() as connection:
        plan = connection.execute(
            text("EXPLAIN QUERY PLAN SELECT id FROM items WHERE cluster_id = 'a'")
        ).all()

    assert "ix_items_cluster_id" in str(plan)


# What the reader marks


def states(engine: Engine) -> list[tuple[str, str | None, str | None]]:
    with engine.connect() as connection:
        rows = connection.execute(
            text("SELECT item_id, read_at, bookmarked_at FROM item_state ORDER BY item_id")
        )
        return [tuple(row) for row in rows]


def test_an_item_has_one_state_and_takes_it_with_it(settings: Settings, engine: Engine) -> None:
    migrate(settings)
    add_item(engine, "gone", "Title")
    add_item(engine, "kept", "Title")
    mark = text("INSERT INTO item_state (item_id, read_at) VALUES (:item, '2026-12-18 12:00:00')")
    with engine.begin() as connection:
        connection.execute(mark, [{"item": "gone"}, {"item": "kept"}])

    # One row for an item, and none for an item that is not stored.
    for item in ("kept", "no-such-item"):
        with pytest.raises(IntegrityError), engine.begin() as connection:
            connection.execute(mark, {"item": item})
    with engine.begin() as connection:
        connection.execute(text("DELETE FROM items WHERE id = 'gone'"))

    assert states(engine) == [("kept", "2026-12-18 12:00:00", None)]


def test_items_stored_before_there_was_a_state_have_none(
    settings: Settings, engine: Engine
) -> None:
    migrate_to(engine, "0010")
    add_item(engine, "a", "Patch for CVE-2026-1000")
    with engine.begin() as connection:
        connection.execute(text("INSERT INTO item_cves VALUES ('a', 'CVE-2026-1000', 0)"))

    migrate(settings)

    assert states(engine) == []
    # The table of items was not touched: the mentions are what they were.
    assert mentions(engine) == [("a", "CVE-2026-1000")]


# What was deleted for its age


def test_the_ids_of_deleted_items_are_kept_in_one_tree(settings: Settings, engine: Engine) -> None:
    # Only ever asked by its key, and the key is all a row holds: without a row id an id is
    # stored once, and not once in the table and once more in the index of the key.
    migrate(settings)

    with engine.connect() as connection:
        built = connection.scalar(
            text("SELECT sql FROM sqlite_master WHERE name = 'deleted_items'")
        )
        plan = connection.execute(
            text("EXPLAIN QUERY PLAN SELECT item_id FROM deleted_items WHERE item_id = 'a'")
        ).all()

    assert built.rstrip().endswith("WITHOUT ROWID")
    assert "PRIMARY KEY" in plan[0].detail
    assert Base.metadata.tables["deleted_items"].dialect_options["sqlite"]["with_rowid"] is False


def test_a_deleted_item_is_remembered_once_and_needs_no_item(
    settings: Settings, engine: Engine
) -> None:
    migrate(settings)
    remember = text("INSERT INTO deleted_items (item_id) VALUES ('gone')")
    # The item is not stored any more, so nothing ties the row to the table of items.
    with engine.begin() as connection:
        connection.execute(remember)

    with pytest.raises(IntegrityError), engine.begin() as connection:
        connection.execute(remember)


def test_items_stored_before_any_was_deleted_stay_as_they_were(
    settings: Settings, engine: Engine
) -> None:
    migrate_to(engine, "0011")
    add_item(engine, "a", "Patch for CVE-2026-1000")
    with engine.begin() as connection:
        connection.execute(text("INSERT INTO item_cves VALUES ('a', 'CVE-2026-1000', 0)"))
        connection.execute(
            text("INSERT INTO item_state (item_id, read_at) VALUES ('a', '2026-12-18 12:00:00')")
        )

    migrate(settings)

    with engine.connect() as connection:
        assert connection.scalar(text("SELECT count(*) FROM deleted_items")) == 0
    # The table of items was not touched: what points at it is what it was.
    assert mentions(engine) == [("a", "CVE-2026-1000")]
    assert states(engine) == [("a", "2026-12-18 12:00:00", None)]


# Who is signed in


def test_the_sessions_are_kept_in_one_tree_keyed_by_the_hash_of_their_id(
    settings: Settings, engine: Engine
) -> None:
    # Asked by its key with every page, and by nothing else.
    migrate(settings)

    with engine.connect() as connection:
        built = connection.scalar(text("SELECT sql FROM sqlite_master WHERE name = 'sessions'"))
        plan = connection.execute(
            text("EXPLAIN QUERY PLAN SELECT seen_at FROM sessions WHERE id_hash = 'a'")
        ).all()

    assert built.rstrip().endswith("WITHOUT ROWID")
    assert "PRIMARY KEY" in plan[0].detail
    assert Base.metadata.tables["sessions"].dialect_options["sqlite"]["with_rowid"] is False


@pytest.mark.parametrize("missing", ["created_at", "seen_at", "made_with"])
def test_a_session_says_when_it_was_made_and_seen_and_with_which_password(
    missing: str, settings: Settings, engine: Engine
) -> None:
    migrate(settings)
    values = {
        "id_hash": "a" * 64,
        "created_at": "2026-12-18 12:00:00",
        "seen_at": "2026-12-18 12:00:00",
        "made_with": "b" * 16,
    }
    add = text(
        "INSERT INTO sessions (id_hash, created_at, seen_at, made_with)"
        " VALUES (:id_hash, :created_at, :seen_at, :made_with)"
    )

    with pytest.raises(IntegrityError), engine.begin() as connection:
        connection.execute(add, values | {missing: None})
    with engine.begin() as connection:
        connection.execute(add, values)
    # One session for an id.
    with pytest.raises(IntegrityError), engine.begin() as connection:
        connection.execute(add, values)


def test_items_stored_before_there_was_a_login_stay_as_they_were(
    settings: Settings, engine: Engine
) -> None:
    migrate_to(engine, "0012")
    add_item(engine, "a", "Patch for CVE-2026-1000")
    with engine.begin() as connection:
        connection.execute(text("INSERT INTO item_cves VALUES ('a', 'CVE-2026-1000', 0)"))
        connection.execute(
            text("INSERT INTO item_state (item_id, read_at) VALUES ('a', '2026-12-18 12:00:00')")
        )

    migrate(settings)

    with engine.connect() as connection:
        assert connection.scalar(text("SELECT count(*) FROM sessions")) == 0
    # The table of items was not touched: what points at it is what it was.
    assert mentions(engine) == [("a", "CVE-2026-1000")]
    assert states(engine) == [("a", "2026-12-18 12:00:00", None)]
