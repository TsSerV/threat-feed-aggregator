from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta

import pytest
from sqlalchemy import Connection, Engine, func, insert, select, update

from threat_feed_aggregator.clusters import assign_clusters
from threat_feed_aggregator.database import create_database_engine, migrate
from threat_feed_aggregator.models import (
    DeletedItem,
    EpssScore,
    Item,
    ItemCve,
    ItemState,
    KevEntry,
    NvdLookup,
    NvdRecord,
)
from threat_feed_aggregator.normalise import CleanEntry
from threat_feed_aggregator.retention import KEPT, delete_old, is_old
from threat_feed_aggregator.settings import load_settings
from threat_feed_aggregator.signals import due_nvd_lookups, save_nvd_lookup
from threat_feed_aggregator.sources import Source
from threat_feed_aggregator.state import bookmark, mark_read, remove_bookmark
from threat_feed_aggregator.store import item_id, newest_row, store_entries

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
MOMENT = timedelta(microseconds=1)
ONE, TWO = "CVE-2026-1000", "CVE-2026-2000"
NEWS = Source.model_validate(
    {"id": "news", "adapter": "rss", "url": "https://news.example/feed", "category": "news"}
)


@pytest.fixture
def engine() -> Iterator[Engine]:
    settings = load_settings()
    migrate(settings)
    engine = create_database_engine(settings)
    yield engine
    engine.dispose()


@pytest.fixture
def connection(engine: Engine) -> Iterator[Connection]:
    with engine.connect() as connection:
        yield connection


def store(
    connection: Connection,
    path: str,
    *cves: str,
    age: timedelta = timedelta(0),
    own_date: bool = True,
) -> str:
    """Store an item that was published that long before NOW, and give its id.

    An item with a date of its own was first seen an hour after the date its feed gave. One
    without was given the time it was first seen, as normalise.py does.
    """
    published_at = NOW - age
    entry = CleanEntry(
        title=f"Story {path}",
        url=f"https://example.com/{path}",
        excerpt="",
        published_at=published_at,
        cves=cves,
    )
    seen = published_at + timedelta(hours=1) if own_date else published_at
    assert store_entries(connection, NEWS, [entry], now=seen) == 1
    return item_id(entry.url)


def left(connection: Connection) -> list[str]:
    """The stored items, by the last part of their address."""
    return sorted(url.rpartition("/")[2] for url in connection.scalars(select(Item.url)))


def remembered(connection: Connection) -> list[str]:
    return sorted(connection.scalars(select(DeletedItem.item_id)))


def count(connection: Connection, table: type) -> int:
    return connection.scalar(select(func.count()).select_from(table)) or 0


# How long an item is kept


def test_an_item_is_kept_for_180_days() -> None:
    assert timedelta(days=180) == KEPT


def test_an_item_is_old_from_the_moment_after_its_last_day() -> None:
    assert not is_old(NOW, now=NOW)
    assert not is_old(NOW - KEPT, now=NOW)
    assert is_old(NOW - KEPT - MOMENT, now=NOW)


def test_an_old_item_is_deleted_and_the_others_stay(connection: Connection) -> None:
    store(connection, "old", age=timedelta(days=181))
    store(connection, "last-day", age=KEPT)
    store(connection, "young", age=timedelta(days=1))

    assert delete_old(connection, now=NOW) == 1

    assert left(connection) == ["last-day", "young"]


def test_an_item_goes_with_the_first_pass_after_its_last_day(connection: Connection) -> None:
    store(connection, "a", age=KEPT)
    store(connection, "latest")

    assert delete_old(connection, now=NOW) == 0
    assert delete_old(connection, now=NOW + MOMENT) == 1

    assert left(connection) == ["latest"]


def test_the_age_of_an_item_counts_from_the_day_it_was_published(connection: Connection) -> None:
    # Published long ago and stored a moment ago: the first read of a feed with an archive.
    entry = CleanEntry(
        title="Title",
        url="https://example.com/archive",
        excerpt="",
        published_at=NOW - timedelta(days=400),
    )
    store_entries(connection, NEWS, [entry], now=NOW - timedelta(minutes=5))
    store(connection, "latest")

    assert delete_old(connection, now=NOW) == 1

    assert left(connection) == ["latest"]


def test_nothing_old_deletes_nothing(connection: Connection) -> None:
    assert delete_old(connection, now=NOW) == 0

    store(connection, "a", age=timedelta(days=179))
    store(connection, "b")

    assert delete_old(connection, now=NOW) == 0
    assert left(connection) == ["a", "b"]


def test_it_says_how_many_items_went_and_not_how_many_rows(connection: Connection) -> None:
    for number in range(3):
        marked = store(connection, f"old-{number}", ONE, TWO, age=timedelta(days=200 + number))
        mark_read(connection, marked, now=NOW)
    store(connection, "latest")

    assert delete_old(connection, now=NOW) == 3


def test_deleting_is_part_of_the_callers_transaction(engine: Engine) -> None:
    with engine.begin() as connection:
        store(connection, "old", ONE, age=timedelta(days=181))
        store(connection, "latest")

    with engine.connect() as connection:
        assert delete_old(connection, now=NOW) == 1
        connection.rollback()

    with engine.connect() as connection:
        assert left(connection) == ["latest", "old"]
        assert count(connection, ItemCve) == 1


# What the reader marked


def test_a_bookmarked_item_stays_however_old(connection: Connection) -> None:
    kept = store(connection, "bookmarked", ONE, age=timedelta(days=900))
    store(connection, "plain", age=timedelta(days=900))
    store(connection, "latest")
    bookmark(connection, kept, now=NOW)

    assert delete_old(connection, now=NOW) == 1

    assert left(connection) == ["bookmarked", "latest"]
    # With everything that belongs to it.
    assert count(connection, ItemCve) == 1
    assert count(connection, ItemState) == 1


def test_an_item_that_is_only_read_goes(connection: Connection) -> None:
    read = store(connection, "read", age=timedelta(days=181))
    store(connection, "latest")
    mark_read(connection, read, now=NOW)

    assert delete_old(connection, now=NOW) == 1

    assert left(connection) == ["latest"]


def test_an_item_whose_bookmark_was_taken_off_goes(connection: Connection) -> None:
    once = store(connection, "once", age=timedelta(days=181))
    store(connection, "latest")
    bookmark(connection, once, now=NOW)
    assert delete_old(connection, now=NOW) == 0
    remove_bookmark(connection, once)

    assert delete_old(connection, now=NOW) == 1

    assert left(connection) == ["latest"]


# What goes with an item, and what does not


def test_the_mentions_and_the_state_go_with_their_item(connection: Connection) -> None:
    gone = store(connection, "old", ONE, TWO, age=timedelta(days=181))
    stays = store(connection, "young", ONE)
    mark_read(connection, gone, now=NOW)
    mark_read(connection, stays, now=NOW)

    delete_old(connection, now=NOW)

    assert connection.execute(select(ItemCve.item_id, ItemCve.cve_id)).all() == [(stays, ONE)]
    assert list(connection.scalars(select(ItemState.item_id))) == [stays]


def test_what_is_known_about_the_cves_of_an_item_is_kept(connection: Connection) -> None:
    store(connection, "old", ONE, age=timedelta(days=181))
    store(connection, "latest")
    connection.execute(
        insert(KevEntry).values(
            cve_id=ONE, date_added=date(2026, 6, 1), name="Flaw", ransomware=False
        )
    )
    connection.execute(insert(EpssScore).values(cve_id=ONE, epss=0.5, percentile=0.9))
    connection.execute(
        insert(NvdRecord).values(cve_id=ONE, status="Analyzed", description="", products=[])
    )
    save_nvd_lookup(connection, ONE, now=NOW - timedelta(days=100), next_ask_at=NOW)

    assert delete_old(connection, now=NOW) == 1

    for table in (KevEntry, EpssScore, NvdRecord, NvdLookup):
        assert count(connection, table) == 1


def due(connection: Connection) -> list[str]:
    """The CVEs that NVD is to be asked about at NOW."""
    cves, _total = due_nvd_lookups(connection, now=NOW, active_since=NOW - KEPT * 2, limit=10)
    return [cve.cve_id for cve in cves]


def test_a_cve_whose_last_item_is_gone_is_not_asked_about_at_nvd(connection: Connection) -> None:
    # One that NVD was never asked about, and one whose time to be asked again has come.
    store(connection, "old", ONE, TWO, age=timedelta(days=181))
    store(connection, "latest")
    save_nvd_lookup(connection, TWO, now=NOW - timedelta(days=100), next_ask_at=NOW)
    assert due(connection) == [ONE, TWO]

    delete_old(connection, now=NOW)

    assert due(connection) == []


def test_a_cve_that_an_item_still_names_is_asked_about(connection: Connection) -> None:
    store(connection, "old", ONE, TWO, age=timedelta(days=181))
    store(connection, "young", TWO, age=timedelta(days=1))

    delete_old(connection, now=NOW)

    assert due(connection) == [TWO]


# The numbers of the rows


def test_the_item_that_was_stored_last_stays_until_another_is_stored(
    connection: Connection,
) -> None:
    store(connection, "old", age=timedelta(days=300))
    store(connection, "older-and-stored-last", age=timedelta(days=400))
    # What a page that is open now knows as the newest item.
    known = newest_row(connection)

    assert delete_old(connection, now=NOW) == 1

    assert left(connection) == ["older-and-stored-last"]
    assert newest_row(connection) == known
    # So no item that is stored from now on gets a number that the page takes for one it
    # showed.
    store(connection, "new")
    assert newest_row(connection) > known

    assert delete_old(connection, now=NOW) == 1
    assert left(connection) == ["new"]


def test_the_last_item_stays_though_it_is_the_only_one(connection: Connection) -> None:
    store(connection, "alone", age=timedelta(days=300))

    assert delete_old(connection, now=NOW) == 0

    assert left(connection) == ["alone"]


# Clusters


def clusters(connection: Connection) -> dict[str, str | None]:
    """The cluster of each item, both by the last part of the address."""
    names = {row.id: row.url.rpartition("/")[2] for row in connection.execute(select(Item))}
    rows = connection.execute(select(Item.id, Item.cluster_id))
    return {names[row.id]: names.get(row.cluster_id, row.cluster_id) for row in rows}


def test_a_story_is_named_after_the_earliest_item_that_is_left(connection: Connection) -> None:
    store(connection, "first", ONE, age=timedelta(days=183))
    store(connection, "second", ONE, age=timedelta(days=179))
    store(connection, "third", ONE, age=timedelta(days=175))
    assign_clusters(connection)
    assert clusters(connection) == {"first": "first", "second": "first", "third": "first"}

    delete_old(connection, now=NOW)

    assert clusters(connection) == {"second": "second", "third": "second"}


def test_a_pass_that_deletes_nothing_leaves_the_clusters_alone(connection: Connection) -> None:
    store(connection, "a", ONE, age=timedelta(days=2))
    store(connection, "b", ONE, age=timedelta(days=1))
    # A mark that a pass over the clusters would write over.
    connection.execute(update(Item).values(cluster_id="left-alone"))

    assert delete_old(connection, now=NOW) == 0

    assert clusters(connection) == {"a": "left-alone", "b": "left-alone"}


# An item that had no date of its own


def test_an_item_without_a_date_of_its_own_is_remembered_when_it_goes(
    connection: Connection,
) -> None:
    undated = store(connection, "undated", ONE, age=timedelta(days=181), own_date=False)
    store(connection, "dated", age=timedelta(days=181))
    store(connection, "latest")

    assert delete_old(connection, now=NOW) == 2

    # The one with a date needs no memory: its date says that it is too old to store.
    assert remembered(connection) == [undated]
    # The feed still carries the entry, and without a date it reads as published now.
    again = CleanEntry(
        title="Story undated",
        url="https://example.com/undated",
        excerpt="",
        published_at=NOW,
        cves=(ONE,),
    )
    assert store_entries(connection, NEWS, [again], now=NOW) == 0
    assert left(connection) == ["latest"]
    assert count(connection, ItemCve) == 0


def test_an_item_that_stays_is_not_remembered(connection: Connection) -> None:
    kept = store(connection, "bookmarked", age=timedelta(days=181), own_date=False)
    store(connection, "young", age=timedelta(days=1), own_date=False)
    bookmark(connection, kept, now=NOW)

    assert delete_old(connection, now=NOW) == 0

    assert remembered(connection) == []


def test_an_item_that_is_remembered_already_goes_all_the_same(connection: Connection) -> None:
    # Not a state the worker makes: it stores no item that is remembered. A restored backup
    # or a hand in the database can, and the pass must not stop at it day after day.
    undated = store(connection, "undated", age=timedelta(days=181), own_date=False)
    store(connection, "latest")
    connection.execute(insert(DeletedItem).values(item_id=undated))

    assert delete_old(connection, now=NOW) == 1

    assert left(connection) == ["latest"]
    assert remembered(connection) == [undated]
