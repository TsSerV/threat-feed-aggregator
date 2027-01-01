import hashlib
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import Connection, Engine, event, func, insert, inspect, select, update
from sqlalchemy.exc import StatementError

from threat_feed_aggregator.database import create_database_engine, migrate
from threat_feed_aggregator.filters import Filters
from threat_feed_aggregator.models import DeletedItem, Item, ItemCve, SourceState
from threat_feed_aggregator.normalise import CleanEntry, normalise
from threat_feed_aggregator.rss import Entry
from threat_feed_aggregator.settings import load_settings
from threat_feed_aggregator.sources import Source
from threat_feed_aggregator.state import bookmark, mark_read, mark_unread, remove_bookmark
from threat_feed_aggregator.store import (
    Day,
    Kinds,
    NamedCves,
    item_id,
    keep_sources,
    latest_success,
    load_cves_named_since,
    load_cves_of,
    load_day,
    load_feed,
    load_items_naming,
    load_kinds,
    load_source_health,
    load_source_states,
    load_stale_signals,
    newest_row,
    save_source_state,
    store_entries,
)

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
EARLIER = datetime(2026, 12, 17, 9, 30, tzinfo=UTC)
CERT = Source.model_validate(
    {"id": "cert-example", "adapter": "rss", "url": "https://cert.example/rss", "category": "gov"}
)
NEWS = Source.model_validate(
    {"id": "news-example", "adapter": "rss", "url": "https://news.example/rss", "category": "news"}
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


def entry(
    path: str = "a",
    title: str = "Title",
    published_at: datetime = EARLIER,
    cves: tuple[str, ...] = (),
    tags: tuple[str, ...] = (),
    excerpt: str | None = None,
) -> CleanEntry:
    return CleanEntry(
        title=title,
        url=f"https://example.com/{path}",
        excerpt=f"Excerpt of {path}" if excerpt is None else excerpt,
        published_at=published_at,
        cves=cves,
        tags=tags,
    )


def mentions(connection: Connection) -> list[tuple[str, str]]:
    """Each mention as the item's address and the CVE, in the order an item names them."""
    rows = connection.execute(
        select(Item.url, ItemCve.cve_id)
        .join(ItemCve, ItemCve.item_id == Item.id)
        .order_by(Item.url, ItemCve.position)
    )
    return [(row.url.removeprefix("https://example.com/"), row.cve_id) for row in rows]


def stored(connection: Connection) -> list[Item]:
    return [Item(**row._mapping) for row in connection.execute(select(Item).order_by(Item.url))]


def count(connection: Connection) -> int:
    return connection.scalar(select(func.count()).select_from(Item)) or 0


def test_an_entry_becomes_an_item(connection: Connection) -> None:
    assert store_entries(connection, CERT, [entry()], now=NOW) == 1

    [item] = stored(connection)
    assert item.id == hashlib.sha256(b"https://example.com/a").hexdigest()
    assert item.source_id == "cert-example"
    assert item.category == "gov"
    assert item.title == "Title"
    assert item.url == "https://example.com/a"
    assert item.excerpt == "Excerpt of a"
    assert item.published_at == EARLIER
    assert item.first_seen_at == NOW
    assert item.tags == []


def test_the_id_is_the_hash_of_the_link() -> None:
    cyrillic = "https://example.com/%D1%97"

    assert item_id("https://example.com/a") == hashlib.sha256(b"https://example.com/a").hexdigest()
    assert item_id(cyrillic) == hashlib.sha256(cyrillic.encode()).hexdigest()
    assert len(item_id("https://example.com/a")) == 64
    assert item_id("https://example.com/a") != item_id("https://example.com/A")


def test_it_reports_how_many_entries_were_new(connection: Connection) -> None:
    assert store_entries(connection, CERT, [entry("a"), entry("b"), entry("c")], now=NOW) == 3
    assert store_entries(connection, CERT, [entry("b"), entry("d"), entry("a")], now=NOW) == 1
    assert count(connection) == 4


def test_an_entry_that_is_already_stored_is_left_as_it_was(connection: Connection) -> None:
    store_entries(connection, CERT, [entry(title="First")], now=NOW)

    later = NOW + timedelta(hours=1)
    again = entry(title="Edited since", published_at=NOW)
    assert store_entries(connection, NEWS, [again], now=later) == 0

    [item] = stored(connection)
    assert item.title == "First"
    assert item.source_id == "cert-example"
    assert item.category == "gov"
    assert item.published_at == EARLIER
    assert item.first_seen_at == NOW


def test_an_entry_twice_in_one_batch_is_stored_once(connection: Connection) -> None:
    batch = [entry("a", title="First"), entry("b"), entry("a", title="Second")]

    assert store_entries(connection, CERT, batch, now=NOW) == 2
    assert [item.title for item in stored(connection)] == ["First", "Title"]


def test_the_same_article_under_two_tracking_tags_is_one_item(connection: Connection) -> None:
    raw = [
        Entry("Story", "https://Example.com/story?utm_source=rss#top", "", EARLIER),
        Entry("Story", "https://example.com/story?utm_source=newsletter&fbclid=1", "", EARLIER),
        Entry("Story", "https://example.com/story?page=2", "", EARLIER),
    ]
    clean = [result for item in raw if (result := normalise(item, now=NOW)) is not None]

    assert store_entries(connection, CERT, clean, now=NOW) == 2
    assert [item.url for item in stored(connection)] == [
        "https://example.com/story",
        "https://example.com/story?page=2",
    ]


def test_two_articles_with_one_title_are_two_items(connection: Connection) -> None:
    assert store_entries(connection, CERT, [entry("a"), entry("b")], now=NOW) == 2


def test_the_cves_an_entry_names_are_stored_with_it_in_their_order(connection: Connection) -> None:
    batch = [
        entry("a", cves=("CVE-2026-2000", "CVE-2025-1000", "CVE-2026-1500")),
        entry("b"),
        entry("c", cves=("CVE-2026-2000",)),
    ]

    store_entries(connection, CERT, batch, now=NOW)

    assert mentions(connection) == [
        ("a", "CVE-2026-2000"),
        ("a", "CVE-2025-1000"),
        ("a", "CVE-2026-1500"),
        ("c", "CVE-2026-2000"),
    ]
    positions = connection.scalars(select(ItemCve.position).order_by(ItemCve.position)).all()
    assert positions == [0, 0, 1, 2]


def test_a_second_copy_of_an_item_adds_no_mentions(connection: Connection) -> None:
    # The first copy stays as it was, and so does what it mentions.
    store_entries(connection, CERT, [entry("a", cves=("CVE-2026-1000",))], now=NOW)
    store_entries(connection, CERT, [entry("b")], now=NOW)

    again = [entry("a", cves=("CVE-2026-9999",)), entry("b", cves=("CVE-2026-9999",))]
    assert store_entries(connection, NEWS, again, now=NOW) == 0

    assert mentions(connection) == [("a", "CVE-2026-1000")]


def test_of_two_copies_in_one_batch_the_first_gives_the_mentions(connection: Connection) -> None:
    batch = [
        entry("a", title="First", cves=("CVE-2026-1000",)),
        entry("a", title="Second", cves=("CVE-2026-2000", "CVE-2026-1000")),
    ]

    assert store_entries(connection, CERT, batch, now=NOW) == 1

    assert mentions(connection) == [("a", "CVE-2026-1000")]


def test_the_tags_of_an_entry_are_stored_with_it_in_their_order(connection: Connection) -> None:
    batch = [
        entry("a", tags=("postmortem", "CWE-89", "CWE-20")),
        entry("b"),
        entry("c", tags=("CWE-79",)),
    ]

    store_entries(connection, CERT, batch, now=NOW)

    assert [item.tags for item in stored(connection)] == [
        ["postmortem", "CWE-89", "CWE-20"],
        [],
        ["CWE-79"],
    ]


def test_a_second_copy_of_an_item_keeps_the_tags_of_the_first(connection: Connection) -> None:
    store_entries(connection, CERT, [entry("a", tags=("CWE-79",)), entry("b")], now=NOW)

    again = [entry("a", tags=("postmortem",)), entry("b", tags=("postmortem",))]
    assert store_entries(connection, NEWS, again, now=NOW) == 0

    assert [item.tags for item in stored(connection)] == [["CWE-79"], []]


def test_of_two_copies_in_one_batch_the_first_gives_the_tags(connection: Connection) -> None:
    batch = [
        entry("a", title="First", tags=("CWE-79",)),
        entry("a", title="Second", tags=("CWE-89",)),
    ]

    assert store_entries(connection, CERT, batch, now=NOW) == 1

    assert [(item.title, item.tags) for item in stored(connection)] == [("First", ["CWE-79"])]


def test_tags_are_stored_as_data_whatever_they_say(connection: Connection) -> None:
    hostile = ("'; DROP TABLE items; --", '"]', "\\", "\u2028", "<b>")

    store_entries(connection, CERT, [entry("a", tags=hostile)], now=NOW)

    assert [item.tags for item in stored(connection)] == [list(hostile)]


def test_a_cve_named_twice_by_one_entry_is_one_mention(connection: Connection) -> None:
    twice = entry("a", cves=("CVE-2026-1000", "CVE-2026-2000", "CVE-2026-1000"))

    store_entries(connection, CERT, [twice], now=NOW)

    assert mentions(connection) == [("a", "CVE-2026-1000"), ("a", "CVE-2026-2000")]


def test_mentions_are_part_of_the_callers_transaction(engine: Engine) -> None:
    with engine.connect() as connection:
        store_entries(connection, CERT, [entry("a", cves=("CVE-2026-1000",))], now=NOW)
        connection.rollback()

    with engine.connect() as connection:
        assert mentions(connection) == []
        assert connection.scalar(select(func.count()).select_from(ItemCve)) == 0


def test_a_batch_with_many_mentions_is_stored(connection: Connection) -> None:
    batch = [
        entry(str(number), cves=tuple(f"CVE-2026-{number * 100 + extra}" for extra in range(50)))
        for number in range(100, 300)
    ]

    assert store_entries(connection, CERT, batch, now=NOW) == 200

    assert connection.scalar(select(func.count()).select_from(ItemCve)) == 10_000


def test_an_empty_batch_stores_nothing(connection: Connection) -> None:
    assert store_entries(connection, CERT, [], now=NOW) == 0
    assert count(connection) == 0


def test_a_large_batch_is_stored(connection: Connection) -> None:
    batch = [entry(str(number)) for number in range(1000)]

    assert store_entries(connection, CERT, batch, now=NOW) == 1000
    assert store_entries(connection, CERT, batch, now=NOW) == 0
    assert count(connection) == 1000


def forget(connection: Connection, *paths: str) -> None:
    """Note the items behind these addresses as deleted for their age, as retention.py does
    for an item that had no date of its own.
    """
    rows = [{"item_id": item_id(f"https://example.com/{path}")} for path in paths]
    connection.execute(insert(DeletedItem), rows)


def test_an_entry_whose_item_was_deleted_for_its_age_is_not_stored_again(
    connection: Connection,
) -> None:
    forget(connection, "gone")

    assert store_entries(connection, CERT, [entry("gone", cves=("CVE-2026-1000",))], now=NOW) == 0

    assert count(connection) == 0
    assert mentions(connection) == []


def test_the_other_entries_of_a_batch_are_stored_with_what_they_name(
    connection: Connection,
) -> None:
    forget(connection, "gone", "gone-too")
    batch = [
        entry("gone", cves=("CVE-2026-1000",)),
        entry("new", cves=("CVE-2026-2000", "CVE-2026-3000")),
        entry("gone-too"),
        entry("newer", cves=("CVE-2026-1000",)),
    ]

    assert store_entries(connection, CERT, batch, now=NOW) == 2

    assert [item.url.rpartition("/")[2] for item in stored(connection)] == ["new", "newer"]
    assert mentions(connection) == [
        ("new", "CVE-2026-2000"),
        ("new", "CVE-2026-3000"),
        ("newer", "CVE-2026-1000"),
    ]


def test_a_batch_of_nothing_but_deleted_items_stores_nothing(connection: Connection) -> None:
    forget(connection, "a", "b")

    assert store_entries(connection, CERT, [entry("a"), entry("b")], now=NOW) == 0
    assert count(connection) == 0


def test_a_batch_larger_than_a_statement_can_list_is_checked_for_deleted_items(
    connection: Connection,
) -> None:
    # SQLite takes 32,766 values in one statement.
    batch = [entry(str(number)) for number in range(33_000)]
    forget(connection, "0", "32999")

    assert store_entries(connection, CERT, batch, now=NOW) == 32_998


def test_storing_is_part_of_the_callers_transaction(engine: Engine) -> None:
    # The worker saves a poll's items and what it learned about the source together.
    with engine.connect() as connection:
        store_entries(connection, CERT, [entry("kept")], now=NOW)
        connection.commit()
        store_entries(connection, CERT, [entry("undone")], now=NOW)
        connection.rollback()

    with engine.connect() as connection:
        assert [item.url for item in stored(connection)] == ["https://example.com/kept"]


def test_text_is_stored_as_data_whatever_it_says(connection: Connection) -> None:
    hostile = "'); DROP TABLE items; -- \" \\ % _ \x00 NULL"

    store_entries(connection, CERT, [entry(title=hostile)], now=NOW)

    assert [item.title for item in stored(connection)] == [hostile]
    # Through the connection that stored it: it holds the write lock until it is done.
    assert "items" in inspect(connection).get_table_names()


def test_times_come_back_in_utc(connection: Connection) -> None:
    store_entries(connection, CERT, [entry()], now=NOW)

    [item] = stored(connection)
    assert item.published_at.tzinfo is UTC
    assert item.first_seen_at.tzinfo is UTC


def test_a_time_without_a_zone_is_rejected(connection: Connection) -> None:
    naive = datetime(2026, 12, 18, 12, 0)  # the mistake under test

    with pytest.raises(StatementError, match="time zone"):
        store_entries(connection, CERT, [entry()], now=naive)


# What the worker remembers about a source


def state(source_id: str = "cert-example", **fields: object) -> SourceState:
    values: dict[str, object] = {
        "etag": '"abc"',
        "last_modified": "Wed, 16 Dec 2026 10:00:00 GMT",
        "last_success_at": EARLIER,
        "consecutive_failures": 0,
        "next_poll_at": NOW,
        "kind": "items",
    }
    return SourceState(source_id=source_id, **(values | fields))


def fields(saved: SourceState) -> dict[str, object]:
    return {column.name: getattr(saved, column.name) for column in SourceState.__table__.columns}


def test_a_source_that_was_never_polled_has_no_state(connection: Connection) -> None:
    assert load_source_states(connection) == {}


def test_the_state_of_a_source_is_saved_and_read_back(connection: Connection) -> None:
    save_source_state(connection, state())

    saved = load_source_states(connection)

    assert saved.keys() == {"cert-example"}
    assert fields(saved["cert-example"]) == {
        "source_id": "cert-example",
        "etag": '"abc"',
        "last_modified": "Wed, 16 Dec 2026 10:00:00 GMT",
        "last_success_at": EARLIER,
        "consecutive_failures": 0,
        "next_poll_at": NOW,
        "kind": "items",
        # What the sources file says of a source is not a poll's to write: a row that a
        # poll makes is that of a source that is switched on, of a category not said yet.
        "category": "",
        "enabled": True,
        "last_failure": None,
    }


def test_saving_again_replaces_every_field(connection: Connection) -> None:
    save_source_state(connection, state())
    later = NOW + timedelta(hours=4)

    save_source_state(
        connection,
        state(
            etag=None,
            last_modified=None,
            consecutive_failures=3,
            next_poll_at=later,
            last_failure="HTTP 503",
        ),
    )

    [saved] = load_source_states(connection).values()
    assert saved.etag is None
    assert saved.last_modified is None
    assert saved.last_success_at == EARLIER
    assert saved.consecutive_failures == 3
    assert saved.next_poll_at == later
    assert saved.last_failure == "HTTP 503"

    # A poll that worked takes the reason away.
    save_source_state(connection, state())

    [saved] = load_source_states(connection).values()
    assert saved.last_failure is None


def test_each_source_has_its_own_state(connection: Connection) -> None:
    save_source_state(connection, state("cert-example", consecutive_failures=1))
    save_source_state(connection, state("news-example", consecutive_failures=2))
    save_source_state(connection, state("cert-example", consecutive_failures=5))

    saved = load_source_states(connection)

    assert {name: one.consecutive_failures for name, one in saved.items()} == {
        "cert-example": 5,
        "news-example": 2,
    }


def test_saving_state_is_part_of_the_callers_transaction(engine: Engine) -> None:
    with engine.connect() as connection:
        save_source_state(connection, state())
        connection.rollback()

    with engine.connect() as connection:
        assert load_source_states(connection) == {}


# What the dashboard reads


def rank(connection: Connection, **ranks: tuple[int, str]) -> None:
    """Give stored items a score and a band, as the worker would, by the last part of their
    address.
    """
    for name, (score, band) in ranks.items():
        connection.execute(
            update(Item)
            .where(Item.url == f"https://example.com/{name}")
            .values(score=score, band=band)
        )


def names(items: list[Item]) -> list[str]:
    return [item.url.rpartition("/")[2] for item in items]


def test_the_items_of_a_time_are_read_newest_first_while_none_is_scored(
    connection: Connection,
) -> None:
    ages = {"old": 30, "edge": 24, "morning": 5, "now": 0, "noon": 2}
    batch = [entry(name, published_at=NOW - timedelta(hours=hours)) for name, hours in ages.items()]
    store_entries(connection, CERT, batch, now=NOW)

    day = load_day(connection, NOW - timedelta(hours=24), limit=10)

    # An item published at the moment itself is not newer than it.
    assert names(day.items) == ["now", "noon", "morning"]
    assert (day.total, day.left_out) == (3, 0)
    first = day.items[0]
    assert first.published_at == NOW
    assert first.published_at.tzinfo is UTC
    assert (first.title, first.source_id, first.category) == ("Title", "cert-example", "gov")
    assert (first.score, first.band, first.reasons) == (0, "feed", [])


def test_priorities_come_first_and_then_the_higher_score_and_then_the_newer(
    connection: Connection,
) -> None:
    ages = {"a": 1, "b": 5, "c": 0, "d": 20, "e": 0.5, "f": 2, "g": 3}
    batch = [entry(name, published_at=NOW - timedelta(hours=hours)) for name, hours in ages.items()]
    store_entries(connection, CERT, batch, now=NOW)
    rank(
        connection,
        a=(40, "feed"),
        b=(70, "priority"),
        c=(0, "feed"),
        d=(95, "priority"),
        e=(40, "feed"),
        # A priority by thresholds of its own, with a lower score than an item of the feed.
        f=(30, "priority"),
        g=(-100, "feed"),
    )

    day = load_day(connection, NOW - timedelta(hours=24), limit=10)

    assert names(day.items) == ["d", "b", "f", "e", "a", "c", "g"]
    assert (day.total, day.left_out) == (7, 0)


def test_an_item_that_is_stored_only_is_left_out_and_counted(connection: Connection) -> None:
    batch = [entry(name, published_at=NOW - timedelta(hours=1)) for name in "abcd"]
    store_entries(
        connection, CERT, [*batch, entry("old", published_at=NOW - timedelta(days=3))], now=NOW
    )
    rank(connection, a=(10, "stored"), b=(40, "feed"), c=(0, "stored"), old=(0, "stored"))

    day = load_day(connection, NOW - timedelta(hours=24), limit=10)

    assert names(day.items) == ["b", "d"]
    # Of the time asked for: the one from three days ago is not counted either way.
    assert (day.total, day.left_out) == (2, 2)


def test_a_band_that_nobody_knows_is_shown_like_the_feed(connection: Connection) -> None:
    # Only "stored" hides an item. A row that some other release wrote is not lost from sight.
    store_entries(connection, CERT, [entry("a"), entry("b")], now=NOW)
    rank(connection, a=(5, "something-else"), b=(0, "feed"))

    day = load_day(connection, EARLIER - timedelta(hours=1), limit=10)

    assert names(day.items) == ["a", "b"]
    assert (day.total, day.left_out) == (2, 0)


def test_only_the_first_items_are_read_and_the_rest_are_counted(connection: Connection) -> None:
    batch = [
        entry(str(minute), published_at=NOW - timedelta(minutes=minute)) for minute in range(30)
    ]
    store_entries(connection, CERT, batch, now=NOW)
    rank(connection, **{"29": (70, "priority"), "28": (50, "feed"), "27": (0, "stored")})

    day = load_day(connection, NOW - timedelta(hours=1), limit=5)

    # The limit cuts the end of the order, so a priority is the last to go.
    assert names(day.items) == ["29", "28", "0", "1", "2"]
    assert (day.total, day.left_out) == (29, 1)


def test_items_that_rank_alike_keep_one_order(connection: Connection) -> None:
    store_entries(connection, CERT, [entry(name) for name in "cab"], now=NOW)

    first = load_day(connection, EARLIER - timedelta(hours=1), limit=10)
    second = load_day(connection, EARLIER - timedelta(hours=1), limit=10)

    assert [item.id for item in first.items] == [item.id for item in second.items]
    # The id settles it, whatever order the database would give by itself.
    assert [item.id for item in first.items] == sorted(item.id for item in first.items)
    assert len(first.items) == 3


def test_a_time_without_items_is_an_empty_day(connection: Connection) -> None:
    day = load_day(connection, EARLIER, limit=10)

    assert (day.items, day.others, day.total, day.left_out, day.unread) == ([], {}, 0, 0, 0)
    assert day.last == 0


# What the reader has read, in what the dashboard reads


def test_the_unread_items_of_a_day_are_counted(connection: Connection) -> None:
    batch = [entry(name, published_at=NOW - timedelta(hours=1)) for name in "abcdef"]
    store_entries(
        connection, CERT, [*batch, entry("old", published_at=NOW - timedelta(days=3))], now=NOW
    )
    rank(connection, e=(0, "stored"), f=(0, "stored"))
    ids = {name: item_id(f"https://example.com/{name}") for name in "abcdef"}
    mark_read(connection, ids["a"], now=NOW)
    # Marked, and not as read: one that is bookmarked, and one that was read and is not now.
    bookmark(connection, ids["b"], now=NOW)
    mark_read(connection, ids["c"], now=NOW)
    mark_unread(connection, ids["c"])
    # Read, and not shown.
    mark_read(connection, ids["e"], now=NOW)

    day = load_day(connection, NOW - timedelta(hours=24), limit=10)

    # b, c and d. Not the one that is read, not the two that are stored only, and not the
    # one from before the time.
    assert (day.total, day.left_out, day.unread) == (4, 2, 3)


def test_a_day_says_which_item_was_the_newest_when_it_was_read(connection: Connection) -> None:
    assert newest_row(connection) == 0
    store_entries(connection, CERT, [entry("a"), entry("b")], now=NOW)
    first = load_day(connection, EARLIER - timedelta(hours=1), limit=10)
    # Stored last, whatever its date and whether or not it is shown.
    store_entries(connection, CERT, [entry("old", published_at=NOW - timedelta(days=30))], now=NOW)
    rank(connection, old=(0, "stored"))
    second = load_day(connection, EARLIER - timedelta(hours=1), limit=10)

    assert 0 < first.last < second.last
    assert second.last == newest_row(connection)
    assert names(first.items) == names(second.items)


def test_the_unread_are_counted_whether_or_not_they_have_a_row(connection: Connection) -> None:
    batch = [
        entry(str(minute), published_at=NOW - timedelta(minutes=minute)) for minute in range(1, 9)
    ]
    store_entries(connection, CERT, batch, now=NOW)
    cluster(connection, "story", "1", "2", "3")
    mark_read(connection, item_id("https://example.com/2"), now=NOW)
    mark_read(connection, item_id("https://example.com/8"), now=NOW)

    day = load_day(connection, NOW - timedelta(hours=1), limit=2, others=1)

    # Under another row, and past the end of the rows that were read.
    assert names(day.items) == ["1", "4"]
    assert (day.total, day.unread) == (8, 6)


# Clusters in what the dashboard reads


def cluster(connection: Connection, name: str, *item_names: str) -> None:
    """Put stored items into one cluster, as the worker would."""
    urls = [f"https://example.com/{item}" for item in item_names]
    connection.execute(update(Item).where(Item.url.in_(urls)).values(cluster_id=name))


def others(day: Day) -> dict[str, tuple[list[str], int]]:
    """The other items of each row that has any and how many there are in all, by the last
    part of the addresses.
    """
    rows = {item.id: item.url.rpartition("/")[2] for item in day.items}
    return {rows[row]: (names(rest.items), rest.total) for row, rest in day.others.items()}


def hours_ago(**ages: float) -> list[CleanEntry]:
    return [entry(name, published_at=NOW - timedelta(hours=hours)) for name, hours in ages.items()]


def test_the_items_of_a_cluster_are_one_row_under_the_one_that_ranks_best(
    connection: Connection,
) -> None:
    store_entries(connection, CERT, hours_ago(a=5, b=4, c=3, d=2, e=1), now=NOW)
    rank(connection, a=(40, "feed"), b=(70, "feed"), c=(40, "feed"), d=(10, "feed"))
    cluster(connection, "story", "a", "b", "c", "d")

    day = load_day(connection, NOW - timedelta(hours=24), limit=10, others=5)

    # The row of the story stands where its best item ranks, and the others are listed in
    # the order of the page: the higher score, then the newer.
    assert names(day.items) == ["b", "e"]
    assert others(day) == {"b": (["c", "a", "d"], 3)}
    # Every item of the time is counted, with or without a row.
    assert (day.total, day.left_out) == (5, 0)


def test_a_priority_stands_for_its_cluster_whatever_the_scores(connection: Connection) -> None:
    store_entries(connection, CERT, hours_ago(a=5, b=1, c=2), now=NOW)
    rank(connection, a=(30, "priority"), b=(60, "feed"), c=(50, "feed"))
    cluster(connection, "story", "a", "b")

    day = load_day(connection, NOW - timedelta(hours=24), limit=10, others=5)

    assert names(day.items) == ["a", "c"]
    assert others(day) == {"a": (["b"], 1)}


def test_of_items_that_rank_alike_the_newer_stands_for_the_cluster(
    connection: Connection,
) -> None:
    store_entries(connection, CERT, hours_ago(first=9, second=5, third=1), now=NOW)
    cluster(connection, "story", "first", "second", "third")

    day = load_day(connection, NOW - timedelta(hours=24), limit=10, others=5)

    assert names(day.items) == ["third"]
    assert others(day) == {"third": (["second", "first"], 2)}


def test_only_the_first_of_the_others_are_read_and_all_are_counted(
    connection: Connection,
) -> None:
    batch = [entry(str(hour), published_at=NOW - timedelta(hours=hour)) for hour in range(1, 9)]
    store_entries(connection, CERT, batch, now=NOW)
    cluster(connection, "story", *(str(hour) for hour in range(1, 9)))

    day = load_day(connection, NOW - timedelta(hours=24), limit=10, others=3)

    assert names(day.items) == ["1"]
    assert others(day) == {"1": (["2", "3", "4"], 7)}


def test_as_many_others_as_are_asked_for_are_all_read(connection: Connection) -> None:
    store_entries(connection, CERT, hours_ago(a=1, b=2, c=3, d=4), now=NOW)
    cluster(connection, "story", "a", "b", "c", "d")

    day = load_day(connection, NOW - timedelta(hours=24), limit=10, others=3)

    assert others(day) == {"a": (["b", "c", "d"], 3)}


def test_no_others_are_read_unless_asked_for_and_they_are_still_counted(
    connection: Connection,
) -> None:
    store_entries(connection, CERT, hours_ago(a=1, b=2), now=NOW)
    cluster(connection, "story", "a", "b")

    day = load_day(connection, NOW - timedelta(hours=24), limit=10)

    assert names(day.items) == ["a"]
    assert others(day) == {"a": ([], 1)}


def test_an_item_of_a_cluster_from_before_the_time_is_not_among_the_others(
    connection: Connection,
) -> None:
    store_entries(connection, CERT, hours_ago(new=1, also=2, old=30), now=NOW)
    cluster(connection, "story", "new", "also", "old")

    day = load_day(connection, NOW - timedelta(hours=24), limit=10, others=5)

    assert others(day) == {"new": (["also"], 1)}
    assert day.total == 2


def test_an_item_of_a_cluster_that_is_stored_only_is_not_among_the_others(
    connection: Connection,
) -> None:
    store_entries(connection, CERT, hours_ago(a=1, b=2, c=3), now=NOW)
    rank(connection, a=(90, "stored"), c=(0, "stored"))
    cluster(connection, "story", "a", "b", "c")

    day = load_day(connection, NOW - timedelta(hours=24), limit=10, others=5)

    # Not even the one with the highest score stands for the cluster while it is hidden.
    assert names(day.items) == ["b"]
    assert day.others == {}
    assert (day.total, day.left_out) == (1, 2)


def test_the_limit_counts_rows_and_not_items(connection: Connection) -> None:
    ages = {f"{story}{copy}": story + copy / 10 for story in range(1, 5) for copy in range(3)}
    store_entries(connection, CERT, hours_ago(**ages), now=NOW)
    for story in range(1, 5):
        cluster(connection, f"story-{story}", *(f"{story}{copy}" for copy in range(3)))

    day = load_day(connection, NOW - timedelta(hours=24), limit=2, others=1)

    assert names(day.items) == ["10", "20"]
    # Only the others of the rows that were read.
    assert others(day) == {"10": (["11"], 2), "20": (["21"], 2)}
    assert day.total == 12


def test_rows_that_rank_alike_are_in_the_order_of_their_ids(connection: Connection) -> None:
    store_entries(connection, CERT, [entry(name) for name in "cab"], now=NOW)
    in_order = sorted(connection.scalars(select(Item.id)))
    # Clusters of one, named against the order of the ids: the name of a cluster decides
    # nothing about where its row stands.
    for name, item in zip("zyx", in_order, strict=True):
        connection.execute(update(Item).where(Item.id == item).values(cluster_id=name))

    day = load_day(connection, EARLIER - timedelta(hours=1), limit=10)

    assert [item.id for item in day.items] == in_order


def test_items_without_a_cluster_are_each_a_row(connection: Connection) -> None:
    store_entries(connection, CERT, hours_ago(a=1, b=2, c=3), now=NOW)
    cluster(connection, "story", "c")

    day = load_day(connection, NOW - timedelta(hours=24), limit=10, others=5)

    # A cluster of one is a row like any other.
    assert names(day.items) == ["a", "b", "c"]
    assert day.others == {}


def test_a_row_comes_back_as_the_item_it_is(connection: Connection) -> None:
    store_entries(connection, CERT, hours_ago(a=1, b=2), now=NOW)
    rank(connection, a=(40, "feed"))
    cluster(connection, "story", "a", "b")

    day = load_day(connection, NOW - timedelta(hours=24), limit=10, others=5)

    [row], [other] = day.items, day.others[day.items[0].id].items
    assert (row.title, row.source_id, row.score, row.band, row.cluster_id) == (
        "Title",
        "cert-example",
        40,
        "feed",
        "story",
    )
    assert row.published_at == NOW - timedelta(hours=1)
    assert row.published_at.tzinfo is UTC
    assert (other.url, other.excerpt) == ("https://example.com/b", "Excerpt of b")
    assert other.published_at.tzinfo is UTC


def test_the_latest_success_is_the_newest_of_the_sources_of_one_kind(
    connection: Connection,
) -> None:
    assert latest_success(connection, "items") is None

    save_source_state(connection, state("never", last_success_at=None))
    assert latest_success(connection, "items") is None

    save_source_state(connection, state("a", last_success_at=EARLIER))
    save_source_state(connection, state("b", last_success_at=NOW - timedelta(hours=5)))
    save_source_state(connection, state("c", last_success_at=EARLIER - timedelta(days=3)))
    # A catalog of vulnerability data that was read a moment ago says nothing about the feeds.
    save_source_state(connection, state("kev", kind="signals", last_success_at=NOW))

    assert latest_success(connection, "items") == NOW - timedelta(hours=5)
    assert latest_success(connection, "signals") == NOW
    assert latest_success(connection, "items").tzinfo is UTC  # type: ignore[union-attr]


def test_a_source_that_is_switched_off_is_not_one_that_is_read(connection: Connection) -> None:
    # Read a moment ago, and then switched off: it says nothing about the feeds that are on.
    keep_sources(connection, [listed("on"), listed("off", enabled=False)])
    save_source_state(connection, state("on", last_success_at=EARLIER))
    save_source_state(connection, state("off", last_success_at=NOW))

    assert latest_success(connection, "items") == EARLIER

    # With nothing else on, no feed was ever read.
    keep_sources(connection, [listed("off", enabled=False)])

    assert latest_success(connection, "items") is None


def test_the_kind_of_a_source_is_saved_with_its_state(connection: Connection) -> None:
    save_source_state(connection, state("feed"))
    save_source_state(connection, state("kev", kind="signals"))

    saved = load_source_states(connection)

    assert (saved["feed"].kind, saved["kev"].kind) == ("items", "signals")


# What the dashboard reads about CVEs


def named(path: str, hours_ago: float, *cves: str) -> CleanEntry:
    return entry(path, published_at=NOW - timedelta(hours=hours_ago), cves=cves)


def paths(items: list[Item]) -> list[str]:
    return [item.url.rpartition("/")[2] for item in items]


def ids(groups: list[NamedCves]) -> list[list[str]]:
    """The CVEs of each group, as short as they can be told apart: the year and the number."""
    return [[cve_id.removeprefix("CVE-") for cve_id in group.cve_ids] for group in groups]


def test_the_cves_named_lately_come_with_their_items_latest_first(connection: Connection) -> None:
    batch = [
        named("old", 300, "CVE-2026-1000", "CVE-2025-5000"),
        named("edge", 168, "CVE-2026-3000"),
        named("monday", 100, "CVE-2026-2000"),
        named("today", 2, "CVE-2026-1000"),
        named("plain", 1),
    ]
    store_entries(connection, CERT, batch, now=NOW)

    cves, total = load_cves_named_since(
        connection, NOW - timedelta(days=7), limit=10, items_per_cve=5
    )

    # The CVE that was named last comes first. One named only before the moment, or at the
    # moment itself, is left out.
    assert ids(cves) == [["2026-1000"], ["2026-2000"]]
    assert total == 2
    # Every item that names it is there, also one from before the moment, newest first.
    assert paths(cves[0].items) == ["today", "old"]
    assert cves[0].total == 2
    assert paths(cves[1].items) == ["monday"]
    assert cves[0].items[0].published_at == NOW - timedelta(hours=2)
    assert cves[0].items[0].published_at.tzinfo is UTC
    assert (cves[0].items[0].title, cves[0].items[0].source_id) == ("Title", "cert-example")


def test_only_the_cves_named_last_are_read_and_the_rest_are_counted(
    connection: Connection,
) -> None:
    batch = [named(str(hour), hour, f"CVE-2026-{1000 + hour}") for hour in range(1, 31)]
    store_entries(connection, CERT, batch, now=NOW)

    cves, total = load_cves_named_since(
        connection, NOW - timedelta(days=7), limit=4, items_per_cve=5
    )

    assert ids(cves) == [[f"2026-{1000 + hour}"] for hour in range(1, 5)]
    assert total == 30


def test_a_cve_comes_with_its_newest_items_and_a_count_of_all(connection: Connection) -> None:
    batch = [named(str(hour), hour, "CVE-2026-1000") for hour in range(1, 13)]
    batch.append(named("other", 6, "CVE-2026-2000"))
    store_entries(connection, CERT, batch, now=NOW)

    cves, _total = load_cves_named_since(
        connection, NOW - timedelta(days=7), limit=10, items_per_cve=3
    )

    assert [(cve.cve_ids, paths(cve.items), cve.total) for cve in cves] == [
        (["CVE-2026-1000"], ["1", "2", "3"], 12),
        (["CVE-2026-2000"], ["other"], 1),
    ]


def test_cves_named_at_the_same_moment_keep_one_order(connection: Connection) -> None:
    batch = [
        named("c", 1, "CVE-2026-3000"),
        named("a", 1, "CVE-2025-1000"),
        named("b", 1, "CVE-2026-2000"),
    ]
    store_entries(connection, CERT, batch, now=NOW)

    cves, total = load_cves_named_since(
        connection, NOW - timedelta(days=7), limit=10, items_per_cve=5
    )

    assert ids(cves) == [["2025-1000"], ["2026-2000"], ["2026-3000"]]
    assert total == 3


# CVEs that the same items name


def week(connection: Connection, *, limit: int = 10, items_per_cve: int = 5) -> list[NamedCves]:
    groups, _total = load_cves_named_since(
        connection, NOW - timedelta(days=7), limit=limit, items_per_cve=items_per_cve
    )
    return groups


def test_the_cves_that_one_item_names_come_together(connection: Connection) -> None:
    bulletin = named("bulletin", 1, "CVE-2026-3000", "CVE-2025-1000", "CVE-2026-2000")
    store_entries(connection, CERT, [bulletin, named("other", 2, "CVE-2026-4000")], now=NOW)

    cves, total = load_cves_named_since(
        connection, NOW - timedelta(days=7), limit=10, items_per_cve=5
    )

    # One group, its CVEs in the order of the page, and the item once.
    assert ids(cves) == [["2025-1000", "2026-2000", "2026-3000"], ["2026-4000"]]
    assert (paths(cves[0].items), cves[0].total) == (["bulletin"], 1)
    # Every CVE is counted, whatever group it is in.
    assert total == 4


def test_the_cves_that_the_same_items_name_come_together(connection: Connection) -> None:
    batch = [
        named("first", 5, "CVE-2026-1000", "CVE-2026-2000"),
        named("second", 2, "CVE-2026-2000", "CVE-2026-1000"),
    ]
    store_entries(connection, CERT, batch, now=NOW)

    [both] = week(connection)

    assert (both.cve_ids, paths(both.items), both.total) == (
        ["CVE-2026-1000", "CVE-2026-2000"],
        ["second", "first"],
        2,
    )


def test_a_cve_that_another_item_names_too_stands_alone(connection: Connection) -> None:
    batch = [
        named("bulletin", 5, "CVE-2026-1000", "CVE-2026-2000", "CVE-2026-3000"),
        named("story", 2, "CVE-2026-2000"),
    ]
    store_entries(connection, CERT, batch, now=NOW)

    cves = week(connection)

    assert ids(cves) == [["2026-2000"], ["2026-1000", "2026-3000"]]
    assert [paths(group.items) for group in cves] == [["story", "bulletin"], ["bulletin"]]


def test_cves_with_as_many_items_and_not_the_same_ones_stand_apart(
    connection: Connection,
) -> None:
    batch = [
        named("shared", 1, "CVE-2026-1000", "CVE-2026-2000"),
        named("one", 3, "CVE-2026-1000"),
        named("two", 3, "CVE-2026-2000"),
    ]
    store_entries(connection, CERT, batch, now=NOW)

    # The item that is read is the same for both, and so is the count. The items that were
    # not read decide.
    cves = week(connection, items_per_cve=1)

    assert ids(cves) == [["2026-1000"], ["2026-2000"]]
    assert [(paths(group.items), group.total) for group in cves] == [(["shared"], 2)] * 2


def test_an_item_from_before_the_time_keeps_cves_apart_too(connection: Connection) -> None:
    batch = [
        named("bulletin", 1, "CVE-2026-1000", "CVE-2026-2000"),
        named("old", 500, "CVE-2026-2000"),
    ]
    store_entries(connection, CERT, batch, now=NOW)

    assert ids(week(connection)) == [["2026-1000"], ["2026-2000"]]


def test_a_group_stands_where_the_first_of_its_cves_does(connection: Connection) -> None:
    batch = [
        named("pair", 1, "CVE-2026-1000", "CVE-2026-3000"),
        named("single", 1, "CVE-2026-2000"),
        named("older", 9, "CVE-2026-0500"),
    ]
    store_entries(connection, CERT, batch, now=NOW)

    assert ids(week(connection)) == [["2026-1000", "2026-3000"], ["2026-2000"], ["2026-0500"]]


def test_the_limit_counts_cves_and_not_groups(connection: Connection) -> None:
    batch = [
        named("bulletin", 1, *(f"CVE-2026-{number}" for number in range(1000, 1005))),
        named("older", 2, "CVE-2026-2000"),
    ]
    store_entries(connection, CERT, batch, now=NOW)

    cves, total = load_cves_named_since(
        connection, NOW - timedelta(days=7), limit=3, items_per_cve=5
    )

    # The group is cut where the list is.
    assert ids(cves) == [["2026-1000", "2026-1001", "2026-1002"]]
    assert total == 6


def test_no_cve_named_is_an_empty_list(connection: Connection) -> None:
    store_entries(connection, CERT, [named("plain", 1)], now=NOW)

    assert load_cves_named_since(connection, EARLIER, limit=10, items_per_cve=5) == ([], 0)


def test_the_items_that_name_a_cve_are_read_newest_first(connection: Connection) -> None:
    batch = [
        named("old", 300, "CVE-2026-1000"),
        named("new", 1, "CVE-2025-5000", "CVE-2026-1000"),
        named("longer-number", 2, "CVE-2026-10000"),
        named("plain", 3),
    ]
    store_entries(connection, CERT, batch, now=NOW)

    items, total = load_items_naming(connection, "CVE-2026-1000", limit=10)

    assert paths(items) == ["new", "old"]
    assert total == 2
    assert items[0].published_at.tzinfo is UTC


def test_only_the_newest_items_that_name_a_cve_are_read(connection: Connection) -> None:
    batch = [named(str(hour), hour, "CVE-2026-1000") for hour in range(1, 21)]
    store_entries(connection, CERT, batch, now=NOW)

    items, total = load_items_naming(connection, "CVE-2026-1000", limit=3)

    assert paths(items) == ["1", "2", "3"]
    assert total == 20


@pytest.mark.parametrize("cve_id", ["CVE-2026-9999", "cve-2026-1000", "CVE-2026-100", "", "%"])
def test_a_cve_that_no_item_names_has_no_items(connection: Connection, cve_id: str) -> None:
    store_entries(connection, CERT, [named("a", 1, "CVE-2026-1000")], now=NOW)

    assert load_items_naming(connection, cve_id, limit=10) == ([], 0)


def test_the_cves_of_items_are_read_in_the_order_each_item_names_them(
    connection: Connection,
) -> None:
    batch = [
        named("a", 1, "CVE-2026-3000", "CVE-2025-1000", "CVE-2026-2000"),
        named("b", 2, "CVE-2026-2000"),
        named("plain", 3),
        named("not-asked", 4, "CVE-2026-7000"),
    ]
    store_entries(connection, CERT, batch, now=NOW)
    ids = {name: item_id(f"https://example.com/{name}") for name in ("a", "b", "plain")}

    cves = load_cves_of(connection, [*ids.values(), "no-such-item"])

    # An item that names none is not in the answer.
    assert cves == {
        ids["a"]: ["CVE-2026-3000", "CVE-2025-1000", "CVE-2026-2000"],
        ids["b"]: ["CVE-2026-2000"],
    }


def test_the_cves_of_no_items_are_none(connection: Connection) -> None:
    store_entries(connection, CERT, [named("a", 1, "CVE-2026-1000")], now=NOW)

    assert load_cves_of(connection, []) == {}


def test_the_cves_of_a_whole_page_of_items_are_read_at_once(connection: Connection) -> None:
    batch = [named(str(number), 1, f"CVE-2026-{number}") for number in range(1000, 1200)]
    store_entries(connection, CERT, batch, now=NOW)
    ids = [item_id(entry.url) for entry in batch]

    assert len(load_cves_of(connection, ids)) == 200


# The Feed view


def on(
    day: str, hour: int = 12, minute: int = 0, second: int = 0, microsecond: int = 0
) -> datetime:
    """A moment of a day of December 2026, in UTC."""
    return datetime(2026, 12, int(day), hour, minute, second, microsecond, tzinfo=UTC)


def days(connection: Connection, *numbers: int, source: Source = CERT) -> None:
    """Store one item for each day of December 2026 that is named, called by that day."""
    batch = [entry(str(number), published_at=on(str(number))) for number in numbers]
    store_entries(connection, source, batch, now=NOW)


def feed(connection: Connection, limit: int = 50, **asked: Any) -> list[str]:
    """The names of the items that the Feed view shows when it is asked for this."""
    return names(load_feed(connection, Filters(**asked), limit=limit).items)


def mark_stack(connection: Connection, *item_names: str) -> None:
    urls = [f"https://example.com/{name}" for name in item_names]
    connection.execute(update(Item).where(Item.url.in_(urls)).values(stack=True))


def id_of(name: str) -> str:
    return item_id(f"https://example.com/{name}")


def test_the_feed_is_every_shown_item_newest_first_however_old(connection: Connection) -> None:
    store_entries(
        connection,
        CERT,
        [
            entry("old", published_at=NOW - timedelta(days=400)),
            entry("now", published_at=NOW),
            entry("week", published_at=NOW - timedelta(days=7)),
            entry("hour", published_at=NOW - timedelta(hours=1)),
        ],
        now=NOW,
    )

    page = load_feed(connection, Filters(), limit=50)

    assert names(page.items) == ["now", "hour", "week", "old"]
    assert (page.total, page.below) == (4, 0)
    first = page.items[0]
    assert (first.published_at, first.published_at.tzinfo) == (NOW, UTC)
    assert (first.title, first.source_id, first.category) == ("Title", "cert-example", "gov")


def test_the_score_of_an_item_does_not_move_it_in_the_feed(connection: Connection) -> None:
    days(connection, 1, 2, 3)
    rank(connection, **{"1": (95, "priority"), "2": (0, "feed"), "3": (40, "feed")})

    assert feed(connection) == ["3", "2", "1"]


def test_items_of_one_moment_keep_one_order_in_the_feed(connection: Connection) -> None:
    store_entries(connection, CERT, [entry(name) for name in "cabed"], now=NOW)

    first = load_feed(connection, Filters(), limit=50).items
    second = load_feed(connection, Filters(), limit=50).items

    assert [item.id for item in first] == [item.id for item in second]
    assert [item.id for item in first] == sorted(item.id for item in first)
    assert len(first) == 5


def test_an_item_that_is_stored_only_is_left_out_of_the_feed_and_counted(
    connection: Connection,
) -> None:
    days(connection, 1, 2, 3, 4, 5)
    rank(connection, **{"2": (5, "stored"), "4": (-100, "stored"), "5": (3, "something-else")})

    page = load_feed(connection, Filters(), limit=50)

    # Only one band hides an item, as on Today.
    assert names(page.items) == ["5", "3", "1"]
    assert (page.total, page.below) == (3, 2)


def test_the_items_below_the_threshold_are_shown_when_they_are_asked_for(
    connection: Connection,
) -> None:
    days(connection, 1, 2, 3, 4)
    rank(connection, **{"2": (5, "stored"), "4": (-100, "stored")})

    page = load_feed(connection, Filters(low=True), limit=50)

    assert names(page.items) == ["4", "3", "2", "1"]
    # They are among the items now, so none is left to be counted apart.
    assert (page.total, page.below) == (4, 0)


def test_the_feed_of_one_category(connection: Connection) -> None:
    days(connection, 1, 3, source=CERT)
    days(connection, 2, 4, source=NEWS)

    assert feed(connection, category="news") == ["4", "2"]
    assert feed(connection, category="gov") == ["3", "1"]
    assert feed(connection, category="vendor") == []


def test_the_feed_of_one_source(connection: Connection) -> None:
    days(connection, 1, 3, source=CERT)
    days(connection, 2, 4, source=NEWS)

    assert feed(connection, source="news-example") == ["4", "2"]
    assert feed(connection, source="cert-example") == ["3", "1"]
    # The whole id, and not a part of it.
    assert feed(connection, source="news") == []
    assert feed(connection, source="cert-example", category="news") == []


def test_the_feed_of_one_tag(connection: Connection) -> None:
    store_entries(
        connection,
        CERT,
        [
            entry("one", published_at=on("1"), tags=("CWE-79",)),
            entry("several", published_at=on("2"), tags=("postmortem", "CWE-22", "CWE-79")),
            entry("another", published_at=on("3"), tags=("CWE-7", "CWE-798")),
            entry("none", published_at=on("4")),
        ],
        now=NOW,
    )

    assert feed(connection, tag="CWE-79") == ["several", "one"]
    assert feed(connection, tag="postmortem") == ["several"]
    # The whole tag: CWE-7 is another weakness than CWE-79 and CWE-798.
    assert feed(connection, tag="CWE-7") == ["another"]
    assert feed(connection, tag="CWE") == []
    assert feed(connection, tag="CWE-1") == []


def test_a_tag_is_found_whatever_its_case(connection: Connection) -> None:
    store_entries(
        connection,
        CERT,
        [
            entry("a", published_at=on("1"), tags=("CWE-79",)),
            entry("b", published_at=on("2"), tags=("postmortem",)),
        ],
        now=NOW,
    )

    assert feed(connection, tag="cwe-79") == ["a"]
    assert feed(connection, tag="Cwe-79") == ["a"]
    assert feed(connection, tag="POSTMORTEM") == ["b"]


def test_the_feed_of_what_matches_the_stack(connection: Connection) -> None:
    days(connection, 1, 2, 3, 4)
    mark_stack(connection, "2", "4")

    assert feed(connection, stack=True) == ["4", "2"]
    assert feed(connection, stack=False) == ["4", "3", "2", "1"]


def test_the_feed_of_what_is_unread(connection: Connection) -> None:
    days(connection, 1, 2, 3, 4, 5)
    mark_read(connection, id_of("1"), now=NOW)
    # Marked, and not as read: a bookmark, and one that was read and is not now.
    bookmark(connection, id_of("2"), now=NOW)
    mark_read(connection, id_of("3"), now=NOW)
    mark_unread(connection, id_of("3"))
    mark_read(connection, id_of("5"), now=NOW)

    page = load_feed(connection, Filters(unread=True), limit=50)

    assert names(page.items) == ["4", "3", "2"]
    assert (page.total, page.below) == (3, 0)


def test_the_feed_of_what_is_bookmarked(connection: Connection) -> None:
    days(connection, 1, 2, 3, 4, 5)
    bookmark(connection, id_of("1"), now=NOW)
    # Marked, and not as a bookmark: one that is read, and one whose bookmark was removed.
    mark_read(connection, id_of("2"), now=NOW)
    bookmark(connection, id_of("3"), now=NOW)
    remove_bookmark(connection, id_of("3"))
    bookmark(connection, id_of("5"), now=NOW)
    mark_read(connection, id_of("5"), now=NOW)

    assert feed(connection, bookmarked=True) == ["5", "1"]
    assert feed(connection, bookmarked=True, unread=True) == ["1"]


def moments(connection: Connection) -> None:
    """Items around the two ends of 10 December 2026, each called by its moment."""
    at = {
        "before": on("9", 23, 59, 59, 999999),
        "first": on("10", 0, 0, 0, 0),
        "noon": on("10", 12),
        "last": on("10", 23, 59, 59, 999999),
        "after": on("11", 0, 0, 0, 0),
    }
    batch = [entry(name, published_at=moment) for name, moment in at.items()]
    store_entries(connection, CERT, batch, now=NOW)


def test_a_range_starts_with_the_first_moment_of_its_first_day(connection: Connection) -> None:
    moments(connection)

    assert feed(connection, since=date(2026, 12, 10)) == ["after", "last", "noon", "first"]
    assert feed(connection, since=date(2026, 12, 11)) == ["after"]


def test_a_range_ends_with_the_last_moment_of_its_last_day(connection: Connection) -> None:
    moments(connection)

    assert feed(connection, until=date(2026, 12, 10)) == ["last", "noon", "first", "before"]
    assert feed(connection, until=date(2026, 12, 9)) == ["before"]


def test_one_day_is_a_range_that_starts_and_ends_with_it(connection: Connection) -> None:
    moments(connection)

    one_day = load_feed(
        connection, Filters(since=date(2026, 12, 10), until=date(2026, 12, 10)), limit=50
    )

    assert names(one_day.items) == ["last", "noon", "first"]
    assert one_day.total == 3


def test_a_range_that_ends_before_it_starts_holds_nothing(connection: Connection) -> None:
    moments(connection)

    backwards = load_feed(
        connection, Filters(since=date(2026, 12, 11), until=date(2026, 12, 9)), limit=50
    )

    assert (backwards.items, backwards.total, backwards.below) == ([], 0, 0)


def test_the_ends_of_the_calendar_are_days_like_any_other(connection: Connection) -> None:
    moments(connection)

    assert len(feed(connection, since=date.min, until=date.max)) == 5
    assert feed(connection, since=date.max) == []
    assert feed(connection, until=date.min) == []


def test_the_feed_is_searched_in_titles_and_excerpts(connection: Connection) -> None:
    store_entries(
        connection,
        CERT,
        [
            entry("title", "A flaw in NGINX", on("1"), excerpt="Servers are affected"),
            entry("excerpt", "A flaw in a web server", on("2"), excerpt="It is nginx again"),
            entry("neither", "A flaw in Apache", on("3"), excerpt="Servers are affected"),
            entry("cyrillic", "Фішинг проти установ", on("4"), excerpt=""),
        ],
        now=NOW,
    )

    assert feed(connection, query="nginx") == ["excerpt", "title"]
    assert feed(connection, query="NGINX flaw") == ["excerpt", "title"]
    assert feed(connection, query="nginx servers") == ["title"]
    assert feed(connection, query="фішинг") == ["cyrillic"]
    assert feed(connection, query="servers") == ["neither", "title"]
    assert feed(connection, query="kubernetes") == []


def test_a_search_is_text_and_never_a_pattern(connection: Connection) -> None:
    store_entries(
        connection,
        CERT,
        [
            entry("plain", "Plain words", on("1"), excerpt="and nothing else"),
            entry("signs", "100% of _private hosts", on("2"), excerpt="a\\b 'quoted'"),
        ],
        now=NOW,
    )

    for sign in ["%", "_", "100%", "_private", "\\", "'quoted'"]:
        assert feed(connection, query=sign) == ["signs"], sign
    assert feed(connection, query="%%") == []
    assert feed(connection, query="'; DROP TABLE items; --") == []
    assert count(connection) == 2


def test_the_filters_narrow_the_feed_together(connection: Connection) -> None:
    store_entries(
        connection,
        NEWS,
        [
            entry("all", "Vault breach", on("10"), tags=("postmortem",)),
            entry("read", "Vault breach again", on("11"), tags=("postmortem",)),
            entry("early", "Vault breach before", on("5"), tags=("postmortem",)),
            entry("untagged", "Vault breach untagged", on("12")),
            entry("other-words", "Consul outage", on("13"), tags=("postmortem",)),
            entry("no-stack", "Vault breach elsewhere", on("14"), tags=("postmortem",)),
            entry("no-bookmark", "Vault breach unmarked", on("15"), tags=("postmortem",)),
            entry("low", "Vault breach, minor", on("16"), tags=("postmortem",)),
        ],
        now=NOW,
    )
    store_entries(
        connection, CERT, [entry("gov", "Vault breach", on("17"), tags=("postmortem",))], now=NOW
    )
    every = ["all", "read", "early", "untagged", "other-words", "no-bookmark", "low", "gov"]
    mark_stack(connection, *every)
    for name in ["all", "read", "early", "untagged", "other-words", "no-stack", "low", "gov"]:
        bookmark(connection, id_of(name), now=NOW)
    mark_read(connection, id_of("read"), now=NOW)
    rank(connection, low=(0, "stored"))
    asked = Filters(
        query="vault breach",
        category="news",
        source="news-example",
        tag="postmortem",
        since=date(2026, 12, 8),
        until=date(2026, 12, 20),
        stack=True,
        unread=True,
        bookmarked=True,
    )

    page = load_feed(connection, asked, limit=50)

    assert names(page.items) == ["all"]
    # The one below the threshold meets every other filter, so it is counted.
    assert (page.total, page.below) == (1, 1)
    assert names(load_feed(connection, replace(asked, low=True), limit=50).items) == ["low", "all"]


def test_the_counts_of_a_feed_are_those_of_its_filters(connection: Connection) -> None:
    days(connection, 1, 2, 3, 4, source=CERT)
    days(connection, 5, 6, 7, source=NEWS)
    rank(connection, **{"1": (0, "stored"), "5": (0, "stored"), "6": (0, "stored")})

    gov = load_feed(connection, Filters(category="gov"), limit=50)
    news = load_feed(connection, Filters(category="news"), limit=50)
    everything = load_feed(connection, Filters(category="news", low=True), limit=50)

    assert (gov.total, gov.below) == (3, 1)
    assert (news.total, news.below) == (1, 2)
    assert (everything.total, everything.below) == (3, 0)


def test_the_feed_comes_in_pages_of_one_size(connection: Connection) -> None:
    days(connection, *range(1, 12))

    first = load_feed(connection, Filters(), limit=4)
    second = load_feed(connection, Filters(page=2), limit=4)
    third = load_feed(connection, Filters(page=3), limit=4)

    assert names(first.items) == ["11", "10", "9", "8"]
    assert names(second.items) == ["7", "6", "5", "4"]
    # The last page holds what is left.
    assert names(third.items) == ["3", "2", "1"]
    assert first.total == second.total == third.total == 11


def test_a_page_past_the_end_is_empty_and_still_says_how_long_the_feed_is(
    connection: Connection,
) -> None:
    days(connection, 1, 2, 3, 4, 5)
    rank(connection, **{"1": (0, "stored")})

    past = load_feed(connection, Filters(page=3), limit=2)
    far = load_feed(connection, Filters(page=999999), limit=50)

    assert names(load_feed(connection, Filters(page=2), limit=2).items) == ["3", "2"]
    assert (past.items, past.total, past.below) == ([], 4, 1)
    assert (far.items, far.total, far.below) == ([], 4, 1)


def statements(engine: Engine, connection: Connection, asked: Filters) -> int:
    """How many statements reading a page of the Feed view sends to the database."""
    sent: list[str] = []

    def note(_connection: object, _cursor: object, statement: str, *_rest: object) -> None:
        sent.append(statement)

    event.listen(engine, "before_cursor_execute", note)
    try:
        load_feed(connection, asked, limit=2)
    finally:
        event.remove(engine, "before_cursor_execute", note)
    return len(sent)


def test_a_page_that_the_count_shows_to_be_empty_is_not_read(
    engine: Engine, connection: Connection
) -> None:
    days(connection, 1, 2, 3)
    rank(connection, **{"3": (0, "stored")})

    # A search that finds nothing reads through every item once, to count, and not again.
    assert statements(engine, connection, Filters(query="nothing-like-it")) == 1
    assert statements(engine, connection, Filters(page=2)) == 1
    assert statements(engine, connection, Filters(page=999999)) == 1
    # Where the page has rows, they are read.
    assert statements(engine, connection, Filters()) == 2
    assert statements(engine, connection, Filters(low=True, page=2)) == 2


def test_the_pages_of_a_filtered_feed_hold_only_what_matches(connection: Connection) -> None:
    days(connection, 1, 3, 5, 7, 9, source=CERT)
    days(connection, 2, 4, 6, 8, source=NEWS)

    assert feed(connection, limit=2, category="gov") == ["9", "7"]
    assert feed(connection, limit=2, category="gov", page=2) == ["5", "3"]
    assert feed(connection, limit=2, category="gov", page=3) == ["1"]


def test_an_empty_database_has_an_empty_feed(connection: Connection) -> None:
    page = load_feed(connection, Filters(), limit=50)

    assert (page.items, page.total, page.below) == ([], 0, 0)


def test_an_item_of_the_feed_comes_back_as_the_item_it_is(connection: Connection) -> None:
    store_entries(
        connection, CERT, [entry("a", tags=("CWE-79",), cves=("CVE-2026-1234",))], now=NOW
    )
    connection.execute(
        update(Item).values(score=55, band="feed", reasons=["official source"], stack=True)
    )

    (item,) = load_feed(connection, Filters(tag="CWE-79", stack=True), limit=50).items

    assert item.id == id_of("a")
    assert (item.score, item.band, item.reasons, item.stack) == (
        55,
        "feed",
        ["official source"],
        True,
    )
    assert item.tags == ["CWE-79"]
    assert (item.published_at, item.first_seen_at) == (EARLIER, NOW)


# What the stored items can be filtered by


def test_the_kinds_are_the_categories_and_the_sources_that_items_have(
    connection: Connection,
) -> None:
    vendor = Source.model_validate(
        {"id": "a-vendor", "adapter": "rss", "url": "https://v.example/rss", "category": "vendor"}
    )
    days(connection, 1, 2, source=NEWS)
    days(connection, 3, source=CERT)
    days(connection, 4, 5, 6, source=vendor)
    # Whether or not a page shows them.
    rank(connection, **{"4": (0, "stored"), "5": (0, "stored"), "6": (0, "stored")})

    kinds = load_kinds(connection)

    # Each once, in the order of the alphabet.
    assert kinds == Kinds(
        categories=["gov", "news", "vendor"],
        sources=["a-vendor", "cert-example", "news-example"],
    )


def test_a_source_that_changed_its_category_is_one_source(connection: Connection) -> None:
    moved = CERT.model_copy(update={"category": "news"})
    days(connection, 1, source=CERT)
    days(connection, 2, source=moved)

    kinds = load_kinds(connection)

    assert kinds == Kinds(categories=["gov", "news"], sources=["cert-example"])


def test_an_empty_database_has_no_kinds(connection: Connection) -> None:
    assert load_kinds(connection) == Kinds(categories=[], sources=[])


# What the sources file says of a source, kept where the dashboard can read it


def listed(name: str = "cert-example", **fields: object) -> Source:
    said = {"id": name, "adapter": "rss", "url": f"https://{name}.example/rss", "category": "gov"}
    return Source.model_validate(said | fields)


def kept(connection: Connection) -> dict[str, tuple[str, str, bool]]:
    return {
        name: (saved.kind, saved.category, saved.enabled)
        for name, saved in load_source_states(connection).items()
    }


def test_a_source_of_the_file_has_a_row_before_it_was_ever_polled(connection: Connection) -> None:
    catalog = listed("kev", adapter="kev_json", category="vuln-data")

    keep_sources(connection, [listed(), listed("news-example", category="news"), catalog])

    assert kept(connection) == {
        "cert-example": ("items", "gov", True),
        "kev": ("signals", "vuln-data", True),
        "news-example": ("items", "news", True),
    }
    never = load_source_states(connection)["cert-example"]
    assert (never.last_success_at, never.consecutive_failures, never.next_poll_at) == (
        None,
        0,
        None,
    )
    assert (never.etag, never.last_modified, never.last_failure) == (None, None, None)


def test_what_was_remembered_about_a_source_that_stays_is_kept(connection: Connection) -> None:
    save_source_state(connection, state(consecutive_failures=2, last_failure="timed out"))

    keep_sources(connection, [listed(category="news", enabled=False)])

    [saved] = load_source_states(connection).values()
    # What the file says now, and everything that a poll wrote, as it was.
    assert (saved.kind, saved.category, saved.enabled) == ("items", "news", False)
    assert (saved.etag, saved.last_modified) == ('"abc"', "Wed, 16 Dec 2026 10:00:00 GMT")
    assert (saved.last_success_at, saved.next_poll_at) == (EARLIER, NOW)
    assert (saved.consecutive_failures, saved.last_failure) == (2, "timed out")


def test_a_poll_leaves_what_the_file_says_of_a_source(connection: Connection) -> None:
    keep_sources(connection, [listed(category="news", enabled=False)])

    save_source_state(connection, state(consecutive_failures=1))

    assert kept(connection) == {"cert-example": ("items", "news", False)}


def test_a_source_that_left_the_file_has_no_row(connection: Connection) -> None:
    save_source_state(connection, state("gone"))
    save_source_state(connection, state("stays"))

    keep_sources(connection, [listed("stays")])

    assert load_source_states(connection).keys() == {"stays"}

    # A file that lists nothing leaves nothing.
    keep_sources(connection, [])

    assert load_source_states(connection) == {}


def test_the_kind_of_a_source_follows_its_adapter(connection: Connection) -> None:
    keep_sources(connection, [listed("kev")])

    keep_sources(connection, [listed("kev", adapter="kev_json", category="vuln-data")])

    assert kept(connection) == {"kev": ("signals", "vuln-data", True)}


# What the Sources view reads


def test_the_health_of_every_source_is_read_with_what_it_gave_lately(
    connection: Connection,
) -> None:
    week = NOW - timedelta(days=7)
    news = listed("news-example", category="news")
    keep_sources(
        connection,
        [listed(), news, listed("quiet"), listed("kev", adapter="kev_json", category="vuln-data")],
    )
    save_source_state(
        connection,
        state("news-example", consecutive_failures=3, last_failure="HTTP 503"),
    )
    store_entries(connection, CERT, [entry("a", published_at=NOW - timedelta(days=1))], now=NOW)
    store_entries(
        connection,
        news,
        [
            entry("b", published_at=NOW - timedelta(hours=2)),
            entry("c", published_at=week),
            # Older than the week by a second, and of a source that is long gone.
            entry("d", published_at=week - timedelta(seconds=1)),
        ],
        now=NOW,
    )
    store_entries(connection, listed("gone"), [entry("e", published_at=NOW)], now=NOW)

    health = load_source_health(connection, since=week)

    # By id, each with the items it gave since then. A source without a row is not listed.
    assert [(one.source_id, one.items) for one in health] == [
        ("cert-example", 1),
        ("kev", 0),
        ("news-example", 2),
        ("quiet", 0),
    ]
    failing = health[2]
    assert (failing.kind, failing.category, failing.enabled) == ("items", "news", True)
    assert (failing.last_success_at, failing.next_poll_at) == (EARLIER, NOW)
    assert (failing.consecutive_failures, failing.last_failure) == (3, "HTTP 503")
    never = health[3]
    assert (never.last_success_at, never.next_poll_at, never.last_failure) == (None, None, None)


def test_no_source_has_no_health(connection: Connection) -> None:
    assert load_source_health(connection, since=EARLIER) == []


def test_a_catalog_is_stale_when_it_fails_and_was_last_read_before_a_time(
    connection: Connection,
) -> None:
    day = NOW - timedelta(hours=24)
    catalogs = [
        listed(name, adapter="kev_json", category="vuln-data", enabled=name != "off")
        for name in ("fails-for-long", "fails-since-today", "works", "never-read", "off", "zz-long")
    ]
    keep_sources(connection, [*catalogs, listed("feed")])
    long_ago = day - timedelta(seconds=1)
    remembered: dict[str, dict[str, object]] = {
        "fails-for-long": {"last_success_at": long_ago, "consecutive_failures": 4},
        "zz-long": {"last_success_at": long_ago - timedelta(days=9), "consecutive_failures": 1},
        # Read within the day, so what it gave is not old yet.
        "fails-since-today": {"last_success_at": day, "consecutive_failures": 4},
        # Not failing: a catalog that is asked only when there is something to ask can
        # be fine with an old date.
        "works": {"last_success_at": long_ago, "consecutive_failures": 0},
        # Nothing was ever read from it, so nothing that a page shows is out of date.
        "never-read": {"last_success_at": None, "consecutive_failures": 4},
        # Switched off by the operator, who knows.
        "off": {"last_success_at": long_ago, "consecutive_failures": 4},
    }
    for name, left in remembered.items():
        save_source_state(connection, state(name, kind="signals", **left))
    # A feed is not vulnerability data.
    save_source_state(connection, state("feed", last_success_at=long_ago, consecutive_failures=4))

    assert load_stale_signals(connection, before=day) == ["fails-for-long", "zz-long"]
