import hashlib
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import Connection, Engine, func, inspect, select, update
from sqlalchemy.exc import StatementError

from threat_feed_aggregator.database import create_database_engine, migrate
from threat_feed_aggregator.models import Item, ItemCve, SourceState
from threat_feed_aggregator.normalise import CleanEntry, normalise
from threat_feed_aggregator.rss import Entry
from threat_feed_aggregator.settings import load_settings
from threat_feed_aggregator.sources import Source
from threat_feed_aggregator.store import (
    item_id,
    latest_success,
    load_cves_named_since,
    load_cves_of,
    load_day,
    load_items_naming,
    load_source_states,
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
) -> CleanEntry:
    return CleanEntry(
        title=title,
        url=f"https://example.com/{path}",
        excerpt=f"Excerpt of {path}",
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


def test_storing_is_part_of_the_callers_transaction(engine: Engine) -> None:
    # The worker saves a poll's items and what it learned about the source together.
    with engine.connect() as connection:
        store_entries(connection, CERT, [entry("kept")], now=NOW)
        connection.commit()
        store_entries(connection, CERT, [entry("undone")], now=NOW)
        connection.rollback()

    with engine.connect() as connection:
        assert [item.url for item in stored(connection)] == ["https://example.com/kept"]


def test_text_is_stored_as_data_whatever_it_says(connection: Connection, engine: Engine) -> None:
    hostile = "'); DROP TABLE items; -- \" \\ % _ \x00 NULL"

    store_entries(connection, CERT, [entry(title=hostile)], now=NOW)

    assert [item.title for item in stored(connection)] == [hostile]
    assert "items" in inspect(engine).get_table_names()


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
    }


def test_saving_again_replaces_every_field(connection: Connection) -> None:
    save_source_state(connection, state())
    later = NOW + timedelta(hours=4)

    save_source_state(
        connection,
        state(etag=None, last_modified=None, consecutive_failures=3, next_poll_at=later),
    )

    [saved] = load_source_states(connection).values()
    assert saved.etag is None
    assert saved.last_modified is None
    assert saved.last_success_at == EARLIER
    assert saved.consecutive_failures == 3
    assert saved.next_poll_at == later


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
    assert len(first.items) == 3


def test_a_time_without_items_is_an_empty_day(connection: Connection) -> None:
    day = load_day(connection, EARLIER, limit=10)

    assert (day.items, day.total, day.left_out) == ([], 0, 0)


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
    assert [cve.cve_id for cve in cves] == ["CVE-2026-1000", "CVE-2026-2000"]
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

    assert [cve.cve_id for cve in cves] == [f"CVE-2026-{1000 + hour}" for hour in range(1, 5)]
    assert total == 30


def test_a_cve_comes_with_its_newest_items_and_a_count_of_all(connection: Connection) -> None:
    batch = [named(str(hour), hour, "CVE-2026-1000") for hour in range(1, 13)]
    batch.append(named("other", 6, "CVE-2026-2000"))
    store_entries(connection, CERT, batch, now=NOW)

    cves, _total = load_cves_named_since(
        connection, NOW - timedelta(days=7), limit=10, items_per_cve=3
    )

    assert [(cve.cve_id, paths(cve.items), cve.total) for cve in cves] == [
        ("CVE-2026-1000", ["1", "2", "3"], 12),
        ("CVE-2026-2000", ["other"], 1),
    ]


def test_cves_named_at_the_same_moment_keep_one_order(connection: Connection) -> None:
    together = named("roundup", 1, "CVE-2026-3000", "CVE-2025-1000", "CVE-2026-2000")
    store_entries(connection, CERT, [together], now=NOW)

    cves, total = load_cves_named_since(
        connection, NOW - timedelta(days=7), limit=10, items_per_cve=5
    )

    assert [cve.cve_id for cve in cves] == ["CVE-2025-1000", "CVE-2026-2000", "CVE-2026-3000"]
    assert total == 3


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
