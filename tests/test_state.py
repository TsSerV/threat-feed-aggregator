from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import Connection, Engine, event, select, update

from threat_feed_aggregator.database import create_database_engine, migrate
from threat_feed_aggregator.models import Item, ItemState
from threat_feed_aggregator.normalise import CleanEntry
from threat_feed_aggregator.settings import load_settings
from threat_feed_aggregator.sources import Source
from threat_feed_aggregator.state import (
    State,
    bookmark,
    load_states,
    mark_day_read,
    mark_read,
    mark_unread,
    remove_bookmark,
)
from threat_feed_aggregator.store import item_id, newest_row, store_entries

NOW = datetime(2026, 12, 18, 12, tzinfo=UTC)
LATER = NOW + timedelta(hours=3)
NEWS = Source.model_validate(
    {"id": "news", "adapter": "rss", "url": "https://news.example/feed", "category": "news"}
)


@pytest.fixture
def engine() -> Iterator[Engine]:
    settings = load_settings()
    migrate(settings)
    # As the dashboard has it: these are its writes.
    engine = create_database_engine(settings, write_lock_at_begin=False)
    yield engine
    engine.dispose()


@pytest.fixture
def connection(engine: Engine) -> Iterator[Connection]:
    with engine.connect() as connection:
        yield connection


def store(
    connection: Connection, *names: str, hours_ago: float = 1, seen: datetime = NOW
) -> list[str]:
    """Store an item for each name, published that long before NOW, and give their ids."""
    entries = [
        CleanEntry(
            title=f"Story {name}",
            url=f"https://example.com/{name}",
            excerpt="",
            published_at=NOW - timedelta(hours=hours_ago),
        )
        for name in names
    ]
    store_entries(connection, NEWS, entries, now=seen)
    return [item_id(entry.url) for entry in entries]


def rows(connection: Connection) -> dict[str, tuple[datetime | None, datetime | None]]:
    """What is stored about each item that has a row, by the last part of its address."""
    found = connection.execute(
        select(Item.url, ItemState.read_at, ItemState.bookmarked_at).join(
            ItemState, ItemState.item_id == Item.id
        )
    )
    return {row.url.rpartition("/")[2]: (row.read_at, row.bookmarked_at) for row in found}


def mark_day(connection: Connection, *, last: int | None = None, now: datetime = LATER) -> int:
    """Mark the day before NOW as read, as its page would: up to the item that is the newest
    now, unless another is given.
    """
    if last is None:
        last = newest_row(connection)
    return mark_day_read(connection, since=NOW - timedelta(hours=24), last=last, now=now)


def statements(connection: Connection) -> list[str]:
    """Collects the first word of every statement that is run from here on."""
    seen: list[str] = []

    def note(_conn: Any, _cursor: Any, statement: str, *_rest: Any) -> None:
        seen.append(statement.split()[0].upper())

    event.listen(connection, "before_cursor_execute", note)
    return seen


# Read


def test_an_item_is_marked_as_read_with_the_time(connection: Connection) -> None:
    a, _b = store(connection, "a", "b")

    assert mark_read(connection, a, now=NOW) is True

    assert rows(connection) == {"a": (NOW, None)}
    assert load_states(connection, [a]) == {a: State(read=True, bookmarked=False)}


def test_marking_a_read_item_again_keeps_the_first_time(connection: Connection) -> None:
    [a] = store(connection, "a")
    mark_read(connection, a, now=NOW)

    assert mark_read(connection, a, now=LATER) is True

    assert rows(connection) == {"a": (NOW, None)}


def test_a_read_item_is_marked_as_unread(connection: Connection) -> None:
    [a] = store(connection, "a")
    mark_read(connection, a, now=NOW)

    assert mark_unread(connection, a) is True

    assert rows(connection) == {"a": (None, None)}
    # A row that says nothing is the same as no row.
    assert load_states(connection, [a]) == {}


def test_an_item_that_was_marked_unread_is_read_from_the_new_time(connection: Connection) -> None:
    [a] = store(connection, "a")
    mark_read(connection, a, now=NOW)
    mark_unread(connection, a)

    mark_read(connection, a, now=LATER)

    assert rows(connection) == {"a": (LATER, None)}


def test_an_item_that_was_never_marked_can_be_marked_unread(connection: Connection) -> None:
    [a] = store(connection, "a")

    assert mark_unread(connection, a) is True

    assert load_states(connection, [a]) == {}


# Bookmarks


def test_an_item_is_bookmarked_with_the_time(connection: Connection) -> None:
    [a] = store(connection, "a")

    assert bookmark(connection, a, now=NOW) is True

    assert rows(connection) == {"a": (None, NOW)}
    assert load_states(connection, [a]) == {a: State(read=False, bookmarked=True)}


def test_bookmarking_again_keeps_the_first_time(connection: Connection) -> None:
    [a] = store(connection, "a")
    bookmark(connection, a, now=NOW)

    assert bookmark(connection, a, now=LATER) is True

    assert rows(connection) == {"a": (None, NOW)}


def test_a_bookmark_is_removed(connection: Connection) -> None:
    [a] = store(connection, "a")
    bookmark(connection, a, now=NOW)

    assert remove_bookmark(connection, a) is True

    assert rows(connection) == {"a": (None, None)}
    assert load_states(connection, [a]) == {}


def test_read_and_bookmarked_do_not_touch_each_other(connection: Connection) -> None:
    [a] = store(connection, "a")
    mark_read(connection, a, now=NOW)
    bookmark(connection, a, now=LATER)
    assert rows(connection) == {"a": (NOW, LATER)}
    assert load_states(connection, [a]) == {a: State(read=True, bookmarked=True)}

    mark_unread(connection, a)
    assert rows(connection) == {"a": (None, LATER)}

    mark_read(connection, a, now=NOW)
    remove_bookmark(connection, a)
    assert rows(connection) == {"a": (NOW, None)}


# An item that is not stored


@pytest.mark.parametrize("unknown", ["0" * 64, "no-such-item", "", "' OR 1=1 --"])
def test_an_item_that_is_not_stored_cannot_be_marked(connection: Connection, unknown: str) -> None:
    store(connection, "a")

    assert mark_read(connection, unknown, now=NOW) is False
    assert mark_unread(connection, unknown) is False
    assert bookmark(connection, unknown, now=NOW) is False
    assert remove_bookmark(connection, unknown) is False

    assert rows(connection) == {}


# One statement, which reads nothing before it writes


@pytest.mark.parametrize("change", ["read", "unread", "bookmark", "remove", "day"])
def test_a_change_is_one_statement_that_writes(connection: Connection, change: str) -> None:
    [a] = store(connection, "a")
    last = newest_row(connection)
    connection.commit()
    seen = statements(connection)

    if change == "read":
        mark_read(connection, a, now=NOW)
    elif change == "unread":
        mark_unread(connection, a)
    elif change == "bookmark":
        bookmark(connection, a, now=NOW)
    elif change == "remove":
        remove_bookmark(connection, a)
    else:
        mark_day(connection, last=last)

    # A transaction that read first could be refused when the worker wrote in between.
    assert seen == ["BEGIN", "INSERT"]


def test_a_change_touches_no_item(connection: Connection) -> None:
    ids = store(connection, "a", "b")
    before = [tuple(row) for row in connection.execute(select(Item).order_by(Item.id))]

    for item in ids:
        mark_read(connection, item, now=NOW)
        bookmark(connection, item, now=NOW)
    mark_day(connection)
    mark_unread(connection, ids[0])
    remove_bookmark(connection, ids[1])

    assert [tuple(row) for row in connection.execute(select(Item).order_by(Item.id))] == before


def test_marking_is_part_of_the_callers_transaction(engine: Engine) -> None:
    with engine.begin() as connection:
        [a] = store(connection, "a")
    with engine.connect() as connection:
        mark_read(connection, a, now=NOW)
        connection.rollback()

    with engine.connect() as connection:
        assert rows(connection) == {}


# The whole day


def test_the_items_of_a_day_are_marked_as_read_at_once(connection: Connection) -> None:
    store(connection, "new", "also", hours_ago=2)
    store(connection, "edge", hours_ago=24)
    store(connection, "old", hours_ago=30)

    marked = mark_day(connection)

    # Published after the moment, as the page of the day counts them: an item published at
    # the moment itself is not of the day.
    assert marked == 2
    assert rows(connection) == {"new": (LATER, None), "also": (LATER, None)}


def test_an_item_that_was_stored_after_the_page_was_made_stays_unread(
    connection: Connection,
) -> None:
    store(connection, "shown", hours_ago=2, seen=NOW - timedelta(minutes=5))
    last = newest_row(connection)
    # Stored later, and said to be seen earlier: the worker says when its cycle began, and
    # stores what it read some seconds after that. The time cannot tell what a page showed.
    store(connection, "late", hours_ago=2, seen=NOW - timedelta(minutes=10))

    assert mark_day(connection, last=last) == 1

    assert sorted(rows(connection)) == ["shown"]


def test_the_newest_item_of_the_page_is_marked_with_it(connection: Connection) -> None:
    store(connection, "first")
    store(connection, "last")
    last = newest_row(connection)
    store(connection, "later")

    assert mark_day(connection, last=last) == 2

    assert sorted(rows(connection)) == ["first", "last"]


def test_a_page_that_knew_of_no_item_marks_none(connection: Connection) -> None:
    store(connection, "a")

    assert mark_day(connection, last=0) == 0
    assert rows(connection) == {}


def test_an_item_that_is_stored_only_is_not_marked_with_the_day(connection: Connection) -> None:
    hidden, _shown, other = store(connection, "hidden", "shown", "other")
    connection.execute(update(Item).where(Item.id == hidden).values(band="stored"))
    # Only one band hides an item, as on the page.
    connection.execute(update(Item).where(Item.id == other).values(band="something-else"))

    assert mark_day(connection) == 2

    assert sorted(rows(connection)) == ["other", "shown"]


def test_marking_the_day_keeps_what_was_marked_before(connection: Connection) -> None:
    read, saved, _new = store(connection, "read", "saved", "new")
    mark_read(connection, read, now=NOW)
    bookmark(connection, saved, now=NOW)

    marked = mark_day(connection)

    # The two that were unread. The one read before keeps its time, and the bookmark stays.
    assert marked == 2
    assert rows(connection) == {"read": (NOW, None), "saved": (LATER, NOW), "new": (LATER, None)}


def test_a_day_without_items_marks_nothing(connection: Connection) -> None:
    store(connection, "old", hours_ago=40)

    assert mark_day(connection) == 0
    assert rows(connection) == {}


def test_a_long_day_is_marked_at_once(connection: Connection) -> None:
    store(connection, *(str(number) for number in range(1500)))

    assert mark_day(connection) == 1500
    assert mark_day(connection) == 0


# Reading the states


def test_the_states_of_the_items_asked_for_are_read(connection: Connection) -> None:
    a, b, c, d = store(connection, "a", "b", "c", "d")
    mark_read(connection, a, now=NOW)
    bookmark(connection, b, now=NOW)
    mark_read(connection, d, now=NOW)

    found = load_states(connection, [a, b, c, "no-such-item"])

    # An item that was never marked is not in the answer, and neither is one not asked for.
    assert found == {
        a: State(read=True, bookmarked=False),
        b: State(read=False, bookmarked=True),
    }


def test_the_states_of_no_items_are_none(connection: Connection) -> None:
    seen = statements(connection)

    assert load_states(connection, []) == {}
    assert seen == []


def test_the_states_of_a_whole_page_are_read_at_once(connection: Connection) -> None:
    ids = store(connection, *(str(number) for number in range(1200)))
    mark_day(connection)

    assert len(load_states(connection, ids)) == 1200
