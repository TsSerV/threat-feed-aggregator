from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import Connection, Engine, event, select

from threat_feed_aggregator.clusters import WINDOW, assign_clusters
from threat_feed_aggregator.database import create_database_engine, migrate
from threat_feed_aggregator.models import Item
from threat_feed_aggregator.normalise import CleanEntry
from threat_feed_aggregator.settings import load_settings
from threat_feed_aggregator.sources import Source
from threat_feed_aggregator.store import store_entries

NOW = datetime(2026, 12, 18, 12, tzinfo=UTC)
ONE, TWO, THREE = "CVE-2026-1000", "CVE-2026-2000", "CVE-2026-3000"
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
    days_ago: float = 0,
    seen: datetime = NOW,
) -> None:
    """Store an item that names these CVEs in this order, published that long before NOW."""
    entry = CleanEntry(
        title=f"Story {path}",
        url=f"https://example.com/{path}",
        excerpt="",
        published_at=NOW - timedelta(days=days_ago),
        cves=cves,
    )
    store_entries(connection, NEWS, [entry], now=seen)


def clusters(connection: Connection) -> list[list[str]]:
    """The items of each cluster, by the last part of their address, the cluster with the
    most items first. An item without a cluster is left out.
    """
    rows = connection.execute(
        select(Item.url, Item.cluster_id).where(Item.cluster_id.is_not(None)).order_by(Item.url)
    ).all()
    groups: dict[str, list[str]] = {}
    for row in rows:
        groups.setdefault(row.cluster_id, []).append(row.url.rpartition("/")[2])
    return sorted(groups.values(), key=lambda names: (-len(names), names))


def unclustered(connection: Connection) -> list[str]:
    rows = connection.scalars(select(Item.url).where(Item.cluster_id.is_(None)).order_by(Item.url))
    return [url.rpartition("/")[2] for url in rows]


def updates(connection: Connection) -> list[str]:
    """Collects the statements that change rows from here on."""
    seen: list[str] = []

    def note(_conn: Any, _cursor: Any, statement: str, *_rest: Any) -> None:
        if statement.lstrip().upper().startswith("UPDATE"):
            seen.append(statement)

    event.listen(connection, "before_cursor_execute", note)
    return seen


# What a cluster is


def test_items_that_name_the_same_cve_first_are_one_cluster(connection: Connection) -> None:
    store(connection, "a", ONE)
    store(connection, "b", ONE, TWO)
    store(connection, "c", ONE, days_ago=2)
    store(connection, "d", TWO)

    assert assign_clusters(connection) == 4

    assert clusters(connection) == [["a", "b", "c"], ["d"]]


def test_an_item_is_about_the_cve_it_names_first_and_about_no_other(
    connection: Connection,
) -> None:
    # A round-up names many. It must not join the stories of all of them into one.
    store(connection, "story-one", ONE)
    store(connection, "story-two", TWO)
    store(connection, "round-up", THREE, ONE, TWO)
    store(connection, "another-round-up", TWO, ONE, THREE)

    assign_clusters(connection)

    assert clusters(connection) == [["another-round-up", "story-two"], ["round-up"], ["story-one"]]


def test_an_item_that_names_no_cve_is_in_no_cluster(connection: Connection) -> None:
    store(connection, "plain")
    store(connection, "other-plain")
    store(connection, "a", ONE)

    assert assign_clusters(connection) == 1

    assert unclustered(connection) == ["other-plain", "plain"]
    assert clusters(connection) == [["a"]]


def test_a_cluster_is_named_after_its_earliest_item(connection: Connection) -> None:
    store(connection, "later", ONE, days_ago=1)
    store(connection, "first", ONE, days_ago=3)
    store(connection, "last", ONE)

    assign_clusters(connection)

    ids = dict(connection.execute(select(Item.url, Item.id)).all())
    names = set(connection.scalars(select(Item.cluster_id)))
    assert names == {ids["https://example.com/first"]}


def test_items_published_at_the_same_moment_are_one_cluster_with_one_name(
    connection: Connection,
) -> None:
    for name in "cab":
        store(connection, name, ONE)

    assign_clusters(connection)

    assert clusters(connection) == [["a", "b", "c"]]
    # The id settles which of them the cluster is named after.
    assert set(connection.scalars(select(Item.cluster_id))) == {
        min(connection.scalars(select(Item.id)))
    }


# Seven days


def test_a_story_that_comes_back_after_more_than_seven_days_is_another_cluster(
    connection: Connection,
) -> None:
    assert timedelta(days=7) == WINDOW
    store(connection, "a", ONE, days_ago=20)
    store(connection, "b", ONE, days_ago=13)  # seven days after a, to the minute
    store(connection, "c", ONE, days_ago=5.99)  # a moment more than seven days after b
    store(connection, "d", ONE, days_ago=0)

    assign_clusters(connection)

    assert clusters(connection) == [["a", "b"], ["c", "d"]]


def test_a_story_that_keeps_being_written_about_stays_one_cluster(connection: Connection) -> None:
    # Each item within seven days of the one before it, three weeks from the first to the last.
    for name, days_ago in zip("abcd", (21, 15, 9, 3), strict=True):
        store(connection, name, ONE, days_ago=days_ago)

    assign_clusters(connection)

    assert clusters(connection) == [["a", "b", "c", "d"]]


def test_an_item_that_arrives_late_joins_two_clusters_into_one(connection: Connection) -> None:
    store(connection, "early", ONE, days_ago=12)
    store(connection, "late", ONE, days_ago=0)
    assign_clusters(connection)
    assert clusters(connection) == [["early"], ["late"]]

    # Published between the two, and read only now.
    store(connection, "between", ONE, days_ago=6)
    assign_clusters(connection)

    assert clusters(connection) == [["between", "early", "late"]]


def test_the_clusters_do_not_depend_on_the_order_in_which_items_were_stored(
    engine: Engine,
) -> None:
    items = [("a", 20), ("b", 14), ("c", 6), ("d", 0), ("e", 30), ("f", 5)]
    found = []
    for order in (items, items[::-1], items[3:] + items[:3]):
        with engine.connect() as connection:
            for name, days_ago in order:
                store(connection, name, ONE, days_ago=days_ago)
                assign_clusters(connection)
            found.append(clusters(connection))
            connection.rollback()

    assert found[0] == found[1] == found[2] == [["c", "d", "f"], ["a", "b"], ["e"]]


# Only what changed is written


def test_assigning_again_writes_nothing(connection: Connection) -> None:
    store(connection, "a", ONE)
    store(connection, "b", ONE)
    store(connection, "c", TWO)
    assert assign_clusters(connection) == 3
    written = updates(connection)

    assert assign_clusters(connection) == 0
    assert written == []


def test_an_item_that_joins_a_cluster_is_the_one_row_written(connection: Connection) -> None:
    store(connection, "a", ONE, days_ago=2)
    store(connection, "b", TWO)
    assign_clusters(connection)

    store(connection, "c", ONE)

    assert assign_clusters(connection) == 1
    assert clusters(connection) == [["a", "c"], ["b"]]


# The items of a cycle


def test_the_clusters_of_the_new_items_alone_are_looked_at(connection: Connection) -> None:
    store(connection, "old-one", ONE, days_ago=3, seen=NOW - timedelta(days=3))
    store(connection, "old-two", TWO, days_ago=3, seen=NOW - timedelta(days=3))
    store(connection, "new-one", ONE)

    assert assign_clusters(connection, since=NOW) == 2

    # The story of the new item, with the older item that was about it. The other story was
    # not looked at, and nothing about it can have changed.
    assert clusters(connection) == [["new-one", "old-one"]]
    assert unclustered(connection) == ["old-two"]


def test_a_new_item_that_names_no_cve_is_nothing_to_look_at(connection: Connection) -> None:
    store(connection, "old", ONE, seen=NOW - timedelta(days=1))
    store(connection, "plain")
    written = updates(connection)

    assert assign_clusters(connection, since=NOW) == 0
    assert written == []
    assert unclustered(connection) == ["old", "plain"]


def test_a_new_item_is_about_its_first_cve_whatever_else_it_names(connection: Connection) -> None:
    store(connection, "old-one", ONE, seen=NOW - timedelta(days=1))
    store(connection, "old-two", TWO, seen=NOW - timedelta(days=1))
    store(connection, "new", TWO, ONE)

    assign_clusters(connection, since=NOW)

    assert clusters(connection) == [["new", "old-two"]]
    assert unclustered(connection) == ["old-one"]


def test_no_items_is_nothing_to_assign(connection: Connection) -> None:
    assert assign_clusters(connection) == 0
    assert assign_clusters(connection, since=NOW) == 0


def test_many_stories_are_assigned_at_once(connection: Connection) -> None:
    for number in range(600):
        store(connection, f"{number:03}", f"CVE-2026-{10000 + number // 2}")

    assert assign_clusters(connection) == 600

    found = clusters(connection)
    assert len(found) == 300
    assert all(len(names) == 2 for names in found)


def test_assigning_is_part_of_the_callers_transaction(engine: Engine) -> None:
    with engine.begin() as connection:
        store(connection, "a", ONE)
    with engine.connect() as connection:
        assign_clusters(connection)
        assert clusters(connection) == [["a"]]
        connection.rollback()

    with engine.connect() as connection:
        assert unclustered(connection) == ["a"]
