"""What the reader marks: an item as read, an item as bookmarked.

These are the only rows that `web` writes (ADR-006). Each change is one statement, and it
reads nothing before it writes: SQLite refuses a write in a transaction that has read
before the worker wrote, and such a statement waits for the worker instead
(`database.create_database_engine`). The statement takes the ids from the table of items,
so it writes a row only for an item that is stored.

A row whose times are both missing says the same as no row.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import ColumnElement, Connection, func, literal, or_, select
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.orm import InstrumentedAttribute

from threat_feed_aggregator.models import Item, ItemState, UtcDateTime
from threat_feed_aggregator.store import shown_since, stored_by


@dataclass(frozen=True)
class State:
    """What the reader has said about an item."""

    read: bool
    bookmarked: bool


def mark_read(connection: Connection, item_id: str, *, now: datetime) -> bool:
    """Mark an item as read. False if no such item is stored, as for the three below."""
    return _write(connection, ItemState.read_at, now, Item.id == item_id) == 1


def mark_unread(connection: Connection, item_id: str) -> bool:
    return _write(connection, ItemState.read_at, None, Item.id == item_id) == 1


def bookmark(connection: Connection, item_id: str, *, now: datetime) -> bool:
    return _write(connection, ItemState.bookmarked_at, now, Item.id == item_id) == 1


def remove_bookmark(connection: Connection, item_id: str) -> bool:
    return _write(connection, ItemState.bookmarked_at, None, Item.id == item_id) == 1


def mark_day_read(connection: Connection, *, since: datetime, last: int, now: datetime) -> int:
    """Mark as read the items that the page of a day showed, and say how many were unread.

    They are the items published after `since` that a page shows, as `store.load_day` reads
    them, and of those the ones that were there when the page was made: `last` is the
    number of the newest item it knew of (`store.newest_row`). An item that the worker
    stored later stays unread, whatever its dates.
    """
    shown = shown_since(since) & stored_by(last)
    return _write(connection, ItemState.read_at, now, shown, unmarked_only=True)


def _write(
    connection: Connection,
    column: InstrumentedAttribute[datetime | None],
    value: datetime | None,
    chosen: ColumnElement[bool],
    *,
    unmarked_only: bool = False,
) -> int:
    """Write a time, or none, into one column of the state of the stored items that `chosen`
    picks, and say how many rows were written.

    A time that is there stays: it says when the item was first marked. With
    `unmarked_only`, a row that has a time is not written at all, and so not counted.
    """
    picked = select(Item.id, literal(value, UtcDateTime())).where(chosen)
    statement = insert(ItemState).from_select(["item_id", column.key], picked)
    new = statement.excluded[column.key]
    statement = statement.on_conflict_do_update(
        index_elements=[ItemState.item_id],
        set_={column.key: new if value is None else func.coalesce(column, new)},
        where=column.is_(None) if unmarked_only else None,
    )
    return connection.execute(statement).rowcount


def load_states(connection: Connection, item_ids: Sequence[str]) -> dict[str, State]:
    """What the reader has said about each of the items, by item id.

    An item that is neither read nor bookmarked is not in the answer.
    """
    if not item_ids:
        return {}
    read, bookmarked = ItemState.read_at.is_not(None), ItemState.bookmarked_at.is_not(None)
    rows = connection.execute(
        select(ItemState.item_id, read.label("read"), bookmarked.label("bookmarked")).where(
            ItemState.item_id.in_(item_ids), or_(read, bookmarked)
        )
    )
    return {row.item_id: State(bool(row.read), bool(row.bookmarked)) for row in rows}
