"""Storing items, each one once, what the worker remembers about each source, and reading both.

An item's id is the SHA-256 of its canonical link, and the id is the primary key. So an entry
that is already there, from this source or from another, conflicts with the stored one and is
left out. The first copy stays as it was: a later edit of the title does not reach it.
"""

import hashlib
from collections.abc import Sequence
from datetime import datetime

from sqlalchemy import Connection, func, select
from sqlalchemy.dialects.sqlite import insert

from threat_feed_aggregator.models import Item, SourceState
from threat_feed_aggregator.normalise import CleanEntry
from threat_feed_aggregator.sources import Source


def item_id(url: str) -> str:
    """The id of the item behind a canonical link."""
    return hashlib.sha256(url.encode()).hexdigest()


def store_entries(
    connection: Connection, source: Source, entries: Sequence[CleanEntry], *, now: datetime
) -> int:
    """Store the entries that are not stored yet, and return how many those were.

    Nothing is committed here: the caller decides what else belongs to the same transaction.
    """
    if not entries:
        return 0
    rows = [
        {
            "id": item_id(entry.url),
            "source_id": source.id,
            "category": source.category,
            "title": entry.title,
            "url": entry.url,
            "excerpt": entry.excerpt,
            "published_at": entry.published_at,
            "first_seen_at": now,
        }
        for entry in entries
    ]
    # One statement decides what is new, also among the entries of this batch, so no other
    # writer can slip in between a check and an insert.
    statement = insert(Item).on_conflict_do_nothing(index_elements=[Item.id]).returning(Item.id)
    return len(connection.execute(statement, rows).all())


def load_source_states(connection: Connection) -> dict[str, SourceState]:
    """What is remembered about each source that was polled before, by source id."""
    rows = connection.execute(select(SourceState))
    return {row.source_id: SourceState(**row._mapping) for row in rows}


def save_source_state(connection: Connection, state: SourceState) -> None:
    """Save the state of one source, replacing what was known about it."""
    values = {column.name: getattr(state, column.name) for column in SourceState.__table__.columns}
    connection.execute(
        insert(SourceState)
        .values(values)
        .on_conflict_do_update(index_elements=[SourceState.source_id], set_=values)
    )


def load_items_since(
    connection: Connection, moment: datetime, *, limit: int
) -> tuple[list[Item], int]:
    """The newest items published after a moment, newest first, and how many there are in all."""
    newer = Item.published_at > moment
    total = connection.scalar(select(func.count()).select_from(Item).where(newer)) or 0
    # The id settles the order of items published at the same moment.
    newest_first = select(Item).where(newer).order_by(Item.published_at.desc(), Item.id)
    rows = connection.execute(newest_first.limit(limit))
    return [Item(**row._mapping) for row in rows], total


def latest_success(connection: Connection) -> datetime | None:
    """When a source was last read without an error, or None if none ever was."""
    return connection.scalar(select(func.max(SourceState.last_success_at)))
