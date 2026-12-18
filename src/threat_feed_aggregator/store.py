"""Storing items, each one once.

An item's id is the SHA-256 of its canonical link, and the id is the primary key. So an entry
that is already there, from this source or from another, conflicts with the stored one and is
left out. The first copy stays as it was: a later edit of the title does not reach it.
"""

import hashlib
from collections.abc import Sequence
from datetime import datetime

from sqlalchemy import Connection
from sqlalchemy.dialects.sqlite import insert

from threat_feed_aggregator.models import Item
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
