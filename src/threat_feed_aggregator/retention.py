"""Retention: how long an item is kept, and deleting the ones that are past it.

An item is kept for 180 days from the day it was published, and a bookmarked one for as
long as it is bookmarked. The CVEs an item names and what the reader marked on it go with
it, through the foreign keys. What the sources of vulnerability data say about a CVE stays:
it belongs to the CVE and not to an item, and a later item can name the CVE again.

A feed can carry an entry for longer than its item is kept: a blog that posts once a month
lists the posts of two years. Such an entry must not be stored again, or it would come back
unread with every poll and be deleted again with every pass. Two things see to that:

- An entry whose date says that it is too old to keep is not stored. The worker asks
  `is_old` before it stores.
- An item that had no date of its own leaves its id behind when it goes (`deleted_items`),
  and `store.store_entries` stores no entry with that id. Such an item was taken as
  published when it was first seen (normalise.py), so its entry would read as published
  today, and nothing else tells it from a new one.
"""

from datetime import datetime, timedelta

from sqlalchemy import Connection, delete, select
from sqlalchemy.dialects.sqlite import insert

from threat_feed_aggregator.clusters import assign_clusters
from threat_feed_aggregator.models import DeletedItem, Item, ItemState
from threat_feed_aggregator.store import is_newest_row

# How long an item is kept, counted from when it was published.
KEPT = timedelta(days=180)


def is_old(published_at: datetime, *, now: datetime) -> bool:
    """Whether what was published then is too old to keep at `now`."""
    return published_at < _oldest_kept(now)


def _oldest_kept(now: datetime) -> datetime:
    return now - KEPT


def delete_old(connection: Connection, *, now: datetime) -> int:
    """Delete the items that are too old to keep at `now` and not bookmarked, and say how
    many those were.

    The item that was stored last stays until a newer one is stored, however old it is: see
    `store.is_newest_row`. Nothing is committed here: the caller decides what else belongs
    to the same transaction.
    """
    bookmarked = select(ItemState.item_id).where(ItemState.bookmarked_at.is_not(None))
    going = (
        Item.published_at < _oldest_kept(now),
        Item.id.not_in(bookmarked),
        ~is_newest_row(),
    )
    # The two times are equal only where the item was given the time it was first seen.
    no_date_of_its_own = Item.published_at == Item.first_seen_at
    connection.execute(
        insert(DeletedItem)
        .from_select(["item_id"], select(Item.id).where(*going, no_date_of_its_own))
        # An id that is there already says the same.
        .on_conflict_do_nothing()
    )
    deleted = connection.execute(delete(Item).where(*going)).rowcount
    if deleted:
        # A cluster is named after its earliest item, which can be one that went.
        assign_clusters(connection)
    return deleted
