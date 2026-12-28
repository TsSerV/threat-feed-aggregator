"""Storing items, each one once, what the worker remembers about each source, and reading both.

An item's id is the SHA-256 of its canonical link, and the id is the primary key. So an entry
that is already there, from this source or from another, conflicts with the stored one and is
left out. The first copy stays as it was: a later edit of the title does not reach it, and
neither does a CVE that only the later copy names.
"""

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import Connection, func, select
from sqlalchemy.dialects.sqlite import insert

from threat_feed_aggregator.models import Item, ItemCve, SourceState
from threat_feed_aggregator.normalise import CleanEntry
from threat_feed_aggregator.scoring import PRIORITY, STORED
from threat_feed_aggregator.sources import Source


def item_id(url: str) -> str:
    """The id of the item behind a canonical link."""
    return hashlib.sha256(url.encode()).hexdigest()


def store_entries(
    connection: Connection, source: Source, entries: Sequence[CleanEntry], *, now: datetime
) -> int:
    """Store the entries that are not stored yet, with the CVEs they name, and return how many
    those were.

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
            "tags": list(entry.tags),
        }
        for entry in entries
    ]
    # One statement decides what is new, also among the entries of this batch, so no other
    # writer can slip in between a check and an insert.
    statement = insert(Item).on_conflict_do_nothing(index_elements=[Item.id]).returning(Item.id)
    new = connection.scalars(statement, rows).all()

    # Of two copies in one batch the first was stored, so the first gives the mentions.
    named: dict[str, tuple[str, ...]] = {}
    for entry in entries:
        named.setdefault(item_id(entry.url), entry.cves)
    mentions = [
        {"item_id": new_id, "cve_id": cve_id, "position": position}
        # A dict keeps each id once, in the order the entry names them.
        for new_id in new
        for position, cve_id in enumerate(dict.fromkeys(named[new_id]))
    ]
    if mentions:
        connection.execute(insert(ItemCve), mentions)
    return len(new)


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


@dataclass(frozen=True)
class Day:
    """The items of a stretch of time, as the dashboard shows them."""

    # In the order of the page: the priorities, then the rest; in each the higher score
    # first, and of equal scores the newer item.
    items: list[Item]
    # How many items of that time are shown in all, which is more than `items` holds when the
    # limit cut the list.
    total: int
    # How many more are stored only, and not shown.
    left_out: int


def load_day(connection: Connection, moment: datetime, *, limit: int) -> Day:
    """The items published after a moment that are not stored only, ranked, and how many
    there are of each kind.
    """
    newer = Item.published_at > moment
    # Only one band hides an item. Any other is shown, so that a row is never lost from sight
    # because of a band this release does not know.
    shown = Item.band != STORED
    total = connection.scalar(select(func.count()).select_from(Item).where(newer, shown)) or 0
    left_out = connection.scalar(select(func.count()).select_from(Item).where(newer, ~shown)) or 0
    ranked = (
        select(Item)
        .where(newer, shown)
        # The id settles the order of items that rank alike.
        .order_by(
            (Item.band == PRIORITY).desc(), Item.score.desc(), Item.published_at.desc(), Item.id
        )
    )
    rows = connection.execute(ranked.limit(limit))
    return Day(items=[Item(**row._mapping) for row in rows], total=total, left_out=left_out)


def latest_success(connection: Connection, kind: str) -> datetime | None:
    """When a source of that kind was last read without an error, or None if none ever was."""
    return connection.scalar(
        select(func.max(SourceState.last_success_at)).where(SourceState.kind == kind)
    )


@dataclass(frozen=True)
class NamedCve:
    """A CVE and the stored items that name it."""

    cve_id: str
    # The newest of them, newest first.
    items: list[Item]
    # How many items name it in all.
    total: int


def load_cves_named_since(
    connection: Connection, moment: datetime, *, limit: int, items_per_cve: int
) -> tuple[list[NamedCve], int]:
    """The CVEs that an item published after a moment names, and how many there are in all.

    The CVE that was named last comes first. Each comes with the newest items that name it,
    also the ones from before the moment.
    """
    last_named = func.max(Item.published_at)
    lately = (
        select(ItemCve.cve_id, func.count().label("total"))
        .join(Item, Item.id == ItemCve.item_id)
        .group_by(ItemCve.cve_id)
        .having(last_named > moment)
    )
    count = connection.scalar(select(func.count()).select_from(lately.subquery())) or 0
    # The id settles the order of CVEs that were last named at the same moment.
    newest = connection.execute(lately.order_by(last_named.desc(), ItemCve.cve_id).limit(limit))
    totals = {row.cve_id: row.total for row in newest}
    if not totals:
        return [], count

    # Numbered within each CVE, newest first, so that one statement reads the top of each.
    place = func.row_number().over(
        partition_by=ItemCve.cve_id, order_by=(Item.published_at.desc(), Item.id)
    )
    numbered = (
        select(ItemCve.cve_id, place.label("place"), *Item.__table__.columns)
        .join(Item, Item.id == ItemCve.item_id)
        .where(ItemCve.cve_id.in_(totals))
        .subquery()
    )
    top = select(numbered).where(numbered.c.place <= items_per_cve).order_by(numbered.c.place)
    items: dict[str, list[Item]] = {cve_id: [] for cve_id in totals}
    for row in connection.execute(top):
        fields = {column.name: row._mapping[column.name] for column in Item.__table__.columns}
        items[row.cve_id].append(Item(**fields))
    return [NamedCve(cve_id, items[cve_id], total) for cve_id, total in totals.items()], count


def load_items_naming(connection: Connection, cve_id: str, *, limit: int) -> tuple[list[Item], int]:
    """The newest items that name a CVE, newest first, and how many name it in all."""
    naming = Item.id.in_(select(ItemCve.item_id).where(ItemCve.cve_id == cve_id))
    total = connection.scalar(select(func.count()).select_from(Item).where(naming)) or 0
    newest_first = select(Item).where(naming).order_by(Item.published_at.desc(), Item.id)
    rows = connection.execute(newest_first.limit(limit))
    return [Item(**row._mapping) for row in rows], total


def load_cves_of(connection: Connection, item_ids: Sequence[str]) -> dict[str, list[str]]:
    """The CVEs that each of the items names, in the order the item names them, by item id.

    An item that names none is not in the answer.
    """
    cves: dict[str, list[str]] = {}
    if not item_ids:
        return cves
    rows = connection.execute(
        select(ItemCve.item_id, ItemCve.cve_id)
        .where(ItemCve.item_id.in_(item_ids))
        .order_by(ItemCve.item_id, ItemCve.position)
    )
    for row in rows:
        cves.setdefault(row.item_id, []).append(row.cve_id)
    return cves
