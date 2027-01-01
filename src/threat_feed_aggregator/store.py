"""Storing items, each one once, what the worker remembers about each source, and reading both.

An item's id is the SHA-256 of its canonical link, and the id is the primary key. So an entry
that is already there, from this source or from another, conflicts with the stored one and is
left out. The first copy stays as it was: a later edit of the title does not reach it, and
neither does a CVE that only the later copy names.

Once means once for good where it has to: an entry whose item was deleted for its age and
is remembered (retention.py) is not stored again.
"""

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, time
from typing import Any

from sqlalchemy import (
    ColumnElement,
    Connection,
    Integer,
    Row,
    delete,
    exists,
    func,
    literal_column,
    select,
)
from sqlalchemy.dialects.sqlite import insert

from threat_feed_aggregator import search
from threat_feed_aggregator.filters import Filters
from threat_feed_aggregator.models import DeletedItem, Item, ItemCve, ItemState, SourceState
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
    those were. An entry whose item was deleted for its age and is remembered is left out.

    Nothing is committed here: the caller decides what else belongs to the same transaction.
    """
    # Read before the insert that decides what is new. Nothing can be written in between:
    # the transaction of the worker took the write lock when it began (database.py).
    deleted = _deleted(connection, [item_id(entry.url) for entry in entries])
    entries = [entry for entry in entries if item_id(entry.url) not in deleted]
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


def _deleted(connection: Connection, ids: Sequence[str]) -> set[str]:
    """Of these ids, the ones of items that were deleted for their age and are remembered."""
    # The ids go in as one value, a list: a statement takes 32,766 values and no more.
    asked = func.json_each(json.dumps(ids)).table_valued("value")
    remembered = select(DeletedItem.item_id).where(DeletedItem.item_id.in_(select(asked.c.value)))
    return set(connection.scalars(remembered))


def load_source_states(connection: Connection) -> dict[str, SourceState]:
    """What is remembered about each source that was polled before, by source id."""
    rows = connection.execute(select(SourceState))
    return {row.source_id: SourceState(**row._mapping) for row in rows}


# What a poll writes about a source. Its category and whether it is switched on are what the
# sources file says, and those `keep_sources` writes.
POLLED = (
    "etag",
    "last_modified",
    "last_success_at",
    "consecutive_failures",
    "next_poll_at",
    "kind",
    "last_failure",
)


def save_source_state(connection: Connection, state: SourceState) -> None:
    """Save what a poll leaves of one source, replacing what a poll left before."""
    values = {name: getattr(state, name) for name in POLLED}
    connection.execute(
        insert(SourceState)
        .values(source_id=state.source_id, **values)
        .on_conflict_do_update(index_elements=[SourceState.source_id], set_=values)
    )


def keep_sources(connection: Connection, sources: Sequence[Source]) -> None:
    """Bring the table in step with the sources file, for the dashboard, which never reads
    that file: a row for every source that the file lists, with what a page may say of it,
    and none for a source that left the file. What a poll left of a source that stays is
    kept.
    """
    listed = [source.id for source in sources]
    connection.execute(delete(SourceState).where(SourceState.source_id.not_in(listed)))
    for source in sources:
        said = {"kind": source.kind, "category": source.category, "enabled": source.enabled}
        connection.execute(
            insert(SourceState)
            .values(source_id=source.id, consecutive_failures=0, **said)
            .on_conflict_do_update(index_elements=[SourceState.source_id], set_=said)
        )


@dataclass(frozen=True)
class SourceHealth:
    """How a source is doing: what the file says of it, what its last polls left, and how
    many items it gave lately.
    """

    source_id: str
    kind: str
    category: str
    enabled: bool
    last_success_at: datetime | None
    consecutive_failures: int
    next_poll_at: datetime | None
    last_failure: str | None
    items: int


def load_source_health(connection: Connection, *, since: datetime) -> list[SourceHealth]:
    """Every source that has a row, by its id, with the items of it that were published
    from `since` on.
    """
    given = (
        select(Item.source_id, func.count().label("given"))
        .where(Item.published_at >= since)
        .group_by(Item.source_id)
        .subquery()
    )
    rows = connection.execute(
        select(
            SourceState.source_id,
            SourceState.kind,
            SourceState.category,
            SourceState.enabled,
            SourceState.last_success_at,
            SourceState.consecutive_failures,
            SourceState.next_poll_at,
            SourceState.last_failure,
            func.coalesce(given.c.given, 0).label("items"),
        )
        .outerjoin(given, given.c.source_id == SourceState.source_id)
        .order_by(SourceState.source_id)
    )
    return [SourceHealth(**row._mapping) for row in rows]


def load_stale_signals(connection: Connection, *, before: datetime) -> list[str]:
    """The catalogs of vulnerability data whose data is old: switched on, failing, and last
    read before that time. By id.

    A catalog that was never read gave nothing that could be old. One that does not fail is
    fine whatever its date: NVD is asked only while there is something to ask about.
    """
    return list(
        connection.scalars(
            select(SourceState.source_id)
            .where(
                SourceState.kind == "signals",
                SourceState.enabled,
                SourceState.consecutive_failures > 0,
                SourceState.last_success_at < before,
            )
            .order_by(SourceState.source_id)
        )
    )


@dataclass(frozen=True)
class Others:
    """The items of a cluster beside the one that stands for it."""

    # The first of them, in the order of the page.
    items: list[Item]
    # How many there are in all.
    total: int


@dataclass(frozen=True)
class Day:
    """The items of a stretch of time, as the dashboard shows them."""

    # One for each row, in the order of the page: the priorities, then the rest; in each the
    # higher score first, and of equal scores the newer item. Of the items of a cluster, the
    # one that comes first in this order stands for them all.
    items: list[Item]
    # The rest of a cluster, by the id of the item that stands for it. An item that stands
    # for itself alone is not in here.
    others: dict[str, Others]
    # How many items of that time are shown in all, with a row of their own or under
    # another. More than the rows stand for when the limit cut the list.
    total: int
    # How many more are stored only, and not shown.
    left_out: int
    # How many of the shown ones the reader has not marked as read.
    unread: int
    # The number of the item that was stored last when the day was read: `newest_row`.
    last: int


# SQLite numbers the rows of a table in the order they are stored, and a row keeps its
# number. The table of items is never built anew (docs/architecture.md, section 4), and the
# item with the highest number is never deleted (`is_newest_row`), so the numbers stay in
# that order.
_row_number = literal_column("items.rowid", Integer)


def newest_row(connection: Connection) -> int:
    """The number of the item that was stored last, and 0 while there is none.

    With it a page says which items it knew of. The time of an item cannot say that: the
    worker gives an item the time at which its cycle began, and stores it some seconds
    later, so an item can be older by its time than a page that was made before it was
    there.
    """
    return connection.scalar(select(func.max(_row_number)).select_from(Item)) or 0


def is_newest_row() -> ColumnElement[bool]:
    """The item that was stored last.

    SQLite gives a new row the number after the highest one in the table. An item that is
    deleted while it has the highest number frees it, and the next item to be stored takes
    it: a page that was made before would take that item for one it knew of. So the item
    with the highest number is never deleted, and the numbers only go up.
    """
    newest = select(func.max(_row_number)).select_from(Item).scalar_subquery()
    return _row_number == newest


def stored_by(row: int) -> ColumnElement[bool]:
    """The items that were there when the item with that number was the newest."""
    return _row_number <= row


def shown_since(moment: datetime) -> ColumnElement[bool]:
    """The items published after a moment that a page shows.

    Only one band hides an item. Any other is shown, so that a row is never lost from sight
    because of a band this release does not know.
    """
    return (Item.published_at > moment) & (Item.band != STORED)


def load_day(connection: Connection, moment: datetime, *, limit: int, others: int = 0) -> Day:
    """The items published after a moment that are not stored only, ranked, one row for each
    cluster, and how many items there are of each kind.

    `limit` is how many rows are read, and `others` how many more items of each cluster.
    Only the items of that time make a cluster here: an older item about the same CVE is
    neither a row nor one of the others.
    """
    shown = shown_since(moment)
    hidden = (Item.published_at > moment) & (Item.band == STORED)
    read = select(ItemState.item_id).where(ItemState.read_at.is_not(None))
    count = select(func.count()).select_from(Item)
    total = connection.scalar(count.where(shown)) or 0
    left_out = connection.scalar(count.where(hidden)) or 0
    unread = connection.scalar(count.where(shown, Item.id.not_in(read))) or 0

    # An item without a cluster is a story of its own. A cluster is named after an item that
    # is in it, so the id of an item without one is the name of no cluster.
    story = func.coalesce(Item.cluster_id, Item.id)
    # The id settles the order of items that rank alike.
    order = (Item.band == PRIORITY).desc(), Item.score.desc(), Item.published_at.desc(), Item.id
    numbered = (
        select(
            *Item.__table__.columns,
            story.label("story"),
            func.row_number().over(partition_by=story, order_by=order).label("place"),
            func.count().over(partition_by=story).label("size"),
        )
        .where(shown)
        .subquery()
    )
    of = numbered.c
    ranked = (of.band == PRIORITY).desc(), of.score.desc(), of.published_at.desc(), of.id
    rows = connection.execute(
        select(numbered).where(of.place == 1).order_by(*ranked).limit(limit)
    ).all()

    stories = {row.story: row.id for row in rows if row.size > 1}
    rest = {row.id: Others(items=[], total=row.size - 1) for row in rows if row.size > 1}
    if stories:
        more = select(numbered).where(of.story.in_(stories), of.place > 1, of.place <= others + 1)
        for row in connection.execute(more.order_by(of.place)):
            rest[stories[row.story]].items.append(_item(row))
    return Day(
        items=[_item(row) for row in rows],
        others=rest,
        total=total,
        left_out=left_out,
        unread=unread,
        # Read in the transaction of the rows above, so it is the newest item they knew of.
        last=newest_row(connection),
    )


@dataclass(frozen=True)
class Feed:
    """One page of the items that the Feed view was asked for."""

    # Newest first.
    items: list[Item]
    # How many items there are on all its pages.
    total: int
    # How many more it was asked for that are stored only, and so not among them. None
    # where it was asked for those too.
    below: int


def load_feed(connection: Connection, asked: Filters, *, limit: int) -> Feed:
    """A page of the items that the filters leave, newest first, and how many there are.

    `limit` is the size of a page. Each item is a row of its own, in a cluster or not: the
    filters pick items. An item that is stored only is left out and counted, unless the
    filters ask for those too.
    """
    chosen = _chosen(asked)
    below_threshold = Item.band == STORED
    shown, hidden = connection.execute(
        select(func.count().filter(~below_threshold), func.count().filter(below_threshold)).where(
            *chosen
        )
    ).one()
    total = shown + hidden if asked.low else shown
    first = (asked.page - 1) * limit
    items: list[Item] = []
    # Where the count says that the page is empty, its rows are not asked for: a search
    # that finds nothing would read through every item a second time.
    if first < total:
        if not asked.low:
            chosen.append(~below_threshold)
        # The id settles the order of items published at the same moment.
        newest_first = select(Item).where(*chosen).order_by(Item.published_at.desc(), Item.id)
        rows = connection.execute(newest_first.limit(limit).offset(first))
        items = [Item(**row._mapping) for row in rows]
    return Feed(items=items, total=total, below=0 if asked.low else hidden)


def _chosen(asked: Filters) -> list[ColumnElement[bool]]:
    """What the filters ask of an item, the band apart. Every value is bound."""
    chosen: list[ColumnElement[bool]] = []
    # A day is one of UTC, from its first moment to its last. The times of items are kept
    # to the microsecond, so the last moment of a day is the last one that can be stored.
    if asked.since is not None:
        chosen.append(Item.published_at >= datetime.combine(asked.since, time.min, UTC))
    if asked.until is not None:
        chosen.append(Item.published_at <= datetime.combine(asked.until, time.max, UTC))
    if asked.category:
        chosen.append(Item.category == asked.category)
    if asked.source:
        chosen.append(Item.source_id == asked.source)
    if asked.tag:
        # One of the tags of the item, whole, whatever its case: tags are ASCII.
        tags = func.json_each(Item.tags).table_valued("value")
        chosen.append(exists().where(func.lower(tags.c.value) == asked.tag.lower()))
    if asked.stack:
        chosen.append(Item.stack.is_(True))
    if asked.unread:
        read = select(ItemState.item_id).where(ItemState.read_at.is_not(None))
        chosen.append(Item.id.not_in(read))
    if asked.bookmarked:
        bookmarked = select(ItemState.item_id).where(ItemState.bookmarked_at.is_not(None))
        chosen.append(Item.id.in_(bookmarked))
    words = search.words(asked.query)
    if words:
        # Last: SQLite then asks it only about the rows that the other filters leave.
        chosen.append(search.naming(words))
    return chosen


@dataclass(frozen=True)
class Kinds:
    """What the stored items can be filtered by, each value once, in the order of the
    alphabet.
    """

    categories: list[str]
    sources: list[str]


def load_kinds(connection: Connection) -> Kinds:
    """The categories and the sources that stored items have, shown on a page or not."""
    pairs = connection.execute(select(Item.category, Item.source_id).distinct()).all()
    return Kinds(
        categories=sorted({row.category for row in pairs}),
        sources=sorted({row.source_id for row in pairs}),
    )


def _item(row: Row[Any]) -> Item:
    """The item in a row that has its columns among others."""
    return Item(**{column.name: row._mapping[column.name] for column in Item.__table__.columns})


def latest_success(connection: Connection, kind: str) -> datetime | None:
    """When a source of that kind that is switched on was last read without an error, or
    None if none ever was.
    """
    return connection.scalar(
        select(func.max(SourceState.last_success_at)).where(
            SourceState.kind == kind, SourceState.enabled
        )
    )


@dataclass(frozen=True)
class NamedCves:
    """The CVEs that the same stored items name, and those items: one CVE, or several where
    whatever names one of them names them all, as a bulletin about four does.
    """

    # In the order of the page.
    cve_ids: list[str]
    # The newest of the items, newest first.
    items: list[Item]
    # How many items name them in all.
    total: int


def load_cves_named_since(
    connection: Connection, moment: datetime, *, limit: int, items_per_cve: int
) -> tuple[list[NamedCves], int]:
    """The CVEs that an item published after a moment names, and how many there are in all.

    The CVE that was named last comes first. Each comes with the newest items that name it,
    also the ones from before the moment. CVEs that the same items name come as one group,
    where the first of them stands. `limit` is how many CVEs are read, in however many
    groups.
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
        items[row.cve_id].append(_item(row))

    # Every item that names each of them, and not only the ones that were read: two CVEs can
    # share their newest items and differ in an older one.
    named_by: dict[str, set[str]] = {cve_id: set() for cve_id in totals}
    mentions = select(ItemCve.cve_id, ItemCve.item_id).where(ItemCve.cve_id.in_(totals))
    for row in connection.execute(mentions):
        named_by[row.cve_id].add(row.item_id)
    groups: dict[frozenset[str], NamedCves] = {}
    for cve_id, total in totals.items():
        same = groups.get(frozenset(named_by[cve_id]))
        if same is None:
            groups[frozenset(named_by[cve_id])] = NamedCves([cve_id], items[cve_id], total)
        else:
            same.cve_ids.append(cve_id)
    return list(groups.values()), count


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
