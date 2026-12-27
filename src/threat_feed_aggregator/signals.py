"""What the sources of vulnerability data say about CVEs. Each source has its own table.

A source writes to its table and to no other, so one source never overwrites what another
said, and what a source no longer says is gone with its next read.
"""

from collections.abc import Collection, Sequence
from dataclasses import dataclass
from datetime import datetime
from itertools import batched

from sqlalchemy import Connection, and_, delete, func, insert, or_, select
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from threat_feed_aggregator import nvd
from threat_feed_aggregator.epss import Scores
from threat_feed_aggregator.kev import KnownExploited
from threat_feed_aggregator.models import EpssScore, Item, ItemCve, KevEntry, NvdLookup, NvdRecord

# CISA takes an entry out of its catalog now and then, never many at once. A catalog that
# lost more than this share of the stored one is a broken file, and it is not stored.
MAX_KEV_LOSS = 0.1
# The number of CVEs with an EPSS score only grows. A file that has this share fewer than
# what is stored was cut off somewhere.
MAX_EPSS_LOSS = 0.1
# How many scores go into the database with one statement.
EPSS_BATCH = 20_000


class Refused(Exception):
    """What a source sent is not stored. The message is safe to log."""


@dataclass(frozen=True)
class Replaced:
    """How the stored catalog changed: how many CVEs came into it and how many left it."""

    added: int
    removed: int


def replace_kev(connection: Connection, entries: Sequence[KnownExploited]) -> Replaced:
    """Put a catalog in the place of the stored one, and say what changed.

    Nothing is committed here: the caller decides what else belongs to the same transaction.
    A reader sees the old catalog until then, and the new one after it, never half of each.
    """
    # Of a CVE listed twice, the first entry is kept.
    new: dict[str, KnownExploited] = {}
    for entry in entries:
        new.setdefault(entry.cve_id, entry)
    old = set(connection.scalars(select(KevEntry.cve_id)))
    removed = old - new.keys()
    if len(removed) > len(old) * MAX_KEV_LOSS:
        raise Refused(f"the catalog lost {len(removed)} of its {len(old)} entries")

    connection.execute(delete(KevEntry))
    if new:
        rows = [
            {
                "cve_id": entry.cve_id,
                "date_added": entry.date_added,
                "name": entry.name,
                "ransomware": entry.ransomware,
            }
            for entry in new.values()
        ]
        connection.execute(insert(KevEntry), rows)
    return Replaced(added=len(new.keys() - old), removed=len(removed))


def load_kev(connection: Connection, cve_ids: Collection[str]) -> dict[str, KevEntry]:
    """The catalog entries of the given CVEs, by CVE id. One that is not in it is left out."""
    if not cve_ids:
        return {}
    rows = connection.execute(select(KevEntry).where(KevEntry.cve_id.in_(cve_ids)))
    return {row.cve_id: KevEntry(**row._mapping) for row in rows}


def replace_epss(connection: Connection, scores: Scores) -> None:
    """Put the scores of a file in the place of the stored ones.

    Nothing is committed here, and a reader sees the old scores until the caller commits. The
    file is read as it is stored, one batch at a time.
    """
    old = connection.scalar(select(func.count()).select_from(EpssScore)) or 0
    if scores.count < old * (1 - MAX_EPSS_LOSS):
        raise Refused(f"the file has {scores.count} scores where {old} are stored")

    connection.execute(delete(EpssScore))
    # Of a CVE scored twice, the first score is kept.
    statement = sqlite_insert(EpssScore).on_conflict_do_nothing()
    for batch in batched(scores, EPSS_BATCH, strict=False):
        connection.execute(statement, [score._asdict() for score in batch])


def load_epss(connection: Connection, cve_ids: Collection[str]) -> dict[str, EpssScore]:
    """The scores of the given CVEs, by CVE id. One without a score is left out."""
    if not cve_ids:
        return {}
    rows = connection.execute(select(EpssScore).where(EpssScore.cve_id.in_(cve_ids)))
    return {row.cve_id: EpssScore(**row._mapping) for row in rows}


def save_nvd(connection: Connection, record: nvd.Record) -> None:
    """Store what NVD says about one CVE, in the place of what it said before.

    Nothing is committed here: the caller decides what else belongs to the same transaction.
    """
    cvss = record.cvss
    values = {
        "cve_id": record.cve_id,
        "status": record.status,
        "published_at": record.published_at,
        "description": record.description,
        # All four together, or none: a score that NVD took back leaves nothing behind.
        "cvss_score": cvss.score if cvss else None,
        "cvss_version": cvss.version if cvss else None,
        "cvss_vector": cvss.vector if cvss else None,
        "cvss_source": cvss.source if cvss else None,
        "products": [
            {"vendor": product.vendor, "product": product.product, "cpe": product.cpe}
            for product in record.products
        ],
    }
    connection.execute(
        sqlite_insert(NvdRecord)
        .values(values)
        .on_conflict_do_update(index_elements=[NvdRecord.cve_id], set_=values)
    )


def load_nvd(connection: Connection, cve_ids: Collection[str]) -> dict[str, NvdRecord]:
    """The records of the given CVEs, by CVE id. One that NVD was not asked about, or has no
    record of, is left out.
    """
    if not cve_ids:
        return {}
    rows = connection.execute(select(NvdRecord).where(NvdRecord.cve_id.in_(cve_ids)))
    return {row.cve_id: NvdRecord(**row._mapping) for row in rows}


@dataclass(frozen=True)
class Due:
    """A CVE that NVD is to be asked about now."""

    cve_id: str
    # Missing when NVD was never asked about it.
    first_asked_at: datetime | None


def due_nvd_lookups(
    connection: Connection, *, now: datetime, active_since: datetime, limit: int
) -> tuple[list[Due], int]:
    """The CVEs that NVD is to be asked about at `now`, the most pressing first, and how many
    there are in all.

    Due is a CVE that an item names and NVD was never asked about, and one whose time to be
    asked again has come, as long as an item published after `active_since` names it. The
    first kind comes first, the CVE that was named last at its head: news is read while it is
    new. Then the others, the one that has waited longest past its time first.
    """
    last_named = func.max(Item.published_at).label("last_named")
    named = (
        select(ItemCve.cve_id, last_named)
        .join(Item, Item.id == ItemCve.item_id)
        .group_by(ItemCve.cve_id)
        .subquery()
    )
    never_asked = NvdLookup.cve_id.is_(None)
    asked_again = and_(NvdLookup.next_ask_at <= now, named.c.last_named > active_since)
    due = (
        select(named.c.cve_id, NvdLookup.first_asked_at)
        .select_from(named)
        .outerjoin(NvdLookup, NvdLookup.cve_id == named.c.cve_id)
        .where(or_(never_asked, asked_again))
    )
    total = connection.scalar(select(func.count()).select_from(due.subquery())) or 0
    # For a CVE that was never asked about there is no time to be asked again, so within
    # that kind the second key is the same for all and the third decides.
    most_pressing = due.order_by(
        never_asked.desc(), NvdLookup.next_ask_at, named.c.last_named.desc(), named.c.cve_id
    )
    rows = connection.execute(most_pressing.limit(limit))
    return [Due(row.cve_id, row.first_asked_at) for row in rows], total


def save_nvd_lookup(
    connection: Connection, cve_id: str, *, now: datetime, next_ask_at: datetime
) -> None:
    """Remember that NVD was asked about a CVE at `now`, and when it is to be asked again.

    Nothing is committed here: the caller decides what else belongs to the same transaction.
    """
    connection.execute(
        sqlite_insert(NvdLookup)
        .values(cve_id=cve_id, first_asked_at=now, next_ask_at=next_ask_at)
        # The time it was first asked about stays.
        .on_conflict_do_update(index_elements=[NvdLookup.cve_id], set_={"next_ask_at": next_ask_at})
    )
