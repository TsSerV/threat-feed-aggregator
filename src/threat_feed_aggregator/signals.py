"""What the sources of vulnerability data say about CVEs. Each source has its own table.

A source writes to its table and to no other, so one source never overwrites what another
said, and what a source no longer says is gone with its next read.
"""

from collections.abc import Collection, Sequence
from dataclasses import dataclass

from sqlalchemy import Connection, delete, insert, select

from threat_feed_aggregator.kev import KnownExploited
from threat_feed_aggregator.models import KevEntry

# CISA takes an entry out of its catalog now and then, never many at once. A catalog that
# lost more than this share of the stored one is a broken file, and it is not stored.
MAX_KEV_LOSS = 0.1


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
