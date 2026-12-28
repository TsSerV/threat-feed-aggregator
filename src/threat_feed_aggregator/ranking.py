"""Ranking the stored items: giving each its score, and keeping the scores true.

scoring.py says what an item scores, given the item, what is known about the CVEs it names
and the profile. This module reads the first two from the database, asks, and writes back
what came out differently from what is stored: the score, the reasons, the band and whether
the item matches the stack. An item that scores what it scored before is not written.

Nothing is logged here. The reasons name the operator's products.
"""

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from itertools import batched

from sqlalchemy import Connection, Select, bindparam, or_, select, update

from threat_feed_aggregator.models import Item, ItemCve
from threat_feed_aggregator.scoring import Known, Scorer, Subject
from threat_feed_aggregator.signals import load_epss, load_kev, load_nvd
from threat_feed_aggregator.sources import OTHER_TIER
from threat_feed_aggregator.store import load_cves_of

# How many items are read, scored and written at a time, so that the memory a pass takes
# does not grow with the table. Each item names up to 50 CVEs, and what is known about the
# CVEs of a batch is asked for in one statement, which may carry 32,766 values.
BATCH = 500


@dataclass(frozen=True)
class Scored:
    """What a pass did: how many items it looked at, and how many of them it wrote because
    their score, band or reasons came out differently.
    """

    scored: int
    changed: int


def score_all(connection: Connection, scorer: Scorer, tiers: Mapping[str, int]) -> Scored:
    """Score every stored item. `tiers` is the tier of each source, by its id, as the
    sources file has it now.

    Nothing is committed here: the caller decides what else belongs to the same transaction.
    """
    return _score(connection, scorer, tiers, select(Item.id))


def score_some(
    connection: Connection,
    scorer: Scorer,
    tiers: Mapping[str, int],
    *,
    since: datetime,
    cves: Collection[str],
) -> Scored:
    """Score the items that were first seen at `since` or later, and those that name one of
    `cves`: what a cycle of the worker can have changed without changing everything.
    """
    naming = select(ItemCve.item_id).where(ItemCve.cve_id.in_(cves))
    chosen = select(Item.id).where(or_(Item.first_seen_at >= since, Item.id.in_(naming)))
    return _score(connection, scorer, tiers, chosen)


def _score(
    connection: Connection, scorer: Scorer, tiers: Mapping[str, int], chosen: Select[str]
) -> Scored:
    ids = connection.scalars(chosen.order_by(Item.id)).all()
    changed = sum(
        _score_batch(connection, scorer, tiers, batch)
        for batch in batched(ids, BATCH, strict=False)
    )
    return Scored(scored=len(ids), changed=changed)


_WRITE = (
    update(Item)
    .where(Item.id == bindparam("item"))
    .values(
        score=bindparam("new_score"),
        reasons=bindparam("new_reasons"),
        band=bindparam("new_band"),
        stack=bindparam("new_stack"),
    )
)


def _score_batch(
    connection: Connection, scorer: Scorer, tiers: Mapping[str, int], ids: Sequence[str]
) -> int:
    """Score the items with these ids, and say how many were written."""
    items = connection.execute(
        select(
            Item.id,
            Item.source_id,
            Item.category,
            Item.title,
            Item.excerpt,
            Item.tags,
            Item.score,
            Item.reasons,
            Item.band,
            Item.stack,
        ).where(Item.id.in_(ids))
    ).all()
    named = load_cves_of(connection, ids)
    known = _known(connection, {cve for cves in named.values() for cve in cves})

    changed = []
    for item in items:
        subject = Subject(
            title=item.title,
            excerpt=item.excerpt,
            category=item.category,
            tags=item.tags,
            # A source that is no longer in the sources file has no tier to give.
            tier=tiers.get(item.source_id, OTHER_TIER),
            cves=named.get(item.id, ()),
        )
        score = scorer.score(subject, known)
        new = (score.value, list(score.reasons), score.band, score.stack)
        if new != (item.score, item.reasons, item.band, item.stack):
            changed.append(
                {
                    "item": item.id,
                    "new_score": score.value,
                    "new_reasons": list(score.reasons),
                    "new_band": score.band,
                    "new_stack": score.stack,
                }
            )
    if changed:
        connection.execute(_WRITE, changed)
    return len(changed)


def _known(connection: Connection, cves: Collection[str]) -> dict[str, Known]:
    """What the sources of vulnerability data say about these CVEs. A CVE that none of them
    knows is left out.
    """
    exploited = load_kev(connection, cves)
    scores = load_epss(connection, cves)
    records = load_nvd(connection, cves)
    return {
        cve: Known(
            kev=cve in exploited,
            epss=scores[cve].epss if cve in scores else None,
            cvss=records[cve].cvss_score if cve in records else None,
            products=records[cve].products if cve in records else (),
        )
        for cve in exploited.keys() | scores.keys() | records.keys()
    }
