"""Clusters: the items that are about the same vulnerability, so that the dashboard can show
a story once and list the others that tell it.

An item is about the CVE it names first, the title before the text. Items about the same
CVE form a cluster for as long as they keep coming: each within seven days of the one
before it. A story that comes back after a longer silence is a cluster of its own.

It is the first CVE and no other, because of round-ups. An item that names twenty CVEs
shares one with twenty stories, and if sharing any CVE made a cluster, it would join them
all into one. Tried on 285 items of 15 feeds in December 2026, that is what happened: a
catalog notice with 22 CVEs joined two unrelated stories. By the first CVE the same items
gave three clusters, each one story, and no wrong one.

A cluster is named after its earliest item. The clusters are worked out from all the items
about a CVE, so they are the same whatever the order in which the items were stored.
"""

from datetime import datetime, timedelta

from sqlalchemy import Connection, bindparam, select, update

from threat_feed_aggregator.models import Item, ItemCve

# How long after the last item about a CVE the next one still belongs to the same story.
WINDOW = timedelta(days=7)

_WRITE = update(Item).where(Item.id == bindparam("item")).values(cluster_id=bindparam("cluster"))


def assign_clusters(connection: Connection, *, since: datetime | None = None) -> int:
    """Give every item that names a CVE its cluster, and say how many rows were written.

    With `since`, only the stories of the items that were first seen then or later are looked
    at: what a cycle of the worker can have changed. Nothing is committed here: the caller
    decides what else belongs to the same transaction.
    """
    first = ItemCve.position == 0
    about = (
        select(ItemCve.cve_id, Item.id, Item.published_at, Item.cluster_id)
        .join(Item, Item.id == ItemCve.item_id)
        .where(first)
    )
    if since is not None:
        new = select(ItemCve.cve_id).join(Item, Item.id == ItemCve.item_id)
        about = about.where(ItemCve.cve_id.in_(new.where(first, Item.first_seen_at >= since)))

    changed = []
    story: str | None = None
    cluster = ""
    last: datetime | None = None
    # The id settles the order of items published at the same moment, and so the name.
    for row in connection.execute(about.order_by(ItemCve.cve_id, Item.published_at, Item.id)):
        if row.cve_id != story or last is None or row.published_at - last > WINDOW:
            story, cluster = row.cve_id, row.id
        last = row.published_at
        if row.cluster_id != cluster:
            changed.append({"item": row.id, "cluster": cluster})
    if changed:
        connection.execute(_WRITE, changed)
    return len(changed)
