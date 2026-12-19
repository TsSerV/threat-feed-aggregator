"""item cves"""

import re

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"

# The rules for a CVE id as they were when this migration was written, kept here so that it
# does the same whatever the package does later.
DASH = "[-\u2010-\u2013\u2212]"
CVE_ID = re.compile(
    "(?<![0-9A-Za-z])[Cc][Vv][Ee]"
    f"{DASH}(1999|2[0-9]{{3}})"
    f"{DASH}([0-9]{{4}}|[1-9][0-9]{{4,18}})(?![0-9])"
)
MAX_PER_ITEM = 50
# The lengths that titles and excerpts were cut to, and the mark put at the cut.
MAX_TITLE = 300
MAX_EXCERPT = 500
CUT = "\u2026"


# There is no downgrade: to go back, restore the backup taken before the upgrade.
def upgrade() -> None:
    item_cves = op.create_table(
        "item_cves",
        sa.Column("item_id", sa.String(length=64), nullable=False),
        sa.Column("cve_id", sa.String(length=28), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(
            ["item_id"], ["items.id"], name=op.f("fk_item_cves_item_id"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("item_id", "cve_id", name=op.f("pk_item_cves")),
    )
    op.create_index(op.f("ix_item_cves_cve_id"), "item_cves", ["cve_id"])

    # The items stored before this table existed get their mentions from what was kept of
    # them: the title and the excerpt.
    items = sa.table("items", sa.column("id"), sa.column("title"), sa.column("excerpt"))
    rows = [
        {"item_id": item.id, "cve_id": cve_id, "position": position}
        for item in op.get_bind().execute(sa.select(items))
        for position, cve_id in enumerate(_mentioned(item.title, item.excerpt))
    ]
    if rows:
        op.bulk_insert(item_cves, rows)


def _mentioned(title: str, excerpt: str) -> list[str]:
    found = _ids(title, MAX_TITLE) + _ids(excerpt, MAX_EXCERPT)
    return list(dict.fromkeys(found))[:MAX_PER_ITEM]


def _ids(text: str, limit: int) -> list[str]:
    # A text as long as its limit was cut in the middle of a word. An id that ends at the cut
    # can be the start of a longer one, so it is left out.
    cut_at = len(text) - 1 if len(text) == limit and text.endswith(CUT) else None
    return [
        f"CVE-{match[1]}-{match[2]}" for match in CVE_ID.finditer(text) if match.end() != cut_at
    ]
