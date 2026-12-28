"""item tags"""

import re

import sqlalchemy as sa
from alembic import op

revision = "0008"
down_revision = "0007"

# The rules for a tag as they were when this migration was written, kept here so that it
# does the same whatever the package does later.
DASH = "[-\u2010-\u2013\u2212]"
CWE_ID = re.compile(f"(?<![0-9A-Za-z])[Cc][Ww][Ee]{DASH}([1-9][0-9]{{0,3}})(?![0-9])")
JOIN = f"(?:{DASH}| )"
POSTMORTEM = re.compile(
    "(?<![0-9A-Za-z])(?:"
    f"post{JOIN}?mortems?"
    f"|incident{JOIN}reports?"
    f"|root{JOIN}causes?"
    "|what happened"
    f"|lessons?{JOIN}learned"
    ")(?![0-9A-Za-z])",
    re.IGNORECASE,
)
MAX_PER_ITEM = 30
# The lengths that titles and excerpts were cut to, and the mark put at the cut.
MAX_TITLE = 300
MAX_EXCERPT = 500
CUT = "\u2026"


# There is no downgrade: to go back, restore the backup taken before the upgrade.
def upgrade() -> None:
    # Added in place, with a default that stays. Taking the default away again would mean
    # building the table anew, and SQLite empties a table before it drops it: with the
    # foreign keys on, every mention in item_cves would go with its item.
    op.add_column("items", sa.Column("tags", sa.JSON(), nullable=False, server_default="[]"))

    # The items stored before this column existed get their tags from what was kept of them:
    # the title and the excerpt.
    items = sa.table(
        "items",
        sa.column("id"),
        sa.column("title"),
        sa.column("excerpt"),
        sa.column("tags", sa.JSON()),
    )
    connection = op.get_bind()
    tagged = [
        {"item": item.id, "found": found}
        for item in connection.execute(sa.select(items.c.id, items.c.title, items.c.excerpt))
        if (found := _tags(item.title, item.excerpt))
    ]
    if tagged:
        connection.execute(
            sa.update(items)
            .where(items.c.id == sa.bindparam("item"))
            .values(tags=sa.bindparam("found")),
            tagged,
        )


def _tags(title: str, excerpt: str) -> list[str]:
    kinds = ["postmortem"] if _whole(POSTMORTEM, title, MAX_TITLE) else []
    ids = [
        f"CWE-{match[1]}"
        for text, limit in ((title, MAX_TITLE), (excerpt, MAX_EXCERPT))
        for match in _whole(CWE_ID, text, limit)
    ]
    return list(dict.fromkeys(kinds + ids))[:MAX_PER_ITEM]


def _whole(rule: re.Pattern[str], text: str, limit: int) -> list[re.Match[str]]:
    # A text as long as its limit was cut in the middle of a word. What ends at the cut can be
    # the start of something longer, CWE-79 of CWE-798, so it is left out.
    cut_at = len(text) - 1 if len(text) == limit and text.endswith(CUT) else None
    return [match for match in rule.finditer(text) if match.end() != cut_at]
