"""deleted items"""

import sqlalchemy as sa
from alembic import op

revision = "0012"
down_revision = "0011"


# There is no downgrade: to go back, restore the backup taken before the upgrade.
def upgrade() -> None:
    # A table of its own, so the table of items is not touched. No row is made here: no
    # item was deleted for its age before this release.
    op.create_table(
        "deleted_items",
        sa.Column("item_id", sa.String(length=64), nullable=False),
        sa.PrimaryKeyConstraint("item_id", name=op.f("pk_deleted_items")),
        # Only ever asked by its key: the ids live in the tree of the key itself.
        sqlite_with_rowid=False,
    )
