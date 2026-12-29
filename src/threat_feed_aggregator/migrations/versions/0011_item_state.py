"""item state"""

import sqlalchemy as sa
from alembic import op

revision = "0011"
down_revision = "0010"


# There is no downgrade: to go back, restore the backup taken before the upgrade.
def upgrade() -> None:
    # A table of its own, so the table of items is not touched. No row is made here: an
    # item that was never marked has none.
    op.create_table(
        "item_state",
        sa.Column("item_id", sa.String(length=64), nullable=False),
        sa.Column("read_at", sa.DateTime(), nullable=True),
        sa.Column("bookmarked_at", sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(
            ["item_id"], ["items.id"], name=op.f("fk_item_state_item_id"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("item_id", name=op.f("pk_item_state")),
    )
