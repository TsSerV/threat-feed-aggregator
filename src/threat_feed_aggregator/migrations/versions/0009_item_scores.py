"""item scores"""

import sqlalchemy as sa
from alembic import op

revision = "0009"
down_revision = "0008"


# There is no downgrade: to go back, restore the backup taken before the upgrade.
def upgrade() -> None:
    # Added in place, each with a default that stays: building the table anew would empty it
    # first, and every mention in item_cves would go with its item.
    #
    # The defaults are the score of nothing, in the feed. Nothing is scored here, because the
    # scores depend on the profile, which only the worker reads. Until its next cycle an item
    # is shown as it was before there were scores.
    op.add_column("items", sa.Column("score", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("items", sa.Column("reasons", sa.JSON(), nullable=False, server_default="[]"))
    op.add_column("items", sa.Column("band", sa.String(), nullable=False, server_default="feed"))
    op.add_column(
        "items", sa.Column("stack", sa.Boolean(), nullable=False, server_default=sa.false())
    )
    op.create_index(op.f("ix_items_score"), "items", ["score"])
