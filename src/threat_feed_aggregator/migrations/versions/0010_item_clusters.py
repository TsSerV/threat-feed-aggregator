"""item clusters"""

import sqlalchemy as sa
from alembic import op

revision = "0010"
down_revision = "0009"


# There is no downgrade: to go back, restore the backup taken before the upgrade.
def upgrade() -> None:
    # Added in place: building the table anew would empty it first, and every mention in
    # item_cves would go with its item.
    #
    # No item is given a cluster here. The worker gives every stored item its cluster when it
    # starts, so the rule is in one place, and a release that changes it needs no migration.
    op.add_column("items", sa.Column("cluster_id", sa.String(length=64), nullable=True))
    op.create_index(op.f("ix_items_cluster_id"), "items", ["cluster_id"])
