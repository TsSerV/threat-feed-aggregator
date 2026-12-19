"""source state kind"""

import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"


# There is no downgrade: to go back, restore the backup taken before the upgrade.
def upgrade() -> None:
    # Every source polled so far was a feed: until now there was no other adapter.
    with op.batch_alter_table("source_state") as batch:
        batch.add_column(sa.Column("kind", sa.String(), nullable=False, server_default="items"))
    # The value was for the rows that were there. From here on the worker says the kind.
    with op.batch_alter_table("source_state") as batch:
        batch.alter_column("kind", server_default=None)
