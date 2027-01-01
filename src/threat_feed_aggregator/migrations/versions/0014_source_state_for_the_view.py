"""source state for the view of the sources"""

import sqlalchemy as sa
from alembic import op

revision = "0014"
down_revision = "0013"


# There is no downgrade: to go back, restore the backup taken before the upgrade.
def upgrade() -> None:
    # Each column is added in place, and the two that must not be empty keep their defaults.
    # A source that was polled before was one that the file listed, switched on. Its
    # category is the worker's to write when it next reads the file, and no reason was ever
    # written down for a failure of that time.
    op.add_column(
        "source_state", sa.Column("category", sa.String(), nullable=False, server_default="")
    )
    op.add_column(
        "source_state",
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
    )
    op.add_column("source_state", sa.Column("last_failure", sa.String(), nullable=True))
