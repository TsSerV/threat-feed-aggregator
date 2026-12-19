"""epss scores"""

import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"


# There is no downgrade: to go back, restore the backup taken before the upgrade.
def upgrade() -> None:
    op.create_table(
        "epss_scores",
        sa.Column("cve_id", sa.String(length=28), nullable=False),
        sa.Column("epss", sa.Double(), nullable=False),
        sa.Column("percentile", sa.Double(), nullable=False),
        sa.PrimaryKeyConstraint("cve_id", name=op.f("pk_epss_scores")),
        # Large, and only ever asked by its key: the rows live in the tree of the key itself.
        sqlite_with_rowid=False,
    )
