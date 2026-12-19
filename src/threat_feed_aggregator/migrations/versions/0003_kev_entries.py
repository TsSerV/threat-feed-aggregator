"""kev entries"""

import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"


# There is no downgrade: to go back, restore the backup taken before the upgrade.
def upgrade() -> None:
    op.create_table(
        "kev_entries",
        sa.Column("cve_id", sa.String(length=28), nullable=False),
        sa.Column("date_added", sa.Date(), nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("ransomware", sa.Boolean(), nullable=False),
        sa.PrimaryKeyConstraint("cve_id", name=op.f("pk_kev_entries")),
    )
