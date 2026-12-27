"""nvd lookups"""

import sqlalchemy as sa
from alembic import op

revision = "0007"
down_revision = "0006"


# There is no downgrade: to go back, restore the backup taken before the upgrade.
def upgrade() -> None:
    op.create_table(
        "nvd_lookups",
        sa.Column("cve_id", sa.String(length=28), nullable=False),
        sa.Column("first_asked_at", sa.DateTime(), nullable=False),
        sa.Column("next_ask_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("cve_id", name=op.f("pk_nvd_lookups")),
    )
