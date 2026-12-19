"""nvd records"""

import sqlalchemy as sa
from alembic import op

revision = "0006"
down_revision = "0005"


# There is no downgrade: to go back, restore the backup taken before the upgrade.
def upgrade() -> None:
    op.create_table(
        "nvd_records",
        sa.Column("cve_id", sa.String(length=28), nullable=False),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("published_at", sa.DateTime(), nullable=True),
        sa.Column("description", sa.String(), nullable=False),
        sa.Column("cvss_score", sa.Double(), nullable=True),
        sa.Column("cvss_version", sa.String(), nullable=True),
        sa.Column("cvss_vector", sa.String(), nullable=True),
        sa.Column("cvss_source", sa.String(), nullable=True),
        sa.Column("products", sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint("cve_id", name=op.f("pk_nvd_records")),
    )
