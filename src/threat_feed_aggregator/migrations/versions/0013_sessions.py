"""sessions"""

import sqlalchemy as sa
from alembic import op

revision = "0013"
down_revision = "0012"


# There is no downgrade: to go back, restore the backup taken before the upgrade.
def upgrade() -> None:
    # A table of its own, so the table of items is not touched. No row is made here: nobody
    # was signed in before there was a login.
    op.create_table(
        "sessions",
        sa.Column("id_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("seen_at", sa.DateTime(), nullable=False),
        sa.Column("made_with", sa.String(length=16), nullable=False),
        sa.PrimaryKeyConstraint("id_hash", name=op.f("pk_sessions")),
        # Asked by its key with every page: the rows live in the tree of the key itself.
        sqlite_with_rowid=False,
    )
