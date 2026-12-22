"""wifi_groups: snapshot of the Wi-Fi groups' attributes for the Network access page

Revision ID: 0010
Revises: 0009
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "wifi_groups",
        sa.Column("name", sa.String(length=255), primary_key=True),
        sa.Column("found", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column(
            "attributes", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")
        ),
        sa.Column(
            "synced_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
    )


def downgrade() -> None:
    op.drop_table("wifi_groups")
