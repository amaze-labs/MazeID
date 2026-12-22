"""profile_versions.hidden and .mac_mode: hidden SSID and MAC address policy are profile settings

Revision ID: 0018
Revises: 0017
"""

import sqlalchemy as sa
from alembic import op

revision = "0018"
down_revision = "0017"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "profile_versions",
        sa.Column("hidden", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.add_column(
        "profile_versions",
        sa.Column("mac_mode", sa.String(16), nullable=False, server_default="device"),
    )


def downgrade() -> None:
    op.drop_column("profile_versions", "mac_mode")
    op.drop_column("profile_versions", "hidden")
