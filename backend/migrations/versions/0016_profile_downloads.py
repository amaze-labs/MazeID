"""profile downloads: device bundles fetched with GET after the POST that created them

Chrome, Firefox and Edge on iOS fetch a download again with GET; a bundle that only existed as the
POST response could not be installed ("Method Not Allowed"). New table, nothing else changes; the
rows are short-lived (minutes), so downgrade just drops the table.

Revision ID: 0016
Revises: 0015
"""

import sqlalchemy as sa
from alembic import op

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "profile_downloads",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column(
            "user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("filename", sa.String(128), nullable=False),
        sa.Column("media_type", sa.String(64), nullable=False),
        sa.Column("nonce", sa.LargeBinary(), nullable=False),
        sa.Column("data", sa.LargeBinary(), nullable=False),
        sa.Column("uses", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_profile_downloads_expires_at", "profile_downloads", ["expires_at"])


def downgrade() -> None:
    op.drop_index("ix_profile_downloads_expires_at", table_name="profile_downloads")
    op.drop_table("profile_downloads")
