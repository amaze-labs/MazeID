"""install_links (one-time links to add a device from another device)

Revision ID: 0004
Revises: 0003
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None

# The `platform` type already exists (0001): reuse it, never create or drop it here.
PLATFORM = postgresql.ENUM(
    "apple", "android", "windows", "linux", name="platform", create_type=False
)


def upgrade() -> None:
    op.create_table(
        "install_links",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("owner_id", sa.Uuid(), nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=40), nullable=False),
        sa.Column("platform", PLATFORM, nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("used_device_id", sa.Uuid(), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["owner_id"], ["users.id"], name=op.f("fk_install_links_owner_id_users")
        ),
        sa.ForeignKeyConstraint(
            ["created_by"], ["users.id"], name=op.f("fk_install_links_created_by_users")
        ),
        sa.ForeignKeyConstraint(
            ["used_device_id"], ["devices.id"], name=op.f("fk_install_links_used_device_id_devices")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_install_links")),
        sa.UniqueConstraint("token_hash", name=op.f("uq_install_links_token_hash")),
    )
    op.create_index(op.f("ix_install_links_owner_id"), "install_links", ["owner_id"])


def downgrade() -> None:
    op.drop_index(op.f("ix_install_links_owner_id"), table_name="install_links")
    op.drop_table("install_links")
