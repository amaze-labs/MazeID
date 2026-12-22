"""radius_rejects: rejects FreeRADIUS decides itself, counted per time window

Revision ID: 0020
Revises: 0019
"""

import sqlalchemy as sa
from alembic import op

revision = "0020"
down_revision = "0019"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "radius_rejects",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("first_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("count", sa.Integer(), server_default="1", nullable=False),
        sa.Column("mac", sa.String(32), nullable=True),
        sa.Column("user_name", sa.String(128), nullable=True),
        sa.Column("claimed_device_id", sa.Uuid(), nullable=True),
        sa.Column("cert_serial", sa.String(64), nullable=True),
        sa.Column("cert_issuer", sa.String(255), nullable=True),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("failure", sa.String(255), nullable=True),
        sa.Column("called_station", sa.String(64), nullable=True),
        sa.Column("nas_ip", sa.String(64), nullable=True),
        sa.Column("nas_id", sa.String(64), nullable=True),
        sa.Column("site", sa.String(32), nullable=True),
        sa.Column("server", sa.String(64), nullable=True),
        sa.ForeignKeyConstraint(["claimed_device_id"], ["devices.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "uq_radius_rejects_window",
        "radius_rejects",
        ["window_start", "mac", "user_name", "kind", "site"],
        unique=True,
        postgresql_nulls_not_distinct=True,
    )
    op.create_index(
        "ix_radius_rejects_claimed_device_id_last_at",
        "radius_rejects",
        ["claimed_device_id", sa.text("last_at DESC")],
    )
    op.create_index("ix_radius_rejects_last_at", "radius_rejects", ["last_at"])
    op.create_index("ix_radius_rejects_mac", "radius_rejects", ["mac"])


def downgrade() -> None:
    op.drop_table("radius_rejects")
