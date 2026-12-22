"""sites (per-site access and VLAN, auth_events.site)

Revision ID: 0005
Revises: 0004
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("auth_events", sa.Column("site", sa.String(length=32), nullable=True))
    op.add_column("devices", sa.Column("last_site", sa.String(length=32), nullable=True))
    op.add_column(
        "devices",
        sa.Column("allowed_sites", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )
    op.add_column(
        "users", sa.Column("allowed_sites", postgresql.JSONB(astext_type=sa.Text()), nullable=True)
    )
    op.add_column(
        "users",
        sa.Column(
            "site_vlans",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
    )
    op.create_table(
        "device_site_vlans",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("device_id", sa.Uuid(), nullable=False),
        sa.Column("site", sa.String(length=32), nullable=False),
        sa.Column("vlan", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(
            ["device_id"], ["devices.id"], name=op.f("fk_device_site_vlans_device_id_devices")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_device_site_vlans")),
        sa.UniqueConstraint("device_id", "site", name=op.f("uq_device_site_vlans_device_id")),
    )
    op.create_index(op.f("ix_device_site_vlans_device_id"), "device_site_vlans", ["device_id"])


def downgrade() -> None:
    op.drop_index(op.f("ix_device_site_vlans_device_id"), table_name="device_site_vlans")
    op.drop_table("device_site_vlans")
    op.drop_column("users", "site_vlans")
    op.drop_column("users", "allowed_sites")
    op.drop_column("devices", "allowed_sites")
    op.drop_column("devices", "last_site")
    op.drop_column("auth_events", "site")
