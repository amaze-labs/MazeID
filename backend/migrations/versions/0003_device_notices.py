"""device_notices (expiry e-mails)

Revision ID: 0003
Revises: 0002
"""

import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "device_notices",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("device_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column(
            "sent_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["device_id"], ["devices.id"], name=op.f("fk_device_notices_device_id_devices")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_device_notices")),
        sa.UniqueConstraint("device_id", "kind", name=op.f("uq_device_notices_device_id")),
    )
    op.create_index(op.f("ix_device_notices_device_id"), "device_notices", ["device_id"])


def downgrade() -> None:
    op.drop_index(op.f("ix_device_notices_device_id"), table_name="device_notices")
    op.drop_table("device_notices")
