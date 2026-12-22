"""devices.replaced_by_id / grace_until (renew without downtime)

Revision ID: 0007
Revises: 0006
"""

import sqlalchemy as sa
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("devices", sa.Column("replaced_by_id", sa.Uuid(), nullable=True))
    op.add_column("devices", sa.Column("grace_until", sa.DateTime(timezone=True), nullable=True))
    op.create_foreign_key(
        "fk_devices_replaced_by_id_devices", "devices", "devices", ["replaced_by_id"], ["id"]
    )
    op.create_index("ix_devices_replaced_by_id", "devices", ["replaced_by_id"])


def downgrade() -> None:
    op.drop_index("ix_devices_replaced_by_id", table_name="devices")
    op.drop_constraint("fk_devices_replaced_by_id_devices", "devices", type_="foreignkey")
    op.drop_column("devices", "grace_until")
    op.drop_column("devices", "replaced_by_id")
