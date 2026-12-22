"""devices.issuer_fingerprint (which issuing CA signed the device certificate)

Existing rows stay NULL, which means "unknown issuer"; the startup backfill fills them with the
active issuing CA when no extra issuing CA is configured.

Revision ID: 0008
Revises: 0007
"""

import sqlalchemy as sa
from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("devices", sa.Column("issuer_fingerprint", sa.String(length=64), nullable=True))


def downgrade() -> None:
    op.drop_column("devices", "issuer_fingerprint")
