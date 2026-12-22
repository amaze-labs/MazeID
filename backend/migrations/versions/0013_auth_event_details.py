"""auth event details: timing, trace, reply, optional FreeRADIUS fields; bad-secret attempts

Revision ID: 0013
Revises: 0012
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None

_COLUMNS = (
    ("duration_ms", sa.Integer()),
    ("portal_instance", sa.String(length=64)),
    ("server", sa.String(length=64)),
    ("tls_version", sa.String(length=16)),
    ("tls_cipher", sa.String(length=64)),
    ("cert_issuer", sa.String(length=255)),
    ("started_at", sa.DateTime(timezone=True)),
    ("trace", postgresql.JSONB(astext_type=sa.Text())),
    ("reply", postgresql.JSONB(astext_type=sa.Text())),
)


def upgrade() -> None:
    for name, type_ in _COLUMNS:
        op.add_column("auth_events", sa.Column(name, type_, nullable=True))
    op.create_table(
        "radius_bad_secret",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("source_ip", sa.String(length=64), nullable=True),
        sa.Column("server", sa.String(length=64), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_radius_bad_secret")),
    )
    op.create_index(op.f("ix_radius_bad_secret_at"), "radius_bad_secret", ["at"])


def downgrade() -> None:
    op.drop_index(op.f("ix_radius_bad_secret_at"), table_name="radius_bad_secret")
    op.drop_table("radius_bad_secret")
    for name, _ in reversed(_COLUMNS):
        op.drop_column("auth_events", name)
