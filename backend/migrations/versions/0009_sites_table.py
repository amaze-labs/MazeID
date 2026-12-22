"""sites and sites_version tables (sites managed in the admin UI)

Revision ID: 0009
Revises: 0008
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "sites",
        sa.Column("name", sa.String(length=32), primary_key=True),
        sa.Column("display", sa.String(length=64), nullable=False),
        sa.Column(
            "nas_subnets",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("is_default", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
    )
    op.create_index(
        "uq_sites_one_default",
        "sites",
        ["is_default"],
        unique=True,
        postgresql_where=sa.text("is_default AND enabled"),
    )
    op.create_table(
        "sites_version",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=False),
        sa.Column("version", sa.Integer(), nullable=False, server_default=sa.text("0")),
    )
    op.execute("INSERT INTO sites_version (id, version) VALUES (1, 0)")


def downgrade() -> None:
    op.drop_table("sites_version")
    op.drop_index("uq_sites_one_default", table_name="sites")
    op.drop_table("sites")
