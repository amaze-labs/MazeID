"""profile_versions: versioned profile settings, and the version each device was built from

Revision ID: 0011
Revises: 0010
"""

import sqlalchemy as sa
from alembic import op

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "profile_versions",
        sa.Column("version", sa.Integer(), primary_key=True, autoincrement=False),
        sa.Column("security", sa.String(length=16), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column("created_by", sa.Uuid(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("older_valid_until", sa.DateTime(timezone=True), nullable=True),
    )
    op.execute("INSERT INTO profile_versions (version, security) VALUES (1, 'wpa3')")
    op.add_column(
        "devices",
        sa.Column("profile_version", sa.Integer(), nullable=False, server_default=sa.text("1")),
    )
    op.create_foreign_key(
        "fk_devices_profile_version_profile_versions",
        "devices",
        "profile_versions",
        ["profile_version"],
        ["version"],
    )


def downgrade() -> None:
    op.drop_constraint("fk_devices_profile_version_profile_versions", "devices", type_="foreignkey")
    op.drop_column("devices", "profile_version")
    op.drop_table("profile_versions")
