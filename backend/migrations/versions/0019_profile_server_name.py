"""profile_versions.server_name: the RADIUS server name profiles trust is a profile setting

Existing versions get the WIFI_RADIUS_SERVER_NAME configured at migration time, so a later change
of that variable never changes what an older version means; "" (the default) stands for it.

Revision ID: 0019
Revises: 0018
"""

import sqlalchemy as sa
from alembic import op

revision = "0019"
down_revision = "0018"
branch_labels = None
depends_on = None


def _configured_name() -> str:
    try:
        from mazeid.config import get_settings

        return get_settings().radius_server_name.strip().lower()
    except Exception:  # no complete configuration here: the versions keep "" (the variable)
        return ""


def upgrade() -> None:
    op.add_column(
        "profile_versions",
        sa.Column("server_name", sa.String(253), nullable=False, server_default=""),
    )
    name = _configured_name()
    if name:
        op.execute(sa.text("UPDATE profile_versions SET server_name = :name").bindparams(name=name))


def downgrade() -> None:
    op.drop_column("profile_versions", "server_name")
