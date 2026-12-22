"""wifi_sessions: access points and sessions from RADIUS accounting, AuthEvent.class_token

Revision ID: 0021
Revises: 0020
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0021"
down_revision = "0020"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "wifi_aps",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("nas_key", sa.String(64), nullable=False),
        sa.Column("nas_ip", sa.String(64), nullable=True),
        sa.Column("nas_id", sa.String(64), nullable=True),
        sa.Column(
            "bssids",
            postgresql.JSONB(),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("site", sa.String(32), nullable=True),
        sa.Column("name", sa.String(64), nullable=True),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_acct_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("interim_s", sa.Integer(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("nas_key", name="uq_wifi_aps_nas_key"),
    )
    op.create_table(
        "wifi_sessions",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("nas_key", sa.String(64), nullable=False),
        sa.Column("session_id", sa.String(64), nullable=False),
        sa.Column("device_id", sa.Uuid(), nullable=True),
        sa.Column("bound_by", sa.String(8), nullable=True),
        sa.Column("user_name", sa.String(128), nullable=True),
        sa.Column("mac", sa.String(32), nullable=True),
        sa.Column("site", sa.String(32), nullable=True),
        sa.Column("ap_id", sa.Integer(), nullable=True),
        sa.Column("called_station", sa.String(64), nullable=True),
        sa.Column("framed_ip", sa.String(64), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_update_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("stopped_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("terminate_cause", sa.String(32), nullable=True),
        sa.Column("octets_in", sa.BigInteger(), nullable=True),
        sa.Column("octets_out", sa.BigInteger(), nullable=True),
        sa.Column("session_time", sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(["device_id"], ["devices.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["ap_id"], ["wifi_aps.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("nas_key", "session_id", name="uq_wifi_sessions_nas_key_session_id"),
    )
    op.create_index(
        "ix_wifi_sessions_device_id_last_update_at",
        "wifi_sessions",
        ["device_id", sa.text("last_update_at DESC")],
    )
    op.create_index("ix_wifi_sessions_mac", "wifi_sessions", ["mac"])
    op.create_index(
        "ix_wifi_sessions_open",
        "wifi_sessions",
        ["stopped_at"],
        postgresql_where=sa.text("stopped_at IS NULL"),
    )
    op.add_column("auth_events", sa.Column("class_token", sa.String(40), nullable=True))


def downgrade() -> None:
    op.drop_column("auth_events", "class_token")
    op.drop_index("ix_wifi_sessions_open", table_name="wifi_sessions")
    op.drop_index("ix_wifi_sessions_mac", table_name="wifi_sessions")
    op.drop_index("ix_wifi_sessions_device_id_last_update_at", table_name="wifi_sessions")
    op.drop_table("wifi_sessions")
    op.drop_table("wifi_aps")
