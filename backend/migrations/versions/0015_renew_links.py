"""renew links: install_links.renew_device_id; index on auth_events(serial, at) for the inspector

An install link with `renew_device_id` renews that device when redeemed instead of adding a new
one. Existing links keep NULL and behave as before. The inspector's "attempts of this device" tab
reads the newest events of one serial: the (serial, at DESC) index keeps that a short range scan.

The index is built first and online (CREATE INDEX CONCURRENTLY in an autocommit block, an INVALID
leftover of a failed build dropped first), so a failure there leaves nothing half applied; the
column and its foreign key then commit in a short transaction of their own.

Downgrade drops the index first (online), then, in one transaction, revokes the pending renewal
links (without the column they would turn into plain install links that add a new device) and
drops the foreign key and the column; a rerun after a failure in either part works.

Revision ID: 0015
Revises: 0014
"""

import sqlalchemy as sa
from alembic import op

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None

INDEX = "ix_auth_events_serial_at"


def _drop_if_invalid(name: str) -> None:
    invalid = (
        op.get_bind()
        .execute(
            sa.text(
                "SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
                "WHERE c.relname = :name AND NOT i.indisvalid"
            ),
            {"name": name},
        )
        .first()
    )
    if invalid is not None:
        op.drop_index(name, table_name="auth_events", postgresql_concurrently=True)


def upgrade() -> None:
    with op.get_context().autocommit_block():
        _drop_if_invalid(INDEX)
        op.create_index(
            INDEX,
            "auth_events",
            ["serial", sa.text("at DESC")],
            unique=False,
            postgresql_concurrently=True,
            if_not_exists=True,
        )
    op.add_column("install_links", sa.Column("renew_device_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        op.f("fk_install_links_renew_device_id_devices"),
        "install_links",
        "devices",
        ["renew_device_id"],
        ["id"],
    )


def downgrade() -> None:
    # The index first, online: if a later step fails, a rerun finds it gone (if_exists) and the
    # remaining steps are one transaction (transaction_per_migration), all or nothing.
    with op.get_context().autocommit_block():
        op.drop_index(INDEX, table_name="auth_events", postgresql_concurrently=True, if_exists=True)
    op.execute(
        "UPDATE install_links SET revoked_at = now() "
        "WHERE renew_device_id IS NOT NULL AND used_at IS NULL AND revoked_at IS NULL"
    )
    op.drop_constraint(
        op.f("fk_install_links_renew_device_id_devices"), "install_links", type_="foreignkey"
    )
    op.drop_column("install_links", "renew_device_id")
