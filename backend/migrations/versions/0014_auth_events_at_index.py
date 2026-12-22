"""index on auth_events(at): the Autenticazioni statistics and the prune filter by time

One index on `at` alone rather than (site, at): most queries cover every site, and the optional
site filter only narrows an already small time range (a handful of sites).

Built online: CREATE INDEX CONCURRENTLY in an autocommit block (Postgres refuses CONCURRENTLY
inside a transaction, so this migration cannot hold a lock on auth_events while the portal keeps
answering /radius/authorize). A build that failed half way leaves an INVALID index behind: it is
dropped first, so a rerun builds it again instead of skipping it.

Revision ID: 0014
Revises: 0013
"""

import sqlalchemy as sa
from alembic import op

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None

INDEX = "ix_auth_events_at"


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
            INDEX, "auth_events", ["at"], postgresql_concurrently=True, if_not_exists=True
        )


def downgrade() -> None:
    with op.get_context().autocommit_block():
        op.drop_index(INDEX, table_name="auth_events", postgresql_concurrently=True, if_exists=True)
