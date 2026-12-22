"""index on auth_events(class_token): the accounting side looks sessions up by Class

Split from 0021 so it is built online: CREATE INDEX CONCURRENTLY in an autocommit block (Postgres
refuses CONCURRENTLY inside a transaction), so the build holds no lock that blocks inserts into
auth_events while the portal keeps answering /radius/authorize. A build that failed half way leaves
an INVALID index behind: it is dropped first, so a rerun builds it again instead of skipping it.

Revision ID: 0022
Revises: 0021
"""

import sqlalchemy as sa
from alembic import op

revision = "0022"
down_revision = "0021"
branch_labels = None
depends_on = None

INDEX = "ix_auth_events_class_token"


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
            INDEX, "auth_events", ["class_token"], postgresql_concurrently=True, if_not_exists=True
        )


def downgrade() -> None:
    with op.get_context().autocommit_block():
        op.drop_index(INDEX, table_name="auth_events", postgresql_concurrently=True, if_exists=True)
