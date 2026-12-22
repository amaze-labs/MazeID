import asyncio
import os
import sys
import time

from alembic import context
from sqlalchemy.ext.asyncio import create_async_engine

from mazeid.config import get_settings
from mazeid.models import Base

target_metadata = Base.metadata


def _warn(message: str) -> None:
    """To stderr: alembic sets up no logging here (alembic.ini has no logging section)."""
    print(f"WARNING [migrations] {message}", file=sys.stderr)


# Both replicas run "alembic upgrade head" at start: a session-level advisory lock serialises
# them, so the second one waits and then finds the schema already at head. It is held on the
# migrating connection across every migration and released when that connection closes.
MIGRATION_LOCK_ID = 0x57F1_9047
# How long a second migrator waits for the first one, in seconds (env WIFI_MIGRATION_LOCK_WAIT_S).
DEFAULT_LOCK_WAIT_S = 1800.0
LOCK_POLL_S = 0.5


def _lock_wait_s() -> float:
    raw = os.environ.get("WIFI_MIGRATION_LOCK_WAIT_S")
    if raw is None or not raw.strip():
        return DEFAULT_LOCK_WAIT_S
    try:
        value = float(raw)
    except ValueError:
        value = -1.0
    if not value >= 0:  # also NaN
        _warn(
            "WIFI_MIGRATION_LOCK_WAIT_S is not a number of seconds; "
            f"using {DEFAULT_LOCK_WAIT_S:.0f}"
        )
        return DEFAULT_LOCK_WAIT_S
    return value


def _acquire_lock(connection) -> None:
    """Take the migration lock by polling pg_try_advisory_lock, committing after every try.

    A blocking pg_advisory_lock() would keep the waiter inside an active statement holding a
    snapshot, and the first migrator's CREATE INDEX CONCURRENTLY waits for every older snapshot:
    a deadlock (the build is killed and the index left INVALID). Each try runs in autocommit and
    between tries this connection is idle, in no transaction, so it never holds a snapshot a
    concurrent build must wait for."""
    wait_s = _lock_wait_s()
    deadline = time.monotonic() + wait_s
    connection.execution_options(isolation_level="AUTOCOMMIT")  # each try is its own statement
    try:
        while True:
            got = connection.exec_driver_sql(
                f"SELECT pg_try_advisory_lock({MIGRATION_LOCK_ID})"
            ).scalar()
            connection.commit()  # ends SQLAlchemy's autobegun block (no server transaction)
            if got:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError(
                    f"another migrator held the migration lock for more than {wait_s:.0f}"
                    " s; check for a stuck 'alembic upgrade' (pg_locks, locktype 'advisory')"
                    " and retry"
                )
            time.sleep(LOCK_POLL_S)
    except BaseException:
        # Restoring the isolation level must not mask the error that got us here.
        try:
            if connection.in_transaction():
                connection.rollback()
            connection.execution_options(isolation_level=connection.default_isolation_level)
        except Exception as exc:
            _warn(f"isolation level not restored after a failed wait: {type(exc).__name__}")
        raise
    # Back to transactions for the migrations (transaction_per_migration).
    connection.execution_options(isolation_level=connection.default_isolation_level)


def _run(connection) -> None:
    # Each migration commits on its own (transaction_per_migration), so the table locks one takes
    # (e.g. ALTER TABLE users) are released before the next starts and the running portal keeps
    # answering /radius/authorize. Index builds over auth_events run CONCURRENTLY outside any
    # transaction (autocommit_block in 0014/0015). A transaction-scoped advisory lock would end
    # at the first commit: the session-level one spans the whole run.
    _acquire_lock(connection)
    try:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            transaction_per_migration=True,
        )
        with context.begin_transaction():
            context.run_migrations()
    finally:
        # Never mask the migration's own error: on a broken connection the unlock fails too, and
        # closing the connection releases the lock anyway.
        try:
            if connection.in_transaction():
                connection.rollback()
            connection.exec_driver_sql(f"SELECT pg_advisory_unlock({MIGRATION_LOCK_ID})")
            connection.commit()
        except Exception as exc:
            _warn(f"migration lock not released explicitly: {type(exc).__name__}")


async def _run_async() -> None:
    engine = create_async_engine(get_settings().database_url)
    async with engine.connect() as conn:
        await conn.run_sync(_run)
    await engine.dispose()


asyncio.run(_run_async())
