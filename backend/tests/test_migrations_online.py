"""Migrations run while the old replica keeps answering /radius/authorize.

What the throwaway Postgres can prove:
- the auth_events indexes of 0014/0015 are built with CREATE INDEX CONCURRENTLY: Postgres refuses
  CONCURRENTLY inside a transaction block, so a passing upgrade is the proof that the build ran
  outside one (and therefore held no lock on users/auth_events from 0012/0013);
- an INVALID index left by a failed concurrent build is rebuilt, not skipped;
- the advisory lock still serialises two migrators although every migration now commits alone.
What it cannot show directly is RADIUS latency during a long build on a large table: that follows
from the lock levels (SHARE UPDATE EXCLUSIVE for CONCURRENTLY, which does not block INSERT).
"""

import asyncio
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine

ROOT = Path(__file__).parent.parent
VERSIONS = ROOT / "migrations" / "versions"
LOCK_ID = 0x57F1_9047


def _env(url: str, **extra: str) -> dict[str, str]:
    return {**os.environ, "WIFI_DATABASE_URL": url, "WIFI_ENV": "dev", **extra}


def _alembic(url: str, *args: str) -> None:
    subprocess.run(
        [sys.executable, "-m", "alembic", *args],
        cwd=ROOT,
        env=_env(url),
        check=True,
        capture_output=True,
    )


async def _sql(url: str, sql: str, autocommit: bool = False):
    engine = create_async_engine(url, isolation_level="AUTOCOMMIT" if autocommit else None)
    try:
        async with engine.begin() as conn:
            result = await conn.execute(text(sql))
            return result.scalar() if result.returns_rows else None
    finally:
        await engine.dispose()


@pytest.fixture
def temp_db():
    base = make_url(os.environ["WIFI_DATABASE_URL"])
    name = "mazeid_migration_test_online"
    url = base.set(database=name).render_as_string(hide_password=False)
    admin = base.render_as_string(hide_password=False)
    asyncio.run(_sql(admin, f"DROP DATABASE IF EXISTS {name} WITH (FORCE)", autocommit=True))
    asyncio.run(_sql(admin, f"CREATE DATABASE {name}", autocommit=True))
    try:
        yield url
    finally:
        asyncio.run(_sql(admin, f"DROP DATABASE IF EXISTS {name} WITH (FORCE)", autocommit=True))


VALID = (
    "SELECT i.indisvalid FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
    "WHERE c.relname = '{name}'"
)


def test_auth_events_indexes_are_built_concurrently_outside_a_transaction(temp_db):
    for rev in ("0014", "0015"):
        src = next(VERSIONS.glob(f"{rev}_*.py")).read_text()
        assert "autocommit_block()" in src and "postgresql_concurrently=True" in src, rev
        assert "if_not_exists=True" in src, rev
    env_py = (ROOT / "migrations" / "env.py").read_text()
    assert "transaction_per_migration=True" in env_py
    # The lock is polled (pg_try_advisory_lock + commit), never waited for inside a statement.
    assert "pg_try_advisory_lock(" in env_py and "connection.commit()" in env_py
    assert "SELECT pg_advisory_lock(" not in env_py and "pg_advisory_xact_lock" not in env_py

    _alembic(temp_db, "upgrade", "0013")
    asyncio.run(
        _sql(
            temp_db,
            "INSERT INTO auth_events (serial, result, at) "
            "SELECT 'ab', 'accept', now() - g * interval '1 minute' FROM generate_series(1, 50) g",
        )
    )
    # CONCURRENTLY inside a transaction block would fail with "cannot run inside a transaction
    # block": reaching head is the proof the builds ran outside one.
    _alembic(temp_db, "upgrade", "head")
    for name in ("ix_auth_events_at", "ix_auth_events_serial_at"):
        assert asyncio.run(_sql(temp_db, VALID.format(name=name))) is True, name
    _alembic(temp_db, "downgrade", "0013")
    for name in ("ix_auth_events_at", "ix_auth_events_serial_at"):
        assert asyncio.run(_sql(temp_db, f"SELECT to_regclass('{name}')")) is None, name
    _alembic(temp_db, "upgrade", "head")


def test_invalid_index_from_a_failed_build_is_rebuilt(temp_db):
    _alembic(temp_db, "upgrade", "0013")
    asyncio.run(
        _sql(
            temp_db,
            "INSERT INTO auth_events (serial, result, at) VALUES "
            "('ab', 'accept', '2026-11-28T10:00:00Z'), ('cd', 'accept', '2026-11-28T10:00:00Z')",
        )
    )
    # A concurrent build that fails (here: unique over duplicates) leaves an INVALID index.
    with pytest.raises(Exception, match="could not create unique index"):
        asyncio.run(
            _sql(
                temp_db,
                "CREATE UNIQUE INDEX CONCURRENTLY ix_auth_events_at ON auth_events (at)",
                autocommit=True,
            )
        )
    assert asyncio.run(_sql(temp_db, VALID.format(name="ix_auth_events_at"))) is False
    _alembic(temp_db, "upgrade", "0014")
    assert asyncio.run(_sql(temp_db, VALID.format(name="ix_auth_events_at"))) is True
    unique = (
        "SELECT i.indisunique FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
        "WHERE c.relname = 'ix_auth_events_at'"
    )
    assert asyncio.run(_sql(temp_db, unique)) is False


def test_advisory_lock_still_serialises_migrators(temp_db):
    async def scenario() -> None:
        engine = create_async_engine(temp_db)
        try:
            async with engine.connect() as holder:
                await holder.execute(text(f"SELECT pg_advisory_lock({LOCK_ID})"))
                await holder.commit()
                proc = subprocess.Popen(
                    [sys.executable, "-m", "alembic", "upgrade", "head"],
                    cwd=ROOT,
                    env=_env(temp_db),
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                )
                try:
                    await asyncio.sleep(2.0)
                    assert proc.poll() is None, "the migrator did not wait for the lock"
                    stamped = await holder.scalar(text("SELECT to_regclass('alembic_version')"))
                    await holder.commit()
                    assert stamped is None  # nothing ran while the other migrator held it
                finally:
                    await holder.execute(text(f"SELECT pg_advisory_unlock({LOCK_ID})"))
                    await holder.commit()
                deadline = time.monotonic() + 120
                while proc.poll() is None and time.monotonic() < deadline:
                    await asyncio.sleep(0.2)
                assert proc.returncode == 0, proc.stderr.read() if proc.stderr else ""
                version = await holder.scalar(text("SELECT version_num FROM alembic_version"))
                assert version is not None
                # The migrator released its lock: taking it now succeeds at once.
                got = await holder.scalar(text(f"SELECT pg_try_advisory_lock({LOCK_ID})"))
                assert got is True
                await holder.execute(text(f"SELECT pg_advisory_unlock({LOCK_ID})"))
                await holder.commit()
        finally:
            await engine.dispose()

    asyncio.run(scenario())


def test_a_waiting_migrator_never_blocks_a_concurrent_index_build(temp_db):
    """Migrator A holds the lock and builds an index CONCURRENTLY while migrator B waits for the
    lock. B must wait outside any transaction (no snapshot): a waiter blocked inside
    pg_advisory_lock() holds one, the build waits for it, and the deadlock detector kills the
    build, leaving the index INVALID. Then B runs to head and every index is valid."""
    _alembic(temp_db, "upgrade", "0013")

    async def scenario() -> None:
        engine = create_async_engine(temp_db, isolation_level="AUTOCOMMIT")
        proc: subprocess.Popen[bytes] | None = None
        try:
            async with engine.connect() as a:
                await a.execute(text(f"SELECT pg_advisory_lock({LOCK_ID})"))
                proc = subprocess.Popen(
                    [sys.executable, "-m", "alembic", "upgrade", "head"],
                    cwd=ROOT,
                    env=_env(temp_db),
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                )
                try:
                    others = (
                        "SELECT state, backend_xmin IS NULL FROM pg_stat_activity "
                        "WHERE datname = current_database() AND pid <> pg_backend_pid() "
                        "AND backend_type = 'client backend'"
                    )
                    # B's first connect (SQLAlchemy's initialize) is briefly "idle in
                    # transaction": judge only what follows its first idle, snapshot-free sample,
                    # i.e. the polling.
                    samples: list[tuple[str, bool]] = []
                    polling = False
                    deadline = time.monotonic() + 15
                    while len(samples) < 10 and time.monotonic() < deadline:
                        for row in (await a.execute(text(others))).all():
                            state = (row[0], row[1])
                            if polling:
                                samples.append(state)
                            elif state == ("idle", True):
                                polling = True
                        await asyncio.sleep(0.15)
                    assert polling and samples, "the second migrator never started polling"
                    assert proc.poll() is None, "the second migrator did not wait"
                    # Waiting means idle between tries: never inside a transaction.
                    assert not [s for s in samples if s[0].startswith("idle in transaction")]
                    # A's online build (what 0014 runs) completes while B waits.
                    await a.execute(text("SET statement_timeout = '30s'"))
                    await a.execute(
                        text("CREATE INDEX CONCURRENTLY ix_auth_events_at ON auth_events (at)")
                    )
                finally:
                    await a.execute(text(f"SELECT pg_advisory_unlock({LOCK_ID})"))
                deadline = time.monotonic() + 120
                while proc.poll() is None and time.monotonic() < deadline:
                    await asyncio.sleep(0.2)
                if proc.poll() is None:
                    proc.kill()
                _, err = proc.communicate(timeout=30)
                assert proc.returncode == 0, err
        finally:
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)
            await engine.dispose()

    asyncio.run(scenario())
    for name in ("ix_auth_events_at", "ix_auth_events_serial_at"):
        assert asyncio.run(_sql(temp_db, VALID.format(name=name))) is True, name


def test_lock_wait_is_bounded_with_a_clear_error(temp_db):
    async def scenario() -> None:
        engine = create_async_engine(temp_db, isolation_level="AUTOCOMMIT")
        try:
            async with engine.connect() as holder:
                await holder.execute(text(f"SELECT pg_advisory_lock({LOCK_ID})"))
                run = subprocess.run(
                    [sys.executable, "-m", "alembic", "upgrade", "head"],
                    cwd=ROOT,
                    env=_env(temp_db, WIFI_MIGRATION_LOCK_WAIT_S="1"),
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                assert run.returncode != 0
                assert "another migrator held the migration lock" in run.stderr
        finally:
            await engine.dispose()

    asyncio.run(scenario())
    assert asyncio.run(_sql(temp_db, "SELECT to_regclass('alembic_version')")) is None


def test_0015_downgrade_reruns_after_a_partial_failure(temp_db):
    """Downgrade 0015 drops the index first: a run that stopped right after it (index gone,
    still stamped 0015) completes on the next try."""
    _alembic(temp_db, "upgrade", "0015")
    asyncio.run(_sql(temp_db, "DROP INDEX ix_auth_events_serial_at"))  # the first step only
    _alembic(temp_db, "downgrade", "0014")
    column = (
        "SELECT count(*) FROM information_schema.columns "
        "WHERE table_name = 'install_links' AND column_name = 'renew_device_id'"
    )
    assert asyncio.run(_sql(temp_db, column)) == 0
    assert asyncio.run(_sql(temp_db, "SELECT version_num FROM alembic_version")) == "0014"
    _alembic(temp_db, "upgrade", "head")


def test_lock_wait_setting_falls_back_when_not_a_number(temp_db):
    """A non-numeric WIFI_MIGRATION_LOCK_WAIT_S warns and uses the default: the upgrade runs."""
    run = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=ROOT,
        env=_env(temp_db, WIFI_MIGRATION_LOCK_WAIT_S="soon"),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert run.returncode == 0, run.stderr
    assert "WIFI_MIGRATION_LOCK_WAIT_S is not a number of seconds" in run.stderr


def test_0020_radius_rejects_round_trip(temp_db):
    table = "SELECT count(*) FROM information_schema.tables WHERE table_name = 'radius_rejects'"
    _alembic(temp_db, "upgrade", "0020")
    assert asyncio.run(_sql(temp_db, table)) == 1
    nulls_distinct = (
        "SELECT indnullsnotdistinct FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
        "WHERE c.relname = 'uq_radius_rejects_window'"
    )
    assert asyncio.run(_sql(temp_db, nulls_distinct)) is True
    _alembic(temp_db, "downgrade", "0019")
    assert asyncio.run(_sql(temp_db, table)) == 0
    _alembic(temp_db, "upgrade", "head")
    assert asyncio.run(_sql(temp_db, table)) == 1


def test_0021_wifi_sessions_round_trip(temp_db):
    tables = (
        "SELECT count(*) FROM information_schema.tables "
        "WHERE table_name IN ('wifi_aps', 'wifi_sessions')"
    )
    col = (
        "SELECT count(*) FROM information_schema.columns "
        "WHERE table_name = 'auth_events' AND column_name = 'class_token'"
    )
    idx = (
        "SELECT count(*) FROM pg_indexes WHERE indexname IN "
        "('ix_auth_events_class_token', 'ix_wifi_sessions_open')"
    )
    _alembic(temp_db, "upgrade", "0021")
    assert asyncio.run(_sql(temp_db, tables)) == 2
    assert asyncio.run(_sql(temp_db, col)) == 1
    # 0021 no longer indexes auth_events (that is 0022, built online).
    assert asyncio.run(_sql(temp_db, idx)) == 1
    _alembic(temp_db, "upgrade", "0022")
    assert asyncio.run(_sql(temp_db, idx)) == 2
    _alembic(temp_db, "downgrade", "0021")
    assert asyncio.run(_sql(temp_db, idx)) == 1
    _alembic(temp_db, "downgrade", "0020")
    assert asyncio.run(_sql(temp_db, tables)) == 0
    assert asyncio.run(_sql(temp_db, col)) == 0
    assert asyncio.run(_sql(temp_db, idx)) == 0
    _alembic(temp_db, "upgrade", "head")
    assert asyncio.run(_sql(temp_db, tables)) == 2


def test_0022_class_token_index_is_built_online(temp_db):
    src = next(VERSIONS.glob("0022_*.py")).read_text()
    assert "autocommit_block()" in src and "postgresql_concurrently=True" in src
    assert "if_not_exists=True" in src and "_drop_if_invalid" in src
    assert "ix_auth_events_class_token" not in (VERSIONS / "0021_wifi_sessions.py").read_text()
    _alembic(temp_db, "upgrade", "0021")
    # An INVALID leftover from a failed build is rebuilt.
    asyncio.run(
        _sql(
            temp_db,
            "INSERT INTO auth_events (serial, result, at, class_token) VALUES "
            "('ab', 'accept', now(), 'x'), ('cd', 'accept', now(), 'x')",
        )
    )
    with pytest.raises(Exception, match="could not create unique index"):
        asyncio.run(
            _sql(
                temp_db,
                "CREATE UNIQUE INDEX CONCURRENTLY ix_auth_events_class_token "
                "ON auth_events (class_token)",
                autocommit=True,
            )
        )
    assert asyncio.run(_sql(temp_db, VALID.format(name="ix_auth_events_class_token"))) is False
    _alembic(temp_db, "upgrade", "head")
    assert asyncio.run(_sql(temp_db, VALID.format(name="ix_auth_events_class_token"))) is True
