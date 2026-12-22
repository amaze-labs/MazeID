import datetime as dt
import json
import logging
import subprocess
import sys
import uuid
from pathlib import Path

from sqlalchemy import func, select

from mazeid.config import Settings
from mazeid.models import AuditLog, AuthEvent, AuthResult, Device, Platform
from mazeid.services import authentik_sync, background
from mazeid.services.background import BackgroundLoop, prune_auth_events, retire_superseded
from tests.factories import make_user

NOW = dt.datetime.now(dt.UTC)


def _event(age_days: float) -> AuthEvent:
    return AuthEvent(
        at=NOW - dt.timedelta(days=age_days),
        serial="ab",
        result=AuthResult.reject,
        reason="unknown_serial",
    )


async def _ages(session) -> list[int]:
    rows = (await session.execute(select(AuthEvent.at))).scalars()
    return sorted(round((NOW - at).total_seconds() / 86400) for at in rows)


async def test_prune_deletes_only_older_than_90_days_in_batches(session):
    session.add_all([_event(d) for d in (0, 1, 89, 91, 120, 365, 400)])
    await session.commit()
    n = await prune_auth_events(
        session, NOW, batch=2
    )  # 4 old rows: two full batches + an empty one
    assert n == 4
    assert await _ages(session) == [0, 1, 89]


class _Sessions:
    """sessionmaker stand-in that hands out the test session (not closed on exit)."""

    def __init__(self, session):
        self.session = session
        self.opened = 0

    def __call__(self):
        sessions = self

        class _Ctx:
            async def __aenter__(self):
                sessions.opened += 1
                return sessions.session

            async def __aexit__(self, *exc):
                return False

        return _Ctx()


async def test_loop_prunes_without_authentik_and_at_most_hourly(session):
    t = [1000.0]
    loop = BackgroundLoop(_Sessions(session), None, Settings(env="dev"), clock=lambda: t[0])
    session.add(_event(100))
    await session.commit()
    await loop.tick()  # no authentik configured: prune still runs
    assert await _ages(session) == []

    session.add(_event(100))
    await session.commit()
    t[0] += background.PRUNE_EVERY_S - 1
    await loop.tick()  # within the hour: no prune
    assert await _ages(session) == [100]
    t[0] += 1
    await loop.tick()
    assert await _ages(session) == []


async def test_prune_failure_is_logged_and_retried(session, caplog, monkeypatch):
    caplog.set_level(logging.WARNING)
    calls = []

    async def boom(sess, now, batch=background.PRUNE_BATCH):
        calls.append(now)
        raise RuntimeError("db down")

    monkeypatch.setattr(background, "prune_auth_events", boom)
    loop = BackgroundLoop(_Sessions(session), None, Settings(env="dev"), clock=lambda: 0.0)
    await loop.tick()
    await loop.tick()  # a failed prune does not count as done
    assert len(calls) == 2
    assert "auth_events prune failed: RuntimeError" in caplog.text


async def test_sync_failure_does_not_stop_prune(session, monkeypatch):
    async def sync_boom(*a, **kw):
        raise RuntimeError("sync down")

    monkeypatch.setattr(background.authentik_sync, "sync_once", sync_boom)
    loop = BackgroundLoop(_Sessions(session), object(), Settings(env="dev"))  # type: ignore[arg-type]
    session.add(_event(100))
    await session.commit()
    await loop.tick()
    assert (await session.execute(select(func.count(AuthEvent.id)))).scalar_one() == 0


async def test_background_reads_live_site_names(session, monkeypatch):
    seen: list[list[str]] = []

    async def fake_sync(sess, client, settings, site_names):
        seen.append(list(site_names))
        return authentik_sync.SyncResult(updated=0, failed=False)

    monkeypatch.setattr(background.authentik_sync, "sync_once", fake_sync)
    names = ["alpha"]
    loop = BackgroundLoop(
        _Sessions(session),
        object(),  # type: ignore[arg-type]
        Settings(env="dev"),
        site_names_fn=lambda: names,
    )
    await loop.tick()
    names.append("bravo")
    await loop.tick()
    assert seen == [["alpha"], ["alpha", "bravo"]]


async def test_tick_snapshots_groups_even_when_user_sync_fails(session, monkeypatch):
    calls: list[str] = []

    async def sync_boom(*a, **kw):
        raise RuntimeError("sync down")

    async def fake_groups(sess, client, settings):
        calls.append("groups")
        return True

    monkeypatch.setattr(background.authentik_sync, "sync_once", sync_boom)
    monkeypatch.setattr(background.authentik_sync, "sync_groups", fake_groups)
    loop = BackgroundLoop(_Sessions(session), object(), Settings(env="dev"))  # type: ignore[arg-type]
    await loop.tick()
    assert calls == ["groups"]


async def test_tick_without_authentik_skips_group_snapshot(session, monkeypatch):
    async def fake_groups(*a, **kw):
        raise AssertionError("must not run without authentik")

    monkeypatch.setattr(background.authentik_sync, "sync_groups", fake_groups)
    await BackgroundLoop(_Sessions(session), None, Settings(env="dev")).tick()


# ---- logging config (finding 8) ----------------------------------------------------------------

BACKEND = Path(__file__).resolve().parents[1]
LOG_CONFIG = BACKEND / "mazeid" / "log-config.json"


def test_log_config_structure_and_entrypoint():
    cfg = json.loads(LOG_CONFIG.read_text())
    assert cfg["disable_existing_loggers"] is False
    app = cfg["loggers"]["mazeid"]
    assert app["level"] == "INFO" and app["propagate"] is False
    assert (
        "%(name)s" in cfg["formatters"][cfg["handlers"][app["handlers"][0]]["formatter"]]["format"]
    )
    assert {"uvicorn", "uvicorn.error", "uvicorn.access"} <= set(cfg["loggers"])
    assert "root" not in cfg and "httpx" not in cfg["loggers"]  # httpx URLs carry usernames
    entrypoint = (BACKEND.parent / "docker-entrypoint.sh").read_text()
    assert "--log-config /app/mazeid/log-config.json" in entrypoint


def test_log_config_emits_app_info_with_logger_name():
    code = (
        "import json, logging, logging.config, sys;"
        f"logging.config.dictConfig(json.load(open({str(LOG_CONFIG)!r})));"
        "logging.getLogger('mazeid.radius').info('radius reject serial=ab reason=revoked');"
        "logging.getLogger('httpx').info('GET https://auth/?username=secret')"
    )
    res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert "INFO mazeid.radius: radius reject serial=ab reason=revoked" in res.stderr
    assert "username=secret" not in res.stderr + res.stdout


async def _pair(session, owner, grace):
    def dev(**kw):
        return Device(
            id=uuid.uuid4(),
            owner_id=owner.id,
            name="x",
            platform=Platform.android,
            serial=uuid.uuid4().hex,
            cert_cn=str(uuid.uuid4()),
            not_after=NOW + dt.timedelta(days=300),
            **kw,
        )

    new = dev()
    session.add(new)
    await session.flush()
    old = dev(replaced_by_id=new.id, grace_until=NOW + grace)
    session.add(old)
    await session.commit()
    return old, new


async def test_retire_superseded_revokes_only_after_grace_and_is_idempotent(session):
    from mazeid import metrics

    owner = await make_user(session)
    due, due_new = await _pair(session, owner, -dt.timedelta(hours=1))
    waiting, _ = await _pair(session, owner, dt.timedelta(days=2))
    before = metrics.DEVICE_EVENTS.labels("revoked")._value.get()
    assert await retire_superseded(session, NOW) == 1
    assert await retire_superseded(session, NOW) == 0  # the other replica's run finds nothing
    for d in (due, due_new, waiting):
        await session.refresh(d)
    assert due.revoked_at is not None and due.revoked_by is None
    assert due_new.revoked_at is None and waiting.revoked_at is None
    audit = (
        await session.execute(select(AuditLog).where(AuditLog.target == f"device:{due.id}"))
    ).scalar_one()
    assert audit.actor_id is None and audit.detail["reason"] == "superseded"
    assert metrics.DEVICE_EVENTS.labels("revoked")._value.get() == before + 1


async def test_loop_retires_superseded_with_the_prune(session):
    owner = await make_user(session)
    old, _ = await _pair(session, owner, -dt.timedelta(minutes=1))
    loop = BackgroundLoop(_Sessions(session), None, Settings(env="dev"), clock=lambda: 1000.0)
    await loop.tick()
    await session.refresh(old)
    assert old.revoked_at is not None


async def test_prune_bad_secrets_older_than_30_days_in_batches(session):
    from mazeid.models import RadiusBadSecret

    session.add_all(
        [
            RadiusBadSecret(at=NOW - dt.timedelta(days=d), source_ip="192.0.2.1")
            for d in (0, 29, 31, 60, 400)
        ]
    )
    await session.commit()
    n = await background.prune_bad_secrets(session, NOW, batch=2)
    assert n == 3
    left = (await session.execute(select(RadiusBadSecret.at))).scalars().all()
    assert sorted(round((NOW - at).total_seconds() / 86400) for at in left) == [0, 29]


async def test_loop_prunes_bad_secrets_hourly_and_independently(session, monkeypatch, caplog):
    from mazeid.models import RadiusBadSecret

    caplog.set_level(logging.WARNING)
    t = [1000.0]
    loop = BackgroundLoop(_Sessions(session), None, Settings(env="dev"), clock=lambda: t[0])
    session.add(RadiusBadSecret(at=NOW - dt.timedelta(days=40)))
    session.add(_event(100))
    await session.commit()
    await loop.tick()
    assert (await session.execute(select(func.count(RadiusBadSecret.id)))).scalar_one() == 0
    assert await _ages(session) == []

    async def boom(*a, **kw):
        raise RuntimeError("db down")

    monkeypatch.setattr(background, "prune_bad_secrets", boom)
    session.add(_event(100))
    await session.commit()
    t[0] += background.PRUNE_EVERY_S
    await loop.tick()  # the bad-secret prune failing does not stop the auth_events prune
    assert await _ages(session) == []
    assert "radius_bad_secret prune failed: RuntimeError" in caplog.text


async def test_prune_rejects_older_than_30_days(session):
    from mazeid.models import RadiusReject

    session.add_all(
        [
            RadiusReject(
                window_start=NOW - dt.timedelta(days=d),
                last_at=NOW - dt.timedelta(days=d),
                kind="other",
                mac=f"m{d}",
            )
            for d in (0, 29, 31, 60)
        ]
    )
    await session.commit()
    assert await background.prune_rejects(session, NOW, batch=1) == 2
    left = (await session.execute(select(RadiusReject.mac))).scalars().all()
    assert sorted(left) == ["m0", "m29"]


async def test_loop_prunes_rejects_independently(session, monkeypatch, caplog):
    from mazeid.models import RadiusReject

    caplog.set_level(logging.WARNING)

    async def boom(*a, **kw):
        raise RuntimeError("db down")

    monkeypatch.setattr(background, "prune_bad_secrets", boom)
    old = NOW - dt.timedelta(days=40)
    session.add(RadiusReject(window_start=old, last_at=old, kind="other"))
    await session.commit()
    loop = BackgroundLoop(_Sessions(session), None, Settings(env="dev"), clock=lambda: 1000.0)
    await loop.tick()
    assert (await session.execute(select(func.count(RadiusReject.id)))).scalar_one() == 0
    assert "radius_bad_secret prune failed" in caplog.text


async def _ap_session(session, interim, age_s, stopped=False):
    from mazeid.models import WifiAp, WifiSession

    ap = WifiAp(nas_key=uuid.uuid4().hex[:12], first_seen=NOW, last_seen=NOW, interim_s=interim)
    session.add(ap)
    await session.flush()
    last = NOW - dt.timedelta(seconds=age_s)
    s = WifiSession(
        nas_key=ap.nas_key,
        session_id=uuid.uuid4().hex[:16],
        ap_id=ap.id,
        last_update_at=last,
        stopped_at=last if stopped else None,
    )
    session.add(s)
    await session.commit()
    return s


async def test_close_lost_sessions(session):
    lost = await _ap_session(session, 100, 400)
    alive = await _ap_session(session, 100, 250)
    default = await _ap_session(session, None, 800)  # default interim 300: 800 < 900
    last = lost.last_update_at
    assert await background.close_lost_sessions(session, NOW, batch=1) == 1
    for s in (lost, alive, default):
        await session.refresh(s)
    assert lost.stopped_at == last
    assert lost.terminate_cause == "lost"
    assert alive.stopped_at is None
    assert default.stopped_at is None


async def test_prune_sessions_keeps_open(session):
    old_closed = await _ap_session(session, 100, 40 * 86400, stopped=True)
    new_closed = await _ap_session(session, 100, 5 * 86400, stopped=True)
    old_open = await _ap_session(session, 100, 40 * 86400)
    ids = (old_closed.id, new_closed.id, old_open.id)
    assert await background.prune_sessions(session, NOW, batch=1) == 1
    from mazeid.models import WifiSession

    left = (await session.execute(select(WifiSession.id))).scalars().all()
    assert ids[0] not in left and ids[1] in left and ids[2] in left


async def test_loop_closes_lost_and_prunes_sessions_independently(session, monkeypatch, caplog):
    from mazeid.models import WifiSession

    caplog.set_level(logging.WARNING)

    async def boom(*a, **kw):
        raise RuntimeError("db down")

    monkeypatch.setattr(background, "prune_rejects", boom)
    lost = await _ap_session(session, 100, 400)
    await _ap_session(session, 100, 40 * 86400, stopped=True)
    loop = BackgroundLoop(_Sessions(session), None, Settings(env="dev"), clock=lambda: 1000.0)
    await loop.tick()
    await session.refresh(lost)
    assert lost.terminate_cause == "lost"
    assert (await session.execute(select(func.count(WifiSession.id)))).scalar_one() == 1
    assert "radius_rejects prune failed" in caplog.text


async def test_close_lost_rechecks_silence_on_update(session, monkeypatch):
    """The UPDATE repeats the silence predicate: a row that an interim refreshed after the id
    subselect ran is not closed."""
    s = await _ap_session(session, 100, 400)
    real = session.execute

    async def refresh_then_run(stmt, *a, **kw):
        if getattr(stmt, "is_update", False):
            await real(
                update(WifiSession)
                .where(WifiSession.id == s.id)
                .values(last_update_at=NOW - dt.timedelta(seconds=1))
            )
        return await real(stmt, *a, **kw)

    from sqlalchemy import update

    from mazeid.models import WifiSession

    monkeypatch.setattr(session, "execute", refresh_then_run)
    assert await background.close_lost_sessions(session, NOW) == 0
    monkeypatch.undo()
    await session.refresh(s)
    assert s.stopped_at is None


async def test_close_lost_session_without_ap(session):
    from mazeid.models import WifiSession

    s = WifiSession(
        nas_key="n",
        session_id="x",
        last_update_at=NOW - dt.timedelta(seconds=2000),
    )
    session.add(s)
    await session.commit()
    assert await background.close_lost_sessions(session, NOW) == 1


async def test_close_lost_sessions_null_interim_uses_the_configured_interval(session):
    silent = await _ap_session(session, None, 20 * 60)  # > 3 x 300, < 3 x 1200
    assert await background.close_lost_sessions(session, NOW, default_interim_s=1200) == 0
    await session.refresh(silent)
    assert silent.stopped_at is None
    assert await background.close_lost_sessions(session, NOW, default_interim_s=300) == 1
    await session.refresh(silent)
    assert silent.terminate_cause == "lost"
