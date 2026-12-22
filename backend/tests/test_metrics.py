"""GET /metrics: Prometheus text format, counters, DB/cert/build gauges, no identifying labels."""

import asyncio
import datetime as dt
import uuid

import pytest
from prometheus_client import REGISTRY
from prometheus_client.parser import text_string_to_metric_families
from pydantic import SecretStr

from mazeid import metrics_scrape
from mazeid.config import Settings
from mazeid.main import create_app
from mazeid.models import AuthEvent, AuthResult, Device, InstallLink, Platform
from mazeid.services.background import BackgroundLoop
from mazeid.services.notifications import send_due_notices
from tests.factories import make_app, make_client, make_user

SECRET = "radius-test-secret"
NOW = dt.datetime.now(dt.UTC)
MAC = "02:aa:bb:cc:dd:01"


@pytest.fixture
def radius_settings(web_settings) -> Settings:
    return web_settings.model_copy(update={"radius_shared_secret": SecretStr(SECRET)})


def _parse(text: str) -> dict[tuple[str, tuple[tuple[str, str], ...]], float]:
    out = {}
    for family in text_string_to_metric_families(text):
        for s in family.samples:
            out[(s.name, tuple(sorted(s.labels.items())))] = s.value
    return out


def _v(samples, name: str, **labels: str) -> float | None:
    return samples.get((name, tuple(sorted(labels.items()))))


def _count(name: str, **labels: str) -> float:
    return REGISTRY.get_sample_value(name, labels) or 0.0


async def _scrape(settings, session):
    async with make_client(make_app(settings, session)) as c:
        return await c.get("/metrics")


async def _device(session, owner, **kw) -> Device:
    device = Device(
        owner_id=owner.id,
        name=kw.pop("name", "Telefono"),
        platform=Platform.android,
        serial=kw.pop("serial", "0a" + uuid.uuid4().hex),
        cert_cn=str(uuid.uuid4()),
        not_after=kw.pop("not_after", NOW + dt.timedelta(days=300)),
        **kw,
    )
    session.add(device)
    await session.flush()
    return device


# ---- route ------------------------------------------------------------------------------------


async def test_metrics_text_format_no_auth(web_settings, session):
    resp = await _scrape(web_settings, session)
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/plain")
    assert "set-cookie" not in resp.headers  # outside the login/session machinery
    samples = _parse(resp.text)
    assert _v(samples, "mazeid_metrics_db_up") == 1
    # Pre-created series exist at 0 before any request.
    assert (
        _v(
            samples,
            "mazeid_radius_requests_total",
            result="reject",
            reason="no_vlan",
            site="default",
        )
        is not None
    )
    assert "python_info" in resp.text  # default collectors kept
    info = [k for k in samples if k[0] == "mazeid_build_info"]
    assert len(info) == 1 and dict(info[0][1])["version"]


async def test_metrics_not_in_openapi(web_settings, session):
    async with make_client(make_app(web_settings, session)) as c:
        spec = (await c.get("/api/openapi.json")).json()
    assert "/metrics" not in spec["paths"]


# ---- radius counters --------------------------------------------------------------------------


async def test_radius_counters_move(radius_settings, session):
    user = await make_user(session, group_vlan=100, last_sync_ok_at=NOW - dt.timedelta(minutes=2))
    good = await _device(session, user)
    revoked = await _device(session, user, revoked_at=NOW - dt.timedelta(days=1))
    await session.commit()
    name = "mazeid_radius_requests_total"
    before = {
        "accept": _count(name, result="accept", reason="none", site="default"),
        "revoked": _count(name, result="reject", reason="revoked", site="default"),
        "unknown": _count(name, result="reject", reason="unknown_serial", site="default"),
        "bad_secret": _count(name, result="error", reason="bad_secret", site="unknown"),
        "bad_request": _count(name, result="error", reason="bad_request", site="unknown"),
    }
    hist_before = _count("mazeid_radius_request_duration_seconds_count")

    def body(d: Device | None) -> dict[str, str]:
        return {
            "serial": d.serial if d else "0f" + uuid.uuid4().hex,
            "cn": d.cert_cn if d else str(uuid.uuid4()),
            "mac": MAC,
        }

    hdr = {"X-Radius-Secret": SECRET}
    async with make_client(make_app(radius_settings, session)) as c:
        assert (await c.post("/radius/authorize", json=body(good), headers=hdr)).status_code == 200
        r = await c.post("/radius/authorize", json=body(revoked), headers=hdr)
        assert r.status_code == 403
        r = await c.post("/radius/authorize", json=body(revoked), headers=hdr)
        assert r.status_code == 403
        r = await c.post("/radius/authorize", json=body(None), headers=hdr)
        assert r.status_code == 403
        r = await c.post("/radius/authorize", json=body(good), headers={"X-Radius-Secret": "x"})
        assert r.status_code == 401
        r = await c.post("/radius/authorize", content=b"not json", headers=hdr)
        assert r.status_code == 400
        text = (await c.get("/metrics")).text

    assert _count(name, result="accept", reason="none", site="default") - before["accept"] == 1
    assert _count(name, result="reject", reason="revoked", site="default") - before["revoked"] == 2
    assert (
        _count(name, result="reject", reason="unknown_serial", site="default") - before["unknown"]
        == 1
    )
    assert (
        _count(name, result="error", reason="bad_secret", site="unknown") - before["bad_secret"]
        == 1
    )
    assert (
        _count(name, result="error", reason="bad_request", site="unknown") - before["bad_request"]
        == 1
    )
    assert _count("mazeid_radius_request_duration_seconds_count") - hist_before == 6
    assert 'mazeid_radius_request_duration_seconds_bucket{le="0.005"}' in text
    assert 'mazeid_radius_request_duration_seconds_bucket{le="2.0"}' in text
    # Neither the serial nor the MAC of the requests ends up anywhere in the output.
    assert good.serial not in text and revoked.serial not in text
    assert MAC not in text and MAC.replace(":", "-") not in text


# ---- DB gauges --------------------------------------------------------------------------------


async def _seed(session):
    synced = await make_user(
        session,
        username="alice-metrics",
        group_vlan=100,
        last_sync_ok_at=NOW - dt.timedelta(hours=2),
    )
    await make_user(session, username="bob-metrics", is_active=False)  # never synced
    d1 = await _device(
        session,
        synced,
        name="Phone of Alice",
        not_after=NOW + dt.timedelta(days=5),
        last_seen_at=NOW - dt.timedelta(days=1),
        last_mac=MAC,
        vlan_override=80,
    )
    await _device(
        session,
        synced,
        not_after=NOW + dt.timedelta(days=20),
        last_seen_at=NOW - dt.timedelta(days=70),
    )
    await _device(session, synced, created_at=NOW - dt.timedelta(days=90))  # never seen, old
    await _device(session, synced, revoked_at=NOW - dt.timedelta(days=1), vlan_override=107)
    await _device(session, synced, not_after=NOW - dt.timedelta(days=1))
    for kw in (
        {},
        {"used_at": NOW},
        {"revoked_at": NOW},
        {"expires_at": NOW - dt.timedelta(minutes=1)},
    ):
        session.add(
            InstallLink(
                token_hash=uuid.uuid4().hex * 2,
                owner_id=synced.id,
                created_by=synced.id,
                name="Tablet",
                expires_at=kw.pop("expires_at", NOW + dt.timedelta(hours=10)),
                **kw,
            )
        )
    for minutes, result, reason in (
        (1, AuthResult.reject, "revoked"),
        (2, AuthResult.reject, "revoked"),
        (3, AuthResult.reject, "something_new"),
        (4, AuthResult.accept, None),
        (30, AuthResult.reject, "unknown_serial"),  # outside the 15-minute window
    ):
        session.add(
            AuthEvent(
                at=NOW - dt.timedelta(minutes=minutes),
                serial=d1.serial,
                device_id=d1.id,
                mac=MAC,
                result=result,
                reason=reason,
            )
        )
    await session.commit()
    return d1


async def test_db_gauges_match_seeded_data(web_settings, session):
    d1 = await _seed(session)
    resp = await _scrape(web_settings, session)
    assert resp.status_code == 200
    s = _parse(resp.text)
    assert _v(s, "mazeid_metrics_db_up") == 1
    assert _v(s, "mazeid_devices", state="active") == 3
    assert _v(s, "mazeid_devices", state="revoked") == 1
    assert _v(s, "mazeid_devices", state="expired") == 1
    assert _v(s, "mazeid_devices_expiring", within="7d") == 1
    assert _v(s, "mazeid_devices_expiring", within="30d") == 2
    assert _v(s, "mazeid_devices_stale") == 2
    assert _v(s, "mazeid_vlan_overrides") == 1  # the revoked device's override does not count
    assert _v(s, "mazeid_users", state="active") == 1
    assert _v(s, "mazeid_users", state="inactive") == 1
    assert _v(s, "mazeid_users_never_synced") == 1
    assert _v(s, "mazeid_sync_oldest_success_timestamp_seconds") == 0  # one never synced
    assert _v(s, "mazeid_install_links_pending") == 1
    assert _v(s, "mazeid_auth_rejects_recent", reason="revoked") == 2
    assert _v(s, "mazeid_auth_rejects_recent", reason="other") == 1
    assert _v(s, "mazeid_auth_rejects_recent", reason="unknown_serial") == 0

    # No label carries a serial, MAC, username or device name.
    text = resp.text
    for secret in (d1.serial, MAC, MAC.replace(":", ""), "alice-metrics", "bob-metrics", "Alice"):
        assert secret not in text, secret
    for family in text_string_to_metric_families(text):
        if family.name.startswith("mazeid_"):
            for sample in family.samples:
                assert set(sample.labels) <= {
                    "result",
                    "reason",
                    "site",
                    "kind",
                    "status",
                    "event",
                    "state",
                    "within",
                    "cert",
                    "version",
                    "le",
                }, sample


async def test_sync_oldest_is_min_when_everyone_synced(web_settings, session):
    oldest = NOW.replace(microsecond=0) - dt.timedelta(hours=5)
    await make_user(session, last_sync_ok_at=oldest)
    await make_user(session, last_sync_ok_at=NOW - dt.timedelta(minutes=1))
    await session.commit()
    s = _parse((await _scrape(web_settings, session)).text)
    assert _v(s, "mazeid_sync_oldest_success_timestamp_seconds") == oldest.timestamp()
    assert _v(s, "mazeid_users_never_synced") == 0


async def test_db_failure_gives_db_up_0_and_200():
    s = Settings(env="dev", database_url="postgresql+asyncpg://x:x@127.0.0.1:1/x")
    async with make_client(create_app(s)) as c:
        resp = await c.get("/metrics")
    assert resp.status_code == 200
    samples = _parse(resp.text)
    assert _v(samples, "mazeid_metrics_db_up") == 0
    assert not [k for k in samples if k[0] == "mazeid_devices"]
    assert "mazeid_radius_requests_total" in resp.text  # counters still exported
    assert _v(samples, "mazeid_cert_load_ok", cert="issuing_ca") == 0  # unconfigured


async def test_db_timeout_gives_db_up_0(web_settings, session, monkeypatch):
    async def slow(*_a, **_kw):
        await asyncio.sleep(5)

    monkeypatch.setattr(metrics_scrape, "db_snapshot", slow)
    monkeypatch.setattr(metrics_scrape, "DB_TIMEOUT_S", 0.05)
    resp = await _scrape(web_settings, session)
    assert resp.status_code == 200
    assert _v(_parse(resp.text), "mazeid_metrics_db_up") == 0


# ---- certificates and build info ---------------------------------------------------------------


async def test_cert_gauges(web_settings, session, test_pki, tmp_path):
    missing = tmp_path / "nope.pem"
    settings = web_settings.model_copy(update={"root_cert_path": str(missing)})
    s = _parse((await _scrape(settings, session)).text)
    expected = test_pki["issuing"].not_valid_after_utc.timestamp()
    assert _v(s, "mazeid_cert_not_after_timestamp_seconds", cert="issuing_ca") == expected
    assert _v(s, "mazeid_cert_load_ok", cert="issuing_ca") == 1
    assert _v(s, "mazeid_cert_load_ok", cert="profile_signer") == 1
    assert _v(s, "mazeid_cert_not_after_timestamp_seconds", cert="profile_signer")
    assert _v(s, "mazeid_cert_load_ok", cert="root_ca") == 0
    assert _v(s, "mazeid_cert_not_after_timestamp_seconds", cert="root_ca") is None


def test_cert_cache_rereads_at_most_every_10_minutes(web_settings, monkeypatch):
    t = [1000.0]
    monkeypatch.setattr(metrics_scrape.time, "monotonic", lambda: t[0])
    reads = []
    real = metrics_scrape.cert_not_after
    monkeypatch.setattr(metrics_scrape, "cert_not_after", lambda p: reads.append(p) or real(p))
    cache = metrics_scrape.CertCache(web_settings)
    cache.values()
    assert len(reads) == 3
    t[0] += metrics_scrape.CERT_TTL_S - 1
    cache.values()
    assert len(reads) == 3
    t[0] += 1
    cache.values()
    assert len(reads) == 6


def test_build_version(monkeypatch):
    monkeypatch.setenv("APP_VERSION", "1.4.2")
    assert metrics_scrape.build_version() == "1.4.2"
    monkeypatch.delenv("APP_VERSION")
    assert metrics_scrape.build_version() == "0.1.0"
    monkeypatch.setattr(metrics_scrape, "_PYPROJECT", metrics_scrape.Path("/nonexistent"))
    assert metrics_scrape.build_version() == "unknown"


# ---- other counters ---------------------------------------------------------------------------


class _Sessions:
    def __init__(self, session):
        self.session = session

    def __call__(self):
        session = self.session

        class _Ctx:
            async def __aenter__(self):
                return session

            async def __aexit__(self, *exc):
                return False

        return _Ctx()


async def test_sync_cycle_counter(session, monkeypatch):
    from mazeid.services import authentik_sync

    results = iter([authentik_sync.SyncResult(1, False), authentik_sync.SyncResult(0, True)])

    async def fake_sync(*_a):
        try:
            return next(results)
        except StopIteration:
            raise RuntimeError("boom") from None

    monkeypatch.setattr(authentik_sync, "sync_once", fake_sync)
    ok0 = _count("mazeid_sync_cycles_total", result="ok")
    failed0 = _count("mazeid_sync_cycles_total", result="failed")
    loop = BackgroundLoop(_Sessions(session), object(), Settings(env="dev"))  # type: ignore[arg-type]
    for _ in range(3):
        await loop.tick()
    assert _count("mazeid_sync_cycles_total", result="ok") - ok0 == 1
    assert _count("mazeid_sync_cycles_total", result="failed") - failed0 == 2


async def test_expiry_email_counter(session, settings):
    user = await make_user(session, email="owner@example.test", group_vlan=100)
    await _device(session, user, not_after=NOW + dt.timedelta(days=3))
    await _device(session, user, not_after=NOW + dt.timedelta(days=4))
    await session.commit()
    calls = []

    async def send(msg):
        calls.append(msg)
        if len(calls) == 2:
            raise OSError("smtp down")

    s = settings.model_copy(update={"expiry_notice_days": [7, 30]})
    sent0 = _count("mazeid_expiry_emails_total", result="sent")
    failed0 = _count("mazeid_expiry_emails_total", result="failed")
    await send_due_notices(session, s, send, now=NOW)
    assert _count("mazeid_expiry_emails_total", result="sent") - sent0 == 1
    assert _count("mazeid_expiry_emails_total", result="failed") - failed0 == 1


async def test_db_timeout_cancels_a_real_query_and_recovers(session, monkeypatch):  # schema
    """A statement cancelled mid-flight on asyncpg: still 200 / db_up 0, and the next scrape on the
    same app (fresh session from the pool) reads the DB again."""
    import os
    import time

    from sqlalchemy import text

    real = metrics_scrape.db_snapshot

    async def slow(session, now):
        await session.execute(text("SELECT pg_sleep(5)"))
        return await real(session, now)

    s = Settings(env="dev", database_url=os.environ["WIFI_DATABASE_URL"])
    app = create_app(s)
    async with make_client(app) as c:
        monkeypatch.setattr(metrics_scrape, "db_snapshot", slow)
        monkeypatch.setattr(metrics_scrape, "DB_TIMEOUT_S", 0.2)
        start = time.monotonic()
        resp = await c.get("/metrics")
        assert time.monotonic() - start < 3
        assert resp.status_code == 200
        assert _v(_parse(resp.text), "mazeid_metrics_db_up") == 0
        monkeypatch.setattr(metrics_scrape, "db_snapshot", real)
        resp = await c.get("/metrics")
        assert resp.status_code == 200
        assert _v(_parse(resp.text), "mazeid_metrics_db_up") == 1


async def test_radius_site_label_precreated_and_counted(web_settings, session, tmp_path):
    import json

    from pydantic import SecretStr

    path = tmp_path / "sites.json"
    path.write_text(
        json.dumps(
            [
                {"name": "alpha", "nas_subnets": ["10.0.0.0/16"]},
                {"name": "bravo", "nas_subnets": ["10.20.0.0/16"]},
            ]
        )
    )
    settings = web_settings.model_copy(
        update={"sites_file": str(path), "radius_shared_secret": SecretStr(SECRET)}
    )
    user = await make_user(session, group_vlan=100, last_sync_ok_at=NOW - dt.timedelta(minutes=2))
    device = await _device(session, user, allowed_sites=["bravo"])
    await session.commit()
    name = "mazeid_radius_requests_total"
    before = _count(name, result="reject", reason="site_not_allowed", site="alpha")
    before_err = _count(name, result="error", reason="site_mismatch", site="unknown")
    body = {"serial": device.serial, "cn": device.cert_cn, "mac": MAC, "nas_ip": "10.0.1.1"}
    hdr = {"X-Radius-Secret": SECRET}
    async with make_client(make_app(settings, session)) as c:
        text = (await c.get("/metrics")).text
        samples = _parse(text)
        for site in ("alpha", "bravo"):
            assert _v(samples, name, result="accept", reason="none", site=site) == 0
            assert (
                _v(samples, name, result="reject", reason="site_not_allowed", site=site) is not None
            )
        assert _v(samples, name, result="error", reason="unknown_site", site="unknown") is not None
        assert (await c.post("/radius/authorize", json=body, headers=hdr)).status_code == 403
        bad = {**body, "site": "bravo"}
        assert (await c.post("/radius/authorize", json=bad, headers=hdr)).status_code == 400
    assert _count(name, result="reject", reason="site_not_allowed", site="alpha") - before == 1
    assert _count(name, result="error", reason="site_mismatch", site="unknown") - before_err == 1


async def test_active_gauge_ignores_device_being_replaced(session):
    owner = await make_user(session, username="renewer")
    new = await _device(session, owner)
    before = (await metrics_scrape.db_snapshot(session, NOW)).devices["active"]
    await _device(session, owner, replaced_by_id=new.id, grace_until=NOW + dt.timedelta(days=7))
    await session.commit()
    assert (await metrics_scrape.db_snapshot(session, NOW)).devices["active"] == before
