"""RADIUS data capture: timing, decision trace, reply, optional FreeRADIUS fields, bad-secret
attempts and the AP names read from the controller (for the pages, never the RADIUS path)."""

import asyncio
import datetime as dt
import logging
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine

from mazeid import radius
from mazeid.models import AuthEvent, Device, RadiusBadSecret, User
from mazeid.radius import STALE_SYNC_AFTER, decide, decide_with_trace
from mazeid.services import access_points as ap_service
from mazeid.services.omada_types import ApInfo
from tests.factories import POLICY, make_app, make_client, sample
from tests.test_radius import (
    SECRET,
    URL,
    _body,
    _device,
    _events,
    _hdr,
    _post,
    _reason,
    _user,
    _vlan,
)

ROOT = Path(__file__).parent.parent
NOW = dt.datetime.now(dt.UTC)
WRONG = "presented-WRONG-secret-7f3a"
TRACE_ORDER = [
    "unknown_serial",
    "revoked",
    "expired",
    "profile_outdated",
    "user_inactive",
    "no_wifi_group",
    "stale_sync",
    "site_not_allowed",
    "no_vlan",
]


@pytest.fixture
def radius_settings(web_settings):
    return web_settings.model_copy(update={"radius_shared_secret": SecretStr(SECRET)})


@pytest.fixture(autouse=True)
def _fresh_throttle():
    """Bad-secret throttle state is per process: every test here starts empty."""
    radius.bad_secret_throttle.reset()
    yield
    radius.bad_secret_throttle.reset()


def _client_from(app, ip: str) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=app, client=(ip, 40000))
    return httpx.AsyncClient(transport=transport, base_url="https://test")


async def _accepted_event(settings, session, **body_kw) -> AuthEvent:
    user = await _user(session)
    device = await _device(session, user)
    await session.commit()
    assert _vlan(await _post(settings, session, _body(device, **body_kw))) == "100"
    (event,) = await _events(session)
    return event


async def _bad_secret_rows(session) -> list[RadiusBadSecret]:
    session.expire_all()
    return list((await session.scalars(select(RadiusBadSecret).order_by(RadiusBadSecret.id))).all())


# ---- optional request fields --------------------------------------------------------------------


async def test_old_body_still_accepts_and_stores_nulls(radius_settings, session):
    event = await _accepted_event(radius_settings, session)
    assert (event.server, event.tls_version, event.tls_cipher, event.cert_issuer) == (
        None,
        None,
        None,
        None,
    )
    assert event.started_at is None
    assert event.portal_instance  # this pod's host name, always known
    assert len(event.portal_instance) <= 64
    # The new columns the portal fills itself are set even with today's FreeRADIUS config.
    assert event.reply == {
        "code": "accept",
        "vlan": 100,
        "session_timeout": 3600,
        "class": event.class_token,  # what the Access-Accept carried, accounting being on
        "acct_interim": 300,
    }
    assert [s["check"] for s in event.trace] == TRACE_ORDER
    assert isinstance(event.duration_ms, int) and event.duration_ms >= 0


async def test_new_fields_clipped_and_stored(radius_settings, session):
    hostile = "<script>alert(1)</script>"
    body = {
        "server": hostile + "\x00\x07\x1b[31m" + "s" * 500,
        "tls_version": "TLS\x00v1.3\n" + "v" * 500,
        "tls_cipher": "TLS_AES_256_GCM_SHA384\r\t" + "c" * 500,
        "cert_issuer": "CN=Sample Issuing CA\x7f\x85" + "i" * 500,
    }
    event = await _accepted_event(radius_settings, session, **body)
    assert event.server is not None and event.server.startswith(hostile)  # text, escaped later
    assert len(event.server) == 64
    assert event.tls_version == "TLSv1.3" + "v" * 9
    assert event.tls_cipher is not None and event.tls_cipher.startswith("TLS_AES_256_GCM_SHA384c")
    assert len(event.tls_cipher) == 64
    assert event.cert_issuer is not None and event.cert_issuer.startswith("CN=Sample Issuing CAi")
    assert len(event.cert_issuer) == 255
    for value in (event.server, event.tls_version, event.tls_cipher, event.cert_issuer):
        assert all(ord(ch) >= 0x20 and not 0x7F <= ord(ch) <= 0x9F for ch in value)


@pytest.mark.parametrize(
    "field", ["server", "tls_version", "tls_cipher", "cert_issuer", "started_at"]
)
@pytest.mark.parametrize("value", [5, 1.5, None, True, ["x"], {"a": 1}])
async def test_non_string_optional_field_is_ignored_not_rejected(
    radius_settings, session, field, value
):
    event = await _accepted_event(radius_settings, session, **{field: value})
    assert getattr(event, field) is None


@pytest.mark.parametrize("server", ["spike-radius-1", ""])
async def test_freeradius_reference_body_values_stored(radius_settings, session, server):
    """The optional values as FreeRADIUS 3.2.10 sends them with the reference body
    (radius-dev/raddb-overlay/mods-enabled/rest, captured by radius-dev/run-tests.sh):
    `$ENV{RADIUS_INSTANCE}` (empty when unset), session-state TLS-Session-Version and
    TLS-Session-Cipher-Suite, TLS-Client-Cert-Issuer in OpenSSL's one-line form, `%l.%M`
    (seconds + zero-padded microseconds)."""
    now = time.time()
    sec = int(now) - 1
    sent = f"{sec}.{int((now % 1) * 1e6):06d}"
    event = await _accepted_event(
        radius_settings,
        session,
        server=server,
        tls_version="TLS 1.2",
        tls_cipher="ECDHE-ECDSA-AES256-GCM-SHA384",
        cert_issuer="/CN=Sample Issuing CA",
        started_at=sent,
    )
    assert event.server == (server or None)
    assert (event.tls_version, event.tls_cipher, event.cert_issuer) == (
        "TLS 1.2",
        "ECDHE-ECDSA-AES256-GCM-SHA384",
        "/CN=Sample Issuing CA",
    )
    assert event.started_at is not None
    assert abs(event.started_at.timestamp() - float(sent)) < 1e-5


async def test_control_only_fields_stored_as_null(radius_settings, session):
    event = await _accepted_event(radius_settings, session, server="\x00\x01 \n", tls_version="  ")
    assert (event.server, event.tls_version) == (None, None)


async def test_started_at_in_range_stored(radius_settings, session):
    sent = time.time() - 1.25
    event = await _accepted_event(radius_settings, session, started_at=f"{sent:.3f}")
    assert event.started_at is not None
    assert abs(event.started_at.timestamp() - sent) < 0.01


async def test_started_at_as_json_number(radius_settings, session):
    sent = time.time() - 2.5
    event = await _accepted_event(radius_settings, session, started_at=sent)
    assert event.started_at is not None
    assert abs(event.started_at.timestamp() - sent) < 0.01


@pytest.mark.parametrize("value", [lambda: int(time.time()) - 120, lambda: 1e300, lambda: -1.0])
async def test_started_at_number_out_of_range_ignored(radius_settings, session, value):
    event = await _accepted_event(radius_settings, session, started_at=value())
    assert event.started_at is None


@pytest.mark.parametrize(
    "value",
    [
        lambda: str(int(time.time()) - 120),
        lambda: str(int(time.time()) + 120),
        lambda: "nan",
        lambda: "inf",
        lambda: "1e400",
        lambda: "1e9",
        lambda: "1_700_000_000",
        lambda: "-1",
        lambda: "abc",
        lambda: "",
        lambda: " ",
        lambda: "9" * 400,
        lambda: f"{time.time():.3f}x",
    ],
)
async def test_started_at_out_of_range_ignored(radius_settings, session, value):
    event = await _accepted_event(radius_settings, session, started_at=value())
    assert event.started_at is None


def test_parse_started_at_never_raises():
    now = time.time()
    assert radius.parse_started_at(f"{now:.6f}", now) is not None
    assert radius.parse_started_at(str(int(now)), now) is not None
    for raw in ("", "x", "1.", ".5", "1.2.3", "٣", "1" * 10_000, "\x00"):
        assert radius.parse_started_at(raw, now) is None


# ---- decision trace -----------------------------------------------------------------------------


def _u(**kw) -> User:
    base = {
        "is_active": True,
        "groups": ["family"],
        "group_vlan": 100,
        "site_vlans": None,
        "allowed_sites": None,
        "last_sync_ok_at": NOW,
    }
    base.update(kw)
    return User(**base)


def _d(**kw) -> Device:
    base = {
        "revoked_at": None,
        "not_after": NOW + dt.timedelta(days=1),
        "vlan_override": None,
        "allowed_sites": None,
        "replaced_by_id": None,
        "grace_until": None,
        "profile_version": 1,
    }
    base.update(kw)
    return Device(**base)


CASES = [
    ("accept", lambda: (_d(), _u(), "default", {}, True, False)),
    ("unknown", lambda: (None, None, "default", {}, True, False)),
    ("revoked", lambda: (_d(revoked_at=NOW), _u(), "default", {}, True, False)),
    (
        "grace_over",
        lambda: (
            _d(replaced_by_id=uuid.uuid4(), grace_until=NOW),
            _u(),
            "default",
            {},
            True,
            False,
        ),
    ),
    (
        "grace_on",
        lambda: (
            _d(replaced_by_id=uuid.uuid4(), grace_until=NOW + dt.timedelta(hours=1)),
            _u(),
            "default",
            {},
            True,
            False,
        ),
    ),
    ("expired", lambda: (_d(not_after=NOW), _u(), "default", {}, True, False)),
    ("outdated", lambda: (_d(), _u(), "default", {}, True, True)),
    ("inactive", lambda: (_d(), _u(is_active=False), "default", {}, True, False)),
    ("no_group", lambda: (_d(), _u(groups=[]), "default", {}, True, False)),
    ("never_synced", lambda: (_d(), _u(last_sync_ok_at=None), "default", {}, True, False)),
    (
        "stale",
        lambda: (
            _d(),
            _u(last_sync_ok_at=NOW - STALE_SYNC_AFTER - dt.timedelta(seconds=1)),
            "default",
            {},
            True,
            False,
        ),
    ),
    ("user_site", lambda: (_d(), _u(allowed_sites=["x"]), "default", {}, True, False)),
    ("device_site", lambda: (_d(allowed_sites=["x"]), _u(), "default", {}, True, False)),
    ("device_site_1site", lambda: (_d(allowed_sites=["x"]), _u(), "default", {}, False, False)),
    ("no_vlan", lambda: (_d(), _u(group_vlan=None), "default", {}, True, False)),
    ("bad_vlan", lambda: (_d(vlan_override=5000), _u(), "default", {}, True, False)),
    ("site_vlan", lambda: (_d(), _u(), "default", {"default": 130}, True, False)),
    ("override", lambda: (_d(vlan_override=120), _u(), "default", {}, True, False)),
    ("user_site_vlan", lambda: (_d(), _u(site_vlans={"default": 110}), "default", {}, True, False)),
    (
        "everything_wrong",
        lambda: (
            _d(revoked_at=NOW, not_after=NOW),
            _u(is_active=False, groups=[], last_sync_ok_at=None, group_vlan=None),
            "default",
            {},
            True,
            True,
        ),
    ),
]


@pytest.mark.parametrize(("name", "case"), CASES, ids=[c[0] for c in CASES])
def test_decide_with_trace_matches_decide(name, case):
    device, user, site, vlans, multisite, outdated = case()
    args = (device, user, NOW, POLICY, site, vlans)
    kw = {"multisite": multisite, "profile_outdated": outdated}
    decision, trace = decide_with_trace(*args, **kw)
    assert decision == decide(*args, **kw)
    assert [s["check"] for s in trace] == TRACE_ORDER
    failed = [s for s in trace if s["ok"] is False]
    if decision.accept:
        assert failed == [] and all(s["ok"] is True for s in trace)
    else:
        assert [s["check"] for s in failed] == [decision.reason]
        i = TRACE_ORDER.index(decision.reason)
        assert all(s["ok"] is True for s in trace[:i])
        assert all(s["ok"] is None and s["detail"] == {"skipped": True} for s in trace[i + 1 :])
    for step in trace:
        assert set(step) == {"check", "ok", "detail"}


def test_trace_details_are_json_native():
    import json

    for _, case in CASES:
        device, user, site, vlans, multisite, outdated = case()
        _, trace = decide_with_trace(
            device, user, NOW, POLICY, site, vlans, multisite=multisite, profile_outdated=outdated
        )
        assert json.loads(json.dumps(trace)) == trace


async def test_trace_lists_checks_until_first_failure(radius_settings, session):
    user = await _user(session, is_active=False)
    device = await _device(session, user)
    await session.commit()
    assert _reason(await _post(radius_settings, session, _body(device))) == "user_inactive"
    (event,) = await _events(session)
    by_check = {s["check"]: s for s in event.trace}
    assert [s["check"] for s in event.trace] == TRACE_ORDER
    for check in TRACE_ORDER[:4]:
        assert by_check[check]["ok"] is True
    assert by_check["user_inactive"]["ok"] is False
    for check in TRACE_ORDER[5:]:
        assert by_check[check] == {"check": check, "ok": None, "detail": {"skipped": True}}
    assert by_check["profile_outdated"]["detail"]["profile_version"] == 1


async def test_trace_failure_does_not_change_the_answer(radius_settings, session, monkeypatch):
    def boom(*a, **kw):
        raise RuntimeError("trace bug")

    monkeypatch.setattr(radius, "_trace", boom)
    event = await _accepted_event(radius_settings, session)
    assert event.trace is None
    rows = (await session.execute(text("SELECT trace IS NULL FROM auth_events"))).scalars().all()
    assert rows == [True]  # SQL NULL, not JSON null


async def test_internal_error_still_fails_closed_through_trace(
    radius_settings, session, monkeypatch
):
    def boom(*a, **kw):
        raise RuntimeError("db gone")

    user = await _user(session)
    device = await _device(session, user)
    await session.commit()
    monkeypatch.setattr(radius, "decide", boom)
    resp = await _post(radius_settings, session, _body(device))
    assert resp.status_code == 503
    assert await _events(session) == []


# ---- reply and duration -------------------------------------------------------------------------


async def test_reply_stored_for_accept_and_reject(radius_settings, session):
    user = await _user(session, group_vlan=80)
    device = await _device(session, user)
    revoked = await _device(session, user, revoked_at=NOW)
    await session.commit()
    assert _vlan(await _post(radius_settings, session, _body(device))) == "80"
    assert _reason(await _post(radius_settings, session, _body(revoked))) == "revoked"
    accept, reject = await _events(session)
    assert accept.reply == {
        "code": "accept",
        "vlan": 80,
        "session_timeout": 3600,
        "class": accept.class_token,
        "acct_interim": 300,
    }
    assert reject.reply == {"code": "reject", "reason": "revoked"}


async def test_duration_recorded(radius_settings, session, monkeypatch):
    from mazeid.services import profile_store

    real = profile_store.load_versions

    async def slow(*a, **kw):
        await asyncio.sleep(0.06)
        return await real(*a, **kw)

    monkeypatch.setattr(radius, "load_versions", slow)
    event = await _accepted_event(radius_settings, session)
    assert isinstance(event.duration_ms, int)
    assert 60 <= event.duration_ms < 5000


async def test_rejects_also_carry_duration_and_instance(radius_settings, session):
    assert _reason(await _post(radius_settings, session, _body())) == "unknown_serial"
    (event,) = await _events(session)
    assert event.duration_ms is not None and event.duration_ms >= 0
    assert event.portal_instance
    assert event.trace[0] == {"check": "unknown_serial", "ok": False, "detail": {}}


# ---- bad-secret attempts ------------------------------------------------------------------------


async def test_bad_secret_recorded_without_secret_and_response_unchanged(
    radius_settings, session, caplog
):
    caplog.set_level(logging.DEBUG)
    body = _body(server="radius-a.example")
    app = make_app(radius_settings, session)
    async with _client_from(app, "192.0.2.1") as c:
        resp = await c.post(URL, json=body, headers=_hdr(WRONG))
    async with _client_from(app, "192.0.2.2") as c:
        garbage = await c.post(URL, content=b"not json", headers=_hdr(WRONG))
    async with _client_from(app, "192.0.2.3") as c:
        missing = await c.post(URL, json=body, headers={})
    for r in (resp, garbage, missing):
        assert r.status_code == 401
        assert r.json() == {"reason": "bad_secret"}
    rows = await _bad_secret_rows(session)
    assert [(r.source_ip, r.server) for r in rows] == [
        ("192.0.2.1", "radius-a.example"),
        ("192.0.2.2", None),  # the body did not parse
        ("192.0.2.3", "radius-a.example"),
    ]
    assert all(r.at is not None for r in rows)
    assert await _events(session) == []
    dump = (
        await session.execute(text("SELECT string_agg(r::text, '|') FROM radius_bad_secret r"))
    ).scalar_one()
    assert WRONG not in dump and SECRET not in dump
    assert WRONG not in caplog.text and SECRET not in caplog.text


async def test_bad_secret_server_field_clipped(radius_settings, session):
    body = {"server": "\x00<b>" + "s" * 300}
    async with make_client(make_app(radius_settings, session)) as c:
        assert (await c.post(URL, json=body, headers=_hdr(WRONG))).status_code == 401
    (row,) = await _bad_secret_rows(session)
    assert row.server == "<b>" + "s" * 61


async def test_bad_secret_record_failure_does_not_change_401(radius_settings, session, caplog):
    caplog.set_level(logging.DEBUG)
    app = make_app(radius_settings, session)

    def boom():
        raise RuntimeError("db gone " + WRONG)  # even an exception text is never logged

    app.state.sessionmaker = boom
    async with make_client(app) as c:
        resp = await c.post(URL, json=_body(server="radius-a"), headers=_hdr(WRONG))
    assert resp.status_code == 401
    assert resp.json() == {"reason": "bad_secret"}
    assert "RuntimeError" in caplog.text
    assert WRONG not in caplog.text and "radius-a" not in caplog.text
    assert await _bad_secret_rows(session) == []


async def test_bad_secret_record_uses_its_own_session(radius_settings, session):
    """The request session is never touched for an unauthenticated caller."""
    app = make_app(radius_settings, session)
    used = []

    async def tracking_session():
        used.append(1)
        yield session

    from mazeid.db import get_session

    app.dependency_overrides[get_session] = tracking_session
    async with make_client(app) as c:
        assert (await c.post(URL, json=_body(), headers=_hdr(WRONG))).status_code == 401
    # FastAPI resolves the dependency, but nothing may be added to or committed on it.
    assert not session.new and not session.dirty
    assert len(await _bad_secret_rows(session)) == 1


def test_bad_secret_throttle_per_ip_and_global():
    now = [0.0]
    t = radius.BadSecretThrottle(window_s=60, global_max=3, max_ips=2, clock=lambda: now[0])
    assert t.allow("192.0.2.1")
    assert not t.allow("192.0.2.1")  # one per source per window
    assert t.allow("192.0.2.2")
    assert t.allow("192.0.2.3")
    assert not t.allow("192.0.2.4")  # global cap reached
    assert len(t._by_ip) == 2  # bounded: the oldest source was evicted
    now[0] = 59.9
    assert not t.allow("192.0.2.1") and not t.allow("192.0.2.5")
    now[0] = 60.0
    assert t.allow("192.0.2.1")
    assert t.allow("192.0.2.5")


async def test_bad_secret_rows_throttled_through_endpoint(radius_settings, session):
    app = make_app(radius_settings, session)
    async with _client_from(app, "192.0.2.9") as c:
        for _ in range(5):
            r = await c.post(URL, json=_body(), headers=_hdr(WRONG))
            assert (r.status_code, r.json()) == (401, {"reason": "bad_secret"})
    assert len(await _bad_secret_rows(session)) == 1  # one per source per minute
    for i in range(radius.BAD_SECRET_GLOBAL_MAX + 5):
        async with _client_from(app, f"198.51.100.{i + 1}") as c:
            assert (await c.post(URL, json=_body(), headers=_hdr(WRONG))).status_code == 401
    assert len(await _bad_secret_rows(session)) == radius.BAD_SECRET_GLOBAL_MAX  # global cap


async def test_bad_secret_oversized_body_not_buffered(radius_settings, session):
    app = make_app(radius_settings, session)
    pulled = []
    chunk = b"x" * 8192

    async def endless():
        yield b'{"server": "radius-a", "pad": "'
        for _ in range(10_000):  # ~80 MB if it were all read
            pulled.append(1)
            yield chunk

    async with _client_from(app, "192.0.2.20") as c:
        r = await c.post(URL, content=endless(), headers=_hdr(WRONG))
    assert r.status_code == 401
    cap_chunks = radius._BAD_SECRET_BODY_MAX // len(chunk) + 2
    assert len(pulled) <= cap_chunks  # the stream stopped at the cap
    (row,) = await _bad_secret_rows(session)
    assert row.server is None  # over the cap: not parsed

    big = b'{"server": "radius-b"}' + b" " * (radius._BAD_SECRET_BODY_MAX + 1)
    async with _client_from(app, "192.0.2.21") as c:
        r = await c.post(URL, content=big, headers=_hdr(WRONG))
    assert r.status_code == 401
    rows = await _bad_secret_rows(session)
    assert rows[-1].server is None and rows[-1].source_ip == "192.0.2.21"


async def test_bad_secret_slow_db_does_not_delay_401(radius_settings, session, caplog):
    caplog.set_level(logging.DEBUG)
    app = make_app(radius_settings, session)

    class _Slow:
        async def __aenter__(self):
            await asyncio.sleep(5)

        async def __aexit__(self, *exc):
            return False

    app.state.sessionmaker = _Slow
    async with _client_from(app, "192.0.2.30") as c:
        t0 = time.perf_counter()
        r = await c.post(URL, json=_body(), headers=_hdr(WRONG))
        elapsed = time.perf_counter() - t0
    assert (r.status_code, r.json()) == (401, {"reason": "bad_secret"})
    assert elapsed < radius.BAD_SECRET_TIMEOUT_S + 0.4
    assert "radius bad-secret record failed: TimeoutError" in caplog.text


# ---- access points (pages only) -----------------------------------------------------------------


def _omada_settings():
    return sample(
        omada_url="https://omada.example.test:8043",
        omada_omadac_id="OID",
        omada_site_id="SID",
        omada_client_id="cid",
        omada_client_secret="csecret",
    )


class _OmadaFake:
    def __init__(self, status=200):
        self.status = status
        self.device_calls = 0

    def handler(self, req: httpx.Request) -> httpx.Response:
        if req.url.path == "/openapi/authorize/token":
            return httpx.Response(
                200, json={"errorCode": 0, "result": {"accessToken": "t", "expiresIn": 7200}}
            )
        assert req.url.path == "/openapi/v1/OID/sites/SID/devices"
        self.device_calls += 1
        if self.status != 200:
            return httpx.Response(self.status, text="nope")
        data = [
            {"mac": "aa-bb-cc-00-11-22", "name": "AP Hall", "model": "EAP650", "type": "ap"},
            {"mac": "AA-BB-CC-00-11-33", "name": "Switch", "model": "SG2008P", "type": "switch"},
        ]
        return httpx.Response(200, json={"errorCode": 0, "result": {"totalRows": 2, "data": data}})


UNIFI_SITE = "88f7af54-98f8-306a-a1c7-c9349722b1f6"


def _unifi_handler(req: httpx.Request) -> httpx.Response:
    path = req.url.path
    if path.endswith("/v1/sites"):
        sites = [{"id": UNIFI_SITE, "internalReference": "default", "name": "Default"}]
        return httpx.Response(200, json={"data": sites, "totalCount": 1})
    assert path.endswith(f"/v1/sites/{UNIFI_SITE}/devices")
    data = [
        {
            "id": str(uuid.uuid4()),
            "name": "U7 Pro",
            "model": "U7PRO",
            "macAddress": "02:aa:bb:00:01:ca",
            "ipAddress": "192.168.1.55",
            "state": "ONLINE",
            "features": ["accessPoint"],
            "interfaces": ["radios"],
        },
        {
            "id": str(uuid.uuid4()),
            "name": "Gateway",
            "model": "UCG",
            "macAddress": "02:aa:bb:00:01:cb",
            "ipAddress": "192.168.1.1",
            "state": "ONLINE",
            "features": ["gateway", "switching"],
            "interfaces": ["ports"],
        },
    ]
    return httpx.Response(200, json={"data": data, "totalCount": 2})


async def test_access_points_cached_and_empty_when_unconfigured():
    ap_service.clear_cache()
    assert await ap_service.access_points(sample()) == {}

    fake = _OmadaFake()
    now = [1000.0]
    s = _omada_settings()
    async with httpx.AsyncClient(transport=httpx.MockTransport(fake.handler)) as http:
        first = await ap_service.access_points(s, http=http, clock=lambda: now[0])
        assert first == {"AA-BB-CC-00-11-22": ApInfo("AP Hall", "EAP650", None, None)}
        now[0] += 299
        assert await ap_service.access_points(s, http=http, clock=lambda: now[0]) == first
        assert fake.device_calls == 1  # cached for 5 minutes
        now[0] += 2
        assert await ap_service.access_points(s, http=http, clock=lambda: now[0]) == first
        snap = ap_service.snapshot(s)
        assert snap is not None and snap.task is not None  # stale: refreshed behind the page
        await snap.task
        assert fake.device_calls == 2

    ap_service.clear_cache()
    failing = _OmadaFake(status=500)
    async with httpx.AsyncClient(transport=httpx.MockTransport(failing.handler)) as http:
        assert await ap_service.access_points(s, http=http, clock=lambda: 0.0) == {}

    ap_service.clear_cache()
    u = sample(ip_lookup="unifi", unifi_url="https://192.168.1.1", unifi_api_key="k")
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(_unifi_handler),
        base_url="https://192.168.1.1/proxy/network/integration",
    ) as http:
        got = await ap_service.access_points(u, http=http, clock=lambda: 0.0)
    assert got == {"02-AA-BB-00-01-CA": ApInfo("U7 Pro", "U7PRO", None, None)}
    ap_service.clear_cache()


async def test_access_points_failure_keeps_the_last_good_list():
    ap_service.clear_cache()
    s = _omada_settings()
    now = [1000.0]
    ok = _OmadaFake()
    async with httpx.AsyncClient(transport=httpx.MockTransport(ok.handler)) as http:
        first = await ap_service.access_points(s, http=http, clock=lambda: now[0])
    assert first
    now[0] += ap_service.CACHE_TTL_S + 1  # expired: the next call fetches, and fails
    failing = _OmadaFake(status=500)
    async with httpx.AsyncClient(transport=httpx.MockTransport(failing.handler)) as http:
        assert await ap_service.access_points(s, http=http, clock=lambda: now[0]) == first
        calls = failing.device_calls
        now[0] += 30  # within FAILURE_TTL_S: no new fetch, still the stale list
        assert await ap_service.access_points(s, http=http, clock=lambda: now[0]) == first
        assert failing.device_calls == calls
    ap_service.clear_cache()


async def test_access_points_failure_logs_no_body(caplog):
    ap_service.clear_cache()
    caplog.set_level(logging.DEBUG)

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/openapi/authorize/token":
            return httpx.Response(
                200, json={"errorCode": 0, "result": {"accessToken": "t", "expiresIn": 7200}}
            )
        return httpx.Response(200, json={"errorCode": -1, "msg": "SECRET-PSK-in-body"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        got = await ap_service.access_points(_omada_settings(), http=http, clock=lambda: 0.0)
    assert got == {}
    assert "SECRET-PSK-in-body" not in caplog.text and "csecret" not in caplog.text
    ap_service.clear_cache()


def test_access_points_not_on_the_radius_path():
    import inspect

    src = inspect.getsource(radius)
    assert "access_points" not in src


# ---- migration ----------------------------------------------------------------------------------


def _alembic(url: str, *args: str) -> None:
    env = {**os.environ, "WIFI_DATABASE_URL": url, "WIFI_ENV": "dev"}
    subprocess.run(
        [sys.executable, "-m", "alembic", *args], cwd=ROOT, env=env, check=True, capture_output=True
    )


async def _scalar(url: str, sql: str):
    engine = create_async_engine(url)
    try:
        async with engine.begin() as conn:
            return (await conn.execute(text(sql))).scalar()
    finally:
        await engine.dispose()


def test_migration_0013_round_trips_with_data():
    base = make_url(os.environ["WIFI_DATABASE_URL"])
    name = "mazeid_migration_test_0013"
    url = base.set(database=name).render_as_string(hide_password=False)

    async def admin(sql: str) -> None:
        engine = create_async_engine(base, isolation_level="AUTOCOMMIT")
        try:
            async with engine.connect() as conn:
                await conn.execute(text(sql))
        finally:
            await engine.dispose()

    insert_event = (
        "INSERT INTO auth_events (serial, result, reason, site) "
        "VALUES ('0a', 'reject', 'unknown_serial', 'default') RETURNING 1"
    )
    asyncio.run(admin(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
    asyncio.run(admin(f"CREATE DATABASE {name}"))
    try:
        _alembic(url, "upgrade", "0012")
        asyncio.run(_scalar(url, insert_event))
        _alembic(url, "upgrade", "0013")
        assert asyncio.run(_scalar(url, "SELECT count(*) FROM auth_events")) == 1
        row = "SELECT (trace IS NULL AND reply IS NULL AND duration_ms IS NULL) FROM auth_events"
        assert asyncio.run(_scalar(url, row)) is True
        assert asyncio.run(_scalar(url, "SELECT count(*) FROM radius_bad_secret")) == 0
        asyncio.run(
            _scalar(
                url, "INSERT INTO radius_bad_secret (source_ip) VALUES ('192.0.2.1') RETURNING 1"
            )
        )
        _alembic(url, "downgrade", "0012")
        assert asyncio.run(_scalar(url, "SELECT to_regclass('radius_bad_secret')")) is None
        assert asyncio.run(_scalar(url, "SELECT count(*) FROM auth_events")) == 1
        _alembic(url, "upgrade", "head")
        assert asyncio.run(_scalar(url, "SELECT count(*) FROM auth_events")) == 1
    finally:
        asyncio.run(admin(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
