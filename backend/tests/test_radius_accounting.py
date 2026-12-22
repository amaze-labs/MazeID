"""POST /radius/accounting: RADIUS accounting packets become wifi_sessions and wifi_aps."""

import datetime as dt

import pytest
from sqlalchemy import func, select

from mazeid import radius, radius_accounting
from mazeid.metrics import ACCT_PACKETS
from mazeid.models import Device, WifiAp, WifiSession
from tests.factories import make_app, make_client
from tests.test_radius import AP, MAC, SECRET, _device, _hdr, _user
from tests.test_radius import _body as auth_body

URL = "/radius/accounting"
NOW = dt.datetime(2026, 12, 1, 12, 0, 0, tzinfo=dt.UTC)
NORM_MAC = "02-AA-BB-CC-DD-01"


@pytest.fixture
def radius_settings(web_settings):
    from pydantic import SecretStr

    return web_settings.model_copy(update={"radius_shared_secret": SecretStr(SECRET)})


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    radius.bad_secret_throttle.reset()
    clock = {"now": NOW}
    monkeypatch.setattr(radius_accounting, "utcnow", lambda: clock["now"])
    yield clock
    radius.bad_secret_throttle.reset()


def _body(status="Start", **kw):
    body = {
        "status": status,
        "session_id": "S1",
        "mac": MAC.upper(),
        "called_station": AP,
        "nas_ip": "10.0.70.1",
        "nas_id": "ap-sample-1",
        "framed_ip": "10.0.100.7",
    }
    body.update(kw)
    return body


async def _post(settings, session, body, headers=None):
    async with make_client(make_app(settings, session)) as c:
        return await c.post(URL, json=body, headers=_hdr() if headers is None else headers)


async def _auth(settings, session, device):
    async with make_client(make_app(settings, session)) as c:
        resp = await c.post("/radius/authorize", json=auth_body(device), headers=_hdr())
    assert resp.status_code == 200, resp.text
    return resp.json()["reply:Class"]


async def _sessions(session) -> list[WifiSession]:
    session.expire_all()
    return list((await session.scalars(select(WifiSession).order_by(WifiSession.id))).all())


async def test_start_creates_session_bound_by_class(radius_settings, session):
    user = await _user(session)
    device = await _device(session, user)
    dev_id = device.id
    await session.commit()
    token = await _auth(radius_settings, session, device)
    resp = await _post(radius_settings, session, _body(**{"class": token}, user_name="x"))
    assert resp.status_code == 204
    (row,) = await _sessions(session)
    assert row.device_id == dev_id
    assert row.bound_by == "class"
    assert row.framed_ip == "10.0.100.7"
    assert row.mac == NORM_MAC
    assert row.stopped_at is None
    assert row.last_update_at == NOW
    assert row.site is not None
    assert row.ap_id is not None


async def test_class_in_hex_form_binds(radius_settings, session):
    user = await _user(session)
    device = await _device(session, user)
    dev_id = device.id
    await session.commit()
    token = await _auth(radius_settings, session, device)
    hexed = "0x" + token.encode().hex()
    await _post(radius_settings, session, _body(**{"class": hexed}, mac="00-00-00-00-00-09"))
    (row,) = await _sessions(session)
    assert (row.device_id, row.bound_by) == (dev_id, "class")


async def test_start_binds_by_mac_without_class(radius_settings, session):
    user = await _user(session)
    device = await _device(session, user)
    dev_id = device.id
    await session.commit()
    await _auth(radius_settings, session, device)
    await _post(radius_settings, session, _body(mac="02:AA:BB:CC:DD:01"))
    (row,) = await _sessions(session)
    assert (row.device_id, row.bound_by) == (dev_id, "mac")


async def test_unknown_mac_session_unbound(radius_settings, session):
    await _post(radius_settings, session, _body(mac="00-11-22-33-44-55"))
    (row,) = await _sessions(session)
    assert (row.device_id, row.bound_by) == (None, None)


async def test_user_name_never_binds(radius_settings, session):
    user = await _user(session)
    device = await _device(session, user)
    cn = device.cert_cn
    await session.commit()
    await _post(
        radius_settings,
        session,
        _body(mac="00-11-22-33-44-55", user_name=cn, **{"class": "mazeid:nope"}),
    )
    (row,) = await _sessions(session)
    assert row.device_id is None
    assert row.user_name == cn


async def test_interim_updates_counters_and_last_update(radius_settings, session, _fresh):
    await _post(radius_settings, session, _body())
    _fresh["now"] = NOW + dt.timedelta(minutes=5)
    await _post(
        radius_settings,
        session,
        _body(
            "Interim-Update",
            session_time="300",
            input_octets="100",
            output_octets="200",
            input_gigawords="2",
            output_gigawords="1",
            framed_ip="10.0.100.8",
        ),
    )
    (row,) = await _sessions(session)
    assert row.octets_in == 2 * 2**32 + 100
    assert row.octets_out == 2**32 + 200
    assert row.session_time == 300
    assert row.framed_ip == "10.0.100.8"
    assert row.last_update_at == NOW + dt.timedelta(minutes=5)
    assert row.started_at == NOW


async def test_interim_without_start_creates_session(radius_settings, session):
    await _post(radius_settings, session, _body("Interim-Update", session_time="600"))
    (row,) = await _sessions(session)
    assert row.stopped_at is None
    assert row.started_at == NOW - dt.timedelta(seconds=600)


async def test_stop_without_start_creates_closed_session(radius_settings, session):
    await _post(radius_settings, session, _body("Stop", terminate_cause="User-Request"))
    (row,) = await _sessions(session)
    assert row.stopped_at == NOW
    assert row.terminate_cause == "User-Request"


async def test_stop_closes_open_session(radius_settings, session):
    await _post(radius_settings, session, _body())
    await _post(radius_settings, session, _body("2", terminate_cause="Idle-Timeout"))
    (row,) = await _sessions(session)
    assert row.stopped_at == NOW
    assert row.terminate_cause == "Idle-Timeout"


async def test_interim_after_stop_keeps_it_closed(radius_settings, session, _fresh):
    await _post(radius_settings, session, _body())
    await _post(radius_settings, session, _body("Stop"))
    _fresh["now"] = NOW + dt.timedelta(minutes=1)
    await _post(radius_settings, session, _body("Interim-Update", input_octets="999"))
    (row,) = await _sessions(session)
    assert row.stopped_at == NOW
    assert row.last_update_at == NOW
    assert not row.octets_in


async def test_start_after_stop_same_id_reopens(radius_settings, session, _fresh):
    await _post(radius_settings, session, _body())
    await _post(radius_settings, session, _body("Interim-Update", input_octets="50"))
    await _post(radius_settings, session, _body("Stop", terminate_cause="Lost-Carrier"))
    _fresh["now"] = NOW + dt.timedelta(hours=1)
    await _post(radius_settings, session, _body("Start"))
    (row,) = await _sessions(session)
    assert row.stopped_at is None
    assert row.terminate_cause is None
    assert row.octets_in is None
    assert row.started_at == NOW + dt.timedelta(hours=1)


async def test_accounting_on_closes_nas_sessions(radius_settings, session):
    await _post(radius_settings, session, _body(session_id="A"))
    await _post(radius_settings, session, _body(session_id="B", nas_id="ap-sample-2"))
    resp = await _post(radius_settings, session, _body("Accounting-On", session_id=""))
    assert resp.status_code == 204
    rows = {r.session_id: r for r in await _sessions(session)}
    assert rows["A"].stopped_at == NOW
    assert rows["A"].terminate_cause == "nas_reboot"
    assert rows["B"].stopped_at is None


async def test_ap_registry_learns_bssids_and_interim(radius_settings, session):
    await _post(radius_settings, session, _body(interim_interval="120"))
    await _post(
        radius_settings,
        session,
        _body(session_id="S2", called_station="aa:bb:cc:00:11:33:Sample-ID"),
    )
    await _post(radius_settings, session, _body(session_id="S3", interim_interval="5"))
    session.expire_all()
    (ap,) = (await session.scalars(select(WifiAp))).all()
    assert ap.nas_key == "ap-sample-1"
    assert ap.bssids == ["AA-BB-CC-00-11-22", "AA-BB-CC-00-11-33"]
    assert ap.interim_s == 120
    assert ap.last_acct_at == NOW


async def test_nas_key_falls_back_to_nas_ip(radius_settings, session):
    await _post(radius_settings, session, _body(nas_id=""))
    (ap,) = (await session.scalars(select(WifiAp))).all()
    assert ap.nas_key == "10.0.70.1"


async def test_bssids_capped_at_16(radius_settings, session):
    for i in range(20):
        await _post(
            radius_settings,
            session,
            _body(session_id=f"S{i}", called_station=f"AA-BB-CC-00-00-{i:02x}:Sample-ID"),
        )
    session.expire_all()
    (ap,) = (await session.scalars(select(WifiAp))).all()
    assert len(ap.bssids) == 16
    assert ap.bssids[-1] == "AA-BB-CC-00-00-13"


async def test_garbage_numbers_never_400(radius_settings, session):
    resp = await _post(
        radius_settings,
        session,
        _body(
            session_time="abc",
            input_octets="-5",
            output_octets="9" * 40,
            input_gigawords="x",
            interim_interval=7,
            mac=12,
        ),
    )
    assert resp.status_code == 204
    (row,) = await _sessions(session)
    assert row.session_time is None
    assert row.octets_in is None
    assert row.octets_out is None


async def test_unknown_status_stores_nothing(radius_settings, session):
    before = ACCT_PACKETS.labels("other")._value.get()
    resp = await _post(radius_settings, session, _body("Failed"))
    assert resp.status_code == 204
    assert await _sessions(session) == []
    assert ACCT_PACKETS.labels("other")._value.get() == before + 1


async def test_metric_counts_status(radius_settings, session):
    before = ACCT_PACKETS.labels("start")._value.get()
    await _post(radius_settings, session, _body())
    assert ACCT_PACKETS.labels("start")._value.get() == before + 1


async def test_bad_secret_401(radius_settings, session):
    resp = await _post(radius_settings, session, _body(), headers=_hdr("wrong"))
    assert resp.status_code == 401
    assert await _sessions(session) == []


async def test_garbage_body_400(radius_settings, session):
    async with make_client(make_app(radius_settings, session)) as c:
        resp = await c.post(URL, content=b"not json", headers=_hdr())
    assert resp.status_code == 400


async def test_db_error_still_204(radius_settings, session, monkeypatch):
    async def boom(*a, **k):
        raise RuntimeError("db down")

    monkeypatch.setattr(radius_accounting, "apply_accounting", boom)
    resp = await _post(radius_settings, session, _body())
    assert resp.status_code == 204
    assert await _sessions(session) == []


async def test_accounting_never_touches_devices(radius_settings, session):
    user = await _user(session)
    device = await _device(session, user)
    dev_id = device.id
    await session.commit()
    token = await _auth(radius_settings, session, device)
    session.expire_all()
    device = await session.get(Device, dev_id)
    snap = {
        c.name: getattr(device, c.name)
        for c in Device.__table__.columns  # type: ignore[attr-defined]
    }
    for status in ("Start", "Interim-Update", "Stop"):
        await _post(radius_settings, session, _body(status, **{"class": token}))
    session.expire_all()
    fresh = await session.get(Device, dev_id)
    assert {c: getattr(fresh, c) for c in snap} == snap
    assert await session.scalar(select(func.count()).select_from(Device)) == 1


async def test_nul_in_free_text_still_stores_row(radius_settings, session):
    resp = await _post(
        radius_settings,
        session,
        _body(user_name="bob\x00x", called_station=AP + "\x00", framed_ip="10.0.0.1\x00"),
    )
    assert resp.status_code == 204
    (row,) = await _sessions(session)
    assert row.user_name == "bobx"
    assert row.framed_ip == "10.0.0.1"


async def test_nul_in_session_id_resolves_to_cleaned_key(radius_settings, session):
    await _post(radius_settings, session, _body(session_id="ab\x00c", nas_id="ap\x00-1"))
    await _post(radius_settings, session, _body("Stop", session_id="abc", nas_id="ap-1"))
    (row,) = await _sessions(session)
    assert (row.session_id, row.nas_key) == ("abc", "ap-1")
    assert row.stopped_at == NOW


async def test_interim_revives_lost_session(radius_settings, session, _fresh):
    await _post(radius_settings, session, _body())
    row = (await _sessions(session))[0]
    row.stopped_at = NOW
    row.terminate_cause = "lost"
    await session.commit()
    _fresh["now"] = NOW + dt.timedelta(minutes=5)
    await _post(radius_settings, session, _body("Interim-Update", input_octets="77"))
    (row,) = await _sessions(session)
    assert row.stopped_at is None
    assert row.terminate_cause is None
    assert row.octets_in == 77
    assert row.last_update_at == NOW + dt.timedelta(minutes=5)


async def test_interim_does_not_revive_stop_or_nas_reboot(radius_settings, session, _fresh):
    await _post(radius_settings, session, _body(session_id="A"))
    await _post(radius_settings, session, _body("Stop", session_id="A"))
    await _post(radius_settings, session, _body(session_id="B"))
    await _post(radius_settings, session, _body("Accounting-On", session_id=""))
    _fresh["now"] = NOW + dt.timedelta(minutes=5)
    for sid in ("A", "B"):
        await _post(radius_settings, session, _body("Interim-Update", session_id=sid))
    rows = {r.session_id: r for r in await _sessions(session)}
    assert rows["A"].stopped_at == NOW and rows["A"].terminate_cause != "lost"
    assert rows["B"].stopped_at == NOW and rows["B"].terminate_cause == "nas_reboot"


async def test_stop_finalises_a_session_closed_as_lost(radius_settings, session, _fresh):
    await _post(radius_settings, session, _body())
    row = (await _sessions(session))[0]
    row.stopped_at = NOW
    row.terminate_cause = "lost"
    await session.commit()
    _fresh["now"] = NOW + dt.timedelta(minutes=20)
    await _post(
        radius_settings,
        session,
        _body("Stop", input_octets="99", session_time="1100", terminate_cause="User-Request"),
    )
    (row,) = await _sessions(session)
    assert row.terminate_cause == "User-Request"
    assert row.stopped_at == NOW + dt.timedelta(minutes=20)
    assert row.octets_in == 99 and row.session_time == 1100


async def test_mac_fallback_binds_a_dotted_auth_mac(radius_settings, session):
    user = await _user(session)
    device = await _device(session, user)
    dev_id = device.id
    await session.commit()
    await _auth(radius_settings, session, device)
    from mazeid.models import AuthEvent

    session.expire_all()
    for ev in (await session.scalars(select(AuthEvent))).all():
        ev.mac = "02aa.bbcc.dd01"
    await session.commit()
    await _post(radius_settings, session, _body(mac="02:AA:BB:CC:DD:01"))
    (row,) = await _sessions(session)
    assert (row.device_id, row.bound_by) == (dev_id, "mac")
