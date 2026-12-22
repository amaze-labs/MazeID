"""POST /radius/reject: rejects FreeRADIUS decided before the portal, counted per window."""

import datetime as dt

import pytest
from sqlalchemy import func, select

from mazeid import radius, radius_reject
from mazeid.metrics import PREREJECTS
from mazeid.models import AuthEvent, AuthResult, RadiusBadSecret, RadiusReject
from tests.factories import make_app, make_client
from tests.test_radius import MAC, SECRET, _device, _hdr, _user

URL = "/radius/reject"
FAILURE = "eap_tls: (TLS) TLS - Alert read:fatal:unknown CA"  # radiusd_failures.txt line
NOW = dt.datetime(2026, 12, 1, 12, 3, 20, tzinfo=dt.UTC)


@pytest.fixture
def radius_settings(web_settings):
    from pydantic import SecretStr

    return web_settings.model_copy(update={"radius_shared_secret": SecretStr(SECRET)})


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    radius.bad_secret_throttle.reset()
    radius_reject.reject_throttle.reset()
    monkeypatch.setattr(radius_reject, "utcnow", lambda: NOW)
    yield
    radius.bad_secret_throttle.reset()
    radius_reject.reject_throttle.reset()


def _body(**kw):
    body = {
        "user_name": "anon",
        "mac": MAC,
        "called_station": "AA-BB-CC-00-11-22:Sample-ID",
        "nas_ip": "10.0.70.1",
        "failure": FAILURE,
    }
    body.update(kw)
    return body


async def _post(settings, session, body, headers=None):
    async with make_client(make_app(settings, session)) as c:
        return await c.post(URL, json=body, headers=_hdr() if headers is None else headers)


async def _rows(session) -> list[RadiusReject]:
    session.expire_all()
    return list((await session.scalars(select(RadiusReject).order_by(RadiusReject.id))).all())


async def test_reject_bad_secret_401_and_recorded(radius_settings, session):
    resp = await _post(radius_settings, session, _body(), headers=_hdr("wrong"))
    assert resp.status_code == 401
    session.expire_all()
    assert await session.scalar(select(func.count()).select_from(RadiusBadSecret)) == 1
    assert await _rows(session) == []


async def test_bad_body_400(radius_settings, session):
    async with make_client(make_app(radius_settings, session)) as c:
        resp = await c.post(URL, content=b"not json", headers=_hdr())
    assert resp.status_code == 400


async def test_reject_records_row(radius_settings, session):
    resp = await _post(radius_settings, session, _body())
    assert resp.status_code == 204
    (row,) = await _rows(session)
    assert row.kind == "client_rejected_server_cert"
    assert row.count == 1
    assert row.site is not None
    assert row.mac == MAC
    assert row.window_start == dt.datetime(2026, 12, 1, 12, 0, tzinfo=dt.UTC)
    assert row.first_at == NOW
    assert row.last_at == NOW


async def test_non_string_fields_are_ignored(radius_settings, session):
    resp = await _post(radius_settings, session, _body(server=5, cert_serial=["x"], site=None))
    assert resp.status_code == 204
    assert len(await _rows(session)) == 1


async def test_repeat_in_window_increments(radius_settings, session, monkeypatch):
    await _post(radius_settings, session, _body())
    later = NOW + dt.timedelta(seconds=30)
    monkeypatch.setattr(radius_reject, "utcnow", lambda: later)
    for _ in range(2):
        assert (await _post(radius_settings, session, _body())).status_code == 204
    (row,) = await _rows(session)
    assert row.count == 3
    assert row.last_at >= row.first_at
    assert row.last_at == later


async def test_new_window_new_row(radius_settings, session, monkeypatch):
    await _post(radius_settings, session, _body())
    monkeypatch.setattr(radius_reject, "utcnow", lambda: NOW + dt.timedelta(minutes=11))
    await _post(radius_settings, session, _body())
    rows = await _rows(session)
    assert len(rows) == 2
    assert rows[0].window_start != rows[1].window_start


async def test_claimed_device_resolved_case_insensitively(radius_settings, session):
    user = await _user(session)
    device = await _device(session, user)
    cn, device_id = device.cert_cn, device.id
    await session.commit()
    await _post(radius_settings, session, _body(user_name=cn.upper()))
    (row,) = await _rows(session)
    assert row.claimed_device_id == device_id


async def test_skipped_when_portal_decided(radius_settings, session):
    session.add(
        AuthEvent(
            at=NOW - dt.timedelta(seconds=5),
            serial="0a01",
            mac=MAC,
            nas_ip="10.0.70.1",
            result=AuthResult.reject,
            reason="unknown_serial",
        )
    )
    await session.commit()
    assert (await _post(radius_settings, session, _body())).status_code == 204
    assert await _rows(session) == []


async def test_old_portal_event_does_not_skip(radius_settings, session):
    session.add(
        AuthEvent(
            at=NOW - dt.timedelta(minutes=5),
            serial="0a01",
            mac=MAC,
            nas_ip="10.0.70.1",
            result=AuthResult.reject,
            reason="unknown_serial",
        )
    )
    await session.commit()
    await _post(radius_settings, session, _body())
    assert len(await _rows(session)) == 1


async def test_portal_error_recorded(radius_settings, session):
    body = _body(cert_serial="0a1b", failure="rest: Request failed: 7 - refused")
    assert (await _post(radius_settings, session, body)).status_code == 204
    (row,) = await _rows(session)
    assert row.kind == "portal_error"
    assert row.cert_serial == "0a1b"


async def test_reject_flood_is_bounded(radius_settings, session):
    for i in range(200):
        mac = f"02-aa-bb-00-{i // 256:02x}-{i % 256:02x}"
        assert (await _post(radius_settings, session, _body(mac=mac))).status_code == 204
    assert len(await _rows(session)) == 60


async def test_flood_still_counts_existing_rows(radius_settings, session):
    await _post(radius_settings, session, _body())
    for i in range(100):
        await _post(radius_settings, session, _body(mac=f"02-aa-bb-00-01-{i:02x}"))
    await _post(radius_settings, session, _body())
    first = (await _rows(session))[0]
    assert first.mac == MAC
    assert first.count == 2


async def test_reject_never_touches_devices(radius_settings, session):
    user = await _user(session)
    device = await _device(session, user)
    await session.commit()
    before = (device.last_seen_at, device.last_mac, device.revoked_at)
    await _post(radius_settings, session, _body(user_name=device.cert_cn))
    session.expire_all()
    await session.refresh(device)
    assert (device.last_seen_at, device.last_mac, device.revoked_at) == before


async def test_db_error_still_204(radius_settings, session, monkeypatch):
    async def boom():
        raise RuntimeError("db down")

    monkeypatch.setattr(session, "commit", boom)
    assert (await _post(radius_settings, session, _body())).status_code == 204


async def test_metric_counts_kind(radius_settings, session):
    site = await _post_site(radius_settings, session)
    metric = PREREJECTS.labels("client_rejected_server_cert", site)
    before = metric._value.get()
    await _post(radius_settings, session, _body(mac="02-aa-bb-00-09-09"))
    assert metric._value.get() == before + 1


async def _post_site(settings, session) -> str:
    app = make_app(settings, session)
    async with make_client(app) as c:
        await c.post(URL, json=_body(mac="02-aa-bb-00-08-08"), headers=_hdr())
    return app.state.sites[0].name


async def test_unknown_site_recorded_without_site(radius_settings, session):
    resp = await _post(radius_settings, session, _body(site="no-such-site"))
    assert resp.status_code == 204
    (row,) = await _rows(session)
    assert row.site is None


def test_throttle_window():
    t = [0.0]
    th = radius_reject.RejectThrottle(2, clock=lambda: t[0])
    assert th.allow_new() and th.allow_new()
    assert not th.allow_new()
    t[0] = 61.0
    assert th.allow_new()


async def test_nul_in_mac_nas_ip_and_station_still_records(radius_settings, session):
    resp = await _post(
        radius_settings,
        session,
        _body(
            mac="02-aa-bb\x00-cc-dd-01", nas_ip="10.0.\x0070.1", called_station="AA\x00-BB:Sample"
        ),
    )
    assert resp.status_code == 204
    (row,) = await _rows(session)
    assert row.mac == "02-aa-bb-cc-dd-01"
    assert row.nas_ip == "10.0.70.1"
    assert row.called_station == "AA-BB:Sample"


async def test_dedupe_compares_what_authorize_stored(radius_settings, session):
    session.add(
        AuthEvent(
            at=NOW - dt.timedelta(seconds=5),
            serial="0a01",
            mac=MAC,
            nas_ip="10.0.70.1",
            result=AuthResult.reject,
            reason="unknown_serial",
        )
    )
    await session.commit()
    await _post(radius_settings, session, _body(mac="  " + MAC + "\x00 "))
    assert await _rows(session) == []


async def test_dedupe_applies_when_nas_ip_is_empty(radius_settings, session):
    session.add(
        AuthEvent(
            at=NOW - dt.timedelta(seconds=5),
            serial="0a01",
            mac=MAC,
            nas_ip=None,  # authorize stores no NAS-IP as NULL
            result=AuthResult.reject,
            reason="unknown_serial",
        )
    )
    await session.commit()
    await _post(radius_settings, session, _body(nas_ip=""))
    assert await _rows(session) == []
