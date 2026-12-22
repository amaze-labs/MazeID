"""POST /radius/authorize: the revocation gate FreeRADIUS calls on every EAP-TLS join."""

import datetime as dt
import json
import statistics
import time
import uuid

import pytest
from pydantic import SecretStr
from sqlalchemy import func, select

from mazeid.config import Settings
from mazeid.models import (
    AuditLog,
    AuthEvent,
    AuthResult,
    Device,
    DeviceSiteVlan,
    Platform,
    User,
)
from mazeid.radius import STALE_SYNC_AFTER, decide, normalize_serial
from mazeid.services import site_store
from mazeid.sites import load_site_seeds
from tests.factories import POLICY, make_app, make_client, make_user

SECRET = "radius-test-secret"
URL = "/radius/authorize"
NOW = dt.datetime.now(dt.UTC)
MAC = "02-aa-bb-cc-dd-01"
AP = "AA-BB-CC-00-11-22:Sample-ID"


@pytest.fixture
def radius_settings(web_settings) -> Settings:
    return web_settings.model_copy(update={"radius_shared_secret": SecretStr(SECRET)})


def _hdr(secret: str | None = SECRET) -> dict[str, bytes]:
    return {} if secret is None else {"X-Radius-Secret": secret.encode()}


def _body(device: Device | None = None, **kw) -> dict[str, str]:
    body = {
        "serial": device.serial if device else "0f" + uuid.uuid4().hex,
        "cn": device.cert_cn if device else str(uuid.uuid4()),
        "mac": MAC,
        "called_station": AP,
        "nas_ip": "10.0.70.1",
    }
    body.update(kw)
    return body


async def _user(session, groups=("family",), group_vlan=100, **kw):
    kw.setdefault("last_sync_ok_at", NOW - dt.timedelta(minutes=2))
    return await make_user(session, groups=groups, group_vlan=group_vlan, **kw)


async def _device(session, owner, serial=None, **kw) -> Device:
    device = Device(
        owner_id=owner.id,
        name="Telefono",
        platform=Platform.android,
        serial=serial or "0a" + uuid.uuid4().hex,
        cert_cn=str(uuid.uuid4()),
        not_after=kw.pop("not_after", NOW + dt.timedelta(days=300)),
        **kw,
    )
    session.add(device)
    await session.flush()
    return device


async def _post(settings, session, body, headers=None):
    async with make_client(make_app(settings, session)) as c:
        return await c.post(URL, json=body, headers=_hdr() if headers is None else headers)


def _vlan(resp, accounting: bool = True) -> str:
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["reply:Tunnel-Type"] == "VLAN"
    assert data["reply:Tunnel-Medium-Type"] == "IEEE-802"
    assert data["reply:Session-Timeout"] == "3600"  # a string like the others
    expected = {
        "reply:Tunnel-Type",
        "reply:Tunnel-Medium-Type",
        "reply:Tunnel-Private-Group-Id",
        "reply:Session-Timeout",
    }
    if accounting:
        expected |= {"reply:Class", "reply:Acct-Interim-Interval"}
    assert set(data) == expected
    return data["reply:Tunnel-Private-Group-Id"]


def _reason(resp) -> str:
    assert resp.status_code == 403, resp.text
    return resp.json()["reason"]


async def _events(session) -> list[AuthEvent]:
    session.expire_all()
    return list((await session.scalars(select(AuthEvent).order_by(AuthEvent.id))).all())


# ---- Class / Acct-Interim-Interval ---------------------------------------------------------------


async def test_accept_carries_class_and_interim(radius_settings, session):
    user = await _user(session)
    device = await _device(session, user)
    resp = await _post(radius_settings, session, _body(device))
    _vlan(resp)
    data = resp.json()
    assert data["reply:Class"].startswith("mazeid:")
    assert data["reply:Acct-Interim-Interval"] == "300"
    (event,) = await _events(session)
    assert event.class_token == data["reply:Class"]


async def test_accounting_off_reply_unchanged(radius_settings, session):
    off = radius_settings.model_copy(update={"accounting": False})
    user = await _user(session)
    device = await _device(session, user)
    _vlan(await _post(off, session, _body(device)), accounting=False)
    (event,) = await _events(session)
    assert event.class_token is None
    assert event.reply == {"code": "accept", "vlan": 100, "session_timeout": 3600}


async def test_class_token_unique_per_accept(radius_settings, session):
    user = await _user(session)
    device = await _device(session, user)
    tokens = {
        (await _post(radius_settings, session, _body(device))).json()["reply:Class"]
        for _ in range(3)
    }
    assert len(tokens) == 3
    assert all(len(t) <= 40 for t in tokens)


async def test_reject_has_no_class_token(radius_settings, session):
    resp = await _post(radius_settings, session, _body())
    assert resp.status_code == 403
    (event,) = await _events(session)
    assert event.class_token is None


# ---- secret -------------------------------------------------------------------------------------


@pytest.mark.parametrize("secret", [None, "", "wrong", SECRET + "x", "àèì"])
async def test_bad_secret(radius_settings, session, secret):
    user = await _user(session)
    device = await _device(session, user)
    await session.commit()
    resp = await _post(radius_settings, session, _body(device), headers=_hdr(secret))
    assert resp.status_code == 401
    assert "reply:Tunnel-Private-Group-Id" not in resp.text
    assert await _events(session) == []  # nothing recorded before authentication


async def test_bad_secret_checked_before_body(radius_settings, session):
    async with make_client(make_app(radius_settings, session)) as c:
        resp = await c.post(URL, content=b"not json", headers=_hdr("wrong"))
    assert resp.status_code == 401


async def test_empty_configured_secret_rejects_everything(web_settings, session):
    assert web_settings.radius_shared_secret.get_secret_value() == ""
    user = await _user(session)
    device = await _device(session, user)
    await session.commit()
    for headers in ({}, _hdr("")):
        resp = await _post(web_settings, session, _body(device), headers=headers)
        assert resp.status_code == 401


def test_secret_compared_in_constant_time():
    import inspect

    from mazeid import radius

    assert "compare_digest" in inspect.getsource(radius)


# ---- accept -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("groups", "group_vlan", "expected"),
    [(("family",), 100, "100"), (("wifi-guest",), 80, "80"), (("wifi-admin",), 100, "100")],
)
async def test_accept_group_vlan(radius_settings, session, groups, group_vlan, expected):
    user = await _user(session, groups=groups, group_vlan=group_vlan)
    device = await _device(session, user)
    await session.commit()
    resp = await _post(radius_settings, session, _body(device))
    assert _vlan(resp) == expected
    assert "set-cookie" not in resp.headers  # never touches the login session


async def test_override_wins(radius_settings, session):
    user = await _user(session, groups=("family",), group_vlan=100)
    device = await _device(session, user, vlan_override=107)
    await session.commit()
    assert _vlan(await _post(radius_settings, session, _body(device))) == "107"


async def test_override_without_group_vlan(radius_settings, session):
    user = await _user(session, group_vlan=None)
    device = await _device(session, user, vlan_override=80)
    await session.commit()
    assert _vlan(await _post(radius_settings, session, _body(device))) == "80"


async def test_accept_with_fresh_session_loads_owner(radius_settings, session):
    """Production has one session per request: nothing may come from the identity map."""
    user = await _user(session)
    device = await _device(session, user)
    await session.commit()
    body = _body(device)
    session.expunge_all()
    assert _vlan(await _post(radius_settings, session, body)) == "100"


# ---- reject -------------------------------------------------------------------------------------


async def test_unknown_serial_rejected(radius_settings, session):
    user = await _user(session)
    await _device(session, user)
    await session.commit()
    assert _reason(await _post(radius_settings, session, _body())) == "unknown_serial"


async def test_cn_mismatch_rejected_as_unknown(radius_settings, session):
    user = await _user(session)
    device = await _device(session, user)
    other = await _device(session, user)
    await session.commit()
    resp = await _post(radius_settings, session, _body(device, cn=other.cert_cn))
    assert _reason(resp) == "unknown_serial"
    (event,) = await _events(session)
    assert event.device_id is None
    assert event.result == AuthResult.reject
    await session.refresh(device)
    assert device.last_seen_at is None


async def test_revoked_device_rejected(radius_settings, session):
    user = await _user(session)
    device = await _device(session, user, revoked_at=NOW - dt.timedelta(minutes=1))
    await session.commit()
    assert _reason(await _post(radius_settings, session, _body(device))) == "revoked"


async def test_expired_rejected(radius_settings, session):
    user = await _user(session)
    device = await _device(session, user, not_after=NOW - dt.timedelta(seconds=1))
    await session.commit()
    assert _reason(await _post(radius_settings, session, _body(device))) == "expired"


async def test_inactive_user_rejected(radius_settings, session):
    user = await _user(session, is_active=False)
    device = await _device(session, user)
    await session.commit()
    assert _reason(await _post(radius_settings, session, _body(device))) == "user_inactive"


@pytest.mark.parametrize("groups", [(), ("staff", "Family"), ("wifi-guests",)])
async def test_removed_from_groups_rejected(radius_settings, session, groups):
    user = await _user(session, groups=groups)
    device = await _device(session, user)
    await session.commit()
    assert _reason(await _post(radius_settings, session, _body(device))) == "no_wifi_group"


@pytest.mark.parametrize("last_sync", [None, NOW - STALE_SYNC_AFTER - dt.timedelta(minutes=1)])
async def test_stale_sync_rejected(radius_settings, session, last_sync):
    user = await _user(session, last_sync_ok_at=last_sync)
    device = await _device(session, user)
    await session.commit()
    assert _reason(await _post(radius_settings, session, _body(device))) == "stale_sync"


async def test_no_vlan_rejected(radius_settings, session):
    user = await _user(session, group_vlan=None)
    device = await _device(session, user)
    await session.commit()
    assert _reason(await _post(radius_settings, session, _body(device))) == "no_vlan"


@pytest.mark.parametrize("serial", ["", "zz", "0x", "0" * 200, "12 34"])
async def test_malformed_serial_rejected(radius_settings, session, serial):
    resp = await _post(radius_settings, session, _body(serial=serial))
    assert _reason(resp) == "unknown_serial"
    (event,) = await _events(session)
    assert len(event.serial) <= 64


@pytest.mark.parametrize(
    "body",
    [
        b"not json",
        b"[]",
        b'{"cn": "x"}',
        b'{"serial": 12, "cn": "x"}',
        b'{"serial": "0a", "cn": null}',
    ],
)
async def test_bad_body_is_not_200(radius_settings, session, body):
    async with make_client(make_app(radius_settings, session)) as c:
        resp = await c.post(URL, content=body, headers=_hdr())
    assert resp.status_code == 400


async def test_internal_error_fails_closed(radius_settings, session, monkeypatch):
    from mazeid import radius

    user = await _user(session)
    device = await _device(session, user)
    await session.commit()

    def boom(*a, **kw):
        raise RuntimeError("db gone")

    monkeypatch.setattr(radius, "decide", boom)
    resp = await _post(radius_settings, session, _body(device))
    assert resp.status_code >= 500
    assert "Tunnel" not in resp.text


async def test_commit_failure_fails_closed(radius_settings, session, monkeypatch):
    user = await _user(session)
    device = await _device(session, user)
    await session.commit()
    # Sites already imported, so the failing commit is the decision's, not the first import's.
    await site_store.import_if_empty(session, load_site_seeds(radius_settings))

    async def boom():
        raise RuntimeError("commit failed")

    monkeypatch.setattr(session, "commit", boom)
    resp = await _post(radius_settings, session, _body(device))
    assert resp.status_code >= 500
    assert "Tunnel" not in resp.text


# ---- decide() order -----------------------------------------------------------------------------


def test_decide_order():

    def u(**kw):
        base = {
            "is_active": True,
            "groups": ["family"],
            "group_vlan": 100,
            "last_sync_ok_at": NOW,
        }
        base.update(kw)
        return User(**base)

    def d(**kw):
        base = {"revoked_at": None, "not_after": NOW + dt.timedelta(days=1), "vlan_override": None}
        base.update(kw)
        return Device(**base)

    worst_user = u(is_active=False, groups=[], last_sync_ok_at=None, group_vlan=None)
    assert decide(None, None, NOW, POLICY, "default", {}).reason == "unknown_serial"
    assert (
        decide(d(revoked_at=NOW, not_after=NOW), worst_user, NOW, POLICY, "default", {}).reason
        == "revoked"
    )
    assert decide(d(not_after=NOW), worst_user, NOW, POLICY, "default", {}).reason == "expired"
    assert decide(d(), worst_user, NOW, POLICY, "default", {}).reason == "user_inactive"
    assert decide(
        d(), u(groups=[], last_sync_ok_at=None, group_vlan=None), NOW, POLICY, "default", {}
    ).reason == ("no_wifi_group")
    assert (
        decide(d(), u(last_sync_ok_at=None, group_vlan=None), NOW, POLICY, "default", {}).reason
        == "stale_sync"
    )
    assert decide(d(), u(group_vlan=None), NOW, POLICY, "default", {}).reason == "no_vlan"
    ok = decide(d(), u(), NOW, POLICY, "default", {})
    assert (ok.accept, ok.vlan, ok.reason) == (True, 100, None)
    assert (
        decide(d(vlan_override=0), u(), NOW, POLICY, "default", {}).reason == "no_vlan"
    )  # not a valid VLAN id
    assert decide(
        d(), u(last_sync_ok_at=NOW - STALE_SYNC_AFTER), NOW, POLICY, "default", {}
    ).accept  # boundary: 24 h ok


# ---- serial normalisation -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "stored"),
    [
        ("0a1b2c3d4e5f60718293a4b5c6d7e8f1", "0a1b2c3d4e5f60718293a4b5c6d7e8f1"),
        ("0A:1B:2C:3D:4E:5F:60:71:82:93:A4:B5:C6:D7:E8:F1", "0a1b2c3d4e5f60718293a4b5c6d7e8f1"),
        ("0x0A1B2C3D4E5F60718293A4B5C6D7E8F1", "0a1b2c3d4e5f60718293a4b5c6d7e8f1"),
        ("a1b2c3d4e5f60718293a4b5c6d7e8f1", "0a1b2c3d4e5f60718293a4b5c6d7e8f1"),  # odd length
        ("000a1b2c3d4e5f60718293a4b5c6d7e8f1", "0a1b2c3d4e5f60718293a4b5c6d7e8f1"),  # DER pad
        (" 8f:00 ", "8f00"),
    ],
)
def test_normalize_serial(raw, stored):
    assert normalize_serial(raw) == stored


@pytest.mark.parametrize("raw", ["", "0x", "zz", "12 34", "0" * 200, "-1"])
def test_normalize_serial_invalid(raw):
    assert normalize_serial(raw) is None


@pytest.mark.parametrize(
    "sent",
    [
        "0A:1B:2C:3D:4E:5F:60:71:82:93:A4:B5:C6:D7:E8:F1",
        "0a1b2c3d4e5f60718293a4b5c6d7e8f1",
        "0X0A1B2C3D4E5F60718293A4B5C6D7E8F1",
    ],
)
async def test_serial_normalisation(radius_settings, session, sent):
    from mazeid.pki import serial_to_hex

    stored = serial_to_hex(0x0A1B2C3D4E5F60718293A4B5C6D7E8F1)
    assert stored == "0a1b2c3d4e5f60718293a4b5c6d7e8f1"  # leading zero nibble kept, as FreeRADIUS
    user = await _user(session)
    device = await _device(session, user, serial=stored)
    await session.commit()
    assert _vlan(await _post(radius_settings, session, _body(device, serial=sent))) == "100"


# ---- audit trail --------------------------------------------------------------------------------


async def test_records_auth_event_and_last_seen(radius_settings, session):
    user = await _user(session)
    device = await _device(session, user)
    revoked = await _device(session, user, revoked_at=NOW)
    await session.commit()
    device_id, revoked_id, serial = device.id, revoked.id, device.serial

    before = dt.datetime.now(dt.UTC)
    assert _vlan(await _post(radius_settings, session, _body(device))) == "100"
    _reason(await _post(radius_settings, session, _body(revoked, mac="", called_station="")))
    unknown = _body()
    _reason(await _post(radius_settings, session, unknown))

    accept, rej, unk = await _events(session)
    assert (accept.result, accept.reason, accept.vlan) == (AuthResult.accept, None, 100)
    assert accept.device_id == device_id
    assert accept.serial == serial
    assert (accept.mac, accept.called_station, accept.nas_ip) == (MAC, AP, "10.0.70.1")
    assert accept.at >= before

    assert (rej.result, rej.reason, rej.vlan, rej.device_id) == (
        AuthResult.reject,
        "revoked",
        None,
        revoked_id,
    )
    assert (rej.mac, rej.called_station) == (None, None)

    assert (unk.result, unk.reason, unk.device_id) == (AuthResult.reject, "unknown_serial", None)
    assert unk.serial == unknown["serial"]

    await session.refresh(device)
    await session.refresh(revoked)
    assert device.last_seen_at is not None and device.last_seen_at >= before
    assert device.last_mac == "02-AA-BB-CC-DD-01"  # normalised like the admin IP lookup
    assert device.last_ap == AP
    assert revoked.last_seen_at is None and revoked.last_mac is None


async def test_long_fields_truncated_not_failed(radius_settings, session):
    user = await _user(session)
    device = await _device(session, user)
    await session.commit()
    body = _body(device, mac="m" * 500, called_station="c" * 500, nas_ip="n" * 500)
    assert _vlan(await _post(radius_settings, session, body)) == "100"
    (event,) = await _events(session)
    assert (len(event.mac or ""), len(event.called_station or ""), len(event.nas_ip or "")) == (
        32,
        64,
        64,
    )


async def test_no_login_session_needed(radius_settings, session):
    """Reachable without a cookie and never redirected into the browser login flow."""
    user = await _user(session)
    device = await _device(session, user)
    await session.commit()
    async with make_client(make_app(radius_settings, session)) as c:
        resp = await c.post(URL, json=_body(device), headers=_hdr(), follow_redirects=False)
        get = await c.get(URL, headers=_hdr(), follow_redirects=False)
    assert resp.status_code == 200
    assert get.status_code == 405
    assert "set-cookie" not in resp.headers


# ---- latency ------------------------------------------------------------------------------------


async def test_latency(radius_settings, session):
    user = await _user(session)
    device = await _device(session, user)
    await session.commit()
    body = _body(device)
    timings = []
    async with make_client(make_app(radius_settings, session)) as c:
        for _ in range(200):
            t0 = time.perf_counter()
            resp = await c.post(URL, json=body, headers=_hdr())
            timings.append(time.perf_counter() - t0)
            assert resp.status_code == 200
    p95 = statistics.quantiles(timings, n=100)[94]
    print(f"radius authorize p95 {p95 * 1000:.1f} ms")
    assert p95 < 0.050, f"p95 {p95 * 1000:.1f} ms"
    count = await session.scalar(select(func.count()).select_from(AuthEvent))
    assert count == 200


# ---- sites --------------------------------------------------------------------------------------

AZ_NAS = "10.0.70.1"
CE_NAS = "10.20.70.1"


@pytest.fixture
def multi_settings(radius_settings, tmp_path) -> Settings:
    path = tmp_path / "sites.json"
    path.write_text(
        json.dumps(
            [
                {"name": "alpha", "nas_subnets": ["10.0.0.0/16"]},
                {"name": "bravo", "nas_subnets": ["10.20.0.0/16"]},
            ]
        )
    )
    return radius_settings.model_copy(update={"sites_file": str(path)})


async def test_missing_site_is_default_site(radius_settings, session):
    user = await _user(session)
    device = await _device(session, user)
    await session.commit()
    assert _vlan(await _post(radius_settings, session, _body(device))) == "100"
    (event,) = await _events(session)
    assert event.site == "default"
    await session.refresh(device)
    assert device.last_site == "default"


async def test_site_mismatch_is_400_without_event(multi_settings, session):
    user = await _user(session)
    device = await _device(session, user)
    await session.commit()
    resp = await _post(multi_settings, session, _body(device, site="bravo", nas_ip=AZ_NAS))
    assert resp.status_code == 400
    assert resp.json() == {"reason": "site_mismatch"}
    assert await _events(session) == []
    await session.refresh(device)
    assert device.last_site is None and device.last_seen_at is None


async def test_unknown_site_is_400_without_event(multi_settings, session):
    user = await _user(session)
    device = await _device(session, user)
    await session.commit()
    resp = await _post(multi_settings, session, _body(device, site="nowhere"))
    assert (resp.status_code, resp.json()) == (400, {"reason": "unknown_site"})
    assert await _events(session) == []


async def test_unnamed_request_routed_by_subnet(multi_settings, session):
    user = await _user(session)
    device = await _device(session, user)
    await session.commit()
    assert _vlan(await _post(multi_settings, session, _body(device, nas_ip=CE_NAS)))
    (event,) = await _events(session)
    assert event.site == "bravo"


async def test_site_accepted_and_recorded(multi_settings, session):
    user = await _user(session)
    device = await _device(session, user)
    await session.commit()
    assert _vlan(await _post(multi_settings, session, _body(device, site="Bravo", nas_ip=CE_NAS)))
    (event,) = await _events(session)
    assert event.site == "bravo"
    await session.refresh(device)
    assert device.last_site == "bravo"


async def test_user_allowed_sites_rejects_other_site(multi_settings, session):
    user = await _user(session, allowed_sites=["alpha"])
    device = await _device(session, user)
    await session.commit()
    resp = await _post(multi_settings, session, _body(device, site="bravo", nas_ip=CE_NAS))
    assert _reason(resp) == "site_not_allowed"
    (event,) = await _events(session)
    assert (event.result, event.reason, event.site) == (
        AuthResult.reject,
        "site_not_allowed",
        "bravo",
    )
    await session.refresh(device)
    assert device.last_site is None and device.last_seen_at is None  # a reject does not move it
    assert _vlan(await _post(multi_settings, session, _body(device, site="alpha")))
    await session.refresh(device)
    assert device.last_site == "alpha"
    again = await _post(multi_settings, session, _body(device, site="bravo", nas_ip=CE_NAS))
    assert _reason(again) == "site_not_allowed"
    await session.refresh(device)
    assert device.last_site == "alpha"  # the later reject at bravo left it where it was


async def test_device_allowed_sites_rejects_other_site(multi_settings, session):
    user = await _user(session)
    device = await _device(session, user, allowed_sites=["bravo"])
    await session.commit()
    resp = await _post(multi_settings, session, _body(device, site="alpha"))
    assert _reason(resp) == "site_not_allowed"
    assert _vlan(await _post(multi_settings, session, _body(device, site="bravo", nas_ip=CE_NAS)))


async def test_device_allowed_sites_ignored_while_one_site_is_enabled(multi_settings, session):
    """Back to a single site, a device restricted to the disabled one still joins (the admin can
    no longer edit its sites); with two sites again, the restriction applies at once."""
    user = await _user(session)
    device = await _device(session, user, allowed_sites=["bravo"])
    actor = await make_user(session, groups=("wifi-admin",))
    await session.commit()
    assert _reason(await _post(multi_settings, session, _body(device, site="alpha"))) == (
        "site_not_allowed"
    )
    await site_store.set_enabled(session, "bravo", False, actor)
    await session.commit()
    assert _vlan(await _post(multi_settings, session, _body(device, site="alpha"))) == "100"
    await site_store.set_enabled(session, "bravo", True, actor)
    await session.commit()
    assert _reason(await _post(multi_settings, session, _body(device, site="alpha"))) == (
        "site_not_allowed"
    )


def test_decide_device_sites_only_with_several_sites():
    user = User(
        is_active=True, groups=["family"], group_vlan=100, last_sync_ok_at=NOW, allowed_sites=None
    )
    device = Device(
        revoked_at=None,
        not_after=NOW + dt.timedelta(days=9),
        allowed_sites=["bravo"],
        vlan_override=None,
    )
    assert decide(device, user, NOW, POLICY, "alpha", {}, multisite=False).accept
    assert decide(device, user, NOW, POLICY, "alpha", {}, multisite=True).reason == (
        "site_not_allowed"
    )
    assert decide(device, user, NOW, POLICY, "alpha", {}).reason == "site_not_allowed"


async def test_site_not_allowed_after_stale_before_no_vlan(multi_settings, session):
    stale = await _user(session, allowed_sites=["bravo"], last_sync_ok_at=None)
    d1 = await _device(session, stale)
    novlan = await _user(session, allowed_sites=["bravo"], group_vlan=None)
    d2 = await _device(session, novlan)
    await session.commit()
    assert _reason(await _post(multi_settings, session, _body(d1))) == "stale_sync"
    assert _reason(await _post(multi_settings, session, _body(d2))) == "site_not_allowed"


async def test_vlan_precedence_through_endpoint(multi_settings, session):
    user = await _user(session, group_vlan=100, site_vlans={"alpha": 110})
    device = await _device(session, user, vlan_override=120)
    session.add(DeviceSiteVlan(device_id=device.id, site="alpha", vlan=130))
    # A row for a site that is not configured is ignored.
    session.add(DeviceSiteVlan(device_id=device.id, site="mars", vlan=140))
    await session.commit()
    assert _vlan(await _post(multi_settings, session, _body(device))) == "130"
    # bravo: no per-site row for it -> device override beats the user's.
    assert (
        _vlan(await _post(multi_settings, session, _body(device, nas_ip=CE_NAS, site="bravo")))
        == "120"
    )


async def test_disabled_site_is_unknown(multi_settings, session):
    user = await _user(session)
    device = await _device(session, user)
    await session.commit()
    assert _vlan(await _post(multi_settings, session, _body(device, site="bravo", nas_ip=CE_NAS)))
    actor = await make_user(session, groups=("wifi-admin",))
    await site_store.set_enabled(session, "bravo", False, actor)
    await session.commit()
    resp = await _post(multi_settings, session, _body(device, site="bravo", nas_ip=CE_NAS))
    assert (resp.status_code, resp.json()) == (400, {"reason": "unknown_site"})
    # unnamed from bravo's NAS: alpha (the default) has subnets, so no fallback to it
    resp = await _post(multi_settings, session, _body(device, nas_ip=CE_NAS))
    assert (resp.status_code, resp.json()) == (400, {"reason": "site_mismatch"})
    assert len(await _events(session)) == 1


async def test_radius_without_secret_never_touches_sites(multi_settings, session):
    app = make_app(multi_settings, session)
    async with make_client(app) as c:
        resp = await c.post(URL, json=_body(), headers=_hdr("wrong"))
        assert resp.status_code == 401
        resp = await c.post(URL, content=b"not json", headers=_hdr())
        assert resp.status_code == 400
    assert not app.state.site_registry.loaded
    assert await site_store.load_all(session) == []


async def test_site_load_failure_fails_closed(multi_settings, session, monkeypatch):
    async def boom(*a, **kw):
        raise RuntimeError("db gone")

    monkeypatch.setattr(site_store, "import_if_empty", boom)
    user = await _user(session)
    device = await _device(session, user)
    await session.commit()
    resp = await _post(multi_settings, session, _body(device, site="alpha"))
    assert (resp.status_code, resp.json()) == (503, {"reason": "internal_error"})
    assert await _events(session) == []


async def test_unconfigured_site_vlan_row_ignored(radius_settings, session):
    user = await _user(session)
    device = await _device(session, user)
    session.add(DeviceSiteVlan(device_id=device.id, site="mars", vlan=140))
    await session.commit()
    assert _vlan(await _post(radius_settings, session, _body(device))) == "100"


def test_decide_vlan_precedence_levels():
    def u(**kw):
        base = {
            "is_active": True,
            "groups": ["family"],
            "group_vlan": 100,
            "site_vlans": {"bravo": 110},
            "allowed_sites": None,
            "last_sync_ok_at": NOW,
        }
        base.update(kw)
        return User(**base)

    def d(**kw):
        base = {
            "revoked_at": None,
            "not_after": NOW + dt.timedelta(days=1),
            "vlan_override": 120,
            "allowed_sites": None,
        }
        base.update(kw)
        return Device(**base)

    assert decide(d(), u(), NOW, POLICY, "bravo", {"bravo": 130}).vlan == 130  # 1 device+site
    assert decide(d(), u(), NOW, POLICY, "bravo", {"alpha": 130}).vlan == 120  # 2 override
    assert decide(d(vlan_override=None), u(), NOW, POLICY, "bravo", {}).vlan == 110  # 3 user+site
    assert decide(d(vlan_override=None), u(), NOW, POLICY, "alpha", {}).vlan == 100  # 4 group
    assert decide(d(vlan_override=None), u(group_vlan=None), NOW, POLICY, "alpha", {}).reason == (
        "no_vlan"
    )
    # an invalid higher-precedence value is not skipped: it rejects
    assert decide(d(), u(), NOW, POLICY, "bravo", {"bravo": 5000}).reason == "no_vlan"
    assert decide(d(), u(allowed_sites=[]), NOW, POLICY, "bravo", {}).reason == "site_not_allowed"


# ---- renew without downtime -----------------------------------------------------------------


async def _renewed_pair(session, owner, grace: dt.timedelta = dt.timedelta(days=7)):
    new = await _device(session, owner)
    old = await _device(session, owner, replaced_by_id=new.id, grace_until=NOW + grace)
    await session.commit()
    return old, new


async def test_old_cert_accepted_during_grace(radius_settings, session):
    user = await _user(session)
    old, _ = await _renewed_pair(session, user)
    resp = await _post(radius_settings, session, _body(old))
    assert _vlan(resp) == "100"
    await session.refresh(old)
    assert old.revoked_at is None  # joining with the OLD cert revokes nothing


async def test_old_cert_rejected_after_grace_even_if_not_yet_revoked(radius_settings, session):
    user = await _user(session)
    old, _ = await _renewed_pair(session, user, grace=-dt.timedelta(seconds=1))
    assert _reason(await _post(radius_settings, session, _body(old))) == "revoked"


def test_decide_superseded_without_grace_fails_closed():
    user = User(
        is_active=True, groups=["family"], group_vlan=100, last_sync_ok_at=NOW, allowed_sites=None
    )
    d = Device(
        revoked_at=None,
        not_after=NOW + dt.timedelta(days=9),
        replaced_by_id=uuid.uuid4(),
        grace_until=None,
        allowed_sites=None,
        vlan_override=None,
    )
    assert decide(d, user, NOW, POLICY, "alpha", {}).reason == "revoked"
    d.grace_until = NOW + dt.timedelta(seconds=1)
    assert decide(d, user, NOW, POLICY, "alpha", {}).accept


async def test_first_accept_of_new_cert_revokes_old(radius_settings, session):
    from mazeid import metrics

    user = await _user(session)
    old, new = await _renewed_pair(session, user)
    before = metrics.DEVICE_EVENTS.labels("revoked")._value.get()
    assert _vlan(await _post(radius_settings, session, _body(new))) == "100"
    await session.refresh(old)
    assert old.revoked_at is not None and old.revoked_by is None
    audit = (
        await session.execute(
            select(AuditLog).where(
                AuditLog.target == f"device:{old.id}", AuditLog.action == "device.revoke"
            )
        )
    ).scalar_one()
    assert audit.actor_id is None
    assert audit.detail["by"] == "system" and audit.detail["reason"] == "superseded"
    assert metrics.DEVICE_EVENTS.labels("revoked")._value.get() == before + 1
    # The old certificate is now refused, and a second join of the new one audits nothing more.
    assert _reason(await _post(radius_settings, session, _body(old))) == "revoked"
    assert _vlan(await _post(radius_settings, session, _body(new))) == "100"
    n = (
        await session.execute(
            select(func.count(AuditLog.id)).where(AuditLog.action == "device.revoke")
        )
    ).scalar_one()
    assert n == 1
    assert metrics.DEVICE_EVENTS.labels("revoked")._value.get() == before + 1


async def test_rejected_join_of_new_cert_does_not_revoke_old(radius_settings, session):
    user = await _user(session, is_active=False)
    old, new = await _renewed_pair(session, user)
    assert _reason(await _post(radius_settings, session, _body(new))) == "user_inactive"
    await session.refresh(old)
    assert old.revoked_at is None


async def _renew_via_web(settings, session, ca, owner, device):
    from tests.factories import CSRF, auth_client

    async with auth_client(settings, session, owner) as c:
        r = await c.post(f"/devices/{device.id}/renew", data={"csrf_token": CSRF})
    assert r.status_code == 200, r.text


async def test_revoking_new_device_revokes_old_at_once_user_route(
    radius_settings, session, issuing_ca
):
    from mazeid import metrics
    from mazeid.services.devices import create_device
    from tests.factories import CSRF, auth_client, sample

    user = await _user(session)
    old, _ = await create_device(
        session, user, "tel", Platform.android, ca=issuing_ca, settings=sample()
    )
    await session.commit()
    await _renew_via_web(radius_settings, session, issuing_ca, user, old)
    new = (
        await session.execute(select(Device).where(Device.id != old.id, Device.owner_id == user.id))
    ).scalar_one()
    assert _vlan(await _post(radius_settings, session, _body(old))) == "100"  # grace
    before = metrics.DEVICE_EVENTS.labels("revoked")._value.get()
    async with auth_client(radius_settings, session, user) as c:
        r = await c.post(f"/devices/{new.id}/revoke", data={"csrf_token": CSRF})
    assert r.status_code == 303
    assert _reason(await _post(radius_settings, session, _body(old))) == "revoked"
    assert _reason(await _post(radius_settings, session, _body(new))) == "revoked"
    assert metrics.DEVICE_EVENTS.labels("revoked")._value.get() == before + 2
    audit = (
        await session.execute(
            select(AuditLog).where(
                AuditLog.target == f"device:{old.id}", AuditLog.action == "device.revoke"
            )
        )
    ).scalar_one()
    assert audit.actor_id is None and audit.detail["reason"] == "superseded"


async def test_revoking_new_device_revokes_old_at_once_admin_route(
    radius_settings, session, issuing_ca
):
    from mazeid.services.devices import create_device
    from tests.factories import CSRF, auth_client, sample

    user = await _user(session)
    admin = await _user(session, groups=("wifi-admin",))
    old, _ = await create_device(
        session, user, "tel", Platform.android, ca=issuing_ca, settings=sample()
    )
    await session.commit()
    await _renew_via_web(radius_settings, session, issuing_ca, user, old)
    new = (
        await session.execute(select(Device).where(Device.id != old.id, Device.owner_id == user.id))
    ).scalar_one()
    async with auth_client(radius_settings, session, admin) as c:
        r = await c.post(f"/admin/devices/{new.id}/revoke", data={"csrf_token": CSRF})
    assert r.status_code in (200, 303)
    assert _reason(await _post(radius_settings, session, _body(old))) == "revoked"


async def test_first_accept_after_a_retried_renewal_revokes_the_original(radius_settings, session):
    """original -> unused (revoked by the retry, never joined) -> newest: the original still points
    to the unused one, so the newest certificate's first join must follow the chain."""
    user = await _user(session)
    grace = NOW + dt.timedelta(days=7)
    newest = await _device(session, user)
    unused = await _device(
        session, user, replaced_by_id=newest.id, grace_until=grace, revoked_at=NOW
    )
    original = await _device(session, user, replaced_by_id=unused.id, grace_until=grace)
    await session.commit()
    assert _vlan(await _post(radius_settings, session, _body(original))) == "100"
    assert _vlan(await _post(radius_settings, session, _body(newest))) == "100"
    assert _reason(await _post(radius_settings, session, _body(original))) == "revoked"


async def test_revoke_follows_the_chain_and_second_renew_retires_first(
    radius_settings, session, issuing_ca
):
    from mazeid.services.devices import create_device, renew_device, revoke_device
    from tests.factories import sample

    user = await _user(session)
    a, _ = await create_device(
        session, user, "tel", Platform.android, ca=issuing_ca, settings=sample()
    )
    b, _ = await renew_device(session, a, user, ca=issuing_ca, settings=sample())
    c, _ = await renew_device(session, b, user, ca=issuing_ca, settings=sample())  # no join of b
    await session.commit()
    # Chained renewal: the original is gone at once, only one predecessor (b) stays live.
    assert _reason(await _post(radius_settings, session, _body(a))) == "revoked"
    assert _vlan(await _post(radius_settings, session, _body(b))) == "100"
    live = (
        await session.execute(
            select(func.count(Device.id)).where(
                Device.owner_id == user.id, Device.revoked_at.is_(None)
            )
        )
    ).scalar_one()
    assert live == 2
    # Revoking the newest takes the live predecessor with it (chain walk, a is already revoked).
    assert await revoke_device(session, c, user) == 2
    await session.commit()
    assert _reason(await _post(radius_settings, session, _body(b))) == "revoked"
    assert _reason(await _post(radius_settings, session, _body(c))) == "revoked"
