import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from mazeid.models import (
    AuthEvent,
    AuthResult,
    Device,
    DeviceSiteVlan,
    Platform,
    SiteRow,
    User,
)

NOW = datetime(2026, 11, 16, 12, 0, tzinfo=UTC)


def _user(**kw) -> User:
    return User(sub=kw.pop("sub", "s1"), username=kw.pop("username", "u1"), **kw)


def _device(owner: User, **kw) -> Device:
    return Device(
        owner=owner,
        name=kw.pop("name", "phone"),
        platform=kw.pop("platform", Platform.apple),
        serial=kw.pop("serial", "ab12"),
        cert_cn=kw.pop("cert_cn", str(uuid.uuid4())),
        not_after=kw.pop("not_after", NOW + timedelta(days=365)),
        **kw,
    )


async def test_serial_is_unique(session):
    u = _user()
    session.add_all([_device(u, serial="aa"), _device(u, serial="aa")])
    with pytest.raises(IntegrityError):
        await session.flush()


def test_is_active_false_when_revoked_or_expired():
    u = _user()
    assert _device(u).is_active(NOW) is True
    assert _device(u, revoked_at=NOW - timedelta(hours=1)).is_active(NOW) is False
    assert _device(u, not_after=NOW - timedelta(seconds=1)).is_active(NOW) is False
    assert _device(u, not_after=NOW).is_active(NOW) is False


async def test_groups_jsonb_round_trip(session):
    u = _user(groups=["family", "wifi-admin"], group_vlan=100)
    session.add(u)
    await session.commit()
    uid = u.id
    session.expire_all()
    got = await session.get(User, uid)
    assert got is not None
    assert got.groups == ["family", "wifi-admin"]
    assert got.is_active is True
    assert got.max_devices is None
    assert got.last_sync_ok_at is None


async def test_site_columns_round_trip(session):
    u = _user(allowed_sites=["alpha"], site_vlans={"alpha": 100, "bravo": 70})
    d = _device(u, last_site="bravo", allowed_sites=[])
    session.add_all([u, d])
    await session.flush()
    session.add(AuthEvent(serial="ab12", result=AuthResult.accept, site="bravo"))
    session.add(DeviceSiteVlan(device_id=d.id, site="bravo", vlan=70))
    await session.commit()
    uid, did = u.id, d.id
    session.expire_all()
    gu = await session.get(User, uid)
    gd = await session.get(Device, did)
    assert gu is not None and gd is not None
    assert gu.allowed_sites == ["alpha"]
    assert gu.site_vlans == {"alpha": 100, "bravo": 70}
    assert gd.last_site == "bravo"
    assert gd.allowed_sites == []
    ev = (await session.execute(select(AuthEvent))).scalar_one()
    assert ev.site == "bravo"


async def test_site_defaults_and_unique(session):
    u = _user()
    d = _device(u)
    session.add_all([u, d])
    await session.commit()
    uid = u.id
    did = d.id
    session.expire_all()
    gu = await session.get(User, uid)
    assert gu is not None
    assert gu.allowed_sites is None
    assert gu.site_vlans == {}
    session.add_all(
        [
            DeviceSiteVlan(device_id=did, site="bravo", vlan=70),
            DeviceSiteVlan(device_id=did, site="bravo", vlan=71),
        ]
    )
    with pytest.raises(IntegrityError):
        await session.flush()


async def test_two_enabled_defaults_are_refused(session):
    session.add_all(
        [
            SiteRow(name="alpha", display="Alpha", position=0, is_default=True, enabled=True),
            SiteRow(name="bravo", display="Bravo", position=1, is_default=True, enabled=True),
        ]
    )
    with pytest.raises(IntegrityError):
        await session.flush()


async def test_disabled_default_does_not_count(session):
    session.add_all(
        [
            SiteRow(name="alpha", display="Alpha", position=0, is_default=True, enabled=True),
            SiteRow(name="bravo", display="Bravo", position=1, is_default=True, enabled=False),
        ]
    )
    await session.commit()


async def test_radius_reject_window_is_unique_with_nulls_equal(session):
    from mazeid.models import RadiusReject

    def row(**kw):
        return RadiusReject(
            window_start=NOW, mac="02-aa-bb-cc-dd-01", user_name=None, kind="other", **kw
        )

    session.add(row(site=None))
    await session.commit()
    assert (await session.execute(select(RadiusReject))).scalar_one().count == 1
    session.add(row(site=None))
    with pytest.raises(IntegrityError):
        await session.commit()
    await session.rollback()
    session.add(row(site="Sample-ID"))  # a different site is a different window row
    await session.commit()


async def test_wifi_ap_and_session_defaults_and_uniqueness(session):
    from mazeid.models import WifiAp, WifiSession

    ap = WifiAp(nas_key="ap-1", first_seen=NOW, last_seen=NOW)
    ap2 = WifiAp(nas_key="ap-2", first_seen=NOW, last_seen=NOW)
    session.add_all([ap, ap2])
    await session.commit()
    assert ap.bssids == [] and ap2.bssids == [] and ap.bssids is not ap2.bssids
    assert ap.name is None and ap.interim_s is None and ap.last_acct_at is None

    def sess(**kw):
        return WifiSession(
            nas_key="ap-1", session_id="s1", started_at=NOW, last_update_at=NOW, **kw
        )

    s = sess(ap_id=ap.id)
    session.add(s)
    await session.commit()
    assert s.stopped_at is None and s.device_id is None
    session.add(sess())
    with pytest.raises(IntegrityError):
        await session.commit()
    await session.rollback()


async def test_auth_event_class_token_nullable(session):
    from mazeid.models import AuthEvent

    assert AuthEvent.__table__.c.class_token.nullable is True
    assert AuthEvent.__table__.c.class_token.type.length == 40


async def test_wifi_session_survives_ap_delete(session):
    from mazeid.models import WifiAp, WifiSession

    ap = WifiAp(nas_key="ap-del", first_seen=NOW, last_seen=NOW)
    session.add(ap)
    await session.commit()
    s = WifiSession(nas_key="ap-del", session_id="x", ap_id=ap.id, last_update_at=NOW)
    session.add(s)
    await session.commit()
    await session.delete(ap)
    await session.commit()
    await session.refresh(s)
    assert s.ap_id is None
