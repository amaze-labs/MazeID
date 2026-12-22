import datetime as dt
import os
import uuid

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from mazeid.models import AuditLog, Device, Platform
from mazeid.services import profile_store as ps
from mazeid.services.profile_store import VersionInfo
from tests.factories import make_user

NOW = dt.datetime(2026, 11, 25, 12, 0, tzinfo=dt.UTC)
DAY = dt.timedelta(days=1)


def v(version, security, deadline=None):
    return VersionInfo(version, security, NOW, deadline)


async def _device(session, owner, **kw):
    d = Device(
        id=uuid.uuid4(),
        owner_id=owner.id,
        name="x",
        platform=Platform.android,
        serial=uuid.uuid4().hex,
        cert_cn=str(uuid.uuid4()),
        not_after=kw.pop("not_after", NOW + 300 * DAY),
        **kw,
    )
    session.add(d)
    await session.flush()
    return d


async def test_migration_seed_is_version_1_wpa3(session):
    rows = await ps.load_versions(session)
    assert [(r.version, r.security, r.older_valid_until) for r in rows] == [(1, "wpa3", None)]
    d = await _device(session, await make_user(session))
    await session.refresh(d)
    assert d.profile_version == 1


def test_profile_state_rules():
    vs = [v(1, "wpa3"), v(2, "wpa2_wpa3", NOW + 14 * DAY)]
    assert ps.profile_state(2, vs, NOW) == ps.ProfileState("current", None)
    assert ps.profile_state(1, vs, NOW) == ps.ProfileState("to_reinstall", NOW + 14 * DAY)
    assert ps.profile_state(1, vs, NOW + 15 * DAY).status == "outdated"
    assert ps.profile_state(99, vs, NOW).status == "outdated"
    assert ps.current(vs).version == 2


def test_undo_makes_old_devices_current():
    vs = [
        v(1, "wpa3"),
        v(2, "wpa2_wpa3", NOW - DAY),
        v(3, "wpa3", NOW + 7 * DAY),
    ]
    assert ps.profile_state(1, vs, NOW).status == "current"
    assert ps.profile_state(2, vs, NOW) == ps.ProfileState("to_reinstall", NOW + 7 * DAY)
    assert ps.profile_state(2, vs, NOW + 8 * DAY).status == "outdated"


def test_later_now_change_cuts_off_older():
    vs = [
        v(1, "wpa3"),
        v(2, "wpa2_wpa3", NOW + 14 * DAY),
        v(3, "wpa2", NOW),
    ]
    assert ps.profile_state(1, vs, NOW).status == "outdated"
    assert ps.profile_state(2, vs, NOW).status == "outdated"
    assert ps.profile_state(3, vs, NOW).status == "current"


async def test_save_security_noop_and_audit(session):
    actor = await make_user(session)
    assert await ps.save_security(session, "wpa3", 14, actor, NOW) is None
    assert len(await ps.load_versions(session)) == 1
    assert await session.scalar(select(func.count()).select_from(AuditLog)) == 0

    info = await ps.save_security(session, "wpa2", 7, actor, NOW)
    assert info is not None and info.version == 2 and info.security == "wpa2"
    assert info.older_valid_until == NOW + 7 * DAY
    await session.commit()
    audits = (await session.execute(select(AuditLog))).scalars().all()
    assert len(audits) == 1
    a = audits[0]
    assert (a.action, a.target, a.actor_id) == ("profile.update", "profile:2", actor.id)
    assert a.detail == {
        "security": "wpa2",
        "previous": "wpa3",
        "hidden": False,
        "previous_hidden": False,
        "mac_mode": "device",
        "previous_mac_mode": "device",
        "server_name": "",
        "previous_server_name": "",
        "deadline_days": 7,
    }
    assert await ps.security_of(session, 1) == "wpa3"
    assert await ps.security_of(session, 2) == "wpa2"


async def test_save_security_rejects_bad_values(session):
    actor = await make_user(session)
    with pytest.raises(ValueError):
        await ps.save_security(session, "wep", 14, actor, NOW)
    with pytest.raises(ValueError):
        await ps.save_security(session, "wpa2", 5, actor, NOW)
    assert len(await ps.load_versions(session)) == 1


async def test_devices_by_version(session):
    owner = await make_user(session)
    await _device(session, owner)
    await _device(session, owner)
    await _device(session, owner, revoked_at=NOW - DAY)
    await _device(session, owner, not_after=NOW - DAY)
    new = await _device(session, owner)
    await _device(session, owner, replaced_by_id=new.id, grace_until=NOW + DAY)
    # in use: the two plain ones and the replacement; the replaced (old) device is not counted
    assert await ps.devices_by_version(session, NOW) == {1: 3}


def test_undo_then_new_change_does_not_revive_passed_deadline():
    """v2's deadline passed while it was undone by v3: v4 gives v1 devices v4's own deadline."""
    vs = [
        v(1, "wpa3"),
        v(2, "wpa2", NOW - 9 * DAY),
        v(3, "wpa3", NOW - 5 * DAY),
        v(4, "wpa2", NOW + 14 * DAY),
    ]
    assert ps.profile_state(1, vs, NOW) == ps.ProfileState("to_reinstall", NOW + 14 * DAY)
    assert ps.profile_state(3, vs, NOW) == ps.ProfileState("to_reinstall", NOW + 14 * DAY)
    assert ps.profile_state(2, vs, NOW).status == "current"
    assert ps.profile_state(1, vs, NOW + 15 * DAY).status == "outdated"


def test_two_changes_cut_v1_and_v2_at_once():
    vs = [v(1, "wpa3"), v(2, "wpa2_wpa3", NOW + 14 * DAY), v(3, "wpa2", NOW)]
    assert ps.profile_state(1, vs, NOW) == ps.ProfileState("outdated", NOW)
    assert ps.profile_state(2, vs, NOW) == ps.ProfileState("outdated", NOW)


def test_impact_of_next_version_keeps_an_earlier_pending_deadline():
    vs = [v(1, "wpa3"), v(2, "wpa2_wpa3", NOW + 7 * DAY)]
    nxt = ps.with_next(vs, ps.ProfileSettings("wpa2"), 30, NOW)
    assert nxt[-1] == VersionInfo(3, "wpa2", NOW, NOW + 30 * DAY)
    imp = ps.impact({1: 2, 2: 1}, nxt, NOW)
    assert imp == ps.Impact(to_reinstall=3, outdated=0, earliest_deadline=NOW + 7 * DAY)
    assert imp.affected == 3
    assert ps.profile_state(2, nxt, NOW).deadline == NOW + 30 * DAY


def test_impact_counts_refused_and_current():
    vs = [v(1, "wpa3"), v(2, "wpa2", NOW - DAY)]  # v1 devices already refused
    imp = ps.impact({1: 2, 2: 4}, ps.with_next(vs, ps.ProfileSettings("wpa2_wpa3"), 0, NOW), NOW)
    assert imp == ps.Impact(to_reinstall=0, outdated=6, earliest_deadline=None)
    imp = ps.impact({1: 2, 2: 4}, ps.with_next(vs, ps.ProfileSettings("wpa3"), 14, NOW), NOW)
    assert imp == ps.Impact(to_reinstall=4, outdated=0, earliest_deadline=NOW + 14 * DAY)


async def test_save_security_stale_expected_version(session):
    actor = await make_user(session)
    await ps.save_security(session, "wpa2", 7, actor, NOW)
    with pytest.raises(ps.StaleVersion):
        await ps.save_security(session, "wpa2_wpa3", 7, actor, NOW, expected_version=1)
    assert len(await ps.load_versions(session)) == 2
    info = await ps.save_security(session, "wpa2_wpa3", 7, actor, NOW, expected_version=2)
    assert info is not None and info.version == 3


async def test_concurrent_saves_get_distinct_versions(session):
    actor = await make_user(session)
    await session.commit()
    engine = create_async_engine(os.environ["WIFI_DATABASE_URL"])
    try:
        async with AsyncSession(engine, expire_on_commit=False) as s1:
            async with AsyncSession(engine, expire_on_commit=False) as s2:
                a = await ps.save_security(s1, "wpa2", 7, actor, NOW)
                await s1.commit()
                b = await ps.save_security(s2, "wpa2_wpa3", 7, actor, NOW)
                await s2.commit()
    finally:
        await engine.dispose()
    assert a is not None and b is not None
    assert (a.version, b.version) == (2, 3)
