import asyncio
import datetime as dt
import os

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from mazeid.models import AuditLog, Device, DeviceSiteVlan, Platform, User
from mazeid.services.devices import (
    RENEW_GRACE,
    DeviceError,
    create_device,
    device_cap,
    renew_device,
    revoke_device,
    validate_name,
)
from tests.factories import make_user, sample


def test_validate_name():
    assert validate_name("  iPhone di Anna ") == "iPhone di Anna"
    assert validate_name("x" * 40) == "x" * 40
    assert validate_name("<b>tablet</b>") == "<b>tablet</b>"  # escaping is the template's job
    for bad in ["", "   ", "x" * 41, "a\x00b", "a\nb", "a\tb", "a\x7fb", "a‮b", "a​b"]:
        with pytest.raises(DeviceError):
            validate_name(bad)


@pytest.mark.parametrize(
    ("groups", "max_devices", "cap"),
    [
        (["family"], None, 10),
        (["wifi-admin"], None, 10),
        (["wifi-guest"], None, 3),
        (["wifi-guest", "other"], None, 3),
        (["wifi-guest", "family"], None, 10),
        (["wifi-guest"], 7, 7),
        (["family"], 0, 0),
        (["family"], 2, 2),
        (["wifi-admin"], -1, None),  # "unlimited"
    ],
)
def test_device_cap(groups, max_devices, cap):
    assert device_cap(User(groups=groups, max_devices=max_devices), sample()) == cap


@pytest.mark.parametrize(("groups", "expected"), [(["family"], 10), (["wifi-guest"], 3)])
async def test_cap_enforced_under_concurrency(session, issuing_ca, groups, expected):
    owner = await make_user(session, groups=groups)
    await session.commit()
    engine = create_async_engine(os.environ["WIFI_DATABASE_URL"], pool_size=12)

    async def one(i: int) -> bool:
        async with AsyncSession(engine, expire_on_commit=False) as s:
            user = await s.get(User, owner.id)
            assert user is not None
            try:
                await create_device(
                    s, user, f"dev {i}", Platform.android, ca=issuing_ca, settings=sample()
                )
            except DeviceError:
                await s.rollback()
                return False
            await s.commit()
            return True

    try:
        results = await asyncio.gather(*(one(i) for i in range(11)))
    finally:
        await engine.dispose()
    assert sum(results) == expected
    count = len((await session.execute(select(Device))).scalars().all())
    assert count == expected


async def test_cap_from_authentik(session, issuing_ca):
    owner = await make_user(session, groups=["family"], max_devices=2)
    d1, _ = await create_device(
        session, owner, "uno", Platform.apple, ca=issuing_ca, settings=sample()
    )
    await create_device(session, owner, "due", Platform.apple, ca=issuing_ca, settings=sample())
    with pytest.raises(DeviceError) as exc:
        await create_device(session, owner, "tre", Platform.apple, ca=issuing_ca, settings=sample())
    assert exc.value.key == "error.cap_reached" and exc.value.params == {"cap": 2}

    # Lowering the cap below the current count keeps existing devices active.
    owner.max_devices = 1
    await session.flush()
    devices = (await session.execute(select(Device))).scalars().all()
    assert len(devices) == 2
    assert all(d.revoked_at is None for d in devices)
    with pytest.raises(DeviceError):
        await create_device(session, owner, "tre", Platform.apple, ca=issuing_ca, settings=sample())

    # Revoked and expired devices free their slot.
    owner.max_devices = 2
    await revoke_device(session, d1, owner)
    await create_device(session, owner, "tre", Platform.apple, ca=issuing_ca, settings=sample())

    zero = await make_user(session, groups=["family"], max_devices=0)
    with pytest.raises(DeviceError):
        await create_device(session, zero, "x", Platform.linux, ca=issuing_ca, settings=sample())

    # "unlimited": past the default cap (10) and any group's.
    free = await make_user(session, groups=["wifi-admin"], max_devices=-1)
    for i in range(sample().default_max_devices + 2):
        await create_device(
            session, free, f"d{i}", Platform.linux, ca=issuing_ca, settings=sample()
        )


async def test_expired_device_does_not_count(session, issuing_ca):
    owner = await make_user(session, groups=["family"], max_devices=1)
    d, _ = await create_device(
        session, owner, "uno", Platform.apple, ca=issuing_ca, settings=sample()
    )
    d.not_after = dt.datetime.now(dt.UTC) - dt.timedelta(seconds=1)
    await session.flush()
    await create_device(session, owner, "due", Platform.apple, ca=issuing_ca, settings=sample())


async def test_create_stores_cert_fields_and_audits(session, issuing_ca):
    owner = await make_user(session)
    device, issued = await create_device(
        session, owner, " Mac ", Platform.apple, ca=issuing_ca, settings=sample()
    )
    assert device.name == "Mac"
    assert device.serial == issued.serial_hex
    assert device.cert_cn == issued.cert.subject.rfc4514_string().removeprefix("CN=")
    assert device.not_after == issued.cert.not_valid_after_utc
    assert device.owner_id == owner.id
    audit = (await session.execute(select(AuditLog))).scalar_one()
    assert audit.action == "device.create"
    assert audit.actor_id == owner.id
    assert audit.target == f"device:{device.id}"
    assert audit.detail["serial"] == device.serial


async def test_revoke_is_idempotent(session, issuing_ca):
    owner = await make_user(session)
    device, _ = await create_device(
        session, owner, "x", Platform.windows, ca=issuing_ca, settings=sample()
    )
    await revoke_device(session, device, owner)
    first = device.revoked_at
    assert first is not None and device.revoked_by == owner.id
    await revoke_device(session, device, owner)
    assert device.revoked_at == first
    actions = (await session.execute(select(AuditLog.action))).scalars().all()
    assert actions == ["device.create", "device.revoke"]


async def test_renew_at_cap_keeps_override_and_old_stays_valid(session, issuing_ca):
    owner = await make_user(session, groups=["family"], max_devices=1)
    old, _ = await create_device(
        session, owner, "Pixel", Platform.android, ca=issuing_ca, settings=sample()
    )
    old.vlan_override = 107
    new, issued = await renew_device(session, old, owner, ca=issuing_ca, settings=sample())
    assert old.revoked_at is None  # stays valid until the new one joins (or 7 days)
    assert old.replaced_by_id == new.id
    assert old.grace_until is not None
    assert abs((old.grace_until - dt.datetime.now(dt.UTC)) - RENEW_GRACE) < dt.timedelta(minutes=1)
    assert new.revoked_at is None and new.id != old.id
    assert (new.name, new.platform, new.vlan_override) == ("Pixel", Platform.android, 107)
    assert new.serial == issued.serial_hex != old.serial
    actions = (await session.execute(select(AuditLog.action))).scalars().all()
    assert "device.renew" in actions
    assert "device.revoke" not in actions
    # The audit row keeps its shape.
    audit = (
        await session.execute(select(AuditLog).where(AuditLog.action == "device.renew"))
    ).scalar_one()
    assert audit.actor_id == owner.id and audit.detail["replaces"] == str(old.id)


async def test_renew_copies_sites_and_site_vlans(session, issuing_ca):
    owner = await make_user(session)
    old, _ = await create_device(
        session, owner, "Pixel", Platform.android, ca=issuing_ca, settings=sample()
    )
    old.allowed_sites = ["alpha"]
    old.vlan_override = 107
    session.add_all(
        [
            DeviceSiteVlan(device_id=old.id, site="alpha", vlan=70),
            DeviceSiteVlan(device_id=old.id, site="bravo", vlan=71),
        ]
    )
    await session.flush()
    new, _ = await renew_device(session, old, owner, ca=issuing_ca, settings=sample())
    assert new.allowed_sites == ["alpha"] and new.allowed_sites is not old.allowed_sites
    assert new.vlan_override == 107
    rows = await session.execute(
        select(DeviceSiteVlan.site, DeviceSiteVlan.vlan).where(DeviceSiteVlan.device_id == new.id)
    )
    assert sorted(rows) == [("alpha", 70), ("bravo", 71)]


async def test_renew_superseded_device_refused(session, issuing_ca):
    owner = await make_user(session)
    old, _ = await create_device(
        session, owner, "Pixel", Platform.android, ca=issuing_ca, settings=sample()
    )
    new, _ = await renew_device(session, old, owner, ca=issuing_ca, settings=sample())
    with pytest.raises(DeviceError) as exc:
        await renew_device(session, old, owner, ca=issuing_ca, settings=sample())
    assert exc.value.key == "error.device_superseded"
    await renew_device(session, new, owner, ca=issuing_ca, settings=sample())  # the newest renews


async def test_renew_at_cap_and_superseded_not_counted(session, issuing_ca):
    owner = await make_user(session, groups=["family"], max_devices=1)
    old, _ = await create_device(
        session, owner, "a", Platform.android, ca=issuing_ca, settings=sample()
    )
    await renew_device(session, old, owner, ca=issuing_ca, settings=sample())
    with pytest.raises(DeviceError) as exc:  # old + new live, but only one counts
        await create_device(session, owner, "b", Platform.android, ca=issuing_ca, settings=sample())
    assert exc.value.key == "error.cap_reached"


async def test_renew_expired_device_revokes_it_at_once(session, issuing_ca):
    owner = await make_user(session)
    old, _ = await create_device(
        session, owner, "a", Platform.android, ca=issuing_ca, settings=sample()
    )
    old.not_after = dt.datetime.now(dt.UTC) - dt.timedelta(seconds=1)
    await renew_device(session, old, owner, ca=issuing_ca, settings=sample())
    assert old.revoked_at is not None and old.replaced_by_id is None


async def test_explicit_revoke_of_old_works_at_once(session, issuing_ca):
    owner = await make_user(session)
    old, _ = await create_device(
        session, owner, "a", Platform.android, ca=issuing_ca, settings=sample()
    )
    await renew_device(session, old, owner, ca=issuing_ca, settings=sample())
    assert await revoke_device(session, old, owner) == 1
    assert old.revoked_at is not None


async def test_renew_revoked_device_refused(session, issuing_ca):
    owner = await make_user(session)
    old, _ = await create_device(
        session, owner, "Pixel", Platform.android, ca=issuing_ca, settings=sample()
    )
    await revoke_device(session, old, owner)
    with pytest.raises(DeviceError):
        await renew_device(session, old, owner, ca=issuing_ca, settings=sample())


async def test_renew_expired_device_checks_cap(session, issuing_ca):
    owner = await make_user(session, groups=["family"], max_devices=1)
    old, _ = await create_device(
        session, owner, "a", Platform.android, ca=issuing_ca, settings=sample()
    )
    old.not_after = dt.datetime.now(dt.UTC) - dt.timedelta(seconds=1)
    await create_device(session, owner, "b", Platform.android, ca=issuing_ca, settings=sample())
    with pytest.raises(DeviceError):
        await renew_device(session, old, owner, ca=issuing_ca, settings=sample())


@pytest.mark.parametrize(
    ("groups", "days"),
    [
        (["wifi-admin"], 365),
        (["wifi-admin", "family"], 365),
        (["family"], None),
        (["wifi-guest"], None),
    ],
)
def test_cert_days_admin_one_year_others_until_ca_end(groups, days):
    from mazeid.services.devices import cert_days

    assert cert_days(User(groups=groups), sample()) == days


async def test_family_device_valid_until_the_issuing_ca_ends(session, issuing_ca):
    owner = await make_user(session, groups=["family"])
    device, issued = await create_device(
        session, owner, "Phone", Platform.apple, ca=issuing_ca, settings=sample()
    )
    assert issued.cert.not_valid_after_utc == issuing_ca.cert.not_valid_after_utc
    assert device.not_after == issuing_ca.cert.not_valid_after_utc


async def test_admin_device_valid_one_year(session, issuing_ca):
    owner = await make_user(session, groups=["wifi-admin"])
    _, issued = await create_device(
        session, owner, "Laptop", Platform.linux, ca=issuing_ca, settings=sample()
    )
    span = issued.cert.not_valid_after_utc - issued.cert.not_valid_before_utc
    assert span == dt.timedelta(days=365)


async def test_edits_on_a_superseded_device_are_refused(session, issuing_ca):
    from mazeid.services.devices import (
        set_device_site_vlan,
        set_device_sites,
        set_vlan_override,
    )

    owner = await make_user(session)
    old, _ = await create_device(
        session, owner, "Pixel", Platform.android, ca=issuing_ca, settings=sample()
    )
    new, _ = await renew_device(session, old, owner, ca=issuing_ca, settings=sample())
    for call in (
        set_vlan_override(session, old, 107, owner, allowed=[107]),
        set_device_sites(session, old, ["alpha"], owner, ["alpha", "bravo"]),
        set_device_site_vlan(
            session, old, "alpha", 70, owner, [70], allowed_sites=["alpha", "bravo"]
        ),
    ):
        with pytest.raises(DeviceError) as exc:
            await call
        assert exc.value.key == "error.device_superseded_edit"
    await set_vlan_override(session, new, 107, owner, allowed=[107])  # the new one is editable
    assert new.vlan_override == 107 and old.vlan_override is None
