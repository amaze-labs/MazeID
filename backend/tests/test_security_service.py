import datetime as dt
import uuid

from mazeid.models import AuthEvent, AuthResult, Device, Platform
from mazeid.radius import REASONS
from mazeid.services import security as sec
from tests.factories import POLICY, auth_client, make_user

NOW = dt.datetime.now(dt.UTC)
ADMIN = ("wifi-admin",)


async def make_device(session, owner, name="Telefono", **kw) -> Device:
    device = Device(
        owner_id=owner.id,
        name=name,
        platform=kw.pop("platform", Platform.apple),
        serial=kw.pop("serial", uuid.uuid4().hex),
        cert_cn=str(uuid.uuid4()),
        not_after=kw.pop("not_after", NOW + dt.timedelta(days=300)),
        **kw,
    )
    session.add(device)
    await session.flush()
    return device


def event(ago: dt.timedelta, result="reject", reason=None, device=None, **kw) -> AuthEvent:
    return AuthEvent(
        at=NOW - ago,
        serial=kw.pop("serial", device.serial if device is not None else "ab" * 16),
        device_id=device.id if device is not None else None,
        result=AuthResult(result),
        reason=reason,
        **kw,
    )


H = dt.timedelta(hours=1)
D = dt.timedelta(days=1)


async def test_join_stats_windows_and_reasons(session):
    owner = await make_user(session)
    d = await make_device(session, owner)
    session.add_all(
        [
            event(H, "accept", device=d, vlan=100),
            event(2 * D, "accept", device=d, vlan=100),
            event(H, reason="unknown_serial"),
            event(3 * D, reason="revoked", device=d),
            event(H, reason="something_new"),  # not in REASONS -> "other"
            event(H, reason=None),  # no reason -> "other"
            event(8 * D, reason="expired", device=d),  # outside both windows
        ]
    )
    await session.commit()
    day = await sec.join_stats(session, NOW - sec.DAY)
    week = await sec.join_stats(session, NOW - sec.WEEK)
    assert (day.accepted, day.rejected) == (1, 3)
    assert (week.accepted, week.rejected) == (2, 4)
    assert day.by_reason["unknown_serial"] == 1 and day.by_reason["revoked"] == 0
    assert day.by_reason[sec.OTHER_REASON] == 2
    assert week.by_reason["revoked"] == 1 and week.by_reason["expired"] == 0
    assert set(REASONS) <= set(week.by_reason)  # every known reason, zero included


async def test_revoked_expired_and_unknown_attempts(session):
    owner = await make_user(session, username="mario")
    d = await make_device(session, owner, "Pixel", revoked_at=NOW - 5 * D)
    session.add_all(
        [
            event(
                2 * H, reason="revoked", device=d, mac="aa:bb:cc:dd:ee:01", called_station="AP-1"
            ),
            event(H, reason="expired", device=d),
            event(8 * D, reason="revoked", device=d),  # too old
            event(H, reason="unknown_serial", serial="f" * 40, mac="aa:bb:cc:dd:ee:02"),
            event(H, reason="user_inactive", device=d),  # neither list
        ]
    )
    await session.commit()
    bad = await sec.revoked_or_expired_attempts(session, NOW)
    assert [a.reason for a in bad] == ["expired", "revoked"]  # newest first
    assert bad[1].device_name == "Pixel" and bad[1].owner == "mario" and bad[1].ap == "AP-1"
    unknown = await sec.unknown_serial_attempts(session, NOW)
    assert len(unknown) == 1 and unknown[0].device_name is None and unknown[0].serial == "f" * 40
    assert len(await sec.unknown_serial_attempts(session, NOW, limit=0)) == 0


async def test_cert_seen_from_many_macs(session):
    owner = await make_user(session, username="lucia")
    one = await make_device(session, owner, "Uno")
    two = await make_device(session, owner, "Due")
    three = await make_device(session, owner, "Tre")
    session.add_all(
        [
            # Same MAC in two spellings: still one MAC.
            event(H, "accept", device=one, mac="aa:bb:cc:dd:ee:ff"),
            event(2 * H, "accept", device=one, mac="AA-BB-CC-DD-EE-FF"),
            # Two MACs in use at once (66 before and after 77), one join a reject.
            event(H, "accept", device=two, mac="11:22:33:44:55:66"),
            event(D, reason="revoked", device=two, mac="11:22:33:44:55:77"),
            event(2 * D, "accept", device=two, mac="11:22:33:44:55:66"),
            # A third MAC outside the window is ignored.
            event(9 * D, "accept", device=two, mac="11:22:33:44:55:88"),
            # Rotation: one private MAC, then the next, never back: not a copy.
            event(3 * D, "accept", device=three, mac="02:3f:d7:00:00:01"),
            event(2 * D, "accept", device=three, mac="02:3f:d7:00:00:01"),
            event(D, "accept", device=three, mac="ce:82:18:00:00:02"),
            event(H, "accept", device=three, mac="ce:82:18:00:00:02"),
        ]
    )
    await session.commit()
    shared = await sec.certs_on_many_macs(session, NOW)
    assert [s.device_name for s in shared] == ["Due"]
    assert shared[0].owner == "lucia"
    assert shared[0].macs == ["11-22-33-44-55-66", "11-22-33-44-55-77"]


async def test_dormant_devices(session):
    owner = await make_user(session)
    old = NOW - dt.timedelta(days=90)
    await make_device(session, owner, "Vecchio", last_seen_at=NOW - dt.timedelta(days=61))
    await make_device(session, owner, "Mai visto", created_at=old)  # never seen, created long ago
    await make_device(session, owner, "Nuovo mai visto", created_at=NOW - D)
    await make_device(session, owner, "Recente", last_seen_at=NOW - D)
    await make_device(session, owner, "Revocato", last_seen_at=old, revoked_at=NOW)
    await make_device(session, owner, "Scaduto", last_seen_at=old, not_after=NOW - D)
    new = await make_device(session, owner, "Rinnovato")
    await make_device(
        session,
        owner,
        "In sostituzione",
        last_seen_at=old,
        replaced_by_id=new.id,
        grace_until=NOW + D,
    )  # being replaced: not a candidate
    await session.commit()
    names = [d.name for d in await sec.dormant_devices(session, NOW)]
    assert names == ["Mai visto", "Vecchio"]  # oldest activity first


async def test_orphan_owners_and_overrides(session):
    gone = await make_user(session, username="gone", is_active=False)
    nogroup = await make_user(session, groups=(), username="nogroup")
    ok = await make_user(session, username="ok", group_vlan=100)
    idle = await make_user(session, username="idle", is_active=False)
    await make_device(session, gone)
    await make_device(session, gone)
    await make_device(session, nogroup)
    await make_device(session, ok, "Deroga", vlan_override=107)
    await make_device(session, ok, "Normale")
    await make_device(session, ok, "Deroga revocata", vlan_override=80, revoked_at=NOW)
    await make_device(session, idle, revoked_at=NOW)  # no active device: not listed
    await session.commit()
    orphans = await sec.orphan_owners(session, NOW, POLICY)
    assert [(o.username, o.active_devices) for o in orphans] == [("gone", 2), ("nogroup", 1)]
    assert orphans[0].reason == "inactive"
    overrides = await sec.vlan_overrides(session, NOW)
    assert [(d.name, d.vlan_override, d.group_vlan) for d in overrides] == [("Deroga", 107, 100)]


async def test_sync_health_levels(session):
    assert (await sec.sync_health(session)).level(NOW) == "ok"  # no users
    u = await make_user(session, last_sync_ok_at=NOW - dt.timedelta(minutes=10))
    await session.commit()
    health = await sec.sync_health(session)
    assert health.level(NOW) == "ok" and health.never == 0
    u.last_sync_ok_at = NOW - 2 * H
    await session.commit()
    assert (await sec.sync_health(session)).level(NOW) == "warn"
    u.last_sync_ok_at = NOW - 13 * H
    await session.commit()
    assert (await sec.sync_health(session)).level(NOW) == "bad"
    u.last_sync_ok_at = NOW
    await make_user(session)  # never synced: RADIUS refuses it
    await session.commit()
    health = await sec.sync_health(session)
    assert health.never == 1 and health.level(NOW) == "bad"


def test_cert_health_and_reading(test_pki, tmp_path):
    ca = sec.CertHealth(NOW + dt.timedelta(days=400), sec.CA_WARN_DAYS)
    assert ca.level(NOW) == "ok" and ca.days(NOW) == 400
    assert sec.CertHealth(NOW + dt.timedelta(days=100), 180).level(NOW) == "warn"
    assert sec.CertHealth(NOW - D, 180).level(NOW) == "bad"
    assert (
        sec.CertHealth(None, 21).level(NOW) == "bad" and sec.CertHealth(None, 21).days(NOW) is None
    )
    # Leaf + chain in one PEM: the leaf (first) is what counts.
    from cryptography import x509

    leaf = x509.load_pem_x509_certificates(test_pki["signer_cert"].read_bytes())[0]
    assert sec.cert_not_after(test_pki["signer_cert"]) == leaf.not_valid_after_utc
    assert sec.cert_not_after("") is None
    assert sec.cert_not_after(tmp_path / "missing.pem") is None
    junk = tmp_path / "junk.pem"
    junk.write_text("not a certificate")
    assert sec.cert_not_after(junk) is None


async def test_report_findings_order(session):
    owner = await make_user(session, last_sync_ok_at=NOW)
    d = await make_device(session, owner, revoked_at=NOW - D)
    session.add_all(
        [
            event(H, reason="revoked", device=d, mac="aa:bb:cc:dd:ee:01"),
            event(2 * H, reason="revoked", device=d, mac="aa:bb:cc:dd:ee:02"),
            # 01 again after 02: two MACs in use at once
            event(3 * H, reason="revoked", device=d, mac="aa:bb:cc:dd:ee:01"),
            event(H, reason="unknown_serial"),
        ]
    )
    await session.commit()
    r = await sec.build_report(
        session, NOW, ca_not_after=None, signer_not_after=None, groups=POLICY
    )
    assert [f[3] for f in r.findings] == ["copie", "revocati", "sconosciuti"]
    assert r.findings[1][2] == 3
    assert (r.unknown_day, r.unknown_week) == (1, 1)


async def test_security_page(web_settings, session, test_pki):
    admin = await make_user(session, groups=ADMIN, username="root", last_sync_ok_at=NOW)
    owner = await make_user(session, username="mario", last_sync_ok_at=NOW)
    d = await make_device(session, owner, "Pixel di Mario", revoked_at=NOW - D)
    session.add_all(
        [
            event(H, reason="revoked", device=d, mac="aa:bb:cc:dd:ee:01", called_station="AP-X"),
            event(H, reason="unknown_serial", serial="0123456789abcdef" * 2),
        ]
    )
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        r = await c.get("/admin/security")
    assert r.status_code == 200
    for needle in (
        "Sicurezza",
        "Pixel di Mario",
        "AP-X",
        "aa:bb:cc:dd:ee:01",
        "Certificato revocato",
    ):
        assert needle in r.text
    assert "0123456789ab…" in r.text and "0123456789abcdef0123" not in r.text  # serial truncated
    assert 'href="/admin/security" class="nav-item" aria-current="page"' in r.text
    assert "non disponibile" not in r.text  # both certificates readable from the test PKI
    assert "BEGIN" not in r.text and "PRIVATE" not in r.text


async def test_security_page_without_certificates(web_settings, session):
    """No PKI mounted (e.g. dev): the page still renders and says the dates are unavailable."""
    bare = web_settings.model_copy(update={"issuing_cert_path": "", "profile_signer_cert_path": ""})
    admin = await make_user(session, groups=ADMIN)
    await session.commit()
    async with auth_client(bare, session, admin) as c:
        r = await c.get("/admin/security")
    assert r.status_code == 200
    assert r.text.count("non disponibile") == 2
