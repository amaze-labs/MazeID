import base64
import datetime as dt
import plistlib
import re

import pytest
from markupsafe import escape
from sqlalchemy import select

from mazeid.bundles import apple, linux, windows
from mazeid.i18n import catalog, get_translator
from mazeid.models import Device, Platform
from mazeid.services import profile_store as ps
from mazeid.services.devices import create_device, renew_device
from mazeid.web.devices import bundle_settings
from tests.factories import CSRF, auth_client, make_user, sample


async def test_new_device_gets_current_version(session, issuing_ca):
    me = await make_user(session)
    await ps.save_security(session, "wpa2", 14, me)
    device, _ = await create_device(
        session, me, "Tel", Platform.apple, ca=issuing_ca, settings=sample()
    )
    assert device.profile_version == 2


async def test_renewal_gets_current_version(session, issuing_ca):
    me = await make_user(session, max_devices=4)
    old, _ = await create_device(
        session, me, "Tel", Platform.apple, ca=issuing_ca, settings=sample()
    )
    assert old.profile_version == 1
    await ps.save_security(session, "wpa2", 14, me)
    new, _ = await renew_device(session, old, me, ca=issuing_ca, settings=sample())
    assert new.profile_version == 2


async def test_bundle_uses_stamped_version_not_newest(session, issuing_ca):
    me = await make_user(session)
    s = sample()
    device, issued = await create_device(
        session, me, "Tel", Platform.apple, ca=issuing_ca, settings=s
    )
    await ps.save_security(session, "wpa2", 14, me)
    security = (await bundle_settings(session, device)).security
    assert security == "wpa3"
    t = get_translator("it")
    prof = plistlib.loads(
        apple.build_profile(
            device.name, device.cert_cn, b"x", "pw", settings=s, t=t, security=security
        )
    )
    wifi = next(p for p in prof["PayloadContent"] if p["PayloadType"] == "com.apple.wifi.managed")
    assert wifi["EncryptionType"] == "WPA3"


async def test_unknown_version_raises(session):
    with pytest.raises(LookupError):
        await ps.security_of(session, 99)
    assert await ps.security_of(session, 1) == "wpa3"


async def test_download_route_after_change_gets_new_mode(web_settings, session):
    me = await make_user(session)
    await ps.save_security(session, "wpa2_wpa3", 14, me)
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        r = await c.post("/devices", data={"csrf_token": CSRF, "name": "PC", "platform": "windows"})
    assert r.status_code == 200
    m = re.search(rb"\$XmlBytes = \[Convert\]::FromBase64String\('([A-Za-z0-9+/=]+)'\)", r.content)
    assert m
    xml = base64.b64decode(m.group(1)).decode()
    assert "<authentication>WPA2</authentication>" in xml
    device = (await session.execute(select(Device))).scalar_one()
    assert device.profile_version == 2


async def test_password_backup_profile_uses_current_mode(web_settings, session):
    me = await make_user(session, username="anna")
    await ps.save_security(session, "wpa2", 14, me)
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        r = await c.get("/password-backup/profile")
        page = await c.get("/password-backup", headers={"user-agent": ""})
    assert re.search(rb"<key>EncryptionType</key>\s*<string>WPA2</string>", r.content)
    assert "WPA/WPA2-Enterprise" in page.text
    assert "WPA2/WPA3-Enterprise" not in page.text


def test_security_maps_match_modes():
    modes = set(ps.SECURITY_MODES)
    assert set(apple.APPLE_ENCRYPTION) == modes
    assert set(windows.WINDOWS_AUTHENTICATION) == modes
    assert set(linux.LINUX_PMF) == modes
    for lang in ("it", "en"):
        cat = catalog(lang)
        assert all(f"android.security_{m}" in cat for m in modes)


async def _v1_device(session, issuing_ca, me, **kw):
    device, _ = await create_device(
        session, me, "Tel", Platform.apple, ca=issuing_ca, settings=sample()
    )
    for k, v in kw.items():
        setattr(device, k, v)
    return device


async def test_owner_page_shows_reinstall_deadline(web_settings, session, issuing_ca):
    me = await make_user(session)
    await _v1_device(session, issuing_ca, me)
    await ps.save_security(session, "wpa2", 14, me)
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        page = (await c.get("/devices")).text
    t = get_translator("it")
    prefix = str(escape(t("devices.profile_reinstall", date="@@"))).split("@@")[0]
    assert prefix in page
    assert 'class="status warn"' in page
    assert str(escape(t("devices.profile_outdated"))) not in page


async def test_owner_page_shows_outdated_not_active_and_keeps_renew(
    web_settings, session, issuing_ca
):
    me = await make_user(session)
    await _v1_device(session, issuing_ca, me)
    await ps.save_security(session, "wpa2", 0, me)
    await session.commit()
    t = get_translator("it")
    async with auth_client(web_settings, session, me) as c:
        page = (await c.get("/devices")).text
    assert str(escape(t("devices.profile_outdated"))) in page
    assert str(escape(t("status.active"))) not in page
    assert "/renew" in page


async def test_owner_page_current_device_has_no_badge(web_settings, session, issuing_ca):
    me = await make_user(session)
    await ps.save_security(session, "wpa2", 14, me)
    await _v1_device(session, issuing_ca, me, profile_version=2)
    await session.commit()
    t = get_translator("it")
    async with auth_client(web_settings, session, me) as c:
        page = (await c.get("/devices")).text
    assert str(escape(t("status.active"))) in page
    assert str(escape(t("devices.profile_outdated"))) not in page
    assert "Da reinstallare" not in page


async def test_admin_list_shows_profile_badges(web_settings, session, issuing_ca):
    admin = await make_user(session, groups=("wifi-admin",))
    owner = await make_user(session)
    await _v1_device(session, issuing_ca, owner)
    await ps.save_security(session, "wpa2", 14, admin)
    await session.commit()
    t = get_translator("it")
    async with auth_client(web_settings, session, admin) as c:
        page = (await c.get("/admin")).text
    assert "Da reinstallare entro il" in page
    assert str(escape(t("devices.profile_outdated"))) not in page
    # The deadline is text on the row (under the badge, shown on phones too), not only a tooltip.
    assert re.search(r"<small>entro il \d{2}/\d{2}/\d{4}</small>", page)


async def test_admin_list_shows_outdated(web_settings, session, issuing_ca):
    admin = await make_user(session, groups=("wifi-admin",))
    owner = await make_user(session)
    await _v1_device(session, issuing_ca, owner)
    await ps.save_security(session, "wpa2", 0, admin)
    await session.commit()
    t = get_translator("it")
    async with auth_client(web_settings, session, admin) as c:
        page = (await c.get("/admin")).text
    assert str(escape(t("devices.profile_outdated"))) in page
    assert "Da reinstallare" not in page


async def test_admin_does_not_badge_revoked_device_as_outdated(web_settings, session, issuing_ca):
    admin = await make_user(session, groups=("wifi-admin",))
    owner = await make_user(session)
    await _v1_device(session, issuing_ca, owner, revoked_at=dt.datetime.now(dt.UTC))
    await ps.save_security(session, "wpa2", 0, admin)
    await session.commit()
    t = get_translator("it")
    async with auth_client(web_settings, session, admin) as c:
        page = (await c.get("/admin?archived=1")).text
    assert str(escape(t("devices.profile_outdated"))) not in page
