import base64
import datetime as dt
import re
import subprocess

import pytest
from cryptography.hazmat.primitives.serialization import pkcs12
from sqlalchemy import select, text

from mazeid.models import AuditLog, Device, Platform
from tests.factories import CSRF, auth_client, make_user, sample

IPHONE_UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15"
ANDROID_UA = "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 Chrome/140 Mobile"
WINDOWS_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/140"


def _form(**kw) -> dict:
    return {"csrf_token": CSRF, **kw}


async def _all_row_text(session) -> str:
    """Every value of every devices and audit_log row, as text (for key-material scans)."""
    rows = []
    for table in ("devices", "audit_log"):
        res = await session.execute(text(f"SELECT row_to_json(t)::text FROM {table} t"))  # noqa: S608
        rows += res.scalars().all()
    return "\n".join(rows)


async def test_name_validation(web_settings, session):
    user = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        for bad in ["", "   ", "x" * 41, "a\x01b"]:
            r = await c.post("/devices", data=_form(name=bad, platform="android"))
            assert r.status_code == 422, bad
            assert "nome" in r.text.lower()
        r = await c.post("/devices", data=_form(name="<script>x</script>", platform="android"))
        assert r.status_code == 200
        page = await c.get("/devices")
    assert "&lt;script&gt;x&lt;/script&gt;" in page.text
    assert "<script>x</script>" not in page.text


async def test_csrf_required(web_settings, session):
    user = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        r = await c.post("/devices", data={"name": "x", "platform": "android"})
        assert r.status_code == 403
        r = await c.post("/devices", data={"name": "x", "platform": "android", "csrf_token": "no"})
        assert r.status_code == 403
    assert (await session.execute(select(Device))).first() is None


async def test_create_apple_returns_signed_profile(web_settings, session, test_pki, tmp_path):
    user = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        r = await c.post("/devices", data=_form(name="iPhone", platform="apple"))
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/x-apple-aspen-config"
    assert 'filename="Sample-ID.mobileconfig"' in r.headers["content-disposition"]
    assert r.headers["content-disposition"].startswith("attachment")
    assert r.headers["cache-control"] == "no-store"

    signed = tmp_path / "p.der"
    signed.write_bytes(r.content)
    out = subprocess.run(
        ["openssl", "smime", "-verify", "-inform", "der", "-in", str(signed),
         "-CAfile", str(test_pki["signer_root"]), "-purpose", "any"],
        capture_output=True, check=True,
    )  # fmt: skip
    import plistlib

    profile = plistlib.loads(out.stdout)
    identity = next(
        p for p in profile["PayloadContent"] if p["PayloadType"] == "com.apple.security.pkcs12"
    )
    key, cert, cas = pkcs12.load_key_and_certificates(
        identity["PayloadContent"], identity["Password"].encode()
    )
    assert cas == []

    device = (await session.execute(select(Device))).scalar_one()
    assert device.platform is Platform.apple
    assert device.serial and device.cert_cn and device.not_after
    assert device.cert_cn == cert.subject.rfc4514_string().removeprefix("CN=")

    # No key material in the DB: neither the key, the PKCS#12, nor its password.
    from cryptography.hazmat.primitives import serialization

    dump = await _all_row_text(session)
    der = key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    for needle in [
        identity["Password"],
        der.hex(),
        base64.b64encode(der).decode(),
        base64.b64encode(identity["PayloadContent"]).decode()[:40],
        "PRIVATE KEY",
    ]:
        assert needle not in dump


async def test_create_android_page(web_settings, session):
    user = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        r = await c.post("/devices", data=_form(name="Pixel", platform="android"))
    assert r.status_code == 200
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["content-type"].startswith("text/html")
    m = re.search(r'href="data:application/x-pkcs12;base64,([A-Za-z0-9+/=]+)"', r.text)
    assert m
    pw = re.search(r'<code class="password"[^>]*>([^<]+)</code>', r.text)
    assert pw
    password = pw.group(1)
    assert len(password) >= 20 and password.isascii() and password.isprintable()
    key, cert, cas = pkcs12.load_key_and_certificates(
        base64.b64decode(m.group(1)), password.encode()
    )
    assert key is not None and cas == []
    device = (await session.execute(select(Device))).scalar_one()
    assert device.cert_cn in r.text  # identity to type on Android
    assert "radius.sample.test" in r.text
    assert password not in await _all_row_text(session)


async def test_create_linux_installer(web_settings, session):
    user = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        r = await c.post("/devices", data=_form(name="Laptop", platform="linux"))
    assert r.status_code == 200
    assert r.headers["cache-control"] == "no-store"
    assert 'filename="Sample-ID-linux.sh"' in r.headers["content-disposition"]
    assert r.content.startswith(b"#!/bin/sh\n")
    assert b"BEGIN PRIVATE KEY" in r.content and b"nmcli connection add" in r.content
    device = (await session.execute(select(Device))).scalar_one()
    assert device.cert_cn.encode() in r.content


async def test_create_windows_script(web_settings, session):
    user = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        r = await c.post("/devices", data=_form(name="PC", platform="windows"))
    assert r.status_code == 200
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["content-disposition"].startswith("attachment")
    assert 'filename="Sample-ID.ps1"' in r.headers["content-disposition"]
    assert r.content.startswith(b"\xef\xbb\xbf")
    assert b"Import-PfxCertificate" in r.content


async def test_cap_message_in_web(web_settings, session):
    user = await make_user(session, max_devices=0)
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        r = await c.post("/devices", data=_form(name="x", platform="android"))
    assert r.status_code == 409
    assert "limite" in r.text.lower()


async def test_user_cannot_revoke_others_device(web_settings, session, issuing_ca):
    from mazeid.services.devices import create_device

    me = await make_user(session)
    other = await make_user(session)
    device, _ = await create_device(
        session, other, "altrui", Platform.apple, ca=issuing_ca, settings=sample()
    )
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        r = await c.post(f"/devices/{device.id}/revoke", data=_form())
        assert r.status_code == 404
        r = await c.post(f"/devices/{device.id}/renew", data=_form())
        assert r.status_code == 404
        page = await c.get("/devices")
    assert "altrui" not in page.text
    await session.refresh(device)
    assert device.revoked_at is None


async def test_revoke_own_device(web_settings, session, issuing_ca):
    from mazeid.services.devices import create_device

    me = await make_user(session)
    device, _ = await create_device(
        session, me, "mio", Platform.apple, ca=issuing_ca, settings=sample()
    )
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        r = await c.post(f"/devices/{device.id}/revoke", data=_form())
    assert r.status_code == 303
    assert r.headers["location"] == "/devices"
    await session.refresh(device)
    assert device.revoked_at is not None
    assert device.revoked_by == me.id
    audit = (
        await session.execute(select(AuditLog).where(AuditLog.action == "device.revoke"))
    ).scalar_one()
    assert audit.actor_id == me.id
    assert audit.target == f"device:{device.id}"


async def test_renew_own_device(web_settings, session, issuing_ca):
    from mazeid.services.devices import create_device

    me = await make_user(session)
    device, _ = await create_device(
        session, me, "mio", Platform.android, ca=issuing_ca, settings=sample()
    )
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        r = await c.post(f"/devices/{device.id}/renew", data=_form())
    assert r.status_code == 200
    assert "data:application/x-pkcs12;base64," in r.text
    await session.refresh(device)
    assert device.revoked_at is None and device.replaced_by_id is not None  # grace, not revoked
    active = (await session.execute(select(Device).where(Device.revoked_at.is_(None)))).scalars()
    assert [d.name for d in active] == ["mio", "mio"]


async def test_devices_page_shows_replaced_device_below_the_new_one(
    web_settings, session, issuing_ca
):
    from mazeid.services.devices import create_device, renew_device

    me = await make_user(session)
    old, _ = await create_device(
        session, me, "vecchio", Platform.android, ca=issuing_ca, settings=sample()
    )
    new, _ = await renew_device(session, old, me, ca=issuing_ca, settings=sample())
    new.name = "nuovo"
    new.last_seen_at = dt.datetime.now(dt.UTC)  # the new one joined: no retry from the old one
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        html = (await c.get("/devices")).text
        again = await c.post(f"/devices/{old.id}/renew", data=_form())
        revoke = await c.post(f"/devices/{old.id}/revoke", data=_form())
    assert html.index("nuovo") < html.index("vecchio")
    assert "In sostituzione: valido fino al" in html
    assert html.count("In sostituzione: valido fino al") == 1
    assert f'action="/devices/{new.id}/renew"' in html
    assert f'action="/devices/{old.id}/renew"' not in html  # no Renew on the replaced one
    assert f'action="/devices/{old.id}/revoke"' in html  # but Revoke stays
    assert again.status_code == 409 and "già in sostituzione" in again.text
    assert revoke.status_code == 303
    await session.refresh(old)
    assert old.revoked_at is not None


async def test_renew_retried_from_the_old_device_replaces_the_unused_new_one(
    web_settings, session, issuing_ca
):
    """The new profile never got installed (closed prompt, failed download): Renew on the old
    device issues another one, drops the unused one and keeps the old certificate working."""
    from mazeid.services.devices import create_device, renew_device

    me = await make_user(session)
    old, _ = await create_device(
        session, me, "vecchio", Platform.android, ca=issuing_ca, settings=sample()
    )
    unused, _ = await renew_device(session, old, me, ca=issuing_ca, settings=sample())
    old.grace_until = dt.datetime.now(dt.UTC) + dt.timedelta(hours=1)  # renewed days ago
    await session.commit()
    old_id, unused_id = old.id, unused.id
    async with auth_client(web_settings, session, me) as c:
        r = await c.post(f"/devices/{old_id}/renew", data=_form())
    assert r.status_code == 200
    session.expire_all()
    old = await session.get(Device, old_id)
    unused = await session.get(Device, unused_id)
    assert old.revoked_at is None and old.replaced_by_id == unused_id
    assert old.grace_until > dt.datetime.now(dt.UTC) + dt.timedelta(days=6)
    assert unused.revoked_at is not None and unused.replaced_by_id is not None
    newest = await session.get(Device, unused.replaced_by_id)
    assert newest.revoked_at is None and newest.replaced_by_id is None


async def test_renew_retry_never_takes_over_someone_elses_or_revoked_device(
    web_settings, session, issuing_ca
):
    from mazeid.services.devices import create_device, renew_device

    me = await make_user(session)
    old, _ = await create_device(
        session, me, "vecchio", Platform.android, ca=issuing_ca, settings=sample()
    )
    unused, _ = await renew_device(session, old, me, ca=issuing_ca, settings=sample())
    unused.revoked_at = dt.datetime.now(dt.UTC)
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        r = await c.post(f"/devices/{old.id}/renew", data=_form())
    assert r.status_code == 409


async def test_renew_text_says_old_one_stays_valid(web_settings, session, issuing_ca):
    from mazeid.services.devices import create_device

    me = await make_user(session)
    await create_device(session, me, "x", Platform.apple, ca=issuing_ca, settings=sample())
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        html = (await c.get("/devices")).text
    assert "resta valido finché il nuovo non si collega" in html


async def test_devices_page_lists_columns_without_vlan(web_settings, session, issuing_ca):
    from mazeid.services.devices import create_device

    me = await make_user(session)
    device, _ = await create_device(
        session, me, "Tablet", Platform.android, ca=issuing_ca, settings=sample()
    )
    device.vlan_override = 107
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        r = await c.get("/devices")
    assert r.status_code == 200
    for label in [
        "Tablet",
        "Android",
        "Creato",
        "Scade",
        "Ultimo collegamento",
        "Revoca",
        "Rinnova",
    ]:
        assert label in r.text
    assert "VLAN" not in r.text.upper()


@pytest.mark.parametrize(
    ("ua", "platform"),
    [(IPHONE_UA, "apple"), (ANDROID_UA, "android"), (WINDOWS_UA, "windows")],
)
async def test_new_device_detects_platform(web_settings, session, ua, platform):
    me = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        r = await c.get("/devices/new", headers={"user-agent": ua})
    assert r.status_code == 200
    assert "Aggiungi dispositivo" in r.text
    assert re.search(rf'value="{platform}"[^>]*checked', r.text)
    assert f'name="csrf_token" value="{CSRF}"' in r.text
    assert "Esegui con PowerShell" in r.text.split("<details", 1)[0]  # visible, not collapsed
    # Autodetect is visible: banner, badge on the chosen option, suggested name with the username.
    assert "Abbiamo riconosciuto questo dispositivo" in r.text
    assert "rilevato" in r.text
    assert f" di {me.first_name}" in r.text


async def test_new_device_unknown_ua_no_detection(web_settings, session):
    me = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        r = await c.get("/devices/new", headers={"user-agent": "curl/8"})
    assert r.status_code == 200
    assert "Abbiamo riconosciuto" not in r.text
    assert "checked" not in r.text


@pytest.mark.parametrize(
    ("ua", "download", "manual"),
    [
        (IPHONE_UA, True, False),
        (WINDOWS_UA, False, True),
        (ANDROID_UA, False, True),
        ("", True, True),
    ],
)
async def test_password_backup_page(web_settings, session, ua, download, manual):
    me = await make_user(session, username="anna")
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        page = await c.get("/password-backup", headers={"user-agent": ua})
    assert page.status_code == 200
    assert "Backup con password" in page.text
    assert "anna" in page.text
    assert ("/password-backup/profile" in page.text) is download
    assert ("PAP" in page.text) is manual


async def test_password_backup_profile(web_settings, session):
    me = await make_user(session, username="anna")
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        r = await c.get("/password-backup/profile")
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/x-apple-aspen-config"
    assert r.headers["cache-control"] == "no-store"
    assert b"anna" in r.content  # signed (attached) CMS still carries the plist bytes


async def test_list_kpis_and_active_nav(web_settings, session, issuing_ca):
    from mazeid.services.devices import create_device

    me = await make_user(session, username="anna", max_devices=4)
    await create_device(session, me, "Telefono", Platform.apple, ca=issuing_ca, settings=sample())
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        r = await c.get("/devices")
    assert r.status_code == 200
    assert "Ciao, Anna" in r.text  # first name, capitalised
    assert re.search(r'class="kpi-value">1<span class="kpi-of">/ 4</span>', r.text)
    assert "3 posti liberi" in r.text
    assert 'href="/devices" class="nav-item" aria-current="page"' in r.text
    assert 'href="/devices/new" class="nav-item" aria-current' not in r.text


def test_italian_date():
    import datetime as dt

    from mazeid.web.templating import italian_date

    assert italian_date(dt.datetime(2026, 11, 16, 23, 30, tzinfo=dt.UTC)) == (
        "martedì 17 novembre 2026"
    )


async def test_new_page_error_keeps_add_nav_active(web_settings, session):
    me = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        r = await c.post("/devices", data=_form(name="", platform="apple"))
    assert r.status_code == 422
    assert 'href="/devices/new" class="nav-item" aria-current="page"' in r.text
    assert 'href="/devices" class="nav-item" aria-current' not in r.text


@pytest.mark.parametrize(
    ("ua", "kind"),
    [
        ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X)", "iPhone"),
        ("Mozilla/5.0 (iPad; CPU OS 18_1 like Mac OS X)", "iPad"),
        ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)", "Mac"),
        ("Mozilla/5.0 (Linux; Android 15; Pixel 9) Mobile Safari", "Telefono Android"),
        ("Mozilla/5.0 (Linux; Android 15; SM-X710) Safari", "Tablet Android"),
        ("Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "PC Windows"),
        ("Mozilla/5.0 (X11; Linux x86_64)", "PC Linux"),
        ("Mozilla/5.0 (X11; CrOS x86_64 14541.0.0)", None),
        ("curl/8", None),
    ],
)
def test_detect_device_kind(ua, kind):
    from mazeid.i18n import get_translator
    from mazeid.web.devices import detect_device_kind

    key = detect_device_kind(ua)
    assert (get_translator("it")(key) if key else None) == kind


async def test_stylesheet_url_is_versioned_by_content(web_settings, session):
    import hashlib
    from pathlib import Path

    import mazeid.web as web

    # The version hashes every file under static/ (path + bytes), in path order.
    root = Path(web.__file__).parent / "static"
    digest = hashlib.sha256()
    for f in sorted(p for p in root.rglob("*") if p.is_file()):
        digest.update(f.relative_to(root).as_posix().encode())
        digest.update(f.read_bytes())
    version = digest.hexdigest()[:12]
    me = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        r = await c.get("/devices")
    assert f'href="/static/style.css?v={version}"' in r.text


def _popover(html: str, popover_id: str) -> str:
    """The markup of one confirmation popover, from its opening tag to the end of its form."""
    start = html.index(f'id="{popover_id}" class="confirm" popover')
    return html[start : html.index("</form>", start)]


async def test_destructive_actions_ask_for_confirmation(web_settings, session, issuing_ca):
    from mazeid.services.devices import create_device

    me = await make_user(session)
    device, _ = await create_device(
        session, me, "iPhone di Anna", Platform.apple, ca=issuing_ca, settings=sample()
    )
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        html = (await c.get("/devices")).text
    for kind, action, consequence in [
        ("revoke", f"/devices/{device.id}/revoke", "non potrà più collegarsi"),
        ("renew", f"/devices/{device.id}/renew", "resta valido finché il nuovo"),
    ]:
        pid = f"{kind}-{device.id}"
        # The visible button only opens the popover; the real form lives inside it.
        assert re.search(
            rf'<button type="button" class="[^"]*confirm-trigger" popovertarget="{pid}"', html
        )
        pop = _popover(html, pid)
        assert "«iPhone di Anna»" in pop and consequence in pop
        assert f'<form method="post" action="{action}"' in pop
        assert f'name="csrf_token" value="{CSRF}"' in pop
        assert f'popovertarget="{pid}" popovertargetaction="hide" autofocus>Annulla' in pop
        assert html.count(f'action="{action}"') == 1  # no second, unconfirmed form


async def test_archived_device_is_hidden_from_the_owner_list(web_settings, session, issuing_ca):
    import datetime as dt

    from mazeid.services.devices import create_device

    me = await make_user(session)
    shown, _ = await create_device(
        session, me, "visibile", Platform.android, ca=issuing_ca, settings=sample()
    )
    gone, _ = await create_device(
        session, me, "archiviato", Platform.android, ca=issuing_ca, settings=sample()
    )
    gone.not_after = dt.datetime.now(dt.UTC) - dt.timedelta(days=1)  # expired, never revoked
    gone.archived_at = dt.datetime.now(dt.UTC)
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        html = (await c.get("/devices")).text
    assert "visibile" in html and "archiviato" not in html


# ---- connected state on the cards ---------------------------------------------------


def _english(web_settings):
    return web_settings.model_copy(update={"language": "en"})


def _presence_card(page: str, name: str) -> str:
    start = page.index(f'<strong class="name">{name}</strong>')
    card = page[page.rindex("<li", 0, start) : page.index("</li>", start)]
    m = re.search(r'<p class="presence.*?</p>', card, re.S)
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", m.group(0) if m else "")).strip()


async def _owned(session, user, name, **kw):
    from tests.test_device_stats import make_device as owned_device

    kw.setdefault("last_mac", "02-AA-BB-CC-DD-01")
    kw.setdefault("last_ap", "AA-BB-CC-00-11-22:Sample-ID")
    kw.setdefault("last_site", "site-a")
    return await owned_device(session, user, name, **kw)


async def _page(settings, session, user, app=None):
    async with auth_client(settings, session, user, app) as c:
        return (await c.get("/devices")).text


async def test_card_connected_from_accounting(web_settings, session):
    from tests.test_presence import make_ap, make_session

    user = await make_user(session)
    d = await _owned(session, user, "Sample-Phone")
    ap = await make_ap(session, name="Sample-AP")
    await make_session(session, d, ap, framed_ip="10.0.70.1")
    await session.commit()
    text = _presence_card(await _page(_english(web_settings), session, user), "Sample-Phone")
    assert "Connected" in text and "Not connected" not in text
    assert "since" in text and "Sample-AP" in text
    assert "02-AA-BB-CC-DD-01" in text and "10.0.70.1" in text
    assert "private address" in text  # 02 has the locally-administered bit
    assert "controller" not in text


async def test_card_not_connected_with_last_seen(web_settings, session):
    from tests.test_presence import make_ap

    user = await make_user(session)
    seen = dt.datetime.now(dt.UTC) - dt.timedelta(hours=3)
    await _owned(session, user, "Sample-Tablet", last_seen_at=seen, last_mac="00-AA-BB-CC-DD-02")
    await make_ap(session)  # the AP reports accounting, there is no session
    await session.commit()
    text = _presence_card(await _page(_english(web_settings), session, user), "Sample-Tablet")
    assert "Not connected" in text and "last seen" in text
    assert "private address" not in text and "10.0" not in text


async def test_card_unknown_without_accounting_or_controller(web_settings, session):
    user = await make_user(session)
    await _owned(session, user, "Sample-Laptop")
    await session.commit()
    text = _presence_card(await _page(_english(web_settings), session, user), "Sample-Laptop")
    assert "Unknown" in text and "does not report connections" in text
    assert "Connected" not in text


async def test_controller_fallback_when_ap_sends_no_accounting(web_settings, session):
    from mazeid.services.omada_types import ClientInfo
    from tests.factories import make_app
    from tests.test_presence import FakeLookup, make_ap

    user = await make_user(session)
    await _owned(session, user, "Sample-Phone", last_mac="00-AA-BB-CC-DD-03")
    await make_ap(session, last_acct_at=None)
    await session.commit()
    settings = _english(web_settings)
    app = make_app(settings, session)
    info = ClientInfo(
        "10.0.70.9", "Sample-AP", "Sample-ID", True, host_name="sample-host", model="M1"
    )
    app.state.ip_lookups = {"site-a": FakeLookup({"00-AA-BB-CC-DD-03": info})}
    text = _presence_card(await _page(settings, session, user, app), "Sample-Phone")
    assert "Connected" in text and "10.0.70.9" in text and "Sample-AP" in text
    assert "from the controller" in text
    assert "sample-host" in text


async def test_card_detail_has_no_leading_separator_without_since(web_settings, session):
    from mazeid.services.omada_types import ClientInfo
    from tests.factories import make_app
    from tests.test_presence import FakeLookup, make_ap

    user = await make_user(session)
    await _owned(session, user, "Sample-Phone", last_mac="00-AA-BB-CC-DD-03")
    await make_ap(session, last_acct_at=None)
    await session.commit()
    settings = _english(web_settings)
    app = make_app(settings, session)
    info = ClientInfo("10.0.70.9", "Sample-AP", "Sample-ID", True)  # a controller gives no start
    app.state.ip_lookups = {"site-a": FakeLookup({"00-AA-BB-CC-DD-03": info})}
    page = await _page(settings, session, user, app)
    detail = re.search(r'<span class="pdetail">(.*?)</span>', page, re.S).group(1)
    assert not detail.strip().startswith("·")
    assert "Sample-AP" in detail and "10.0.70.9" in detail


async def test_card_new_address_hint_and_escaping(web_settings, session):
    from tests.test_presence import make_ap, make_session

    user = await make_user(session)
    d = await _owned(session, user, "Sample-Phone", last_mac="00-AA-BB-CC-DD-09")
    ap = await make_ap(session, name="<b>AP</b>")
    await make_session(session, d, ap, mac="00-AA-BB-CC-DD-10")
    await session.commit()
    page = await _page(_english(web_settings), session, user)
    assert "new address" in _presence_card(page, "Sample-Phone")
    assert "<b>AP</b>" not in page and "&lt;b&gt;AP&lt;/b&gt;" in page


async def test_card_presence_in_italian(web_settings, session):
    user = await make_user(session)
    await _owned(session, user, "Sample-Laptop")
    await session.commit()
    text = _presence_card(
        await _page(web_settings.model_copy(update={"language": "it"}), session, user),
        "Sample-Laptop",
    )
    assert "Sconosciuto" in text


# ---- "old profile still in use" notice ----------------------------------------------------


async def _stale_setup(
    session, user, name="Sample-Old", *, revoked=True, ago_days=1, count=3, **kw
):
    from mazeid.models import RadiusReject

    now = dt.datetime.now(dt.UTC)
    flag = {"revoked_at": now} if revoked else {}
    d = await _owned(session, user, name, **flag)
    at = now - dt.timedelta(days=ago_days)
    session.add(
        RadiusReject(
            window_start=at,
            first_at=at,
            last_at=at,
            count=count,
            kind="client_rejected_server_cert",
            mac=kw.pop("mac", "02-AA-BB-CC-DD-77"),
            claimed_device_id=d.id,
            **kw,
        )
    )
    await session.flush()
    return d


async def test_notice_for_revoked_profile_still_trying(web_settings, session):
    user = await make_user(session)
    from mazeid.models import RadiusReject

    d = await _stale_setup(session, user, "Sample-<Old>", count=3)
    at = dt.datetime.now(dt.UTC) - dt.timedelta(hours=2)  # another bucket, same device and MAC
    session.add(
        RadiusReject(
            window_start=at,
            first_at=at,
            last_at=at,
            count=4,
            kind="timeout",
            mac="02-AA-BB-CC-DD-77",
            claimed_device_id=d.id,
        )
    )
    await session.commit()
    page = await _page(_english(web_settings), session, user)
    assert "uses the name of" in page and "Sample-&lt;Old&gt;" in page
    assert "Sample-<Old>" not in page
    assert "02-AA-BB-CC-DD-77" in page and "attempts: 7" in page


async def test_notice_for_archived_device(web_settings, session):
    user = await make_user(session)
    d = await _stale_setup(session, user, "Sample-Arch", revoked=False)
    d.archived_at = dt.datetime.now(dt.UTC)
    await session.commit()
    assert "uses the name of" in await _page(_english(web_settings), session, user)


async def test_notice_ignores_active_device(web_settings, session):
    user = await make_user(session)
    await _stale_setup(session, user, revoked=False)
    await session.commit()
    assert "uses the name of" not in await _page(_english(web_settings), session, user)


async def test_notice_only_for_owner(web_settings, session):
    owner = await make_user(session)
    other = await make_user(session)
    await _stale_setup(session, owner)
    await session.commit()
    assert "uses the name of" not in await _page(_english(web_settings), session, other)


async def test_notice_ignores_older_than_7_days(web_settings, session):
    user = await make_user(session)
    await _stale_setup(session, user, ago_days=8)
    await session.commit()
    assert "uses the name of" not in await _page(_english(web_settings), session, user)


async def test_notice_in_italian_and_capped_at_five(web_settings, session):
    user = await make_user(session)
    for i in range(7):
        await _stale_setup(session, user, f"Sample-Old{i}", mac=f"02-AA-BB-CC-DD-{i:02d}")
    await session.commit()
    page = await _page(web_settings.model_copy(update={"language": "it"}), session, user)
    assert "usa il nome di" in page
    assert page.count("usa il nome di") == 5
