"""Install links: a one-time link that adds a device from the device that opens it."""

import asyncio
import datetime as dt
import hashlib
import html
import os
import re
from urllib.parse import parse_qs, unquote, urlsplit

import pytest
from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from mazeid.models import AuditLog, Device, InstallLink, Platform, User
from mazeid.services.devices import DeviceError, create_device
from mazeid.services.install_links import (
    MAX_ACTIVE_LINKS,
    WRONG_USER,
    LinkGone,
    create_link,
    hash_token,
    redeem_link,
)
from mazeid.services.security import link_stats, wrong_user_attempts
from mazeid.web.links import share_links
from tests.factories import CSRF, auth_client, make_client, make_user, sample

ANDROID_UA = "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 Chrome/140 Mobile"
IPHONE_UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15"
URL_RE = re.compile(r'id="install-url"[^>]*value="([^"]+)"')


def _form(**kw) -> dict:
    return {"csrf_token": CSRF, **kw}


async def _send(client, name="Tablet", platform="") -> tuple[str, str]:
    """Create a link through the page; returns (token, page html)."""
    r = await client.post("/devices/send", data=_form(name=name, platform=platform))
    assert r.status_code == 200, r.text
    assert r.headers["cache-control"] == "no-store"
    url = html.unescape(URL_RE.search(r.text).group(1))
    parts = urlsplit(url)
    assert url.startswith("http://localhost:8000/install?t=")
    assert parts.path == "/install"  # the token never sits in the (access-logged) path
    return parse_qs(parts.query)["t"][0], r.text


async def _link(session, token: str) -> InstallLink:
    stmt = (
        select(InstallLink)
        .where(InstallLink.token_hash == hash_token(token))
        .execution_options(populate_existing=True)
    )
    return (await session.execute(stmt)).scalar_one()


async def _actions(session) -> list[tuple[str, str | None]]:
    rows = await session.execute(
        select(AuditLog.action, User.username)
        .outerjoin(User, User.id == AuditLog.actor_id)
        .order_by(AuditLog.id)
    )
    return [(a, u) for a, u in rows.all()]


# ---- create --------------------------------------------------------------------------------


async def test_token_is_never_stored_in_clear(web_settings, session):
    me = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        token, _ = await _send(c)
    assert len(token) >= 43  # 32 random bytes, URL-safe base64
    link = await _link(session, token)
    assert link.token_hash == hashlib.sha256(token.encode()).hexdigest()
    assert link.used_at is None and link.platform is None
    assert link.owner_id == me.id and link.created_by == me.id
    assert dt.timedelta(hours=23, minutes=59) < link.expires_at - link.created_at
    assert link.expires_at - link.created_at <= dt.timedelta(hours=24)
    for table in ("install_links", "audit_log"):
        rows = await session.execute(text(f"SELECT row_to_json(t)::text FROM {table} t"))  # noqa: S608
        assert token not in "\n".join(rows.scalars().all())
    assert (await session.execute(select(Device))).first() is None  # no certificate yet


async def test_add_page_offers_the_link_path(web_settings, session):
    me = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        r = await c.get("/devices/new")
        assert 'href="/devices/send"' in r.text and "Invia a un altro dispositivo" in r.text
        r = await c.get("/devices/send")
    assert r.status_code == 200 and 'action="/devices/send"' in r.text


async def test_create_requires_csrf_and_valid_name(web_settings, session):
    me = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        r = await c.post("/devices/send", data={"name": "x"})
        assert r.status_code == 403
        r = await c.post("/devices/send", data=_form(name="  "))
        assert r.status_code == 422
    assert (await session.execute(select(InstallLink))).first() is None


async def test_ready_page_share_actions(web_settings, session):
    me = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        token, page = await _send(c, name="iPad di Anna", platform="apple")
    url = f"http://localhost:8000/install?t={token}"
    hrefs = [html.unescape(h) for h in re.findall(r'href="([^"]+)"', page)]
    mailto = next(h for h in hrefs if h.startswith("mailto:"))
    wa = next(h for h in hrefs if h.startswith("https://wa.me/"))
    tg = next(h for h in hrefs if h.startswith("https://t.me/share/url"))
    body = parse_qs(urlsplit(mailto).query)["body"][0]
    assert url in body and "24 ore" in body and "Accedi con il tuo account" in body
    assert url in parse_qs(urlsplit(wa).query)["text"][0]
    q = parse_qs(urlsplit(tg).query)
    assert q["url"] == [url] and url not in q["text"][0]
    assert '<script src="/static/share.js' in page and "hidden" in page
    assert (await _link(session, token)).platform is Platform.apple


def test_share_urls_are_percent_encoded():
    url = "https://wifi.example/install/a-b_c"
    s = share_links(url, "Oggetto & co?", "Riga 1\nRiga 2 + #x " + url, "Testo & = " + url, "a b")
    assert s.mailto == (
        "mailto:?subject=Oggetto%20%26%20co%3F"
        "&body=Riga%201%0ARiga%202%20%2B%20%23x%20https%3A%2F%2Fwifi.example%2Finstall%2Fa-b_c"
    )
    assert "+" not in s.mailto  # spaces are %20: mail clients show "+" literally
    assert s.whatsapp == (
        "https://wa.me/?text=Testo%20%26%20%3D%20https%3A%2F%2Fwifi.example%2Finstall%2Fa-b_c"
    )
    assert s.telegram == (
        "https://t.me/share/url?url=https%3A%2F%2Fwifi.example%2Finstall%2Fa-b_c&text=a%20b"
    )
    assert unquote(urlsplit(s.mailto).query.split("&")[0].split("=", 1)[1]) == "Oggetto & co?"


async def test_cap_checked_at_creation(web_settings, session, issuing_ca):
    me = await make_user(session, max_devices=1)
    await create_device(session, me, "uno", Platform.apple, ca=issuing_ca, settings=web_settings)
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        r = await c.post("/devices/send", data=_form(name="due"))
    assert r.status_code == 409 and "limite" in r.text.lower()
    assert (await session.execute(select(InstallLink))).first() is None


async def test_at_most_ten_pending_links(session):
    me = await make_user(session)
    s = sample()
    for i in range(MAX_ACTIVE_LINKS):
        await create_link(session, me, f"d{i}", None, settings=s)
    await session.commit()
    with pytest.raises(DeviceError) as exc:
        await create_link(session, me, "eleven", None, settings=s)
    assert exc.value.key == "error.links_limit"
    await session.rollback()
    await session.refresh(me)
    # Expired and cancelled links free a slot.
    await session.execute(
        update(InstallLink)
        .where(InstallLink.name == "d0")
        .values(expires_at=dt.datetime.now(dt.UTC) - dt.timedelta(seconds=1))
    )
    await session.execute(
        update(InstallLink)
        .where(InstallLink.name == "d1")
        .values(revoked_at=dt.datetime.now(dt.UTC))
    )
    await create_link(session, me, "eleven", None, settings=s)
    await create_link(session, me, "twelve", None, settings=s)


# ---- redeem --------------------------------------------------------------------------------


async def test_login_required_with_next(web_settings, session):
    from mazeid.auth.oidc import NEXT_KEY, safe_next

    async with make_client_for(web_settings, session) as c:
        r = await c.get("/install", params={"t": "abc_DEF-123"})
        assert r.status_code == 302
        assert r.headers["location"] == "/auth/login?next=%2Finstall%3Ft%3Dabc_DEF-123"
        # The login keeps the whole relative target (query included) for after the callback.
        r = await c.get(r.headers["location"])
        assert r.status_code == 302 and r.headers["location"].startswith("https://auth.example")
        assert "abc_DEF-123" not in urlsplit(r.headers["location"]).path
    assert safe_next("/install?t=abc_DEF-123") == "/install?t=abc_DEF-123"
    assert safe_next("//evil.example/install?t=x") == "/"
    assert NEXT_KEY == "next"


async def test_login_round_trip_returns_to_the_link(web_settings, session, monkeypatch):
    """After the OIDC callback the browser lands back on /install?t=... with the query intact."""
    from unittest.mock import AsyncMock

    from tests.factories import make_app

    me = await make_user(session, sub="sub-anna", username="anna")
    _, token = await create_link(session, me, "Tablet", None, settings=web_settings)
    await session.commit()
    app = make_app(web_settings, session)
    claims = {"sub": "sub-anna", "preferred_username": "anna", "groups": ["family"]}
    monkeypatch.setattr(
        app.state.oauth.authentik,
        "authorize_access_token",
        AsyncMock(return_value={"access_token": "at", "id_token": "it", "userinfo": claims}),
    )
    async with make_client(app) as c:
        r = await c.get("/install", params={"t": token})
        r = await c.get(r.headers["location"])  # /auth/login?next=... -> authentik
        r = await c.get("/auth/callback?code=x&state=y")
        assert r.headers["location"] == f"/install?t={token}"
        r = await c.get(r.headers["location"])
    assert r.status_code == 200 and "Tablet" in r.text


def make_client_for(settings, session):
    from tests.factories import make_app

    return make_client(make_app(settings, session))


async def test_owner_redeems_once(web_settings, session):
    me = await make_user(session, username="anna")
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        token, _ = await _send(c, name="Pixel")
        r = await c.get("/install", params={"t": token}, headers={"user-agent": ANDROID_UA})
        assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
        assert "Pixel" in r.text and 'value="android" checked' in r.text
        assert "riconosciuto" in r.text.lower()
        r = await c.post("/install", data=_form(t=token, platform="android"))
        assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
        assert "data:application/x-pkcs12;base64," in r.text
        again = await c.post("/install", data=_form(t=token, platform="android"))
        assert again.status_code == 404
    link = await _link(session, token)
    device = (await session.execute(select(Device))).scalar_one()
    assert link.used_at is not None and link.used_device_id == device.id
    assert device.owner_id == me.id and device.name == "Pixel"
    assert device.platform is Platform.android
    assert await _actions(session) == [
        ("install_link.create", "anna"),
        ("device.create", "anna"),
        ("install_link.redeem", "anna"),
    ]
    create_row = (
        await session.execute(select(AuditLog).where(AuditLog.action == "device.create"))
    ).scalar_one()
    assert create_row.detail["install_link"] == str(link.id)


async def test_platform_override_on_confirm(web_settings, session):
    me = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        token, _ = await _send(c, name="Mac", platform="")
        r = await c.get("/install", params={"t": token}, headers={"user-agent": IPHONE_UA})
        assert 'value="apple" checked' in r.text
        r = await c.post("/install", data=_form(t=token))
        assert r.status_code == 422  # a type is required
        r = await c.post("/install", data=_form(t=token, platform="linux"))
    assert r.status_code == 200
    device = (await session.execute(select(Device))).scalar_one()
    assert device.platform is Platform.linux


async def test_apple_bundle_like_normal_flow(web_settings, session):
    me = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        token, _ = await _send(c, name="iPhone", platform="apple")
        r = await c.post("/install", data=_form(t=token, platform="apple"))
    assert r.headers["content-type"] == "application/x-apple-aspen-config"
    assert 'filename="Sample-ID.mobileconfig"' in r.headers["content-disposition"]


async def test_admin_redeems_for_the_owner(web_settings, session):
    owner = await make_user(session, username="anna")
    admin = await make_user(session, groups=["wifi-admin"], username="root")
    await session.commit()
    async with auth_client(web_settings, session, owner) as c:
        token, _ = await _send(c, name="Laptop")
    app_admin = auth_client(web_settings, session, admin)
    async with app_admin as c:
        r = await c.get("/install", params={"t": token}, headers={"user-agent": ANDROID_UA})
        assert r.status_code == 200 and "anna" in r.text
        r = await c.post("/install", data=_form(t=token, platform="android"))
    assert r.status_code == 200
    device = (await session.execute(select(Device))).scalar_one()
    assert device.owner_id == owner.id
    actions = await _actions(session)
    assert ("device.create", "root") in actions and ("install_link.redeem", "root") in actions
    # Family cert rules (until the CA ends), not the admin's 365 days.
    assert device.not_after - device.created_at > dt.timedelta(days=360)


async def test_other_user_is_refused_and_recorded(web_settings, session):
    owner = await make_user(session, username="anna")
    other = await make_user(session, username="marco")
    await session.commit()
    async with auth_client(web_settings, session, owner) as c:
        token, _ = await _send(c)
    async with auth_client(web_settings, session, other) as c:
        r = await c.get("/install", params={"t": token})
        assert r.status_code == 403 and "altro account" in r.text
        r = await c.post("/install", data=_form(t=token, platform="android"))
        assert r.status_code == 403
    assert (await session.execute(select(Device))).first() is None
    assert (await _link(session, token)).used_at is None
    assert [a for a in await _actions(session) if a[0] == WRONG_USER] == [
        (WRONG_USER, "marco"),
        (WRONG_USER, "marco"),
    ]
    async with auth_client(web_settings, session, owner) as c:  # still usable by the owner
        r = await c.post("/install", data=_form(t=token, platform="android"))
    assert r.status_code == 200


async def test_dead_tokens_look_the_same(web_settings, session):
    owner = await make_user(session)
    other = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, owner) as c:
        used, _ = await _send(c, name="a")
        expired, _ = await _send(c, name="b")
        revoked, _ = await _send(c, name="c")
        assert (await c.post("/install", data=_form(t=used, platform="linux"))).status_code == 200
        await session.execute(
            update(InstallLink)
            .where(InstallLink.token_hash == hash_token(expired))
            .values(expires_at=dt.datetime.now(dt.UTC) - dt.timedelta(seconds=1))
        )
        link = await _link(session, revoked)
        r = await c.post(f"/devices/links/{link.id}/revoke", data=_form())
        assert r.status_code == 303
        await session.commit()
        unknown = "x" * 43
        pages = set()
        for token in (used, expired, revoked, unknown):
            for r in (
                await c.get("/install", params={"t": token}),
                await c.post("/install", data=_form(t=token, platform="linux")),
            ):
                assert r.status_code == 404, token
                pages.add(r.text)
    assert len(pages) == 1
    assert "non funziona più" in pages.pop()
    assert len((await session.execute(select(Device))).scalars().all()) == 1
    # A wrong user on a dead link gets the same page (and is still recorded).
    async with auth_client(web_settings, session, other) as c:
        r = await c.get("/install", params={"t": expired})
    assert r.status_code == 404 and "non funziona più" in r.text
    assert (await session.execute(select(AuditLog).where(AuditLog.action == WRONG_USER))).first()


async def test_cap_checked_at_redemption(web_settings, session, issuing_ca):
    me = await make_user(session, max_devices=1)
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        token, _ = await _send(c, name="later")
        await create_device(
            session, me, "now", Platform.apple, ca=issuing_ca, settings=web_settings
        )
        await session.commit()
        r = await c.post("/install", data=_form(t=token, platform="android"))
        assert r.status_code == 409 and "limite" in r.text.lower()
    assert (await _link(session, token)).used_at is None  # rolled back: still usable
    assert len((await session.execute(select(Device))).scalars().all()) == 1


async def test_concurrent_redemptions_only_one_wins(session, issuing_ca):
    owner = await make_user(session)
    link, _ = await create_link(session, owner, "race", None, settings=sample())
    await session.commit()
    engine = create_async_engine(os.environ["WIFI_DATABASE_URL"], pool_size=4)

    async def one() -> bool:
        async with AsyncSession(engine, expire_on_commit=False) as s:
            me = await s.get(User, owner.id)
            mine = await s.get(InstallLink, link.id)
            assert me is not None and mine is not None
            try:
                await redeem_link(s, mine, me, Platform.android, ca=issuing_ca, settings=sample())
            except LinkGone:
                await s.rollback()
                return False
            await asyncio.sleep(0.05)  # hold the claim while the other request waits
            await s.commit()
            return True

    try:
        results = await asyncio.gather(one(), one(), one())
    finally:
        await engine.dispose()
    assert sorted(results) == [False, False, True]
    assert len((await session.execute(select(Device))).scalars().all()) == 1
    redeems = await session.execute(
        select(AuditLog).where(AuditLog.action == "install_link.redeem")
    )
    assert len(redeems.scalars().all()) == 1


# ---- manage --------------------------------------------------------------------------------


async def test_pending_links_listed_and_revoked(web_settings, session):
    me = await make_user(session, username="anna")
    other = await make_user(session)
    admin = await make_user(session, groups=["wifi-admin"], username="root")
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        await _send(c, name="Tablet cucina")
        token, _ = await _send(c, name="Portatile")
        page = await c.get("/devices")
        assert "Link in attesa" in page.text and "Tablet cucina" in page.text
        assert 'popovertarget="link-revoke-' in page.text and "Tienilo" in page.text
    link = await _link(session, token)
    async with auth_client(web_settings, session, other) as c:
        r = await c.post(f"/devices/links/{link.id}/revoke", data=_form())
        assert r.status_code == 404  # other people's links do not exist
        assert "Link in attesa" not in (await c.get("/devices")).text
    async with auth_client(web_settings, session, admin) as c:
        page = await c.get("/admin")
        assert "Portatile" in page.text and "anna" in page.text
        r = await c.post(f"/admin/links/{link.id}/revoke", data=_form())
        assert r.status_code == 303 and r.headers["location"] == "/admin#links"
        page = await c.get("/admin")
        assert "Portatile" not in page.text
    link = await _link(session, token)
    assert link.revoked_at is not None
    assert ("install_link.revoke", "root") in await _actions(session)


async def test_admin_revoke_requires_admin(web_settings, session):
    me = await make_user(session)
    link, _ = await create_link(session, me, "x", None, settings=web_settings)
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        r = await c.post(f"/admin/links/{link.id}/revoke", data=_form())
    assert r.status_code == 403


# ---- security page -------------------------------------------------------------------------


async def test_security_link_metrics(session):
    now = dt.datetime.now(dt.UTC)
    anna = await make_user(session, username="anna")
    marco = await make_user(session, username="marco")
    s = sample()
    links = [(await create_link(session, anna, f"l{i}", None, settings=s))[0] for i in range(5)]
    old, used, expired, revoked, _pending = links
    old.created_at = now - dt.timedelta(days=9)
    old.expires_at = now - dt.timedelta(days=8)  # created and expired before the window
    used.used_at = now - dt.timedelta(hours=2)
    expired.expires_at = now - dt.timedelta(hours=1)
    revoked.expires_at = now - dt.timedelta(hours=1)
    revoked.revoked_at = now - dt.timedelta(hours=3)  # cancelled, not "expired unused"
    session.add_all(
        [
            AuditLog(
                actor_id=marco.id,
                action=WRONG_USER,
                target=f"install_link:{used.id}",
                detail={"owner": str(anna.id), "name": "l1"},
                at=now - dt.timedelta(hours=1),
            ),
            AuditLog(
                actor_id=marco.id,
                action=WRONG_USER,
                target="install_link:x",
                detail={"owner": str(anna.id), "name": "old"},
                at=now - dt.timedelta(days=8),
            ),
        ]
    )
    await session.flush()
    stats = await link_stats(session, now)
    assert (stats.created, stats.used, stats.expired_unused, stats.wrong_user) == (4, 1, 1, 1)
    attempts = await wrong_user_attempts(session, now)
    assert [(a.user, a.owner, a.link_name) for a in attempts] == [("marco", "anna", "l1")]


async def test_security_page_shows_links(web_settings, session):
    admin = await make_user(session, groups=["wifi-admin"])
    anna = await make_user(session, username="anna")
    marco = await make_user(session, username="marco")
    await session.commit()
    async with auth_client(web_settings, session, anna) as c:
        token, _ = await _send(c, name="Tablet")
    async with auth_client(web_settings, session, marco) as c:
        await c.get("/install", params={"t": token})
    async with auth_client(web_settings, session, admin) as c:
        r = await c.get("/admin/security")
    assert r.status_code == 200
    assert 'id="link"' in r.text and "Link aperti con un altro account" in r.text
    assert "marco" in r.text and "Tablet" in r.text
