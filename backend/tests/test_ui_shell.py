"""The responsive shell: sidebar / rail / phone bars, theme switch and the bare layout."""

import datetime as dt
import re
import uuid
from pathlib import Path

from mazeid.i18n import get_translator
from mazeid.models import Device, Platform
from mazeid.web.templating import _env
from tests.factories import auth_client, make_user

STATIC = Path(__file__).parent.parent / "mazeid" / "web" / "static"
KEY_ICON = '<circle cx="8" cy="15" r="4"/>'
MARK_ICON = "M2.5 9.5H9.5a7 7 0 0 1 7 7V23.5"
ADMIN_LINKS = [
    "/admin",
    "/admin/users",
    "/admin/sites",
    "/admin/network",
    "/admin/auth",
    "/admin/profiles",
    "/admin/security",
    "/admin/ca",
    "/admin/config",
    "/admin/audit",
]


async def _page(web_settings, session, path, groups):
    user = await make_user(session, groups=groups)
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        r = await c.get(path)
    assert r.status_code == 200
    return r.text


def _sidebar_hrefs(html: str) -> list[str]:
    side = re.search(r'<aside class="sb".*?</aside>', html, re.S)
    assert side
    return re.findall(r'<a href="([^"]+)" class="nav-item"', side.group(0))


def _tabs(html: str) -> list[str]:
    bar = re.search(r'<nav class="tbar".*?</nav>', html, re.S)
    assert bar
    return re.findall(r'<a href="([^"]+)" class="tab-item"', bar.group(0))


async def test_brand_mark_is_the_logo(web_settings, session):
    for groups in (("family",), ("wifi-admin",)):
        html = await _page(web_settings, session, "/devices", groups)
        assert MARK_ICON in html
        assert KEY_ICON not in html


async def test_user_has_no_admin_nav(web_settings, session):
    html = await _page(web_settings, session, "/devices", ("family",))
    assert _sidebar_hrefs(html) == ["/devices", "/devices/new", "/password-backup"]
    assert "/admin" not in html


async def test_admin_nav_entries(web_settings, session):
    html = await _page(web_settings, session, "/devices", ("wifi-admin",))
    assert _sidebar_hrefs(html) == ["/devices", "/devices/new", "/password-backup", *ADMIN_LINKS]


async def test_tab_bar_items_for_user_and_admin(web_settings, session):
    user = await _page(web_settings, session, "/devices", ("family",))
    assert _tabs(user) == ["/devices", "/devices/new", "/password-backup", "/account"]
    admin = await _page(web_settings, session, "/admin", ("wifi-admin",))
    assert _tabs(admin) == ["/devices", "/admin", "/admin/auth", "#nav"]
    assert 'id="nav"' in admin  # the "more" target is the full navigation


async def test_theme_switch_hidden_without_js(web_settings, session):
    html = await _page(web_settings, session, "/devices", ("family",))
    m = re.search(r'<div class="theme-switch"[^>]*>', html)
    assert m and " hidden" in m.group(0)
    assert len(re.findall(r'data-theme-choice="(?:system|light|dark)"', html)) == 3
    js = (STATIC / "theme.js").read_text()
    assert "theme-switch" in js and "hidden" in js


async def test_breadcrumb_and_logout(web_settings, session):
    html = await _page(web_settings, session, "/admin/security", ("wifi-admin",))
    assert '<nav class="crumb"' in html
    assert 'action="/auth/logout"' in html and 'name="csrf_token"' in html


def test_bare_layout_for_install_and_message_pages():
    t = get_translator("it")
    html = _env.get_template("message.html").render(
        user=None,
        t=t,
        brand="MazeID",
        theme="system",
        lang="it",
        path="/x",
        csrf_token="",
        title="Titolo",
        text="Testo",
        link=None,
        STATIC_VERSION="1",
    )
    assert '<body class="bare"' in html
    assert 'class="sb"' not in html and 'class="tbar"' not in html
    assert "bare-card" in html and "Testo" in html
    assert 'class="sb-brand"' in html and 'class="sb-mark"' in html and MARK_ICON in html


def _device(owner, **kw):
    kw.setdefault("not_after", dt.datetime.now(dt.UTC) + dt.timedelta(days=30))
    return Device(
        owner_id=owner.id,
        name="d",
        platform=Platform.android,
        serial=uuid.uuid4().hex,
        cert_cn=str(uuid.uuid4()),
        **kw,
    )


def _counts(html: str) -> dict[str, str]:
    found = {}
    for href, body in re.findall(r'<a href="([^"]+)" class="nav-item"[^>]*>(.*?)</a>', html, re.S):
        n = re.search(r'<span class="n">(\d+)</span>', body)
        if n:
            found[href] = n.group(1)
    return found


async def test_sidebar_counts_for_user_and_admin(web_settings, session):
    now = dt.datetime.now(dt.UTC)
    user = await make_user(session)
    other = await make_user(session)
    admin = await make_user(session, groups=("wifi-admin",))
    session.add_all(
        [
            _device(user),
            _device(user),
            _device(user, revoked_at=now),  # not active
            _device(user, not_after=now - dt.timedelta(days=1)),  # expired
            _device(other),
            _device(other, archived_at=now, revoked_at=now),  # archived: not live
        ]
    )
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        html = (await c.get("/devices")).text
    assert _counts(html) == {"/devices": "2"}
    async with auth_client(web_settings, session, admin) as c:
        html = (await c.get("/admin")).text
    # mine = 0 (the admin owns none); all = the 5 live devices, as the /admin total
    assert _counts(html) == {"/devices": "0", "/admin": "5"}


async def test_counts_failure_only_hides_badges(web_settings, session, monkeypatch):
    async def boom(request, session):
        raise RuntimeError("db down")

    monkeypatch.setattr("mazeid.web.shell._load", boom)
    user = await make_user(session)
    session.add(_device(user))
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        r = await c.get("/devices")
    assert r.status_code == 200
    assert _counts(r.text) == {}


async def test_counts_not_loaded_outside_shell_pages(web_settings, session, monkeypatch):
    calls = []

    async def spy(request, session):
        calls.append(request.url.path)

    monkeypatch.setattr("mazeid.web.shell._load", spy)
    user = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        await c.post("/radius/authorize", json={})
        await c.get("/readyz")
        await c.post("/auth/logout", data={})
        assert calls == []
        await c.get("/devices")
    assert calls == ["/devices"]
