"""The other admin pages on the new design: users, sites, network access, profiles, CA, security
and the activity log."""

import datetime as dt
import json
import re
import uuid
from pathlib import Path

import pytest
from pydantic import SecretStr
from sqlalchemy import delete

from mazeid.i18n import get_translator
from mazeid.models import AuditLog, Device, Platform, WifiGroup
from tests.factories import CSRF, auth_client, make_app, make_user

ADMIN = ("wifi-admin",)
T = get_translator("it")
WEB = Path(__file__).parent.parent / "mazeid" / "web"
NOW = dt.datetime.now(dt.UTC)


@pytest.fixture
def two(web_settings, tmp_path):
    path = tmp_path / "sites.json"
    path.write_text(
        json.dumps(
            [
                {"name": "alpha", "display": "Alpha", "nas_subnets": ["10.0.0.0/16"]},
                {"name": "bravo", "display": "Bravo", "nas_subnets": ["10.20.0.0/16"]},
            ]
        )
    )
    return web_settings.model_copy(
        update={"sites_file": str(path), "radius_shared_secret": SecretStr("radius-test-secret")}
    )


async def _get(settings, session, url, groups=ADMIN):
    admin = await make_user(session, groups=groups, last_sync_ok_at=NOW)
    await session.commit()
    app = make_app(settings, session)
    async with auth_client(settings, session, admin, app=app) as c:
        return await c.get(url)


def _page_title(html: str) -> str:
    return re.search(r"<h1>(.*?)</h1>", html).group(1)


# ---- Utenti ---------------------------------------------------------------------------------


async def test_users_page_one_row_per_user(two, session):
    for name in ("ada", "bob", "cy"):
        await make_user(session, username=name, groups=("family",))
    await session.commit()
    r = await _get(two, session, "/admin/users")
    assert r.status_code == 200
    assert _page_title(r.text) == T("users.title")
    # No dialog: neither the page nor any part of the shell is inert.
    assert not re.search(r'<[^>]*class="(?:ap-pg|sb|topbar|mbar|tbar|skip)"[^>]*\binert\b', r.text)
    assert 'class="panel"' in r.text and 'class="ap-table"' in r.text
    rows = re.findall(r'<tr id="user-([^"]+)"', r.text)
    assert {"ada", "bob", "cy"} <= set(rows) and len(rows) == 4  # plus the admin
    assert r.text.count('class="av"') >= 4
    assert "ap-roles" in r.text  # role segment (links)


async def test_users_role_segment_keeps_other_filters(two, session):
    await make_user(session, username="ada", groups=("family",))
    await session.commit()
    r = await _get(two, session, "/admin/users?q=ad&stale=1")
    assert 'href="/admin/users?q=ad&amp;role=admin&amp;stale=1"' in r.text


# ---- Siti -----------------------------------------------------------------------------------


async def test_sites_page_one_card_per_site(two, session):
    r = await _get(two, session, "/admin/sites")
    assert _page_title(r.text) == T("nav.sites")
    assert r.text.count('<article class="ap-sc"') == 2
    assert 'id="site-alpha"' in r.text and 'id="site-bravo"' in r.text
    assert "10.20.0.0/16" in r.text


async def test_sites_toggle_posts_enable_disable(two, session):
    """The Toggle is the enable/disable form: a switch button posting to the existing routes with
    the CSRF token (works without JavaScript); the default site cannot be disabled."""
    r = await _get(two, session, "/admin/sites")
    bravo = re.search(r'<article class="ap-sc" id="site-bravo".*?</article>', r.text, re.S).group(0)
    form = re.search(
        r'<form class="ap-swf" method="post" action="([^"]+)">(.*?)</form>', bravo, re.S
    )
    assert form.group(1) == "/admin/sites/bravo/disable"
    assert 'name="csrf_token"' in form.group(2)
    assert 'role="switch" aria-checked="true"' in form.group(2)
    alpha = re.search(r'<article class="ap-sc" id="site-alpha".*?</article>', r.text, re.S).group(0)
    assert "ap-swf" in alpha and 'aria-disabled="true"' in alpha
    assert "/admin/sites/alpha/disable" not in alpha
    # Following the form: a quiet site asks for confirmation first (the Dialog), then applies.
    admin = await make_user(session, groups=ADMIN)
    await session.commit()
    async with auth_client(two, session, admin, app=make_app(two, session)) as c:
        data = {"csrf_token": CSRF}
        asked = await c.post(form.group(1), data=data)
        assert 'class="ap-scrim"' in asked.text and 'class="impact-list"' in asked.text
        assert 'action="/admin/sites/bravo/disable"' in asked.text
        _assert_shell_inert(asked.text)
        done = await c.post(form.group(1), data={**data, "confirm": "1"})
        assert done.status_code == 303
        after = await c.get("/admin/sites")
    assert 'action="/admin/sites/bravo/enable"' in after.text
    assert 'role="switch" aria-checked="false"' in after.text


async def test_site_form_fields_and_cancel(two, session):
    r = await _get(two, session, "/admin/sites/new")
    for name in ("name", "display", "nas_subnets", "csrf_token"):
        assert f'name="{name}"' in r.text
    assert 'href="/admin/sites"' in r.text


# ---- Accesso alla rete ----------------------------------------------------------------------


async def test_network_page_one_row_per_group(two, session):
    names = two.groups.access[:2]
    for n in names:
        session.add(WifiGroup(name=n, attributes={"wifi_vlan": 100}, synced_at=NOW))
    await session.commit()
    r = await _get(two, session, "/admin/network")
    assert _page_title(r.text) == T("network.title")
    rows = re.findall(r'<tr id="group-(\d+)"', r.text)
    assert len(rows) == len(two.groups.access)
    assert 'class="ap-rank">1<' in r.text


async def test_network_empty_state_before_first_sync(two, session):
    r = await _get(two, session, "/admin/network")
    assert T("network.empty_title") in r.text and "ap-table" not in r.text


# ---- Profili Wi-Fi --------------------------------------------------------------------------


async def test_profiles_options_are_radios_and_deadline_a_segment(two, session):
    r = await _get(two, session, "/admin/profiles")
    assert _page_title(r.text) == T("profiles.title")
    assert len(re.findall(r'<input type="radio" name="security"', r.text)) == 3
    assert len(re.findall(r'<input type="radio" name="deadline_days"', r.text)) == 4
    assert len(re.findall(r'<input type="radio" name="hidden"', r.text)) == 2
    assert len(re.findall(r'<input type="radio" name="mac_mode"', r.text)) == 2
    assert r.text.count('class="opt"') == 7 and "ap-sgr" in r.text
    assert 'action="/admin/profiles"' in r.text and 'name="csrf_token"' in r.text
    assert 'class="ap-table"' in r.text and 'class="num-col"' in r.text  # history


async def test_profiles_confirm_is_dialog_and_keeps_impact_list(two, session):
    owner = await make_user(session, username="owner")
    session.add(
        Device(
            owner_id=owner.id,
            name="d",
            platform=Platform.android,
            serial=uuid.uuid4().hex,
            cert_cn=str(uuid.uuid4()),
            not_after=NOW + dt.timedelta(days=30),
        )
    )
    admin = await make_user(session, groups=ADMIN)
    await session.commit()
    async with auth_client(two, session, admin, app=make_app(two, session)) as c:
        r = await c.post(
            "/admin/profiles", data={"csrf_token": CSRF, "security": "wpa2", "deadline_days": "7"}
        )
    html = r.text
    assert '<div class="ap-scrim">' in html
    assert 'class="ap-dialog" role="alertdialog" aria-modal="true"' in html
    dialog = html[html.index('class="ap-dialog"') :]
    assert '<ul class="impact-list">' in dialog
    assert T.plural("profiles.confirm_affected", 1) in dialog
    assert 'name="security" value="wpa2"' in dialog
    assert 'name="confirm" value="1"' in dialog and 'href="/admin/profiles"' in dialog
    assert html.index("ap-scrim") < html.index("ap-prof-form")  # the form stays behind the scrim
    assert '<div class="ap-pg" inert>' in html  # aria-modal is true: the page is inert
    _assert_shell_inert(html)


def _assert_shell_inert(html: str) -> None:
    """While a no-JS dialog is open the whole shell around it is inert, not only the page."""
    assert '<aside class="sb" id="nav" inert>' in html
    assert '<a class="skip" href="#main" inert>' in html  # no focus stop into an inert shell
    assert '<div class="topbar" inert>' in html and '<div class="mbar" inert>' in html
    assert re.search(r'<nav class="tbar" aria-label="[^"]*" inert>', html)


# ---- Certificati CA -------------------------------------------------------------------------


async def test_ca_page_cards_and_rotation_steps(two, session):
    r = await _get(two, session, "/admin/ca")
    assert _page_title(r.text) == T("nav.ca")
    assert r.text.count('<article class="ap-cc') >= 4  # root, issuing, older (none), signer
    assert T("ca.role_root") in r.text and T("ca.role_signer") in r.text
    assert r.text.count('class="st"') == 4 and 'class="cb"' in r.text  # steps + code block
    assert T("ca.step1_title") in r.text


# ---- Sicurezza ------------------------------------------------------------------------------


async def test_security_findings_render_as_check_items(two, session):
    owner = await make_user(session, username="dormant-owner")
    session.add(
        Device(
            owner_id=owner.id,
            name="Kindle",
            platform=Platform.android,
            serial=uuid.uuid4().hex,
            cert_cn=str(uuid.uuid4()),
            not_after=NOW + dt.timedelta(days=300),
            last_seen_at=NOW - dt.timedelta(days=90),
        )
    )
    await session.commit()
    r = await _get(two, session, "/admin/security")
    assert _page_title(r.text) == T("nav.security")
    items = re.findall(r'<li class="ap-ck" data-state="(\w+)"', r.text)
    assert "warn" in items
    assert T("sec.finding.dormant") in r.text
    assert 'href="#inattivi"' in r.text and 'id="inattivi"' in r.text
    assert 'class="ap-sr"' in r.text  # system state as ServerRows
    for anchor in ("revocati", "sconosciuti", "link", "copie", "inattivi", "utenti", "deroghe"):
        assert f'id="{anchor}"' in r.text


async def test_security_without_findings_is_one_ok_item(two, session):
    r = await _get(two, session, "/admin/security")
    assert re.findall(r'<li class="ap-ck" data-state="(\w+)"', r.text) == ["ok"]
    assert T("sec.nothing_to_report") in r.text


async def test_security_joins_by_site_are_bar_rows(two, session):
    r = await _get(two, session, "/admin/security")
    section = r.text[r.text.index('id="siti"') : r.text.index('id="revocati"')]
    assert section.count('class="ap-br"') == 4  # two sites x (24 h, 7 d)


# ---- Registro attività ----------------------------------------------------------------------


async def _audit_client(settings, session, admin):
    """A client whose first request already ran: that request imports the configured sites
    (an audit entry of its own), which the tests then clear."""
    client = auth_client(settings, session, admin, app=make_app(settings, session))
    await client.get("/admin/audit")
    await session.execute(delete(AuditLog))
    await session.flush()
    return client


async def test_audit_rows_grouped_by_day(web_settings, session):
    admin = await make_user(session, groups=ADMIN, username="amy")
    await session.commit()
    c = await _audit_client(web_settings, session, admin)
    day1 = dt.datetime(2026, 11, 26, 22, 10, tzinfo=dt.UTC)
    day2 = dt.datetime(2026, 11, 27, 9, 30, tzinfo=dt.UTC)
    for at, action, target in (
        (day1, "device.revoke", "device:1"),
        (day2, "profile.update", "profiles:v3"),
        (day2 + dt.timedelta(hours=1), "device.renew", "device:2"),
    ):
        session.add(
            AuditLog(at=at, actor_id=admin.id, action=action, target=target, detail={"k": "v"})
        )
    await session.commit()
    r = await c.get("/admin/audit")
    await c.aclose()
    assert _page_title(r.text) == T("nav.audit")
    assert r.text.count('<li class="ap-au">') == 3
    assert r.text.count('class="ap-day"') == 2  # one heading per local day
    assert '<time class="t">23:10</time>' in r.text  # Rome time
    assert "device.revoke" in r.text and "profiles:v3" in r.text
    assert '<span class="k">k</span> <span class="v">v</span>' in r.text  # detail pair kept


async def test_audit_empty(web_settings, session):
    admin = await make_user(session, groups=ADMIN)
    await session.commit()
    c = await _audit_client(web_settings, session, admin)
    await session.commit()
    r = await c.get("/admin/audit")
    await c.aclose()
    assert T("audit.empty_title") in r.text and "ap-au" not in r.text


# ---- shared rules ---------------------------------------------------------------------------

PAGES = (
    "admin_users admin_sites admin_site_form admin_network admin_profiles admin_ca admin_security "
    "admin_auth admin_audit _site_confirm ui/admin"
).split()


def test_ap_classes_match_between_templates_and_stylesheet():
    """Every ap- class in the admin page templates has a rule in the stylesheet and every ap-
    class the stylesheet styles (compound selectors included) is used by a template."""
    used: set[str] = set()
    for name in PAGES:
        src = (WEB / "templates" / f"{name}.html").read_text()
        for value in re.findall(r'class="([^"]*)"', re.sub(r"\{%.*?%\}", " ", src)):
            used |= {c for c in value.split() if c.startswith("ap-")}
        # classes passed through macro arguments and set in {% %} blocks
        used |= set(re.findall(r"""["'](ap-[\w-]+)["']""", src))
    css = (WEB / "static" / "style.css").read_text()
    admin = css[css.index("Admin pages (users, sites") :]
    styled = set(re.findall(r"\.(ap-[\w-]+)", admin))
    assert used, "no ap- classes found in the admin page templates"
    assert used <= styled, f"classes without a rule: {sorted(used - styled)}"
    assert styled <= used, f"rules for classes no template uses: {sorted(styled - used)}"


def test_admin_tabs_are_gone():
    assert not (WEB / "templates" / "_admin_tabs.html").exists()
    for path in (WEB / "templates").rglob("*.html"):
        assert "_admin_tabs" not in path.read_text(), path.name


def test_admin_pages_never_scroll_sideways():
    """Tables turn into cards by container query; no overflow scrolling or min-width floors."""
    css = (WEB / "static" / "style.css").read_text()
    admin = css[css.index("Admin pages (users, sites") :]
    for selector, body in re.findall(r"([^{}@]+)\{([^{}]*)\}", admin):
        if ".ap-" in selector:
            assert not re.search(r"overflow-x:\s*(scroll)", body), selector
            assert not re.search(r"min-width:\s*(?:[4-9]\d{2}|\d{4,})", body), selector
    # Wide tables (Utenti, Accesso alla rete) need ~1060px once the name column keeps its 180px.
    assert "@container (max-width: 1079px)" in admin
