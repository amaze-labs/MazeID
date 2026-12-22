"""Fixes from the final whole-branch review of the UI redesign (phase 1)."""

import json
import re
from pathlib import Path

import pytest
from sqlalchemy import text

from mazeid.i18n import get_translator
from mazeid.models import Platform
from mazeid.web.templating import _env
from tests.factories import CSRF, auth_client, make_user
from tests.test_admin_web import ADMIN, NOW, make_device
from tests.test_ui_components import render
from tests.test_ui_shell import _counts, _device

WEB = Path(__file__).parent.parent / "mazeid" / "web"
CSS = (WEB / "static" / "style.css").read_text()
I18N = Path(__file__).parent.parent / "mazeid" / "i18n"


async def _get(settings, session, user, url, cookie=None):
    async with auth_client(settings, session, user) as c:
        if cookie:
            c.headers["cookie"] += f"; mazeid_theme={cookie}"
        r = await c.get(url)
    assert r.status_code == 200
    return r.text


def _block(css: str, header: str) -> str:
    """The body of the first `header { ... }` at-rule block (braces balanced)."""
    start = css.index(header)
    i = css.index("{", start)
    depth, j = 0, i
    while True:
        depth += {"{": 1, "}": -1}.get(css[j], 0)
        j += 1
        if depth == 0:
            return css[i:j]


# 1. A failing counts query must not poison the request's transaction.
async def test_counts_sql_failure_does_not_abort_the_page(
    web_settings, session, monkeypatch, caplog
):
    class Broken:
        def where(self, *_a):
            return text("SELECT 1 FROM table_that_does_not_exist")

    monkeypatch.setattr("mazeid.web.shell.select", lambda *_a: Broken())
    user = await make_user(session)
    session.add(_device(user))
    await session.commit()
    with caplog.at_level("WARNING", logger="mazeid.web.shell"):
        html = await _get(web_settings, session, user, "/devices")
    assert _counts(html) == {}
    assert any(r.exc_info for r in caplog.records)


# 2. iOS zooms on focus below 16px.
def test_phone_form_controls_are_16px():
    touch = CSS[CSS.index("Touch: phone-sized controls") :]
    joined = _block(touch, "@media (max-width: 767px)")
    assert "font-size:16px" in joined
    for sel in (
        ".field .box input",
        ".field .box select",
        ".ap-area textarea",
        ".ap-sel select",
        ".cf input",
    ):
        assert re.search(rf"(^|[ ,{{]){re.escape(sel)}[,{{ ]", joined), sel


# 3. Notices announce themselves.
def test_notice_roles():
    assert 'role="alert"' in render('{{ notice("T", "x", tone="bad") }}')
    assert 'role="status"' in render('{{ notice("T", "x", tone="ok") }}')
    for tone in ("info", "warn"):
        assert "role=" not in render(
            '{{ notice("T", "x", tone=TONE) }}'.replace("TONE", repr(tone))
        )


async def test_error_notice_on_a_page_is_an_alert(web_settings, session):
    user = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        r = await c.post("/devices", data={"name": "", "platform": "apple", "csrf_token": CSRF})
    assert r.status_code == 422
    assert 'class="note" data-tone="bad" role="alert"' in r.text


# 4. The admin list keeps table semantics.
async def test_admin_list_has_table_semantics(web_settings, session):
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session, username="lucia")
    device = await make_device(session, owner, "Tablet", last_mac="AA:BB:CC:DD:EE:FF")
    await session.commit()
    html = await _get(web_settings, session, admin, "/admin")
    assert 'role="table"' in html and 'role="rowgroup"' in html
    header = re.search(r'<div class="al-hd"[^>]*>', html).group(0)
    assert 'role="row"' in header and "aria-hidden" not in header
    assert html.count('role="columnheader"') >= 6
    row = html[html.index(f'id="device-{device.id}"') :]
    assert (
        'role="row"' in html[html.rindex("<li", 0, html.index(f'id="device-{device.id}"')) :][:80]
    )
    assert len(re.findall(r'role="cell"', row.split("</li>")[0])) >= 7


async def test_phone_menu_note_carries_ip_mac_and_sites(web_settings, session, tmp_path):
    sites = tmp_path / "sites.json"
    sites.write_text(
        json.dumps([{"name": "alpha", "display": "Alpha"}, {"name": "bravo", "display": "Bravo"}])
    )
    settings = web_settings.model_copy(update={"sites_file": str(sites)})
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session, username="lucia")
    await make_device(
        session, owner, "Tablet", last_mac="AA:BB:CC:DD:EE:FF", allowed_sites=["alpha"]
    )
    await session.commit()
    html = await _get(settings, session, admin, "/admin")
    notes = re.search(r'<div class="al-mnotes">(.*?)</div>', html, re.S).group(1)
    assert "AA:BB:CC:DD:EE:FF" in notes and "Alpha" in notes
    assert notes.count('class="al-mnote-x"') == 2


def test_cards_show_ip_mac_and_sites_between_768_and_1279_and_hide_them_on_phones():
    tablet = _block(CSS, "@media (max-width: 1279px) {\n  .al-hd")
    assert "display:none" not in re.search(r"\.al-seen \.al-mono[^{]*\{[^}]*\}", tablet).group(0)
    assert re.search(r"\.al-sites \{[^}]*grid-row:4", tablet)
    assert not re.search(r"\.al-sites[^{]*\{[^}]*display:none", tablet)
    phone = _block(CSS, "@media (max-width: 767px) {\n  .al-pg .ph {align-items:stretch}")
    assert re.search(r"\.al-seen \.al-mono, \.al-sites \{display:none\}", phone)
    assert ".al-mnote-x {display:block}" in phone


# 5. Checked state without :has().
def test_checked_state_has_sibling_fallbacks():
    assert ".opt input:checked + .ring" in CSS
    assert ".tg input:checked + .sw" in CSS and ".tg input:checked + .sw i" in CSS
    assert ".ap-sgr input:checked + span" in CSS
    # ... and they match the real markup order: input first, then the painted element.
    assert re.search(
        r'<input type="radio"[^>]*><span class="ring">',
        render('{{ option_card("T", "x", "n", "v") }}'),
    )
    assert re.search(
        r'<input type="checkbox"[^>]*><span class="sw">', render('{{ toggle("T", "n", true) }}')
    )
    seg = _env.from_string(
        '{% from "ui/admin.html" import segment_radio %}{{ segment_radio("L", "n", "v") }}'
    ).render()
    assert re.search(r"<input [^>]*><span>L</span>", seg)


# 6. option_card can be required.
def test_option_card_accepts_attrs():
    html = render('{{ option_card("T", "x", "n", "v", attrs={"required": True}) }}')
    assert re.search(r'<input type="radio"[^>]* required>', html)
    assert " required" not in render('{{ option_card("T", "x", "n", "v") }}')


async def test_platform_radios_are_required(web_settings, session):
    user = await make_user(session)
    await session.commit()
    html = await _get(web_settings, session, user, "/devices/new")
    radios = re.findall(r'<input type="radio" name="platform"[^>]*>', html)
    assert radios and all(" required" in r for r in radios)


# 7. One definition of "active".
async def test_active_segment_ignores_the_replaced_device(web_settings, session):
    user = await make_user(session)
    await make_device(session, user, "Sano")
    old = await make_device(session, user, "Vecchio")
    old.replaced_by_id = (await make_device(session, user, "Nuovo")).id
    await session.commit()
    html = await _get(web_settings, session, user, "/devices")
    assert "Attivi<em>2</em>" in html
    assert re.search(r'class="kpi-value">2<span class="kpi-of">', html)
    assert _counts(html) == {"/devices": "2"}


# 8. Tab bar follows `nav`.
async def test_tab_bar_highlights_the_section_of_send_page(web_settings, session):
    user = await make_user(session)
    await session.commit()
    html = await _get(web_settings, session, user, "/devices/send")
    bar = re.search(r'<nav class="tbar".*?</nav>', html, re.S).group(0)
    current = re.findall(r'<a href="([^"]+)" class="tab-item" aria-current="page"', bar)
    assert current == ["/devices/new"]


# 9. Buttons: one phone height, no legacy hover on the switch.
def test_phone_buttons_and_switch_hover():
    phone = _block(CSS, "@media (max-width: 767px) {\n  .op-stats")
    assert ".btn, .btn[data-size=sm] {min-height:44px}" in phone
    assert ".ap-sw:hover {background:none}" in CSS and ".ap-sw:active {transform:none}" in CSS


# 10. message.html has its h1.
def test_message_page_title_is_the_h1():
    html = _env.get_template("message.html").render(
        user=None,
        t=get_translator("it"),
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
    assert "<h1>Titolo</h1>" in html
    assert "<h1>" not in render('{% call empty_state("T", "t") %}{% endcall %}')


# 11. No orphaned catalog keys, no dead shell parameters.
REMOVED = (
    "admin.col_actions admin.col_network ca.certs_note ca.col_cert ca.col_validity "
    "nav.tab_devices profiles.current ready.android_network ready.download_step "
    "ready.password_step sec.col_site sec.col_trend sec.ratio_label site.col_actions "
    "site.col_site site.col_status stats.last_7_days stats.strip_day stats.strip_label "
    "nav.security_short nav.ca_short nav.audit_short nav.sites_short nav.users_short "
    "nav.network_short nav.profiles_short"
).split()


@pytest.mark.parametrize("lang", ["it", "en"])
def test_orphaned_keys_are_gone(lang):
    catalog = json.loads((I18N / f"{lang}.json").read_text())
    assert not set(REMOVED) & set(catalog)
    code = "".join(p.read_text() for p in WEB.rglob("*") if p.suffix in {".html", ".py", ".js"})
    assert all(k not in code for k in REMOVED)


def test_dead_shell_pieces_are_removed():
    assert ".nav-sub" not in CSS and "li.nav-sub" not in CSS
    assert ".tb " not in CSS and ".tb{" not in CSS and "(.tb)" not in CSS
    shell = (WEB / "templates" / "ui" / "shell.html").read_text()
    assert "sub=False" not in shell and "short," not in shell


# 12. The hover lift is not held by the entry animation.
def test_card_hover_lift_is_not_cancelled_by_the_entry_animation():
    card = re.search(r"\.card\.device \{[^}]*\}", CSS).group(0)
    assert "animation:dc-fade" in card and "dc-in" not in card
    fade = re.search(r"@keyframes dc-fade \{[^\n]*", CSS).group(0)
    assert "transform" not in fade
    assert re.search(r"\.op-dc \{[^}]*animation:dc-in", CSS)


# 13. theme-color follows a forced theme.
async def test_theme_color_follows_the_cookie(web_settings, session):
    user = await make_user(session)
    await session.commit()
    dark = await _get(web_settings, session, user, "/devices", cookie="dark")
    assert re.findall(r'<meta name="theme-color"[^>]*>', dark) == [
        '<meta name="theme-color" content="#09090b">'
    ]
    light = await _get(web_settings, session, user, "/devices", cookie="light")
    assert re.findall(r'<meta name="theme-color"[^>]*>', light) == [
        '<meta name="theme-color" content="#f4f4f5">'
    ]
    system = await _get(web_settings, session, user, "/devices")
    assert len(re.findall(r'<meta name="theme-color"[^>]*media=', system)) == 2


# 14. Touch targets.
def test_touch_targets_are_44px():
    touch = CSS[CSS.index("Touch: phone-sized controls") :]
    assert ".cf button {min-height:44px}" in touch
    assert re.search(r"\.cb button \{[^}]*min-height:44px", touch)
    assert '.ts-opt::after {content:"";position:absolute;inset:-6px}' in touch


# 15. No hard-coded English headers on the security page.
def test_security_headers_are_translated():
    page = (WEB / "templates" / "admin_security.html").read_text()
    assert not re.search(r">(Serial|MAC)<", page) and 'data-label="MAC"' not in page
    for lang in ("it", "en"):
        catalog = json.loads((I18N / f"{lang}.json").read_text())
        assert catalog["sec.col_serial"] and catalog["sec.col_mac"]


# 16. A device whose menu has no action still shows its dates on cards.
async def test_archived_revoked_device_keeps_the_dates_note(web_settings, session):
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session, username="lucia")
    device = await make_device(
        session, owner, "Vecchio", revoked_at=NOW, archived_at=NOW, platform=Platform.apple
    )
    await session.commit()
    html = await _get(web_settings, session, admin, "/admin?archived=1")
    row = html[html.rindex("<li", 0, html.index(f'id="device-{device.id}"')) :].split("</li>")[0]
    assert (
        '<div role="cell" class="al-menu-cell"><details class="al-menu" data-notes-only="true"'
        in row
    )
    assert re.search(r'<p class="al-mnote">[^<]*creato \d{2}/\d{2}/\d{4}</p>', row)
    assert "al-mi" not in row
    assert re.search(r"\.al-menu\[data-notes-only=true\] \{display:none\}", CSS)
    assert "data-notes-only=true] {display:block}" in CSS


# 17. Reduced motion covers the segment radio's visible transition (on the span).
def test_reduced_motion_turns_off_segment_radio_span_transition():
    assert ".ap-sgr span {box-sizing" in CSS
    assert re.search(r"\.ap-sgr, \.ap-sgr span \{transition:none\}", CSS)


# 18. The menu cell is a div with role=cell; details keeps its grid placement.
def test_menu_cell_role_is_on_a_wrapper_not_on_details():
    src = (WEB / "templates" / "ui" / "devices.html").read_text()
    assert '<div role="cell" class="al-menu-cell"><details class="al-menu"' in src
    assert '<details class="al-menu" role=' not in src
    assert ".al-menu-cell {display:contents}" in CSS


# 19. The actions column has a real, translated columnheader.
async def test_actions_column_header_is_a_labelled_columnheader(web_settings, session):
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session, username="lucia")
    await make_device(session, owner, "Tablet")
    await session.commit()
    html = await _get(web_settings, session, admin, "/admin")
    label = re.search(r'<span role="columnheader" class="sr-only">([^<]+)</span>', html)
    assert label and label.group(1).strip()
    assert '<span aria-hidden="true"></span>' not in html
    for lang in ("it", "en"):
        catalog = json.loads((I18N / f"{lang}.json").read_text())
        assert catalog["admin.col_menu"]
    assert json.loads((I18N / "it.json").read_text())["admin.col_menu"] == "Azioni"
    assert json.loads((I18N / "en.json").read_text())["admin.col_menu"] == "Actions"


# 20. The rail's hit-area overlay and wider gap are scoped to the 768-1199px rail only.
def test_rail_hit_area_is_scoped_to_the_tablet_rail():
    rail = _block(CSS, "@media (min-width: 768px) and (max-width: 1199px)")
    assert '.ts-opt::after {content:"";position:absolute;inset:-6px}' in rail
    assert ".theme-switch {gap:12px}" in rail
    base = _block(CSS, "@media (max-width: 1199px) {\n  .cf button")
    assert "::after" not in base and ".ts-opt" not in base
    assert ".theme-switch {gap:8px}" in base
