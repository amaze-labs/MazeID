"""The admin device list on the new design: rows, row menu, site filter, phone layout."""

import datetime as dt
import json
import re
from pathlib import Path

import pytest

from mazeid.models import Platform
from tests.factories import auth_client, make_user
from tests.test_admin_web import ADMIN, NOW, make_device

DAY = dt.timedelta(days=1)
WEB = Path(__file__).parent.parent / "mazeid" / "web"


@pytest.fixture
def multi(web_settings, tmp_path):
    path = tmp_path / "sites.json"
    path.write_text(
        json.dumps([{"name": "alpha", "display": "Alpha"}, {"name": "bravo", "display": "Bravo"}])
    )
    return web_settings.model_copy(update={"sites_file": str(path)})


async def _page(settings, session, admin, url="/admin"):
    async with auth_client(settings, session, admin) as c:
        return await c.get(url)


def _row(html: str, device_id) -> str:
    start = html.rindex("<li", 0, html.index(f'id="device-{device_id}"'))
    end = html.find('<li class="al-row"', start + 10)
    return html[start : end if end != -1 else len(html)]


async def test_rows_render_owner_vlan_site_seen_expiry(multi, session):
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session, username="lucia", group_vlan=100)
    device = await make_device(
        session,
        owner,
        "Tablet",
        platform=Platform.apple,
        vlan_override=107,
        last_site="alpha",
        last_ap="AP-1",
        last_seen_at=NOW - dt.timedelta(hours=2),
        allowed_sites=["bravo"],
        not_after=NOW + 40 * DAY,
    )
    await session.commit()
    html = (await _page(multi, session, admin)).text
    row = _row(html, device.id)
    assert 'class="al-row"' in row
    assert '<strong class="name">Tablet</strong>' in row
    assert "lucia" in row and 'class="av"' in row  # owner with avatar
    assert "107 <span" in row and "deroga</span>" in row  # VLAN and where it comes from
    assert 'class="sites-now">Bravo<' in row
    assert "Alpha · AP-1" in row  # last site and AP
    assert re.search(r"IP (—|[\d.]+|non collegato)", row)
    assert f"{(NOW + 40 * DAY).strftime('%Y')}" in row  # expiry date
    assert 'class="badge"' in row


async def test_row_actions_are_popover_confirms(multi, session):
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session, username="lucia")
    live = await make_device(session, owner, "Tablet")
    old = await make_device(session, owner, "Vecchio", revoked_at=NOW - DAY, revoked_by=admin.id)
    await session.commit()
    html = (await _page(multi, session, admin)).text
    row = _row(html, live.id)
    assert 'class="al-menu"' in row
    for pid in (
        f"vlan-confirm-{live.id}",
        f"sites-confirm-{live.id}",
        f"site-vlan-confirm-{live.id}",
        f"revoke-{live.id}",
    ):
        assert f'id="{pid}" class="confirm" popover' in row
        assert re.search(rf'class="[^"]*confirm-trigger[^"]*" popovertarget="{pid}"', row)
    old_row = _row(html, old.id)
    assert f'id="archive-{old.id}" class="confirm" popover' in old_row
    assert f"revoke-{old.id}" not in old_row and "vlan-confirm" not in old_row
    # The menu of a revoked device holds only what still applies; no JavaScript is involved.
    assert "<script" not in row


async def test_site_filter_hooks(multi, session):
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session)
    await make_device(session, owner, "InAlpha", last_site="alpha")
    await make_device(session, owner, "InBravo", last_site="bravo")
    await session.commit()
    every = (await _page(multi, session, admin)).text
    only = (await _page(multi, session, admin, "/admin?site=bravo")).text
    assert re.search(r'href="/admin\?site=alpha">Alpha <span class="count">1<', every)
    assert re.search(r'href="/admin"[^>]*>Tutti <span class="count">2<', every)
    assert 'class="on" aria-current="page">Bravo' in only
    assert 'class="site-filter sgg"' in every  # the Segment group look


async def test_state_segments_keep_other_filters(web_settings, session):
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session, username="mario")
    await make_device(session, owner, "Telefono")
    await session.commit()
    html = (await _page(web_settings, session, admin, "/admin?owner=mario&state=active")).text
    assert 'href="/admin?owner=mario&amp;state=revoked"' in html
    assert 'href="/admin?owner=mario"' in html  # "all states" drops only the state
    assert 'data-active="true"' in html and 'aria-current="page"' in html


async def test_phone_list_has_same_devices(multi, session):
    """One row per device serves both layouts: no device appears twice, and every fact the desktop
    grid shows is a labelled cell the phone layout turns into the ListCard."""
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session, username="lucia")
    names = ["Alfa", "Beta", "Gamma"]
    for n in names:
        await make_device(session, owner, n)
    await session.commit()
    html = (await _page(multi, session, admin)).text
    assert sorted(re.findall(r'<strong class="name">([^<]*)</strong>', html)) == sorted(names)
    assert html.count('class="al-row"') == 3
    first = _row(html, re.search(r'id="device-([0-9a-f-]+)"', html).group(1))
    for label in ("al-owner", "al-state", "al-vlan", "al-sites", "al-seen", "al-exp"):
        assert label in first
    assert first.count("data-label=") >= 5
    css = (WEB / "static" / "style.css").read_text()
    cards = css[css.index("/* Admin device list */") :]
    assert re.search(r"@media \(max-width: 1279px\)\s*\{[^@]*\.al-row", cards)


async def test_header_has_new_and_export_buttons(web_settings, session):
    admin = await make_user(session, groups=ADMIN)
    await session.commit()
    html = (await _page(web_settings, session, admin)).text
    assert 'href="/admin/devices/new"' in html
    assert 'href="/admin/export.csv' in html  # the mockup now has Esporta CSV


async def test_new_device_page_uses_the_ui_macros(web_settings, session):
    admin = await make_user(session, groups=ADMIN)
    await session.commit()
    html = (await _page(web_settings, session, admin, "/admin/devices/new")).text
    assert 'class="field' in html and 'class="opt"' in html and 'class="ph"' in html
    assert 'name="owner"' in html and 'name="mode"' in html and 'name="platform"' in html


def test_al_classes_match_between_templates_and_stylesheet():
    """Every al- class in the admin device templates has a rule, and every al- class the
    stylesheet styles (compound selectors included) is used. The prefix is al-, never ad-:
    see test_no_class_an_ad_blocker_hides."""
    used: set[str] = set()
    for name in "admin_devices admin_device_new _site_filter _confirm ui/devices".split():
        src = (WEB / "templates" / f"{name}.html").read_text()
        for value in re.findall(r'class="([^"]*)"', re.sub(r"\{%.*?%\}", " ", src)):
            used |= {c for c in value.split() if c.startswith("al-")}
    css = (WEB / "static" / "style.css").read_text()
    styled = set(re.findall(r"\.(al-[\w-]+)", css))
    assert used, "no al- classes found in the admin device templates"
    assert used <= styled, f"classes without a rule: {sorted(used - styled)}"
    assert styled <= used, f"rules for classes no template uses: {sorted(styled - used)}"


def test_list_never_scrolls_or_clips_the_row_menu():
    """The row menu is absolutely positioned inside the row: no horizontal-scroll wrapper, no
    overflow clipping on the list and no min-width floor on the rows at any width."""
    css = (WEB / "static" / "style.css").read_text()
    admin = css[css.index("/* Admin device list */") :]
    for sel in re.findall(r"([^{}]+)\{([^{}]*)\}", admin):
        selector, body = sel[0].strip(), sel[1]
        if ".al-row" in selector or ".al-hd" in selector or selector.startswith(".al-list"):
            assert not re.search(r"min-width:\s*[1-9]", body), selector
        if ".al-list" in selector or ".al-rows" in selector or ".al-row" in selector:
            assert not re.search(r"overflow(-x)?:\s*(auto|scroll|hidden|clip)", body), selector
    html = (WEB / "templates" / "admin_devices.html").read_text()
    assert "al-scroll" not in html and "overflow" not in html


async def test_creation_date_is_visible_text(web_settings, session):
    """Creation date: under the expiry on desktop and at the top of the row menu on cards."""
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session, username="lucia")
    device = await make_device(session, owner, "Tablet", not_after=NOW + 40 * DAY)
    await session.commit()
    row = _row((await _page(web_settings, session, admin)).text, device.id)
    created = re.search(r"creato \d{2}/\d{2}/\d{4}", row).group(0)
    exp = re.search(r'<div class="al-exp[^"]*"[^>]*>(.*?)</div>', row, re.S).group(1)
    assert f"<small>{created}</small>" in exp
    assert re.search(r'<p class="al-mnote">[^<]*' + created + "</p>", row)
    assert "title=" not in re.search(r'<div class="al-exp[^>]*>', row).group(0)


def test_no_class_an_ad_blocker_hides():
    """Ad blockers hide elements by generic class names: EasyList (uBlock Origin, AdBlock) has
    `##.ad-table`, `##.ad-row`, `##.ad-links`... With the old `ad-` prefix the whole All devices
    table (header and rows) vanished in a browser with an ad blocker, while the count "6 devices"
    stayed (2026-12-08). No class may start with `ad-`/`ads-`/`advert`, nor be one of the common
    bare names those lists hide."""
    import re
    from pathlib import Path

    web = Path(__file__).parent.parent / "mazeid" / "web"
    banned_bare = {
        "ad",
        "ads",
        "advert",
        "advertisement",
        "sponsor",
        "sponsored",
        "banner-ad",
        "adbox",
        "adsbox",
    }
    bad = set()
    for path in [*(web / "templates").rglob("*.html"), web / "static" / "style.css"]:
        src = path.read_text()
        names = set()
        for value in re.findall(r'class="([^"]*)"', src):
            names |= set(value.split())
        names |= set(re.findall(r"\.([a-zA-Z][\w-]*)", src)) if path.suffix == ".css" else set()
        bad |= {n for n in names if re.match(r"(ad|ads|advert)(-|$)", n) or n in banned_bare}
    assert not bad, f"class names an ad blocker hides: {sorted(bad)}"
