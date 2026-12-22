"""The owner pages on the new design: device list and cards, add, ready, link, backup."""

import datetime as dt
import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from mazeid.services.profile_store import ProfileState
from mazeid.web.devices import device_state, life_level
from tests.factories import CSRF, auth_client, make_user
from tests.test_device_stats import make_device

UTC = dt.UTC
LOCK_ICON = '<rect x="4.5" y="10.5" width="15" height="10" rx="2"/>'
ANDROID_UA = "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 Chrome/140 Mobile"


# ---- life_level / device_state ---------------------------------------------------------------


def _span(days_left_share: float) -> tuple[SimpleNamespace, dt.datetime]:
    """A device living 100 days and the instant at which `days_left_share` of it is left."""
    created = dt.datetime(2026, 1, 1, tzinfo=UTC)
    device = SimpleNamespace(created_at=created, not_after=created + dt.timedelta(days=100))
    return device, created + dt.timedelta(days=100 * (1 - days_left_share))


@pytest.mark.parametrize(
    ("share", "level"),
    [
        (1.0, "full"),
        (0.9, "full"),
        (0.89, "high"),
        (0.5, "high"),
        (0.49, "mid"),
        (0.25, "mid"),
        (0.24, "low"),
        (0.01, "low"),
        (0.0, "none"),
    ],
)
def test_life_level_boundaries(share, level):
    device, now = _span(share)
    assert life_level(device, now) == level


def test_life_level_after_expiry_is_none():
    device, _ = _span(0.5)
    assert life_level(device, device.not_after + dt.timedelta(days=3)) == "none"


def _dev(**kw):
    base = {
        "revoked_at": None,
        "replaced_by_id": None,
        "not_after": dt.datetime(2030, 1, 1, tzinfo=UTC),
    }
    return SimpleNamespace(**{**base, **kw})


def test_device_state_order():
    now = dt.datetime(2026, 6, 1, tzinfo=UTC)
    reinstall = ProfileState("to_reinstall", now)
    outdated = ProfileState("outdated", None)
    current = ProfileState("current", None)
    assert device_state(_dev(), current, now) == "ok"
    assert device_state(_dev(), None, now) == "ok"
    assert device_state(_dev(), reinstall, now) == "warn"
    assert device_state(_dev(), outdated, now) == "bad"
    assert device_state(_dev(replaced_by_id=1), reinstall, now) == "warn"  # superseded
    assert device_state(_dev(replaced_by_id=1), outdated, now) == "warn"  # before outdated
    expired = _dev(not_after=now - dt.timedelta(days=1), replaced_by_id=1)
    assert device_state(expired, reinstall, now) == "bad"  # expired beats superseded
    assert device_state(_dev(revoked_at=now), outdated, now) == "off"  # revoked beats all
    assert device_state(_dev(revoked_at=now, not_after=expired.not_after), None, now) == "off"


# ---- pages -----------------------------------------------------------------------------------


async def _list(web_settings, session, user, query=""):
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        r = await c.get(f"/devices{query}")
    assert r.status_code == 200
    return r.text


async def test_devices_page_unlimited(web_settings, session):
    user = await make_user(session, max_devices=-1)
    await make_device(session, user, "Uno")
    html = await _list(web_settings, session, user)
    assert "Nessun limite" in html and "kpi-of" not in html
    assert 'class="op-add"' in html and "posti liberi" not in html


async def test_devices_page_matches_mockup_structure(web_settings, session):
    user = await make_user(session, max_devices=5)
    for name in ("Uno", "Due", "Tre"):
        await make_device(session, user, name)
    html = await _list(web_settings, session, user)
    assert html.count('<div class="stat">') == 3
    assert len(re.findall(r'<a class="sg" href="/devices[^"]*" data-active', html)) == 3
    assert re.search(r'class="sg" href="/devices" data-active="true"[^>]*>Tutti<em>3</em>', html)
    assert html.count('<li class="card device"') == 3
    assert len(re.findall(r'<div class="track"><i></i></div>', html)) == 3
    assert (
        len(
            re.findall(
                r'<li class="card device">\s*<div class="op-dc" data-state="ok" '
                r'data-life="(?:full|high)"',
                html,
            )
        )
        == 3
    )
    assert 'class="op-add' in html and 'href="/devices/new"' in html


async def test_filters_are_links_and_unknown_means_all(web_settings, session):
    user = await make_user(session)
    await make_device(session, user, "Sano")
    old = await make_device(session, user, "Sostituito")
    old.replaced_by_id = (await make_device(session, user, "Nuovo")).id
    await session.commit()
    everything = await _list(web_settings, session, user)
    assert everything.count('<li class="card device"') == 3
    for query in ("?f=bogus", "?f="):
        assert (await _list(web_settings, session, user, query)).count(
            '<li class="card device"'
        ) == 3
    # There is no revoked filter: the owner list never shows revoked devices.
    revoked = await _list(web_settings, session, user, "?f=revoked")
    assert revoked.count('<li class="card device"') == 3
    assert "Revocati" not in revoked and "f=revoked" not in revoked
    renew = await _list(web_settings, session, user, "?f=renew")
    assert renew.count('<li class="card device"') == 0
    active = await _list(web_settings, session, user, "?f=active")
    assert 'aria-current="page">Attivi' in active
    # The device being replaced is not active (tile, sidebar badge and segment agree): "all" only.
    assert active.count('<li class="card device"') == 2
    assert "Sostituito" not in active
    assert re.search(r"Attivi<em>2</em>", everything)


async def test_long_names_do_not_break_layout(web_settings, session):
    user = await make_user(session)
    name = "W" * 40
    await make_device(session, user, name)
    html = await _list(web_settings, session, user)
    assert re.search(
        rf'class="[^"]*\bellipsis\b[^"]*"[^>]*>\s*<strong class="name">{name}</strong>', html
    )


def _card_facts(html: str, name: str) -> dict[str, str]:
    start = html.index(f'<strong class="name">{name}</strong>')
    card = html[html.rindex("<li", 0, start) : html.index("</li>", start)]
    return {
        k: re.sub(r"<[^>]+>", "", v).strip()
        for k, v in re.findall(r"<dt>(.*?)</dt>\s*<dd[^>]*>(.*?)</dd>", card, re.S)
    }


async def test_card_shows_last_access_and_network_not_a_strip(web_settings, session):
    user = await make_user(session, group_vlan=107)
    seen = dt.datetime(2026, 11, 20, 9, 30, tzinfo=UTC)
    await make_device(session, user, "Pixel", last_seen_at=seen, last_ap="AA-BB-CC-00-11-22:X")
    html = await _list(web_settings, session, user)
    assert "strip" not in html
    facts = _card_facts(html, "Pixel")
    assert facts["Ultimo collegamento"] == "20/11/2026 10:30"
    assert facts["Rete"].startswith("107")
    assert facts["Ultimo access point"] == "AA-BB-CC-00-11-22"


async def test_card_shows_site_and_ap_on_multisite(web_settings, session, tmp_path):
    sites = tmp_path / "sites.json"
    sites.write_text(json.dumps([{"name": "alpha", "display": "Alpha"}, {"name": "bravo"}]))
    settings = web_settings.model_copy(update={"sites_file": str(sites)})
    user = await make_user(session)
    await make_device(session, user, "Acceso", last_site="alpha", last_ap="AA-BB-CC-00-11-22:W")
    await session.commit()
    async with auth_client(settings, session, user) as c:
        html = (await c.get("/devices")).text
    facts = _card_facts(html, "Acceso")
    assert facts["Sito · AP"] == "Alpha · AA-BB-CC-00-11-22"
    assert "strip" not in html


async def test_ready_page_copy_button_keeps_password_hook(web_settings, session):
    user = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        r = await c.post(
            "/devices",
            data={"csrf_token": CSRF, "name": "Pixel", "platform": "android"},
            headers={"user-agent": ANDROID_UA},
        )
    assert r.status_code == 200
    assert re.search(
        r'<div class="cf">.*?<code class="password">[^<]{20,}</code>'
        r'<button type="button" data-copy>',
        r.text,
        re.S,
    )
    assert 'class="st"' in r.text and "data:application/x-pkcs12;base64," in r.text
    assert '<script src="/static/share.js' in r.text


async def test_backup_page_uses_lock_icon(web_settings, session):
    user = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        r = await c.get("/password-backup")
    main = r.text.split('id="main"', 1)[1]
    assert LOCK_ICON in main
    assert 'class="ph"' in main


async def test_add_page_uses_option_cards(web_settings, session):
    user = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        r = await c.get("/devices/new", headers={"user-agent": ANDROID_UA})
    assert len(re.findall(r'<label class="opt"><input type="radio" name="platform"', r.text)) == 4
    assert re.search(r'name="platform" value="android" checked', r.text)


async def test_list_is_ordered_by_last_access(web_settings, session):
    user = await make_user(session)
    now = dt.datetime.now(UTC)
    created = now - dt.timedelta(days=30)
    plan = [  # (name, created offset in days, last seen offset in hours or None)
        ("Mai", 0, None),
        ("Vecchio", 1, 50),
        ("Recente", 2, 1),
        ("Mai bis", 3, None),
        ("Pari A", 4, 10),
        ("Pari B", 5, 10),
    ]
    for name, born, seen in plan:
        await make_device(
            session,
            user,
            name,
            created_at=created + dt.timedelta(days=born),
            last_seen_at=None if seen is None else now - dt.timedelta(hours=seen),
        )
    html = await _list(web_settings, session, user)
    names = re.findall(r'<strong class="name">([^<]+)</strong>', html)
    # "Pari A" and "Pari B" saw the network at the same moment: creation order decides.
    assert names == ["Recente", "Pari A", "Pari B", "Vecchio", "Mai", "Mai bis"]


def test_op_classes_match_between_templates_and_stylesheet():
    """A rename must not silently drop styles: every op- class in the owner templates has a rule,
    and every op- class the stylesheet styles (compound selectors included) is used."""
    web = Path(__file__).parent.parent / "mazeid" / "web"
    used: set[str] = set()
    for name in (
        "devices device_new device_ready link_new link_ready link_confirm password_backup "
        "message ui/devices"
    ).split():
        src = (web / "templates" / f"{name}.html").read_text()
        for value in re.findall(r'class="([^"]*)"', src):
            used |= {c for c in value.split() if c.startswith("op-")}
    css = (web / "static" / "style.css").read_text()
    styled = set(re.findall(r"\.(op-[\w-]+)", css))
    assert used, "no op- classes found in the owner templates"
    assert used <= styled, f"classes without a rule: {sorted(used - styled)}"
    assert styled <= used, f"rules for classes no template uses: {sorted(styled - used)}"


def test_device_cards_keep_their_own_height():
    """Opening a card's Details must not stretch the other cards of its grid row (grid
    default align-items: stretch); the "add device" cell still fills its row."""
    css = (Path(__file__).parent.parent / "mazeid" / "web" / "static" / "style.css").read_text()
    grid = re.search(r"\.op-grid \{([^}]*)\}", css).group(1)
    assert "align-items:start" in grid
    assert "align-self:stretch" in re.search(r"\.op-add-cell \{([^}]*)\}", css).group(1)
