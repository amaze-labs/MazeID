"""Global search: the page, the JSON, who sees what, and the shell entry points."""

import datetime as dt
import re
import uuid
from pathlib import Path
from urllib.parse import quote

from sqlalchemy import select

from mazeid.models import Device, RadiusReject, WifiAp, WifiSession
from tests.factories import auth_client, make_app, make_client, make_user
from tests.test_admin_web import ADMIN, NOW, make_device

WEB = Path(__file__).parent.parent / "mazeid" / "web"


async def _json(client, q):
    r = await client.get("/search.json", params={"q": q})
    assert r.status_code == 200
    return r.json()


async def test_user_sees_only_own_devices(web_settings, session):
    me = await make_user(session, username="mara")
    other = await make_user(session, username="nico", display_name="Nico Rossi")
    mine = await make_device(session, me, "Telefono personale")
    await make_device(session, other, "Telefono di Nico")
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        hits = await _json(c, "telefono")
        assert [h["label"] for h in hits] == ["Telefono personale"]
        assert hits[0]["kind"] == "device" and hits[0]["href"] == "/devices"
        # not by owner, not by serial, not users
        assert await _json(c, "nico") == []
        assert await _json(c, mine.serial[:8]) == []
        assert await _json(c, "mara") == []


async def test_admin_finds_by_serial_prefix_mac_owner(web_settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    owner = await make_user(session, username="giulia", display_name="Giulia Bianchi")
    dev = await make_device(session, owner, "Portatile", last_mac="AA-BB-CC-11-22-33")
    await make_device(session, owner, "Altro", last_mac="DE-AD-BE-EF-00-01")
    dev.serial = "3fa9c2b1deadbeef"
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        for q in ("3fa9", "3FA9C2", "3f:a9:c2", "aa:bb:cc", "bbcc1122", "AA-BB-CC-11-22-33"):
            assert [h["label"] for h in await _json(c, q) if h["kind"] == "device"] == [
                "Portatile"
            ], q
        by_owner = await _json(c, "giulia")
        assert {h["label"] for h in by_owner if h["kind"] == "device"} == {"Portatile", "Altro"}
        assert [h["label"] for h in by_owner if h["kind"] == "user"] == ["Giulia Bianchi"]
        assert (await _json(c, "bianchi"))[-1]["href"] == "/admin/users?q=giulia"
        assert (await _json(c, "portatile"))[0]["href"] == f"/admin?q={quote('Portatile')}"
        # fewer than 4 hex chars is no serial prefix
        assert [h for h in await _json(c, "3fa") if h["sub"].endswith("3fa9c2b1")] == []


async def test_like_wildcards_escaped(web_settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    await make_device(session, admin, "Telefono")
    await make_device(session, admin, "Tab_100%")
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        assert await _json(c, "%%") == []
        assert await _json(c, "__") == []
        assert [h["label"] for h in await _json(c, "_100%")] == ["Tab_100%"]
        assert await _json(c, "\\") == []


async def test_short_query_empty(web_settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    await make_device(session, admin, "T")
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        assert await _json(c, "") == []
        assert await _json(c, "t") == []
        assert await _json(c, " t ") == []
        r = await c.get("/search", params={"q": "t"})
        assert r.status_code == 200
        assert 'class="gs-row"' not in r.text


async def test_results_are_capped(web_settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    for i in range(30):
        await make_device(session, admin, f"Pad {i:02d}")
    for i in range(10):
        await make_user(session, username=f"pad{i}")
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        hits = await _json(c, "pad")
        assert len(hits) == 20
        assert sum(h["kind"] == "user" for h in hits) >= 6


async def test_json_and_html_agree(web_settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    owner = await make_user(session, username="luca")
    await make_device(session, owner, "Telefono <b>")
    await make_device(session, owner, "Telefono 2", revoked_at=NOW)
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        hits = await _json(c, "telefono")
        html = (await c.get("/search", params={"q": "telefono"})).text
    assert len(hits) == 2
    rows = re.findall(r'<li class="gs-row">.*?</li>', html, re.S)
    assert len(rows) == len(hits)
    for hit, row in zip(hits, rows, strict=True):
        assert f'href="{hit["href"].replace("&", "&amp;")}"' in row or hit["href"] in row
    assert "<b>" not in html  # escaped


async def test_search_requires_login(web_settings, session):
    async with make_client(make_app(web_settings, session)) as c:
        for url in ("/search?q=ab", "/search.json?q=ab"):
            r = await c.get(url)
            assert r.status_code == 302 and r.headers["location"].startswith("/auth/login")


async def test_every_page_has_the_search_entries(web_settings, session):
    me = await make_user(session, username="mara")
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        html = (await c.get("/devices")).text
    assert 'role="search"' in html and 'action="/search"' in html  # topbar field
    assert html.count("data-gs-open") == 3  # topbar field, rail button, phone bar button
    assert 'role="dialog"' in html and 'aria-modal="true"' in html
    assert "/static/search.js" in html


def test_search_js_uses_the_modal_stack():
    js = (WEB / "static" / "search.js").read_text()
    assert "window.mazeModal" in js and "modal.open(dialog)" in js and "modal.close(dialog)" in js
    # Cmd/Ctrl+K never opens the palette over another dialog (the inspector drawer).
    assert "modal.depth() > 0" in js
    # Typed text goes through a replacer function: "$&" or "$1" in a query stays literal.
    assert '.replace("{q}", function' in js and '.replace("{count}", function' in js
    assert "innerHTML" not in js and ".inert" not in js


def test_gs_classes_match_between_templates_and_stylesheet():
    used: set[str] = set()
    for name in ("search.html", "base.html", "ui/shell.html"):
        src = (WEB / "templates" / name).read_text()
        for value in re.findall(r'class="([^"]*)"', re.sub(r"\{%.*?%\}", " ", src)):
            used |= {c for c in value.split() if c.startswith("gs-")}
        used |= set(re.findall(r""", ["'](gs-[\w-]+)["']\)""", src))  # class passed to a macro
    js = (WEB / "static" / "search.js").read_text()
    used |= set(re.findall(r"""className = ["'](gs-[\w-]+)["']""", js))
    css = (WEB / "static" / "style.css").read_text()
    styled = set(re.findall(r"\.(gs-[\w-]+)", css))
    assert used, "no gs- classes found"
    assert used <= styled, f"classes without a rule: {sorted(used - styled)}"
    assert styled <= used, f"rules for classes nothing uses: {sorted(styled - used)}"


CERT = "b34ca9db-8a2c-4ecb-af49-35de38a006dd"


async def _cert_device(session, owner, name, cert=CERT, **kw):
    dev = await make_device(session, owner, name, **kw)
    dev.cert_cn = cert
    return dev


async def test_finds_device_by_cert_id_prefix(web_settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    owner = await make_user(session, username="giulia")
    await _cert_device(session, owner, "Portatile")
    await make_device(session, owner, "Altro")
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        hits = [h for h in await _json(c, "b34ca9db") if h["kind"] == "device"]
        assert [h["label"] for h in hits] == ["Portatile"]


async def test_finds_by_full_cert_id_with_hyphens(web_settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    await _cert_device(session, admin, "Portatile")
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        assert [h["label"] for h in await _json(c, CERT)] == ["Portatile"]


async def test_cert_id_case_insensitive(web_settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    await _cert_device(session, admin, "Portatile")
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        assert [h["label"] for h in await _json(c, "B34CA9DB-8A2C")] == ["Portatile"]


async def test_cert_search_includes_archived_and_revoked(web_settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    await _cert_device(session, admin, "Vecchio", revoked_at=NOW, archived_at=NOW)
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        hits = await _json(c, "b34ca9db")
        assert [h["label"] for h in hits] == ["Vecchio"]
        assert hits[0]["badges"] == ["revoked", "archived"]
        # /admin?q= would not list an archived or revoked device: link to its page
        dev_id = await session.scalar(select(Device.id).where(Device.name == "Vecchio"))
        assert hits[0]["href"] == f"/admin/devices/{dev_id}"


async def test_replaced_badge(web_settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    new = await make_device(session, admin, "Nuovo")
    await _cert_device(session, admin, "Vecchio", replaced_by_id=new.id)
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        assert (await _json(c, "b34ca9db"))[0]["badges"] == ["replaced"]


async def test_name_search_still_hides_archived(web_settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    await make_device(session, admin, "Phone", archived_at=NOW)
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        assert await _json(c, "Phone") == []


async def test_cert_prefix_needs_8_digits(web_settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    await _cert_device(session, admin, "Portatile")
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        assert await _json(c, "b34ca9d") == []


async def test_non_admin_cannot_search_cert_ids(web_settings, session):
    me = await make_user(session, username="mara")
    await _cert_device(session, me, "Telefono")
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        assert await _json(c, "b34ca9db") == []


async def test_search_page_shows_badges(web_settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    await _cert_device(session, admin, "Vecchio", revoked_at=NOW)
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        r = await c.get("/search", params={"q": "b34ca9db"})
        assert 'class="badge" data-tone="bad"' in r.text


# ---- addresses seen only in accounting sessions or pre-portal rejects ----------------------------


async def _session_row(session, mac, ap_name="Hall", **kw):
    ap = WifiAp(
        nas_key=uuid.uuid4().hex[:12], first_seen=NOW, last_seen=NOW, name=ap_name, bssids=[]
    )
    session.add(ap)
    await session.flush()
    row = WifiSession(
        nas_key=ap.nas_key,
        session_id=uuid.uuid4().hex[:16],
        mac=mac,
        ap_id=ap.id,
        called_station="02-AA-BB-CC-DD-99:Sample-ID",
        last_update_at=NOW - dt.timedelta(minutes=5),
        **kw,
    )
    session.add(row)
    await session.flush()
    return row


def _reject(mac, count=3, **kw):
    return RadiusReject(
        window_start=NOW, last_at=NOW, count=count, mac=mac, kind="eap_timeout", **kw
    )


async def test_mac_only_in_rejects_found(web_settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    session.add_all([_reject("02:aa:bb:cc:dd:01", 3), _reject("02-aa-bb-cc-dd-01", 4)])
    session.add(_reject("02-aa-bb-cc-dd-02"))
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        hits = await _json(c, "02:AA:bb:cc:dd:01")
        assert [h["kind"] for h in hits] == ["address"]
        assert hits[0]["label"] == "02-AA-BB-CC-DD-01"
        assert "7" in hits[0]["sub"] and "<" not in hits[0]["sub"]
        assert hits[0]["href"] == "/admin/auth?q=02-AA-BB-CC-DD-01"
        # a partial address finds both distinct ones, like the device MAC search
        assert len(await _json(c, "aabbccdd")) == 2


async def test_mac_only_in_sessions_found(web_settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    await _session_row(session, "02-AA-BB-CC-DD-03")
    await _session_row(session, "02-AA-BB-CC-DD-03", ap_name=None)
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        hits = await _json(c, "02aabbccdd03")
        assert [h["kind"] for h in hits] == ["address"]  # one hit per distinct address
        assert "Hall" in hits[0]["sub"]
        r = await c.get("/search", params={"q": "02aabbccdd03"})
        assert "02-AA-BB-CC-DD-03" in r.text


async def test_session_without_ap_name_shows_ap_mac(web_settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    await _session_row(session, "02-AA-BB-CC-DD-04", ap_name=None)
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        assert "02-AA-BB-CC-DD-99" in (await _json(c, "02aabbccdd04"))[0]["sub"]


async def test_mac_of_known_device_not_duplicated(web_settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    await make_device(session, admin, "Portatile", last_mac="02-AA-BB-CC-DD-05")
    await _session_row(session, "02-AA-BB-CC-DD-05")
    session.add(_reject("02:aa:bb:cc:dd:05"))
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        assert [h["kind"] for h in await _json(c, "02aabbccdd05")] == ["device"]


async def test_non_admin_gets_no_address_hits(web_settings, session):
    me = await make_user(session, username="mara")
    await _session_row(session, "02-AA-BB-CC-DD-06")
    session.add(_reject("02-aa-bb-cc-dd-06"))
    await session.commit()
    async with auth_client(web_settings, session, me) as c:
        assert await _json(c, "02aabbccdd06") == []


async def test_address_search_needs_four_hex_digits(web_settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    session.add(_reject("02-aa-bb-cc-dd-07"))
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        assert await _json(c, "02a") == []
