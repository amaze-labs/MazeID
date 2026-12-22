"""Site pages and admin controls (multi-site): device sites, per-site VLAN, filters, IP per site."""

import datetime as dt
import json
import re
import uuid

import pytest
from sqlalchemy import select

from mazeid.models import AuditLog, AuthEvent, AuthResult, Device, DeviceSiteVlan, Platform
from mazeid.services.devices import (
    DeviceError,
    set_device_site_vlan,
    set_device_sites,
)
from mazeid.services.omada_types import ClientInfo
from tests.factories import CSRF, auth_client, make_app, make_user

ADMIN = ("wifi-admin",)
NOW = dt.datetime.now(dt.UTC)
SITES = ["alpha", "bravo"]
H = dt.timedelta(hours=1)


@pytest.fixture
def multi(web_settings, tmp_path):
    path = tmp_path / "sites.json"
    path.write_text(
        json.dumps([{"name": "alpha", "display": "Alpha"}, {"name": "bravo", "display": "Bravo"}])
    )
    return web_settings.model_copy(update={"sites_file": str(path)})


async def make_device(session, owner, name="Telefono", **kw) -> Device:
    device = Device(
        owner_id=owner.id,
        name=name,
        platform=kw.pop("platform", Platform.android),
        serial=uuid.uuid4().hex,
        cert_cn=str(uuid.uuid4()),
        not_after=kw.pop("not_after", NOW + dt.timedelta(days=300)),
        **kw,
    )
    session.add(device)
    await session.flush()
    return device


def _form(**kw):
    return {"csrf_token": CSRF, **kw}


async def _audit(session, action):
    return (
        (
            await session.execute(
                select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id)
            )
        )
        .scalars()
        .all()
    )


class FakeLookup:
    def __init__(self, result):
        self.result = result
        self.calls: list[list[str]] = []

    async def lookup(self, macs):
        self.calls.append(list(macs))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


# ---- services ------------------------------------------------------------------------------------


async def test_set_device_sites_stores_configured_lowercase_names_only(session):
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session)
    device = await make_device(session, owner)
    await set_device_sites(session, device, [" BRAVO ", "alpha", "bravo"], admin, SITES)
    assert device.allowed_sites == [
        "alpha",
        "bravo",
    ]  # lower-case, de-duplicated, configured order
    await set_device_sites(session, device, ["bravo"], admin, SITES)
    assert device.allowed_sites == ["bravo"]
    with pytest.raises(DeviceError) as exc:
        await set_device_sites(session, device, ["bravo", "nowhere"], admin, SITES)
    assert exc.value.key == "error.site_unknown"
    with pytest.raises(DeviceError) as exc:
        await set_device_sites(session, device, [], admin, SITES)
    assert exc.value.key == "error.sites_none"
    assert device.allowed_sites == ["bravo"]  # nothing refused was stored
    await set_device_sites(session, device, None, admin, SITES)  # None = all sites
    assert device.allowed_sites is None
    await set_device_sites(session, device, None, admin, SITES)  # no change, no audit row
    rows = await _audit(session, "device.sites")
    assert [(r.detail["old"], r.detail["new"]) for r in rows] == [
        (None, "alpha,bravo"),
        ("alpha,bravo", "bravo"),
        ("bravo", None),
    ]
    assert all(r.actor_id == admin.id and r.target == f"device:{device.id}" for r in rows)


async def test_set_device_site_vlan_set_change_clear(session):
    admin = await make_user(session, groups=ADMIN)
    device = await make_device(session, await make_user(session))
    kw = {"allowed_sites": SITES}
    await set_device_site_vlan(session, device, "Bravo", 107, admin, [100, 107], **kw)
    await set_device_site_vlan(session, device, "bravo", 107, admin, [100, 107], **kw)  # same
    await set_device_site_vlan(session, device, "bravo", 100, admin, [100, 107], **kw)
    await set_device_site_vlan(session, device, "alpha", 107, admin, [100, 107], **kw)
    await set_device_site_vlan(session, device, "bravo", None, admin, [100, 107], **kw)
    rows = (await session.execute(select(DeviceSiteVlan))).scalars().all()
    assert [(r.site, r.vlan) for r in rows] == [("alpha", 107)]
    audit = await _audit(session, "device.site_vlan")
    assert [(r.detail["site"], r.detail["old"], r.detail["new"]) for r in audit] == [
        ("bravo", None, "107"),
        ("bravo", "107", "100"),
        ("alpha", None, "107"),
        ("bravo", "100", None),
    ]
    with pytest.raises(DeviceError) as exc:
        await set_device_site_vlan(session, device, "bravo", 999, admin, [100, 107], **kw)
    assert exc.value.key == "error.vlan_not_allowed"
    with pytest.raises(DeviceError) as exc:
        await set_device_site_vlan(session, device, "nowhere", 107, admin, [100, 107], **kw)
    assert exc.value.key == "error.site_unknown"
    assert len((await session.execute(select(DeviceSiteVlan))).scalars().all()) == 1


# ---- admin routes --------------------------------------------------------------------------------


async def test_admin_restricts_device_to_sites(multi, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    device = await make_device(session, await make_user(session))
    await session.commit()
    url = f"/admin/devices/{device.id}/sites"
    async with auth_client(multi, session, admin) as c:
        r = await c.post(url, data=_form(site=["bravo"]))
        assert r.status_code == 303 and r.headers["location"] == f"/admin#device-{device.id}"
        await session.refresh(device)
        assert device.allowed_sites == ["bravo"]

        r = await c.post(url, data=_form(site=["bravo", "alpha"]))  # every site = no restriction
        assert r.status_code == 303
        await session.refresh(device)
        assert device.allowed_sites is None

        await c.post(url, data=_form(site=["alpha"]))
        r = await c.post(url, data=_form())  # nothing ticked
        assert r.status_code == 400 and "Scegli almeno un sito" in r.text
        r = await c.post(url, data=_form(site=["alpha", "evil<b>"]))  # unknown name
        assert r.status_code == 400 and "evil&lt;b&gt;" in r.text and "evil<b>" not in r.text
        r = await c.post(url, data=_form(site=["alpha", "bravo", "nowhere"]))
        assert r.status_code == 400
        await session.refresh(device)
        assert device.allowed_sites == ["alpha"]  # nothing refused was stored

        assert (await c.post(url, data={"site": "bravo"})).status_code == 403  # no CSRF
        r = await c.post(f"/admin/devices/{uuid.uuid4()}/sites", data=_form(site=["bravo"]))
        assert r.status_code == 404


async def test_admin_sets_and_clears_site_vlan(multi, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    device = await make_device(session, await make_user(session))
    await session.commit()
    url = f"/admin/devices/{device.id}/site-vlan"
    async with auth_client(multi, session, admin) as c:
        assert (await c.post(url, data=_form(site="bravo", vlan="107"))).status_code == 303
        rows = (await session.execute(select(DeviceSiteVlan))).scalars().all()
        assert [(r.site, r.vlan) for r in rows] == [("bravo", 107)]
        r = await c.get("/admin")
        assert "Bravo: 107" in r.text  # shown in the row

        for bad in (
            {"site": "bravo", "vlan": "999"},
            {"site": "bravo", "vlan": "abc"},
            {"site": "nowhere", "vlan": "107"},
            {"site": "", "vlan": "107"},
        ):
            r = await c.post(url, data=_form(**bad))
            assert r.status_code == 400, bad
        session.expire_all()
        rows = (await session.execute(select(DeviceSiteVlan))).scalars().all()
        assert [(r.site, r.vlan) for r in rows] == [("bravo", 107)]

        assert (await c.post(url, data=_form(site="bravo", vlan=""))).status_code == 303
        assert (await session.execute(select(DeviceSiteVlan))).scalars().all() == []
        assert (await c.post(url, data={"site": "bravo", "vlan": "107"})).status_code == 403


@pytest.mark.parametrize("suffix", ["sites", "site-vlan"])
@pytest.mark.parametrize("groups", [("family",), ("wifi-guest",), ()])
async def test_site_routes_forbidden_to_non_admin(multi, session, groups, suffix):
    user = await make_user(session, groups=groups)
    device = await make_device(session, user)
    await session.commit()
    async with auth_client(multi, session, user) as c:
        r = await c.post(
            f"/admin/devices/{device.id}/{suffix}", data=_form(site=["bravo"], vlan="107")
        )
    assert r.status_code == 403
    await session.refresh(device)
    assert device.allowed_sites is None


async def test_site_controls_ask_for_confirmation(multi, session):
    admin = await make_user(session, groups=ADMIN)
    device = await make_device(session, await make_user(session, username="lucia"), "Tablet")
    revoked = await make_device(session, await make_user(session), "Vecchio", revoked_at=NOW - H)
    await session.commit()
    async with auth_client(multi, session, admin) as c:
        html = (await c.get("/admin")).text
    for pid, action in [
        (f"sites-confirm-{device.id}", f"/admin/devices/{device.id}/sites"),
        (f"site-vlan-confirm-{device.id}", f"/admin/devices/{device.id}/site-vlan"),
    ]:
        assert f'popovertarget="{pid}"' in html
        start = html.index(f'id="{pid}" class="confirm" popover')
        pop = html[start : html.index("</form>", start)]
        assert "«Tablet»" in pop
        assert f'<form method="post" action="{action}"' in pop
        assert f'name="csrf_token" value="{CSRF}"' in pop
    sites_pop = html[html.index(f'id="sites-confirm-{device.id}"') :]
    sites_pop = sites_pop[: sites_pop.index("</form>")]
    assert re.findall(r'name="site" value="(\w+)" checked', sites_pop) == SITES  # all = open
    assert f"sites-confirm-{revoked.id}" not in html  # no controls on a revoked device


async def test_sites_popover_reflects_restriction_and_row_shows_it(multi, session):
    admin = await make_user(session, groups=ADMIN)
    device = await make_device(
        session,
        await make_user(session),
        "Tablet",
        allowed_sites=["bravo"],
        last_site="alpha",
        last_ap="AP-1",
    )
    await session.commit()
    async with auth_client(multi, session, admin) as c:
        html = (await c.get("/admin")).text
    pop = html[html.index(f'id="sites-confirm-{device.id}"') :]
    pop = pop[: pop.index("</form>")]
    assert re.findall(r'name="site" value="(\w+)" checked', pop) == ["bravo"]
    assert 'class="sites-now">Bravo<' in html
    assert "Alpha · AP-1" in html  # last site and AP in the last-seen cell


# ---- admin filter and counts ---------------------------------------------------------------------


async def test_admin_site_filter_and_counts(multi, session):
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session)
    await make_device(session, owner, "InAlpha1", last_site="alpha")
    await make_device(session, owner, "InAlpha2", last_site="alpha")
    await make_device(session, owner, "InBravo", last_site="bravo")
    await make_device(session, owner, "MaiVisto")
    await session.commit()
    async with auth_client(multi, session, admin) as c:
        every = (await c.get("/admin")).text
        only = (await c.get("/admin?site=bravo")).text
        junk = (await c.get("/admin?site=nowhere")).text
        upper = (await c.get("/admin?site=BRAVO")).text
    assert 'href="/admin?site=alpha"' in every and 'href="/admin?site=bravo"' in every
    assert re.search(r'href="/admin\?site=alpha">Alpha <span class="count">2<', every)
    assert re.search(r'href="/admin\?site=bravo">Bravo <span class="count">1<', every)
    assert re.search(r'href="/admin"[^>]*>Tutti <span class="count">4<', every)
    for name in ("InAlpha1", "InAlpha2", "InBravo", "MaiVisto"):
        assert name in every
    assert "InBravo" in only and "InAlpha1" not in only and "MaiVisto" not in only
    assert 'class="on" aria-current="page">Bravo' in only
    assert all(n in junk for n in ("InAlpha1", "InBravo", "MaiVisto"))  # unknown = ignored
    assert 'aria-current="page">Tutti' in junk and "nowhere" not in junk
    assert "InBravo" in upper and "InAlpha1" not in upper


# ---- IP column per site --------------------------------------------------------------------------


def _client(ip):
    return {"AA-BB-CC-DD-EE-01": ClientInfo(ip, "AP", "Sample-ID", True)}


async def test_ip_column_uses_the_devices_site_lookup(multi, session):
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session)
    await make_device(session, owner, "Bravo1", last_site="bravo", last_mac="aa:bb:cc:dd:ee:01")
    await make_device(session, owner, "Alp1", last_site="alpha", last_mac="aa:bb:cc:dd:ee:01")
    await make_device(session, owner, "Senza", last_mac="aa:bb:cc:dd:ee:01")  # no site: first
    await make_device(session, owner, "Strano", last_site="gone", last_mac="aa:bb:cc:dd:ee:01")
    await session.commit()
    alpha, bravo = FakeLookup(_client("10.1.0.5")), FakeLookup(_client("10.2.0.5"))
    app = make_app(multi, session)
    app.state.ip_lookups = {"alpha": alpha, "bravo": bravo}
    app.state.ip_lookup = alpha
    async with auth_client(multi, session, admin, app) as c:
        r = await c.get("/admin")
    rows = {
        m.group(1): m.group(2)
        for m in re.finditer(
            r"<strong class=\"name\">(\w+)</strong>.*?IP ([\d.]+|—|non collegato)", r.text, re.S
        )
    }
    assert rows == {
        "Bravo1": "10.2.0.5",
        "Alp1": "10.1.0.5",
        "Senza": "10.1.0.5",
        "Strano": "10.1.0.5",
    }
    assert len(bravo.calls) == 1 and len(alpha.calls) == 1  # one lookup per site


async def test_one_site_down_does_not_hide_the_other(multi, session):
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session)
    await make_device(session, owner, "Bravo1", last_site="bravo", last_mac="aa:bb:cc:dd:ee:01")
    await make_device(session, owner, "Alp1", last_site="alpha", last_mac="aa:bb:cc:dd:ee:01")
    await session.commit()
    app = make_app(multi, session)
    app.state.ip_lookups = {
        "alpha": FakeLookup(_client("10.1.0.5")),
        "bravo": FakeLookup(RuntimeError("omada down")),
    }
    app.state.ip_lookup = app.state.ip_lookups["alpha"]
    async with auth_client(multi, session, admin, app) as c:
        r = await c.get("/admin")
    assert r.status_code == 200
    assert "10.1.0.5" in r.text
    assert "non collegato" not in r.text  # bravo is unknown ("—"), not "not connected"


async def test_site_without_lookup_gets_no_ip(multi, session):
    """A configured site with no lookup never borrows another site's controller."""
    admin = await make_user(session, groups=ADMIN)
    await make_device(
        session, await make_user(session), "Bravo1", last_site="bravo", last_mac="aa:bb:cc:dd:ee:01"
    )
    await session.commit()
    alpha = FakeLookup(_client("10.1.0.5"))
    app = make_app(multi, session)
    app.state.ip_lookups = {"alpha": alpha}
    app.state.ip_lookup = alpha
    async with auth_client(multi, session, admin, app) as c:
        r = await c.get("/admin")
    assert "10.1.0.5" not in r.text and "non collegato" not in r.text
    assert alpha.calls == []


# ---- user device card ----------------------------------------------------------------------------


async def test_device_card_shows_last_site_and_ap(multi, session):
    user = await make_user(session)
    await make_device(session, user, "Acceso", last_site="bravo", last_ap="AA-BB-CC-00-11-22:Wifi")
    await make_device(session, user, "Nuovo")
    await make_device(session, user, "Solo sito", last_site="alpha")
    await session.commit()
    async with auth_client(multi, session, user) as c:
        r = await c.get("/devices")
    cards = r.text.split('<li class="card device">')[1:]
    facts = {}
    for card in cards:
        name = re.search(r'<strong class="name">(.*?)</strong>', card).group(1)
        facts[name] = dict(re.findall(r"<dt>(.*?)</dt><dd[^>]*>(.*?)</dd>", card, re.S))
    assert facts["Acceso"]["Sito · AP"] == "Bravo · AA-BB-CC-00-11-22"
    assert facts["Solo sito"]["Sito · AP"] == "Alpha"
    assert facts["Nuovo"]["Sito · AP"] == "—"
    assert "Ultimo access point" not in r.text


async def test_device_card_ip_from_its_site(multi, session):
    user = await make_user(session)
    await make_device(session, user, "Acceso", last_site="bravo", last_mac="aa:bb:cc:dd:ee:01")
    await session.commit()
    alpha, bravo = FakeLookup(_client("10.1.0.5")), FakeLookup(_client("10.2.0.5"))
    app = make_app(multi, session)
    app.state.ip_lookups = {"alpha": alpha, "bravo": bravo}
    app.state.ip_lookup = alpha
    async with auth_client(multi, session, user, app) as c:
        r = await c.get("/devices")
    assert "10.2.0.5" in r.text and "10.1.0.5" not in r.text and alpha.calls == []


# ---- Sicurezza -----------------------------------------------------------------------------------


def _ev(site, result="accept", reason=None, ago=H, **kw):
    return AuthEvent(
        at=NOW - ago,
        serial=kw.pop("serial", "ab" * 16),
        result=AuthResult(result),
        reason=reason,
        site=site,
        **kw,
    )


async def test_security_site_filter_and_counts(multi, session):
    admin = await make_user(session, groups=ADMIN, last_sync_ok_at=NOW)
    session.add_all(
        [
            _ev("alpha"),
            _ev("alpha"),
            _ev("alpha", "reject", "unknown_serial", serial="11" * 16),
            _ev("bravo"),
            _ev("bravo", "reject", "unknown_serial", serial="22" * 16),
            _ev("bravo", "reject", "unknown_serial", serial="33" * 16),
            _ev("gone", "reject", "unknown_serial", serial="44" * 16),  # not configured
            _ev(None, "reject", "unknown_serial", serial="55" * 16),  # legacy, no site
        ]
    )
    await session.commit()
    async with auth_client(multi, session, admin) as c:
        every = (await c.get("/admin/security")).text
        only = (await c.get("/admin/security?site=bravo")).text
        junk = (await c.get("/admin/security?site=nowhere")).text
    # Per-site table: configured sites only, in order, with accepted / rejected.
    table = every[every.index('id="siti"') : every.index('id="revocati"')]
    assert table.index("Alpha") < table.index("Bravo") and "gone" not in table
    cells = re.findall(r'<span class="num[^"]*">(\d+)</span> accettati', table)
    assert cells == ["2", "2", "1", "1"]  # alpha 24h/7d accepted, bravo 24h/7d accepted
    assert re.search(r'site=alpha">Alpha <span class="count">3<', every)
    assert re.search(r'site=bravo">Bravo <span class="count">3<', every)
    # Filtered: only bravo's events in the narrowed sections.
    assert "22222222" in only and "33333333" in only and "11111111" not in only
    assert "44444444" not in only and "55555555" not in only
    assert "11111111" in every and "44444444" in every and "55555555" in every
    assert "Solo il sito «Bravo»" in only
    # Unknown value: the unfiltered page, nothing echoed.
    assert "11111111" in junk and "22222222" in junk and "nowhere" not in junk
    assert "Solo il sito" not in junk


async def test_security_report_only_takes_configured_site(session):
    from mazeid.services import security as sec
    from tests.factories import POLICY

    session.add_all([_ev("bravo"), _ev("alpha"), _ev("alpha")])
    await session.commit()
    kw = {"ca_not_after": None, "signer_not_after": None, "groups": POLICY}
    r = await sec.build_report(session, NOW, sites=SITES, site="alpha", **kw)
    assert (r.site, r.week.accepted) == ("alpha", 2)
    r = await sec.build_report(session, NOW, sites=SITES, site="nowhere", **kw)
    assert (r.site, r.week.accepted) == (None, 3)
    r = await sec.build_report(session, NOW, sites=["alpha"], site="alpha", **kw)
    assert (r.site, r.by_site) == (None, [])  # single site: no filter, no per-site rows


# ---- single-site installations show nothing ------------------------------------------------------


async def test_single_site_has_no_site_ui_and_no_routes(web_settings, session):
    admin = await make_user(session, groups=ADMIN, last_sync_ok_at=NOW)
    device = await make_device(
        session, admin, "Mio", last_site="default", last_ap="AA-BB-CC-00-11-22:Wifi"
    )
    session.add(_ev("default"))
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        pages = {p: (await c.get(p)) for p in ("/admin", "/admin/security", "/devices")}
        filtered = await c.get("/admin?site=default")
        sec_filtered = await c.get("/admin/security?site=default")
        r1 = await c.post(f"/admin/devices/{device.id}/sites", data=_form(site=["default"]))
        r2 = await c.post(
            f"/admin/devices/{device.id}/site-vlan", data=_form(site="default", vlan="100")
        )
    for path, r in pages.items():
        assert r.status_code == 200, path
        for needle in (
            "site-filter",
            "cell-sites",
            "site-actions",
            "sites-confirm",
            "site-vlan",
            "?site=",
            # "Siti" is no longer a needle: the admin nav always has Sites (where a second site
            # is created).
            "Cambia siti",
            "<dt>Sito · AP",
            "Accessi per sito",
        ):
            assert needle not in r.text, (path, needle)
    assert "Ultimo access point" in pages["/devices"].text  # the card is the one it always was
    assert "Mio" in filtered.text and "Mio" in pages["/admin"].text  # ?site= is ignored
    assert "Solo il sito" not in sec_filtered.text
    assert (r1.status_code, r2.status_code) == (404, 404)


# ---- both languages ------------------------------------------------------------------------------


@pytest.mark.parametrize("lang", ["it", "en"])
async def test_site_pages_render_in_both_languages(multi, session, lang):
    s = multi.model_copy(update={"language": lang})
    admin = await make_user(session, groups=ADMIN, last_sync_ok_at=NOW)
    device = await make_device(
        session, admin, "Mio", last_site="bravo", last_ap="AP-1", allowed_sites=["bravo"]
    )
    session.add_all([DeviceSiteVlan(device_id=device.id, site="alpha", vlan=107), _ev("bravo")])
    await session.commit()
    async with auth_client(s, session, admin) as c:
        texts = {
            p: await c.get(p)
            for p in (
                "/admin",
                "/admin?site=bravo",
                "/admin/security",
                "/admin/security?site=bravo",
                "/devices",
            )
        }
        bad = await c.post(f"/admin/devices/{device.id}/sites", data=_form(site=["nowhere"]))
    for path, r in texts.items():
        assert r.status_code == 200, path
    expected = {
        "it": (
            "Cambia siti",
            "VLAN per sito",
            "<dt>Sito · AP",
            "Accessi per sito",
            "Sito non configurato",
        ),
        "en": (
            "Change sites",
            "VLAN per site",
            "Site · AP",
            "Sign-ins per site",
            "Unknown site",
        ),
    }[lang]
    assert expected[0] in texts["/admin"].text and expected[1] in texts["/admin"].text
    assert expected[2] in texts["/devices"].text
    assert expected[3] in texts["/admin/security"].text
    assert bad.status_code == 400 and expected[4] in bad.text
