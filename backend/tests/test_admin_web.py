import datetime as dt
import json
import re
import uuid

import pytest
from sqlalchemy import select

from mazeid.models import AuditLog, AuthEvent, AuthResult, Device, Platform
from mazeid.radius import decide
from mazeid.services import site_store
from mazeid.services.devices import DeviceError, archive_device, archive_revoked
from mazeid.services.omada_types import ClientInfo, normalize_mac
from mazeid.sites import load_site_seeds
from tests.factories import CSRF, POLICY, auth_client, make_app, make_user

ADMIN = ("wifi-admin",)
NOW = dt.datetime.now(dt.UTC)


def _form(**kw) -> dict:
    return {"csrf_token": CSRF, **kw}


async def make_device(session, owner, name="Telefono", **kw) -> Device:
    n = uuid.uuid4().hex
    device = Device(
        owner_id=owner.id,
        name=name,
        platform=kw.pop("platform", Platform.android),
        serial=n,
        cert_cn=str(uuid.uuid4()),
        not_after=kw.pop("not_after", NOW + dt.timedelta(days=300)),
        **kw,
    )
    session.add(device)
    await session.flush()
    return device


class FakeLookup:
    def __init__(self, result: dict[str, ClientInfo] | Exception | None):
        self.result = result
        self.calls: list[list[str]] = []

    async def lookup(self, macs):
        self.calls.append(list(macs))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


ADMIN_URLS = [
    ("get", "/admin"),
    ("get", "/admin/audit"),
    ("get", "/admin/security"),
    ("get", "/admin/config"),
    ("post", "/admin/config/recheck"),
    ("post", "/admin/config/language"),
    ("post", f"/admin/devices/{uuid.uuid4()}/revoke"),
    ("post", f"/admin/devices/{uuid.uuid4()}/vlan"),
    ("post", f"/admin/devices/{uuid.uuid4()}/archive"),
    ("post", "/admin/devices/archive-revoked"),
]


@pytest.mark.parametrize("groups", [("family",), ("wifi-guest",), ()])
async def test_non_admin_forbidden_everywhere(web_settings, session, groups):
    user = await make_user(session, groups=groups)
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        for method, url in ADMIN_URLS:
            kw = {"data": _form(vlan="107")} if method == "post" else {}
            r = await getattr(c, method)(url, **kw)
            assert r.status_code == 403, url


async def test_anonymous_redirected_to_login(web_settings, session):
    from tests.factories import make_client

    async with make_client(make_app(web_settings, session)) as c:
        r = await c.get("/admin")
    assert r.status_code == 302
    assert r.headers["location"].startswith("/auth/login")


async def test_list_shows_everything(web_settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    owner = await make_user(session, username="mario")
    seen = NOW - dt.timedelta(hours=1)
    await make_device(
        session,
        owner,
        "Pixel di Mario",
        last_seen_at=seen,
        last_mac="aa:bb:cc:dd:ee:ff",
        last_ap="AP-Cucina",
    )
    await make_device(session, owner, "Vecchio", revoked_at=NOW, revoked_by=admin.id)
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        r = await c.get("/admin")
    assert r.status_code == 200
    for needle in ("mario", "Pixel di Mario", "Vecchio", "AP-Cucina", "aa:bb:cc:dd:ee:ff"):
        assert needle in r.text
    assert "Revocato" in r.text
    assert 'href="/admin/audit"' in r.text
    assert "—" in r.text  # no IP lookup configured


async def test_nav_link_only_for_admin(web_settings, session):
    user = await make_user(session)
    admin = await make_user(session, groups=ADMIN)
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        assert "/admin" not in (await c.get("/devices")).text
    async with auth_client(web_settings, session, admin) as c:
        assert 'href="/admin"' in (await c.get("/devices")).text


async def test_ip_column_with_lookup(web_settings, session):
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session)
    await make_device(session, owner, "Acceso", last_mac="aa:bb:cc:dd:ee:01")
    await make_device(session, owner, "Spento", last_mac="AA-BB-CC-DD-EE-02")
    await make_device(session, owner, "Mai visto")
    await session.commit()
    fake = FakeLookup(
        {
            "AA-BB-CC-DD-EE-01": ClientInfo("10.0.107.55", "AP-1", "Sample-ID", True),
            "AA-BB-CC-DD-EE-02": ClientInfo(None, None, None, False),
        }
    )
    app = make_app(web_settings, session)
    app.state.ip_lookup = fake
    async with auth_client(web_settings, session, admin, app) as c:
        r = await c.get("/admin")
    assert "10.0.107.55" in r.text
    # Spento: not connected (cell + menu note); Mai visto has no address: unknown (cell + note)
    assert r.text.count("Non connesso") == 2 and r.text.count("Sconosciuto") == 2
    assert r.text.count("dal controller") >= 1  # the state came from the controller
    assert fake.calls == [["AA-BB-CC-DD-EE-01", "AA-BB-CC-DD-EE-02"]]


async def test_lookup_failure_does_not_break_page(web_settings, session):
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session)
    await make_device(session, owner, "Acceso", last_mac="aa:bb:cc:dd:ee:01")
    await session.commit()
    app = make_app(web_settings, session)
    app.state.ip_lookup = FakeLookup(RuntimeError("omada down"))
    async with auth_client(web_settings, session, admin, app) as c:
        r = await c.get("/admin")
    assert r.status_code == 200
    assert "Acceso" in r.text
    assert "Non connesso" not in r.text  # unknown, not "not connected"


async def test_lookup_returning_none_shows_dash(web_settings, session):
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session)
    await make_device(session, owner, "Acceso", last_mac="aa:bb:cc:dd:ee:01")
    await session.commit()
    app = make_app(web_settings, session)
    app.state.ip_lookup = FakeLookup(None)
    async with auth_client(web_settings, session, admin, app) as c:
        r = await c.get("/admin")
    assert r.status_code == 200 and "Acceso" in r.text
    assert "Non connesso" not in r.text and "—" in r.text


async def test_real_omada_client_failure_shows_dash(web_settings, session):
    """The real OmadaClient on an unreachable controller must not mark every device offline."""
    import httpx

    from mazeid.services.omada import OmadaClient

    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session)
    await make_device(session, owner, "Acceso", last_mac="aa:bb:cc:dd:ee:01")
    await session.commit()

    def boom(req):
        raise httpx.ConnectError("down")

    s = web_settings.model_copy(
        update={
            "omada_url": "https://omada.test:8043",
            "omada_omadac_id": "OID",
            "omada_site_id": "SID",
            "omada_client_id": "cid",
        }
    )
    app = make_app(web_settings, session)
    app.state.ip_lookup = OmadaClient(s, httpx.AsyncClient(transport=httpx.MockTransport(boom)))
    async with auth_client(web_settings, session, admin, app) as c:
        r = await c.get("/admin")
    assert r.status_code == 200 and "Acceso" in r.text
    assert "Non connesso" not in r.text and "—" in r.text


def test_normalize_mac():
    assert normalize_mac("aa:bb:cc:dd:ee:ff") == "AA-BB-CC-DD-EE-FF"
    assert normalize_mac("aabb.ccdd.eeff") == "AA-BB-CC-DD-EE-FF"
    assert normalize_mac("AA-BB-CC-DD-EE-FF") == "AA-BB-CC-DD-EE-FF"
    assert normalize_mac("weird") == "WEIRD"


async def test_vlan_override_allowed_only(web_settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    owner = await make_user(session)
    device = await make_device(session, owner)
    await session.commit()
    url = f"/admin/devices/{device.id}/vlan"
    async with auth_client(web_settings, session, admin) as c:
        r = await c.post(url, data=_form(vlan="107"))
        assert r.status_code == 303
        await session.refresh(device)
        assert device.vlan_override == 107

        r = await c.post(url, data=_form(vlan="999"))
        assert r.status_code == 400
        r = await c.post(url, data=_form(vlan="abc"))
        assert r.status_code == 400
        await session.refresh(device)
        assert device.vlan_override == 107

        r = await c.post(url, data=_form(vlan=""))
        assert r.status_code == 303
        await session.refresh(device)
        assert device.vlan_override is None

        r = await c.post(f"/admin/devices/{uuid.uuid4()}/vlan", data=_form(vlan="107"))
        assert r.status_code == 404
        r = await c.post(url, data={"vlan": "107"})  # no CSRF
        assert r.status_code == 403
    await session.refresh(device)
    assert device.vlan_override is None


async def test_vlan_override_audited(web_settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    owner = await make_user(session)
    device = await make_device(session, owner)
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        await c.post(f"/admin/devices/{device.id}/vlan", data=_form(vlan="100"))
        await c.post(f"/admin/devices/{device.id}/vlan", data=_form(vlan="80"))
        await c.post(f"/admin/devices/{device.id}/vlan", data=_form(vlan="80"))  # no change
        await c.post(f"/admin/devices/{device.id}/vlan", data=_form(vlan=""))
    rows = (
        (
            await session.execute(
                select(AuditLog)
                .where(AuditLog.action == "device.vlan_override")
                .order_by(AuditLog.id)
            )
        )
        .scalars()
        .all()
    )
    assert [(r.detail["old"], r.detail["new"]) for r in rows] == [
        (None, "100"),
        ("100", "80"),
        ("80", None),
    ]
    assert all(r.actor_id == admin.id and r.target == f"device:{device.id}" for r in rows)


async def test_non_admin_cannot_set_override(web_settings, session):
    user = await make_user(session)
    device = await make_device(session, user)
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        r = await c.post(f"/admin/devices/{device.id}/vlan", data=_form(vlan="107"))
    assert r.status_code == 403
    await session.refresh(device)
    assert device.vlan_override is None


async def test_admin_revokes_any_device(web_settings, session):
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session)
    device = await make_device(session, owner)
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        r = await c.post(f"/admin/devices/{device.id}/revoke", data=_form())
        assert r.status_code == 303
        assert (await c.post(f"/admin/devices/{device.id}/revoke", data={})).status_code == 403
        r = await c.post(f"/admin/devices/{uuid.uuid4()}/revoke", data=_form())
        assert r.status_code == 404
    await session.refresh(device)
    assert device.revoked_at is not None and device.revoked_by == admin.id
    audit = (
        await session.execute(select(AuditLog).where(AuditLog.action == "device.revoke"))
    ).scalar_one()
    assert audit.actor_id == admin.id


async def test_audit_page(web_settings, session):
    # The one-time site import writes the oldest audit row, not one of the 200 newest.
    await site_store.import_if_empty(session, load_site_seeds(web_settings))
    admin = await make_user(session, groups=ADMIN, username="root")
    owner = await make_user(session, username="mario")
    device = await make_device(session, owner)
    for i in range(205):
        session.add(
            AuditLog(actor_id=admin.id, action="x.test", target=f"t:{i}", detail={"n": str(i)})
        )
    session.add(
        AuditLog(actor_id=None, action="device.revoke", target=f"device:{device.id}", detail={})
    )
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        r = await c.get("/admin/audit")
    assert r.status_code == 200
    assert "root" in r.text
    assert "device.revoke" in r.text  # newest first
    assert r.text.count("x.test") == 199  # 200 rows total
    assert r.text.index("device.revoke") < r.text.index("x.test")
    assert "t:204" in r.text and "t:5<" not in r.text


def test_vlan_labels_parse_and_format():
    from mazeid.config import Settings
    from mazeid.web.templating import _fmt_vlan

    s = Settings(env="dev", vlan_labels="100=Clients, 80=Ospiti ,107=IoT")
    assert s.vlan_labels == {100: "Clients", 80: "Ospiti", 107: "IoT"}
    assert _fmt_vlan(100, s.vlan_labels) == "100 · Clients"
    assert _fmt_vlan(42, s.vlan_labels) == "42"
    assert _fmt_vlan(None, s.vlan_labels) == "—"
    with pytest.raises(ValueError):
        Settings(env="dev", vlan_labels="100")


def test_admin_kpis_counts():
    from mazeid.web.admin import admin_kpis

    def dev(**kw) -> Device:
        return Device(
            name="x",
            platform=Platform.apple,
            serial="s",
            cert_cn="c",
            not_after=kw.pop("not_after", NOW + dt.timedelta(days=300)),
            **kw,
        )

    devices = [
        dev(last_seen_at=NOW - dt.timedelta(hours=2)),  # active, seen
        dev(not_after=NOW + dt.timedelta(days=10)),  # active, expiring
        dev(not_after=NOW - dt.timedelta(days=1)),  # expired, not revoked
        dev(revoked_at=NOW, last_seen_at=NOW),  # revoked: not "seen"
        dev(last_seen_at=NOW - dt.timedelta(hours=30)),  # active, seen too long ago
    ]
    assert admin_kpis(devices, NOW) == {
        "total": 5,
        "active": 3,
        "revoked": 1,
        "expired": 1,
        "expiring": 1,
        "seen": 1,
    }


async def test_effective_vlan_shown(web_settings, session):
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session, username="lucia", group_vlan=100)
    await make_device(session, owner, "Dal gruppo")
    await make_device(session, owner, "Con deroga", vlan_override=107)
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        r = await c.get("/admin")
    assert r.status_code == 200
    assert "100 <span" in r.text and "dal gruppo</span>" in r.text
    assert "107 <span" in r.text and "deroga</span>" in r.text
    assert "Collegati" in r.text and "In scadenza" in r.text
    assert 'href="/admin" class="nav-item" aria-current="page"' in r.text


async def test_admin_destructive_actions_ask_for_confirmation(web_settings, session):
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session, username="lucia")
    device = await make_device(session, owner, "Tablet")
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        html = (await c.get("/admin")).text
    for pid, action, text in [
        (f"revoke-{device.id}", f"/admin/devices/{device.id}/revoke", "non potrà più collegarsi"),
        (f"vlan-confirm-{device.id}", f"/admin/devices/{device.id}/vlan", "deroga"),
    ]:
        assert f'popovertarget="{pid}"' in html
        start = html.index(f'id="{pid}" class="confirm" popover')
        pop = html[start : html.index("</form>", start)]
        assert "«Tablet»" in pop and text in pop
        assert f'<form method="post" action="{action}"' in pop
        assert f'name="csrf_token" value="{CSRF}"' in pop
        assert html.count(f'action="{action}"') == 1
    vlan_pop = html[html.index(f'id="vlan-confirm-{device.id}"') :]
    assert vlan_pop.index('name="vlan"') < vlan_pop.index("</form>")  # select inside the form


# ---- filters (one query-string model) and archive ---------------------------------------------

DAY = dt.timedelta(days=1)


async def _fixture_set(session):
    """admin, mario (group VLAN 107) and luigi (100) with a mix of devices."""
    admin = await make_user(session, groups=ADMIN, username="root", group_vlan=100)
    mario = await make_user(session, username="mario", group_vlan=107)
    luigi = await make_user(session, username="luigi", group_vlan=100)
    d = {}
    d["pixel"] = await make_device(
        session,
        mario,
        "Pixel",
        last_seen_at=NOW - DAY,
        not_after=NOW + 20 * DAY,
        last_site="alpha",
    )
    d["iphone"] = await make_device(
        session,
        mario,
        "iPhone Mario",
        platform=Platform.apple,
        last_seen_at=NOW - dt.timedelta(hours=1),
        not_after=NOW + 200 * DAY,
        last_site="bravo",
    )
    d["old"] = await make_device(session, mario, "Vecchio", revoked_at=NOW, revoked_by=admin.id)
    d["lap"] = await make_device(
        session,
        luigi,
        "Portatile",
        platform=Platform.linux,
        vlan_override=107,
        not_after=NOW - DAY,
    )
    d["tv"] = await make_device(session, luigi, "TV soggiorno", not_after=NOW + 100 * DAY)
    await session.commit()
    return admin, mario, luigi, d


def _names(html: str) -> list[str]:
    return re.findall(r'<strong class="name">([^<]*)</strong>', html)


@pytest.fixture
def multi(web_settings, tmp_path):
    path = tmp_path / "sites.json"
    path.write_text(
        json.dumps([{"name": "alpha", "display": "Alpha"}, {"name": "bravo", "display": "Bravo"}])
    )
    return web_settings.model_copy(update={"sites_file": str(path)})


async def _get(settings, session, admin, url):
    async with auth_client(settings, session, admin) as c:
        return await c.get(url)


async def test_default_order_unchanged(web_settings, session):
    admin, *_ = await _fixture_set(session)
    r = await _get(web_settings, session, admin, "/admin")
    # by owner, newest device first: exactly what it was before the filters existed
    assert _names(r.text) == ["TV soggiorno", "Portatile", "Vecchio", "iPhone Mario", "Pixel"]


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("owner=luigi", {"Portatile", "TV soggiorno"}),
        ("owner=LUIGI", {"Portatile", "TV soggiorno"}),
        ("state=revoked", {"Vecchio"}),
        ("state=expired", {"Portatile"}),
        ("state=active", {"Pixel", "iPhone Mario", "TV soggiorno"}),
        ("platform=apple", {"iPhone Mario"}),
        ("platform=linux", {"Portatile"}),
        ("vlan=107", {"Pixel", "iPhone Mario", "Vecchio", "Portatile"}),  # override counts
        ("vlan=100", {"TV soggiorno"}),
        ("q=PIXEL", {"Pixel"}),
        ("q=soggiorno", {"TV soggiorno"}),
        ("q=mario", {"iPhone Mario"}),  # the name, not the owner
        ("owner=mario&state=active", {"Pixel", "iPhone Mario"}),
        ("owner=mario&state=active&platform=apple&vlan=107&q=iph", {"iPhone Mario"}),
        ("owner=luigi&state=revoked", set()),
    ],
)
async def test_filters_and_combinations(web_settings, session, query, expected):
    admin, *_ = await _fixture_set(session)
    r = await _get(web_settings, session, admin, f"/admin?{query}")
    assert r.status_code == 200
    assert set(_names(r.text)) == expected


@pytest.mark.parametrize(
    "query",
    [
        "owner=nobody",
        "state=bogus",
        "platform=beos",
        "vlan=999",
        "vlan=abc",
        "sort=random",
        "site=alpha",  # single-site installation: no such filter
        "archived=yes",
        "owner=%27%3E%3Cscript%3E&q=",
    ],
)
async def test_unknown_values_are_ignored_not_echoed(web_settings, session, query):
    admin, *_ = await _fixture_set(session)
    r = await _get(web_settings, session, admin, f"/admin?{query}")
    assert r.status_code == 200
    assert len(_names(r.text)) == 5
    assert "<script>" not in r.text


async def test_known_and_unknown_mixed(web_settings, session):
    admin, *_ = await _fixture_set(session)
    r = await _get(web_settings, session, admin, "/admin?state=revoked&platform=beos&vlan=1")
    assert _names(r.text) == ["Vecchio"]


async def test_sort_last_seen_and_expiry(web_settings, session):
    admin, *_ = await _fixture_set(session)
    seen = _names((await _get(web_settings, session, admin, "/admin?sort=last_seen")).text)
    assert seen[:2] == ["iPhone Mario", "Pixel"]  # newest first, never seen after them
    assert set(seen[2:]) == {"Vecchio", "Portatile", "TV soggiorno"}
    exp = _names((await _get(web_settings, session, admin, "/admin?sort=expiry")).text)
    assert exp == ["Portatile", "Pixel", "TV soggiorno", "iPhone Mario", "Vecchio"]


async def test_site_filter_combines_with_the_others(multi, session):
    admin, *_ = await _fixture_set(session)
    r = await _get(multi, session, admin, "/admin?site=bravo&owner=mario")
    assert _names(r.text) == ["iPhone Mario"]
    r = await _get(multi, session, admin, "/admin?site=bravo&owner=luigi")
    assert _names(r.text) == []
    # Chips keep the other filters, and count what those leave.
    r = await _get(multi, session, admin, "/admin?owner=mario&state=active")
    assert 'href="/admin?owner=mario&amp;state=active&amp;site=bravo"' in r.text
    assert 'href="/admin?owner=mario&amp;state=active"' in r.text


async def test_filter_form_state_and_reset_link(web_settings, session):
    admin, *_ = await _fixture_set(session)
    r = await _get(web_settings, session, admin, "/admin?owner=mario&state=revoked&q=vec")
    assert '<option value="mario" selected>' in r.text
    assert '<option value="revoked" selected>' in r.text
    assert 'value="vec"' in r.text
    assert "Azzera filtri" in r.text
    plain = await _get(web_settings, session, admin, "/admin")
    assert "Azzera filtri" not in plain.text


async def test_no_match_message_and_english(web_settings, session):
    admin, *_ = await _fixture_set(session)
    r = await _get(web_settings, session, admin, "/admin?owner=luigi&state=revoked")
    assert "Nessun dispositivo con questi filtri" in r.text
    en = web_settings.model_copy(update={"language": "en"})
    r = await _get(en, session, admin, "/admin?owner=luigi&state=revoked")
    assert "No device matches these filters" in r.text and "Clear filters" in r.text
    r = await _get(en, session, admin, "/admin")
    assert "Remove from list" in r.text and "Show archived" in r.text


async def test_popover_forms_carry_the_filtered_url(multi, session):
    admin, mario, luigi, d = await _fixture_set(session)
    r = await _get(multi, session, admin, "/admin?owner=mario&state=active&site=bravo")
    nexts = set(re.findall(r'name="next" value="([^"]*)"', r.text))
    assert nexts == {"/admin?owner=mario&amp;state=active&amp;site=bravo"}
    # every popover form of the table (revoke, vlan, sites, site-vlan) has it
    forms = re.findall(r'<form method="post" action="(/admin/devices/[^"]+)"', r.text)
    assert any(f.endswith("/revoke") for f in forms) and any(f.endswith("/sites") for f in forms)
    assert len(nexts) == 1 and r.text.count('name="next"') >= len(forms)


async def test_redirects_return_to_the_same_filtered_url(multi, session):
    admin, mario, luigi, d = await _fixture_set(session)
    nxt = "/admin?owner=mario&state=active&site=bravo"
    async with auth_client(multi, session, admin) as c:
        rev = await c.post(f"/admin/devices/{d['pixel'].id}/revoke", data=_form(next=nxt))
        vlan = await c.post(f"/admin/devices/{d['iphone'].id}/vlan", data=_form(vlan="", next=nxt))
        sites = await c.post(
            f"/admin/devices/{d['iphone'].id}/sites", data=_form(site="bravo", next=nxt)
        )
        sv = await c.post(
            f"/admin/devices/{d['iphone'].id}/site-vlan",
            data=_form(site="bravo", vlan="", next=nxt),
        )
        arch = await c.post(f"/admin/devices/{d['old'].id}/archive", data=_form(next=nxt))
        bulk = await c.post("/admin/devices/archive-revoked", data=_form(next=nxt))
    for r in (rev, vlan, arch, bulk):
        assert r.status_code == 303 and r.headers["location"] == nxt
    for r in (sites, sv):
        assert r.status_code == 303
        assert r.headers["location"] == f"{nxt}#device-{d['iphone'].id}"


async def test_redirect_without_next_is_unchanged(web_settings, session):
    admin, mario, luigi, d = await _fixture_set(session)
    async with auth_client(web_settings, session, admin) as c:
        r = await c.post(f"/admin/devices/{d['pixel'].id}/revoke", data=_form())
    assert r.headers["location"] == "/admin"


@pytest.mark.parametrize(
    ("nxt", "expected"),
    [
        ("https://evil.test/admin", "/admin"),
        ("//evil.test/admin", "/admin"),
        ("/\\evil.test", "/admin"),
        ("/admin/audit", "/admin"),
        ("/administrator", "/admin"),
        ("/admin#frag", "/admin"),
        ("javascript:alert(1)", "/admin"),
        ("/admin?state=revoked\r\nSet-Cookie: x=1", "/admin"),
        ("/admin?evil=1&state=revoked&owner=a", "/admin?owner=a&state=revoked"),
        ("", "/admin"),
    ],
)
async def test_next_is_validated(web_settings, session, nxt, expected):
    admin, mario, luigi, d = await _fixture_set(session)
    async with auth_client(web_settings, session, admin) as c:
        r = await c.post(f"/admin/devices/{d['pixel'].id}/revoke", data=_form(next=nxt))
    assert r.status_code == 303 and r.headers["location"] == expected


async def test_error_page_keeps_the_filters(web_settings, session):
    admin, mario, luigi, d = await _fixture_set(session)
    async with auth_client(web_settings, session, admin) as c:
        r = await c.post(
            f"/admin/devices/{d['pixel'].id}/vlan",
            data=_form(vlan="9", next="/admin?owner=luigi"),
        )
    assert r.status_code == 400 and "VLAN non consentita" in r.text
    assert set(_names(r.text)) == {"Portatile", "TV soggiorno"}


# archive ------------------------------------------------------------------------------------


async def test_archive_revoked_and_expired_only(web_settings, session):
    admin, mario, luigi, d = await _fixture_set(session)
    async with auth_client(web_settings, session, admin) as c:
        active = await c.post(f"/admin/devices/{d['pixel'].id}/archive", data=_form())
        assert active.status_code == 400 and "revocati o scaduti" in active.text
        rev = await c.post(f"/admin/devices/{d['old'].id}/archive", data=_form())
        exp = await c.post(f"/admin/devices/{d['lap'].id}/archive", data=_form())
        again = await c.post(f"/admin/devices/{d['old'].id}/archive", data=_form())
        missing = await c.post(f"/admin/devices/{uuid.uuid4()}/archive", data=_form())
    assert rev.status_code == exp.status_code == again.status_code == 303
    assert missing.status_code == 404
    for key in ("pixel", "old", "lap"):
        await session.refresh(d[key])
    assert d["pixel"].archived_at is None
    assert d["old"].archived_at is not None and d["lap"].archived_at is not None
    rows = (
        (await session.execute(select(AuditLog).where(AuditLog.action == "device.archive")))
        .scalars()
        .all()
    )
    assert len(rows) == 2 and all(a.actor_id == admin.id for a in rows)  # idempotent


async def test_archived_hidden_by_default_and_out_of_the_kpis(web_settings, session):
    admin, mario, luigi, d = await _fixture_set(session)
    before = await _get(web_settings, session, admin, "/admin")
    assert "Vecchio" in before.text and "of 5" not in before.text
    assert "su 5 registrati" in before.text
    async with auth_client(web_settings, session, admin) as c:
        await c.post(f"/admin/devices/{d['old'].id}/archive", data=_form())
        await c.post(f"/admin/devices/{d['lap'].id}/archive", data=_form())
    after = await _get(web_settings, session, admin, "/admin")
    assert set(_names(after.text)) == {"Pixel", "iPhone Mario", "TV soggiorno"}
    assert "su 3 registrati" in after.text
    assert "nessuno scaduto" in after.text  # the expired and the revoked are archived
    shown = await _get(web_settings, session, admin, "/admin?archived=1")
    assert set(_names(shown.text)) == {
        "Pixel",
        "iPhone Mario",
        "TV soggiorno",
        "Vecchio",
        "Portatile",
    }
    assert "Archiviato" in shown.text
    assert "su 3 registrati" in shown.text  # tiles ignore archived even when they are listed
    # archived rows offer no second archive button
    assert f"/admin/devices/{d['old'].id}/archive" not in shown.text


async def test_archive_buttons_only_on_revoked_and_expired(web_settings, session):
    admin, mario, luigi, d = await _fixture_set(session)
    r = await _get(web_settings, session, admin, "/admin")
    assert f"/admin/devices/{d['old'].id}/archive" in r.text
    assert f"/admin/devices/{d['lap'].id}/archive" in r.text
    assert f"/admin/devices/{d['pixel'].id}/archive" not in r.text
    assert "Rimuovi tutti i revocati (1)" in r.text
    assert "Rimuovere 1 dispositivo revocato dall&#39;elenco?" in r.text


async def test_bulk_archive_revoked(web_settings, session):
    admin, mario, luigi, d = await _fixture_set(session)
    d["old2"] = await make_device(session, luigi, "Vecchio 2", revoked_at=NOW, revoked_by=admin.id)
    await session.commit()
    page = await _get(web_settings, session, admin, "/admin")
    assert "Rimuovi tutti i revocati (2)" in page.text
    assert "Rimuovere 2 dispositivi revocati dall&#39;elenco?" in page.text
    async with auth_client(web_settings, session, admin) as c:
        r = await c.post("/admin/devices/archive-revoked", data=_form())
        again = await c.post("/admin/devices/archive-revoked", data=_form())
    assert r.status_code == again.status_code == 303
    for key in ("old", "old2", "lap", "pixel"):
        await session.refresh(d[key])
    assert d["old"].archived_at and d["old2"].archived_at
    assert d["lap"].archived_at is None  # expired is not "revoked": not part of the bulk action
    assert d["pixel"].archived_at is None
    rows = (
        (await session.execute(select(AuditLog).where(AuditLog.action == "device.archive")))
        .scalars()
        .all()
    )
    assert len(rows) == 2 and all(a.detail["bulk"] == "1" for a in rows)
    after = await _get(web_settings, session, admin, "/admin")
    assert "Rimuovi tutti i revocati" not in after.text


async def test_archive_service_rules(session):
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session)
    active = await make_device(session, owner, "A")
    revoked = await make_device(session, owner, "R", revoked_at=NOW, revoked_by=admin.id)
    expired = await make_device(session, owner, "E", not_after=NOW - DAY)
    with pytest.raises(DeviceError) as exc:
        await archive_device(session, active, admin)
    assert exc.value.key == "error.archive_active"
    assert await archive_device(session, revoked, admin) is True
    first = revoked.archived_at
    assert await archive_device(session, revoked, admin) is False
    assert revoked.archived_at == first
    assert await archive_revoked(session, admin) == 0  # already archived
    assert await archive_device(session, expired, admin) is True
    assert await archive_revoked(session, admin) == 0  # expired is not in the bulk action


async def test_archived_revoked_device_still_rejects_as_revoked(session):
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session, last_sync_ok_at=NOW)
    revoked = await make_device(session, owner, "R", revoked_at=NOW, revoked_by=admin.id)
    await archive_device(session, revoked, admin)
    assert decide(revoked, owner, NOW, POLICY, "default", {}).reason == "revoked"


async def test_security_page_still_shows_attempts_of_archived_devices(web_settings, session):
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session)
    revoked = await make_device(session, owner, "R", revoked_at=NOW, revoked_by=admin.id)
    session.add(
        AuthEvent(
            serial=revoked.serial,
            device_id=revoked.id,
            result=AuthResult.reject,
            reason="revoked",
            mac="aa:bb:cc:dd:ee:ff",
        )
    )
    await session.commit()
    before = await _get(web_settings, session, admin, "/admin/security")
    async with auth_client(web_settings, session, admin) as c:
        await c.post(f"/admin/devices/{revoked.id}/archive", data=_form())
    after = await _get(web_settings, session, admin, "/admin/security")
    assert before.status_code == after.status_code == 200
    assert "revoked" in after.text.lower() or "revocat" in after.text.lower()
    assert before.text.count("aa:bb:cc") == after.text.count("aa:bb:cc")


async def test_pending_link_revoke_keeps_the_filters(web_settings, session):
    from mazeid.services.install_links import create_link

    admin, mario, luigi, d = await _fixture_set(session)
    link, _ = await create_link(session, mario, "TV", None, settings=web_settings)
    await session.commit()
    nxt = "/admin?owner=mario&state=active"
    async with auth_client(web_settings, session, admin) as c:
        page = await c.get(nxt)
        assert f"/admin/links/{link.id}/revoke" in page.text
        r = await c.post(f"/admin/links/{link.id}/revoke", data=_form(next=nxt))
    assert r.status_code == 303 and r.headers["location"] == f"{nxt}#links"


async def test_admin_page_shows_device_being_replaced(web_settings, session):
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session)
    new = await make_device(session, owner, "Nuovo")
    until = NOW + dt.timedelta(days=7)
    await make_device(session, owner, "Vecchio", replaced_by_id=new.id, grace_until=until)
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        r = await c.get("/admin")
    assert r.text.count("In sostituzione: valido fino al") == 1


# ---- connected state, filter, session history ---------------------------------------


def _en(web_settings):
    return web_settings.model_copy(update={"language": "en"})


def _row(page: str, name: str) -> str:
    start = page.index(f'<strong class="name">{name}</strong>')
    row = page[page.rindex("<li", 0, start) : page.index("</li>", start)]
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", row))


async def _admin_page(settings, session, admin, url="/admin", app=None):
    async with auth_client(settings, session, admin, app) as c:
        return (await c.get(url)).text


async def test_list_status_connected_not_connected_unknown_controller(web_settings, session):
    from tests.test_presence import make_ap, make_session

    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session)
    ap = await make_ap(session, name="Sample-AP")
    on = await make_device(
        session, owner, "On-Phone", last_mac="02-aa-bb-cc-dd-01", last_site="site-a"
    )
    await make_session(session, on, ap, framed_ip="10.0.70.1")
    await make_device(session, owner, "Off-Phone", last_mac="00-aa-bb-cc-dd-02", last_site="site-a")
    await make_device(session, owner, "Lost-Phone")  # no address, no AP: unknown
    await session.commit()
    page = await _admin_page(_en(web_settings), session, admin)
    assert "Connected" in _row(page, "On-Phone") and "10.0.70.1" in _row(page, "On-Phone")
    assert "Not connected" in _row(page, "Off-Phone")
    assert "Unknown" in _row(page, "Lost-Phone")


async def test_list_status_from_the_controller(web_settings, session):
    from tests.test_presence import FakeLookup, make_ap

    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session)
    await make_ap(session, last_acct_at=None)
    await make_device(session, owner, "Ctl-Phone", last_mac="00-AA-BB-CC-DD-03")
    await session.commit()
    app = make_app(_en(web_settings), session)
    app.state.ip_lookup = FakeLookup(
        {"00-AA-BB-CC-DD-03": ClientInfo("10.0.70.9", "AP-9", "x", True)}
    )
    page = await _admin_page(_en(web_settings), session, admin, app=app)
    row = _row(page, "Ctl-Phone")
    assert "Connected" in row and "from the controller" in row and "10.0.70.9" in row


async def test_connected_filter_keeps_connected_and_stale_only(web_settings, session):
    from tests import test_presence
    from tests.test_presence import make_ap, make_session

    drift = (dt.datetime.now(dt.UTC) - test_presence.NOW).total_seconds()  # NOW is fixed at import

    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session)
    ap = await make_ap(session, interim_s=60)
    a = await make_device(session, owner, "Live-One", last_site="site-a")
    b = await make_device(session, owner, "Stale-One", last_site="site-a")
    c = await make_device(session, owner, "Gone-One", last_site="site-a")
    d = await make_device(session, owner, "Closed-One", last_site="site-a")
    await make_device(session, owner, "Never-One", last_site="site-b")
    await make_session(session, a, ap, age_s=30 - drift)
    await make_session(session, b, ap, age_s=170 - drift)  # 2.5 x 60 < 170 <= 3 x 60: stale
    await make_session(session, c, ap, age_s=200 - drift)  # beyond 3 x interim
    await make_session(session, d, ap, age_s=10 - drift, stopped_at=NOW)
    await session.commit()
    page = await _admin_page(_en(web_settings), session, admin, "/admin?connected=1")
    for name in ("Live-One", "Stale-One"):
        assert f'<strong class="name">{name}</strong>' in page
    for name in ("Gone-One", "Closed-One", "Never-One"):
        assert f'<strong class="name">{name}</strong>' not in page
    assert "connected=1" in page  # the segment is active and the filter survives in links


async def test_connected_filter_does_not_move_chip_counts(web_settings, session, tmp_path):
    from tests.test_presence import make_ap, make_session
    from tests.test_sites_admin import ALPHA, BRAVO, _with_sites

    two = _with_sites(web_settings, tmp_path, ALPHA, BRAVO)
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session)
    ap = await make_ap(session)
    live = await make_device(session, owner, "Live-One", last_site="alpha")
    await make_device(session, owner, "Idle-One", last_site="alpha")
    await make_session(session, live, ap)
    await session.commit()
    plain = await _admin_page(two, session, admin)
    filtered = await _admin_page(two, session, admin, "/admin?connected=1")

    def counts(page: str) -> list[str]:
        return re.findall(r'<span class="count">(\d+)</span>', page)

    assert counts(plain) == ["2", "2", "0"]  # all, first site, second site
    assert counts(filtered) == counts(plain)
    assert "Idle-One" not in filtered and "Idle-One" in plain


async def test_csv_follows_the_connected_filter(web_settings, session):
    from tests.test_presence import make_ap, make_session

    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session)
    ap = await make_ap(session)
    live = await make_device(session, owner, "Live-One")
    await make_device(session, owner, "Idle-One")
    await make_session(session, live, ap)
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        text = (await c.get("/admin/export.csv?connected=1")).text
    assert "Live-One" in text and "Idle-One" not in text


async def test_device_detail_sessions_and_rejects(web_settings, session):
    from mazeid.models import RadiusReject
    from tests.test_presence import make_ap, make_session

    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session)
    ap = await make_ap(session, name="Sample-AP")
    dev = await make_device(session, owner, "Sample-Phone", last_mac="02-aa-bb-cc-dd-01")
    other = await make_device(session, owner, "Other-Phone")
    for i in range(12):
        await make_session(
            session,
            dev,
            ap,
            age_s=3600 * (i + 1),
            started_at=NOW - dt.timedelta(hours=i + 2),
            stopped_at=NOW - dt.timedelta(hours=i + 1),
            framed_ip=f"10.0.70.{i + 1}",
            octets_in=1_000_000,
            octets_out=500_000,
        )
    await make_session(session, other, ap, framed_ip="10.0.99.9")
    for i in range(12):
        session.add(
            RadiusReject(
                window_start=NOW - dt.timedelta(minutes=i + 1),
                first_at=NOW - dt.timedelta(minutes=i + 1),
                last_at=NOW - dt.timedelta(minutes=i + 1),
                count=i + 1,
                mac=f"02-aa-bb-cc-00-{i:02d}",
                kind="client_rejected_server_cert" if i == 0 else "brand_new_kind",
                claimed_device_id=dev.id,
            )
        )
    session.add(
        RadiusReject(
            window_start=NOW,
            last_at=NOW,
            mac="02-aa-bb-cc-ff-ff",
            kind="eap_timeout",
            claimed_device_id=other.id,
        )
    )
    await session.commit()
    page = await _admin_page(_en(web_settings), session, admin, f"/admin/devices/{dev.id}")
    assert page.count("<tr>") == 1 + 10 + 1 + 10  # two header rows, ten sessions, ten rejects
    assert "Sample-AP" in page and "02-AA-BB-CC-DD-01" in page and "private address" in page
    assert "10.0.70.1<" in page and "10.0.70.11<" not in page and "10.0.99.9" not in page
    assert "1.5 MB" in page and "1 h 0 min" in page
    assert "Client rejected the server certificate" in page and "brand_new_kind" in page
    assert "02-aa-bb-cc-ff-ff" not in page


async def test_device_detail_escapes_and_handles_empty(web_settings, session):
    from tests.test_presence import make_ap, make_session

    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session)
    ap = await make_ap(session, name="<script>x()</script>")
    dev = await make_device(session, owner, "Sample-Phone")
    quiet = await make_device(session, owner, "Quiet-Phone")
    await make_session(session, dev, ap)
    await session.commit()
    page = await _admin_page(_en(web_settings), session, admin, f"/admin/devices/{dev.id}")
    assert "<script>x()" not in page and "&lt;script&gt;x()" in page
    empty = await _admin_page(_en(web_settings), session, admin, f"/admin/devices/{quiet.id}")
    assert "No session reported" in empty and "No recent rejection" in empty
    async with auth_client(web_settings, session, admin) as c:
        assert (await c.get(f"/admin/devices/{uuid.uuid4()}")).status_code == 404


async def test_device_detail_admin_only(web_settings, session):
    user = await make_user(session)
    dev = await make_device(session, user, "Sample-Phone")
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        assert (await c.get(f"/admin/devices/{dev.id}")).status_code == 403


async def test_list_links_to_the_detail(web_settings, session):
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session)
    dev = await make_device(session, owner, "Sample-Phone")
    await session.commit()
    assert f'href="/admin/devices/{dev.id}"' in await _admin_page(web_settings, session, admin)
