"""Sites admin pages: list, form, enable/disable/default, each risky
save behind a server-side confirmation that states the impact."""

import datetime as dt
import json
import re
import uuid
from pathlib import Path

import pytest
from markupsafe import escape
from pydantic import SecretStr
from sqlalchemy import select

from mazeid.i18n import LANGUAGES, catalog, get_translator
from mazeid.models import AuditLog, AuthEvent, AuthResult, SiteRow
from tests.factories import CSRF, auth_client, make_app, make_client, make_user

ADMIN = ("wifi-admin",)
T = get_translator("it")  # the sample installation's language
SECRET = "radius-test-secret"


def _sites_file(tmp_path, entries) -> str:
    path = tmp_path / "sites.json"
    path.write_text(json.dumps(entries))
    return str(path)


def _with_sites(settings, tmp_path, *entries):
    return settings.model_copy(update={"sites_file": _sites_file(tmp_path, list(entries))})


ALPHA = {"name": "alpha", "display": "Alpha", "nas_subnets": ["10.0.0.0/16"]}
BRAVO = {"name": "bravo", "display": "Bravo", "nas_subnets": ["10.20.0.0/16"]}


@pytest.fixture
def two(web_settings, tmp_path):
    return _with_sites(web_settings, tmp_path, ALPHA, BRAVO).model_copy(
        update={"radius_shared_secret": SecretStr(SECRET)}
    )


def _form(**kw):
    return {"csrf_token": CSRF, **kw}


def _shown(text: str) -> str:
    """A translated sentence as it appears in the HTML (autoescaped)."""
    return str(escape(text))


async def _row(session, name) -> SiteRow | None:
    return (
        await session.execute(
            select(SiteRow).where(SiteRow.name == name).execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()


async def _audit(session, action):
    q = select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id)
    return (await session.execute(q)).scalars().all()


async def _admin_app(settings, session):
    admin = await make_user(session, groups=ADMIN)
    await session.commit()
    return admin, make_app(settings, session)


# ---- access ------------------------------------------------------------------------------------


async def test_non_admin_gets_403(two, session):
    user = await make_user(session, groups=("family",))
    await session.commit()
    async with auth_client(two, session, user) as c:
        for path in ("/admin/sites", "/admin/sites/new", "/admin/sites/alpha"):
            assert (await c.get(path)).status_code == 403, path
        for path in (
            "/admin/sites/new",
            "/admin/sites/alpha",
            "/admin/sites/bravo/disable",
            "/admin/sites/bravo/enable",
            "/admin/sites/bravo/default",
        ):
            r = await c.post(path, data=_form(name="x", display="X", confirm="1"))
            assert r.status_code == 403, path
    bravo = await _row(session, "bravo")
    assert bravo is None or bravo.enabled
    assert await _row(session, "x") is None


async def test_unknown_site_is_404(two, session):
    admin, app = await _admin_app(two, session)
    async with auth_client(two, session, admin, app=app) as c:
        assert (await c.get("/admin/sites/nowhere")).status_code == 404
        r = await c.post("/admin/sites/nowhere", data=_form(display="X", nas_subnets=""))
        assert r.status_code == 404
        r = await c.post("/admin/sites/nowhere/disable", data=_form(confirm="1"))
        assert r.status_code == 404


# ---- list --------------------------------------------------------------------------------------


async def test_list_shows_sites_and_needs_attention(web_settings, tmp_path, session):
    s = _with_sites(
        web_settings,
        tmp_path,
        ALPHA,
        {"name": "bravo", "display": "Bravo", "nas_subnets": ["10.0.128.0/17"]},
    )
    admin, app = await _admin_app(s, session)
    async with auth_client(s, session, admin, app=app) as c:
        r = await c.get("/admin/sites")
    assert r.status_code == 200
    assert "Alpha" in r.text and "Bravo" in r.text
    assert "10.0.0.0/16" in r.text and "10.0.128.0/17" in r.text
    assert _shown(T("error.site_overlap", other="bravo")) in r.text
    assert _shown(T("error.site_overlap", other="alpha")) in r.text
    # Subnets on every site: the default decides nothing, so it is not shown.
    assert T("site.default_badge") not in r.text and T("site.make_default") not in r.text


async def test_default_shown_when_a_site_has_no_subnets(web_settings, tmp_path, session):
    # alpha lists no subnets: unmatched joins go to it, so the default matters and is shown.
    s = _with_sites(web_settings, tmp_path, {**ALPHA, "nas_subnets": []}, BRAVO)
    admin, app = await _admin_app(s, session)
    async with auth_client(s, session, admin, app=app) as c:
        r = await c.get("/admin/sites")
    assert r.status_code == 200
    assert T("site.default_badge") in r.text and T("site.make_default") in r.text


async def test_list_counts_joins_and_devices(two, session):
    from mazeid.models import Device, Platform

    admin, app = await _admin_app(two, session)
    owner = await make_user(session)
    devices = []
    for i in range(3):
        d = Device(
            owner_id=owner.id,
            name=f"d{i}",
            platform=Platform.android,
            serial=uuid.uuid4().hex,
            cert_cn=str(uuid.uuid4()),
            not_after=dt.datetime.now(dt.UTC) + dt.timedelta(days=30),
            last_site="bravo",
        )
        session.add(d)
        devices.append(d)
    await session.flush()
    now = dt.datetime.now(dt.UTC)
    for dev, result, at in (
        (devices[0], AuthResult.accept, now),
        (devices[0], AuthResult.accept, now - dt.timedelta(hours=1)),
        (devices[1], AuthResult.reject, now),  # not a join
        (devices[2], AuthResult.accept, now - dt.timedelta(hours=30)),  # too old
    ):
        session.add(
            AuthEvent(
                serial="x",
                nas_ip="10.20.0.9",
                result=result,
                site="bravo",
                at=at,
                device_id=dev.id,
            )
        )
    await session.commit()
    async with auth_client(two, session, admin, app=app) as c:
        r = await c.get("/admin/sites")
    card = re.search(r'<article class="ap-sc" id="site-bravo".*?</article>', r.text, re.S)
    assert card is not None
    cells = re.findall(r'class="num-col">(\d+)<', card.group(0))
    assert cells == ["2", "1"]  # accepted joins in 24 h, distinct devices in 24 h
    assert f"{T('site.see_devices')} (3)" in card.group(0)  # devices whose last site is this one
    assert "/admin?site=bravo" in card.group(0)


async def test_see_devices_count_on_a_single_site_install(web_settings, session):
    admin, app = await _admin_app(web_settings, session)
    async with auth_client(web_settings, session, admin, app=app) as c:
        r = await c.get("/admin/sites")
    assert f"{T('site.see_devices')} (0)" in r.text and 'href="/admin"' in r.text


async def test_saved_line_after_redirect(two, session):
    admin, app = await _admin_app(two, session)
    async with auth_client(two, session, admin, app=app) as c:
        r = await c.get("/admin/sites?saved=1")
    assert T("site.saved") in r.text


# ---- create ------------------------------------------------------------------------------------


async def test_create_single_to_second_requires_confirm(web_settings, tmp_path, session):
    s = _with_sites(web_settings, tmp_path, ALPHA)
    admin, app = await _admin_app(s, session)
    data = _form(name="bravo", display="Bravo", nas_subnets="10.20.0.0/16")
    async with auth_client(s, session, admin, app=app) as c:
        r = await c.post("/admin/sites/new", data=data)
        assert r.status_code == 200
        assert _shown(T("site.impact.second_site", minutes=2)) in r.text
        assert 'name="confirm" value="1"' in r.text
        assert await _row(session, "bravo") is None
        assert await _audit(session, "site.create") == []

        r = await c.post("/admin/sites/new", data={**data, "confirm": "1"})
    assert r.status_code == 303
    assert r.headers["location"] == "/admin/sites?saved=1"
    row = await _row(session, "bravo")
    assert row is not None and row.enabled and row.nas_subnets == ["10.20.0.0/16"]
    assert len(await _audit(session, "site.create")) == 1
    assert [x.name for x in app.state.sites] == ["alpha", "bravo"]


async def test_create_second_site_requires_default_subnets(web_settings, session):
    admin, app = await _admin_app(web_settings, session)  # one "default" site, no subnets
    data = _form(name="bravo", display="Bravo", nas_subnets="10.20.0.0/16")
    async with auth_client(web_settings, session, admin, app=app) as c:
        new_page = await c.get("/admin/sites/new")
        r = await c.post("/admin/sites/new", data=data)
        r2 = await c.post("/admin/sites/new", data={**data, "confirm": "1"})
    assert T("site.form_second_hint") in new_page.text
    assert 'href="/admin/sites/default"' in new_page.text
    assert r.status_code == 400 and r2.status_code == 400
    assert _shown(T("error.site_subnets_required")) in r.text
    assert 'value="bravo"' in r.text  # the form keeps what was typed
    assert await _row(session, "bravo") is None


async def test_create_reports_bad_input(two, session):
    admin, app = await _admin_app(two, session)
    async with auth_client(two, session, admin, app=app) as c:
        bad_subnet = await c.post(
            "/admin/sites/new", data=_form(name="c", display="C", nas_subnets="10.300.0.0/16")
        )
        overlap = await c.post(
            "/admin/sites/new", data=_form(name="c", display="C", nas_subnets="10.0.5.0/24")
        )
        reserved = await c.post(
            "/admin/sites/new", data=_form(name="new", display="New", nas_subnets="10.50.0.0/16")
        )
    assert bad_subnet.status_code == 400
    assert _shown(T("error.site_subnet", value="10.300.0.0/16")) in bad_subnet.text
    assert overlap.status_code == 400
    assert _shown(T("error.site_overlap", other="alpha")) in overlap.text
    assert reserved.status_code == 400
    assert _shown(T("error.site_name")) in reserved.text
    assert await _row(session, "c") is None and await _row(session, "new") is None


# ---- edit --------------------------------------------------------------------------------------


async def test_subnet_change_shows_lost_addresses(two, session):
    admin, app = await _admin_app(two, session)
    session.add(AuthEvent(serial="x", nas_ip="10.0.70.1", result=AuthResult.reject, site="alpha"))
    await session.commit()
    async with auth_client(two, session, admin, app=app) as c:
        r = await c.post(
            "/admin/sites/alpha", data=_form(display="Alpha", nas_subnets="10.9.0.0/16")
        )
    assert r.status_code == 200
    assert _shown(T("site.impact.nas_lost", addresses="10.0.70.1", lost=1)) in r.text
    assert (await _row(session, "alpha")).nas_subnets == ["10.0.0.0/16"]


async def test_subnet_change_on_quiet_site_needs_confirm(two, session):
    admin, app = await _admin_app(two, session)
    async with auth_client(two, session, admin, app=app) as c:
        data = _form(display="Alpha", nas_subnets="10.9.0.0/16")
        r = await c.post("/admin/sites/alpha", data=data)
        assert r.status_code == 200
        assert _shown(T("site.impact.nas_quiet")) in r.text
        assert 'name="confirm" value="1"' in r.text
        assert '<aside class="sb" id="nav" inert>' in r.text  # the dialog makes the shell inert
        assert (await _row(session, "alpha")).nas_subnets == ["10.0.0.0/16"]
        assert await _audit(session, "site.update") == []

        r = await c.post("/admin/sites/alpha", data={**data, "confirm": "1"})
    assert r.status_code == 303
    assert (await _row(session, "alpha")).nas_subnets == ["10.9.0.0/16"]


async def test_disable_quiet_site_needs_confirm(web_settings, tmp_path, session):
    charlie = {"name": "charlie", "display": "Charlie", "nas_subnets": ["10.30.0.0/16"]}
    three = _with_sites(web_settings, tmp_path, ALPHA, BRAVO, charlie)
    admin, app = await _admin_app(three, session)
    async with auth_client(three, session, admin, app=app) as c:
        r = await c.post("/admin/sites/charlie/disable", data=_form())
        assert r.status_code == 200
        assert _shown(T("site.impact.nas_quiet")) in r.text
        assert _shown(T("site.impact.single_site")) not in r.text
        assert (await _row(session, "charlie")).enabled
        assert await _audit(session, "site.disable") == []

        r = await c.post("/admin/sites/charlie/disable", data=_form(confirm="1"))
    assert r.status_code == 303
    assert not (await _row(session, "charlie")).enabled


async def test_name_is_immutable(two, session):
    admin, app = await _admin_app(two, session)
    async with auth_client(two, session, admin, app=app) as c:
        r = await c.post(
            "/admin/sites/alpha",
            data=_form(name="zulu", display="Alpha Two", nas_subnets="10.0.0.0/16"),
        )
    assert r.status_code == 303  # same subnets: nothing to confirm
    assert (await _row(session, "alpha")).display == "Alpha Two"
    assert await _row(session, "zulu") is None
    assert app.state.site_labels["alpha"] == "Alpha Two"
    assert len(await _audit(session, "site.update")) == 1


async def test_edit_form_suggests_subnets_for_site_without_them(web_settings, session):
    admin, app = await _admin_app(web_settings, session)
    session.add(
        AuthEvent(serial="x", nas_ip="192.168.7.20", result=AuthResult.accept, site="default")
    )
    await session.commit()
    async with auth_client(web_settings, session, admin, app=app) as c:
        r = await c.get("/admin/sites/default")
    assert r.status_code == 200
    assert "192.168.7.0/24" in r.text
    assert T("site.suggest_hint") in r.text


# ---- enable / disable / default ----------------------------------------------------------------


async def test_disable_to_single_site_warns_access_widens(two, session):
    admin, app = await _admin_app(two, session)
    async with auth_client(two, session, admin, app=app) as c:
        r = await c.post("/admin/sites/bravo/disable", data=_form())
        assert r.status_code == 200
        assert _shown(T("site.impact.single_site")) in r.text
        assert 'action="/admin/sites/bravo/disable"' in r.text
        assert (await _row(session, "bravo")).enabled

        r = await c.post("/admin/sites/bravo/disable", data=_form(confirm="1"))
    assert r.status_code == 303
    assert not (await _row(session, "bravo")).enabled
    assert len(await _audit(session, "site.disable")) == 1
    async with make_client(app) as c:
        r = await c.post(
            "/radius/authorize",
            json={
                "serial": "0f" + uuid.uuid4().hex,
                "cn": str(uuid.uuid4()),
                "mac": "02-aa-bb-cc-dd-01",
                "called_station": "AA-BB-CC-00-11-22:Sample-ID",
                "nas_ip": "10.20.0.1",
                "site": "bravo",
            },
            headers={"X-Radius-Secret": SECRET},
        )
    assert (r.status_code, r.json()) == (400, {"reason": "unknown_site"})


async def test_enable_again(two, session):
    admin, app = await _admin_app(two, session)
    async with auth_client(two, session, admin, app=app) as c:
        await c.post("/admin/sites/bravo/disable", data=_form(confirm="1"))
        r = await c.post("/admin/sites/bravo/enable", data=_form())
        assert r.status_code == 200
        assert _shown(T("site.impact.second_site", minutes=2)) in r.text
        r = await c.post("/admin/sites/bravo/enable", data=_form(confirm="1"))
    assert r.status_code == 303
    assert (await _row(session, "bravo")).enabled
    assert [x.name for x in app.state.sites] == ["alpha", "bravo"]


async def test_make_default(two, session):
    admin, app = await _admin_app(two, session)
    async with auth_client(two, session, admin, app=app) as c:
        r = await c.post("/admin/sites/bravo/default", data=_form())
        assert r.status_code == 200
        assert _shown(T("site.impact.default_change")) in r.text
        assert (await _row(session, "alpha")).is_default
        r = await c.post("/admin/sites/bravo/default", data=_form(confirm="1"))
    assert r.status_code == 303
    assert (await _row(session, "bravo")).is_default
    assert not (await _row(session, "alpha")).is_default
    assert len(await _audit(session, "site.default")) == 1
    assert app.state.sites[0].name == "bravo"


async def test_cannot_disable_default(two, session):
    admin, app = await _admin_app(two, session)
    async with auth_client(two, session, admin, app=app) as c:
        r = await c.post("/admin/sites/alpha/disable", data=_form())
        r2 = await c.post("/admin/sites/alpha/disable", data=_form(confirm="1"))
    for resp in (r, r2):
        assert resp.status_code == 400
        assert _shown(T("error.site_default_disabled")) in resp.text
    assert (await _row(session, "alpha")).enabled
    assert await _audit(session, "site.disable") == []


async def test_post_without_csrf_is_refused(two, session):
    admin, app = await _admin_app(two, session)
    async with auth_client(two, session, admin, app=app) as c:
        r = await c.post("/admin/sites/bravo/disable", data={"confirm": "1"})
    assert r.status_code == 403
    assert (await _row(session, "bravo")).enabled


# ---- content -----------------------------------------------------------------------------------


async def test_page_has_no_controller_fields(two, session):
    admin, app = await _admin_app(two, session)
    async with auth_client(two, session, admin, app=app) as c:
        pages = [await c.get(p) for p in ("/admin/sites", "/admin/sites/new", "/admin/sites/alpha")]
    for r in pages:
        assert r.status_code == 200
        text = re.sub(r'href="[^"]*access-points\.md"', "", r.text).lower()
        for word in ("omada", "unifi", "api_key", "client_secret"):
            assert word not in text, (r.url, word)
    assert "access-points.md" in pages[1].text and "access-points.md" in pages[2].text


async def test_nav_has_sites_entry(two, session):
    admin, app = await _admin_app(two, session)
    async with auth_client(two, session, admin, app=app) as c:
        r = await c.get("/admin/sites")
    assert 'href="/admin/sites"' in r.text  # the sidebar (it is also the phone menu)
    assert T("nav.sites") in r.text


# ---- catalogs ----------------------------------------------------------------------------------


def test_every_site_store_key_is_translated():
    store = Path(__file__).resolve().parents[1] / "mazeid" / "services" / "site_store.py"
    src = store.read_text()
    keys = set(re.findall(r'"(error\.site[a-z_]*)"', src))
    keys |= {f"site.impact.{k}" for k in re.findall(r'Impact\(\s*"([a-z_]+)"', src)}
    assert "error.site_overlap" in keys and "site.impact.nas_lost" in keys
    for lang in LANGUAGES:
        missing = keys - set(catalog(lang))
        assert not missing, (lang, sorted(missing))
