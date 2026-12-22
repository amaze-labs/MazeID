"""Configurazione page: groups and summary, guide selection, recheck, the default-language editor,
no secret anywhere, a page that renders with every dependency down, and the nav badge."""

import asyncio
import re
import time
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select

from mazeid.models import AppSetting, AuditLog, RadiusBadSecret
from mazeid.services import checks
from mazeid.web import config_page
from tests.factories import CSRF, METADATA, auth_client, make_app, make_user
from tests.test_checks import OMADA, PSK_SENTINEL, omada_http

WEB = Path(__file__).parent.parent / "mazeid" / "web"
SECRETS = {
    "radius_shared_secret": "radius-sentinel-5a5a5a",
    "oidc_client_secret": "oidc-sentinel-6b6b6b",
    "authentik_token": "authentik-sentinel-7c7c7c",
    "smtp_password": "smtp-sentinel-8d8d8d",
    "omada_client_secret": "omada-sentinel-9e9e9e",
}


def oidc_ok() -> httpx.AsyncClient:
    body = {k: v for k, v in METADATA.items() if not k.startswith("_")}
    return httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json=body))
    )


def hanging() -> httpx.AsyncClient:
    async def handler(req):
        await asyncio.sleep(30)
        return httpx.Response(200)

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def settings_with(web_settings, **kw):
    return web_settings.model_copy(update=kw)


async def client(settings, session, user=None, http=None, controller_http=None):
    if user is None:
        user = await make_user(session, groups=("wifi-admin",))
        await session.commit()
    app = make_app(settings, session)
    app.state.config_http = http or oidc_ok()
    app.state.config_controller_http = controller_http
    return auth_client(settings, session, user, app=app)


@pytest.fixture(autouse=True)
def _short_timeout(monkeypatch):
    monkeypatch.setattr(checks, "CHECK_TIMEOUT_S", 0.3)


def _states(html: str) -> list[str]:
    return re.findall(r'<li class="ap-ck" data-state="(\w+)"', html)


async def test_page_admin_only(web_settings, session):
    user = await make_user(session)
    await session.commit()
    async with await client(web_settings, session, user) as c:
        assert (await c.get("/admin/config")).status_code == 403
        r = await c.post("/admin/config/recheck", data={"csrf_token": CSRF})
        assert r.status_code == 403
        r = await c.post("/admin/config/language", data={"language": "en", "csrf_token": CSRF})
        assert r.status_code == 403


async def test_page_groups_and_summary_counts(web_settings, session):
    async with await client(web_settings, session) as c:
        r = await c.get("/admin/config")
    assert r.status_code == 200
    html = r.text
    assert re.findall(r'<section class="panel" data-group="(\w+)"', html) == [
        "radius",
        "idp",
        "services",
    ]
    states = _states(html)
    assert len(states) == 14
    summary = re.search(r'<section class="cg-sum"[^>]*data-ok="(\d+)" data-total="(\d+)"', html)
    assert summary and int(summary.group(1)) == states.count("ok")
    assert int(summary.group(2)) == len(states)
    assert f">{states.count('ok')}/{len(states)}<" in html


async def test_guide_selection(web_settings, session):
    async with await client(web_settings, session) as c:
        page = (await c.get("/admin/config?guide=smtp")).text
        assert 'data-guide="smtp"' in page
        assert re.search(r'data-state="todo" data-current="true"[^>]*id="check-smtp"', page)
        # Unknown id: the first bad check's guide (the CA files are fine, so the shared secret
        # is not set: no bad check with a guide -> the first with a guide among warn/todo).
        page = (await c.get("/admin/config?guide=../../etc/passwd")).text
        assert "etc/passwd" not in page
        assert re.search(r'data-guide="(\w+)"', page)


async def test_default_guide_is_first_bad_check(web_settings, session):
    s = settings_with(web_settings, radius_shared_secret=SecretStrLike("x" * 20))
    session.add(RadiusBadSecret(source_ip="10.0.0.9", server="radius-b"))
    await session.commit()
    async with await client(s, session) as c:
        page = (await c.get("/admin/config")).text
    assert 'data-guide="freeradius"' in page
    assert "radius-b" in page
    assert re.search(r'data-state="bad" data-current="true"[^>]*id="check-bad_secret"', page)
    assert "campion" in page  # the counts are rate-limited samples


def SecretStrLike(value):
    from pydantic import SecretStr

    return SecretStr(value)


async def test_recheck_requires_csrf_and_clears_the_cache(web_settings, session, monkeypatch):
    calls = 0
    real = checks.run_checks

    async def counting(*a, **kw):
        nonlocal calls
        calls += 1
        return await real(*a, **kw)

    monkeypatch.setattr(config_page.checks, "run_checks", counting)
    async with await client(web_settings, session) as c:
        await c.get("/admin/config")
        await c.get("/admin/config")
        assert calls == 1
        r = await c.post("/admin/config/recheck", data={"csrf_token": "wrong"})
        assert r.status_code == 403
        r = await c.post("/admin/config/recheck", data={"csrf_token": CSRF, "guide": "smtp"})
        assert r.status_code == 303 and r.headers["location"] == "/admin/config?guide=smtp"
        await c.get("/admin/config")
        assert calls == 2
        r = await c.post("/admin/config/recheck", data={"csrf_token": CSRF, "guide": "//evil"})
        assert r.headers["location"] == "/admin/config"


async def test_language_post_csrf_audit_and_validation(web_settings, session):
    admin = await make_user(session, groups=("wifi-admin",))
    await session.commit()
    async with await client(web_settings, session, admin) as c:
        r = await c.post("/admin/config/language", data={"language": "en"})
        assert r.status_code == 403
        r = await c.post("/admin/config/language", data={"language": "fr", "csrf_token": CSRF})
        assert r.status_code == 400
        r = await c.post("/admin/config/language", data={"language": "en", "csrf_token": CSRF})
        assert r.status_code == 303 and r.headers["location"].startswith("/admin/config")
        page = (await c.get(r.headers["location"])).text
    assert '<html lang="en"' in page
    assert re.search(r'<option value="en" selected>', page)
    stored = await session.scalar(
        select(AppSetting.value).where(AppSetting.key == "default_language")
    )
    assert stored == "en"
    audit = await session.execute(select(AuditLog).where(AuditLog.action == "settings.language"))
    row = audit.scalars().one()
    assert row.actor_id == admin.id and row.detail["language"] == "en"


@pytest.mark.parametrize("lang", ["it", "en"])
async def test_no_secret_in_page_or_any_guide(web_settings, session, lang):
    s = settings_with(
        web_settings,
        language=lang,
        authentik_url="https://auth.example.test",
        smtp_host="smtp.example.test",
        smtp_from="wifi@example.test",
        smtp_username="wifi",
        omada_url=OMADA,
        omada_omadac_id="oc1",
        omada_site_id="site1",
        omada_client_id="client-id",
        **{k: SecretStrLike(v) for k, v in SECRETS.items()},
    )
    session.add(RadiusBadSecret(source_ip="10.0.0.9", server="radius-b"))
    await session.commit()
    pages = []
    async with await client(s, session, controller_http=omada_http()) as c:
        pages.append((await c.get("/admin/config")).text)
        for guide in config_page.GUIDES:
            r = await c.get(f"/admin/config?guide={guide}")
            assert r.status_code == 200 and f'data-guide="{guide}"' in r.text
            pages.append(r.text)
        pages.append((await c.get("/admin")).text)
    for html in pages:
        for name, value in SECRETS.items():
            assert value not in html, name
        assert PSK_SENTINEL not in html
    fp = checks.fingerprint(SECRETS["radius_shared_secret"])
    assert any(fp in p for p in pages)


async def test_hostile_server_name_is_escaped(web_settings, session):
    s = settings_with(web_settings, radius_shared_secret=SecretStrLike("y" * 20))
    session.add(RadiusBadSecret(source_ip="10.0.0.9", server="<script>alert(1)</script>"))
    await session.commit()
    async with await client(s, session) as c:
        page = (await c.get("/admin/config")).text
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page


async def test_page_renders_when_every_dependency_hangs(web_settings, session):
    s = settings_with(
        web_settings,
        authentik_url="https://auth.example.test",
        authentik_token=SecretStrLike("t" * 20),
        omada_url=OMADA,
        omada_omadac_id="oc1",
        omada_site_id="site1",
        omada_client_id="client-id",
        omada_client_secret=SecretStrLike("s" * 20),
    )
    t0 = time.monotonic()
    async with await client(s, session, http=hanging(), controller_http=hanging()) as c:
        r = await c.get("/admin/config")
    assert r.status_code == 200
    assert time.monotonic() - t0 < 5
    by_check = {k: v for v, k in re.findall(r'data-state="(\w+)"[^>]*id="check-(\w+)"', r.text)}
    assert by_check["oidc"] == "unknown"
    assert by_check["controller"] == "unknown"
    assert by_check["ssid_security"] == "unknown"


async def test_nav_badge_counts_bad_checks_from_the_cache_only(web_settings, session, monkeypatch):
    s = settings_with(web_settings, radius_shared_secret=SecretStrLike("z" * 20))
    session.add(RadiusBadSecret(source_ip="10.0.0.9", server="radius-b"))
    await session.commit()

    def nav_count(html):
        m = re.search(r'<a href="/admin/config" class="nav-item"[^>]*>(.*?)</a>', html, re.S)
        assert m, "nav entry"
        n = re.search(r'<span class="n">(\d+)</span>', m.group(1))
        return int(n.group(1)) if n else None

    called = 0
    real = checks.run_checks

    async def counting(*a, **kw):
        nonlocal called
        called += 1
        return await real(*a, **kw)

    monkeypatch.setattr(config_page.checks, "run_checks", counting)
    async with await client(s, session) as c:
        assert nav_count((await c.get("/admin")).text) is None  # nothing cached: no run
        assert called == 0
        page = (await c.get("/admin/config")).text
        bad = _states(page).count("bad")
        assert bad >= 1
        assert nav_count((await c.get("/admin")).text) == bad


async def test_nav_entry_after_ca(web_settings, session):
    async with await client(web_settings, session) as c:
        html = (await c.get("/admin/ca")).text
    links = re.findall(r'<a href="([^"]+)" class="nav-item"', html)
    i = links.index("/admin/ca")
    assert links[i + 1] == "/admin/config"


def test_cg_classes_match_between_templates_and_stylesheet():
    used: set[str] = set()
    names = ["admin_config.html", *(f"guides/{g}.html" for g in config_page.GUIDES)]
    for name in names:
        src = re.sub(r'\bid="[^"]*"', "", (WEB / "templates" / name).read_text())
        for value in re.findall(r'class="([^"]*)"', re.sub(r"\{%.*?%\}", " ", src)):
            used |= {c for c in value.split() if c.startswith("cg-")}
    css = (WEB / "static" / "style.css").read_text()
    marker = "Configurazione (/admin/config)"
    section = css[css.index(marker) :]
    styled = set(re.findall(r"\.(cg-[\w-]+)", section))
    assert used <= styled, f"classes without a rule: {sorted(used - styled)}"
    assert styled <= used, f"rules for classes no template uses: {sorted(styled - used)}"
    assert not re.findall(r"\.cg-[\w-]+", css[: css.index(marker)])
    for body in re.findall(r"\{([^{}]*)\}", section):
        assert not re.search(r"#[0-9a-fA-F]{3,8}\b", body), "colour literal"


def test_every_guide_has_a_template():
    for guide, name in config_page.GUIDES.items():
        assert (WEB / "templates" / name).is_file(), guide
    ids = {spec.guide for spec in checks.SPECS.values() if spec.guide}
    assert ids <= set(config_page.GUIDES)


async def test_first_page_already_shows_its_nav_count(web_settings, session):
    s = settings_with(web_settings, radius_shared_secret=SecretStrLike("q" * 20))
    session.add(RadiusBadSecret(source_ip="10.0.0.9", server="radius-b"))
    await session.commit()
    async with await client(s, session) as c:
        page = (await c.get("/admin/config")).text
    m = re.search(r'<a href="/admin/config" class="nav-item"[^>]*>(.*?)</a>', page, re.S)
    assert m
    n = re.search(r'<span class="n">(\d+)</span>', m.group(1))
    assert n and int(n.group(1)) == _states(page).count("bad")


async def test_recheck_reachable_without_the_topbar(web_settings, session):
    """The topbar is hidden below 1200 px: the page header carries the same form."""
    async with await client(web_settings, session) as c:
        page = (await c.get("/admin/config")).text
    assert '<form class="cg-hre" method="post" action="/admin/config/recheck">' in page
    assert '<form class="cg-top" method="post" action="/admin/config/recheck">' in page


async def test_controller_guide_shows_the_profile_mode_from_the_run(web_settings, session):
    async with await client(web_settings, session) as c:
        page = (await c.get("/admin/config?guide=controller")).text
    assert "solo WPA3" in page


async def test_fingerprint_command_prints_the_dotted_form(web_settings, session):
    s = settings_with(web_settings, radius_shared_secret=SecretStrLike("f" * 20))
    async with await client(s, session) as c:
        page = (await c.get("/admin/config?guide=freeradius")).text
    assert "sha256sum | cut -c1-12 | sed &#39;s/..../&amp;·/g; s/·$//&#39;" in page or (
        "sha256sum | cut -c1-12 | sed 's/..../&amp;·/g; s/·$//'" in page
    )
    assert ">systemctl restart freeradius<" in page


# ---- access point names ---------------------------------------------------------------------


async def _ap(session, key="ap-1", site="default", name=None, bssids=()):
    import datetime as dt

    from mazeid.models import WifiAp

    now = dt.datetime.now(dt.UTC)
    ap = WifiAp(
        nas_key=key,
        site=site,
        name=name,
        bssids=list(bssids),
        first_seen=now,
        last_seen=now,
        last_acct_at=now,
    )
    session.add(ap)
    await session.commit()
    return ap


async def test_page_lists_access_points_escaped_and_check_is_shown(web_settings, session):
    await _ap(session, key="<b>nas</b>", name="<script>x</script>", bssids=["a", "b"])
    async with await client(web_settings, session) as c:
        page = (await c.get("/admin/config")).text
    assert 'id="check-accounting"' in page
    assert "<script>x</script>" not in page and "&lt;script&gt;x&lt;/script&gt;" in page
    assert "<b>nas</b>" not in page and "&lt;b&gt;nas&lt;/b&gt;" in page


async def test_rename_ap_persists_audits_and_clears(web_settings, session):
    admin = await make_user(session, groups=("wifi-admin",))
    ap = await _ap(session)
    await session.commit()
    async with await client(web_settings, session, admin) as c:
        r = await c.post(
            f"/admin/config/aps/{ap.id}", data={"name": "  Hall  ", "csrf_token": CSRF}
        )
        assert r.status_code == 303 and r.headers["location"].startswith("/admin/config")
        await session.refresh(ap)
        assert ap.name == "Hall"
        r = await c.post(f"/admin/config/aps/{ap.id}", data={"name": " ", "csrf_token": CSRF})
        assert r.status_code == 303
        await session.refresh(ap)
        assert ap.name is None
    rows = (
        (await session.execute(select(AuditLog).where(AuditLog.action == "ap.rename")))
        .scalars()
        .all()
    )
    assert len(rows) == 2 and all(x.actor_id == admin.id for x in rows)
    assert rows[0].detail["name"] == "Hall" and rows[0].detail["nas_key"] == "ap-1"


async def test_rename_ap_validation_and_errors(web_settings, session):
    ap = await _ap(session)
    async with await client(web_settings, session) as c:
        base = f"/admin/config/aps/{ap.id}"
        assert (await c.post(base, data={"name": "x"})).status_code == 403  # no CSRF
        for bad in ("a" * 65, "tab\there", "nl\nx", "nul\x00x"):
            r = await c.post(base, data={"name": bad, "csrf_token": CSRF})
            assert r.status_code == 400, bad
        r = await c.post("/admin/config/aps/999999", data={"name": "x", "csrf_token": CSRF})
        assert r.status_code == 404
    await session.refresh(ap)
    assert ap.name is None


async def test_rename_ap_is_admin_only(web_settings, session):
    ap = await _ap(session)
    user = await make_user(session, groups=())
    await session.commit()
    async with await client(web_settings, session, user) as c:
        r = await c.post(f"/admin/config/aps/{ap.id}", data={"name": "x", "csrf_token": CSRF})
    assert r.status_code == 403
    await session.refresh(ap)
    assert ap.name is None
