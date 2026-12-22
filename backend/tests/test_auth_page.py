"""Autenticazioni: the statistics service, the page, the live-feed JSON and the shared rules."""

import datetime as dt
import re
from pathlib import Path

from mazeid import tz
from mazeid.i18n import get_translator
from mazeid.models import AuthEvent, AuthResult
from mazeid.services.auth_stats import WINDOWS, auth_stats
from mazeid.services.omada_types import ApInfo
from tests.factories import auth_client, make_user
from tests.test_admin_web import ADMIN, make_device

NOW = dt.datetime.now(dt.UTC)
WEB = Path(__file__).parent.parent / "mazeid" / "web"
T = get_translator("it")
M = dt.timedelta(minutes=1)
H = dt.timedelta(hours=1)
D = dt.timedelta(days=1)
AP1 = "AA-BB-CC-00-00-01"
AP2 = "AA-BB-CC-00-00-02"


def ev(ago, result="accept", reason=None, **kw) -> AuthEvent:
    return AuthEvent(
        at=NOW - ago,
        serial=kw.pop("serial", "ab" * 16),
        result=AuthResult(result),
        reason=reason,
        **kw,
    )


async def _stats(session, events, window="24h", **kw):
    session.add_all(events)
    await session.commit()
    return await auth_stats(session, NOW - WINDOWS[window][0], now=NOW, window=window, **kw)


# ---- statistics -----------------------------------------------------------------------------


async def test_rates_percentiles_and_distinct_devices(web_settings, session):
    owner = await make_user(session)
    dev1 = await make_device(session, owner, "A")
    dev2 = await make_device(session, owner, "B")
    events = [
        ev(M * i, device_id=dev1.id if i % 2 else dev2.id, duration_ms=ms)
        for i, ms in zip((1, 2, 3, 4, 5), (10, 20, 30, 40, 100), strict=True)
    ]
    events.append(ev(M * 6, "reject", "revoked"))  # no duration: not in the percentiles
    s = await _stats(session, events)
    assert (s.accepted, s.rejected, s.total) == (5, 1, 6)
    assert s.success_rate == 5 / 6
    assert s.devices == 2
    assert s.p50 == 30 and s.p95 == 88


async def test_percentiles_null_without_data(web_settings, session):
    s = await _stats(session, [ev(M)])
    assert s.p50 is None and s.p95 is None
    later = await auth_stats(session, NOW + H, now=NOW + H * 2)  # a window with no events
    assert later.success_rate is None and later.p95 is None and later.total == 0


async def test_buckets_per_window(web_settings, session):
    session.add_all(
        [ev(M * 3), ev(M * 40, "reject", "expired"), ev(H * 5), ev(D * 3, "reject", "revoked")]
    )
    await session.commit()
    expected = {"1h": (12, 5), "24h": (24, 60), "7d": (28, 360)}
    for window, (count, minutes) in expected.items():
        s = await auth_stats(session, NOW - WINDOWS[window][0], now=NOW, window=window)
        assert len(s.buckets) in (count, count + 1), window
        gaps = {b2.start - b1.start for b1, b2 in zip(s.buckets, s.buckets[1:], strict=False)}
        assert gaps == {dt.timedelta(minutes=minutes)}, window
        assert sum(b.accepted for b in s.buckets) == s.accepted
        assert sum(b.rejected for b in s.buckets) == s.rejected
    week = await auth_stats(session, NOW - WINDOWS["7d"][0], now=NOW, window="7d")
    assert (week.accepted, week.rejected) == (2, 2)


async def test_rejects_by_reason(web_settings, session):
    s = await _stats(
        session,
        [
            ev(M, "reject", "revoked"),
            ev(M, "reject", "revoked"),
            ev(M, "reject", "profile_outdated"),
            ev(M, "reject", "something_new"),
            ev(M, "reject", None),
            ev(M),
        ],
    )
    assert s.by_reason == {"revoked": 2, "profile_outdated": 1, "other": 2}


async def test_per_ap_with_and_without_names(web_settings, session):
    events = [
        ev(M, called_station=f"{AP1}:Home", duration_ms=10, site="alpha"),
        ev(M * 2, called_station=AP1.lower().replace("-", ":"), duration_ms=30, site="alpha"),
        ev(M * 3, "reject", "revoked", called_station=f"{AP1}:Home", site="alpha"),
        ev(M * 4, called_station=AP2, duration_ms=50),
        ev(M * 5),  # no AP at all: not a row
    ]
    names = {
        AP1: ApInfo("AP Soggiorno", "EAP650", "5 GHz", 100),
        AP2: ApInfo(None, "EAP230", None, None),
    }
    s = await _stats(session, events, aps=names, clients={"AP Soggiorno": 7})
    rows = {r.mac: r for r in s.aps}
    assert set(rows) == {AP1, AP2}
    a = rows[AP1]
    assert (a.name, a.model, a.accepted, a.rejected, a.site) == (
        "AP Soggiorno",
        "EAP650 · 5 GHz · ch 100",
        2,
        1,
        "alpha",
    )
    assert a.clients == 7 and a.success == 2 / 3
    # No AP name: the MAC, and only the model when band and channel are missing.
    b = rows[AP2]
    assert (b.name, b.model, b.clients) == (AP2, "EAP230", None)
    # No controller at all: the MAC, no model, no clients.
    bare = await auth_stats(session, NOW - D, now=NOW)
    assert {r.name for r in bare.aps} == {AP1, AP2}
    assert all(r.model is None and r.clients is None for r in bare.aps)


async def test_chain_without_server(web_settings, session):
    plain = await _stats(session, [ev(M, duration_ms=5), ev(M * 2, portal_instance="pod-a")])
    assert [(r.kind, r.name) for r in plain.chain] == [("unknown", None), ("portal", "pod-a")]
    unknown = plain.chain[0]
    assert unknown.requests is None and unknown.state == "idle"


async def test_chain_rows_per_server_and_instance(web_settings, session):
    events = [
        ev(M, server="radius-a", portal_instance="pod-a", duration_ms=10),
        ev(M * 2, server="radius-a", portal_instance="pod-b", duration_ms=30),
        ev(M * 30, server="radius-b", portal_instance="pod-a", duration_ms=20),
        ev(H * 3, server="radius-c", portal_instance="pod-a"),
    ]
    s = await _stats(session, events)
    by = {(r.kind, r.name): r for r in s.chain}
    assert ("unknown", None) not in by
    a = by[("server", "radius-a")]
    assert (a.requests, a.p95, a.state) == (2, 29, "ok")  # last seen 1 min ago
    assert by[("server", "radius-b")].state == "warn"  # 30 min
    assert by[("server", "radius-c")].state == "idle"  # 3 h
    assert by[("portal", "pod-a")].requests == 3 and by[("portal", "pod-b")].requests == 1


async def test_chain_groups_pods_by_deployment(web_settings, session):
    # Pod names change on every rollout: one row per Deployment (and per site for FreeRADIUS,
    # whose Deployment has the same name everywhere), with the pods seen within the last hour.
    p1, p2 = "mazeid-5b5b5b5b5b-bbbb2", "mazeid-5b5b5b5b5b-bbbb4"
    events = [
        ev(M, server="freeradius-6c6c6c6c6c-cccc2", site="alpha", portal_instance=p1),
        ev(M * 2, server="freeradius-6c6c6c6c6c-cccc4", site="alpha", portal_instance=p2),
        ev(M * 3, server="freeradius-7d7d7d7d7d-dddd2", site="bravo", portal_instance=p1),
        ev(H * 3, server="freeradius", site="bravo", portal_instance="mazeid-8f8f8f8f8f-ffff2"),
        ev(H * 3, server="freeradius-b", site="bravo", portal_instance="mazeid-8f8f8f8f8f-ffff4"),
    ]
    s = await _stats(session, events)
    by = {(r.kind, r.name, r.site): r for r in s.chain}
    assert set(by) == {
        ("server", "freeradius", "alpha"),
        ("server", "freeradius", "bravo"),
        ("server", "freeradius-b", "bravo"),
        ("portal", "mazeid", None),
    }
    alpha = by[("server", "freeradius", "alpha")]
    assert (alpha.requests, alpha.pods, alpha.state) == (2, 2, "ok")
    # The old name without a pod suffix joins the row of the same Deployment, but is no pod.
    bravo = by[("server", "freeradius", "bravo")]
    assert (bravo.requests, bravo.pods) == (2, 1)
    assert by[("server", "freeradius-b", "bravo")].pods == 0
    portal = by[("portal", "mazeid", None)]
    assert (portal.requests, portal.pods) == (5, 2)  # 4 pods in the window, 2 within the hour


async def test_spike_notice(web_settings, session):
    owner = await make_user(session)
    deck = await make_device(session, owner, "Steam Deck")
    quiet = [ev(H * h + M * 10, "reject", "revoked") for h in range(3, 20)]
    burst = [
        ev(M * 70 + dt.timedelta(seconds=i), "reject", "profile_outdated", device_id=deck.id)
        for i in range(8)
    ]
    s = await _stats(session, quiet + burst)
    assert s.spike is not None
    assert s.spike.count >= 8 and s.spike.device == "Steam Deck"
    assert s.spike.reason == "profile_outdated"


async def test_no_spike_when_flat(web_settings, session):
    s = await _stats(session, [ev(H * h + M * 10, "reject", "revoked") for h in range(1, 20)])
    assert s.spike is None


async def test_small_burst_is_no_spike(web_settings, session):
    s = await _stats(session, [ev(M * 70, "reject", "revoked") for _ in range(4)])
    assert s.spike is None


# ---- the page and the JSON ------------------------------------------------------------------


async def _client(settings, session, groups=ADMIN):
    user = await make_user(session, groups=groups)
    await session.commit()
    return auth_client(settings, session, user)


async def test_page_admin_only(web_settings, session):
    async with await _client(web_settings, session, ("family",)) as c:
        assert (await c.get("/admin/auth")).status_code == 403
        assert (await c.get("/admin/auth/events.json")).status_code == 403
    async with await _client(web_settings, session) as c:
        assert (await c.get("/admin/auth")).status_code == 200


async def test_page_renders_with_no_events(web_settings, session):
    async with await _client(web_settings, session) as c:
        for url in ("/admin/auth", "/admin/auth?window=1h", "/admin/auth?window=7d&only=rejected"):
            r = await c.get(url)
            assert r.status_code == 200, url
            assert T("auth.title") in r.text
            assert T("auth.empty_title") in r.text
            assert T("auth.feed_empty") in r.text
        # Without any `server`: the chain shows FreeRADIUS as not available, and the cache too.
        assert T("auth.chain_unknown_role") in r.text
        assert r.text.count(T("common.not_available")) >= 3


async def test_page_with_events_chart_chain_and_feed(web_settings, session):
    owner = await make_user(session, username="giulia")
    dev = await make_device(session, owner, "iPhone di Giulia")
    session.add_all(
        [
            ev(M, device_id=dev.id, called_station=f"{AP1}:Home", duration_ms=9, vlan=100),
            ev(M * 2, "reject", "profile_outdated", serial="cd" * 16, called_station=AP2),
        ]
    )
    await session.commit()
    async with await _client(web_settings, session) as c:
        r = await c.get("/admin/auth")
    html = r.text
    assert 'class="au-svg"' in html and "<title>" in html
    assert 'class="sr-only"' in html  # the data table of the same numbers
    assert html.count('class="au-ar"') == 2
    assert re.search(r'href="/admin/auth/events/\d+"', html)
    assert "iPhone di Giulia" in html and "giulia" in html
    assert T("reason.profile_outdated") in html
    assert "data-live-feed" in html and "/static/live.js" in html
    assert T("auth.refresh") in html  # the no-JS reload link
    assert 'aria-current="page"' in html


async def test_page_escapes_hostile_values(web_settings, session):
    evil = "<script>alert(1)</script>"
    session.add(ev(M, server=evil[:60], portal_instance=evil[:60], reason=evil, result="reject"))
    await session.commit()
    async with await _client(web_settings, session) as c:
        r = await c.get("/admin/auth")
        j = await c.get("/admin/auth/events.json")
    assert "<script>alert" not in r.text
    assert "&lt;script&gt;" in r.text
    assert j.status_code == 200 and j.json()[0]["reason"] == evil  # data, rendered via textContent


async def test_events_json_after_and_only_rejected(web_settings, session):
    session.add_all(
        [ev(M * 3), ev(M * 2, "reject", "revoked"), ev(M, "reject", "expired", duration_ms=7)]
    )
    await session.commit()
    async with await _client(web_settings, session) as c:
        everything = (await c.get("/admin/auth/events.json")).json()
        assert [e["accepted"] for e in everything] == [False, False, True]  # newest first
        assert everything[0]["ms"] == "7 ms" and everything[1]["ms"] == "—"
        assert everything[0]["href"] == f"/admin/auth/events/{everything[0]['id']}"
        mid = everything[2]["id"]
        newer = (await c.get(f"/admin/auth/events.json?after={mid}")).json()
        assert [e["id"] for e in newer] == [e["id"] for e in everything[:2]]
        only = (await c.get("/admin/auth/events.json?only=rejected")).json()
        assert len(only) == 2 and not any(e["accepted"] for e in only)
        r = await c.get("/admin/auth/events.json")
        assert r.headers["cache-control"] == "no-store"


async def test_events_json_is_capped_at_50_newest(web_settings, session):
    session.add_all([ev(M, duration_ms=i) for i in range(60)])
    await session.commit()
    async with await _client(web_settings, session) as c:
        got = (await c.get("/admin/auth/events.json")).json()
    assert len(got) == 50
    ids = [e["id"] for e in got]
    assert ids == sorted(ids, reverse=True)


async def test_events_json_after_beyond_max_is_empty(web_settings, session):
    session.add(ev(M))
    await session.commit()
    async with await _client(web_settings, session) as c:
        for after in (10**6, 2**62):
            r = await c.get(f"/admin/auth/events.json?after={after}")
            assert r.status_code == 200 and r.json() == []
        assert (await c.get("/admin/auth/events.json?after=-1")).status_code == 422


async def test_filtered_feed_is_bounded_by_the_window(web_settings, session):
    """A rejects-only (or one-site) feed reads events within the window only (an index range),
    for the page and for the first poll of events.json; the unfiltered feed is unchanged."""
    from mazeid.services.auth_stats import recent_events

    session.add(ev(dt.timedelta(days=8), "reject", "revoked"))
    session.add(ev(dt.timedelta(hours=2), "reject", "expired"))
    session.add(ev(M, "accept"))
    await session.commit()
    async with await _client(web_settings, session) as c:
        only = (await c.get("/admin/auth/events.json?only=rejected")).json()
        assert len(only) == 1  # the 8-day-old reject is beyond the longest window (7 days)
        assert len((await c.get("/admin/auth/events.json")).json()) == 3  # unfiltered: all
        page = (await c.get("/admin/auth?window=1h&only=rejected")).text
    assert 'class="au-ar' not in page  # the 2 h old reject is outside the 1 h window
    since = NOW - dt.timedelta(days=7)
    assert len(await recent_events(session, only_rejected=True, since=since)) == 1
    assert len(await recent_events(session, only_rejected=True)) == 2


async def test_auth_stats_cached_per_window_and_site(web_settings, session, monkeypatch):
    from mazeid.web import auth_page

    monkeypatch.setattr(auth_page, "STATS_TTL_S", 45.0)
    calls: list[tuple[str, str | None]] = []
    real = auth_page.auth_stats

    async def counting(session_, since, site=None, **kw):
        calls.append((kw["window"], site))
        return await real(session_, since, site, **kw)

    monkeypatch.setattr(auth_page, "auth_stats", counting)
    clock = [100.0]
    app = make_app(web_settings, session)
    app.state.auth_stats_cache = auth_page.StatsCache(clock=lambda: clock[0])
    admin = await make_user(session, groups=ADMIN)
    await session.commit()
    async with auth_client(web_settings, session, admin, app=app) as c:
        await c.get("/admin/auth")
        await c.get("/admin/auth")  # same window and site: cached
        await c.get("/admin/auth?window=1h")  # another window: computed
        assert calls == [("24h", None), ("1h", None)]
        clock[0] += 46  # expired
        await c.get("/admin/auth")
        assert calls[-1] == ("24h", None) and len(calls) == 3
        # The feed is never cached: a new event shows at once.
        session.add(ev(M, "reject", "revoked"))
        await session.commit()
        assert len((await c.get("/admin/auth/events.json")).json()) == 1


# ---- navigation, assets and shared rules ----------------------------------------------------


async def test_nav_entry_and_phone_tab(web_settings, session):
    async with await _client(web_settings, session) as c:
        html = (await c.get("/admin/auth")).text
    side = re.search(r'<aside class="sb".*?</aside>', html, re.S).group(0)
    links = re.findall(r'<a href="([^"]+)" class="nav-item"', side)
    assert links.index("/admin/auth") == links.index("/admin/network") + 1
    bar = re.search(r'<nav class="tbar".*?</nav>', html, re.S).group(0)
    tabs = re.findall(r'<a href="([^"]+)" class="tab-item"', bar)
    assert tabs == ["/devices", "/admin", "/admin/auth", "#nav"]
    assert re.search(r'href="/admin/auth" class="tab-item"[^>]*aria-current', bar)
    assert not re.search(r'href="/admin" class="tab-item"[^>]*aria-current', bar)


def test_live_js_rules():
    js = (WEB / "static" / "live.js").read_text()
    assert "innerHTML" not in js and "insertAdjacentHTML" not in js
    assert 'visibilityState !== "visible"' in js and "visibilitychange" in js
    assert "MAX_DELAY" in js and "delay * 2" in js  # backs off on errors
    assert "data-fresh" in js and "textContent" in js


def test_au_classes_match_between_templates_and_stylesheet():
    used: set[str] = set()
    src = re.sub(r'\bid="[^"]*"', "", (WEB / "templates" / "admin_auth.html").read_text())
    for value in re.findall(r'class="([^"]*)"', re.sub(r"\{%.*?%\}", " ", src)):
        used |= {c for c in value.split() if c.startswith("au-")}
    used |= set(re.findall(r"""["'](au-[\w-]+)["']""", src))
    live = (WEB / "static" / "live.js").read_text()
    used |= set(re.findall(r'(?:"|\.)(au-(?:ar|g|t|who|ap|res|rs|ms|feed-empty|refresh)\b)', live))
    css = (WEB / "static" / "style.css").read_text()
    section = css[css.index("Autenticazioni (/admin/auth)") :]
    styled = set(re.findall(r"\.(au-[\w-]+)", section))
    assert used <= styled, f"classes without a rule: {sorted(used - styled)}"
    assert styled <= used, f"rules for classes no template uses: {sorted(styled - used)}"
    for body in re.findall(r"\{([^{}]*)\}", section):
        assert not re.search(r"#[0-9a-fA-F]{3,8}\b", body), "colour literal"


def test_new_strings_have_both_languages():
    for key in ("nav.auth", "nav.auth_short", "common.not_available", "auth.title"):
        assert get_translator("en").has(key) and get_translator("it").has(key)


# ---- review fixes ---------------------------------------------------------------------------

import asyncio  # noqa: E402
import os  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402

import pytest  # noqa: E402
from sqlalchemy import text  # noqa: E402
from sqlalchemy.engine import make_url  # noqa: E402
from sqlalchemy.ext.asyncio import create_async_engine  # noqa: E402

from mazeid.models import Platform  # noqa: E402
from mazeid.services import access_points as ap_service  # noqa: E402
from mazeid.services.auth_stats import ap_key, ap_mac  # noqa: E402
from mazeid.services.omada_types import ClientInfo  # noqa: E402
from mazeid.tz import local_zone  # noqa: E402
from mazeid.web import auth_page  # noqa: E402
from mazeid.web.auth_page import chart_bars  # noqa: E402
from tests.factories import make_app  # noqa: E402

ROOT = Path(__file__).parent.parent


def _alembic(url: str, *args: str) -> None:
    env = {**os.environ, "WIFI_DATABASE_URL": url, "WIFI_ENV": "dev"}
    subprocess.run(
        [sys.executable, "-m", "alembic", *args], cwd=ROOT, env=env, check=True, capture_output=True
    )


async def _scalar(url: str, sql: str):
    engine = create_async_engine(url)
    try:
        async with engine.begin() as conn:
            return (await conn.execute(text(sql))).scalar()
    finally:
        await engine.dispose()


def test_migration_0014_index_round_trips():
    base = make_url(os.environ["WIFI_DATABASE_URL"])
    name = "mazeid_migration_test_0014"
    url = base.set(database=name).render_as_string(hide_password=False)

    async def admin(sql: str) -> None:
        engine = create_async_engine(base, isolation_level="AUTOCOMMIT")
        try:
            async with engine.connect() as conn:
                await conn.execute(text(sql))
        finally:
            await engine.dispose()

    index = "SELECT to_regclass('ix_auth_events_at')"
    asyncio.run(admin(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
    asyncio.run(admin(f"CREATE DATABASE {name}"))
    try:
        _alembic(url, "upgrade", "0013")
        assert asyncio.run(_scalar(url, index)) is None
        asyncio.run(
            _scalar(
                url,
                "INSERT INTO auth_events (serial, result, site) "
                "VALUES ('0a', 'accept', 'default') RETURNING 1",
            )
        )
        _alembic(url, "upgrade", "0014")
        assert asyncio.run(_scalar(url, index)) is not None
        _alembic(url, "downgrade", "0013")
        assert asyncio.run(_scalar(url, index)) is None
        _alembic(url, "upgrade", "head")
        assert asyncio.run(_scalar(url, "SELECT count(*) FROM auth_events")) == 1
        assert asyncio.run(_scalar(url, index)) is not None
    finally:
        asyncio.run(admin(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)"))


@pytest.mark.parametrize(
    "now",
    [
        dt.datetime(2026, 3, 31, 10, 0, tzinfo=dt.UTC),  # the week holds the spring change
        dt.datetime(2026, 10, 27, 10, 0, tzinfo=dt.UTC),  # the week holds the autumn change
    ],
)
async def test_week_buckets_start_at_local_midnight_across_dst(web_settings, session, now):
    since = now - WINDOWS["7d"][0]
    when = [now - dt.timedelta(hours=7 * i + 1) for i in range(24)]
    session.add_all(
        [
            AuthEvent(at=at, serial="ab" * 16, result=AuthResult.accept, called_station=AP1)
            for at in when
        ]
    )
    await session.commit()
    s = await auth_stats(session, since, now=now, window="7d")
    assert sum(b.accepted for b in s.buckets) == len(when)
    for b in s.buckets:
        local = b.start.astimezone(local_zone())
        assert local.hour in (0, 6, 12, 18) and local.minute == 0, local
    bars, _ = chart_bars(s)
    labelled = [(bar.start.astimezone(local_zone()), bar.label) for bar in bars if bar.label]
    assert len(labelled) >= 6
    for local, label in labelled:
        assert (local.hour, local.minute) == (0, 0)
        assert label == f"{local.day}/{local.month}"
    # Every local midnight in the week is labelled exactly once.
    midnights = [
        b.start.astimezone(local_zone())
        for b in s.buckets
        if b.start.astimezone(local_zone()).hour == 0
    ]
    assert [x for x, _ in labelled] == midnights


async def test_week_buckets_when_local_midnight_happens_twice(web_settings, session):
    # Azores, 25 October 2026: 01:00 goes back to 00:00, so the bucket's start is ambiguous.
    now = dt.datetime(2026, 10, 27, 10, 0, tzinfo=dt.UTC)
    when = [now - dt.timedelta(hours=h) for h in range(1, 7 * 24)]
    session.add_all([AuthEvent(at=at, serial="ab" * 16, result=AuthResult.accept) for at in when])
    await session.commit()
    tz.configure("Atlantic/Azores")
    try:
        s = await auth_stats(session, now - WINDOWS["7d"][0], now=now, window="7d")
    finally:
        tz.configure(tz.DEFAULT_TIMEZONE)
    assert sum(b.accepted for b in s.buckets) == len(when)


async def test_spike_in_the_one_hour_window_uses_five_minute_bins(web_settings, session):
    burst = [ev(M * 12 + dt.timedelta(seconds=i), "reject", "revoked") for i in range(6)]
    s = await _stats(session, burst + [ev(M * 50, "reject", "revoked")], window="1h")
    assert s.spike is not None and s.spike.end - s.spike.start == 5 * M


async def test_ap_mac_helper_matches_sql(web_settings, session):
    spellings = [
        "AA-BB-CC-00-00-01:Home",
        "aa:bb:cc:00:00:01",
        "AABBCC000001",
        "aabbcc000001:Wi-Fi",
        "AA-BB-CC-00-00-01",
    ]
    session.add_all([ev(M * (i + 1), called_station=cs) for i, cs in enumerate(spellings)])
    session.add(ev(M, called_station="not-a-mac"))
    session.add(ev(M))
    await session.commit()
    assert {ap_mac(cs) for cs in spellings} == {AP1}
    assert ap_mac("not-a-mac") is None and ap_mac(None) is None
    from sqlalchemy import select

    keys = set((await session.execute(select(ap_key()).where(ap_key().is_not(None)))).scalars())
    assert keys == {"AABBCC000001"}
    s = await auth_stats(session, NOW - D, now=NOW)
    assert [(r.mac, r.accepted) for r in s.aps] == [(AP1, 5)]  # one row for every spelling
    assert {f["ap"] for f in await _feed(session)} == {AP1, None}  # the feed agrees


async def _feed(session):
    from mazeid.services.auth_stats import recent_events

    return [{"ap": e.ap_mac} for e in reversed(await recent_events(session))]


class _Lookup:
    def __init__(self, mode):
        self.mode = mode
        self.calls = 0

    async def lookup(self, macs):
        self.calls += 1
        if self.mode == "hang":
            await asyncio.sleep(30)
        if self.mode == "raise":
            raise RuntimeError("controller 500")
        return {m: ClientInfo("10.0.0.2", "AP Soggiorno", "Home", True) for m in macs}


async def _app_with(settings, session, monkeypatch, lookup, aps):
    async def fake_aps(_settings):
        if callable(aps):
            return await aps()
        return aps

    monkeypatch.setattr(auth_page, "access_points", fake_aps)
    monkeypatch.setattr(auth_page, "CLIENTS_TIMEOUT_S", 0.2)
    monkeypatch.setattr(auth_page, "APS_TIMEOUT_S", 0.2)
    user = await make_user(session, groups=ADMIN)
    session.add(ev(M, called_station=f"{AP1}:Home", mac="aa:bb:cc:11:22:33"))
    await session.commit()
    app = make_app(settings, session)
    app.state.ip_lookup = lookup
    app.state.ip_lookups = {}
    return auth_client(settings, session, user, app=app)


NAMED = {AP1: ApInfo("AP Soggiorno", "EAP650", None, None)}


@pytest.mark.parametrize("mode", ["hang", "raise"])
async def test_lookup_failure_keeps_the_page_and_is_bounded(
    web_settings, session, monkeypatch, mode
):
    client = await _app_with(web_settings, session, monkeypatch, _Lookup(mode), NAMED)
    async with client as c:
        started = time.monotonic()
        r = await c.get("/admin/auth")
        elapsed = time.monotonic() - started
    assert r.status_code == 200 and "AP Soggiorno" in r.text
    assert elapsed < 3
    row = re.search(r"<tr>.*?AP Soggiorno.*?</tr>", r.text, re.S).group(0)
    assert T("common.not_available") in row  # clients now: not available, not a dash


async def test_lookup_answers_fill_clients_now(web_settings, session, monkeypatch):
    lookup = _Lookup("ok")
    client = await _app_with(web_settings, session, monkeypatch, lookup, NAMED)
    async with client as c:
        r = await c.get("/admin/auth")
    row = re.search(r"<tr>.*?AP Soggiorno.*?</tr>", r.text, re.S).group(0)
    assert re.search(r'data-label="Client ora"><span class="ap-num">1<', row)
    assert lookup.calls == 1


async def test_no_ap_names_means_no_client_lookup(web_settings, session, monkeypatch):
    lookup = _Lookup("ok")
    client = await _app_with(web_settings, session, monkeypatch, lookup, {})
    async with client as c:
        r = await c.get("/admin/auth")
    assert r.status_code == 200 and lookup.calls == 0
    assert AP1 in r.text


async def test_events_json_never_waits_on_the_controller(web_settings, session, monkeypatch):
    async def hang():
        await asyncio.sleep(30)

    client = await _app_with(web_settings, session, monkeypatch, None, hang)
    async with client as c:
        started = time.monotonic()
        r = await c.get("/admin/auth/events.json")
        elapsed = time.monotonic() - started
    assert r.status_code == 200 and len(r.json()) == 1 and elapsed < 2
    assert r.json()[0]["ap"] == AP1  # the MAC: no name to be had


async def test_aps_timeout_uses_the_cache(web_settings, session, monkeypatch):
    ap_service.clear_cache()
    web_settings = web_settings.model_copy(
        update={"ip_lookup": "omada", "omada_url": "https://c.test"}
    )
    now = [0.0]
    snap = ap_service.snapshot(web_settings, clock=lambda: now[0])
    assert snap is not None

    async def named():
        return NAMED

    snap.fetch = named
    await snap.refresh()
    now[0] = ap_service.CACHE_TTL_S + 1  # expired but present
    assert not snap.fresh()
    assert ap_service.cached_access_points(web_settings) == NAMED
    ap_service.clear_cache()
    assert ap_service.cached_access_points(web_settings) == {}


async def test_glyph_per_platform_and_dash_for_accepted(web_settings, session):
    owner = await make_user(session, username="giulia")
    phone = await make_device(session, owner, "Telefono")
    phone.platform = Platform.android
    session.add_all(
        [
            ev(M, device_id=phone.id, called_station=AP1),
            ev(M * 2, "reject", "revoked", serial="cd" * 16),
        ]
    )
    await session.commit()
    async with await _client(web_settings, session) as c:
        rows = (await c.get("/admin/auth/events.json")).json()
        html = (await c.get("/admin/auth")).text
    assert [r["icon"] for r in rows] == ["shield", "android"]
    assert rows[1]["reason"] == "—" and rows[0]["reason"] == T("reason.revoked")
    assert 'id="au-glyph-android"' in html and 'id="au-glyph-shield"' in html


async def test_active_devices_follow_the_site_filter(web_settings, session):
    from mazeid.web.auth_page import _active_devices

    owner = await make_user(session)
    a = await make_device(session, owner, "A")
    b = await make_device(session, owner, "B")
    a.last_site, b.last_site = "alpha", "bravo"
    await session.commit()
    assert await _active_devices(session, NOW, None) == 2
    assert await _active_devices(session, NOW, "alpha") == 1


# ---- rejects decided before the portal ------------------------------------------------------


def rj(ago, *, count=1, kind="client_rejected_server_cert", **kw):
    from mazeid.models import RadiusReject

    at = NOW - ago
    return RadiusReject(window_start=at, first_at=at, last_at=at, count=count, kind=kind, **kw)


async def test_auth_page_shows_pre_portal_block(web_settings, session):
    owner = await make_user(session, username="giulia")
    dev = await make_device(session, owner, "Sample-ID")
    session.add_all(
        [
            rj(M, count=3, mac="02-aa-bb-cc-dd-01", claimed_device_id=dev.id, called_station=AP1),
            rj(M * 2, count=4, mac="02-aa-bb-cc-dd-02", kind="eap_timeout"),
        ]
    )
    await session.commit()
    async with await _client(web_settings, session) as c:
        html = (await c.get("/admin/auth")).text
    assert T("auth.prereject.title") in html
    assert "02-aa-bb-cc-dd-01" in html and "02-aa-bb-cc-dd-02" in html
    assert 'href="/admin?q=Sample-ID&amp;owner=giulia"' in html
    assert T.plural("auth.prereject.total", 7) in html
    assert T("auth.prereject.kind.eap_timeout") in html


async def test_no_pre_portal_block_without_rejects(web_settings, session):
    async with await _client(web_settings, session) as c:
        assert T("auth.prereject.title") not in (await c.get("/admin/auth")).text


async def test_success_rate_ignores_pre_portal_rejects(web_settings, session):
    session.add_all([ev(M), rj(M, count=500, mac="02-aa-bb-cc-dd-01")])
    await session.commit()
    s = await auth_stats(session, NOW - WINDOWS["24h"][0], now=NOW, window="24h")
    assert s.success_rate == 1.0
    async with await _client(web_settings, session) as c:
        html = (await c.get("/admin/auth")).text
    assert "100,0%" in html
    assert T.plural("auth.prereject.total", 500) in html


async def test_site_filter_applies_to_pre_rejects(web_settings, session):
    from mazeid.services.auth_stats import pre_rejects

    session.add_all(
        [
            rj(M, count=2, site="alpha", mac="02-aa-bb-cc-dd-01"),
            rj(M, count=5, site="bravo", mac="02-aa-bb-cc-dd-02", kind="other"),
            rj(D * 3, count=9, site="alpha"),  # outside the window
        ]
    )
    await session.commit()
    since = NOW - WINDOWS["24h"][0]
    allp = await pre_rejects(session, since, None)
    assert allp.total == 7 and allp.by_kind == {"client_rejected_server_cert": 2, "other": 5}
    one = await pre_rejects(session, since, "alpha")
    assert one.total == 2 and [r.mac for r in one.rows] == ["02-aa-bb-cc-dd-01"]


async def test_pre_rejects_rows_capped_newest_first(session):
    from mazeid.services.auth_stats import pre_rejects

    session.add_all(
        [rj(M * i, mac=f"02-aa-bb-cc-{i // 256:02x}-{i % 256:02x}") for i in range(1, 61)]
    )
    await session.commit()
    p = await pre_rejects(session, NOW - D, None)
    assert p.total == 60 and len(p.rows) == 50
    assert p.rows[0].mac == "02-aa-bb-cc-00-01"


async def _accounting_sessions(session, ap_name):
    from tests.test_presence import make_ap, make_session

    owner = await make_user(session, username="own-er")
    ap = await make_ap(session, name=ap_name)
    other = await make_ap(session)
    devices = [await make_device(session, owner, f"d{i}") for i in range(4)]
    rows = [
        await make_session(session, devices[0], ap),
        await make_session(session, devices[1], ap),
        await make_session(session, devices[2], ap, stopped_at=dt.datetime.now(dt.UTC)),
        await make_session(session, devices[3], other, age_s=7200),
    ]
    for row in rows:
        row.called_station = f"{AP1}:Home"  # the AP the auth events name
    await session.commit()


async def test_ap_counts_come_from_open_sessions_when_accounting_exists(
    web_settings, session, monkeypatch
):
    lookup = _Lookup("ok")
    client = await _app_with(web_settings, session, monkeypatch, lookup, NAMED)
    await _accounting_sessions(session, "AP Soggiorno")
    async with client as c:
        r = await c.get("/admin/auth")
    row = re.search(r"<tr>.*?AP Soggiorno.*?</tr>", r.text, re.S).group(0)
    assert re.search(r'data-label="Client ora"><span class="ap-num">2<', row)
    assert lookup.calls == 0  # the controller was not asked


async def test_ap_counts_without_any_controller(web_settings, session, monkeypatch):
    client = await _app_with(web_settings, session, monkeypatch, None, {})
    await _accounting_sessions(session, None)
    async with client as c:
        r = await c.get("/admin/auth")
    row = re.search(r"<tr>.*?" + AP1 + r".*?</tr>", r.text, re.S).group(0)
    assert re.search(r'data-label="Client ora"><span class="ap-num">2<', row)


async def test_renamed_ap_keeps_its_count(web_settings, session, monkeypatch):
    client = await _app_with(web_settings, session, monkeypatch, _Lookup("ok"), NAMED)
    await _accounting_sessions(session, "Renamed By Admin")  # not the controller's name
    async with client as c:
        r = await c.get("/admin/auth")
    row = re.search(r"<tr>.*?AP Soggiorno.*?</tr>", r.text, re.S).group(0)
    assert re.search(r'data-label="Client ora"><span class="ap-num">2<', row)


async def test_open_clients_by_ap_unit(session):
    from mazeid.services.sessions import open_clients_by_ap
    from tests.test_presence import make_ap, make_session

    now = dt.datetime.now(dt.UTC)
    assert await open_clients_by_ap(session, now) is None
    owner = await make_user(session, username="own-er")
    d = await make_device(session, owner, "d")
    stale_ap = await make_ap(session, last_acct_at=now - dt.timedelta(hours=2))
    await make_session(session, d, stale_ap)
    await session.flush()
    assert await open_clients_by_ap(session, now) is None  # no AP reported in the last hour
    named = await make_ap(session, name="Sample-AP")
    await make_session(session, d, named)
    await session.flush()
    counts = await open_clients_by_ap(session, now)
    assert counts == {"AABBCC001122": 2}  # keyed by the AP address, whatever the AP is named


async def test_auth_feed_filters_by_mac(web_settings, session):
    session.add_all([ev(M, mac="02-AA-BB-CC-DD-01"), ev(M * 2, mac="02-AA-BB-CC-DD-02"), ev(M * 3)])
    await session.commit()
    async with await _client(web_settings, session) as c:
        rows = (await c.get("/admin/auth/events.json?q=02:aa:bb:cc:dd:01")).json()
        assert len(rows) == 1
        assert len((await c.get("/admin/auth/events.json?q=aabbccdd")).json()) == 2
        page = await c.get("/admin/auth?q=02-AA-BB-CC-DD-01")
        assert page.status_code == 200 and 'data-q="02aabbccdd01"' in page.text


async def test_open_sessions_null_interim_uses_the_configured_interval(session):
    from mazeid.services.sessions import connected_by_owner, open_clients_by_ap
    from tests.test_presence import make_ap, make_session

    now = dt.datetime.now(dt.UTC)
    owner = await make_user(session, username="own-er2")
    d = await make_device(session, owner, "d")
    ap = await make_ap(session, interim_s=None, last_acct_at=now)
    await make_session(session, d, ap, age_s=20 * 60)  # > 3 x 300, < 3 x 1200
    await session.flush()
    assert await open_clients_by_ap(session, now, default_interim_s=300) == {}
    assert await open_clients_by_ap(session, now, default_interim_s=1200) == {"AABBCC001122": 1}
    assert await connected_by_owner(session, now, default_interim_s=300) == {}
    assert await connected_by_owner(session, now, default_interim_s=1200) == {owner.id: 1}


async def test_address_filter_also_narrows_the_pre_portal_panel(web_settings, session):
    from mazeid.services.auth_stats import pre_rejects

    session.add_all(
        [
            rj(M, count=2, mac="02-aa-bb-cc-dd-01"),
            rj(M, count=5, mac="02-AA-BB-CC-DD-02", kind="other"),
        ]
    )
    await session.commit()
    p = await pre_rejects(session, NOW - D, None, "ccdd01")
    assert p.total == 2 and [r.mac for r in p.rows] == ["02-aa-bb-cc-dd-01"]
    assert (await pre_rejects(session, NOW - D, None, "02aabbccdd02")).total == 5
    async with await _client(web_settings, session) as c:
        page = await c.get("/admin/auth?q=02-AA-BB-CC-DD-01")
    assert "02-aa-bb-cc-dd-01" in page.text and "02-AA-BB-CC-DD-02" not in page.text
