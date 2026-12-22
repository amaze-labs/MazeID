"""Attempt inspector (/admin/auth/events/{id}): path, attributes, device history, rules."""

import datetime as dt
import html
import re
from pathlib import Path

import pytest

from mazeid.i18n import get_translator
from mazeid.models import AuthEvent, AuthResult
from mazeid.radius import REASONS
from mazeid.web.auth_page import hop_times
from tests.factories import auth_client, make_user
from tests.test_admin_web import ADMIN, make_device

NOW = dt.datetime.now(dt.UTC)
WEB = Path(__file__).parent.parent / "mazeid" / "web"
T = get_translator("it")
NA = T("common.not_available")
SERIAL = "41" + "ab" * 14 + "0f"
AP = "AA-BB-CC-00-00-01"

OUTDATED_TRACE = [
    {"check": "unknown_serial", "ok": True, "detail": {}},
    {"check": "revoked", "ok": True, "detail": {"revoked_at": None, "superseded": False}},
    {"check": "expired", "ok": True, "detail": {"not_after": "2028-02-01T10:00:00+00:00"}},
    {"check": "profile_outdated", "ok": False, "detail": {"profile_version": 2}},
    {"check": "user_inactive", "ok": None, "detail": {"skipped": True}},
    {"check": "no_wifi_group", "ok": None, "detail": {"skipped": True}},
]


async def _client(settings, session, groups=ADMIN):
    user = await make_user(session, groups=groups)
    await session.commit()
    return auth_client(settings, session, user)


async def _full_event(session, **kw):
    owner = await make_user(session, username="tommaso.verdi", display_name="Tommaso Verdi")
    device = await make_device(session, owner, "Steam Deck")
    fields = {
        "at": NOW,
        "serial": SERIAL,
        "device_id": device.id,
        "mac": "3C-6A-2B-91-0E-77",
        "called_station": f"{AP}:Casa Verdi",
        "nas_ip": "10.1.10.12",
        "result": AuthResult.reject,
        "reason": "profile_outdated",
        "site": "default",
        "duration_ms": 7,
        "portal_instance": "portal-2",
        "server": "radius-a",
        "tls_version": "TLS 1.3",
        "tls_cipher": "TLS_AES_256_GCM_SHA384",
        "cert_issuer": "Sample Issuing CA",
        "started_at": NOW - dt.timedelta(milliseconds=48),
        "trace": OUTDATED_TRACE,
        "reply": {"code": "reject", "reason": "profile_outdated"},
    }
    fields.update(kw)
    event = AuthEvent(**fields)
    session.add(event)
    await session.commit()
    return event, device, owner


async def test_inspector_admin_only_and_bounds(web_settings, session):
    event, _, _ = await _full_event(session)
    async with await _client(web_settings, session, ("family",)) as c:
        assert (await c.get(f"/admin/auth/events/{event.id}")).status_code == 403
    async with await _client(web_settings, session) as c:
        assert (await c.get("/admin/auth/events/999999")).status_code == 404
        assert (await c.get(f"/admin/auth/events/{2**63}")).status_code == 422
        assert (await c.get("/admin/auth/events/0")).status_code == 422


async def test_inspector_full_event(web_settings, session):
    event, device, _ = await _full_event(session)
    async with await _client(web_settings, session) as c:
        r = await c.get(f"/admin/auth/events/{event.id}")
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    page = html.unescape(r.text)
    assert "Steam Deck di Tommaso" in page
    assert "Rifiutato · profile_outdated" in page
    # Path: access point, FreeRADIUS, portal, reply.
    assert "3C-6A-2B-91-0E-77" in page and "Casa Verdi" in page
    assert "10.1.10.12 → " in page
    assert "FreeRADIUS · radius-a" in page
    assert "TLS 1.3 · TLS_AES_256_GCM_SHA384" in page and "Sample Issuing CA" in page
    assert f"CN {device.cert_cn}" in page
    assert "Portale · /radius/authorize · portal-2" in page
    assert T("insp.decision_reject") in page and T("insp.reply_reject") in page
    assert "+0 ms" in page and "+48 ms · 7 ms" in page and "+55 ms" in page
    assert T("insp.no_offsets") not in page
    # The trace: passed, the failing check, the rest not checked.
    assert "✓ " + T("insp.v_known") in page
    assert "✗ " + T("insp.v_profile_bad", v=2) in page
    # The checks never reached: one row naming them all.
    assert page.count(T("insp.not_checked_pl")) == 1 and "Utente attivo, gruppo Wi-Fi" in page
    assert 'data-state="bad"' in page
    # How to fix it, and the actions.
    assert T("insp.fix_title") in page
    assert "Steam Deck" in T("fix.profile_outdated", device="Steam Deck", owner="Tommaso")
    assert f'action="/admin/devices/{device.id}/renew-link"' in page
    assert 'name="csrf_token"' in page and f'name="event" value="{event.id}"' in page
    assert T("insp.open_device") in page
    # Tabs are links (no JS); the path tab is the one shown.
    for tab in ("path", "attrs", "history"):
        assert f'href="/admin/auth/events/{event.id}?tab={tab}"' in page
    assert re.search(r'id="in-panel-path"[^>]*>', page).group(0).count("hidden") == 0
    assert "hidden" in re.search(r'id="in-panel-attrs"[^>]*>', page).group(0)
    assert "<html" in page and "/static/inspector.js" in page


async def test_inspector_old_format_event_renders(web_settings, session):
    """A row from before 0013 (or today's FreeRADIUS): every new column is null."""
    session.add(
        AuthEvent(
            at=NOW, serial="cd" * 16, result=AuthResult.reject, reason="unknown_serial", vlan=None
        )
    )
    session.add(AuthEvent(at=NOW, serial="ef" * 16, result=AuthResult.accept, vlan=100))
    await session.commit()
    async with await _client(web_settings, session) as c:
        events = (await c.get("/admin/auth/events.json")).json()
        pages = [html.unescape((await c.get(e["href"])).text) for e in events]
        statuses = [(await c.get(e["href"])).status_code for e in events]
    assert statuses == [200, 200]
    accept, reject = pages
    for page in pages:
        assert page.count(NA) >= 8
        assert T("insp.no_offsets") in page
        assert "+0 ms" not in page
        assert T("auth.unknown_cert") in page
        assert "/renew-link" not in page  # no device to renew
    assert T("reason.unknown_serial") in reject and T("insp.fix_title") in reject
    assert T("insp.decision_accept") in accept and ">100<" in accept  # VLAN from the column


async def test_inspector_escapes_hostile_stored_fields(web_settings, session):
    evil = "<script>alert(1)</script>"
    event, _, _ = await _full_event(
        session,
        server=evil[:64],
        tls_version="<b>x</b>",
        tls_cipher=evil[:64],
        cert_issuer=evil + "\x07",
        called_station=f"{AP}:{evil}",
        portal_instance=evil[:64],
        mac=evil[:32],
        reason=evil,
        reply={"code": "reject", "reason": evil},
        trace=[{"check": evil, "ok": False, "detail": {"x": evil}}],
    )
    async with await _client(web_settings, session) as c:
        for url in (
            f"/admin/auth/events/{event.id}",
            f"/admin/auth/events/{event.id}?fragment=1",
            f"/admin/auth/events/{event.id}?tab=attrs",
        ):
            r = await c.get(url)
            assert r.status_code == 200
            assert "<script>alert" not in r.text and "<b>x</b>" not in r.text
            assert "&lt;script&gt;" in r.text


async def test_inspector_fragment_is_the_inspector_alone(web_settings, session):
    event, _, _ = await _full_event(session)
    async with await _client(web_settings, session) as c:
        r = await c.get(f"/admin/auth/events/{event.id}?fragment=1")
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    assert "<html" not in r.text and 'class="sb"' not in r.text
    assert 'class="in-root"' in r.text and 'id="in-title"' in r.text


async def test_inspector_tabs_content(web_settings, session):
    event, _, _ = await _full_event(session)
    other = AuthEvent(at=NOW, serial="99" * 16, result=AuthResult.accept)
    same = [
        AuthEvent(at=NOW - dt.timedelta(minutes=i + 1), serial=SERIAL, result=AuthResult.accept)
        for i in range(55)
    ]
    session.add_all([other, *same])
    await session.commit()
    async with await _client(web_settings, session) as c:
        attrs = html.unescape((await c.get(f"/admin/auth/events/{event.id}?tab=attrs")).text)
        hist = (await c.get(f"/admin/auth/events/{event.id}?tab=history")).text
        bad = (await c.get(f"/admin/auth/events/{event.id}?tab=nope")).text
    assert "hidden" not in re.search(r'id="in-panel-attrs"[^>]*>', attrs).group(0)
    for name in ("Called-Station-Id", "NAS-IP-Address", "tls_cipher", "started_at", "reply.code"):
        assert name in attrs
    assert "hidden" not in re.search(r'id="in-panel-history"[^>]*>', hist).group(0)
    rows = re.findall(r'class="in-hr" href="/admin/auth/events/(\d+)"', hist)
    assert len(rows) == 50 and str(other.id) not in rows
    assert rows[0] == str(event.id)  # newest first, the current one marked
    assert re.search(r'class="in-hr" href="[^"]+" aria-current="true"', hist)
    assert "<em>50+</em>" in hist
    assert "hidden" not in re.search(r'id="in-panel-path"[^>]*>', bad).group(0)


async def test_inspector_no_renew_for_revoked_device(web_settings, session):
    event, device, _ = await _full_event(session)
    device.revoked_at = NOW
    await session.commit()
    async with await _client(web_settings, session) as c:
        page = (await c.get(f"/admin/auth/events/{event.id}")).text
    assert "/renew-link" not in page


def _ev(**kw) -> AuthEvent:
    return AuthEvent(at=NOW, serial="ab", result=AuthResult.accept, **kw)


def test_hop_offsets_only_with_a_sane_start():
    assert hop_times(_ev(duration_ms=7)) == ("", "7 ms", "")
    assert hop_times(_ev()) == ("", "", "")
    start = NOW - dt.timedelta(milliseconds=41)
    assert hop_times(_ev(duration_ms=7, started_at=start)) == ("+0 ms", "+41 ms · 7 ms", "+48 ms")
    assert hop_times(_ev(started_at=start)) == ("+0 ms", "+41 ms", "")
    # FreeRADIUS's clock ahead of the portal's: no offsets, the portal time only.
    later = NOW + dt.timedelta(milliseconds=30)
    assert hop_times(_ev(duration_ms=7, started_at=later)) == ("", "7 ms", "")


@pytest.mark.parametrize("lang", ["it", "en"])
def test_fix_and_check_strings_for_every_reason(lang):
    t = get_translator(lang)
    for reason in REASONS:
        assert t.has(f"fix.{reason}"), reason
        assert t.has(f"insp.check_{reason}"), reason
        t(f"fix.{reason}", device="d", owner="o")  # placeholders filled


def test_inspector_js_rules():
    js = (WEB / "static" / "inspector.js").read_text()
    assert "innerHTML" not in js and "insertAdjacentHTML" not in js and "outerHTML" not in js
    assert "DOMParser" in js and "replaceChildren" in js
    # Esc closes and focus stays in the dialog, through the shared modal stack (modal.js)
    assert "window.mazeModal" in js and "onEscape" in js and "onTab" in js
    assert "modal.open(drawer)" in js and "modal.close(drawer)" in js and ".focus()" in js
    assert "fragment=1" in js and "r.redirected" in js
    assert ".inert" not in js  # modal.js alone owns the shell's inert
    assert 'document.addEventListener("keydown"' not in js


def test_modal_js_owns_inert_and_the_dialog_keys():
    """One stack of open dialogs (palette, inspector): the shell is inert while it is non-empty,
    and a single Esc/Tab listener acts on the top dialog only."""
    js = (WEB / "static" / "modal.js").read_text()
    assert js.count(".inert =") == 1 and "stack.length > 0" in js
    assert js.count('document.addEventListener("keydown"') == 1
    assert '"Escape"' in js and '"Tab"' in js and "stack[stack.length - 1]" in js
    assert "innerHTML" not in js
    for name in ("search.js", "inspector.js", "live.js", "share.js", "toast.js", "theme.js"):
        other = (WEB / "static" / name).read_text()
        assert ".inert" not in other, name
    base = (WEB / "templates" / "base.html").read_text()
    assert base.index("/static/modal.js") < base.index("/static/search.js")
    # inspector.js is loaded in the page body, after the head's modal.js.
    for name in ("admin_auth.html", "admin_auth_event.html"):
        assert "/static/inspector.js" in (WEB / "templates" / name).read_text()
    assert "{% block content %}" in base and base.index("/static/modal.js") < base.index(
        "{% block content %}"
    )


def test_in_classes_match_between_templates_and_stylesheet():
    used: set[str] = set()
    for name in ("_auth_inspector.html", "admin_auth_event.html", "admin_auth.html"):
        src = re.sub(r'\bid="[^"]*"', "", (WEB / "templates" / name).read_text())
        for value in re.findall(r'class="([^"]*)"', re.sub(r"\{%.*?%\}", " ", src)):
            used |= {c for c in value.split() if c.startswith("in-")}
    js = (WEB / "static" / "inspector.js").read_text()
    used |= set(re.findall(r"\.(in-[\w-]+)", js))
    css = (WEB / "static" / "style.css").read_text()
    section = css[css.index("Ispezione (/admin/auth/events/{id})") :]
    styled = set(re.findall(r"\.(in-[\w-]+)", section))
    assert used <= styled, f"classes without a rule: {sorted(used - styled)}"
    assert styled <= used, f"rules for classes no template uses: {sorted(styled - used)}"
    before = css[: css.index("Ispezione (/admin/auth/events/{id})")]
    assert not re.findall(r"\.in-[\w-]+", before)
    for body in re.findall(r"\{([^{}]*)\}", section):
        assert not re.search(r"#[0-9a-fA-F]{3,8}\b", body), "colour literal"


async def test_inspector_title_names_the_owner_once(web_settings, session):
    owner = await make_user(session, username="giulia.verdi", display_name="Giulia Verdi")
    device = await make_device(session, owner, "iPhone di Giulia")
    event = AuthEvent(at=NOW, serial="ab" * 16, device_id=device.id, result=AuthResult.accept)
    session.add(event)
    await session.commit()
    async with await _client(web_settings, session) as c:
        page = (await c.get(f"/admin/auth/events/{event.id}")).text
    assert ">iPhone di Giulia<" in page and "di Giulia di Giulia" not in page


# ---- today's FreeRADIUS body, end to end, and every trace shape --------------------------------


async def test_inspector_renders_events_from_todays_freeradius_body(web_settings, session):
    """The old request body (no optional fields) through /radius/authorize: trace, reply, portal
    time and instance are set by the portal, the FreeRADIUS fields are not."""
    from pydantic import SecretStr

    from tests.test_radius import SECRET, _body, _device, _post, _user

    settings = web_settings.model_copy(update={"radius_shared_secret": SecretStr(SECRET)})
    owner = await _user(session)
    good = await _device(session, owner)
    gone = await _device(session, owner, revoked_at=NOW - dt.timedelta(days=1))
    await session.commit()
    assert (await _post(settings, session, _body(good))).status_code == 200
    assert (await _post(settings, session, _body(gone))).status_code == 403
    assert (await _post(settings, session, _body(None))).status_code == 403
    for lang in ("it", "en"):
        user = await make_user(session, groups=ADMIN, language=lang)
        await session.commit()
        t = get_translator(lang)
        async with auth_client(web_settings, session, user) as c:
            events = (await c.get("/admin/auth/events.json")).json()
            assert len(events) == 3
            for e in events:
                for url in (e["href"], e["href"] + "?fragment=1", e["href"] + "?tab=attrs"):
                    r = await c.get(url)
                    assert r.status_code == 200, (lang, url)
                page = html.unescape((await c.get(e["href"])).text)
                assert t("insp.no_offsets") in page  # no started_at from today's config
                assert t("auth.stat_time") in page and " ms" in page
                assert t("insp.actor_portal") + " · " in page  # the portal instance
                if e["accepted"]:
                    assert "✓ " + t("insp.v_vlan", vlan=100, source=t("insp.src_group")) in page
                    assert "/renew-link" in page
                else:
                    assert "✗ " in page and t("insp.fix_title") in page


@pytest.mark.parametrize("lang", ["it", "en"])
def test_trace_rows_for_every_decision_shape(lang):
    from mazeid.radius import decide_with_trace
    from mazeid.web.auth_page import trace_rows
    from tests.factories import POLICY
    from tests.test_radius_capture import CASES
    from tests.test_radius_capture import NOW as CASE_NOW

    t = get_translator(lang)
    for name, case in CASES:
        device, user, site, vlans, multisite, outdated = case()
        decision, trace = decide_with_trace(
            device,
            user,
            CASE_NOW,
            POLICY,
            site,
            vlans,
            multisite=multisite,
            profile_outdated=outdated,
        )
        rows = trace_rows(t, lang, trace)
        assert rows, name
        assert all(r.value and "{" not in r.value for r in rows), name
        bad = [r for r in rows if r.tone == "bad"]
        assert len(bad) == (0 if decision.accept else 1), name
    assert trace_rows(t, lang, None) is None and trace_rows(t, lang, []) is None
    assert trace_rows(t, lang, ["junk", {"check": 5, "ok": "x", "detail": 3}])
