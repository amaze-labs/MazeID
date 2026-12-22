"""Profile settings admin page: mode and deadline, confirmation, history."""

import datetime as dt
import re
import uuid

from markupsafe import escape
from sqlalchemy import select

from mazeid.i18n import get_translator
from mazeid.models import AuditLog, Device, Platform, ProfileVersion
from mazeid.services import profile_store
from mazeid.web.templating import format_dt
from tests.factories import CSRF, auth_client, make_app, make_user

ADMIN = ("wifi-admin",)
T = get_translator("it")


def _shown(text: str) -> str:
    return str(escape(text))


def _form(**kw):
    return {"csrf_token": CSRF, **kw}


async def _admin(settings, session):
    admin = await make_user(session, groups=ADMIN)
    await session.commit()
    return admin, make_app(settings, session)


async def _versions(session):
    q = (
        select(ProfileVersion)
        .order_by(ProfileVersion.version)
        .execution_options(populate_existing=True)
    )
    return (await session.execute(q)).scalars().all()


async def test_non_admin_gets_403(web_settings, session):
    user = await make_user(session, groups=("family",))
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        assert (await c.get("/admin/profiles")).status_code == 403
        r = await c.post(
            "/admin/profiles", data=_form(security="wpa2", deadline_days="7", confirm="1")
        )
        assert r.status_code == 403
    assert len(await _versions(session)) == 1


async def test_page_lists_version_one_and_notes(web_settings, session):
    admin, app = await _admin(web_settings, session)
    async with auth_client(web_settings, session, admin, app=app) as c:
        r = await c.get("/admin/profiles")
    assert r.status_code == 200
    assert _shown(T("profiles.mode_wpa3")) in r.text
    assert _shown(T("profiles.backup_note")) in r.text
    assert _shown(T("profiles.order_note")) in r.text
    # the sidebar entry of base.html, not only the mobile tabs
    assert re.search(r'<li[^>]*>\s*<a[^>]*href="/admin/profiles"', r.text)


async def test_change_without_confirm_shows_count_and_writes_nothing(web_settings, session):
    admin, app = await _admin(web_settings, session)
    owner = await make_user(session)
    session.add(
        Device(
            owner_id=owner.id,
            name="d",
            platform=Platform.android,
            serial=uuid.uuid4().hex,
            cert_cn=str(uuid.uuid4()),
            not_after=dt.datetime.now(dt.UTC) + dt.timedelta(days=30),
        )
    )
    await session.commit()
    async with auth_client(web_settings, session, admin, app=app) as c:
        r = await c.post("/admin/profiles", data=_form(security="wpa2", deadline_days="7"))
    assert r.status_code == 200
    assert _shown(T.plural("profiles.confirm_affected", 1)) in r.text
    assert 'name="confirm"' in r.text
    assert len(await _versions(session)) == 1


async def test_confirm_creates_version_and_audit(web_settings, session):
    admin, app = await _admin(web_settings, session)
    async with auth_client(web_settings, session, admin, app=app) as c:
        r = await c.post(
            "/admin/profiles",
            data=_form(security="wpa2_wpa3", deadline_days="30", confirm="1", base_version="1"),
        )
        assert r.status_code == 303 and r.headers["location"] == "/admin/profiles?saved=1"
        page = await c.get("/admin/profiles")
    versions = await _versions(session)
    assert [v.security for v in versions] == ["wpa3", "wpa2_wpa3"]
    audit = (
        (await session.execute(select(AuditLog).where(AuditLog.action == "profile.update")))
        .scalars()
        .all()
    )
    assert len(audit) == 1
    assert _shown(T("profiles.mode_wpa2_wpa3")) in page.text


async def test_unchanged_mode_redirects_without_writing(web_settings, session):
    admin, app = await _admin(web_settings, session)
    async with auth_client(web_settings, session, admin, app=app) as c:
        r = await c.post(
            "/admin/profiles", data=_form(security="wpa3", deadline_days="14", confirm="1")
        )
        assert r.status_code == 303 and r.headers["location"] == "/admin/profiles?unchanged=1"
        page = await c.get(r.headers["location"])
    assert _shown(T("profiles.unchanged")) in page.text
    assert len(await _versions(session)) == 1


async def test_deadline_zero_warns_immediate_refusal(web_settings, session):
    admin, app = await _admin(web_settings, session)
    async with auth_client(web_settings, session, admin, app=app) as c:
        r = await c.post("/admin/profiles", data=_form(security="wpa2", deadline_days="0"))
    assert _shown(T("profiles.confirm_now")) in r.text


async def test_mail_line_only_with_smtp(web_settings, session):
    admin, app = await _admin(web_settings, session)
    async with auth_client(web_settings, session, admin, app=app) as c:
        r = await c.post("/admin/profiles", data=_form(security="wpa2", deadline_days="7"))
    assert _shown(T("profiles.confirm_mail")) not in r.text
    s = web_settings.model_copy(
        update={"smtp_host": "smtp.example.test", "smtp_from": "w@example.test"}
    )
    app = make_app(s, session)
    async with auth_client(s, session, admin, app=app) as c:
        r = await c.post("/admin/profiles", data=_form(security="wpa2", deadline_days="7"))
    assert _shown(T("profiles.confirm_mail")) in r.text


async def test_invalid_values_422(web_settings, session):
    admin, app = await _admin(web_settings, session)
    async with auth_client(web_settings, session, admin, app=app) as c:
        for data in (
            {"security": "wep", "deadline_days": "7"},
            {"security": "wpa2", "deadline_days": "5"},
            {"security": "wpa2", "deadline_days": "x"},
        ):
            r = await c.post("/admin/profiles", data=_form(confirm="1", **data))
            assert r.status_code == 422, data
            assert _shown(T("profiles.invalid")) in r.text
    assert len(await _versions(session)) == 1


async def test_csrf_missing_rejected(web_settings, session):
    admin, app = await _admin(web_settings, session)
    async with auth_client(web_settings, session, admin, app=app) as c:
        r = await c.post(
            "/admin/profiles", data={"security": "wpa2", "deadline_days": "7", "confirm": "1"}
        )
    assert r.status_code in (400, 403)
    assert len(await _versions(session)) == 1


async def test_invalid_keeps_valid_posted_values_selected(web_settings, session):
    admin, app = await _admin(web_settings, session)
    async with auth_client(web_settings, session, admin, app=app) as c:
        r = await c.post("/admin/profiles", data=_form(security="wpa2", deadline_days="5"))
        assert r.status_code == 422
        assert '<input type="radio" name="security" value="wpa2" checked>' in r.text
        r = await c.post("/admin/profiles", data=_form(security="wep", deadline_days="30"))
        assert r.status_code == 422
        assert '<input type="radio" name="deadline_days" value="30" checked>' in r.text


async def test_confirm_panel_reposts_posted_values_and_deadline_date(web_settings, session):
    admin, app = await _admin(web_settings, session)
    async with auth_client(web_settings, session, admin, app=app) as c:
        r = await c.post("/admin/profiles", data=_form(security="wpa2", deadline_days="30"))
        r0 = await c.post("/admin/profiles", data=_form(security="wpa2", deadline_days="0"))
    assert 'name="security" value="wpa2"' in r.text
    assert 'name="deadline_days" value="30"' in r.text
    date = _day(dt.datetime.now(dt.UTC) + dt.timedelta(days=30))
    assert _shown(T("profiles.confirm_until", date=date)) in r.text
    assert _shown(T("profiles.confirm_now")) not in r.text
    assert 'name="deadline_days" value="0"' in r0.text
    assert 'name="base_version" value="1"' in r.text
    assert "funzionano almeno fino al" not in r0.text


async def test_double_confirm_creates_one_version(web_settings, session):
    admin, app = await _admin(web_settings, session)
    data = _form(security="wpa2", deadline_days="7", confirm="1", base_version="1")
    async with auth_client(web_settings, session, admin, app=app) as c:
        await c.post("/admin/profiles", data=data)
        r = await c.post("/admin/profiles", data=data)
    assert r.headers["location"] == "/admin/profiles?unchanged=1"
    assert len(await _versions(session)) == 2


async def test_saved_deadline_and_audit_detail(web_settings, session):
    admin, app = await _admin(web_settings, session)
    before = dt.datetime.now(dt.UTC)
    async with auth_client(web_settings, session, admin, app=app) as c:
        await c.post(
            "/admin/profiles",
            data=_form(security="wpa2", deadline_days="7", confirm="1", base_version="1"),
        )
    v2 = (await _versions(session))[1]
    expected = before + dt.timedelta(days=7)
    assert abs((v2.older_valid_until - expected).total_seconds()) < 60
    audit = (
        await session.execute(select(AuditLog).where(AuditLog.action == "profile.update"))
    ).scalar_one()
    assert audit.detail == {
        "security": "wpa2",
        "previous": "wpa3",
        "hidden": False,
        "previous_hidden": False,
        "mac_mode": "device",
        "previous_mac_mode": "device",
        "server_name": "",
        "previous_server_name": "",
        "deadline_days": 7,
    }


def _stat(html: str, key: str) -> str:
    """The number of the stat tile whose label is the text of `key`."""
    m = re.search(
        rf'<span class="l">{re.escape(_shown(T(key)))}</span>'
        r'<strong class="kpi-value">(\d+)</strong>',
        html,
    )
    assert m, key
    return m.group(1)


async def test_page_counts_v1_device_after_save(web_settings, session):
    admin, app = await _admin(web_settings, session)
    owner = await make_user(session)
    session.add(
        Device(
            owner_id=owner.id,
            name="d",
            platform=Platform.android,
            serial=uuid.uuid4().hex,
            cert_cn=str(uuid.uuid4()),
            not_after=dt.datetime.now(dt.UTC) + dt.timedelta(days=30),
        )
    )
    await session.commit()
    async with auth_client(web_settings, session, admin, app=app) as c:
        await c.post(
            "/admin/profiles",
            data=_form(security="wpa2", deadline_days="7", confirm="1", base_version="1"),
        )
        page = await c.get("/admin/profiles")
        await c.post(
            "/admin/profiles",
            data=_form(security="wpa2_wpa3", deadline_days="0", confirm="1", base_version="2"),
        )
        page0 = await c.get("/admin/profiles")
    assert _stat(page.text, "profiles.to_reinstall") == "1"
    assert _stat(page.text, "profiles.outdated") == "0"
    assert _stat(page0.text, "profiles.outdated") == "1"


async def _add_device(session, owner, version=1):
    session.add(
        Device(
            owner_id=owner.id,
            name="d",
            platform=Platform.android,
            serial=uuid.uuid4().hex,
            cert_cn=str(uuid.uuid4()),
            not_after=dt.datetime.now(dt.UTC) + dt.timedelta(days=300),
            profile_version=version,
        )
    )


def _day(when: dt.datetime) -> str:
    """The date as the page renders it: in the app's timezone, not UTC."""
    return format_dt(when, "it", with_time=False)


def test_day_uses_the_page_timezone_just_after_local_midnight():
    # 23:30 UTC on 27 Nov is already 28 Nov in Rome: a UTC strftime would say 27.
    assert _day(dt.datetime(2026, 11, 27, 23, 30, tzinfo=dt.UTC)) == "28/11/2026"


async def test_panel_after_undo_does_not_revive_passed_deadline(web_settings, session):
    """v2 (deadline 9 days ago) undone by v3: saving wpa2 with 14 days gives v1 devices 14 days."""
    admin, app = await _admin(web_settings, session)
    owner = await make_user(session)
    await _add_device(session, owner)
    now = dt.datetime.now(dt.UTC)
    await profile_store.save_security(session, "wpa2", 0, admin, now - dt.timedelta(days=9))
    await profile_store.save_security(session, "wpa3", 0, admin, now - dt.timedelta(days=5))
    await session.commit()
    async with auth_client(web_settings, session, admin, app=app) as c:
        r = await c.post("/admin/profiles", data=_form(security="wpa2", deadline_days="14"))
    assert _shown(T.plural("profiles.confirm_affected", 1)) in r.text
    assert _shown(T.plural("profiles.confirm_refused", 1)) not in r.text
    date = _day(dt.datetime.now(dt.UTC) + dt.timedelta(days=14))
    assert _shown(T("profiles.confirm_until", date=date)) in r.text
    assert 'name="base_version" value="3"' in r.text


async def test_panel_keeps_earlier_pending_deadline(web_settings, session):
    """v2 saved with 7 days still pending, then v3 with 30: v1 devices keep v2's earlier date."""
    admin, app = await _admin(web_settings, session)
    owner = await make_user(session)
    await _add_device(session, owner)
    await session.commit()
    async with auth_client(web_settings, session, admin, app=app) as c:
        await c.post(
            "/admin/profiles",
            data=_form(security="wpa2_wpa3", deadline_days="7", confirm="1", base_version="1"),
        )
        r = await c.post("/admin/profiles", data=_form(security="wpa2", deadline_days="30"))
    now = dt.datetime.now(dt.UTC)
    assert _shown(T("profiles.confirm_until", date=_day(now + dt.timedelta(days=7)))) in r.text
    assert (
        _day(now + dt.timedelta(days=30))
        not in r.text.split('class="impact-list"')[1].split("</ul>")[0]
    )


async def test_panel_counts_devices_refused_at_once(web_settings, session):
    admin, app = await _admin(web_settings, session)
    owner = await make_user(session)
    await _add_device(session, owner)
    await _add_device(session, owner)
    await session.commit()
    async with auth_client(web_settings, session, admin, app=app) as c:
        r = await c.post("/admin/profiles", data=_form(security="wpa2", deadline_days="0"))
    assert _shown(T.plural("profiles.confirm_affected", 2)) in r.text
    assert _shown(T.plural("profiles.confirm_refused", 2)) in r.text
    assert "funzionano almeno fino al" not in r.text


async def test_confirm_against_moved_version_shows_panel_again(web_settings, session):
    admin, app = await _admin(web_settings, session)
    async with auth_client(web_settings, session, admin, app=app) as c:
        await c.post(
            "/admin/profiles",
            data=_form(security="wpa2_wpa3", deadline_days="7", confirm="1", base_version="1"),
        )
        # a panel built against version 1, confirmed after version 2 was saved
        r = await c.post(
            "/admin/profiles",
            data=_form(security="wpa2", deadline_days="14", confirm="1", base_version="1"),
        )
        r_missing = await c.post(
            "/admin/profiles", data=_form(security="wpa2", deadline_days="14", confirm="1")
        )
    assert r.status_code == 200 and r_missing.status_code == 200
    assert _shown(T("profiles.confirm_title")) in r.text
    assert 'name="base_version" value="2"' in r.text
    assert len(await _versions(session)) == 2


async def test_confirm_when_save_writes_nothing_redirects_unchanged(
    web_settings, session, monkeypatch
):
    admin, app = await _admin(web_settings, session)

    async def nothing(*args, **kwargs):
        return None

    monkeypatch.setattr(profile_store, "save_settings", nothing)
    async with auth_client(web_settings, session, admin, app=app) as c:
        r = await c.post(
            "/admin/profiles",
            data=_form(security="wpa2", deadline_days="7", confirm="1", base_version="1"),
        )
    assert r.status_code == 303 and r.headers["location"] == "/admin/profiles?unchanged=1"
    assert len(await _versions(session)) == 1


async def test_hidden_and_fixed_mac_go_through_the_confirmation(web_settings, session):
    admin, app = await _admin(web_settings, session)
    async with auth_client(web_settings, session, admin, app=app) as c:
        panel = await c.post(
            "/admin/profiles",
            data=_form(security="wpa3", hidden="1", mac_mode="fixed", deadline_days="14"),
        )
        assert panel.status_code == 200
        assert 'name="hidden" value="1"' in panel.text
        assert 'name="mac_mode" value="fixed"' in panel.text
        assert len(await _versions(session)) == 1  # nothing written before the confirmation
        saved = await c.post(
            "/admin/profiles",
            data=_form(
                security="wpa3",
                hidden="1",
                mac_mode="fixed",
                deadline_days="14",
                confirm="1",
                base_version="1",
            ),
        )
        bad = await c.post(
            "/admin/profiles", data=_form(security="wpa3", mac_mode="random", deadline_days="14")
        )
    assert saved.headers["location"] == "/admin/profiles?saved=1"
    v2 = (await _versions(session))[1]
    assert (v2.security, v2.hidden, v2.mac_mode) == ("wpa3", True, "fixed")
    assert bad.status_code == 422
