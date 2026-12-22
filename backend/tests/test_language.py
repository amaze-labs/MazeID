"""Language: the per-person choice over the install default (database over WIFI_LANGUAGE), the
logged-out footer switch, the account page and the mails."""

import asyncio
import dataclasses
import datetime as dt
import os
import re
import subprocess
import sys
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine

from mazeid.i18n import effective_language
from mazeid.models import AuditLog
from mazeid.services import notifications
from mazeid.services.app_settings import get_install_language, set_install_language
from tests.factories import CSRF, auth_client, make_app, make_client, make_user

WEB = Path(__file__).parent.parent / "mazeid" / "web"
ROOT = Path(__file__).parent.parent
NOW = dt.datetime.now(dt.UTC)


def _user(language):
    return SimpleNamespace(language=language)


@pytest.mark.parametrize(
    ("user", "install", "accept", "cookie", "expected"),
    [
        # the person's own choice wins over everything
        (_user("it"), "en", "en", "en", "it"),
        (_user("en"), "it", "it", "it", "en"),
        # logged in without a choice: the cookie is ignored, the install default decides
        (_user(None), "en", None, "it", "en"),
        (_user(None), "it", "en", "en", "it"),
        (_user("fr"), "en", None, None, "en"),  # an unknown stored value is no choice
        # logged out: the footer cookie, then the install default
        (None, "en", "en", "it", "it"),
        (None, "it", "it", "en", "en"),
        (None, "it", None, "xx", "it"),
        (None, "en", None, None, "en"),
        # auto follows the browser, English when it names nothing we ship
        (None, "auto", "it-IT,it;q=0.9", None, "it"),
        (None, "auto", "en-GB", None, "en"),
        (None, "auto", "fr,de", None, "en"),
        (None, "auto", None, None, "en"),
        (_user(None), "auto", "it", None, "it"),
    ],
)
def test_effective_language_precedence(user, install, accept, cookie, expected):
    assert effective_language(user, install, accept, cookie) == expected


# ---- install default ------------------------------------------------------------------------


async def test_install_default_falls_back_to_env(session, settings):
    assert await get_install_language(session, settings) == "it"
    auto = settings.model_copy(update={"language": "auto"})
    assert await get_install_language(session, auto) == "auto"


async def test_set_install_language_is_stored_and_audited(session, settings):
    admin = await make_user(session, groups=("wifi-admin",))
    await set_install_language(session, "en", admin)
    await session.commit()
    assert await get_install_language(session, settings) == "en"
    await set_install_language(session, "auto", admin)
    await set_install_language(session, "auto", admin)  # unchanged: no second row
    await session.commit()
    assert await get_install_language(session, settings) == "auto"
    rows = (
        await session.scalars(
            select(AuditLog).where(AuditLog.action == "settings.language").order_by(AuditLog.id)
        )
    ).all()
    assert [r.detail["language"] for r in rows] == ["en", "auto"]
    assert rows[0].detail["previous"] is None and rows[1].detail["previous"] == "en"
    assert rows[0].actor_id == admin.id and rows[0].target == "settings:language"
    with pytest.raises(ValueError):
        await set_install_language(session, "fr", admin)


async def test_a_bad_stored_value_falls_back_to_env(session, settings):
    await session.execute(
        text("INSERT INTO app_settings (key, value) VALUES ('default_language', 'klingon')")
    )
    assert await get_install_language(session, settings) == "it"


# ---- pages ----------------------------------------------------------------------------------


def _html_lang(html: str) -> str:
    m = re.search(r'<html lang="(\w+)"', html)
    assert m
    return m.group(1)


async def test_install_default_from_db_overrides_env(web_settings, session):
    admin = await make_user(session, groups=("wifi-admin",))
    user = await make_user(session)
    await set_install_language(session, "en", admin)
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        assert _html_lang((await c.get("/devices")).text) == "en"  # env says it


async def test_user_choice_overrides_install_default(web_settings, session):
    admin = await make_user(session, groups=("wifi-admin",))
    await set_install_language(session, "en", admin)
    user = await make_user(session, language="it")
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        assert _html_lang((await c.get("/devices")).text) == "it"
        assert _html_lang((await c.get("/account")).text) == "it"


async def test_account_language_post_requires_csrf(web_settings, session):
    user = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        r = await c.post("/account/language", data={"language": "en"})
        assert r.status_code == 403
        r = await c.post("/account/language", data={"language": "en", "csrf_token": "wrong"})
        assert r.status_code == 403
    await session.refresh(user)
    assert user.language is None


async def test_account_language_post_sets_and_clears(web_settings, session):
    user = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        r = await c.post("/account/language", data={"language": "en", "csrf_token": CSRF})
        assert r.status_code == 303 and r.headers["location"] == "/account"
        await session.refresh(user)
        assert user.language == "en"
        assert _html_lang((await c.get("/account")).text) == "en"
        r = await c.post("/account/language", data={"language": "auto", "csrf_token": CSRF})
        assert r.status_code == 303
        await session.refresh(user)
        assert user.language is None
        r = await c.post("/account/language", data={"language": "fr", "csrf_token": CSRF})
        assert r.status_code == 400
        await session.refresh(user)
        assert user.language is None


async def test_account_page_content(web_settings, session):
    user = await make_user(session, display_name="Mario Rossi", language="en")
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        r = await c.get("/account")
    assert r.status_code == 200
    html = r.text
    assert "Mario Rossi" in html
    assert 'action="/account/language"' in html and 'name="csrf_token"' in html
    assert re.search(r'<option value="en" selected>', html)
    assert 'data-theme-choice="dark"' in html
    assert 'action="/auth/logout"' in html


async def test_account_requires_login(web_settings, session):
    async with make_client(make_app(web_settings, session)) as c:
        r = await c.get("/account")
    assert r.status_code == 302 and r.headers["location"].startswith("/auth/login")


async def test_sidebar_chip_and_phone_tab_open_the_account(web_settings, session):
    user = await make_user(session)
    admin = await make_user(session, groups=("wifi-admin",))
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        html = (await c.get("/devices")).text
    assert re.search(
        r'<a [^>]*class="me-link"[^>]*href="/account"|href="/account"[^>]*class="me-link"', html
    )
    bar = re.search(r'<nav class="tbar".*?</nav>', html, re.S)
    assert bar and 'href="/account"' in bar.group(0)
    async with auth_client(web_settings, session, admin) as c:
        html = (await c.get("/devices")).text
    assert 'class="mbar-me"' in html and re.search(r'href="/account" class="mbar-me"', html)


async def test_logged_out_footer_switch_sets_cookie_and_safe_redirect(web_settings, session):
    app = make_app(web_settings, session)
    async with make_client(app) as c:
        r = await c.get("/lang/en?next=/devices%3Fa%3D1")
        assert r.status_code == 303 and r.headers["location"] == "/devices?a=1"
        assert "mazeid_lang=en" in r.headers["set-cookie"]
        assert (
            "SameSite=lax" in r.headers["set-cookie"] or "samesite=lax" in r.headers["set-cookie"]
        )
        for bad in ("https://evil.example/x", "//evil.example", "/\\evil", "javascript:alert(1)"):
            r = await c.get("/lang/it", params={"next": bad})
            assert r.status_code == 303 and r.headers["location"] == "/", bad
        assert (await c.get("/lang/it")).headers["location"] == "/"
        assert (await c.get("/lang/fr")).status_code == 404
    # The cookie now drives a logged-out page, and a bare page links both languages.
    async with make_client(app) as c:
        c.cookies.set("mazeid_lang", "en")
        page = await c.get("/auth/callback")  # no login in progress: the bare error page
        html = page.text
        assert _html_lang(html) == "en"
        assert 'href="/lang/it?next=' in html and 'href="/lang/en?next=' in html
        assert "Italiano" in html and "English" in html
        c.cookies.set("mazeid_lang", "it")
        assert _html_lang((await c.get("/auth/callback")).text) == "it"


async def test_cookie_never_overrides_a_logged_in_choice(web_settings, session):
    user = await make_user(session, language="it")
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        c.cookies.set("mazeid_lang", "en")
        assert _html_lang((await c.get("/devices")).text) == "it"


# ---- mail -----------------------------------------------------------------------------------


def _due(language):
    return notifications._Due(
        uuid.uuid4(),
        "iPhone",
        NOW + dt.timedelta(days=1),
        "a@b.c",
        "",
        "expiry-7",
        language=language,
    )


def test_mail_uses_owner_language(settings):
    s = settings.model_copy(update={"language": "en", "smtp_from": "w@example.test"})
    it = notifications.build_message(_due("it"), s, NOW)
    en = notifications.build_message(_due("en"), s.model_copy(update={"language": "it"}), NOW)
    assert it["Subject"] != en["Subject"]
    assert "scad" in it["Subject"]
    assert "expires" in en["Subject"]
    # No personal choice: the install default (given by the caller), else WIFI_LANGUAGE.
    none_it = notifications.build_message(_due(None), s, NOW, install_language="it")
    assert none_it["Subject"] == it["Subject"]
    assert "expires" in notifications.build_message(_due(None), s, NOW)["Subject"]
    auto = s.model_copy(update={"language": "auto"})
    assert "expires" in notifications.build_message(_due(None), auto, NOW)["Subject"]  # today's


async def test_due_notices_carry_the_owner_language(session, settings):
    from tests.test_notifications import NOW as FIXED  # noqa: PLC0415
    from tests.test_notifications import _device  # noqa: PLC0415

    owner = await make_user(session, language="it")
    await _device(session, owner, left=dt.timedelta(days=3))
    await session.commit()
    due = await notifications._due(session, FIXED, [7])
    assert [d.language for d in due] == ["it"]


# ---- migration ------------------------------------------------------------------------------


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


def test_migration_0012_round_trips_with_data():
    base = make_url(os.environ["WIFI_DATABASE_URL"])
    name = "mazeid_migration_test"
    url = base.set(database=name).render_as_string(hide_password=False)

    async def admin(sql: str) -> None:
        engine = create_async_engine(base, isolation_level="AUTOCOMMIT")
        try:
            async with engine.connect() as conn:
                await conn.execute(text(sql))
        finally:
            await engine.dispose()

    asyncio.run(admin(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
    asyncio.run(admin(f"CREATE DATABASE {name}"))
    try:
        _alembic(url, "upgrade", "0011")
        asyncio.run(_scalar(url, "INSERT INTO users (sub, username) VALUES ('s', 'u') RETURNING 1"))
        _alembic(url, "upgrade", "0012")
        assert asyncio.run(_scalar(url, "SELECT count(*) FROM app_settings")) == 0
        assert asyncio.run(_scalar(url, "SELECT language FROM users WHERE username = 'u'")) is None
        _alembic(url, "downgrade", "0011")
        assert asyncio.run(_scalar(url, "SELECT to_regclass('app_settings')")) is None
        assert asyncio.run(_scalar(url, "SELECT count(*) FROM users")) == 1
        _alembic(url, "upgrade", "head")
        assert asyncio.run(_scalar(url, "SELECT count(*) FROM users")) == 1
    finally:
        asyncio.run(admin(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)"))


# ---- stylesheet / template consistency ------------------------------------------------------


def test_ac_classes_match_between_templates_and_stylesheet():
    src = (WEB / "templates" / "account.html").read_text()
    used = set()
    for value in re.findall(r'class="([^"]*)"', re.sub(r"\{%.*?%\}", " ", src)):
        used |= {c for c in value.split() if c.startswith("ac-")}
    used |= set(re.findall(r"""["'](ac-[\w-]+)["']""", src))
    css = (WEB / "static" / "style.css").read_text()
    styled = set(re.findall(r"\.(ac-[\w-]+)", css))
    assert used, "no ac- classes in account.html"
    assert used <= styled, f"classes without a rule: {sorted(used - styled)}"
    assert styled <= used, f"rules for classes no template uses: {sorted(styled - used)}"


def test_dataclass_has_language_field():
    assert "language" in {f.name for f in dataclasses.fields(notifications._Due)}


# ---- load_language is failure-safe and stays off the RADIUS path -----------------------------


async def test_a_failing_install_lookup_keeps_pages_up_in_the_env_language(
    web_settings, session, monkeypatch
):
    user = await make_user(session)
    await session.commit()

    async def boom(session, settings):
        raise RuntimeError("settings table unavailable")

    monkeypatch.setattr("mazeid.web.shell.get_install_language", boom)
    async with auth_client(web_settings, session, user) as c:
        r = await c.get("/devices")
    assert r.status_code == 200 and _html_lang(r.text) == "it"  # WIFI_LANGUAGE of the sample
    auto = web_settings.model_copy(update={"language": "auto"})
    async with auth_client(auto, session, user) as c:
        r = await c.get("/devices", headers={"accept-language": "en-GB"})
    assert r.status_code == 200 and _html_lang(r.text) == "en"


async def test_a_failing_sql_statement_in_load_language_does_not_break_the_page(
    web_settings, session, monkeypatch
):
    user = await make_user(session)
    await session.commit()

    async def bad_sql(session, settings):
        await session.execute(text("SELECT * FROM table_that_does_not_exist"))
        raise AssertionError("unreachable")

    monkeypatch.setattr("mazeid.web.shell.get_install_language", bad_sql)
    async with auth_client(web_settings, session, user) as c:
        r = await c.get("/devices")
        again = await c.get("/devices")
    assert r.status_code == 200 and again.status_code == 200
    assert _html_lang(r.text) == "it"


async def test_radius_and_health_never_load_the_language(web_settings, session, monkeypatch):
    calls = []

    async def spy(session, settings):
        calls.append(1)
        return "it"

    monkeypatch.setattr("mazeid.web.shell.get_install_language", spy)
    app = make_app(web_settings, session)
    async with make_client(app) as c:
        assert (await c.get("/healthz")).status_code == 200
        await c.post("/radius/authorize", json={"username": "x"})  # any answer: not a page
        assert calls == []
    user = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        await c.get("/devices")
    assert calls == [1]  # the spy does fire on a page router
