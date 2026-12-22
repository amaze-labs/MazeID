"""Renew-by-link: an admin sends a device's owner a one-time link that renews that device."""

import asyncio
import datetime as dt
import html
import logging
import os
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from sqlalchemy import select, text, update
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine

from mazeid.i18n import get_translator
from mazeid.models import AuditLog, Device, DeviceSiteVlan, InstallLink, Platform, User
from mazeid.services.install_links import MAX_ACTIVE_LINKS, hash_token
from tests.factories import CSRF, auth_client, make_app, make_user
from tests.test_admin_web import make_device

ADMIN = ("wifi-admin",)
T = get_translator("it")
URL_RE = re.compile(r'id="install-url"[^>]*value="([^"]+)"')
ROOT = Path(__file__).parent.parent


def _form(**kw) -> dict:
    return {"csrf_token": CSRF, **kw}


async def _setup(session, **device_kw):
    owner = await make_user(session, username="tommaso", display_name="Tommaso Verdi")
    admin = await make_user(session, groups=ADMIN, username="root")
    device = await make_device(session, owner, "Steam Deck", vlan_override=30, **device_kw)
    await session.commit()
    return owner, admin, device


async def _create(settings, session, admin, device, app=None, **form):
    """POST the admin action; returns (response, token or None)."""
    async with auth_client(settings, session, admin, app=app) as c:
        r = await c.post(f"/admin/devices/{device.id}/renew-link", data=_form(**form))
    m = URL_RE.search(r.text)
    if not m:
        return r, None
    url = html.unescape(m.group(1))
    assert urlsplit(url).path == "/install"
    return r, parse_qs(urlsplit(url).query)["t"][0]


async def _link(session, token) -> InstallLink:
    stmt = (
        select(InstallLink)
        .where(InstallLink.token_hash == hash_token(token))
        .execution_options(populate_existing=True)
    )
    return (await session.execute(stmt)).scalar_one()


async def _devices(session) -> list[Device]:
    stmt = select(Device).order_by(Device.created_at).execution_options(populate_existing=True)
    return list((await session.execute(stmt)).scalars().all())


async def _actions(session) -> list[tuple[str, str | None]]:
    rows = await session.execute(
        select(AuditLog.action, User.username)
        .outerjoin(User, User.id == AuditLog.actor_id)
        .order_by(AuditLog.id)
    )
    return [(a, u) for a, u in rows.all()]


# ---- create ------------------------------------------------------------------------------------


async def test_renew_link_create_requires_admin_and_csrf(web_settings, session):
    owner, admin, device = await _setup(session)
    async with auth_client(web_settings, session, owner) as c:
        r = await c.post(f"/admin/devices/{device.id}/renew-link", data=_form())
        assert r.status_code == 403
    async with auth_client(web_settings, session, admin) as c:
        r = await c.post(f"/admin/devices/{device.id}/renew-link", data={})
        assert r.status_code == 403
    assert (await session.execute(select(InstallLink))).first() is None


async def test_renew_link_created_shown_once_and_audited(web_settings, session, caplog):
    caplog.set_level(logging.DEBUG)
    owner, admin, device = await _setup(session)
    r, token = await _create(web_settings, session, admin, device, event="7")
    assert r.status_code == 200 and token
    assert r.headers["cache-control"] == "no-store"
    assert "Link di rinnovo pronto" in r.text and "tommaso" in r.text
    assert 'data-mail="off"' in r.text  # SMTP not configured: nothing mailed, the page says so
    link = await _link(session, token)
    assert link.renew_device_id == device.id
    assert link.owner_id == owner.id and link.created_by == admin.id
    assert link.name == "Steam Deck" and link.platform is Platform.android
    assert link.expires_at - link.created_at == dt.timedelta(hours=24)
    assert await _actions(session) == [("link.renew", "root")]
    row = (await session.execute(select(AuditLog))).scalar_one()
    assert row.detail["device"] == str(device.id)
    for table in ("install_links", "audit_log"):
        rows = await session.execute(text(f"SELECT row_to_json(t)::text FROM {table} t"))  # noqa: S608
        assert token not in "\n".join(rows.scalars().all())
    assert all(token not in rec.getMessage() for rec in caplog.records)
    assert len(await _devices(session)) == 1  # no certificate yet


async def test_renew_link_refused_for_revoked_device(web_settings, session):
    owner, admin, device = await _setup(session, revoked_at=dt.datetime.now(dt.UTC))
    r, token = await _create(web_settings, session, admin, device)
    assert r.status_code == 409 and token is None
    assert (await session.execute(select(InstallLink))).first() is None


async def test_renew_link_refused_for_archived_device(web_settings, session):
    from mazeid.services.install_links import renewable

    past = dt.datetime.now(dt.UTC) - dt.timedelta(days=1)
    owner, admin, device = await _setup(session, not_after=past, archived_at=past)
    assert not renewable(device)
    r, token = await _create(web_settings, session, admin, device)
    assert r.status_code == 409 and token is None
    assert T("error.device_archived") in html.unescape(r.text)
    assert (await session.execute(select(InstallLink))).first() is None


async def test_renew_link_refused_for_an_inactive_owner(web_settings, session):
    owner, admin, device = await _setup(session)
    await session.execute(update(User).where(User.id == owner.id).values(is_active=False))
    await session.commit()
    r, token = await _create(web_settings, session, admin, device)
    assert r.status_code == 409 and token is None
    assert T("error.owner_no_access") in r.text
    assert (await session.execute(select(InstallLink))).first() is None


async def test_renew_link_for_a_device_archived_meanwhile(web_settings, session, issuing_ca):
    """Expired, then removed from the list after the link was made: the link is dead (page and
    service), no certificate is issued."""
    from mazeid.services.install_links import LinkGone, redeem_renew_link

    owner, admin, device = await _setup(session)
    _, token = await _create(web_settings, session, admin, device)
    past = dt.datetime.now(dt.UTC) - dt.timedelta(days=1)
    await session.execute(
        update(Device).where(Device.id == device.id).values(not_after=past, archived_at=past)
    )
    await session.commit()
    async with auth_client(web_settings, session, owner) as c:
        r = await c.post("/install", data=_form(t=token))
    assert r.status_code == 404 and "non funziona più" in r.text
    link = await _link(session, token)
    try:
        await redeem_renew_link(session, link, owner, ca=issuing_ca, settings=web_settings)
    except LinkGone:
        await session.rollback()
    else:  # pragma: no cover
        raise AssertionError("an archived device must not be renewed")
    assert len(await _devices(session)) == 1
    assert (await _link(session, token)).used_at is None


async def test_renew_link_refused_for_unknown_device(web_settings, session):
    owner, admin, device = await _setup(session)
    async with auth_client(web_settings, session, admin) as c:
        r = await c.post(
            "/admin/devices/00000000-0000-0000-0000-000000000000/renew-link", data=_form()
        )
    assert r.status_code == 404


async def test_renew_link_counts_against_the_pending_limit(web_settings, session):
    owner, admin, device = await _setup(session)
    app = make_app(web_settings, session)
    for _ in range(MAX_ACTIVE_LINKS):
        r, token = await _create(web_settings, session, admin, device, app=app)
        assert token
    r, token = await _create(web_settings, session, admin, device, app=app)
    assert r.status_code == 409 and token is None


# ---- redeem ------------------------------------------------------------------------------------


async def test_renew_link_success_runs_the_renewal(web_settings, session):
    owner, admin, device = await _setup(session, allowed_sites=["default"])
    session.add(DeviceSiteVlan(device_id=device.id, site="default", vlan=40))
    await session.commit()
    _, token = await _create(web_settings, session, admin, device)
    async with auth_client(web_settings, session, owner) as c:
        r = await c.get("/install", params={"t": token})
        assert r.status_code == 200 and "Rinnova “Steam Deck”" in r.text
        assert 'name="platform"' not in r.text  # a renewal keeps the device's platform
        r = await c.post("/install", data=_form(t=token))
        assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
        assert "data:application/x-pkcs12;base64," in r.text
        again = await c.post("/install", data=_form(t=token))
        assert again.status_code == 404
    old, new = await _devices(session)
    assert old.id == device.id and old.replaced_by_id == new.id and old.revoked_at is None
    assert old.grace_until is not None
    assert new.owner_id == owner.id and new.name == "Steam Deck"
    assert new.platform is Platform.android and new.vlan_override == 30
    assert new.allowed_sites == ["default"]
    vlans = (
        await session.execute(select(DeviceSiteVlan.vlan).where(DeviceSiteVlan.device_id == new.id))
    ).scalars()
    assert list(vlans) == [40]
    link = await _link(session, token)
    assert link.used_at is not None and link.used_device_id == new.id
    assert await _actions(session) == [
        ("link.renew", "root"),
        ("device.renew", "tommaso"),
        ("install_link.redeem", "tommaso"),
    ]


async def test_renew_link_at_the_cap_still_renews_an_active_device(web_settings, session):
    owner, admin, device = await _setup(session)
    owner.max_devices = 1
    await session.commit()
    _, token = await _create(web_settings, session, admin, device)
    assert token
    async with auth_client(web_settings, session, owner) as c:
        r = await c.post("/install", data=_form(t=token))
    assert r.status_code == 200
    assert len(await _devices(session)) == 2


async def test_renew_link_used_by_a_different_account(web_settings, session):
    owner, admin, device = await _setup(session)
    other = await make_user(session, username="marco")
    await session.commit()
    _, token = await _create(web_settings, session, admin, device)
    for who in (other, admin):  # owner only: not even an admin may redeem it
        async with auth_client(web_settings, session, who) as c:
            r = await c.get("/install", params={"t": token})
            assert r.status_code == 403 and "altro account" in r.text
            r = await c.post("/install", data=_form(t=token))
            assert r.status_code == 403
    assert len(await _devices(session)) == 1
    assert (await _link(session, token)).used_at is None
    wrong = [a for a in await _actions(session) if a[0] == "install_link.wrong_user"]
    assert {u for _, u in wrong} == {"marco", "root"}


async def test_renew_link_after_expiry(web_settings, session):
    owner, admin, device = await _setup(session)
    _, token = await _create(web_settings, session, admin, device)
    await session.execute(
        update(InstallLink)
        .where(InstallLink.token_hash == hash_token(token))
        .values(expires_at=dt.datetime.now(dt.UTC) - dt.timedelta(seconds=1))
    )
    await session.commit()
    async with auth_client(web_settings, session, owner) as c:
        for r in (
            await c.get("/install", params={"t": token}),
            await c.post("/install", data=_form(t=token)),
        ):
            assert r.status_code == 404 and "non funziona più" in r.text
    assert len(await _devices(session)) == 1


async def test_renew_link_revoked_link(web_settings, session):
    owner, admin, device = await _setup(session)
    _, token = await _create(web_settings, session, admin, device)
    link = await _link(session, token)
    async with auth_client(web_settings, session, owner) as c:
        assert (await c.post(f"/devices/links/{link.id}/revoke", data=_form())).status_code == 303
        r = await c.post("/install", data=_form(t=token))
    assert r.status_code == 404
    assert len(await _devices(session)) == 1


async def test_renew_link_for_a_device_revoked_meanwhile(web_settings, session):
    owner, admin, device = await _setup(session)
    _, token = await _create(web_settings, session, admin, device)
    await session.execute(
        update(Device).where(Device.id == device.id).values(revoked_at=dt.datetime.now(dt.UTC))
    )
    await session.commit()
    async with auth_client(web_settings, session, owner) as c:
        for r in (
            await c.get("/install", params={"t": token}),
            await c.post("/install", data=_form(t=token)),
        ):
            assert r.status_code == 404 and "non funziona più" in r.text
    assert len(await _devices(session)) == 1
    assert (await _link(session, token)).used_at is None


async def test_renew_link_second_link_dead_once_the_device_was_renewed(web_settings, session):
    owner, admin, device = await _setup(session)
    app = make_app(web_settings, session)
    _, first = await _create(web_settings, session, admin, device, app=app)
    _, second = await _create(web_settings, session, admin, device, app=app)
    async with auth_client(web_settings, session, owner, app=app) as c:
        assert (await c.post("/install", data=_form(t=first))).status_code == 200
        r = await c.post("/install", data=_form(t=second))
    assert r.status_code == 404 and "non funziona più" in r.text
    assert len(await _devices(session)) == 2


async def test_renew_link_service_race_revoked_after_the_page(web_settings, session, issuing_ca):
    """The device is revoked between the confirm page and the claim: the service refuses."""
    from mazeid.services.install_links import LinkGone, redeem_renew_link

    owner, admin, device = await _setup(session)
    _, token = await _create(web_settings, session, admin, device)
    link = await _link(session, token)
    await session.execute(
        update(Device).where(Device.id == device.id).values(revoked_at=dt.datetime.now(dt.UTC))
    )
    try:
        await redeem_renew_link(session, link, owner, ca=issuing_ca, settings=web_settings)
    except LinkGone:
        await session.rollback()
    else:  # pragma: no cover
        raise AssertionError("a revoked device must not be renewed")
    assert len(await _devices(session)) == 1


async def test_ordinary_link_not_redeemable_as_renewal_and_back(session, issuing_ca, web_settings):
    from mazeid.services.install_links import LinkGone, create_renew_link, redeem_link

    owner, admin, device = await _setup(session)
    link, _ = await create_renew_link(session, device, admin)
    await session.commit()
    try:
        await redeem_link(
            session, link, owner, Platform.android, ca=issuing_ca, settings=web_settings
        )
    except LinkGone:
        pass
    else:  # pragma: no cover
        raise AssertionError("a renewal link never adds a device")
    assert len(await _devices(session)) == 1


# ---- mail --------------------------------------------------------------------------------------


async def test_renew_link_mailed_only_when_smtp_configured(web_settings, session, caplog):
    caplog.set_level(logging.DEBUG)
    owner, admin, device = await _setup(session)
    owner.language = "en"
    owner.email = "tommaso@example.test"
    await session.commit()
    sent = []

    async def sender(msg):
        sent.append(msg)

    app = make_app(web_settings, session)
    assert app.state.mail_sender is None  # tests configure no SMTP
    r, token = await _create(web_settings, session, admin, device, app=app)
    assert token and not sent and 'data-mail="off"' in r.text
    app.state.mail_sender = sender
    r, token = await _create(web_settings, session, admin, device, app=app)
    assert r.status_code == 200 and 'data-mail="sent"' in r.text
    (msg,) = sent
    assert msg["To"] == "tommaso@example.test"
    assert msg["Subject"].startswith("Renew")  # the owner's own language, not the install's
    body = msg.get_content()
    assert f"http://localhost:8000/install?t={token}" in body
    assert all(token not in rec.getMessage() for rec in caplog.records)


async def test_renew_link_mail_failure_keeps_the_page(web_settings, session, caplog):
    owner, admin, device = await _setup(session)

    async def broken(msg):
        raise ConnectionRefusedError("smtp down " + msg.get_content())

    app = make_app(web_settings, session)
    app.state.mail_sender = broken
    r, token = await _create(web_settings, session, admin, device, app=app)
    assert r.status_code == 200 and token and 'data-mail="failed"' in r.text
    assert any("ConnectionRefusedError" in rec.getMessage() for rec in caplog.records)
    assert all(token not in rec.getMessage() for rec in caplog.records)


async def test_renew_link_no_mail_without_an_address(web_settings, session):
    owner, admin, device = await _setup(session)
    owner.email = None
    await session.commit()
    sent = []

    async def sender(msg):
        sent.append(msg)

    app = make_app(web_settings, session)
    app.state.mail_sender = sender
    r, _ = await _create(web_settings, session, admin, device, app=app)
    assert not sent and 'data-mail="no_address"' in r.text


async def test_renew_link_mail_is_bounded(web_settings, session, monkeypatch):
    from mazeid.web import links

    owner, admin, device = await _setup(session)

    in_tx: list[bool] = []

    async def slow(msg):
        # The link is committed and no transaction (no pooled connection) is held while the
        # SMTP server keeps us waiting.
        in_tx.append(session.in_transaction())
        await asyncio.sleep(5)

    monkeypatch.setattr(links, "MAIL_TIMEOUT_S", 0.2)
    app = make_app(web_settings, session)
    app.state.mail_sender = slow
    loop = asyncio.get_running_loop()
    start = loop.time()
    r, token = await _create(web_settings, session, admin, device, app=app)
    assert loop.time() - start < 2 and token and 'data-mail="failed"' in r.text
    assert in_tx == [False]


# ---- migration ---------------------------------------------------------------------------------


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


def test_migration_0015_round_trips():
    base = make_url(os.environ["WIFI_DATABASE_URL"])
    name = "mazeid_migration_test_0015"
    url = base.set(database=name).render_as_string(hide_password=False)

    async def admin(sql: str) -> None:
        engine = create_async_engine(base, isolation_level="AUTOCOMMIT")
        try:
            async with engine.connect() as conn:
                await conn.execute(text(sql))
        finally:
            await engine.dispose()

    column = (
        "SELECT count(*) FROM information_schema.columns "
        "WHERE table_name = 'install_links' AND column_name = 'renew_device_id'"
    )
    index = "SELECT to_regclass('ix_auth_events_serial_at')"
    asyncio.run(admin(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
    asyncio.run(admin(f"CREATE DATABASE {name}"))
    try:
        _alembic(url, "upgrade", "0014")
        asyncio.run(
            _scalar(
                url,
                "WITH u AS (INSERT INTO users (sub, username) VALUES ('s', 'u') RETURNING id) "
                "INSERT INTO install_links (token_hash, owner_id, created_by, name, expires_at) "
                "SELECT 'h', id, id, 'n', now() FROM u RETURNING 1",
            )
        )
        _alembic(url, "upgrade", "0015")
        assert asyncio.run(_scalar(url, column)) == 1
        assert asyncio.run(_scalar(url, index)) is not None
        assert asyncio.run(_scalar(url, "SELECT renew_device_id FROM install_links")) is None
        # Downgrade: a pending renewal link would become a plain link that adds a device, so it
        # is revoked; a used renewal link and a plain pending link are left as they are.
        asyncio.run(
            _scalar(
                url,
                "WITH d AS (INSERT INTO devices (owner_id, name, platform, serial, cert_cn, "
                "not_after) SELECT id, 'dev', 'apple', 'ff', 'cn', now() + interval '1 day' "
                "FROM users RETURNING id, owner_id) "
                "INSERT INTO install_links (token_hash, owner_id, created_by, name, expires_at, "
                "renew_device_id, used_at) "
                "SELECT 'renew-pending', owner_id, owner_id, 'n', now() + interval '1 day', id, "
                "NULL FROM d UNION ALL "
                "SELECT 'renew-used', owner_id, owner_id, 'n', now() + interval '1 day', id, "
                "now() FROM d RETURNING 1",
            )
        )
        _alembic(url, "downgrade", "0014")
        assert asyncio.run(_scalar(url, column)) == 0
        assert asyncio.run(_scalar(url, index)) is None
        revoked = "SELECT string_agg(token_hash, ',' ORDER BY token_hash) FROM install_links "
        assert (
            asyncio.run(_scalar(url, revoked + "WHERE revoked_at IS NOT NULL")) == "renew-pending"
        )
        assert asyncio.run(_scalar(url, revoked + "WHERE revoked_at IS NULL")) == "h,renew-used"
        _alembic(url, "upgrade", "head")
        assert asyncio.run(_scalar(url, "SELECT count(*) FROM install_links")) == 3
    finally:
        asyncio.run(admin(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)"))


async def test_renew_link_language_read_failure_still_commits_the_link(
    web_settings, session, monkeypatch, caplog
):
    """The install-language read fails with a database error inside the open transaction: only
    its savepoint rolls back, the link is committed and the mail goes in the default language."""
    from mazeid.web import links

    owner, admin, device = await _setup(session)
    await session.execute(update(User).where(User.id == owner.id).values(email="t@example.test"))
    await session.commit()

    async def broken(session_, settings_):
        await session_.execute(text("SELECT 1/0"))  # a real SQL error: the savepoint is aborted

    monkeypatch.setattr(links, "get_install_language", broken)
    sent = []

    async def sender(msg):
        sent.append(msg)

    app = make_app(web_settings, session)
    app.state.mail_sender = sender
    r, token = await _create(web_settings, session, admin, device, app=app)
    assert r.status_code == 200 and token and 'data-mail="sent"' in r.text
    assert (await _link(session, token)).renew_device_id == device.id
    assert len(sent) == 1
    assert "install language unavailable" in caplog.text


async def test_renew_link_mail_build_failure_still_shows_the_link(
    web_settings, session, monkeypatch
):
    from mazeid.web import links

    owner, admin, device = await _setup(session)

    def broken(*args, **kw):
        raise RuntimeError("template")

    async def sender(msg):  # pragma: no cover - never reached
        raise AssertionError

    monkeypatch.setattr(links, "build_renew_link_message", broken)
    app = make_app(web_settings, session)
    app.state.mail_sender = sender
    r, token = await _create(web_settings, session, admin, device, app=app)
    assert r.status_code == 200 and token and 'data-mail="failed"' in r.text
    assert (await _link(session, token)).renew_device_id == device.id


async def test_existing_pages_with_renewal_links_and_audit_rows(web_settings, session):
    owner, admin, device = await _setup(session)
    app = make_app(web_settings, session)
    _, used = await _create(web_settings, session, admin, device, app=app)
    _, pending = await _create(web_settings, session, admin, device, app=app)
    async with auth_client(web_settings, session, owner, app=app) as c:
        assert (await c.post("/install", data=_form(t=used))).status_code == 200
        r = await c.get("/devices")
        assert r.status_code == 200 and "Steam Deck" in r.text
    async with auth_client(web_settings, session, admin, app=app) as c:
        for url in (
            "/admin",
            "/admin/audit",
            "/admin/audit?cat=device",
            "/admin/audit.csv",
            "/admin/audit.csv?cat=device",
            "/admin/security",
            "/admin/auth",
        ):
            r = await c.get(url)
            assert r.status_code == 200, url
        audit = (await c.get("/admin/audit?cat=device")).text
    assert pending not in audit and used not in audit
