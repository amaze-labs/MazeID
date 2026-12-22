"""Phase 2 small additions: CSV export, audit filters, site stats, toasts."""

import csv
import datetime as dt
import io
import json
import re
import uuid

import pytest
from pydantic import SecretStr

from mazeid.i18n import get_translator
from mazeid.models import AuditLog, AuthEvent, AuthResult, Device, Platform
from tests.factories import auth_client, make_app, make_user

ADMIN = ("wifi-admin",)
T = get_translator("it")
NOW = dt.datetime.now(dt.UTC)


def _device(owner, name, **kw) -> Device:
    return Device(
        owner_id=owner.id,
        name=name,
        platform=kw.pop("platform", Platform.android),
        serial=uuid.uuid4().hex,
        cert_cn=str(uuid.uuid4()),
        not_after=NOW + dt.timedelta(days=30),
        **kw,
    )


async def _get(settings, session, url, groups=ADMIN):
    user = await make_user(session, groups=groups, last_sync_ok_at=NOW)
    await session.commit()
    app = make_app(settings, session)
    async with auth_client(settings, session, user, app=app) as c:
        return await c.get(url)


def _rows(text: str) -> list[list[str]]:
    return list(csv.reader(io.StringIO(text)))


async def test_export_csv_respects_filters_and_is_admin_only(web_settings, session):
    owner = await make_user(session, username="ann")
    session.add_all(
        [
            _device(owner, "phone-one"),
            _device(owner, "laptop", platform=Platform.windows),
        ]
    )
    await session.commit()
    r = await _get(web_settings, session, "/admin/export.csv?q=phone")
    assert r.status_code == 200
    assert r.headers["content-type"] == "text/csv; charset=utf-8"
    assert re.fullmatch(
        r'attachment; filename="devices-\d{8}\.csv"', r.headers["content-disposition"]
    )
    rows = _rows(r.text)
    assert rows[0][0] == T("admin.col_device")
    assert [row[0] for row in rows[1:]] == ["phone-one"]
    assert (
        await _get(web_settings, session, "/admin/export.csv", groups=("family",))
    ).status_code == 403


@pytest.mark.parametrize("lead", ["=", "+", "-", "@", "\t", "\r"])
async def test_export_csv_defuses_formulas(web_settings, session, lead):
    owner = await make_user(session, username="ann")
    session.add(_device(owner, f'{lead}HYPERLINK("http://x","y")'))
    await session.commit()
    rows = _rows((await _get(web_settings, session, "/admin/export.csv")).text)
    assert rows[1][0] == f'\'{lead}HYPERLINK("http://x","y")'


async def test_audit_category_and_search_filters(web_settings, session):
    actor = await make_user(session, username="ann")
    for action, target, who in (
        ("device.create", "phone-one", actor),
        ("install_link.create", "link-1", actor),
        ("profile.update", "mode", actor),
        ("site.create", "alpha", actor),
        ("device.revoke", "tablet_100%", actor),
        ("device.archive", "retired", None),
    ):
        session.add(
            AuditLog(action=action, target=target, detail={}, actor_id=who.id if who else None)
        )
    await session.commit()
    html = (await _get(web_settings, session, "/admin/audit?cat=device")).text
    assert "device.create" in html and "install_link.create" in html
    assert "profile.update" not in html and "site.create" not in html
    html = (await _get(web_settings, session, "/admin/audit?cat=settings")).text
    assert "profile.update" in html and "site.create" in html and "device.create" not in html
    html = (await _get(web_settings, session, "/admin/audit?cat=system")).text
    assert "device.archive" in html and "device.create" not in html
    html = (await _get(web_settings, session, "/admin/audit?cat=settings&q=alp")).text
    assert "site.create" in html and "profile.update" not in html
    html = (await _get(web_settings, session, "/admin/audit?q=100%25")).text
    assert "device.revoke" in html and "site.create" not in html
    html = (await _get(web_settings, session, "/admin/audit?cat=nope")).text  # ignored
    assert "site.create" in html and "profile.update" in html


async def test_audit_csv(web_settings, session):
    session.add(AuditLog(action="device.create", target="=cmd", detail={"k": "v"}))
    session.add(AuditLog(action="site.create", target="alpha", detail={}))
    await session.commit()
    r = await _get(web_settings, session, "/admin/audit.csv?cat=device")
    assert r.headers["content-type"] == "text/csv; charset=utf-8"
    assert "audit-" in r.headers["content-disposition"]
    rows = _rows(r.text)
    assert rows[0][0] == T("audit.col_time")
    assert len(rows) == 2 and rows[1][2] == "device.create"
    assert rows[1][3] == "'=cmd" and rows[1][4] == "k=v"
    assert (
        await _get(web_settings, session, "/admin/audit.csv", groups=("family",))
    ).status_code == 403


async def test_site_card_shows_devices_seen_and_last_access(web_settings, tmp_path, session):
    path = tmp_path / "sites.json"
    path.write_text(
        json.dumps(
            [
                {"name": "alpha", "display": "Alpha", "nas_subnets": ["10.0.0.0/16"]},
                {"name": "bravo", "display": "Bravo", "nas_subnets": ["10.20.0.0/16"]},
            ]
        )
    )
    settings = web_settings.model_copy(
        update={"sites_file": str(path), "radius_shared_secret": SecretStr("radius-test-secret")}
    )
    owner = await make_user(session)
    latest = NOW - dt.timedelta(minutes=5)
    seen = dt.datetime.now(dt.UTC) - dt.timedelta(minutes=5, seconds=30)  # NOW is import time
    # RADIUS stamps last_site/last_seen_at on every accept (radius.py): the card reads those.
    one = _device(owner, "d1", last_site="bravo", last_seen_at=seen)
    two = _device(owner, "d2", last_site="bravo", last_seen_at=NOW - dt.timedelta(hours=40))
    session.add_all([one, two])
    await session.flush()
    for dev, at, result in (
        (one, NOW - dt.timedelta(hours=2), AuthResult.accept),
        (one, latest, AuthResult.accept),
        (two, NOW - dt.timedelta(hours=40), AuthResult.accept),  # outside 24 h
        (two, NOW, AuthResult.reject),  # not an accept
    ):
        session.add(
            AuthEvent(
                serial="x", nas_ip="10.20.0.9", result=result, site="bravo", at=at, device_id=dev.id
            )
        )
    await session.commit()
    html = (await _get(settings, session, "/admin/sites")).text
    card = re.search(r'<article class="ap-sc" id="site-bravo".*?</article>', html, re.S)
    assert card is not None
    assert re.findall(r'class="num-col">(\d+)<', card.group(0)) == ["2", "1"]  # joins, devices
    assert T("site.col_seen") in card.group(0) and T("site.col_last_access") in card.group(0)
    assert T.plural("ago.minutes", 5) in card.group(0)  # the newest device of the site
    alpha = re.search(r'<article class="ap-sc" id="site-alpha".*?</article>', html, re.S)
    assert alpha is not None and T("common.never") in alpha.group(0)


@pytest.mark.parametrize(
    ("url", "key"),
    [
        ("/admin/sites?saved=1", "site.saved"),
        ("/admin/profiles?saved=1", "profiles.saved"),
        ("/admin/profiles?unchanged=1", "profiles.unchanged"),
    ],
)
async def test_saved_flags_render_as_toast(web_settings, session, url, key):
    html = (await _get(web_settings, session, url)).text
    toast = re.search(
        r'<div class="to-slot" data-autohide><div class="to"[^>]*role="status".*?</div></div>',
        html,
        re.S,
    )
    assert toast is not None and T(key) in toast.group(0)
    plain = (await _get(web_settings, session, url.split("?")[0])).text
    assert "to-slot" not in plain
