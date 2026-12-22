"""Users page: read-only view of what the identity provider synced."""

import datetime as dt
import uuid

import pytest

from mazeid.i18n import get_translator
from mazeid.models import Device, Platform
from tests.factories import auth_client, make_app, make_user
from tests.test_sites_admin import ALPHA, BRAVO, _with_sites, two  # noqa: F401

ADMIN = ("wifi-admin",)
T = get_translator("it")
NOW = dt.datetime.now(dt.UTC)


async def _admin_app(settings, session):
    admin = await make_user(session, groups=ADMIN, username="the-admin")
    await session.commit()
    return admin, make_app(settings, session)


def _device(owner, **kw):
    return Device(
        owner_id=owner.id,
        name="d",
        platform=Platform.android,
        serial=uuid.uuid4().hex,
        cert_cn=str(uuid.uuid4()),
        not_after=kw.pop("not_after", NOW + dt.timedelta(days=30)),
        **kw,
    )


@pytest.fixture
def one(web_settings, tmp_path):
    return _with_sites(web_settings, tmp_path, ALPHA)


async def test_non_admin_403(two, session):  # noqa: F811
    user = await make_user(session, groups=("family",))
    await session.commit()
    async with auth_client(two, session, user) as c:
        assert (await c.get("/admin/users")).status_code == 403
        assert (await c.post("/admin/users")).status_code in (403, 405)


async def test_lists_roles_and_caps(two, session):  # noqa: F811
    admin, app = await _admin_app(two, session)
    member = await make_user(
        session,
        groups=("family",),
        username="mem-ber",
        display_name="Mem Ber",
        group_vlan=100,
        max_devices=3,
        last_sync_ok_at=NOW,
    )
    await make_user(
        session, groups=("wifi-guest",), username="gue-st", group_vlan=300, last_sync_ok_at=NOW
    )
    await make_user(session, groups=("nobody",), username="no-one", last_sync_ok_at=NOW)
    keep = _device(member)
    session.add(keep)
    session.add(_device(member))
    session.add(_device(member, revoked_at=NOW))
    session.add(_device(member, not_after=NOW - dt.timedelta(days=1)))
    await session.flush()
    session.add(_device(member, replaced_by_id=keep.id))  # superseded by `keep`
    await session.commit()
    async with auth_client(two, session, admin, app=app) as c:
        r = await c.get("/admin/users")
    assert r.status_code == 200
    assert "Mem Ber" in r.text and "mem-ber" in r.text
    rows = {u: _row(r.text, u) for u in ("mem-ber", "gue-st", "no-one", "the-admin")}
    assert T("users.role_user") in rows["mem-ber"]
    assert T("users.role_guest") in rows["gue-st"]
    assert T("users.role_none") in rows["no-one"]
    assert T("users.role_admin") in rows["the-admin"]
    assert "2 / 3" in rows["mem-ber"]
    assert "family" in rows["mem-ber"] and "100" in rows["mem-ber"]


def _row(html: str, username: str) -> str:
    start = html.index(f'id="user-{username}"')
    return html[start : html.index("</tr>", start)]


async def test_allowed_sites_all_vs_none(two, session):  # noqa: F811
    admin, app = await _admin_app(two, session)
    await make_user(session, username="u-all", allowed_sites=None)
    await make_user(session, username="u-none", allowed_sites=[])
    await make_user(session, username="u-one", allowed_sites=["alpha"], site_vlans={"alpha": 120})
    await session.commit()
    async with auth_client(two, session, admin, app=app) as c:
        r = await c.get("/admin/users")
    assert T("users.sites_all") in _row(r.text, "u-all")
    none = _row(r.text, "u-none")
    assert T("users.sites_none") in none and T("users.sites_all") not in none
    one_row = _row(r.text, "u-one")
    assert "Alpha" in one_row and "120" in one_row


async def test_stale_marker(two, session):  # noqa: F811
    admin, app = await _admin_app(two, session)
    await make_user(session, username="u-old", last_sync_ok_at=NOW - dt.timedelta(hours=25))
    await make_user(session, username="u-never", last_sync_ok_at=None)
    await make_user(session, username="u-fresh", last_sync_ok_at=NOW - dt.timedelta(hours=1))
    await session.commit()
    async with auth_client(two, session, admin, app=app) as c:
        r = await c.get("/admin/users")
        only = await c.get("/admin/users?stale=1")
    stale = T("users.stale")
    assert stale in _row(r.text, "u-old")
    assert stale in _row(r.text, "u-never")
    assert stale not in _row(r.text, "u-fresh")
    assert 'id="user-u-fresh"' not in only.text
    assert 'id="user-u-old"' in only.text and 'id="user-u-never"' in only.text


async def test_site_filter(two, session):  # noqa: F811
    admin, app = await _admin_app(two, session)
    await make_user(session, username="u-all", allowed_sites=None)
    await make_user(session, username="u-a", allowed_sites=["alpha"])
    await make_user(session, username="u-b", allowed_sites=["bravo"])
    await make_user(session, username="u-none", allowed_sites=[])
    await session.commit()
    async with auth_client(two, session, admin, app=app) as c:
        r = await c.get("/admin/users?site=bravo")
        bad = await c.get("/admin/users?site=nowhere")
    assert 'id="user-u-all"' in r.text and 'id="user-u-b"' in r.text
    assert 'id="user-u-a"' not in r.text and 'id="user-u-none"' not in r.text
    assert 'id="user-u-a"' in bad.text and "nowhere" not in bad.text


async def test_role_and_query_filters(two, session):  # noqa: F811
    admin, app = await _admin_app(two, session)
    await make_user(session, groups=("family",), username="Zed-one", display_name="Zed One")
    await make_user(session, groups=("family",), username="amy")
    await session.commit()
    async with auth_client(two, session, admin, app=app) as c:
        by_role = await c.get("/admin/users?role=admin")
        by_q = await c.get("/admin/users?q=zED")
    assert 'id="user-the-admin"' in by_role.text and 'id="user-amy"' not in by_role.text
    assert 'id="user-Zed-one"' in by_q.text and 'id="user-amy"' not in by_q.text


async def test_single_site_hides_site_columns(one, session):
    admin, app = await _admin_app(one, session)
    await make_user(session, username="u-1", allowed_sites=["alpha"], site_vlans={"alpha": 120})
    await session.commit()
    async with auth_client(one, session, admin, app=app) as c:
        r = await c.get("/admin/users?site=alpha")
    assert T("users.col_sites") not in r.text and T("users.col_site_vlans") not in r.text
    assert 'name="site"' not in r.text
    assert 'id="user-u-1"' in r.text


async def test_multisite_shows_site_columns(two, session):  # noqa: F811
    admin, app = await _admin_app(two, session)
    async with auth_client(two, session, admin, app=app) as c:
        r = await c.get("/admin/users")
    assert T("users.col_sites") in r.text and T("users.col_site_vlans") in r.text
    assert 'name="site"' in r.text


async def test_owner_link(one, session):
    admin, app = await _admin_app(one, session)
    await make_user(session, username="jo+x@y.z")
    await session.commit()
    async with auth_client(one, session, admin, app=app) as c:
        r = await c.get("/admin/users")
    assert 'href="/admin?owner=jo%2Bx%40y.z"' in r.text


async def test_users_page_counts_connected_devices(two, session):  # noqa: F811
    from tests.test_presence import make_ap, make_session

    admin, app = await _admin_app(two.model_copy(update={"language": "en"}), session)
    owner = await make_user(session, groups=("family",), username="own-er")
    idle = await make_user(session, groups=("family",), username="id-le")
    ap = await make_ap(session)
    a, b, c = (_device(owner) for _ in range(3))
    session.add_all([a, b, c, _device(idle)])
    await session.flush()
    await make_session(session, a, ap)
    await make_session(session, b, ap)
    await make_session(session, b, ap)  # two sessions of one device count once
    await make_session(session, c, ap, age_s=4000)  # silent for too long
    await session.commit()
    async with auth_client(two.model_copy(update={"language": "en"}), session, admin, app) as cl:
        html = (await cl.get("/admin/users")).text
    row = html[html.index('id="user-own-er"') : html.index("</tr>", html.index('id="user-own-er"'))]
    assert "2 connected" in row and "connected=1" in row
    idle_row = html[
        html.index('id="user-id-le"') : html.index("</tr>", html.index('id="user-id-le"'))
    ]
    assert "connected" not in idle_row.replace("connected=", "")
