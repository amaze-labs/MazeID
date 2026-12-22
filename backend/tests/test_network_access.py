"""Network access page: the group snapshot taken by the sync
and the read-only page that shows it."""

import datetime as dt

import httpx
from markupsafe import escape
from sqlalchemy import select

from mazeid.i18n import get_translator
from mazeid.models import WifiGroup
from mazeid.services.authentik_sync import sync_groups
from mazeid.services.group_view import group_views
from tests.factories import auth_client, make_user
from tests.test_authentik_sync import TOKEN, sync_settings

NOW = dt.datetime.now(dt.UTC)


def page_translator():
    return get_translator("it")  # the sample settings run the pages in Italian


class GroupsFake:
    """authentik /core/groups/ only: `groups` maps name -> attributes (absent = not found)."""

    def __init__(self, groups, status=200):
        self.groups = groups
        self.status = status
        self.calls: list[str] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v3/core/groups/"
        name = request.url.params["name"]
        self.calls.append(name)
        if self.status != 200:
            return httpx.Response(self.status, text="boom " + TOKEN)
        if name not in self.groups:
            return httpx.Response(200, json={"results": []})
        return httpx.Response(
            200, json={"results": [{"name": name, "attributes": self.groups[name]}]}
        )

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=httpx.MockTransport(self.handler), base_url="https://auth.example.test"
        )


SETTINGS = dict(
    access_groups=["wifi-admin", "wifi-users", "wifi-guest"],
    admin_groups=["wifi-admin"],
    guest_groups=["wifi-guest"],
)


async def _snapshot(session):
    rows = (await session.execute(select(WifiGroup).order_by(WifiGroup.name))).scalars()
    return {r.name: (r.found, r.attributes) for r in rows}


# ---- sync ---------------------------------------------------------------------------------------


async def test_sync_stores_only_wifi_keys_of_every_access_group(session):
    fake = GroupsFake(
        {
            "wifi-admin": {"wifi_vlan": 100, "wifi_vlan_bravo": "120", "secret_note": "x"},
            "wifi-users": {"wifi_vlan": "100", "wifi_max_devices": 5, "wifi_sites": ["alpha"]},
        }
    )
    async with fake.client() as c:
        assert await sync_groups(session, c, sync_settings(**SETTINGS)) is True
    assert fake.calls == ["wifi-admin", "wifi-users", "wifi-guest"]
    assert await _snapshot(session) == {
        "wifi-admin": (True, {"wifi_vlan": 100, "wifi_vlan_bravo": "120"}),
        "wifi-users": (True, {"wifi_vlan": "100", "wifi_max_devices": 5, "wifi_sites": ["alpha"]}),
        "wifi-guest": (False, {}),
    }


async def test_sync_replaces_the_snapshot(session):
    async with GroupsFake({"wifi-admin": {"wifi_vlan": 100}}).client() as c:
        await sync_groups(session, c, sync_settings(**SETTINGS))
    async with GroupsFake({"wifi-admin": {"wifi_vlan": 107}}).client() as c:
        only_admin = sync_settings(
            access_groups=["wifi-admin"], admin_groups=["wifi-admin"], guest_groups=[]
        )
        await sync_groups(session, c, only_admin)
    assert await _snapshot(session) == {"wifi-admin": (True, {"wifi_vlan": 107})}


async def test_sync_failure_keeps_previous_snapshot_and_never_logs_body(session, caplog):
    async with GroupsFake({"wifi-admin": {"wifi_vlan": 100}}).client() as c:
        await sync_groups(session, c, sync_settings(**SETTINGS))
    before = await _snapshot(session)
    async with GroupsFake({}, status=500).client() as c:
        assert await sync_groups(session, c, sync_settings(**SETTINGS)) is False
    assert await _snapshot(session) == before
    assert TOKEN not in caplog.text and "boom" not in caplog.text


# ---- interpretation -----------------------------------------------------------------------------


def _row(name, attrs, found=True):
    return WifiGroup(name=name, found=found, attributes=attrs, synced_at=NOW)


def test_views_follow_priority_order_and_resolve_values():
    settings = sync_settings(**SETTINGS, allowed_vlans=[100, 80, 107])
    rows = [
        _row("wifi-guest", {"wifi_vlan": 80, "wifi_sites": "alpha"}),
        _row("wifi-admin", {"wifi_vlan": "100", "wifi_vlan_bravo": 107, "wifi_max_devices": "20"}),
        _row("wifi-users", {"wifi_vlan": 100}),
    ]
    views = group_views(rows, settings, ["alpha", "bravo"], {"wifi-users": 3})
    assert [v.name for v in views] == ["wifi-admin", "wifi-users", "wifi-guest"]
    admin, users, guest = views
    assert (admin.kind, admin.vlan, admin.cap, admin.site_vlans) == (
        "admin",
        100,
        20,
        {"bravo": 107},
    )
    assert (users.kind, users.vlan, users.cap, users.sites, users.members) == (
        "user",
        100,
        settings.default_max_devices,
        None,
        3,
    )
    assert (guest.kind, guest.cap, guest.sites) == ("guest", settings.guest_max_devices, ["alpha"])
    assert all(v.problems == [] for v in views)


def test_view_unlimited_cap():
    settings = sync_settings(**SETTINGS, allowed_vlans=[100])
    rows = [_row("wifi-admin", {"wifi_vlan": 100, "wifi_max_devices": "unlimited"})]
    admin = group_views(rows, settings, ["alpha"], {})[0]
    assert (admin.cap, admin.cap_set, admin.problems) == (None, True, [])


def test_views_flag_problems():
    settings = sync_settings(**SETTINGS, allowed_vlans=[100])
    rows = [
        _row(
            "wifi-admin", {"wifi_vlan": 107, "wifi_sites": ["alpha", "zulu"], "wifi_vlan_zulu": 5}
        ),
        _row("wifi-users", {"wifi_vlan": "abc", "wifi_max_devices": -1}),
        _row("wifi-guest", {}, found=False),
    ]
    admin, users, guest = group_views(rows, settings, ["alpha", "bravo"], {})
    assert ("vlan_not_allowed", {"vlan": 107}) in admin.problems
    assert ("unknown_site", {"site": "zulu"}) in admin.problems
    assert ("invalid", {"attr": "wifi_vlan"}) in users.problems
    assert ("no_vlan", {}) in users.problems
    assert ("invalid", {"attr": "wifi_max_devices"}) in users.problems
    assert guest.problems == [("missing", {})]


def test_group_never_synced_is_listed_as_not_synced():
    views = group_views([], sync_settings(**SETTINGS), ["default"], {})
    assert [(v.name, v.synced) for v in views] == [
        ("wifi-admin", False),
        ("wifi-users", False),
        ("wifi-guest", False),
    ]


# ---- page ---------------------------------------------------------------------------------------


async def test_page_is_admin_only(web_settings, session):
    user = await make_user(session, groups=("family",))
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        assert (await c.get("/admin/network")).status_code == 403


async def test_page_shows_groups_and_problems(web_settings, session):
    settings = web_settings.model_copy(update={"allowed_vlans": [100, 80]})
    admin_group = settings.admin_groups[0]
    session.add_all(
        [
            WifiGroup(name=admin_group, attributes={"wifi_vlan": 100}, synced_at=NOW),
            WifiGroup(name=settings.access_groups[1], attributes={"wifi_vlan": "abc"}),
        ]
    )
    admin = await make_user(session, groups=(admin_group,))
    await session.commit()
    async with auth_client(settings, session, admin) as c:
        page = await c.get("/admin/network")
    assert page.status_code == 200
    assert admin_group in page.text
    assert "abc" in page.text  # shown as configured, with its warnings
    t = page_translator()
    assert escape(t("network.problem_invalid", attr="wifi_vlan")) in page.text
    assert escape(t("network.problem_no_vlan")) in page.text


async def test_page_escapes_configured_values(web_settings, session):
    hostile = "<script>alert(1)</script>"
    admin_group = web_settings.admin_groups[0]
    session.add(WifiGroup(name=admin_group, attributes={"wifi_vlan": hostile}, synced_at=NOW))
    admin = await make_user(session, groups=(admin_group,))
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        page = await c.get("/admin/network")
    assert hostile not in page.text
    assert "\\u003cscript\\u003e" in page.text  # shown as JSON, markup neutralised


async def test_page_shows_odd_values_as_json(web_settings, session):
    groups = web_settings.access_groups
    session.add_all(
        [
            WifiGroup(name=groups[0], attributes={"wifi_vlan": True}, synced_at=NOW),
            WifiGroup(name=groups[1], attributes={"wifi_vlan": ""}, synced_at=NOW),
        ]
    )
    admin = await make_user(session, groups=(web_settings.admin_groups[0],))
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        page = await c.get("/admin/network")
    assert "<code>true</code>" in page.text
    assert '<code>""</code>' in page.text


async def test_page_empty_state_before_first_sync(web_settings, session):
    admin = await make_user(session, groups=(web_settings.admin_groups[0],))
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        page = await c.get("/admin/network")
    assert page.status_code == 200


def test_single_site_skips_site_checks_but_reports_site_attrs():
    rows = [_row("wifi-admin", {"wifi_vlan": 100, "wifi_vlan_bravo": 5, "wifi_sites": "zulu"})]
    (admin, *_) = group_views(rows, sync_settings(**SETTINGS), ["default"], {})
    assert admin.problems == []
    assert admin.has_site_attrs is True
    assert (admin.sites, admin.site_vlans) == (None, {})


async def test_single_site_banner_for_unknown_site_vlan_only(web_settings, session):
    admin_group = web_settings.admin_groups[0]
    session.add(
        WifiGroup(
            name=admin_group,
            attributes={"wifi_vlan": 100, "wifi_vlan_bravo": 120},
            synced_at=NOW,
        )
    )
    admin = await make_user(session, groups=(admin_group,))
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        page = await c.get("/admin/network")
    assert escape(page_translator()("network.site_attrs_ignored")) in page.text
