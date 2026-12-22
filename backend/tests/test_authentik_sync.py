import datetime as dt
import logging

import httpx
import pytest
from sqlalchemy import select

from mazeid.config import Settings
from mazeid.models import Device, User
from mazeid.radius import decide
from mazeid.services.authentik_sync import (
    resolve_allowed_sites,
    resolve_group_vlan,
    resolve_max_devices,
    resolve_site_vlans,
    sync_once,
    sync_user,
)
from tests.factories import POLICY, SAMPLE, make_user, sample

TOKEN = "s3cret-token-value"
SITES = ["alpha", "bravo"]


def sync_settings(**kw) -> Settings:
    return Settings(
        **{
            **SAMPLE,
            "env": "dev",
            "authentik_url": "https://auth.example.test",
            "authentik_token": TOKEN,
            **kw,
        }
    )


async def _user(session, **kw):
    """A DB user whose sub matches the authentik uid that ak_user() gives the same username."""
    kw.setdefault("sub", f"sub-{kw['username']}")
    return await make_user(session, **kw)


def ak_user(username, *, active=True, attrs=None, groups=(), uid=None):
    return {
        "pk": 7,
        "uid": uid or f"sub-{username}",
        "username": username,
        "is_active": active,
        "attributes": attrs or {},
        "groups_obj": [{"name": n, "attributes": a} for n, a in groups],
    }


class Fake:
    """Fake authentik API; records requests."""

    def __init__(self, users=(), status=200, group_attrs=None):
        self.users = {u["username"]: u for u in users}
        self.status = status
        self.group_attrs = group_attrs or {}
        self.requests: list[httpx.Request] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        assert request.headers["authorization"] == f"Bearer {TOKEN}"
        if self.status != 200:
            return httpx.Response(self.status, text="boom " + TOKEN)
        q = request.url.params
        if request.url.path == "/api/v3/core/users/":
            assert q.get("include_groups") == "true"
            u = self.users.get(q["username"])
            return httpx.Response(200, json={"results": [u] if u else []})
        if request.url.path == "/api/v3/core/groups/":
            name = q["name"]
            attrs = self.group_attrs.get(name, {})
            return httpx.Response(200, json={"results": [{"name": name, "attributes": attrs}]})
        return httpx.Response(404)

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=httpx.MockTransport(self.handler),
            base_url="https://auth.example.test",
            headers={"authorization": f"Bearer {TOKEN}"},
        )


async def _sync(session, fake, username):
    async with fake.client() as c:
        return await sync_user(session, c, sync_settings(), username, SITES)


def test_max_devices_resolution(caplog):
    caplog.set_level(logging.WARNING)
    assert (
        resolve_max_devices(
            {"wifi_max_devices": 5}, [{"wifi_max_devices": 2}, {"wifi_max_devices": 8}], sample()
        )
        == 5
    )
    assert (
        resolve_max_devices({}, [{"wifi_max_devices": 2}, {"wifi_max_devices": 8}], sample()) == 8
    )
    assert resolve_max_devices({}, [{}, {}], sample()) is None
    assert resolve_max_devices({}, [], sample()) is None
    assert resolve_max_devices({"wifi_max_devices": "4"}, [], sample()) == 4
    assert resolve_max_devices({"wifi_max_devices": 0}, [{"wifi_max_devices": 8}], sample()) == 0
    # "unlimited" (any case) is -1 and beats every number among the groups; the user's own
    # value wins.
    unl = [{"wifi_max_devices": 8}, {"wifi_max_devices": " Unlimited "}]
    assert resolve_max_devices({}, unl, sample()) == -1
    assert resolve_max_devices({"wifi_max_devices": 2}, unl, sample()) == 2
    assert resolve_max_devices({"wifi_max_devices": "unlimited"}, [], sample()) == -1
    assert not caplog.records
    # invalid user value -> ignored (falls to groups), with a warning
    assert (
        resolve_max_devices({"wifi_max_devices": "many"}, [{"wifi_max_devices": 3}], sample()) == 3
    )
    assert resolve_max_devices({"wifi_max_devices": -1}, [], sample()) is None
    assert resolve_max_devices({"wifi_max_devices": True}, [], sample()) is None
    assert resolve_max_devices({"wifi_max_devices": 2.5}, [], sample()) is None
    assert (
        resolve_max_devices({}, [{"wifi_max_devices": -4}, {"wifi_max_devices": 6}], sample()) == 6
    )
    assert len([r for r in caplog.records if r.levelno == logging.WARNING]) == 5


def test_group_vlan_priority_and_validation():
    g = {
        "wifi-admin": {"wifi_vlan": "100"},
        "family": {"wifi_vlan": 80},
        "wifi-guest": {"wifi_vlan": "107"},
        "other": {"wifi_vlan": "5"},
    }
    assert resolve_group_vlan(g, sample()) == 100
    assert resolve_group_vlan({k: v for k, v in g.items() if k != "wifi-admin"}, sample()) == 80
    assert resolve_group_vlan({"other": {"wifi_vlan": "5"}}, sample()) is None
    assert resolve_group_vlan({"family": {}}, sample()) is None
    assert (
        resolve_group_vlan(
            {"family": {"wifi_vlan": "x"}, "wifi-guest": {"wifi_vlan": 107}}, sample()
        )
        == 107
    )
    assert resolve_group_vlan({"family": {"wifi_vlan": True}}, sample()) is None
    assert resolve_group_vlan({"family": {"wifi_vlan": 5000}}, sample()) is None


async def test_sync_sets_fields(session):
    u = await _user(session, groups=["family"], username="ann")
    fake = Fake(
        [
            ak_user(
                "ann",
                groups=[
                    ("family", {"wifi_vlan": "80", "wifi_max_devices": 8}),
                    ("wifi-guest", {"wifi_vlan": "107", "wifi_max_devices": 2}),
                    ("unrelated", {"wifi_vlan": "9", "wifi_max_devices": 99}),
                ],
            )
        ]
    )
    res = await _sync(session, fake, "ann")
    assert (res.updated, res.failed) == (1, False)
    await session.refresh(u)
    assert u.is_active and u.group_vlan == 80 and u.max_devices == 8
    assert u.groups == ["family", "wifi-guest", "unrelated"]
    assert u.last_sync_ok_at is not None


async def test_user_attr_beats_groups(session):
    u = await _user(session, username="bob")
    fake = Fake(
        [
            ak_user(
                "bob", attrs={"wifi_max_devices": 5}, groups=[("family", {"wifi_max_devices": 8})]
            )
        ]
    )
    await _sync(session, fake, "bob")
    await session.refresh(u)
    assert u.max_devices == 5


async def test_deactivated_user(session):
    u = await _user(session, username="cid")
    await _sync(session, Fake([ak_user("cid", active=False, groups=[("family", {})])]), "cid")
    await session.refresh(u)
    assert u.is_active is False
    assert u.last_sync_ok_at is not None


async def test_user_deleted_in_authentik_is_inactive_not_deleted(session):
    u = await _user(session, username="dan")
    res = await _sync(session, Fake([]), "dan")
    assert (res.updated, res.failed) == (1, False)
    row = (await session.execute(select(User).where(User.username == "dan"))).scalar_one()
    assert row.is_active is False and row.last_sync_ok_at is not None
    assert u.id == row.id


async def test_group_change_updates_vlan_and_groups(session):
    u = await _user(session, groups=["family"], username="eve", group_vlan=80)
    fake = Fake([ak_user("eve", groups=[("wifi-guest", {"wifi_vlan": "107"})])])
    await _sync(session, fake, "eve")
    await session.refresh(u)
    assert u.group_vlan == 107 and u.groups == ["wifi-guest"]


async def test_removed_from_all_wifi_groups(session):
    u = await _user(session, groups=["family"], username="fay", group_vlan=80, max_devices=8)
    fake = Fake([ak_user("fay", groups=[("unrelated", {"wifi_vlan": "9"})])])
    await _sync(session, fake, "fay")
    await session.refresh(u)
    assert u.groups == ["unrelated"] and u.group_vlan is None and u.max_devices is None
    now = dt.datetime.now(dt.UTC)
    dev = Device(revoked_at=None, not_after=now + dt.timedelta(days=1), vlan_override=None)
    assert decide(dev, u, now, POLICY, "default", {}).reason == "no_wifi_group"


async def test_group_attributes_fallback_to_groups_endpoint(session):
    u = await _user(session, username="gus")
    obj = ak_user("gus")
    obj["groups_obj"] = [{"name": "family"}]  # no attributes key
    fake = Fake([obj], group_attrs={"family": {"wifi_vlan": "80", "wifi_max_devices": 6}})
    await _sync(session, fake, "gus")
    await session.refresh(u)
    assert u.group_vlan == 80 and u.max_devices == 6
    assert any(r.url.path == "/api/v3/core/groups/" for r in fake.requests)


@pytest.mark.parametrize("status", [500, 503])
async def test_authentik_error_changes_nothing(session, status, caplog):
    caplog.set_level(logging.DEBUG)
    u = await _user(session, groups=["family"], username="hal", group_vlan=80, max_devices=4)
    await session.commit()
    res = await _sync(session, Fake(status=status), "hal")
    assert (res.updated, res.failed) == (0, True)
    await session.refresh(u)
    assert u.is_active and u.group_vlan == 80 and u.max_devices == 4
    assert u.groups == ["family"] and u.last_sync_ok_at is None
    assert TOKEN not in caplog.text and "boom" not in caplog.text


async def test_timeout_changes_nothing(session):
    u = await _user(session, username="ivy")
    await session.commit()

    def boom(request):
        raise httpx.ConnectTimeout("t")

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(boom), base_url="https://a.test"
    ) as c:
        res = await sync_user(session, c, sync_settings(), "ivy", SITES)
    assert res.failed and res.updated == 0
    await session.refresh(u)
    assert u.last_sync_ok_at is None


async def test_sync_once_isolates_failures(session):
    a = await _user(session, username="u-a")
    b = await _user(session, username="u-b")
    c_ = await _user(session, username="u-c")
    await session.commit()
    fake = Fake(
        [
            ak_user("u-a", groups=[("family", {"wifi_vlan": "80"})]),
            ak_user("u-c", groups=[("family", {"wifi_vlan": "80"})]),
        ]
    )
    inner = fake.handler

    def handler(request):
        if request.url.params.get("username") == "u-b":
            return httpx.Response(500)
        return inner(request)

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        base_url="https://a.test",
        headers={"authorization": f"Bearer {TOKEN}"},
    ) as c:
        res = await sync_once(session, c, sync_settings(), SITES)
    assert res.failed is True and res.updated == 2
    for u in (a, b, c_):
        await session.refresh(u)
    assert a.last_sync_ok_at and c_.last_sync_ok_at and b.last_sync_ok_at is None


async def test_sync_once_no_users(session):
    res = await sync_once(session, Fake().client(), sync_settings(), SITES)
    assert (res.updated, res.failed) == (0, False)


async def test_unknown_username_is_not_created(session):
    res = await _sync(session, Fake([ak_user("zed")]), "zed")
    assert (res.updated, res.failed) == (0, False)
    assert (await session.execute(select(User).where(User.username == "zed"))).first() is None


def test_stale_sync_rejects():
    now = dt.datetime.now(dt.UTC)
    user = User(
        is_active=True,
        groups=["family"],
        group_vlan=100,
        last_sync_ok_at=now - dt.timedelta(hours=25),
    )
    dev = Device(revoked_at=None, not_after=now + dt.timedelta(days=1), vlan_override=None)
    assert decide(dev, user, now, POLICY, "default", {}).reason == "stale_sync"
    user.last_sync_ok_at = now - dt.timedelta(hours=23)
    assert decide(dev, user, now, POLICY, "default", {}).accept is True


async def test_login_hook_wired_when_configured(session, web_settings):
    from tests.factories import make_app

    s = Settings(
        **{
            **web_settings.model_dump(),
            "authentik_url": "https://auth.example.test",
            "authentik_token": TOKEN,
        }
    )
    app = make_app(s, session)
    assert app.state.on_login is not None
    assert make_app(web_settings, session).state.on_login is None


# ---- binding by subject (uid), payload validation ----------------------------------


async def test_same_username_different_uid_is_not_found(session):
    """Someone else now holds the username in authentik: our user is inactive, nothing restored."""
    u = await _user(session, groups=["unrelated"], username="jon", group_vlan=None)
    await session.commit()
    impostor = ak_user("jon", uid="someone-else", groups=[("wifi-admin", {"wifi_vlan": "100"})])
    res = await _sync(session, Fake([impostor]), "jon")
    assert (res.updated, res.failed) == (1, False)
    await session.refresh(u)
    assert u.is_active is False
    assert u.groups == ["unrelated"] and u.group_vlan is None and u.max_devices is None


async def test_matching_uid_syncs_normally(session):
    u = await _user(session, username="kim", sub="uid-kim-1234")
    remote = ak_user("kim", uid="uid-kim-1234", groups=[("family", {"wifi_vlan": "80"})])
    res = await _sync(session, Fake([remote]), "kim")
    assert (res.updated, res.failed) == (1, False)
    await session.refresh(u)
    assert u.is_active and u.groups == ["family"] and u.group_vlan == 80


_DROP = object()  # marks a key to remove from the payload


def _mutated(username, **changes):
    obj = ak_user(username, groups=[("family", {"wifi_vlan": "80"})])
    for k, v in changes.items():
        if v is _DROP:
            del obj[k]
        else:
            obj[k] = v
    return obj


@pytest.mark.parametrize(
    "changes",
    [
        {"uid": _DROP},
        {"uid": None},
        {"uid": 42},
        {"groups_obj": _DROP},
        {"groups_obj": None},
        {"groups_obj": "family"},
        {"groups_obj": {"name": "family"}},
        {"attributes": None},
        {"attributes": ["wifi_max_devices"]},
        {"attributes": "x"},
    ],
    ids=lambda c: ",".join(f"{k}={'absent' if v is _DROP else v!r}" for k, v in c.items()),
)
async def test_bad_payload_changes_nothing(session, changes):
    u = await _user(session, groups=["family"], username="lea", group_vlan=80, max_devices=4)
    await session.commit()
    res = await _sync(session, Fake([_mutated("lea", **changes)]), "lea")
    assert (res.updated, res.failed) == (0, True)
    await session.refresh(u)
    assert u.is_active and u.groups == ["family"] and u.group_vlan == 80 and u.max_devices == 4
    assert u.last_sync_ok_at is None


async def test_empty_group_list_and_absent_attributes_are_valid(session):
    u = await _user(session, groups=["family"], username="max", group_vlan=80)
    res = await _sync(session, Fake([_mutated("max", groups_obj=[], attributes=_DROP)]), "max")
    assert (res.updated, res.failed) == (1, False)
    await session.refresh(u)
    assert u.groups == [] and u.group_vlan is None and u.last_sync_ok_at is not None


def _groups_endpoint_empty(fake):
    inner = fake.handler

    def handler(request):
        if request.url.path == "/api/v3/core/groups/":
            return httpx.Response(200, json={"results": []})
        return inner(request)

    return httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        base_url="https://auth.example.test",
        headers={"authorization": f"Bearer {TOKEN}"},
    )


async def test_unresolvable_wifi_group_attributes_change_nothing(session):
    u = await _user(session, groups=["family"], username="ned", group_vlan=80)
    await session.commit()
    obj = ak_user("ned")
    obj["groups_obj"] = [{"name": "family"}]  # no attributes, and the fallback finds nothing
    async with _groups_endpoint_empty(Fake([obj])) as c:
        res = await sync_user(session, c, sync_settings(), "ned", SITES)
    assert (res.updated, res.failed) == (0, True)
    await session.refresh(u)
    assert u.group_vlan == 80 and u.groups == ["family"] and u.last_sync_ok_at is None


async def test_non_wifi_group_without_attributes_is_fine(session):
    u = await _user(session, username="oli")
    obj = ak_user("oli", groups=[("family", {"wifi_vlan": "80"})])
    obj["groups_obj"].append({"name": "unrelated"})
    async with _groups_endpoint_empty(Fake([obj])) as c:
        res = await sync_user(session, c, sync_settings(), "oli", SITES)
    assert (res.updated, res.failed) == (1, False)
    await session.refresh(u)
    assert u.groups == ["family", "unrelated"] and u.group_vlan == 80


async def test_r10_every_user_not_found_changes_nothing(session):
    users = [
        await _user(session, groups=["family"], username=n, group_vlan=80) for n in ("p1", "p2")
    ]
    await session.commit()
    async with Fake([]).client() as c:
        res = await sync_once(session, c, sync_settings(), SITES)
    assert (res.updated, res.failed) == (0, True)
    for u in users:
        await session.refresh(u)
        assert u.is_active and u.groups == ["family"] and u.last_sync_ok_at is None


async def test_r10_uid_mismatch_counts_as_not_found(session):
    u = await _user(session, groups=["family"], username="q1", group_vlan=80)
    await session.commit()
    async with Fake([ak_user("q1", uid="other")]).client() as c:
        res = await sync_once(session, c, sync_settings(), SITES)
    assert (res.updated, res.failed) == (0, True)
    await session.refresh(u)
    assert u.is_active and u.last_sync_ok_at is None


async def test_r10_not_found_plus_errors_changes_nothing(session):
    """Mixed cycle with no user found (some not-found, some errors): also discarded."""
    a = await _user(session, username="r1")
    b = await _user(session, username="r2")
    await session.commit()
    inner = Fake([]).handler

    def handler(request):
        if request.url.params.get("username") == "r2":
            return httpx.Response(500)
        return inner(request)

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        base_url="https://a.test",
        headers={"authorization": f"Bearer {TOKEN}"},
    ) as c:
        res = await sync_once(session, c, sync_settings(), SITES)
    assert (res.updated, res.failed) == (0, True)
    for u in (a, b):
        await session.refresh(u)
        assert u.is_active and u.last_sync_ok_at is None


async def test_r10_some_found_deactivates_the_missing(session):
    a = await _user(session, username="s1")
    b = await _user(session, username="s2")
    c_ = await _user(session, username="s3")
    await session.commit()
    fake = Fake(
        [
            ak_user("s1", groups=[("family", {"wifi_vlan": "80"})]),
            ak_user("s3", uid="not-s3", groups=[("family", {"wifi_vlan": "80"})]),
        ]
    )
    async with fake.client() as c:
        res = await sync_once(session, c, sync_settings(), SITES)
    assert (res.updated, res.failed) == (3, False)
    for u in (a, b, c_):
        await session.refresh(u)
    assert a.is_active and a.group_vlan == 80
    assert b.is_active is False and b.last_sync_ok_at is not None
    assert c_.is_active is False and c_.group_vlan is None


async def test_sync_stores_full_name(session):
    u = await _user(session, groups=["family"], username="ann")
    remote = ak_user("ann", groups=[("family", {})])
    remote["name"] = "  Anna Rossi "
    res = await _sync(session, Fake([remote]), "ann")
    assert res.updated == 1
    await session.refresh(u)
    assert u.display_name == "Anna Rossi" and u.first_name == "Anna"


def test_allowed_sites_absent_is_all():
    assert resolve_allowed_sites({}, [{}, {"wifi_vlan": 5}], SITES) is None
    assert resolve_allowed_sites({}, [], SITES) is None


def test_allowed_sites_user_beats_groups_and_union():
    assert resolve_allowed_sites({"wifi_sites": ["bravo"]}, [{"wifi_sites": ["alpha"]}], SITES) == [
        "bravo"
    ]
    groups = [{"wifi_sites": ["bravo"]}, {"wifi_sites": "alpha"}, {}]
    assert resolve_allowed_sites({}, groups, SITES) == ["alpha", "bravo"]


def test_allowed_sites_formats_and_normalisation():
    assert resolve_allowed_sites({"wifi_sites": " Alpha , BRAVO "}, [], SITES) == [
        "alpha",
        "bravo",
    ]
    assert resolve_allowed_sites({"wifi_sites": ["Bravo", "bravo"]}, [], SITES) == ["bravo"]


def test_allowed_sites_unknown_dropped_with_warning(caplog):
    caplog.set_level(logging.WARNING)
    assert resolve_allowed_sites({"wifi_sites": "bravo,secret-site"}, [], SITES) == ["bravo"]
    assert "unknown site" in caplog.text and "secret-site" not in caplog.text


def test_allowed_sites_present_but_all_dropped_is_empty():
    assert resolve_allowed_sites({"wifi_sites": "nope"}, [], SITES) == []
    assert resolve_allowed_sites({}, [{"wifi_sites": ["nope"]}], SITES) == []
    assert resolve_allowed_sites({"wifi_sites": 5}, [], SITES) == []


def test_site_vlans_priority_and_validation():
    g = {
        "family": {"wifi_vlan_bravo": "70", "wifi_vlan_alpha": 5000},
        "wifi-admin": {"wifi_vlan_bravo": "99", "wifi_vlan_alpha": "100"},
        "other": {"wifi_vlan_bravo": "1"},
    }
    s = sample()
    # wifi-admin outranks family; family's invalid alpha value would be skipped anyway
    assert resolve_site_vlans(g, {}, s, SITES) == {"bravo": 99, "alpha": 100}
    del g["wifi-admin"]
    assert resolve_site_vlans(g, {}, s, SITES) == {"bravo": 70}  # family alpha 5000 invalid
    assert resolve_site_vlans({"family": {"wifi_vlan_bravo": "70"}}, {}, s, SITES) == {"bravo": 70}
    assert resolve_site_vlans({"family": {"wifi_vlan_bravo": 0}}, {}, s, SITES) == {}
    assert resolve_site_vlans({"family": {"wifi_vlan_bravo": True}}, {}, s, SITES) == {}
    assert resolve_site_vlans({"family": {"wifi_vlan_nowhere": 7}}, {}, s, SITES) == {}


def test_site_vlans_user_wins_invalid_user_falls_back():
    g = {"family": {"wifi_vlan_bravo": "70"}}
    s = sample()
    assert resolve_site_vlans(g, {"wifi_vlan_bravo": 88}, s, SITES) == {"bravo": 88}
    assert resolve_site_vlans(g, {"wifi_vlan_bravo": 9999}, s, SITES) == {"bravo": 70}


async def test_sync_stores_sites_and_site_vlans(session):
    u = await _user(session, username="sia")
    fake = Fake(
        [
            ak_user(
                "sia",
                attrs={"wifi_vlan_alpha": 12},
                groups=[("family", {"wifi_sites": "alpha", "wifi_vlan_bravo": "70"})],
            )
        ]
    )
    async with fake.client() as c:
        s = sync_settings(default_site="alpha")
        await sync_user(session, c, s, "sia", SITES)
    await session.refresh(u)
    assert u.allowed_sites == ["alpha"]
    assert u.site_vlans == {"alpha": 12, "bravo": 70}


async def test_sync_never_rereads_the_sites_file(session, tmp_path):
    """The names given to the sync are the startup ones: a changed or broken file is ignored."""
    f = tmp_path / "sites.json"
    f.write_text("[]")  # would raise in load_sites
    s = sync_settings(sites_file=str(f))
    u = await _user(session, username="sfa")
    fake = Fake([ak_user("sfa", groups=[("family", {"wifi_sites": "bravo"})])])
    async with fake.client() as c:
        res = await sync_user(session, c, s, "sfa", SITES)
        assert res.updated == 1 and not res.failed
        f.write_text("not json")
        res = await sync_once(session, c, s, SITES)
    assert res.updated == 1 and not res.failed
    await session.refresh(u)
    assert u.allowed_sites == ["bravo"]


async def test_single_site_ignores_site_attributes_silently(session, caplog):
    caplog.set_level(logging.WARNING)
    u = await _user(session, username="solo")
    fake = Fake(
        [
            ak_user(
                "solo",
                attrs={"wifi_vlan_alpha": 12, "wifi_sites": "nowhere"},
                groups=[("family", {"wifi_sites": "bravo,secret", "wifi_vlan_bravo": "70"})],
            )
        ]
    )
    async with fake.client() as c:
        res = await sync_user(session, c, sync_settings(), "solo", ["alpha"])
        assert res.updated == 1
        res = await sync_once(session, c, sync_settings(), ["alpha"])
    assert res.updated == 1
    await session.refresh(u)
    assert u.allowed_sites is None and u.site_vlans == {}
    assert "wifi_sites" not in caplog.text


async def test_sync_keeps_a_safe_avatar_url_and_drops_generated_or_foreign_ones(session):
    u = await _user(session, groups=["family"], username="ann")
    cases = [
        (
            "https://secure.gravatar.com/avatar/abc?s=158",
            "https://secure.gravatar.com/avatar/abc?s=158",
        ),
        (
            "https://auth.example.test/media/public/ann.png",
            "https://auth.example.test/media/public/ann.png",
        ),
        ("data:image/svg+xml;base64,PHN2Zz4=", None),  # authentik's generated initials
        ("https://evil.example/x.png", None),
        (None, None),
    ]
    for remote, kept in cases:
        user = ak_user("ann", groups=[("family", {})])
        user["avatar"] = remote
        res = await _sync(session, Fake([user]), "ann")
        assert not res.failed
        await session.refresh(u)
        assert u.avatar_url == kept, remote
