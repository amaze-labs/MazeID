"""Admin: create a device for another person (download / link), the authentik candidate list and
the portal user created on the fly (bound to its authentik `sub`)."""

import datetime as dt
import html
import re
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from sqlalchemy import func, select

from mazeid.models import AuditLog, Device, InstallLink, Platform, User
from mazeid.services.authentik_sync import (
    Candidate,
    SyncError,
    ensure_user,
    list_wifi_candidates,
)
from mazeid.services.devices import device_cap
from tests.factories import CSRF, auth_client, make_app, make_client
from tests.factories import make_user as _make_user
from tests.test_auth import _claims, _patch_token

ADMIN = ("wifi-admin",)
TOKEN = "s3cret-token-value"
URL_RE = re.compile(r'id="install-url"[^>]*value="([^"]+)"')


async def make_user(session, **kw):
    """Portal users here are already synced unless a test says otherwise (last_sync_ok_at=None):
    an owner that was never synced is synced again before anything is created for it."""
    kw.setdefault("last_sync_ok_at", dt.datetime.now(dt.UTC))
    return await _make_user(session, **kw)


def _form(**kw) -> dict:
    return {"csrf_token": CSRF, **kw}


def ak(username, *, name=None, active=True, groups=("family",), attrs=None, email=None):
    return {
        "pk": 1,
        "uid": f"sub-{username}",
        "username": username,
        "name": name if name is not None else username.title(),
        "email": email if email is not None else f"{username}@x.test",
        "is_active": active,
        "attributes": attrs or {},
        "groups_obj": [{"name": g} for g in groups],
    }


class FakeAuthentik:
    """Fake read-only authentik: honours `groups_by_name`, `is_active`, `username`, paging."""

    def __init__(self, users, group_attrs=None, ignore_filters=False, status=200):
        self.users = users
        self.group_attrs = group_attrs or {}
        self.ignore_filters = ignore_filters
        self.status = status
        self.fail_username = False  # the per-user sync read fails, the candidate list works
        self.requests: list[httpx.Request] = []

    def _with_attrs(self, u):
        u = dict(u)
        u["groups_obj"] = [
            {"name": g["name"], "attributes": self.group_attrs.get(g["name"], {})}
            for g in u["groups_obj"]
        ]
        return u

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        assert request.headers["authorization"] == f"Bearer {TOKEN}"
        if self.status != 200:
            return httpx.Response(self.status, text="boom " + TOKEN)
        q = request.url.params
        assert request.url.path == "/api/v3/core/users/"
        if "username" in q:
            if self.fail_username:
                return httpx.Response(500, text="boom " + TOKEN)
            found = [u for u in self.users if u["username"] == q["username"]]
        elif self.ignore_filters:
            found = list(self.users)
        else:
            found = [
                u
                for u in self.users
                if q["groups_by_name"] in [g["name"] for g in u["groups_obj"]]
                and (q.get("is_active") != "true" or u["is_active"])
            ]
        size = int(q.get("page_size", "100"))
        page = int(q.get("page", "1"))
        chunk = found[(page - 1) * size : page * size]
        return httpx.Response(200, json={"results": [self._with_attrs(u) for u in chunk]})

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=httpx.MockTransport(self.handler),
            base_url="https://auth.example.test",
            headers={"authorization": f"Bearer {TOKEN}"},
        )


def people() -> list[dict]:
    return [
        ak("zoe", name="Zoe Verdi", groups=("family",)),
        ak("anna", name="Anna Rossi", groups=("family", "wifi-guest")),
        ak("ghost", name="Ghost", active=False, groups=("family",)),
        ak("outsider", name="Outsider", groups=("other-group",)),
        ak("boss", name="Boris Admin", groups=("wifi-admin",)),
    ]


def app_with(settings, session, fake):
    app = make_app(settings, session)
    app.state.authentik_client = fake.client() if fake is not None else None
    return app


async def _audit(session, action):
    rows = await session.execute(
        select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id)
    )
    return list(rows.scalars())


async def _device_count(session) -> int:
    return (await session.execute(select(func.count(Device.id)))).scalar_one()


@pytest.fixture
def settings(web_settings):
    return web_settings


# ---- candidates --------------------------------------------------------------------------------


async def test_candidates_only_active_users_in_access_groups_sorted(settings):
    async with FakeAuthentik(people()).client() as c:
        found = await list_wifi_candidates(c, settings)
    assert [c.username for c in found] == ["anna", "boss", "zoe"]  # by display name
    assert found[0] == Candidate(
        "anna", "Anna Rossi", "sub-anna", "anna@x.test", ("family", "wifi-guest")
    )


async def test_candidates_distrust_a_payload_that_ignores_the_filters(settings):
    fake = FakeAuthentik(people(), ignore_filters=True)
    async with fake.client() as c:
        found = await list_wifi_candidates(c, settings)
    assert [c.username for c in found] == ["anna", "boss", "zoe"]


async def test_candidates_paginate(settings):
    many = [ak(f"u{i:03d}", name=f"User {i:03d}") for i in range(230)]
    async with FakeAuthentik(many).client() as c:
        found = await list_wifi_candidates(c, settings)
    assert len(found) == 230


async def test_candidates_error_is_a_sync_error_without_content(settings):
    async with FakeAuthentik(people(), status=500).client() as c:
        with pytest.raises(SyncError) as exc:
            await list_wifi_candidates(c, settings)
    assert TOKEN not in str(exc.value) and "boom" not in str(exc.value)


# ---- access ------------------------------------------------------------------------------------


@pytest.mark.parametrize("groups", [("family",), ("wifi-guest",), ()])
async def test_non_admin_forbidden(settings, session, groups):
    user = await make_user(session, groups=groups)
    await session.commit()
    async with auth_client(settings, session, user, app_with(settings, session, None)) as c:
        assert (await c.get("/admin/devices/new")).status_code == 403
        r = await c.post(
            "/admin/devices/new",
            data=_form(owner=user.sub, name="X", platform="android", mode="download"),
        )
        assert r.status_code == 403
    assert await _device_count(session) == 0


async def test_csrf_required(settings, session):
    admin = await make_user(session, groups=ADMIN)
    await session.commit()
    async with auth_client(settings, session, admin) as c:
        r = await c.post(
            "/admin/devices/new",
            data={"owner": admin.sub, "name": "X", "platform": "android", "mode": "download"},
        )
    assert r.status_code == 403


# ---- the form ----------------------------------------------------------------------------------


async def test_form_lists_candidates(settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    await session.commit()
    app = app_with(settings, session, FakeAuthentik(people()))
    async with auth_client(settings, session, admin, app) as c:
        r = await c.get("/admin/devices/new")
    assert r.status_code == 200
    body = r.text
    assert "Crea un dispositivo per un&#39;altra persona" in body
    names = re.findall(r'<option value="(sub-[a-z]+)"', body)
    assert names == ["sub-anna", "sub-boss", "sub-zoe"]
    assert "Ghost" not in body and "Outsider" not in body
    assert "authentik non risponde" not in body
    assert 'name="mode"' in body and 'value="download"' in body and 'value="link"' in body


async def test_form_authentik_down_falls_back_to_portal_users(settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    mario = await make_user(session, username="mario", display_name="Mario Bianchi")
    await make_user(session, username="gone", is_active=False)
    await make_user(session, username="nogroup", groups=())
    await session.commit()
    app = app_with(settings, session, FakeAuthentik(people(), status=503))
    async with auth_client(settings, session, admin, app) as c:
        r = await c.get("/admin/devices/new")
    assert r.status_code == 200
    assert "authentik non risponde" in r.text
    assert f'value="{mario.sub}"' in r.text and "Mario Bianchi (mario)" in r.text
    assert "gone" not in r.text and "nogroup" not in r.text
    assert TOKEN not in r.text


async def test_form_without_authentik_configured(settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    await session.commit()
    async with auth_client(settings, session, admin, app_with(settings, session, None)) as c:
        r = await c.get("/admin/devices/new")
    assert r.status_code == 200 and "authentik non risponde" in r.text


async def test_form_in_english(settings, session):
    en = settings.model_copy(update={"language": "en"})
    admin = await make_user(session, groups=ADMIN)
    await session.commit()
    app = app_with(en, session, FakeAuthentik(people()))
    async with auth_client(en, session, admin, app) as c:
        r = await c.get("/admin/devices/new")
    assert "Create a device for someone else" in r.text
    assert "Download now" in r.text and "Create a link" in r.text


# ---- download ----------------------------------------------------------------------------------


async def test_download_for_an_existing_portal_user(settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    mario = await make_user(session, username="mario", group_vlan=107, max_devices=5)
    await session.commit()
    app = app_with(settings, session, FakeAuthentik(people()))
    async with auth_client(settings, session, admin, app) as c:
        r = await c.post(
            "/admin/devices/new",
            data=_form(owner=mario.sub, name="Pixel di Mario", platform="apple", mode="download"),
        )
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/x-apple-aspen-config"  # like /devices
    assert r.headers["cache-control"] == "no-store"
    device = (await session.execute(select(Device))).scalar_one()
    assert device.owner_id == mario.id and device.name == "Pixel di Mario"
    assert device.vlan_override is None  # the VLAN is the owner's, not the admin's
    (row,) = await _audit(session, "device.create")
    assert row.actor_id == admin.id and row.detail["owner"] == str(mario.id)


async def test_download_android_page_is_the_normal_bundle(settings, session):
    admin = await make_user(session, groups=ADMIN)
    mario = await make_user(session, username="mario")
    await session.commit()
    app = app_with(settings, session, None)
    async with auth_client(settings, session, admin, app) as c:
        r = await c.post(
            "/admin/devices/new",
            data=_form(owner=mario.sub, name="Tablet", platform="android", mode="download"),
        )
    assert r.status_code == 200 and "text/html" in r.headers["content-type"]
    assert r.headers["cache-control"] == "no-store"
    assert "data:application/x-pkcs12" in r.text or "p12" in r.text.lower()


async def test_owner_cap_applies_not_admins(settings, session):
    admin = await make_user(session, groups=ADMIN)
    mario = await make_user(session, username="mario", max_devices=1)
    await session.commit()
    assert device_cap(admin, settings) > 1
    app = app_with(settings, session, None)
    async with auth_client(settings, session, admin, app) as c:
        ok = await c.post(
            "/admin/devices/new",
            data=_form(owner=mario.sub, name="Uno", platform="android", mode="download"),
        )
        full = await c.post(
            "/admin/devices/new",
            data=_form(owner=mario.sub, name="Due", platform="android", mode="download"),
        )
    assert ok.status_code == 200
    assert full.status_code == 409
    assert "limite di 1" in full.text
    assert await _device_count(session) == 1


async def test_owner_cert_days_apply(settings, session):
    short = settings.model_copy(update={"user_cert_days": 30, "admin_cert_days": 200})
    admin = await make_user(session, groups=ADMIN)
    mario = await make_user(session, username="mario")
    await session.commit()
    async with auth_client(short, session, admin, app_with(short, session, None)) as c:
        for owner, name in ((mario, "Mario"), (admin, "Mio")):
            r = await c.post(
                "/admin/devices/new",
                data=_form(owner=owner.sub, name=name, platform="android", mode="download"),
            )
            assert r.status_code == 200
    now = dt.datetime.now(dt.UTC)
    by_name = {d.name: d for d in (await session.execute(select(Device))).scalars()}
    assert abs(by_name["Mario"].not_after - (now + dt.timedelta(days=30))) < dt.timedelta(days=1)
    assert abs(by_name["Mio"].not_after - (now + dt.timedelta(days=200))) < dt.timedelta(days=1)


async def test_validation_errors_keep_the_form(settings, session):
    admin = await make_user(session, groups=ADMIN)
    mario = await make_user(session, username="mario")
    await session.commit()
    app = app_with(settings, session, None)
    async with auth_client(settings, session, admin, app) as c:
        cases = [
            (dict(owner=mario.sub, name="", platform="android", mode="download"), "1 a 40"),
            (dict(owner=mario.sub, name="X", platform="", mode="download"), "tipo di dispositivo"),
            (dict(owner=mario.sub, name="X", platform="android", mode="zip"), "scaricare ora"),
            (dict(owner="", name="X", platform="android", mode="download"), "Scegli la persona"),
        ]
        for data, needle in cases:
            r = await c.post("/admin/devices/new", data=_form(**data))
            assert r.status_code in (409, 422), data
            assert needle in r.text, data
    assert await _device_count(session) == 0


async def test_owner_without_access_or_inactive_refused(settings, session):
    admin = await make_user(session, groups=ADMIN)
    gone = await make_user(session, username="gone", is_active=False)
    nogroup = await make_user(session, username="nogroup", groups=())
    await session.commit()
    app = app_with(settings, session, None)
    async with auth_client(settings, session, admin, app) as c:
        for u in (gone, nogroup):
            r = await c.post(
                "/admin/devices/new",
                data=_form(owner=u.sub, name="X", platform="android", mode="download"),
            )
            assert r.status_code == 409 and "non ha più accesso" in r.text
    assert await _device_count(session) == 0


# ---- link --------------------------------------------------------------------------------------


async def test_link_is_owned_by_the_person_and_redeemable(settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    other_admin = await make_user(session, groups=ADMIN, username="root2")
    mario = await make_user(session, username="mario")
    luigi = await make_user(session, username="luigi")
    await session.commit()
    app = app_with(settings, session, None)
    async with auth_client(settings, session, admin, app) as c:
        r = await c.post(
            "/admin/devices/new",
            data=_form(owner=mario.sub, name="TV di Mario", platform="", mode="link"),
        )
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    url = html.unescape(URL_RE.search(r.text).group(1))
    token = parse_qs(urlsplit(url).query)["t"][0]
    link = (await session.execute(select(InstallLink))).scalar_one()
    assert link.owner_id == mario.id and link.created_by == admin.id
    assert link.name == "TV di Mario" and link.platform is None
    (row,) = await _audit(session, "install_link.create")
    assert row.actor_id == admin.id
    assert await _device_count(session) == 0

    for user, status in ((mario, 200), (other_admin, 200), (luigi, 403)):
        async with auth_client(settings, session, user) as c:
            assert (await c.get(f"/install?t={token}")).status_code == status, user.username
    async with auth_client(settings, session, mario) as c:
        done = await c.post("/install", data=_form(t=token, platform=Platform.android.value))
    assert done.status_code == 200
    device = (await session.execute(select(Device))).scalar_one()
    assert device.owner_id == mario.id


async def test_link_with_platform_and_cap(settings, session):
    admin = await make_user(session, groups=ADMIN)
    mario = await make_user(session, username="mario", max_devices=0)
    await session.commit()
    app = app_with(settings, session, None)
    async with auth_client(settings, session, admin, app) as c:
        r = await c.post(
            "/admin/devices/new",
            data=_form(owner=mario.sub, name="X", platform="windows", mode="link"),
        )
    assert r.status_code == 409 and "0" in r.text
    assert (await session.execute(select(InstallLink))).first() is None


# ---- a person authentik knows and the portal does not ------------------------------------------


async def test_new_candidate_gets_a_portal_row_bound_to_its_sub(settings, session, monkeypatch):
    admin = await make_user(session, groups=ADMIN, username="root")
    await session.commit()
    fake = FakeAuthentik(
        people(),
        group_attrs={"family": {"wifi_vlan": "107", "wifi_max_devices": "4"}},
    )
    app = app_with(settings, session, fake)
    async with auth_client(settings, session, admin, app) as c:
        r = await c.post(
            "/admin/devices/new",
            data=_form(owner="sub-anna", name="iPhone di Anna", platform="apple", mode="download"),
        )
    assert r.status_code == 200
    anna = (await session.execute(select(User).where(User.username == "anna"))).scalar_one()
    assert anna.sub == "sub-anna"  # the authentik uid, what the OIDC login binds by
    assert anna.display_name == "Anna Rossi" and anna.email == "anna@x.test"
    assert set(anna.groups) == {"family", "wifi-guest"} and anna.is_active
    assert anna.group_vlan == 107 and anna.max_devices == 4  # filled by sync_user
    assert anna.last_sync_ok_at is not None
    device = (await session.execute(select(Device))).scalar_one()
    assert device.owner_id == anna.id
    (row,) = await _audit(session, "device.create")
    assert row.actor_id == admin.id

    # Anna later signs in through authentik: the same row is reused, not a second one.
    app2 = make_app(settings, session)
    _patch_token(
        monkeypatch,
        app2,
        {
            "access_token": "a",
            "id_token": "i",
            "userinfo": _claims(["family"], sub="sub-anna", username="anna"),
        },
    )
    async with make_client(app2) as c2:
        login = await c2.get("/auth/callback?code=x&state=y")
        assert login.status_code == 302 and login.headers["location"] == "/"
    count = (
        await session.execute(select(func.count(User.id)).where(User.username == "anna"))
    ).scalar_one()
    assert count == 1
    await session.refresh(anna)
    assert (
        await session.execute(select(User).where(User.sub == "sub-anna"))
    ).scalar_one().id == anna.id
    assert (await session.execute(select(Device).where(Device.owner_id == anna.id))).scalar_one()


async def test_unknown_sub_is_refused(settings, session):
    admin = await make_user(session, groups=ADMIN)
    await session.commit()
    app = app_with(settings, session, FakeAuthentik(people()))
    async with auth_client(settings, session, admin, app) as c:
        for sub in ("sub-ghost", "sub-outsider", "sub-nobody"):  # inactive, outside, unknown
            r = await c.post(
                "/admin/devices/new",
                data=_form(owner=sub, name="X", platform="android", mode="download"),
            )
            assert r.status_code == 409 and "non è tra gli utenti" in r.text, sub
    assert (await session.execute(select(User).where(User.username == "ghost"))).first() is None
    assert await _device_count(session) == 0


async def test_new_candidate_with_authentik_down_is_refused(settings, session):
    admin = await make_user(session, groups=ADMIN)
    await session.commit()
    app = app_with(settings, session, FakeAuthentik(people(), status=500))
    async with auth_client(settings, session, admin, app) as c:
        r = await c.post(
            "/admin/devices/new",
            data=_form(owner="sub-anna", name="X", platform="android", mode="download"),
        )
    assert r.status_code == 409 and "Non riesco a leggere" in r.text
    assert TOKEN not in r.text
    assert (await session.execute(select(User).where(User.username == "anna"))).first() is None


async def test_username_taken_by_another_subject_is_refused(settings, session):
    admin = await make_user(session, groups=ADMIN)
    await make_user(session, username="anna", sub="old-anna-sub")
    await session.commit()
    app = app_with(settings, session, FakeAuthentik(people()))
    async with auth_client(settings, session, admin, app) as c:
        r = await c.post(
            "/admin/devices/new",
            data=_form(owner="sub-anna", name="X", platform="android", mode="download"),
        )
    assert r.status_code == 409 and "già legato" in r.text
    assert await _device_count(session) == 0


async def test_ensure_user_returns_the_existing_row(settings, session):
    mario = await make_user(session, username="mario", sub="sub-mario")
    admin = await make_user(session, groups=ADMIN)
    await session.commit()
    fake = FakeAuthentik(people())
    cand = Candidate("whatever", "Whatever", "sub-mario")
    async with fake.client() as c:
        got = await ensure_user(session, cand, c, settings, admin, ["alpha"])
    assert got.id == mario.id and got.username == "mario"
    assert fake.requests == []  # nothing read, nothing changed


async def test_create_flow_in_english(settings, session):
    en = settings.model_copy(update={"language": "en"})
    admin = await make_user(session, groups=ADMIN)
    mario = await make_user(session, username="mario", max_devices=0)
    await session.commit()
    async with auth_client(en, session, admin, app_with(en, session, None)) as c:
        r = await c.post(
            "/admin/devices/new",
            data=_form(owner=mario.sub, name="X", platform="android", mode="download"),
        )
    assert r.status_code == 409 and "device limit" in r.text.lower()


# ---- never-synced owners, audit, races ---------------------------------------------------------


async def _post(c, sub, name="iPhone", mode="download", platform="apple"):
    return await c.post(
        "/admin/devices/new", data=_form(owner=sub, name=name, platform=platform, mode=mode)
    )


async def test_failed_sync_cannot_be_retried_past(settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    await session.commit()
    fake = FakeAuthentik(
        people(), group_attrs={"family": {"wifi_vlan": "107", "wifi_max_devices": "4"}}
    )
    fake.fail_username = True
    app = app_with(settings, session, fake)
    async with auth_client(settings, session, admin, app) as c:
        first = await _post(c, "sub-anna")
        assert first.status_code == 409 and "Non riesco a leggere" in first.text
        anna = (await session.execute(select(User).where(User.username == "anna"))).scalar_one()
        assert anna.last_sync_ok_at is None and anna.max_devices is None  # the row stayed
        for mode in ("download", "link"):  # retry, by sub: synced again, fails again, refused
            again = await _post(c, "sub-anna", mode=mode)
            assert again.status_code == 409 and "Non riesco a leggere" in again.text
        assert await _device_count(session) == 0
        assert (await session.execute(select(InstallLink))).first() is None

        fake.fail_username = False  # authentik is back: the next retry syncs, then creates
        ok = await _post(c, "sub-anna")
        assert ok.status_code == 200
    await session.refresh(anna)
    assert anna.last_sync_ok_at is not None
    assert anna.group_vlan == 107 and anna.max_devices == 4
    device = (await session.execute(select(Device))).scalar_one()
    assert device.owner_id == anna.id
    assert device_cap(anna, settings) == 4


async def test_existing_never_synced_row_is_synced_before_create(settings, session):
    admin = await make_user(session, groups=ADMIN)
    raw = await make_user(
        session, username="anna", sub="sub-anna", groups=["family"], last_sync_ok_at=None
    )
    await session.commit()
    # without authentik there is nothing to sync from: refused, not created with defaults
    async with auth_client(settings, session, admin, app_with(settings, session, None)) as c:
        r = await _post(c, raw.sub)
    assert r.status_code == 409 and "Non riesco a leggere" in r.text
    assert await _device_count(session) == 0
    fake = FakeAuthentik(people(), group_attrs={"family": {"wifi_max_devices": "2"}})
    async with auth_client(settings, session, admin, app_with(settings, session, fake)) as c:
        r = await _post(c, raw.sub)
    assert r.status_code == 200
    await session.refresh(raw)
    assert raw.max_devices == 2 and raw.last_sync_ok_at is not None


async def test_sync_that_removes_access_refuses(settings, session):
    admin = await make_user(session, groups=ADMIN)
    raw = await make_user(session, username="ghost", sub="sub-ghost", last_sync_ok_at=None)
    await session.commit()
    fake = FakeAuthentik(people())  # ghost is inactive in authentik
    async with auth_client(settings, session, admin, app_with(settings, session, fake)) as c:
        r = await _post(c, raw.sub)
    assert r.status_code == 409 and "non ha più accesso" in r.text
    assert await _device_count(session) == 0


async def test_user_create_is_audited_even_if_the_device_step_fails(settings, session):
    admin = await make_user(session, groups=ADMIN, username="root")
    await session.commit()
    fake = FakeAuthentik(people(), group_attrs={"family": {"wifi_max_devices": "0"}})
    app = app_with(settings, session, fake)
    async with auth_client(settings, session, admin, app) as c:
        r = await _post(c, "sub-anna")
    assert r.status_code == 409 and await _device_count(session) == 0  # cap 0
    anna = (await session.execute(select(User).where(User.username == "anna"))).scalar_one()
    (row,) = await _audit(session, "user.create")
    assert row.actor_id == admin.id
    assert row.target == f"user:{anna.id}"
    assert row.detail == {"username": "anna", "source": "admin"}
    # an existing user is not "created" again
    async with auth_client(settings, session, admin, app) as c:
        await _post(c, "sub-anna")
    assert len(await _audit(session, "user.create")) == 1


async def test_concurrent_create_of_the_same_candidate_uses_the_winner(settings, session):
    admin = await make_user(session, groups=ADMIN)
    winner = await make_user(
        session, username="anna", sub="sub-anna", last_sync_ok_at=dt.datetime.now(dt.UTC)
    )
    await session.commit()

    class Miss:
        def scalar_one_or_none(self):
            return None

    real, calls = session.execute, []

    async def racing(stmt, *a, **kw):
        calls.append(1)
        if len(calls) <= 2:  # the sub and username look-ups both ran before the winner committed
            return Miss()
        return await real(stmt, *a, **kw)

    session.execute = racing
    cand = Candidate("anna", "Anna Rossi", "sub-anna", None, ("family",))
    try:
        async with FakeAuthentik(people()).client() as c:
            got = await ensure_user(session, cand, c, settings, admin, ["alpha"])
    finally:
        session.execute = real
    assert got.id == winner.id
    count = (
        await session.execute(select(func.count(User.id)).where(User.sub == "sub-anna"))
    ).scalar_one()
    assert count == 1
