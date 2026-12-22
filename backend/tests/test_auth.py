import base64
import json
import time
from unittest.mock import AsyncMock
from urllib.parse import parse_qs, urlsplit

import itsdangerous
import pytest
from joserfc.errors import JoseError
from sqlalchemy import select

from mazeid.auth.roles import role_from_groups
from mazeid.models import User
from tests.factories import (
    COOKIE,
    CSRF,
    METADATA,
    POLICY,
    auth_client,
    make_app,
    make_client,
    make_user,
)


def _token(**claims) -> dict:
    """What Authlib returns once the code is exchanged and the id_token validated."""
    return {"access_token": "at", "id_token": "it", "userinfo": claims}


def _patch_token(monkeypatch, app, token):
    mock = AsyncMock(return_value=token)
    monkeypatch.setattr(app.state.oauth.authentik, "authorize_access_token", mock)
    return mock


def _claims(groups, sub="abc", username="anna"):
    return {"sub": sub, "preferred_username": username, "email": "a@x", "groups": groups}


def _session_data(response, settings) -> dict:
    raw = response.headers["set-cookie"].split(";")[0].split("=", 1)[1]
    payload = itsdangerous.TimestampSigner(settings.secret_key.get_secret_value()).unsign(raw)
    return json.loads(base64.b64decode(payload))


def test_role_from_groups():
    assert role_from_groups(["family"], POLICY) == "user"
    assert role_from_groups(["wifi-guest"], POLICY) == "user"
    assert role_from_groups(["wifi-admin"], POLICY) == "admin"
    assert role_from_groups(["family", "wifi-admin"], POLICY) == "admin"
    assert role_from_groups(["other"], POLICY) is None
    assert role_from_groups([], POLICY) is None
    assert role_from_groups(["wifi-admins", "my-family"], POLICY) is None  # no substring match
    assert role_from_groups([["family"], None, 3], POLICY) is None  # type: ignore[list-item]


@pytest.mark.parametrize(
    ("groups", "role"), [(["family"], "user"), (["wifi-admin"], "admin"), (["other"], None)]
)
async def test_login_maps_groups(web_settings, session, monkeypatch, groups, role):
    app = make_app(web_settings, session)
    _patch_token(monkeypatch, app, _token(**_claims(groups)))
    async with make_client(app) as c:
        r = await c.get("/auth/callback?code=x&state=y")
        assert r.status_code == 302
        if role is None:
            assert r.headers["location"] == "/auth/denied"
            assert "set-cookie" not in r.headers
            denied = await c.get("/auth/denied")
            assert denied.status_code == 403
            assert "non hai accesso al wi-fi" in denied.text.lower()
            assert (await session.execute(select(User).where(User.sub == "abc"))).first() is None
            return
        assert r.headers["location"] == "/"
        cookie = r.headers["set-cookie"].lower()
        assert cookie.startswith(f"{COOKIE}=")
        assert "httponly" in cookie and "samesite=lax" in cookie and "max-age=43200" in cookie
        page = await c.get("/devices")
    assert page.status_code == 200
    assert "I miei dispositivi" in page.text
    assert ("/admin" in page.text) is (role == "admin")
    user = (await session.execute(select(User).where(User.sub == "abc"))).scalar_one()
    assert user.username == "anna"
    assert user.email == "a@x"
    assert user.groups == groups


async def test_session_holds_uid_and_csrf_only(web_settings, session, monkeypatch):
    app = make_app(web_settings, session)
    _patch_token(monkeypatch, app, _token(**_claims(["family"])))
    async with make_client(app) as c:
        r = await c.get("/auth/callback?code=x&state=y")
    data = _session_data(r, web_settings)
    user = (await session.execute(select(User).where(User.sub == "abc"))).scalar_one()
    assert set(data) == {"uid", "csrf"}
    assert data["uid"] == str(user.id)
    assert len(data["csrf"]) >= 32


async def test_groups_refreshed_at_login_even_when_access_lost(web_settings, session, monkeypatch):
    user = await make_user(session, groups=["family"], sub="abc", username="anna")
    await session.commit()
    app = make_app(web_settings, session)
    _patch_token(monkeypatch, app, _token(**_claims(["other"])))
    async with make_client(app) as c:
        r = await c.get("/auth/callback?code=x&state=y")
    assert r.headers["location"] == "/auth/denied"
    await session.refresh(user)
    assert user.groups == ["other"]  # RADIUS must see the lost access


async def test_stored_groups_gate_every_request(web_settings, session):
    user = await make_user(session, groups=["family"])
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        assert (await c.get("/devices")).status_code == 200
        user.groups = ["other"]
        await session.commit()
        r = await c.get("/devices")
        assert r.status_code == 403
        assert "non hai accesso al wi-fi" in r.text.lower()
        user.groups, user.is_active = ["family"], False
        await session.commit()
        assert (await c.get("/devices")).status_code == 403


async def test_login_hook_called_after_login(web_settings, session, monkeypatch):
    app = make_app(web_settings, session)
    _patch_token(monkeypatch, app, _token(**_claims(["family"])))
    seen = []

    async def hook(s, user):
        seen.append(user.username)
        raise RuntimeError("authentik down")  # must not break the login

    app.state.on_login = hook
    async with make_client(app) as c:
        r = await c.get("/auth/callback?code=x&state=y")
        assert r.headers["location"] == "/"
        assert (await c.get("/devices")).status_code == 200
    assert seen == ["anna"]


async def test_callback_without_username_fails(web_settings, session, monkeypatch):
    app = make_app(web_settings, session)
    claims = _claims(["family"])
    del claims["preferred_username"]
    _patch_token(monkeypatch, app, _token(**claims))
    async with make_client(app) as c:
        r = await c.get("/auth/callback?code=x&state=y")
    assert r.status_code == 400
    assert "Accesso non riuscito" in r.text


async def test_callback_reads_groups_from_userinfo(web_settings, session, monkeypatch):
    app = make_app(web_settings, session)
    claims = _claims(["x"])
    del claims["groups"]
    _patch_token(monkeypatch, app, _token(**claims))
    userinfo = AsyncMock(return_value={"sub": "abc", "groups": ["wifi-guest"]})
    monkeypatch.setattr(app.state.oauth.authentik, "userinfo", userinfo)
    async with make_client(app) as c:
        r = await c.get("/auth/callback?code=x&state=y")
    assert r.headers["location"] == "/"


async def test_callback_invalid_id_token_is_400(web_settings, session, monkeypatch):
    app = make_app(web_settings, session)
    monkeypatch.setattr(
        app.state.oauth.authentik,
        "authorize_access_token",
        AsyncMock(side_effect=JoseError("bad signature")),
    )
    async with make_client(app) as c:
        r = await c.get("/auth/callback?code=x&state=y")
    assert r.status_code == 400
    assert "set-cookie" not in r.headers


async def test_login_redirects_to_authentik_with_pkce(web_settings, session):
    app = make_app(web_settings, session)
    async with make_client(app) as c:
        r = await c.get("/auth/login")
    assert r.status_code == 302
    url = urlsplit(r.headers["location"])
    assert f"{url.scheme}://{url.netloc}{url.path}" == METADATA["authorization_endpoint"]
    q = parse_qs(url.query)
    assert q["redirect_uri"] == ["http://localhost:8000/auth/callback"]
    assert q["code_challenge_method"] == ["S256"]


@pytest.mark.parametrize(
    ("next_", "expected"),
    [("https://evil", "/"), ("//evil", "/"), ("/\\evil", "/"), ("/devices/new", "/devices/new")],
)
async def test_login_next_is_same_origin_only(web_settings, session, monkeypatch, next_, expected):
    app = make_app(web_settings, session)
    _patch_token(monkeypatch, app, _token(**_claims(["family"])))
    async with make_client(app) as c:
        await c.get("/auth/login", params={"next": next_})
        r = await c.get("/auth/callback?code=x&state=y")
    assert r.headers["location"] == expected


async def test_anonymous_page_redirects_to_login(web_settings, session):
    async with make_client(make_app(web_settings, session)) as c:
        r = await c.get("/devices/new")
    assert r.status_code == 302
    assert r.headers["location"] == "/auth/login?next=%2Fdevices%2Fnew"


async def test_session_expires_after_12_hours(web_settings, session):
    user = await make_user(session)
    await session.commit()

    class _PastSigner(itsdangerous.TimestampSigner):
        def get_timestamp(self) -> int:
            return int(time.time()) - 43200 - 60

    payload = base64.b64encode(json.dumps({"uid": str(user.id), "csrf": CSRF}).encode())
    stale = _PastSigner(web_settings.secret_key.get_secret_value()).sign(payload).decode()
    async with make_client(make_app(web_settings, session)) as c:
        r = await c.get("/devices", headers={"cookie": f"{COOKIE}={stale}"})
    assert r.status_code == 302


async def test_logout_requires_csrf_and_clears_session(web_settings, session):
    user = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        assert (await c.post("/auth/logout")).status_code == 403
        r = await c.post("/auth/logout", data={"csrf_token": CSRF})
    assert r.status_code == 303
    assert r.headers["location"] == METADATA["end_session_endpoint"]
    assert r.headers["set-cookie"].startswith(f"{COOKIE}=null;")


async def test_dev_login_only_in_dev(web_settings, session):
    async with make_client(make_app(web_settings, session)) as c:
        r = await c.get("/auth/dev-login", params={"group": "wifi-guest"})
        assert r.status_code == 302
        assert (await c.get("/devices")).status_code == 200
    prod = web_settings.model_copy(update={"env": "prod"})
    async with make_client(make_app(prod, session)) as c:
        assert (await c.get("/auth/dev-login")).status_code == 404


@pytest.mark.parametrize("groups", ["family", None, [["family"]], [3]])
async def test_callback_malformed_groups_denied_without_wiping(
    web_settings, session, monkeypatch, groups
):
    user = await make_user(session, groups=["family"], sub="abc", username="anna")
    await session.commit()
    app = make_app(web_settings, session)
    _patch_token(monkeypatch, app, _token(**_claims(groups)))
    monkeypatch.setattr(app.state.oauth.authentik, "userinfo", AsyncMock(return_value={}))
    async with make_client(app) as c:
        r = await c.get("/auth/callback?code=x&state=y")
    assert r.headers["location"] == "/auth/denied"
    await session.refresh(user)
    assert user.groups == ["family"]


async def test_login_stores_full_name(web_settings, session, monkeypatch):
    from sqlalchemy import select

    from mazeid.models import User

    app = make_app(web_settings, session)
    _patch_token(monkeypatch, app, _token(**{**_claims(["family"]), "name": "Anna Rossi"}))
    async with make_client(app) as c:
        await c.get("/auth/callback?code=x&state=y")
    user = (await session.execute(select(User).where(User.username == "anna"))).scalar_one()
    assert user.display_name == "Anna Rossi"


@pytest.mark.parametrize(
    ("display_name", "username", "first"),
    [
        ("Mario Rossi", "mario.rossi", "Mario"),
        (None, "mario.rossi", "Mario"),
        ("", "anna@example.org", "Anna"),
        (None, "luca_b", "Luca"),
    ],
)
def test_first_name(display_name, username, first):
    from mazeid.models import User

    assert User(display_name=display_name, username=username).first_name == first
