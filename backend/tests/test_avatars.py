"""Profile pictures from the identity provider: URL filter, guarded fetch, and the route."""

import httpx

from mazeid.services import avatars
from tests.factories import auth_client, make_app, make_user, sample

PNG = b"\x89PNG\r\n\x1a\n" + b"0" * 32
S = sample(authentik_url="https://idp.example.org")
ADMIN = ("wifi-admin",)


def test_safe_avatar_url_keeps_only_https_on_allowed_hosts():
    ok = "https://secure.gravatar.com/avatar/abc?s=128"
    assert avatars.safe_avatar_url(ok, S) == ok
    assert avatars.safe_avatar_url("https://idp.example.org/media/a.png", S)
    for bad in (
        "http://secure.gravatar.com/avatar/abc",
        "https://evil.example/avatar.png",
        "https://user:pw@secure.gravatar.com/a",
        "https://secure.gravatar.com:8443/a",
        "data:image/svg+xml;base64,PHN2Zz4=",
        "https://secure.gravatar.com/" + "a" * avatars.MAX_URL,
        "",
        None,
        42,
    ):
        assert avatars.safe_avatar_url(bad, S) is None, bad


def _transport(calls, status=200, media="image/png", body=PNG, headers=None):
    def handler(request):
        calls.append(str(request.url))
        hdrs = {"content-type": media, **(headers or {})}
        return httpx.Response(status, headers=hdrs, content=body)

    return httpx.MockTransport(handler)


async def test_fetch_returns_raster_images_and_caches_them():
    calls: list[str] = []
    cache = avatars.AvatarCache()
    url = "https://secure.gravatar.com/avatar/abc"
    first = await avatars.fetch(url, cache, _transport(calls))
    second = await avatars.fetch(url, cache, _transport(calls))
    assert first == second == avatars.Image("image/png", PNG)
    assert len(calls) == 1


async def test_fetch_refuses_svg_redirects_and_large_bodies():
    url = "https://secure.gravatar.com/avatar/abc"
    for kw in (
        {"media": "image/svg+xml", "body": b"<svg/>"},
        {"status": 302, "headers": {"location": "https://evil.example/x.png"}},
        {"body": b"0" * (avatars.MAX_BYTES + 1)},
        {"status": 404},
    ):
        calls: list[str] = []
        assert await avatars.fetch(url, avatars.AvatarCache(), _transport(calls, **kw)) is None
        assert calls == [url]  # never followed anywhere else


async def test_failures_are_cached_for_a_short_while():
    now = [0.0]
    cache = avatars.AvatarCache(clock=lambda: now[0])
    calls: list[str] = []
    url = "https://secure.gravatar.com/avatar/abc"
    await avatars.fetch(url, cache, _transport(calls, status=500))
    await avatars.fetch(url, cache, _transport(calls, status=500))
    assert len(calls) == 1
    now[0] = avatars.FAILURE_TTL_S + 1
    assert await avatars.fetch(url, cache, _transport(calls)) is not None
    assert len(calls) == 2


async def _get(settings, session, viewer, username):
    app = make_app(settings, session)
    app.state.avatar_transport = _transport([])
    async with auth_client(settings, session, viewer, app=app) as c:
        return await c.get(f"/avatar/u/{username}")


async def test_route_serves_your_own_picture(web_settings, session):
    me = await make_user(session, avatar_url="https://secure.gravatar.com/avatar/me")
    await session.commit()
    r = await _get(web_settings, session, me, me.username)
    assert r.status_code == 200 and r.content == PNG
    assert r.headers["content-type"] == "image/png"
    assert r.headers["cache-control"] == "private, max-age=3600"
    assert r.headers["x-content-type-options"] == "nosniff"


async def test_route_hides_other_people_from_non_admins(web_settings, session):
    me = await make_user(session)
    other = await make_user(session, avatar_url="https://secure.gravatar.com/avatar/x")
    await session.commit()
    assert (await _get(web_settings, session, me, other.username)).status_code == 404


async def test_admins_see_everyone_and_missing_or_unsafe_urls_are_404(web_settings, session):
    admin = await make_user(session, groups=ADMIN)
    other = await make_user(session, avatar_url="https://secure.gravatar.com/avatar/x")
    bare = await make_user(session)
    unsafe = await make_user(session, avatar_url="https://evil.example/x.png")
    await session.commit()
    assert (await _get(web_settings, session, admin, other.username)).status_code == 200
    assert (await _get(web_settings, session, admin, bare.username)).status_code == 404
    assert (await _get(web_settings, session, admin, unsafe.username)).status_code == 404
    assert (await _get(web_settings, session, admin, "nobody")).status_code == 404
