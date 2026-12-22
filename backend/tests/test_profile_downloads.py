"""Device bundles are fetched with GET after the POST (iOS browsers re-fetch downloads)."""

import datetime as dt
import logging

from sqlalchemy import select

from mazeid.models import ProfileDownload
from mazeid.services import profile_downloads
from tests.factories import CSRF, auth_client, make_user


def _form(**kw):
    return {"csrf_token": CSRF, **kw}


async def _post_new(web_settings, session, user, platform="apple"):
    async with auth_client(web_settings, session, user) as c:
        c.follow_downloads = False
        return await c.post("/devices", data=_form(name="iPhone", platform=platform))


async def test_post_redirects_to_a_get_download(web_settings, session):
    user = await make_user(session)
    await session.commit()
    r = await _post_new(web_settings, session, user)
    assert r.status_code == 303
    loc = r.headers["location"]
    assert loc.startswith("/download/") and loc.endswith("/Sample-ID.mobileconfig")


async def test_download_without_session_cookie_and_repeatable(web_settings, session):
    """The token is the credential: a download manager may fetch without cookies, and twice."""
    user = await make_user(session)
    await session.commit()
    loc = (await _post_new(web_settings, session, user)).headers["location"]
    from tests.factories import make_app, make_client

    async with make_client(make_app(web_settings, session)) as anon:
        first = await anon.get(loc)
        second = await anon.get(loc)
    assert first.status_code == second.status_code == 200
    assert first.content == second.content and first.content
    assert first.headers["content-type"] == "application/x-apple-aspen-config"
    assert first.headers["content-disposition"].startswith("attachment")
    assert first.headers["cache-control"] == "no-store"


async def test_download_uses_are_capped(web_settings, session):
    user = await make_user(session)
    await session.commit()
    loc = (await _post_new(web_settings, session, user)).headers["location"]
    async with auth_client(web_settings, session, user) as c:
        codes = [(await c.get(loc)).status_code for _ in range(profile_downloads.MAX_USES + 1)]
    assert codes == [200] * profile_downloads.MAX_USES + [410]


async def test_expired_unknown_or_renamed_download_is_gone(web_settings, session):
    user = await make_user(session)
    await session.commit()
    loc = (await _post_new(web_settings, session, user)).headers["location"]
    token = loc.split("/")[2]
    async with auth_client(web_settings, session, user) as c:
        assert (await c.get(f"/download/{token}/other.mobileconfig")).status_code == 410
        assert (await c.get("/download/" + "A" * 43 + "/x.mobileconfig")).status_code == 410
        assert (await c.get("/download/short/x.mobileconfig")).status_code == 410
        row = (await session.execute(select(ProfileDownload))).scalar_one()
        row.expires_at = dt.datetime.now(dt.UTC) - dt.timedelta(seconds=1)
        await session.commit()
        assert (await c.get(loc)).status_code == 410


async def test_bundle_is_encrypted_at_rest(web_settings, session):
    user = await make_user(session)
    await session.commit()
    loc = (await _post_new(web_settings, session, user)).headers["location"]
    token = loc.split("/")[2]
    row = (await session.execute(select(ProfileDownload))).scalar_one()
    assert token not in row.id and row.id != token
    async with auth_client(web_settings, session, user) as c:
        body = (await c.get(loc)).content
    assert body not in row.data and row.data != body


async def test_expired_rows_are_pruned_on_store(session):
    user = await make_user(session)
    await session.commit()
    past = dt.datetime.now(dt.UTC) - dt.timedelta(hours=1)
    bundle = profile_downloads.Bundle("a.mobileconfig", "application/x-apple-aspen-config", b"x")
    await profile_downloads.store(session, user.id, bundle, now=past)
    await profile_downloads.store(session, user.id, bundle)
    await session.commit()
    assert len((await session.execute(select(ProfileDownload))).scalars().all()) == 1


async def test_windows_script_also_goes_through_get(web_settings, session):
    user = await make_user(session)
    await session.commit()
    r = await _post_new(web_settings, session, user, platform="windows")
    assert r.status_code == 303 and r.headers["location"].startswith("/download/")


async def test_get_on_renew_url_goes_back_to_the_list(web_settings, session):
    user = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        r = await c.get("/devices/00000000-0000-0000-0000-000000000000/renew")
    assert r.status_code == 303 and r.headers["location"] == "/devices"


def test_access_log_redacts_the_token():
    record = logging.LogRecord(
        "uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d',
        ("1.2.3.4:0", "GET", "/download/abcDEF_-123/Sample-ID.mobileconfig", "1.1", 200), None,
    )  # fmt: skip
    profile_downloads.RedactDownloadToken().filter(record)
    msg = record.getMessage()
    assert "abcDEF_-123" not in msg and "/download/<redacted>/Sample-ID.mobileconfig" in msg
