"""Shared test helpers: app/client wiring, logged-in clients and row factories."""

import base64
import json
import time
import uuid

import httpx
import itsdangerous

from mazeid.config import Settings
from mazeid.db import get_session
from mazeid.main import create_app
from mazeid.models import User

ISSUER = "https://auth.example.test/application/o/wifi/"
METADATA = {
    "issuer": ISSUER,
    "authorization_endpoint": "https://auth.example.test/application/o/authorize/",
    "token_endpoint": "https://auth.example.test/application/o/token/",
    "userinfo_endpoint": "https://auth.example.test/application/o/userinfo/",
    "end_session_endpoint": f"{ISSUER}end-session/",
    "jwks_uri": f"{ISSUER}jwks/",
    "_loaded_at": time.time(),  # Authlib then never fetches the discovery document
}
# A sample installation's values (a deployment sets exactly these in its manifest, as WIFI_<NAME>):
# the suite runs with them, so every assertion also pins "no visible change" for a real install.
SAMPLE: dict[str, str] = {
    "ssid": "Sample-ID",
    "radius_server_name": "radius.sample.test",
    "brand_name": "Sample-ID",
    "org_name": "Sample",
    "profile_id_prefix": "com.sample.wifi",
    "access_groups": "wifi-admin,family,wifi-guest",
    "admin_groups": "wifi-admin",
    "guest_groups": "wifi-guest",
    "vlan_attribute": "wifi_vlan",
    "max_devices_attribute": "wifi_max_devices",
    "default_max_devices": "10",
    "guest_max_devices": "3",
    "admin_cert_days": "365",
    "user_cert_days": "0",
    "windows_trusted_root_thumbprints": (
        "CABD2A79A1076A31F21D253635CB039D4329A5E8,BDB1B93CD5978D45C6261455F8DB95C75AD153AF"
    ),
    "language": "it",
}


def sample(**kw) -> Settings:
    """Dev settings with the sample installation's values (plus any override)."""
    return Settings(**{"env": "dev", **SAMPLE, **kw})  # type: ignore[arg-type]


POLICY = sample().groups
COOKIE = "mazeid_session"
CSRF = "test-csrf-token"


def make_app(settings: Settings, session):
    app = create_app(settings)
    app.state.controller_refresh = False  # no background controller refresh in tests

    async def _session():
        yield session

    app.dependency_overrides[get_session] = _session
    app.state.oauth.authentik.server_metadata.update(METADATA)
    return app


class _Client(httpx.AsyncClient):
    """Follows the POST -> 303 -> GET /download/<token>/<file> hop of device bundles, so tests read
    the bundle from the POST response as before (`follow_downloads=False` to see the 303)."""

    follow_downloads = True

    async def request(self, method, url, *args, **kwargs):  # type: ignore[no-untyped-def,override]
        r = await super().request(method, url, *args, **kwargs)
        loc = r.headers.get("location", "")
        if self.follow_downloads and r.status_code == 303 and loc.startswith("/download/"):
            return await super().request("GET", loc)
        return r


def make_client(app, follow_downloads: bool = True) -> httpx.AsyncClient:
    c = _Client(transport=httpx.ASGITransport(app=app), base_url="https://test")
    c.follow_downloads = follow_downloads
    return c


def session_cookie(settings: Settings, user: User, csrf: str = CSRF) -> str:
    """A freshly signed session cookie for `user`, as the login callback would set it."""
    payload = base64.b64encode(json.dumps({"uid": str(user.id), "csrf": csrf}).encode())
    signer = itsdangerous.TimestampSigner(settings.secret_key.get_secret_value())
    return signer.sign(payload).decode()


def auth_client(settings: Settings, session, user: User, app=None) -> httpx.AsyncClient:
    """A client logged in as `user` (the session fixture is shared with the app)."""
    client = make_client(app or make_app(settings, session))
    client.headers["cookie"] = f"{COOKIE}={session_cookie(settings, user)}"
    return client


async def make_user(session, groups=("family",), **kw) -> User:
    n = uuid.uuid4().hex[:8]
    user = User(
        sub=kw.pop("sub", f"sub-{n}"),
        username=kw.pop("username", f"user-{n}"),
        email=kw.pop("email", f"{n}@x"),
        groups=list(groups),
        **kw,
    )
    session.add(user)
    await session.flush()
    return user
