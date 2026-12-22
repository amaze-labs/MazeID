"""OIDC login with authentik (Authlib, PKCE), signed session cookie (12 h), logout, dev login.

Ported from landlord. Differences: the role comes from the Wi-Fi groups (roles.py); `groups` is
stored on the user at every login (also when access was lost, so RADIUS sees it); the session also
holds a CSRF token; after a successful login the optional hook `app.state.on_login` runs.
"""

import logging
import secrets
from collections.abc import Awaitable, Callable
from typing import Annotated, Any
from urllib.parse import urlsplit

import httpx2
from authlib.common.errors import AuthlibBaseError
from authlib.integrations.starlette_client import OAuth
from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import RedirectResponse, Response
from joserfc.errors import JoseError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.auth.deps import SESSION_CSRF, SESSION_UID, check_csrf
from mazeid.config import Settings
from mazeid.db import get_session
from mazeid.models import User
from mazeid.web.templating import message, translator

log = logging.getLogger(__name__)

SESSION_COOKIE = "mazeid_session"
SESSION_MAX_AGE = 12 * 60 * 60
NEXT_KEY = "next"

# Hook run after every successful login (main.py sets it to the per-user authentik sync). It gets
# the request's DB session and the user, must commit its own changes, and may raise: the error is
# logged (type only), the session rolled back, and the login still succeeds.
type OnLogin = Callable[[AsyncSession, User], Awaitable[None]]

router = APIRouter(prefix="/auth")
dev_router = APIRouter(prefix="/auth")


def build_oauth(settings: Settings) -> OAuth:
    oauth = OAuth()
    oauth.register(
        name="authentik",
        client_id=settings.oidc_client_id,
        client_secret=settings.oidc_client_secret.get_secret_value(),
        server_metadata_url=f"{settings.oidc_issuer}.well-known/openid-configuration",
        # authentik sends the `groups` claim with the default `profile` scope mapping.
        client_kwargs={"scope": "openid email profile", "code_challenge_method": "S256"},
    )
    return oauth


def _settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def _client(request: Request) -> Any:
    return request.app.state.oauth.authentik


def _redirect_uri(settings: Settings) -> str:
    return f"{settings.public_url.rstrip('/')}/auth/callback"


def safe_next(value: str | None) -> str:
    """Only same-origin relative paths; anything else falls back to `/`."""
    if not value or not value.startswith("/") or value.startswith("//"):
        return "/"
    if "\\" in value or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return "/"
    parts = urlsplit(value)
    if parts.scheme or parts.netloc:
        return "/"
    return value


def _login_failed(request: Request) -> Response:
    return message(
        request,
        "msg.login_failed",
        translator(request)("msg.login_failed_text"),
        status.HTTP_400_BAD_REQUEST,
        link=("/auth/login", "msg.retry"),
    )


def start_session(request: Request, user: User) -> None:
    request.session.clear()
    request.session[SESSION_UID] = str(user.id)
    request.session[SESSION_CSRF] = secrets.token_urlsafe(32)


async def _run_login_hook(request: Request, session: AsyncSession, user: User) -> None:
    hook: OnLogin | None = getattr(request.app.state, "on_login", None)
    if hook is None:
        return
    try:
        await hook(session, user)
    except Exception as exc:  # the hook talks to authentik: never fail the login for it
        log.warning("login hook failed: %s", type(exc).__name__)
        await session.rollback()


@router.get("/login")
async def login(request: Request, next: str | None = None) -> Response:
    # Starting a login ends any current session: otherwise writing the login state would re-sign
    # the cookie (uid included) with a fresh timestamp and the 12 h expiry would never come.
    request.session.clear()
    request.session[NEXT_KEY] = safe_next(next)
    try:
        redirect: Response = await _client(request).authorize_redirect(
            request, _redirect_uri(_settings(request))
        )
    except Exception:
        log.exception("could not start the authentik login")
        return _login_failed(request)
    return redirect


async def _claims(client: Any, token: dict[str, Any]) -> dict[str, Any] | None:
    """Identity from the validated id_token; groups from it or, failing that, from userinfo."""
    claims = token.get("userinfo")
    if not claims or not isinstance(claims.get("sub"), str) or not claims["sub"]:
        return None
    claims = dict(claims)
    if "groups" not in claims:
        extra = await client.userinfo(token=token)
        if extra.get("sub") == claims["sub"]:
            claims["groups"] = extra.get("groups")
    return claims


@router.get("/callback")
async def callback(
    request: Request, session: Annotated[AsyncSession, Depends(get_session)]
) -> Response:
    next_url = safe_next(request.session.pop(NEXT_KEY, None))
    client = _client(request)
    try:
        token = await client.authorize_access_token(request)
        claims = await _claims(client, token)
    except (AuthlibBaseError, JoseError, httpx2.HTTPError):
        return _login_failed(request)  # fail closed, no redirect loop
    if claims is None:
        return _login_failed(request)

    raw_groups = claims.get("groups")
    # A missing or malformed claim says nothing about membership: deny, but never wipe the stored
    # groups for it (RADIUS would reject all of the user's devices).
    groups: list[str] = []
    has_groups = isinstance(raw_groups, list) and all(isinstance(g, str) for g in raw_groups)
    if has_groups and isinstance(raw_groups, list):
        groups = list(raw_groups)
    role = _settings(request).groups.role(groups)
    sub = claims["sub"]
    user = (await session.execute(select(User).where(User.sub == sub))).scalar_one_or_none()

    if role is None:
        request.session.clear()
        if has_groups and user is not None and user.groups != groups:
            user.groups = groups  # the RADIUS lookup must see the lost access right away
            await session.commit()
        return RedirectResponse("/auth/denied", status_code=status.HTTP_302_FOUND)

    username = claims.get("preferred_username")
    if not isinstance(username, str) or not username:
        return _login_failed(request)
    email = claims.get("email") if isinstance(claims.get("email"), str) else None
    raw_name = claims.get("name")
    display_name = raw_name.strip()[:255] or None if isinstance(raw_name, str) else None
    if user is None:
        user = User(sub=sub, username=username, groups=groups)
        session.add(user)
    user.username, user.email, user.groups, user.is_active = username, email, groups, True
    if display_name:
        user.display_name = display_name
    try:
        await session.commit()
    except IntegrityError:  # username taken by another subject
        await session.rollback()
        log.warning("login refused: username already used by another account")
        return _login_failed(request)

    start_session(request, user)
    await _run_login_hook(request, session, user)
    return RedirectResponse(next_url, status_code=status.HTTP_302_FOUND)


@router.post("/logout")
async def logout(request: Request) -> Response:
    if SESSION_UID in request.session:
        await check_csrf(request)  # raises CsrfError -> 403
    request.session.clear()
    settings = _settings(request)
    try:
        metadata = await _client(request).load_server_metadata()
    except Exception:
        log.warning("authentik metadata unavailable, using the default end-session URL")
        metadata = {}
    target = metadata.get("end_session_endpoint") or f"{settings.oidc_issuer}end-session/"
    return RedirectResponse(target, status_code=status.HTTP_303_SEE_OTHER)


@router.get("/denied")
async def denied(request: Request) -> Response:
    groups = ", ".join(_settings(request).access_groups)
    return message(
        request,
        "msg.no_access",
        translator(request)("msg.denied_text", groups=groups),
        status.HTTP_403_FORBIDDEN,
        link=("/auth/login", "msg.login_again"),
    )


@dev_router.get("/dev-login")
async def dev_login(
    request: Request,
    session: Annotated[AsyncSession, Depends(get_session)],
    group: str = "",
) -> Response:
    """Development only: log in as a local user in one Wi-Fi group (default: the first one that is
    not an admin group), no authentik involved."""
    settings = _settings(request)
    if not group:
        group = next(
            (g for g in settings.access_groups if g not in settings.admin_groups),
            settings.access_groups[0],
        )
    if group not in settings.access_groups:
        return message(request, "msg.unknown_group", group, status.HTTP_422_UNPROCESSABLE_CONTENT)
    sub = f"dev-{group}"
    user = (await session.execute(select(User).where(User.sub == sub))).scalar_one_or_none()
    if user is None:
        user = User(sub=sub, username=sub, email=f"{sub}@dev.local")
        session.add(user)
    user.groups, user.is_active = [group], True
    await session.commit()
    start_session(request, user)
    return RedirectResponse("/", status_code=status.HTTP_302_FOUND)
