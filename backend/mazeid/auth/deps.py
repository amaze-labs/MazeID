"""Session user, role gate and CSRF check for the server-rendered pages.

The signed session cookie holds only the user id and a per-session CSRF token; role and active
state are read from the user row (groups refreshed at login and by the authentik sync) at every
request, so losing access takes effect without a new login.
"""

import hmac
import uuid
from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.config import Settings
from mazeid.db import get_session
from mazeid.models import User

SESSION_UID = "uid"
SESSION_CSRF = "csrf"
CSRF_FIELD = "csrf_token"


class LoginRequired(Exception):
    """No valid session: the app sends the browser to /auth/login?next=<this page>."""


class AccessDenied(Exception):
    """Logged in but not allowed: the app renders the 403 page with this message (catalog key)."""

    def __init__(self, key: str = "error.no_wifi_access") -> None:
        super().__init__(key)
        self.key = key


class CsrfError(Exception):
    """POST without the session's CSRF token: 403."""


async def current_user(
    request: Request, session: Annotated[AsyncSession, Depends(get_session)]
) -> User:
    """The logged-in user with a Wi-Fi role. The cookie is signed and expires 12 h after login."""
    raw = request.session.get(SESSION_UID)
    user = None
    if isinstance(raw, str):
        try:
            user = await session.get(User, uuid.UUID(raw))
        except ValueError:
            user = None
    if user is None:
        if raw is not None:
            request.session.clear()
        raise LoginRequired
    if not user.is_active or _settings(request).groups.role(user.groups or []) is None:
        raise AccessDenied
    return user


def _settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


async def admin_user(request: Request, user: Annotated[User, Depends(current_user)]) -> User:
    if _settings(request).groups.role(user.groups or []) != "admin":
        raise AccessDenied("error.admins_only")
    return user


async def check_csrf(request: Request) -> None:
    """Every state-changing POST carries the session's token in the form field `csrf_token`."""
    expected = request.session.get(SESSION_CSRF)
    form = await request.form()  # Starlette caches it: Form() parameters read the same data
    sent = form.get(CSRF_FIELD)
    if not isinstance(expected, str) or not expected or not isinstance(sent, str):
        raise CsrfError
    if not hmac.compare_digest(expected.encode(), sent.encode()):
        raise CsrfError


CurrentUser = Annotated[User, Depends(current_user)]
AdminUser = Annotated[User, Depends(admin_user)]
CsrfChecked = Depends(check_csrf)
