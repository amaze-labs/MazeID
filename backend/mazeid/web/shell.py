"""Per-request state for the pages that render the shell: language and sidebar counts."""

import datetime as dt
import logging
import uuid
from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.auth.deps import SESSION_UID
from mazeid.config import Settings
from mazeid.db import get_session
from mazeid.i18n import LANG_COOKIE, effective_language, get_translator
from mazeid.models import Device, User
from mazeid.services.app_settings import get_install_language

log = logging.getLogger(__name__)


async def load_language(
    request: Request, session: Annotated[AsyncSession, Depends(get_session)]
) -> None:
    """Sets request.state.translator from the person's own language, the installation default in
    the database and the browser. Without a valid session the footer cookie counts instead. A
    failure (database down) leaves the environment default in place: `translator()` falls back."""
    try:
        async with session.begin_nested():
            user = None
            raw = request.session.get(SESSION_UID)
            if isinstance(raw, str):
                try:
                    user = await session.get(User, uuid.UUID(raw))
                except ValueError:
                    user = None
            settings: Settings = request.app.state.settings
            install = await get_install_language(session, settings)
            lang = effective_language(
                user,
                install,
                request.headers.get("accept-language"),
                request.cookies.get(LANG_COOKIE),
            )
            request.state.translator = get_translator(lang)
    except Exception:
        log.warning("language unavailable, using the environment default", exc_info=True)


async def load_nav_counts(
    request: Request, session: Annotated[AsyncSession, Depends(get_session)]
) -> None:
    """Sets request.state.nav_counts = {"mine": n, "all": n | None, "config": n | None} for a
    logged-in user (config: errors on the last Configurazione page shown, admins only).

    mine = the user's active devices, as on the devices page (not revoked, archived, expired or
    being replaced); all = every live (not archived) device, the total on /admin, admins only.
    Only GET pages show the shell with fresh numbers. Nothing is set (the sidebar shows no
    badges) without a valid session, and a failure only hides the badges."""
    if request.method != "GET":
        return
    try:
        # A savepoint: on Postgres a failed statement aborts the whole transaction, and the page
        # uses this same session next. Rolling back only the savepoint keeps it usable.
        async with session.begin_nested():
            await _load(request, session)
    except Exception:
        log.warning("sidebar counts unavailable", exc_info=True)


async def _load(request: Request, session: AsyncSession) -> None:
    raw = request.session.get(SESSION_UID)
    if not isinstance(raw, str):
        return
    try:
        user = await session.get(User, uuid.UUID(raw))
    except ValueError:
        return
    if user is None:
        return
    now = dt.datetime.now(dt.UTC)
    mine = await session.scalar(
        select(func.count(Device.id)).where(
            Device.owner_id == user.id,
            Device.revoked_at.is_(None),
            Device.archived_at.is_(None),
            Device.not_after > now,
            Device.replaced_by_id.is_(None),
        )
    )
    settings: Settings = request.app.state.settings
    groups = settings.groups
    everything: int | None = None
    config: int | None = None
    if groups.role(groups.wifi_groups(user.groups or [])) == "admin":
        everything = await session.scalar(
            select(func.count(Device.id)).where(Device.archived_at.is_(None))
        )
        # Errors from the last Configurazione run, if any: never runs the checks here.
        cache = getattr(request.app.state, "config_checks", None)
        config = cache.shown_bad if cache is not None else None
    request.state.nav_counts = {"mine": mine or 0, "all": everything, "config": config}
