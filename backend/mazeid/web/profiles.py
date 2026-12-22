"""Profile settings admin page: the network security mode, hidden SSID, MAC
address policy and the RADIUS server name profiles trust, with the deadline until which devices
on an older profile still connect.

A POST that changes the mode first shows a confirmation (server side, nothing written) stating what
the save would really do to the devices in use; the same form with `confirm=1` and the version it
was computed against (`base_version`) saves a new version. If the settings moved in between, the
confirmation is shown again, recomputed.
"""

import datetime as dt
from dataclasses import dataclass
from typing import Annotated

from fastapi import APIRouter, Depends, Form, Request, status
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.auth.deps import AdminUser, CsrfChecked
from mazeid.config import Settings
from mazeid.db import get_session
from mazeid.models import ProfileVersion, User
from mazeid.services import checks, profile_store
from mazeid.services.notifications import notifications_enabled
from mazeid.web.templating import render, translator

router = APIRouter(prefix="/admin/profiles")

Session = Annotated[AsyncSession, Depends(get_session)]

URL = "/admin/profiles"
SAVED_URL = "/admin/profiles?saved=1"
UNCHANGED_URL = "/admin/profiles?unchanged=1"


@dataclass
class Pending:
    security: str
    hidden: bool
    mac_mode: str
    server_name: str  # as stored ("" = WIFI_RADIUS_SERVER_NAME)
    shown_server_name: str  # the name the profiles would trust
    server_name_changed: bool
    radius_cert: checks.Check  # does FreeRADIUS present a certificate for that name?
    deadline_days: int
    base_version: int  # the current version this panel was computed against
    impact: profile_store.Impact  # the devices in use as they would be after the save
    nominal_deadline: dt.datetime  # now + deadline_days
    notify: bool


async def _page(
    request: Request,
    session: AsyncSession,
    admin: User,
    *,
    chosen: profile_store.ProfileSettings | None = None,
    deadline_days: int = profile_store.DEFAULT_DEADLINE_DAYS,
    error: str | None = None,
    pending: Pending | None = None,
    code: int = 200,
) -> Response:
    now = dt.datetime.now(dt.UTC)
    configured = _configured(request)
    versions = await profile_store.load_versions(session)
    cur = profile_store.current(versions)
    author_rows = await session.execute(
        select(ProfileVersion.version, User.display_name, User.username).join(
            User, User.id == ProfileVersion.created_by, isouter=True
        )
    )
    authors = {v: name or username for v, name, username in author_rows.all()}
    now_impact = profile_store.impact(
        await profile_store.devices_by_version(session, now), versions, now
    )
    query = request.query_params if request.method == "GET" else {}
    return render(
        request,
        "admin_profiles.html",
        {
            "modes": profile_store.SECURITY_MODES,
            "mac_modes": profile_store.MAC_MODES,
            "deadlines": profile_store.DEADLINE_DAYS,
            "current": cur,
            # A rejected form keeps each value that was valid; the others show the current one.
            "selected": chosen.security
            if chosen and chosen.security in profile_store.SECURITY_MODES
            else cur.security,
            "selected_hidden": chosen.hidden if chosen else cur.hidden,
            "selected_mac": chosen.mac_mode
            if chosen and chosen.mac_mode in profile_store.MAC_MODES
            else cur.mac_mode,
            "current_server_name": cur.settings.server_name_or(configured),
            "selected_server_name": chosen.server_name_or(configured)
            if chosen
            else cur.settings.server_name_or(configured),
            "configured_server_name": configured,
            "selected_days": deadline_days,
            "history": [{"info": v, "author": authors.get(v.version)} for v in reversed(versions)],
            "to_reinstall": now_impact.to_reinstall,
            "outdated": now_impact.outdated,
            "error": error,
            "pending": pending,
            "saved": query.get("saved") == "1",
            "unchanged": query.get("unchanged") == "1",
        },
        user=admin,
        status_code=code,
    )


def _configured(request: Request) -> str:
    settings: Settings = request.app.state.settings
    return settings.radius_server_name


def _server_name(raw: str, cur: profile_store.ProfileSettings, configured: str) -> str:
    """The posted name as stored: lowercase, no final dot; "" when it is the name the current
    version already trusts through WIFI_RADIUS_SERVER_NAME (so saving it changes nothing)."""
    name = raw.strip().lower().rstrip(".")
    if not name or name == cur.server_name_or(configured):
        return cur.server_name
    return "" if name == configured and not cur.server_name else name


@router.get("")
async def profiles_page(request: Request, admin: AdminUser, session: Session) -> Response:
    return await _page(request, session, admin)


@router.post("", dependencies=[CsrfChecked])
async def profiles_save(
    request: Request,
    admin: AdminUser,
    session: Session,
    security: Annotated[str, Form()] = "",
    hidden: Annotated[str, Form()] = "0",
    mac_mode: Annotated[str, Form()] = "device",
    server_name: Annotated[str, Form()] = "",
    deadline_days: Annotated[str, Form()] = "",
    confirm: Annotated[str, Form()] = "",
    base_version: Annotated[str, Form()] = "",
) -> Response:
    t = translator(request)
    try:
        days: int | None = int(deadline_days)
    except ValueError:
        days = None
    configured = _configured(request)
    versions = await profile_store.load_versions(session)
    cur = profile_store.current(versions)
    chosen = profile_store.ProfileSettings(
        security, hidden == "1", mac_mode, _server_name(server_name, cur.settings, configured)
    )
    try:
        chosen.validate()
        bad_name = False
    except ValueError:
        bad_name = chosen.security in profile_store.SECURITY_MODES and (
            chosen.mac_mode in profile_store.MAC_MODES
        )
    if bad_name:
        return await _page(
            request,
            session,
            admin,
            chosen=chosen,
            deadline_days=days
            if days in profile_store.DEADLINE_DAYS
            else profile_store.DEFAULT_DEADLINE_DAYS,
            error=t("profiles.invalid_server_name"),
            code=422,
        )
    if (
        security not in profile_store.SECURITY_MODES
        or mac_mode not in profile_store.MAC_MODES
        or hidden not in ("0", "1")
        or days is None
        or days not in profile_store.DEADLINE_DAYS
    ):
        keep_days = (
            days if days in profile_store.DEADLINE_DAYS else profile_store.DEFAULT_DEADLINE_DAYS
        )
        return await _page(
            request,
            session,
            admin,
            chosen=chosen,
            deadline_days=keep_days,
            error=t("profiles.invalid"),
            code=422,
        )
    now = dt.datetime.now(dt.UTC)
    if chosen == cur.settings:
        return RedirectResponse(UNCHANGED_URL, status_code=status.HTTP_303_SEE_OTHER)
    if confirm == "1" and base_version == str(cur.version):
        try:
            saved = await profile_store.save_settings(
                session, chosen, days, admin, now, expected_version=cur.version
            )
        except profile_store.StaleVersion:
            pass  # nothing written: show the panel again, recomputed
        else:
            await session.commit()
            url = SAVED_URL if saved is not None else UNCHANGED_URL
            return RedirectResponse(url, status_code=status.HTTP_303_SEE_OTHER)
        versions = await profile_store.load_versions(session)
        cur = profile_store.current(versions)
        if chosen == cur.settings:
            return RedirectResponse(UNCHANGED_URL, status_code=status.HTTP_303_SEE_OTHER)
    # No confirmation yet, or the settings moved since the panel was built: (re)compute the
    # panel against the versions as they are now, plus the version this save would write.
    counts = await profile_store.devices_by_version(session, now)
    shown = chosen.server_name_or(configured)
    pending = Pending(
        security=security,
        hidden=chosen.hidden,
        mac_mode=chosen.mac_mode,
        server_name=chosen.server_name,
        shown_server_name=shown,
        server_name_changed=shown != cur.settings.server_name_or(configured),
        radius_cert=checks.check_radius_cert(request.app.state.settings, now, name=shown),
        deadline_days=days,
        base_version=cur.version,
        impact=profile_store.impact(
            counts, profile_store.with_next(versions, chosen, days, now), now
        ),
        nominal_deadline=now + dt.timedelta(days=days),
        notify=notifications_enabled(request.app.state.settings),
    )
    return await _page(request, session, admin, chosen=chosen, deadline_days=days, pending=pending)
