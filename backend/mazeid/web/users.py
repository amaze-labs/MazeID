"""Users page: a read-only view of what the identity provider synced
for each user. Nothing here writes; to change a user's role, sites or VLANs, change the groups in
the identity provider."""

import datetime as dt
from dataclasses import dataclass
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.auth.deps import AdminUser
from mazeid.config import Settings
from mazeid.db import get_session
from mazeid.models import Device, User
from mazeid.radius import STALE_SYNC_AFTER
from mazeid.services.devices import device_cap
from mazeid.services.sessions import connected_by_owner
from mazeid.site_registry import fresh_sites
from mazeid.web.templating import render

router = APIRouter(prefix="/admin/users", dependencies=[Depends(fresh_sites)])

Session = Annotated[AsyncSession, Depends(get_session)]

ROLES = ("admin", "user", "guest", "none")


@dataclass
class Entry:
    user: User
    role: str
    wifi_groups: list[str]
    sites: list[str] | None  # display names; None = all sites
    site_vlans: list[tuple[str, int]]  # (display name, vlan)
    active: int
    cap: int | None  # None: unlimited
    stale: bool
    connected: int = 0  # live devices with an open, recent accounting session


def _role(settings: Settings, user: User) -> str:
    groups = user.groups or []
    role = settings.groups.role(groups)
    if role is None:
        return "none"
    if role == "user" and settings.groups.is_guest_only(groups):
        return "guest"
    return role


@router.get("")
async def users_page(
    request: Request,
    admin: AdminUser,
    session: Session,
    site: str | None = None,
    role: str | None = None,
    stale: str | None = None,
    q: str | None = None,
) -> Response:
    settings: Settings = request.app.state.settings
    labels: dict[str, str] = request.app.state.site_labels
    enabled = [s.name for s in request.app.state.sites]
    multisite = len(enabled) > 1
    # Unknown filter values are ignored, never echoed.
    site = site.strip().lower() if site else None
    site = site if multisite and site in enabled else None
    role = role if role in ROLES else None
    only_stale = stale == "1"
    needle = (q or "").strip()[:40].lower()

    now = dt.datetime.now(dt.UTC)
    users = (await session.execute(select(User).order_by(func.lower(User.username)))).scalars()
    # One grouped query for every user's active devices (same rule as the admin page's tiles).
    active_by_owner = dict(
        (
            await session.execute(
                select(Device.owner_id, func.count())
                .where(
                    Device.revoked_at.is_(None),
                    Device.not_after > now,
                    Device.replaced_by_id.is_(None),
                )
                .group_by(Device.owner_id)
            )
        ).all()
    )

    connected_by = await connected_by_owner(session, now, settings.acct_interim_s)

    entries: list[Entry] = []
    for u in users:
        kind = _role(settings, u)
        is_stale = u.last_sync_ok_at is None or now - u.last_sync_ok_at > STALE_SYNC_AFTER
        allowed = u.allowed_sites
        if role and kind != role:
            continue
        if only_stale and not is_stale:
            continue
        if site and allowed is not None and site not in allowed:
            continue
        if (
            needle
            and needle not in u.username.lower()
            and needle not in (u.display_name or "").lower()
        ):
            continue
        names = {g for g in settings.groups.wifi_groups(u.groups or [])}
        entries.append(
            Entry(
                user=u,
                role=kind,
                wifi_groups=[g for g in settings.groups.access if g in names],
                sites=None if allowed is None else [labels.get(n, n) for n in allowed],
                site_vlans=[(labels.get(n, n), v) for n, v in sorted((u.site_vlans or {}).items())],
                active=active_by_owner.get(u.id, 0),
                cap=device_cap(u, settings),
                stale=is_stale,
                connected=connected_by.get(u.id, 0),
            )
        )
    narrowing = bool(site or role or only_stale or needle)
    return render(
        request,
        "admin_users.html",
        {
            "entries": entries,
            "f": {"site": site, "role": role, "stale": only_stale, "q": needle},
            "narrowing": narrowing,
            "roles": ROLES,
            "site_options": [(n, labels.get(n, n)) for n in enabled],
        },
        user=admin,
    )
