"""Network access page: what the identity provider configures for each Wi-Fi group (VLAN, sites,
per-site VLANs, device cap), as of the last group sync. Read-only; nothing here writes."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.auth.deps import AdminUser
from mazeid.config import Settings
from mazeid.db import get_session
from mazeid.models import User, WifiGroup
from mazeid.services.group_view import group_views
from mazeid.site_registry import fresh_sites
from mazeid.web.templating import render

router = APIRouter(prefix="/admin/network", dependencies=[Depends(fresh_sites)])

Session = Annotated[AsyncSession, Depends(get_session)]


@router.get("")
async def network_page(request: Request, admin: AdminUser, session: Session) -> Response:
    settings: Settings = request.app.state.settings
    site_names = [s.name for s in request.app.state.sites]
    rows = list((await session.execute(select(WifiGroup))).scalars())
    members: dict[str, int] = {}
    for groups in (await session.execute(select(User.groups).where(User.is_active))).scalars():
        for g in set(groups or []):
            members[g] = members.get(g, 0) + 1
    views = group_views(rows, settings, site_names, members)
    synced = [v.synced_at for v in views if v.synced_at is not None]
    return render(
        request,
        "admin_network.html",
        {
            "groups": views,
            "synced_at": min(synced) if synced else None,
            "site_attrs_ignored": len(site_names) < 2 and any(v.has_site_attrs for v in views),
        },
        user=admin,
    )
