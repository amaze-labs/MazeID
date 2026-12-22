"""Admin pages (WIFI_ADMIN_GROUPS only): every device, revoke, VLAN override, audit log, security.

Every route depends on `AdminUser`, so a non-admin (also one without any Wi-Fi group) gets the 403
page and nobody reaches the data. All POSTs carry the CSRF token.
"""

import csv
import dataclasses
import datetime as dt
import io
import logging
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Annotated
from urllib.parse import parse_qsl, urlencode, urlsplit

from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from mazeid.auth.deps import AdminUser, CsrfChecked
from mazeid.config import Settings
from mazeid.db import get_session
from mazeid.metrics import DEVICE_EVENTS, INSTALL_LINKS
from mazeid.models import (
    AuditLog,
    Device,
    DeviceSiteVlan,
    InstallLink,
    Platform,
    User,
    WifiAp,
    WifiSession,
)
from mazeid.services.authentik_sync import (
    Candidate,
    SyncError,
    ensure_synced,
    ensure_user,
    list_wifi_candidates,
)
from mazeid.services.ca import ca_overview
from mazeid.services.device_stats import ap_mac
from mazeid.services.devices import (
    DeviceError,
    archive_device,
    archive_revoked,
    create_device,
    revoke_device,
    set_device_site_vlan,
    set_device_sites,
    set_vlan_override,
    validate_name,
)
from mazeid.services.install_links import create_link, pending_links, revoke_link
from mazeid.services.omada_types import normalize_mac
from mazeid.services.presence import Presence, is_private_mac, presence_for
from mazeid.services.security import build_report, cert_not_after
from mazeid.services.sessions import connected_device_exists, recent_rejects, recent_sessions
from mazeid.site_registry import fresh_sites
from mazeid.web.audit_text import badge_label, load_names, sentence
from mazeid.web.clients import LOOKUP_TIMEOUT_S
from mazeid.web.devices import _deliver, _rollback, device_state, get_issuing_ca, profile_states
from mazeid.web.links import ready_page
from mazeid.web.templating import PLATFORM_LABELS, render, translator

log = logging.getLogger(__name__)
router = APIRouter(prefix="/admin", dependencies=[Depends(fresh_sites)])

Session = Annotated[AsyncSession, Depends(get_session)]
AUDIT_LIMIT = 200


EXPIRING_WITHIN = dt.timedelta(days=30)
SEEN_WITHIN = dt.timedelta(hours=24)


def admin_kpis(devices: list[Device], now: dt.datetime) -> dict[str, int]:
    """Tiles on the admin page. "active" = not revoked and not expired (what counts for the cap);
    "expiring" = active and ending within 30 days; "seen" = any non-revoked device that joined in
    the last 24 hours."""
    active = [
        d
        for d in devices
        if d.revoked_at is None and d.not_after > now and d.replaced_by_id is None
    ]
    return {
        "total": len(devices),
        "active": len(active),
        "revoked": sum(1 for d in devices if d.revoked_at is not None),
        "expired": sum(1 for d in devices if d.revoked_at is None and d.not_after <= now),
        "expiring": sum(1 for d in active if d.not_after <= now + EXPIRING_WITHIN),
        "seen": sum(
            1
            for d in devices
            if d.revoked_at is None
            and d.last_seen_at is not None
            and d.last_seen_at >= now - SEEN_WITHIN
        ),
    }


def _site_names(request: Request) -> list[str]:
    """The enabled sites, as refreshed for this request (router dependency)."""
    names: list[str] = request.app.state.site_registry.enabled_names()
    return names


def _site_filter(request: Request, raw: str | None) -> str | None:
    """The `?site=` value when it is a configured site (and there is more than one); else None.
    An unknown value is ignored, never echoed."""
    if raw is None or len(request.app.state.sites) < 2:
        return None
    name = raw.strip().lower()
    return name if name in _site_names(request) else None


STATES = ("active", "revoked", "expired")
SORTS = ("last_seen", "expiry")
NAME_QUERY_MAX = 40
_FILTER_KEYS = ("owner", "state", "platform", "vlan", "site", "q", "sort", "archived", "connected")


@dataclass(frozen=True)
class Filters:
    """The admin table's filters: one query-string model (AND), values already validated."""

    owner: str | None = None  # username
    state: str | None = None
    platform: str | None = None
    vlan: int | None = None  # effective VLAN: the device's exception, else its owner's group VLAN
    site: str | None = None  # where the device last joined
    q: str | None = None  # name contains, case-insensitive
    sort: str | None = None  # None = by owner, newest first
    archived: bool = False
    connected: bool = False  # only devices with an open, recent accounting session

    def pairs(self) -> list[tuple[str, str]]:
        raw: dict[str, object] = {
            "owner": self.owner,
            "state": self.state,
            "platform": self.platform,
            "vlan": self.vlan,
            "site": self.site,
            "q": self.q,
            "sort": self.sort,
            "archived": "1" if self.archived else None,
            "connected": "1" if self.connected else None,
        }
        return [(k, str(raw[k])) for k in _FILTER_KEYS if raw[k] is not None]

    def query(self, **override: object) -> str:
        """`?a=b&...` (empty string when nothing is set), with some fields replaced."""
        pairs = dataclasses.replace(self, **override).pairs()  # type: ignore[arg-type]
        return "?" + urlencode(pairs) if pairs else ""

    def url(self, **override: object) -> str:
        return "/admin" + self.query(**override)

    @property
    def narrowing(self) -> bool:
        """Anything besides the archived switch narrows the table."""
        return bool(
            self.owner
            or self.state
            or self.platform
            or self.vlan
            or self.site
            or self.q
            or self.connected
        )


Row = tuple[Device, str, int | None]  # device, owner username, owner's group VLAN


def effective_vlan(row: Row) -> int | None:
    device, _, group_vlan = row
    return device.vlan_override if device.vlan_override is not None else group_vlan


def parse_filters(request: Request, raw: Mapping[str, str], rows: Iterable[Row]) -> Filters:
    """Validate a query-string-like mapping against what exists: an unknown value (owner nobody
    has, VLAN no device has, a platform or state that does not exist...) is ignored, never
    echoed."""
    rows = list(rows)
    owners = {r[1].lower(): r[1] for r in rows}
    vlans = {v for r in rows if (v := effective_vlan(r)) is not None}
    owner = owners.get(raw.get("owner", "").strip().lower())
    state = raw.get("state", "").strip().lower()
    platform = raw.get("platform", "").strip().lower()
    try:
        vlan: int | None = int(raw.get("vlan", "").strip())
    except ValueError:
        vlan = None
    sort = raw.get("sort", "").strip().lower()
    return Filters(
        owner=owner,
        state=state if state in STATES else None,
        platform=platform if platform in {p.value for p in Platform} else None,
        vlan=vlan if vlan in vlans else None,
        site=_site_filter(request, raw.get("site")),
        q=raw.get("q", "").strip()[:NAME_QUERY_MAX] or None,
        sort=sort if sort in SORTS else None,
        archived=raw.get("archived") == "1",
        connected=raw.get("connected") == "1",
    )


def _matches(row: Row, f: Filters, now: dt.datetime, *, skip_site: bool = False) -> bool:
    device, owner, _ = row
    if device.archived_at is not None and not f.archived:
        return False
    if f.owner is not None and owner != f.owner:
        return False
    if f.state is not None:
        state = (
            "revoked"
            if device.revoked_at is not None
            else "expired"
            if device.not_after <= now
            else "active"
        )
        if state != f.state:
            return False
    if f.platform is not None and device.platform.value != f.platform:
        return False
    if f.vlan is not None and effective_vlan(row) != f.vlan:
        return False
    if f.site is not None and not skip_site and device.last_site != f.site:
        return False
    return f.q is None or f.q.casefold() in device.name.casefold()


def _sorted(rows: list[Row], sort: str | None) -> list[Row]:
    if sort == "last_seen":  # most recent first, never seen last
        seen = [r for r in rows if r[0].last_seen_at is not None]
        seen.sort(key=lambda r: r[0].last_seen_at, reverse=True)  # type: ignore[arg-type, return-value]
        return seen + [r for r in rows if r[0].last_seen_at is None]
    if sort == "expiry":  # ends soonest first
        return sorted(rows, key=lambda r: r[0].not_after)
    return rows


def safe_next(raw: str) -> str:
    """The page to return to after a POST: `/admin` plus a query string, nothing else (no other
    path, host, scheme or fragment). Only known filter keys survive; anything doubtful is
    `/admin`."""
    if not raw or len(raw) > 600 or any(ord(c) < 32 or c in "\\\x7f" for c in raw):
        return "/admin"
    parts = urlsplit(raw)
    if parts.scheme or parts.netloc or parts.path != "/admin" or parts.fragment:
        return "/admin"
    seen: dict[str, str] = {}
    for key, value in parse_qsl(parts.query, keep_blank_values=False):
        if key in _FILTER_KEYS and key not in seen:
            seen[key] = value
    query = urlencode([(k, seen[k]) for k in _FILTER_KEYS if k in seen])
    return "/admin" + ("?" + query if query else "")


def _next_params(raw: str) -> dict[str, str]:
    return dict(parse_qsl(urlsplit(safe_next(raw)).query))


def _back(raw_next: str, anchor: str = "") -> RedirectResponse:
    return RedirectResponse(safe_next(raw_next) + anchor, status_code=status.HTTP_303_SEE_OTHER)


async def _filtered_rows(
    request: Request, session: AsyncSession, raw: Mapping[str, str] | None = None
) -> tuple[Filters, list[Row], list[Row], list[Row], dt.datetime]:
    """(filters, every row, rows the other filters leave, rows shown, now)."""
    stmt = (
        select(Device, User.username, User.group_vlan)
        .join(User, User.id == Device.owner_id)
        .order_by(User.username, Device.created_at.desc())
    )
    all_rows: list[Row] = [(d, u, g) for d, u, g in (await session.execute(stmt)).all()]
    now = dt.datetime.now(dt.UTC)
    f = parse_filters(request, request.query_params if raw is None else raw, all_rows)
    others = [r for r in all_rows if _matches(r, f, now, skip_site=True)]
    rows = [r for r in all_rows if _matches(r, f, now)]
    if f.connected:  # after `others`: the chip counts do not move with this filter
        live = set(
            await session.scalars(
                select(Device.id).where(
                    connected_device_exists(now, request.app.state.settings.acct_interim_s)
                )
            )
        )
        rows = [r for r in rows if r[0].id in live]
    rows = _sorted(rows, f.sort)
    return f, all_rows, others, rows, now


async def _devices_page(
    request: Request,
    session: AsyncSession,
    admin: User,
    *,
    error: str | None = None,
    code: int = 200,
    raw: Mapping[str, str] | None = None,
) -> Response:
    """`raw` = the filters as a query string would carry them (default: this request's)."""
    f, all_rows, others, rows, now = await _filtered_rows(request, session, raw)
    # Chips count what the other filters leave, before the site filter applies.
    names = _site_names(request)
    site_counts = {name: sum(1 for d, _, _ in others if d.last_site == name) for name in names}
    devices = [d for d, _, _ in rows]
    # One AsyncSession cannot run two queries at once: presence first, the rest after.
    present = await presence_for(
        request,
        session,
        devices,
        now,
        timeout=LOOKUP_TIMEOUT_S,
        default_interim_s=request.app.state.settings.acct_interim_s,
    )
    settings: Settings = request.app.state.settings
    entries = []
    site_vlans: dict[uuid.UUID, dict[str, int]] = {}
    if len(names) > 1:
        found = await session.execute(
            select(DeviceSiteVlan.device_id, DeviceSiteVlan.site, DeviceSiteVlan.vlan)
        )
        for device_id, name, vlan in found.all():
            if name in names:  # a site removed from the file is no longer shown or editable
                site_vlans.setdefault(device_id, {})[name] = vlan
    with_avatar = set(
        (await session.execute(select(User.username).where(User.avatar_url.is_not(None)))).scalars()
    )
    for device, owner, group_vlan in rows:
        presence = present.get(device.id) or Presence("unknown")
        entries.append(
            {
                "device": device,
                "owner": owner,
                "owner_avatar": owner in with_avatar,
                "presence": presence,
                "ip": presence.ip or "—",
                "group_vlan": group_vlan,
                "site_vlans": site_vlans.get(device.id, {}),
            }
        )
    # Tiles: live (not archived) devices, narrowed by the site only, never by the other filters.
    live = [d for d, _, _ in all_rows if d.archived_at is None]
    kpi_devices = [d for d in live if f.site is None or d.last_site == f.site]
    pstates = await profile_states(session, devices, now)
    return render(
        request,
        "admin_devices.html",
        {
            "entries": entries,
            "profile_states": pstates,
            "states": {d.id: device_state(d, pstates.get(d.id), now) for d in devices},
            "vlans": settings.allowed_vlans,
            "error": error,
            "now": now,
            "kpis": admin_kpis(kpi_devices, now),
            "links": await pending_links(session, now),
            "site": f.site,
            "site_counts": site_counts,
            "site_total": len(others),
            "site_hrefs": {"": f.url(site=None), **{n: f.url(site=n) for n in names}},
            "f": f,
            "next_url": f.url(),
            "reset_url": "/admin" + Filters(archived=f.archived).query(),
            "owner_options": sorted({r[1] for r in all_rows}, key=str.casefold),
            "platform_options": [(p.value, PLATFORM_LABELS[p]) for p in Platform],
            "vlan_options": sorted({v for r in all_rows if (v := effective_vlan(r)) is not None}),
            "any_devices": bool(all_rows),
            "archivable": sum(1 for d in live if d.revoked_at is not None),
        },
        user=admin,
        status_code=code,
    )


async def _device_or_404(session: AsyncSession, device_id: uuid.UUID) -> Device:
    device = await session.get(Device, device_id)
    if device is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    return device


@router.get("")
async def devices_page(request: Request, admin: AdminUser, session: Session) -> Response:
    return await _devices_page(request, session, admin)


def _csv_cell(value: object) -> str:
    """One CSV value, defused against spreadsheet formulas: a leading `=`, `+`, `-`, `@` (or a
    tab/CR, which some programs strip before parsing) gets a `'` in front."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def _csv_response(header: list[str], rows: Iterable[Iterable[object]], stem: str) -> Response:
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    writer.writerow(header)
    for row in rows:
        writer.writerow([_csv_cell(v) for v in row])
    name = f"{stem}-{dt.datetime.now(dt.UTC):%Y%m%d}.csv"
    return Response(
        buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )


@router.get("/export.csv")
async def devices_csv(request: Request, admin: AdminUser, session: Session) -> Response:
    t = translator(request)
    _, _, _, rows, now = await _filtered_rows(request, session)
    header = [
        t("admin.col_device"),
        t("admin.col_owner"),
        t("admin.f_platform"),
        t("admin.col_status"),
        t("admin.col_vlan"),
        t("admin.col_sites"),
        t("common.last_seen"),
        t("common.expires"),
    ]

    def line(row: Row) -> list[object]:
        device, owner, _ = row
        state = (
            "revoked"
            if device.revoked_at is not None
            else "expired"
            if device.not_after <= now
            else "active"
        )
        return [
            device.name,
            owner,
            PLATFORM_LABELS[device.platform],
            t(f"status.{state}"),
            effective_vlan(row),
            device.last_site,
            device.last_seen_at.isoformat() if device.last_seen_at else "",
            device.not_after.isoformat(),
        ]

    return _csv_response(header, (line(r) for r in rows), "devices")


@router.post("/devices/{device_id}/revoke", dependencies=[CsrfChecked])
async def revoke_route(
    device_id: uuid.UUID,
    admin: AdminUser,
    session: Session,
    next: Annotated[str, Form()] = "",
) -> RedirectResponse:
    device = await _device_or_404(session, device_id)
    revoked = await revoke_device(session, device, admin)
    await session.commit()
    if revoked:
        DEVICE_EVENTS.labels("revoked").inc(revoked)
    return _back(next)


@router.post("/devices/{device_id}/archive", dependencies=[CsrfChecked])
async def archive_route(
    request: Request,
    device_id: uuid.UUID,
    admin: AdminUser,
    session: Session,
    next: Annotated[str, Form()] = "",
) -> Response:
    """Take a revoked or expired device off the list (the row stays, see archive_device)."""
    device = await _device_or_404(session, device_id)
    try:
        await archive_device(session, device, admin)
    except DeviceError as exc:  # refused before any change: nothing to roll back
        return await _devices_page(
            request,
            session,
            admin,
            error=translator(request)(exc.key, **exc.params),
            code=status.HTTP_400_BAD_REQUEST,
            raw=_next_params(next),
        )
    await session.commit()
    return _back(next)


@router.post("/devices/archive-revoked", dependencies=[CsrfChecked])
async def archive_revoked_route(
    admin: AdminUser, session: Session, next: Annotated[str, Form()] = ""
) -> RedirectResponse:
    await archive_revoked(session, admin)
    await session.commit()
    return _back(next)


@router.post("/links/{link_id}/revoke", dependencies=[CsrfChecked])
async def revoke_link_route(
    link_id: uuid.UUID,
    admin: AdminUser,
    session: Session,
    next: Annotated[str, Form()] = "",
) -> RedirectResponse:
    link = await session.get(InstallLink, link_id)
    if link is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    revoked = await revoke_link(session, link, admin)
    await session.commit()
    if revoked:
        INSTALL_LINKS.labels("revoked").inc()
    return _back(next, "#links")


@router.post("/devices/{device_id}/vlan", dependencies=[CsrfChecked])
async def vlan_route(
    request: Request,
    device_id: uuid.UUID,
    admin: AdminUser,
    session: Session,
    vlan: Annotated[str, Form()] = "",
    next: Annotated[str, Form()] = "",
) -> Response:
    device = await _device_or_404(session, device_id)
    settings: Settings = request.app.state.settings
    raw = vlan.strip()
    value: int | None = None
    try:
        if raw:
            value = int(raw)
        await set_vlan_override(session, device, value, admin, allowed=settings.allowed_vlans)
    except (ValueError, DeviceError):  # refused before any change: nothing to roll back
        return await _devices_page(
            request,
            session,
            admin,
            error=translator(request)("error.vlan_not_allowed"),
            code=status.HTTP_400_BAD_REQUEST,
            raw=_next_params(next),
        )
    await session.commit()
    return _back(next)


def _multisite_or_404(request: Request) -> None:
    """Site controls do not exist on a single-site installation."""
    if len(request.app.state.sites) < 2:
        raise HTTPException(status.HTTP_404_NOT_FOUND)


@router.post("/devices/{device_id}/sites", dependencies=[CsrfChecked])
async def sites_route(
    request: Request,
    device_id: uuid.UUID,
    admin: AdminUser,
    session: Session,
    site: Annotated[list[str] | None, Form()] = None,
    next: Annotated[str, Form()] = "",
) -> Response:
    """Restrict a device to the ticked sites; every configured site ticked = no restriction."""
    _multisite_or_404(request)
    device = await _device_or_404(session, device_id)
    names = _site_names(request)
    chosen = [s.strip().lower() for s in site or []]
    try:
        everywhere = bool(chosen) and set(chosen) == set(names)
        await set_device_sites(session, device, None if everywhere else chosen, admin, names)
    except DeviceError as exc:  # refused before any change: nothing to roll back
        return await _devices_page(
            request,
            session,
            admin,
            error=translator(request)(exc.key, **exc.params),
            code=status.HTTP_400_BAD_REQUEST,
            raw=_next_params(next),
        )
    await session.commit()
    return _back(next, f"#device-{device.id}")


@router.post("/devices/{device_id}/site-vlan", dependencies=[CsrfChecked])
async def site_vlan_route(
    request: Request,
    device_id: uuid.UUID,
    admin: AdminUser,
    session: Session,
    site: Annotated[str, Form()] = "",
    vlan: Annotated[str, Form()] = "",
    next: Annotated[str, Form()] = "",
) -> Response:
    """Set (or, with an empty value, clear) a device's VLAN on one site."""
    _multisite_or_404(request)
    device = await _device_or_404(session, device_id)
    settings: Settings = request.app.state.settings
    raw = vlan.strip()
    try:
        await set_device_site_vlan(
            session,
            device,
            site,
            int(raw) if raw else None,
            admin,
            settings.allowed_vlans,
            allowed_sites=_site_names(request),
        )
    except ValueError:
        error = translator(request)("error.vlan_not_allowed")
    except DeviceError as exc:
        error = translator(request)(exc.key, **exc.params)
    else:
        await session.commit()
        return _back(next, f"#device-{device.id}")
    return await _devices_page(
        request,
        session,
        admin,
        error=error,
        code=status.HTTP_400_BAD_REQUEST,
        raw=_next_params(next),
    )


# ---- create a device for someone else -----------------------------------------------------


@dataclass(frozen=True)
class OwnerChoice:
    sub: str
    label: str


def _label(display_name: str | None, username: str) -> str:
    name = (display_name or "").strip()
    return f"{name} ({username})" if name and name != username else username


async def _owner_choices(
    request: Request, session: AsyncSession
) -> tuple[list[OwnerChoice], list[Candidate] | None]:
    """Who the admin can pick. authentik's candidates (active, in an access group) when it
    answers; the active portal users with Wi-Fi access when it does not (second value None)."""
    settings: Settings = request.app.state.settings
    client = getattr(request.app.state, "authentik_client", None)
    if client is not None:
        try:
            cands = await list_wifi_candidates(client, settings)
        except SyncError as exc:
            log.warning("candidate list unavailable: %s", exc)
        else:
            return [OwnerChoice(c.sub, _label(c.display_name, c.username)) for c in cands], cands
    users = (await session.execute(select(User).where(User.is_active.is_(True)))).scalars().all()
    known = [u for u in users if settings.groups.role(u.groups or []) is not None]
    known.sort(key=lambda u: ((u.display_name or u.username).casefold(), u.username.casefold()))
    return [OwnerChoice(u.sub, _label(u.display_name, u.username)) for u in known], None


async def _new_page(
    request: Request,
    session: AsyncSession,
    admin: User,
    *,
    owner: str = "",
    name: str = "",
    platform: Platform | None = None,
    mode: str = "download",
    error: str | None = None,
    code: int = 200,
) -> Response:
    choices, cands = await _owner_choices(request, session)
    ctx = {
        "choices": choices,
        "selected_owner": owner,
        "name": name,
        "selected": platform,
        "mode": mode,
        "error": error,
        "authentik_down": cands is None,
    }
    return render(request, "admin_device_new.html", ctx, user=admin, status_code=code)


async def _resolve_owner(request: Request, session: AsyncSession, admin: User, sub: str) -> User:
    """The portal user to create the device for. A known `sub` is used as is (it must still have
    access); an authentik candidate never seen before gets a portal row bound to its `sub`."""
    settings: Settings = request.app.state.settings
    sub = sub.strip()
    if not sub or len(sub) > 255:
        raise DeviceError("error.choose_owner")
    client = getattr(request.app.state, "authentik_client", None)
    user = (await session.execute(select(User).where(User.sub == sub))).scalar_one_or_none()
    if user is not None:
        if user.last_sync_ok_at is None:  # never synced: no cap or VLAN to apply yet
            if client is None:
                raise DeviceError("error.authentik_unavailable")
            try:
                user = await ensure_synced(session, user, client, settings, _site_names(request))
            except SyncError:
                raise DeviceError("error.authentik_unavailable") from None
        if not user.is_active or settings.groups.role(user.groups or []) is None:
            raise DeviceError("error.owner_no_access")
        return user
    if client is None:
        raise DeviceError("error.authentik_unavailable")
    try:
        candidates = await list_wifi_candidates(client, settings)
    except SyncError:
        raise DeviceError("error.authentik_unavailable") from None
    candidate = next((c for c in candidates if c.sub == sub), None)
    if candidate is None:
        raise DeviceError("error.owner_unknown")
    try:
        user = await ensure_user(session, candidate, client, settings, admin, _site_names(request))
    except SyncError:
        raise DeviceError("error.authentik_unavailable") from None
    except ValueError:
        raise DeviceError("error.owner_conflict") from None
    if not user.is_active or settings.groups.role(user.groups or []) is None:
        raise DeviceError("error.owner_no_access")
    return user


@router.get("/devices/new")
async def new_for_page(request: Request, admin: AdminUser, session: Session) -> Response:
    return await _new_page(request, session, admin)


@router.post("/devices/new", dependencies=[CsrfChecked])
async def new_for_route(
    request: Request,
    admin: AdminUser,
    session: Session,
    owner: Annotated[str, Form()] = "",
    name: Annotated[str, Form()] = "",
    platform: Annotated[str, Form()] = "",
    mode: Annotated[str, Form()] = "",
) -> Response:
    """Create a device for another person: `mode=download` returns the bundle to the admin (key
    and certificate for that person's device), `mode=link` creates a link owned by that person."""
    t = translator(request)
    try:
        plat: Platform | None = Platform(platform)
    except ValueError:
        plat = None

    async def again(error: str, code: int) -> Response:
        return await _new_page(
            request,
            session,
            admin,
            owner=owner,
            name=name,
            platform=plat,
            mode=mode if mode in ("download", "link") else "download",
            error=error,
            code=code,
        )

    if mode not in ("download", "link"):
        return await again(t("error.choose_mode"), 422)
    try:
        clean = validate_name(name)
    except DeviceError as exc:
        return await again(t(exc.key, **exc.params), 422)
    if mode == "download" and plat is None:
        return await again(t("error.choose_type"), 422)
    settings: Settings = request.app.state.settings
    try:
        target = await _resolve_owner(request, session, admin, owner)
        if mode == "link":
            link, token = await create_link(
                session, target, clean, plat, settings=settings, actor=admin
            )
            await session.commit()
            INSTALL_LINKS.labels("created").inc()
            return ready_page(request, admin, link, token)
        assert plat is not None
        device, issued = await create_device(
            session,
            target,
            clean,
            plat,
            ca=get_issuing_ca(request),
            settings=settings,
            actor=admin,
        )
    except DeviceError as exc:
        await _rollback(session, admin)
        return await again(t(exc.key, **exc.params), 409)
    try:
        response = await _deliver(request, session, admin, device, issued)
    except Exception:
        await session.rollback()  # no row for a key that was never delivered
        raise
    await session.commit()
    DEVICE_EVENTS.labels("created").inc()
    return response


AUDIT_CATEGORIES = ("device", "settings", "system")
_CAT_PREFIXES = {
    "device": ("device.", "install_link.", "link."),
    "settings": ("profile.", "site.", "settings."),
}
AUDIT_QUERY_MAX = 40


def _data_size(octets: int | None) -> str:
    """Bytes as 1.4 MB (decimal units); a dash when the AP did not report any."""
    if octets is None:
        return "—"
    size = float(octets)
    for unit in ("B", "kB", "MB", "GB"):
        if size < 1000 or unit == "GB":
            return f"{int(size)} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1000
    return f"{size:.1f} GB"  # pragma: no cover


def _session_rows(
    request: Request, sessions: Iterable[WifiSession], aps: Mapping[int, WifiAp], now: dt.datetime
) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for s in sessions:
        ap = aps.get(s.ap_id) if s.ap_id is not None else None
        start = s.started_at or s.last_update_at
        end = s.stopped_at or now
        octets = None
        if s.octets_in is not None or s.octets_out is not None:
            octets = (s.octets_in or 0) + (s.octets_out or 0)
        rows.append(
            {
                "ap": (ap.name if ap is not None and ap.name else None)
                or ap_mac(s.called_station)
                or "—",
                "started": start,
                "open": s.stopped_at is None,
                "minutes": max(0, int((end - start).total_seconds() // 60)),
                "mac": normalize_mac(s.mac) if s.mac else None,
                "private": bool(s.mac) and is_private_mac(s.mac or ""),
                "ip": s.framed_ip,
                "data": _data_size(octets),
            }
        )
    return rows


@router.get("/devices/{device_id}")
async def device_detail(
    request: Request, admin: AdminUser, session: Session, device_id: uuid.UUID
) -> Response:
    """One device: where it is now, its last sessions and the rejects that claimed it."""
    device = await _device_or_404(session, device_id)
    owner = await session.get(User, device.owner_id)
    now = dt.datetime.now(dt.UTC)
    present = await presence_for(
        request,
        session,
        [device],
        now,
        timeout=LOOKUP_TIMEOUT_S,
        default_interim_s=request.app.state.settings.acct_interim_s,
    )
    sessions = await recent_sessions(session, device.id, 10)
    ap_ids = {s.ap_id for s in sessions if s.ap_id is not None}
    aps = (
        {a.id: a for a in await session.scalars(select(WifiAp).where(WifiAp.id.in_(ap_ids)))}
        if ap_ids
        else {}
    )
    t = translator(request)
    rejects = [
        {
            "kind": t(f"auth.prereject.kind.{r.kind}")
            if t.has(f"auth.prereject.kind.{r.kind}")
            else r.kind,
            "mac": r.mac,
            "first_at": r.first_at,
            "last_at": r.last_at,
            "count": r.count,
        }
        for r in await recent_rejects(session, device.id, 10)
    ]
    return render(
        request,
        "admin_device.html",
        {
            "device": device,
            "owner": owner.username if owner is not None else "—",
            "p": present.get(device.id) or Presence("unknown"),
            "sessions": _session_rows(request, sessions, aps, now),
            "rejects": rejects,
            "now": now,
        },
        user=admin,
    )


def _like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _audit_params(request: Request) -> tuple[str | None, str | None]:
    cat = request.query_params.get("cat", "").strip().lower()
    q = request.query_params.get("q", "").strip()[:AUDIT_QUERY_MAX]
    return (cat if cat in AUDIT_CATEGORIES else None), (q or None)


async def _audit_rows(
    session: AsyncSession, cat: str | None, q: str | None
) -> list[tuple[AuditLog, str | None]]:
    actor = aliased(User)
    stmt = select(AuditLog, actor.username).outerjoin(actor, actor.id == AuditLog.actor_id)
    if cat == "system":
        stmt = stmt.where(AuditLog.actor_id.is_(None))
    elif cat:
        stmt = stmt.where(or_(*(AuditLog.action.like(p + "%") for p in _CAT_PREFIXES[cat])))
    if q:
        pattern = f"%{_like(q)}%"
        stmt = stmt.where(
            or_(
                AuditLog.action.ilike(pattern, escape="\\"),
                AuditLog.target.ilike(pattern, escape="\\"),
                actor.username.ilike(pattern, escape="\\"),
            )
        )
    stmt = stmt.order_by(AuditLog.at.desc(), AuditLog.id.desc()).limit(AUDIT_LIMIT)
    return [(e, u) for e, u in (await session.execute(stmt)).all()]


@router.get("/audit")
async def audit_page(request: Request, admin: AdminUser, session: Session) -> Response:
    cat, q = _audit_params(request)
    rows = await _audit_rows(session, cat, q)
    csv_query = urlencode([(k, v) for k, v in (("cat", cat), ("q", q)) if v])
    t = translator(request)
    names = await load_names(session, (e for e, _ in rows), request.app.state.site_labels)
    return render(
        request,
        "admin_audit.html",
        {
            "rows": [
                (e, actor, sentence(t, e, names), badge_label(t, e.action)) for e, actor in rows
            ],
            "limit": AUDIT_LIMIT,
            "cat": cat,
            "q": q,
            "categories": AUDIT_CATEGORIES,
            "csv_url": "/admin/audit.csv" + ("?" + csv_query if csv_query else ""),
            "filtered": bool(cat or q),
        },
        user=admin,
    )


@router.get("/audit.csv")
async def audit_csv(request: Request, admin: AdminUser, session: Session) -> Response:
    t = translator(request)
    cat, q = _audit_params(request)
    rows = await _audit_rows(session, cat, q)
    header = [
        t("audit.col_time"),
        t("audit.col_actor"),
        t("audit.col_action"),
        t("audit.col_target"),
        t("audit.col_detail"),
    ]
    lines = (
        [
            e.at.isoformat(),
            actor or t("audit.system"),
            e.action,
            e.target,
            "; ".join(f"{k}={'' if v is None else v}" for k, v in e.detail.items()),
        ]
        for e, actor in rows
    )
    return _csv_response(header, lines, "audit")


def _issuing_ca_not_after(request: Request) -> dt.datetime | None:
    """Expiry of the loaded issuing CA; None (shown as "not available") when it cannot be loaded.
    Only the exception type is logged."""
    try:
        return get_issuing_ca(request).cert.not_valid_after_utc
    except Exception as exc:
        log.warning("issuing CA not available for the security page: %s", type(exc).__name__)
        return None


@router.get("/security")
async def security_page(
    request: Request, admin: AdminUser, session: Session, site: str | None = None
) -> Response:
    """Read-only security overview (auth_events, devices, users, certificate expiry)."""
    settings: Settings = request.app.state.settings
    now = dt.datetime.now(dt.UTC)
    report = await build_report(
        session,
        now,
        ca_not_after=_issuing_ca_not_after(request),
        signer_not_after=cert_not_after(settings.profile_signer_cert_path),
        groups=settings.groups,
        sites=_site_names(request),
        site=_site_filter(request, site),
    )
    return render(
        request,
        "admin_security.html",
        {"r": report, "now": now},
        user=admin,
    )


@router.get("/ca")
async def ca_page(request: Request, admin: AdminUser, session: Session) -> Response:
    """The portal's certificates (public data only) and the dated issuing-CA renewal procedure."""
    settings: Settings = request.app.state.settings
    now = dt.datetime.now(dt.UTC)
    return render(
        request,
        "admin_ca.html",
        {"o": await ca_overview(settings, session, now), "now": now},
        user=admin,
    )
