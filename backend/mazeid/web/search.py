"""Global search: a results page (works without JavaScript) and the JSON the ⌘K palette reads.

An admin finds devices by name, serial prefix, MAC, owner and users; everyone else finds only their
own devices by name. Both answers come from `run_search`, so the page and the JSON never disagree.
"""

import datetime as dt
import re
import uuid
from dataclasses import asdict, dataclass
from typing import Annotated, Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import ColumnElement, func, or_, select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.auth.deps import CurrentUser
from mazeid.db import get_session
from mazeid.i18n import Translator, get_translator
from mazeid.models import Device, RadiusReject, User, WifiAp, WifiSession
from mazeid.services.device_stats import ap_mac
from mazeid.services.omada_types import normalize_mac
from mazeid.web.templating import PLATFORM_LABELS, ago, render, translator

router = APIRouter()

Session = Annotated[AsyncSession, Depends(get_session)]

MIN_QUERY = 2
MAX_QUERY = 40
MAX_RESULTS = 20
CERT_MIN_DIGITS = 8
MAX_ADDRESSES = 5  # addresses seen only in accounting or rejects, out of MAX_RESULTS
MIN_USERS = 6  # users keep room even when many devices match
_HEXISH = re.compile(r"^[0-9a-fA-F:.\-]+$")
NO_STORE = {"Cache-Control": "no-store"}


@dataclass(frozen=True)
class Hit:
    kind: str  # "device" | "user" | "address"
    label: str
    sub: str
    href: str
    badges: tuple[str, ...] = ()  # "revoked" | "archived" | "replaced"


def _like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def clean_query(raw: str | None) -> str:
    return (raw or "").strip()[:MAX_QUERY]


def _hex_part(q: str) -> str | None:
    """The query as lowercase hex without separators, when it can be a serial or MAC fragment
    (at least 4 hex digits; colons, dots and dashes ignored)."""
    if not _HEXISH.match(q):
        return None
    digits = re.sub(r"[:.\-]", "", q).lower()
    if len(digits) < 4 or not re.fullmatch(r"[0-9a-f]+", digits):
        return None
    return digits


def _cert_part(q: str) -> str | None:
    """The query as lowercase hex when it can be a fragment of a certificate ID (a UUID): at least
    8 hex digits, hyphens ignored."""
    if not re.fullmatch(r"[0-9a-fA-F\-]+", q):
        return None
    digits = q.replace("-", "").lower()
    if len(digits) < CERT_MIN_DIGITS or len(digits) > 32:
        return None
    return digits


def _device_hit(device: Device, owner: str | None, direct: bool = False) -> Hit:
    platform = PLATFORM_LABELS[device.platform]
    admin_view = owner is not None
    sub = f"{owner} · {platform} · {device.serial[:8]}" if admin_view else platform
    href = "/devices"
    if admin_view:
        # Found by certificate ID: the list hides archived and revoked devices, the page does not.
        href = f"/admin/devices/{device.id}" if direct else f"/admin?q={quote(device.name)}"
    badges = tuple(
        badge
        for badge, on in (
            ("revoked", device.revoked_at is not None),
            ("archived", device.archived_at is not None),
            ("replaced", device.replaced_by_id is not None),
        )
        if on
    )
    return Hit("device", device.name, sub, href, badges)


def _bare(column: Any) -> ColumnElement[str]:
    """A MAC column as lowercase hex without separators, whatever way it was written."""
    return func.lower(func.replace(func.replace(func.replace(column, ":", ""), "-", ""), ".", ""))


async def _address_hits(
    session: AsyncSession, digits: str, t: Translator, now: dt.datetime
) -> list[Hit]:
    """Addresses seen only in accounting sessions or pre-portal rejects: one hit per distinct MAC
    that is not a live device's last MAC. Two queries, each limited; the match is the same
    "contains these hex digits" as the device MAC search."""
    known = select(_bare(Device.last_mac)).where(
        Device.archived_at.is_(None), Device.last_mac.is_not(None)
    )
    s_key = _bare(WifiSession.mac)
    sess_stmt = (
        select(WifiSession.mac, WifiSession.last_update_at, WifiSession.called_station, WifiAp.name)
        .ext(distinct_on(s_key))
        .outerjoin(WifiAp, WifiAp.id == WifiSession.ap_id)
        .where(WifiSession.mac.is_not(None), s_key.like(f"%{digits}%"), s_key.not_in(known))
        .order_by(s_key, WifiSession.last_update_at.desc())
        .limit(MAX_ADDRESSES)
    )
    r_key = _bare(RadiusReject.mac)
    rej_stmt = (
        select(
            func.max(RadiusReject.mac), func.sum(RadiusReject.count), func.max(RadiusReject.last_at)
        )
        .where(RadiusReject.mac.is_not(None), r_key.like(f"%{digits}%"), r_key.not_in(known))
        .group_by(r_key)
        .order_by(func.max(RadiusReject.last_at).desc())
        .limit(MAX_ADDRESSES)
    )
    found: dict[str, tuple[dt.datetime | None, list[str]]] = {}
    for mac, seen, called, ap_name in (await session.execute(sess_stmt)).all():
        label = normalize_mac(mac or "")
        where = ap_name or ap_mac(called) or "—"
        sub = t("search.addr_session", when=ago(seen, t.lang, now), ap=where)
        found[label] = (seen, [sub])
    for mac, count, last in (await session.execute(rej_stmt)).all():
        label = normalize_mac(mac or "")
        sub = t.plural("search.addr_rejects", int(count or 0), when=ago(last, t.lang, now))
        at, subs = found.get(label, (last, []))
        found[label] = (max(filter(None, (at, last)), default=None), [*subs, sub])
    order = sorted(
        found.items(),
        key=lambda kv: kv[1][0] or dt.datetime.min.replace(tzinfo=dt.UTC),
        reverse=True,
    )
    return [
        Hit("address", label, " · ".join(subs), f"/admin/auth?q={quote(label)}")
        for label, (_, subs) in order[:MAX_ADDRESSES]
    ]


async def run_search(
    session: AsyncSession,
    user: User,
    is_admin: bool,
    raw: str | None,
    t: Translator | None = None,
) -> list[Hit]:
    q = clean_query(raw)
    if len(q) < MIN_QUERY:
        return []
    pattern = f"%{_like(q)}%"
    if not is_admin:
        stmt = (
            select(Device)
            .where(
                Device.owner_id == user.id,
                Device.archived_at.is_(None),
                Device.name.ilike(pattern, escape="\\"),
            )
            .order_by(Device.name, Device.id)
            .limit(MAX_RESULTS)
        )
        return [_device_hit(d, None) for d in (await session.scalars(stmt)).all()]

    conds = [
        Device.name.ilike(pattern, escape="\\"),
        Device.last_mac.ilike(pattern, escape="\\"),
        User.username.ilike(pattern, escape="\\"),
        User.display_name.ilike(pattern, escape="\\"),
    ]
    digits = _hex_part(q)
    if digits:
        conds.append(Device.serial.like(f"{digits}%"))
        bare_mac = func.lower(func.replace(func.replace(Device.last_mac, ":", ""), "-", ""))
        conds.append(bare_mac.like(f"%{digits}%"))
    dev_stmt = (
        select(Device, User.username)
        .join(User, User.id == Device.owner_id)
        .where(Device.archived_at.is_(None), or_(*conds))
        .order_by(Device.name, Device.id)
        .limit(MAX_RESULTS)
    )
    devices: list[tuple[Device, str]] = [(d, o) for d, o in (await session.execute(dev_stmt)).all()]
    cert = _cert_part(q)
    by_cert_ids: set[uuid.UUID] = set()
    if cert:
        # A certificate ID finds the device whatever its state, so archived ones are included.
        cert_stmt = (
            select(Device, User.username)
            .join(User, User.id == Device.owner_id)
            .where(func.replace(func.lower(Device.cert_cn), "-", "").like(f"{cert}%"))
            .order_by(Device.name, Device.id)
            .limit(MAX_RESULTS)
        )
        by_cert = (await session.execute(cert_stmt)).all()
        seen = by_cert_ids = {d.id for d, _ in by_cert}
        devices = [(d, o) for d, o in by_cert] + [(d, o) for d, o in devices if d.id not in seen]
    user_stmt = (
        select(User)
        .where(
            or_(
                User.username.ilike(pattern, escape="\\"),
                User.display_name.ilike(pattern, escape="\\"),
            )
        )
        .order_by(User.username)
        .limit(MAX_RESULTS)
    )
    users = (await session.scalars(user_stmt)).all()
    addresses = (
        await _address_hits(session, digits, t or get_translator("en"), dt.datetime.now(dt.UTC))
        if digits
        else []
    )
    budget = MAX_RESULTS - len(addresses)
    # Users get at least MIN_USERS slots, and every slot devices leave free; devices fill the rest.
    n_users = min(len(users), max(MIN_USERS, budget - len(devices)))
    n_devices = min(len(devices), budget - n_users)
    hits = [_device_hit(d, owner, d.id in by_cert_ids) for d, owner in devices[:n_devices]]
    for u in users[:n_users]:
        hits.append(
            Hit(
                "user",
                u.display_name or u.username,
                u.username if u.display_name else (u.email or ""),
                f"/admin/users?q={quote(u.username)}",
            )
        )
    return hits + addresses


def _is_admin(request: Request, user: User) -> bool:
    return bool(request.app.state.settings.groups.role(user.groups or []) == "admin")


@router.get("/search")
async def search_page(
    request: Request, user: CurrentUser, session: Session, q: str | None = None
) -> Response:
    query = clean_query(q)
    admin = _is_admin(request, user)
    hits = await run_search(session, user, admin, query, translator(request))
    return render(
        request,
        "search.html",
        {
            "q": query,
            "hits": hits,
            "is_admin_search": admin,
            "too_short": 0 < len(query) < MIN_QUERY,
        },
        user=user,
    )


@router.get("/search.json")
async def search_json(
    request: Request, user: CurrentUser, session: Session, q: str | None = None
) -> Response:
    hits = await run_search(session, user, _is_admin(request, user), q, translator(request))
    return JSONResponse([asdict(h) for h in hits], headers=NO_STORE)
