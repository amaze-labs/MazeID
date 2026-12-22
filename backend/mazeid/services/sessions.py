"""Wi-Fi sessions and access points built from RADIUS accounting packets.

`apply_accounting` is the single entry point: it learns the access point, binds a session to a
device (never the other way round: no Device or User row is changed) and upserts the session.
The caller commits.
"""

import re
import uuid
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from sqlalchemy import Float, and_, cast, func, literal_column, or_, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.elements import ColumnElement

from mazeid.models import AuthEvent, AuthResult, Device, RadiusReject, WifiAp, WifiSession
from mazeid.radius import _clean
from mazeid.services.auth_stats import ap_key
from mazeid.services.omada_types import normalize_mac
from mazeid.services.presence import ACCT_FRESH, DEFAULT_INTERIM_S, STALE_FACTOR

if TYPE_CHECKING:
    from mazeid.radius_accounting import AcctRequest

CLASS_PREFIX = "mazeid:"
MAC_BIND_WINDOW = timedelta(seconds=3600)
MAX_BSSIDS = 16
INTERIM_RANGE = (30, 86400)
_INT = re.compile(r"[0-9]{1,20}")
_BSSID = re.compile(r"^(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")
_INT32_MAX = 2**31 - 1
_INT64_MAX = 2**63 - 1

_STATUS_NAMES = {
    "start": "start",
    "interim-update": "interim",
    "stop": "stop",
    "accounting-on": "on",
    "accounting-off": "off",
    "1": "start",
    "3": "interim",
    "2": "stop",
    "7": "on",
    "8": "off",
}


def status_kind(raw: str) -> str:
    """start | interim | stop | on | off | other, from a name or a numeric code."""
    return _STATUS_NAMES.get(raw.strip().lower(), "other")


def _int(raw: str, maximum: int) -> int | None:
    text = raw.strip()
    if not _INT.fullmatch(text):
        return None
    value = int(text)
    return value if value <= maximum else None


def nas_key_of(req: "AcctRequest") -> str:
    return _clean(req.nas_id, 64) or _clean(req.nas_ip, 64) or ""


def _bare(mac: str) -> str:
    return re.sub(r"[:\-.]", "", mac).lower()


def _octets(gigawords: str, octets: str) -> int | None:
    low = _int(octets, _INT64_MAX)
    high = _int(gigawords, 2**32)
    if low is None and high is None:
        return None
    total = (high or 0) * 2**32 + (low or 0)
    return total if total <= _INT64_MAX else None


def _class_token(raw: str) -> str | None:
    value = raw.strip()
    if value[:2].lower() == "0x":
        try:
            value = bytes.fromhex(value[2:]).decode("ascii")
        except ValueError:
            return None
    return value if value.startswith(CLASS_PREFIX) and len(value) <= 40 else None


def _bssid_of(called_station: str) -> str | None:
    match = _BSSID.match(_clean(called_station, 64) or "")
    return normalize_mac(match.group(0)) if match else None


async def touch_ap(
    session: AsyncSession, req: "AcctRequest", site: str | None, now: datetime, *, acct: bool
) -> WifiAp:
    """Upsert the access point of this packet (by nas_key); learn its BSSID and interim interval."""
    key = nas_key_of(req)
    if not key:
        raise ValueError("no NAS identity")
    await session.execute(
        insert(WifiAp)
        .values(
            nas_key=key,
            nas_ip=_clean(req.nas_ip, 64),
            nas_id=_clean(req.nas_id, 64),
            bssids=[],
            site=site,
            first_seen=now,
            last_seen=now,
        )
        .on_conflict_do_nothing(index_elements=["nas_key"])
    )
    ap = (
        await session.scalars(
            select(WifiAp)
            .where(WifiAp.nas_key == key)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).one()
    ap.last_seen = now
    if acct:
        ap.last_acct_at = now
    ap.nas_ip = _clean(req.nas_ip, 64) or ap.nas_ip
    ap.nas_id = _clean(req.nas_id, 64) or ap.nas_id
    if site is not None:
        ap.site = site
    bssid = _bssid_of(req.called_station)
    bssids = list(ap.bssids or [])
    if bssid is not None and bssid not in bssids:
        bssids.append(bssid)
        ap.bssids = bssids[-MAX_BSSIDS:]
    interim = _int(req.interim_interval, INTERIM_RANGE[1])
    if interim is not None and interim >= INTERIM_RANGE[0]:
        ap.interim_s = interim
    await session.flush()
    return ap


async def bind_device(
    session: AsyncSession, req: "AcctRequest", site: str | None, now: datetime
) -> tuple[uuid.UUID | None, str | None]:
    """The device this session belongs to: by the Class token we issued on accept, else by the
    latest accepted auth of the same MAC and site in the last hour. The user name never binds."""
    token = _class_token(req.class_)
    if token is not None:
        device_id = await session.scalar(
            select(AuthEvent.device_id)
            .where(
                AuthEvent.class_token == token,
                AuthEvent.result == AuthResult.accept,
                AuthEvent.device_id.is_not(None),
            )
            .limit(1)
        )
        if device_id is not None:
            return device_id, "class"
    bare = _bare(_clean(req.mac, 32) or "")
    if len(bare) == 12:
        device_id = await session.scalar(
            select(AuthEvent.device_id)
            .where(
                func.lower(
                    func.replace(
                        func.replace(func.replace(AuthEvent.mac, ":", ""), "-", ""), ".", ""
                    )
                )
                == bare,
                AuthEvent.result == AuthResult.accept,
                AuthEvent.device_id.is_not(None),
                AuthEvent.site.is_not_distinct_from(site),
                AuthEvent.at >= now - MAC_BIND_WINDOW,
            )
            .order_by(AuthEvent.at.desc())
            .limit(1)
        )
        if device_id is not None:
            return device_id, "mac"
    return None, None


async def apply_accounting(
    session: AsyncSession, req: "AcctRequest", site: str | None, now: datetime
) -> WifiSession | None:
    """Apply one accounting packet. None for Accounting-On/Off and unknown status types."""
    kind = status_kind(req.status)
    if kind == "other" or not nas_key_of(req):
        return None
    key = nas_key_of(req)
    ap = await touch_ap(session, req, site, now, acct=True)
    if kind in ("on", "off"):
        await session.execute(
            update(WifiSession)
            .where(WifiSession.nas_key == key, WifiSession.stopped_at.is_(None))
            .values(stopped_at=now, last_update_at=now, terminate_cause="nas_reboot")
        )
        return None
    session_id = _clean(req.session_id, 64) or ""
    if not session_id:
        return None

    session_time = _int(req.session_time, _INT32_MAX)
    octets_in = _octets(req.input_gigawords, req.input_octets)
    octets_out = _octets(req.output_gigawords, req.output_octets)
    mac = _clean(req.mac, 32)
    framed_ip = _clean(req.framed_ip, 64)
    cause = _clean(req.terminate_cause, 32)
    where = (WifiSession.nas_key == key, WifiSession.session_id == session_id)
    counters = {
        "octets_in": octets_in,
        "octets_out": octets_out,
        "session_time": session_time,
        "last_update_at": now,
    }

    async def create(stopped: bool, *, reset: bool) -> None:
        device_id, bound_by = await bind_device(session, req, site, now)
        values = {
            "nas_key": key,
            "session_id": session_id,
            "device_id": device_id,
            "bound_by": bound_by,
            "user_name": _clean(req.user_name, 128),
            "mac": normalize_mac(mac)[:32] if mac else None,
            "site": site,
            "ap_id": ap.id,
            "called_station": _clean(req.called_station, 64),
            "framed_ip": framed_ip,
            "started_at": now - timedelta(seconds=session_time or 0),
            "stopped_at": now if stopped else None,
            "terminate_cause": cause if stopped else None,
            **counters,
        }
        stmt = insert(WifiSession).values(**values)
        if reset:
            skip = {"id", "nas_key", "session_id"}
            stmt = stmt.on_conflict_do_update(
                constraint="uq_wifi_sessions_nas_key_session_id",
                set_={k: stmt.excluded[k] for k in values if k not in skip},
            )
        else:
            stmt = stmt.on_conflict_do_nothing(constraint="uq_wifi_sessions_nas_key_session_id")
        await session.execute(stmt)

    if kind == "start":
        await create(False, reset=True)
    else:
        changes: dict[str, object] = {k: v for k, v in counters.items() if v is not None}
        changes["last_update_at"] = now
        if framed_ip is not None:
            changes["framed_ip"] = framed_ip
        if kind == "stop":
            changes["stopped_at"] = now
            changes["terminate_cause"] = cause
        open_row: ColumnElement[bool] = WifiSession.stopped_at.is_(None)
        if kind in ("interim", "stop"):
            # a row the portal closed as lost is revived by a real interim and finalised by a
            # real Stop (real cause, stop time and counters); a nas_reboot stays closed
            open_row = or_(open_row, WifiSession.terminate_cause == "lost")
        if kind == "interim":
            changes["stopped_at"] = None
            changes["terminate_cause"] = None
        res = await session.execute(update(WifiSession).where(*where, open_row).values(**changes))
        if res.rowcount == 0:  # type: ignore[attr-defined]
            await create(kind == "stop", reset=False)  # missing: create; closed: stays closed
    return await session.scalar(
        select(WifiSession).where(*where).execution_options(populate_existing=True)
    )


def _open_and_recent(now: datetime, default_interim_s: int) -> ColumnElement[bool]:
    """An open session (no Stop) heard from within 3 x its AP's interim interval: the sessions
    `presence_for` calls connected or stale. Needs `wifi_aps` outer-joined."""
    interim = func.coalesce(WifiAp.interim_s, default_interim_s)
    window = cast(interim * STALE_FACTOR, Float) * literal_column("interval '1 second'")
    return and_(WifiSession.stopped_at.is_(None), WifiSession.last_update_at + window >= now)


def connected_device_exists(
    now: datetime, default_interim_s: int = DEFAULT_INTERIM_S
) -> ColumnElement[bool]:
    """EXISTS: this device (correlated `Device`) has an open, recent accounting session."""
    return (
        select(1)
        .select_from(WifiSession)
        .outerjoin(WifiAp, WifiAp.id == WifiSession.ap_id)
        .where(WifiSession.device_id == Device.id, _open_and_recent(now, default_interim_s))
        .exists()
    )


async def connected_by_owner(
    session: AsyncSession, now: datetime, default_interim_s: int = DEFAULT_INTERIM_S
) -> dict[uuid.UUID, int]:
    """Live devices with an open, recent accounting session, per owner: one query."""
    rows = await session.execute(
        select(Device.owner_id, func.count())
        .where(Device.revoked_at.is_(None), connected_device_exists(now, default_interim_s))
        .group_by(Device.owner_id)
    )
    return {owner: n for owner, n in rows.all()}


async def open_clients_by_ap(
    session: AsyncSession, now: datetime, default_interim_s: int = DEFAULT_INTERIM_S
) -> dict[str, int] | None:
    """Open sessions per access point, keyed by the AP's address as 12 upper-case hex digits
    (the Called-Station-Id, same shape as `auth_stats.ap_key`), when any AP reported accounting
    in the last hour; None when none did (the controller then answers). Names play no part, so
    a renamed or unnamed AP is counted all the same."""
    fresh = await session.scalar(
        select(func.count()).select_from(WifiAp).where(WifiAp.last_acct_at >= now - ACCT_FRESH)
    )
    if not fresh:
        return None
    key = ap_key(WifiSession.called_station)
    rows = await session.execute(
        select(key, func.count())
        .select_from(WifiSession)
        .outerjoin(WifiAp, WifiAp.id == WifiSession.ap_id)
        .where(_open_and_recent(now, default_interim_s), key != "")
        .group_by(key)
    )
    return {digits: n for digits, n in rows.all()}


async def recent_sessions(
    session: AsyncSession, device_id: uuid.UUID, limit: int = 10
) -> list[WifiSession]:
    """The device's newest sessions, newest first."""
    return list(
        await session.scalars(
            select(WifiSession)
            .where(WifiSession.device_id == device_id)
            .order_by(WifiSession.last_update_at.desc(), WifiSession.id.desc())
            .limit(limit)
        )
    )


async def recent_rejects(
    session: AsyncSession, device_id: uuid.UUID, limit: int = 10
) -> list[RadiusReject]:
    """Pre-portal rejects that claimed this device (by certificate), newest first."""
    return list(
        await session.scalars(
            select(RadiusReject)
            .where(RadiusReject.claimed_device_id == device_id)
            .order_by(RadiusReject.last_at.desc(), RadiusReject.id.desc())
            .limit(limit)
        )
    )
