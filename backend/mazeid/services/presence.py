"""Is a device connected now? Vendor-neutral, from RADIUS accounting sessions, with the Wi-Fi
controller (Omada / UniFi) as fallback when accounting says nothing and as enrichment (host name,
model) when it does. A fixed number of queries, whatever the number of devices."""

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

from fastapi import Request
from sqlalchemy import or_, select
from sqlalchemy.dialects.postgresql import array, distinct_on
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.models import Device, WifiAp, WifiSession
from mazeid.services.device_stats import ap_mac
from mazeid.services.omada_types import ClientInfo, normalize_mac
from mazeid.web.clients import client_info

State = Literal["connected", "stale", "not_connected", "unknown"]
Source = Literal["radius", "controller"]

# The interval the portal asks for (WIFI_ACCT_INTERIM_S default): used only where no settings
# are at hand; callers pass settings.acct_interim_s.
DEFAULT_INTERIM_S = 300
ACCT_FRESH = timedelta(hours=1)
CONNECTED_FACTOR = 2.5
STALE_FACTOR = 3.0


@dataclass(frozen=True)
class Presence:
    state: State
    source: Source | None = None
    ip: str | None = None
    ap: str | None = None
    mac: str | None = None
    since: datetime | None = None
    last_seen: datetime | None = None
    private_mac: bool = False
    new_address: bool = False
    host_name: str | None = None  # controller only
    model: str | None = None  # controller only


def interim_for(ap: WifiAp | None, default_interim_s: int = DEFAULT_INTERIM_S) -> int:
    return ap.interim_s if ap is not None and ap.interim_s else default_interim_s


def live_state(
    s: WifiSession,
    ap: WifiAp | None,
    now: datetime,
    default_interim_s: int = DEFAULT_INTERIM_S,
) -> State:
    if s.stopped_at is not None:
        return "not_connected"
    age = (now - s.last_update_at).total_seconds()
    interim = interim_for(ap, default_interim_s)
    if age <= CONNECTED_FACTOR * interim:
        return "connected"
    if age <= STALE_FACTOR * interim:
        return "stale"
    return "not_connected"


def is_private_mac(mac: str) -> bool:
    """Locally-administered bit of the first octet (a randomised / private Wi-Fi address)."""
    try:
        return bool(int(mac.strip()[:2], 16) & 0x02)
    except ValueError:
        return False


def _fresh(ap: WifiAp, now: datetime) -> bool:
    return ap.last_acct_at is not None and now - ap.last_acct_at <= ACCT_FRESH


def _same_mac(a: str | None, b: str | None) -> bool:
    return bool(a) and bool(b) and normalize_mac(a or "") == normalize_mac(b or "")


async def _latest_sessions(
    session: AsyncSession, ids: Sequence[uuid.UUID]
) -> dict[uuid.UUID, WifiSession]:
    rows = await session.execute(
        select(WifiSession)
        .ext(distinct_on(WifiSession.device_id))
        .where(WifiSession.device_id.in_(ids))
        .order_by(
            WifiSession.device_id,
            WifiSession.stopped_at.is_(None).desc(),  # a live session beats a newer stopped one
            WifiSession.last_update_at.desc(),
        )
    )
    return {s.device_id: s for s in rows.scalars() if s.device_id is not None}


async def _aps(
    session: AsyncSession,
    sessions: dict[uuid.UUID, WifiSession],
    devices: Sequence[Device],
) -> list[WifiAp]:
    ap_ids = {s.ap_id for s in sessions.values() if s.ap_id is not None}
    bssids = {m for d in devices if (m := ap_mac(d.last_ap))}
    sites = {d.last_site for d in devices if d.last_site}
    conds = []
    if ap_ids:
        conds.append(WifiAp.id.in_(ap_ids))
    if bssids:
        conds.append(WifiAp.bssids.has_any(array(sorted(bssids))))
    if sites:
        conds.append(WifiAp.site.in_(sites))
    if not conds:
        return []
    return list((await session.execute(select(WifiAp).where(or_(*conds)))).scalars())


def _no_session_state(d: Device, aps: list[WifiAp], now: datetime) -> State:
    """Accounting never named a session for this device: is the AP it uses reporting at all?"""
    bssid = ap_mac(d.last_ap)
    mine = [a for a in aps if bssid and bssid in (a.bssids or [])]
    if not mine:
        mine = [a for a in aps if d.last_site and a.site == d.last_site]
    return "not_connected" if any(_fresh(a, now) for a in mine) else "unknown"


async def presence_for(
    request: Request,
    session: AsyncSession,
    devices: Sequence[Device],
    now: datetime,
    *,
    timeout: float | None = None,
    default_interim_s: int = DEFAULT_INTERIM_S,
) -> dict[uuid.UUID, Presence]:
    if not devices:
        return {}
    live = [d for d in devices if d.revoked_at is None]
    sessions = await _latest_sessions(session, [d.id for d in live]) if live else {}
    aps = await _aps(session, sessions, live) if live else []
    by_id = {a.id: a for a in aps}

    out: dict[uuid.UUID, Presence] = {}
    pending: dict[uuid.UUID, tuple[Device, State, WifiSession | None]] = {}
    for d in devices:
        mac = normalize_mac(d.last_mac) if d.last_mac else None
        if d.revoked_at is not None:
            out[d.id] = Presence(
                "not_connected",
                mac=mac,
                last_seen=d.last_seen_at,
                private_mac=bool(mac) and is_private_mac(mac or ""),
            )
            continue
        s = sessions.get(d.id)
        if s is not None:
            ap = by_id.get(s.ap_id) if s.ap_id is not None else None
            state = live_state(s, ap, now, default_interim_s)
            if state == "not_connected":
                state = _no_session_state(d, aps, now)
        else:
            state = _no_session_state(d, aps, now)
        pending[d.id] = (d, state, s)

    wanted = [d for d, state, _ in pending.values() if state in ("unknown", "connected", "stale")]
    info: dict[uuid.UUID, ClientInfo | None] = {}
    if wanted:
        info = await (
            client_info(request, wanted)
            if timeout is None
            else client_info(request, wanted, timeout=timeout)
        )

    for did, (d, state, s) in pending.items():
        ci = info.get(did)
        if s is not None and state != "unknown":
            ap = by_id.get(s.ap_id) if s.ap_id is not None else None
            mac = s.mac or (normalize_mac(d.last_mac) if d.last_mac else None)
            enrich = state in ("connected", "stale") and ci is not None
            out[did] = Presence(
                state,
                "radius" if state in ("connected", "stale") else None,
                ip=s.framed_ip if state in ("connected", "stale") else None,
                ap=(ap.name if ap is not None and ap.name else None)
                or (ci.ap_name if enrich and ci is not None else None)
                or ap_mac(s.called_station),
                mac=mac,
                since=s.started_at if state in ("connected", "stale") else None,
                last_seen=s.stopped_at or s.last_update_at,
                private_mac=bool(mac) and is_private_mac(mac or ""),
                new_address=bool(s.mac and d.last_mac) and not _same_mac(s.mac, d.last_mac),
                host_name=ci.host_name if enrich and ci is not None else None,
                model=ci.model if enrich and ci is not None else None,
            )
            continue
        mac = normalize_mac(d.last_mac) if d.last_mac else None
        base = {
            "mac": mac,
            "private_mac": bool(mac) and is_private_mac(mac or ""),
            "last_seen": (s.stopped_at or s.last_update_at) if s is not None else d.last_seen_at,
        }
        # No address on record: the controller cannot have been asked about this device.
        if state == "unknown" and did in info and d.last_mac:
            if ci is not None and ci.connected:
                out[did] = Presence(
                    "connected",
                    "controller",
                    ip=ci.ip,
                    ap=ci.ap_name,
                    host_name=ci.host_name,
                    model=ci.model,
                    **{**base, "last_seen": now},  # type: ignore[arg-type]
                )
            else:
                out[did] = Presence(
                    "not_connected",
                    "controller",
                    host_name=ci.host_name if ci else None,
                    model=ci.model if ci else None,
                    **base,  # type: ignore[arg-type]
                )
            continue
        out[did] = Presence(state, **base)  # type: ignore[arg-type]
    return out


__all__ = [
    "ACCT_FRESH",
    "DEFAULT_INTERIM_S",
    "Presence",
    "State",
    "Source",
    "interim_for",
    "is_private_mac",
    "live_state",
    "presence_for",
]
