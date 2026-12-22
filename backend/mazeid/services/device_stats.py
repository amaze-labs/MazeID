"""Per-device connection stats for the owner's own "my devices" page.

Two aggregate queries over auth_events for all of one user's devices (index on
(device_id, at DESC)); nothing per device, nothing that writes. Serials are never selected.

"7 days" means the last 7 calendar days local time (today and the 6 before), so the strip's
bars add up to the 7-day number shown next to them; "24 h" is a rolling window.
"""

import datetime as dt
import re
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field

from sqlalchemy import Date, cast, func, select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.models import AuthEvent, AuthResult
from mazeid.radius import REASONS
from mazeid.services.omada_types import normalize_mac
from mazeid.tz import local_zone

DAYS = 7
DAY = dt.timedelta(days=1)
OTHER_REASON = "other"

_LEADING_MAC = re.compile(r"^((?:[0-9A-Fa-f]{2}[-:]){5}[0-9A-Fa-f]{2})(?=:|$)")


def ap_mac(called_station: str | None) -> str | None:
    """The AP part of a Called-Station-Id ("<AP MAC>:<SSID>"), normalised; anything that does not
    start with a MAC is returned as it is (minus a trailing ":<SSID>")."""
    if not called_station:
        return None
    m = _LEADING_MAC.match(called_station.strip())
    if m:
        return normalize_mac(m.group(1))
    head = called_station.strip().split(":", 1)[0]
    return head or None


def window_days(now: dt.datetime) -> list[dt.date]:
    """The 7 local calendar days ending today, oldest first."""
    today = now.astimezone(local_zone()).date()
    return [today - dt.timedelta(days=n) for n in range(DAYS - 1, -1, -1)]


def _window_start(now: dt.datetime) -> dt.datetime:
    first = window_days(now)[0]
    return dt.datetime.combine(first, dt.time(0), tzinfo=local_zone())


@dataclass
class DeviceStats:
    day: int = 0  # accepted joins, last 24 h
    week: int = 0  # accepted joins, last 7 Rome calendar days (= sum of per_day)
    per_day: list[tuple[dt.date, int]] = field(default_factory=list)
    last_vlan: int | None = None  # VLAN of the last accepted join (any age within retention)
    last_station: str | None = None  # Called-Station-Id of the last accepted join
    rejected: int = 0  # rejected attempts, last 7 Rome calendar days
    last_reject_reason: str | None = None  # of the newest of those (a known reason or "other")

    @property
    def peak(self) -> int:
        return max((n for _, n in self.per_day), default=0)


async def device_stats(
    session: AsyncSession, device_ids: Sequence[uuid.UUID], now: dt.datetime
) -> dict[uuid.UUID, DeviceStats]:
    """Stats for each of `device_ids` (the caller passes only the owner's own devices)."""
    days = window_days(now)
    out = {d: DeviceStats(per_day=[(day, 0) for day in days]) for d in device_ids}
    if not device_ids:
        return out
    since = _window_start(now)
    local_day = cast(func.timezone(local_zone().key, AuthEvent.at), Date)

    # 1) counts per device, Rome day and result (+ the rolling 24 h accepted count).
    counts = await session.execute(
        select(
            AuthEvent.device_id,
            local_day,
            AuthEvent.result,
            func.count(),
            func.count().filter(AuthEvent.at >= now - DAY),
        )
        .where(AuthEvent.device_id.in_(device_ids), AuthEvent.at >= since, AuthEvent.at <= now)
        .group_by(AuthEvent.device_id, local_day, AuthEvent.result)
    )
    index = {day: i for i, day in enumerate(days)}
    for device_id, day, result, n, n_day in counts.all():
        stats = out.get(device_id) if device_id is not None else None
        if stats is None or day not in index:
            continue
        if result is AuthResult.accept:
            stats.week += n
            stats.day += n_day
            i = index[day]
            stats.per_day[i] = (day, stats.per_day[i][1] + n)
        else:
            stats.rejected += n

    # 2) the newest event per device and result: last VLAN / AP, last reject reason.
    last = await session.execute(
        select(
            AuthEvent.device_id,
            AuthEvent.result,
            AuthEvent.at,
            AuthEvent.vlan,
            AuthEvent.called_station,
            AuthEvent.reason,
        )
        .where(AuthEvent.device_id.in_(device_ids), AuthEvent.at <= now)
        .ext(distinct_on(AuthEvent.device_id, AuthEvent.result))
        .order_by(AuthEvent.device_id, AuthEvent.result, AuthEvent.at.desc(), AuthEvent.id.desc())
    )
    for device_id, result, at, vlan, station, reason in last.all():
        stats = out.get(device_id) if device_id is not None else None
        if stats is None:
            continue
        if result is AuthResult.accept:
            stats.last_vlan = vlan
            stats.last_station = station
        elif at >= since:
            stats.last_reject_reason = reason if reason in REASONS else OTHER_REASON
    return out


__all__ = ["DeviceStats", "ap_mac", "device_stats", "window_days"]
