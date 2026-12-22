"""Read-only RADIUS statistics for the admin Autenticazioni page (/admin/auth) and its live feed.

Everything comes from `auth_events`; percentiles and buckets are computed in SQL. Data the portal
never received (a FreeRADIUS `server` name, the cache answers) is reported as missing, never
estimated. Nothing here writes, and nothing runs on the RADIUS path.
"""

import datetime as dt
import re
import statistics
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import ColumnElement, Interval, func, literal, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import InstrumentedAttribute

from mazeid.models import AuthEvent, AuthResult, Device, RadiusReject, User
from mazeid.radius import REASONS
from mazeid.services.omada_types import ApInfo, normalize_mac
from mazeid.services.security import OTHER_REASON
from mazeid.tz import local_zone

# window name -> (length, bucket size)
WINDOWS: dict[str, tuple[dt.timedelta, dt.timedelta]] = {
    "1h": (dt.timedelta(hours=1), dt.timedelta(minutes=5)),
    "24h": (dt.timedelta(hours=1) * 24, dt.timedelta(hours=1)),
    "7d": (dt.timedelta(days=7), dt.timedelta(hours=6)),
}
DEFAULT_WINDOW = "24h"
HOUR = dt.timedelta(hours=1)
EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.UTC)
LOCAL_WINDOWS = {"7d"}  # buckets aligned to local wall-clock hours, so a day starts at midnight

CHAIN_OK = dt.timedelta(minutes=5)
CHAIN_WARN = HOUR
SPIKE_FACTOR = 3
SPIKE_MIN = 5
AP_ROWS = 50
FEED_MAX = 50


@dataclass(frozen=True)
class Bucket:
    start: dt.datetime
    accepted: int
    rejected: int


@dataclass(frozen=True)
class ApRow:
    mac: str
    name: str  # the controller's name, else the MAC
    model: str | None  # "EAP650 · 5 GHz ch 100": model, then band and channel when reported
    site: str | None
    accepted: int
    rejected: int
    p95: int | None
    clients: int | None = None  # connected now, from the IP lookup (None = not available)

    @property
    def success(self) -> float | None:
        total = self.accepted + self.rejected
        return None if total == 0 else self.accepted / total


@dataclass(frozen=True)
class ChainRow:
    kind: str  # "server" | "portal" | "unknown" (FreeRADIUS sends no server name)
    name: str | None  # None: the page's own label
    requests: int | None
    p95: int | None
    last_seen: dt.datetime | None
    state: str  # ok | warn | idle
    # Servers only: one row per server and site (the Deployment has the same name at every site).
    site: str | None = None
    # Pods of this Deployment seen within CHAIN_WARN (0: none, or a name without a pod suffix).
    pods: int = 0


@dataclass(frozen=True)
class Spike:
    start: dt.datetime
    end: dt.datetime
    count: int
    device: str | None  # the device's name, else None (the serial is then used)
    serial: str
    reason: str | None


@dataclass
class AuthStats:
    since: dt.datetime
    now: dt.datetime
    window: str
    accepted: int = 0
    rejected: int = 0
    devices: int = 0
    p50: int | None = None
    p95: int | None = None
    buckets: list[Bucket] = field(default_factory=list)
    by_reason: dict[str, int] = field(default_factory=dict)
    aps: list[ApRow] = field(default_factory=list)
    chain: list[ChainRow] = field(default_factory=list)
    spike: Spike | None = None

    @property
    def total(self) -> int:
        return self.accepted + self.rejected

    @property
    def success_rate(self) -> float | None:
        return None if self.total == 0 else self.accepted / self.total


def _in_site(site: str | None) -> list[ColumnElement[bool]]:
    return [] if site is None else [AuthEvent.site == site]


def _p(fraction: float) -> ColumnElement[float]:
    """percentile_cont over the non-null `duration_ms` (NULL when there is none)."""
    return func.percentile_cont(fraction).within_group(AuthEvent.duration_ms.asc())


def _ms(value: float | None) -> int | None:
    return None if value is None else round(value)


def _floor(moment: dt.datetime, size: dt.timedelta) -> dt.datetime:
    return EPOCH + ((moment - EPOCH) // size) * size


def _bin(size: dt.timedelta, local: bool = False) -> ColumnElement[dt.datetime]:
    """The start of the bucket of `at`. `local`: buckets are `size` of wall-clock time in the
    portal's time zone (DST-safe: a 6 h bucket starts at 00, 06, 12, 18 local, whatever the day's
    length); otherwise a fixed grid from the epoch."""
    if not local:
        return func.date_bin(literal(size, Interval()), AuthEvent.at, literal(EPOCH))
    naive = func.timezone(local_zone().key, AuthEvent.at)
    origin = literal(EPOCH.replace(tzinfo=None))
    return func.timezone(local_zone().key, func.date_bin(literal(size, Interval()), naive, origin))


def _bucket_starts(
    since: dt.datetime, now: dt.datetime, size: dt.timedelta, local: bool
) -> list[dt.datetime]:
    """Every bucket start from the one holding `since` to the one holding `now`."""
    if not local:
        starts = []
        cursor = _floor(since, size)
        while cursor <= now:
            starts.append(cursor)
            cursor += size
        return starts
    wall = since.astimezone(local_zone()).replace(tzinfo=None)
    step_h = size // HOUR
    cursor = wall.replace(hour=wall.hour // step_h * step_h, minute=0, second=0, microsecond=0)
    starts = []
    while True:
        # A wall time that happens twice (or never) on a DST day: the later instant, like Postgres.
        start = max(
            cursor.replace(tzinfo=local_zone(), fold=fold).astimezone(dt.UTC) for fold in (0, 1)
        )
        if start > now:
            return starts
        starts.append(start)
        cursor += size


_AP_MAC = r"^(?:[0-9A-Fa-f]{2}[:-]?){5}[0-9A-Fa-f]{2}"  # a MAC at the start of Called-Station-Id


def ap_mac(called_station: str | None) -> str | None:
    """The AP's MAC out of Called-Station-Id ("AA-BB-..:SSID", "aa:bb:..", "AABBCCDDEEFF"),
    normalised like every other MAC; None when it does not start with one."""
    m = re.match(_AP_MAC, called_station or "")
    return normalize_mac(m.group(0)) if m else None


def ap_key(column: Any = None) -> ColumnElement[str]:
    """The same value in SQL, as 12 upper-case hex digits (`ap_mac` dashes it): what the per-AP
    rows group by, so they agree with the feed's `ap_mac` for every spelling."""
    found = func.substring(AuthEvent.called_station if column is None else column, literal(_AP_MAC))
    return func.upper(func.regexp_replace(found, "[^0-9a-fA-F]", "", "g"))


def ap_model_line(info: ApInfo | None) -> str | None:
    if info is None or not info.model:
        return None
    parts = [info.model]
    if info.band:
        parts.append(info.band)
    if info.channel is not None:
        parts.append(f"ch {info.channel}")
    return " · ".join(parts)


# A Kubernetes pod name: <deployment>-<pod-template-hash>-<5 characters>, both from Kubernetes'
# safe alphabet (no vowels, no 0/1/3). FreeRADIUS sends its pod name (RADIUS_INSTANCE) and the
# portal records its own, so every rollout makes new names: the chain groups them by Deployment
# instead of growing a row per pod ever seen.
_POD_SUFFIX = "-[bcdfghjklmnpqrstvwxz2456789]{6,10}-[bcdfghjklmnpqrstvwxz2456789]{5}$"


def _deployment(column: InstrumentedAttribute[str | None]) -> ColumnElement[str]:
    return func.regexp_replace(column, _POD_SUFFIX, "")


def _chain_state(last: dt.datetime | None, now: dt.datetime) -> str:
    if last is None:
        return "idle"
    age = now - last
    return "ok" if age <= CHAIN_OK else "warn" if age <= CHAIN_WARN else "idle"


async def _chain(
    session: AsyncSession, since: dt.datetime, site: str | None, now: dt.datetime
) -> list[ChainRow]:
    rows: list[ChainRow] = []
    for column, kind in ((AuthEvent.server, "server"), (AuthEvent.portal_instance, "portal")):
        name = _deployment(column)
        # Servers: per site too (every site runs a Deployment "freeradius"). The portal serves all.
        keys = [name, AuthEvent.site] if kind == "server" else [name]
        recent = func.count(func.distinct(column)).filter(
            AuthEvent.at >= now - CHAIN_WARN, column.op("~")(_POD_SUFFIX)
        )
        found = (
            await session.execute(
                select(func.count(), _p(0.95), func.max(AuthEvent.at), recent, *keys)
                .where(AuthEvent.at >= since, column.is_not(None), *_in_site(site))
                .group_by(*keys)
                .order_by(func.count().desc(), *keys)
            )
        ).all()
        rows += [
            ChainRow(kind, n, c, _ms(p), at, _chain_state(at, now), st[0] if st else None, pods)
            for c, p, at, pods, n, *st in found
        ]
        if kind == "server" and not found:
            rows.append(ChainRow("unknown", None, None, None, None, "idle"))
    if not any(r.kind == "portal" for r in rows):
        # Events from before the pod name was recorded: one row for the portal as a whole.
        c, p, at = (
            await session.execute(
                select(func.count(), _p(0.95), func.max(AuthEvent.at)).where(
                    AuthEvent.at >= since, *_in_site(site)
                )
            )
        ).one()
        if c:
            rows.append(ChainRow("portal", None, c, _ms(p), at, _chain_state(at, now)))
    return rows


async def _aps(
    session: AsyncSession,
    since: dt.datetime,
    site: str | None,
    names: Mapping[str, ApInfo],
    clients: Mapping[str, int] | None,
    clients_by_mac: Mapping[str, int] | None = None,
) -> list[ApRow]:
    key = ap_key()
    found = (
        await session.execute(
            select(
                key,
                func.count().filter(AuthEvent.result == AuthResult.accept),
                func.count().filter(AuthEvent.result == AuthResult.reject),
                _p(0.95),
                func.mode().within_group(AuthEvent.site),
            )
            .where(AuthEvent.at >= since, key.is_not(None), *_in_site(site))
            .group_by(key)
            .order_by(func.count().desc(), key)
            .limit(AP_ROWS)
        )
    ).all()
    out = []
    for digits, accepted, rejected, p95, row_site in found:
        mac = normalize_mac(digits)
        info = names.get(mac)
        name = info.name if info is not None and info.name else mac
        n_clients = None
        if clients_by_mac is not None:  # from accounting: by the AP's address, never by name
            n_clients = clients_by_mac.get(digits, 0)
        elif clients is not None and info is not None and info.name:
            n_clients = clients.get(info.name, 0)
        out.append(
            ApRow(
                mac,
                name,
                ap_model_line(info),
                row_site,
                accepted,
                rejected,
                _ms(p95),
                n_clients,
            )
        )
    return out


async def _spike(
    session: AsyncSession,
    since: dt.datetime,
    site: str | None,
    now: dt.datetime,
    size: dt.timedelta = HOUR,
) -> Spike | None:
    """An interval (an hour; 5 minutes in the 1 h window) with rejects >= 3x the window's median
    interval and >= 5: the worst one, with its top device and reason."""
    binned = _bin(size)
    counts = dict(
        (
            await session.execute(
                select(binned, func.count())
                .where(AuthEvent.at >= since, AuthEvent.result == AuthResult.reject)
                .where(*_in_site(site))
                .group_by(binned)
            )
        ).all()
    )
    if not counts:
        return None
    median = statistics.median(
        counts.get(start, 0) for start in _bucket_starts(since, now, size, False)
    )
    worst_start, worst = max(counts.items(), key=lambda kv: (kv[1], kv[0]))
    if worst < SPIKE_MIN or worst < SPIKE_FACTOR * median:
        return None
    top = (
        await session.execute(
            select(AuthEvent.serial, AuthEvent.reason, func.max(Device.name), func.count())
            .outerjoin(Device, Device.id == AuthEvent.device_id)
            .where(
                AuthEvent.result == AuthResult.reject,
                AuthEvent.at >= max(since, worst_start),
                AuthEvent.at < worst_start + size,
                *_in_site(site),
            )
            .group_by(AuthEvent.serial, AuthEvent.reason)
            .order_by(func.count().desc(), AuthEvent.serial)
            .limit(1)
        )
    ).first()
    serial, reason, name, _ = top if top is not None else ("", None, None, 0)
    return Spike(worst_start, worst_start + size, worst, name, serial, reason)


async def auth_stats(
    session: AsyncSession,
    since: dt.datetime,
    site: str | None = None,
    *,
    now: dt.datetime | None = None,
    window: str = DEFAULT_WINDOW,
    aps: Mapping[str, ApInfo] | None = None,
    clients: Mapping[str, int] | None = None,
    clients_by_mac: Mapping[str, int] | None = None,
) -> AuthStats:
    """Statistics for the events since `since` (one site, or all). `window` picks the bucket size
    (1h: 5 minutes, 24h: hourly, 7d: 6-hourly); `aps` is `access_points()`'s answer (the AP rows
    then carry names); `clients` maps an AP name to the clients connected now."""
    now = now or dt.datetime.now(dt.UTC)
    size = WINDOWS[window][1] if window in WINDOWS else WINDOWS[DEFAULT_WINDOW][1]
    local = window in LOCAL_WINDOWS
    stats = AuthStats(since=since, now=now, window=window)
    where = [AuthEvent.at >= since, *_in_site(site)]

    accepted, rejected, devices, p50, p95 = (
        await session.execute(
            select(
                func.count().filter(AuthEvent.result == AuthResult.accept),
                func.count().filter(AuthEvent.result == AuthResult.reject),
                func.count(func.distinct(AuthEvent.device_id)),
                _p(0.5),
                _p(0.95),
            ).where(*where)
        )
    ).one()
    stats.accepted, stats.rejected, stats.devices = accepted, rejected, devices
    stats.p50, stats.p95 = _ms(p50), _ms(p95)

    binned = _bin(size, local)
    found = {
        start: (a, r)
        for start, a, r in (
            await session.execute(
                select(
                    binned,
                    func.count().filter(AuthEvent.result == AuthResult.accept),
                    func.count().filter(AuthEvent.result == AuthResult.reject),
                )
                .where(*where)
                .group_by(binned)
            )
        ).all()
    }
    for start in _bucket_starts(since, now, size, local):
        a, r = found.get(start, (0, 0))
        stats.buckets.append(Bucket(start, a, r))

    by_reason: dict[str, int] = dict.fromkeys(REASONS, 0)
    for reason, count in (
        await session.execute(
            select(AuthEvent.reason, func.count())
            .where(*where, AuthEvent.result == AuthResult.reject)
            .group_by(AuthEvent.reason)
        )
    ).all():
        key = reason if reason in by_reason else OTHER_REASON
        by_reason[key] = by_reason.get(key, 0) + count
    stats.by_reason = {k: v for k, v in by_reason.items() if v}

    stats.aps = await _aps(session, since, site, aps or {}, clients, clients_by_mac)
    stats.chain = await _chain(session, since, site, now)
    stats.spike = await _spike(session, since, site, now, size if window == "1h" else HOUR)
    return stats


# ---- the live feed -------------------------------------------------------------------------


@dataclass(frozen=True)
class FeedEvent:
    id: int
    at: dt.datetime
    device: str | None  # the device's name; None = a certificate the portal does not know
    owner: str | None
    serial: str
    accepted: bool
    reason: str | None
    ap_mac: str | None
    site: str | None
    vlan: int | None
    duration_ms: int | None
    device_id: uuid.UUID | None
    platform: str | None = None


async def recent_events(
    session: AsyncSession,
    *,
    after: int = 0,
    only_rejected: bool = False,
    site: str | None = None,
    limit: int = FEED_MAX,
    since: dt.datetime | None = None,
    mac: str | None = None,
) -> list[FeedEvent]:
    """The `limit` newest events with id > `after`, newest first (at most FEED_MAX). `since`
    bounds the search to events at or after that moment (a range on ix_auth_events_at): a
    filtered feed (rejects only, one site) then never walks the whole table for its matches."""
    stmt = (
        select(AuthEvent, Device.name, User.username, Device.platform)
        .outerjoin(Device, Device.id == AuthEvent.device_id)
        .outerjoin(User, User.id == Device.owner_id)
        .where(AuthEvent.id > after, *_in_site(site))
        .order_by(AuthEvent.id.desc())
        .limit(max(1, min(limit, FEED_MAX)))
    )
    if only_rejected:
        stmt = stmt.where(AuthEvent.result == AuthResult.reject)
    if since is not None:
        stmt = stmt.where(AuthEvent.at >= since)
    if mac:  # hex digits of an address (or its start): the same bare compare as the search page
        bare = func.lower(
            func.replace(func.replace(func.replace(AuthEvent.mac, ":", ""), "-", ""), ".", "")
        )
        stmt = stmt.where(bare.like(f"%{mac}%"))
    return [
        FeedEvent(
            id=e.id,
            at=e.at,
            device=name,
            owner=owner,
            serial=e.serial,
            accepted=e.result is AuthResult.accept,
            reason=e.reason,
            ap_mac=ap_mac(e.called_station),
            site=e.site,
            vlan=e.vlan,
            duration_ms=e.duration_ms,
            device_id=e.device_id,
            platform=platform.value if platform is not None else None,
        )
        for e, name, owner, platform in (await session.execute(stmt)).all()
    ]


PRE_REJECT_ROWS = 50


@dataclass(frozen=True)
class PreRejectRow:
    mac: str | None
    user_name: str | None
    device_id: uuid.UUID | None
    device_name: str | None
    owner: str | None
    kind: str
    count: int
    first_at: dt.datetime | None
    last_at: dt.datetime | None
    ap: str | None  # the AP's MAC (dashed), the page names it


@dataclass
class PreRejects:
    total: int = 0
    by_kind: dict[str, int] = field(default_factory=dict)
    rows: list[PreRejectRow] = field(default_factory=list)


async def pre_rejects(
    session: AsyncSession, since: dt.datetime, site: str | None, mac: str | None = None
) -> PreRejects:
    """Rejects FreeRADIUS decided before the portal (radius_rejects), seen since `since`: the sum
    of their counts per kind and the latest 50 rows. Never part of the success rate."""
    where = [RadiusReject.last_at >= since]
    if site is not None:
        where.append(RadiusReject.site == site)
    if mac:  # the same bare-address compare as the feed above
        bare = func.lower(
            func.replace(func.replace(func.replace(RadiusReject.mac, ":", ""), "-", ""), ".", "")
        )
        where.append(bare.like(f"%{mac}%"))
    kinds = (
        await session.execute(
            select(RadiusReject.kind, func.sum(RadiusReject.count))
            .where(*where)
            .group_by(RadiusReject.kind)
        )
    ).all()
    by_kind = {k: int(n or 0) for k, n in kinds}
    rows = (
        await session.execute(
            select(RadiusReject, Device.name, User.username)
            .outerjoin(Device, Device.id == RadiusReject.claimed_device_id)
            .outerjoin(User, User.id == Device.owner_id)
            .where(*where)
            .order_by(RadiusReject.last_at.desc(), RadiusReject.id.desc())
            .limit(PRE_REJECT_ROWS)
        )
    ).all()
    return PreRejects(
        total=sum(by_kind.values()),
        by_kind=by_kind,
        rows=[
            PreRejectRow(
                mac=r.mac,
                user_name=r.user_name,
                device_id=r.claimed_device_id,
                device_name=device_name,
                owner=owner,
                kind=r.kind,
                count=r.count,
                first_at=r.first_at,
                last_at=r.last_at,
                ap=ap_mac(r.called_station),
            )
            for r, device_name, owner in rows
        ],
    )
