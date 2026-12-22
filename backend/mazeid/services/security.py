"""Read-only security metrics for the admin security page (/admin/security).

Everything is computed from the DB (auth_events, devices, users) plus the expiry dates of the two
public certificates the portal holds (issuing CA, profile signer). Every function takes `now`, so
the windows are testable; nothing here writes, and nothing touches private keys.
"""

import datetime as dt
import uuid
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509
from sqlalchemy import ColumnElement, and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.auth.roles import GroupPolicy
from mazeid.models import AuditLog, AuthEvent, AuthResult, Device, InstallLink, User
from mazeid.radius import REASONS, STALE_SYNC_AFTER
from mazeid.services.install_links import WRONG_USER
from mazeid.services.omada_types import normalize_mac

DAY = dt.timedelta(days=1)
WEEK = dt.timedelta(days=7)
DORMANT_AFTER = dt.timedelta(days=60)
RECENT_LIMIT = 20

# Health thresholds. RADIUS refuses a user whose last sync is older than STALE_SYNC_AFTER (24 h).
SYNC_WARN = dt.timedelta(hours=1)
SYNC_BAD = dt.timedelta(hours=12)
CA_WARN_DAYS = 180
SIGNER_WARN_DAYS = 21

# Labels: the page translates reason.<reason> (catalogs in mazeid/i18n).
OTHER_REASON = "other"


# ---- joins ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class JoinStats:
    accepted: int
    rejected: int
    by_reason: dict[str, int]  # every known reason (0 included), plus "other" if any

    @property
    def total(self) -> int:
        return self.accepted + self.rejected


def _in_site(site: str | None) -> list[ColumnElement[bool]]:
    """The WHERE part that narrows auth_events to one site (nothing for None = every site)."""
    return [] if site is None else [AuthEvent.site == site]


async def join_stats(
    session: AsyncSession, since: dt.datetime, site: str | None = None
) -> JoinStats:
    """Accepted / rejected joins since `since` (on one site, or all), and the rejects by reason
    (unknown or missing reasons are grouped under "other")."""
    rows = (
        await session.execute(
            select(AuthEvent.result, AuthEvent.reason, func.count())
            .where(AuthEvent.at >= since, *_in_site(site))
            .group_by(AuthEvent.result, AuthEvent.reason)
        )
    ).all()
    accepted = rejected = 0
    by_reason: dict[str, int] = dict.fromkeys(REASONS, 0)
    for result, reason, count in rows:
        if result is AuthResult.accept:
            accepted += count
            continue
        rejected += count
        key = reason if reason in by_reason else OTHER_REASON
        by_reason[key] = by_reason.get(key, 0) + count
    return JoinStats(accepted, rejected, by_reason)


@dataclass(frozen=True)
class SiteJoins:
    site: str
    day: tuple[int, int]  # (accepted, rejected), last 24 h
    week: tuple[int, int]  # (accepted, rejected), last 7 days


async def joins_by_site(
    session: AsyncSession, now: dt.datetime, sites: Sequence[str]
) -> list[SiteJoins]:
    """Accepted / rejected joins per configured site, in the configured order (a site with no
    events is a zero row; events of a name that is not configured, or with no site, are only in
    the overall numbers)."""
    rows = (
        await session.execute(
            select(
                AuthEvent.site,
                func.count().filter(
                    AuthEvent.result == AuthResult.accept, AuthEvent.at >= now - DAY
                ),
                func.count().filter(
                    AuthEvent.result == AuthResult.reject, AuthEvent.at >= now - DAY
                ),
                func.count().filter(AuthEvent.result == AuthResult.accept),
                func.count().filter(AuthEvent.result == AuthResult.reject),
            )
            .where(AuthEvent.at >= now - WEEK, AuthEvent.site.in_(list(sites)))
            .group_by(AuthEvent.site)
        )
    ).all()
    found = {
        site: SiteJoins(site, (da, dr), (wa, wr))
        for site, da, dr, wa, wr in rows
        if site is not None
    }
    return [found.get(name, SiteJoins(name, (0, 0), (0, 0))) for name in sites]


# ---- suspicious attempts -------------------------------------------------------------------


@dataclass(frozen=True)
class Attempt:
    at: dt.datetime
    reason: str | None
    device_id: uuid.UUID | None
    device_name: str | None
    owner: str | None
    serial: str
    mac: str | None
    ap: str | None


async def _attempts(
    session: AsyncSession,
    reasons: tuple[str, ...],
    since: dt.datetime,
    limit: int,
    site: str | None = None,
) -> list[Attempt]:
    stmt = (
        select(AuthEvent, Device.name, User.username)
        .outerjoin(Device, Device.id == AuthEvent.device_id)
        .outerjoin(User, User.id == Device.owner_id)
        .where(
            AuthEvent.result == AuthResult.reject,
            AuthEvent.reason.in_(reasons),
            AuthEvent.at >= since,
            *_in_site(site),
        )
        .order_by(AuthEvent.at.desc(), AuthEvent.id.desc())
        .limit(limit)
    )
    return [
        Attempt(
            at=e.at,
            reason=e.reason,
            device_id=e.device_id,
            device_name=name,
            owner=owner,
            serial=e.serial,
            mac=e.mac,
            ap=e.called_station,
        )
        for e, name, owner in (await session.execute(stmt)).all()
    ]


async def revoked_or_expired_attempts(
    session: AsyncSession, now: dt.datetime, limit: int = RECENT_LIMIT, site: str | None = None
) -> list[Attempt]:
    """A revoked or expired certificate still trying to join (lost or stolen device?), 7 days."""
    return await _attempts(session, ("revoked", "expired"), now - WEEK, limit, site)


async def unknown_serial_attempts(
    session: AsyncSession, now: dt.datetime, limit: int = RECENT_LIMIT, site: str | None = None
) -> list[Attempt]:
    """A certificate the portal does not know (or whose CN does not match), 7 days."""
    return await _attempts(session, ("unknown_serial",), now - WEEK, limit, site)


# ---- one certificate, several MACs ---------------------------------------------------------


@dataclass(frozen=True)
class SharedCert:
    device_id: uuid.UUID
    device_name: str
    owner: str
    macs: list[str]
    last_at: dt.datetime


def _overlap(spans: list[tuple[dt.datetime, dt.datetime]]) -> bool:
    """Whether two of the (first, last) periods overlap: a MAC joined while another one was still
    in use (it joined both before and after)."""
    end: dt.datetime | None = None
    for first, last in sorted(spans):
        if end is not None and first < end:
            return True
        end = last if end is None else max(end, last)
    return False


async def certs_on_many_macs(
    session: AsyncSession, now: dt.datetime, site: str | None = None
) -> list[SharedCert]:
    """Devices whose certificate was presented from two MACs in use at the same time in 7 days
    (copied certificate?): the periods between a MAC's first and last join overlap. A private
    address that is replaced by another (rotation: one MAC, then the next) is not a copy. MACs are
    normalised first: the same address in two spellings is one MAC."""
    rows = (
        await session.execute(
            select(
                AuthEvent.device_id, AuthEvent.mac, func.min(AuthEvent.at), func.max(AuthEvent.at)
            )
            .where(
                AuthEvent.at >= now - WEEK,
                AuthEvent.device_id.is_not(None),
                AuthEvent.mac.is_not(None),
                *_in_site(site),
            )
            .group_by(AuthEvent.device_id, AuthEvent.mac)
        )
    ).all()
    spans: dict[uuid.UUID, dict[str, tuple[dt.datetime, dt.datetime]]] = defaultdict(dict)
    for device_id, mac, first, at in rows:
        if device_id is None or mac is None:  # excluded by the query; narrows the types
            continue
        key = normalize_mac(mac)
        old = spans[device_id].get(key, (first, at))  # two spellings of one MAC: one period
        spans[device_id][key] = (min(old[0], first), max(old[1], at))
    macs = {d: set(m) for d, m in spans.items()}
    last = {d: max(end for _, end in m.values()) for d, m in spans.items()}
    many = [d for d, m in spans.items() if _overlap(list(m.values()))]
    if not many:
        return []
    names = {
        d.id: (d.name, owner)
        for d, owner in (
            await session.execute(
                select(Device, User.username)
                .join(User, User.id == Device.owner_id)
                .where(Device.id.in_(many))
            )
        ).all()
    }
    found = [
        SharedCert(d, names[d][0], names[d][1], sorted(macs[d]), last[d])
        for d in many
        if d in names
    ]
    return sorted(found, key=lambda s: s.last_at, reverse=True)


# ---- devices and users ---------------------------------------------------------------------


@dataclass(frozen=True)
class DeviceRow:
    id: uuid.UUID
    name: str
    owner: str
    created_at: dt.datetime
    last_seen_at: dt.datetime | None
    vlan_override: int | None = None
    group_vlan: int | None = None


def _active(now: dt.datetime) -> ColumnElement[bool]:
    # A device being replaced by a renewal is not counted: it is the same device as its successor.
    return and_(
        Device.revoked_at.is_(None), Device.not_after > now, Device.replaced_by_id.is_(None)
    )


async def dormant_devices(session: AsyncSession, now: dt.datetime) -> list[DeviceRow]:
    """Active devices not seen for more than 60 days (or never seen and older than that):
    candidates to revoke. Oldest activity first."""
    cutoff = now - DORMANT_AFTER
    stmt = (
        select(Device, User.username)
        .join(User, User.id == Device.owner_id)
        .where(
            _active(now),
            or_(
                Device.last_seen_at < cutoff,
                and_(Device.last_seen_at.is_(None), Device.created_at < cutoff),
            ),
        )
        .order_by(func.coalesce(Device.last_seen_at, Device.created_at), Device.name)
    )
    return [
        DeviceRow(d.id, d.name, owner, d.created_at, d.last_seen_at)
        for d, owner in (await session.execute(stmt)).all()
    ]


async def vlan_overrides(session: AsyncSession, now: dt.datetime) -> list[DeviceRow]:
    """Active devices with a per-device VLAN (an exception to the owner's group VLAN)."""
    stmt = (
        select(Device, User.username, User.group_vlan)
        .join(User, User.id == Device.owner_id)
        .where(_active(now), Device.vlan_override.is_not(None))
        .order_by(User.username, Device.name)
    )
    return [
        DeviceRow(d.id, d.name, owner, d.created_at, d.last_seen_at, d.vlan_override, gv)
        for d, owner, gv in (await session.execute(stmt)).all()
    ]


@dataclass(frozen=True)
class OrphanOwner:
    username: str
    reason: str  # "inactive" or "no_group" (the page translates sec.orphan.<reason>)
    active_devices: int


async def orphan_owners(
    session: AsyncSession, now: dt.datetime, groups: GroupPolicy
) -> list[OrphanOwner]:
    """Users who still own active devices but are inactive or no longer in a Wi-Fi group. RADIUS
    already refuses them; the devices are leftovers to revoke."""
    stmt = (
        select(User, func.count(Device.id))
        .join(Device, Device.owner_id == User.id)
        .where(_active(now))
        .group_by(User.id)
        .order_by(User.username)
    )
    found = []
    for user, count in (await session.execute(stmt)).all():
        if not user.is_active:
            found.append(OrphanOwner(user.username, "inactive", count))
        elif not groups.wifi_groups(user.groups or []):
            found.append(OrphanOwner(user.username, "no_group", count))
    return found


# ---- install links -------------------------------------------------------------------------


@dataclass(frozen=True)
class LinkStats:
    created: int  # links created in the window
    used: int  # links redeemed in the window
    expired_unused: int  # links that reached their expiry in the window, never used or revoked
    wrong_user: int  # attempts to open a link with another account


@dataclass(frozen=True)
class WrongUserAttempt:
    at: dt.datetime
    user: str | None  # who opened it
    owner: str | None  # whose link it was
    link_name: str | None


async def link_stats(session: AsyncSession, now: dt.datetime) -> LinkStats:
    """Install links over the last 7 days."""
    since = now - WEEK
    created, used, expired = (
        await session.execute(
            select(
                func.count().filter(InstallLink.created_at >= since),
                func.count().filter(InstallLink.used_at >= since),
                func.count().filter(
                    InstallLink.expires_at >= since,
                    InstallLink.expires_at <= now,
                    InstallLink.used_at.is_(None),
                    InstallLink.revoked_at.is_(None),
                ),
            )
        )
    ).one()
    wrong = (
        await session.execute(
            select(func.count()).where(AuditLog.action == WRONG_USER, AuditLog.at >= since)
        )
    ).scalar_one()
    return LinkStats(created, used, expired, wrong)


async def wrong_user_attempts(
    session: AsyncSession, now: dt.datetime, limit: int = RECENT_LIMIT
) -> list[WrongUserAttempt]:
    """Someone opened another user's install link (7 days, newest first). The link and its owner
    come from the audit detail, so the row survives even if the link is gone."""
    rows = (
        await session.execute(
            select(AuditLog, User.username)
            .outerjoin(User, User.id == AuditLog.actor_id)
            .where(AuditLog.action == WRONG_USER, AuditLog.at >= now - WEEK)
            .order_by(AuditLog.at.desc(), AuditLog.id.desc())
            .limit(limit)
        )
    ).all()
    owner_ids = set()
    for entry, _ in rows:
        try:
            owner_ids.add(uuid.UUID(str(entry.detail.get("owner"))))
        except ValueError:
            continue
    owners: dict[str, str] = {}
    if owner_ids:
        found = await session.execute(select(User.id, User.username).where(User.id.in_(owner_ids)))
        owners = {str(uid): name for uid, name in found.all()}
    return [
        WrongUserAttempt(
            at=entry.at,
            user=username,
            owner=owners.get(str(entry.detail.get("owner"))),
            link_name=entry.detail.get("name"),
        )
        for entry, username in rows
    ]


# ---- health --------------------------------------------------------------------------------


@dataclass(frozen=True)
class SyncHealth:
    oldest: dt.datetime | None  # oldest successful sync among synced users
    never: int  # users never synced (RADIUS refuses them as stale_sync)
    users: int

    def level(self, now: dt.datetime) -> str:
        """ "ok" / "warn" / "bad". Never-synced users count as bad: RADIUS refuses them."""
        if self.users == 0:
            return "ok"
        if self.never or self.oldest is None:
            return "bad"
        age = now - self.oldest
        if age > SYNC_BAD:
            return "bad"
        return "warn" if age > SYNC_WARN else "ok"


async def sync_health(session: AsyncSession) -> SyncHealth:
    oldest, never, users = (
        await session.execute(
            select(
                func.min(User.last_sync_ok_at),
                func.count().filter(User.last_sync_ok_at.is_(None)),
                func.count(),
            )
        )
    ).one()
    return SyncHealth(oldest, never, users)


@dataclass(frozen=True)
class CertHealth:
    not_after: dt.datetime | None  # None = could not be read
    warn_days: int

    def days(self, now: dt.datetime) -> int | None:
        return None if self.not_after is None else (self.not_after - now).days

    def level(self, now: dt.datetime) -> str:
        days = self.days(now)
        if days is None or days < 0:
            return "bad"
        return "warn" if days < self.warn_days else "ok"


def cert_not_after(path: str | Path) -> dt.datetime | None:
    """Expiry of the first certificate in a PEM file (a leaf followed by its chain); None when
    the path is empty or unreadable. Only certificates are parsed: never pass a key path."""
    if not str(path):
        return None
    try:
        certs = x509.load_pem_x509_certificates(Path(path).read_bytes())
    except (OSError, ValueError):
        return None
    return certs[0].not_valid_after_utc if certs else None


# ---- page ----------------------------------------------------------------------------------


@dataclass
class SecurityReport:
    now: dt.datetime
    day: JoinStats
    week: JoinStats
    bad_cert_attempts: list[Attempt]
    unknown_attempts: list[Attempt]
    unknown_day: int
    unknown_week: int
    shared_certs: list[SharedCert]
    dormant: list[DeviceRow]
    orphans: list[OrphanOwner]
    overrides: list[DeviceRow]
    sync: SyncHealth
    ca: CertHealth
    signer: CertHealth
    links: LinkStats
    link_wrong_user: list[WrongUserAttempt]
    site: str | None = None  # the event sections above are narrowed to this site
    by_site: list[SiteJoins] = field(default_factory=list)  # empty on a single-site installation
    findings: list[tuple[str, str, int, str]] = field(default_factory=list)

    def site_counts(self) -> dict[str, int]:
        """Sign-ins (accepted + rejected) in the last 7 days per site, for the filter chips."""
        return {s.site: s.week[0] + s.week[1] for s in self.by_site}


def _findings(r: "SecurityReport") -> list[tuple[str, str, int, str]]:
    """(level, key, count, anchor) for everything that needs a look, most serious first; the page
    translates sec.finding.<key>."""
    out: list[tuple[str, str, int, str]] = []
    if r.shared_certs:
        out.append(("bad", "shared", len(r.shared_certs), "copie"))
    if r.bad_cert_attempts:
        n = r.week.by_reason.get("revoked", 0) + r.week.by_reason.get("expired", 0)
        out.append(("bad", "bad_cert", n, "revocati"))
    if r.unknown_week:
        out.append(("warn", "unknown", r.unknown_week, "sconosciuti"))
    if r.links.wrong_user:
        out.append(("warn", "link_wrong_user", r.links.wrong_user, "link"))
    if r.orphans:
        out.append(("warn", "orphans", len(r.orphans), "utenti"))
    if r.dormant:
        out.append(("warn", "dormant", len(r.dormant), "inattivi"))
    return out


async def build_report(
    session: AsyncSession,
    now: dt.datetime,
    *,
    ca_not_after: dt.datetime | None,
    signer_not_after: dt.datetime | None,
    groups: GroupPolicy,
    sites: Sequence[str] = (),
    site: str | None = None,
) -> SecurityReport:
    """`sites` = the configured site names (two or more turn on the per-site counts); `site`
    narrows the event sections (joins, attempts, shared certificates) to one of them: a value
    that is not configured is ignored. Devices, users, links and health are never narrowed."""
    if site is not None and (len(sites) < 2 or site not in sites):
        site = None
    day = await join_stats(session, now - DAY, site)
    week = await join_stats(session, now - WEEK, site)
    report = SecurityReport(
        now=now,
        day=day,
        week=week,
        bad_cert_attempts=await revoked_or_expired_attempts(session, now, site=site),
        unknown_attempts=await unknown_serial_attempts(session, now, site=site),
        unknown_day=day.by_reason["unknown_serial"],
        unknown_week=week.by_reason["unknown_serial"],
        shared_certs=await certs_on_many_macs(session, now, site),
        dormant=await dormant_devices(session, now),
        orphans=await orphan_owners(session, now, groups),
        overrides=await vlan_overrides(session, now),
        sync=await sync_health(session),
        ca=CertHealth(ca_not_after, CA_WARN_DAYS),
        signer=CertHealth(signer_not_after, SIGNER_WARN_DAYS),
        links=await link_stats(session, now),
        link_wrong_user=await wrong_user_attempts(session, now),
        site=site,
        by_site=await joins_by_site(session, now, sites) if len(sites) > 1 else [],
    )
    report.findings = _findings(report)
    return report


__all__ = [
    "STALE_SYNC_AFTER",
    "Attempt",
    "CertHealth",
    "SecurityReport",
    "SharedCert",
    "SiteJoins",
    "SyncHealth",
    "build_report",
    "cert_not_after",
    "certs_on_many_macs",
    "dormant_devices",
    "join_stats",
    "joins_by_site",
    "link_stats",
    "orphan_owners",
    "revoked_or_expired_attempts",
    "sync_health",
    "unknown_serial_attempts",
    "vlan_overrides",
    "wrong_user_attempts",
]
