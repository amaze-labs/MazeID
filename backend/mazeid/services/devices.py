"""Device certificates: create / revoke / renew, with the per-user cap and the audit log.

The functions flush but never commit: the caller builds and sends the bundle, then commits, so a
certificate is never delivered without its row (and a row never survives a failed bundle). The
device key returned in IssuedCert is never stored anywhere.
"""

import datetime as dt
import unicodedata
import uuid
from collections.abc import Collection

from sqlalchemy import ColumnElement, delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.config import Settings
from mazeid.models import UNLIMITED, AuditLog, Device, DeviceSiteVlan, Platform, User
from mazeid.pki import IssuedCert, IssuingCA
from mazeid.services import profile_store

NAME_MAX = 40
# After a renewal the old certificate stays valid until the new one joins, at most this long.
RENEW_GRACE = dt.timedelta(days=7)


class DeviceError(Exception):
    """A refused operation: a catalog key (and its params), translated by the page."""

    def __init__(self, key: str, **params: object) -> None:
        super().__init__(key)
        self.key = key
        self.params = params


def validate_name(raw: str) -> str:
    name = raw.strip()
    if not 1 <= len(name) <= NAME_MAX:
        raise DeviceError("error.name_length", max=NAME_MAX)
    # Category C* = control, format (bidi / zero-width), surrogate, private use, unassigned.
    if any(unicodedata.category(ch).startswith("C") for ch in name):
        raise DeviceError("error.name_chars")
    return name


def device_cap(user: User, settings: Settings) -> int | None:
    """authentik's max-devices attribute if synced (0 = none, "unlimited" = None: no cap); else
    WIFI_DEFAULT_MAX_DEVICES, or WIFI_GUEST_MAX_DEVICES for users only in guest groups."""
    if user.max_devices == UNLIMITED:
        return None
    if user.max_devices is not None:
        return max(0, user.max_devices)
    if settings.groups.is_guest_only(user.groups or []):
        return settings.guest_max_devices
    return settings.default_max_devices


async def _lock_owner(session: AsyncSession, owner: User) -> User:
    """Row lock on the owner until commit: concurrent creates for one user run one at a time."""
    stmt = (
        select(User)
        .where(User.id == owner.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    return (await session.execute(stmt)).scalar_one()


async def _active_count(session: AsyncSession, owner_id: uuid.UUID, now: dt.datetime) -> int:
    stmt = select(func.count(Device.id)).where(
        Device.owner_id == owner_id,
        Device.revoked_at.is_(None),
        Device.not_after > now,
        # A device being replaced is the same device as its replacement: it does not count twice.
        Device.replaced_by_id.is_(None),
    )
    return (await session.execute(stmt)).scalar_one()


async def _check_cap(
    session: AsyncSession, owner: User, now: dt.datetime, settings: Settings
) -> None:
    cap = device_cap(owner, settings)
    if cap is None:
        return
    if cap == 0:
        raise DeviceError("error.cap_zero")
    if await _active_count(session, owner.id, now) >= cap:
        raise DeviceError("error.cap_reached", cap=cap)


def _audit(actor: User, action: str, device: Device, **extra: str | None) -> AuditLog:
    detail = {
        "owner": str(device.owner_id),
        "name": device.name,
        "platform": str(device.platform),
        "serial": device.serial,
        **extra,
    }
    return AuditLog(actor_id=actor.id, action=action, target=f"device:{device.id}", detail=detail)


async def revoke_superseded(
    session: AsyncSession, now: dt.datetime, *conditions: ColumnElement[bool]
) -> int:
    """Count of `_revoke_superseded_rows` (see there)."""
    return len(await _revoke_superseded_rows(session, now, *conditions))


async def _revoke_superseded_rows(
    session: AsyncSession, now: dt.datetime, *conditions: ColumnElement[bool]
) -> list[uuid.UUID]:
    """System revocation of superseded devices matching `conditions`, in the caller's transaction
    (the caller commits, then counts the revocations). One conditional UPDATE ... WHERE
    revoked_at IS NULL, so two replicas (or a join and the background job) never revoke or audit
    the same device twice. Audit rows have no actor: {"by": "system", "reason": "superseded"}."""
    stmt = (
        update(Device)
        .where(Device.revoked_at.is_(None), Device.replaced_by_id.is_not(None), *conditions)
        .values(revoked_at=now, revoked_by=None)
        .returning(Device.id, Device.owner_id, Device.name, Device.platform, Device.serial)
        .execution_options(synchronize_session=False)
    )
    rows = (await session.execute(stmt)).all()
    for row in rows:
        session.add(
            AuditLog(
                actor_id=None,
                action="device.revoke",
                target=f"device:{row.id}",
                detail={
                    "owner": str(row.owner_id),
                    "name": row.name,
                    "platform": str(row.platform),
                    "serial": row.serial,
                    "by": "system",
                    "reason": "superseded",
                },
            )
        )
    if rows:
        await session.flush()
    return [row.id for row in rows]


async def revoke_predecessors(session: AsyncSession, device: Device, now: dt.datetime) -> int:
    """System-revoke every still-unrevoked device that `device` replaces, following the chain back
    (a device replaced by a device that replaced another). Used when `device` is revoked (its
    predecessors must not outlive it), by a renewal (at most one predecessor stays live) and by
    every accepted join (the first one with a renewed certificate retires the older ones).
    Returns how many were revoked; the caller commits and counts them."""
    total = 0
    frontier = [device.id]
    seen = {device.id}
    while frontier:
        found = (
            await session.execute(select(Device.id).where(Device.replaced_by_id.in_(frontier)))
        ).scalars()
        nxt = [i for i in found if i not in seen]
        seen.update(nxt)
        if nxt:
            total += len(await _revoke_superseded_rows(session, now, Device.id.in_(nxt)))
        frontier = nxt
    return total


async def revoke_unused_replacement(session: AsyncSession, device: Device, now: dt.datetime) -> int:
    """System-revoke `device`, a replacement that never joined and has just been replaced itself (a
    renewal retried from the old device). Its predecessor stays live: it is the one still working,
    and the newest certificate's first join revokes the whole chain. Returns 0 or 1."""
    await session.flush()
    return len(await _revoke_superseded_rows(session, now, Device.id == device.id))


def cert_days(owner: User, settings: Settings) -> int | None:
    """Admins (the only ones who can move a device to another VLAN) get WIFI_ADMIN_CERT_DAYS;
    everyone else WIFI_USER_CERT_DAYS, where 0 (the default) = until the issuing CA ends (None).
    Revocation is immediate anyway."""
    if settings.groups.role(owner.groups or []) == "admin":
        return settings.admin_cert_days
    return settings.user_cert_days or None


async def _issue(
    session: AsyncSession,
    owner: User,
    name: str,
    platform: Platform,
    ca: IssuingCA,
    settings: Settings,
    vlan_override: int | None = None,
) -> tuple[Device, IssuedCert]:
    cn = str(uuid.uuid4())
    issued = ca.issue(cn, days=cert_days(owner, settings))
    device = Device(
        id=uuid.uuid4(),
        owner_id=owner.id,
        name=name,
        platform=platform,
        serial=issued.serial_hex,
        cert_cn=cn,
        not_after=issued.cert.not_valid_after_utc,
        vlan_override=vlan_override,
        issuer_fingerprint=ca.fingerprint,
        # The profile is built from this version's settings, whatever is saved later.
        profile_version=profile_store.current(await profile_store.load_versions(session)).version,
    )
    session.add(device)
    return device, issued


async def create_device(
    session: AsyncSession,
    owner: User,
    name: str,
    platform: Platform,
    *,
    ca: IssuingCA,
    settings: Settings,
    actor: User | None = None,
    **audit_extra: str | None,
) -> tuple[Device, IssuedCert]:
    """`actor` (default: the owner) is who the audit row names, e.g. an admin redeeming a link."""
    name = validate_name(name)
    owner = await _lock_owner(session, owner)
    await _check_cap(session, owner, dt.datetime.now(dt.UTC), settings)
    device, issued = await _issue(session, owner, name, platform, ca, settings)
    session.add(_audit(actor or owner, "device.create", device, **audit_extra))
    await session.flush()
    return device, issued


async def revoke_device(session: AsyncSession, device: Device, actor: User) -> int:
    """Revoke the device and, with it, every still-valid predecessor of it (a lost phone that was
    renewed must not keep working through its old certificate). Returns how many devices were
    revoked (0 = already revoked: it keeps its first revocation and audit row and nothing else is
    touched). The predecessors get the system audit row; the caller commits and counts."""
    if device.revoked_at is not None:
        return 0
    now = dt.datetime.now(dt.UTC)
    device.revoked_at = now
    device.revoked_by = actor.id
    session.add(_audit(actor, "device.revoke", device))
    await session.flush()
    return 1 + await revoke_predecessors(session, device, now)


async def archive_device(session: AsyncSession, device: Device, actor: User) -> bool:
    """Hide a revoked or expired device from the admin list (the row is kept: its serial must
    still be recognised as revoked). An active device is refused. Idempotent: an already archived
    device keeps its first archive time and audit row (False). The caller commits."""
    await session.refresh(device, with_for_update=True)  # a concurrent renew/revoke settles first
    now = dt.datetime.now(dt.UTC)
    if device.revoked_at is None and device.not_after > now:
        raise DeviceError("error.archive_active")
    if device.archived_at is not None:
        return False
    device.archived_at = now
    session.add(_audit(actor, "device.archive", device))
    await session.flush()
    return True


async def archive_revoked(session: AsyncSession, actor: User) -> int:
    """Archive every revoked device that is not archived yet; returns how many. One audit row per
    device. The caller commits."""
    stmt = (
        select(Device)
        .where(Device.revoked_at.is_not(None), Device.archived_at.is_(None))
        .with_for_update()
    )
    devices = (await session.execute(stmt)).scalars().all()
    now = dt.datetime.now(dt.UTC)
    for device in devices:
        device.archived_at = now
        session.add(_audit(actor, "device.archive", device, bulk="1"))
    await session.flush()
    return len(devices)


def _refuse_superseded(device: Device) -> None:
    """A device being replaced keeps its settings frozen: the replacement was created with a copy,
    so an edit here would never reach the device that is actually used from now on."""
    if device.replaced_by_id is not None:
        raise DeviceError("error.device_superseded_edit")


async def set_vlan_override(
    session: AsyncSession,
    device: Device,
    vlan: int | None,
    actor: User,
    *,
    allowed: Collection[int],
) -> None:
    """Admin-only (the caller enforces it). `None` clears; any other value must be in `allowed`.
    Audited with the old and new value; the caller commits."""
    if vlan is not None and vlan not in allowed:
        raise DeviceError("error.vlan_not_allowed")
    await session.refresh(device, with_for_update=True)
    _refuse_superseded(device)
    old = device.vlan_override
    if old == vlan:
        return
    device.vlan_override = vlan
    session.add(
        _audit(
            actor,
            "device.vlan_override",
            device,
            old=None if old is None else str(old),
            new=None if vlan is None else str(vlan),
        )
    )
    await session.flush()


def _site_names(sites: Collection[str], allowed: Collection[str]) -> list[str]:
    """Lower-case, de-duplicated and in the configured order; a name that is not configured is
    refused, so only configured site names are ever stored."""
    wanted = {s.strip().lower() for s in sites}
    for name in sorted(wanted):
        if name not in allowed:
            raise DeviceError("error.site_unknown", site=name[:32])
    return [name for name in allowed if name in wanted]


def _join(sites: list[str] | None) -> str | None:
    return None if sites is None else ",".join(sites)


async def set_device_sites(
    session: AsyncSession,
    device: Device,
    sites: Collection[str] | None,
    actor: User,
    allowed: Collection[str],
) -> None:
    """Admin-only (the caller enforces it). `None` = every site (clears the restriction); a list
    restricts the device to those sites, each of which must be one of `allowed` (the configured
    names). An empty list would lock the device out everywhere and is refused. Audited with the
    old and new value (`None` = all); the caller commits."""
    new: list[str] | None = None
    if sites is not None:
        new = _site_names(sites, allowed)
        if not new:
            raise DeviceError("error.sites_none")
    await session.refresh(device, with_for_update=True)
    _refuse_superseded(device)
    old = list(device.allowed_sites) if device.allowed_sites is not None else None
    if old == new:
        return
    device.allowed_sites = new
    session.add(_audit(actor, "device.sites", device, old=_join(old), new=_join(new)))
    await session.flush()


async def set_device_site_vlan(
    session: AsyncSession,
    device: Device,
    site: str,
    vlan: int | None,
    actor: User,
    allowed_vlans: Collection[int],
    *,
    allowed_sites: Collection[str],
) -> None:
    """Admin-only. The device's VLAN on one site (it wins over the device's site-less override
    and over the owner's VLANs there). `None` clears it. `site` must be configured (`allowed_sites`)
    and a VLAN must be in `allowed_vlans`. Audited with the old and new value; the caller
    commits."""
    site = site.strip().lower()
    if site not in allowed_sites:
        raise DeviceError("error.site_unknown", site=site[:32])
    if vlan is not None and vlan not in allowed_vlans:
        raise DeviceError("error.vlan_not_allowed")
    await session.refresh(device, with_for_update=True)
    _refuse_superseded(device)
    row = (
        await session.execute(
            select(DeviceSiteVlan).where(
                DeviceSiteVlan.device_id == device.id, DeviceSiteVlan.site == site
            )
        )
    ).scalar_one_or_none()
    old = row.vlan if row is not None else None
    if old == vlan:
        return
    if vlan is None:
        await session.execute(
            delete(DeviceSiteVlan).where(
                DeviceSiteVlan.device_id == device.id, DeviceSiteVlan.site == site
            )
        )
    elif row is None:
        session.add(DeviceSiteVlan(device_id=device.id, site=site, vlan=vlan))
    else:
        row.vlan = vlan
    session.add(
        _audit(
            actor,
            "device.site_vlan",
            device,
            site=site,
            old=None if old is None else str(old),
            new=None if vlan is None else str(vlan),
        )
    )
    await session.flush()


async def renew_device(
    session: AsyncSession,
    device: Device,
    actor: User,
    *,
    ca: IssuingCA,
    settings: Settings,
    keep_predecessor: bool = False,
) -> tuple[Device, IssuedCert]:
    """New certificate for the same device (name, platform, VLAN override, allowed sites and
    per-site VLANs), in the caller's transaction. An active device is NOT revoked: it stays valid
    (marked `replaced_by_id`, `grace_until` = now + RENEW_GRACE) until the new certificate's first
    accepted join revokes it (radius) or the grace ends (background). A revoked device cannot be
    renewed (that would undo the revocation), nor one already being replaced (renew the newest);
    an active one renews even at the cap (the old one is not counted once replaced); an expired
    one needs a free slot and is simply revoked (there is nothing left to keep valid).
    `keep_predecessor` (a retry from the old device, see `revoke_unused_replacement`) leaves the
    device `device` replaces live: the caller revokes `device` itself instead.
    """
    owner = await session.get(User, device.owner_id)
    if owner is None:  # pragma: no cover - FK guarantees it
        raise DeviceError("error.device_not_found")
    owner = await _lock_owner(session, owner)
    await session.refresh(device, with_for_update=True)  # a concurrent revoke wins
    if device.revoked_at is not None:
        raise DeviceError("error.device_revoked")
    if device.replaced_by_id is not None:
        raise DeviceError("error.device_superseded")
    now = dt.datetime.now(dt.UTC)
    # A second renewal before the first one joined: the older certificate goes now, so at most
    # one predecessor is ever live (the cap does not count it).
    if not keep_predecessor:
        await revoke_predecessors(session, device, now)
    active = device.is_active(now)
    if not active:
        await _check_cap(session, owner, now, settings)
        await revoke_device(session, device, actor)
    new, issued = await _issue(
        session,
        owner,
        device.name,
        device.platform,
        ca,
        settings,
        vlan_override=device.vlan_override,
    )
    new.allowed_sites = list(device.allowed_sites) if device.allowed_sites is not None else None
    session.add(_audit(actor, "device.renew", new, replaces=str(device.id)))
    await session.flush()  # the new row exists before the old one points at it
    rows = await session.execute(
        select(DeviceSiteVlan.site, DeviceSiteVlan.vlan).where(
            DeviceSiteVlan.device_id == device.id
        )
    )
    for site, vlan in rows:
        session.add(DeviceSiteVlan(device_id=new.id, site=site, vlan=vlan))
    if active:
        device.replaced_by_id = new.id
        device.grace_until = now + RENEW_GRACE
    await session.flush()
    return new, issued
