"""Install links: a one-time URL that adds a device from the device that opens it.

The link carries no certificate: a device bundle holds the device's private key, and a file sent
over e-mail or chat apps leaves copies on their servers, backups and linked devices. The link only
names the device; the key and certificate are created at redemption, on the target device, through
the normal create_device path (same cap, cert-days rules and audit).

Only the SHA-256 of the token is stored. Like services.devices, these functions flush but never
commit: the caller commits once the response (for a redemption, the bundle) is ready.
"""

import datetime as dt
import hashlib
import secrets
import uuid
from dataclasses import dataclass

from sqlalchemy import ColumnElement, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.config import Settings
from mazeid.models import AuditLog, Device, InstallLink, Platform, User
from mazeid.pki import IssuedCert, IssuingCA
from mazeid.services.devices import (
    DeviceError,
    _check_cap,
    _lock_owner,
    create_device,
    renew_device,
    revoke_predecessors,
    validate_name,
)

LINK_TTL = dt.timedelta(hours=24)
MAX_ACTIVE_LINKS = 10  # per owner, unused and unexpired (revoked ones do not count)
TOKEN_BYTES = 32

WRONG_USER = "install_link.wrong_user"
RENEW_CREATE = "link.renew"
# Why a device cannot be renewed (services.devices.renew_device): its renewal link is dead.
_RENEW_GONE = ("error.device_revoked", "error.device_superseded")


class LinkGone(Exception):
    """Unknown, expired, used or revoked: the page shows one generic answer for all four."""


def new_token() -> str:
    return secrets.token_urlsafe(TOKEN_BYTES)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _audit(actor: User, action: str, link: InstallLink, **extra: str | None) -> AuditLog:
    detail = {
        "owner": str(link.owner_id),
        "name": link.name,
        "platform": str(link.platform) if link.platform else None,
        **extra,
    }
    return AuditLog(
        actor_id=actor.id, action=action, target=f"install_link:{link.id}", detail=detail
    )


def _pending(now: dt.datetime) -> tuple[ColumnElement[bool], ...]:
    return (
        InstallLink.used_at.is_(None),
        InstallLink.revoked_at.is_(None),
        InstallLink.expires_at > now,
    )


async def active_link_count(session: AsyncSession, owner_id: uuid.UUID, now: dt.datetime) -> int:
    stmt = select(func.count(InstallLink.id)).where(
        InstallLink.owner_id == owner_id, *_pending(now)
    )
    return (await session.execute(stmt)).scalar_one()


async def create_link(
    session: AsyncSession,
    owner: User,
    name: str,
    platform: Platform | None,
    *,
    settings: Settings,
    actor: User | None = None,
) -> tuple[InstallLink, str]:
    """A new pending link and its token (returned once, never stored). The device cap is checked
    now, as for a new device, and again at redemption; at most MAX_ACTIVE_LINKS pending links."""
    name = validate_name(name)
    owner = await _lock_owner(session, owner)  # serialises against creates and redemptions
    now = dt.datetime.now(dt.UTC)
    await _check_cap(session, owner, now, settings)
    if await active_link_count(session, owner.id, now) >= MAX_ACTIVE_LINKS:
        raise DeviceError("error.links_limit", max=MAX_ACTIVE_LINKS)
    token = new_token()
    link = InstallLink(
        id=uuid.uuid4(),
        token_hash=hash_token(token),
        owner_id=owner.id,
        created_by=(actor or owner).id,
        name=name,
        platform=platform,
        created_at=now,
        expires_at=now + LINK_TTL,
    )
    session.add(link)
    session.add(_audit(actor or owner, "install_link.create", link))
    await session.flush()
    return link, token


def renewable(device: Device) -> bool:
    """A device a renewal link may name: not revoked, not removed from the list (archived) and
    not already being replaced (renew the newest one). An expired device qualifies; its renewal
    needs a free slot at redemption."""
    return (
        device.revoked_at is None and device.archived_at is None and device.replaced_by_id is None
    )


async def create_renew_link(
    session: AsyncSession, device: Device, actor: User
) -> tuple[InstallLink, str]:
    """A pending link that renews `device` when its owner redeems it, and its token (returned
    once, never stored). Owned by the device's owner; the cap is not checked here, since an
    active device renews even at the cap (renew_device checks an expired one at redemption). The
    MAX_ACTIVE_LINKS limit applies as to every link."""
    owner = await session.get(User, device.owner_id)
    if owner is None:  # pragma: no cover - FK guarantees it
        raise DeviceError("error.device_not_found")
    owner = await _lock_owner(session, owner)
    if not owner.is_active:  # deactivated in authentik: nobody to redeem it
        raise DeviceError("error.owner_no_access")
    await session.refresh(device, with_for_update=True)  # a concurrent revoke settles first
    if device.revoked_at is not None:
        raise DeviceError("error.device_revoked")
    if device.archived_at is not None:
        raise DeviceError("error.device_archived")
    if device.replaced_by_id is not None:
        raise DeviceError("error.device_superseded")
    now = dt.datetime.now(dt.UTC)
    if await active_link_count(session, owner.id, now) >= MAX_ACTIVE_LINKS:
        raise DeviceError("error.links_limit", max=MAX_ACTIVE_LINKS)
    token = new_token()
    link = InstallLink(
        id=uuid.uuid4(),
        token_hash=hash_token(token),
        owner_id=owner.id,
        created_by=actor.id,
        name=device.name,
        platform=device.platform,
        created_at=now,
        expires_at=now + LINK_TTL,
        renew_device_id=device.id,
    )
    session.add(link)
    session.add(_audit(actor, RENEW_CREATE, link, device=str(device.id)))
    await session.flush()
    return link, token


async def find_link(session: AsyncSession, token: str) -> InstallLink | None:
    """The link for this token in any state (None when unknown). Tokens are looked up by hash."""
    if not token or len(token) > 128:
        return None
    stmt = select(InstallLink).where(InstallLink.token_hash == hash_token(token))
    return (await session.execute(stmt)).scalar_one_or_none()


async def record_wrong_user(session: AsyncSession, link: InstallLink, actor: User) -> None:
    """Someone other than the owner (and not an admin) opened the link."""
    session.add(_audit(actor, WRONG_USER, link))
    await session.flush()


async def _claim(session: AsyncSession, link: InstallLink) -> User:
    """Mark the link used, or raise LinkGone. Single use across requests and replicas: the
    conditional UPDATE takes the row lock, and a second claim waits for it and then matches no
    row. The claim comes first, so a losing request never issues a certificate."""
    now = dt.datetime.now(dt.UTC)
    claimed = await session.execute(
        update(InstallLink)
        .where(InstallLink.id == link.id, *_pending(now))
        .values(used_at=now)
        .returning(InstallLink.id)
        .execution_options(synchronize_session=False)
    )
    if claimed.scalar_one_or_none() is None:
        raise LinkGone
    owner = await session.get(User, link.owner_id)
    if owner is None:  # pragma: no cover - FK guarantees it
        raise LinkGone
    return owner


async def _finish(session: AsyncSession, link: InstallLink, actor: User, device: Device) -> None:
    await session.execute(
        update(InstallLink)
        .where(InstallLink.id == link.id)
        .values(used_device_id=device.id)
        .execution_options(synchronize_session=False)
    )
    await session.refresh(link)
    session.add(_audit(actor, "install_link.redeem", link, device=str(device.id)))
    await session.flush()


async def redeem_link(
    session: AsyncSession,
    link: InstallLink,
    actor: User,
    platform: Platform,
    *,
    ca: IssuingCA,
    settings: Settings,
) -> tuple[Device, IssuedCert]:
    """Claim the link, then create the owner's device. A refused create (cap) raises DeviceError;
    the caller rolls back and the link stays usable. A renewal link goes to redeem_renew_link."""
    if link.renew_device_id is not None:
        raise LinkGone  # never adds a device: the caller must renew
    owner = await _claim(session, link)
    device, issued = await create_device(
        session,
        owner,
        link.name,
        platform,
        ca=ca,
        settings=settings,
        actor=actor,
        install_link=str(link.id),
    )
    await _finish(session, link, actor, device)
    return device, issued


async def redeem_renew_link(
    session: AsyncSession, link: InstallLink, actor: User, *, ca: IssuingCA, settings: Settings
) -> tuple[Device, IssuedCert, int]:
    """Claim a renewal link, then run the existing renewal (services.devices.renew_device) of its
    device. Returns the new device, its certificate and how many older certificates of the device
    were retired now (a second renewal before the first joined; for the metrics).

    A device revoked or renewed since the link was made makes the link dead (LinkGone); any other
    refusal (an expired device and no free slot) raises DeviceError and, rolled back by the
    caller, the link stays usable."""
    owner = await _claim(session, link)
    device = await session.get(Device, link.renew_device_id)
    if device is None or device.owner_id != owner.id:  # pragma: no cover - FK and creation
        raise LinkGone
    try:
        await _lock_owner(session, owner)  # owner before device, like renew_device
        await session.refresh(device, with_for_update=True)
        if device.archived_at is not None:  # removed from the list since: renew_device would not
            raise LinkGone
        retired = 0
        if renewable(device):
            retired = await revoke_predecessors(session, device, dt.datetime.now(dt.UTC))
        new, issued = await renew_device(session, device, actor, ca=ca, settings=settings)
    except DeviceError as exc:
        if exc.key in _RENEW_GONE:
            raise LinkGone from None
        raise
    await _finish(session, link, actor, new)
    return new, issued, retired


async def revoke_link(session: AsyncSession, link: InstallLink, actor: User) -> bool:
    """Cancel a pending link; False (and no audit row) when it was already used, expired or
    revoked."""
    now = dt.datetime.now(dt.UTC)
    done = await session.execute(
        update(InstallLink)
        .where(InstallLink.id == link.id, *_pending(now))
        .values(revoked_at=now)
        .returning(InstallLink.id)
        .execution_options(synchronize_session=False)
    )
    if done.scalar_one_or_none() is None:
        return False
    await session.refresh(link)
    session.add(_audit(actor, "install_link.revoke", link))
    await session.flush()
    return True


@dataclass(frozen=True)
class PendingLink:
    id: uuid.UUID
    name: str
    platform: Platform | None
    owner: str
    created_at: dt.datetime
    expires_at: dt.datetime


async def pending_links(
    session: AsyncSession, now: dt.datetime, owner_id: uuid.UUID | None = None
) -> list[PendingLink]:
    """Pending links (one owner's, or everyone's for the admin page), soonest expiry first."""
    stmt = (
        select(InstallLink, User.username)
        .join(User, User.id == InstallLink.owner_id)
        .where(*_pending(now))
        .order_by(InstallLink.expires_at, InstallLink.name)
    )
    if owner_id is not None:
        stmt = stmt.where(InstallLink.owner_id == owner_id)
    return [
        PendingLink(link.id, link.name, link.platform, owner, link.created_at, link.expires_at)
        for link, owner in (await session.execute(stmt)).all()
    ]
