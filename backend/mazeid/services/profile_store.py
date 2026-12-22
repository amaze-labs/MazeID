"""Profile settings versions: the only writer of the `profile_versions` table.

Each saved change of the settings is a new version. A device keeps the version its profile was
built from; `profile_state` tells whether that profile is current, still accepted until a deadline
(to be reinstalled) or no longer accepted. Writers flush but never commit: the caller commits.
"""

import datetime as dt
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.config import is_hostname
from mazeid.models import AuditLog, Device, ProfileVersion, User

SECURITY_MODES: tuple[str, ...] = ("wpa3", "wpa2_wpa3", "wpa2")
# "device": each device picks its private address (iOS/Android/Windows defaults); "fixed": one
# address that never changes (the hardware one on Apple and Windows, a stable per-network one on
# Linux), so the portal's per-device history, DHCP reservations and AP views stay meaningful.
MAC_MODES: tuple[str, ...] = ("device", "fixed")
DEADLINE_DAYS = (0, 7, 14, 30)
DEFAULT_DEADLINE_DAYS = 14
# pg_advisory_xact_lock key for saving a profile version ("MZpv"): saves run one after the other.
PROFILE_LOCK = 0x4D5A7076


@dataclass(frozen=True)
class ProfileSettings:
    """What a device profile is built from (one saved version)."""

    security: str
    hidden: bool = False
    mac_mode: str = "device"
    # The RADIUS server name the profile trusts; "" = WIFI_RADIUS_SERVER_NAME.
    server_name: str = ""

    def validate(self) -> None:
        if self.security not in SECURITY_MODES:
            raise ValueError(f"unknown security mode: {self.security!r}")
        if self.mac_mode not in MAC_MODES:
            raise ValueError(f"unknown MAC mode: {self.mac_mode!r}")
        if self.server_name and (
            not is_hostname(self.server_name) or self.server_name != self.server_name.lower()
        ):
            raise ValueError(f"not a lowercase DNS name: {self.server_name!r}")

    def server_name_or(self, configured: str) -> str:
        """The name the profile trusts, `configured` (WIFI_RADIUS_SERVER_NAME) standing for ""."""
        return self.server_name or configured


@dataclass(frozen=True)
class VersionInfo:
    version: int
    security: str
    created_at: dt.datetime
    older_valid_until: dt.datetime | None
    hidden: bool = False
    mac_mode: str = "device"
    server_name: str = ""

    @property
    def settings(self) -> ProfileSettings:
        return ProfileSettings(self.security, self.hidden, self.mac_mode, self.server_name)


@dataclass(frozen=True)
class ProfileState:
    status: Literal["current", "to_reinstall", "outdated"]
    deadline: dt.datetime | None


def _info(row: ProfileVersion) -> VersionInfo:
    return VersionInfo(
        row.version,
        row.security,
        row.created_at,
        row.older_valid_until,
        bool(row.hidden),
        row.mac_mode or "device",
        row.server_name or "",
    )


async def load_versions(session: AsyncSession) -> list[VersionInfo]:
    """Every version, ascending (fresh from the database)."""
    q = (
        select(ProfileVersion)
        .order_by(ProfileVersion.version)
        .execution_options(populate_existing=True)
    )
    return [_info(r) for r in (await session.execute(q)).scalars()]


def current(versions: Sequence[VersionInfo]) -> VersionInfo:
    return max(versions, key=lambda x: x.version)


def profile_state(
    device_version: int, versions: Sequence[VersionInfo], now: dt.datetime
) -> ProfileState:
    """A device on `device_version` is current when its settings equal the current ones (so an
    undo makes older devices current again). Otherwise let `r` be the newest version with the same
    settings as the device's: it is accepted until the earliest deadline of any version newer than
    `r`, and outdated from then on. Measuring from `r` (not from `device_version`) means a deadline
    that an undo already superseded is never revived by a later change. An unknown version is
    outdated."""
    by_version = {x.version: x for x in versions}
    own = by_version.get(device_version)
    if own is None:
        return ProfileState("outdated", None)
    if own.settings == current(versions).settings:
        return ProfileState("current", None)
    same = max(x.version for x in versions if x.settings == own.settings)
    deadlines = [
        x.older_valid_until
        for x in versions
        if x.version > same and x.older_valid_until is not None
    ]
    if not deadlines:
        return ProfileState("outdated", None)
    deadline = min(deadlines)
    if deadline <= now:
        return ProfileState("outdated", deadline)
    return ProfileState("to_reinstall", deadline)


@dataclass(frozen=True)
class Impact:
    """What the devices in use look like under a list of versions."""

    to_reinstall: int
    outdated: int
    earliest_deadline: dt.datetime | None  # the first pending deadline among `to_reinstall`

    @property
    def affected(self) -> int:
        return self.to_reinstall + self.outdated


def with_next(
    versions: Sequence[VersionInfo],
    settings: ProfileSettings,
    deadline_days: int,
    now: dt.datetime,
) -> list[VersionInfo]:
    """`versions` plus the version a save of `settings` with `deadline_days` would write now."""
    nxt = VersionInfo(
        current(versions).version + 1,
        settings.security,
        now,
        now + dt.timedelta(days=deadline_days),
        settings.hidden,
        settings.mac_mode,
        settings.server_name,
    )
    return [*versions, nxt]


def impact(counts: Mapping[int, int], versions: Sequence[VersionInfo], now: dt.datetime) -> Impact:
    """`counts` maps a profile version to its number of devices in use (`devices_by_version`)."""
    to_reinstall = outdated = 0
    earliest: dt.datetime | None = None
    for version, n in counts.items():
        state = profile_state(version, versions, now)
        if state.status == "outdated":
            outdated += n
        elif state.status == "to_reinstall":
            to_reinstall += n
            if state.deadline is not None and (earliest is None or state.deadline < earliest):
                earliest = state.deadline
    return Impact(to_reinstall, outdated, earliest)


async def settings_of(session: AsyncSession, version: int) -> ProfileSettings:
    """The settings of `version`. Raises LookupError for a version that does not exist: a device
    must never get a profile built from settings that are not there."""
    row = (
        await session.execute(
            select(
                ProfileVersion.security,
                ProfileVersion.hidden,
                ProfileVersion.mac_mode,
                ProfileVersion.server_name,
            ).where(ProfileVersion.version == version)
        )
    ).one_or_none()
    if row is None:
        raise LookupError(f"unknown profile version: {version!r}")
    return ProfileSettings(
        row.security, bool(row.hidden), row.mac_mode or "device", row.server_name or ""
    )


async def security_of(session: AsyncSession, version: int) -> str:
    return (await settings_of(session, version)).security


class StaleVersion(Exception):
    """The current version is no longer the one the caller expected (someone else saved)."""


async def save_security(
    session: AsyncSession,
    security: str,
    deadline_days: int,
    actor: User,
    now: dt.datetime | None = None,
    *,
    expected_version: int | None = None,
) -> VersionInfo | None:
    """`save_settings` changing only the security mode (the other settings carried over)."""
    latest = current(await load_versions(session)).settings
    return await save_settings(
        session,
        ProfileSettings(security, latest.hidden, latest.mac_mode, latest.server_name),
        deadline_days,
        actor,
        now,
        expected_version=expected_version,
    )


async def save_settings(
    session: AsyncSession,
    settings: ProfileSettings,
    deadline_days: int,
    actor: User,
    now: dt.datetime | None = None,
    *,
    expected_version: int | None = None,
) -> VersionInfo | None:
    """Save new settings as the next version; None (nothing written) when they equal the current
    ones. Raises ValueError for an unknown mode or deadline, and StaleVersion (nothing written)
    when `expected_version` is given and is no longer the current version."""
    settings.validate()
    if deadline_days not in DEADLINE_DAYS:
        raise ValueError(f"unknown deadline: {deadline_days!r}")
    now = now or dt.datetime.now(dt.UTC)
    await session.execute(select(func.pg_advisory_xact_lock(PROFILE_LOCK)))
    latest = (
        await session.execute(
            select(ProfileVersion)
            .order_by(ProfileVersion.version.desc())
            .limit(1)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()
    if _info(latest).settings == settings:
        return None
    if expected_version is not None and latest.version != expected_version:
        raise StaleVersion(latest.version)
    row = ProfileVersion(
        version=latest.version + 1,
        security=settings.security,
        hidden=settings.hidden,
        mac_mode=settings.mac_mode,
        server_name=settings.server_name,
        created_at=now,
        created_by=actor.id,
        older_valid_until=now + dt.timedelta(days=deadline_days),
    )
    session.add(row)
    session.add(
        AuditLog(
            actor_id=actor.id,
            action="profile.update",
            target=f"profile:{row.version}",
            detail={
                "security": settings.security,
                "previous": latest.security,
                "hidden": settings.hidden,
                "previous_hidden": bool(latest.hidden),
                "mac_mode": settings.mac_mode,
                "previous_mac_mode": latest.mac_mode or "device",
                "server_name": settings.server_name,
                "previous_server_name": latest.server_name or "",
                "deadline_days": deadline_days,
            },
        )
    )
    await session.flush()
    return _info(row)


async def devices_by_version(session: AsyncSession, now: dt.datetime) -> dict[int, int]:
    """Devices still in use (not revoked, not expired, not being replaced) per profile version."""
    q = (
        select(Device.profile_version, func.count())
        .where(
            Device.revoked_at.is_(None),
            Device.not_after > now,
            Device.replaced_by_id.is_(None),
        )
        .group_by(Device.profile_version)
    )
    return {version: n for version, n in (await session.execute(q)).all()}
