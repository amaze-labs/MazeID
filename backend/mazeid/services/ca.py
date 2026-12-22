"""Read-only overview of the portal's certificates for the admin CA page (/admin/ca).

Only public certificate data is read: the root, the active issuing CA, the older issuing CAs that
are still trusted (WIFI_EXTRA_ISSUING_CERT_PATHS) and the Apple profile signer. Private keys are
never opened. Every function takes `now`, so the thresholds are testable.
"""

import datetime as dt
import logging
import re
import shlex
from collections import Counter
from dataclasses import dataclass
from typing import Literal

from cryptography import x509
from cryptography.x509.oid import NameOID
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mazeid.config import Settings
from mazeid.models import Device
from mazeid.pki import cert_fingerprint, load_certs

log = logging.getLogger(__name__)

type Status = Literal["ok", "warn", "alarm"]
type Role = Literal["root", "issuing", "extra", "signer"]

ISSUING_WARN_DAYS = 365
ISSUING_ALARM_DAYS = 180
ROOT_WARN_DAYS = 730
SIGNER_WARN_DAYS = 21
EXTRA_WARN_DAYS = 90  # an older CA that still carries devices ends soon
ROTATE_BEFORE = dt.timedelta(days=365)
ROTATE_SCRIPT = "scripts/create-wifi-ca.sh"
# Left for the administrator to fill in: the script has no default project.
PROJECT_PLACEHOLDER = "<project-id>"
_SCRIPT_UNSAFE = re.compile(r"[/\\=+]|[\x00-\x1f]")  # what the script refuses in a subject value
_TRAILING_NUMBER = re.compile(r"^(.*?)(\d+)$")


@dataclass(frozen=True)
class CaCert:
    role: Role
    loaded: bool
    subject: str | None = None
    fingerprint: str | None = None
    not_before: dt.datetime | None = None
    not_after: dt.datetime | None = None
    days_left: int | None = None
    status: Status = "alarm"
    # Active device certificates signed by this issuing CA (None for root and signer).
    devices: int | None = None


@dataclass(frozen=True)
class CaOverview:
    root: CaCert
    issuing: CaCert
    extra: list[CaCert]
    signer: CaCert
    rotation_date: dt.datetime | None  # issuing not_after minus 365 days
    retire_date: dt.datetime | None  # when the CA the devices must leave ends
    older_devices: int  # active devices on the older (extra) issuing CAs
    unknown_devices: int  # active devices signed by a CA that is not configured
    next_cn: str
    command: str
    org: str

    @property
    def all_certs(self) -> list[CaCert]:
        return [self.root, self.issuing, *self.extra, self.signer]


def _status(role: Role, days: int, devices: int | None) -> Status:
    if role == "issuing":
        if days < ISSUING_ALARM_DAYS:
            return "alarm"
        return "warn" if days < ISSUING_WARN_DAYS else "ok"
    if role == "root":
        if days < 0:
            return "alarm"
        return "warn" if days < ROOT_WARN_DAYS else "ok"
    if role == "signer":
        if days < 0:
            return "alarm"
        return "warn" if days < SIGNER_WARN_DAYS else "ok"
    # An older issuing CA matters only while devices still depend on it.
    if not devices:
        return "ok"
    if days < 0:
        return "alarm"
    return "warn" if days < EXTRA_WARN_DAYS else "ok"


def describe(
    role: Role, cert: x509.Certificate | None, now: dt.datetime, devices: int | None = None
) -> CaCert:
    if cert is None:
        return CaCert(role=role, loaded=False, devices=devices)
    not_after = cert.not_valid_after_utc
    days = (not_after - now).days
    return CaCert(
        role=role,
        loaded=True,
        subject=cert.subject.rfc4514_string(),
        fingerprint=cert_fingerprint(cert),
        not_before=cert.not_valid_before_utc,
        not_after=not_after,
        days_left=days,
        status=_status(role, days, devices),
        devices=devices,
    )


async def active_devices_by_issuer(session: AsyncSession, now: dt.datetime) -> Counter[str | None]:
    """Valid device certificates per issuing CA fingerprint (None = no issuer recorded: the startup
    backfill has not run, or a CA was rotated in before it did). Not revoked and not expired. A
    superseded device still in its grace is counted under its own (old) issuer: its certificate
    still authenticates there, so that CA cannot be retired yet (unlike the cap, which counts the
    pair once)."""
    rows = await session.execute(
        select(Device.issuer_fingerprint, func.count())
        .where(
            Device.revoked_at.is_(None),
            Device.not_after > now,
        )
        .group_by(Device.issuer_fingerprint)
    )
    return Counter({fp: int(n) for fp, n in rows})


def _cn(cert: x509.Certificate) -> str | None:
    attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    value = attrs[0].value if attrs else None
    return value if isinstance(value, str) else None


def next_issuing_cn(org: str, certs: list[x509.Certificate]) -> str:
    """ "... Issuing CA 1" -> "... Issuing CA 2": the active CN with its number raised above every
    configured issuing CA's. A CN without a trailing number (or one the script would refuse) falls
    back to "<org> Wi-Fi Issuing CA 2"."""
    names = [n for n in (_cn(c) for c in certs) if n]
    best: tuple[int, str] | None = None
    for name in names:
        m = _TRAILING_NUMBER.match(name)
        if m and (best is None or int(m.group(2)) > best[0]):
            best = (int(m.group(2)), m.group(1))
    if best is not None:
        candidate = f"{best[1]}{best[0] + 1}"
        if 0 < len(candidate) <= 64 and not _SCRIPT_UNSAFE.search(candidate):
            return candidate
    fallback = f"{org} Wi-Fi Issuing CA 2"
    # The script refuses an unsafe or over-long subject value: never suggest one.
    if len(fallback) > 64 or _SCRIPT_UNSAFE.search(fallback):
        return "Wi-Fi Issuing CA 2"
    return fallback


def _quote(value: str) -> str:
    """Double quotes when that is safe in a shell, else shlex's quoting."""
    if any(c in value for c in '"$`\\!'):
        return shlex.quote(value)
    return f'"{value}"'


def rotate_command(org: str, cn: str) -> str:
    return (
        f"{ROTATE_SCRIPT} --rotate-issuing --issuing-cn {_quote(cn)} --org {_quote(org)}"
        f" --bitwarden-project '{PROJECT_PLACEHOLDER}'"
    )


async def backfill_issuer(session: AsyncSession, settings: Settings) -> int:
    """Records the active issuing CA's fingerprint on every device that has none; returns the row
    count. Only while no older issuing CA is configured (WIFI_EXTRA_ISSUING_CERT_PATHS empty): then
    every NULL row was necessarily signed by the active CA. After a rotation a NULL could be either
    CA, so nothing is guessed. Idempotent, so two replicas starting together are harmless."""
    if settings.extra_issuing_cert_paths or not settings.issuing_cert_path:
        return 0
    certs = load_certs([settings.issuing_cert_path])
    if not certs:
        return 0
    result = await session.execute(
        update(Device)
        .where(Device.issuer_fingerprint.is_(None))
        .values(issuer_fingerprint=cert_fingerprint(certs[0]))
    )
    await session.commit()
    return int(getattr(result, "rowcount", 0) or 0)


async def startup_backfill(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    """backfill_issuer at app start; never prevents the portal from starting."""
    try:
        async with sessionmaker() as session:
            n = await backfill_issuer(session, settings)
        if n:
            log.info("recorded the issuing CA on %d existing devices", n)
    except Exception as exc:
        log.warning("issuing CA backfill skipped: %s", type(exc).__name__)


@dataclass(frozen=True)
class CaFiles:
    """The certificates the CA overview reads from disk (public certificates only)."""

    root: x509.Certificate | None
    issuing: x509.Certificate | None
    signer: x509.Certificate | None
    extra: list[x509.Certificate]


def load_ca_files(settings: Settings) -> CaFiles:
    """Blocking file reads: callers on the event loop may run it in a thread with a budget."""

    def one(path: str) -> x509.Certificate | None:
        certs = load_certs([path]) if path else []
        return certs[0] if certs else None

    return CaFiles(
        root=one(settings.root_cert_path),
        issuing=one(settings.issuing_cert_path),
        signer=one(settings.profile_signer_cert_path),
        extra=load_certs(settings.extra_issuing_cert_paths),
    )


async def ca_overview(
    settings: Settings, session: AsyncSession, now: dt.datetime, files: CaFiles | None = None
) -> CaOverview:
    """`files`: already loaded certificates (else they are read here, blocking)."""
    files = files if files is not None else load_ca_files(settings)
    root_cert = files.root
    issuing_cert = files.issuing
    signer_cert = files.signer
    own = cert_fingerprint(issuing_cert) if issuing_cert is not None else None
    extra_certs: list[x509.Certificate] = []
    seen = {own}
    for cert in files.extra:
        fp = cert_fingerprint(cert)
        if fp not in seen:
            seen.add(fp)
            extra_certs.append(cert)

    counts = await active_devices_by_issuer(session, now)
    # A NULL issuer is never attributed to the active CA (see backfill_issuer): it is "unknown".
    on_active = counts.get(own, 0) if own is not None else None
    issuing = describe("issuing", issuing_cert, now, on_active)
    extra = [describe("extra", c, now, counts.get(cert_fingerprint(c), 0)) for c in extra_certs]
    known = {c.fingerprint for c in (issuing, *extra) if c.fingerprint}
    unknown = sum(n for fp, n in counts.items() if fp is None or fp not in known)
    older = sum(c.devices or 0 for c in extra)

    rotation = issuing.not_after - ROTATE_BEFORE if issuing.not_after else None
    ends = [c.not_after for c in extra if c.not_after and c.devices]
    retire = min(ends) if ends else issuing.not_after

    org = settings.org_name
    cn = next_issuing_cn(org, [c for c in (issuing_cert, *extra_certs) if c is not None])
    return CaOverview(
        root=describe("root", root_cert, now),
        issuing=issuing,
        extra=extra,
        signer=describe("signer", signer_cert, now),
        rotation_date=rotation,
        retire_date=retire,
        older_devices=older,
        unknown_devices=unknown,
        next_cn=cn,
        command=rotate_command(org, cn),
        org=org,
    )
