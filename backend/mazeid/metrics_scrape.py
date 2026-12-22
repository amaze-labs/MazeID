"""GET /metrics body: the default registry (counters in mazeid.metrics, process/python
collectors) plus the gauges computed at scrape time (DB, certificates, build), which go into a
fresh registry per scrape so concurrent scrapes and several app instances never share state.

No auth: in-cluster only (Traefik excludes the path, a NetworkPolicy admits only monitoring).
Labels are low cardinality only: never a serial, MAC, username, device name or IP.
"""

import asyncio
import datetime as dt
import logging
import os
import time
import tomllib
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from prometheus_client import (
    CONTENT_TYPE_PLAIN_0_0_4,
    REGISTRY,
    CollectorRegistry,
    generate_latest,
)
from prometheus_client.metrics_core import GaugeMetricFamily, Metric
from prometheus_client.registry import Collector
from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.config import Settings
from mazeid.models import AuthEvent, AuthResult, Device, InstallLink, User
from mazeid.radius import REASONS
from mazeid.services.security import DORMANT_AFTER, cert_not_after

log = logging.getLogger(__name__)

# The classic text format, understood by every Prometheus/VictoriaMetrics version.
CONTENT_TYPE = CONTENT_TYPE_PLAIN_0_0_4

__all__ = ["CONTENT_TYPE", "CertCache", "build_version", "render"]

DB_TIMEOUT_S = 2.0
CERT_TTL_S = 600.0
RECENT_REJECTS = dt.timedelta(minutes=15)
EXPIRING_WITHIN = (("7d", dt.timedelta(days=7)), ("30d", dt.timedelta(days=30)))

# ---- DB gauges (per scrape) ----------------------------------------------------------------


@dataclass
class DbSnapshot:
    devices: dict[str, int]
    expiring: dict[str, int]
    stale: int
    vlan_overrides: int
    users: dict[str, int]
    oldest_sync: float | None  # None: no users at all (the gauge is then omitted)
    never_synced: int
    links_pending: int
    rejects_recent: dict[str, int] = field(default_factory=dict)


async def db_snapshot(session: AsyncSession, now: dt.datetime) -> DbSnapshot:
    """Four aggregate queries. auth_events has no index on `at` alone: the 15-minute count scans
    the table, which retention (90 days) keeps small."""
    # Same rule as the cap: a device being replaced by a renewal is not counted.
    active = and_(
        Device.revoked_at.is_(None), Device.not_after > now, Device.replaced_by_id.is_(None)
    )
    stale_cutoff = now - DORMANT_AFTER
    dev = (
        await session.execute(
            select(
                func.count().filter(active),
                func.count().filter(Device.revoked_at.is_not(None)),
                func.count().filter(Device.revoked_at.is_(None), Device.not_after <= now),
                *(
                    func.count().filter(active, Device.not_after <= now + within)
                    for _, within in EXPIRING_WITHIN
                ),
                func.count().filter(
                    active,
                    or_(
                        Device.last_seen_at < stale_cutoff,
                        and_(Device.last_seen_at.is_(None), Device.created_at < stale_cutoff),
                    ),
                ),
                func.count().filter(active, Device.vlan_override.is_not(None)),
            )
        )
    ).one()
    users = (
        await session.execute(
            select(
                func.count().filter(User.is_active.is_(True)),
                func.count().filter(User.is_active.is_(False)),
                func.min(User.last_sync_ok_at),
                func.count().filter(User.last_sync_ok_at.is_(None)),
            )
        )
    ).one()
    links_pending = (
        await session.execute(
            select(func.count()).where(
                InstallLink.used_at.is_(None),
                InstallLink.revoked_at.is_(None),
                InstallLink.expires_at > now,
            )
        )
    ).scalar_one()
    rejects = (
        await session.execute(
            select(AuthEvent.reason, func.count())
            .where(AuthEvent.result == AuthResult.reject, AuthEvent.at >= now - RECENT_REJECTS)
            .group_by(AuthEvent.reason)
        )
    ).all()

    by_reason = dict.fromkeys(REASONS, 0)
    for reason, n in rejects:
        key = reason if reason in by_reason else "other"
        by_reason[key] = by_reason.get(key, 0) + int(n)

    n_active, n_inactive, oldest, never = users
    if n_active + n_inactive == 0:
        oldest_ts: float | None = None
    elif never or oldest is None:
        oldest_ts = 0.0
    else:
        oldest_ts = oldest.timestamp()
    n_exp = len(EXPIRING_WITHIN)
    return DbSnapshot(
        devices={"active": dev[0], "revoked": dev[1], "expired": dev[2]},
        expiring={label: dev[3 + i] for i, (label, _) in enumerate(EXPIRING_WITHIN)},
        stale=dev[3 + n_exp],
        vlan_overrides=dev[4 + n_exp],
        users={"active": n_active, "inactive": n_inactive},
        oldest_sync=oldest_ts,
        never_synced=never,
        links_pending=links_pending,
        rejects_recent=by_reason,
    )


def _db_families(snap: DbSnapshot | None) -> Iterator[Metric]:
    up = GaugeMetricFamily(
        "mazeid_metrics_db_up", "1 when the DB gauges below were read at this scrape"
    )
    up.add_metric([], 0 if snap is None else 1)
    yield up
    if snap is None:
        return

    def labelled(name: str, doc: str, label: str, values: dict[str, int]) -> GaugeMetricFamily:
        g = GaugeMetricFamily(name, doc, labels=[label])
        for k, v in values.items():
            g.add_metric([k], v)
        return g

    def plain(name: str, doc: str, value: float) -> GaugeMetricFamily:
        return GaugeMetricFamily(name, doc, value=value)

    yield labelled("mazeid_devices", "Device certificates by state", "state", snap.devices)
    yield labelled(
        "mazeid_devices_expiring",
        "Active devices whose certificate expires within the window",
        "within",
        snap.expiring,
    )
    yield plain("mazeid_devices_stale", "Active devices not seen for more than 60 days", snap.stale)
    yield plain(
        "mazeid_vlan_overrides",
        "Active devices with their own VLAN override",
        snap.vlan_overrides,
    )
    yield labelled("mazeid_users", "Users by authentik active flag", "state", snap.users)
    if snap.oldest_sync is not None:
        yield plain(
            "mazeid_sync_oldest_success_timestamp_seconds",
            "Oldest last successful authentik sync over users (0 if a user was never synced)",
            snap.oldest_sync,
        )
    yield plain(
        "mazeid_users_never_synced",
        "Users never synced from authentik (RADIUS refuses them)",
        snap.never_synced,
    )
    yield plain(
        "mazeid_install_links_pending",
        "Install links neither used, revoked nor expired",
        snap.links_pending,
    )
    yield labelled(
        "mazeid_auth_rejects_recent",
        "RADIUS rejects recorded in auth_events over the last 15 minutes",
        "reason",
        snap.rejects_recent,
    )


# ---- certificates --------------------------------------------------------------------------

CERTS = (
    ("issuing_ca", "issuing_cert_path"),
    ("root_ca", "root_cert_path"),
    ("profile_signer", "profile_signer_cert_path"),
)


class CertCache:
    """not_after of the three certificates, re-read from disk at most every CERT_TTL_S."""

    def __init__(self, settings: Settings) -> None:
        self._paths = {name: str(getattr(settings, attr)) for name, attr in CERTS}
        self._read_at: float | None = None
        self._values: dict[str, float | None] = {}

    def values(self) -> dict[str, float | None]:
        now = time.monotonic()
        if self._read_at is None or now - self._read_at >= CERT_TTL_S:
            out: dict[str, float | None] = {}
            for name, path in self._paths.items():
                na = cert_not_after(path) if path else None
                out[name] = na.timestamp() if na is not None else None
            self._values = out
            self._read_at = now
        return self._values


def _cert_families(values: dict[str, float | None]) -> Iterator[Metric]:
    not_after = GaugeMetricFamily(
        "mazeid_cert_not_after_timestamp_seconds",
        "Expiry of the portal's certificates",
        labels=["cert"],
    )
    ok = GaugeMetricFamily(
        "mazeid_cert_load_ok", "1 when the certificate file could be read", labels=["cert"]
    )
    for name, ts in values.items():
        ok.add_metric([name], 0 if ts is None else 1)
        if ts is not None:
            not_after.add_metric([name], ts)
    yield not_after
    yield ok


# ---- build info ----------------------------------------------------------------------------

_PYPROJECT = Path(__file__).resolve().parent.parent / "pyproject.toml"


def build_version() -> str:
    """APP_VERSION (set at image build), else the pyproject version, else "unknown"."""
    built = os.environ.get("APP_VERSION", "").strip()
    if built:
        return built[:40]
    try:
        version = tomllib.loads(_PYPROJECT.read_text())["project"]["version"]
    except (OSError, ValueError, KeyError, TypeError):
        return "unknown"
    return str(version)[:64] if version else "unknown"


def _build_family(version: str) -> Metric:
    g = GaugeMetricFamily("mazeid_build_info", "Portal build", labels=["version"])
    g.add_metric([version], 1)
    return g


# ---- rendering -----------------------------------------------------------------------------


class _Static(Collector):
    def __init__(self, families: Iterable[Metric]) -> None:
        self._families = list(families)

    def collect(self) -> Iterable[Metric]:
        return self._families


async def _read_db(session: AsyncSession) -> DbSnapshot | None:
    try:
        async with asyncio.timeout(DB_TIMEOUT_S):
            return await db_snapshot(session, dt.datetime.now(dt.UTC))
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # TimeoutError included: the scrape still answers
        log.warning("metrics: DB gauges skipped: %s", type(exc).__name__)
        return None


async def render(session: AsyncSession, certs: CertCache, version: str) -> bytes:
    """The DB is read here, asynchronously, before anything is rendered."""
    snap = await _read_db(session)
    scrape = CollectorRegistry(auto_describe=False)
    scrape.register(
        _Static([*_db_families(snap), *_cert_families(certs.values()), _build_family(version)])
    )
    return generate_latest(REGISTRY) + generate_latest(scrape)
