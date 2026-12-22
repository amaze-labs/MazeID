"""The portal's background loop (both replicas run it; every step is idempotent).

Each tick: the authentik sync (only when authentik is configured) and, at most once per hour, the
auth_events retention prune (90 days), the radius_bad_secret prune (30 days) and the
revocation of renewed devices whose grace ended. The steps fail independently.
"""

import asyncio
import datetime as dt
import logging
import time
from collections.abc import Callable, Sequence
from typing import Any

import httpx
from sqlalchemy import delete, func, literal, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.config import Settings
from mazeid.metrics import DEVICE_EVENTS, SYNC_CYCLES
from mazeid.models import AuthEvent, Device, RadiusBadSecret, RadiusReject, WifiAp, WifiSession
from mazeid.services import authentik_sync, notifications
from mazeid.services.devices import revoke_superseded
from mazeid.services.presence import DEFAULT_INTERIM_S

log = logging.getLogger(__name__)

AUTH_EVENTS_RETENTION = dt.timedelta(days=90)
BAD_SECRET_RETENTION = dt.timedelta(days=30)
REJECTS_RETENTION = dt.timedelta(days=30)
SESSIONS_RETENTION = dt.timedelta(days=30)
LOST_FACTOR = 3
PRUNE_EVERY_S = 3600.0
PRUNE_BATCH = 5000


async def prune_auth_events(
    session: AsyncSession, now: dt.datetime, batch: int = PRUNE_BATCH
) -> int:
    """Delete auth_events older than the retention, in batches (one commit per batch)."""
    cutoff = now - AUTH_EVENTS_RETENTION
    total = 0
    while True:
        ids = select(AuthEvent.id).where(AuthEvent.at < cutoff).limit(batch).scalar_subquery()
        result = await session.execute(delete(AuthEvent).where(AuthEvent.id.in_(ids)))
        await session.commit()
        n = int(getattr(result, "rowcount", 0) or 0)
        total += n
        if n < batch:
            return total


async def prune_bad_secrets(
    session: AsyncSession, now: dt.datetime, batch: int = PRUNE_BATCH
) -> int:
    """Delete radius_bad_secret rows older than BAD_SECRET_RETENTION, in batches."""
    cutoff = now - BAD_SECRET_RETENTION
    total = 0
    while True:
        ids = (
            select(RadiusBadSecret.id)
            .where(RadiusBadSecret.at < cutoff)
            .limit(batch)
            .scalar_subquery()
        )
        result = await session.execute(delete(RadiusBadSecret).where(RadiusBadSecret.id.in_(ids)))
        await session.commit()
        n = int(getattr(result, "rowcount", 0) or 0)
        total += n
        if n < batch:
            return total


async def prune_rejects(session: AsyncSession, now: dt.datetime, batch: int = PRUNE_BATCH) -> int:
    """Delete radius_rejects whose last_at is older than REJECTS_RETENTION, in batches."""
    cutoff = now - REJECTS_RETENTION
    total = 0
    while True:
        ids = (
            select(RadiusReject.id)
            .where(RadiusReject.last_at < cutoff)
            .limit(batch)
            .scalar_subquery()
        )
        result = await session.execute(delete(RadiusReject).where(RadiusReject.id.in_(ids)))
        await session.commit()
        n = int(getattr(result, "rowcount", 0) or 0)
        total += n
        if n < batch:
            return total


async def close_lost_sessions(
    session: AsyncSession,
    now: dt.datetime,
    batch: int = PRUNE_BATCH,
    default_interim_s: int = DEFAULT_INTERIM_S,
) -> int:
    """Close open sessions silent for more than 3 x their AP's interim interval (no Stop ever
    came): stopped_at = the last evidence, terminate_cause "lost". In batches. An AP without a
    known interval counts as `default_interim_s` (the interval the portal asks for)."""
    interim = func.coalesce(WifiAp.interim_s, default_interim_s)
    silent = func.extract("epoch", literal(now) - WifiSession.last_update_at)
    total = 0
    while True:
        ids = (
            select(WifiSession.id)
            .outerjoin(WifiAp, WifiAp.id == WifiSession.ap_id)
            .where(WifiSession.stopped_at.is_(None), silent > LOST_FACTOR * interim)
            .limit(batch)
            .scalar_subquery()
        )
        result = await session.execute(
            update(WifiSession)
            .where(
                WifiSession.id.in_(ids),
                WifiSession.stopped_at.is_(None),
                # re-checked here: an interim committed after the subselect must not be closed
                silent
                > LOST_FACTOR
                * func.coalesce(
                    select(WifiAp.interim_s)
                    .where(WifiAp.id == WifiSession.ap_id)
                    .correlate(WifiSession)
                    .scalar_subquery(),
                    default_interim_s,
                ),
            )
            .values(stopped_at=WifiSession.last_update_at, terminate_cause="lost")
        )
        await session.commit()
        n = int(getattr(result, "rowcount", 0) or 0)
        total += n
        if n < batch:
            return total


async def prune_sessions(session: AsyncSession, now: dt.datetime, batch: int = PRUNE_BATCH) -> int:
    """Delete closed wifi_sessions stopped more than SESSIONS_RETENTION ago, in batches."""
    cutoff = now - SESSIONS_RETENTION
    total = 0
    while True:
        ids = (
            select(WifiSession.id)
            .where(WifiSession.stopped_at.is_not(None), WifiSession.stopped_at < cutoff)
            .limit(batch)
            .scalar_subquery()
        )
        result = await session.execute(delete(WifiSession).where(WifiSession.id.in_(ids)))
        await session.commit()
        n = int(getattr(result, "rowcount", 0) or 0)
        total += n
        if n < batch:
            return total


async def retire_superseded(session: AsyncSession, now: dt.datetime) -> int:
    """Revoke the devices whose renewal grace ended (the new certificate never joined). Idempotent
    across replicas (conditional UPDATE ... WHERE revoked_at IS NULL); returns how many this call
    revoked."""
    n = await revoke_superseded(session, now, Device.grace_until <= now)
    await session.commit()
    if n:
        DEVICE_EVENTS.labels("revoked").inc(n)
    return n


class BackgroundLoop:
    def __init__(
        self,
        sessionmaker: Any,
        sync_client: httpx.AsyncClient | None,
        settings: Settings,
        clock: Callable[[], float] = time.monotonic,
        sender: notifications.Sender | None = None,
        site_names_fn: Callable[[], Sequence[str]] = tuple,
    ) -> None:
        self._sessionmaker = sessionmaker
        self._sync_client = sync_client
        self._settings = settings
        self._clock = clock
        self._last_prune: float | None = None
        self._sender = sender
        self._site_names_fn = site_names_fn  # the live enabled sites, read at each tick
        self._last_notices: float | None = None

    async def tick(self) -> None:
        if self._sync_client is not None:
            try:
                async with self._sessionmaker() as session:
                    result = await authentik_sync.sync_once(
                        session, self._sync_client, self._settings, self._site_names_fn()
                    )
                SYNC_CYCLES.labels("failed" if result.failed else "ok").inc()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                SYNC_CYCLES.labels("failed").inc()
                log.warning("sync cycle failed: %s", type(exc).__name__)
            try:  # shown on the Network access page only; failures keep the last snapshot
                async with self._sessionmaker() as session:
                    await authentik_sync.sync_groups(session, self._sync_client, self._settings)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log.warning("group sync failed: %s", type(exc).__name__)
        await self._notices()
        try:  # every tick: a lost session should not look connected for up to an hour
            async with self._sessionmaker() as session:
                n = await close_lost_sessions(
                    session,
                    dt.datetime.now(dt.UTC),
                    default_interim_s=self._settings.acct_interim_s,
                )
            if n:
                log.info("closed %d lost wifi sessions", n)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.warning("close lost sessions failed: %s", type(exc).__name__)
        if self._last_prune is not None and self._clock() - self._last_prune < PRUNE_EVERY_S:
            return
        try:
            async with self._sessionmaker() as session:
                n = await retire_superseded(session, dt.datetime.now(dt.UTC))
            if n:
                log.info("revoked %d renewed devices whose grace ended", n)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.warning("retire superseded failed: %s", type(exc).__name__)
        try:
            async with self._sessionmaker() as session:
                n = await prune_auth_events(session, dt.datetime.now(dt.UTC))
            self._last_prune = self._clock()
            if n:
                log.info("pruned %d auth_events older than %d days", n, AUTH_EVENTS_RETENTION.days)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.warning("auth_events prune failed: %s", type(exc).__name__)
        try:  # same hourly tick; its failure does not hold back the auth_events prune
            async with self._sessionmaker() as session:
                n = await prune_bad_secrets(session, dt.datetime.now(dt.UTC))
            if n:
                log.info("pruned %d radius_bad_secret rows", n)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.warning("radius_bad_secret prune failed: %s", type(exc).__name__)
        try:  # likewise independent
            async with self._sessionmaker() as session:
                n = await prune_rejects(session, dt.datetime.now(dt.UTC))
            if n:
                log.info("pruned %d radius_rejects rows", n)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.warning("radius_rejects prune failed: %s", type(exc).__name__)
        try:  # likewise independent
            async with self._sessionmaker() as session:
                n = await prune_sessions(session, dt.datetime.now(dt.UTC))
            if n:
                log.info("pruned %d wifi_sessions rows", n)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.warning("wifi_sessions prune failed: %s", type(exc).__name__)

    async def _notices(self) -> None:
        """Expiry e-mails, at most once per hour (each notice is sent once, see notifications)."""
        if self._sender is None:
            return
        if self._last_notices is not None and self._clock() - self._last_notices < PRUNE_EVERY_S:
            return
        try:
            async with self._sessionmaker() as session:
                await notifications.send_due_notices(session, self._settings, self._sender)
            self._last_notices = self._clock()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.warning("expiry notices failed: %s", type(exc).__name__)

    async def run(self) -> None:
        while True:
            await self.tick()
            await asyncio.sleep(self._settings.sync_interval_s)
