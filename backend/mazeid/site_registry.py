"""The sites this pod serves, kept in step with the `sites` table.

`app.state.sites` (enabled sites, default first) and `app.state.site_labels` (every site's display
name) stay plain values that synchronous readers use as before; the registry swaps them whole.
Loads always go through the caller's session. The first use imports the configured sites once into
an empty table; afterwards the version row is read at most once per interval, and the rows only
when the version changed. A failed refresh keeps the last good state; a failure before anything was
ever loaded is raised, so callers fail closed.
"""

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from typing import Annotated, Any

from fastapi import Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid import radius
from mazeid.db import get_session
from mazeid.models import SiteRow
from mazeid.services import site_store
from mazeid.sites import Site

log = logging.getLogger(__name__)

REFRESH_INTERVAL_S = 10.0


class SiteRegistry:
    def __init__(
        self,
        app_state: Any,
        seeds: tuple[Site, ...],
        *,
        from_file: bool = False,
        interval_s: float = REFRESH_INTERVAL_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._state = app_state
        self._seeds = seeds
        self._from_file = from_file  # the seeds come from WIFI_SITES_FILE (startup warnings)
        self.interval_s = interval_s
        self._clock = clock
        self._version: int | None = None  # None = never loaded
        # Load generations on this pod: a load installs only if no later-started load did already.
        self._started = 0
        self._installed_gen = 0
        self._checked_at: float | None = None
        # The default the current ip_lookup belongs to (create_app set it for the first seed).
        self._default = seeds[0].name if seeds else None
        self._seen: set[str] = {s.name for s in seeds}  # series already precreated

    @property
    def loaded(self) -> bool:
        return self._version is not None

    def enabled_names(self) -> list[str]:
        return [site.name for site in self._state.sites]

    async def ensure_fresh(self, session: AsyncSession) -> None:
        """Load on first use; afterwards check the version once per interval."""
        if self._version is None:
            await self._guarded(session, self._first_load)
            return
        if self._checked_at is not None and self._clock() - self._checked_at < self.interval_s:
            return
        await self.check_now(session)

    async def check_now(self, session: AsyncSession) -> None:
        """Read the version now (the poll task); reload when it changed."""
        if self._version is None:
            await self.ensure_fresh(session)
            return
        await self._guarded(session, self._check)

    async def refresh_now(self, session: AsyncSession) -> None:
        """Unconditional reload, after an edit made on this pod."""
        await self._guarded(session, self._load)

    async def _first_load(self, session: AsyncSession) -> None:
        await site_store.import_if_empty(session, self._seeds)
        rows = await self._load(session)
        self._warn_once(rows)

    def _warn_once(self, rows: list[SiteRow]) -> None:
        """After the first successful load: what in the configuration the database overrides."""
        by_name = {r.name: r for r in rows}
        if self._from_file:
            for seed in self._seeds:
                row = by_name.get(seed.name)
                if row is None:
                    continue
                file_subnets = {str(n) for n in seed.nas_subnets}
                if seed.display != row.display or file_subnets != set(row.nas_subnets):
                    log.warning(
                        "sites file differs from the database for site %s; the database is used",
                        seed.name,
                    )
        enabled = set(self.enabled_names())
        for name in self._state.ip_lookups:
            if name not in enabled:
                log.warning(
                    "ip_lookup configured for %s, which is not an enabled site; it is unused", name
                )

    async def _check(self, session: AsyncSession) -> None:
        # Stamped before the read and kept on failure: a down database costs one read per interval.
        self._checked_at = self._clock()
        if await site_store.read_version(session) != self._version:
            await self._load(session)

    async def _load(self, session: AsyncSession) -> list[SiteRow]:
        """Read and install the sites; the rows read. A load overtaken by one started after it is
        not installed (it would revert a newer list). Compares this pod's load order, not the
        database version, which can go back after a restore."""
        self._started += 1
        gen = self._started
        # Version first: a write landing between the two reads is seen again at the next check.
        version = await site_store.read_version(session)
        rows = await site_store.load_all(session)
        if gen <= self._installed_gen:
            return rows
        sites = site_store.to_sites(rows)
        if not sites:
            raise RuntimeError("no enabled site")
        labels = {r.name: r.display for r in rows}
        new = [s for s in sites if s.name not in self._seen]
        if new:
            radius.precreate_series(tuple(new))
            self._seen.update(s.name for s in new)
        self._state.sites = sites
        self._state.site_labels = labels
        if sites[0].name != self._default:
            self._state.ip_lookup = self._state.ip_lookups.get(sites[0].name)
            self._default = sites[0].name
        self._installed_gen = gen
        self._version = version
        self._checked_at = self._clock()
        return rows

    async def _guarded(
        self, session: AsyncSession, step: Callable[[AsyncSession], Awaitable[object]]
    ) -> None:
        try:
            await step(session)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.error("site refresh failed: %s", type(exc).__name__)
            try:
                await session.rollback()
            except Exception as rb_exc:
                log.error("site refresh rollback failed: %s", type(rb_exc).__name__)
            if self._version is None:
                raise


async def fresh_sites(
    request: Request, session: Annotated[AsyncSession, Depends(get_session)]
) -> None:
    """Router dependency: the request sees the current sites (shares the request's session)."""
    await request.app.state.site_registry.ensure_fresh(session)


async def poll_sites(registry: SiteRegistry, sessionmaker: Any) -> None:
    """Every interval, pick up edits made on other pods (runs for the pod's lifetime)."""
    while True:
        await asyncio.sleep(registry.interval_s)
        try:
            async with sessionmaker() as session:
                await registry.check_now(session)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.warning("site poll failed: %s", type(exc).__name__)
