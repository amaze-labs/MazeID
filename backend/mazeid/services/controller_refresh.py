"""Background refresh of the controller caches, so pages read them and never wait.

Started by main.lifespan when WIFI_CONTROLLER_REFRESH is on (the default; the test suite turns it
off): one task per site IP lookup (Omada / UniFi client list), one for the access point list and one
for the Configurazione controller reads. Each refreshes right away, then about every
REFRESH_EVERY_S (jittered so replicas and controllers do not line up); a refresh shares the fetch a
page may have started (one in flight per cache). Failures keep the last good data (see
controller_cache) and are logged by exception type only: controller payloads can hold PSKs.
"""

import asyncio
import logging
import random
from collections.abc import Awaitable, Callable
from typing import Any

from mazeid.config import Settings
from mazeid.services import access_points, checks
from mazeid.services.omada_types import Refreshable

log = logging.getLogger(__name__)

REFRESH_EVERY_S = 60.0
CHECKS_EVERY_S = checks.CONTROLLER_TTL_S  # the Configurazione reads (more requests each)
JITTER = 0.2  # each pause is the period ± 20 %


async def refresh_forever(
    label: str,
    refresh: Callable[[], Awaitable[None]],
    *,
    every: float = REFRESH_EVERY_S,
    active: Callable[[], bool] = lambda: True,
    sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep,
    jitter: Callable[[], float] = lambda: random.uniform(1 - JITTER, 1 + JITTER),
) -> None:
    """Run `refresh` now and then every `every` seconds (jittered) until cancelled; skipped while
    `active()` is false. One refresh at a time: the next pause starts when it ends."""
    while True:
        if active():
            try:
                await refresh()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # the caches log their own failures; this is a backstop
                log.warning("%s refresh failed: %s", label, type(exc).__name__)
        await sleep(every * jitter())


def start(state: Any, settings: Settings) -> list["asyncio.Task[None]"]:
    """The refresh tasks for this app (`state` = app.state); the caller cancels them."""
    tasks: list[asyncio.Task[None]] = []
    registry = state.site_registry
    seen: set[int] = set()
    for site, lookup in dict(state.ip_lookups).items():
        if id(lookup) in seen or not isinstance(lookup, Refreshable):
            continue
        seen.add(id(lookup))

        def active(site: str = site) -> bool:  # a lookup of a disabled site is unused
            return site in registry.enabled_names()

        tasks.append(
            asyncio.create_task(refresh_forever("ip lookup", lookup.refresh, active=active))
        )
    if access_points.controller_kind(settings) != "none":
        tasks.append(
            asyncio.create_task(
                refresh_forever("access points", lambda: access_points.refresh(settings))
            )
        )
    reads: checks.ControllerReads = state.controller_reads
    if reads.wanted(settings):

        async def read() -> None:
            await reads.refresh(settings, state.config_controller_http)

        tasks.append(
            asyncio.create_task(refresh_forever("controller checks", read, every=CHECKS_EVERY_S))
        )
    return tasks
