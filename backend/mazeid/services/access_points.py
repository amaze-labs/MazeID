"""Access point names from the controller (Omada or UniFi), for the pages only.

Never called on the RADIUS path: /radius/authorize must not wait on a controller. The list is a
`controller_cache.Snapshot` per controller: the background refresher (services.controller_refresh)
fetches it about every minute, and a page gets the last good list at once, even an expired one (a
refresh then starts behind it), for up to controller_cache.MAX_AGE_S. A controller that is not
configured gives `{}` (the pages then show the AP's MAC); one that fails keeps the last list it
gave (stale names beat MACs), and the failure is remembered for a minute so a page does not wait
on a down controller on every render. Only status codes and exception type names are logged.
"""

import logging
import time
from collections.abc import Callable
from typing import Literal

import httpx

from mazeid.config import Settings
from mazeid.services import omada, unifi
from mazeid.services.controller_cache import Snapshot
from mazeid.services.omada_types import ApInfo

log = logging.getLogger(__name__)

CACHE_TTL_S = 300.0

_cache: dict[tuple[str, ...], Snapshot[dict[str, ApInfo]]] = {}


def clear_cache() -> None:
    _cache.clear()


def controller_kind(s: Settings) -> Literal["none", "omada", "unifi"]:
    """The IP-lookup controller when one is chosen, else whichever controller is configured."""
    kind = s.ip_lookup_kind
    if kind != "none":
        return kind
    if s.omada_configured:
        return "omada"
    if unifi.unifi_configured(s):
        return "unifi"
    return "none"


def _key(s: Settings, kind: str) -> tuple[str, ...]:
    if kind == "omada":
        return (kind, s.omada_url, s.omada_omadac_id, s.omada_site_id)
    return (kind, s.unifi_url, s.unifi_site_id)


def _log_failure(exc: Exception) -> None:
    if isinstance(exc, httpx.HTTPStatusError):
        log.warning("access point list failed: HTTP %s", exc.response.status_code)
    else:
        log.warning("access point list failed: %s", type(exc).__name__)


def snapshot(
    settings: Settings,
    *,
    http: httpx.AsyncClient | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> Snapshot[dict[str, ApInfo]] | None:
    """The configured controller's AP list snapshot (created on first use); None without one.
    `http` is for tests (the next fetches use it); `clock` is fixed by the first call."""
    kind = controller_kind(settings)
    if kind == "none":
        return None

    async def fetch() -> dict[str, ApInfo]:
        return await _fetch(settings, kind, http)

    key = _key(settings, kind)
    snap = _cache.get(key)
    if snap is None:
        snap = Snapshot(fetch, _log_failure, ttl=CACHE_TTL_S, clock=clock)
        _cache[key] = snap
    elif http is not None:
        snap.fetch = fetch
    return snap


def cached_access_points(settings: Settings) -> dict[str, ApInfo]:
    """Whatever the cache holds for this controller, expired or not (up to MAX_AGE_S); `{}` when
    nothing (never fetches: for a page that gave up waiting)."""
    kind = controller_kind(settings)
    snap = None if kind == "none" else _cache.get(_key(settings, kind))
    found = snap.value() if snap is not None else None
    return found if found is not None else {}


async def access_points(
    settings: Settings,
    *,
    http: httpx.AsyncClient | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, ApInfo]:
    """MAC (normalised) -> ApInfo for the configured controller; `{}` when unknown. Answers at once
    from the cache when it holds a list (stale included); else joins the fetch in flight (the
    caller bounds the wait)."""
    snap = snapshot(settings, http=http, clock=clock)
    if snap is None:
        return {}
    found = await snap.get()
    return found if found is not None else {}


async def refresh(settings: Settings) -> None:
    """Fetch the AP list now (the background refresher); a failure keeps the last list."""
    snap = snapshot(settings)
    if snap is not None:
        await snap.refresh()


async def _fetch(
    settings: Settings, kind: str, http: httpx.AsyncClient | None
) -> dict[str, ApInfo]:
    own = http is None
    if http is None:
        http = omada.build_client(settings) if kind == "omada" else unifi.build_client(settings)
    try:
        if kind == "omada":
            return await omada.OmadaClient(settings, http).access_points()
        return await unifi.UnifiClient(settings, http).access_points()
    finally:
        if own:
            await http.aclose()
