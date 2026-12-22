"""Current-client lookup (Omada / UniFi) shared by the admin page and the user's own page."""

import asyncio
import logging
import uuid
from collections.abc import Iterable

from fastapi import Request

from mazeid.models import Device
from mazeid.services.omada_types import ClientInfo, IpLookup, normalize_mac

log = logging.getLogger(__name__)

# The longest a page waits on a lookup. The lookups answer from their cache at once (the
# background refresher keeps it warm); this bounds only a cold cache (first page after start).
LOOKUP_TIMEOUT_S = 1.0


def lookup_for(request: Request, site: str | None) -> IpLookup | None:
    """The IP lookup of the site a device last joined. A device with no (or an unknown) site gets
    the first site's lookup, which is the only one a single-site installation has; a configured
    site without a lookup gets none (never another site's controller: it would answer "not
    connected" for devices it has never seen)."""
    state = request.app.state
    lookups: dict[str, IpLookup] = getattr(state, "ip_lookups", None) or {}
    if site is not None and site in lookups:
        return lookups[site]
    sites = getattr(state, "sites", ())
    # Known sites, disabled ones included: a disabled site is not the default's to answer for.
    known = set(getattr(state, "site_labels", None) or ()) | {s.name for s in sites}
    if site is not None and sites and site != sites[0].name and site in known:
        return None
    first: IpLookup | None = getattr(state, "ip_lookup", None)
    return first


async def _one(
    lookup: IpLookup, macs: list[str], timeout: float = LOOKUP_TIMEOUT_S
) -> dict[str, ClientInfo] | None:
    if not macs:
        return {}
    try:
        task = asyncio.ensure_future(lookup.lookup(macs))
        task.add_done_callback(_consume)
        return await asyncio.wait_for(asyncio.shield(task), timeout)
    except TimeoutError:
        log.warning("ip lookup slower than %.1fs, skipped", timeout)
        return None
    except Exception as exc:
        log.warning("ip lookup failed: %s", type(exc).__name__)
        return None


async def client_info(
    request: Request, devices: Iterable[Device], *, timeout: float = LOOKUP_TIMEOUT_S
) -> dict[uuid.UUID, ClientInfo | None]:
    """What each non-revoked device's own site knows about it, one lookup per site, run together.

    A device is a key when its site's lookup answered: the value is its client, or None when the
    site does not list it (not connected). A device is missing when there is no lookup for its
    site, it failed or it took longer than `timeout` seconds (never unbounded: the page then
    shows "—"); one site
    being down does not hide the others. On a timeout the fetch keeps running in the background,
    so it still fills the client's cache for the next page load. Only the exception type is
    logged (Omada data can hold PSKs)."""
    groups: dict[int, tuple[IpLookup, list[Device]]] = {}
    for d in devices:
        if d.revoked_at is not None:
            continue
        lookup = lookup_for(request, d.last_site)
        if lookup is not None:
            groups.setdefault(id(lookup), (lookup, []))[1].append(d)
    batches = list(groups.values())
    results = await asyncio.gather(
        *(
            _one(lookup, sorted({normalize_mac(d.last_mac) for d in devs if d.last_mac}), timeout)
            for lookup, devs in batches
        )
    )
    out: dict[uuid.UUID, ClientInfo | None] = {}
    for (_, devs), found in zip(batches, results, strict=True):
        if found is None:
            continue
        for d in devs:
            out[d.id] = found.get(normalize_mac(d.last_mac)) if d.last_mac else None
    return out


def _consume(task: "asyncio.Future[dict[str, ClientInfo] | None]") -> None:
    """Retrieve a background lookup's exception (no "never retrieved" warning)."""
    if not task.cancelled():
        task.exception()
