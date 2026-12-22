"""Profile pictures from the identity provider, served by the portal.

authentik gives every user an `avatar` URL (Gravatar, an uploaded picture, or a generated SVG of the
initials). The sync keeps only https URLs on allow-listed hosts (`safe_avatar_url`); the generated
initials are dropped because the portal draws its own. The browser never loads the provider's URL:
/avatar/u/<username> fetches it server-side (`fetch`), only raster images up to MAX_BYTES, and keeps
them in a small per-process cache, so Gravatar never sees who looks at the admin pages.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

from mazeid.config import Settings

log = logging.getLogger(__name__)

GRAVATAR_HOSTS = frozenset({"gravatar.com", "www.gravatar.com", "secure.gravatar.com"})
IMAGE_TYPES = frozenset({"image/png", "image/jpeg", "image/gif", "image/webp"})
MAX_URL = 1024
MAX_BYTES = 256 * 1024
TIMEOUT_S = 3.0
TTL_S = 6 * 3600.0
FAILURE_TTL_S = 600.0
MAX_ENTRIES = 512


def allowed_hosts(settings: Settings) -> frozenset[str]:
    hosts = set(GRAVATAR_HOSTS)
    host = urlsplit(settings.authentik_url).hostname if settings.authentik_url else None
    if host:
        hosts.add(host.lower())
    return frozenset(hosts)


def safe_avatar_url(value: object, settings: Settings) -> str | None:
    """The provider's avatar URL when the portal may fetch it, else None."""
    if not isinstance(value, str) or not value or len(value) > MAX_URL:
        return None
    try:
        parts = urlsplit(value)
    except ValueError:
        return None
    if parts.scheme != "https" or parts.username or parts.password or parts.port not in (None, 443):
        return None
    host = (parts.hostname or "").lower()
    return value if host in allowed_hosts(settings) else None


@dataclass(frozen=True)
class Image:
    media_type: str
    data: bytes


class AvatarCache:
    def __init__(self, clock=time.monotonic) -> None:  # type: ignore[no-untyped-def]
        self._clock = clock
        self._items: dict[str, tuple[float, Image | None]] = {}

    def get(self, url: str) -> tuple[bool, Image | None]:
        hit = self._items.get(url)
        if hit is None or hit[0] <= self._clock():
            return False, None
        return True, hit[1]

    def put(self, url: str, image: Image | None) -> None:
        if len(self._items) >= MAX_ENTRIES:
            now = self._clock()
            self._items = {k: v for k, v in self._items.items() if v[0] > now}
            if len(self._items) >= MAX_ENTRIES:
                self._items.pop(next(iter(self._items)))
        ttl = TTL_S if image is not None else FAILURE_TTL_S
        self._items[url] = (self._clock() + ttl, image)


async def fetch(
    url: str, cache: AvatarCache, transport: httpx.AsyncBaseTransport | None = None
) -> Image | None:
    """The image at `url` (cached), or None: not found, not a raster image, too large or failed."""
    found, image = cache.get(url)
    if found:
        return image
    image = None
    try:
        async with httpx.AsyncClient(
            timeout=TIMEOUT_S, follow_redirects=False, transport=transport
        ) as client:
            async with client.stream("GET", url, headers={"Accept": "image/*"}) as resp:
                media = resp.headers.get("content-type", "").split(";")[0].strip().lower()
                if resp.status_code == 200 and media in IMAGE_TYPES:
                    body = bytearray()
                    async for chunk in resp.aiter_bytes():
                        body += chunk
                        if len(body) > MAX_BYTES:
                            break
                    if len(body) <= MAX_BYTES:
                        image = Image(media, bytes(body))
    except httpx.HTTPError as exc:
        log.warning("avatar fetch failed: %s", type(exc).__name__)
    cache.put(url, image)
    return image
