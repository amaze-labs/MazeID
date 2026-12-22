"""UniFi Network Integration API client: current IP of devices, by MAC (admin IP column).

NOT TESTED ON REAL HARDWARE: written and unit-tested against Ubiquiti's published OpenAPI document
only. Sources (checked 2026-11-17):
- https://developer.ui.com/network/v9.4.19/openapi.json (also v9.3.43): servers
  `https://{consoleIP}/proxy/network/integration` (local console) and
  `https://api.ui.com/v1/connector/consoles/{consoleId}/proxy/network/integration` (cloud
  connector);
  `GET /v1/sites` (Site overview page: id, internalReference, name) and
  `GET /v1/sites/{siteId}/clients` ("List Connected Clients": id, name, type WIRED/WIRELESS/VPN/
  TELEPORT, ipAddress, macAddress for WIRED/WIRELESS, connectedAt, uplinkDeviceId); both take
  `offset` (default 0), `limit` (default 25, max 200) and `filter`, and answer
  {offset, limit, count, totalCount, data}.
- https://developer.ui.com/network/v9.3.43/gettingstarted: API keys are created in the Integrations
  section of the UniFi application. The header name `X-API-KEY` is from the Site Manager API docs
  (https://developer.ui.com/site-manager-api/) and third-party clients; the Network OpenAPI document
  declares no security scheme.
- Self-hosted Network Application (no UniFi OS): not documented by Ubiquiti; third-party clients use
  `/integration` at the root (no `/proxy/network`), so WIFI_UNIFI_URL may end in `/integration` to
  use that path as is.

The list holds only connected clients: a MAC that is not in it is "not connected". Nothing from a
response body and never the API key is logged: only status codes and exception type names.
"""

import asyncio
import logging
import ssl
import time
import uuid
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

import httpx

from mazeid.config import Settings
from mazeid.services.controller_cache import Snapshot
from mazeid.services.omada_types import ApInfo, ClientInfo, normalize_mac

log = logging.getLogger(__name__)

CACHE_TTL_S = 60.0
PAGE_SIZE = 200  # the documented maximum
MAX_PAGES = 50
UNIFI_OS_PREFIX = "/proxy/network/integration"


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


class _UnifiError(Exception):
    """Unexpected payload (the message never includes response content)."""


def _log_failure(exc: Exception) -> None:
    if isinstance(exc, httpx.HTTPStatusError):
        log.warning("unifi lookup failed: HTTP %s", exc.response.status_code)
    elif isinstance(exc, _UnifiError):
        log.warning("unifi lookup failed: %s", exc)
    else:
        log.warning("unifi lookup failed: %s", type(exc).__name__)


def unifi_configured(s: Settings) -> bool:
    return bool(s.unifi_url and s.unifi_api_key.get_secret_value())


def api_base(url: str) -> str:
    """https://console -> https://console/proxy/network/integration; a URL that already ends in
    /integration (self-hosted Network Application, cloud connector) is used as is."""
    base = url.rstrip("/")
    if urlsplit(base).path.endswith("/integration"):
        return base
    return base + UNIFI_OS_PREFIX


def build_client(settings: Settings) -> httpx.AsyncClient:
    verify: ssl.SSLContext | bool = settings.unifi_verify_tls
    if settings.unifi_ca_cert_path:
        # Pin, as for Omada: the file holds the console's own self-signed certificate, the ONLY
        # trust anchor (cafile replaces the system CAs). Such a certificate rarely names the IP the
        # portal uses, so the hostname check is off only in this case; any other cert still fails.
        ctx = ssl.create_default_context(cafile=settings.unifi_ca_cert_path)
        ctx.check_hostname = False
        verify = ctx
    return httpx.AsyncClient(
        base_url=api_base(settings.unifi_url),
        verify=verify,
        timeout=httpx.Timeout(5.0),
        headers={
            "X-API-KEY": settings.unifi_api_key.get_secret_value(),
            "Accept": "application/json",
        },
    )


def _is_uuid(value: str) -> bool:
    try:
        uuid.UUID(value)
    except ValueError:
        return False
    return True


class UnifiClient:
    def __init__(
        self,
        settings: Settings,
        http: httpx.AsyncClient,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._site_setting = settings.unifi_site_id.strip()
        self._http = http
        self._clock = clock
        self._site_id: str | None = self._site_setting if _is_uuid(self._site_setting) else None
        self._lock = asyncio.Lock()
        # The client list (controller_cache): pages read it, the background refresher fills it.
        self._clients = Snapshot(self._fetch_clients, _log_failure, ttl=CACHE_TTL_S, clock=clock)

    @property
    def clients(self) -> Snapshot[dict[str, ClientInfo]]:
        return self._clients

    async def refresh(self) -> None:
        """Fetch the client list now (the background refresher); failures keep the last one."""
        await self._clients.refresh()

    async def lookup(self, macs: list[str]) -> dict[str, ClientInfo] | None:
        """None when UniFi could not be read (the admin page shows "—", not "not connected").
        Never waits when a list is cached, even a stale one (see controller_cache)."""
        clients = await self._clients.get()
        if clients is None:
            return None
        return {
            m: clients.get(m, ClientInfo(None, None, None, False))
            for m in (normalize_mac(x) for x in macs)
        }

    async def _fetch_clients(self) -> dict[str, ClientInfo]:
        """The connected clients, read now. Raises on any failure."""
        async with self._lock:  # one request sequence at a time
            site = await self._resolve_site()
            rows = await self._pages(f"/v1/sites/{site}/clients")
            clients: dict[str, ClientInfo] = {}
            for r in rows:
                mac = r.get("macAddress")
                if not isinstance(mac, str) or not mac:
                    continue  # VPN / Teleport connections have no MAC
                ip = r.get("ipAddress")
                clients[normalize_mac(mac)] = ClientInfo(
                    ip=ip if isinstance(ip, str) and ip else None,
                    ap_name=None,
                    ssid=None,
                    connected=True,
                    host_name=_text(r.get("hostname")) or _text(r.get("name")),
                )
            return clients

    async def connected_clients(self) -> int:
        """How many clients UniFi lists now, read now. Raises on any failure."""
        return len(await self._fetch_clients())

    async def access_points(self) -> dict[str, ApInfo]:
        """Adopted devices with the `accessPoint` feature, by normalised MAC (GET
        /v1/sites/{siteId}/devices, "Device overview"). Raises on any failure. Radios are only in
        the per-device details, so band and channel stay None (one request per AP otherwise)."""
        async with self._lock:
            site = await self._resolve_site()
            rows = await self._pages(f"/v1/sites/{site}/devices")
        aps: dict[str, ApInfo] = {}
        for r in rows:
            mac = r.get("macAddress")
            features = r.get("features")
            if not isinstance(mac, str) or not mac:
                continue
            if not isinstance(features, list) or "accessPoint" not in features:
                continue
            name, model = r.get("name"), r.get("model")
            aps[normalize_mac(mac)] = ApInfo(
                name=name if isinstance(name, str) and name else None,
                model=model if isinstance(model, str) and model else None,
                band=None,
                channel=None,
            )
        return aps

    async def _resolve_site(self) -> str:
        """The configured UUID, or the site whose name or internalReference matches."""
        if self._site_id is not None:
            return self._site_id
        for site in await self._pages("/v1/sites"):
            if self._site_setting in (site.get("name"), site.get("internalReference")):
                site_id = site.get("id")
                if isinstance(site_id, str) and _is_uuid(site_id):
                    self._site_id = site_id
                    return site_id
        raise _UnifiError("site not found")

    async def _pages(self, path: str) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        offset = 0
        for _ in range(MAX_PAGES):
            resp = await self._http.get(path, params={"offset": offset, "limit": PAGE_SIZE})
            resp.raise_for_status()
            try:
                body = resp.json()
                data = body["data"]
                total = int(body["totalCount"])
            except (ValueError, KeyError, TypeError):
                raise _UnifiError("unexpected payload") from None
            if not isinstance(data, list) or not all(isinstance(r, dict) for r in data):
                raise _UnifiError("unexpected payload")
            rows.extend(data)
            offset += len(data)
            if not data or offset >= total:
                break
        return rows
