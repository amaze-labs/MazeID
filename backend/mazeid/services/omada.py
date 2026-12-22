"""Omada Open API client: current IP / AP / SSID of devices, by MAC.

Omada responses can contain Wi-Fi PSKs, so nothing from a response body is ever logged: only
HTTP status codes, Omada errorCodes and exception type names.
"""

import asyncio
import logging
import re
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx

from mazeid.config import Settings
from mazeid.services.controller_cache import Snapshot
from mazeid.services.omada_types import ApInfo, ClientInfo, normalize_mac

log = logging.getLogger(__name__)

CACHE_TTL_S = 60.0
TOKEN_MARGIN_S = 60.0
PAGE_SIZE = 1000
MAX_PAGES = 50
MAX_WLANS = 20  # WLAN groups read by the SSID check (one request each, plus one per match)
_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
# Omada errorCodes meaning "token expired / invalid / missing".
_AUTH_ERROR_CODES = {-44111, -44112, -44113, -44114, -44116}


@dataclass(frozen=True)
class SsidSecurity:
    """What the Omada Open API says about one SSID's security (SsidDetailOpenApiVO). None = the
    field is missing or not an integer. Documented values: security 2 = WPA-Enterprise (0 none,
    3 WPA-Personal, 4/5 PPSK); entSetting.versionEnt 1 WPA, 2 WPA2, 3 WPA/WPA2, 4 "WPA3-Enterprise";
    pmfMode 1 mandatory, 2 capable, 3 disabled. versionEnt 4 with encryptionEnt 3 (AES) is what the
    controller UI calls "WPA2/WPA3-Enterprise" (checked on a live controller, 2026-12-09)."""

    security: int | None
    version: int | None
    pmf: int | None
    encryption: int | None = None  # entSetting.encryptionEnt


def _int(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _id(row: object, key: str) -> str:
    """An id from a payload that goes into a URL path: plain characters only."""
    value = row.get(key) if isinstance(row, dict) else None
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise _OmadaError("unexpected payload")
    return value


class _AuthError(Exception):
    pass


class _OmadaError(Exception):
    pass


def omada_configured(s: Settings) -> bool:
    return s.omada_configured


def build_client(settings: Settings) -> httpx.AsyncClient:
    verify: ssl.SSLContext | bool = settings.omada_verify_tls
    if settings.omada_ca_cert_path:
        # Pin: the file holds the controller's own self-signed certificate, the ONLY trust anchor
        # (cafile replaces the system CAs). The Omada cert names "localhost"/"Omada", never the
        # controller IP, so the hostname check is off; any other certificate still fails.
        ctx = ssl.create_default_context(cafile=settings.omada_ca_cert_path)
        ctx.check_hostname = False
        verify = ctx
    return httpx.AsyncClient(
        base_url=settings.omada_url.rstrip("/"), verify=verify, timeout=httpx.Timeout(5.0)
    )


class OmadaClient:
    def __init__(
        self,
        settings: Settings,
        http: httpx.AsyncClient,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._s = settings
        self._http = http
        self._clock = clock
        self._base = settings.omada_url.rstrip("/")
        self._token: str | None = None
        self._token_expiry = 0.0
        self._lock = asyncio.Lock()
        # The client list (controller_cache): pages read it, the background refresher fills it.
        self._clients = Snapshot(
            self._fetch_clients, self._log_failure, ttl=CACHE_TTL_S, clock=clock
        )

    @property
    def clients(self) -> Snapshot[dict[str, ClientInfo]]:
        return self._clients

    async def refresh(self) -> None:
        """Fetch the client list now (the background refresher); failures keep the last one."""
        await self._clients.refresh()

    async def lookup(self, macs: list[str]) -> dict[str, ClientInfo] | None:
        """None when Omada could not be read (admin page shows "—", not "non collegato"). Never
        waits when a list is cached, even a stale one (see controller_cache)."""
        clients = await self._clients.get()
        if clients is None:
            return None
        return {
            m: clients.get(m, ClientInfo(None, None, None, False))
            for m in (normalize_mac(x) for x in macs)
        }

    @staticmethod
    def _log_failure(exc: Exception) -> None:
        if isinstance(exc, httpx.HTTPStatusError):
            log.warning("omada lookup failed: HTTP %s", exc.response.status_code)
        elif isinstance(exc, _OmadaError | _AuthError):
            log.warning("omada lookup failed: %s", exc)
        else:
            log.warning("omada lookup failed: %s", type(exc).__name__)

    async def _fetch_clients(self) -> dict[str, ClientInfo]:
        """The site's client list, read now. Raises on any failure."""
        async with self._lock:  # one request sequence at a time (shared token)
            try:
                rows = await self._fetch_all("clients")
            except _AuthError:
                self._token = None
                rows = await self._fetch_all("clients")
            return {
                normalize_mac(str(r["mac"])): ClientInfo(
                    ip=r.get("ip") or None,
                    ap_name=r.get("apName") or None,
                    ssid=r.get("ssid") or None,
                    connected=bool(r.get("active")),
                    host_name=r.get("hostName") or None,
                    model=r.get("model") or None,
                )
                for r in rows
                if r.get("mac")
            }

    async def access_points(self) -> dict[str, ApInfo]:
        """The site's access points by normalised MAC (`type` "ap" in the device list). Raises on
        any failure: services.access_points turns that into "unknown". The device list carries no
        radio band or channel, so those stay None."""
        async with self._lock:
            path = "devices"
            try:
                rows = await self._fetch_all(path)
            except _AuthError:
                self._token = None
                rows = await self._fetch_all(path)
        aps: dict[str, ApInfo] = {}
        for r in rows:
            mac = r.get("mac")
            if not isinstance(mac, str) or not mac or r.get("type") != "ap":
                continue
            name, model = r.get("name"), r.get("model")
            aps[normalize_mac(mac)] = ApInfo(
                name=name if isinstance(name, str) and name else None,
                model=model if isinstance(model, str) and model else None,
                band=None,
                channel=None,
            )
        return aps

    async def connected_clients(self) -> int:
        """How many clients the controller shows as connected now, read now. Raises on any failure
        (the Configurazione check reports it)."""
        clients = await self._fetch_clients()
        return sum(1 for c in clients.values() if c.connected)

    async def ssid_security(self, name: str) -> list[SsidSecurity]:
        """Security settings of every SSID called `name`, from GET endpoints only (WLAN groups,
        their SSIDs, then the SSID detail). Raises on any failure or on a payload whose shape we
        do not know; a value outside the documented enums is returned as is (the caller decides
        it is unknown). Nothing else from the detail (it can hold a PSK) leaves this method."""
        async with self._lock:
            try:
                return await self._ssid_security(name)
            except _AuthError:
                self._token = None
                return await self._ssid_security(name)

    async def _ssid_security(self, name: str) -> list[SsidSecurity]:
        s = self._s
        base = f"{self._base}/openapi/v1/{s.omada_omadac_id}/sites/{s.omada_site_id}"
        base += "/wireless-network/wlans"
        wlans = await self._get(base)
        if not isinstance(wlans, list):
            raise _OmadaError("unexpected payload")
        out: list[SsidSecurity] = []
        for wlan in wlans[:MAX_WLANS]:
            wlan_id = _id(wlan, "wlanId")
            grid = await self._get(f"{base}/{wlan_id}/ssids", {"page": 1, "pageSize": PAGE_SIZE})
            rows = grid.get("data") if isinstance(grid, dict) else None
            if not isinstance(rows, list):
                raise _OmadaError("unexpected payload")
            for row in rows:
                if not isinstance(row, dict):
                    raise _OmadaError("unexpected payload")
                if row.get("name") != name:
                    continue
                ssid_id = _id(row, "ssidId")
                detail = await self._get(f"{base}/{wlan_id}/ssids/{ssid_id}")
                if not isinstance(detail, dict):
                    raise _OmadaError("unexpected payload")
                ent = detail.get("entSetting")
                out.append(
                    SsidSecurity(
                        security=_int(detail.get("security")),
                        version=_int(ent.get("versionEnt")) if isinstance(ent, dict) else None,
                        encryption=(
                            _int(ent.get("encryptionEnt")) if isinstance(ent, dict) else None
                        ),
                        pmf=_int(detail.get("pmfMode")),
                    )
                )
        if not out and len(wlans) > MAX_WLANS:
            # Not found among the groups read, but there are more: we cannot say it is missing.
            raise _OmadaError("too many WLAN groups")
        return out

    async def _get(self, url: str, params: dict[str, Any] | None = None) -> Any:
        """One GET of an Open API endpoint; its `result`."""
        token = await self._ensure_token()
        resp = await self._http.get(
            url, params=params, headers={"Authorization": f"AccessToken={token}"}
        )
        if resp.status_code == 401:
            raise _AuthError("HTTP 401")
        resp.raise_for_status()
        try:
            body = resp.json()
        except ValueError:
            raise _OmadaError("unexpected payload") from None
        if not isinstance(body, dict):
            raise _OmadaError("unexpected payload")
        code = body.get("errorCode")
        if code in _AUTH_ERROR_CODES:
            raise _AuthError(f"errorCode {code}")
        if code != 0 or "result" not in body:
            raise _OmadaError(f"errorCode {code}")
        return body["result"]

    async def _ensure_token(self) -> str:
        if self._token is not None and self._clock() < self._token_expiry - TOKEN_MARGIN_S:
            return self._token
        resp = await self._http.post(
            f"{self._base}/openapi/authorize/token",
            params={"grant_type": "client_credentials"},
            json={
                "omadacId": self._s.omada_omadac_id,
                "client_id": self._s.omada_client_id,
                "client_secret": self._s.omada_client_secret.get_secret_value(),
            },
        )
        resp.raise_for_status()
        body = resp.json()
        if body.get("errorCode") != 0:
            raise _OmadaError(f"token errorCode {body.get('errorCode')}")
        result = body["result"]
        self._token = str(result["accessToken"])
        self._token_expiry = self._clock() + float(result["expiresIn"])
        return self._token

    async def _fetch_all(self, what: str) -> list[dict[str, Any]]:
        """Every page of the site's `clients` or `devices` list."""
        token = await self._ensure_token()
        s = self._s
        url = f"{self._base}/openapi/v1/{s.omada_omadac_id}/sites/{s.omada_site_id}/{what}"
        rows: list[dict[str, Any]] = []
        for page in range(1, MAX_PAGES + 1):
            resp = await self._http.get(
                url,
                params={"page": page, "pageSize": PAGE_SIZE},
                headers={"Authorization": f"AccessToken={token}"},
            )
            if resp.status_code == 401:
                raise _AuthError("HTTP 401")
            resp.raise_for_status()
            body = resp.json()
            code = body.get("errorCode")
            if code in _AUTH_ERROR_CODES:
                raise _AuthError(f"errorCode {code}")
            if code != 0:
                raise _OmadaError(f"errorCode {code}")
            result = body["result"]
            data = result.get("data") or []
            rows.extend(data)
            if not data or len(rows) >= int(result.get("totalRows", 0)):
                break
        return rows
