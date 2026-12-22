"""Sites: one entry per Omada/UniFi installation the portal serves.

Without a sites file there is exactly one site, built from the single-site WIFI_OMADA_* /
WIFI_UNIFI_* settings, so a portal without WIFI_SITES_FILE behaves as before. With a file (JSON
list) each site names its NAS subnets and its own IP lookup; secrets are never in the file, only
the names of the environment variables that hold them.
"""

import json
import logging
import os
import re
from dataclasses import dataclass, field
from ipaddress import AddressValueError, IPv4Address, IPv4Network
from pathlib import Path
from typing import Any, Literal

import httpx
from pydantic import SecretStr

from mazeid.config import Settings
from mazeid.services import omada, unifi
from mazeid.services.omada_types import IpLookup

log = logging.getLogger(__name__)

SITE_NAME_RE = re.compile(r"^[a-z0-9-]{1,32}$")


@dataclass(frozen=True)
class LookupConfig:
    """How to read one site's current client IPs. Secrets stay out of repr."""

    kind: Literal["omada", "unifi"]
    url: str
    site_id: str = ""
    omadac_id: str = ""  # Omada only
    ca_cert_path: str = ""
    verify_tls: bool = True
    client_id: str = ""  # Omada only
    client_secret: SecretStr = field(default=SecretStr(""), repr=False)  # Omada only
    api_key: SecretStr = field(default=SecretStr(""), repr=False)  # UniFi only


@dataclass(frozen=True)
class Site:
    name: str
    display: str
    nas_subnets: tuple[IPv4Network, ...]


@dataclass(frozen=True)
class SiteError:
    reason: Literal["unknown_site", "site_mismatch"]


def _check_name(name: object, where: str) -> str:
    if not isinstance(name, str) or not SITE_NAME_RE.fullmatch(name):
        raise ValueError(f"{where}: site name must match [a-z0-9-]{{1,32}}: {name!r}")
    return name


def _default_lookup(settings: Settings) -> LookupConfig | None:
    kind = settings.ip_lookup_kind
    if kind == "omada":
        return LookupConfig(
            kind="omada",
            url=settings.omada_url,
            site_id=settings.omada_site_id,
            omadac_id=settings.omada_omadac_id,
            ca_cert_path=settings.omada_ca_cert_path,
            verify_tls=settings.omada_verify_tls,
            client_id=settings.omada_client_id,
            client_secret=settings.omada_client_secret,
        )
    if kind == "unifi":
        return LookupConfig(
            kind="unifi",
            url=settings.unifi_url,
            site_id=settings.unifi_site_id,
            ca_cert_path=settings.unifi_ca_cert_path,
            verify_tls=settings.unifi_verify_tls,
            api_key=settings.unifi_api_key,
        )
    return None


def _secret(env_name: object, site: str, what: str) -> SecretStr | None:
    value = os.environ.get(env_name, "") if isinstance(env_name, str) and env_name else ""
    if not value:
        log.warning("site %s: environment variable for %s is not set; no IP lookup", site, what)
        return None
    return SecretStr(value)


def _lookup_from_json(name: str, raw: dict[str, Any]) -> LookupConfig | None:
    kind = raw.get("kind")
    where = f"site {name}: ip_lookup"
    if kind not in ("omada", "unifi"):
        raise ValueError(f"{where}.kind must be omada or unifi: {kind!r}")
    required = ("url", "omadac_id", "site_id") if kind == "omada" else ("url",)
    for key in required:
        if not isinstance(raw.get(key), str) or not raw[key]:
            raise ValueError(f"{where}.{key} is required")
    common: dict[str, Any] = {
        "url": raw["url"],
        "ca_cert_path": str(raw.get("ca_cert_path", "")),
        "verify_tls": bool(raw.get("verify_tls", True)),
    }
    if kind == "omada":
        client_id = _secret(raw.get("client_id_env"), name, "client_id_env")
        client_secret = _secret(raw.get("client_secret_env"), name, "client_secret_env")
        if client_id is None or client_secret is None:
            return None
        return LookupConfig(
            kind="omada",
            site_id=raw["site_id"],
            omadac_id=raw["omadac_id"],
            client_id=client_id.get_secret_value(),
            client_secret=client_secret,
            **common,
        )
    api_key = _secret(raw.get("api_key_env"), name, "api_key_env")
    if api_key is None:
        return None
    return LookupConfig(
        kind="unifi", site_id=str(raw.get("site_id", "default")), api_key=api_key, **common
    )


def _subnets(name: str, raw: object) -> tuple[IPv4Network, ...]:
    if not isinstance(raw, list):
        raise ValueError(f"site {name}: nas_subnets must be a list")
    try:
        return tuple(IPv4Network(str(s), strict=False) for s in raw)
    except ValueError as exc:
        raise ValueError(f"site {name}: bad nas_subnets entry: {exc}") from exc


def _file_entries(settings: Settings) -> list[tuple[str, dict[str, Any]]]:
    """The validated (name, raw object) entries of WIFI_SITES_FILE, in file order."""
    try:
        data = json.loads(Path(settings.sites_file).read_text())
    except (OSError, ValueError) as exc:
        raise ValueError(f"WIFI_SITES_FILE {settings.sites_file}: {exc}") from exc
    if not isinstance(data, list) or not data:
        raise ValueError("WIFI_SITES_FILE must be a JSON list with at least one site")
    entries: list[tuple[str, dict[str, Any]]] = []
    for i, raw in enumerate(data):
        if not isinstance(raw, dict):
            raise ValueError(f"WIFI_SITES_FILE entry {i} must be an object")
        name = _check_name(raw.get("name"), f"WIFI_SITES_FILE entry {i}")
        if any(n == name for n, _ in entries):
            raise ValueError(f"WIFI_SITES_FILE lists site {name} twice")
        entries.append((name, raw))
    return entries


def load_site_seeds(settings: Settings) -> tuple[Site, ...]:
    """The configured sites, the file's first entry first. Without a file: one site
    WIFI_DEFAULT_SITE with no subnets."""
    if not settings.sites_file:
        name = _check_name(settings.default_site, "WIFI_DEFAULT_SITE")
        return (Site(name, name, ()),)
    return tuple(
        Site(
            name=name,
            display=str(raw.get("display") or name),
            nas_subnets=_subnets(name, raw.get("nas_subnets", [])),
        )
        for name, raw in _file_entries(settings)
    )


def load_lookup_configs(settings: Settings) -> dict[str, LookupConfig]:
    """The IP lookup of each site that has one, by site name."""
    if not settings.sites_file:
        name = _check_name(settings.default_site, "WIFI_DEFAULT_SITE")
        cfg = _default_lookup(settings)
        return {name: cfg} if cfg is not None else {}
    configs: dict[str, LookupConfig] = {}
    for name, raw in _file_entries(settings):
        lookup_raw = raw.get("ip_lookup")
        if lookup_raw is not None and not isinstance(lookup_raw, dict):
            raise ValueError(f"site {name}: ip_lookup must be an object")
        cfg = _lookup_from_json(name, lookup_raw) if lookup_raw else None
        if cfg is not None:
            configs[name] = cfg
    return configs


def resolve_site(sites: tuple[Site, ...], name: str, nas_ip: str) -> Site | SiteError:
    """The site called `name`, checked against the NAS address when it lists subnets. Without a
    name: the first site (default first) whose subnets contain the NAS address, else the default
    site when it lists no subnets, else a mismatch. `sites` are the enabled sites."""
    name = name.strip().lower()
    try:
        ip: IPv4Address | None = IPv4Address(nas_ip.strip())
    except AddressValueError:
        ip = None
    if name:
        site = next((s for s in sites if s.name == name), None)
        if site is None:
            return SiteError("unknown_site")
        if site.nas_subnets and (ip is None or not any(ip in net for net in site.nas_subnets)):
            return SiteError("site_mismatch")
        return site
    if ip is not None:
        for site in sites:
            if any(ip in net for net in site.nas_subnets):
                return site
    if not sites[0].nas_subnets:
        return sites[0]
    return SiteError("site_mismatch")


def _settings_for(settings: Settings, cfg: LookupConfig) -> Settings:
    """The single-site settings the existing Omada/UniFi builders read, filled from one site."""
    if cfg.kind == "omada":
        update: dict[str, Any] = {
            "omada_url": cfg.url,
            "omada_omadac_id": cfg.omadac_id,
            "omada_site_id": cfg.site_id,
            "omada_client_id": cfg.client_id,
            "omada_client_secret": cfg.client_secret,
            "omada_verify_tls": cfg.verify_tls,
            "omada_ca_cert_path": cfg.ca_cert_path,
        }
    else:
        update = {
            "unifi_url": cfg.url,
            "unifi_api_key": cfg.api_key,
            "unifi_site_id": cfg.site_id,
            "unifi_verify_tls": cfg.verify_tls,
            "unifi_ca_cert_path": cfg.ca_cert_path,
        }
    return settings.model_copy(update=update)


def build_ip_lookups(
    settings: Settings, configs: dict[str, LookupConfig]
) -> tuple[dict[str, IpLookup], list[httpx.AsyncClient]]:
    """One IpLookup per site name in `configs`, plus the HTTP clients to close at shutdown."""
    lookups: dict[str, IpLookup] = {}
    clients: list[httpx.AsyncClient] = []
    for site_name, cfg in configs.items():
        s = _settings_for(settings, cfg)
        if cfg.kind == "omada":
            http = omada.build_client(s)
            lookups[site_name] = omada.OmadaClient(s, http)
        else:
            http = unifi.build_client(s)
            lookups[site_name] = unifi.UnifiClient(s, http)
        clients.append(http)
    return lookups, clients
