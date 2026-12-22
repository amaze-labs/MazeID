"""Types shared by the admin page and the Omada client for the current-IP lookup."""

import re
from dataclasses import dataclass
from typing import Protocol, runtime_checkable


@dataclass(frozen=True)
class ClientInfo:
    ip: str | None
    ap_name: str | None
    ssid: str | None
    connected: bool
    host_name: str | None = None
    model: str | None = None


@dataclass(frozen=True)
class ApInfo:
    """An access point as the controller lists it (services.access_points). None = not reported by
    the controller, never estimated."""

    name: str | None
    model: str | None
    band: str | None
    channel: int | None


class IpLookup(Protocol):
    async def lookup(self, macs: list[str]) -> dict[str, ClientInfo] | None:
        """Keys are MACs normalised with `normalize_mac`; None when the lookup failed (unknown, as
        opposed to "not connected")."""
        ...


@runtime_checkable
class Refreshable(Protocol):
    """An IpLookup the background refresher keeps warm (services.controller_refresh)."""

    async def refresh(self) -> None: ...


def normalize_mac(mac: str) -> str:
    """Upper-case with dashes (AA-BB-CC-DD-EE-FF); anything that is not 12 hex digits is only
    upper-cased."""
    digits = re.sub(r"[^0-9A-Fa-f]", "", mac)
    if len(digits) != 12 or re.sub(r"[0-9A-Fa-f:.\-]", "", mac):
        return mac.strip().upper()
    d = digits.upper()
    return "-".join(d[i : i + 2] for i in range(0, 12, 2))
