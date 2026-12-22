"""Per-platform device bundles for the installation's EAP-TLS network (WIFI_SSID).

Every bundle carries only the device key and certificate. Server validation is always pinned to
WIFI_RADIUS_SERVER_NAME against the platform's own public trust store (the server keeps a public
certificate, e.g. Let's Encrypt), so no CA is ever installed. The SSID, server name and brand come
from Settings and are quoted at every sink (shell, PowerShell, XML, plist).
"""

import re
import uuid
from importlib.resources import files

from mazeid.models import Platform

# PKCS#12 encryption per platform: legacy = PBES1 3DES/SHA-1 (Apple/Android importers reject PBES2
# AES), modern = PBES2 AES-256-CBC/PBKDF2/SHA-256. Confirmed or flipped by the real-device tests.
P12_LEGACY_BY_PLATFORM: dict[Platform, bool] = {
    Platform.apple: True,
    Platform.android: True,
    Platform.windows: False,
    Platform.linux: False,
}


def check_cn(cn: str) -> str:
    """Device CNs are random UUIDs; refuse anything else before it reaches a profile or command."""
    try:
        ok = str(uuid.UUID(cn)) == cn
    except (ValueError, TypeError, AttributeError):
        ok = False
    if not ok:
        raise ValueError("device CN must be a lowercase canonical UUID")
    return cn


def template(name: str) -> str:
    return files(__package__).joinpath("templates", name).read_text(encoding="utf-8")


_PLACEHOLDER_RE = re.compile(r"\{([A-Z0-9_]+)\}")


def render(name: str, values: dict[str, str]) -> str:
    """Fill {PLACEHOLDER}s in one pass (a value can never introduce a placeholder); unknown ones are
    an error."""

    def sub(m: re.Match[str]) -> str:
        return values[m.group(1)]

    return _PLACEHOLDER_RE.sub(sub, template(name))
