"""Linux: one self-contained installer script (`build_installer`), the counterpart of the Apple
profile and the Windows script. It carries the device key and certificate, writes them readable
only by the user, and adds (or replaces) the network in NetworkManager; on iwd-only systems it
writes the iwd network file with sudo. Running it again with a newer download updates everything.

The PEM holds the key unencrypted with mode 600 (like iwd/NetworkManager keep Wi-Fi secrets), so
auto-join needs no agent or prompt. Every configured value is shell-quoted.
"""

import re
import shlex

from cryptography.hazmat.primitives import serialization

from mazeid.bundles import check_cn, render
from mazeid.config import Settings
from mazeid.i18n import Translator
from mazeid.pki import IssuedCert

# nmcli wifi-sec.pmf per security mode (802.11w protected management frames).
LINUX_PMF = {"wpa3": "required", "wpa2_wpa3": "optional", "wpa2": "disable"}

_IWD_PLAIN_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def iwd_path(ssid: str) -> str:
    """iwd names a network file after the SSID when it is only letters, digits, '-' and '_';
    otherwise '=' + the hex of its bytes."""
    name = ssid if _IWD_PLAIN_RE.fullmatch(ssid) else "=" + ssid.encode("utf-8").hex()
    return f"/var/lib/iwd/{name}.8021x"


_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,59}$")


def _comment(value: str) -> str:
    """For a `#` comment line: printable characters only, never a line break."""
    return "".join(c if c.isprintable() else "?" for c in value)


def identity_pem(issued: IssuedCert) -> str:
    """Unencrypted PKCS#8 key + certificate (no CA certificate)."""
    key = issued.key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    cert = issued.cert.public_bytes(serialization.Encoding.PEM)
    return (key + cert).decode("ascii")


def build_installer(
    device_name: str,
    cn: str,
    issued: IssuedCert,
    *,
    settings: Settings,
    t: Translator,
    security: str,
    hidden: bool = False,
    fixed_mac: bool = False,
) -> str:
    """The installer script (POSIX sh). Every configured value is shell-quoted; the PEM goes in a
    quoted here-document (no expansion)."""
    check_cn(cn)
    slug = settings.slug
    if not _SLUG_RE.fullmatch(slug):
        raise ValueError("installation slug must be a plain lower-case name")
    pem = identity_pem(issued)
    if "MAZEID_IDENTITY_PEM" in pem:  # pragma: no cover - PEM is base64 and dashes
        raise ValueError("PEM must not contain the here-document marker")
    brand, ssid = settings.brand_name, settings.ssid
    iwd_pem = f"/var/lib/iwd/{slug}-identity.pem"

    def msg(key: str, **kw: str) -> str:
        return shlex.quote(t(key, **kw))

    return render(
        "install-linux.sh",
        {
            "HEADER": "\n".join(
                "# " + _comment(t(f"sh.header.{i}", brand=brand, ssid=ssid)) for i in range(1, 5)
            ),
            "SSID": shlex.quote(ssid),
            "SERVER_NAME": shlex.quote(settings.radius_server_name),
            "CN": shlex.quote(cn),
            "HIDDEN": "yes" if hidden else "no",
            "MAC_POLICY": "fixed" if fixed_mac else "device",
            "PMF": LINUX_PMF[security],
            "CONFIG_DIR": slug,
            "PEM": pem,
            "IWD_PEM": iwd_pem,
            "IWD_FILE": shlex.quote(iwd_path(ssid)),
            "MSG_NOT_ROOT": msg("sh.not_root"),
            "MSG_NO_CA": msg("sh.no_ca"),
            "MSG_NM_FAILED": msg("sh.nm_failed", ssid=ssid),
            "MSG_DONE": msg("sh.done", name=device_name, ssid=ssid),
            "MSG_CONNECTED": msg("sh.connected", ssid=ssid),
            "MSG_AUTO": msg("sh.auto_join", ssid=ssid),
            "MSG_SUDO": msg("sh.sudo"),
            "MSG_NO_MANAGER": msg("sh.no_manager"),
        },
    )
