"""Windows 10/11: one PowerShell script, runnable by a normal user (no elevation).

It first removes from Cert:\\CurrentUser\\My every certificate issued by the private issuing CA
(an older/renewed device cert, which could be revoked), matched on the issuer DN's DER bytes, then
imports the PFX into Cert:\\CurrentUser\\My (device key + cert only) and adds a per-user WLAN
profile (`netsh wlan add profile ... user=current`) with EAP-TLS, server name pinned to
WIFI_RADIUS_SERVER_NAME and WIFI_WINDOWS_TRUSTED_ROOT_THUMBPRINTS as TrustedRootCA. It never
touches a Root store. The script is pure ASCII (PowerShell 5.1 reads BOM-less files as ANSI):
every dynamic value is base64 or a single-quoted literal from ps_quote().

Trusted roots: for a Let's Encrypt server certificate, ISRG Root X1 and X2 (the defaults), as
Windows builds the chain (leaf -> LE intermediate -> ISRG Root YR cross-signed by ISRG Root X1).
If Windows ever ships ISRG Root YR (or another LE root) self-signed in its store, the chain would
end there: its thumbprint must be added to the setting before that happens, or Windows refuses
the server.
"""

import base64
from string import Formatter
from xml.sax.saxutils import escape

from cryptography import x509

from mazeid.bundles import check_cn, render
from mazeid.config import Settings
from mazeid.i18n import Translator

# WLANProfile <authentication> per security mode: WPA3-Enterprise (PMF required) for "wpa3", WPA2
# (Enterprise, which also joins WPA2/WPA3 transition networks) for the other two. Windows 10 does
# not know WPA3ENT.
WINDOWS_AUTHENTICATION = {"wpa3": "WPA3ENT", "wpa2_wpa3": "WPA2", "wpa2": "WPA2"}

# PowerShell treats these as single-quote delimiters inside a single-quoted string.
_PS_QUOTES = "'‘’‚‛"


def ps_quote(value: str) -> str:
    """PowerShell single-quoted literal: no expansion; every quote character is doubled."""
    return "'" + "".join(c + c if c in _PS_QUOTES else c for c in value) + "'"


def _thumbprint_xml(tp: str) -> str:
    spaced = " ".join(tp[i : i + 2] for i in range(0, len(tp), 2)).lower()
    return f"                    <TrustedRootCA>{spaced} </TrustedRootCA>"


def _ssid_xml(ssid: str) -> str:
    """<hex> (the exact bytes) only for a non-ASCII SSID; <name> always (XML-escaped)."""
    hex_el = "" if ssid.isascii() else f"<hex>{ssid.encode('utf-8').hex().upper()}</hex>\n      "
    return f"{hex_el}<name>{escape(ssid)}</name>"


# WLAN profile v3: per-network MAC randomization off (Windows 10 2004+; older builds ignore it).
_MAC_FIXED = """  <MacRandomization xmlns="http://www.microsoft.com/networking/WLAN/profile/v3">
    <enableRandomization>false</enableRandomization>
  </MacRandomization>
"""


def wlan_profile_xml(
    settings: Settings, security: str, hidden: bool = False, fixed_mac: bool = False
) -> str:
    """The WLAN profile; it holds no user data (profile name = SSID, identity comes from the
    certificate). `hidden`: nonBroadcast (Windows probes for the SSID). `fixed_mac`: random
    hardware addresses off for this network."""
    return render(
        "wlan-profile.xml",
        {
            "PROFILE_NAME": escape(settings.ssid),
            "SSID_ELEMENTS": _ssid_xml(settings.ssid),
            "AUTHENTICATION": WINDOWS_AUTHENTICATION[security],
            "NON_BROADCAST": "true" if hidden else "false",
            "MAC_RANDOMIZATION": _MAC_FIXED if fixed_mac else "",
            "SERVER_NAME": escape(settings.radius_server_name),
            "TRUSTED_ROOTS": "\n".join(
                _thumbprint_xml(t) for t in settings.windows_trusted_root_thumbprints
            ),
        },
    )


def ps_text(template: str, variables: dict[str, str]) -> str:
    """A PowerShell string expression for a catalog text: literal parts single-quoted, `{name}`
    placeholders replaced by PowerShell expressions, e.g.
    'Fatto: {name}.' -> ('Fatto: ' + $DeviceName + '.')."""
    parts: list[str] = []
    for literal, field, _, _ in Formatter().parse(template):
        if literal:
            parts.append(ps_quote(literal))
        if field is not None:
            parts.append(variables[field])
    return "(" + " + ".join(parts or ["''"]) + ")"


def _ascii_comment(value: str) -> str:
    """For a `#` comment line: ASCII only (non-ASCII becomes '?'), never a line break."""
    return "".join(c if c.isascii() and c.isprintable() else "?" for c in value)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def build_script(
    device_name: str,
    cn: str,
    p12: bytes,
    p12_password: str,
    issuing_subject: x509.Name,
    *,
    settings: Settings,
    t: Translator,
    security: str,
    hidden: bool = False,
    fixed_mac: bool = False,
) -> str:
    """`issuing_subject` is the issuing CA's subject (IssuingCA.cert.subject): certificates in the
    user's personal store whose issuer DN has the same DER encoding are removed before the import.
    """
    check_cn(cn)
    brand, ssid = settings.brand_name, settings.ssid
    if not p12_password.isascii() or not p12_password.isprintable():
        raise ValueError("PKCS#12 password must be printable ASCII")
    return render(
        "install.ps1",
        {
            "NAME_B64": ps_quote(_b64(device_name.encode("utf-8"))),
            "PASSWORD": ps_quote(p12_password),
            "ISSUER_B64": ps_quote(_b64(issuing_subject.public_bytes())),
            "PFX_B64": _b64(p12),
            "XML_B64": _b64(
                wlan_profile_xml(settings, security, hidden, fixed_mac).encode("utf-8")
            ),
            "SSID_B64": ps_quote(_b64(settings.ssid.encode("utf-8"))),
            "WORKDIR_PREFIX": ps_quote(settings.slug + "-"),
            "HEADER": "\n".join(
                "# " + _ascii_comment(t(f"ps.header.{i}", brand=brand, ssid=ssid))
                for i in range(1, 6)
            ),
            "COMMENT_REMOVE": "# " + _ascii_comment(t("ps.comment_remove")),
            "MSG_NETSH": ps_text(t.raw("ps.netsh_failed"), {"ssid": "$Ssid"}),
            "MSG_DONE": ps_text(t.raw("ps.done"), {"name": "$DeviceName", "ssid": "$Ssid"}),
            "MSG_AUTO": ps_text(t.raw("ps.auto_join"), {"ssid": "$Ssid"}),
            "MSG_ERROR": ps_text(t.raw("ps.error"), {"error": "$_.Exception.Message"}),
            "MSG_PRESS_ENTER": ps_quote(t("ps.press_enter")),
        },
    )


def encode_script(script: str) -> bytes:
    """Bytes to serve as the .ps1 (UTF-8 BOM so PowerShell 5.1 never guesses the encoding)."""
    return b"\xef\xbb\xbf" + script.encode("utf-8")
