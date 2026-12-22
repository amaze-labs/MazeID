"""Apple (.mobileconfig): EAP-TLS profile with the device identity, and the TTLS/PAP password
profile (backup).

Profiles are signed with the public certificate of the RADIUS server name (shown as "Verified").
The only certificate payload is the device's PKCS#12; there is never a root/pkcs1/pem payload, so
iOS/macOS install no CA.
"""

import os
import plistlib
import re
import subprocess
import tempfile
import uuid
from os import PathLike
from pathlib import Path
from typing import Any

from mazeid.bundles import check_cn
from mazeid.config import Settings
from mazeid.i18n import Translator

# Identifiers are WIFI_PROFILE_ID_PREFIX + "." + the lower-case SSID (Settings.profile_id_root):
#   <root>        password profile        <root>.wifi            its Wi-Fi payload
#   <root>.tls    EAP-TLS profile         <root>.tls.identity / <root>.tls.wifi
# The EAP-TLS profile has one fixed identifier: renewing a device's certificate on the same device
# replaces the profile instead of stacking a second one. Distinct from the password profile, so
# both can coexist during cut-over.
#
# The password profile also needs fixed UUIDs, so a new download updates an installed profile in
# place. They are derived from its identifier, unless the installation pins the pair its profiles
# already carry (WIFI_PASSWORD_PROFILE_UUIDS, for profiles made before UUIDs were derived).


def tls_profile_id(settings: Settings) -> str:
    return f"{settings.profile_id_root}.tls"


def password_profile_ids(settings: Settings) -> tuple[str, str, str, str]:
    """(profile id, profile UUID, Wi-Fi payload id, Wi-Fi payload UUID) of the password profile."""
    root = settings.profile_id_root
    wifi_id = f"{root}.wifi"
    if settings.password_profile_uuids:
        profile_uuid, wifi_uuid = settings.password_profile_uuids
        return root, profile_uuid, wifi_id, wifi_uuid
    derived = (str(uuid.uuid5(uuid.NAMESPACE_DNS, i)).upper() for i in (root, wifi_id))
    return root, next(derived), wifi_id, next(derived)


_PEM_CERT_RE = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----\n?", re.S)
_SIGN_TIMEOUT_S = 10

type _Path = str | PathLike[str]


def _uuid() -> str:
    return str(uuid.uuid4()).upper()


# Wi-Fi payload EncryptionType per security mode. Apple has no separate WPA2/WPA3 transition value:
# "WPA2" joins WPA2 and (when the network offers it) WPA3 transition networks, "WPA3" requires WPA3.
APPLE_ENCRYPTION = {"wpa3": "WPA3", "wpa2_wpa3": "WPA2", "wpa2": "WPA2"}


def _wifi_base(
    settings: Settings,
    display_name: str,
    ident: str,
    payload_uuid: str,
    security: str,
    hidden: bool = False,
    fixed_mac: bool = False,
) -> dict[str, Any]:
    """`fixed_mac`: DisableAssociationMACRandomization (iOS 14+, macOS 15+), the device's own MAC on
    this network. Apple has no key for its "Fixed" private address; on a manually installed profile
    the person can still change it in Settings (only MDM locks it)."""
    payload: dict[str, Any] = {
        "PayloadType": "com.apple.wifi.managed",
        "PayloadVersion": 1,
        "PayloadIdentifier": ident,
        "PayloadUUID": payload_uuid,
        "PayloadDisplayName": display_name,
        "SSID_STR": settings.ssid,
        "HIDDEN_NETWORK": hidden,
        "AutoJoin": True,
        "EncryptionType": APPLE_ENCRYPTION[security],
    }
    if fixed_mac:
        payload["DisableAssociationMACRandomization"] = True
    return payload


def build_profile(
    device_name: str,
    cn: str,
    p12: bytes,
    p12_password: str,
    *,
    settings: Settings,
    t: Translator,
    security: str,
    hidden: bool = False,
    fixed_mac: bool = False,
) -> bytes:
    """Unsigned EAP-TLS profile: one PKCS#12 identity payload + one Wi-Fi payload that references
    it."""
    check_cn(cn)
    ssid, server = settings.ssid, settings.radius_server_name
    profile_id = tls_profile_id(settings)
    p12_uuid = _uuid()
    identity = {
        "PayloadType": "com.apple.security.pkcs12",
        "PayloadVersion": 1,
        "PayloadIdentifier": f"{profile_id}.identity",
        "PayloadUUID": p12_uuid,
        "PayloadDisplayName": t("apple.identity_name", ssid=ssid),
        "PayloadCertificateFileName": f"{settings.file_stem}.p12",
        "PayloadContent": p12,
        "Password": p12_password,
    }
    wifi = _wifi_base(
        settings, f"Wi-Fi {ssid}", f"{profile_id}.wifi", _uuid(), security, hidden, fixed_mac
    )
    wifi["PayloadCertificateUUID"] = p12_uuid
    wifi["EAPClientConfiguration"] = {
        "AcceptEAPTypes": [13],
        "UserName": cn,
        "TLSTrustedServerNames": [server],
        "TLSMinimumVersion": "1.2",
    }
    profile = {
        "PayloadType": "Configuration",
        "PayloadVersion": 1,
        "PayloadIdentifier": profile_id,
        "PayloadUUID": _uuid(),
        "PayloadDisplayName": f"Wi-Fi {ssid} ({device_name})",
        "PayloadDescription": t(
            "apple.tls_description", ssid=ssid, device=device_name, server=server
        ),
        "PayloadOrganization": settings.org_name,
        "PayloadRemovalDisallowed": False,
        "PayloadContent": [identity, wifi],
    }
    return plistlib.dumps(profile)


def build_password_profile(
    username: str,
    *,
    settings: Settings,
    t: Translator,
    security: str,
    hidden: bool = False,
    fixed_mac: bool = False,
) -> bytes:
    """Unsigned TTLS/PAP profile (password backup). No password inside."""
    ssid, server = settings.ssid, settings.radius_server_name
    profile_id, profile_uuid, wifi_id, wifi_uuid = password_profile_ids(settings)
    wifi = _wifi_base(settings, f"Wi-Fi {ssid}", wifi_id, wifi_uuid, security, hidden, fixed_mac)
    wifi["EAPClientConfiguration"] = {
        "AcceptEAPTypes": [21],
        "TTLSInnerAuthentication": "PAP",
        "OuterIdentity": "anonymous",
        "TLSTrustedServerNames": [server],
        "TLSMinimumVersion": "1.2",
        "UserName": username,
    }
    profile = {
        "PayloadContent": [wifi],
        "PayloadType": "Configuration",
        "PayloadVersion": 1,
        "PayloadIdentifier": profile_id,
        "PayloadUUID": profile_uuid,
        "PayloadDisplayName": f"Wi-Fi {ssid} ({username})",
        "PayloadDescription": t(
            "apple.password_description", ssid=ssid, org=settings.org_name, server=server
        ),
        "PayloadOrganization": settings.org_name,
        "PayloadRemovalDisallowed": False,
    }
    return plistlib.dumps(profile)


def sign_profile(data: bytes, signer_cert_path: _Path, signer_key_path: _Path) -> bytes:
    """CMS-sign a profile (DER, attached), signer = first cert of the PEM, the rest go in as chain.

    The profile (it may hold a device key and its password) goes through stdin/stdout only, never
    to disk; the temp dir holds only the public signer certificates. Errors never include openssl
    output (it may echo input).
    """
    certs = _PEM_CERT_RE.findall(Path(signer_cert_path).read_bytes())
    if not certs:
        raise RuntimeError("profile signing failed: no certificate in signer file")
    with tempfile.TemporaryDirectory(prefix="wifi-sign-") as d:
        leaf = os.path.join(d, "leaf.pem")
        _write_0600(leaf, certs[0])
        cmd = [
            "openssl",
            "smime",
            "-sign",
            "-nodetach",
            "-binary",
            "-outform",
            "der",
            "-signer",
            leaf,
            "-inkey",
            os.fspath(signer_key_path),
        ]
        if len(certs) > 1:
            chain = os.path.join(d, "chain.pem")
            _write_0600(chain, b"".join(c if c.endswith(b"\n") else c + b"\n" for c in certs[1:]))
            cmd += ["-certfile", chain]
        try:
            res = subprocess.run(cmd, input=data, capture_output=True, timeout=_SIGN_TIMEOUT_S)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError(f"profile signing failed: {type(exc).__name__}") from None
    if res.returncode != 0 or not res.stdout:
        raise RuntimeError(f"profile signing failed: openssl exit {res.returncode}")
    return res.stdout


def _write_0600(path: str, content: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(content)
