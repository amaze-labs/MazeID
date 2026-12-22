import base64
import plistlib
import re
import shutil
import subprocess
import uuid
import xml.etree.ElementTree as ET

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from mazeid.bundles import (
    P12_LEGACY_BY_PLATFORM,
    android,
    apple,
    linux,
    windows,
)
from mazeid.i18n import get_translator
from mazeid.models import Platform
from mazeid.pki import build_p12
from tests.factories import sample

NASTY = "<b>\"x'&"
NASTY_PS = "<b>\"x'&’‘‚‛ $(calc) `n @' \U0001f600"

S = sample()
PINNED = ("AAAAAAAA-0000-4000-8000-000000000001", "BBBBBBBB-0000-4000-8000-000000000002")
T = get_translator("it")
WLAN_NS = {"w": "http://www.microsoft.com/networking/WLAN/profile/v1"}
TLS_NS = "http://www.microsoft.com/provisioning/EapTlsConnectionPropertiesV1"


@pytest.fixture
def device(issuing_ca):
    cn = str(uuid.uuid4())
    issued = issuing_ca.issue(cn)
    return cn, issued


def test_constants():
    assert S.ssid == "Sample-ID"
    assert S.radius_server_name == "radius.sample.test"
    assert P12_LEGACY_BY_PLATFORM == {
        Platform.apple: True,
        Platform.android: True,
        Platform.windows: False,
        Platform.linux: False,
    }


# ---- Apple -------------------------------------------------------------------------------------


def _walk(obj):
    yield obj
    if isinstance(obj, dict):
        for v in obj.values():
            yield from _walk(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _walk(v)


def _apple(device, name="iPhone di Mario"):
    cn, issued = device
    p12 = build_p12(issued, b"pw-123", legacy=True, name="Sample-ID")
    return (
        cn,
        p12,
        plistlib.loads(
            apple.build_profile(name, cn, p12, "pw-123", settings=S, t=T, security="wpa3")
        ),
    )


def test_apple_profile(device):
    cn, p12, prof = _apple(device)
    assert prof["PayloadType"] == "Configuration"
    payloads = prof["PayloadContent"]
    assert sorted(p["PayloadType"] for p in payloads) == [
        "com.apple.security.pkcs12",
        "com.apple.wifi.managed",
    ]
    (pk,) = [p for p in payloads if p["PayloadType"] == "com.apple.security.pkcs12"]
    (wifi,) = [p for p in payloads if p["PayloadType"] == "com.apple.wifi.managed"]

    assert pk["PayloadContent"] == p12
    assert pk["Password"] == "pw-123"
    assert pkcs12.load_pkcs12(pk["PayloadContent"], b"pw-123").additional_certs == []

    eap = wifi["EAPClientConfiguration"]
    assert eap["AcceptEAPTypes"] == [13]
    assert eap["TLSTrustedServerNames"] == ["radius.sample.test"]
    assert eap["UserName"] == cn
    assert "Password" not in eap
    assert "PayloadCertificateAnchorUUID" not in eap
    assert eap.get("TLSAllowTrustExceptions", False) is False
    assert wifi["PayloadCertificateUUID"] == pk["PayloadUUID"]
    assert wifi["SSID_STR"] == "Sample-ID"
    assert wifi["EncryptionType"] == "WPA3"

    uuids = [p["PayloadUUID"] for p in payloads] + [prof["PayloadUUID"]]
    assert len(set(uuids)) == 3
    for u in uuids:
        uuid.UUID(u)
    idents = [p["PayloadIdentifier"] for p in payloads] + [prof["PayloadIdentifier"]]
    assert len(set(idents)) == 3

    for node in _walk(prof):
        if isinstance(node, dict) and "PayloadType" in node:
            assert node["PayloadType"] not in (
                "com.apple.security.root",
                "com.apple.security.pkcs1",
                "com.apple.security.pem",
            )


def test_apple_profile_differs_from_password_profile(device):
    _, _, prof = _apple(device)
    pw = plistlib.loads(apple.build_password_profile("sample", settings=S, t=T, security="wpa3"))
    assert prof["PayloadIdentifier"] != pw["PayloadIdentifier"]


def test_name_escaping_apple(device):
    cn, _, prof = _apple(device, NASTY_PS)
    assert NASTY_PS in prof["PayloadDisplayName"]
    raw = apple.build_profile(NASTY, cn, b"x", "pw", settings=S, t=T, security="wpa3")
    assert b"<b>" not in raw  # escaped in the XML, not injected
    assert NASTY in plistlib.loads(raw)["PayloadDisplayName"]


def test_apple_rejects_non_uuid_cn():
    with pytest.raises(ValueError):
        apple.build_profile("x", "sample</string>", b"x", "pw", settings=S, t=T, security="wpa3")


def test_password_profile():
    # A pre-existing install can pin its password-profile UUIDs so a new download replaces the
    # installed profile in place; verify the pinned pair wins over derived UUIDs.
    pinned = sample(password_profile_uuids=f"{PINNED[0]},{PINNED[1]}")
    raw = apple.build_password_profile("sample.f", settings=pinned, t=T, security="wpa3")
    prof = plistlib.loads(raw)
    assert prof["PayloadIdentifier"] == "com.sample.wifi.sample-id"
    assert prof["PayloadUUID"] == "AAAAAAAA-0000-4000-8000-000000000001"
    assert prof["PayloadDisplayName"] == "Wi-Fi Sample-ID (sample.f)"
    (wifi,) = prof["PayloadContent"]
    assert wifi["PayloadType"] == "com.apple.wifi.managed"
    assert wifi["PayloadUUID"] == "BBBBBBBB-0000-4000-8000-000000000002"
    assert wifi["SSID_STR"] == "Sample-ID"
    assert wifi["EncryptionType"] == "WPA3"
    eap = wifi["EAPClientConfiguration"]
    assert eap["AcceptEAPTypes"] == [21]
    assert eap["TTLSInnerAuthentication"] == "PAP"
    assert eap["OuterIdentity"] == "anonymous"
    assert eap["TLSTrustedServerNames"] == ["radius.sample.test"]
    assert eap["TLSMinimumVersion"] == "1.2"
    assert eap["UserName"] == "sample.f"
    for node in _walk(prof):
        if isinstance(node, dict):
            assert "Password" not in node and "UserPassword" not in node


def _verify(signed: bytes, tmp_path) -> bytes:
    f = tmp_path / "signed.der"
    f.write_bytes(signed)
    return subprocess.run(
        ["openssl", "smime", "-verify", "-noverify", "-inform", "der", "-in", str(f)],
        check=True,
        capture_output=True,
    ).stdout


def test_sign_profile_verifies(device, test_pki, tmp_path):
    cn, issued = device
    data = apple.build_profile(
        "Mac",
        cn,
        build_p12(issued, b"pw", legacy=True, name="Sample-ID"),
        "pw",
        settings=S,
        t=T,
        security="wpa3",
    )
    signed = apple.sign_profile(data, test_pki["signer_cert"], test_pki["signer_key"])
    assert signed != data
    assert _verify(signed, tmp_path) == data

    # Signer leaf + intermediate are in the SignedData (devices build the chain to a system root).
    certs = subprocess.run(
        ["openssl", "pkcs7", "-inform", "der", "-print_certs", "-noout"],
        input=signed,
        check=True,
        capture_output=True,
    ).stdout.decode()
    assert "radius.test" in certs and "Test Signer Intermediate" in certs


def test_sign_password_profile_verifies(test_pki, tmp_path):
    data = apple.build_password_profile("sample", settings=S, t=T, security="wpa3")
    signed = apple.sign_profile(data, test_pki["signer_cert"], test_pki["signer_key"])
    assert _verify(signed, tmp_path) == data


def test_sign_profile_leaf_only(test_pki, tmp_path):
    leaf_only = tmp_path / "leaf.pem"
    pem = test_pki["signer_cert"].read_text()
    leaf_only.write_text(pem[: pem.index("-----END CERTIFICATE-----") + 26])
    data = apple.build_password_profile("sample", settings=S, t=T, security="wpa3")
    signed = apple.sign_profile(data, leaf_only, test_pki["signer_key"])
    assert _verify(signed, tmp_path) == data


def test_sign_profile_failure_does_not_leak_input(test_pki, tmp_path):
    bad_key = tmp_path / "bad.key"
    bad_key.write_text("not a key")
    with pytest.raises(RuntimeError) as exc:
        apple.sign_profile(b"SECRET-PROFILE-BYTES", test_pki["signer_cert"], bad_key)
    assert "SECRET-PROFILE-BYTES" not in str(exc.value)


# ---- Windows -----------------------------------------------------------------------------------


def _ps_single_quoted(script: str, var: str) -> str:
    m = re.search(r"^\$" + var + r" = '((?:[^'‘’‚‛]|''|’’)*)'", script, re.M)
    assert m, var
    return m.group(1)


def _b64_var(script: str, var: str) -> bytes:
    m = re.search(
        r"^\$" + var + r" = \[Convert\]::FromBase64String\('([A-Za-z0-9+/=]+)'\)", script, re.M
    )
    assert m, var
    return base64.b64decode(m.group(1))


def _windows(device, name="PC di Mario"):
    cn, issued = device
    p12 = build_p12(issued, b"pw-'x", legacy=False, name="Sample-ID")
    return (
        cn,
        p12,
        windows.build_script(
            name, cn, p12, "pw-'x", issued.cert.issuer, settings=S, t=T, security="wpa3"
        ),
    )


def test_windows_script(device):
    cn, p12, script = _windows(device)
    assert script.isascii()

    # PFX goes to the user's personal store, embedded as base64, and carries no CA.
    assert "Import-PfxCertificate" in script
    assert "-CertStoreLocation 'Cert:\\CurrentUser\\My'" in script
    assert _b64_var(script, "PfxBytes") == p12
    assert pkcs12.load_pkcs12(p12, b"pw-'x").additional_certs == []
    assert _ps_single_quoted(script, "PfxPasswordText") == "pw-''x"

    # WLAN profile for the current user only.
    assert re.search(r"netsh(\.exe)? wlan add profile filename=\"\$XmlPath\" user=current", script)

    # Nothing goes to a Root/CA store, no elevation.
    lowered = script.lower()
    for bad in (
        "import-certificate",
        "localmachine",
        "\\root",
        "certutil",
        "-addstore",
        "runas",
        "-verb",
        "requireadmin",
        "set-executionpolicy",
    ):
        assert bad not in lowered, bad

    root = ET.fromstring(_b64_var(script, "XmlBytes"))
    assert root.find("w:name", WLAN_NS).text == "Sample-ID"
    assert root.find("w:SSIDConfig/w:SSID/w:name", WLAN_NS).text == "Sample-ID"
    assert root.find(".//w:useOneX", WLAN_NS).text == "true"
    types = [e.text for e in root.iter() if e.tag.endswith("}Type") and e.text]
    assert types and set(types) == {"13"}
    (server_names,) = [e for e in root.iter() if e.tag == f"{{{TLS_NS}}}ServerNames"]
    assert server_names.text == "radius.sample.test"
    roots = [
        e.text.replace(" ", "").upper()
        for e in root.iter()
        if e.tag == f"{{{TLS_NS}}}TrustedRootCA"
    ]
    assert roots == list(S.windows_trusted_root_thumbprints)
    assert set(roots) == {
        "CABD2A79A1076A31F21D253635CB039D4329A5E8",
        "BDB1B93CD5978D45C6261455F8DB95C75AD153AF",
    }
    (no_prompt,) = [
        e for e in root.iter() if e.tag == f"{{{TLS_NS}}}DisableUserPromptForServerValidation"
    ]
    assert no_prompt.text == "true"


def test_windows_removes_old_wifi_certs_first(device, issuing_ca):
    cn, issued = device
    p12 = build_p12(issued, b"pw", legacy=False, name="Sample-ID")
    script = windows.build_script(
        "PC", cn, p12, "pw", issuing_ca.cert.subject, settings=S, t=T, security="wpa3"
    )
    assert script.isascii()
    # The issuer to match is the issuing CA's subject DER, derived at runtime, as a quoted literal.
    der = base64.b64decode(_ps_single_quoted(script, "IssuerDerB64"))
    assert der == issuing_ca.cert.subject.public_bytes()
    assert der == issued.cert.issuer.public_bytes()  # what Windows sees as IssuerName.RawData
    removal = (
        "Get-ChildItem -Path 'Cert:\\CurrentUser\\My' |\n"
        "        Where-Object { [Convert]::ToBase64String($_.IssuerName.RawData)"
        " -eq $IssuerDerB64 } |\n"
        "        ForEach-Object { Remove-Item -LiteralPath $_.PSPath -Force -DeleteKey }"
    )
    assert removal in script
    # Removal happens before the import, and only in the personal store.
    assert script.index("Remove-Item -LiteralPath") < script.index("Import-PfxCertificate")
    for line in script.splitlines():
        if "Cert:" in line and not line.lstrip().startswith("#"):
            assert "Cert:\\CurrentUser\\My" in line, line
    assert "\\root" not in script.lower() and "localmachine" not in script.lower()


def test_windows_issuer_value_is_quoted(device):
    """Even a hostile subject cannot break out: it is embedded only as base64 of its DER."""
    cn, issued = device
    nasty = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x'); calc; ('")])
    script = windows.build_script("PC", cn, b"x", "pw", nasty, settings=S, t=T, security="wpa3")
    assert "calc" not in script
    assert base64.b64decode(_ps_single_quoted(script, "IssuerDerB64")) == nasty.public_bytes()


def test_name_escaping_windows(device):
    cn, _, script = _windows(device, NASTY_PS)
    assert script.isascii()
    name = base64.b64decode(
        re.search(r"FromBase64String\('([A-Za-z0-9+/=]+)'\)\)\s*# device name", script).group(1)
    ).decode()
    assert name == NASTY_PS
    assert "<b>" not in script and "calc" not in script
    ET.fromstring(_b64_var(script, "XmlBytes"))  # still valid XML


def test_ps_quote():
    assert windows.ps_quote("a'b’c") == "'a''b’’c'"
    assert windows.ps_quote("plain") == "'plain'"


def test_windows_rejects_non_uuid_cn():
    with pytest.raises(ValueError):
        windows.build_script(
            "x", "'; rm -rf", b"x", "pw", x509.Name([]), settings=S, t=T, security="wpa3"
        )


# ---- Android / Linux ---------------------------------------------------------------------------


def test_android_instructions():
    cn = str(uuid.uuid4())
    info = android.instructions(cn, settings=S, t=T, security="wpa3")
    assert info["ssid"] == "Sample-ID"
    assert info["eap_method"] == "TLS"
    assert info["domain"] == "radius.sample.test"
    assert info["identity"] == cn
    assert "sistema" in info["ca_certificate"].lower()


def test_linux_iwd_path():
    assert linux.iwd_path("Sample-ID") == "/var/lib/iwd/Sample-ID.8021x"
    assert linux.iwd_path("Casa mia") == "/var/lib/iwd/=" + b"Casa mia".hex() + ".8021x"


@pytest.mark.parametrize("mod", [android])
def test_android_rejects_non_uuid_cn(mod):
    with pytest.raises(ValueError):
        mod.instructions("sample", settings=S, t=T, security="wpa3")


@pytest.mark.skipif(shutil.which("pwsh") is None, reason="needs PowerShell (pwsh)")
@pytest.mark.parametrize("lang", ["it", "en"])
def test_windows_script_parses_in_powershell(device, tmp_path, lang):
    from tests.factories import sample as _sample

    cn, _ = device
    s = _sample(ssid="Casa d'Anna $x")
    script = windows.build_script(
        NASTY_PS,
        cn,
        b"x",
        "pw'x",
        x509.Name([]),
        settings=s,
        t=get_translator(lang),
        security="wpa3",
    )
    f = tmp_path / "install.ps1"
    f.write_bytes(windows.encode_script(script))
    cmd = (
        "$e=$null; [System.Management.Automation.Language.Parser]::ParseFile("
        f"'{f}',[ref]$null,[ref]$e) | Out-Null; exit $e.Count"
    )
    res = subprocess.run(["pwsh", "-NoProfile", "-Command", cmd], capture_output=True, timeout=60)
    assert res.returncode == 0, res.stdout + res.stderr


# ---- security mode -----------------------------------------------------------------------------

_APPLE_ENC = {"wpa3": "WPA3", "wpa2_wpa3": "WPA2", "wpa2": "WPA2"}
_WIN_AUTH = {"wpa3": "WPA3ENT", "wpa2_wpa3": "WPA2", "wpa2": "WPA2"}
_LINUX_PMF = {"wpa3": "required", "wpa2_wpa3": "optional", "wpa2": "disable"}


@pytest.mark.parametrize("mode", list(_APPLE_ENC))
def test_apple_encryption_type_follows_security(mode):
    cn = str(uuid.uuid4())
    tls = plistlib.loads(apple.build_profile("Mac", cn, b"x", "pw", settings=S, t=T, security=mode))
    pw = plistlib.loads(apple.build_password_profile("sample", settings=S, t=T, security=mode))
    for prof in (tls, pw):
        wifi = next(
            p for p in prof["PayloadContent"] if p["PayloadType"] == "com.apple.wifi.managed"
        )
        assert wifi["EncryptionType"] == _APPLE_ENC[mode]


@pytest.mark.parametrize("mode", list(_WIN_AUTH))
def test_windows_authentication_follows_security(mode):
    root = ET.fromstring(windows.wlan_profile_xml(S, mode))
    auth = next(e for e in root.iter() if e.tag.endswith("authentication"))
    assert auth.text == _WIN_AUTH[mode]


@pytest.mark.parametrize("mode", list(_LINUX_PMF))
def test_installer_pmf_follows_security(mode, device):
    cn, issued = device
    script = linux.build_installer("PC", cn, issued, settings=S, t=T, security=mode)
    assert f"\nPMF={_LINUX_PMF[mode]}\n" in script


@pytest.mark.parametrize("mode", ["wpa3", "wpa2_wpa3", "wpa2"])
def test_android_security_label(mode):
    info = android.instructions(str(uuid.uuid4()), settings=S, t=T, security=mode)
    assert info["security"] == T(f"android.security_{mode}")


def test_unknown_security_is_rejected():
    cn = str(uuid.uuid4())
    with pytest.raises((KeyError, ValueError)):
        apple.build_profile("Mac", cn, b"x", "pw", settings=S, t=T, security="open")
    with pytest.raises((KeyError, ValueError)):
        apple.build_password_profile("sample", settings=S, t=T, security="open")
    with pytest.raises((KeyError, ValueError)):
        windows.wlan_profile_xml(S, "open")
    with pytest.raises((KeyError, ValueError)):
        android.instructions(cn, settings=S, t=T, security="open")
