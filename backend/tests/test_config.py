"""Installation settings: required in prod, neutral in dev; the sample installation's values
reproduce the bundles byte for byte where devices compare them."""

import base64
import plistlib
import re
import shlex
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from cryptography import x509
from pydantic import ValidationError

from mazeid.bundles import apple, linux, windows
from mazeid.config import Settings
from mazeid.i18n import get_translator
from tests.factories import SAMPLE, sample

T = get_translator("it")

PROD_BASE = dict(
    env="prod",
    public_url="https://p",
    database_url="postgresql+asyncpg://x",
    secret_key="k" * 32,
    oidc_issuer="https://i",
    oidc_client_id="c",
    oidc_client_secret="s",
    radius_shared_secret="r",
    authentik_url="https://a",
    authentik_token="t",
    issuing_cert_path="/a",
    issuing_key_path="/a",
    root_cert_path="/a",
    profile_signer_cert_path="/a",
    profile_signer_key_path="/a",
)
INSTALL_REQUIRED = (
    "WIFI_SSID",
    "WIFI_RADIUS_SERVER_NAME",
    "WIFI_ORG_NAME",
    "WIFI_PROFILE_ID_PREFIX",
    "WIFI_ACCESS_GROUPS",
    "WIFI_ADMIN_GROUPS",
)


def test_prod_lists_every_missing_installation_setting():
    with pytest.raises(ValidationError) as exc:
        Settings(**PROD_BASE)  # type: ignore[arg-type]
    msg = str(exc.value)
    assert "missing required settings in prod" in msg
    for name in INSTALL_REQUIRED:
        assert name in msg
    # Optional ones are not reported.
    assert "WIFI_BRAND_NAME" not in msg and "WIFI_GUEST_GROUPS" not in msg


def test_prod_starts_with_samples_values():
    s = Settings(**{**PROD_BASE, **SAMPLE})  # type: ignore[arg-type]
    assert s.ssid == "Sample-ID" and s.access_groups == ["wifi-admin", "family", "wifi-guest"]


def test_samples_values_from_the_environment(monkeypatch):
    """The manifest sets plain env strings: lists are comma-separated (NoDecode), not JSON."""
    for k, v in SAMPLE.items():
        monkeypatch.setenv(f"WIFI_{k.upper()}", v)
    monkeypatch.setenv("WIFI_ENV", "dev")
    s = Settings()
    ref = sample()
    for k in SAMPLE:
        assert getattr(s, k) == getattr(ref, k), k
    assert s.access_groups == ["wifi-admin", "family", "wifi-guest"]
    assert s.admin_groups == ["wifi-admin"] and s.guest_groups == ["wifi-guest"]
    assert s.user_cert_days == 0 and s.admin_cert_days == 365
    assert s.windows_trusted_root_thumbprints == [
        "CABD2A79A1076A31F21D253635CB039D4329A5E8",
        "BDB1B93CD5978D45C6261455F8DB95C75AD153AF",
    ]
    assert s.language == "it"


def test_dev_defaults_are_neutral():
    s = Settings(env="dev")
    dumped = repr(s.model_dump()).lower()
    assert "sample" not in dumped and "alpha" not in dumped
    assert s.ssid and s.radius_server_name and s.org_name and s.profile_id_prefix
    assert s.brand_name == s.ssid
    assert set(s.admin_groups) <= set(s.access_groups)
    assert s.language == "auto"


def test_brand_defaults_to_ssid():
    assert sample(brand_name="").brand_name == "Sample-ID"
    assert sample(brand_name="Casa").brand_name == "Casa"


@pytest.mark.parametrize(
    "bad",
    [
        {"admin_groups": "root"},
        {"guest_groups": "nobody"},
        {"guest_groups": "wifi-admin"},
        {"access_groups": "a,a", "admin_groups": "a", "guest_groups": ""},
        {"radius_server_name": "not a host"},
        {"radius_server_name": "radius"},
        {"profile_id_prefix": "noreverse"},
        {"profile_id_prefix": "a.b c"},
        {"ssid": "x" * 33},
        {"ssid": "é" * 17},  # 34 bytes
        {"ssid": "a\nb"},
        {"ssid": " lead"},
        {"windows_trusted_root_thumbprints": "1234"},
        {"windows_trusted_root_thumbprints": ""},
        {"vlan_attribute": "wifi vlan"},
        {"admin_cert_days": "0"},
        {"user_cert_days": "-1"},
        {"default_max_devices": "-1"},
        {"language": "de"},
    ],
)
def test_invalid_installation_values_refused(bad):
    with pytest.raises(ValidationError):
        sample(**bad)


def test_thumbprints_normalised():
    s = sample(
        windows_trusted_root_thumbprints="ca:bd:2a:79:a1:07:6a:31:f2:1d:25:36:35:cb:03:9d:43:29:a5:e8"
    )
    assert s.windows_trusted_root_thumbprints == ["CABD2A79A1076A31F21D253635CB039D4329A5E8"]


P1, P2 = "AAAAAAAA-0000-4000-8000-000000000001", "BBBBBBBB-0000-4000-8000-000000000002"


# ---- Apple identifiers: iOS must replace the installed profiles, never add a second one --------


def test_samples_apple_identifiers_unchanged():
    s = sample()
    cn = str(uuid.uuid4())
    tls = plistlib.loads(
        apple.build_profile("iPhone", cn, b"x", "pw", settings=s, t=T, security="wpa3")
    )
    assert tls["PayloadIdentifier"] == "com.sample.wifi.sample-id.tls"
    ids = sorted(p["PayloadIdentifier"] for p in tls["PayloadContent"])
    assert ids == [
        "com.sample.wifi.sample-id.tls.identity",
        "com.sample.wifi.sample-id.tls.wifi",
    ]

    # A pre-existing install pins its password-profile UUIDs so a new download replaces the
    # installed profile in place instead of stacking a second one (lower case is accepted).
    s = sample(password_profile_uuids=f"{P1.lower()}, {P2}")
    pw = plistlib.loads(apple.build_password_profile("sample", settings=s, t=T, security="wpa3"))
    assert pw["PayloadIdentifier"] == "com.sample.wifi.sample-id"
    assert pw["PayloadUUID"] == "AAAAAAAA-0000-4000-8000-000000000001"
    (wifi,) = pw["PayloadContent"]
    assert wifi["PayloadIdentifier"] == "com.sample.wifi.sample-id.wifi"
    assert wifi["PayloadUUID"] == "BBBBBBBB-0000-4000-8000-000000000002"
    assert wifi["SSID_STR"] == "Sample-ID"
    assert pw["PayloadOrganization"] == "Sample"


def test_other_installation_gets_its_own_stable_identifiers():
    s = sample(profile_id_prefix="org.example.wifi", ssid="Casa Rossi")
    a = plistlib.loads(apple.build_password_profile("anna", settings=s, t=T, security="wpa3"))
    b = plistlib.loads(apple.build_password_profile("bob", settings=s, t=T, security="wpa3"))
    assert a["PayloadIdentifier"] == "org.example.wifi.casa-rossi"
    assert a["PayloadUUID"] == b["PayloadUUID"] != "AAAAAAAA-0000-4000-8000-000000000001"
    assert a["PayloadContent"][0]["PayloadUUID"] == b["PayloadContent"][0]["PayloadUUID"]
    uuid.UUID(a["PayloadUUID"])


# ---- an SSID that is not a plain word is quoted at every sink -----------------------------------

ODD = sample(ssid="Casa d'Anna $x", brand_name="Casa d'Anna")


def test_odd_ssid_linux_quoted(issuing_ca):
    cn = str(uuid.uuid4())
    script = linux.build_installer(
        "PC", cn, issuing_ca.issue(cn), settings=ODD, t=T, security="wpa3"
    )
    q = shlex.quote("Casa d'Anna $x")
    assert f"\nSSID={q}\n" in script
    assert shlex.quote(linux.iwd_path("Casa d'Anna $x")) in script
    assert linux.iwd_path("Casa d'Anna $x") == "/var/lib/iwd/=" + b"Casa d'Anna $x".hex() + ".8021x"
    assert "/{CONFIG_DIR}" not in script and '/casa-d-anna"' in script


def test_odd_ssid_windows_ascii_and_xml():
    cn = str(uuid.uuid4())
    script = windows.build_script(
        "PC", cn, b"x", "pw", x509.Name([]), settings=ODD, t=T, security="wpa3"
    )
    assert script.isascii()
    code = [ln for ln in script.splitlines() if not ln.lstrip().startswith("#")]
    assert not any("Anna" in ln for ln in code)  # only as base64 outside comments
    m = re.search(r"\$Ssid = .*FromBase64String\('([A-Za-z0-9+/=]+)'\)", script)
    assert m and base64.b64decode(m.group(1)).decode() == "Casa d'Anna $x"
    ns = {"w": "http://www.microsoft.com/networking/WLAN/profile/v1"}
    root = ET.fromstring(windows.wlan_profile_xml(ODD, "wpa3"))
    assert root.find("w:SSIDConfig/w:SSID/w:name", ns).text == "Casa d'Anna $x"
    utf = ET.fromstring(windows.wlan_profile_xml(sample(ssid="Caffè"), "wpa3"))
    assert utf.find("w:SSIDConfig/w:SSID/w:hex", ns).text == "Caffè".encode().hex().upper()


# ---- docs/example.env stays in step with Settings ------------------------------------------------

EXAMPLE_ENV = Path(__file__).resolve().parents[2] / "docs" / "example.env"


def _example_env() -> dict[str, str]:
    out = {}
    for line in EXAMPLE_ENV.read_text().splitlines():
        if line and not line.startswith("#"):
            key, _, value = line.partition("=")
            out[key] = value
    return out


def test_example_env_documents_every_setting():
    documented = set(_example_env())
    expected = {f"WIFI_{name.upper()}" for name in Settings.model_fields}
    assert documented == expected, documented ^ expected


def test_example_env_starts_in_prod_once_secrets_are_filled(monkeypatch):
    for key, value in _example_env().items():
        monkeypatch.setenv(key, value)
    for key in (
        "WIFI_OIDC_CLIENT_SECRET",
        "WIFI_AUTHENTIK_TOKEN",
        "WIFI_RADIUS_SHARED_SECRET",
    ):
        monkeypatch.setenv(key, "x")
    monkeypatch.setenv("WIFI_SECRET_KEY", "k" * 32)
    s = Settings()
    assert s.env == "prod" and s.access_groups == ["wifi-admin", "wifi-users", "wifi-guest"]
    assert s.vlan_labels == {100: "Clients", 80: "Guests", 107: "IoT"}


@pytest.mark.parametrize("value", [P1, f"{P1},not-a-uuid", f"{P1},{P2},{P1}"])
def test_password_profile_uuids_must_be_a_pair(value):
    with pytest.raises(ValidationError, match="WIFI_PASSWORD_PROFILE_UUIDS"):
        sample(password_profile_uuids=value)


@pytest.mark.parametrize("value", [30, 59, 3601])
def test_acct_interim_out_of_range_refused(value):
    with pytest.raises(ValidationError, match="acct_interim_s"):
        sample(acct_interim_s=value)


def test_accounting_defaults():
    s = sample()
    assert s.accounting is True and s.acct_interim_s == 300
