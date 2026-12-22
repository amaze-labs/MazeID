import re
import uuid
from functools import lru_cache
from typing import Annotated, Literal
from zoneinfo import available_timezones

from pydantic import SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from mazeid.auth.roles import GroupPolicy
from mazeid.tz import DEFAULT_TIMEZONE

MIN_PROD_SECRET = 32  # session cookies are signed with it

# Free-form strings that must be non-empty in prod (empty is fine in dev).
_PROD_REQUIRED_STR = (
    "public_url",
    "database_url",
    "oidc_issuer",
    "oidc_client_id",
    "authentik_url",
)
_PROD_REQUIRED_SECRET = (
    "secret_key",
    "oidc_client_secret",
    "radius_shared_secret",
    "authentik_token",
)
# This installation's identity: required in prod so a second installation never
# ships somebody else's names; dev and tests get the neutral examples below.
_PROD_REQUIRED_INSTALL = (
    "ssid",
    "radius_server_name",
    "org_name",
    "profile_id_prefix",
    "access_groups",
    "admin_groups",
)
DEV_EXAMPLES: dict[str, object] = {
    "ssid": "Example-WiFi",
    "radius_server_name": "radius.example.org",
    "org_name": "Example",
    "profile_id_prefix": "org.example.wifi",
    "access_groups": ["wifi-admin", "wifi-users", "wifi-guest"],
    "admin_groups": ["wifi-admin"],
}
DEV_EXAMPLE_GUEST_GROUPS = ["wifi-guest"]
# SHA-1 thumbprints of the public roots a Let's Encrypt RADIUS certificate chains to on Windows.
ISRG_ROOT_THUMBPRINTS = [
    "CABD2A79A1076A31F21D253635CB039D4329A5E8",  # ISRG Root X1
    "BDB1B93CD5978D45C6261455F8DB95C75AD153AF",  # ISRG Root X2
]
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)


def is_hostname(value: str) -> bool:
    """A DNS name with at least two labels (e.g. radius.example.org)."""
    return bool(_HOSTNAME_RE.fullmatch(value))


_REVERSE_DNS_RE = re.compile(r"^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
_THUMBPRINT_RE = re.compile(r"^[0-9A-F]{40}$")
_FILE_UNSAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _split(v: object) -> object:
    if isinstance(v, str):
        return [p.strip() for p in v.split(",") if p.strip()]
    return v


def _printable(name: str, value: str, max_len: int) -> None:
    if len(value) > max_len or not value.isprintable() or value != value.strip():
        raise ValueError(
            f"WIFI_{name.upper()} must be printable, without leading/trailing spaces, "
            f"at most {max_len} characters"
        )


def file_safe(value: str, fallback: str = "wifi") -> str:
    """ASCII letters, digits, dot, dash and underscore only (file names, paths, identifiers)."""
    return _FILE_UNSAFE_RE.sub("-", value).strip("-.") or fallback


_PROD_REQUIRED_PATH = (
    "issuing_cert_path",
    "issuing_key_path",
    "root_cert_path",
    "profile_signer_cert_path",
    "profile_signer_key_path",
)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="WIFI_", extra="ignore")

    # Must default to "prod": an unset env must never relax the startup checks.
    env: Literal["dev", "prod"] = "prod"
    public_url: str = ""
    database_url: str = ""
    secret_key: SecretStr = SecretStr("")
    oidc_issuer: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: SecretStr = SecretStr("")
    radius_shared_secret: SecretStr = SecretStr("")
    issuing_cert_path: str = ""
    issuing_key_path: str = ""
    root_cert_path: str = ""
    # Older issuing CA certificates (public certs only, never keys) that are still trusted:
    # shown on the CA page and counted, never used to sign. Comma-separated in the environment.
    extra_issuing_cert_paths: Annotated[list[str], NoDecode] = []
    profile_signer_cert_path: str = ""
    profile_signer_key_path: str = ""
    authentik_url: str = ""
    authentik_token: SecretStr = SecretStr("")
    omada_url: str = ""
    omada_omadac_id: str = ""
    omada_site_id: str = ""
    omada_client_id: str = ""
    omada_client_secret: SecretStr = SecretStr("")
    # Controller has a self-signed cert: deployment picks verify off or a CA file. Default verifies.
    omada_verify_tls: bool = True
    omada_ca_cert_path: str = ""
    # Admin IP column source: none, omada or unifi. Unset = omada when the Omada settings are all
    # set (backward compatibility), else none. See ip_lookup_kind.
    ip_lookup: Literal["none", "omada", "unifi"] | None = None
    # UniFi Network Integration API (UniFi OS console: https://<console>; the
    # /proxy/network/integration prefix is added unless the URL already ends in /integration).
    unifi_url: str = ""
    unifi_api_key: SecretStr = SecretStr("")
    # Site UUID, or a site name / internal reference resolved through GET /v1/sites.
    unifi_site_id: str = "default"
    unifi_verify_tls: bool = True
    unifi_ca_cert_path: str = ""
    # Sites live in the database (Admin -> Sites). This JSON file is imported once into an empty
    # table; afterwards only its ip_lookup blocks are read, by site name (docs/install.md).
    # Unset = one site called default_site, with the single-site Omada/UniFi settings above.
    sites_file: str = ""
    default_site: str = "default"
    # Comma-separated in the environment (WIFI_ALLOWED_VLANS=100,80,107).
    allowed_vlans: Annotated[list[int], NoDecode] = [100, 80, 107]
    sync_interval_s: int = 120
    # RADIUS accounting: an opaque Class token and Acct-Interim-Interval on every accept, so the
    # access point echoes the token back in its accounting packets.
    accounting: bool = True
    acct_interim_s: int = 300
    # Refresh the controller caches (Omada / UniFi clients and APs, the Configurazione controller
    # reads) in the background, so pages never wait on the controller. Off only in tests.
    controller_refresh: bool = True
    # Expiry e-mails to device owners (off unless smtp_host and smtp_from are set).
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_starttls: bool = True
    smtp_username: str = ""
    smtp_password: SecretStr = SecretStr("")
    smtp_from: str = ""
    # Days before expiry when the owner is warned (each once); plus one notice after expiry.
    expiry_notice_days: Annotated[list[int], NoDecode] = [30, 7, 1]
    # VLAN descriptions shown next to the number (WIFI_VLAN_LABELS=100=Clients,80=Ospiti,107=IoT).
    vlan_labels: Annotated[dict[int, str], NoDecode] = {}

    # ---- this installation (see docs/install.md) ----
    ssid: str = ""
    # Name in the RADIUS server's public certificate: every device bundle pins it.
    radius_server_name: str = ""
    # Optional: the RADIUS server's public certificate (PEM, leaf first) as FreeRADIUS serves it,
    # mounted read-only. Only read by the Configurazione checks (name, expiry, issuer); never a key.
    radius_server_cert_path: str = ""
    # Shown in titles, the sidebar and download file names; defaults to the SSID.
    brand_name: str = ""
    # Shown on pages ("your <org> account") and as the Apple profile organization.
    org_name: str = ""
    # Apple PayloadIdentifier prefix (reverse DNS). Changing it makes iOS install a second profile
    # instead of replacing the old one.
    profile_id_prefix: str = ""
    # Only for an installation whose Apple password profile predates UUIDs derived from the
    # identifier: "<profile UUID>,<Wi-Fi payload UUID>" of the installed profile, so a new download
    # replaces it in place. Empty (the default) derives them from the identifier.
    password_profile_uuids: Annotated[list[str], NoDecode] = []
    # authentik groups that give Wi-Fi access, in VLAN priority order (comma-separated in env).
    access_groups: Annotated[list[str], NoDecode] = []
    admin_groups: Annotated[list[str], NoDecode] = []
    # Users only in these groups get guest_max_devices unless authentik sets a cap.
    guest_groups: Annotated[list[str], NoDecode] = []
    vlan_attribute: str = "wifi_vlan"
    max_devices_attribute: str = "wifi_max_devices"
    default_max_devices: int = 10
    guest_max_devices: int = 3
    admin_cert_days: int = 365
    user_cert_days: int = 0  # 0 = until the issuing CA ends
    windows_trusted_root_thumbprints: Annotated[list[str], NoDecode] = ISRG_ROOT_THUMBPRINTS
    # it, en, or auto (browser Accept-Language, fallback en; e-mails then go out in English).
    language: Literal["it", "en", "auto"] = "auto"
    # IANA name of the zone the dates and times are shown in (pages, e-mails, day boundaries).
    timezone: str = DEFAULT_TIMEZONE

    @field_validator("access_groups", "admin_groups", "guest_groups", mode="before")
    @classmethod
    def _split_groups(cls, v):
        return _split(v)

    @field_validator("timezone")
    @classmethod
    def _known_timezone(cls, v: str) -> str:
        if v not in available_timezones():
            raise ValueError(
                f"WIFI_TIMEZONE is not an IANA time zone name (e.g. Europe/Rome): {v!r}"
            )
        return v

    @field_validator("extra_issuing_cert_paths", mode="before")
    @classmethod
    def _split_extra_issuing(cls, v):
        return _split(v)

    @field_validator("password_profile_uuids", mode="before")
    @classmethod
    def _split_password_uuids(cls, v):
        return _split(v)

    @field_validator("ip_lookup", mode="before")
    @classmethod
    def _empty_lookup_is_unset(cls, v):
        return None if isinstance(v, str) and not v.strip() else v

    @field_validator("windows_trusted_root_thumbprints", mode="before")
    @classmethod
    def _split_thumbprints(cls, v):
        v = _split(v)
        if isinstance(v, list):
            out = []
            for tp in v:
                norm = str(tp).replace(" ", "").replace(":", "").upper()
                if not _THUMBPRINT_RE.fullmatch(norm):
                    raise ValueError(
                        "WIFI_WINDOWS_TRUSTED_ROOT_THUMBPRINTS: each entry is a SHA-1 "
                        f"thumbprint (40 hex digits): {tp!r}"
                    )
                out.append(norm)
            return out
        return v

    @field_validator("acct_interim_s")
    @classmethod
    def _acct_interim_range(cls, v: int) -> int:
        if not 60 <= v <= 3600:
            raise ValueError("acct_interim_s must be between 60 and 3600 seconds")
        return v

    @field_validator("allowed_vlans", mode="before")
    @classmethod
    def _split_vlans(cls, v):
        if isinstance(v, str):
            return [int(p) for p in v.split(",") if p.strip()]
        return v

    @field_validator("expiry_notice_days", mode="before")
    @classmethod
    def _split_days(cls, v):
        if isinstance(v, str):
            return [int(p) for p in v.split(",") if p.strip()]
        return v

    @field_validator("vlan_labels", mode="before")
    @classmethod
    def _parse_vlan_labels(cls, v):
        if isinstance(v, str):
            out: dict[int, str] = {}
            for part in v.split(","):
                if not part.strip():
                    continue
                num, sep, label = part.partition("=")
                if not sep or not label.strip():
                    raise ValueError(
                        f"WIFI_VLAN_LABELS entry must be <vlan>=<description>: {part!r}"
                    )
                out[int(num.strip())] = label.strip()
            return out
        return v

    @model_validator(mode="after")
    def _prod_required(self) -> "Settings":
        if self.env != "prod":
            self._fill_dev_examples()
            self._check_install()
            return self
        missing = [f for f in _PROD_REQUIRED_STR if not getattr(self, f)]
        missing += [f for f in _PROD_REQUIRED_SECRET if not getattr(self, f).get_secret_value()]
        missing += [f for f in _PROD_REQUIRED_PATH if not getattr(self, f)]
        missing += [f for f in _PROD_REQUIRED_INSTALL if not getattr(self, f)]
        if missing:
            names = ", ".join(f"WIFI_{m.upper()}" for m in missing)
            raise ValueError(f"missing required settings in prod: {names}")
        if len(self.secret_key.get_secret_value()) < MIN_PROD_SECRET:
            raise ValueError(f"WIFI_SECRET_KEY must be at least {MIN_PROD_SECRET} characters")
        self._check_install()
        return self

    def _fill_dev_examples(self) -> None:
        if not self.access_groups and not self.guest_groups:
            self.guest_groups = list(DEV_EXAMPLE_GUEST_GROUPS)
        for name, example in DEV_EXAMPLES.items():
            if not getattr(self, name):
                setattr(self, name, list(example) if isinstance(example, list) else example)

    def _check_install(self) -> None:
        """The installation values end up in profiles, scripts and shell commands: refuse the
        malformed ones at startup (each sink still quotes what it embeds)."""
        if not self.brand_name:
            self.brand_name = self.ssid
        if not 1 <= len(self.ssid.encode("utf-8")) <= 32:
            raise ValueError("WIFI_SSID must be 1-32 bytes (UTF-8)")
        _printable("ssid", self.ssid, 32)
        _printable("brand_name", self.brand_name, 64)
        _printable("org_name", self.org_name, 128)
        if not _HOSTNAME_RE.fullmatch(self.radius_server_name):
            raise ValueError("WIFI_RADIUS_SERVER_NAME must be a DNS name (e.g. radius.example.org)")
        if not _REVERSE_DNS_RE.fullmatch(self.profile_id_prefix):
            raise ValueError("WIFI_PROFILE_ID_PREFIX must be reverse DNS (e.g. org.example.wifi)")
        if self.password_profile_uuids:
            try:
                pinned = [str(uuid.UUID(u)).upper() for u in self.password_profile_uuids]
            except ValueError:
                pinned = []
            if len(pinned) != 2:
                raise ValueError(
                    "WIFI_PASSWORD_PROFILE_UUIDS must be two UUIDs: <profile>,<Wi-Fi payload>"
                )
            self.password_profile_uuids = pinned
        for g in self.access_groups:
            _printable("access_groups", g, 255)
        if len(set(self.access_groups)) != len(self.access_groups):
            raise ValueError("WIFI_ACCESS_GROUPS lists a group twice")
        for name in ("admin_groups", "guest_groups"):
            extra = [g for g in getattr(self, name) if g not in self.access_groups]
            if extra:
                raise ValueError(
                    f"WIFI_{name.upper()} must be a subset of WIFI_ACCESS_GROUPS: {extra}"
                )
        if set(self.admin_groups) & set(self.guest_groups):
            raise ValueError("a group cannot be in both WIFI_ADMIN_GROUPS and WIFI_GUEST_GROUPS")
        for name in ("vlan_attribute", "max_devices_attribute"):
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", getattr(self, name)):
                raise ValueError(f"WIFI_{name.upper()} must be a plain attribute name")
        if self.default_max_devices < 0 or self.guest_max_devices < 0:
            raise ValueError("WIFI_DEFAULT_MAX_DEVICES / WIFI_GUEST_MAX_DEVICES must be >= 0")
        if self.admin_cert_days < 1 or self.user_cert_days < 0:
            raise ValueError("WIFI_ADMIN_CERT_DAYS must be >= 1 and WIFI_USER_CERT_DAYS >= 0")
        kind = self.ip_lookup_kind
        if kind == "unifi" and not (self.unifi_url and self.unifi_api_key.get_secret_value()):
            raise ValueError("WIFI_IP_LOOKUP=unifi needs WIFI_UNIFI_URL and WIFI_UNIFI_API_KEY")
        if kind == "omada" and not self.omada_configured:
            raise ValueError(
                "WIFI_IP_LOOKUP=omada needs WIFI_OMADA_URL, WIFI_OMADA_OMADAC_ID, "
                "WIFI_OMADA_SITE_ID, WIFI_OMADA_CLIENT_ID and WIFI_OMADA_CLIENT_SECRET"
            )
        if not self.windows_trusted_root_thumbprints:
            raise ValueError("WIFI_WINDOWS_TRUSTED_ROOT_THUMBPRINTS must list at least one root")

    # ---- derived values ----

    @property
    def omada_configured(self) -> bool:
        return bool(
            self.omada_url
            and self.omada_omadac_id
            and self.omada_site_id
            and self.omada_client_id
            and self.omada_client_secret.get_secret_value()
        )

    @property
    def ip_lookup_kind(self) -> Literal["none", "omada", "unifi"]:
        if self.ip_lookup is not None:
            return self.ip_lookup
        return "omada" if self.omada_configured else "none"

    @property
    def groups(self) -> GroupPolicy:
        return GroupPolicy.from_settings(self)

    @property
    def file_stem(self) -> str:
        """Brand as a file name ("Sample-ID" -> "Sample-ID"), for downloads."""
        return file_safe(self.brand_name)

    @property
    def slug(self) -> str:
        """Lower-case brand for paths ("sample-id": ~/.config/sample-id, sample-id.p12)."""
        return self.file_stem.lower()

    @property
    def profile_id_root(self) -> str:
        """Apple PayloadIdentifier root: prefix + lower-case SSID
        ("com.sample.wifi" + "Sample-ID" -> "com.sample.wifi.sample-id")."""
        return f"{self.profile_id_prefix}.{file_safe(self.ssid).lower()}"


@lru_cache
def get_settings() -> Settings:
    return Settings()
