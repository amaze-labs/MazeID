"""ORM models. Device private keys / PKCS#12 are never stored: no column holds key material."""

import enum
import re
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    MetaData,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy import Enum as SAEnum
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


def _utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)


_TZ = DateTime(timezone=True)


class Platform(enum.StrEnum):
    apple = "apple"
    android = "android"
    windows = "windows"
    linux = "linux"


class AuthResult(enum.StrEnum):
    accept = "accept"
    reject = "reject"


UNLIMITED = -1  # users.max_devices for wifi_max_devices "unlimited": no device cap


class User(Base):
    __tablename__ = "users"

    @property
    def first_name(self) -> str:
        """First word of the full name, else the username before "." or "@", capitalised."""
        full = (self.display_name or "").strip()
        if full:
            return full.split()[0]
        base = re.split(r"[.@_]", self.username or "", maxsplit=1)[0]
        return base[:1].upper() + base[1:] if base else ""

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, default=uuid.uuid4, server_default=func.gen_random_uuid()
    )
    sub: Mapped[str] = mapped_column(String(255), unique=True)
    username: Mapped[str] = mapped_column(String(255), unique=True)
    email: Mapped[str | None] = mapped_column(String(320))
    # Full name from authentik ("name" claim / API field), only for friendly text ("di Mario").
    display_name: Mapped[str | None] = mapped_column(String(255))
    # Avatar URL from the identity provider (https, allow-listed hosts only); fetched and served by
    # the portal at /avatar/u/<username>, never loaded by the browser from the provider.
    avatar_url: Mapped[str | None] = mapped_column(Text)
    is_active: Mapped[bool] = mapped_column(default=True, server_default=text("true"))
    groups: Mapped[list[str]] = mapped_column(
        JSONB, default=list, server_default=text("'[]'::jsonb")
    )
    group_vlan: Mapped[int | None] = mapped_column(Integer)
    # Resolved cap from authentik; None = not yet synced -> default applies;
    # -1 (UNLIMITED) = no cap.
    max_devices: Mapped[int | None] = mapped_column(Integer)
    last_sync_ok_at: Mapped[datetime | None] = mapped_column(_TZ)
    # Sites this user may use; None = all sites.
    allowed_sites: Mapped[list[str] | None] = mapped_column(JSONB)
    # The person's own interface and mail language ("it"/"en"); None = the installation default.
    language: Mapped[str | None] = mapped_column(String(8))
    # Per-site VLAN from the user's groups: {site: vlan}.
    site_vlans: Mapped[dict[str, int]] = mapped_column(
        JSONB, default=dict, server_default=text("'{}'::jsonb")
    )

    devices: Mapped[list["Device"]] = relationship(
        back_populates="owner", foreign_keys="Device.owner_id"
    )


class ProfileVersion(Base):
    """One saved version of the profile settings. Version 1 is the seed (WPA3), written by the
    migration (and by the test schema setup); later versions are appended by profile_store."""

    __tablename__ = "profile_versions"

    version: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    security: Mapped[str] = mapped_column(String(16))
    # Hidden SSID: profiles join a network that does not broadcast its name.
    hidden: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    # "device" (the device picks its private address) or "fixed" (one address that never changes).
    mac_mode: Mapped[str] = mapped_column(String(16), default="device", server_default="device")
    # The RADIUS server name profiles trust; "" = WIFI_RADIUS_SERVER_NAME (the seed version).
    server_name: Mapped[str] = mapped_column(String(253), default="", server_default="")
    created_at: Mapped[datetime] = mapped_column(_TZ, default=_utcnow, server_default=func.now())
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    # Until when devices on an OLDER version still connect after this version was saved.
    older_valid_until: Mapped[datetime | None] = mapped_column(_TZ)


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, default=uuid.uuid4, server_default=func.gen_random_uuid()
    )
    owner_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), index=True)
    name: Mapped[str] = mapped_column(String(40))
    platform: Mapped[Platform] = mapped_column(SAEnum(Platform, name="platform"))
    serial: Mapped[str] = mapped_column(String(64), unique=True)  # lowercase hex, no colons
    cert_cn: Mapped[str] = mapped_column(String(64), unique=True)
    not_after: Mapped[datetime] = mapped_column(_TZ)
    created_at: Mapped[datetime] = mapped_column(_TZ, default=_utcnow, server_default=func.now())
    revoked_at: Mapped[datetime | None] = mapped_column(_TZ)
    revoked_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    vlan_override: Mapped[int | None] = mapped_column(Integer)
    last_seen_at: Mapped[datetime | None] = mapped_column(_TZ)
    last_mac: Mapped[str | None] = mapped_column(String(32))
    last_ap: Mapped[str | None] = mapped_column(String(64))
    last_site: Mapped[str | None] = mapped_column(String(32))
    # Sites this device may use; None = all sites.
    allowed_sites: Mapped[list[str] | None] = mapped_column(JSONB)
    # Hidden from the admin list (revoked or expired devices only); the row stays so a revoked
    # certificate's join attempts are still recognised.
    archived_at: Mapped[datetime | None] = mapped_column(_TZ)
    # Renewal without downtime: on the OLD device, the id of its replacement and the end of the
    # grace (the old certificate stays valid until the new one joins, at most until then).
    replaced_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("devices.id"), index=True)
    grace_until: Mapped[datetime | None] = mapped_column(_TZ)
    # SHA-256 (hex) of the issuing CA certificate that signed this device's certificate; NULL on
    # rows from before it was recorded (unknown issuer; the startup backfill fills them when no
    # extra issuing CA is configured).
    issuer_fingerprint: Mapped[str | None] = mapped_column(String(64))
    # The profile-settings version this device's profile was built from.
    profile_version: Mapped[int] = mapped_column(
        ForeignKey("profile_versions.version"), default=1, server_default=text("1")
    )

    owner: Mapped[User] = relationship(back_populates="devices", foreign_keys=[owner_id])

    def is_active(self, now: datetime) -> bool:
        return self.revoked_at is None and now < self.not_after


class AuthEvent(Base):
    __tablename__ = "auth_events"
    __table_args__ = (
        Index("ix_auth_events_device_id_at", "device_id", text("at DESC")),
        Index("ix_auth_events_at", "at"),
        Index("ix_auth_events_serial_at", "serial", text("at DESC")),
        Index("ix_auth_events_class_token", "class_token"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    at: Mapped[datetime] = mapped_column(_TZ, default=_utcnow, server_default=func.now())
    serial: Mapped[str] = mapped_column(String(64))
    device_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("devices.id"))
    mac: Mapped[str | None] = mapped_column(String(32))
    called_station: Mapped[str | None] = mapped_column(String(64))
    nas_ip: Mapped[str | None] = mapped_column(String(64))
    result: Mapped[AuthResult] = mapped_column(SAEnum(AuthResult, name="auth_result"))
    reason: Mapped[str | None] = mapped_column(Text)
    vlan: Mapped[int | None] = mapped_column(Integer)
    site: Mapped[str | None] = mapped_column(String(32))
    # Portal time from the request's arrival to just before the commit, in milliseconds.
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    portal_instance: Mapped[str | None] = mapped_column(String(64))  # the pod's host name
    # Optional fields FreeRADIUS may send (NULL when it does not): text only, clipped.
    server: Mapped[str | None] = mapped_column(String(64))
    tls_version: Mapped[str | None] = mapped_column(String(16))
    tls_cipher: Mapped[str | None] = mapped_column(String(64))
    cert_issuer: Mapped[str | None] = mapped_column(String(255))
    started_at: Mapped[datetime | None] = mapped_column(_TZ)
    # Decision trace (radius.decide_with_trace) and the reply sent; NULL on rows from before 0013.
    trace: Mapped[list[dict[str, Any]] | None] = mapped_column(JSONB(none_as_null=True))
    reply: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))
    class_token: Mapped[str | None] = mapped_column(String(40))


class RadiusBadSecret(Base):
    """A call to /radius/authorize with a wrong or missing shared secret. Never the secret."""

    __tablename__ = "radius_bad_secret"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    at: Mapped[datetime] = mapped_column(
        _TZ, default=_utcnow, server_default=func.now(), index=True
    )
    source_ip: Mapped[str | None] = mapped_column(String(64))
    server: Mapped[str | None] = mapped_column(String(64))


class RadiusReject(Base):
    """A reject FreeRADIUS decided itself (TLS, timeout, portal unreachable), counted per window."""

    __tablename__ = "radius_rejects"
    __table_args__ = (
        Index(
            "uq_radius_rejects_window",
            "window_start",
            "mac",
            "user_name",
            "kind",
            "site",
            unique=True,
            postgresql_nulls_not_distinct=True,
        ),
        Index(
            "ix_radius_rejects_claimed_device_id_last_at", "claimed_device_id", text("last_at DESC")
        ),
        Index("ix_radius_rejects_last_at", "last_at"),
        Index("ix_radius_rejects_mac", "mac"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    window_start: Mapped[datetime] = mapped_column(_TZ)
    first_at: Mapped[datetime | None] = mapped_column(_TZ)
    last_at: Mapped[datetime | None] = mapped_column(_TZ)
    count: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    mac: Mapped[str | None] = mapped_column(String(32))
    user_name: Mapped[str | None] = mapped_column(String(128))
    claimed_device_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("devices.id", ondelete="SET NULL")
    )
    cert_serial: Mapped[str | None] = mapped_column(String(64))
    cert_issuer: Mapped[str | None] = mapped_column(String(255))
    kind: Mapped[str] = mapped_column(String(32))
    failure: Mapped[str | None] = mapped_column(String(255))
    called_station: Mapped[str | None] = mapped_column(String(64))
    nas_ip: Mapped[str | None] = mapped_column(String(64))
    nas_id: Mapped[str | None] = mapped_column(String(64))
    site: Mapped[str | None] = mapped_column(String(32))
    server: Mapped[str | None] = mapped_column(String(64))


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    at: Mapped[datetime] = mapped_column(_TZ, default=_utcnow, server_default=func.now())
    actor_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    action: Mapped[str] = mapped_column(String(64))
    target: Mapped[str] = mapped_column(String(255))
    detail: Mapped[dict[str, Any]] = mapped_column(
        JSONB, default=dict, server_default=text("'{}'::jsonb")
    )


class AppSetting(Base):
    """Installation-wide settings an admin changes in the portal (today: `default_language`)."""

    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text)
    updated_at: Mapped[datetime] = mapped_column(_TZ, default=_utcnow, server_default=func.now())
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))


class DeviceNotice(Base):
    """One row per e-mail notice sent about a device (kind e.g. "expiry-7", "expired").

    The unique (device_id, kind) row is claimed BEFORE sending, so two replicas never mail twice;
    a failed send deletes its claim and the next cycle retries.
    """

    __tablename__ = "device_notices"
    __table_args__ = (UniqueConstraint("device_id", "kind"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("devices.id"), index=True)
    kind: Mapped[str] = mapped_column(String(32))
    sent_at: Mapped[datetime] = mapped_column(_TZ, default=_utcnow, server_default=func.now())


class DeviceSiteVlan(Base):
    """Per-site VLAN override for a device (the site-less `Device.vlan_override` stays as is)."""

    __tablename__ = "device_site_vlans"
    __table_args__ = (UniqueConstraint("device_id", "site"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("devices.id"), index=True)
    site: Mapped[str] = mapped_column(String(32))
    vlan: Mapped[int] = mapped_column(Integer)


class SiteRow(Base):
    """A Wi-Fi site managed in the admin UI. Never deleted, only disabled."""

    __tablename__ = "sites"
    __table_args__ = (
        Index(
            "uq_sites_one_default",
            "is_default",
            unique=True,
            postgresql_where=text("is_default AND enabled"),
        ),
    )

    name: Mapped[str] = mapped_column(String(32), primary_key=True)
    display: Mapped[str] = mapped_column(String(64))
    nas_subnets: Mapped[list[str]] = mapped_column(
        JSONB, default=list, server_default=text("'[]'::jsonb")
    )
    is_default: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    enabled: Mapped[bool] = mapped_column(default=True, server_default=text("true"))
    position: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(_TZ, default=_utcnow, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(_TZ, default=_utcnow, server_default=func.now())


class SitesVersion(Base):
    """Single row (id=1): bumped on every site write so RADIUS pods notice changes."""

    __tablename__ = "sites_version"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    version: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))


class InstallLink(Base):
    """A one-time link to add a device from another device (it carries no certificate).

    Only the SHA-256 of the token is stored: the token itself exists in the creator's page and in
    the message they send. The certificate is created at redemption, on the device that opens it.
    `platform` None = detected from the redeeming browser.
    """

    __tablename__ = "install_links"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, default=uuid.uuid4, server_default=func.gen_random_uuid()
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)  # lowercase hex SHA-256
    owner_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), index=True)
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    name: Mapped[str] = mapped_column(String(40))
    platform: Mapped[Platform | None] = mapped_column(
        SAEnum(Platform, name="platform", create_type=False)
    )
    created_at: Mapped[datetime] = mapped_column(_TZ, default=_utcnow, server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(_TZ)
    used_at: Mapped[datetime | None] = mapped_column(_TZ)
    used_device_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("devices.id"))
    revoked_at: Mapped[datetime | None] = mapped_column(_TZ)
    # A renewal link: redeeming it renews this device (same name, VLANs, sites) instead of adding
    # a new one. None = an ordinary link.
    renew_device_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("devices.id"))

    def is_pending(self, now: datetime) -> bool:
        return self.used_at is None and self.revoked_at is None and now < self.expires_at


class WifiGroup(Base):
    """What the identity provider says about one Wi-Fi access group, as of the last group sync.

    Shown on the Network access page only; nothing reads it to decide access. `attributes` holds
    only the Wi-Fi keys (VLAN, per-site VLAN, device cap, sites), never the group's other data.
    """

    __tablename__ = "wifi_groups"

    name: Mapped[str] = mapped_column(String(255), primary_key=True)
    found: Mapped[bool] = mapped_column(default=True, server_default=text("true"))
    attributes: Mapped[dict[str, Any]] = mapped_column(
        JSONB, default=dict, server_default=text("'{}'::jsonb")
    )
    synced_at: Mapped[datetime] = mapped_column(_TZ, default=_utcnow, server_default=func.now())


class ProfileDownload(Base):
    """A device bundle (Apple profile, Windows script) waiting to be fetched with GET.

    Browsers that hand downloads to their own download manager (Chrome, Firefox, Edge on iOS) fetch
    the file again with GET, so a bundle that only exists as a POST response cannot be installed.
    The POST that creates the certificate stores the bundle here, encrypted with a key derived from
    a random token that is never stored (only its SHA-256 is the id), and redirects to
    /download/<token>/<filename>. Rows live a few minutes and serve a few GETs."""

    __tablename__ = "profile_downloads"

    id: Mapped[str] = mapped_column(
        String(64), primary_key=True
    )  # lowercase hex SHA-256 of the token
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    filename: Mapped[str] = mapped_column(String(128))
    media_type: Mapped[str] = mapped_column(String(64))
    nonce: Mapped[bytes] = mapped_column(LargeBinary)
    data: Mapped[bytes] = mapped_column(LargeBinary)
    uses: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    expires_at: Mapped[datetime] = mapped_column(_TZ, index=True)


class WifiAp(Base):
    """An access point learned from RADIUS (keyed by NAS-Identifier, else NAS-IP-Address)."""

    __tablename__ = "wifi_aps"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    nas_key: Mapped[str] = mapped_column(String(64), unique=True)
    nas_ip: Mapped[str | None] = mapped_column(String(64))
    nas_id: Mapped[str | None] = mapped_column(String(64))
    bssids: Mapped[list[str]] = mapped_column(
        JSONB, default=list, server_default=text("'[]'::jsonb")
    )
    site: Mapped[str | None] = mapped_column(String(32))
    name: Mapped[str | None] = mapped_column(String(64))  # set by an admin
    first_seen: Mapped[datetime] = mapped_column(_TZ)
    last_seen: Mapped[datetime] = mapped_column(_TZ)
    last_acct_at: Mapped[datetime | None] = mapped_column(_TZ)
    interim_s: Mapped[int | None] = mapped_column(Integer)  # learned Interim-Update interval


class WifiSession(Base):
    """A Wi-Fi session built from RADIUS accounting Start/Interim/Stop."""

    __tablename__ = "wifi_sessions"
    __table_args__ = (
        UniqueConstraint("nas_key", "session_id", name="uq_wifi_sessions_nas_key_session_id"),
        Index(
            "ix_wifi_sessions_device_id_last_update_at", "device_id", text("last_update_at DESC")
        ),
        Index("ix_wifi_sessions_mac", "mac"),
        Index("ix_wifi_sessions_open", "stopped_at", postgresql_where=text("stopped_at IS NULL")),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    nas_key: Mapped[str] = mapped_column(String(64))
    session_id: Mapped[str] = mapped_column(String(64))
    device_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("devices.id", ondelete="SET NULL")
    )
    bound_by: Mapped[str | None] = mapped_column(String(8))  # "class" | "mac"
    user_name: Mapped[str | None] = mapped_column(String(128))
    mac: Mapped[str | None] = mapped_column(String(32))
    site: Mapped[str | None] = mapped_column(String(32))
    ap_id: Mapped[int | None] = mapped_column(ForeignKey("wifi_aps.id", ondelete="SET NULL"))
    called_station: Mapped[str | None] = mapped_column(String(64))
    framed_ip: Mapped[str | None] = mapped_column(String(64))
    started_at: Mapped[datetime | None] = mapped_column(_TZ)
    last_update_at: Mapped[datetime] = mapped_column(_TZ)
    stopped_at: Mapped[datetime | None] = mapped_column(_TZ)
    terminate_cause: Mapped[str | None] = mapped_column(String(32))
    octets_in: Mapped[int | None] = mapped_column(BigInteger)
    octets_out: Mapped[int | None] = mapped_column(BigInteger)
    session_time: Mapped[int | None] = mapped_column(Integer)
