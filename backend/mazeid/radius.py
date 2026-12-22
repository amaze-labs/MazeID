"""POST /radius/authorize: FreeRADIUS (rlm_rest, EAP-TLS post-auth) asks on every join whether the
certificate may connect and on which VLAN. This is the revocation gate, so it fails closed: only a
fully committed accept answers 200; any other outcome (bad secret, bad body, reject, internal error)
is a non-200, which FreeRADIUS turns into Access-Reject. Contract fixed in radius-dev; the
200 carries the three reply:Tunnel-* attributes plus reply:Session-Timeout, all strings.

Authentication is the shared secret header only: no login session, no CSRF, no cookies.
"""

import asyncio
import base64
import hmac
import json
import logging
import math
import re
import secrets
import socket
import time
import unicodedata
from collections import OrderedDict, deque
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, TypedDict

from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, ValidationError, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.auth.roles import GroupPolicy
from mazeid.config import Settings
from mazeid.db import get_session
from mazeid.metrics import (
    DEVICE_EVENTS,
    PREREJECTS,
    RADIUS_DURATION,
    RADIUS_ERRORS,
    RADIUS_REQUESTS,
)
from mazeid.models import AuthEvent, AuthResult, Device, DeviceSiteVlan, RadiusBadSecret, User
from mazeid.pki import serial_to_hex
from mazeid.radius_kinds import REJECT_KINDS
from mazeid.services.devices import revoke_predecessors
from mazeid.services.omada_types import normalize_mac
from mazeid.services.profile_store import load_versions, profile_state
from mazeid.sites import Site, SiteError, resolve_site

log = logging.getLogger(__name__)


def new_class_token() -> str:
    """Opaque RADIUS Class value (33 chars, fits AuthEvent.class_token String(40))."""
    return "mazeid:" + base64.b32encode(secrets.token_bytes(16)).decode().rstrip("=").lower()


router = APIRouter()

SECRET_HEADER = "X-Radius-Secret"
# A user whose last successful authentik sync is older than this is treated as inactive.
STALE_SYNC_AFTER = timedelta(hours=24)
# Session-Timeout on every accept (string, like the other reply attributes): see the 200 reply.
SESSION_TIMEOUT_S = "3600"
MAX_SERIAL_LEN = 64  # Device.serial / AuthEvent.serial column width
_HEX = re.compile(r"[0-9a-f]+")
# Column widths of the free-form fields recorded from the request.
_MAC_LEN = 32
_STATION_LEN = 64
_NAS_LEN = 64
# Optional fields FreeRADIUS may send (AuthEvent columns of the same width).
_SERVER_LEN = 64
_TLS_VERSION_LEN = 16
_TLS_CIPHER_LEN = 64
_CERT_ISSUER_LEN = 255
_INSTANCE_LEN = 64
_SOURCE_IP_LEN = 64
# started_at further than this from the portal clock is ignored (clock skew, garbage).
STARTED_AT_WINDOW_S = 60.0
_EPOCH = re.compile(r"[0-9]{1,12}(?:\.[0-9]{1,9})?")
# Bad-secret records: the largest body read (only for `server`; a larger one is not read at all
# past this size), the in-process throttle (one row per source IP per window, at most
# BAD_SECRET_GLOBAL_MAX rows per window in all, BAD_SECRET_MAX_IPS sources remembered) and the
# bound on the whole side record, so the 401 never waits on a slow DB or a slow sender.
_BAD_SECRET_BODY_MAX = 65536
BAD_SECRET_WINDOW_S = 60.0
BAD_SECRET_GLOBAL_MAX = 10
BAD_SECRET_MAX_IPS = 1024
BAD_SECRET_TIMEOUT_S = 0.5
# Unicode categories never stored from a request: controls (C0, DEL, C1), lone surrogates and
# unassigned code points. NUL in particular would make Postgres refuse the row.
_DROP_CATEGORIES = {"Cc", "Cs", "Cn"}

REASONS = (
    "unknown_serial",
    "revoked",
    "expired",
    "user_inactive",
    "no_wifi_group",
    "stale_sync",
    "site_not_allowed",
    "no_vlan",
    "profile_outdated",
)
UNKNOWN_SITE_LABEL = "unknown"  # metric site label when no site was resolved (errors)


def precreate_series(sites: tuple[Site, ...]) -> None:
    """Every series exists from the start (see mazeid.metrics): accept and reject per
    configured site, errors under the "unknown" site (no site is resolved for them)."""
    for site in sites:
        RADIUS_REQUESTS.labels("accept", "none", site.name)
        for reason in REASONS:
            RADIUS_REQUESTS.labels("reject", reason, site.name)
    for kind in REJECT_KINDS:
        PREREJECTS.labels(kind, UNKNOWN_SITE_LABEL)
        for site in sites:
            PREREJECTS.labels(kind, site.name)


@dataclass(frozen=True)
class Decision:
    accept: bool
    vlan: int | None
    reason: str | None


class TraceStep(TypedDict):
    """One check of decide_with_trace. `check` is the reason code the check rejects with; `ok` is
    True (passed), False (the rejecting check) or None (not evaluated, detail {"skipped": true}).
    """

    check: str
    ok: bool | None
    detail: dict[str, Any]


# The checks in decide()'s order (not REASONS' order: profile_outdated comes after expired).
TRACE_CHECKS = (
    "unknown_serial",
    "revoked",
    "expired",
    "profile_outdated",
    "user_inactive",
    "no_wifi_group",
    "stale_sync",
    "site_not_allowed",
    "no_vlan",
)


def _reject(reason: str) -> Decision:
    return Decision(accept=False, vlan=None, reason=reason)


def _site_allowed(allowed: list[str] | None, site: str) -> bool:
    return allowed is None or site in allowed


def decide(
    device: Device | None,
    user: User | None,
    now: datetime,
    groups: GroupPolicy,
    site: str,
    device_site_vlans: dict[str, int],
    *,
    multisite: bool = True,
    profile_outdated: bool = False,
) -> Decision:
    """Pure decision, checks in fixed order (the first failing one is the reason).

    `multisite` is False while fewer than two sites are enabled: the device's site restriction is
    then ignored, as the sync ignores the user's (the admin cannot edit it with a single site)."""
    if device is None or user is None:
        return _reject("unknown_serial")
    if device.revoked_at is not None:
        return _reject("revoked")
    # A device being replaced (renewed) is valid only during its grace. The background job revokes
    # it afterwards; until it does, fail closed here.
    if device.replaced_by_id is not None and (
        device.grace_until is None or now >= device.grace_until
    ):
        return _reject("revoked")
    if now >= device.not_after:  # same boundary as Device.is_active
        return _reject("expired")
    if profile_outdated:  # settings changed and the deadline to reinstall the profile has passed
        return _reject("profile_outdated")
    if not user.is_active:
        return _reject("user_inactive")
    if not groups.wifi_groups(user.groups or []):
        return _reject("no_wifi_group")
    if user.last_sync_ok_at is None or now - user.last_sync_ok_at > STALE_SYNC_AFTER:
        return _reject("stale_sync")
    device_sites = device.allowed_sites if multisite else None
    if not _site_allowed(user.allowed_sites, site) or not _site_allowed(device_sites, site):
        return _reject("site_not_allowed")
    vlan, _ = _pick_vlan(device, user, site, device_site_vlans)
    if vlan is None or not 1 <= vlan <= 4094:
        return _reject("no_vlan")
    return Decision(accept=True, vlan=vlan, reason=None)


def _pick_vlan(
    device: Device, user: User, site: str, device_site_vlans: dict[str, int]
) -> tuple[int | None, str | None]:
    """(VLAN, where it came from). Precedence: the device's per-site VLAN, its site-less override,
    the user's per-site VLAN from the groups, then the user's site-less group VLAN."""
    candidates = (
        ("device_site", device_site_vlans.get(site)),
        ("device", device.vlan_override),
        ("user_site", (user.site_vlans or {}).get(site)),
        ("group", user.group_vlan),
    )
    for source, vlan in candidates:
        if vlan is not None:
            return vlan, source
    return None, None


def decide_with_trace(
    device: Device | None,
    user: User | None,
    now: datetime,
    groups: GroupPolicy,
    site: str,
    device_site_vlans: dict[str, int],
    *,
    multisite: bool = True,
    profile_outdated: bool = False,
) -> tuple[Decision, list[TraceStep] | None]:
    """decide()'s Decision plus the checks evaluated, for the event inspector.

    The Decision always comes from decide() itself, so it is the authority and the trace can never
    change an answer; the trace is None when building it failed (logged by type name only)."""
    decision = decide(
        device,
        user,
        now,
        groups,
        site,
        device_site_vlans,
        multisite=multisite,
        profile_outdated=profile_outdated,
    )
    try:
        trace: list[TraceStep] | None = _trace(
            device,
            user,
            now,
            groups,
            site,
            device_site_vlans,
            multisite=multisite,
            profile_outdated=profile_outdated,
        )
    except Exception as exc:
        log.error("radius trace failed: %s", type(exc).__name__)
        trace = None
    return decision, trace


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _trace(
    device: Device | None,
    user: User | None,
    now: datetime,
    groups: GroupPolicy,
    site: str,
    device_site_vlans: dict[str, int],
    *,
    multisite: bool,
    profile_outdated: bool,
) -> list[TraceStep]:
    """The checks of decide() in its order, up to the first failing one; the rest are skipped.
    Details are JSON-native values only (str, int, bool, None, lists of str)."""

    def checks() -> Iterator[tuple[str, bool, dict[str, Any]]]:
        yield "unknown_serial", device is not None and user is not None, {}
        if device is None or user is None:
            return
        superseded = device.replaced_by_id is not None
        grace_over = superseded and (device.grace_until is None or now >= device.grace_until)
        yield (
            "revoked",
            device.revoked_at is None and not grace_over,
            {
                "revoked_at": _iso(device.revoked_at),
                "superseded": superseded,
                "grace_until": _iso(device.grace_until),
            },
        )
        yield "expired", now < device.not_after, {"not_after": _iso(device.not_after)}
        yield (
            "profile_outdated",
            not profile_outdated,
            {"profile_version": device.profile_version},
        )
        yield "user_inactive", bool(user.is_active), {}
        wifi = sorted(groups.wifi_groups(user.groups or []))
        yield "no_wifi_group", bool(wifi), {"groups": wifi}
        synced = user.last_sync_ok_at
        yield (
            "stale_sync",
            synced is not None and now - synced <= STALE_SYNC_AFTER,
            {"last_sync_ok_at": _iso(synced)},
        )
        device_sites = device.allowed_sites if multisite else None
        yield (
            "site_not_allowed",
            _site_allowed(user.allowed_sites, site) and _site_allowed(device_sites, site),
            {"site": site, "multisite": multisite},
        )
        vlan, source = _pick_vlan(device, user, site, device_site_vlans)
        yield (
            "no_vlan",
            vlan is not None and 1 <= vlan <= 4094,
            {"vlan": vlan, "source": source},
        )

    steps: list[TraceStep] = []
    for check, ok, detail in checks():
        steps.append({"check": check, "ok": ok, "detail": detail})
        if not ok:
            break
    for check in TRACE_CHECKS[len(steps) :]:
        steps.append({"check": check, "ok": None, "detail": {"skipped": True}})
    return steps


def normalize_serial(raw: str) -> str | None:
    """Serial in the stored form (pki.serial_to_hex), or None if it is not a plausible serial.

    Accepts what FreeRADIUS sends (lower-case hex, no colons) and the usual human forms
    ("0A:1B:...", "0x0a1b..."); leading zero bytes/nibbles are canonicalised through the integer.
    """
    s = raw.strip().lower().replace(":", "")
    if s.startswith("0x"):
        s = s[2:]
    if not s or len(s) > MAX_SERIAL_LEN or not _HEX.fullmatch(s):
        return None
    value = int(s, 16)
    if value == 0:
        return None
    return serial_to_hex(value)


class AuthorizeRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="ignore")

    serial: str
    cn: str
    mac: str = ""
    called_station: str = ""
    nas_ip: str = ""
    site: str = ""  # empty = the first configured site
    # Optional, sent only by FreeRADIUS configs that know them (stored as text, clipped).
    server: str = ""
    tls_version: str = ""
    tls_cipher: str = ""
    cert_issuer: str = ""
    started_at: str = ""  # epoch seconds, optional fraction

    @field_validator("server", "tls_version", "tls_cipher", "cert_issuer", mode="before")
    @classmethod
    def _optional_text(cls, value: object) -> str:
        """A non-string optional field is ignored, never a 400: it must not refuse a join."""
        return value if isinstance(value, str) else ""

    @field_validator("started_at", mode="before")
    @classmethod
    def _optional_epoch(cls, value: object) -> str:
        """A string or a JSON number (not a bool); anything else is ignored, never a 400. The
        window check is parse_started_at's, for both forms."""
        if isinstance(value, str):
            return value
        if isinstance(value, int | float) and not isinstance(value, bool):
            return str(value)
        return ""


def _clip(value: str, size: int) -> str | None:
    value = value.strip()
    return value[:size] if value else None


def _clean(value: str, size: int) -> str | None:
    """Free text from the request as stored: control characters, lone surrogates and unassigned
    code points dropped, trimmed, clipped; None when nothing is left. Markup stays as text (the
    pages escape it)."""
    kept = "".join(ch for ch in value if unicodedata.category(ch) not in _DROP_CATEGORIES)
    return _clip(kept, size)


def parse_started_at(raw: str, now: float) -> datetime | None:
    """FreeRADIUS's request start (epoch seconds, optional fraction) or None when it is absent,
    not plain digits, or more than STARTED_AT_WINDOW_S away from `now`. Never raises."""
    try:
        raw = raw.strip()
        if not _EPOCH.fullmatch(raw):
            return None
        value = float(raw)
        if not math.isfinite(value) or abs(value - now) > STARTED_AT_WINDOW_S:
            return None
        return datetime.fromtimestamp(value, UTC)
    except Exception:
        return None


PORTAL_INSTANCE = _clean(socket.gethostname(), _INSTANCE_LEN)  # this pod, once at import


def _secret_ok(request: Request, settings: Settings) -> bool:
    expected = settings.radius_shared_secret.get_secret_value()
    if not expected:  # unconfigured secret never authenticates anything
        return False
    presented = request.headers.get(SECRET_HEADER)
    if presented is None:
        return False
    return hmac.compare_digest(presented.encode(), expected.encode())


def _json(code: int, reason: str) -> JSONResponse:
    return JSONResponse({"reason": reason}, status_code=code)


def metric_labels(resp: JSONResponse) -> tuple[str, str]:
    """(result, reason) for mazeid_radius_requests_total. Only the fixed reason sets reach a
    label ("other" otherwise), never anything taken from the request."""
    if resp.status_code == 200:
        return "accept", "none"
    try:
        reason = json.loads(bytes(resp.body)).get("reason")
    except (ValueError, AttributeError):
        reason = None
    if resp.status_code == 403:
        return "reject", reason if reason in REASONS else "other"
    return "error", reason if reason in RADIUS_ERRORS else "other"


def _site_label(resp: JSONResponse, site: str | None) -> str:
    """Metric site label: the resolved site on accept/reject, "unknown" for everything else."""
    return site if site is not None and resp.status_code in (200, 403) else UNKNOWN_SITE_LABEL


@router.post("/radius/authorize", include_in_schema=False)
async def authorize(
    request: Request, session: Annotated[AsyncSession, Depends(get_session)]
) -> JSONResponse:
    start = time.perf_counter()
    try:
        resp, site = await _handle(request, session, start)
    finally:
        RADIUS_DURATION.observe(time.perf_counter() - start)
    RADIUS_REQUESTS.labels(*metric_labels(resp), _site_label(resp, site)).inc()
    return resp


async def _handle(
    request: Request, session: AsyncSession, start: float
) -> tuple[JSONResponse, str | None]:
    """The answer and the resolved site name (None while no site was resolved)."""
    settings: Settings = request.app.state.settings
    # Secret first: no site load and no request-session access for unauthenticated callers. The
    # 401 is decided here; the attempt is then recorded on the side, never changing it.
    if not _secret_ok(request, settings):
        resp = _json(status.HTTP_401_UNAUTHORIZED, "bad_secret")
        await _record_bad_secret(request)
        return resp, None
    try:
        req = AuthorizeRequest.model_validate_json(await request.body())
    except ValidationError:
        return _json(status.HTTP_400_BAD_REQUEST, "bad_request"), None
    # Sites only after authentication: at most one version read per interval per pod. Nothing ever
    # loaded (the table unreadable) fails closed.
    try:
        await request.app.state.site_registry.ensure_fresh(session)
    except Exception as exc:
        log.error("radius site load failed: %s", type(exc).__name__)
        return _json(status.HTTP_503_SERVICE_UNAVAILABLE, "internal_error"), None
    # A wrong, disabled or foreign site is a 400 (not a decision), no event.
    sites = request.app.state.sites  # one snapshot for the site and the multi-site rule
    resolved = resolve_site(sites, req.site, req.nas_ip)
    if isinstance(resolved, SiteError):
        return _json(status.HTTP_400_BAD_REQUEST, resolved.reason), None
    site = resolved.name

    try:
        return await _authorize(session, req, settings, site, len(sites) > 1, start), site
    except Exception as exc:  # fail closed: anything unexpected is a reject
        log.error("radius authorize failed: %s", type(exc).__name__)
        try:
            await session.rollback()
        except Exception as rb_exc:
            log.error("radius authorize rollback failed: %s", type(rb_exc).__name__)
        return _json(status.HTTP_503_SERVICE_UNAVAILABLE, "internal_error"), site


class BadSecretThrottle:
    """In-process limit on bad-secret rows: one per source IP per window and at most `global_max`
    per window in all. Remembers at most `max_ips` sources (oldest evicted), so an unauthenticated
    caller can neither fill the table nor take pool connections from real joins."""

    def __init__(
        self,
        window_s: float = BAD_SECRET_WINDOW_S,
        global_max: int = BAD_SECRET_GLOBAL_MAX,
        max_ips: int = BAD_SECRET_MAX_IPS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.window_s = window_s
        self.global_max = global_max
        self.max_ips = max_ips
        self.clock = clock
        self._by_ip: OrderedDict[str, float] = OrderedDict()
        self._recent: deque[float] = deque()

    def reset(self) -> None:
        self._by_ip.clear()
        self._recent.clear()

    def allow(self, source: str) -> bool:
        now = self.clock()
        while self._recent and now - self._recent[0] >= self.window_s:
            self._recent.popleft()
        last = self._by_ip.get(source)
        if last is not None and now - last < self.window_s:
            return False
        if len(self._recent) >= self.global_max:
            return False
        self._recent.append(now)
        self._by_ip[source] = now
        self._by_ip.move_to_end(source)
        while len(self._by_ip) > self.max_ips:
            self._by_ip.popitem(last=False)
        return True


bad_secret_throttle = BadSecretThrottle()


async def _read_capped(request: Request, cap: int) -> bytes | None:
    """The body when it is at most `cap` bytes, else None. Never buffers more than `cap` (+ one
    chunk): a declared larger Content-Length is not read at all, a stream stops at the cap."""
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            if int(declared) > cap:
                return None
        except ValueError:
            return None
    buf = bytearray()
    async for chunk in request.stream():
        buf += chunk
        if len(buf) > cap:
            return None
    return bytes(buf)


async def _record_bad_secret(request: Request) -> None:
    """One radius_bad_secret row in its own short session from the app's sessionmaker (never the
    request's), throttled and bounded in time. The body is read (capped) only for `server`. Any
    failure or timeout is logged by exception type only (no request data, never the header) and
    swallowed: the 401 stays as it is."""
    host = request.client.host if request.client is not None else None
    if not bad_secret_throttle.allow(host or ""):
        return
    try:
        await asyncio.wait_for(_insert_bad_secret(request, host), BAD_SECRET_TIMEOUT_S)
    except Exception as exc:
        log.warning("radius bad-secret record failed: %s", type(exc).__name__)


async def _insert_bad_secret(request: Request, host: str | None) -> None:
    server = None
    body = await _read_capped(request, _BAD_SECRET_BODY_MAX)
    if body is not None:
        try:
            data = json.loads(body)
        except ValueError:
            data = None
        if isinstance(data, dict) and isinstance(data.get("server"), str):
            server = _clean(data["server"], _SERVER_LEN)
    async with request.app.state.sessionmaker() as side:
        side.add(
            RadiusBadSecret(source_ip=_clean(host, _SOURCE_IP_LEN) if host else None, server=server)
        )
        await side.commit()


async def _authorize(
    session: AsyncSession,
    req: AuthorizeRequest,
    settings: Settings,
    site: str,
    multisite: bool,
    start: float,
) -> JSONResponse:
    groups = settings.groups
    now = datetime.now(UTC)
    serial = normalize_serial(req.serial)
    device: Device | None = None
    user: User | None = None
    if serial is not None:
        # One query for device + owner: no lazy load (it would fail under asyncio).
        row = (
            await session.execute(
                select(Device, User)
                .join(User, Device.owner_id == User.id)
                .where(Device.serial == serial)
                # Always the row as stored now, even if the session already holds these objects.
                .execution_options(populate_existing=True)
            )
        ).first()
        if row is not None and row[0].cert_cn == req.cn:  # CN mismatch = unknown certificate
            device, user = row[0], row[1]

    device_site_vlans: dict[str, int] = {}
    if device is not None:
        rows = await session.execute(
            select(DeviceSiteVlan.site, DeviceSiteVlan.vlan).where(
                DeviceSiteVlan.device_id == device.id
            )
        )
        device_site_vlans = {row.site: row.vlan for row in rows}

    profile_outdated = False
    if device is not None:
        versions = await load_versions(session)
        profile_outdated = profile_state(device.profile_version, versions, now).status == "outdated"

    retired = 0
    decision, trace = decide_with_trace(
        device,
        user,
        now,
        groups,
        site,
        device_site_vlans,
        multisite=multisite,
        profile_outdated=profile_outdated,
    )
    mac = _clip(req.mac, _MAC_LEN)
    station = _clip(req.called_station, _STATION_LEN)
    class_token = new_class_token() if decision.accept and settings.accounting else None
    event = AuthEvent(
        class_token=class_token,
        at=now,
        serial=serial or req.serial.strip()[:MAX_SERIAL_LEN],
        device_id=device.id if device is not None else None,
        mac=mac,
        called_station=station,
        nas_ip=_clip(req.nas_ip, _NAS_LEN),
        result=AuthResult.accept if decision.accept else AuthResult.reject,
        reason=decision.reason,
        vlan=decision.vlan,
        site=site,
        portal_instance=PORTAL_INSTANCE,
        server=_clean(req.server, _SERVER_LEN),
        tls_version=_clean(req.tls_version, _TLS_VERSION_LEN),
        tls_cipher=_clean(req.tls_cipher, _TLS_CIPHER_LEN),
        cert_issuer=_clean(req.cert_issuer, _CERT_ISSUER_LEN),
        started_at=parse_started_at(req.started_at, now.timestamp()),
        trace=trace,
        reply=(
            {
                "code": "accept",
                "vlan": decision.vlan,
                "session_timeout": int(SESSION_TIMEOUT_S),
                # what goes on the wire when accounting is on (see the reply below)
                **(
                    {"class": class_token, "acct_interim": settings.acct_interim_s}
                    if class_token is not None
                    else {}
                ),
            }
            if decision.accept
            else {"code": "reject", "reason": decision.reason}
        ),
    )
    session.add(event)
    if decision.accept and device is not None:
        # Only a successful join says where the device is: a refused attempt (another site it is
        # not allowed on, a wrong certificate on a shared SSID) must not move it.
        device.last_site = site
        device.last_seen_at = now
        device.last_mac = normalize_mac(mac)[:_MAC_LEN] if mac else None
        device.last_ap = station
        # The first join with a renewed certificate retires every one before it, atomically with
        # this accept (nothing left to revoke on later joins). The whole chain, not only the direct
        # predecessor: after a retried renewal the original still points to the unused replacement.
        retired = await revoke_predecessors(session, device, now)
    # Portal time up to here: it is stored in this same row and commit, so the commit itself is
    # not included.
    event.duration_ms = max(0, round((time.perf_counter() - start) * 1000))
    await session.commit()  # the 200 is built only after the commit returned
    if retired:
        DEVICE_EVENTS.labels("revoked").inc(retired)

    if not decision.accept or decision.vlan is None:
        log.info("radius reject serial=%s reason=%s", serial, decision.reason)
        return _json(status.HTTP_403_FORBIDDEN, decision.reason or "rejected")
    reply = {
        "reply:Tunnel-Type": "VLAN",
        "reply:Tunnel-Medium-Type": "IEEE-802",
        "reply:Tunnel-Private-Group-Id": str(decision.vlan),
        # Hourly re-auth, so a revoked device that is still associated drops within
        # an hour (each re-auth is a fresh portal lookup).
        "reply:Session-Timeout": SESSION_TIMEOUT_S,
    }
    if class_token is not None:  # stored in the committed event above
        reply["reply:Class"] = class_token
        reply["reply:Acct-Interim-Interval"] = str(settings.acct_interim_s)
    return JSONResponse(reply)
