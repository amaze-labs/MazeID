"""User pages: my devices, add / revoke / renew a device, password backup.

A new device's key exists only while this request runs: it is packaged for the platform, sent
once (no-store), and dropped. The row is committed only after the bundle is built.
"""

import base64
import datetime as dt
import secrets
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from functools import partial
from typing import Annotated, Literal
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.auth.deps import CsrfChecked, CurrentUser
from mazeid.bundles import P12_LEGACY_BY_PLATFORM, android, apple, linux
from mazeid.bundles import windows as win
from mazeid.config import Settings
from mazeid.db import get_session
from mazeid.metrics import DEVICE_EVENTS
from mazeid.models import Device, Platform, RadiusReject, User
from mazeid.pki import IssuedCert, IssuingCA, build_p12
from mazeid.services import avatars, profile_downloads, profile_store
from mazeid.services.device_stats import DeviceStats, ap_mac, device_stats
from mazeid.services.devices import (
    RENEW_GRACE,
    DeviceError,
    create_device,
    device_cap,
    renew_device,
    revoke_device,
    revoke_predecessors,
    revoke_unused_replacement,
    validate_name,
)
from mazeid.services.install_links import pending_links
from mazeid.services.presence import Presence, presence_for
from mazeid.site_registry import fresh_sites
from mazeid.web.templating import render, translator

router = APIRouter(dependencies=[Depends(fresh_sites)])

Session = Annotated[AsyncSession, Depends(get_session)]

NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}
MOBILECONFIG = "application/x-apple-aspen-config"


# No look-alike characters (0/O, 1/l/I): Android users type this password by hand.
_PASSWORD_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
PASSWORD_LENGTH = 24


def new_p12_password() -> str:
    return "".join(secrets.choice(_PASSWORD_ALPHABET) for _ in range(PASSWORD_LENGTH))


def detect_platform(user_agent: str) -> Platform | None:
    ua = user_agent.lower()
    if "android" in ua:
        return Platform.android
    if any(k in ua for k in ("iphone", "ipad", "ipod", "macintosh", "mac os x")):
        return Platform.apple
    if "windows" in ua:
        return Platform.windows
    if "cros" in ua:
        return None
    if "linux" in ua or "x11" in ua:
        return Platform.linux
    return None


def detect_device_kind(user_agent: str) -> str | None:
    """The device kind as a catalog key (kind.*), used to suggest the device name ("iPhone di
    anna")."""
    ua = user_agent.lower()
    if "android" in ua:
        return "kind.android_phone" if "mobile" in ua else "kind.android_tablet"
    for key in ("iphone", "ipad", "ipod"):
        if key in ua:
            return f"kind.{key}"
    if "macintosh" in ua or "mac os x" in ua:
        return "kind.mac"
    if "windows" in ua:
        return "kind.windows"
    if "cros" in ua:
        return None
    if "linux" in ua or "x11" in ua:
        return "kind.linux"
    return None


def _settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def apple_filename(s: Settings) -> str:
    return f"{s.file_stem}.mobileconfig"


def windows_filename(s: Settings) -> str:
    return f"{s.file_stem}.ps1"


def linux_filename(s: Settings) -> str:
    return f"{s.file_stem}-linux.sh"


def p12_filename(s: Settings) -> str:
    """Fixed per installation (the Android page offers it as a download)."""
    return f"{s.slug}.p12"


def get_issuing_ca(request: Request) -> IssuingCA:
    """Loaded on first use (the app must boot without the CA mounted, e.g. health checks)."""
    ca: IssuingCA | None = getattr(request.app.state, "issuing_ca", None)
    if ca is None:
        s: Settings = request.app.state.settings
        ca = IssuingCA.load(
            s.issuing_cert_path,
            s.issuing_key_path,
            s.root_cert_path,
            extra_paths=s.extra_issuing_cert_paths,
        )
        request.app.state.issuing_ca = ca
    return ca


async def _signed(request: Request, profile: bytes) -> bytes:
    s: Settings = request.app.state.settings
    return await run_in_threadpool(
        apple.sign_profile, profile, s.profile_signer_cert_path, s.profile_signer_key_path
    )


def _attachment(filename: str) -> dict[str, str]:
    return {**NO_STORE, "Content-Disposition": f'attachment; filename="{filename}"'}


async def _via_get(session: AsyncSession, user: User, bundle: profile_downloads.Bundle) -> Response:
    """Store the bundle and redirect to its GET URL: Chrome, Firefox and Edge on iOS fetch a
    download again with GET, so a bundle that only existed as this POST response would fail."""
    token = await profile_downloads.store(session, user.id, bundle)
    return RedirectResponse(
        f"/download/{token}/{quote(bundle.filename)}", status_code=status.HTTP_303_SEE_OTHER
    )


async def bundle_settings(session: AsyncSession, device: Device) -> profile_store.ProfileSettings:
    """The settings a device's bundle is built with: those of the version it is stamped with,
    never the newest one."""
    return await profile_store.settings_of(session, device.profile_version)


def bundle_config(s: Settings, ps: profile_store.ProfileSettings) -> Settings:
    """The configuration a bundle is built from: the RADIUS server name comes from the profile
    version (WIFI_RADIUS_SERVER_NAME only stands for a version that names none)."""
    name = ps.server_name_or(s.radius_server_name)
    return s if name == s.radius_server_name else s.model_copy(update={"radius_server_name": name})


async def _deliver(
    request: Request, session: AsyncSession, user: User, device: Device, issued: IssuedCert
) -> Response:
    """The one and only copy of the device key, packaged for the device's platform."""
    t = translator(request)
    ps = await bundle_settings(session, device)
    s = bundle_config(_settings(request), ps)
    security, hidden, fixed_mac = ps.security, ps.hidden, ps.mac_mode == "fixed"
    if device.platform is Platform.linux:
        script = linux.build_installer(
            device.name,
            device.cert_cn,
            issued,
            settings=s,
            t=t,
            security=security,
            hidden=hidden,
            fixed_mac=fixed_mac,
        )
        return await _via_get(
            session,
            user,
            profile_downloads.Bundle(linux_filename(s), "application/x-sh", script.encode("utf-8")),
        )
    password = new_p12_password()
    legacy = P12_LEGACY_BY_PLATFORM[device.platform]
    p12 = await run_in_threadpool(
        partial(build_p12, name=s.brand_name), issued, password.encode("ascii"), legacy
    )
    if device.platform is Platform.apple:
        profile = apple.build_profile(
            device.name,
            device.cert_cn,
            p12,
            password,
            settings=s,
            t=t,
            security=security,
            hidden=hidden,
            fixed_mac=fixed_mac,
        )
        body = await _signed(request, profile)
        return await _via_get(
            session, user, profile_downloads.Bundle(apple_filename(s), MOBILECONFIG, body)
        )
    if device.platform is Platform.windows:
        issuing_subject = get_issuing_ca(request).cert.subject
        script = win.build_script(
            device.name,
            device.cert_cn,
            p12,
            password,
            issuing_subject,
            settings=s,
            t=t,
            security=security,
            hidden=hidden,
            fixed_mac=fixed_mac,
        )
        return await _via_get(
            session,
            user,
            profile_downloads.Bundle(
                windows_filename(s), "application/octet-stream", win.encode_script(script)
            ),
        )
    filename = p12_filename(s)
    ctx = {
        "device": device,
        "password": password,
        "p12_b64": base64.b64encode(p12).decode("ascii"),
        "filename": filename,
        "server_name": s.radius_server_name,
        "android": android.instructions(
            device.cert_cn, settings=s, t=t, security=security, hidden=hidden, fixed_mac=fixed_mac
        ),
    }
    return render(request, "device_ready.html", ctx, user=user, headers=NO_STORE)


def _text(request: Request, exc: DeviceError) -> str:
    return translator(request)(exc.key, **exc.params)


async def _rollback(session: AsyncSession, user: User) -> None:
    """Roll back a refused operation; reload the user, the page about to render reads it."""
    await session.rollback()
    await session.refresh(user)


async def _own_device(session: AsyncSession, user: User, device_id: uuid.UUID) -> Device:
    stmt = select(Device).where(Device.id == device_id, Device.owner_id == user.id)
    device = (await session.execute(stmt)).scalar_one_or_none()
    if device is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND)  # other people's devices do not exist
    return device


# The user's page waits at most this long for Omada / UniFi (only on a cold cache: the lookups
# answer from their cache at once); past it the IP shows "—".
IP_LOOKUP_TIMEOUT_S = 1.0


@dataclass(frozen=True)
class Card:
    """What a device card shows besides the device row itself (see services.device_stats)."""

    stats: DeviceStats
    vlan: int | None  # last accepted join's VLAN, else the device's effective VLAN
    presence: Presence  # connected / not connected / unknown, from accounting or the controller
    last_ap: str | None  # the AP of the live session or lookup, else the AP MAC of the last join
    mac: str | None
    site: str | None = None  # display name of the site it last joined (None = never / unknown)


STALE_PROFILE_DAYS = 7
STALE_PROFILE_MAX = 5


@dataclass(frozen=True)
class StaleProfileNotice:
    """A revoked or archived profile of the user that still tries to connect (informational)."""

    device_name: str
    mac: str | None
    last_at: dt.datetime
    attempts: int


async def stale_profile_notices(
    session: AsyncSession, owner_id: uuid.UUID, now: dt.datetime
) -> list[StaleProfileNotice]:
    """Rejects of the last 7 days that claim a revoked or archived device of this owner, per
    device and MAC, newest first (at most 5). Rows are 10-minute buckets: attempts is SUM(count)."""
    last_at = func.max(RadiusReject.last_at)
    rows = await session.execute(
        select(Device.name, RadiusReject.mac, last_at, func.sum(RadiusReject.count))
        .join(Device, Device.id == RadiusReject.claimed_device_id)
        .where(
            Device.owner_id == owner_id,
            or_(Device.revoked_at.is_not(None), Device.archived_at.is_not(None)),
            RadiusReject.last_at >= now - dt.timedelta(days=STALE_PROFILE_DAYS),
        )
        .group_by(Device.id, Device.name, RadiusReject.mac)
        .order_by(last_at.desc())
        .limit(STALE_PROFILE_MAX)
    )
    return [StaleProfileNotice(n, m, at or now, int(c)) for n, m, at, c in rows.all()]


async def _cards(
    request: Request, session: AsyncSession, user: User, devices: Sequence[Device], now: dt.datetime
) -> dict[uuid.UUID, Card]:
    """Stats and presence for the owner's own listed devices. They share one AsyncSession, which
    cannot run two queries at once, so they run one after the other (only the controller lookup
    inside presence_for waits on the network, bounded by IP_LOOKUP_TIMEOUT_S)."""
    if not devices:
        return {}
    all_stats = await device_stats(session, [d.id for d in devices], now)
    present = await presence_for(
        request,
        session,
        devices,
        now,
        timeout=IP_LOOKUP_TIMEOUT_S,
        default_interim_s=request.app.state.settings.acct_interim_s,
    )
    labels = request.app.state.site_labels  # disabled sites keep their label
    cards = {}
    for d in devices:
        stats = all_stats[d.id]
        presence = present.get(d.id) or Presence("unknown")
        vlan = stats.last_vlan
        if vlan is None:
            vlan = d.vlan_override if d.vlan_override is not None else user.group_vlan
        cards[d.id] = Card(
            stats=stats,
            vlan=vlan,
            presence=presence,
            last_ap=presence.ap or ap_mac(stats.last_station or d.last_ap),
            mac=d.last_mac,
            site=labels.get(d.last_site, d.last_site) if d.last_site else None,
        )
    return cards


LifeLevel = Literal["full", "high", "mid", "low", "none"]
DeviceState = Literal["ok", "warn", "bad", "off"]
# The filter links of the list: a device belongs to at most one of them (none while it is replaced).
FILTERS = ("active", "renew")


def life_level(device: Device, now: dt.datetime) -> LifeLevel:
    """How much of the certificate's lifetime (created_at..not_after) is left, in coarse steps."""
    total = (device.not_after - device.created_at).total_seconds()
    left = (device.not_after - now).total_seconds()
    if total <= 0 or left <= 0:
        return "none"
    share = left / total
    if share >= 0.9:
        return "full"
    if share >= 0.5:
        return "high"
    if share >= 0.25:
        return "mid"
    return "low"


def device_state(
    device: Device, profile_state: profile_store.ProfileState | str | None, now: dt.datetime
) -> DeviceState:
    """The badge order of the card: revoked, expired, superseded, outdated, to reinstall, ok."""
    if device.revoked_at is not None:
        return "off"
    if device.not_after <= now:
        return "bad"
    if device.replaced_by_id is not None:
        return "warn"
    status_name = getattr(profile_state, "status", profile_state)
    if status_name == "outdated":
        return "bad"
    if status_name == "to_reinstall":
        return "warn"
    return "ok"


def _filter_of(device: Device, state: DeviceState) -> str:
    """The list filter a card answers to. A device being replaced counts as active nowhere (tile,
    sidebar badge, segment), so it belongs to no filter and shows under "all" only."""
    if device.replaced_by_id is not None:
        return ""  # only under "all": it is being replaced, not active and not to renew
    return "active" if state == "ok" else "renew"


async def profile_states(
    session: AsyncSession, devices: Sequence[Device], now: dt.datetime
) -> dict[uuid.UUID, profile_store.ProfileState]:
    """Profile state of each live device; revoked ones are left out (nothing to reinstall)."""
    versions = await profile_store.load_versions(session)
    return {
        d.id: profile_store.profile_state(d.profile_version, versions, now)
        for d in devices
        if d.revoked_at is None
    }


async def _list_page(
    request: Request, session: AsyncSession, user: User, error: str | None = None, code: int = 200
) -> Response:
    stmt = (
        select(Device)
        .where(
            Device.owner_id == user.id,
            Device.revoked_at.is_(None),
            Device.archived_at.is_(None),
        )
        .order_by(Device.created_at)
    )
    rows = sorted(
        (await session.execute(stmt)).scalars().all(),
        # Last access, most recent first; never seen last; creation order breaks ties (the query
        # already sorted by it and sorted() is stable).
        key=lambda d: (
            d.last_seen_at is None,
            -(d.last_seen_at.timestamp() if d.last_seen_at else 0),
        ),
    )
    # The new device first, the one it replaces right under it.
    replaced = {d.replaced_by_id: d for d in rows if d.replaced_by_id is not None}
    devices = []
    for d in rows:
        if d.replaced_by_id is None:
            devices.append(d)
            if d.id in replaced:
                devices.append(replaced[d.id])
    devices += [d for d in rows if d.replaced_by_id is not None and d not in devices]
    now = dt.datetime.now(dt.UTC)
    cards = await _cards(request, session, user, devices, now)
    # Counted against the cap, like _check_cap (a device being replaced is not counted).
    valid = [d for d in devices if d.not_after > now and d.replaced_by_id is None]
    seen = [d.last_seen_at for d in devices if d.last_seen_at is not None]
    pstates = await profile_states(session, devices, now)
    states = {d.id: device_state(d, pstates.get(d.id), now) for d in devices}
    kinds = {d.id: _filter_of(d, states[d.id]) for d in devices}
    active_filter = request.query_params.get("f", "")
    if active_filter not in FILTERS:
        active_filter = ""  # unknown means everything
    shown = [d for d in devices if not active_filter or kinds[d.id] == active_filter]
    ctx = {
        "devices": devices,
        "shown": shown,
        "filter": active_filter,
        "filter_counts": {f: sum(1 for k in kinds.values() if k == f) for f in FILTERS},
        "states": states,
        "lives": {d.id: life_level(d, now) for d in devices},
        "attention": sum(1 for d in devices if kinds[d.id] == "renew"),
        "cards": cards,
        "profile_states": pstates,
        "error": error,
        "now": now,
        "active_count": len(valid),
        "cap": device_cap(user, _settings(request)),
        "next_expiry": min((d.not_after for d in valid), default=None),
        "last_seen": max(seen, default=None),
        "links": await pending_links(session, now, owner_id=user.id),
        "stale_profiles": await stale_profile_notices(session, user.id, now),
    }
    return render(
        request,
        "devices.html",
        ctx,
        user=user,
        status_code=code,
    )


def _new_page(
    request: Request,
    user: User,
    *,
    name: str = "",
    platform: Platform | None = None,
    error: str | None = None,
    code: int = 200,
) -> Response:
    detected = False
    if platform is None:
        ua = request.headers.get("user-agent", "")
        platform = detect_platform(ua)
        detected = platform is not None
        kind = detect_device_kind(ua)
        if not name and kind and error is None:
            t = translator(request)
            name = t("new.suggested_name", kind=t(kind), name=user.first_name or user.username)
            name = name[:40]
    ctx = {"name": name, "selected": platform, "detected": detected, "error": error}
    return render(request, "device_new.html", ctx, user=user, status_code=code)


@router.get("/")
async def home() -> RedirectResponse:
    return RedirectResponse("/devices", status_code=status.HTTP_302_FOUND)


@router.get("/devices")
async def devices_page(request: Request, user: CurrentUser, session: Session) -> Response:
    return await _list_page(request, session, user)


@router.get("/devices/new")
async def new_device_page(request: Request, user: CurrentUser) -> Response:
    return _new_page(request, user)


@router.post("/devices", dependencies=[CsrfChecked])
async def create_device_route(
    request: Request,
    user: CurrentUser,
    session: Session,
    name: Annotated[str, Form()] = "",
    platform: Annotated[str, Form()] = "",
) -> Response:
    try:
        plat: Platform | None = Platform(platform)
    except ValueError:
        plat = None
    try:
        clean = validate_name(name)
    except DeviceError as exc:
        return _new_page(
            request, user, name=name, platform=plat, error=_text(request, exc), code=422
        )
    if plat is None:
        error = translator(request)("error.choose_type")
        return _new_page(request, user, name=clean, error=error, code=422)
    try:
        device, issued = await create_device(
            session, user, clean, plat, ca=get_issuing_ca(request), settings=_settings(request)
        )
    except DeviceError as exc:
        await _rollback(session, user)
        return _new_page(
            request, user, name=clean, platform=plat, error=_text(request, exc), code=409
        )
    try:
        response = await _deliver(request, session, user, device, issued)
    except Exception:
        await session.rollback()  # no row for a key that was never delivered
        raise
    await session.commit()
    DEVICE_EVENTS.labels("created").inc()
    return response


@router.post("/devices/{device_id}/revoke", dependencies=[CsrfChecked])
async def revoke_route(
    device_id: uuid.UUID, user: CurrentUser, session: Session
) -> RedirectResponse:
    device = await _own_device(session, user, device_id)
    revoked = await revoke_device(session, device, user)
    await session.commit()
    if revoked:
        DEVICE_EVENTS.labels("revoked").inc(revoked)
    return RedirectResponse("/devices", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/devices/{device_id}/renew", dependencies=[CsrfChecked])
async def renew_route(
    request: Request, device_id: uuid.UUID, user: CurrentUser, session: Session
) -> Response:
    device = original = await _own_device(session, user, device_id)
    retry = False
    if device.replaced_by_id is not None and device.revoked_at is None:
        # Renewed already, but the new profile never got installed (iOS: closed the prompt, browser
        # re-fetch...): renew that replacement instead of refusing, so the person can just retry.
        newer = await session.get(Device, device.replaced_by_id)
        if (
            newer is not None
            and newer.owner_id == user.id
            and newer.revoked_at is None
            and newer.last_seen_at is None
        ):
            device, retry = newer, True
    now = dt.datetime.now(dt.UTC)
    try:
        # A second renewal of the new device before it joined revokes the older certificate; a retry
        # from the old device keeps the old one (still working) and drops the unused replacement.
        retired = 0 if retry else await revoke_predecessors(session, device, now)
        new, issued = await renew_device(
            session,
            device,
            user,
            ca=get_issuing_ca(request),
            settings=_settings(request),
            keep_predecessor=retry,
        )
        if retry:
            retired = await revoke_unused_replacement(session, device, now)
            original.grace_until = now + RENEW_GRACE  # the old one covers the new attempt too
    except DeviceError as exc:
        await _rollback(session, user)
        return await _list_page(request, session, user, error=_text(request, exc), code=409)
    try:
        response = await _deliver(request, session, user, new, issued)
    except Exception:
        await session.rollback()
        raise
    await session.commit()
    if retired:
        DEVICE_EVENTS.labels("revoked").inc(retired)
    DEVICE_EVENTS.labels("renewed").inc()  # the old certificate is revoked later, see radius
    return response


@router.get("/download/{token}/{filename}")
async def download_route(token: str, filename: str, session: Session) -> Response:
    """A bundle stored by the POST that created it (see `_via_get`). The token is the credential:
    the download managers of iOS browsers may fetch it without the session cookie."""
    bundle = await profile_downloads.fetch(session, token)
    await session.commit()
    if bundle is None or bundle.filename != filename:
        raise HTTPException(status_code=status.HTTP_410_GONE)
    return Response(bundle.data, media_type=bundle.media_type, headers=_attachment(bundle.filename))


@router.get("/avatar/u/{username}")
async def avatar_route(
    request: Request, username: str, user: CurrentUser, session: Session
) -> Response:
    """The identity provider's picture of `username`, fetched by the portal (the browser never
    asks the provider). Your own, or anyone's for an admin; 404 when there is none (the initials
    stay)."""
    s = _settings(request)
    if username != user.username and s.groups.role(user.groups or []) != "admin":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND)
    url = await session.scalar(select(User.avatar_url).where(User.username == username))
    if not url or avatars.safe_avatar_url(url, s) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND)
    cache: avatars.AvatarCache = request.app.state.avatar_cache
    image = await avatars.fetch(url, cache, getattr(request.app.state, "avatar_transport", None))
    if image is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND)
    return Response(
        image.data,
        media_type=image.media_type,
        headers={"Cache-Control": "private, max-age=3600", "X-Content-Type-Options": "nosniff"},
    )


@router.get("/devices/{device_id}/renew")
async def renew_get_route(device_id: uuid.UUID) -> RedirectResponse:
    """A reload or a browser re-fetch of the renew POST URL: back to the list, not a 405 page."""
    return RedirectResponse("/devices", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/password-backup")
async def password_backup_page(request: Request, user: CurrentUser, session: Session) -> Response:
    detected = detect_platform(request.headers.get("user-agent", ""))
    ps = profile_store.current(await profile_store.load_versions(session)).settings
    s = bundle_config(_settings(request), ps)
    ctx = {
        "detected": detected,
        "server_name": s.radius_server_name,
        "ssid": s.ssid,
        "security": ps.security,
    }
    return render(request, "password_backup.html", ctx, user=user)


@router.get("/password-backup/profile")
async def password_backup_profile(
    request: Request, user: CurrentUser, session: Session
) -> Response:
    """Signed TTLS/PAP profile with the username only: the password is typed on the device, and
    the profile follows the current settings (no device row is involved)."""
    ps = profile_store.current(await profile_store.load_versions(session)).settings
    s = bundle_config(_settings(request), ps)
    body = await _signed(
        request,
        apple.build_password_profile(
            user.username,
            settings=s,
            t=translator(request),
            security=ps.security,
            hidden=ps.hidden,
            fixed_mac=ps.mac_mode == "fixed",
        ),
    )
    return Response(body, media_type=MOBILECONFIG, headers=_attachment(apple_filename(s)))
