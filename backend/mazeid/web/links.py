"""Install links: send another of your devices a one-time link instead of a certificate file.

/devices/send creates the link (name, optional platform) and shows it once with share actions.
/install?t=<token> needs a login; only the link's owner (or an admin) may redeem it, on the device
that opens it, where the key and certificate are created like on /devices. Unknown, expired, used
and revoked tokens all get the same page.

The token travels in the query string (GET) and in a form field (POST), never in the path: the
reverse proxy's access logs record the request path without the query, and those logs are
readable by more people than the portal's database.
"""

import asyncio
import datetime as dt
import logging
import uuid
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Annotated
from urllib.parse import quote, urlencode

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, status
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.auth.deps import AdminUser, CsrfChecked, CurrentUser
from mazeid.config import Settings
from mazeid.db import get_session
from mazeid.metrics import DEVICE_EVENTS, INSTALL_LINKS
from mazeid.models import Device, InstallLink, Platform, User
from mazeid.services.app_settings import get_install_language
from mazeid.services.devices import DeviceError, validate_name
from mazeid.services.install_links import (
    LINK_TTL,
    LinkGone,
    create_link,
    create_renew_link,
    find_link,
    record_wrong_user,
    redeem_link,
    redeem_renew_link,
    renewable,
    revoke_link,
)
from mazeid.services.notifications import build_renew_link_message
from mazeid.web.devices import (
    NO_STORE,
    _deliver,
    _rollback,
    _text,
    detect_platform,
    get_issuing_ca,
)
from mazeid.web.templating import message, render, translator

log = logging.getLogger(__name__)
router = APIRouter()

TOKEN_PARAM = "t"  # /install?t=<token>, and the hidden form field of the confirm page
MAIL_TIMEOUT_S = 10.0  # the ready page waits at most this long for the SMTP server

Session = Annotated[AsyncSession, Depends(get_session)]


def _settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def _is_admin(request: Request, user: User) -> bool:
    return _settings(request).groups.role(user.groups or []) == "admin"


def _platform(raw: str) -> Platform | None:
    try:
        return Platform(raw)
    except ValueError:
        return None


def link_url(settings: Settings, token: str) -> str:
    """Built from WIFI_PUBLIC_URL, never from the request's Host header. The token is a query
    parameter so it stays out of access-logged paths."""
    return f"{settings.public_url.rstrip('/')}/install?{urlencode({TOKEN_PARAM: token})}"


@dataclass(frozen=True)
class ShareLinks:
    mailto: str
    whatsapp: str
    telegram: str


def share_links(url: str, subject: str, body: str, text: str, short_text: str) -> ShareLinks:
    """Plain share URLs, no JavaScript. Every value is percent-encoded with quote(safe=""): a
    space must be %20 (mail clients show "+" literally) and "&", "?", "#" in the text must not cut
    the query. `body` and `text` already hold the link; Telegram gets the link in `url` and
    `short_text` without it (it shows both)."""

    def q(value: str) -> str:
        return quote(value, safe="")

    return ShareLinks(
        mailto=f"mailto:?subject={q(subject)}&body={q(body)}",
        whatsapp=f"https://wa.me/?text={q(text)}",
        telegram=f"https://t.me/share/url?url={q(url)}&text={q(short_text)}",
    )


# ---- create --------------------------------------------------------------------------------


def _send_page(
    request: Request,
    user: User,
    *,
    name: str = "",
    platform: Platform | None = None,
    error: str | None = None,
    code: int = 200,
) -> Response:
    ctx = {"name": name, "selected": platform, "error": error}
    return render(request, "link_new.html", ctx, user=user, status_code=code)


def ready_page(
    request: Request,
    user: User,
    link: InstallLink,
    token: str,
    *,
    owner: User | None = None,
    mail: str | None = None,
) -> Response:
    """The "Link ready" page: the URL (shown once, never cached) and the share actions. A renewal
    link (`link.renew_device_id`) names its `owner` and says whether it was mailed (`mail`: sent,
    failed, off = SMTP not configured, no_address)."""
    s = _settings(request)
    t = translator(request)
    url = link_url(s, token)
    hours = int(LINK_TTL.total_seconds() // 3600)
    renew = link.renew_device_id is not None
    k = "link.renew_" if renew else "link."
    params = {"ssid": s.ssid, "url": url, "hours": hours, "device": link.name}
    text = t(f"{k}share_text", **params)
    share = share_links(
        url,
        t(f"{k}share_subject", **params),
        t(f"{k}share_body", **params),
        text,
        t(f"{k}share_text_short", **params),
    )
    ctx = {
        "link": link,
        "url": url,
        "share": share,
        "share_text": text,
        "share_subject": t(f"{k}share_subject", **params),
        "hours": hours,
        "renew": renew,
        "owner": owner,
        "mail": mail,
    }
    # The token is shown only here: never cached, never reachable again.
    return render(request, "link_ready.html", ctx, user=user, headers=NO_STORE)


@router.get("/devices/send")
async def send_page(request: Request, user: CurrentUser) -> Response:
    return _send_page(request, user)


@router.post("/devices/send", dependencies=[CsrfChecked])
async def send_route(
    request: Request,
    user: CurrentUser,
    session: Session,
    name: Annotated[str, Form()] = "",
    platform: Annotated[str, Form()] = "",
) -> Response:
    plat = _platform(platform)  # "" = detect on the device that opens the link
    try:
        clean = validate_name(name)
    except DeviceError as exc:
        return _send_page(
            request, user, name=name, platform=plat, error=_text(request, exc), code=422
        )
    s = _settings(request)
    try:
        link, token = await create_link(session, user, clean, plat, settings=s)
    except DeviceError as exc:
        await _rollback(session, user)
        return _send_page(
            request, user, name=clean, platform=plat, error=_text(request, exc), code=409
        )
    await session.commit()
    INSTALL_LINKS.labels("created").inc()
    return ready_page(request, user, link, token)


@router.post("/devices/links/{link_id}/revoke", dependencies=[CsrfChecked])
async def revoke_route(link_id: uuid.UUID, user: CurrentUser, session: Session) -> RedirectResponse:
    stmt = select(InstallLink).where(InstallLink.id == link_id, InstallLink.owner_id == user.id)
    link = (await session.execute(stmt)).scalar_one_or_none()
    if link is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    revoked = await revoke_link(session, link, user)
    await session.commit()
    if revoked:
        INSTALL_LINKS.labels("revoked").inc()
    return RedirectResponse("/devices", status_code=status.HTTP_303_SEE_OTHER)


# ---- redeem --------------------------------------------------------------------------------


def _gone(request: Request) -> Response:
    """One answer for unknown, expired, used and revoked tokens (same status, same body)."""
    return message(
        request,
        "link.gone_title",
        translator(request)("link.gone_text"),
        status.HTTP_404_NOT_FOUND,
        link=("/devices", "common.back_to_devices"),
    )


async def _usable_link(
    request: Request, session: AsyncSession, user: User, token: str
) -> InstallLink | Response:
    """The pending link the user may redeem, or the page to send instead. Validity is checked
    first (so a wrong user learns nothing about a dead link), then ownership. A wrong user is
    recorded in the audit log whenever the token matches a link. An ordinary link may be redeemed
    by its owner or an admin (for the owner); a renewal link only by the owner, on the device
    being renewed, and it is dead once that device is revoked or renewed another way."""
    link = await find_link(session, token)
    if link is None:
        return _gone(request)
    renew = link.renew_device_id is not None
    allowed = link.owner_id == user.id or (not renew and _is_admin(request, user))
    if not allowed:
        await record_wrong_user(session, link, user)
        await session.commit()
        INSTALL_LINKS.labels("wrong_user").inc()
    if not link.is_pending(dt.datetime.now(dt.UTC)):
        return _gone(request)
    if renew:
        device = await session.get(Device, link.renew_device_id)
        if device is None or not renewable(device):
            return _gone(request)
    if not allowed:
        return message(
            request,
            "link.not_yours_title",
            translator(request)("link.not_yours_text"),
            status.HTTP_403_FORBIDDEN,
        )
    return link


async def _confirm_page(
    request: Request,
    session: AsyncSession,
    user: User,
    link: InstallLink,
    token: str,
    *,
    platform: Platform | None = None,
    error: str | None = None,
    code: int = 200,
) -> Response:
    detected = False
    if platform is None:
        platform = link.platform
    if platform is None:
        platform = detect_platform(request.headers.get("user-agent", ""))
        detected = platform is not None
    owner = await session.get(User, link.owner_id) if link.owner_id != user.id else user
    ctx = {
        "link": link,
        "token": token,
        "selected": platform,
        "detected": detected,
        "owner": owner,
        "for_other": link.owner_id != user.id,
        "renew": link.renew_device_id is not None,
        "error": error,
    }
    return render(request, "link_confirm.html", ctx, user=user, status_code=code, headers=NO_STORE)


@router.get("/install")
async def install_page(
    request: Request,
    user: CurrentUser,
    session: Session,
    token: Annotated[str, Query(alias=TOKEN_PARAM)] = "",
) -> Response:
    found = await _usable_link(request, session, user, token)
    if isinstance(found, Response):
        return found
    return await _confirm_page(request, session, user, found, token)


@router.post("/install", dependencies=[CsrfChecked])
async def install_route(
    request: Request,
    user: CurrentUser,
    session: Session,
    token: Annotated[str, Form(alias=TOKEN_PARAM)] = "",
    platform: Annotated[str, Form()] = "",
) -> Response:
    found = await _usable_link(request, session, user, token)
    if isinstance(found, Response):
        return found
    link = found
    if link.renew_device_id is not None:
        return await _redeem_renewal(request, session, user, link, token)
    plat = _platform(platform)
    if plat is None:
        error = translator(request)("error.choose_type")
        return await _confirm_page(request, session, user, link, token, error=error, code=422)
    try:
        device, issued = await redeem_link(
            session, link, user, plat, ca=get_issuing_ca(request), settings=_settings(request)
        )
    except LinkGone:
        await session.rollback()
        return _gone(request)
    except DeviceError as exc:
        await _rollback(session, user)
        await session.refresh(link)
        return await _confirm_page(
            request, session, user, link, token, platform=plat, error=_text(request, exc), code=409
        )
    try:
        response = await _deliver(request, session, user, device, issued)
    except Exception:
        await session.rollback()  # the link stays usable: no key was delivered
        raise
    await session.commit()
    INSTALL_LINKS.labels("redeemed").inc()
    DEVICE_EVENTS.labels("created").inc()  # a redemption creates the device
    return response


async def _redeem_renewal(
    request: Request, session: AsyncSession, user: User, link: InstallLink, token: str
) -> Response:
    """The existing renewal of the link's device (same name, platform, VLANs and sites; the old
    certificate stays valid until the new one joins, as on /devices)."""
    try:
        device, issued, retired = await redeem_renew_link(
            session, link, user, ca=get_issuing_ca(request), settings=_settings(request)
        )
    except LinkGone:
        await session.rollback()
        return _gone(request)
    except DeviceError as exc:
        await _rollback(session, user)
        await session.refresh(link)
        return await _confirm_page(
            request, session, user, link, token, error=_text(request, exc), code=409
        )
    try:
        response = await _deliver(request, session, user, device, issued)
    except Exception:
        await session.rollback()
        raise
    await session.commit()
    INSTALL_LINKS.labels("redeemed").inc()
    if retired:
        DEVICE_EVENTS.labels("revoked").inc(retired)
    DEVICE_EVENTS.labels("renewed").inc()
    return response


# ---- renewal link (admin) ----------------------------------------------------------------------


async def _renew_mail(
    request: Request, session: AsyncSession, owner: User, link: InstallLink, token: str
) -> tuple[EmailMessage | None, str]:
    """The renewal e-mail for the owner, built BEFORE the commit (it reads the installation
    language from the database, in a savepoint), so the SMTP wait that follows holds no database
    connection.
    Returns (message, "pending") or (None, off | no_address | failed). A failure logs its type
    only (never the message, which holds the link)."""
    if getattr(request.app.state, "mail_sender", None) is None:
        return None, "off"
    s = _settings(request)
    # In a savepoint: a failed read (database hiccup) rolls back only the savepoint, never the
    # transaction holding the new link, and the mail falls back to WIFI_LANGUAGE.
    language = s.language
    try:
        async with session.begin_nested():
            language = await get_install_language(session, s)
    except Exception as exc:
        log.warning("install language unavailable for the renewal e-mail: %s", type(exc).__name__)
    try:
        msg = build_renew_link_message(
            owner,
            link.name,
            link_url(s, token),
            int(LINK_TTL.total_seconds() // 3600),
            s,
            language,
        )
    except Exception as exc:  # the link still gets committed and shown
        log.warning("renewal link e-mail failed: %s", type(exc).__name__)
        return None, "failed"
    return (None, "no_address") if msg is None else (msg, "pending")


async def _send_renew_mail(request: Request, msg: EmailMessage) -> str:
    """Send a prepared renewal e-mail, bounded by MAIL_TIMEOUT_S: sent or failed."""
    try:
        await asyncio.wait_for(request.app.state.mail_sender(msg), MAIL_TIMEOUT_S)
    except Exception as exc:  # the link is committed: the page must still show it
        log.warning("renewal link e-mail failed: %s", type(exc).__name__)
        return "failed"
    return "sent"


@router.post("/admin/devices/{device_id}/renew-link", dependencies=[CsrfChecked])
async def renew_link_route(
    request: Request,
    device_id: uuid.UUID,
    admin: AdminUser,
    session: Session,
    event: Annotated[int, Form(ge=0, le=2**62)] = 0,
) -> Response:
    """Admin: a renewal link for the device, owned by the device's owner (24 h, single use),
    mailed to the owner when SMTP is configured and shown once to the admin to share."""
    device = await session.get(Device, device_id)
    if device is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    try:
        link, token = await create_renew_link(session, device, admin)
    except DeviceError as exc:
        await _rollback(session, admin)
        back = f"/admin/auth/events/{event}" if event else "/admin/auth"
        return message(
            request,
            "link.renew_refused_title",
            _text(request, exc),
            status.HTTP_409_CONFLICT,
            link=(back, "link.renew_back"),
        )
    owner = await session.get(User, link.owner_id)
    assert owner is not None  # FK
    msg, mail = await _renew_mail(request, session, owner, link, token)
    await session.commit()  # the connection goes back to the pool before the SMTP wait
    INSTALL_LINKS.labels("created").inc()
    if msg is not None:
        mail = await _send_renew_mail(request, msg)
    return ready_page(request, admin, link, token, owner=owner, mail=mail)
