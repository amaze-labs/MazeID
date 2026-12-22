"""Expiry e-mails to device owners.

Every active device whose certificate expires within one of `expiry_notice_days` gets ONE notice
for the smallest threshold it falls in (a device first seen at 5 days left gets the 7-day notice,
not 30 + 7), and one more notice after it expired. Owners without an e-mail address, inactive
owners, revoked devices and devices already being replaced by a renewal get nothing.

Devices whose Wi-Fi profile is older than the current settings get one "reinstall" notice per
settings version (kind `profile_v<N>`).

Two replicas run this loop: the (device_id, kind) row is inserted first (ON CONFLICT DO NOTHING)
and only the replica that inserted it sends; a failed send removes the row so the next cycle
retries. Off unless smtp_host and smtp_from are configured.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import logging
import smtplib
import ssl
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import make_msgid

from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.config import Settings
from mazeid.i18n import InstallLanguage, effective_language, get_translator
from mazeid.metrics import EXPIRY_EMAILS
from mazeid.models import Device, DeviceNotice, User
from mazeid.services import profile_store
from mazeid.services.app_settings import get_install_language
from mazeid.tz import local_zone

log = logging.getLogger(__name__)
EXPIRED = "expired"
# Do not mail about certificates that expired long ago (e.g. right after enabling the feature).
EXPIRED_NOTICE_WINDOW = dt.timedelta(days=7)

type Sender = Callable[[EmailMessage], Awaitable[None]]


def notifications_enabled(s: Settings) -> bool:
    return bool(s.smtp_host and s.smtp_from)


def notice_kind(not_after: dt.datetime, now: dt.datetime, days: list[int]) -> str | None:
    """Which notice a certificate is due for now, or None."""
    left = not_after - now
    if left <= dt.timedelta(0):
        return EXPIRED if -left <= EXPIRED_NOTICE_WINDOW else None
    hits = [d for d in sorted(set(days)) if d > 0 and left <= dt.timedelta(days=d)]
    return f"expiry-{hits[0]}" if hits else None


@dataclass(frozen=True)
class _Due:
    device_id: object
    device_name: str
    not_after: dt.datetime
    owner_email: str
    owner_first_name: str
    kind: str
    deadline: dt.datetime | None = None  # profile notices: when the old profile stops working
    language: str | None = None  # the owner's own language (users.language), None = default


PROFILE_PREFIX = "profile_v"


async def _due(session: AsyncSession, now: dt.datetime, days: list[int]) -> list[_Due]:
    horizon = now + dt.timedelta(days=max([d for d in days if d > 0], default=0))
    rows = (
        await session.execute(
            select(Device, User)
            .join(User, Device.owner_id == User.id)
            .where(
                Device.revoked_at.is_(None),
                Device.replaced_by_id.is_(None),  # being replaced: the new one carries the notice
                Device.not_after <= horizon,
                Device.not_after > now - EXPIRED_NOTICE_WINDOW,
                User.is_active.is_(True),
                User.email.is_not(None),
            )
        )
    ).all()
    out: list[_Due] = []
    for device, user in rows:
        kind = notice_kind(device.not_after, now, days)
        if kind is None or not user.email or "@" not in user.email:
            continue
        out.append(
            _Due(
                device.id,
                device.name,
                device.not_after,
                user.email,
                user.first_name,
                kind,
                language=user.language,
            )
        )
    return out


async def _due_profiles(session: AsyncSession, now: dt.datetime) -> list[_Due]:
    """Devices whose Wi-Fi profile is older than the current settings: one notice per version."""
    versions = await profile_store.load_versions(session)
    if not versions:
        return []
    kind = f"{PROFILE_PREFIX}{profile_store.current(versions).version}"
    rows = (
        await session.execute(
            select(Device, User)
            .join(User, Device.owner_id == User.id)
            .where(
                Device.revoked_at.is_(None),
                Device.replaced_by_id.is_(None),
                Device.not_after > now,
                User.is_active.is_(True),
                User.email.is_not(None),
            )
        )
    ).all()
    out: list[_Due] = []
    for device, user in rows:
        if not user.email or "@" not in user.email:
            continue
        state = profile_store.profile_state(device.profile_version, versions, now)
        if state.status == "current":
            continue
        out.append(
            _Due(
                device.id,
                device.name,
                device.not_after,
                user.email,
                user.first_name,
                kind,
                state.deadline,
                user.language,
            )
        )
    return out


def build_message(
    item: _Due,
    settings: Settings,
    now: dt.datetime,
    install_language: InstallLanguage | None = None,
) -> EmailMessage:
    """In the owner's own language, else the installation default (`install_language`, or
    WIFI_LANGUAGE); with `auto` there is no browser to ask: English."""
    t = get_translator(effective_language(item, install_language or settings.language, None, None))
    local = item.not_after.astimezone(local_zone())
    when = t("mail.when", date=local.strftime(t("mail.date_format")), time=local.strftime("%H:%M"))
    url = settings.public_url.rstrip("/") or t("mail.portal_fallback")
    hello = (
        t("mail.hello_name", name=item.owner_first_name)
        if item.owner_first_name
        else t("mail.hello")
    )
    params = {"device": item.device_name, "when": when, "ssid": settings.ssid, "url": url}
    body_key = "mail.body"
    if item.kind.startswith(PROFILE_PREFIX):
        if item.deadline is not None and item.deadline > now:
            dl = item.deadline.astimezone(local_zone())
            params["when"] = t(
                "mail.when", date=dl.strftime(t("mail.date_format")), time=dl.strftime("%H:%M")
            )
            first = t("mail.profile_first", **params)
        else:
            first = t("mail.profile_first_now", **params)
        subject = t("mail.profile_subject", **params)
        body_key = "mail.profile_body"
    elif item.kind == EXPIRED:
        subject = t("mail.expired_subject", **params)
        first = t("mail.expired_first", **params)
    else:
        days_left = max(1, (item.not_after - now).days)
        subject = t.plural("mail.expiring_subject", days_left, **params)
        first = t("mail.expiring_first", **params)
    body = f"{hello}\n\n{first}\n\n{t(body_key, **params)}"
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = settings.smtp_from
    msg["To"] = item.owner_email
    domain = settings.smtp_from.rsplit("@", 1)[-1].strip("> ") or None
    msg["Message-ID"] = make_msgid(domain=domain)
    msg.set_content(body)
    return msg


def build_renew_link_message(
    owner: User,
    device_name: str,
    url: str,
    hours: int,
    settings: Settings,
    install_language: InstallLanguage | None = None,
) -> EmailMessage | None:
    """The renewal link an admin sent, mailed to the device's owner in the owner's language (else
    the installation default; `auto` = English, as for every mail). None when the owner cannot be
    mailed (inactive, or no usable address). The message holds the link: it is never logged."""
    if not owner.is_active or not owner.email or "@" not in owner.email:
        return None
    t = get_translator(effective_language(owner, install_language or settings.language, None, None))
    hello = t("mail.hello_name", name=owner.first_name) if owner.first_name else t("mail.hello")
    params = {"device": device_name, "url": url, "hours": hours, "ssid": settings.ssid}
    msg = EmailMessage()
    msg["Subject"] = t("mail.renew_link_subject", **params)
    msg["From"] = settings.smtp_from
    msg["To"] = owner.email
    domain = settings.smtp_from.rsplit("@", 1)[-1].strip("> ") or None
    msg["Message-ID"] = make_msgid(domain=domain)
    msg.set_content(f"{hello}\n\n{t('mail.renew_link_body', **params)}")
    return msg


def smtp_sender(settings: Settings) -> Sender:
    def _send(msg: EmailMessage) -> None:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15) as smtp:
            if settings.smtp_starttls:
                smtp.starttls(context=ssl.create_default_context())
            if settings.smtp_username:
                smtp.login(settings.smtp_username, settings.smtp_password.get_secret_value())
            smtp.send_message(msg)

    async def send(msg: EmailMessage) -> None:
        await asyncio.to_thread(_send, msg)

    return send


async def send_due_notices(
    session: AsyncSession, settings: Settings, send: Sender, now: dt.datetime | None = None
) -> int:
    """Send every due notice once; returns how many were sent. Never raises for a send error."""
    now = now or dt.datetime.now(dt.UTC)
    sent = 0
    install_language = await get_install_language(session, settings)
    due = await _due(session, now, settings.expiry_notice_days)
    due += await _due_profiles(session, now)
    for item in due:
        claim = (
            insert(DeviceNotice)
            .values(device_id=item.device_id, kind=item.kind, sent_at=now)
            .on_conflict_do_nothing(index_elements=["device_id", "kind"])
            .returning(DeviceNotice.id)
        )
        claimed = (await session.execute(claim)).scalar_one_or_none()
        await session.commit()
        if claimed is None:
            continue  # already sent (or being sent by the other replica)
        try:
            await send(build_message(item, settings, now, install_language))
        except Exception as exc:
            EXPIRY_EMAILS.labels("failed").inc()
            log.warning("expiry e-mail failed (%s): will retry", type(exc).__name__)
            await session.execute(delete(DeviceNotice).where(DeviceNotice.id == claimed))
            await session.commit()
            continue
        sent += 1
        EXPIRY_EMAILS.labels("sent").inc()
        log.info("expiry e-mail sent (%s)", item.kind)
    return sent
