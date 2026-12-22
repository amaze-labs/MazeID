import datetime as dt
import uuid
from email.message import EmailMessage

import pytest
from sqlalchemy import func, select

from mazeid.config import Settings
from mazeid.i18n import get_translator
from mazeid.models import Device, DeviceNotice, Platform
from mazeid.services.notifications import (
    EXPIRED,
    notice_kind,
    notifications_enabled,
    send_due_notices,
)
from tests.factories import SAMPLE, make_user

NOW = dt.datetime(2026, 11, 17, 10, 0, tzinfo=dt.UTC)
DAYS = [30, 7, 1]


def _settings(**kw):
    return Settings(
        **{**SAMPLE, "env": "dev", **{k: kw.pop(k) for k in ("language",) if k in kw}},
        public_url="https://wifi.example.test",
        smtp_host="smtp.example.test",
        smtp_from="Casa <noreply@example.test>",
        **kw,
    )


async def _device(session, owner, *, left: dt.timedelta, revoked=False, name="iPhone"):
    d = Device(
        id=uuid.uuid4(),
        owner_id=owner.id,
        name=name,
        platform=Platform.apple,
        serial=uuid.uuid4().hex,
        cert_cn=str(uuid.uuid4()),
        not_after=NOW + left,
        revoked_at=NOW if revoked else None,
    )
    session.add(d)
    await session.flush()
    return d


class Outbox:
    def __init__(self, fail=False):
        self.sent: list[EmailMessage] = []
        self.fail = fail

    async def __call__(self, msg: EmailMessage) -> None:
        if self.fail:
            raise OSError("smtp down")
        self.sent.append(msg)


@pytest.mark.parametrize(
    ("left", "kind"),
    [
        (dt.timedelta(days=40), None),
        (dt.timedelta(days=30), "expiry-30"),
        (dt.timedelta(days=20), "expiry-30"),
        (dt.timedelta(days=5), "expiry-7"),  # first seen at 5 days: the 7-day notice, not 30 + 7
        (dt.timedelta(hours=3), "expiry-1"),
        (dt.timedelta(hours=-2), EXPIRED),
        (dt.timedelta(days=-30), None),  # expired long ago: no mail
    ],
)
def test_notice_kind(left, kind):
    assert notice_kind(NOW + left, NOW, DAYS) == kind


def test_enabled_only_with_host_and_from():
    assert not notifications_enabled(Settings(env="dev"))
    assert not notifications_enabled(Settings(env="dev", smtp_host="h"))
    assert notifications_enabled(Settings(env="dev", smtp_host="h", smtp_from="a@b"))


def test_notice_days_from_env_string():
    assert Settings(env="dev", expiry_notice_days="14, 3").expiry_notice_days == [14, 3]


async def test_sends_once_with_consequences_and_renew_steps(session):
    owner = await make_user(session, email="anna@example.test", display_name="Anna Rossi")
    await _device(session, owner, left=dt.timedelta(days=6), name="iPhone di Anna")
    await session.commit()
    out = Outbox()
    assert await send_due_notices(session, _settings(), out, now=NOW) == 1
    msg = out.sent[0]
    assert msg["To"] == "anna@example.test"
    assert msg["From"] == "Casa <noreply@example.test>"
    assert "scade tra 6 giorni" in msg["Subject"] and "iPhone di Anna" in msg["Subject"]
    body = msg.get_content()
    assert body.startswith("Ciao Anna,")
    assert "non si collega più" in body  # the consequence
    assert "https://wifi.example.test" in body and "Rinnova" in body  # how to renew
    # Second cycle (or the other replica): nothing more.
    assert await send_due_notices(session, _settings(), out, now=NOW) == 0
    assert len(out.sent) == 1


async def test_each_threshold_then_expired(session):
    owner = await make_user(session)
    d = await _device(session, owner, left=dt.timedelta(days=25))
    await session.commit()
    out = Outbox()
    for when in (NOW, NOW + dt.timedelta(days=19), NOW + dt.timedelta(days=24, hours=12)):
        await send_due_notices(session, _settings(), out, now=when)
    await send_due_notices(session, _settings(), out, now=d.not_after + dt.timedelta(hours=1))
    kinds = (await session.execute(select(DeviceNotice.kind).order_by(DeviceNotice.id))).scalars()
    assert list(kinds) == ["expiry-30", "expiry-7", "expiry-1", EXPIRED]
    assert "è scaduto" in out.sent[-1]["Subject"]


async def test_skips_revoked_inactive_and_no_email(session):
    a = await make_user(session)
    await _device(session, a, left=dt.timedelta(days=3), revoked=True)
    b = await make_user(session, is_active=False)
    await _device(session, b, left=dt.timedelta(days=3))
    c = await make_user(session, email=None)
    await _device(session, c, left=dt.timedelta(days=3))
    await session.commit()
    out = Outbox()
    assert await send_due_notices(session, _settings(), out, now=NOW) == 0
    assert out.sent == []


async def test_failed_send_is_retried_next_cycle(session):
    owner = await make_user(session)
    await _device(session, owner, left=dt.timedelta(days=3))
    await session.commit()
    assert await send_due_notices(session, _settings(), Outbox(fail=True), now=NOW) == 0
    assert (await session.execute(select(func.count(DeviceNotice.id)))).scalar_one() == 0
    out = Outbox()
    assert await send_due_notices(session, _settings(), out, now=NOW) == 1


async def test_background_loop_sends_notices_hourly(session):
    from mazeid.services.background import BackgroundLoop

    owner = await make_user(session)
    # The loop reads the real clock: expire 3 days from now, not from the fixed NOW.
    await _device(session, owner, left=dt.datetime.now(dt.UTC) - NOW + dt.timedelta(days=3))
    await session.commit()

    class _SM:
        def __call__(self):
            return self

        async def __aenter__(self):
            return session

        async def __aexit__(self, *a):
            return False

    t = [0.0]
    out = Outbox()
    loop = BackgroundLoop(_SM(), None, _settings(), clock=lambda: t[0], sender=out)
    await loop.tick()
    assert len(out.sent) == 1


async def test_superseded_device_gets_no_notice(session):
    owner = await make_user(session)
    new = await _device(session, owner, left=dt.timedelta(days=3), name="new")
    old = await _device(session, owner, left=dt.timedelta(days=3), name="old")
    old.replaced_by_id = new.id
    old.grace_until = NOW + dt.timedelta(days=7)
    await session.commit()
    out = Outbox()
    assert await send_due_notices(session, _settings(), out, now=NOW) == 1
    assert "new" in out.sent[0]["Subject"] + out.sent[0].get_content()


async def _save(session, owner, security, days=14, now=NOW):
    from mazeid.services import profile_store

    await profile_store.save_security(session, security, days, owner, now=now)
    await session.commit()


async def test_profile_notice_once_per_outdated_device(session):
    owner = await make_user(session, email="anna@example.test", display_name="Anna Rossi")
    old = await _device(session, owner, left=dt.timedelta(days=200), name="Old phone")
    await session.commit()
    out = Outbox()
    assert (
        await send_due_notices(session, _settings(language="en"), out, now=NOW) == 0
    )  # all current
    await _save(session, owner, "wpa2")
    assert await send_due_notices(session, _settings(language="en"), out, now=NOW) == 1
    msg = out.sent[0]
    text = msg["Subject"] + msg.get_content()
    assert "Old phone" in text and "reinstall" in msg["Subject"].lower()
    assert "2026-12-01 at" in msg.get_content()  # deadline NOW + 14 days (Rome time)
    assert msg["To"] == "anna@example.test"
    kinds = (await session.execute(select(DeviceNotice.kind))).scalars().all()
    assert kinds == ["profile_v2"]
    assert old.id is not None
    assert (
        await send_due_notices(session, _settings(language="en"), out, now=NOW) == 0
    )  # second run: nothing


async def test_profile_notice_already_refused_and_new_version_mails_again(session):
    owner = await make_user(session, email="anna@example.test")
    await _device(session, owner, left=dt.timedelta(days=200))
    await session.commit()
    out = Outbox()
    await _save(session, owner, "wpa2", days=0)  # deadline now: refused already
    assert await send_due_notices(session, _settings(language="en"), out, now=NOW) == 1
    assert "no longer accepted" in out.sent[0].get_content()
    await _save(session, owner, "wpa2_wpa3", days=7)
    assert await send_due_notices(session, _settings(language="en"), out, now=NOW) == 1
    kinds = sorted((await session.execute(select(DeviceNotice.kind))).scalars().all())
    assert kinds == ["profile_v2", "profile_v3"]


async def test_profile_notice_skips_replaced_revoked_expired_and_current(session):
    owner = await make_user(session, email="anna@example.test")
    new = await _device(session, owner, left=dt.timedelta(days=200), name="new")
    await _save(session, owner, "wpa2")  # `new` is now outdated too
    old = await _device(session, owner, left=dt.timedelta(days=200), name="old")
    old.replaced_by_id = new.id
    await _device(session, owner, left=dt.timedelta(days=200), revoked=True, name="revoked")
    await _device(session, owner, left=dt.timedelta(days=-1), name="expired")
    cur = await _device(session, owner, left=dt.timedelta(days=200), name="current")
    cur.profile_version = 2
    await session.commit()
    out = Outbox()
    await send_due_notices(session, _settings(language="en"), out, now=NOW)
    profile = [m for m in out.sent if "Reinstall" in m["Subject"]]
    assert len(profile) == 1 and "new" in profile[0]["Subject"]


async def test_profile_notice_failed_send_retried(session):
    owner = await make_user(session, email="anna@example.test")
    await _device(session, owner, left=dt.timedelta(days=200))
    await _save(session, owner, "wpa2")
    assert (
        await send_due_notices(session, _settings(language="en"), Outbox(fail=True), now=NOW) == 0
    )
    out = Outbox()
    assert await send_due_notices(session, _settings(language="en"), out, now=NOW) == 1


async def test_profile_mail_uses_profile_body_and_expiry_mail_unchanged(session):
    en = get_translator("en")
    owner = await make_user(session, email="anna@example.test")
    await _device(session, owner, left=dt.timedelta(days=200), name="Laptop")
    await _device(session, owner, left=dt.timedelta(days=6), name="Phone")
    await session.commit()
    await _save(session, owner, "wpa2")
    out = Outbox()
    assert await send_due_notices(session, _settings(language="en"), out, now=NOW) == 3
    by_kind = {("reinstall" in m["Subject"].lower(), "Phone" in m["Subject"]): m for m in out.sent}
    profile_laptop = by_kind[(True, False)].get_content()
    expiry_phone = by_kind[(False, True)].get_content()
    profile_tail = en("mail.profile_body", device="Laptop", url="https://wifi.example.test")
    assert profile_tail.strip() in profile_laptop
    assert "7 days at most" not in profile_laptop
    assert "another network" in profile_laptop
    assert "7 days at most" in expiry_phone
    assert "another network" not in expiry_phone
