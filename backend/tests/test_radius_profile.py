"""RADIUS and profile versions: an out-of-date profile is refused after the deadline."""

import datetime as dt
import json
from pathlib import Path

import pytest
from pydantic import SecretStr

from mazeid.models import Platform
from mazeid.radius import REASONS
from mazeid.services import profile_store
from mazeid.services.devices import create_device, renew_device
from tests.test_radius import SECRET, _body, _device, _events, _post, _reason, _user, _vlan


@pytest.fixture
def radius_settings(web_settings):
    return web_settings.model_copy(update={"radius_shared_secret": SecretStr(SECRET)})


I18N = Path(__file__).parent.parent / "mazeid" / "i18n"


async def _v1_device(session):
    owner = await _user(session)
    return owner, await _device(session, owner, profile_version=1)


async def test_to_reinstall_device_still_accepted(radius_settings, session):
    owner, device = await _v1_device(session)
    await profile_store.save_security(session, "wpa2", 14, owner)
    assert _vlan(await _post(radius_settings, session, _body(device))) == "100"


async def test_outdated_device_rejected_after_deadline(radius_settings, session):
    owner, device = await _v1_device(session)
    await profile_store.save_security(session, "wpa2", 0, owner)
    resp = await _post(radius_settings, session, _body(device))
    assert resp.status_code == 403
    assert _reason(resp) == "profile_outdated"
    events = await _events(session)
    assert [e.reason for e in events] == ["profile_outdated"]


async def test_device_in_renew_grace_rejected_when_outdated(radius_settings, session, issuing_ca):
    owner = await _user(session)
    old, _ = await create_device(
        session, owner, "tel", Platform.android, ca=issuing_ca, settings=radius_settings
    )
    await profile_store.save_security(session, "wpa2", 0, owner)
    new, _ = await renew_device(session, old, owner, ca=issuing_ca, settings=radius_settings)
    assert old.replaced_by_id is not None
    assert _reason(await _post(radius_settings, session, _body(old))) == "profile_outdated"
    assert _vlan(await _post(radius_settings, session, _body(new))) == "100"


async def test_ended_grace_and_outdated_is_refused_as_revoked(radius_settings, session):
    owner = await _user(session)
    new = await _device(session, owner)
    old = await _device(
        session,
        owner,
        profile_version=1,
        replaced_by_id=new.id,
        grace_until=dt.datetime.now(dt.UTC) - dt.timedelta(hours=1),
    )
    await profile_store.save_security(session, "wpa2", 0, owner)
    resp = await _post(radius_settings, session, _body(old))
    assert resp.status_code == 403
    assert _reason(resp) == "revoked"  # the grace check comes before the profile one


async def test_undo_then_new_change_keeps_v1_accepted(radius_settings, session):
    """v2's deadline passed while undone by v3; v4 (14 days) must not refuse v1 devices at once."""
    owner, device = await _v1_device(session)
    now = dt.datetime.now(dt.UTC)
    await profile_store.save_security(session, "wpa2", 0, owner, now - dt.timedelta(days=9))
    await profile_store.save_security(session, "wpa3", 0, owner, now - dt.timedelta(days=5))
    await profile_store.save_security(session, "wpa2", 14, owner, now)
    assert _vlan(await _post(radius_settings, session, _body(device))) == "100"


async def test_undo_readmits_devices(radius_settings, session):
    owner, device = await _v1_device(session)
    await profile_store.save_security(session, "wpa2", 0, owner)
    await profile_store.save_security(session, "wpa3", 0, owner)
    assert _vlan(await _post(radius_settings, session, _body(device))) == "100"


def test_reason_label_exists():
    from mazeid.metrics import RADIUS_REQUESTS

    assert "profile_outdated" in REASONS
    for lang in ("en", "it"):
        assert json.loads((I18N / f"{lang}.json").read_text())["reason.profile_outdated"]
    RADIUS_REQUESTS.labels("reject", "profile_outdated", "default")  # series are label-valid
