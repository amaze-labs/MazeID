import datetime as dt
import uuid
from types import SimpleNamespace

from mazeid.models import Device, Platform, WifiAp, WifiSession
from mazeid.services.omada_types import ClientInfo
from mazeid.services.presence import (
    ACCT_FRESH,
    interim_for,
    is_private_mac,
    live_state,
    presence_for,
)
from tests.factories import make_user

NOW = dt.datetime.now(dt.UTC)
BSSID = "AA-BB-CC-00-11-22"
MAC = "02-AA-BB-CC-DD-01"


def req(lookups=None):
    return SimpleNamespace(
        app=SimpleNamespace(state=SimpleNamespace(ip_lookups=lookups or {}, sites=()))
    )


class FakeLookup:
    def __init__(self, answer):
        self.answer = answer  # mac -> ClientInfo, or None for "failed"
        self.calls: list[list[str]] = []

    async def lookup(self, macs):
        self.calls.append(list(macs))
        if self.answer is None:
            return None
        return {m: self.answer.get(m, ClientInfo(None, None, None, False)) for m in macs}


async def make_device(session, **kw):
    owner = await make_user(session)
    kw.setdefault("last_mac", MAC)
    kw.setdefault("last_ap", f"{BSSID}:Sample-ID")
    kw.setdefault("last_site", "site-a")
    d = Device(
        id=uuid.uuid4(),
        owner_id=owner.id,
        name="x",
        platform=Platform.android,
        serial=uuid.uuid4().hex,
        cert_cn=str(uuid.uuid4()),
        not_after=NOW + dt.timedelta(days=300),
        **kw,
    )
    session.add(d)
    await session.flush()
    return d


async def make_ap(session, **kw):
    kw.setdefault("bssids", [BSSID])
    kw.setdefault("site", "site-a")
    kw.setdefault("last_acct_at", NOW - dt.timedelta(minutes=1))
    ap = WifiAp(
        nas_key=kw.pop("nas_key", uuid.uuid4().hex[:12]),
        first_seen=NOW,
        last_seen=NOW,
        **kw,
    )
    session.add(ap)
    await session.flush()
    return ap


async def make_session(session, device, ap, age_s=10, **kw):
    s = WifiSession(
        nas_key=ap.nas_key if ap else "n",
        session_id=uuid.uuid4().hex[:16],
        device_id=device.id,
        mac=kw.pop("mac", MAC),
        ap_id=ap.id if ap else None,
        called_station=f"{BSSID}:Sample-ID",
        framed_ip=kw.pop("framed_ip", "10.0.70.1"),
        started_at=kw.pop("started_at", NOW - dt.timedelta(hours=1)),
        last_update_at=NOW - dt.timedelta(seconds=age_s),
        **kw,
    )
    session.add(s)
    await session.flush()
    return s


def test_helpers():
    assert interim_for(None) == 300  # the portal's own default (WIFI_ACCT_INTERIM_S)
    assert interim_for(SimpleNamespace(interim_s=60)) == 60
    assert interim_for(SimpleNamespace(interim_s=None)) == 300
    assert interim_for(SimpleNamespace(interim_s=None), 1200) == 1200
    assert is_private_mac("3a-11-22-33-44-55") is True
    assert is_private_mac("40-11-22-33-44-55") is False
    assert ACCT_FRESH == dt.timedelta(hours=1)
    stopped = SimpleNamespace(stopped_at=NOW, last_update_at=NOW)
    assert live_state(stopped, None, NOW) == "not_connected"  # type: ignore[arg-type]


async def test_connected_from_session(session):
    ap = await make_ap(session, name="Sample-AP")
    d = await make_device(session)
    s = await make_session(session, d, ap)
    p = (await presence_for(req(), session, [d], NOW))[d.id]
    assert p.state == "connected"
    assert p.source == "radius"
    assert p.ip == "10.0.70.1"
    assert p.ap == "Sample-AP"
    assert p.since == s.started_at
    assert p.mac == MAC


async def test_ap_falls_back_to_bssid(session):
    ap = await make_ap(session)
    d = await make_device(session)
    await make_session(session, d, ap)
    p = (await presence_for(req(), session, [d], NOW))[d.id]
    assert p.ap == BSSID


async def test_stale_then_not_connected(session):
    ap = await make_ap(session, interim_s=100)
    d1 = await make_device(session)
    d2 = await make_device(session)
    await make_session(session, d1, ap, age_s=260)
    await make_session(session, d2, ap, age_s=310)
    res = await presence_for(req(), session, [d1, d2], NOW)
    assert res[d1.id].state == "stale"
    assert res[d2.id].state == "not_connected"


async def test_learned_interim_used(session):
    ap = await make_ap(session, interim_s=60)
    d = await make_device(session)
    await make_session(session, d, ap, age_s=200)
    assert (await presence_for(req(), session, [d], NOW))[d.id].state == "not_connected"


async def test_unknown_when_ap_never_sent_accounting(session):
    await make_ap(session, last_acct_at=None)
    d = await make_device(session)
    assert (await presence_for(req(), session, [d], NOW))[d.id].state == "unknown"


async def test_unknown_when_accounting_stopped_an_hour_ago(session):
    await make_ap(session, last_acct_at=NOW - dt.timedelta(hours=1, minutes=1))
    d = await make_device(session)
    assert (await presence_for(req(), session, [d], NOW))[d.id].state == "unknown"


async def test_not_connected_when_ap_reports_but_no_session(session):
    await make_ap(session, last_acct_at=NOW - dt.timedelta(minutes=5))
    seen = NOW - dt.timedelta(days=1)
    d = await make_device(session, last_seen_at=seen)
    p = (await presence_for(req(), session, [d], NOW))[d.id]
    assert p.state == "not_connected"
    assert p.last_seen == seen


async def test_site_fallback_when_last_ap_unknown(session):
    await make_ap(session, bssids=[], last_acct_at=NOW - dt.timedelta(minutes=5))
    d = await make_device(session, last_ap=None)
    assert (await presence_for(req(), session, [d], NOW))[d.id].state == "not_connected"
    stale = await make_device(session, last_ap=None, last_site="site-b")
    await make_ap(session, bssids=[], site="site-b", last_acct_at=None)
    assert (await presence_for(req(), session, [stale], NOW))[stale.id].state == "unknown"


async def test_roaming_latest_session_wins(session):
    ap1 = await make_ap(session, name="Sample-AP-1", bssids=["AA-BB-CC-00-11-33"])
    ap2 = await make_ap(session, name="Sample-AP-2")
    d = await make_device(session)
    await make_session(session, d, ap1, age_s=500)
    await make_session(session, d, ap2, age_s=20)
    p = (await presence_for(req(), session, [d], NOW))[d.id]
    assert p.ap == "Sample-AP-2"
    assert p.state == "connected"


async def test_private_mac_flag(session):
    ap = await make_ap(session)
    d1 = await make_device(session, last_mac="3a-11-22-33-44-55")
    d2 = await make_device(session, last_mac="40-11-22-33-44-55")
    await make_session(session, d1, ap, mac="3A-11-22-33-44-55")
    await make_session(session, d2, ap, mac="40-11-22-33-44-55")
    res = await presence_for(req(), session, [d1, d2], NOW)
    assert res[d1.id].private_mac is True
    assert res[d2.id].private_mac is False


async def test_new_address_hint(session):
    ap = await make_ap(session)
    d = await make_device(session)
    await make_session(session, d, ap, mac="02-AA-BB-CC-DD-99")
    assert (await presence_for(req(), session, [d], NOW))[d.id].new_address is True
    d2 = await make_device(session)
    await make_session(session, d2, ap)
    assert (await presence_for(req(), session, [d2], NOW))[d2.id].new_address is False


async def test_controller_fallback_used_when_no_accounting(session):
    await make_ap(session, last_acct_at=None)
    d = await make_device(session, last_site="site-a")
    info = ClientInfo("10.0.70.9", "Sample-AP", "Sample-ID", True)
    lookup = FakeLookup({MAC: info})
    p = (await presence_for(req({"site-a": lookup}), session, [d], NOW))[d.id]
    assert (p.state, p.source, p.ip, p.ap) == ("connected", "controller", "10.0.70.9", "Sample-AP")


async def test_controller_fallback_not_connected_and_failure(session):
    await make_ap(session, last_acct_at=None)
    d = await make_device(session)
    p = (await presence_for(req({"site-a": FakeLookup({})}), session, [d], NOW))[d.id]
    assert (p.state, p.source) == ("not_connected", "controller")
    p = (await presence_for(req({"site-a": FakeLookup(None)}), session, [d], NOW))[d.id]
    assert (p.state, p.source) == ("unknown", None)


async def test_controller_enriches_radius_session(session):
    ap = await make_ap(session)
    d = await make_device(session)
    await make_session(session, d, ap)
    info = ClientInfo("10.9.9.9", "Other-AP", "Sample-ID", False, host_name="host-1", model="M1")
    p = (await presence_for(req({"site-a": FakeLookup({MAC: info})}), session, [d], NOW))[d.id]
    assert (p.state, p.source, p.ip) == ("connected", "radius", "10.0.70.1")
    assert (p.host_name, p.model) == ("host-1", "M1")


async def test_not_connected_radius_does_not_call_controller(session):
    ap = await make_ap(session)
    d = await make_device(session)
    await make_session(session, d, ap, age_s=5000)
    lookup = FakeLookup({})
    p = (await presence_for(req({"site-a": lookup}), session, [d], NOW))[d.id]
    assert p.state == "not_connected"
    assert lookup.calls == []


async def test_revoked_device_is_not_connected_without_lookup(session):
    ap = await make_ap(session)
    d = await make_device(session, revoked_at=NOW - dt.timedelta(days=1))
    await make_session(session, d, ap)
    lookup = FakeLookup({})
    p = (await presence_for(req({"site-a": lookup}), session, [d], NOW))[d.id]
    assert p.state == "not_connected"
    assert lookup.calls == []


async def test_live_session_beats_newer_stopped_one(session):
    ap1 = await make_ap(session, name="Sample-AP-1", bssids=["AA-BB-CC-00-11-33"])
    ap2 = await make_ap(session, name="Sample-AP-2")
    d = await make_device(session)
    await make_session(session, d, ap2, age_s=300)
    await make_session(session, d, ap1, age_s=5, stopped_at=NOW - dt.timedelta(seconds=5))
    p = (await presence_for(req(), session, [d], NOW))[d.id]
    assert (p.state, p.ap) == ("connected", "Sample-AP-2")


async def test_roamed_to_silent_ap_is_unknown_then_controller(session):
    ap1 = await make_ap(session, bssids=["AA-BB-CC-00-11-33"])
    await make_ap(session, last_acct_at=None)  # AP2 holds BSSID of last_ap, never reported
    d = await make_device(session)
    await make_session(session, d, ap1, age_s=7200, stopped_at=NOW - dt.timedelta(seconds=7200))
    assert (await presence_for(req(), session, [d], NOW))[d.id].state == "unknown"
    info = ClientInfo("10.0.70.9", "Sample-AP", "Sample-ID", True)
    p = (await presence_for(req({"site-a": FakeLookup({MAC: info})}), session, [d], NOW))[d.id]
    assert (p.state, p.source, p.ip) == ("connected", "controller", "10.0.70.9")


async def test_silent_ap_with_old_closed_session_is_unknown(session):
    ap = await make_ap(session, last_acct_at=NOW - dt.timedelta(hours=2))
    d = await make_device(session)
    await make_session(session, d, ap, age_s=7000, stopped_at=NOW - dt.timedelta(seconds=7000))
    assert (await presence_for(req(), session, [d], NOW))[d.id].state == "unknown"


async def test_device_without_mac_stays_unknown_with_controller(session):
    await make_ap(session, last_acct_at=None)
    d = await make_device(session, last_mac=None)
    p = (await presence_for(req({"site-a": FakeLookup({})}), session, [d], NOW))[d.id]
    assert (p.state, p.source) == ("unknown", None)


async def test_null_interim_falls_back_to_the_configured_interval(session):
    """No interim_s on the AP: the interval the portal told it to use (acct_interim_s) rules."""
    ap = await make_ap(session, interim_s=None)
    d = await make_device(session)
    await make_session(session, d, ap, age_s=13 * 60)  # > 2.5 x 300
    p300 = (await presence_for(req(), session, [d], NOW, default_interim_s=300))[d.id]
    assert p300.state == "stale"
    d2 = await make_device(session)
    await make_session(session, d2, ap, age_s=25 * 60)  # < 2.5 x 1200
    p1200 = (await presence_for(req(), session, [d2], NOW, default_interim_s=1200))[d2.id]
    assert p1200.state == "connected"
