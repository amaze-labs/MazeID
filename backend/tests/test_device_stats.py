"""Per-device connection stats on the owner's own devices page (services.device_stats)."""

import asyncio
import datetime as dt
import html
import re
import uuid

import pytest

from mazeid.models import AuthEvent, AuthResult, Device, Platform
from mazeid.services import device_stats as ds
from mazeid.services.omada_types import ClientInfo
from tests.factories import auth_client, make_app, make_user

UTC = dt.UTC
H = dt.timedelta(hours=1)
D = dt.timedelta(days=1)
# 2026-11-17 10:00 in Rome (CET, UTC+1).
FIXED = dt.datetime(2026, 11, 17, 9, 0, tzinfo=UTC)
AP_STATION = "AA-BB-CC-00-11-22:Sample-ID"


async def make_device(session, owner, name="Telefono", **kw) -> Device:
    device = Device(
        owner_id=owner.id,
        name=name,
        platform=kw.pop("platform", Platform.apple),
        serial=kw.pop("serial", uuid.uuid4().hex),
        cert_cn=str(uuid.uuid4()),
        not_after=kw.pop("not_after", dt.datetime.now(UTC) + 300 * D),
        **kw,
    )
    session.add(device)
    await session.flush()
    return device


def event(at: dt.datetime, device: Device | None, result="accept", **kw) -> AuthEvent:
    return AuthEvent(
        at=at,
        serial=device.serial if device is not None else "ab" * 16,
        device_id=device.id if device is not None else None,
        result=AuthResult(result),
        **kw,
    )


class FakeLookup:
    def __init__(self, result, delay: float = 0.0):
        self.result = result
        self.delay = delay
        self.calls: list[list[str]] = []

    async def lookup(self, macs):
        self.calls.append(list(macs))
        if self.delay:
            await asyncio.sleep(self.delay)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def _card(text: str, name: str) -> str:
    """The <li> of one device card."""
    start = text.index(f'<strong class="name">{name}</strong>')
    return text[text.rindex("<li", 0, start) : text.index("</li>", start)]


def _presence(card: str) -> str:
    """The text of a card's connected-state line."""
    m = re.search(r'<p class="presence.*?</p>', card, re.S)
    return re.sub(
        r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", m.group(0) if m else ""))
    ).strip()


def _facts(card: str) -> dict[str, str]:
    """dt -> dd text of a card's definition lists."""
    pairs = re.findall(r"<dt>(.*?)</dt>\s*<dd[^>]*>(.*?)</dd>", card, re.S)
    return {
        html.unescape(k.strip()): html.unescape(re.sub(r"<[^>]+>", "", v)).strip() for k, v in pairs
    }


# ---- service ---------------------------------------------------------------------------------


def test_window_days_are_rome_calendar_days():
    days = ds.window_days(FIXED)
    assert days[0] == dt.date(2026, 11, 11) and days[-1] == dt.date(2026, 11, 17)
    # 23:30 UTC is already the next day in Rome.
    assert ds.window_days(dt.datetime(2026, 11, 16, 23, 30, tzinfo=UTC))[-1] == dt.date(
        2026, 11, 17
    )


def test_ap_mac_from_called_station():
    assert ds.ap_mac(AP_STATION) == "AA-BB-CC-00-11-22"
    assert ds.ap_mac("aa:bb:cc:00:11:22:Sample-ID") == "AA-BB-CC-00-11-22"
    assert ds.ap_mac("aa:bb:cc:00:11:22") == "AA-BB-CC-00-11-22"
    assert ds.ap_mac("AP-Cucina") == "AP-Cucina"
    assert ds.ap_mac("weird:Sample-ID") == "weird"
    assert ds.ap_mac("") is None and ds.ap_mac(None) is None


async def test_counts_and_rome_day_buckets(session):
    owner = await make_user(session)
    d = await make_device(session, owner)
    session.add_all(
        [
            event(FIXED - H, d),  # today, in 24 h
            event(dt.datetime(2026, 11, 16, 23, 30, tzinfo=UTC), d),  # Rome 17th 00:30, 24 h
            event(dt.datetime(2026, 11, 16, 22, 30, tzinfo=UTC), d),  # Rome 16th 23:30, 24 h
            event(FIXED - 2 * D, d),  # 15th
            event(FIXED - 2 * D, d),
            event(dt.datetime(2026, 11, 10, 23, 30, tzinfo=UTC), d),  # Rome 11th 00:30: in
            event(dt.datetime(2026, 11, 10, 22, 30, tzinfo=UTC), d),  # Rome 10th 23:30: out
            event(FIXED + H, d),  # future: ignored
        ]
    )
    await session.commit()
    stats = (await ds.device_stats(session, [d.id], FIXED))[d.id]
    assert stats.day == 3
    assert stats.week == 6
    assert stats.per_day == [
        (dt.date(2026, 11, 11), 1),
        (dt.date(2026, 11, 12), 0),
        (dt.date(2026, 11, 13), 0),
        (dt.date(2026, 11, 14), 0),
        (dt.date(2026, 11, 15), 2),
        (dt.date(2026, 11, 16), 1),
        (dt.date(2026, 11, 17), 2),
    ]
    assert sum(n for _, n in stats.per_day) == stats.week
    assert stats.peak == 2


async def test_last_vlan_station_and_rejects(session):
    owner = await make_user(session)
    d = await make_device(session, owner)
    session.add_all(
        [
            event(FIXED - 3 * D, d, vlan=107, called_station="AA-BB-CC-00-00-01:Sample-ID"),
            event(FIXED - 2 * H, d, vlan=100, called_station=AP_STATION),
            event(FIXED - 5 * H, d, "reject", reason="stale_sync"),
            event(FIXED - H, d, "reject", reason="expired"),
            event(FIXED - 10 * D, d, "reject", reason="revoked"),  # outside the window
        ]
    )
    await session.commit()
    stats = (await ds.device_stats(session, [d.id], FIXED))[d.id]
    assert (stats.last_vlan, stats.last_station) == (100, AP_STATION)
    assert stats.rejected == 2 and stats.last_reject_reason == "expired"
    assert stats.week == 2


async def test_unknown_reason_is_other_and_old_reject_has_no_reason(session):
    owner = await make_user(session)
    d, old = await make_device(session, owner), await make_device(session, owner, "Vecchio")
    session.add_all(
        [
            event(FIXED - H, d, "reject", reason="something_new"),
            event(FIXED - 20 * D, old, "reject", reason="expired"),
        ]
    )
    await session.commit()
    stats = await ds.device_stats(session, [d.id, old.id], FIXED)
    assert (stats[d.id].rejected, stats[d.id].last_reject_reason) == (1, "other")
    assert (stats[old.id].rejected, stats[old.id].last_reject_reason) == (0, None)
    assert stats[old.id].per_day == [(day, 0) for day in ds.window_days(FIXED)]


async def test_only_requested_devices(session):
    me, other = await make_user(session), await make_user(session)
    mine = await make_device(session, me)
    theirs = await make_device(session, other)
    session.add_all(
        [event(FIXED - H, theirs, vlan=200), event(FIXED - H, None, "reject", reason="x")]
    )
    await session.commit()
    stats = await ds.device_stats(session, [mine.id], FIXED)
    assert set(stats) == {mine.id}
    assert (stats[mine.id].day, stats[mine.id].rejected, stats[mine.id].last_vlan) == (0, 0, None)


async def test_no_devices_no_queries(session):
    assert await ds.device_stats(session, [], FIXED) == {}


# ---- page ------------------------------------------------------------------------------------


@pytest.fixture
def labelled(web_settings):
    return web_settings.model_copy(update={"vlan_labels": {100: "Clients", 107: "Ospiti"}})


async def test_card_shows_stats(labelled, session):
    now = dt.datetime.now(UTC)
    user = await make_user(session, group_vlan=107)
    d = await make_device(session, user, "Pixel", last_mac="aa:bb:cc:dd:ee:01", last_ap=AP_STATION)
    session.add_all(
        [
            event(now - H, d, vlan=100, called_station=AP_STATION),
            event(now - 2 * H, d, vlan=100, called_station=AP_STATION),
            event(now - 3 * D, d, vlan=100, called_station=AP_STATION),
        ]
    )
    await session.commit()
    async with auth_client(labelled, session, user) as c:
        r = await c.get("/devices")
    assert r.status_code == 200
    facts = _facts(_card(r.text, "Pixel"))
    assert facts["Collegamenti"] == "2 in 24 h · 3 in 7 giorni"
    assert facts["Rete"] == "100 · Clients"  # last join, not the group VLAN
    assert facts["Ultimo access point"] == "AA-BB-CC-00-11-22"
    assert "Sconosciuto" in _presence(_card(r.text, "Pixel"))  # no accounting, no lookup
    # Existing facts are still there.
    for key in ("Creato", "Scade", "Ultimo collegamento"):
        assert key in facts
    # The 14-day strip is gone (deliberate): the card shows last access and where, not a chart.
    assert "strip" not in r.text and "Ultimi 7 giorni" not in r.text
    assert facts["Ultimo collegamento"] != "—"
    assert d.serial not in r.text
    assert "tentativ" not in r.text


async def test_vlan_falls_back_to_effective(labelled, session):
    user = await make_user(session, group_vlan=107)
    await make_device(session, user, "Nuovo")
    await make_device(session, user, "Eccezione", vlan_override=100)
    await session.commit()
    async with auth_client(labelled, session, user) as c:
        r = await c.get("/devices")
    assert _facts(_card(r.text, "Nuovo"))["Rete"] == "107 · Ospiti"
    assert _facts(_card(r.text, "Eccezione"))["Rete"] == "100 · Clients"
    nuovo = _facts(_card(r.text, "Nuovo"))
    assert nuovo["Ultimo access point"] == "—"
    assert nuovo["Collegamenti"] == "0 in 24 h · 0 in 7 giorni"


async def test_ap_fallback_to_device_last_ap(labelled, session):
    """No accepted join in the events (pruned): the device's last_ap is used."""
    user = await make_user(session)
    await make_device(session, user, "Vecchio", last_ap="aa:bb:cc:00:11:33:Sample-ID")
    await session.commit()
    async with auth_client(labelled, session, user) as c:
        r = await c.get("/devices")
    assert _facts(_card(r.text, "Vecchio"))["Ultimo access point"] == "AA-BB-CC-00-11-33"


async def test_ip_and_ap_name_from_lookup(labelled, session):
    user = await make_user(session)
    now = dt.datetime.now(UTC)
    on = await make_device(session, user, "Acceso", last_mac="aa:bb:cc:dd:ee:01")
    await make_device(session, user, "Spento", last_mac="AA-BB-CC-DD-EE-02")
    await make_device(session, user, "Mai visto")
    session.add(event(now - H, on, vlan=100, called_station=AP_STATION))
    await session.commit()
    fake = FakeLookup(
        {
            "AA-BB-CC-DD-EE-01": ClientInfo("10.0.100.55", "AP-Cucina", "Sample-ID", True),
            "AA-BB-CC-DD-EE-02": ClientInfo(None, None, None, False),
        }
    )
    app = make_app(labelled, session)
    app.state.ip_lookup = fake
    async with auth_client(labelled, session, user, app) as c:
        r = await c.get("/devices")
    acceso = _facts(_card(r.text, "Acceso"))
    assert "Connesso" in _presence(_card(r.text, "Acceso"))
    assert "IP 10.0.100.55" in _presence(_card(r.text, "Acceso"))
    assert acceso["Ultimo access point"] == "AP-Cucina"
    assert "Non connesso" in _presence(_card(r.text, "Spento"))
    assert "Sconosciuto" in _presence(_card(r.text, "Mai visto"))
    assert fake.calls == [["AA-BB-CC-DD-EE-01", "AA-BB-CC-DD-EE-02"]]  # one lookup for all


@pytest.mark.parametrize("result", [RuntimeError("omada down"), None])
async def test_ip_lookup_failure_shows_dash(labelled, session, result):
    user = await make_user(session)
    await make_device(session, user, "Acceso", last_mac="aa:bb:cc:dd:ee:01")
    await session.commit()
    app = make_app(labelled, session)
    app.state.ip_lookup = FakeLookup(result)
    async with auth_client(labelled, session, user, app) as c:
        r = await c.get("/devices")
    assert r.status_code == 200
    assert "Sconosciuto" in _presence(_card(r.text, "Acceso"))
    assert "Non connesso" not in r.text


async def test_slow_ip_lookup_is_cut_short(labelled, session, monkeypatch):
    from mazeid.web import devices as web_devices

    monkeypatch.setattr(web_devices, "IP_LOOKUP_TIMEOUT_S", 0.05)
    user = await make_user(session)
    await make_device(session, user, "Acceso", last_mac="aa:bb:cc:dd:ee:01")
    await session.commit()
    info = {"AA-BB-CC-DD-EE-01": ClientInfo("10.0.0.1", None, None, True)}
    app = make_app(labelled, session)
    app.state.ip_lookup = FakeLookup(info, delay=1.0)
    loop = asyncio.get_running_loop()
    async with auth_client(labelled, session, user, app) as c:
        start = loop.time()
        r = await c.get("/devices")
        elapsed = loop.time() - start
    assert r.status_code == 200 and elapsed < 0.8
    assert "Sconosciuto" in _presence(_card(r.text, "Acceso"))


async def test_rejected_warning_only_when_present(labelled, session):
    now = dt.datetime.now(UTC)
    user = await make_user(session)
    expired = await make_device(session, user, "Scaduto", not_after=now - D)
    ok = await make_device(session, user, "Buono")
    session.add_all(
        [
            event(now - 2 * H, expired, "reject", reason="expired"),
            event(now - H, expired, "reject", reason="expired"),
            event(now - H, ok, vlan=100),
        ]
    )
    await session.commit()
    async with auth_client(labelled, session, user) as c:
        r = await c.get("/devices")
    card = _card(r.text, "Scaduto")
    assert "device-warn" in card
    assert "2 tentativi rifiutati negli ultimi 7 giorni" in card
    assert "Ultimo motivo: Certificato scaduto" in card
    assert "device-warn" not in _card(r.text, "Buono")


async def test_other_users_events_never_show(labelled, session):
    now = dt.datetime.now(UTC)
    me = await make_user(session)
    other = await make_user(session)
    mine = await make_device(session, me, "Mio", last_mac="aa:bb:cc:dd:ee:01")
    theirs = await make_device(
        session, other, "Altrui", last_mac="aa:bb:cc:dd:ee:01", last_ap="AP-Segreto"
    )
    session.add_all(
        [
            event(now - H, theirs, vlan=100, called_station="AA-BB-CC-99-99-99:Sample-ID"),
            event(now - H, theirs, "reject", reason="revoked"),
            event(now - H, None, "reject", reason="unknown_serial", mac="aa:bb:cc:dd:ee:01"),
        ]
    )
    await session.commit()
    async with auth_client(labelled, session, me) as c:
        r = await c.get("/devices")
    assert "Altrui" not in r.text and "AP-Segreto" not in r.text
    assert "AA-BB-CC-99-99-99" not in r.text and "device-warn" not in r.text
    facts = _facts(_card(r.text, "Mio"))
    assert facts["Collegamenti"] == "0 in 24 h · 0 in 7 giorni"
    assert theirs.serial not in r.text and mine.serial not in r.text


async def test_card_in_english(labelled, session):
    now = dt.datetime.now(UTC)
    user = await make_user(session)
    d = await make_device(session, user, "Pixel", not_after=now - D)
    session.add_all(
        [
            event(now - H, d, vlan=100, called_station=AP_STATION),
            event(now - H, d, "reject", reason="expired"),
        ]
    )
    await session.commit()
    english = labelled.model_copy(update={"language": "en"})
    async with auth_client(english, session, user) as c:
        r = await c.get("/devices")
    facts = _facts(_card(r.text, "Pixel"))
    assert facts["Connections"] == "1 in 24 h · 1 in 7 days"
    assert facts["Network"] == "100 · Clients"
    assert facts["Last access point"] == "AA-BB-CC-00-11-22"
    assert "Unknown" in _presence(_card(r.text, "Pixel"))
    assert "1 rejected attempt in the last 7 days" in r.text
    assert "Last reason: Expired certificate" in r.text
    assert "Connections per day" not in r.text  # no activity strip on the card
