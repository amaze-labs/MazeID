"""Autenticazioni: RADIUS statistics for the admin (/admin/auth) and the JSON its live feed polls.

Read-only. The page is complete without JavaScript (an "Aggiorna" link reloads it); `live.js` only
adds the polling of `events.json`.
"""

import asyncio
import datetime as dt
import json
import logging
import re
import time
from dataclasses import dataclass
from typing import Annotated, Any
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, status
from fastapi.responses import JSONResponse, Response
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.auth.deps import AdminUser
from mazeid.config import Settings
from mazeid.db import get_session
from mazeid.i18n import Translator
from mazeid.models import AuthEvent, AuthResult, Device, User
from mazeid.services.access_points import access_points, cached_access_points
from mazeid.services.auth_stats import (
    DEFAULT_WINDOW,
    FEED_MAX,
    WINDOWS,
    AuthStats,
    FeedEvent,
    PreRejectRow,
    ap_mac,
    auth_stats,
    pre_rejects,
    recent_events,
)
from mazeid.services.install_links import renewable
from mazeid.services.omada_types import ApInfo, normalize_mac
from mazeid.services.sessions import open_clients_by_ap
from mazeid.site_registry import fresh_sites
from mazeid.tz import local_zone
from mazeid.web.clients import _one, lookup_for
from mazeid.web.templating import format_dt, render, translator

log = logging.getLogger(__name__)

router = APIRouter(prefix="/admin/auth", dependencies=[Depends(fresh_sites)])

Session = Annotated[AsyncSession, Depends(get_session)]
NO_STORE = {"Cache-Control": "no-store"}
PAGE_FEED = 20
# The device glyph by platform (ui/icons.html platform_icon); a certificate with no device: shield.
_ICONS = {"apple": "phone", "android": "android", "windows": "laptop", "linux": "terminal"}
CLIENTS_TIMEOUT_S = 2.0
APS_TIMEOUT_S = 2.0
CLIENTS_MAX_MACS = 500

# Chart geometry (the SVG's own coordinate system: 1000 wide, bars grow from y = BASE).
CHART_W = 1000
CHART_BASE = 190.0
CHART_TOP = 20.0
BAD_MIN_H = 4.0
GRID = 4


# The statistics block is a handful of aggregate queries over the window: an admin page reloaded
# (or several admins) within this many seconds reuses the last answer for the same window and
# site. Per process; the live feed below is never cached. Tests set it to 0.
STATS_TTL_S = 45.0


class StatsCache:
    """auth_stats answers by (window, site), each kept STATS_TTL_S seconds (read at lookup)."""

    def __init__(self, clock: Any = time.monotonic) -> None:
        self._clock = clock
        self._items: dict[tuple[str, str | None], tuple[float, AuthStats]] = {}

    def get(self, key: tuple[str, str | None]) -> AuthStats | None:
        hit = self._items.get(key)
        if hit is None or self._clock() - hit[0] >= STATS_TTL_S:
            return None
        return hit[1]

    def put(self, key: tuple[str, str | None], stats: AuthStats) -> None:
        self._items[key] = (self._clock(), stats)


def _stats_cache(request: Request) -> StatsCache:
    cache = getattr(request.app.state, "auth_stats_cache", None)
    if cache is None:
        cache = request.app.state.auth_stats_cache = StatsCache()
    return cache


def _site(request: Request, raw: str | None) -> str | None:
    """`?site=` when it names an enabled site (and there are several); anything else is ignored."""
    if raw is None or len(request.app.state.sites) < 2:
        return None
    name = raw.strip().lower()
    names: list[str] = request.app.state.site_registry.enabled_names()
    return name if name in names else None


@dataclass(frozen=True)
class Bar:
    x: float
    width: float
    ok_y: float
    ok_h: float
    bad_y: float
    bad_h: float
    start: dt.datetime
    accepted: int
    rejected: int
    label: str  # the axis label under this bar ("" = none)


def chart_bars(stats: AuthStats) -> tuple[list[Bar], list[float]]:
    """Accept/reject bars per bucket as SVG geometry, and the y of the dashed grid lines."""
    buckets = stats.buckets
    n = max(len(buckets), 1)
    slot = CHART_W / n
    width = slot * 0.66
    peak = max((b.accepted + b.rejected for b in buckets), default=0)
    scale = (CHART_BASE - CHART_TOP) / peak if peak else 0.0
    step = {"1h": 3, "24h": 3, "7d": 4}.get(stats.window, 3)
    bars = []
    for i, b in enumerate(buckets):
        local = b.start.astimezone(local_zone())
        if stats.window == "7d":
            # Buckets start at local 00/06/12/18: label the one that starts the day.
            label = f"{local.day}/{local.month}" if local.hour == 0 else ""
        elif i % step:
            label = ""
        elif stats.window == "1h":
            label = local.strftime("%H:%M")
        else:
            label = local.strftime("%H")
        ok_h = b.accepted * scale
        bad_h = max(BAD_MIN_H, b.rejected * scale) if b.rejected else 0.0
        gap = 2.0 if ok_h and bad_h else 0.0
        bars.append(
            Bar(
                x=round(i * slot, 1),
                width=round(width, 1),
                ok_y=round(CHART_BASE - ok_h, 1),
                ok_h=round(ok_h, 1),
                bad_y=round(CHART_BASE - ok_h - gap - bad_h, 1),
                bad_h=round(bad_h, 1),
                start=b.start,
                accepted=b.accepted,
                rejected=b.rejected,
                label=label,
            )
        )
    grid = [round(CHART_BASE - (CHART_BASE - CHART_TOP) * k / GRID, 1) for k in range(1, GRID + 1)]
    return bars, grid


async def _mac_sites(
    session: AsyncSession, now: dt.datetime, site: str | None
) -> dict[str | None, set[str]]:
    """The client MACs seen in the last 24 h per site, most recent first (at most 500)."""
    rows = (
        await session.execute(
            select(AuthEvent.site, AuthEvent.mac)
            .where(
                AuthEvent.at >= now - dt.timedelta(days=1),
                AuthEvent.mac.is_not(None),
                *([] if site is None else [AuthEvent.site == site]),
            )
            .group_by(AuthEvent.site, AuthEvent.mac)
            .order_by(func.max(AuthEvent.at).desc())
            .limit(CLIENTS_MAX_MACS)
        )
    ).all()
    per_site: dict[str | None, set[str]] = {}
    for row_site, mac in rows:
        if mac:
            per_site.setdefault(row_site, set()).add(normalize_mac(mac))
    return per_site


async def clients_by_ap_name(
    request: Request, per_site: dict[str | None, set[str]]
) -> dict[str, int] | None:
    """Clients connected now per AP name, asked of each site's IP lookup (`clients._one`: a
    shielded timeout, so a slow answer still warms the lookup's cache). None when no lookup
    answered (the column then says "not available")."""
    lookups: dict[int, tuple[Any, set[str]]] = {}
    for row_site, macs in per_site.items():
        lookup = lookup_for(request, row_site)
        if lookup is not None:
            lookups[id(lookup)] = (
                lookup,
                lookups[id(lookup)][1] | macs if id(lookup) in lookups else set(macs),
            )
    if not lookups:
        return None
    answers = await asyncio.gather(
        *(_one(lk, sorted(macs), CLIENTS_TIMEOUT_S) for lk, macs in lookups.values())
    )
    if all(a is None for a in answers):
        return None
    counts: dict[str, int] = {}
    for answer in answers:
        for info in (answer or {}).values():
            if info is not None and info.connected and info.ap_name:
                counts[info.ap_name] = counts.get(info.ap_name, 0) + 1
    return counts


def _event_row(
    request: Request, e: FeedEvent, aps: dict[str, ApInfo], multisite: bool
) -> dict[str, Any]:
    """One feed row as plain strings: the template and the JSON show exactly the same."""
    t = translator(request)
    labels: dict[str, str] = getattr(request.app.state, "site_labels", None) or {}
    info = aps.get(e.ap_mac) if e.ap_mac else None
    ap = (info.name if info is not None and info.name else e.ap_mac) or ""
    site = labels.get(e.site, e.site) if e.site else ""
    parts = [p for p in ((site if multisite else ""), f"VLAN {e.vlan}" if e.vlan else "") if p]
    reason_key = f"reason.{e.reason}" if e.reason else ""
    reason = t(reason_key) if reason_key and t.has(reason_key) else (e.reason or "")
    if e.device:
        device, owner = e.device, e.owner or ""
    else:
        device, owner = t("auth.unknown_cert"), t("auth.serial", serial=e.serial[:12])
    return {
        "id": e.id,
        "time": e.at.astimezone(local_zone()).strftime("%H:%M:%S"),
        "at": e.at.isoformat(),
        "device": device,
        "owner": owner,
        "ap": ap,
        "site": " · ".join(parts),
        "accepted": e.accepted,
        "result": t("auth.accepted") if e.accepted else t("auth.rejected"),
        "reason": (reason if not e.accepted else "") or "—",
        "icon": _ICONS.get(e.platform or "", "shield"),
        "ms": f"{e.duration_ms} ms" if e.duration_ms is not None else "—",
        "href": f"/admin/auth/events/{e.id}",
    }


async def _aps(request: Request) -> dict[str, ApInfo]:
    """The controller's AP names, never waiting longer than APS_TIMEOUT_S: on a timeout the fetch
    carries on in the background (it fills the cache) and the page uses what the cache has."""
    settings: Settings = request.app.state.settings
    task = asyncio.ensure_future(access_points(settings))
    task.add_done_callback(lambda t: t.cancelled() or t.exception())
    try:
        return await asyncio.wait_for(asyncio.shield(task), APS_TIMEOUT_S)
    except TimeoutError:
        log.warning("access points slower than %.1fs, using the cache", APS_TIMEOUT_S)
        return cached_access_points(settings)
    except Exception as exc:  # the pages show MACs when the controller is out of reach
        log.warning("access points unavailable: %s", type(exc).__name__)
        return {}


def _mac_filter(q: str | None) -> str | None:
    """`q` as the hex digits of an address (at least 4; separators ignored), else no filter."""
    digits = re.sub(r"[:.\-]", "", (q or "").strip()[:40]).lower()
    return digits if re.fullmatch(r"[0-9a-f]{4,}", digits) else None


@router.get("")
async def auth_page(
    request: Request,
    admin: AdminUser,
    session: Session,
    window: str | None = None,
    site: str | None = None,
    only: str | None = None,
    q: str | None = None,
) -> Response:
    now = dt.datetime.now(dt.UTC)
    window = window if window in WINDOWS else DEFAULT_WINDOW
    chosen = _site(request, site)
    only_rejected = only == "rejected"
    mac = _mac_filter(q)
    cache = _stats_cache(request)
    stats = cache.get((window, chosen))
    if stats is None:
        aps, per_site = await asyncio.gather(_aps(request), _mac_sites(session, now, chosen))
        # Nobody to name: no point asking a controller who is connected where.
        # Accounting (open sessions per AP) when any AP reports it; else the controller as before.
        clients_by_mac = await open_clients_by_ap(
            session, now, request.app.state.settings.acct_interim_s
        )
        clients = None
        if clients_by_mac is None and aps:
            clients = await clients_by_ap_name(request, per_site)
        stats = await auth_stats(
            session,
            now - WINDOWS[window][0],
            chosen,
            now=now,
            window=window,
            aps=aps,
            clients=clients,
            clients_by_mac=clients_by_mac,
        )
        cache.put((window, chosen), stats)
    else:
        aps = await _aps(request)  # the feed rows name their APs
    multisite = len(request.app.state.sites) > 1
    # A filtered feed (rejects only, one site) stays within the window: a range on
    # ix_auth_events_at instead of a walk back through every event for 20 matches.
    filtered = only_rejected or chosen is not None or mac is not None
    events = await recent_events(
        session,
        only_rejected=only_rejected,
        site=chosen,
        limit=PAGE_FEED,
        since=now - WINDOWS[window][0] if filtered else None,
        mac=mac,
    )
    # The feed's cursor is the newest event of any kind, so a "rejected only" feed does not
    # re-ask for the same rejects forever.
    newest = await session.scalar(select(func.max(AuthEvent.id)))
    bars, grid = chart_bars(stats)

    def link(**changes: str) -> str:
        """This page's URL with some parameters changed (an empty value drops the parameter)."""
        params = {
            "window": window,
            "site": chosen or "",
            "only": "rejected" if only_rejected else "",
            "q": mac or "",
        }
        params.update(changes)
        return "/admin/auth?" + urlencode({k: v for k, v in params.items() if v})

    active = await _active_devices(session, now, chosen)
    # One AsyncSession cannot run two queries at once, so this follows the stats, not beside them.
    pre = await pre_rejects(session, now - WINDOWS[window][0], chosen, mac)
    return render(
        request,
        "admin_auth.html",
        {
            "s": stats,
            "link": link,
            "window": window,
            "windows": list(WINDOWS),
            "site": chosen,
            "only": "rejected" if only_rejected else "",
            "q": mac or "",
            "bars": bars,
            "grid": grid,
            "feed": [_event_row(request, e, aps, multisite) for e in events],
            "after": newest or 0,
            "active_devices": active,
            "now": now,
            "poll_s": 5,
            "glyphs": ("phone", "android", "laptop", "terminal", "shield"),
            "feed_max": FEED_MAX,
            "pre": pre,
            "pre_rows": [_pre_row(request, r, aps, multisite) for r in pre.rows],
        },
        user=admin,
    )


def _pre_row(
    request: Request, r: PreRejectRow, aps: dict[str, ApInfo], multisite: bool
) -> dict[str, Any]:
    """One pre-portal reject as strings for the template; the device links to the admin list."""
    t = translator(request)
    info = aps.get(r.ap) if r.ap else None
    ap = (info.name if info is not None and info.name else r.ap) or "—"
    href = None
    if r.device_name:
        href = "/admin?" + urlencode({"q": r.device_name, "owner": r.owner or ""})
    kind_key = f"auth.prereject.kind.{r.kind}"
    return {
        "mac": r.mac or "—",
        "user_name": r.user_name or "—",
        "device": r.device_name,
        "owner": r.owner or "",
        "href": href,
        "kind": t(kind_key) if t.has(kind_key) else r.kind,
        "count": r.count,
        "first": r.first_at.astimezone(local_zone()).strftime("%H:%M:%S") if r.first_at else "—",
        "last": r.last_at.astimezone(local_zone()).strftime("%H:%M:%S") if r.last_at else "—",
        "ap": ap,
    }


async def _active_devices(session: AsyncSession, now: dt.datetime, site: str | None) -> int:
    """Active devices (all, or those last seen on `site`)."""
    return (
        await session.scalar(
            select(func.count(Device.id)).where(
                *([] if site is None else [Device.last_site == site]),
                Device.revoked_at.is_(None),
                Device.archived_at.is_(None),
                Device.not_after > now,
                Device.replaced_by_id.is_(None),
            )
        )
        or 0
    )


@router.get("/events.json")
async def events_json(
    request: Request,
    admin: AdminUser,
    session: Session,
    after: Annotated[int, Query(ge=0, le=2**62)] = 0,
    only: str | None = None,
    site: str | None = None,
    q: str | None = None,
) -> Response:
    """At most 50 newest events with id > `after`, newest first. An `after` beyond the newest id
    (a stale tab, events pruned) is an empty list, never an error."""
    only_rejected = only == "rejected"
    chosen = _site(request, site)
    mac = _mac_filter(q)
    # A first poll (after=0) of a filtered feed is bounded by the longest window, so it is a range
    # on ix_auth_events_at rather than a walk back through every event looking for a match.
    since = None
    if after == 0 and (only_rejected or chosen is not None or mac is not None):
        since = dt.datetime.now(dt.UTC) - max(length for length, _ in WINDOWS.values())
    events = await recent_events(
        session, after=after, only_rejected=only_rejected, site=chosen, since=since, mac=mac
    )
    multisite = len(request.app.state.sites) > 1
    aps = await _aps(request) if events else {}
    return JSONResponse([_event_row(request, e, aps, multisite) for e in events], headers=NO_STORE)


# ---- inspector (/admin/auth/events/{id}) -------------------------------------------------------

HISTORY_MAX = 50
TABS = ("path", "attrs", "history")
OK_MARK = "✓"
BAD_MARK = "✗"


@dataclass(frozen=True)
class KvRow:
    key: str
    value: str
    mono: bool = False
    tone: str = "none"  # none | ok | bad


@dataclass(frozen=True)
class FlowStep:
    actor: str
    title: str
    ms: str  # the time chip ("" = none)
    state: str  # ok | bad
    rows: list[KvRow]


def _iso(value: object) -> dt.datetime | None:
    """A timestamp from a trace detail (ISO text), or None."""
    if not isinstance(value, str):
        return None
    try:
        parsed = dt.datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=dt.UTC)


def _check_text(t: Translator, lang: str, check: str, ok: bool, d: dict[str, Any]) -> str:
    """One decision check as a sentence, from the trace step's detail (portal-written JSON, read
    defensively: a missing or odd value is "not available", never an error)."""
    na = t("common.not_available")

    def when(key: str) -> str:
        value = _iso(d.get(key))
        return format_dt(value, "it" if lang == "it" else "en") if value is not None else na

    def text(key: str) -> str:
        value = d.get(key)
        return na if value is None or value == "" else str(value)[:64]

    if check == "unknown_serial":
        return t("insp.v_known") if ok else t("insp.v_unknown")
    if check == "revoked":
        if not ok:
            return t("insp.v_revoked", when=when("revoked_at"))
        if d.get("superseded"):
            return t("insp.v_superseded", when=when("grace_until"))
        return t("insp.v_not_revoked")
    if check == "expired":
        return t("insp.v_valid_until" if ok else "insp.v_expired", when=when("not_after"))
    if check == "profile_outdated":
        return t("insp.v_profile_ok" if ok else "insp.v_profile_bad", v=text("profile_version"))
    if check == "user_inactive":
        return t("insp.v_user_active" if ok else "insp.v_user_inactive")
    if check == "no_wifi_group":
        groups = d.get("groups")
        names = ", ".join(str(g)[:64] for g in groups) if isinstance(groups, list) else ""
        return (names or na) if ok else t("insp.v_no_group")
    if check == "stale_sync":
        return t("insp.v_synced" if ok else "insp.v_sync_stale", when=when("last_sync_ok_at"))
    if check == "site_not_allowed":
        return t("insp.v_site_ok" if ok else "insp.v_site_bad", site=text("site"))
    if check == "no_vlan":
        if not ok:
            return t("insp.v_no_vlan")
        source = text("source")
        src_key = f"insp.src_{source}"
        return t("insp.v_vlan", vlan=text("vlan"), source=t(src_key) if t.has(src_key) else source)
    key = f"reason.{check}"
    return t(key) if t.has(key) else check[:64]


def trace_rows(t: Translator, lang: str, trace: object) -> list[KvRow] | None:
    """The decision trace as KV rows (✓ passed, ✗ the check that stopped it, the rest "not
    checked"); None when the event has no usable trace (rows from before it was recorded)."""
    if not isinstance(trace, list) or not trace:
        return None
    rows: list[KvRow] = []
    skipped: list[str] = []
    for step in trace:
        if not isinstance(step, dict):
            continue
        check = str(step.get("check") or "")[:64]
        ok = step.get("ok")
        detail = step.get("detail")
        detail = detail if isinstance(detail, dict) else {}
        label_key = f"insp.check_{check}"
        label = t(label_key) if t.has(label_key) else check
        if ok is None:
            skipped.append(label)  # one row for all of them, as they are never reached
        elif ok is True:
            rows.append(
                KvRow(label, f"{OK_MARK} {_check_text(t, lang, check, True, detail)}", tone="ok")
            )
        else:
            rows.append(
                KvRow(label, f"{BAD_MARK} {_check_text(t, lang, check, False, detail)}", tone="bad")
            )
    if skipped:
        key = "insp.not_checked" if len(skipped) == 1 else "insp.not_checked_pl"
        names = ", ".join([skipped[0], *(n[:1].lower() + n[1:] for n in skipped[1:])])
        rows.append(KvRow(names, t(key)))
    return rows or None


def hop_times(event: AuthEvent) -> tuple[str, str, str]:
    """The time chips of the FreeRADIUS, portal and reply hops. Offsets from FreeRADIUS's own
    start (`started_at`) only when it sent one and it is not after the portal's arrival (clocks
    may disagree); otherwise the portal's own time alone. The access point hop has no time."""
    portal = event.duration_ms
    if event.started_at is not None:
        offset = round((event.at - event.started_at).total_seconds() * 1000)
        if offset >= 0:
            if portal is None:
                return "+0 ms", f"+{offset} ms", ""
            return "+0 ms", f"+{offset} ms · {portal} ms", f"+{offset + portal} ms"
    return "", (f"{portal} ms" if portal is not None else ""), ""


def _ssid(called_station: str | None) -> str | None:
    """The SSID part of a Called-Station-Id ("<AP MAC>:<SSID>"), when there is one."""
    raw = (called_station or "").strip()
    m = re.match(r"^(?:[0-9A-Fa-f]{2}[:-]?){5}[0-9A-Fa-f]{2}[:-]?", raw)
    rest = raw[m.end() :] if m else ""
    return rest or None


def _precise(value: dt.datetime | None) -> str | None:
    """A timestamp to the millisecond, in the portal's time zone."""
    return value.astimezone(local_zone()).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] if value else None


def _short_serial(serial: str) -> str:
    s = serial.upper()
    pairs = [s[i : i + 2] for i in range(0, len(s), 2)]
    return ":".join(pairs) if len(pairs) <= 4 else f"{':'.join(pairs[:2])}:…:{pairs[-1]}"


@dataclass(frozen=True)
class HistoryRow:
    id: int
    at: dt.datetime
    accepted: bool
    reason: str
    ap: str
    ms: str
    current: bool


async def _history(
    session: AsyncSession, serial: str, current: int, aps: dict[str, ApInfo], t: Translator
) -> tuple[list[HistoryRow], int]:
    """The newest HISTORY_MAX events of the same certificate serial (index on (serial, at)), and
    how many there are in all (capped at HISTORY_MAX + 1 by the query: "50+")."""
    rows = (
        (
            await session.execute(
                select(AuthEvent)
                .where(AuthEvent.serial == serial)
                .order_by(AuthEvent.at.desc(), AuthEvent.id.desc())
                .limit(HISTORY_MAX + 1)
            )
        )
        .scalars()
        .all()
    )
    out = []
    for e in rows[:HISTORY_MAX]:
        mac = ap_mac(e.called_station)
        info = aps.get(mac) if mac else None
        reason = ""
        if e.result is AuthResult.reject:
            key = f"reason.{e.reason}"
            reason = t(key) if t.has(key) else (e.reason or "")
        out.append(
            HistoryRow(
                id=e.id,
                at=e.at,
                accepted=e.result is AuthResult.accept,
                reason=reason or "—",
                ap=(info.name if info is not None and info.name else mac) or "—",
                ms=f"{e.duration_ms} ms" if e.duration_ms is not None else "—",
                current=e.id == current,
            )
        )
    return out, len(rows)


def _attributes(t: Translator, e: AuthEvent) -> tuple[list[KvRow], int]:
    """Every request field the portal stores (FreeRADIUS's own names where it has one) and the
    reply, as received: "not available" for what was not sent. Returns the rows and how many hold
    a value."""
    na = t("common.not_available")
    fields: list[tuple[str, object]] = [
        ("serial", e.serial),
        ("Calling-Station-Id", e.mac),
        ("Called-Station-Id", e.called_station),
        ("NAS-IP-Address", e.nas_ip),
        ("server", e.server),
        ("tls_version", e.tls_version),
        ("tls_cipher", e.tls_cipher),
        ("cert_issuer", e.cert_issuer),
        ("started_at", _precise(e.started_at)),
        ("portal_instance", e.portal_instance),
        ("duration_ms", e.duration_ms),
        ("site", e.site),
    ]
    if isinstance(e.reply, dict):
        for key, value in list(e.reply.items())[:16]:
            shown = json.dumps(value)[:200] if isinstance(value, dict | list) else value
            fields.append((f"reply.{str(key)[:32]}", shown))
    else:
        fields.append(("reply", None))
    rows = [KvRow(k, na if v is None or v == "" else str(v), mono=v is not None) for k, v in fields]
    return rows, sum(1 for _, v in fields if v is not None and v != "")


def _steps(
    request: Request,
    e: AuthEvent,
    device: Device | None,
    aps: dict[str, ApInfo],
) -> list[FlowStep]:
    """Access point → FreeRADIUS → portal → reply, from what was stored for this attempt only."""
    t = translator(request)
    na = t("common.not_available")
    labels: dict[str, str] = getattr(request.app.state, "site_labels", None) or {}
    radius_ms, portal_ms, reply_ms = hop_times(e)
    mac = ap_mac(e.called_station)
    info = aps.get(mac) if mac else None
    if info is not None and info.name:
        ap = f"{info.name} ({info.model})" if info.model else info.name
    else:
        ap = mac or na
    site = labels.get(e.site, e.site) if e.site else na
    ap_step = FlowStep(
        actor=t("insp.actor_ap", ap=ap),
        title=t("insp.ap_title"),
        ms="",
        state="ok",
        rows=[
            KvRow(t("insp.k_client_mac"), e.mac or na, mono=bool(e.mac)),
            KvRow(t("insp.k_ssid"), _ssid(e.called_station) or na),
            KvRow(t("insp.k_nas_site"), f"{e.nas_ip or na} → {site}", mono=True),
        ],
    )
    tls = " · ".join(v for v in (e.tls_version, e.tls_cipher) if v) or na
    cn = device.cert_cn if device is not None else na
    radius_step = FlowStep(
        actor=t("insp.actor_radius", server=e.server) if e.server else t("auth.freeradius"),
        title=t("insp.radius_title"),
        ms=radius_ms,
        state="ok",
        rows=[
            KvRow(t("insp.k_server"), e.server or na, mono=bool(e.server)),
            KvRow("TLS", tls),
            KvRow(
                t("insp.k_client_cert"),
                t("insp.v_cert", cn=cn, serial=_short_serial(e.serial)),
                mono=True,
            ),
            KvRow(t("insp.k_issuer"), e.cert_issuer or na),
        ],
    )
    accepted = e.result is AuthResult.accept
    checks = trace_rows(t, t.lang, e.trace)
    portal_rows = list(checks or [KvRow(t("insp.k_checks"), na)])
    if checks is None and not accepted:
        portal_rows.append(KvRow(t("auth.col_reason"), _reason(t, e.reason), tone="bad"))
    portal_rows.append(
        KvRow(
            t("auth.stat_time"),
            t("insp.v_portal_time", ms=e.duration_ms) if e.duration_ms is not None else na,
        )
    )
    portal_step = FlowStep(
        actor=t("insp.actor_portal") + (f" · {e.portal_instance}" if e.portal_instance else ""),
        title=t("insp.decision_accept" if accepted else "insp.decision_reject"),
        ms=portal_ms,
        state="ok" if accepted else "bad",
        rows=portal_rows,
    )
    reply = e.reply if isinstance(e.reply, dict) else None
    if accepted:
        vlan = reply.get("vlan") if reply is not None else e.vlan
        rows = [KvRow("Tunnel-Private-Group-Id", str(vlan) if vlan is not None else na, mono=True)]
        timeout = reply.get("session_timeout") if reply is not None else None
        rows.append(
            KvRow("Session-Timeout", f"{timeout} s" if timeout is not None else na, mono=True)
        )
    else:
        message = reply.get("reason") if reply is not None else None
        rows = [KvRow("Reply-Message", str(message) if message else na, mono=bool(message))]
    reply_step = FlowStep(
        actor=t("insp.actor_reply"),
        title=t("insp.reply_accept" if accepted else "insp.reply_reject"),
        ms=reply_ms,
        state="ok",
        rows=rows,
    )
    return [ap_step, radius_step, portal_step, reply_step]


def _reason(t: Translator, reason: str | None) -> str:
    key = f"reason.{reason}"
    return t(key) if reason and t.has(key) else (reason or t("common.not_available"))


def _event_json(e: AuthEvent) -> str:
    """The stored attempt as JSON, for "copy as JSON" (data only: rendered escaped)."""
    data = {
        "id": e.id,
        "at": e.at.isoformat(),
        "serial": e.serial,
        "result": str(e.result),
        "reason": e.reason,
        "vlan": e.vlan,
        "site": e.site,
        "mac": e.mac,
        "called_station": e.called_station,
        "nas_ip": e.nas_ip,
        "server": e.server,
        "tls_version": e.tls_version,
        "tls_cipher": e.tls_cipher,
        "cert_issuer": e.cert_issuer,
        "started_at": e.started_at.isoformat() if e.started_at else None,
        "portal_instance": e.portal_instance,
        "duration_ms": e.duration_ms,
        "trace": e.trace,
        "reply": e.reply,
    }
    return json.dumps(data, ensure_ascii=False, indent=2, default=str)


@router.get("/events/{event_id}")
async def event_page(
    request: Request,
    admin: AdminUser,
    session: Session,
    event_id: Annotated[int, Path(ge=1, le=2**62)],
    tab: str | None = None,
    fragment: str | None = None,
) -> Response:
    """One attempt: its path (access point → FreeRADIUS → portal → reply), the stored request
    fields and the device's other attempts. A full page without JavaScript; `?fragment=1` is the
    same inspector alone, for the drawer the feed opens."""
    row = (
        await session.execute(
            select(AuthEvent, Device, User)
            .outerjoin(Device, Device.id == AuthEvent.device_id)
            .outerjoin(User, User.id == Device.owner_id)
            .where(AuthEvent.id == event_id)
        )
    ).first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    e, device, owner = row
    t = translator(request)
    aps = await _aps(request)
    history, history_count = await _history(session, e.serial, e.id, aps, t)
    attrs, attr_count = _attributes(t, e)
    accepted = e.result is AuthResult.accept
    labels: dict[str, str] = getattr(request.app.state, "site_labels", None) or {}
    mac = ap_mac(e.called_station)
    info = aps.get(mac) if mac else None
    ap = (info.name if info is not None and info.name else mac) or ""
    where = " · ".join(p for p in (ap, labels.get(e.site, e.site) if e.site else "") if p)
    if device is not None:
        who = owner.first_name if owner is not None else ""
        # "iPhone di Giulia" already names its owner.
        named = not who or who.lower() in device.name.lower()
        title = device.name if named else t("insp.device_of", device=device.name, owner=who)
    else:
        title = t("auth.unknown_cert")
    fix = None
    if not accepted and e.reason:
        key = f"fix.{e.reason}"
        if t.has(key):
            fix = t(
                key,
                device=device.name if device is not None else t("auth.unknown_cert"),
                owner=(owner.first_name or owner.username) if owner is not None else "",
            )
    local = e.at.astimezone(local_zone())
    day = t("date.short", day=local.day, mon=t(f"date.mon.{local.month}"))
    ctx = {
        "e": e,
        "title": title,
        "when": f"{day}, {local:%H:%M:%S}",  # as on the mockup: "27 nov, 19:41:52"
        "badge_label": t("auth.accepted")
        if accepted
        else f"{t('auth.rejected')} · {(e.reason or 'other')[:40]}",
        "accepted": accepted,
        "where": where,
        "steps": _steps(request, e, device, aps),
        "fix": fix,
        "attrs": attrs,
        "attr_count": attr_count,
        "history": history,
        "history_count": f"{HISTORY_MAX}+" if history_count > HISTORY_MAX else history_count,
        "tab": tab if tab in TABS else "path",
        "device": device,
        "owner": owner,
        "renewable": (
            device is not None and renewable(device) and owner is not None and owner.is_active
        ),
        "device_href": (
            "/admin?" + urlencode({"q": device.name, "owner": owner.username if owner else ""})
            if device is not None
            else None
        ),
        "event_json": _event_json(e),
        "fragment": fragment == "1",
    }
    if fragment == "1":
        return render(request, "_auth_inspector.html", ctx, user=admin, headers=NO_STORE)
    return render(request, "admin_auth_event.html", ctx, user=admin, headers=NO_STORE)
