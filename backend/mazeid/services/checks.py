"""Installation checks for the Configurazione page (admin only, read-only).

Each check answers ok / warn / bad / todo (not configured) / unknown (could not tell). A check
never raises: any exception or a check slower than its own budget (3 s) is `unknown` with a generic
detail, so the page renders even when every dependency is down. Results carry i18n keys and plain
params only, never rendered text and never a secret: the RADIUS shared secret appears only as its
fingerprint (`fingerprint`). Only exception type names are logged.

The HTTP checks (OIDC discovery, the controller) run concurrently. The database checks share the
request's session, so they run one after another, each in a savepoint with a Postgres
`statement_timeout` equal to the budget: a slow query fails as an ordinary error and the session
stays usable for the next check and the page.

`run_checks` results are cached per process for two minutes (`ChecksCache`); the public URL check
(it needs the request's host) and the default language (cheap, and changed on this page) are
computed on every request.
"""

import asyncio
import datetime as dt
import hashlib
import logging
import os
import time
from collections.abc import Awaitable, Callable, Collection, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

import httpx
from cryptography import x509
from cryptography.x509.oid import NameOID
from sqlalchemy import distinct, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.config import Settings
from mazeid.key_files import file_problems
from mazeid.models import AppSetting, AuthEvent, RadiusBadSecret, WifiAp, WifiGroup
from mazeid.services import omada, profile_store, unifi
from mazeid.services.access_points import controller_kind
from mazeid.services.app_settings import LANGUAGE_KEY, get_install_language
from mazeid.services.ca import CaCert, CaFiles, ca_overview, load_ca_files
from mazeid.services.controller_cache import MAX_AGE_S
from mazeid.services.group_view import GroupView, group_views
from mazeid.services.notifications import notifications_enabled
from mazeid.services.presence import ACCT_FRESH
from mazeid.services.security import sync_health

log = logging.getLogger(__name__)

State = Literal["ok", "warn", "bad", "todo", "unknown"]
STATES: tuple[State, ...] = ("ok", "warn", "bad", "todo", "unknown")
GROUPS = ("radius", "idp", "services")
CHECK_TIMEOUT_S = 3.0
DB_GRACE_S = 0.5  # the Python-side bound on a DB check, after Postgres' own statement_timeout
CACHE_TTL_S = 120.0
DB_PHASE_FACTOR = 2  # the database phase as a whole: at most 2 budgets, shared by its steps
BAD_SECRET_WINDOW = dt.timedelta(hours=24)
SERVERS_WINDOW = dt.timedelta(hours=24)
# The controller reads behind the controller and SSID checks run apart from the page, each with
# this budget (a slow controller is not "unknown"); a page waits for them at most CHECK_TIMEOUT_S,
# then shows the last outcome (up to controller_cache.MAX_AGE_S old). Outcomes older than
# CONTROLLER_TTL_S are read again in the background (ControllerReads).
CONTROLLER_READ_TIMEOUT_S = 20.0
CONTROLLER_TTL_S = 120.0
RADIUS_CERT_WARN_DAYS = 21
MAX_NAMES = 5  # server names listed in a detail


@dataclass(frozen=True)
class Check:
    id: str
    group: str
    state: State
    title_key: str
    detail_key: str
    params: dict[str, Any] = field(default_factory=dict)
    source_setting: str = ""
    guide_id: str | None = None


@dataclass(frozen=True)
class Spec:
    group: str
    source: str
    guide: str | None = None


# Display order within each group.
SPECS: dict[str, Spec] = {
    "bad_secret": Spec("radius", "WIFI_RADIUS_SHARED_SECRET · mods-enabled/rest", "freeradius"),
    "radius_servers": Spec("radius", "auth_events.server", "freeradius"),
    "accounting": Spec("radius", "WIFI_ACCOUNTING · sites-enabled/default", "freeradius"),
    "radius_cert": Spec("radius", "WIFI_RADIUS_SERVER_CERT_PATH", "radius_cert"),
    "ssid_security": Spec("radius", "WIFI_SSID", "controller"),
    "oidc": Spec("idp", "WIFI_OIDC_ISSUER · WIFI_OIDC_CLIENT_ID", "oidc"),
    "idp_sync": Spec("idp", "WIFI_AUTHENTIK_TOKEN", "authentik"),
    "group_vlans": Spec("idp", "WIFI_ALLOWED_VLANS"),
    "public_url": Spec("services", "WIFI_PUBLIC_URL", "public_url"),
    "ca_issuing": Spec("services", "WIFI_ISSUING_CERT_PATH"),
    "ca_signer": Spec("services", "WIFI_PROFILE_SIGNER_CERT_PATH"),
    "controller": Spec("services", "WIFI_OMADA_URL · WIFI_UNIFI_URL", "controller"),
    "smtp": Spec("services", "WIFI_SMTP_HOST", "smtp"),
    "language": Spec("services", "WIFI_LANGUAGE"),
}
ORDER = list(SPECS)


def make(
    id: str,
    state: State,
    variant: str,
    params: dict[str, Any] | None = None,
    *,
    title: str = "title",
    source: str | None = None,
    guide: bool = True,
) -> Check:
    spec = SPECS[id]
    return Check(
        id=id,
        group=spec.group,
        state=state,
        title_key=f"cfg.{id}.{title}",
        detail_key=f"cfg.{id}.{variant}",
        params=params or {},
        source_setting=spec.source if source is None else source,
        guide_id=spec.guide if guide else None,
    )


def unknown(id: str) -> Check:
    """The check could not tell (timeout, error): a generic detail, never the exception text."""
    spec = SPECS[id]
    return Check(
        id, spec.group, "unknown", f"cfg.{id}.title", "cfg.unknown", {}, spec.source, spec.guide
    )


def fingerprint(secret: str) -> str:
    """sha256(secret), first 12 hex characters in groups of 4: "9f3c·a1e0·77b2"."""
    digest = hashlib.sha256(secret.encode()).hexdigest()[:12]
    return "·".join(digest[i : i + 4] for i in range(0, 12, 4))


def ordered(checks: Sequence[Check]) -> list[Check]:
    rank = {id: i for i, id in enumerate(ORDER)}
    return sorted(checks, key=lambda c: rank.get(c.id, len(rank)))


def summary(checks: Sequence[Check]) -> dict[str, int]:
    out: dict[str, int] = dict.fromkeys(STATES, 0)
    for c in checks:
        out[c.state] += 1
    return out


# ---- context ----------------------------------------------------------------------------------


@dataclass
class Ctx:
    settings: Settings
    http: httpx.AsyncClient | None
    controller_http: httpx.AsyncClient | None
    now: dt.datetime
    site_names: list[str]
    lookup_sites: set[str] = field(default_factory=set)  # sites with a controller IP lookup
    profile_mode: str | None = None
    server_name: str | None = None  # the RADIUS server name the current profiles trust
    ca_files: CaFiles | None = None
    reads: "ControllerReads | None" = None  # the controller reads (run_checks sets it)


# ---- HTTP checks ------------------------------------------------------------------------------


async def check_oidc(ctx: Ctx) -> Check:
    s = ctx.settings
    if not (s.oidc_issuer and s.oidc_client_id):
        return make("oidc", "todo", "todo")
    if ctx.http is None:
        return unknown("oidc")
    issuer = s.oidc_issuer if s.oidc_issuer.endswith("/") else s.oidc_issuer + "/"
    try:
        resp = await ctx.http.get(f"{issuer}.well-known/openid-configuration")
    except httpx.TimeoutException:
        raise  # no answer in time: unknown (the guard), not "unreachable"
    except httpx.TransportError:
        return make("oidc", "bad", "unreachable")
    if resp.status_code != 200:
        return make("oidc", "bad", "http", {"status": resp.status_code})
    try:
        body = resp.json()
    except ValueError:
        body = None
    if not isinstance(body, dict) or not all(
        isinstance(body.get(k), str) for k in ("issuer", "authorization_endpoint", "token_endpoint")
    ):
        return make("oidc", "bad", "invalid")
    if body["issuer"].rstrip("/") != s.oidc_issuer.rstrip("/"):
        return make("oidc", "bad", "issuer_mismatch")
    return make("oidc", "ok", "ok")


_CONTROLLER_ERRORS = (
    httpx.HTTPError,
    omada._OmadaError,
    omada._AuthError,
    unifi._UnifiError,
    KeyError,
    ValueError,
    TypeError,
)


async def _with_controller(ctx: Ctx, kind: str, fn: Callable[[Any], Awaitable[Any]]) -> Any:
    """Calls `fn(client)` on a fresh Omada/UniFi client (the injected HTTP client in tests)."""
    s = ctx.settings
    http = ctx.controller_http
    own = http is None
    if http is None:
        # build_client may read a CA file (ssl cafile): off the event loop.
        build = omada.build_client if kind == "omada" else unifi.build_client
        http = await asyncio.to_thread(build, s)
    try:
        client = omada.OmadaClient(s, http) if kind == "omada" else unifi.UnifiClient(s, http)
        return await fn(client)
    finally:
        if own:
            await http.aclose()


def _per_site_only(s: Settings) -> bool:
    """Controllers come only from the sites file's ip_lookup blocks (no single-site settings):
    this page does not check those; the Siti page shows each site."""
    return bool(s.sites_file) and controller_kind(s) == "none"


def _controller_source(kind: str) -> str:
    return "WIFI_UNIFI_URL" if kind == "unifi" else "WIFI_OMADA_URL"


def controller_verdict(settings: Settings, read: "Read | None") -> Check:
    """The controller check from its read (None = no outcome: unknown)."""
    kind = controller_kind(settings)
    if _per_site_only(settings):
        return make("controller", "unknown", "per_site", source="WIFI_SITES_FILE", guide=False)
    if kind == "none":
        return make("controller", "todo", "todo")
    if read is None:
        return unknown("controller")
    label = "UniFi" if kind == "unifi" else "Omada"
    source = _controller_source(kind)
    if read.failed:
        return make("controller", "bad", "unreachable", {"kind": label}, source=source)
    aps, clients = read.value
    params = {"kind": label, "aps": aps, "clients": clients}
    return make("controller", "ok", "ok", params, source=source)


async def check_controller(ctx: Ctx) -> Check:
    s = ctx.settings
    if not ControllerReads.wanted(s) or ctx.reads is None:
        return controller_verdict(s, None)
    return controller_verdict(s, await ctx.reads.get("counts", s, ctx.controller_http))


# What the device profiles ask for (profile mode) against what the SSID announces.
_SSID_VERDICT: dict[tuple[str, str], State] = {
    ("wpa3", "wpa3"): "ok",
    ("wpa3", "wpa2"): "bad",  # WPA3-only profiles do not join a WPA2 network
    ("wpa2_wpa3", "wpa3"): "warn",  # fine for WPA3 devices; the older ones the mode is for fail
    ("wpa2_wpa3", "wpa2"): "ok",
    ("wpa2", "wpa3"): "bad",
    ("wpa2", "wpa2"): "ok",
    # WPA2/WPA3 (transition) network: WPA3 devices use WPA3, the others WPA2.
    ("wpa3", "wpa2_wpa3"): "ok",
    ("wpa2_wpa3", "wpa2_wpa3"): "ok",
    ("wpa2", "wpa2_wpa3"): "ok",
}
_SSID_VARIANT = {"ok": "ok", "warn": "legacy", "bad": "mismatch"}
_RANK = {"ok": 0, "todo": 1, "warn": 2, "unknown": 3, "bad": 4}


def ssid_mode(sec: omada.SsidSecurity) -> str | None:
    """ "wpa2_wpa3" / "wpa2" from the Omada values, None for anything else: never a guess.
    versionEnt 4 is documented as WPA3-Enterprise, but with AES (encryptionEnt 3) the controller
    UI shows "WPA2/WPA3-Enterprise": a transition network, not WPA3 only. The WPA3-only variants
    (GCM-256, 192-bit) have encryption codes not verified here: unknown.
    versionEnt 2 or 3 = WPA2."""
    if sec.pmf not in (1, 2, 3):
        return None
    if sec.version == 4:
        return "wpa2_wpa3" if sec.encryption == 3 else None
    if sec.version in (2, 3):
        return "wpa2"
    return None


def _ssid_early(s: Settings, profile: str | None) -> Check | None:
    """The SSID check's answer when it needs no controller read."""
    kind = controller_kind(s)
    if _per_site_only(s):
        return make("ssid_security", "unknown", "per_site", source="WIFI_SITES_FILE", guide=False)
    if kind == "none":
        return make("ssid_security", "todo", "todo")
    if kind == "unifi":  # the Integration API does not expose WLAN security
        return make("ssid_security", "unknown", "unifi", source="WIFI_UNIFI_URL")
    if profile not in profile_store.SECURITY_MODES:
        return unknown("ssid_security")
    return None


def ssid_verdict(s: Settings, profile: str | None, read: "Read | None") -> Check:
    """The SSID check from the profile mode and the controller read (None = no outcome)."""
    early = _ssid_early(s, profile)
    if early is not None:
        return early
    assert profile is not None
    if read is None:
        return unknown("ssid_security")
    if read.failed:
        return make("ssid_security", "unknown", "unreadable")
    found: list[omada.SsidSecurity] = read.value
    base: dict[str, Any] = {"ssid": s.ssid, "profile_mode_key": f"cfg.mode.{profile}"}
    if not found:
        return make("ssid_security", "warn", "not_found", {"ssid": s.ssid})
    worst: Check | None = None
    for sec in found:
        if sec.security is None:
            result = make("ssid_security", "unknown", "unreadable")
        elif sec.security != 2:
            result = make("ssid_security", "bad", "not_enterprise", {"ssid": s.ssid})
        else:
            mode = ssid_mode(sec)
            if mode is None:
                result = make("ssid_security", "unknown", "unreadable")
            else:
                state = _SSID_VERDICT[(profile, mode)]
                params = {**base, "ssid_mode_key": f"cfg.mode.{mode}"}
                result = make("ssid_security", state, _SSID_VARIANT[state], params)
        if worst is None or _RANK[result.state] > _RANK[worst.state]:
            worst = result
    assert worst is not None
    return worst


async def check_ssid_security(ctx: Ctx) -> Check:
    s = ctx.settings
    if _ssid_early(s, ctx.profile_mode) is not None or ctx.reads is None:
        return ssid_verdict(s, ctx.profile_mode, None)
    read = await ctx.reads.get("ssid", s, ctx.controller_http)
    return ssid_verdict(s, ctx.profile_mode, read)


@dataclass(frozen=True)
class Read:
    """One controller read's outcome: its value, or failed (the controller answered with an error
    or could not be reached). A read that timed out or broke otherwise is not kept."""

    at: float
    value: Any = None
    failed: bool = False


class ControllerReads:
    """The controller reads behind the controller and SSID checks, kept per process (one set per
    app): AP and client counts, and the configured SSID's security (Omada only). They run apart
    from the page, one run at a time, each read with CONTROLLER_READ_TIMEOUT_S; a page uses the last
    outcome at once (a run older than CONTROLLER_TTL_S starts a new one behind it) and waits only
    when there is none. The background refresher (services.controller_refresh) keeps them fresh.
    Only status codes and exception type names are logged."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._reads: dict[str, Read] = {}
        self._task: asyncio.Task[None] | None = None

    @staticmethod
    def wanted(settings: Settings) -> bool:
        """Whether this installation's checks read a controller at all."""
        return controller_kind(settings) != "none" and not _per_site_only(settings)

    def peek(self, name: str) -> Read | None:
        """The last outcome of `name` ("counts" or "ssid"), unless older than MAX_AGE_S."""
        read = self._reads.get(name)
        if read is None or self._clock() - read.at > MAX_AGE_S:
            return None
        return read

    def fresh(self) -> bool:
        read = self._reads.get("counts")
        return read is not None and self._clock() - read.at < CONTROLLER_TTL_S

    def start(self, settings: Settings, http: httpx.AsyncClient | None) -> "asyncio.Task[None]":
        """The run in flight, or a new one."""
        task = self._task
        if task is None or task.done() or task.get_loop() is not asyncio.get_running_loop():
            task = asyncio.get_running_loop().create_task(self._run(settings, http))
            self._task = task
        return task

    async def refresh(self, settings: Settings, http: httpx.AsyncClient | None) -> None:
        await self.start(settings, http)

    def kick(self, settings: Settings, http: httpx.AsyncClient | None) -> None:
        """A new run in the background when the last one is old (the page never waits on it)."""
        if self.wanted(settings) and not self.fresh():
            self.start(settings, http)

    def invalidate(self, settings: Settings, http: httpx.AsyncClient | None) -> None:
        """Forget the outcomes and read again now ("Ricontrolla"): the next page waits for this
        run (bounded) instead of showing the old outcome."""
        self._reads.clear()
        if self.wanted(settings):
            self.start(settings, http)

    def cancel(self) -> None:
        if self._task is not None and not self._task.done():
            self._task.cancel()

    async def aclose(self) -> None:
        """Cancel the run in flight and wait for it to finish its cleanup (app shutdown)."""
        task = self._task
        if task is not None and not task.done() and task.get_loop() is asyncio.get_running_loop():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def get(
        self, name: str, settings: Settings, http: httpx.AsyncClient | None
    ) -> Read | None:
        """The last outcome of `name` now (a new run starts behind an old one); without one, the
        outcome of the run in flight (the caller bounds the wait; the run carries on)."""
        read = self.peek(name)
        if read is not None:
            if not self.fresh():
                self.start(settings, http)
            return read
        await asyncio.shield(self.start(settings, http))
        return self.peek(name)

    def overlay(
        self, items: Sequence[Check], settings: Settings, profile_mode: str | None
    ) -> list[Check]:
        """`items` with the controller and SSID checks recomputed from the latest outcomes (a
        cached run may predate them); a check without an outcome stays as it was."""
        out: list[Check] = []
        for c in items:
            if c.id == "controller" and (read := self.peek("counts")) is not None:
                c = controller_verdict(settings, read)
            elif c.id == "ssid_security" and (read := self.peek("ssid")) is not None:
                c = ssid_verdict(settings, profile_mode, read)
            out.append(c)
        return out

    async def _run(self, settings: Settings, http: httpx.AsyncClient | None) -> None:
        kind = controller_kind(settings)
        if not self.wanted(settings):
            return
        ctx = Ctx(settings, None, http, dt.datetime.now(dt.UTC), [])

        async def counts(client: Any) -> tuple[int, int]:
            aps = await client.access_points()
            return len(aps), await client.connected_clients()

        async def both(client: Any) -> None:
            await self._read("counts", "controller", lambda: counts(client))
            if kind == "omada":
                await self._read(
                    "ssid", "ssid_security", lambda: client.ssid_security(settings.ssid)
                )

        try:
            await _with_controller(ctx, kind, both)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # building the client (e.g. an unreadable CA file)
            _log("controller", exc)

    async def _read(self, name: str, id: str, fn: Callable[[], Awaitable[Any]]) -> None:
        try:
            value = await asyncio.wait_for(fn(), CONTROLLER_READ_TIMEOUT_S)
        except _CONTROLLER_ERRORS as exc:
            _log(id, exc)
            self._reads[name] = Read(self._clock(), failed=True)
            return
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # timeout or unexpected: no outcome (the check stays unknown)
            _log(id, exc)
            return
        self._reads[name] = Read(self._clock(), value)


HttpCheck = Callable[[Ctx], Awaitable[Check]]
HTTP_CHECKS: dict[str, HttpCheck] = {
    "oidc": check_oidc,
    "controller": check_controller,
    "ssid_security": check_ssid_security,
}


# ---- database checks ------------------------------------------------------------------------


async def db_bad_secret(session: AsyncSession, ctx: Ctx) -> list[Check]:
    """Grouped by source IP (what the portal saw); the body's `server` is only what the sender
    claims, shown as a secondary, quoted value."""
    secret = ctx.settings.radius_shared_secret.get_secret_value()
    if not secret:
        return [make("bad_secret", "todo", "todo")]
    fp = fingerprint(secret)
    since = ctx.now - BAD_SECRET_WINDOW
    ip = func.coalesce(RadiusBadSecret.source_ip, "?")
    where = RadiusBadSecret.at >= since
    total, sources = (
        await session.execute(select(func.count(), func.count(distinct(ip))).where(where))
    ).one()
    if not total:
        return [make("bad_secret", "ok", "ok", {"fingerprint": fp})]
    top, count = (
        await session.execute(
            select(ip, func.count())
            .where(where)
            .group_by(ip)
            .order_by(func.count().desc(), ip)
            .limit(1)
        )
    ).one()
    claimed = await session.scalar(
        select(RadiusBadSecret.server)
        .where(where, ip == top, RadiusBadSecret.server.is_not(None), RadiusBadSecret.server != "")
        .group_by(RadiusBadSecret.server)
        .order_by(func.count().desc(), RadiusBadSecret.server)
        .limit(1)
    )
    params: dict[str, Any] = {
        "source": top,
        "count": count,
        "total": total,
        "sources": sources,
        "fingerprint": fp,
    }
    variant = "bad" if sources > 1 else "bad_one"
    if claimed:
        params["claimed"] = claimed
        variant += "_named"
    return [make("bad_secret", "bad", variant, params, title="title_bad")]


async def db_radius_servers(session: AsyncSession, ctx: Ctx) -> list[Check]:
    """The FreeRADIUS servers seen in the last 24 hours (the optional `server` field of the
    requests), each with when it was last seen, most recent first. `servers` holds
    (name, datetime) pairs: the page formats the "last seen" part."""
    where = AuthEvent.at >= ctx.now - SERVERS_WINDOW
    total = await session.scalar(select(func.count()).where(where))
    if not total:
        return [make("radius_servers", "unknown", "no_requests")]
    last = func.max(AuthEvent.at)
    rows = (
        await session.execute(
            select(AuthEvent.server, last)
            .where(where, AuthEvent.server.is_not(None), AuthEvent.server != "")
            .group_by(AuthEvent.server)
            .order_by(last.desc(), AuthEvent.server)
            .limit(50)
        )
    ).all()
    servers = [(str(name), at) for name, at in rows if name]
    if not servers:
        return [make("radius_servers", "unknown", "no_field")]
    return [make("radius_servers", "ok", "ok", {"count": len(servers), "servers": servers})]


async def db_profile_mode(session: AsyncSession, ctx: Ctx) -> list[Check]:
    versions = await profile_store.load_versions(session)
    ctx.profile_mode = profile_store.current(versions).security if versions else None
    if versions:
        cur = profile_store.current(versions).settings
        ctx.server_name = cur.server_name_or(ctx.settings.radius_server_name)
    return []


async def check_accounting(
    session: AsyncSession,
    settings: Settings,
    now: dt.datetime,
    sites: Sequence[str],
    lookup_sites: Collection[str] = (),
) -> Check:
    """Whether every enabled site has an access point sending RADIUS accounting (an AP of that
    site with `last_acct_at` within ACCT_FRESH). A site without one is named, split into those the
    controller fallback covers and those it does not. "Covered" = the site has an IP lookup
    configured (`app.state.ip_lookups`); only the configuration is read, no controller call."""
    if not settings.accounting:
        return make("accounting", "todo", "off")
    if not sites:
        return make("accounting", "todo", "no_sites")
    rows = await session.scalars(
        select(WifiAp.site)
        .distinct()
        .where(WifiAp.site.in_(list(sites)), WifiAp.last_acct_at >= now - ACCT_FRESH)
    )
    seen = set(rows)
    missing = [s for s in sites if s not in seen]
    if not missing:
        return make("accounting", "ok", "ok", {"sites": len(sites)})
    covered = [s for s in missing if s in lookup_sites]
    uncovered = [s for s in missing if s not in lookup_sites]
    params = {
        "count": len(missing),
        "covered": ", ".join(covered),
        "uncovered": ", ".join(uncovered),
    }
    variant = "missing_covered" if not uncovered else "missing_mixed" if covered else "missing"
    return make("accounting", "warn", variant, params)


async def db_accounting(session: AsyncSession, ctx: Ctx) -> list[Check]:
    return [
        await check_accounting(session, ctx.settings, ctx.now, ctx.site_names, ctx.lookup_sites)
    ]


def _ca(id: str, cert: CaCert) -> Check:
    if not cert.loaded or cert.not_after is None:
        return make(id, "bad", "missing")
    state: State = {"ok": "ok", "warn": "warn"}.get(cert.status, "bad")  # type: ignore[assignment]
    params: dict[str, Any] = {"date": cert.not_after, "days": cert.days_left}
    if id == "ca_issuing":
        params["devices"] = cert.devices or 0
    variant = "expired" if (cert.days_left or 0) < 0 else "ok"
    return make(id, state, variant, params)


async def db_ca(session: AsyncSession, ctx: Ctx) -> list[Check]:
    if ctx.ca_files is None:
        raise RuntimeError("CA files not loaded")
    overview = await ca_overview(ctx.settings, session, ctx.now, ctx.ca_files)
    bad = {p.setting for p in await asyncio.to_thread(file_problems, ctx.settings)}
    out = []
    for id, cert in (("ca_issuing", overview.issuing), ("ca_signer", overview.signer)):
        check = _ca(id, cert)
        # A certificate that loads says nothing about its key (or, for issuing, the root).
        for setting, variant in _CA_FILES[id]:
            if cert.loaded and setting in bad:
                check = make(id, "bad", variant, {"setting": setting, "uid": os.getuid()})
                break
        out.append(check)
    return out


_CA_FILES = {
    "ca_issuing": (
        ("WIFI_ISSUING_KEY_PATH", "key_unreadable"),
        ("WIFI_ROOT_CERT_PATH", "root_unreadable"),
    ),
    "ca_signer": (("WIFI_PROFILE_SIGNER_KEY_PATH", "key_unreadable"),),
}


def _idp_configured(s: Settings) -> bool:
    return bool(s.authentik_url and s.authentik_token.get_secret_value())


async def _views(session: AsyncSession, ctx: Ctx) -> list[GroupView]:
    rows = list((await session.execute(select(WifiGroup))).scalars())
    return group_views(rows, ctx.settings, ctx.site_names, {})


async def db_idp_sync(session: AsyncSession, ctx: Ctx) -> list[Check]:
    if not _idp_configured(ctx.settings):
        return [make("idp_sync", "todo", "todo")]
    health = await sync_health(session)
    views = await _views(session, ctx)
    found = [v for v in views if v.synced and v.found]
    missing = next((v for v in views if v.synced and not v.found), None)
    if missing is not None:
        return [make("idp_sync", "bad", "group_missing", {"group": missing.name})]
    if not any(v.synced for v in views):
        return [make("idp_sync", "warn", "no_groups")]
    level = health.level(ctx.now)
    if health.never:
        return [make("idp_sync", "bad", "never", {"count": health.never})]
    if level != "ok" and health.oldest is not None:
        hours = int((ctx.now - health.oldest).total_seconds() // 3600)
        return [make("idp_sync", "bad" if level == "bad" else "warn", "stale", {"hours": hours})]
    unsynced = next((v for v in views if not v.synced), None)
    if unsynced is not None:
        return [make("idp_sync", "warn", "group_unsynced", {"group": unsynced.name})]
    return [make("idp_sync", "ok", "ok", {"groups": len(found), "users": health.users})]


async def db_group_vlans(session: AsyncSession, ctx: Ctx) -> list[Check]:
    if not _idp_configured(ctx.settings):
        return [make("group_vlans", "todo", "todo")]
    views = await _views(session, ctx)
    synced = [v for v in views if v.synced and v.found]
    if not synced:
        return [make("group_vlans", "unknown", "not_synced")]
    for v in synced:
        for key, params in v.problems:
            if key == "vlan_not_allowed":
                return [make("group_vlans", "warn", "not_allowed", {"group": v.name, **params})]
    for v in synced:
        if any(key == "no_vlan" for key, _ in v.problems):
            return [make("group_vlans", "warn", "no_vlan", {"group": v.name})]
    return [make("group_vlans", "ok", "ok", {"groups": len(synced)})]


DbCheck = Callable[[AsyncSession, Ctx], Awaitable[list[Check]]]
DB_CHECKS: dict[str, DbCheck] = {
    "bad_secret": db_bad_secret,
    "radius_servers": db_radius_servers,
    "accounting": db_accounting,
    "ca": db_ca,
    "idp_sync": db_idp_sync,
    "group_vlans": db_group_vlans,
}
# The checks each step answers for: they turn `unknown` when it fails.
DB_STEP_IDS = {"ca": ("ca_issuing", "ca_signer")}


# ---- local checks ---------------------------------------------------------------------------


def check_radius_cert(settings: Settings, now: dt.datetime, name: str | None = None) -> Check:
    """The certificate FreeRADIUS presents (WIFI_RADIUS_SERVER_CERT_PATH) against `name`, the
    server name the current profiles trust (WIFI_RADIUS_SERVER_NAME when not given)."""
    path = settings.radius_server_cert_path
    if not path:
        return make("radius_cert", "todo", "todo")
    try:
        certs = x509.load_pem_x509_certificates(Path(path).read_bytes())
    except (OSError, ValueError):
        return make("radius_cert", "bad", "unreadable")
    if not certs:
        return make("radius_cert", "bad", "unreadable")
    cert = certs[0]
    expected = (name or settings.radius_server_name).lower()
    names = _cert_names(cert)
    issuer = _issuer(cert)
    not_after = cert.not_valid_after_utc
    days = (not_after - now).days
    params: dict[str, Any] = {"name": expected, "issuer": issuer, "date": not_after, "days": days}
    if not any(_name_matches(n, expected) for n in names):
        shown = ", ".join(names[:MAX_NAMES]) or "—"
        return make("radius_cert", "bad", "name_mismatch", {"name": expected, "names": shown})
    if days < 0:
        return make("radius_cert", "bad", "expired", params)
    if days < RADIUS_CERT_WARN_DAYS:
        return make("radius_cert", "warn", "expiring", params)
    return make("radius_cert", "ok", "ok", params)


def _cert_names(cert: x509.Certificate) -> list[str]:
    names: list[str] = []
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        names = [n.lower() for n in san.value.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        pass
    for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
        value = attr.value if isinstance(attr.value, str) else attr.value.decode(errors="replace")
        if value.lower() not in names:
            names.append(value.lower())
    return names


def _name_matches(pattern: str, name: str) -> bool:
    if pattern == name:
        return True
    if pattern.startswith("*."):
        head, _, rest = name.partition(".")
        return bool(head) and rest == pattern[2:]
    return False


def _issuer(cert: x509.Certificate) -> str:
    for oid in (NameOID.ORGANIZATION_NAME, NameOID.COMMON_NAME):
        attrs = cert.issuer.get_attributes_for_oid(oid)
        if attrs:
            v = attrs[0].value
            return v if isinstance(v, str) else v.decode(errors="replace")
    return cert.issuer.rfc4514_string()


def check_smtp(settings: Settings) -> Check:
    if not notifications_enabled(settings):
        return make("smtp", "todo", "todo")
    return make("smtp", "ok", "ok", {"host": settings.smtp_host})


def public_url_check(settings: Settings, host: str | None) -> Check:
    """WIFI_PUBLIC_URL is https and names the host this page was requested on (plain http is
    only a warning in dev)."""
    url = settings.public_url
    if not url:
        return make("public_url", "todo", "todo")
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        if settings.env == "dev":
            return make("public_url", "warn", "not_https_dev")
        return make("public_url", "bad", "not_https")
    params = {"host": parts.hostname, "request_host": host or "—"}
    if host and parts.hostname.lower() != host.lower():
        return make("public_url", "warn", "other_host", params)
    return make("public_url", "ok", "ok", params)


async def db_language(session: AsyncSession, ctx: Ctx) -> list[Check]:
    value = await get_install_language(session, ctx.settings)
    stored = await session.scalar(select(AppSetting.value).where(AppSetting.key == LANGUAGE_KEY))
    source = "cfg.language.from_db" if stored == value else "cfg.language.from_env"
    params = {"lang_key": f"account.lang_{value}", "source_key": source}
    return [make("language", "ok", "ok", params)]


async def language_check(
    session: AsyncSession, settings: Settings, *, timeout: float | None = None
) -> Check:
    """The installation's default language and where it comes from (database or WIFI_LANGUAGE),
    with the same budget and savepoint as the other database checks."""
    budget = CHECK_TIMEOUT_S if timeout is None else timeout
    ctx = Ctx(settings, None, None, dt.datetime.now(dt.UTC), [])
    return (await _guard_db(session, "language", db_language, ctx, budget))[0]


# ---- running --------------------------------------------------------------------------------


def _log(id: str, exc: BaseException) -> None:
    if isinstance(exc, httpx.HTTPStatusError):
        log.warning("check %s failed: HTTP %s", id, exc.response.status_code)
    else:
        log.warning("check %s failed: %s", id, type(exc).__name__)


async def _guard_http(id: str, fn: HttpCheck, ctx: Ctx, timeout: float) -> Check:
    try:
        return await asyncio.wait_for(fn(ctx), timeout)
    except Exception as exc:
        _log(id, exc)
        return unknown(id)


async def _guard_db(
    session: AsyncSession, step: str, fn: DbCheck, ctx: Ctx, timeout: float
) -> list[Check]:
    ms = f"{max(1, int(timeout * 1000))}ms"
    try:
        async with session.begin_nested():
            previous = await session.scalar(text("SELECT current_setting('statement_timeout')"))
            await session.execute(
                text("SELECT set_config('statement_timeout', :v, true)"), {"v": ms}
            )
            result = await asyncio.wait_for(fn(session, ctx), timeout + DB_GRACE_S)
            await session.execute(
                text("SELECT set_config('statement_timeout', :v, true)"), {"v": previous}
            )
            return result
    except Exception as exc:
        _log(step, exc)
        return [unknown(id) for id in DB_STEP_IDS.get(step, (step,)) if id in SPECS]


async def _guard_file(id: str, fn: Callable[[], Check], timeout: float) -> Check:
    """A check that reads files: in a thread, bounded (a hung mount never stalls the loop)."""
    try:
        return await asyncio.wait_for(asyncio.to_thread(fn), timeout)
    except Exception as exc:
        _log(id, exc)
        return unknown(id)


async def run_checks(
    session: AsyncSession,
    settings: Settings,
    http: httpx.AsyncClient,
    *,
    controller_http: httpx.AsyncClient | None = None,
    site_names: Sequence[str] = (),
    lookup_sites: Collection[str] = (),
    now: dt.datetime | None = None,
    timeout: float | None = None,
    info: dict[str, Any] | None = None,
    controller_reads: ControllerReads | None = None,
) -> list[Check]:
    """Every check except the per-request ones (public URL, language), in display order.
    `info` (optional) receives what the page reuses: `profile_mode`, `server_name`.
    `controller_reads` = the app's (its runs outlive this call); without one, a run of this call's
    own, cancelled at the end."""
    budget = CHECK_TIMEOUT_S if timeout is None else timeout
    ctx = Ctx(settings, http, controller_http, now or dt.datetime.now(dt.UTC), list(site_names))
    ctx.lookup_sites = set(lookup_sites)
    own_reads = controller_reads is None
    ctx.reads = ControllerReads() if controller_reads is None else controller_reads
    loop = asyncio.get_running_loop()
    deadline = loop.time() + budget * DB_PHASE_FACTOR

    def remaining() -> float:
        return min(budget, deadline - loop.time())

    # The CA files are read first, in a thread; the profile mode next (the SSID check compares
    # with it, the RADIUS certificate with its server name); then the HTTP checks run while the
    # database steps go one by one on the shared session.
    ca_task = asyncio.create_task(
        asyncio.wait_for(asyncio.to_thread(load_ca_files, settings), budget)
    )
    tasks: list[asyncio.Task[Any]] = [ca_task]
    results: list[Check] = []
    try:
        await _guard_db(session, "profile_mode", db_profile_mode, ctx, remaining())
        cert_task = asyncio.create_task(
            _guard_file(
                "radius_cert",
                lambda: check_radius_cert(settings, ctx.now, name=ctx.server_name),
                budget,
            )
        )
        tasks.append(cert_task)
        if info is not None:
            info["profile_mode"] = ctx.profile_mode
            info["server_name"] = ctx.server_name
        http_tasks = [
            asyncio.create_task(_guard_http(id, fn, ctx, budget)) for id, fn in HTTP_CHECKS.items()
        ]
        tasks += http_tasks
        for step, fn in DB_CHECKS.items():
            ids = [id for id in DB_STEP_IDS.get(step, (step,)) if id in SPECS]
            if step == "ca":
                try:
                    ctx.ca_files = await ca_task
                except Exception as exc:
                    _log("ca", exc)
                    results += [unknown(id) for id in ids]
                    continue
            left = remaining()
            if left <= 0:
                results += [unknown(id) for id in ids]
                continue
            results += await _guard_db(session, step, fn, ctx, left)
        try:
            results.append(check_smtp(settings))
        except Exception as exc:
            _log("smtp", exc)
            results.append(unknown("smtp"))
        results.append(await cert_task)
        results += await asyncio.gather(*http_tasks)
    finally:
        for task in tasks:
            task.cancel()
        if own_reads:
            ctx.reads.cancel()
    return ordered(results)


# ---- cache ----------------------------------------------------------------------------------


@dataclass(frozen=True)
class CachedRun:
    checks: list[Check]
    at: dt.datetime
    info: dict[str, Any] = field(default_factory=dict)  # e.g. profile_mode, for the guides

    @property
    def bad(self) -> int:
        return sum(1 for c in self.checks if c.state == "bad")


class ChecksCache:
    """The last run, for two minutes, shared by this process's requests (one run at a time)."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._run: CachedRun | None = None
        self._expires = 0.0
        self._lock: tuple[asyncio.AbstractEventLoop, asyncio.Lock] | None = None
        # Errors on the page last shown (the cached checks plus the per-request ones): the
        # sidebar badge reads it and never runs a check itself.
        self.shown_bad: int | None = None

    def _get_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        if self._lock is None or self._lock[0] is not loop:
            self._lock = (loop, asyncio.Lock())
        return self._lock[1]

    def peek(self) -> CachedRun | None:
        """The last run, expired or not; None before the first (never runs anything)."""
        return self._run

    def clear(self) -> None:
        self._run = None
        self.shown_bad = None
        self._expires = 0.0

    async def get_or_run(
        self, fn: Callable[[], Awaitable[list[Check] | tuple[list[Check], dict[str, Any]]]]
    ) -> CachedRun:
        """`fn` returns the checks, or the checks and the run's `info`."""
        async with self._get_lock():
            if self._run is not None and self._clock() < self._expires:
                return self._run
            result = await fn()
            found, info = result if isinstance(result, tuple) else (result, {})
            run = CachedRun(found, dt.datetime.now(dt.UTC), info)
            self._run = run
            self._expires = self._clock() + CACHE_TTL_S
            return run
