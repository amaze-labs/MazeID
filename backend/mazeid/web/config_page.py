"""Configurazione page (admin): the installation checks, a guide for the selected one and the
installation's default language. Never shows a secret: checks carry only i18n keys and plain
params, guides use placeholders, and the RADIUS shared secret appears only as its fingerprint."""

import datetime as dt
from dataclasses import dataclass
from typing import Annotated, Any

import httpx
from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.auth.deps import AdminUser, CsrfChecked
from mazeid.config import Settings
from mazeid.db import get_session
from mazeid.i18n import INSTALL_LANGUAGES, Translator
from mazeid.models import WifiAp
from mazeid.services import checks
from mazeid.services.ap_names import clean_ap_name, rename_ap
from mazeid.services.app_settings import set_install_language
from mazeid.site_registry import fresh_sites
from mazeid.web.templating import ago, format_dt, message, render, translator

router = APIRouter(prefix="/admin/config", dependencies=[Depends(fresh_sites)])

Session = Annotated[AsyncSession, Depends(get_session)]

# Guide id -> template. `?guide=` is only ever looked up here, never used as a path.
GUIDES: dict[str, str] = {
    "freeradius": "guides/freeradius.html",
    "radius_cert": "guides/radius_cert.html",
    "oidc": "guides/oidc.html",
    "authentik": "guides/authentik.html",
    "controller": "guides/controller.html",
    "smtp": "guides/smtp.html",
    "public_url": "guides/public_url.html",
}
# Checks whose fix lives on another page: (href, label key).
LINKS: dict[str, tuple[str, str]] = {
    "group_vlans": ("/admin/network", "cfg.open_network"),
    "ssid_security": ("/admin/profiles", "cfg.open_profiles"),
    "ca_issuing": ("/admin/ca", "cfg.open_ca"),
    "ca_signer": ("/admin/ca", "cfg.open_ca"),
    "radius_servers": ("/admin/auth", "cfg.open_auth"),
    "language": ("#language", "cfg.change_language"),
}
SITES_LINK = ("/admin/sites", "cfg.open_sites")  # controllers configured per site
_PRIORITY = ("bad", "warn", "todo", "unknown")
AP_LIST_LIMIT = 200
RING_R = 40
RING_C = 251.3  # 2 * pi * 40


@dataclass(frozen=True)
class Row:
    check: checks.Check
    title: str
    detail: str
    selected: bool
    link: tuple[str, str] | None


def _servers(t: Translator, servers: list[tuple[str, dt.datetime]], now: dt.datetime) -> str:
    """ "radius-a (2 min fa), radius-b (3 ore fa)": the first MAX_NAMES, most recent first."""
    shown = [f"{name} ({ago(at, t.lang, now)})" for name, at in servers[: checks.MAX_NAMES]]
    return ", ".join(shown) + (" …" if len(servers) > checks.MAX_NAMES else "")


def _text(t: Translator, key: str, params: dict[str, Any], now: dt.datetime | None = None) -> str:
    """Translate with the params made printable: `*_key` params are i18n keys (translated, the
    suffix dropped), datetimes become dates, `servers` ((name, last seen) pairs) becomes `names`
    with how long ago each was seen. Values stay plain text (the template escapes)."""
    out: dict[str, Any] = {}
    for k, v in params.items():
        if k == "servers" and isinstance(v, list):
            out["names"] = _servers(t, v, now or dt.datetime.now(dt.UTC))
        elif k.endswith("_key") and isinstance(v, str):
            out[k[:-4]] = t(v) if t.has(v) else v
        elif isinstance(v, dt.datetime):
            out[k] = format_dt(v, t.lang, with_time=False)
        else:
            out[k] = v
    return t(key, **out)


def pick_guide(items: list[checks.Check], requested: str | None) -> str | None:
    if requested in GUIDES:
        return requested
    for state in _PRIORITY:
        for c in items:
            if c.state == state and c.guide_id in GUIDES:
                return c.guide_id
    return None


def ring(counts: dict[str, int], total: int) -> list[dict[str, Any]]:
    """Arc segments (ok, warn, bad) of the summary ring, in that order, with a small gap."""
    out: list[dict[str, Any]] = []
    if not total:
        return out
    offset = 0.0
    for tone in ("ok", "warn", "bad"):
        n = counts.get(tone, 0)
        if not n:
            continue
        length = RING_C * n / total
        dash = max(length - 4, 1.0) if n < total else length
        out.append({"tone": tone, "dash": round(dash, 1), "offset": round(-offset, 1)})
        offset += length
    return out


async def _run(
    request: Request, session: AsyncSession, settings: Settings
) -> tuple[list[checks.Check], dict[str, Any]]:
    state = request.app.state
    http: httpx.AsyncClient | None = getattr(state, "config_http", None)
    own = http is None
    if http is None:
        # Longer than the check budget: a slow issuer ends as the guard's timeout (unknown).
        http = httpx.AsyncClient(timeout=httpx.Timeout(checks.CHECK_TIMEOUT_S + 2))
    info: dict[str, Any] = {}
    try:
        found = await checks.run_checks(
            session,
            settings,
            http,
            controller_http=getattr(state, "config_controller_http", None),
            site_names=[s.name for s in state.sites],
            lookup_sites=set(getattr(state, "ip_lookups", None) or ()),
            info=info,
            controller_reads=getattr(state, "controller_reads", None),
        )
        return found, info
    finally:
        if own:
            await http.aclose()


@router.get("")
async def config_page(
    request: Request,
    admin: AdminUser,
    session: Session,
    guide: str | None = None,
    saved: str | None = None,
) -> Response:
    settings: Settings = request.app.state.settings
    cache: checks.ChecksCache = request.app.state.config_checks
    run = await cache.get_or_run(lambda: _run(request, session, settings))
    language = await checks.language_check(session, settings)
    found = run.checks
    reads: checks.ControllerReads | None = getattr(request.app.state, "controller_reads", None)
    if reads is not None:
        # The controller outcomes may be newer than the cached run (they finish behind the page);
        # an old one is read again in the background, never waited for here.
        found = reads.overlay(found, settings, run.info.get("profile_mode"))
        reads.kick(settings, getattr(request.app.state, "config_controller_http", None))
    items = checks.ordered(
        [*found, checks.public_url_check(settings, request.url.hostname), language]
    )
    counts = checks.summary(items)
    cache.shown_bad = counts["bad"]
    # The sidebar was filled before this run: give it this page's count.
    nav = getattr(request.state, "nav_counts", None)
    if isinstance(nav, dict):
        nav["config"] = counts["bad"]
    t = translator(request)
    chosen = pick_guide(items, guide)
    selected_id = next(
        (
            c.id
            for state in _PRIORITY + ("ok",)
            for c in items
            if c.state == state and c.guide_id == chosen
        ),
        None,
    )
    rows = [
        Row(
            check=c,
            title=_text(t, c.title_key, c.params),
            detail=_text(t, c.detail_key, c.params),
            selected=c.id == selected_id,
            link=SITES_LINK if c.detail_key.endswith(".per_site") else LINKS.get(c.id),
        )
        for c in items
    ]
    groups = [(g, [r for r in rows if r.check.group == g]) for g in checks.GROUPS]
    lead = next((r for state in ("bad", "warn") for r in rows if r.check.state == state), None)
    selected = next((r for r in rows if r.selected), None)
    # Reuse what the checks read (no second, unbounded query): the language check's value
    # ("account.lang_<v>") and the run's profile mode.
    lang_key = language.params.get("lang_key", "")
    install_language = lang_key.removeprefix("account.lang_") or settings.language
    profile_mode = run.info.get("profile_mode")
    secret = settings.radius_shared_secret.get_secret_value()
    aps = list(
        await session.scalars(
            select(WifiAp).order_by(WifiAp.site, WifiAp.nas_key).limit(AP_LIST_LIMIT)
        )
    )
    return render(
        request,
        "admin_config.html",
        {
            "groups": groups,
            "counts": counts,
            "total": len(rows),
            "ring": ring(counts, len(rows)),
            "ring_c": RING_C,
            "lead": lead,
            "checked_at": run.at,
            "now": dt.datetime.now(dt.UTC),
            "guide": chosen,
            "guide_template": GUIDES.get(chosen or ""),
            "selected": selected,
            "install_language": install_language,
            "languages": INSTALL_LANGUAGES,
            "saved": saved == "1",
            "saved_ap": saved == "ap",
            "aps": aps,
            # What the guides may show: names and addresses, never a secret.
            "g": {
                "fingerprint": checks.fingerprint(secret) if secret else None,
                "public_url": settings.public_url.rstrip("/"),
                "radius_server_name": run.info.get("server_name") or settings.radius_server_name,
                "ssid_name": settings.ssid,
                "profile_mode_key": f"cfg.mode.{profile_mode}" if profile_mode else None,
                "access_groups": ", ".join(settings.access_groups),
            },
        },
        user=admin,
    )


@router.post("/recheck", dependencies=[CsrfChecked])
async def recheck(
    request: Request, admin: AdminUser, guide: Annotated[str, Form()] = ""
) -> Response:
    state = request.app.state
    state.config_checks.clear()
    reads: checks.ControllerReads | None = getattr(state, "controller_reads", None)
    if reads is not None:  # read the controller again: a fix shows at once, not in 2 minutes
        reads.invalidate(state.settings, getattr(state, "config_controller_http", None))
    target = f"/admin/config?guide={guide}" if guide in GUIDES else "/admin/config"
    return RedirectResponse(target, status_code=status.HTTP_303_SEE_OTHER)


@router.post("/language", dependencies=[CsrfChecked])
async def save_language(
    request: Request,
    admin: AdminUser,
    session: Session,
    language: Annotated[str, Form()] = "",
) -> Response:
    """The installation's default language (`auto`, `it`, `en`), audited as settings.language."""
    if language not in INSTALL_LANGUAGES:
        return message(
            request,
            "msg.bad_request",
            translator(request)("cfg.language_invalid"),
            status.HTTP_400_BAD_REQUEST,
            link=("/admin/config", "cfg.back"),
        )
    await set_install_language(session, language, admin)
    await session.commit()
    return RedirectResponse("/admin/config?saved=1", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/aps/{ap_id}", dependencies=[CsrfChecked])
async def rename_access_point(
    request: Request,
    ap_id: int,
    admin: AdminUser,
    session: Session,
    name: Annotated[str, Form()] = "",
) -> Response:
    """Give a learned access point a friendly name (1-64 characters; empty clears it)."""
    try:
        cleaned = clean_ap_name(name)
    except ValueError:
        return message(
            request,
            "msg.bad_request",
            translator(request)("cfg.ap_name_invalid"),
            status.HTTP_400_BAD_REQUEST,
            link=("/admin/config", "cfg.back"),
        )
    if not await rename_ap(session, ap_id, cleaned, admin):
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    await session.commit()
    return RedirectResponse("/admin/config?saved=ap#aps", status_code=status.HTTP_303_SEE_OTHER)
