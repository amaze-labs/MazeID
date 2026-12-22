"""Jinja2 (autoescape on) and the shared page context, in the request's language (i18n)."""

import datetime as dt
import hashlib
from pathlib import Path
from typing import Any, Literal

from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader, pass_context
from jinja2.runtime import Context

from mazeid.auth.deps import SESSION_CSRF
from mazeid.config import Settings
from mazeid.i18n import LANG_COOKIE, Lang, Translator, effective_language, get_translator
from mazeid.models import Platform, User
from mazeid.tz import local_zone

# Product names: the same in every language.
PLATFORM_LABELS: dict[Platform, str] = {
    Platform.apple: "iPhone, iPad, Mac",
    Platform.android: "Android",
    Platform.windows: "Windows",
    Platform.linux: "Linux",
}

_env = Environment(
    loader=FileSystemLoader(Path(__file__).parent / "templates"),
    autoescape=True,
    trim_blocks=True,
    lstrip_blocks=True,
)

# Date formats per language: Italian day/month/year, English ISO (unambiguous everywhere).
_DATE_FORMATS: dict[Lang, tuple[str, str]] = {
    "it": ("%d/%m/%Y %H:%M", "%d/%m/%Y"),
    "en": ("%Y-%m-%d %H:%M", "%Y-%m-%d"),
}


def format_dt(value: dt.datetime | None, lang: Lang, with_time: bool = True) -> str:
    if value is None:
        return get_translator(lang)("common.never")
    local = value.astimezone(local_zone())
    with_t, date_only = _DATE_FORMATS[lang]
    return local.strftime(with_t if with_time else date_only)


def _ctx_lang(ctx: Context) -> Lang:
    lang = ctx.get("lang")
    return lang if lang in _DATE_FORMATS else "it"


@pass_context
def _dt_filter(ctx: Context, value: dt.datetime | None) -> str:
    return format_dt(value, _ctx_lang(ctx))


@pass_context
def _date_filter(ctx: Context, value: dt.datetime | None) -> str:
    return format_dt(value, _ctx_lang(ctx), with_time=False)


def _clock_filter(value: dt.datetime) -> str:
    """The time of day in the portal's time zone (``{{ at | clock }}`` -> "19:44")."""
    return value.astimezone(local_zone()).strftime("%H:%M")


@pass_context
def _short_date_filter(ctx: Context, value: dt.datetime | None, year: bool = False) -> str:
    return short_date(value, _ctx_lang(ctx), year)


def short_date(value: dt.datetime | None, lang: Lang, year: bool = False) -> str:
    """Day and short month, as on the mockup: "11 dic" / "11 Dec"; with `year`, "12 mar 2028"."""
    t = get_translator(lang)
    if value is None:
        return t("common.never")
    local = value.astimezone(local_zone())
    mon = t(f"date.mon.{local.month}")
    if year:
        return t("date.short_year", day=local.day, mon=mon, year=local.year)
    return t("date.short", day=local.day, mon=mon)


def _ctx_now(ctx: Context) -> dt.datetime:
    """The page's `now` when it has one (pages and tests pin it), else the clock."""
    now = ctx.get("now")
    return now if isinstance(now, dt.datetime) else dt.datetime.now(dt.UTC)


@pass_context
def _ago_filter(ctx: Context, value: dt.datetime | None) -> str:
    return ago(value, _ctx_lang(ctx), _ctx_now(ctx))


def ago(value: dt.datetime | None, lang: Lang, now: dt.datetime) -> str:
    """How long ago, as on the mockup: "2 min fa", "3 ore fa", "ieri, 22:14", "5 giorni fa",
    then the short date ("12 mar", with the year when it is not this year)."""
    t = get_translator(lang)
    if value is None:
        return t("common.never")
    seconds = (now - value).total_seconds()
    days = (now.astimezone(local_zone()).date() - value.astimezone(local_zone()).date()).days
    if seconds < 60:
        return t("ago.now")
    if seconds < 3600:
        return t.plural("ago.minutes", int(seconds // 60))
    if days == 0:
        return t.plural("ago.hours", int(seconds // 3600))
    if days == 1:
        return t("ago.yesterday", time=_clock_filter(value))
    if days < 7:
        return t.plural("ago.days", days)
    other_year = value.astimezone(local_zone()).year != now.astimezone(local_zone()).year
    return short_date(value, lang, year=other_year)


@pass_context
def _day_month_filter(ctx: Context, value: dt.datetime) -> str:
    """Weekday, day and month: "venerdì 27 novembre" (the owner page's eyebrow)."""
    t = get_translator(_ctx_lang(ctx))
    local = value.astimezone(local_zone())
    weekday = t(f"date.weekday.{local.weekday()}")
    return t("date.day_month", weekday=weekday, day=local.day, month=t(f"date.month.{local.month}"))


@pass_context
def _day_label_filter(ctx: Context, value: dt.datetime) -> str:
    """A day heading: "Oggi · venerdì 27 novembre", "Ieri · …", then the date with its year."""
    t = get_translator(_ctx_lang(ctx))
    local = value.astimezone(local_zone())
    days = (_ctx_now(ctx).astimezone(local_zone()).date() - local.date()).days
    day = _day_month_filter(ctx, value)
    if days == 0:
        return t("date.today_label", day=day)
    if days == 1:
        return t("date.yesterday_label", day=day)
    return f"{day} {local.year}"


_env.filters["dt"] = _dt_filter
_env.filters["day_label"] = _day_label_filter
_env.filters["short_date"] = _short_date_filter
_env.filters["ago"] = _ago_filter
_env.filters["day_month"] = _day_month_filter
_env.filters["clock"] = _clock_filter
_env.filters["date"] = _date_filter
_env.globals["PLATFORM_LABELS"] = PLATFORM_LABELS
_env.globals["Platform"] = Platform
# Cache busting: the stylesheet URL carries a hash of its content, so a new release is never shown
# with an old cached style.css (HTML from the new version + CSS from the old one = broken page).
_STATIC = Path(__file__).parent / "static"


def _static_version() -> str:
    digest = hashlib.sha256()
    for f in sorted(p for p in _STATIC.rglob("*") if p.is_file()):
        digest.update(f.relative_to(_STATIC).as_posix().encode())
        digest.update(f.read_bytes())
    return digest.hexdigest()[:12]


_env.globals["STATIC_VERSION"] = _static_version()

THEME_COOKIE = "mazeid_theme"
Theme = Literal["system", "light", "dark"]


def theme_choice(request: Request) -> Theme:
    """The visitor's theme: the cookie when it is `light` or `dark`, anything else is `system`."""
    value = request.cookies.get(THEME_COOKIE)
    if value == "light":
        return "light"
    if value == "dark":
        return "dark"
    return "system"


def _fmt_vlan(value: int | None, labels: dict[int, str] | None = None) -> str:
    """ "100 · Clients" with the configured description (`{{ v | vlan(vlan_labels) }}`)."""
    if value is None:
        return "—"
    label = (labels or {}).get(value)
    return f"{value} · {label}" if label else str(value)


_env.filters["vlan"] = _fmt_vlan


def long_date(value: dt.datetime, lang: Lang) -> str:
    """ "lunedì 17 novembre 2026" / "Monday 17 November 2026", local time, independent of the
    process locale."""
    t = get_translator(lang)
    local = value.astimezone(local_zone())
    weekday = t(f"date.weekday.{local.weekday()}")
    month = t(f"date.month.{local.month}")
    return t("date.long", weekday=weekday, day=local.day, month=month, year=local.year)


def italian_date(value: dt.datetime) -> str:
    return long_date(value, "it")


def _days_until(value: dt.datetime, now: dt.datetime) -> int:
    """Whole calendar days (installation's zone) from `now` to `value`; negative once past."""
    return (value.astimezone(local_zone()).date() - now.astimezone(local_zone()).date()).days


_env.filters["days_until"] = _days_until
templates = Jinja2Templates(env=_env)


def translator(request: Request) -> Translator:
    """The request's language. `load_language` (a router dependency) sets it from the person's
    choice and the installation default; without it: the footer cookie, WIFI_LANGUAGE, or
    Accept-Language when that is `auto`."""
    cached = getattr(request.state, "translator", None)
    if isinstance(cached, Translator):
        return cached
    settings: Settings = request.app.state.settings
    t = get_translator(
        effective_language(
            None,
            settings.language,
            request.headers.get("accept-language"),
            request.cookies.get(LANG_COOKIE),
        )
    )
    request.state.translator = t
    return t


def render(
    request: Request,
    name: str,
    context: dict[str, Any] | None = None,
    *,
    user: User | None = None,
    status_code: int = 200,
    headers: dict[str, str] | None = None,
) -> HTMLResponse:
    csrf = request.session.get(SESSION_CSRF) if "session" in request.scope else None
    settings: Settings = request.app.state.settings
    t = translator(request)
    groups = settings.groups
    names = groups.wifi_groups(user.groups or []) if user is not None else set()

    def reason_label(reason: str) -> str:
        key = f"reason.{reason}"
        return t(key) if t.has(key) else reason

    sites = getattr(request.app.state, "sites", ())
    ctx: dict[str, Any] = {
        # Site UI (filters, columns, controls) exists only with two or more sites: a single-site
        # installation looks exactly as it did before sites.
        "multisite": len(sites) > 1,
        # Every site's label, disabled ones included (history rows keep their name).
        "site_labels": getattr(request.app.state, "site_labels", None)
        or {s.name: s.display for s in sites},
        "user": user,
        "role": groups.role(names) if user is not None else None,
        # Sidebar label: admin, guest (only in guest groups) or member (any other access group).
        "role_kind": (
            None
            if user is None
            else "admin"
            if names & groups.admin
            else "guest"
            if groups.is_guest_only(names)
            else "member"
        ),
        "csrf_token": csrf if isinstance(csrf, str) else "",
        "vlan_labels": settings.vlan_labels,
        "ssid": settings.ssid,
        "brand": settings.brand_name,
        "org": settings.org_name,
        "lang": t.lang,
        "theme": theme_choice(request),
        "t": t,
        "tn": t.plural,
        "reason_label": reason_label,
        "today": long_date(dt.datetime.now(dt.UTC), t.lang),
        "path": request.url.path,
        "nav_counts": getattr(request.state, "nav_counts", None),
        **(context or {}),
    }
    return templates.TemplateResponse(request, name, ctx, status_code=status_code, headers=headers)


def message(
    request: Request,
    title_key: str,
    text: str,
    status_code: int,
    *,
    link: tuple[str, str] | None = None,
) -> HTMLResponse:
    """A simple page with a title (catalog key), one paragraph (already translated) and an
    optional (href, label key) link."""
    t = translator(request)
    return render(
        request,
        "message.html",
        {
            "title": t(title_key),
            "text": text,
            "link": (link[0], t(link[1])) if link else None,
        },
        status_code=status_code,
    )
