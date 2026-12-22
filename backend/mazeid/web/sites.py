"""Sites admin pages: the list, the create/edit form and the
enable/disable/default actions.

Every POST follows the same order: compute the impact on the sites as they are, run the store's
writer (it validates; a refusal re-renders with the error, status 400), then, when the change has
an impact and the form did not carry `confirm=1`, roll back and show the confirmation panel
(status 200, nothing written). Otherwise commit, reload this pod's sites and go back to the list.
Other pods pick the change up at their next version check.
"""

import datetime as dt
from dataclasses import dataclass, field
from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.auth.deps import AdminUser, CsrfChecked
from mazeid.config import Settings
from mazeid.db import get_session
from mazeid.i18n import Translator
from mazeid.models import AuthEvent, AuthResult, Device, SiteRow, User
from mazeid.services import site_store
from mazeid.services.site_store import Impact, SiteInput, SiteStoreError
from mazeid.site_registry import fresh_sites
from mazeid.web.devices import _rollback
from mazeid.web.templating import render, translator

router = APIRouter(prefix="/admin/sites", dependencies=[Depends(fresh_sites)])

Session = Annotated[AsyncSession, Depends(get_session)]

LIST_URL = "/admin/sites"
SAVED_URL = "/admin/sites?saved=1"
# The access points and the controller are configured by the admin; the form only links here.
ACCESS_POINTS_DOC = "https://github.com/amaze-labs/mazeid/blob/main/docs/access-points.md"
# `/admin/sites/new` is the creation form, so a site with this name could never be edited.
RESERVED_NAMES = frozenset({"new"})
JOINS_WINDOW = dt.timedelta(hours=24)


@dataclass
class Pending:
    """The confirmation panel: the impact sentences and the form that resubmits with confirm=1."""

    action: str
    lines: list[str]
    submit: str
    fields: dict[str, str] = field(default_factory=dict)


def _sync_minutes(request: Request) -> int:
    settings: Settings = request.app.state.settings
    return max(1, settings.sync_interval_s // 60)


def _impact_lines(t: Translator, impacts: list[Impact]) -> list[str]:
    lines = []
    for impact in impacts:
        params = dict(impact.params)
        if "addresses" in params:
            params["addresses"] = ", ".join(params["addresses"])
        lines.append(t(f"site.impact.{impact.kind}", **params))
    return lines


def _find(rows: list[SiteRow], name: str) -> SiteRow:
    row = next((r for r in rows if r.name == name), None)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    return row


async def _save(request: Request, session: AsyncSession) -> RedirectResponse:
    await session.commit()
    await request.app.state.site_registry.refresh_now(session)
    return RedirectResponse(SAVED_URL, status_code=status.HTTP_303_SEE_OTHER)


# ---- list --------------------------------------------------------------------------------------


async def _list_page(
    request: Request,
    session: AsyncSession,
    admin: User,
    *,
    error: str | None = None,
    pending: Pending | None = None,
    code: int = 200,
) -> Response:
    t = translator(request)
    rows = await site_store.load_all(session)
    names = [r.name for r in rows]
    devices = dict(
        (
            await session.execute(
                select(Device.last_site, func.count())
                .where(Device.last_site.in_(names))
                .group_by(Device.last_site)
            )
        ).all()
    )
    since = dt.datetime.now(dt.UTC) - JOINS_WINDOW
    joins = dict(
        (
            await session.execute(
                select(AuthEvent.site, func.count())
                .where(
                    AuthEvent.site.in_(names),
                    AuthEvent.result == AuthResult.accept,
                    AuthEvent.at >= since,
                )
                .group_by(AuthEvent.site)
            )
        ).all()
    )
    seen = dict(
        (
            await session.execute(
                select(AuthEvent.site, func.count(func.distinct(AuthEvent.device_id)))
                .where(
                    AuthEvent.site.in_(names),
                    AuthEvent.result == AuthResult.accept,
                    AuthEvent.at >= since,
                )
                .group_by(AuthEvent.site)
            )
        ).all()
    )
    # Last access from the devices table (RADIUS stamps last_site/last_seen_at on every accept):
    # bounded by the number of devices, not by the whole auth_events history. A device that later
    # joined another site counts for that one only.
    last = dict(
        (
            await session.execute(
                select(Device.last_site, func.max(Device.last_seen_at))
                .where(Device.last_site.in_(names), Device.last_seen_at.is_not(None))
                .group_by(Device.last_site)
            )
        ).all()
    )
    entries = [
        {
            "row": r,
            "problems": [t(key, **params) for key, params in site_store.site_problems(r, rows)],
            "devices": devices.get(r.name, 0),
            "joins": joins.get(r.name, 0),
            "devices_seen_24h": seen.get(r.name, 0),
            "last_seen": last.get(r.name),
        }
        for r in rows
    ]
    return render(
        request,
        "admin_sites.html",
        {
            "entries": entries,
            # The default only decides anything for a join no site's subnets match, and only when
            # it lists no subnets itself: with subnets on every enabled site it is just an order,
            # so the page does not show it (no badge, no "Make default").
            "default_matters": any(r.enabled and not r.nas_subnets for r in rows),
            "error": error,
            "pending": pending,
            "saved": request.method == "GET" and request.query_params.get("saved") == "1",
            "ssid": request.app.state.settings.ssid,  # the topbar chip, as on the frame
        },
        user=admin,
        status_code=code,
    )


@router.get("")
async def sites_page(request: Request, admin: AdminUser, session: Session) -> Response:
    return await _list_page(request, session, admin)


# ---- form --------------------------------------------------------------------------------------


async def _form_page(
    request: Request,
    session: AsyncSession,
    admin: User,
    *,
    name: str,
    display: str,
    subnets: str,
    is_new: bool,
    error: str | None = None,
    pending: Pending | None = None,
    suggestion: list[str] | None = None,
    code: int = 200,
) -> Response:
    rows = await site_store.load_all(session)
    enabled = [r for r in rows if r.enabled]
    # A second site needs every enabled site to have subnets: say so, linking to the default.
    needs_default_subnets = next(
        (r.name for r in enabled if r.is_default and not r.nas_subnets), None
    )
    return render(
        request,
        "admin_site_form.html",
        {
            "is_new": is_new,
            "action": f"{LIST_URL}/new" if is_new else f"{LIST_URL}/{name}",
            "name": name,
            "display": display,
            "subnets": subnets,
            "error": error,
            "pending": pending,
            "suggestion": suggestion or [],
            "second_hint": needs_default_subnets if is_new and len(enabled) == 1 else None,
            "ap_doc": ACCESS_POINTS_DOC,
        },
        user=admin,
        status_code=code,
    )


@router.get("/new")
async def new_page(request: Request, admin: AdminUser, session: Session) -> Response:
    return await _form_page(request, session, admin, name="", display="", subnets="", is_new=True)


@router.post("/new", dependencies=[CsrfChecked])
async def create_route(
    request: Request,
    admin: AdminUser,
    session: Session,
    name: Annotated[str, Form()] = "",
    display: Annotated[str, Form()] = "",
    nas_subnets: Annotated[str, Form()] = "",
    confirm: Annotated[str, Form()] = "",
) -> Response:
    t = translator(request)
    clean = name.strip()

    async def again(
        code: int, error: str | None = None, pending: Pending | None = None
    ) -> Response:
        await _rollback(session, admin)
        return await _form_page(
            request,
            session,
            admin,
            name=clean,
            display=display,
            subnets=nas_subnets,
            is_new=True,
            error=error,
            pending=pending,
            code=code,
        )

    try:
        if clean in RESERVED_NAMES:
            raise SiteStoreError("error.site_name")
        subnets = site_store.parse_subnets(nas_subnets)
        rows = await site_store.load_all(session)
        impacts = await site_store.impact_of(
            session,
            rows,
            name=None,
            new_subnets=None,
            enabling=None,
            becomes_default=False,
            sync_minutes=_sync_minutes(request),
            now=dt.datetime.now(dt.UTC),
        )
        await site_store.create_site(session, SiteInput(clean, display, subnets), admin)
    except SiteStoreError as exc:
        return await again(status.HTTP_400_BAD_REQUEST, error=t(exc.key, **exc.params))
    if impacts and confirm != "1":
        fields = {"name": clean, "display": display, "nas_subnets": ", ".join(subnets)}
        pending = Pending(f"{LIST_URL}/new", _impact_lines(t, impacts), t("site.save"), fields)
        return await again(status.HTTP_200_OK, pending=pending)
    return await _save(request, session)


@router.get("/{name}")
async def edit_page(name: str, request: Request, admin: AdminUser, session: Session) -> Response:
    row = _find(await site_store.load_all(session), name)
    suggestion: list[str] = []
    if not row.nas_subnets:
        suggestion = await site_store.suggest_subnets(session, name, dt.datetime.now(dt.UTC))
    return await _form_page(
        request,
        session,
        admin,
        name=row.name,
        display=row.display,
        subnets="\n".join(row.nas_subnets),
        is_new=False,
        suggestion=suggestion,
    )


@router.post("/{name}", dependencies=[CsrfChecked])
async def update_route(
    name: str,
    request: Request,
    admin: AdminUser,
    session: Session,
    display: Annotated[str, Form()] = "",
    nas_subnets: Annotated[str, Form()] = "",
    confirm: Annotated[str, Form()] = "",
) -> Response:
    """Change the display name and subnets; the name never changes (a `name` field is ignored)."""
    t = translator(request)
    rows = await site_store.load_all(session)
    current = _find(rows, name)

    async def again(
        code: int, error: str | None = None, pending: Pending | None = None
    ) -> Response:
        await _rollback(session, admin)
        return await _form_page(
            request,
            session,
            admin,
            name=name,
            display=display,
            subnets=nas_subnets,
            is_new=False,
            error=error,
            pending=pending,
            code=code,
        )

    try:
        subnets = site_store.parse_subnets(nas_subnets)
        subnets_changed = set(subnets) != set(current.nas_subnets)
        if not subnets_changed and display.strip() == current.display:
            return RedirectResponse(LIST_URL, status_code=status.HTTP_303_SEE_OTHER)
        impacts = await site_store.impact_of(
            session,
            rows,
            name=name,
            new_subnets=subnets if subnets_changed else None,
            enabling=None,
            becomes_default=False,
            sync_minutes=_sync_minutes(request),
            now=dt.datetime.now(dt.UTC),
        )
        await site_store.update_site(session, name, display, subnets, admin)
    except SiteStoreError as exc:
        return await again(status.HTTP_400_BAD_REQUEST, error=t(exc.key, **exc.params))
    if impacts and confirm != "1":
        fields = {"display": display, "nas_subnets": ", ".join(subnets)}
        pending = Pending(f"{LIST_URL}/{name}", _impact_lines(t, impacts), t("site.save"), fields)
        return await again(status.HTTP_200_OK, pending=pending)
    return await _save(request, session)


# ---- enable / disable / default ----------------------------------------------------------------


async def _action(
    request: Request, session: AsyncSession, admin: User, name: str, kind: str, confirm: str
) -> Response:
    t = translator(request)
    rows = await site_store.load_all(session)
    current = _find(rows, name)
    if kind == "default" and current.enabled and current.is_default:
        return RedirectResponse(LIST_URL, status_code=status.HTTP_303_SEE_OTHER)
    try:
        impacts = await site_store.impact_of(
            session,
            rows,
            name=name,
            new_subnets=None,
            enabling=None if kind == "default" else kind == "enable",
            becomes_default=kind == "default",
            sync_minutes=_sync_minutes(request),
            now=dt.datetime.now(dt.UTC),
        )
        if kind == "default":
            await site_store.make_default(session, name, admin)
        else:
            await site_store.set_enabled(session, name, kind == "enable", admin)
    except SiteStoreError as exc:
        await _rollback(session, admin)
        return await _list_page(
            request,
            session,
            admin,
            error=t(exc.key, **exc.params),
            code=status.HTTP_400_BAD_REQUEST,
        )
    if impacts and confirm != "1":
        await _rollback(session, admin)
        pending = Pending(
            f"{LIST_URL}/{name}/{kind}", _impact_lines(t, impacts), t(f"site.confirm_{kind}")
        )
        return await _list_page(request, session, admin, pending=pending)
    return await _save(request, session)


@router.post("/{name}/enable", dependencies=[CsrfChecked])
async def enable_route(
    name: str,
    request: Request,
    admin: AdminUser,
    session: Session,
    confirm: Annotated[str, Form()] = "",
) -> Response:
    return await _action(request, session, admin, name, "enable", confirm)


@router.post("/{name}/disable", dependencies=[CsrfChecked])
async def disable_route(
    name: str,
    request: Request,
    admin: AdminUser,
    session: Session,
    confirm: Annotated[str, Form()] = "",
) -> Response:
    return await _action(request, session, admin, name, "disable", confirm)


@router.post("/{name}/default", dependencies=[CsrfChecked])
async def default_route(
    name: str,
    request: Request,
    admin: AdminUser,
    session: Session,
    confirm: Annotated[str, Form()] = "",
) -> Response:
    return await _action(request, session, admin, name, "default", confirm)
