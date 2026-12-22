import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated
from urllib.parse import quote

from fastapi import Depends, FastAPI, Request, status
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.middleware.sessions import SessionMiddleware

from mazeid import metrics_scrape, radius, radius_accounting, radius_reject, tz
from mazeid.auth import oidc
from mazeid.auth.deps import AccessDenied, CsrfError, LoginRequired
from mazeid.config import Settings, get_settings
from mazeid.db import build_engine, get_session
from mazeid.key_files import log_file_problems
from mazeid.models import User
from mazeid.services import (
    authentik_sync,
    avatars,
    background,
    checks,
    controller_cache,
    controller_refresh,
    notifications,
    profile_downloads,
)
from mazeid.services.ca import startup_backfill
from mazeid.site_registry import SiteRegistry, poll_sites
from mazeid.sites import build_ip_lookups, load_lookup_configs, load_site_seeds
from mazeid.web import account, admin, devices, links
from mazeid.web import auth_page as auth_pages
from mazeid.web import config_page as config_pages
from mazeid.web import network as network_pages
from mazeid.web import profiles as profiles_pages
from mazeid.web import search as search_pages
from mazeid.web import sites as sites_pages
from mazeid.web import users as users_pages
from mazeid.web.shell import load_language, load_nav_counts
from mazeid.web.templating import message, translator

STATIC_DIR = Path(__file__).parent / "web" / "static"


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    tz.configure(settings.timezone)
    access_log = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, profile_downloads.RedactDownloadToken) for f in access_log.filters):
        access_log.addFilter(profile_downloads.RedactDownloadToken())
    engine = build_engine(settings.database_url)
    sessionmaker = async_sessionmaker(engine, expire_on_commit=False)

    sync_client = (
        authentik_sync.build_client(settings)
        if settings.authentik_url and settings.authentik_token.get_secret_value()
        else None
    )

    # The configured sites seed the `sites` table once (first use); afterwards the table is the
    # source and the registry keeps app.state.sites current. Admin IP column: one lookup per site
    # (Omada, UniFi or nothing), from the configuration only. Without WIFI_SITES_FILE there is one
    # site from the single-site settings (WIFI_IP_LOOKUP; unset = Omada when configured).
    sites = load_site_seeds(settings)
    ip_lookups, lookup_https = build_ip_lookups(settings, load_lookup_configs(settings))

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        log_file_problems(settings)
        await startup_backfill(sessionmaker, settings)
        # Fail closed: the portal does not start when the sites table cannot be read.
        async with sessionmaker() as session:
            await registry.ensure_fresh(session)
        poll = asyncio.create_task(poll_sites(registry, sessionmaker))
        # Always on: the auth_events prune runs even without authentik (sync is then skipped).
        task = asyncio.create_task(
            background.BackgroundLoop(
                sessionmaker,
                sync_client,
                settings,
                sender=app.state.mail_sender,
                site_names_fn=registry.enabled_names,
            ).run()
        )
        # Controller caches kept warm, so pages read them and never wait on the controller.
        refreshers = (
            controller_refresh.start(app.state, settings) if app.state.controller_refresh else []
        )
        try:
            yield
        finally:
            task.cancel()
            poll.cancel()
            for refresher in refreshers:
                refresher.cancel()
            await asyncio.gather(task, poll, *refreshers, return_exceptions=True)
            # The fetches pages started, cancelled before the HTTP clients close.
            await controller_cache.cancel_inflight()
            reads: checks.ControllerReads = app.state.controller_reads
            await reads.aclose()
            if sync_client is not None:
                await sync_client.aclose()
            for lookup_http in lookup_https:
                await lookup_http.aclose()
            await engine.dispose()

    docs = settings.env != "prod"  # no public API map in production
    app = FastAPI(
        title="mazeid",
        lifespan=lifespan,
        docs_url="/api/docs" if docs else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if docs else None,
    )
    app.state.settings = settings
    app.state.sessionmaker = sessionmaker
    app.state.oauth = oidc.build_oauth(settings)
    app.state.issuing_ca = None  # loaded on first use (web/devices.get_issuing_ca)
    # Mail out (expiry notices, renewal links); None = SMTP not configured, nothing is mailed.
    app.state.mail_sender = (
        notifications.smtp_sender(settings)
        if notifications.notifications_enabled(settings)
        else None
    )
    # Hook after each successful login, `async (session, user) -> None` (see oidc.OnLogin).
    app.state.on_login = None
    app.state.authentik_client = sync_client  # read-only; None = authentik not configured
    # Configurazione: the last run of the installation checks (2 minutes), and the HTTP clients
    # the checks use (None = a fresh client per run; tests inject mock transports).
    app.state.config_checks = checks.ChecksCache()
    app.state.avatar_cache = avatars.AvatarCache()
    app.state.config_http = None
    app.state.config_controller_http = None
    # The controller and SSID checks' reads, run apart from the page (checks.ControllerReads).
    app.state.controller_reads = checks.ControllerReads()
    # Background refresh of the controller caches (services.controller_refresh); tests turn it off.
    app.state.controller_refresh = settings.controller_refresh
    # Current-IP lookup (services.omada_types.IpLookup); None → the admin IP column shows "—".
    # Until the first load the seeds stand in for the table (tests inspect them before a request).
    app.state.sites = sites
    app.state.site_labels = {site.name: site.display for site in sites}
    radius.precreate_series(sites)
    app.state.ip_lookups = ip_lookups
    app.state.ip_lookup = ip_lookups.get(sites[0].name)  # the default site's (follows it)
    registry = SiteRegistry(app.state, sites, from_file=bool(settings.sites_file))
    app.state.site_registry = registry
    if sync_client is not None:

        async def _sync_on_login(session: AsyncSession, user: User) -> None:
            await authentik_sync.sync_user(
                session, sync_client, settings, user.username, registry.enabled_names()
            )

        app.state.on_login = _sync_on_login
    app.add_middleware(
        SessionMiddleware,
        secret_key=settings.secret_key.get_secret_value() or "dev-only-unsigned",
        session_cookie=oidc.SESSION_COOKIE,
        max_age=oidc.SESSION_MAX_AGE,
        same_site="lax",
        https_only=settings.env != "dev",
    )

    @app.exception_handler(LoginRequired)
    async def _login_required(request: Request, exc: LoginRequired) -> Response:
        target = request.url.path + (f"?{request.url.query}" if request.url.query else "")
        url = "/auth/login?next=" + quote(target, safe="")
        return RedirectResponse(url, status_code=status.HTTP_302_FOUND)

    @app.exception_handler(AccessDenied)
    async def _access_denied(request: Request, exc: AccessDenied) -> Response:
        text = translator(request)(exc.key)
        return message(request, "msg.no_access", text, status.HTTP_403_FORBIDDEN)

    @app.exception_handler(CsrfError)
    async def _csrf_error(request: Request, exc: CsrfError) -> Response:
        return message(
            request,
            "msg.bad_request",
            translator(request)("msg.page_expired"),
            status.HTTP_403_FORBIDDEN,
            link=("/devices", "common.back_to_devices"),
        )

    certs = metrics_scrape.CertCache(settings)
    version = metrics_scrape.build_version()

    # Prometheus scrape: no auth, no session/CSRF dependencies. In-cluster only: the reverse proxy
    # must not route it and a NetworkPolicy admits only the monitoring namespace.
    @app.get("/metrics", include_in_schema=False)
    async def metrics(session: Annotated[AsyncSession, Depends(get_session)]) -> Response:
        body = await metrics_scrape.render(session, certs, version)
        return Response(body, media_type=metrics_scrape.CONTENT_TYPE)

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    async def readyz(session: Annotated[AsyncSession, Depends(get_session)]) -> JSONResponse:
        try:
            await session.execute(text("SELECT 1"))
        except Exception:
            return JSONResponse({"status": "unavailable"}, status_code=503)
        return JSONResponse({"status": "ok"})

    # Shared-secret API for FreeRADIUS: no session/CSRF dependencies, never redirects to login.
    # Sidebar badges, only on the routers that render the shell (never radius, auth, health).
    # The language is resolved the same way on every page router (never radius, health, metrics).
    language = Depends(load_language)
    nav_counts = Depends(load_nav_counts)
    app.include_router(radius.router)
    app.include_router(radius_reject.router)
    app.include_router(radius_accounting.router)
    app.include_router(oidc.router, dependencies=[language])
    if settings.env == "dev":
        app.include_router(oidc.dev_router)
    app.include_router(devices.router, dependencies=[language, nav_counts])
    app.include_router(links.router, dependencies=[language, nav_counts])
    app.include_router(admin.router, dependencies=[language, nav_counts])
    app.include_router(sites_pages.router, dependencies=[language, nav_counts])
    app.include_router(auth_pages.router, dependencies=[language, nav_counts])
    app.include_router(config_pages.router, dependencies=[language, nav_counts])
    app.include_router(users_pages.router, dependencies=[language, nav_counts])
    app.include_router(network_pages.router, dependencies=[language, nav_counts])
    app.include_router(profiles_pages.router, dependencies=[language, nav_counts])
    app.include_router(account.router, dependencies=[language, nav_counts])
    app.include_router(search_pages.router, dependencies=[language, nav_counts])
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    return app
