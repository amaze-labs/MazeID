"""POST /radius/reject: FreeRADIUS reports an EAP-TLS reject it decided itself.

Called from Post-Auth-Type REJECT. Rejects the portal decided (an auth_events row just written)
are not repeated here; what is left (TLS handshake failures, portal errors) is counted per
10-minute window in radius_rejects. Nothing here changes a device, a user or a decision: every
internal failure answers 204 and is logged by exception type only.
"""

import logging
import time
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response, status
from pydantic import BaseModel, ConfigDict, ValidationError, field_validator
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.config import Settings
from mazeid.db import get_session
from mazeid.metrics import PREREJECTS
from mazeid.models import AuthEvent, Device, RadiusReject
from mazeid.radius import (
    _MAC_LEN,
    _NAS_LEN,
    _SERVER_LEN,
    _STATION_LEN,
    UNKNOWN_SITE_LABEL,
    _clean,
    _clip,
    _read_capped,
    _record_bad_secret,
    _secret_ok,
)
from mazeid.radius_kinds import classify
from mazeid.sites import SiteError, resolve_site

log = logging.getLogger("mazeid.radius")
router = APIRouter()

REJECT_WINDOW = timedelta(minutes=10)
PORTAL_DECIDED_WITHIN = timedelta(seconds=30)
BODY_MAX = 65536
NEW_ROWS_PER_MIN = 60

_USER_LEN = 128
_SERIAL_LEN = 64
_ISSUER_LEN = 255
_FAILURE_LEN = 255
_SITE_NAME_LEN = 32

_FIELDS = (
    "user_name",
    "mac",
    "called_station",
    "nas_ip",
    "nas_id",
    "site",
    "server",
    "cert_serial",
    "cert_cn",
    "cert_issuer",
    "failure",
    "started_at",
)


def utcnow() -> datetime:
    """Now; a module attribute so tests can move the clock."""
    return datetime.now(UTC)


class RejectRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="ignore")

    user_name: str = ""
    mac: str = ""
    called_station: str = ""
    nas_ip: str = ""
    nas_id: str = ""
    site: str = ""
    server: str = ""
    cert_serial: str = ""
    cert_cn: str = ""
    cert_issuer: str = ""
    failure: str = ""
    started_at: str = ""

    @field_validator(*_FIELDS, mode="before")
    @classmethod
    def _optional_text(cls, value: object) -> str:
        """A non-string field is ignored, never a 400: a report must not be lost over a type."""
        return value if isinstance(value, str) else ""


class RejectThrottle:
    """At most `new_rows_per_min` new rows per rolling minute in this process, so an unreachable
    flood of distinct MACs cannot grow the table; counting an existing row is never throttled."""

    def __init__(
        self,
        new_rows_per_min: int = NEW_ROWS_PER_MIN,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.limit = new_rows_per_min
        self.clock = clock
        self._recent: deque[float] = deque()

    def reset(self) -> None:
        self._recent.clear()

    def allow_new(self) -> bool:
        now = self.clock()
        while self._recent and now - self._recent[0] >= 60.0:
            self._recent.popleft()
        if len(self._recent) >= self.limit:
            return False
        self._recent.append(now)
        return True


reject_throttle = RejectThrottle()


def _window_start(now: datetime) -> datetime:
    step = int(REJECT_WINDOW.total_seconds())
    return datetime.fromtimestamp(int(now.timestamp()) // step * step, UTC)


def _no_content() -> Response:
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/radius/reject", include_in_schema=False)
async def reject(
    request: Request, session: Annotated[AsyncSession, Depends(get_session)]
) -> Response:
    settings: Settings = request.app.state.settings
    if not _secret_ok(request, settings):
        await _record_bad_secret(request)
        return Response(status_code=status.HTTP_401_UNAUTHORIZED)
    body = await _read_capped(request, BODY_MAX)
    try:
        if body is None:
            raise ValueError("too large")
        req = RejectRequest.model_validate_json(body)
    except (ValidationError, ValueError):
        return Response(status_code=status.HTTP_400_BAD_REQUEST)
    try:
        await _record(request, session, req)
    except Exception as exc:  # never let a report change anything else
        log.warning("radius reject record failed: %s", type(exc).__name__)
        try:
            await session.rollback()
        except Exception as rb_exc:
            log.warning("radius reject rollback failed: %s", type(rb_exc).__name__)
    return _no_content()


def _stored_forms(raw: str, size: int) -> list[str]:
    """What /radius/authorize may have stored for this value: it keeps the trimmed text, this
    side the cleaned text. Both are looked up (a NUL cannot be sent to Postgres, so it is dropped
    from the first)."""
    forms = {_clean(raw, size), (_clip(raw, size) or "").replace("\x00", "")}
    return sorted(f for f in forms if f)


async def _record(request: Request, session: AsyncSession, req: RejectRequest) -> None:
    site: str | None = None
    try:
        await request.app.state.site_registry.ensure_fresh(session)
        resolved = resolve_site(request.app.state.sites, req.site, req.nas_ip)
        if not isinstance(resolved, SiteError):
            site = resolved.name[:_SITE_NAME_LEN]
    except Exception as exc:
        log.warning("radius reject site load failed: %s", type(exc).__name__)

    now = utcnow()
    mac = _clean(req.mac, _MAC_LEN)
    nas_ip = _clean(req.nas_ip, _NAS_LEN)
    nas_forms = _stored_forms(req.nas_ip, _NAS_LEN)
    nas_cond = AuthEvent.nas_ip.in_(nas_forms) if nas_forms else AuthEvent.nas_ip.is_(None)
    if mac is not None:
        decided = await session.scalar(
            select(
                select(AuthEvent.id)
                .where(
                    AuthEvent.mac.in_(_stored_forms(req.mac, _MAC_LEN)),
                    nas_cond,
                    AuthEvent.at >= now - PORTAL_DECIDED_WITHIN,
                )
                .exists()
            )
        )
        if decided:
            return

    cert_serial = _clean(req.cert_serial, _SERIAL_LEN)
    kind = classify(req.failure, cert_present=bool(cert_serial))
    user_name = _clean(req.user_name, _USER_LEN)
    failure = _clean(req.failure, _FAILURE_LEN)
    window = _window_start(now)

    key = (
        RadiusReject.window_start == window,
        RadiusReject.mac.is_not_distinct_from(mac),
        RadiusReject.user_name.is_not_distinct_from(user_name),
        RadiusReject.kind == kind,
        RadiusReject.site.is_not_distinct_from(site),
    )
    bump = {
        "count": RadiusReject.count + 1,
        "last_at": now,
        "failure": failure,
    }
    updated = await session.execute(update(RadiusReject).where(*key).values(**bump))
    if updated.rowcount == 0:  # type: ignore[attr-defined]
        if not reject_throttle.allow_new():
            await session.rollback()
            return
        claimed = None
        if user_name:
            claimed = await session.scalar(
                select(Device.id).where(func.lower(Device.cert_cn) == user_name.lower())
            )
        values = {
            "window_start": window,
            "first_at": now,
            "last_at": now,
            "count": 1,
            "mac": mac,
            "user_name": user_name,
            "claimed_device_id": claimed,
            "cert_serial": cert_serial,
            "cert_issuer": _clean(req.cert_issuer, _ISSUER_LEN),
            "kind": kind,
            "failure": failure,
            "called_station": _clean(req.called_station, _STATION_LEN),
            "nas_ip": nas_ip,
            "nas_id": _clean(req.nas_id, _NAS_LEN),
            "site": site,
            "server": _clean(req.server, _SERVER_LEN),
        }
        stmt = insert(RadiusReject).values(**values)
        await session.execute(
            stmt.on_conflict_do_update(  # a concurrent request created it since the UPDATE
                index_elements=["window_start", "mac", "user_name", "kind", "site"],
                set_={
                    "count": RadiusReject.count + 1,
                    "last_at": now,
                    "failure": stmt.excluded.failure,
                },
            )
        )
    await session.commit()
    PREREJECTS.labels(kind, site if site is not None else UNKNOWN_SITE_LABEL).inc()
