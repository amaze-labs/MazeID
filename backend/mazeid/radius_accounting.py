"""POST /radius/accounting: FreeRADIUS forwards every RADIUS accounting packet here.

The portal keeps wifi_sessions / wifi_aps from them: the vendor-neutral "is this device connected
now". Nothing here changes a device, a user or a decision: every internal failure answers 204 and
is logged by exception type only.
"""

import logging
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.config import Settings
from mazeid.db import get_session
from mazeid.metrics import ACCT_PACKETS
from mazeid.radius import _read_capped, _record_bad_secret, _secret_ok
from mazeid.services.sessions import apply_accounting, status_kind
from mazeid.sites import SiteError, resolve_site

log = logging.getLogger("mazeid.radius")
router = APIRouter()

BODY_MAX = 65536
_SITE_NAME_LEN = 32

_FIELDS = (
    "status",
    "session_id",
    "multi_session_id",
    "mac",
    "called_station",
    "nas_ip",
    "nas_id",
    "framed_ip",
    "class_",
    "user_name",
    "session_time",
    "input_octets",
    "output_octets",
    "input_gigawords",
    "output_gigawords",
    "terminate_cause",
    "event_time",
    "interim_interval",
    "site",
    "server",
)


def utcnow() -> datetime:
    """Now; a module attribute so tests can move the clock."""
    return datetime.now(UTC)


class AcctRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="ignore", populate_by_name=True)

    status: str = ""
    session_id: str = ""
    multi_session_id: str = ""
    mac: str = ""
    called_station: str = ""
    nas_ip: str = ""
    nas_id: str = ""
    framed_ip: str = ""
    class_: str = Field("", alias="class")
    user_name: str = ""
    session_time: str = ""
    input_octets: str = ""
    output_octets: str = ""
    input_gigawords: str = ""
    output_gigawords: str = ""
    terminate_cause: str = ""
    event_time: str = ""
    interim_interval: str = ""
    site: str = ""
    server: str = ""

    @field_validator(*_FIELDS, mode="before")
    @classmethod
    def _optional_text(cls, value: object) -> str:
        """A non-string field is ignored, never a 400: a packet must not be lost over a type."""
        return value if isinstance(value, str) else ""


def _no_content() -> Response:
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/radius/accounting", include_in_schema=False)
async def accounting(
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
        req = AcctRequest.model_validate_json(body)
    except (ValidationError, ValueError):
        return Response(status_code=status.HTTP_400_BAD_REQUEST)
    kind = status_kind(req.status)
    try:
        await _record(request, session, req)
        ACCT_PACKETS.labels(kind).inc()
    except Exception as exc:  # never let a report change anything else
        log.warning("radius accounting failed: %s", type(exc).__name__)
        try:
            await session.rollback()
        except Exception as rb_exc:
            log.warning("radius accounting rollback failed: %s", type(rb_exc).__name__)
    return _no_content()


async def _record(request: Request, session: AsyncSession, req: AcctRequest) -> None:
    site: str | None = None
    try:
        await request.app.state.site_registry.ensure_fresh(session)
        resolved = resolve_site(request.app.state.sites, req.site, req.nas_ip)
        if not isinstance(resolved, SiteError):
            site = resolved.name[:_SITE_NAME_LEN]
    except Exception as exc:
        log.warning("radius accounting site load failed: %s", type(exc).__name__)
    await apply_accounting(session, req, site, utcnow())
    await session.commit()
