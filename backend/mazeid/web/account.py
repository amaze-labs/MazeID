"""The account page (name, role, language, theme, logout) and the language switch."""

from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import RedirectResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.auth.deps import CsrfChecked, CurrentUser
from mazeid.auth.oidc import safe_next
from mazeid.config import Settings
from mazeid.db import get_session
from mazeid.i18n import INSTALL_LANGUAGES, LANG_COOKIE, LANGUAGES, Lang
from mazeid.web.templating import message, render, translator

router = APIRouter()

Session = Annotated[AsyncSession, Depends(get_session)]
COOKIE_MAX_AGE = 365 * 24 * 3600


@router.get("/account")
async def account_page(request: Request, user: CurrentUser) -> Response:
    return render(
        request,
        "account.html",
        {"own_language": user.language if user.language in LANGUAGES else "auto"},
        user=user,
    )


@router.post("/account/language", dependencies=[CsrfChecked])
async def set_language(
    request: Request,
    user: CurrentUser,
    session: Session,
    language: Annotated[str, Form()] = "",
) -> Response:
    """`it` / `en` is the person's own choice; `auto` clears it (the installation default)."""
    if language not in INSTALL_LANGUAGES:
        return message(
            request,
            "msg.bad_request",
            translator(request)("account.language_invalid"),
            status.HTTP_400_BAD_REQUEST,
            link=("/account", "account.back"),
        )
    user.language = None if language == "auto" else language
    await session.commit()
    return RedirectResponse("/account", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/lang/{code}")
async def switch_language(request: Request, code: str, next: str | None = None) -> Response:
    """The footer switch on the logged-out pages: remember the language in a cookie and go back
    (same-origin paths only). A logged-in person's own choice still wins."""
    if code not in LANGUAGES:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    lang: Lang = "it" if code == "it" else "en"
    settings: Settings = request.app.state.settings
    response = RedirectResponse(safe_next(next), status_code=status.HTTP_303_SEE_OTHER)
    response.set_cookie(
        LANG_COOKIE,
        lang,
        max_age=COOKIE_MAX_AGE,
        path="/",
        httponly=True,
        samesite="lax",
        secure=settings.env != "dev",
    )
    return response
