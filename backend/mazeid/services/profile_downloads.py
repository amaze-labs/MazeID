"""Device bundles fetched with GET after the POST that created them.

Chrome, Firefox and Edge on iOS hand a download to their own download manager, which fetches the
URL again with GET: a bundle that only exists as a POST response then fails ("Method Not
Allowed") and the certificate is never installed. So the POST stores the bundle here and redirects
to /download/<token>/<filename>, which any browser can fetch a few times for a few minutes.

The token (256 random bits) is the only way in: it is never stored. The row id is its SHA-256, and
the bundle is encrypted with AES-GCM under a key derived from it, so the database alone cannot
read a bundle (it holds the device's private key and its password). The token travels in the URL
path; the uvicorn access log redacts it (`RedactDownloadToken`). A row serves at most MAX_USES
GETs and expires after TTL; expired rows are deleted whenever a new one is stored.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import logging
import re
import secrets
import uuid
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.models import ProfileDownload

TTL = dt.timedelta(minutes=10)
MAX_USES = 3
_KEY_LABEL = b"mazeid profile download v1\0"
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")


@dataclass(frozen=True)
class Bundle:
    filename: str
    media_type: str
    data: bytes


def _id(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def _key(token: str) -> bytes:
    return hashlib.sha256(_KEY_LABEL + token.encode("ascii")).digest()


async def store(
    session: AsyncSession,
    user_id: uuid.UUID,
    bundle: Bundle,
    now: dt.datetime | None = None,
) -> str:
    """Store `bundle` encrypted (in the caller's transaction) and return its token."""
    now = now or dt.datetime.now(dt.UTC)
    await session.execute(delete(ProfileDownload).where(ProfileDownload.expires_at <= now))
    token = secrets.token_urlsafe(32)
    nonce = secrets.token_bytes(12)
    session.add(
        ProfileDownload(
            id=_id(token),
            user_id=user_id,
            filename=bundle.filename,
            media_type=bundle.media_type,
            nonce=nonce,
            data=AESGCM(_key(token)).encrypt(nonce, bundle.data, None),
            uses=0,
            expires_at=now + TTL,
        )
    )
    await session.flush()
    return token


async def fetch(session: AsyncSession, token: str, now: dt.datetime | None = None) -> Bundle | None:
    """The bundle for `token`, counting one use; None when unknown, expired or used up."""
    if not _TOKEN_RE.fullmatch(token):
        return None
    now = now or dt.datetime.now(dt.UTC)
    row_id = await session.scalar(
        update(ProfileDownload)
        .where(
            ProfileDownload.id == _id(token),
            ProfileDownload.expires_at > now,
            ProfileDownload.uses < MAX_USES,
        )
        .values(uses=ProfileDownload.uses + 1)
        .returning(ProfileDownload.id)
    )
    if row_id is None:
        return None
    row = (
        await session.execute(select(ProfileDownload).where(ProfileDownload.id == row_id))
    ).scalar_one()
    try:
        data = AESGCM(_key(token)).decrypt(row.nonce, row.data, None)
    except Exception:
        return None
    return Bundle(row.filename, row.media_type, data)


class RedactDownloadToken(logging.Filter):
    """Replaces the token in /download/<token>/... in uvicorn access log records."""

    _RE = re.compile(r"/download/[A-Za-z0-9_-]+")

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple):
            record.args = tuple(
                self._RE.sub("/download/<redacted>", a) if isinstance(a, str) else a for a in args
            )
        return True
