"""Sync of users from authentik: active flag, groups, group VLAN and device cap.

Read-only against authentik (`/api/v3/core/users/?username=&include_groups=true`; `groups_obj`
carries each group's attributes, `/core/groups/?name=` is only a fallback). The username only finds
the candidate: its `uid` must equal our `User.sub`. Only users already in the DB are synced.
A failed read (5xx, timeout, bad payload) changes nothing for that user. Neither the token nor any
response body is ever logged.
"""

import datetime as dt
import logging
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

import httpx
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.config import Settings
from mazeid.models import UNLIMITED, AuditLog, User, WifiGroup
from mazeid.services.avatars import safe_avatar_url

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class SyncResult:
    updated: int
    failed: bool


class SyncError(Exception):
    """authentik could not be read (message never includes response content)."""


def _as_int(value: object) -> int | None:
    """An int or a string holding an int; bool, floats and anything else are not accepted."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return None
    return None


def _cap(value: object, attr: str, where: str) -> int | None:
    """A cap >= 0, or UNLIMITED for the string "unlimited" (any case); None (with a warning)
    otherwise."""
    if isinstance(value, str) and value.strip().lower() == "unlimited":
        return UNLIMITED
    parsed = _as_int(value)
    if parsed is None or parsed < 0:
        log.warning("ignoring invalid %s on %s", attr, where)
        return None
    return parsed


def resolve_max_devices(
    user_attrs: dict[str, Any], wifi_group_attrs: list[dict[str, Any]], settings: Settings
) -> int | None:
    """User attribute > max over the Wi-Fi groups ("unlimited" beats any number) > None; invalid
    values are ignored (warning). The attribute is WIFI_MAX_DEVICES_ATTRIBUTE (wifi_max_devices)."""
    attr = settings.max_devices_attribute
    if attr in user_attrs:
        own = _cap(user_attrs[attr], attr, "user")
        if own is not None:
            return own
    caps = [
        c for a in wifi_group_attrs if attr in a if (c := _cap(a[attr], attr, "group")) is not None
    ]
    if UNLIMITED in caps:
        return UNLIMITED
    return max(caps) if caps else None


def resolve_group_vlan(attrs_by_group: dict[str, dict[str, Any]], settings: Settings) -> int | None:
    """VLAN of the highest-priority Wi-Fi group (WIFI_ACCESS_GROUPS order) that has a valid
    WIFI_VLAN_ATTRIBUTE (wifi_vlan, 1-4094)."""
    for name in settings.access_groups:
        if name not in attrs_by_group:
            continue
        vlan = _as_int(attrs_by_group[name].get(settings.vlan_attribute))
        if vlan is not None and 1 <= vlan <= 4094:
            return vlan
    return None


SITES_ATTRIBUTE = "wifi_sites"


def _parse_sites(value: object, site_names: list[str], where: str) -> list[str]:
    """One `wifi_sites` value (JSON list of strings or comma-separated string) -> known site names.

    Names are stripped and lower-cased; unknown names and a malformed value are dropped (warning,
    no user data). Fails closed: a malformed value grants no site.
    """
    if isinstance(value, str):
        raw: list[object] = list(value.split(","))
    elif isinstance(value, list):
        raw = list(value)
    else:
        log.warning("ignoring invalid %s on %s", SITES_ATTRIBUTE, where)
        return []
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            log.warning("ignoring invalid %s entry on %s", SITES_ATTRIBUTE, where)
            continue
        name = item.strip().lower()
        if not name:
            continue
        if name not in site_names:
            log.warning("ignoring unknown site in %s on %s", SITES_ATTRIBUTE, where)
            continue
        if name not in out:
            out.append(name)
    return out


def resolve_allowed_sites(
    user_attrs: dict[str, Any], wifi_group_attrs: list[dict[str, Any]], site_names: list[str]
) -> list[str] | None:
    """Sites the user may use. None = all (attribute absent everywhere).

    The user's own `wifi_sites` replaces the groups entirely; otherwise the union over the Wi-Fi
    groups that have it. Present but with no valid name = [] (no site), not None.
    """
    if SITES_ATTRIBUTE in user_attrs:
        return _parse_sites(user_attrs[SITES_ATTRIBUTE], site_names, "user")
    having = [a[SITES_ATTRIBUTE] for a in wifi_group_attrs if SITES_ATTRIBUTE in a]
    if not having:
        return None
    union: set[str] = set()
    for value in having:
        union.update(_parse_sites(value, site_names, "group"))
    return [n for n in site_names if n in union]


def resolve_site_vlans(
    attrs_by_group: dict[str, dict[str, Any]],
    user_attrs: dict[str, Any],
    settings: Settings,
    site_names: list[str],
) -> dict[str, int]:
    """Per-site VLAN from `<vlan_attribute>_<site>` (wifi_vlan_bravo). The user's own valid value
    wins; otherwise the first Wi-Fi group in WIFI_ACCESS_GROUPS order with a valid one (1-4094)."""
    out: dict[str, int] = {}
    for site in site_names:
        attr = f"{settings.vlan_attribute}_{site}"
        candidates = [user_attrs.get(attr)] + [
            attrs_by_group[g].get(attr) for g in settings.access_groups if g in attrs_by_group
        ]
        for value in candidates:
            vlan = _as_int(value)
            if vlan is not None and 1 <= vlan <= 4094:
                out[site] = vlan
                break
    return out


async def _get(
    client: httpx.AsyncClient, path: str, params: dict[str, str]
) -> list[dict[str, Any]]:
    try:
        resp = await client.get(path, params=params)
        resp.raise_for_status()
        results = resp.json()["results"]
    except httpx.HTTPError as exc:
        raise SyncError(f"authentik request failed: {type(exc).__name__}") from None
    except (ValueError, KeyError, TypeError):
        raise SyncError("authentik returned an unexpected payload") from None
    if not isinstance(results, list) or not all(isinstance(r, dict) for r in results):
        raise SyncError("authentik returned an unexpected payload")
    return results


async def _fetch_user(client: httpx.AsyncClient, username: str) -> dict[str, Any] | None:
    params = {"username": username, "include_groups": "true"}
    for r in await _get(client, "/api/v3/core/users/", params):
        if r.get("username") == username:
            return r
    return None


async def _group_attrs(
    client: httpx.AsyncClient, group: object, settings: Settings
) -> tuple[str, dict[str, Any]]:
    if not isinstance(group, dict) or not isinstance(group.get("name"), str):
        raise SyncError("authentik returned an unexpected payload")
    name: str = group["name"]
    attrs = group.get("attributes")
    if isinstance(attrs, dict):
        return name, attrs
    if name not in settings.access_groups:
        return name, {}
    for r in await _get(client, "/api/v3/core/groups/", {"name": name}):
        if r.get("name") == name and isinstance(r.get("attributes"), dict):
            return name, r["attributes"]
    # A Wi-Fi group whose attributes cannot be read would silently drop its VLAN/cap.
    raise SyncError("authentik group attributes could not be resolved")


@dataclass(frozen=True)
class _Remote:
    """What authentik says about one user, fully validated (None = not found)."""

    is_active: bool
    groups: list[str]
    group_vlan: int | None
    max_devices: int | None
    display_name: str | None = None
    avatar_url: str | None = None
    allowed_sites: list[str] | None = None
    site_vlans: dict[str, int] = field(default_factory=dict)


async def _resolve(
    client: httpx.AsyncClient,
    username: str,
    sub: str,
    settings: Settings,
    site_names: Sequence[str],
) -> _Remote | None:
    """Read and validate one user; raises SyncError on any unexpected payload.

    `site_names` are the enabled sites as the site registry holds them now (they follow the admin
    edits, read live at every sync; the sites file plays no part). With fewer than two sites the
    `wifi_sites` / `wifi_vlan_<site>` attributes are ignored altogether (allowed_sites None, no site
    VLANs, nothing logged): attributes set before a second site exists must not lock anybody out.

    The username only finds the candidate: it must also carry our subject (`uid` == `User.sub`),
    otherwise it is someone else who now has that username and counts as not found.
    """
    remote = await _fetch_user(client, username)
    if remote is None:
        return None
    uid = remote.get("uid")
    if not isinstance(uid, str) or not uid:
        raise SyncError("authentik returned an unexpected payload")
    if uid != sub:
        log.warning("authentik user with this username has a different uid: treated as not found")
        return None
    groups_obj = remote.get("groups_obj")
    if not isinstance(groups_obj, list):  # absent/None would read as "no groups" = mass lockout
        raise SyncError("authentik returned no group list")
    user_attrs = remote.get("attributes", {})
    if not isinstance(user_attrs, dict):
        raise SyncError("authentik returned an unexpected payload")
    groups = [await _group_attrs(client, g, settings) for g in groups_obj]
    wifi_attrs = [a for n, a in groups if n in settings.access_groups]
    multisite = len(site_names) > 1
    names = list(site_names)
    raw_name = remote.get("name")
    return _Remote(
        display_name=raw_name.strip()[:255] or None if isinstance(raw_name, str) else None,
        avatar_url=safe_avatar_url(remote.get("avatar"), settings),
        is_active=bool(remote.get("is_active")),
        groups=[n for n, _ in groups],
        group_vlan=resolve_group_vlan(dict(groups), settings),
        max_devices=resolve_max_devices(user_attrs, wifi_attrs, settings),
        allowed_sites=resolve_allowed_sites(user_attrs, wifi_attrs, names) if multisite else None,
        site_vlans=(
            resolve_site_vlans(
                {n: a for n, a in groups if n in settings.access_groups},
                user_attrs,
                settings,
                names,
            )
            if multisite
            else {}
        ),
    )


async def _write(session: AsyncSession, user: User, remote: _Remote | None) -> None:
    now = dt.datetime.now(dt.UTC)
    if remote is None:  # deleted in authentik: no access, row (and its devices) kept for audit
        user.is_active = False
    else:
        user.is_active = remote.is_active
        user.groups = remote.groups
        user.group_vlan = remote.group_vlan
        user.max_devices = remote.max_devices
        user.allowed_sites = remote.allowed_sites
        user.site_vlans = remote.site_vlans
        if remote.display_name:
            user.display_name = remote.display_name
        user.avatar_url = remote.avatar_url
    user.last_sync_ok_at = now
    await session.commit()


async def sync_user(
    session: AsyncSession,
    client: httpx.AsyncClient,
    settings: Settings,
    username: str,
    site_names: Sequence[str],
) -> SyncResult:
    """Sync one user already in the DB (commits). Never raises for authentik/DB failures.

    Used after login; a user not found in authentik is deactivated (the cycle-wide guard is
    in sync_once).
    """
    user = (
        await session.execute(select(User).where(User.username == username))
    ).scalar_one_or_none()
    if user is None:
        return SyncResult(0, False)
    try:
        remote = await _resolve(client, username, user.sub, settings, site_names)
        await _write(session, user, remote)
    except Exception as exc:
        await session.rollback()
        log.warning("authentik sync failed for a user: %s", type(exc).__name__)
        return SyncResult(0, True)
    return SyncResult(1, False)


async def sync_once(
    session: AsyncSession,
    client: httpx.AsyncClient,
    settings: Settings,
    site_names: Sequence[str],
) -> SyncResult:
    """Sync every user in the DB; one user's failure does not stop the others.

    Two phases: read and validate everyone first, then write. If no user at all comes
    back found (every read is not-found, or not-found plus errors), the cycle is treated as failed
    and nothing is written - a token that lost its permissions must not lock out the household.
    """
    rows = (await session.execute(select(User.id, User.username, User.sub))).all()
    failed = False
    resolved: list[tuple[Any, _Remote | None]] = []
    for user_id, username, sub in rows:
        try:
            resolved.append((user_id, await _resolve(client, username, sub, settings, site_names)))
        except Exception as exc:
            failed = True
            log.warning("authentik sync failed for a user: %s", type(exc).__name__)
    if resolved and all(remote is None for _, remote in resolved):
        log.warning(
            "authentik sync: no user found (%d not found, %d errors): cycle discarded",
            len(resolved),
            len(rows) - len(resolved),
        )
        return SyncResult(0, True)
    updated = 0
    for user_id, remote in resolved:
        try:
            user = await session.get(User, user_id, populate_existing=True)
            if user is None:  # deleted meanwhile
                continue
            await _write(session, user, remote)
            updated += 1
        except Exception as exc:
            await session.rollback()
            failed = True
            log.warning("authentik sync write failed for a user: %s", type(exc).__name__)
    return SyncResult(updated, failed)


# pg_advisory_xact_lock key for the group snapshot ("MZgr"): one pod writes it at a time.
GROUPS_LOCK = 0x4D5A6772


def wifi_keys(attrs: dict[str, Any], settings: Settings) -> dict[str, Any]:
    """Only the attributes the portal reads: the VLAN attribute and its per-site variants, the
    device cap and `wifi_sites`. Everything else a group carries is never stored."""
    vlan = settings.vlan_attribute
    return {
        k: v
        for k, v in attrs.items()
        if k in (vlan, settings.max_devices_attribute, SITES_ATTRIBUTE) or k.startswith(f"{vlan}_")
    }


async def sync_groups(session: AsyncSession, client: httpx.AsyncClient, settings: Settings) -> bool:
    """Snapshot every Wi-Fi access group's attributes for the Network access page (commits).

    Shown only, never used to decide access. All groups are read first; any failure leaves the
    previous snapshot as it is (False). A group authentik does not return is stored as not found.
    """
    now = dt.datetime.now(dt.UTC)
    rows: list[WifiGroup] = []
    try:
        for name in settings.access_groups:
            match = next(
                (
                    r
                    for r in await _get(client, "/api/v3/core/groups/", {"name": name})
                    if r.get("name") == name
                ),
                None,
            )
            attrs = match.get("attributes") if match is not None else {}
            if not isinstance(attrs, dict):
                raise SyncError("authentik returned an unexpected payload")
            rows.append(
                WifiGroup(
                    name=name,
                    found=match is not None,
                    attributes=wifi_keys(attrs, settings),
                    synced_at=now,
                )
            )
        # Every pod runs the loop: one snapshot at a time (the other waits, then replaces it).
        await session.execute(select(func.pg_advisory_xact_lock(GROUPS_LOCK)))
        await session.execute(delete(WifiGroup))
        session.add_all(rows)
        await session.commit()
    except Exception as exc:
        await session.rollback()
        log.warning("authentik group sync failed: %s", type(exc).__name__)
        return False
    return True


@dataclass(frozen=True)
class Candidate:
    """An authentik user who may get a Wi-Fi device (active, in at least one access group)."""

    username: str
    display_name: str
    sub: str
    email: str | None = None
    groups: tuple[str, ...] = ()


_PAGE_SIZE = 200
_MAX_PAGES = 25


async def list_wifi_candidates(client: httpx.AsyncClient, settings: Settings) -> list[Candidate]:
    """Active authentik users in at least one Wi-Fi access group, sorted by display name.

    Read-only (`/core/users/` filtered per access group with `groups_by_name`, `is_active=true`).
    `uid` is the subject the login binds to. Raises SyncError when authentik cannot be read; no
    response content is ever included in the message.
    """
    found: dict[str, Candidate] = {}
    for group in settings.access_groups:
        for page in range(1, _MAX_PAGES + 1):
            params = {
                "groups_by_name": group,
                "is_active": "true",
                "include_groups": "true",
                "page_size": str(_PAGE_SIZE),
                "page": str(page),
            }
            results = await _get(client, "/api/v3/core/users/", params)
            for r in results:
                cand = _candidate(r, settings)
                if cand is not None:
                    found.setdefault(cand.sub, cand)
            if len(results) < _PAGE_SIZE:
                break
    return sorted(found.values(), key=lambda c: (c.display_name.casefold(), c.username.casefold()))


def _candidate(r: dict[str, Any], settings: Settings) -> Candidate | None:
    uid, username = r.get("uid"), r.get("username")
    if not isinstance(uid, str) or not uid or not isinstance(username, str) or not username:
        return None
    if r.get("is_active") is not True:
        return None
    raw_groups = r.get("groups_obj")
    names: list[str] = []
    if isinstance(raw_groups, list):
        names = [
            g["name"] for g in raw_groups if isinstance(g, dict) and isinstance(g.get("name"), str)
        ]
        if not any(n in settings.access_groups for n in names):
            return None  # the filter said yes, the payload says no: do not offer it
    raw_name, raw_mail = r.get("name"), r.get("email")
    display = raw_name.strip()[:255] if isinstance(raw_name, str) else ""
    email = raw_mail.strip()[:320] if isinstance(raw_mail, str) and raw_mail.strip() else None
    return Candidate(
        username=username[:255],
        display_name=display or username,
        sub=uid,
        email=email,
        groups=tuple(names),
    )


async def ensure_synced(
    session: AsyncSession,
    user: User,
    client: httpx.AsyncClient,
    settings: Settings,
    site_names: Sequence[str],
) -> User:
    """A user row that was never synced has no cap, group VLAN or sites yet: sync it before
    anything is created for it. Raises SyncError when authentik cannot be read. Commits."""
    if user.last_sync_ok_at is not None:
        return user
    result = await sync_user(session, client, settings, user.username, site_names)
    if result.failed:
        raise SyncError("authentik sync failed for the user")
    await session.refresh(user)
    return user


async def ensure_user(
    session: AsyncSession,
    candidate: Candidate,
    client: httpx.AsyncClient,
    settings: Settings,
    actor: User,
    site_names: Sequence[str],
) -> User:
    """The portal user for an authentik candidate, bound to its `sub` (what the OIDC login binds
    by, so that person's first login reuses this row). A new row is created together with its
    `user.create` audit row (actor = the admin) and committed, then synced (`ensure_synced`: group
    VLAN, cap, sites); an existing row is returned, synced first if it never was. Commits.

    Raises SyncError when the sync could not read authentik (the row stays, and the next call
    syncs it again before use) and ValueError when the username belongs to another subject."""
    user = (
        await session.execute(select(User).where(User.sub == candidate.sub))
    ).scalar_one_or_none()
    if user is None:
        taken = (
            await session.execute(select(User.id).where(User.username == candidate.username))
        ).scalar_one_or_none()
        if taken is not None:
            raise ValueError("username bound to another subject")
        user = User(
            id=uuid.uuid4(),
            sub=candidate.sub,
            username=candidate.username,
            display_name=candidate.display_name,
            email=candidate.email,
            groups=list(candidate.groups),
        )
        session.add(user)
        session.add(
            AuditLog(
                actor_id=actor.id,
                action="user.create",
                target=f"user:{user.id}",
                detail={"username": user.username, "source": "admin"},
            )
        )
        try:
            await session.commit()
        except IntegrityError:  # a concurrent create of the same person won: use its row
            await session.rollback()
            await session.refresh(actor)
            user = (
                await session.execute(select(User).where(User.sub == candidate.sub))
            ).scalar_one_or_none()
            if user is None:  # the username, not the sub, collided
                raise ValueError("username bound to another subject") from None
    return await ensure_synced(session, user, client, settings, site_names)


def build_client(settings: Settings) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        base_url=settings.authentik_url.rstrip("/"),
        headers={"Authorization": f"Bearer {settings.authentik_token.get_secret_value()}"},
        timeout=httpx.Timeout(5.0),
    )
