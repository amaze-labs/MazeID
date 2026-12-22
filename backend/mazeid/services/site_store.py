"""Sites in the database: the only writer of the `sites` table.

Every writer first locks the single `sites_version` row, so two admins' cross-row checks (overlap,
one default) run one after the other; it then validates the resulting state, writes, adds one audit
row and bumps the version in the same transaction. Writers flush but never commit: the caller
commits. A refused write raises SiteStoreError before anything is added to the session.

The one-time import of the configured sites is lenient: it stores what the configuration says even
when it breaks the form's rules; `site_problems` reports what such a site must fix.
"""

import datetime as dt
import unicodedata
from dataclasses import dataclass, field
from ipaddress import AddressValueError, IPv4Address, IPv4Network
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.models import AuditLog, AuthEvent, AuthResult, SiteRow, SitesVersion, User
from mazeid.sites import SITE_NAME_RE, Site

DISPLAY_MAX = 64
# pg_advisory_xact_lock key for the one-time import ("MZsi"), so two pods import once.
IMPORT_LOCK_KEY = 0x4D5A7369
NAS_LOOKBACK = dt.timedelta(hours=24)
SUGGEST_LOOKBACK = dt.timedelta(days=7)


class SiteStoreError(Exception):
    """A refused site write: a catalog key (and its params), translated by the page."""

    def __init__(self, key: str, **params: object) -> None:
        super().__init__(key)
        self.key = key
        self.params = params


@dataclass
class SiteInput:
    name: str
    display: str
    nas_subnets: list[str]


@dataclass
class Impact:
    """A consequence of a pending site change, shown in the confirmation before saving."""

    kind: str
    params: dict[str, Any] = field(default_factory=dict)


# ---- reads ----------------------------------------------------------------------------------


async def read_version(session: AsyncSession) -> int:
    """The current sites version (0 before the first write). Never writes."""
    version = await session.scalar(select(SitesVersion.version).where(SitesVersion.id == 1))
    return version or 0


async def load_all(session: AsyncSession) -> list[SiteRow]:
    """Every site, disabled ones included, in display order (fresh from the database)."""
    q = (
        select(SiteRow)
        .order_by(SiteRow.position, SiteRow.name)
        .execution_options(populate_existing=True)
    )
    return list((await session.execute(q)).scalars())


def to_sites(rows: list[SiteRow]) -> tuple[Site, ...]:
    """The enabled sites, the default first, then by position."""
    enabled = sorted(
        (r for r in rows if r.enabled), key=lambda r: (not r.is_default, r.position, r.name)
    )
    return tuple(
        Site(r.name, r.display, tuple(IPv4Network(s, strict=False) for s in r.nas_subnets))
        for r in enabled
    )


# ---- validation -----------------------------------------------------------------------------


def _networks(subnets: list[str]) -> list[IPv4Network]:
    return [IPv4Network(s, strict=False) for s in subnets]


def site_problems(row: SiteRow, rows: list[SiteRow]) -> list[tuple[str, dict[str, Any]]]:
    """What is wrong with an enabled site: an overlap with another enabled site, no subnets while
    several sites are enabled, or a display name the form would refuse (an imported one). Empty
    for a disabled site. `rows` may include `row` itself (matched by name)."""
    if not row.enabled:
        return []
    others = [r for r in rows if r.enabled and r.name != row.name]
    problems: list[tuple[str, dict[str, Any]]] = []
    mine = _networks(row.nas_subnets)
    for other in others:
        theirs = _networks(other.nas_subnets)
        if any(a.overlaps(b) for a in mine for b in theirs):
            problems.append(("error.site_overlap", {"other": other.name}))
    if others and not row.nas_subnets:
        problems.append(("error.site_subnets_required", {}))
    if not _display_ok(row.display):
        problems.append(("error.site_display", {}))
    return problems


def parse_subnets(text_value: str) -> list[str]:
    """Subnets typed one per line or comma separated, normalised (host bits cleared)."""
    parts = [p.strip() for line in text_value.splitlines() for p in line.split(",")]
    return _normalise([p for p in parts if p])


def _normalise(subnets: list[str]) -> list[str]:
    out: list[str] = []
    for raw in subnets:
        try:
            net = str(IPv4Network(raw.strip(), strict=False))
        except (ValueError, TypeError):
            raise SiteStoreError("error.site_subnet", value=raw) from None
        if net not in out:
            out.append(net)
    return out


def _check_display(raw: str) -> str:
    display = raw.strip()
    if not 1 <= len(display) <= DISPLAY_MAX or not display.isprintable():
        raise SiteStoreError("error.site_display")
    # isprintable() lets some format characters (bidi, zero-width) through; refuse them too.
    if any(unicodedata.category(ch).startswith("C") for ch in display):
        raise SiteStoreError("error.site_display")
    return display


def _display_ok(raw: str) -> bool:
    try:
        _check_display(raw)
    except SiteStoreError:
        return False
    return True


def _raise_first(problems: list[tuple[str, dict[str, Any]]]) -> None:
    if problems:
        key, params = problems[0]
        raise SiteStoreError(key, **params)


def _check_all_have_subnets(rows: list[SiteRow]) -> None:
    """With several enabled sites, every enabled site (the default included) needs subnets."""
    enabled = [r for r in rows if r.enabled]
    if len(enabled) > 1 and any(not r.nas_subnets for r in enabled):
        raise SiteStoreError("error.site_subnets_required")


def _candidate(row: SiteRow, **changes: Any) -> SiteRow:
    """A transient copy of `row` with `changes`, for validating without touching the session."""
    values = {
        "name": row.name,
        "display": row.display,
        "nas_subnets": list(row.nas_subnets),
        "is_default": row.is_default,
        "enabled": row.enabled,
        "position": row.position,
    }
    values.update(changes)
    return SiteRow(**values)


def _replace(rows: list[SiteRow], new: SiteRow) -> list[SiteRow]:
    return [new if r.name == new.name else r for r in rows] + (
        [] if any(r.name == new.name for r in rows) else [new]
    )


# ---- writes ---------------------------------------------------------------------------------


async def _ensure_version_row(session: AsyncSession) -> None:
    await session.execute(pg_insert(SitesVersion).values(id=1, version=0).on_conflict_do_nothing())


async def _lock(session: AsyncSession) -> list[SiteRow]:
    """Lock the version row (serialises site writers), then the fresh rows."""
    await _ensure_version_row(session)
    await session.execute(select(SitesVersion.id).where(SitesVersion.id == 1).with_for_update())
    return await load_all(session)


async def _bump(session: AsyncSession) -> None:
    await session.execute(
        update(SitesVersion).where(SitesVersion.id == 1).values(version=SitesVersion.version + 1)
    )


def _audit(actor: User | None, action: str, name: str, detail: dict[str, Any]) -> AuditLog:
    return AuditLog(
        actor_id=actor.id if actor else None, action=action, target=f"site:{name}", detail=detail
    )


def _find(rows: list[SiteRow], name: str) -> SiteRow:
    row = next((r for r in rows if r.name == name), None)
    if row is None:
        raise SiteStoreError("error.site_not_found")
    return row


def _storable(text_value: str) -> str:
    """Without the characters Postgres text refuses: NUL, and lone surrogates (JSON allows them)."""
    return "".join(ch for ch in text_value if ch != "\x00" and not 0xD800 <= ord(ch) <= 0xDFFF)


async def import_if_empty(session: AsyncSession, seeds: tuple[Site, ...]) -> bool:
    """Store the configured sites once, when the table is empty (first = default). Commits.
    Lenient: no checks beyond what loading the configuration did, except that a display name
    loses the characters Postgres text refuses (NUL, lone surrogates) and is cut to the column's
    length (`site_problems` still flags a display the form would refuse).
    True when it imported."""
    if await session.scalar(select(func.count()).select_from(SiteRow)):
        return False
    await session.execute(select(func.pg_advisory_xact_lock(IMPORT_LOCK_KEY)))
    if await session.scalar(select(func.count()).select_from(SiteRow)):
        await session.commit()  # releases the lock
        return False
    await _ensure_version_row(session)
    session.add_all(
        SiteRow(
            name=s.name,
            display=_storable(s.display)[:DISPLAY_MAX],
            nas_subnets=[str(n) for n in s.nas_subnets],
            is_default=i == 0,
            enabled=True,
            position=i,
        )
        for i, s in enumerate(seeds)
    )
    session.add(_audit(None, "site.import", "*", {"names": [s.name for s in seeds]}))
    await session.flush()
    await _bump(session)
    await session.commit()
    return True


async def create_site(session: AsyncSession, data: SiteInput, actor: User) -> SiteRow:
    """A new enabled, non-default site, placed last."""
    rows = await _lock(session)
    name = data.name
    if not isinstance(name, str) or not SITE_NAME_RE.fullmatch(name):
        raise SiteStoreError("error.site_name")
    if any(r.name == name for r in rows):
        raise SiteStoreError("error.site_exists")
    display = _check_display(data.display)
    subnets = _normalise(data.nas_subnets)
    position = max((r.position for r in rows), default=-1) + 1
    row = SiteRow(
        name=name,
        display=display,
        nas_subnets=subnets,
        is_default=False,
        enabled=True,
        position=position,
    )
    after = _replace(rows, row)
    _raise_first(site_problems(row, after))
    _check_all_have_subnets(after)
    session.add(row)
    session.add(_audit(actor, "site.create", name, {"display": display, "nas_subnets": subnets}))
    await session.flush()
    await _bump(session)
    return row


async def update_site(
    session: AsyncSession, name: str, display: str, nas_subnets: list[str], actor: User
) -> SiteRow:
    """Change a site's display name and NAS subnets (the name never changes)."""
    rows = await _lock(session)
    row = _find(rows, name)
    new_display = _check_display(display)
    subnets = _normalise(nas_subnets)
    candidate = _candidate(row, display=new_display, nas_subnets=subnets)
    # Only this site's own problems: imported sites that break the rules are fixed one at a time.
    _raise_first(site_problems(candidate, _replace(rows, candidate)))
    old = {"display": row.display, "nas_subnets": list(row.nas_subnets)}
    row.display = new_display
    row.nas_subnets = subnets
    row.updated_at = dt.datetime.now(dt.UTC)
    session.add(
        _audit(
            actor,
            "site.update",
            name,
            {"old": old, "new": {"display": new_display, "nas_subnets": subnets}},
        )
    )
    await session.flush()
    await _bump(session)
    return row


async def set_enabled(session: AsyncSession, name: str, enabled: bool, actor: User) -> SiteRow:
    """Disable a site (never the default nor the last enabled one) or enable it again."""
    rows = await _lock(session)
    row = _find(rows, name)
    if row.enabled == enabled:
        return row
    if enabled:
        candidate = _candidate(row, enabled=True, is_default=False)
        after = _replace(rows, candidate)
        _raise_first(site_problems(candidate, after))
        _check_all_have_subnets(after)
    else:
        if sum(r.enabled for r in rows) <= 1:
            raise SiteStoreError("error.site_last_enabled")
        if row.is_default:
            raise SiteStoreError("error.site_default_disabled")
    row.enabled = enabled
    if enabled:
        row.is_default = False  # a stale flag from before it was disabled must not clash
    row.updated_at = dt.datetime.now(dt.UTC)
    session.add(
        _audit(
            actor,
            "site.enable" if enabled else "site.disable",
            name,
            {"old": {"enabled": not enabled}, "new": {"enabled": enabled}},
        )
    )
    await session.flush()
    await _bump(session)
    return row


async def make_default(session: AsyncSession, name: str, actor: User) -> None:
    """Make an enabled site the default. Two statements, clear then set: the partial unique index
    is checked row by row, so a single `SET is_default = (name = :n)` fails or not depending on
    the physical row order."""
    rows = await _lock(session)
    row = _find(rows, name)
    if not row.enabled:
        raise SiteStoreError("error.site_default_disabled")
    old = next((r.name for r in rows if r.enabled and r.is_default), None)
    now = dt.datetime.now(dt.UTC)
    await session.execute(
        update(SiteRow)
        .where(SiteRow.is_default, SiteRow.name != name)
        .values(is_default=False, updated_at=now)
        .execution_options(synchronize_session=False)
    )
    await session.execute(
        update(SiteRow)
        .where(SiteRow.name == name)
        .values(is_default=True, updated_at=now)
        .execution_options(synchronize_session=False)
    )
    session.add(_audit(actor, "site.default", name, {"old": old, "new": name}))
    await session.flush()
    await _bump(session)
    await load_all(session)  # refresh the identity map with the new flags


# ---- impact of a pending change -------------------------------------------------------------


def _ip(raw: str | None) -> IPv4Address | None:
    if raw is None:
        return None
    try:
        return IPv4Address(raw.strip())
    except (AddressValueError, ValueError):
        return None


async def _nas_addresses(
    session: AsyncSession, name: str, since: dt.datetime, *, accepted_only: bool = False
) -> list[IPv4Address]:
    q = select(AuthEvent.nas_ip).where(AuthEvent.site == name, AuthEvent.at >= since).distinct()
    if accepted_only:
        q = q.where(AuthEvent.result == AuthResult.accept)
    found = {_ip(raw) for raw in (await session.execute(q)).scalars()}
    return sorted(ip for ip in found if ip is not None)


async def impact_of(
    session: AsyncSession,
    rows: list[SiteRow],
    *,
    name: str | None,
    new_subnets: list[str] | None,
    enabling: bool | None,
    becomes_default: bool,
    sync_minutes: int,
    now: dt.datetime,
) -> list[Impact]:
    """The consequences to confirm before a save. `name=None` is a new site (which is enabled);
    `enabling=None` means no enable/disable change; `new_subnets=None` means unchanged."""
    current = next((r for r in rows if r.name == name), None) if name is not None else None
    before = sum(r.enabled for r in rows)
    after = before
    if name is None:
        after += 1
    elif enabling is not None and current is not None and current.enabled != enabling:
        after += 1 if enabling else -1

    impacts: list[Impact] = []
    if before == 1 and after == 2:
        impacts.append(Impact("second_site", {"minutes": sync_minutes}))
    if before == 2 and after == 1:
        impacts.append(Impact("single_site", {}))

    # A subnet change or a disable always asks: with requests in the last 24 h it lists their NAS
    # addresses; without any it still warns that access points will be refused.
    disabling = enabling is False and current is not None and current.enabled
    if current is not None and (disabling or new_subnets is not None):
        addresses = await _nas_addresses(session, current.name, now - NAS_LOOKBACK)
        if not addresses:
            impacts.append(Impact("nas_quiet"))
        else:
            if disabling:
                lost = len(addresses)
            else:
                nets = _networks(new_subnets or [])
                lost = sum(1 for ip in addresses if nets and not any(ip in n for n in nets))
            impacts.append(
                Impact("nas_lost", {"addresses": [str(ip) for ip in addresses], "lost": lost})
            )

    if becomes_default and not (current is not None and current.is_default):
        impacts.append(Impact("default_change", {}))
    return impacts


async def suggest_subnets(session: AsyncSession, name: str, now: dt.datetime) -> list[str]:
    """The /24s of the NAS addresses of the site's accepted joins in the last 7 days."""
    addresses = await _nas_addresses(session, name, now - SUGGEST_LOOKBACK, accepted_only=True)
    nets = {IPv4Network(f"{ip}/24", strict=False) for ip in addresses}
    return [str(n) for n in sorted(nets)]
