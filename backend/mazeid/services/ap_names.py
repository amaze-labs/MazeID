"""Admin-given names of access points learned from RADIUS accounting (`wifi_aps.name`).

An admin's name wins over the controller's name wherever both could be shown."""

from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.models import AuditLog, User, WifiAp

NAME_MAX = 64


def clean_ap_name(raw: str) -> str | None:
    """The name stripped; None for empty (clears it). ValueError when longer than NAME_MAX or when
    it holds a control character (a newline or a tab included)."""
    value = raw.strip()
    if len(value) > NAME_MAX or not value.isprintable():
        raise ValueError("invalid access point name")
    return value or None


async def rename_ap(session: AsyncSession, ap_id: int, name: str | None, actor: User) -> bool:
    """Set (or clear) the AP's name and audit it as `ap.rename`. False when the AP is unknown.
    The caller commits."""
    ap = await session.get(WifiAp, ap_id)
    if ap is None:
        return False
    previous = ap.name
    ap.name = name
    session.add(
        AuditLog(
            actor_id=actor.id,
            action="ap.rename",
            target=f"ap:{ap.id}",
            detail={"nas_key": ap.nas_key, "name": name, "previous": previous},
        )
    )
    await session.flush()
    return True
