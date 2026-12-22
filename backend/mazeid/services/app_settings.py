"""Installation settings kept in the database (today only the default language).

The row overrides the environment: WIFI_LANGUAGE is the value until an admin saves one."""

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.config import Settings
from mazeid.i18n import INSTALL_LANGUAGES, InstallLanguage
from mazeid.models import AppSetting, AuditLog, User

LANGUAGE_KEY = "default_language"


async def get_install_language(session: AsyncSession, settings: Settings) -> InstallLanguage:
    """The saved default language, else WIFI_LANGUAGE (a stored value we do not know is ignored)."""
    value = await session.scalar(select(AppSetting.value).where(AppSetting.key == LANGUAGE_KEY))
    if value in INSTALL_LANGUAGES:
        return value
    return settings.language


async def set_install_language(session: AsyncSession, value: str, actor: User) -> None:
    """Save the default language (`auto`, `it` or `en`) and audit it as `settings.language`.
    Saving the value already stored writes nothing. The caller commits."""
    if value not in INSTALL_LANGUAGES:
        raise ValueError(f"unknown language: {value!r}")
    stored = await session.scalar(select(AppSetting.value).where(AppSetting.key == LANGUAGE_KEY))
    if stored == value:
        return
    stmt = insert(AppSetting).values(key=LANGUAGE_KEY, value=value, updated_by=actor.id)
    await session.execute(
        stmt.on_conflict_do_update(
            index_elements=["key"],
            set_={"value": value, "updated_by": actor.id, "updated_at": func.now()},
        )
    )
    session.add(
        AuditLog(
            actor_id=actor.id,
            action="settings.language",
            target="settings:language",
            detail={"language": value, "previous": stored},
        )
    )
    await session.flush()
