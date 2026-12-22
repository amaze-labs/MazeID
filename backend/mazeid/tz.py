"""The time zone of the dates and times shown (WIFI_TIMEZONE). One per installation, so one per
process: create_app sets it from the settings; stored times are always UTC."""

from zoneinfo import ZoneInfo

DEFAULT_TIMEZONE = "Europe/Rome"

_zone = ZoneInfo(DEFAULT_TIMEZONE)


def configure(name: str) -> None:
    global _zone
    _zone = ZoneInfo(name)


def local_zone() -> ZoneInfo:
    return _zone
