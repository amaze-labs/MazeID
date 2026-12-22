"""Are the configured key and certificate files readable by this process? A file the container user
cannot open (typically mode 600, owned by another uid) is otherwise noticed only when a device is
added. Reported, never fatal: RADIUS decisions need none of these files."""

import logging
import os
from dataclasses import dataclass

from mazeid.config import Settings

log = logging.getLogger(__name__)

_SETTINGS = (
    "issuing_cert_path",
    "issuing_key_path",
    "root_cert_path",
    "extra_issuing_cert_paths",
    "profile_signer_cert_path",
    "profile_signer_key_path",
    "radius_server_cert_path",
    "omada_ca_cert_path",
    "unifi_ca_cert_path",
)


@dataclass(frozen=True)
class FileProblem:
    setting: str  # the WIFI_* variable
    path: str
    reason: str  # "missing" or "unreadable"


def _problem(path: str) -> str | None:
    try:
        with open(path, "rb") as f:
            f.read(1)
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "unreadable"
    return None


def file_problems(settings: Settings) -> list[FileProblem]:
    """Blocking file reads. Unset paths are skipped; contents are never kept or returned."""
    out: list[FileProblem] = []
    for name in _SETTINGS:
        value = getattr(settings, name)
        for path in value if isinstance(value, list) else [value]:
            reason = _problem(path) if path else None
            if reason:
                out.append(FileProblem(f"WIFI_{name.upper()}", path, reason))
    return out


def log_file_problems(settings: Settings) -> None:
    for p in file_problems(settings):
        log.error(
            "%s: %s is %s for uid %d; the portal keeps running without it",
            p.setting,
            p.path,
            p.reason,
            os.getuid(),
        )
