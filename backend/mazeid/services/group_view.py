"""What each Wi-Fi group's synced attributes mean, for the Network access page (read-only).

Interprets the snapshot `authentik_sync.sync_groups` stores, with the same value rules the user
sync applies (`_as_int`, VLAN 1-4094, `wifi_sites` as a list or comma-separated string), and lists
what is wrong with it. Nothing here decides access.
"""

import datetime as dt
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from mazeid.config import Settings
from mazeid.models import WifiGroup
from mazeid.services.authentik_sync import SITES_ATTRIBUTE, _as_int

Problem = tuple[str, dict[str, Any]]


@dataclass
class GroupView:
    name: str
    kind: Literal["admin", "user", "guest"]
    synced: bool  # False: no snapshot of this group yet
    found: bool = True
    synced_at: dt.datetime | None = None
    raw_vlan: object = None  # the configured value as written, shown when it is not valid
    vlan: int | None = None
    cap: int | None = 0  # None: unlimited
    cap_set: bool = False  # the group sets its own cap (else the portal default applies)
    sites: list[str] | None = None  # None = attribute absent (all sites)
    site_vlans: dict[str, int] = field(default_factory=dict)
    has_site_attrs: bool = False  # sets wifi_sites or wifi_vlan_<site> (ignored with one site)
    members: int = 0
    problems: list[Problem] = field(default_factory=list)


def _vlan(value: object) -> int | None:
    v = _as_int(value)
    return v if v is not None and 1 <= v <= 4094 else None


def _add(problems: list[Problem], key: str, **params: Any) -> None:
    if (key, params) not in problems:
        problems.append((key, params))


def _sites(value: object, site_names: Sequence[str], problems: list[Problem]) -> list[str]:
    if isinstance(value, str):
        raw: list[object] = list(value.split(","))
    elif isinstance(value, list):
        raw = list(value)
    else:
        _add(problems, "invalid", attr=SITES_ATTRIBUTE)
        return []
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            _add(problems, "invalid", attr=SITES_ATTRIBUTE)
            continue
        name = item.strip().lower()
        if not name:
            continue
        if name not in site_names:
            _add(problems, "unknown_site", site=name)
        elif name not in out:
            out.append(name)
    return out


def _view(
    row: WifiGroup,
    kind: Literal["admin", "user", "guest"],
    settings: Settings,
    site_names: Sequence[str],
    multisite: bool,
) -> GroupView:
    default_cap = settings.guest_max_devices if kind == "guest" else settings.default_max_devices
    view = GroupView(
        name=row.name,
        kind=kind,
        synced=True,
        found=row.found,
        synced_at=row.synced_at,
        cap=default_cap,
    )
    if not row.found:
        view.problems = [("missing", {})]
        return view
    attrs = row.attributes or {}
    problems = view.problems
    vlan_attr, cap_attr = settings.vlan_attribute, settings.max_devices_attribute

    view.raw_vlan = attrs.get(vlan_attr)
    view.vlan = _vlan(view.raw_vlan)
    if vlan_attr in attrs and view.vlan is None:
        _add(problems, "invalid", attr=vlan_attr)
    if view.vlan is None:
        _add(problems, "no_vlan")
    elif view.vlan not in settings.allowed_vlans:
        _add(problems, "vlan_not_allowed", vlan=view.vlan)

    if cap_attr in attrs:
        raw = attrs[cap_attr]
        if isinstance(raw, str) and raw.strip().lower() == "unlimited":
            view.cap, view.cap_set = None, True
        elif (cap := _as_int(raw)) is None or cap < 0:
            _add(problems, "invalid", attr=cap_attr)
        else:
            view.cap, view.cap_set = cap, True

    prefix = f"{vlan_attr}_"
    site_keys = sorted(k for k in attrs if k.startswith(prefix))
    view.has_site_attrs = SITES_ATTRIBUTE in attrs or bool(site_keys)
    if not multisite:  # the sync ignores the site attributes with a single site: no checks
        return view

    if SITES_ATTRIBUTE in attrs:
        view.sites = _sites(attrs[SITES_ATTRIBUTE], site_names, problems)

    for key in site_keys:
        site = key[len(prefix) :]
        if site not in site_names:
            _add(problems, "unknown_site", site=site)
            continue
        v = _vlan(attrs[key])
        if v is None:
            _add(problems, "invalid", attr=key)
        else:
            view.site_vlans[site] = v
            if v not in settings.allowed_vlans:
                _add(problems, "vlan_not_allowed", vlan=v)
    return view


def group_views(
    rows: Sequence[WifiGroup],
    settings: Settings,
    site_names: Sequence[str],
    members: Mapping[str, int],
) -> list[GroupView]:
    """One view per WIFI_ACCESS_GROUPS group, in priority order; `site_names` are the enabled
    sites, `members` the portal users per group name."""
    by_name = {r.name: r for r in rows}
    multisite = len(site_names) > 1
    out: list[GroupView] = []
    for name in settings.access_groups:
        kind: Literal["admin", "user", "guest"] = (
            "admin"
            if name in settings.admin_groups
            else "guest"
            if name in settings.guest_groups
            else "user"
        )
        row = by_name.get(name)
        view = (
            _view(row, kind, settings, site_names, multisite)
            if row is not None
            else GroupView(name=name, kind=kind, synced=False)
        )
        view.members = members.get(name, 0)
        out.append(view)
    return out
