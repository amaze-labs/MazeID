"""Registro attività: each audit row as a sentence ("Ha revocato «Telefono vecchio» di tommaso").

One catalog string per action, `audit.do.<action>` (plus a few variants, `audit.do.<action>.<v>`,
where the detail says something different: an override cleared, a system revoke), filled with
named values taken from the row's detail. The owner ids in the detail are resolved to usernames
with one query for the whole page. A row the rules below cannot
read (an action without a sentence, a detail missing a value, an older shape) returns None and the
page shows it as before: the raw detail pairs. The sentence is plain text: the template escapes
it, values included.
"""

import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mazeid.i18n import Translator
from mazeid.models import AuditLog, User
from mazeid.services.install_links import RENEW_CREATE, WRONG_USER

KEY = "audit.do."

# Every action the services write (tests/test_audit_text.py checks this list against the code).
ACTIONS = (
    "ap.rename",
    "device.create",
    "device.revoke",
    "device.archive",
    "device.renew",
    "device.vlan_override",
    "device.site_vlan",
    "device.sites",
    "install_link.create",
    "install_link.redeem",
    "install_link.revoke",
    WRONG_USER,
    RENEW_CREATE,
    "profile.update",
    "settings.language",
    "site.import",
    "site.create",
    "site.update",
    "site.enable",
    "site.disable",
    "site.default",
    "user.create",
)


@dataclass
class Names:
    """What the page's rows name: user id -> username, site name -> its display label (device and
    link names are in the detail itself)."""

    users: dict[str, str] = field(default_factory=dict)
    sites: Mapping[str, str] = field(default_factory=dict)


def _uuid(value: Any) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(value))
    except ValueError:
        return None


async def load_names(
    session: AsyncSession, entries: Iterable[AuditLog], sites: Mapping[str, str]
) -> Names:
    """The usernames the rows' details refer to (owners), in one query."""
    user_ids: set[uuid.UUID] = set()
    for e in entries:
        detail = e.detail if isinstance(e.detail, dict) else {}
        if (u := _uuid(detail.get("owner"))) is not None:
            user_ids.add(u)
    names = Names(sites=sites)
    if user_ids:
        rows = await session.execute(select(User.id, User.username).where(User.id.in_(user_ids)))
        names.users = {str(i): n for i, n in rows.all()}
    return names


class _Unreadable(Exception):
    """The detail lacks a value the sentence needs: show the raw row."""


class _Ctx:
    def __init__(self, t: Translator, detail: Any, target: str | None, names: Names) -> None:
        self.t = t
        self.d: dict[str, Any] = detail if isinstance(detail, dict) else {}
        self.target = target or ""
        self.names = names

    def text(self, key: str) -> str:
        value = self.d.get(key)
        if value is None or value == "":
            raise _Unreadable(key)
        return str(value)

    def owner(self) -> str:
        found = self.names.users.get(self.text("owner"))
        if found is None:
            raise _Unreadable("owner")
        return found

    def vlan(self, key: str) -> str | None:
        value = self.d.get(key)
        return None if value is None or value == "" else str(value)

    def site(self, name: str) -> str:
        return self.names.sites.get(name, name)

    def site_list(self, value: Any) -> str:
        items = value.split(",") if isinstance(value, str) else value
        if not isinstance(items, list):
            raise _Unreadable("sites")
        labels = [self.site(str(s)) for s in items if str(s)]
        return ", ".join(labels) if labels else self.t("audit.v.no_sites")

    def target_site(self) -> str:
        kind, _, name = self.target.partition(":")
        if kind != "site" or not name:
            raise _Unreadable("target")
        return self.site(name)

    def mode(self, key: str) -> str:
        value = self.text(key)
        label = f"profiles.mode_{value}"
        return self.t(label) if self.t.has(label) else value

    def language(self, value: str) -> str:
        label = f"account.lang_{value}"
        return self.t(label) if self.t.has(label) else value


Rule = Callable[[_Ctx], tuple[str, dict[str, str]]]


def _device(c: _Ctx) -> tuple[str, dict[str, str]]:
    return "", {"name": c.text("name"), "owner": c.owner()}


def _device_revoke(c: _Ctx) -> tuple[str, dict[str, str]]:
    variant = ".superseded" if c.d.get("reason") == "superseded" else ""
    return variant, {"name": c.text("name"), "owner": c.owner()}


def _vlan_override(c: _Ctx) -> tuple[str, dict[str, str]]:
    new = c.vlan("new")
    if new is None:
        return ".cleared", {"name": c.text("name")}
    return "", {"name": c.text("name"), "vlan": new}


def _site_vlan(c: _Ctx) -> tuple[str, dict[str, str]]:
    params = {"name": c.text("name"), "site": c.site(c.text("site"))}
    new = c.vlan("new")
    if new is None:
        return ".cleared", params
    return "", {**params, "vlan": new}


def _device_sites(c: _Ctx) -> tuple[str, dict[str, str]]:
    if "new" not in c.d:
        raise _Unreadable("new")
    new = c.d["new"]
    if new is None:
        return ".all", {"name": c.text("name")}
    return "", {"name": c.text("name"), "sites": c.site_list(new)}


def _profile(c: _Ctx) -> tuple[str, dict[str, str]]:
    days = c.d.get("deadline_days")
    if not isinstance(days, int) or isinstance(days, bool):
        raise _Unreadable("deadline_days")
    params = {"previous": c.mode("previous"), "security": c.mode("security")}
    hidden, was_hidden = c.d.get("hidden"), c.d.get("previous_hidden")
    mac, was_mac = c.d.get("mac_mode"), c.d.get("previous_mac_mode")
    name, was_name = c.d.get("server_name"), c.d.get("previous_server_name")
    if hidden == was_hidden and mac == was_mac and name == was_name:  # only the security mode
        if days == 0:
            return ".now", params
        return "", {**params, "days": str(days)}
    changes = []
    if params["previous"] != params["security"]:
        changes.append(c.t("audit.v.profile_security", **params))
    if hidden != was_hidden:
        changes.append(c.t(f"audit.v.profile_hidden_{'on' if hidden else 'off'}"))
    if mac != was_mac:
        changes.append(c.t(f"audit.v.profile_mac_{'fixed' if mac == 'fixed' else 'device'}"))
    if name != was_name:
        shown = str(name) if name else "WIFI_RADIUS_SERVER_NAME"
        changes.append(c.t("audit.v.profile_server_name", name=shown))
    out = {"changes": "; ".join(changes)}
    if days == 0:
        return ".settings.now", out
    return ".settings", {**out, "days": str(days)}


def _language(c: _Ctx) -> tuple[str, dict[str, str]]:
    language = c.language(c.text("language"))
    previous = c.d.get("previous")
    if not previous:
        return ".first", {"language": language}
    return "", {"language": language, "previous": c.language(str(previous))}


def _site_import(c: _Ctx) -> tuple[str, dict[str, str]]:
    return "", {"sites": c.site_list(c.d.get("names"))}


def _site_create(c: _Ctx) -> tuple[str, dict[str, str]]:
    subnets = c.d.get("nas_subnets")
    if not isinstance(subnets, list):
        raise _Unreadable("nas_subnets")
    params = {"site": c.text("display")}
    if not subnets:
        return ".no_subnets", params
    return "", {**params, "subnets": ", ".join(str(s) for s in subnets)}


def _site_update(c: _Ctx) -> tuple[str, dict[str, str]]:
    new = c.d.get("new")
    if not isinstance(new, dict):
        raise _Unreadable("new")
    sub = _Ctx(c.t, new, c.target, c.names)  # the values after the edit
    return _site_create(sub)


def _site_target(c: _Ctx) -> tuple[str, dict[str, str]]:
    return "", {"site": c.target_site()}


def _site_default(c: _Ctx) -> tuple[str, dict[str, str]]:
    params = {"site": c.site(c.text("new"))}
    old = c.d.get("old")
    if not old:
        return ".first", params
    return "", {**params, "previous": c.site(str(old))}


def _user_create(c: _Ctx) -> tuple[str, dict[str, str]]:
    return "", {"username": c.text("username")}


def _ap_rename(c: _Ctx) -> tuple[str, dict[str, str]]:
    ap = c.text("nas_key")
    name, previous = c.d.get("name"), c.d.get("previous")
    if not name:
        return ".clear", {"ap": ap}
    if not previous:
        return ".first", {"ap": ap, "name": str(name)}
    return "", {"ap": ap, "name": str(name), "previous": str(previous)}


RULES: dict[str, Rule] = {
    "ap.rename": _ap_rename,
    "device.create": _device,
    "device.revoke": _device_revoke,
    "device.archive": _device,
    "device.renew": _device,
    "device.vlan_override": _vlan_override,
    "device.site_vlan": _site_vlan,
    "device.sites": _device_sites,
    "install_link.create": _device,
    "install_link.redeem": _device,
    "install_link.revoke": _device,
    WRONG_USER: _device,
    RENEW_CREATE: _device,
    "profile.update": _profile,
    "settings.language": _language,
    "site.import": _site_import,
    "site.create": _site_create,
    "site.update": _site_update,
    "site.enable": _site_target,
    "site.disable": _site_target,
    "site.default": _site_default,
    "user.create": _user_create,
}


BADGE = "audit.badge."


def badge_label(t: Translator, action: str) -> str:
    """The short label of the row's badge ("Revoca"); an action this version does not know shows
    its code. Filters, search and the CSV keep using the code."""
    key = BADGE + action
    return t(key) if t.has(key) else action


def sentence(t: Translator, entry: AuditLog, names: Names) -> str | None:
    """The row as a sentence in `t`'s language, or None (unknown action, unreadable detail)."""
    rule = RULES.get(entry.action)
    if rule is None:
        return None
    try:
        variant, params = rule(_Ctx(t, entry.detail, entry.target, names))
    except _Unreadable:
        return None
    key = KEY + entry.action + variant
    if not t.has(key):
        return None
    return t(key, **params)
