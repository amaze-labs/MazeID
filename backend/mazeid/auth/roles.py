"""authentik groups -> portal role. Only the configured Wi-Fi access groups count
(WIFI_ACCESS_GROUPS, in VLAN priority order; WIFI_ADMIN_GROUPS and WIFI_GUEST_GROUPS are subsets).
"""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from mazeid.config import Settings

Role = Literal["admin", "user"]


@dataclass(frozen=True)
class GroupPolicy:
    access: tuple[str, ...]  # priority order (also the group-VLAN priority used by the sync)
    admin: frozenset[str]
    guest: frozenset[str]

    @classmethod
    def from_settings(cls, settings: "Settings") -> "GroupPolicy":
        return cls(
            access=tuple(settings.access_groups),
            admin=frozenset(settings.admin_groups),
            guest=frozenset(settings.guest_groups),
        )

    def wifi_groups(self, groups: Iterable[object]) -> set[str]:
        """The user's Wi-Fi access groups (exact names; anything that is not a string is
        ignored)."""
        return {g for g in groups if isinstance(g, str) and g in self.access}

    def role(self, groups: Iterable[object]) -> Role | None:
        """admin = any admin group; another access group = user; none = no access (None)."""
        names = self.wifi_groups(groups)
        if names & self.admin:
            return "admin"
        if names:
            return "user"
        return None

    def is_guest_only(self, groups: Iterable[object]) -> bool:
        names = self.wifi_groups(groups)
        return bool(names) and names <= self.guest


def wifi_groups(groups: Iterable[object], policy: GroupPolicy) -> set[str]:
    return policy.wifi_groups(groups)


def role_from_groups(groups: Iterable[object], policy: GroupPolicy) -> Role | None:
    return policy.role(groups)
