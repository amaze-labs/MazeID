"""Why FreeRADIUS rejected a request before (or without) the portal deciding.

classify() turns the first Module-Failure-Message of a REJECT into one fixed kind. The text
decides first; whether the client sent a certificate only matters when no marker matches.
Markers were taken from captured radiusd lines (tests/data/radiusd_failures.txt).
"""

from typing import Literal, get_args

RejectKind = Literal[
    "client_rejected_server_cert",
    "client_cert_untrusted",
    "no_client_cert",
    "eap_timeout",
    "portal_error",
    "other",
]
REJECT_KINDS: tuple[RejectKind, ...] = get_args(RejectKind)

# Checked in order, case-insensitively, as substrings. "Alert read" (an alert the client sent
# us) must precede the generic rules.
_RULES: tuple[tuple[str, RejectKind], ...] = (
    ("alert read:fatal:unknown ca", "client_rejected_server_cert"),
    ("alert read:fatal:certificate unknown", "client_rejected_server_cert"),
    ("alert read:fatal:bad certificate", "client_rejected_server_cert"),
    ("openssl says error", "client_cert_untrusted"),
    ("certificate verify failed", "client_cert_untrusted"),
    ("verify error", "client_cert_untrusted"),
    ("peer did not return a certificate", "no_client_cert"),
    ("no certificate", "no_client_cert"),
)


def classify(failure: str, *, cert_present: bool) -> RejectKind:
    text = (failure or "").strip().lower()
    if text.startswith("rest:"):
        return "portal_error"
    for marker, kind in _RULES:
        if marker in text:
            return kind
    if "timeout" in text and not cert_present:
        return "eap_timeout"
    return "portal_error" if cert_present else "other"
