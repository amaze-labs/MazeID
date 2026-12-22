"""Prometheus counters, incremented in-process (default registry, one pod = one scrape target).

Only fixed, low-cardinality labels: never a serial, MAC, username, device name or IP. The gauges
computed at scrape time and the GET /metrics rendering are in metrics_scrape.
"""

from prometheus_client import Counter, Histogram, disable_created_metrics

# No *_created series: they double the series count and nothing here uses them.
disable_created_metrics()

# ---- counters (process-wide) ---------------------------------------------------------------

RADIUS_REQUESTS = Counter(
    "mazeid_radius_requests",
    "POST /radius/authorize answers by result and reject/error reason",
    ["result", "reason", "site"],
)
RADIUS_DURATION = Histogram(
    "mazeid_radius_request_duration_seconds",
    "POST /radius/authorize handling time (FreeRADIUS times out at 1 s)",
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0),
)
SYNC_CYCLES = Counter(
    "mazeid_sync_cycles", "Background authentik sync cycles by outcome", ["result"]
)
EXPIRY_EMAILS = Counter("mazeid_expiry_emails", "Expiry e-mails by outcome", ["result"])
INSTALL_LINKS = Counter("mazeid_install_links", "Install link events", ["event"])
DEVICE_EVENTS = Counter("mazeid_device_events", "Device certificate events", ["event"])
PREREJECTS = Counter(
    "mazeid_radius_prereject",
    "EAP-TLS rejects FreeRADIUS decided before the portal, by kind (POST /radius/reject)",
    ["kind", "site"],
)
ACCT_PACKETS = Counter(
    "mazeid_radius_accounting",
    "RADIUS accounting packets by status (POST /radius/accounting)",
    ["status"],
)
for _status in ("start", "interim", "stop", "on", "off", "other"):
    ACCT_PACKETS.labels(_status)

# /radius/authorize answers that are neither accept nor a decision reject (radius.REASONS).
RADIUS_ERRORS = (
    "bad_secret",
    "bad_request",
    "internal_error",
    "unknown_site",
    "site_mismatch",
)

# Every label combination exists from the start (at 0), so rate() and absent() behave; the reject
# reasons and the accept series per site are pre-created by mazeid.radius.precreate_series
# (it owns REASONS and gets the configured sites). Errors carry the site "unknown".
for _reason in RADIUS_ERRORS:
    RADIUS_REQUESTS.labels("error", _reason, "unknown")
for _r in ("ok", "failed"):
    SYNC_CYCLES.labels(_r)
for _r in ("sent", "failed"):
    EXPIRY_EMAILS.labels(_r)
for _e in ("created", "redeemed", "revoked", "wrong_user"):
    INSTALL_LINKS.labels(_e)
for _e in ("created", "revoked", "renewed"):
    DEVICE_EVENTS.labels(_e)
