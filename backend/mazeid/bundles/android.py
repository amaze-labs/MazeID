"""Android 11+: the user imports the .p12 as a "Wi-Fi certificate", then fills the network form with
these values."""

from mazeid.bundles import check_cn
from mazeid.config import Settings
from mazeid.i18n import Translator


def instructions(
    cn: str,
    *,
    settings: Settings,
    t: Translator,
    security: str,
    hidden: bool = False,
    fixed_mac: bool = False,
) -> dict[str, str]:
    """Values for the Android network form (labels are the page's job; values here are what to
    pick/type, in the language of the phone's menus as far as we can tell). `hidden` and
    `fixed_mac` add the two "Advanced options" values (Hidden network, Privacy)."""
    check_cn(cn)
    extra = {}
    if hidden:
        extra["hidden"] = t("android.hidden_yes")
    if fixed_mac:
        extra["privacy"] = t("android.privacy_device_mac")
    return {
        "ssid": settings.ssid,
        "security": t(f"android.security_{security}"),
        "eap_method": "TLS",
        "ca_certificate": t("wifi.use_system_certs"),
        "minimum_tls": "TLS 1.2",
        "domain": settings.radius_server_name,
        "user_certificate": t("android.user_certificate", brand=settings.brand_name),
        "identity": cn,
        **extra,
    }
