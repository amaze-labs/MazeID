#!/bin/sh
{HEADER}
set -eu

SSID={SSID}
SERVER_NAME={SERVER_NAME}
IDENTITY={CN}
HIDDEN={HIDDEN}
MAC_POLICY={MAC_POLICY}
PMF={PMF}
CONF_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/{CONFIG_DIR}"
PEM="$CONF_DIR/wifi-identity.pem"

say() { printf '%s\n' "$*"; }
fail() { printf '\n%s\n' "$*" >&2; exit 1; }

if [ "$(id -u)" = 0 ]; then
    fail {MSG_NOT_ROOT}
fi

# The device key and certificate (unencrypted, readable only by you: like NetworkManager and iwd
# keep Wi-Fi secrets, so the network joins on its own without a password prompt).
umask 077
mkdir -p "$CONF_DIR"
cat > "$PEM.tmp" <<'MAZEID_IDENTITY_PEM'
{PEM}MAZEID_IDENTITY_PEM
mv -f "$PEM.tmp" "$PEM"

# Public CAs of this system, to check the server's certificate (no CA is installed).
CA_BUNDLE=""
for f in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt \
         /etc/ssl/ca-bundle.pem /etc/ssl/cert.pem; do
    if [ -s "$f" ]; then CA_BUNDLE="$f"; break; fi
done
[ -n "$CA_BUNDLE" ] || fail {MSG_NO_CA}

if command -v nmcli >/dev/null 2>&1 && nmcli -t -f RUNNING general 2>/dev/null | grep -qx running; then
    # A reinstall replaces the previous connection of this network (same name).
    i=0
    while nmcli -t -f NAME connection show 2>/dev/null | grep -Fxq -- "$SSID" && [ "$i" -lt 10 ]; do
        nmcli connection delete id "$SSID" >/dev/null 2>&1 || break
        i=$((i + 1))
    done
    if [ "$MAC_POLICY" = fixed ]; then MAC=stable; else MAC=""; fi
    nmcli connection add type wifi con-name "$SSID" ssid "$SSID" -- \
        connection.autoconnect yes \
        wifi.hidden "$HIDDEN" \
        wifi.cloned-mac-address "$MAC" \
        wifi-sec.key-mgmt wpa-eap wifi-sec.pmf "$PMF" \
        802-1x.eap tls 802-1x.identity "$IDENTITY" \
        802-1x.ca-cert "$CA_BUNDLE" \
        802-1x.domain-suffix-match "$SERVER_NAME" \
        802-1x.client-cert "$PEM" \
        802-1x.private-key "$PEM" \
        802-1x.private-key-password-flags 4 >/dev/null || fail {MSG_NM_FAILED}
    say ""
    say {MSG_DONE}
    if nmcli connection up id "$SSID" >/dev/null 2>&1; then
        say {MSG_CONNECTED}
    else
        say {MSG_AUTO}
    fi
elif command -v iwctl >/dev/null 2>&1; then
    # iwd keeps networks in /var/lib/iwd (root only): sudo asks for your password once.
    say {MSG_SUDO}
    if [ "$HIDDEN" = yes ]; then IWD_HIDDEN=true; else IWD_HIDDEN=false; fi
    sudo sh -c 'umask 077; cat > "$1"' sh {IWD_PEM} < "$PEM"
    printf '%s\n' \
        '[Security]' \
        'EAP-Method=TLS' \
        "EAP-Identity=$IDENTITY" \
        "EAP-TLS-CACert=$CA_BUNDLE" \
        "EAP-TLS-ServerDomainMask=$SERVER_NAME" \
        'EAP-TLS-ClientCert={IWD_PEM}' \
        'EAP-TLS-ClientKey={IWD_PEM}' \
        '' \
        '[Settings]' \
        'AutoConnect=true' \
        "Hidden=$IWD_HIDDEN" | sudo sh -c 'umask 077; cat > "$1"' sh {IWD_FILE}
    rm -f "$PEM"
    say ""
    say {MSG_DONE}
    say {MSG_AUTO}
else
    fail {MSG_NO_MANAGER}
fi
