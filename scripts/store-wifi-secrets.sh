#!/bin/bash
# Stores the Wi-Fi portal's non-CA secrets in Bitwarden Secrets Manager, your project (the CA comes from
# create-wifi-ca.sh). Never prints a value; prints only key names and Bitwarden secret ids.
#
# Usage (--bitwarden-project ID is required: your Secrets Manager project; the access token comes from
# $BWS_ACCESS_TOKEN or, on macOS, the Keychain item "bws-access-token"):
#   store-wifi-secrets.sh generate --bitwarden-project ID
#       Creates random values for the secrets the portal and FreeRADIUS share with no other system:
#         mazeid/SECRET_KEY            session/CSRF signing key (64 hex chars)
#         mazeid/DB_PASSWORD           Postgres password of the portal (48 hex chars)
#         mazeid/RADIUS_SHARED_SECRET  X-Radius-Secret header FreeRADIUS -> portal (48 hex chars)
#         mazeid/OIDC_CLIENT_SECRET    client secret of the authentik OIDC provider (96 hex chars);
#                                           the provider is created later with this value
#       Keys that already exist are skipped (never overwritten).
#   store-wifi-secrets.sh set KEY --bitwarden-project ID
#       Asks for the value without echoing it (paste, then Enter) and stores it; without a terminal
#       it reads stdin instead: pbpaste | store-wifi-secrets.sh set KEY ... KEY is one of:
#         AUTHENTIK_TOKEN      read-only API token of the portal's authentik service account
#         OMADA_CLIENT_ID      Omada Open API client (viewer role), client id
#         OMADA_CLIENT_SECRET  Omada Open API client (viewer role), client secret
#       Refuses if the key already exists.
# `bws secret create` takes the value as an argument, so it is on argv for a moment, where every local user may see
# it (`ps`, /proc): run this only on a computer nobody else logs in to.
set -euo pipefail
umask 077

usage() { awk 'NR > 1 { if (/^set -euo/) exit; print }' "$0"; }
P="" args=()
while [[ $# -gt 0 ]]; do
  case $1 in
    --bitwarden-project)
      [[ $# -ge 2 && -n $2 ]] || { echo "$1 needs a value" >&2; exit 2; }
      P=$2; shift ;;
    -h|--help) usage; exit 0 ;;
    *) args+=("$1") ;;
  esac
  shift
done
set -- ${args[@]+"${args[@]}"}
[[ $# -ge 1 ]] || { usage; exit 2; }
mode=$1
case $mode in generate|set) ;; *) usage; exit 2 ;; esac
[[ -n $P ]] || { echo "--bitwarden-project <id> is required" >&2; exit 2; }
[[ $P =~ ^[0-9a-fA-F-]{36}$ ]] || { echo "--bitwarden-project must be a project id (UUID)" >&2; exit 2; }

W=$(mktemp -d)
trap 'rm -rf "$W"; unset BWS_ACCESS_TOKEN' EXIT

if [[ -z ${BWS_ACCESS_TOKEN:-} ]]; then
  BWS_ACCESS_TOKEN=$(security find-generic-password -s bws-access-token -w)
fi
export BWS_ACCESS_TOKEN
existing=$(bws secret list "$P" 2>/dev/null \
  | python3 -c "import json,sys; print(' '.join(s['key'] for s in json.load(sys.stdin)))")
exists() { [[ " $existing " == *" mazeid/$1 "* ]]; }

today=$(date +%F)
store() {  # key file note
  local id
  id=$(bws secret create "--note=$3 Wi-Fi portal, created $today." -- "mazeid/$1" "$(cat "$2")" "$P" 2>/dev/null \
    | python3 -c "import json,sys; print(json.load(sys.stdin)['id'])") || { echo "FAILED to store mazeid/$1" >&2; exit 1; }
  bws secret get "$id" 2>/dev/null | python3 -c "
import hashlib, json, sys
want = hashlib.sha256(open(sys.argv[1], 'rb').read().strip()).hexdigest()
got = hashlib.sha256(json.load(sys.stdin)['value'].encode().strip()).hexdigest()
sys.exit(0 if want == got else 1)" "$2" || { echo "VERIFY FAILED mazeid/$1 id=$id" >&2; exit 1; }
  echo "ok mazeid/$1 $id"
}

case $mode in
  generate)
    gen() {  # key bytes note
      if exists "$1"; then echo "skip mazeid/$1 (already in Bitwarden)"; return; fi
      openssl rand -hex "$2" | tr -d '\n' > "$W/$1"
      store "$1" "$W/$1" "$3"
    }
    gen SECRET_KEY 32 "Session/CSRF signing key."
    gen DB_PASSWORD 24 "Postgres password (role wifi_portal)."
    gen RADIUS_SHARED_SECRET 24 "X-Radius-Secret header, FreeRADIUS rest module -> portal."
    gen OIDC_CLIENT_SECRET 48 "authentik OIDC provider client secret (app mazeid)."
    ;;
  set)
    key=${2:-}
    case $key in
      AUTHENTIK_TOKEN) note="authentik API token, service account mazeid-sync (read-only: users, groups)." ;;
      OMADA_CLIENT_ID) note="Omada Open API client id (viewer role), your Omada controller." ;;
      OMADA_CLIENT_SECRET) note="Omada Open API client secret (viewer role), your Omada controller." ;;
      *) echo "set needs one of: AUTHENTIK_TOKEN OMADA_CLIENT_ID OMADA_CLIENT_SECRET" >&2; exit 2 ;;
    esac
    if exists "$key"; then echo "mazeid/$key already in Bitwarden: stop (nothing changed)" >&2; exit 1; fi
    if [[ -t 0 ]]; then
      IFS= read -rs -p "Value for mazeid/$key (not shown): " v || true; echo
    else
      v=$(cat)   # piped, e.g. pbpaste | store-wifi-secrets.sh set KEY
    fi
    v=${v//[$'\r\n\t ']/}
    [[ -n $v ]] || { echo "empty value: nothing stored" >&2; exit 1; }
    printf '%s' "$v" > "$W/$key"; unset v
    store "$key" "$W/$key" "$note"
    ;;
esac
