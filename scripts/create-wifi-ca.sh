#!/bin/bash
# Creates the private two-level CA of the Wi-Fi portal (EAP-TLS device certificates):
#   ROOT_KEY      root CA private key  (ECDSA P-384, PEM)  - used only to sign a new issuing CA
#   ROOT_CERT     root CA certificate  (10 years, CA:true)
#   ISSUING_KEY   issuing CA private key (ECDSA P-256, PEM) - used by the portal
#   ISSUING_CERT  issuing CA certificate (3 years, CA:true pathlen:0)
# and stores them either in Bitwarden Secrets Manager (mazeid/<NAME>, the default) or, with
# --out, as four PEM files (root.key root.crt issuing.key issuing.crt) for any other secret store.
# Usage: create-wifi-ca.sh [--dry-run] [--org O] [--root-cn CN] [--issuing-cn CN]
#                          [--bitwarden-project ID | --out DIR]
#   --dry-run             generate and validate in a temp dir; never touches Bitwarden (no bws, no
#                         Keychain). With --out DIR (new or empty) it also copies the PEMs there (for tests).
#   --org / --root-cn / --issuing-cn   subject O and CNs (defaults: the sample subjects below).
#   --bitwarden-project   Bitwarden Secrets Manager project id. Required whenever Bitwarden is used (no default);
#                         not needed with --out or --dry-run.
#                         The access token comes from $BWS_ACCESS_TOKEN or, on macOS, the Keychain
#                         item "bws-access-token".
#   --out DIR             write the PEMs to DIR (new or empty; mode 700, files 600) instead of
#                         Bitwarden. Move them into your secret store and keep the root key offline.
# PEM values start with "-": they go to bws after "--" with stderr silenced and are never printed.
# Prints only subjects, validity, SHA-256 fingerprints and Bitwarden secret ids.
#
# Rotating the issuing CA (the root is kept): create-wifi-ca.sh --rotate-issuing --issuing-cn "<new name>"
#                          [--org O] [--bitwarden-project ID | --root-key-file F --root-cert-file F --out DIR]
#   Signs a NEW issuing CA (same validity and extensions) with the existing root and verifies the chain.
#   Bitwarden (default): reads mazeid/ROOT_KEY and ROOT_CERT into a mode-700 temp dir (never argv,
#   removed on exit) and stores mazeid/ISSUING_KEY_<n> and ISSUING_CERT_<n>, n = the next free
#   number (2 the first time); existing secrets are never touched.
#   --out: --root-key-file and --root-cert-file name the root, and issuing-<n>.key / issuing-<n>.crt
#   (n = 2) go to the new or empty DIR; the root key is only read, never copied.
#   --issuing-cn is REQUIRED (no default): the new CN must differ from every existing issuing CA's CN,
#   or two CAs would share one subject. Bitwarden mode compares against mazeid/ISSUING_CERT and
#   ISSUING_CERT_<k> (public certs); with --out add --current-issuing-cert-file F (the active issuing
#   certificate, public) to get the same check.
#   --dry-run: no Bitwarden at all, so it needs --root-key-file/--root-cert-file; with --out it copies
#   the new PEMs there (for tests). The secret number n is only known at run time (here it assumes 2).
# Bitwarden exposure: `bws secret create` takes the value as an argument, so a new key (at the first
# install the root key too) is on argv for a moment, where every local user may see it (`ps`, /proc).
# Use Bitwarden mode only on a computer nobody else logs in to; otherwise use --out. A rotation reads
# the root key through files, never argv.
set -euo pipefail
umask 077
P=""
ORG="Example"
ROOT_CN="Example Wi-Fi Root CA"
ISSUING_CN="Example Wi-Fi Issuing CA 1"
ROOT_DAYS=3650
ISSUING_DAYS=1095

dry=0 out="" project_set=0 rotate=0 root_key_file="" root_cert_file="" cn_set=0 current_cert_file=""
need() { [[ $# -ge 2 && -n $2 ]] || { echo "$1 needs a value" >&2; exit 2; }; }
while [[ $# -gt 0 ]]; do
  case $1 in
    --dry-run) dry=1 ;;
    --out) need "$1" "${2:-}"; out=$2; shift ;;
    --org) need "$1" "${2:-}"; ORG=$2; shift ;;
    --root-cn) need "$1" "${2:-}"; ROOT_CN=$2; shift ;;
    --issuing-cn) need "$1" "${2:-}"; ISSUING_CN=$2; cn_set=1; shift ;;
    --current-issuing-cert-file) need "$1" "${2:-}"; current_cert_file=$2; shift ;;
    --rotate-issuing) rotate=1 ;;
    --root-key-file) need "$1" "${2:-}"; root_key_file=$2; shift ;;
    --root-cert-file) need "$1" "${2:-}"; root_cert_file=$2; shift ;;
    --bitwarden-project) need "$1" "${2:-}"; P=$2; project_set=1; shift ;;
    -h|--help) awk 'NR > 1 { if (/^set -euo/) exit; print }' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
[[ -z $out || $project_set -eq 0 ]] || { echo "use either --bitwarden-project or --out, not both" >&2; exit 2; }
# Subject values go into openssl -subj: no separators, no control characters.
for v in "$ORG" "$ROOT_CN" "$ISSUING_CN"; do
  if [[ -z $v || $v == *[/\\=+]* || $v =~ [[:cntrl:]] || ${#v} -gt 64 ]]; then
    echo "invalid subject value (1-64 characters, no / \\ = +): $v" >&2; exit 2
  fi
done
[[ $project_set -eq 0 || $P =~ ^[0-9a-fA-F-]{36}$ ]] \
  || { echo "--bitwarden-project must be a project id (UUID)" >&2; exit 2; }
if [[ $rotate -eq 0 && ( -n $root_key_file || -n $root_cert_file || -n $current_cert_file ) ]]; then
  echo "--root-key-file, --root-cert-file and --current-issuing-cert-file are only for --rotate-issuing" >&2; exit 2
fi
if [[ $rotate -eq 1 ]]; then
  [[ $cn_set -eq 1 ]] || { echo "--rotate-issuing needs an explicit --issuing-cn (a new name, not the current one)" >&2; exit 2; }
  [[ -z $current_cert_file || -f $current_cert_file ]] || { echo "--current-issuing-cert-file not found" >&2; exit 2; }
  [[ -z $root_key_file && -z $root_cert_file || -n $root_key_file && -n $root_cert_file ]] \
    || { echo "--root-key-file and --root-cert-file go together" >&2; exit 2; }
  if [[ -n $root_key_file ]]; then
    [[ $project_set -eq 0 ]] || { echo "root files and --bitwarden-project are exclusive" >&2; exit 2; }
    [[ -f $root_key_file && -f $root_cert_file ]] || { echo "root key/cert file not found" >&2; exit 2; }
  elif [[ $dry -eq 1 || -n $out ]]; then
    echo "--rotate-issuing with --dry-run or --out needs --root-key-file and --root-cert-file" >&2; exit 2
  fi
  if [[ -n $root_key_file && $dry -eq 0 && -z $out ]]; then
    echo "root files need --out (or --dry-run): Bitwarden reads the root from the project" >&2; exit 2
  fi
fi
# Every mode, --dry-run included: files already in DIR (maybe a real root.key) are never overwritten.
if [[ -n $out && -e $out && ( ! -d $out || -n $(ls -A "$out") ) ]]; then
  echo "$out exists and is not an empty directory: stop (nothing was created)" >&2; exit 1
fi

# Bitwarden is used unless the run is a dry run, writes to --out or takes the root from files.
if [[ $dry -eq 0 && -z $out && -z $root_key_file && $project_set -eq 0 ]]; then
  echo "--bitwarden-project <id> is required to use Bitwarden (or use --out DIR, or --dry-run)" >&2; exit 2
fi

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT

# Bitwarden pre-flight first: refuse before generating anything if the keys already exist.
bw_token() {
  if [[ -z ${BWS_ACCESS_TOKEN:-} ]]; then
    BWS_ACCESS_TOKEN=$(security find-generic-password -s bws-access-token -w)
  fi
  export BWS_ACCESS_TOKEN
}
if [[ $rotate -eq 0 && $dry -eq 0 && -z $out ]]; then
  bw_token
  ex=$(bws secret list "$P" 2>/dev/null | python3 -c "import json,sys; print(' '.join(s['key'] for s in json.load(sys.stdin)))")
  for k in ROOT_KEY ROOT_CERT ISSUING_KEY ISSUING_CERT; do
    if [[ " $ex " == *" mazeid/$k "* ]]; then
      echo "mazeid/$k already in Bitwarden: stop (nothing was created)" >&2
      exit 1
    fi
  done
fi

cat > "$W/root.ext" <<'EXT'
basicConstraints = critical, CA:true
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EXT
cat > "$W/issuing.ext" <<'EXT'
basicConstraints = critical, CA:true, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EXT

pub() { openssl "$1" -in "$2" -pubout 2>/dev/null | openssl pkey -pubin -outform DER 2>/dev/null | openssl dgst -sha256; }
pubc() { openssl x509 -in "$1" -pubkey -noout | openssl pkey -pubin -outform DER 2>/dev/null | openssl dgst -sha256; }
# Plain assignments (not inside [[ ]]): with pipefail a failing openssl aborts here instead of two
# failing pipelines producing the same digest of empty input and "matching".
EMPTY_SHA256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
check_pair() {  # name key-hash cert-hash
  if [[ -z $2 || -z $3 || $2 == *"$EMPTY_SHA256"* || $3 == *"$EMPTY_SHA256"* ]]; then
    echo "$1 public key hash missing" >&2; exit 1
  fi
  [[ $2 == "$3" ]] || { echo "$1 key/cert mismatch" >&2; exit 1; }
}
show() {
  echo "$1"
  openssl x509 -in "$2" -noout -subject -startdate -enddate -fingerprint -sha256 | sed 's/^/  /'
}
# Refuses a new CN equal to the CN of an existing issuing certificate ($1, public).
refuse_same_cn() {
  local subj
  subj=$(openssl x509 -in "$1" -noout -subject -nameopt RFC2253 2>/dev/null) \
    || { echo "cannot read the current issuing certificate $1" >&2; exit 1; }
  if [[ ",${subj#subject=}," == *",CN=$ISSUING_CN,"* ]]; then
    echo "--issuing-cn \"$ISSUING_CN\" is already the name of an existing issuing CA: choose a new one (nothing was created)" >&2
    exit 1
  fi
}
# Signs $W/issuing.crt with the root in $ROOT_KEY/$ROOT_CRT and checks the new CA.
sign_issuing() {
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$W/issuing.key" 2>/dev/null
  openssl req -new -key "$W/issuing.key" -subj "/O=$ORG/CN=$ISSUING_CN" -out "$W/issuing.csr"
  openssl x509 -req -in "$W/issuing.csr" -CA "$ROOT_CRT" -CAkey "$ROOT_KEY" -sha384 -days "$ISSUING_DAYS" \
    -set_serial "0x$(openssl rand -hex 16)" -extfile "$W/issuing.ext" -out "$W/issuing.crt" 2>/dev/null
  # Validation (also in the real run, before anything is stored).
  openssl verify -x509_strict -purpose any -CAfile "$ROOT_CRT" "$W/issuing.crt" >/dev/null
  h_iss_key=$(pub pkey "$W/issuing.key") || { echo "issuing key unreadable" >&2; exit 1; }
  h_iss_crt=$(pubc "$W/issuing.crt") || { echo "issuing cert unreadable" >&2; exit 1; }
  check_pair issuing "$h_iss_key" "$h_iss_crt"
  openssl x509 -in "$W/issuing.crt" -noout -text | grep -q 'pathlen:0' || { echo "issuing cert lacks pathlen:0" >&2; exit 1; }
  echo "chain ok: issuing verified against root"
}

today=$(date +%F)
store() {  # key file note
  local id
  id=$(bws secret create "--note=$3 Wi-Fi portal CA, created $today." -- "mazeid/$1" "$(cat "$2")" "$P" 2>/dev/null \
    | python3 -c "import json,sys; print(json.load(sys.stdin)['id'])") || { echo "FAILED to store mazeid/$1" >&2; exit 1; }
  bws secret get "$id" 2>/dev/null | python3 -c "
import hashlib, json, sys
want = hashlib.sha256(open(sys.argv[1], 'rb').read().strip()).hexdigest()
got = hashlib.sha256(json.load(sys.stdin)['value'].encode().strip()).hexdigest()
sys.exit(0 if want == got else 1)" "$2" || { echo "VERIFY FAILED mazeid/$1 id=$id" >&2; exit 1; }
  echo "ok mazeid/$1 $id"
}

# ---- rotation: a new issuing CA under the existing root -------------------------------------------
if [[ $rotate -eq 1 ]]; then
  n=2
  if [[ -n $root_key_file ]]; then
    ROOT_KEY=$root_key_file ROOT_CRT=$root_cert_file
  else
    # The root comes from Bitwarden into $W (mode 700, removed on exit): through files, never argv.
    bw_token
    info=$(bws secret list "$P" 2>/dev/null | python3 -c '
import json, re, sys
items = {s["key"]: s["id"] for s in json.load(sys.stdin)}
rk, rc = items.get("mazeid/ROOT_KEY"), items.get("mazeid/ROOT_CERT")
if not rk or not rc:
    sys.exit("mazeid/ROOT_KEY or ROOT_CERT not found in the project")
nums = [1]
certs = []
for k, i in items.items():
    m = re.fullmatch(r"mazeid/ISSUING_(?:KEY|CERT)_(\d+)", k)
    if m:
        nums.append(int(m.group(1)))
    if k == "mazeid/ISSUING_CERT" or re.fullmatch(r"mazeid/ISSUING_CERT_\d+", k):
        certs.append(i)
print(rk, rc, max(nums) + 1, *certs)') || { echo "cannot list the Bitwarden project (nothing was created)" >&2; exit 1; }
    read -r rk_id rc_id n cert_ids <<<"$info"
    fetch() {  # secret-id outfile
      bws secret get "$1" 2>/dev/null | python3 -c 'import json, sys; sys.stdout.write(json.load(sys.stdin)["value"])' > "$2" \
        || { echo "cannot read secret $1" >&2; exit 1; }
      printf '\n' >> "$2"
    }
    ROOT_KEY=$W/root.key ROOT_CRT=$W/root.crt
    fetch "$rk_id" "$ROOT_KEY"
    fetch "$rc_id" "$ROOT_CRT"
    i=0
    for cid in $cert_ids; do   # the existing issuing certificates (public): the new CN must differ
      i=$((i + 1)); fetch "$cid" "$W/current-$i.crt"; refuse_same_cn "$W/current-$i.crt"
    done
  fi
  [[ -z $current_cert_file ]] || refuse_same_cn "$current_cert_file"
  # The root must be a usable CA with enough life left for the new issuing CA.
  openssl verify -CAfile "$ROOT_CRT" "$ROOT_CRT" >/dev/null 2>&1 || { echo "root certificate is not a valid self-signed CA" >&2; exit 1; }
  openssl x509 -in "$ROOT_CRT" -noout -text | grep -q 'CA:TRUE' || { echo "root certificate is not a CA" >&2; exit 1; }
  openssl x509 -in "$ROOT_CRT" -noout -checkend $((ISSUING_DAYS * 86400)) >/dev/null \
    || { echo "root CA ends before the new issuing CA would: stop" >&2; exit 1; }
  h_root_key=$(pub pkey "$ROOT_KEY") || { echo "root key unreadable" >&2; exit 1; }
  h_root_crt=$(pubc "$ROOT_CRT") || { echo "root cert unreadable" >&2; exit 1; }
  check_pair root "$h_root_key" "$h_root_crt"
  sign_issuing
  show "issuing (new)" "$W/issuing.crt"
  if [[ $dry -eq 1 ]]; then
    if [[ -n $out ]]; then
      mkdir -p "$out"
      cp "$W/issuing.key" "$out/issuing-$n.key"; cp "$W/issuing.crt" "$out/issuing-$n.crt"
    fi
    echo "dry-run: would store the new pair as mazeid/ISSUING_KEY_<n> and ISSUING_CERT_<n>, n = next free number computed at run time (2 if none exist); nothing stored in Bitwarden"
    exit 0
  fi
  if [[ -n $out ]]; then
    mkdir -p "$out"
    chmod 700 "$out"
    for f in key crt; do
      cp "$W/issuing.$f" "$out/issuing-$n.$f"
      chmod 600 "$out/issuing-$n.$f"
    done
    echo "written to $out: issuing-$n.key issuing-$n.crt (nothing stored in Bitwarden)"
    echo "next: store them in your secret store and delete them here"
    exit 0
  fi
  store "ISSUING_KEY_$n" "$W/issuing.key" "Issuing CA $n private key (ECDSA P-256), used by the portal."
  store "ISSUING_CERT_$n" "$W/issuing.crt" "Issuing CA $n certificate (3y, pathlen:0)."
  unset BWS_ACCESS_TOKEN
  echo "next: add the new issuing certificate to FreeRADIUS' ca-chain, then switch the portal (see docs/install.md)"
  exit 0
fi

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$W/root.key" 2>/dev/null
openssl req -new -key "$W/root.key" -subj "/O=$ORG/CN=$ROOT_CN" -out "$W/root.csr"
openssl x509 -req -in "$W/root.csr" -signkey "$W/root.key" -sha384 -days "$ROOT_DAYS" \
  -set_serial "0x$(openssl rand -hex 16)" -extfile "$W/root.ext" -out "$W/root.crt" 2>/dev/null
ROOT_KEY=$W/root.key ROOT_CRT=$W/root.crt
sign_issuing
h_root_key=$(pub pkey "$W/root.key") || { echo "root key unreadable" >&2; exit 1; }
h_root_crt=$(pubc "$W/root.crt") || { echo "root cert unreadable" >&2; exit 1; }
check_pair root "$h_root_key" "$h_root_crt"

show "root" "$W/root.crt"
show "issuing" "$W/issuing.crt"

if [[ $dry -eq 1 ]]; then
  if [[ -n $out ]]; then
    mkdir -p "$out"
    cp "$W/root.key" "$out/root.key"; cp "$W/root.crt" "$out/root.crt"
    cp "$W/issuing.key" "$out/issuing.key"; cp "$W/issuing.crt" "$out/issuing.crt"
  fi
  echo "dry-run: nothing stored in Bitwarden"
  exit 0
fi

if [[ -n $out ]]; then
  mkdir -p "$out"
  chmod 700 "$out"
  for f in root.key root.crt issuing.key issuing.crt; do
    cp "$W/$f" "$out/$f"
    chmod 600 "$out/$f"
  done
  echo "written to $out: root.key root.crt issuing.key issuing.crt (nothing stored in Bitwarden)"
  echo "next: store them in your secret store, delete them here, keep root.key offline"
  exit 0
fi

store ROOT_KEY "$W/root.key" "Root CA private key (ECDSA P-384): only to sign a new issuing CA."
store ROOT_CERT "$W/root.crt" "Root CA certificate (10y)."
store ISSUING_KEY "$W/issuing.key" "Issuing CA private key (ECDSA P-256), used by the portal."
store ISSUING_CERT "$W/issuing.crt" "Issuing CA certificate (3y, pathlen:0)."
unset BWS_ACCESS_TOKEN
