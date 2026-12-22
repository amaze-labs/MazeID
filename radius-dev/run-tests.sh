#!/usr/bin/env bash
# EAP-TLS tests: FreeRADIUS 3.2.10 + throwaway CAs + stub portal + eapol_test, all in local Docker.
# Everything generated lives in radius-dev/.work/ (gitignored) and is removed on exit (KEEP=1 keeps it).
set -uo pipefail
cd "$(dirname "$0")"
export WORK_DIR="$PWD/.work"
AP_SECRET=spike-ap-secret
DC="docker compose"
# PROD=<your raddb dir>: test those exact files (compose.prod.yaml), plus the TTLS password path.
if [ -n "${PROD:-}" ]; then export PROD; DC="docker compose -f compose.yaml -f compose.prod.yaml"; fi
PASS=0; FAIL=0

cleanup() { $DC down -v --remove-orphans >/dev/null 2>&1; [ "${KEEP:-0}" = 1 ] || rm -rf "$WORK_DIR"; }
trap cleanup EXIT

rm -rf "$WORK_DIR"; mkdir -p "$WORK_DIR/out"; chmod 777 "$WORK_DIR" "$WORK_DIR/out"
$DC build eapol >/dev/null 2>&1 || { echo "build failed"; exit 2; }

echo "== generating throwaway CAs and certificates"
$DC run --rm --no-deps -T --entrypoint bash -v "$PWD/gen-certs.sh:/gen-certs.sh:ro" eapol /gen-certs.sh || exit 2
GOOD=$(openssl x509 -in "$WORK_DIR/clients/good.pem" -noout -serial | cut -d= -f2 | tr A-Z a-z)
UNKNOWN=$(openssl x509 -in "$WORK_DIR/clients/unknown.pem" -noout -serial | cut -d= -f2 | tr A-Z a-z)
echo "{\"$GOOD\": \"100\"}" > "$WORK_DIR/allow.json"; chmod 666 "$WORK_DIR/allow.json"
: > "$WORK_DIR/stub.log"; chmod 666 "$WORK_DIR/stub.log"

if [ -n "${PROD:-}" ]; then
  echo "== files from $PROD (rest -> stub, proxy -> fakeak)"
  mkdir -p "$WORK_DIR/prod"
  sed 's#connect_uri = "http://[^"]*"#connect_uri = "http://stub:8080"#' "$PROD/rest" > "$WORK_DIR/prod/rest"
  sed 's#ipaddr = [^ ]*#ipaddr = fakeak#' "$PROD/proxy.conf" > "$WORK_DIR/prod/proxy.conf"
  grep -q 'connect_uri = "http://stub:8080"' "$WORK_DIR/prod/rest" && grep -q 'ipaddr = fakeak' "$WORK_DIR/prod/proxy.conf" || { echo "address rewrite failed"; exit 2; }
  chmod 644 "$WORK_DIR/prod/"*
fi
echo "== starting stub portal + FreeRADIUS (radiusd -X)"
$DC up -d --quiet-pull stub freeradius eapol $([ -n "${PROD:-}" ] && echo fakeak) >/dev/null 2>&1 || exit 2
for i in $(seq 1 40); do $DC logs freeradius 2>&1 | grep -q "Ready to process requests" && break; sleep 0.5; done
$DC logs freeradius 2>&1 | grep -q "Ready to process requests" || { $DC logs freeradius | tail -40; echo "radiusd did not start"; exit 2; }
RADIUS_IP=$($DC exec -T eapol getent hosts freeradius | awk '{print $1}')

# eapol_test config for a client certificate; $3 = outer identity
write_conf() { # name cert outer-identity
  cat > "$WORK_DIR/$1.conf" <<CONF
network={
  ssid="spike"
  key_mgmt=WPA-EAP
  eap=TLS
  identity="$3"
  ca_cert="/work/server-ca/root.pem"
  client_cert="/work/clients/$2.pem"
  private_key="/work/clients/$2.key"
}
CONF
}

# run_case <name> <cert> <outer-identity> <expect SUCCESS|FAILURE>   sets ELAPSED_MS, OUT, STUBCALLS, REJECTCALLS
run_case() {
  local name=$1 cert=$2 ident=$3 expect=$4
  [ "$cert" = "-" ] || write_conf "$name" "$cert" "$ident"   # "-": conf already written by the caller
  local log0; log0=$($DC logs freeradius 2>&1 | wc -l)
  local s0 r0; s0=$(grep -c '"path": "/radius/authorize"' "$WORK_DIR/stub.log"); r0=$(grep -c '"path": "/radius/reject"' "$WORK_DIR/stub.log")
  OUT=$($DC exec -T eapol bash -c '
    s=$EPOCHREALTIME
    eapol_test -c /work/'"$name"'.conf -a '"$RADIUS_IP"' -p 1812 -s '"$AP_SECRET"' -t 10 \
      -M 02:aa:bb:cc:dd:01 -N 30:s:AA-BB-CC-00-11-22:spike -N 32:s:spike-ap -N 4:x:0a0a4601 2>&1
    e=$EPOCHREALTIME
    echo "ELAPSED_MS=$(( (${e/./} - ${s/./}) / 1000 ))"')
  ELAPSED_MS=$(echo "$OUT" | sed -n 's/^ELAPSED_MS=//p')
  # STUBCALLS = /radius/authorize calls, REJECTCALLS = /radius/reject calls during this case (the stub logs both)
  STUBCALLS=$(( $(grep -c '"path": "/radius/authorize"' "$WORK_DIR/stub.log") - s0 ))
  REJECTCALLS=$(( $(grep -c '"path": "/radius/reject"' "$WORK_DIR/stub.log") - r0 ))
  $DC logs freeradius 2>&1 | tail -n +$((log0 + 1)) > "$WORK_DIR/out/$name.radiusd.log"
  echo "$OUT" > "$WORK_DIR/out/$name.eapol.log"
  local got; got=$(echo "$OUT" | grep -Eo '^(SUCCESS|FAILURE)$' | tail -1)
  [ "$got" = "$expect" ]
}

report() { # name ok? extra
  if [ "$2" = 0 ]; then PASS=$((PASS+1)); echo "PASS  $1  ($3)"; else FAIL=$((FAIL+1)); echo "FAIL  $1  ($3)"; echo "----- eapol_test"; tail -30 "$WORK_DIR/out/$1.eapol.log"; echo "----- radiusd"; tail -60 "$WORK_DIR/out/$1.radiusd.log"; fi
}

# ---- good
run_case good good "$(echo 11111111-1111-4111-8111-111111111111)" SUCCESS; ok=$?
echo "$OUT" | grep -q "MPPE keys OK: 1" || ok=1
# VLAN as received by the AP (eapol_test dump of the Access-Accept): Tunnel-Type 13 (VLAN), Medium 6 (802), Group-Id "100"
ACCEPT=$(echo "$OUT" | awk '/code=2 \(Access-Accept\)/{f=1} f')
[ "$(echo "$ACCEPT" | awk '/Attribute 64 \(Tunnel-Type\)/{getline; print $2}')" = 0000000d ] || ok=1
[ "$(echo "$ACCEPT" | awk '/Attribute 65 \(Tunnel-Medium-Type\)/{getline; print $2}')" = 00000006 ] || ok=1
[ "$(echo "$ACCEPT" | awk '/Attribute 81 \(Tunnel-Private-Group-Id\)/{getline; print $2}')" = 313030 ] || ok=1   # "100"
[ "$STUBCALLS" = 1 ] || ok=1
# Class of the accept (hex of the octets), kept for the acct_class_echo case
CLASS_HEX=$(echo "$ACCEPT" | awk '/Attribute 25 \(Class\)/{getline; print $2}' | head -1)
[ "$CLASS_HEX" = "$(printf %s mazeid:stubtoken | od -An -tx1 | tr -d ' \n')" ] || ok=1
report good $ok "${ELAPSED_MS} ms first join, stub calls=$STUBCALLS"

# ---- optional body fields (overlay rest only; PROD files may not send them): tls_version, tls_cipher, cert_issuer
# non-empty, started_at in the portal's format and within 60 s, server = $RADIUS_INSTANCE (empty when unset).
if [ -z "${PROD:-}" ]; then
  OPT=$(tail -1 "$WORK_DIR/stub.log")
  EXPECT_SERVER=${RADIUS_INSTANCE-spike-radius-1}
  echo "$OPT" | python3 -c '
import json, sys
o = json.loads(sys.stdin.read())["optional"]
want_server = sys.argv[1]
bad = [k for k in ("tls_version", "tls_cipher", "cert_issuer") if not (isinstance(o.get(k), str) and o[k].strip())]
if o.get("server") != want_server: bad.append("server=%r (want %r)" % (o.get("server"), want_server))
if not o.get("started_at_ok"): bad.append("started_at=%r" % o.get("started_at"))
print("optional fields: " + json.dumps(o))
sys.exit(1 if bad else 0)' "$EXPECT_SERVER"; ok=$?
  report optional_fields $ok "server=${EXPECT_SERVER:-<unset>}, see the line above"
fi
cp "$WORK_DIR/out/good.radiusd.log" "$WORK_DIR/out/first_join.radiusd.log"
run_case good_second good 11111111-1111-4111-8111-111111111111 SUCCESS; ok=$?
report good_second $ok "${ELAPSED_MS} ms second join (new process, new handshake), stub calls=$STUBCALLS"

# ---- foreign CA: private-CA-only ca_file must reject; portal must not even be asked
run_case foreign_ca foreign 33333333-3333-4333-8333-333333333333 FAILURE; ok=$?
[ "$STUBCALLS" = 0 ] || ok=1
report foreign_ca $ok "${ELAPSED_MS} ms, stub calls=$STUBCALLS (must be 0)"

# ---- client cert from the "public" CA that signed the server cert (LE stand-in): also rejected
run_case public_ca_client publicca 44444444-4444-4444-8444-444444444444 FAILURE; ok=$?
[ "$STUBCALLS" = 0 ] || ok=1
# the stand-in public root really sits in the container's system trust store (hash-named file)
$DC exec -T freeradius sh -c 'ls /etc/ssl/certs/'"$(cat "$WORK_DIR/server-ca/hash")"'.0 >/dev/null' || ok=1
grep -q "unable to get local issuer certificate\|self-signed certificate in certificate chain" "$WORK_DIR/out/public_ca_client.radiusd.log" || ok=1
report public_ca_client $ok "${ELAPSED_MS} ms, stub calls=$STUBCALLS (must be 0; root is in the container /etc/ssl/certs)"

# ---- private-CA cert, serverAuth-only EKU: radiusd must not accept it for a client
run_case wrong_eku noeku 55555555-5555-4555-8555-555555555555 FAILURE; ok=$?
report wrong_eku $ok "${ELAPSED_MS} ms, stub calls=$STUBCALLS (informational)"

# ---- client distrusts the server certificate (stale/foreign profile): the CLIENT aborts the handshake, valid client cert
cat > "$WORK_DIR/client_distrusts_server.conf" <<CONF
network={
  ssid="spike"
  key_mgmt=WPA-EAP
  eap=TLS
  identity="11111111-1111-4111-8111-111111111111"
  ca_cert="/work/clients/distrust-ca.pem"
  client_cert="/work/clients/good.pem"
  private_key="/work/clients/good.key"
}
CONF
run_case client_distrusts_server - 11111111-1111-4111-8111-111111111111 FAILURE; ok=$?
[ "$STUBCALLS" = 0 ] || ok=1
[ "$REJECTCALLS" = 1 ] || ok=1
grep -q "unknown CA" "$WORK_DIR/out/client_distrusts_server.radiusd.log" || ok=1
# the reject hook body: failure text, no certificate (the client aborted before sending one)
python3 - "$WORK_DIR/stub.log" <<'PY' || ok=1
import json, sys
body = json.loads(json.loads([l for l in open(sys.argv[1]) if '"/radius/reject"' in l][-1])["body"])
bad = []
if "unknown CA" not in body.get("failure", ""): bad.append("failure=%r" % body.get("failure"))
if body.get("cert_serial"): bad.append("cert_serial=%r" % body.get("cert_serial"))
if body.get("user_name") != "11111111-1111-4111-8111-111111111111": bad.append("user_name=%r" % body.get("user_name"))
if body.get("nas_id") != "spike-ap" or body.get("mac") != "02-AA-BB-CC-DD-01": bad.append("nas_id/mac=%r/%r" % (body.get("nas_id"), body.get("mac")))
print("reject body: " + json.dumps(body))
sys.exit(1 if bad else 0)
PY
report client_distrusts_server $ok "${ELAPSED_MS} ms, authorize calls=$STUBCALLS (must be 0), reject calls=$REJECTCALLS (must be 1)"

# ---- valid chain but serial not known to the portal
run_case unknown_serial unknown 22222222-2222-4222-8222-222222222222 FAILURE; ok=$?
[ "$STUBCALLS" = 1 ] || ok=1
[ "$REJECTCALLS" = 1 ] || ok=1   # the real portal dedupes this one (it decided the reject itself); the stub just counts
report unknown_serial $ok "${ELAPSED_MS} ms, authorize calls=$STUBCALLS (must be 1: portal said 403), reject calls=$REJECTCALLS (must be 1)"

# ---- revoked rejoin
run_case revoked_before good 11111111-1111-4111-8111-111111111111 SUCCESS; ok=$?
echo '{}' > "$WORK_DIR/allow.json"
run_case revoked_rejoin good 11111111-1111-4111-8111-111111111111 FAILURE; ok2=$?
[ "$STUBCALLS" = 1 ] || ok2=1   # the rejoin must have reached the portal (403), not been stopped earlier
grep -q "Status : 403" "$WORK_DIR/out/revoked_rejoin.radiusd.log" || ok2=1
report revoked_rejoin $((ok|ok2)) "joined, serial removed from allow-list, rejoin rejected in ${ELAPSED_MS} ms, stub calls=$STUBCALLS"
echo "{\"$GOOD\": \"100\"}" > "$WORK_DIR/allow.json"

# ---- outer identity spoof: allowed cert, outer identity = somebody else -> still SUCCESS (serial decides)
run_case spoof_allowed good "victim@example.test" SUCCESS; ok=$?
report outer_identity_spoof_allowed_cert $ok "${ELAPSED_MS} ms"
# ---- unknown cert whose outer identity is the allowed device's CN -> FAILURE
run_case spoof_unknown unknown 11111111-1111-4111-8111-111111111111 FAILURE; ok=$?
report outer_identity_spoof_unknown_cert $ok "${ELAPSED_MS} ms (outer identity = allowed device CN, cert unknown)"

# ---- inner EAP-TLS inside TTLS must not be a way around the portal check
# (a) private-CA cert the portal does not know (== revoked), (b) the allowed one too: the tunnel never accepts inner TLS
for c in unknown good; do
  cat > "$WORK_DIR/inner_tls_$c.conf" <<CONF
network={
  ssid="spike"
  key_mgmt=WPA-EAP
  eap=TTLS
  identity="inner-$c"
  anonymous_identity="anonymous"
  ca_cert="/work/server-ca/root.pem"
  phase2="autheap=TLS"
  ca_cert2="/work/server-ca/root.pem"
  client_cert2="/work/clients/$c.pem"
  private_key2="/work/clients/$c.key"
}
CONF
  run_case inner_tls_$c - inner-$c FAILURE; ok=$?
  [ "$STUBCALLS" = 0 ] || ok=1
  grep -q "if (&EAP-Message)  -> TRUE" "$WORK_DIR/out/inner_tls_$c.radiusd.log" || ok=1
  report inner_tls_in_ttls_$c $ok "${ELAPSED_MS} ms, stub calls=$STUBCALLS, inner-tunnel rejected the inner EAP-Message"
done


# ---- accounting: AP -> FreeRADIUS (1813) -> portal. radclient plays the AP; always answered, portal call best effort.
# acct <status> <session-id> [extra attributes...]  -> sets ACCT_OUT, ACCT_MS
acct() {
  local status=$1 sid=$2; shift 2
  local attrs
  attrs="Acct-Status-Type = $status, Acct-Session-Id = \"$sid\", Acct-Multi-Session-Id = \"multi-$sid\", User-Name = \"11111111-1111-4111-8111-111111111111\", Calling-Station-Id = \"02-AA-BB-CC-DD-01\", Called-Station-Id = \"AA-BB-CC-00-11-22:spike\", NAS-IP-Address = 10.20.70.1, NAS-Identifier = \"spike-ap\", Framed-IP-Address = 10.20.100.23, Acct-Input-Octets = 1234, Acct-Output-Octets = 5678, Acct-Input-Gigawords = 1, Acct-Output-Gigawords = 2, Acct-Session-Time = 42, Event-Timestamp = 1790000000"
  for a in "$@"; do attrs="$attrs, $a"; done
  ACCT_OUT=$($DC exec -T eapol bash -c '
    s=$EPOCHREALTIME
    echo '"'$attrs'"' | radclient -x -t 3 -r 1 '"$RADIUS_IP"':1813 acct '"$AP_SECRET"' 2>&1
    e=$EPOCHREALTIME
    echo "ELAPSED_MS=$(( (${e/./} - ${s/./}) / 1000 ))"')
  ACCT_MS=$(echo "$ACCT_OUT" | sed -n 's/^ELAPSED_MS=//p')
}
acct_calls() { grep -c '"path": "/radius/accounting"' "$WORK_DIR/stub.log"; }
acct_body() { # n-th (from the end, 1 = last) accounting body as JSON
  grep '"path": "/radius/accounting"' "$WORK_DIR/stub.log" | tail -n "$1" | head -1 | python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["body"])'
}

# acct_start_interim_stop: 3 packets -> 3 portal calls, each answered with an Accounting-Response
c0=$(acct_calls); ok=0
acct Start sess-1; echo "$ACCT_OUT" | grep -q "Received Accounting-Response" || ok=1
acct Interim-Update sess-1; echo "$ACCT_OUT" | grep -q "Received Accounting-Response" || ok=1
acct Stop sess-1 "Acct-Terminate-Cause = User-Request"; echo "$ACCT_OUT" | grep -q "Received Accounting-Response" || ok=1
[ $(( $(acct_calls) - c0 )) = 3 ] || ok=1
BODY=$(acct_body 1)
echo "$BODY" | python3 -c '
import json, sys
b = json.loads(sys.stdin.read())
want = {"status": "Stop", "session_id": "sess-1", "multi_session_id": "multi-sess-1", "mac": "02-AA-BB-CC-DD-01",
        "called_station": "AA-BB-CC-00-11-22:spike", "nas_ip": "10.20.70.1", "nas_id": "spike-ap", "framed_ip": "10.20.100.23",
        "user_name": "11111111-1111-4111-8111-111111111111", "input_octets": "1234", "output_octets": "5678",
        "input_gigawords": "1", "output_gigawords": "2", "terminate_cause": "User-Request", "event_time": "1790000000",
        "site": ""}
bad = ["%s=%r" % (k, b.get(k)) for k, v in want.items() if b.get(k) != v]
keys = {"status","session_id","multi_session_id","mac","called_station","nas_ip","nas_id","framed_ip","class","user_name","session_time","input_octets","output_octets","input_gigawords","output_gigawords","terminate_cause","event_time","interim_interval","site","server"}
if set(b) != keys: bad.append("keys=%r" % sorted(set(b) ^ keys))
print("stop body: " + json.dumps(b))
if bad: print("bad: " + ", ".join(bad))
sys.exit(1 if bad else 0)' || ok=1
report acct_start_interim_stop $ok "3 packets -> $(( $(acct_calls) - c0 )) portal calls (must be 3), all answered; last ${ACCT_MS} ms"

# acct_class_echo: Start carrying the Class the portal put in the Access-Accept -> the portal body has it back
c0=$(acct_calls)
acct Start sess-2 "Class = 0x$CLASS_HEX" "Acct-Interim-Interval = 300"
BODY=$(acct_body 1)
echo "$BODY" | python3 -c '
import json, sys
b = json.loads(sys.stdin.read()); print("class sent to the portal: %r, interim_interval=%r" % (b["class"], b["interim_interval"]))
sys.exit(0 if b["class"] in ("mazeid:stubtoken", "0x" + sys.argv[1]) else 1)' "$CLASS_HEX"; ok=$?
[ $(( $(acct_calls) - c0 )) = 1 ] || ok=1
report acct_class_echo $ok "Class rendered as: $(echo "$BODY" | python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["class"])')"

# ---- portal down (container stopped: connection refused / name gone)
$DC stop stub >/dev/null
run_case portal_down good 11111111-1111-4111-8111-111111111111 FAILURE; ok=$?
[ "${ELAPSED_MS:-99999}" -lt 2000 ] || ok=1
report portal_down $ok "${ELAPSED_MS} ms (must be < 2000)"
# accounting while the portal is down: still an Accounting-Response, fast
acct Start sess-down; ok=0
echo "$ACCT_OUT" | grep -q "Received Accounting-Response" || ok=1
[ "${ACCT_MS:-99999}" -lt 1000 ] || ok=1
report acct_portal_down $ok "${ACCT_MS} ms to the Accounting-Response (must be < 1000)"
$DC start stub >/dev/null; sleep 1

# ---- portal hung (accepts TCP, never answers): rest timeout = 1.0 s must fail closed
$DC pause stub >/dev/null
run_case portal_hung good 11111111-1111-4111-8111-111111111111 FAILURE; ok=$?
[ "${ELAPSED_MS:-99999}" -lt 2000 ] || ok=1
report portal_hung $ok "${ELAPSED_MS} ms (must be < 2000)"
$DC unpause stub >/dev/null; sleep 1

# ---- sanity: portal back, good cert joins again
run_case recovered good 11111111-1111-4111-8111-111111111111 SUCCESS; ok=$?
report recovered $ok "${ELAPSED_MS} ms"

# ---- PROD only: the TTLS password path (proxy to the authentik stand-in, cache_wifi) must keep working,
# including while the portal is down (it never takes part in TTLS).
if [ -n "${PROD:-}" ]; then
  ttls_conf() { # name password
    cat > "$WORK_DIR/$1.conf" <<CONF
network={
  ssid="spike"
  key_mgmt=WPA-EAP
  eap=TTLS
  identity="wifi-test"
  anonymous_identity="anonymous"
  password="$2"
  ca_cert="/work/server-ca/root.pem"
  phase2="auth=PAP"
}
CONF
  }
  vlan_of() { echo "$OUT" | awk '/code=2 \(Access-Accept\)/{f=1} f' | awk '/Attribute 81 \(Tunnel-Private-Group-Id\)/{getline; print $2}' | head -1; }
  $DC stop stub >/dev/null
  ttls_conf ttls_portal_down test-password
  run_case ttls_portal_down - x SUCCESS; ok=$?
  [ "$(vlan_of)" = 3830 ] || ok=1   # "80"
  grep -q "Proxying request to home server" "$WORK_DIR/out/ttls_portal_down.radiusd.log" || ok=1
  report ttls_password_portal_down_uncached $ok "${ELAPSED_MS} ms, proxied to authentik stand-in, VLAN $(vlan_of)"
  run_case ttls_portal_down - x SUCCESS; ok=$?
  [ "$(vlan_of)" = 3830 ] || ok=1
  grep -q "Proxying request to home server" "$WORK_DIR/out/ttls_portal_down.radiusd.log" && ok=1   # must be a cache hit
  report ttls_password_cached $ok "${ELAPSED_MS} ms, answered from cache_wifi, VLAN $(vlan_of)"
  ttls_conf ttls_wrong wrong-password
  run_case ttls_wrong - x FAILURE; ok=$?
  report ttls_wrong_password $ok "${ELAPSED_MS} ms"
  $DC start stub >/dev/null; sleep 1
  run_case recovered_after_ttls good 11111111-1111-4111-8111-111111111111 SUCCESS; ok=$?
  report eap_tls_after_ttls $ok "${ELAPSED_MS} ms"
fi

echo "== evidence: first join, radiusd -X lines for rest in post-auth"
grep -nE "post-auth|rest|TLS-Client-Cert|Tunnel-Private|EAP-Type|Sent Access-Accept|Sent Access-Reject" "$WORK_DIR/out/first_join.radiusd.log" | head -60
[ -n "${SAVE_OUT:-}" ] && { mkdir -p "$SAVE_OUT"; cp "$WORK_DIR"/out/* "$SAVE_OUT"/; }
echo "== summary: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
