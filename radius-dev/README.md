# radius-dev: EAP-TLS test harness (FreeRADIUS 3.2.10-alpine, throwaway CA, local Docker)

Tests the FreeRADIUS side of the portal on its own: a stub stands in for the portal, everything runs in local Docker.

```
./run-tests.sh        # needs Docker and python3 on the host; ~1 min; generates all CAs/certs into .work/ (gitignored) and deletes them
KEEP=1 SAVE_OUT=/some/dir ./run-tests.sh   # keep .work, copy per-case eapol_test + radiusd -X logs out
```

Files: `compose.yaml` (stub portal, FreeRADIUS with `-X`, eapol_test), `eapol_test.Dockerfile` (wpa_supplicant 2.11,
`CONFIG_EAPOL_TEST=y`), `gen-certs.sh` (throwaway CAs), `stub_portal.py` (portal contract),
`raddb-overlay/` (the FreeRADIUS snippets to copy into your server: `eap` tls + `tls-config tls-client`,
`mods-enabled/rest`, `default` post-auth).

## Use in your own FreeRADIUS

For another installation, apply these overlay pieces to a stock FreeRADIUS 3.2 (details and reasons in
`docs/install.md` §4 and in the findings below):

- `eap`: a `tls-config tls-client` whose `ca_file` is **only** the private CA (issuing + root), with the **public**
  server certificate of `WIFI_RADIUS_SERVER_NAME`, resumption off; `tls { tls = tls-client }`.
- `mods-enabled/rest`: post-auth POST to `<portal>/radius/authorize`, `timeout = 1.0`, pool `start = 0, min = 0`.
- `default`: `updated = return` under `eap` in authorize; in post-auth, for `EAP-Type == TLS`, the
  `X-Radius-Secret` header from `$ENV{PORTAL_RADIUS_SECRET}`, `rest`, and reject without
  `reply:Tunnel-Private-Group-Id` (fail closed).
- `mods-enabled/rest_reject` (optional): second `rest` instance posting handshake failures to `/radius/reject` from
  `Post-Auth-Type REJECT` (`rest_reject { fail = 1 invalid = 1 reject = 1 ok = return }` then `ok`, so its result never
  changes the reject; it parses and runs on 3.2.10, see `portal_down`/`portal_hung` logs: `[rest_reject] = fail`, still
  `Sent Access-Reject`). `portal_hung` now takes ~1.5 s (1.0 s authorize timeout + 0.5 s reject hook).
- `inner-tunnel`: reject any inner `EAP-Message`, never call `eap` (closes the inner EAP-TLS bypass).

Then test your real files: `PROD=<your raddb dir> ./run-tests.sh` (see `compose.prod.yaml`).

## Result: all 19 cases pass (the original 14, plus `optional_fields`, `client_distrusts_server` and the accounting cases below); the reject hook (`rest_reject`) is exercised by `client_distrusts_server` and `unknown_serial`

| Case | Expected | Result | Server-side time | Why it ended that way (radiusd -X) |
|---|---|---|---|---|
| good | SUCCESS, VLAN 100, MPPE keys | PASS (`MPPE keys OK: 1`, reply `Tunnel-Private-Group-Id = "100"`, 1 stub call) | 12 ms (first join) | rest 200 in post-auth |
| good_second (new process, new handshake) | SUCCESS | PASS | 12 ms | same |
| foreign_ca | FAILURE, stub not called | PASS, stub calls = 0 | ~1.01 s (reject delay) | `OpenSSL says error 20 : unable to get local issuer certificate` |
| public_ca_client (cert from the stand-in public CA whose root is installed in the container's /etc/ssl/certs) | FAILURE, stub not called | PASS, stub calls = 0 | ~1.01 s | `error 19 : self-signed certificate in certificate chain` |
| wrong_eku (private CA, serverAuth-only EKU; extra) | FAILURE | PASS, stub calls = 0 | ~1.01 s | `error 26 : unsuitable certificate purpose` |
| client_distrusts_server (client given a CA bundle without the server's CA, valid client cert, identity = its CN) | FAILURE, stub not called | PASS, authorize calls = 0, reject calls = 1 (body has `failure` with `unknown CA`, empty `cert_*`) | ~1.01 s | the client aborts: `eap_tls: (TLS) TLS - Alert read:fatal:unknown CA`; no client certificate was ever received, so `TLS-Client-Cert-*` do not exist at reject |
| unknown_serial | FAILURE | PASS, authorize calls = 1, reject calls = 1 (the real portal dedupes it) | ~1.01 s | rest `Status : 403`, `[rest] = invalid` |
| revoked_rejoin | SUCCESS, then FAILURE after allow-list removal | PASS | join 12 ms, rejoin ~1.01 s | second join: stub called, 403 |
| outer_identity_spoof (allowed cert, outer id `victim@example.test`) | SUCCESS | PASS | 9 ms | serial drives the decision |
| outer_identity_spoof (unknown cert, outer id = allowed device's CN) | FAILURE | PASS | ~1.01 s | 403 on the cert's serial |
| inner_tls_in_ttls (TTLS outer, inner `autheap=TLS`, unknown cert, and the allowed cert) | FAILURE, stub not called | PASS x2, stub calls = 0 | ~1.01 s | inner-tunnel `if (&EAP-Message) -> TRUE`, reject; closes the revocation bypass |
| portal_down (stub stopped, name does not resolve) | FAILURE < 2 s | PASS | ~1.02 s | `rest: ERROR: Request failed: 28 - Timeout was reached`, `[rest] = fail` |
| portal_hung (stub paused: TCP accepted, no answer) | FAILURE < 2 s | PASS | ~1.5 s | same, after `timeout = 1.0`, plus the 0.5 s reject hook (`rest_reject`, same failure) |
| recovered (stub back) | SUCCESS | PASS | 11 ms | |
| optional_fields (body of the `good` join) | `tls_version`, `tls_cipher`, `cert_issuer` non-empty, `server` = `$RADIUS_INSTANCE`, `started_at` within 60 s in the portal's format | PASS (`TLS 1.2`, `ECDHE-ECDSA-AES256-GCM-SHA384`, `/CN=Spike private-ca issuing`, `<epoch>.<usec>`; also with `RADIUS_INSTANCE=` unset) | | see `docs/install.md` §4 for the attribute sources |

Timings are wall clock of the whole `eapol_test` process (EAP handshake incl. 4 round trips, Docker bridge, stub on
the same host). Accept path: **12 ms first join, 12 ms second join**. Every Reject is about 1.01 s because
FreeRADIUS holds rejects for `reject_delay` (default 1 s, `Delaying response for 0.99 seconds` in the log); a
portal timeout (1.0 s) lands in the same window rather than adding to it. An AP waits ~3 s, so this is inside budget.

### Accounting (`acct_*` cases, `radclient` plays the access point on UDP 1813)

| Case | Expected | Result |
|---|---|---|
| acct_start_interim_stop | Start, Interim-Update, Stop: 3 portal calls, each answered with an Accounting-Response, body has the 20 keys | PASS |
| acct_class_echo | Start carrying the `Class` of the `good` Access-Accept: the portal body `class` is that value | PASS: FreeRADIUS renders the octets attribute as `0x6d617a6569643a73747562746f6b656e` (hex of `mazeid:stubtoken`); the portal accepts the hex form |
| acct_portal_down | portal stopped: Accounting-Response still arrives in < 1 s | PASS (~0.5 s, the rest timeout) |

`Event-Timestamp` is sent as an integer epoch with `%{integer:Event-Timestamp}`. The `accounting` section ends `ok`
whatever `rest` returns.

### radiusd -X proof that rest runs in post-auth (case `good`, first join)

```
(3) eap_tls:   TLS-Client-Cert-Serial = "0a1b2c3d4e5f60718293a4b5c6d7e8f1"
(3) eap_tls:   TLS-Client-Cert-Common-Name = "11111111-1111-4111-8111-111111111111"
(4) # Executing section post-auth from file /opt/etc/raddb/sites-enabled/default
(4)   post-auth {
(4)     if (&EAP-Type == TLS)  -> TRUE
(4)       &REST-HTTP-Header := "X-Radius-Secret: spike-portal-secret"
(4) rest: Sending HTTP POST to "http://stub:8080/radius/authorize"
(4) rest:    --> {"serial": "0a1b2c3d4e5f60718293a4b5c6d7e8f1", "cn": "11111111-1111-4111-8111-111111111111", "mac": "02-AA-BB-CC-DD-01", "called_station": "AA-BB-CC-00-11-22:spike", "nas_ip": "10.0.70.1"}
(4) rest:   Status : 200 (OK)
(4) rest: Tunnel-Type = VLAN
(4) rest: Tunnel-Medium-Type = IEEE-802
(4) rest: Tunnel-Private-Group-Id = "100"
(4)       [rest] = updated
(4) Sent Access-Accept Id 4 ...
(4)   MS-MPPE-Recv-Key = <<< secret >>>
(4)   Tunnel-Private-Group-Id = "100"
```

Rejected by the portal (`unknown_serial`): `rest: Status : 403 (Forbidden)`, `rest: ERROR: {"reason": "unknown_serial"}`,
`[rest] = invalid`, `post-auth = invalid`, `Using Post-Auth-Type Reject`. Portal down: `[rest] = fail`, same reject path.

### Attributes available in `Post-Auth-Type REJECT` (captured by a temporary `update request` expanding them; fixture `backend/tests/data/radiusd_failures.txt`)

`User-Name` is always the outer identity. `Module-Failure-Message` is a multi-valued list; the first value names the cause.

| Case | First `Module-Failure-Message` | `TLS-Client-Cert-Serial` / `-Common-Name` |
|---|---|---|
| client_distrusts_server | `eap_tls: (TLS) TLS - Alert read:fatal:unknown CA` (also `...tlsv1 alert unknown ca`, 5 values) | absent |
| foreign_ca | `eap_tls: (TLS) OpenSSL says error 20 : unable to get local issuer certificate` | present |
| public_ca_client | `eap_tls: (TLS) OpenSSL says error 19 : self-signed certificate in certificate chain` | absent |
| wrong_eku | `eap_tls: (TLS) OpenSSL says error 26 : unsuitable certificate purpose` | present |
| portal_down | `rest: Request failed: 28 - Timeout was reached` (then `rest: Server returned no data`) | present |
| unknown_serial | `rest: Server returned:` then `rest: {"reason": "unknown_serial"}` | present |

The `session-state:` copies of the cert attributes are empty at reject. A client-side rejection (distrust) can only be
recognised from `Module-Failure-Message` (`unknown CA` alert read) plus the absence of the cert serial.

## Findings (read before copying)

1. **`sites-available/default` needs `updated = return` under `eap { ok = return }`.** With the final `reject`, every
   on-going EAP packet (Nak, TLS handshake) returns `updated` and hits `reject`: the join fails at the second packet.
   It is the stock setting, but check that your file still has it. The TTLS path goes through the same code, so test
   TTLS with a real device after changing it.
2. **rest pool must be `start = 0, min = 0`.** With `start = 1` radiusd refuses to start when the portal is not
   reachable at boot (`Instantiation failed for module "rest"`): a portal outage plus a FreeRADIUS restart would kill
   the TTLS backup path too.
3. **Resumption is disabled** (`cache { enable = no }` in `tls-client`), so each join does a full handshake and the post-auth
   lookup runs every time; `good_second` and `revoked_rejoin` are new handshakes. I could **not** exercise a real
   resumption attempt: `eapol_test -r` did not re-authenticate in this build, and each process starts a new session.
   If resumption is ever enabled it needs its own test.
4. **Fail closed by construction.** `rest` returns `invalid` on 403 and `fail` on timeout or 5xx, both of which abort
   post-auth into `Post-Auth-Type REJECT`. The extra `if (!&reply:Tunnel-Private-Group-Id) { reject }` also rejects a
   200 without a VLAN. The portal must send all three `reply:Tunnel-*` fields as plain strings (rlm_rest accepts them),
   plus `reply:Session-Timeout = "3600"` (hourly re-auth so a revoked but still
   associated device drops within an hour). The stub returns it too.
5. EAP-TLS clients first get a TTLS request (`default_eap_type = ttls`) and answer with a Nak
   (`eap: Found compatible type in NAK - EAP-Type = TLS`): one extra round trip. Measured join is still 12 ms.
6. The shared secret header is set per request via `&control:REST-HTTP-Header` (consumed by the call). `radiusd -X`
   prints it in clear: never run `-X` against the real secret.
7. `tls-client` uses `tls_max_version = "1.2"` like `tls-common` (eapol_test offers 1.3 and negotiates 1.2). TLS 1.3 for
   EAP-TLS was not tested.
8. Reply `User-Name` becomes the certificate CN; `TLS-Client-Cert-Serial` is already lower-case hex without colons or `0x`
   (the test serials start with a zero nibble on purpose); the rest data still applies `%{tolower:...}`.
9. The `ttls` block and `tls-common` are kept but the TTLS/PAP path (proxy, `cache_wifi`) is not exercised here.
   The overlay **does** override `inner-tunnel` (`raddb-overlay/inner-tunnel`): it adds the inner `EAP-Message` guard
   from point 10, which your inner-tunnel must keep.
10. **Inner-tunnel bypass.** The shared `eap` module has `tls` enabled, so an inner EAP-TLS inside TTLS could skip the
    outer post-auth portal check. `raddb-overlay/inner-tunnel` never calls `eap` and rejects any inner `EAP-Message`;
    Keep that guard in your inner-tunnel (tested by `inner_tls_in_ttls_*`). Not tested: the
    same attack with the guard removed (no control run).
