# Installing the Wi-Fi portal

The portal gives every member of a household (or small organization) a per-device Wi-Fi certificate (EAP-TLS),
issued after an authentik login, revocable at any time. FreeRADIUS asks the portal on every join whether the
certificate is still valid and which VLAN to assign. Optionally a password (EAP-TTLS/PAP) backup path keeps working
next to it.

One installation serves one network. Everything that differs between installations is configuration (`WIFI_*`
environment variables): no code changes, no fork.

```
 device ──EAP-TLS──▶ access point ──RADIUS──▶ FreeRADIUS 3.2 ──POST /radius/authorize──▶ portal ──▶ Postgres
                                                  │ trusts the private CA                   │
                                                  │ (client certs only)                     ├─ authentik (OIDC login +
 browser ──HTTPS──▶ reverse proxy ──▶ portal ─────┘                                         │   read-only API sync)
                                                                                            └─ Omada or UniFi (optional, IPs)
```

## 1. Requirements

- **authentik** (any recent version) as identity provider: OIDC login and a read-only API token. Other identity
  providers are not supported.
- **FreeRADIUS 3.2** (tested with `freeradius/freeradius-server:3.2.10-alpine`) reachable by the access points, and able
  to reach the portal over HTTP(S) on a private network.
- **A public TLS certificate for the RADIUS server name** (`WIFI_RADIUS_SERVER_NAME`, e.g. `radius.example.org`), for
  example from Let's Encrypt via DNS-01. Devices validate the RADIUS server against their own system trust store and
  that name: no CA is ever installed on a device.
- **A public TLS certificate to sign Apple profiles** (`WIFI_PROFILE_SIGNER_*`): the portal's own HTTPS certificate is
  the natural choice. Leaf first, then its chain, in one PEM.
- **Postgres** (developed and tested with 17).
- **The portal image**, built from this repository's `Dockerfile` (`docker build -t mazeid .`). It runs
  `alembic upgrade head` and then uvicorn on port 8000; it needs a writable `/tmp` (profile signing).
- **A reverse proxy with HTTPS** in front of the portal (Traefik, Caddy, nginx...). It must **not** expose
  `/radius/*` to the internet: only FreeRADIUS calls it, on the private network.
- Optional: **Prometheus** (or VictoriaMetrics) scraping `GET /metrics` on port 8000. The endpoint has no
  authentication: **do not expose /metrics publicly**. Exclude it from the reverse proxy and let only the monitoring
  network reach it (in Kubernetes, a NetworkPolicy that admits only the monitoring namespace). It exports counters
  (RADIUS answers by result, reason and `site`, and latency, sync cycles, expiry e-mails, install links, device events), gauges read from the
  database at each scrape (devices by state, expiring and stale devices, users, sync age, pending links, recent
  rejects; `mazeid_metrics_db_up` is 0 when the database could not be read within 2 s) and the expiry of the
  CA and profile signer certificates. The `site` label of `mazeid_radius_requests_total` is a configured site name (`unknown` for errors before a site is resolved); reject reasons include `site_not_allowed` and `profile_outdated`, error reasons `unknown_site` and `site_mismatch`. No label carries a serial, MAC, username, device name or IP. Build the image
  with `--build-arg APP_VERSION=$(git describe --tags --always)` to see the version in `mazeid_build_info`.
- **WPA2/WPA3-Enterprise SSID** on the access points, with the FreeRADIUS server as RADIUS server and dynamic VLAN
  assignment enabled. Step by step for TP-Link Omada and Ubiquiti UniFi (and notes for other systems):
  **[access-points.md](access-points.md)**.
- Optional: a **TP-Link Omada** controller (Open API) or a **Ubiquiti UniFi** console (Network Integration API,
  not tested on real hardware) for the current IP of each device on the admin page, and an **SMTP** relay for expiry
  e-mails.

## 2. The private CA

The portal signs device certificates with a private two-level CA (root P-384, issuing P-256, `pathlen:0`). Only
FreeRADIUS trusts it, and only for client certificates.

```sh
# Bitwarden Secrets Manager (bws CLI, token in $BWS_ACCESS_TOKEN):
scripts/create-wifi-ca.sh --org "Example" --root-cn "Example Wi-Fi Root CA" \
    --issuing-cn "Example Wi-Fi Issuing CA 1" --bitwarden-project <project-id>
# Any other secret store: four PEM files in a new directory (mode 700, files 600)
scripts/create-wifi-ca.sh --org "Example" --root-cn "Example Wi-Fi Root CA" \
    --issuing-cn "Example Wi-Fi Issuing CA 1" --out ./wifi-ca
# Try first without storing anything:
scripts/create-wifi-ca.sh --dry-run --org "Example" ...
```

- With Bitwarden, run the script only on a computer nobody else logs in to: the `bws` command takes each value as an
  argument, which other local users may see in the process list.
- The portal mounts `issuing.crt`, `issuing.key` and `root.crt` (`WIFI_ISSUING_*`, `WIFI_ROOT_CERT_PATH`). With
  Bitwarden and `compose.yaml`, write these three to `./wifi-ca` first (§6, step 2).
- FreeRADIUS gets `issuing.crt` + `root.crt` concatenated as its client CA file.
- Keep `root.key` offline: it is only needed to sign the next issuing CA. It must never be in the directory the
  portal mounts (§6, step 2).
- Issuing CA rotation (every ~2-3 years) is manual: see "Rotating the issuing CA" below. The admin page
  **Certificate authority** (`/admin/ca`) shows every certificate, the days left and the dated steps.

### Rotating the issuing CA

The issuing CA signs every device certificate and ends after 3 years; a certificate never outlasts it. Rotate
**365 days before it ends** (the page `/admin/ca` shows the date and turns to *Check* below 365 days and *Alarm*
below 180), so every device has a full year to renew. The portal never runs the script: you do. The steps are the
same as the ones on the page.

0. **Before rotating**, the portal must have run at least once on this version with `WIFI_EXTRA_ISSUING_CERT_PATHS`
   empty: at startup it records the active issuing CA on every existing device, so the old CA's devices can be
   counted later (a device without a recorded issuer shows as *Unknown issuer*).
1. **Create the new issuing CA.** `--issuing-cn` is required and must be a new name (the script refuses one that an
   existing issuing CA already has; with `--out` pass `--current-issuing-cert-file` for the same check). It is signed by the existing root and stored under new names; nothing is
   overwritten. The new number is the next free one (`ISSUING_KEY_2` / `ISSUING_CERT_2` the first time).

   ```sh
   # Bitwarden: reads mazeid/ROOT_KEY and ROOT_CERT into a private temp directory (removed on exit)
   scripts/create-wifi-ca.sh --rotate-issuing --issuing-cn "Example Wi-Fi Issuing CA 2" --org "Example" \
       --bitwarden-project <project-id>
   # Any other secret store: the root from files, the new pair written to an empty directory
   scripts/create-wifi-ca.sh --rotate-issuing --issuing-cn "Example Wi-Fi Issuing CA 2" --org "Example" \
       --root-key-file ./root.key --root-cert-file ./root.crt --current-issuing-cert-file ./issuing.crt --out ./wifi-ca-2   # issuing-2.key / issuing-2.crt
   # Try first without storing anything (needs the root files):
   scripts/create-wifi-ca.sh --rotate-issuing --dry-run --root-key-file ... --root-cert-file ... ...
   ```

2. **Add the new issuing CA to FreeRADIUS first**: append the new issuing certificate to the client CA file
   (`ca-chain`: old issuing + new issuing + root), reload FreeRADIUS. Both CAs are now trusted.
3. **Switch the portal**: mount the new pair as `WIFI_ISSUING_CERT_PATH` / `WIFI_ISSUING_KEY_PATH` and put the
   **old issuing certificate** (public part only, never its key) in `WIFI_EXTRA_ISSUING_CERT_PATHS`
   (comma-separated). With `compose.yaml`: add the new pair to `./wifi-ca`, where the old certificate already is
   (§6, "Replacing a file"), change the three paths in `.env` and run `docker compose up -d` (a plain
   `docker compose restart` does not read `.env` again). New certificates come from the new CA; the old ones keep working. The page lists the
   old CA and counts the active devices still on it.
4. **Users renew** their devices from the portal before the old CA ends (the page shows the number still on it
   and the date). Renewing keeps the old certificate valid until the new one joins.
5. **After the old CA has ended**, remove its certificate from `ca-chain` and from
   `WIFI_EXTRA_ISSUING_CERT_PATHS`, and archive its Bitwarden secrets.

## 3. authentik objects

Create these in the authentik admin interface (names are examples).

1. **Groups**, one per kind of access, e.g. `wifi-admin`, `wifi-users`, `wifi-guest`. Their names go into
   `WIFI_ACCESS_GROUPS` (in VLAN priority order), `WIFI_ADMIN_GROUPS` and `WIFI_GUEST_GROUPS`.
2. **Group attributes** (Directory → Groups → edit → Attributes, YAML):

   ```yaml
   wifi_vlan: 100          # VLAN for members of this group (1-4094); WIFI_VLAN_ATTRIBUTE
   wifi_max_devices: 10    # optional cap; the highest of the user's Wi-Fi groups wins; WIFI_MAX_DEVICES_ATTRIBUTE
   ```

   A user attribute `wifi_max_devices` overrides the groups (`0` = no devices). A user in several Wi-Fi groups gets the
   VLAN of the first group in `WIFI_ACCESS_GROUPS` that has `wifi_vlan`. A user with no VLAN is refused by RADIUS
   (`no_vlan`) until an admin sets a per-device VLAN.
3. **OAuth2/OpenID provider** (Applications → Providers → Create → OAuth2/OpenID):
   - client type **confidential**; client id → `WIFI_OIDC_CLIENT_ID`, client secret → `WIFI_OIDC_CLIENT_SECRET`;
   - redirect URI (strict): `https://<WIFI_PUBLIC_URL host>/auth/callback`;
   - signing key: any (RS256);
   - scopes: the default `openid`, `email`, `profile` mappings. authentik's `profile` mapping includes the
     **`groups` claim**: keep it, the portal decides access from it at every login;
   - **Subject mode: "Based on the User's hashed ID"** (`hashed_user_id`). The API sync binds users by
     `uid == sub`, and authentik's `uid` is exactly that hashed id. Any other mode makes every sync treat the user
     as not found;
   - the issuer URL authentik shows (`https://auth.example.org/application/o/<slug>/`, trailing slash included) →
     `WIFI_OIDC_ISSUER`.
4. **Application** (Applications → Create) using that provider, launch URL = `WIFI_PUBLIC_URL`. **Bind the access
   groups** to it (Policy / Group / User Bindings → one binding per group in `WIFI_ACCESS_GROUPS`), so people outside
   them are stopped by authentik already; the portal checks the groups again anyway.
5. **Read-only service account** for the sync (Directory → Users → Create Service account, no expiry for the
   account). Give it only **view** permissions on users and groups (role with "Can view User" and "Can view Group",
   assigned to the service account; or the per-object equivalents).
6. **API token** for that account (Directory → Tokens and App passwords → Create): user = the service account,
   **intent "API"**, expiry as your policy allows. Its key → `WIFI_AUTHENTIK_TOKEN`, base URL → `WIFI_AUTHENTIK_URL`.
   An **app password token does not work** as an API Bearer token: create the token with intent "API". If the sync
   cannot read authentik, after 24 hours without a successful sync RADIUS refuses everyone (`stale_sync`).

Check: `curl -H "Authorization: Bearer $TOKEN" "$AUTHENTIK_URL/api/v3/core/users/?username=<someone>&include_groups=true"`
must return the user with `uid`, `groups_obj` and the group `attributes`.

## 4. FreeRADIUS changes

`radius-dev/` is a runnable harness (Docker, `./run-tests.sh`, ~1 minute) with the exact snippets in
`radius-dev/raddb-overlay/`; its README explains every finding. To check **your own** production files with the same
cases plus the password path, run it with `PROD=<your raddb dir> ./run-tests.sh` (`compose.prod.yaml`).

Changes to a stock FreeRADIUS 3.2 configuration:

1. **`mods-available/eap`: a separate `tls-config tls-client`** for EAP-TLS whose `ca_file` holds **only the private
   CA** (issuing + root). Never `ca_path = /etc/ssl/certs` there: a client certificate from any public CA would
   otherwise pass the TLS step. The server certificate (`certificate_file`/`private_key_file`) is the **public**
   certificate for `WIFI_RADIUS_SERVER_NAME`. Session resumption off (`cache { enable = no }`), so every join reaches
   post-auth. `tls { tls = tls-client }`; the TTLS backup keeps its own `tls-common`.
2. **`mods-enabled/rest`**: `connect_uri` = the portal on the private network, `post-auth` POSTs the JSON body of
   `raddb-overlay/mods-enabled/rest` to `/radius/authorize` with `timeout = 1.0`. Pool **`start = 0`, `min = 0`**:
   otherwise radiusd refuses to start while the portal is down (and takes the password path down with it).
3. **`sites-available/default`, post-auth**: for `EAP-Type == TLS`, set
   `&control:REST-HTTP-Header := "X-Radius-Secret: $ENV{PORTAL_RADIUS_SECRET}"`, call `rest`, and `reject` unless
   `&reply:Tunnel-Private-Group-Id` is set. This is **fail closed**: a 403 (revoked, unknown, no group...) is
   `invalid`, a timeout or 5xx is `fail`, both end in `Post-Auth-Type REJECT`. `PORTAL_RADIUS_SECRET` (FreeRADIUS
   environment) = `WIFI_RADIUS_SHARED_SECRET` (portal).
4. **`sites-available/default`, authorize**: `eap { ok = return  updated = return }`. Without `updated = return`
   every ongoing EAP packet falls into the final `reject`.
5. **`sites-available/inner-tunnel`: reject any inner `EAP-Message`** (`if (&EAP-Message) { reject }`) and never call
   `eap` there. The shared `eap` module has `tls` enabled, so an inner EAP-TLS inside TTLS would otherwise authenticate
   a private-CA certificate **without** the portal check: a revoked device would still join.
6. **Optional: `mods-enabled/rest_reject` and the `Post-Auth-Type REJECT` call.** Records handshake failures that
   FreeRADIUS decides before the portal is asked (a client that distrusts the server certificate, a certificate
   from the wrong CA, a bad EKU); without it the Authentications page shows only portal decisions. It is a second
   instance, `rest rest_reject { ... }`, same `connect_uri` and pool (`start = 0`, `min = 0`), whose `post-auth`
   POSTs to `/radius/reject` with `timeout = 0.5` (body in `raddb-overlay/mods-enabled/rest_reject`: `user_name`,
   `mac`, `called_station`, `nas_ip`, `nas_id`, `site`, `server`, `cert_serial`, `cert_cn`, `cert_issuer`, `failure`
   = `%{Module-Failure-Message}`, `started_at`; the certificate fields are empty when the client aborted before
   sending one). In `Post-Auth-Type REJECT`, before `attr_filter.access_reject`:

   ```
   if (&EAP-Type == TLS) {
       update control { &REST-HTTP-Header := "X-Radius-Secret: $ENV{PORTAL_RADIUS_SECRET}" }
       rest_reject { fail = 1  invalid = 1  reject = 1  ok = return }
       ok
   }
   ```

   Best effort: whatever the portal answers (or if it is down), the Access-Reject and its ~1 s `reject_delay` are
   unchanged; a down portal adds at most the 0.5 s timeout. The portal skips rejects it decided itself (it already
   has the attempt), so the 403 path is not recorded twice. Answers: 204, 401 (bad secret), 400 (bad body).
7. **Optional: accounting** (connected state; see `docs/access-points.md`, "Turn on accounting"). Add an `accounting`
   section to the same `rest` module, `uri = "${..connect_uri}/radius/accounting"`, `timeout = 0.5`, with the JSON body
   of `raddb-overlay/mods-enabled/rest` (`status`, `session_id`, `multi_session_id`, `mac`, `called_station`, `nas_ip`,
   `nas_id`, `framed_ip`, `class`, `user_name`, `session_time`, `input_octets`, `output_octets`, `input_gigawords`,
   `output_gigawords`, `terminate_cause`, `event_time` = `%{integer:Event-Timestamp}`, `interim_interval`, `site` = `""`,
   `server`; each value through `%{jsonquote:...}`). `Class` is an octets attribute, FreeRADIUS renders it as `0x`
   plus hex, the portal accepts that and plain `mazeid:...` text. In `sites-available/default` add a listener and
   the section:

   ```
   listen { type = acct  ipaddr = *  port = 1813 }
   accounting {
       update control { &REST-HTTP-Header := "X-Radius-Secret: $ENV{PORTAL_RADIUS_SECRET}" }
       rest { fail = 1  invalid = 1  ok = return }
       ok
   }
   ```

   The section always ends `ok`: the access point gets its Accounting-Response whether or not the portal answered
   (down portal: about 0.5 s, the call timeout). Answers: 204, 401 (bad secret), 400 (bad body). `clients.conf` and the
   shared secret are the same as for authentication. Harness cases: `acct_start_interim_stop`, `acct_class_echo`,
   `acct_portal_down`.
8. `clients.conf`: only the access points' subnet. Never run `radiusd -X` with the real secret (it prints the header).

The portal answers 200 with `reply:Tunnel-Type`, `reply:Tunnel-Medium-Type`, `reply:Tunnel-Private-Group-Id` and
`reply:Session-Timeout = 3600` (hourly re-authentication, so a revoked device that is still associated drops within
an hour). Any other answer must be a reject.

**Optional request fields.** The JSON body may also carry these fields. They are only recorded for the admin pages
(Autenticazioni, the attempt inspector, Configurazione), never used to decide; a body without them works exactly as
before, and a field of the wrong type is ignored, never a 400:

| Field | What | FreeRADIUS 3.2 source (verified on 3.2.10) |
|---|---|---|
| `server` | name of this FreeRADIUS instance (64 chars kept) | `$ENV{RADIUS_INSTANCE}`: an environment variable of the FreeRADIUS process, expanded when the configuration is read (empty when unset). Use letters, digits, `.`, `-`, `_` only |
| `tls_version` | TLS version of the EAP-TLS session, e.g. `TLS 1.2` | `%{session-state:TLS-Session-Version}` |
| `tls_cipher` | cipher suite of the session (OpenSSL name), e.g. `ECDHE-ECDSA-AES256-GCM-SHA384` | `%{session-state:TLS-Session-Cipher-Suite}` |
| `cert_issuer` | issuer of the client certificate, OpenSSL one-line form, e.g. `/CN=Example Wi-Fi Issuing CA 1` | `%{TLS-Client-Cert-Issuer}` |
| `started_at` | when FreeRADIUS received this Access-Request (the last packet of the EAP exchange, the one that reaches post-auth): epoch seconds, optional fraction, as a string or number; ignored when more than 60 s from the portal's clock | `%l.%M` (request time in seconds, then its microseconds zero-padded to 6 digits) |

`raddb-overlay/mods-enabled/rest` (radius-dev) carries all five. Its `data` is a **double-quoted** string (inner quotes
as `\"`): FreeRADIUS expands `$ENV{...}` only in double-quoted or bare values, never in single-quoted ones. Each value
is wrapped in `%{jsonquote:...}` as the required fields are. `TLS-Session-Version` and `TLS-Session-Cipher-Suite` are
set in the **session-state** list when the TLS handshake completes (FreeRADIUS 3.2 `src/main/tls.c`), so they need the
`session-state:` prefix; the certificate attributes are in the request list. `radius-dev/run-tests.sh` checks that
all five arrive (case `optional_fields`; `RADIUS_INSTANCE= ./run-tests.sh` checks the empty `server`).

With `server` set, Configurazione lists the instances seen in the last hour and Autenticazioni shows one row per instance; without it they show "not available".

## 5. Configuration

`docs/example.env` lists **every** setting with comments. The ones without a default are required in production:
the portal refuses to start and names all missing `WIFI_*` variables. In short:

| Setting | What |
|---|---|
| `WIFI_SSID`, `WIFI_RADIUS_SERVER_NAME` | network and server name pinned by every device bundle (the server name of the first profile version; later ones are set in **Admin → Profiles**) |
| `WIFI_BRAND_NAME`, `WIFI_ORG_NAME` | page titles and file names (default: SSID); "your <org> account" and Apple organization |
| `WIFI_PROFILE_ID_PREFIX` | Apple PayloadIdentifier prefix: choose once, a change makes iOS install a second profile |
| `WIFI_PASSWORD_PROFILE_UUIDS` | leave empty; only an installation whose Apple password profiles predate derived UUIDs sets `<profile UUID>,<Wi-Fi payload UUID>` of the installed profile |
| `WIFI_ACCESS_GROUPS`, `WIFI_ADMIN_GROUPS`, `WIFI_GUEST_GROUPS` | authentik groups (access order = VLAN priority) |
| `WIFI_VLAN_ATTRIBUTE`, `WIFI_MAX_DEVICES_ATTRIBUTE` | authentik attribute names (`wifi_vlan`, `wifi_max_devices`) |
| `WIFI_DEFAULT_MAX_DEVICES`, `WIFI_GUEST_MAX_DEVICES` | device caps when authentik sets none (10 / 3) |
| `WIFI_ADMIN_CERT_DAYS`, `WIFI_USER_CERT_DAYS` | certificate lifetime (365 / 0 = until the issuing CA ends) |
| `WIFI_WINDOWS_TRUSTED_ROOT_THUMBPRINTS` | roots Windows accepts for the RADIUS server (default ISRG X1/X2 = Let's Encrypt) |
| `WIFI_LANGUAGE` | Install default: `it`, `en` or `auto` (browser language, fallback English). A default saved in the portal overrides it; each person can pick their own on the Account page |
| `WIFI_TIMEZONE` | IANA name of the time zone of the dates and times shown, in pages and e-mails, and of the day boundaries in the statistics (default `Europe/Rome`); the portal refuses to start on an unknown name |
| `WIFI_ALLOWED_VLANS`, `WIFI_VLAN_LABELS` | per-device VLAN exceptions an admin may set, and their descriptions |
| `WIFI_RADIUS_SERVER_CERT_PATH` | optional: the RADIUS server's public certificate (PEM, leaf first, never the key), mounted read-only, so **Admin → Configurazione** can check its name, expiry and issuer |

The network security mode the device profiles use is not an environment setting: it is chosen in the portal
(**Admin → Profiles**, see §7).

## 6. Start it with docker compose

[`compose.yaml`](../compose.yaml), at the root of the repository, runs the portal and its Postgres: the portal is
read-only with a writable `/tmp`, listens on `127.0.0.1:8000` only, and mounts `./wifi-ca` and `./signer`. (The
development database is a separate file, `compose.dev.yaml`.) All commands below run at the root of a clone of this
repository.

1. **Settings.** `cp docs/example.env .env && chmod 600 .env`, then fill it in (§5). Uncomment `DB_PASSWORD`, set it
   (`openssl rand -hex 24`) and write the same password in `WIFI_DATABASE_URL`
   (`postgresql+asyncpg://wifi:<password>@db:5432/wifi`).
2. **Move the root key out.** `--out ./wifi-ca` (§2) left `root.key` next to the files the portal mounts. Move it to
   an offline place (an encrypted USB stick, a password manager), with a copy of `root.crt` and `issuing.crt`: you
   need them to rotate the issuing CA.

   ```sh
   cp wifi-ca/root.crt wifi-ca/issuing.crt /path/to/offline/
   mv wifi-ca/root.key /path/to/offline/
   ```

   **If the CA is in Bitwarden**, there is no `./wifi-ca` yet. Write the three files the portal needs, without the
   root key (nothing is printed):

   ```sh
   (umask 077; mkdir wifi-ca; bws secret list <project-id> | python3 -c '
   import json, sys
   files = {"ISSUING_KEY": "issuing.key", "ISSUING_CERT": "issuing.crt", "ROOT_CERT": "root.crt"}
   found = {s["key"]: s["value"] for s in json.load(sys.stdin)}
   for key, name in files.items():
       open("wifi-ca/" + name, "w").write(found["mazeid/" + key].strip() + "\n")
   ')
   ```
3. **FreeRADIUS client CA** (§4), taken now because after step 5 you need `sudo` to read `./wifi-ca`:
   `cat wifi-ca/issuing.crt wifi-ca/root.crt > ca-chain.pem`
4. **Profile signer** (public certificate, §1):

   ```sh
   mkdir signer
   cp /path/to/fullchain.pem signer/tls.crt    # leaf first, then its chain
   cp /path/to/privkey.pem signer/tls.key
   ```
5. **Permissions.** The portal runs as **uid 10001**, so on Linux it cannot open files that only your user can read.
   Give the two directories to that uid and keep the keys private (never make a key world-readable):

   ```sh
   chmod 700 wifi-ca signer
   chmod 600 wifi-ca/* signer/*
   sudo chown -R 10001:10001 wifi-ca signer
   ```

   Docker Desktop (macOS, Windows) does not need the `chown`; with rootless Docker or user-namespace remapping the
   host uid to use is the one that maps to 10001 in the container.
6. **Start and check.**

   ```sh
   docker compose up -d --build
   curl http://127.0.0.1:8000/healthz
   curl http://127.0.0.1:8000/readyz
   docker compose logs portal | grep ERROR    # nothing: every key and certificate file is readable
   ```

   A file the portal cannot read does not stop it (RADIUS decisions need none of them): it logs one `ERROR` with the
   setting, the path and the uid, and **Admin → Configurazione** shows it, while `/healthz` and `/readyz` stay `ok`.

**Replacing a file** later (a renewed signer certificate, a new issuing CA): the directories now belong to uid 10001,
so copy it in with `sudo install`, which sets owner and mode in one step, then recreate the portal:

```sh
sudo install -o 10001 -g 10001 -m 600 /path/to/fullchain.pem signer/tls.crt
sudo install -o 10001 -g 10001 -m 600 /path/to/privkey.pem signer/tls.key
docker compose up -d --force-recreate portal
```

Then put the HTTPS reverse proxy in front of port 8000 and connect FreeRADIUS (§4) on a network that reaches
`/radius/authorize`; neither `/radius/*` nor `/metrics` may be reachable from the internet.

With more than one replica, run the migrations once (e.g. an init job running `alembic upgrade head`) instead of in
every container's entrypoint racing each other; the background loop (sync, expiry e-mails, log pruning) is safe on
several replicas.

**Upgrading from 0011 or older** (before the Autenticazioni pages): each migration commits on its own, so a table lock
lasts only as long as that migration, and the two new indexes on `auth_events` (`ix_auth_events_at`,
`ix_auth_events_serial_at`) are built online with `CREATE INDEX CONCURRENTLY`. The running portal keeps answering
`/radius/authorize` while they build; on a large `auth_events` table the build takes a while (minutes for tens of
millions of rows) but blocks no join. If the upgrade stops half way, start it again: an index left invalid by an
interrupted build is dropped and rebuilt. A second migrator (another replica) polls an advisory lock every half
second, idle and outside any transaction (so it never holds up the first one's online index build), and then finds the
schema already at head; it gives up with a clear error after 30 minutes (`WIFI_MIGRATION_LOCK_WAIT_S`, seconds).

## 7. Optional parts

- **Profile settings** (**Admin → Profiles**): the network security mode, hidden network, MAC address policy and
  RADIUS server name written into every device profile.

  | Mode | Apple `EncryptionType` | Windows | Linux installer (NetworkManager) | Android form |
  |---|---|---|---|---|
  | WPA3 only (default) | `WPA3` | `WPA3ENT` | `pmf required` | WPA3-Enterprise |
  | WPA2/WPA3 | `WPA2` (joins WPA2 or WPA3) | `WPA2` | `pmf optional` | WPA/WPA2/WPA3-Enterprise |
  | WPA2 only | `WPA2` | `WPA2` | `pmf disable` | WPA/WPA2-Enterprise |

  The iwd file has no setting (iwd follows the network).

  | Setting | Apple | Windows | Linux installer | Android form |
  |---|---|---|---|---|
  | Hidden network | `HIDDEN_NETWORK` | `nonBroadcast` | `wifi.hidden` (iwd `Hidden=true`) | Hidden network: Yes |
  | Fixed MAC | `DisableAssociationMACRandomization` (real MAC, privacy warning; iOS 14+, macOS 15+) | MAC randomization off (WLAN profile v3) | `cloned-mac-address stable` (one per network) | Privacy: Use device MAC |

  Apple has no profile key for its "Fixed" private address, and on a manually installed profile the person can still
  change the MAC setting. For a hidden network: save it here, let the devices reinstall, and only then turn off SSID
  broadcast on the controllers.

  The **RADIUS server name** is the name every profile trusts (Apple `TLSTrustedServerNames`, Windows `ServerNames`,
  Linux `domain-suffix-match` / iwd `ServerDomainMask`, Android "Domain"). The first version uses
  `WIFI_RADIUS_SERVER_NAME` (migration 0019 writes its value into the existing versions); a change is a new version,
  so devices go to "to reinstall" like for the other settings. Order: first make every FreeRADIUS server present a
  certificate that covers **both** names (old and new: the old profiles keep working meanwhile), then save the new
  name here, let the devices reinstall, and only then drop the old name from the certificates. The confirmation says
  whether the certificate in `WIFI_RADIUS_SERVER_CERT_PATH` already covers the new name. With one name for every
  site, each site can run its own FreeRADIUS with its own certificate for that name (see
  [rollout-multisite.md](rollout-multisite.md)).

  Linux devices download a self-contained installer (`sh <brand>-linux.sh`, as a normal user): it stores the identity
  in `~/.config/<brand>/` (mode 600) and adds or replaces the NetworkManager connection; on iwd-only systems it
  writes the iwd files with sudo. Running a newer download updates the device. Every change creates a new profile version, and you pick a
  deadline (now, 7, 14 or 30 days). Devices installed with different settings are shown as "to reinstall"; their
  owners get an e-mail if SMTP is configured; after the deadline RADIUS refuses them (reason `profile_outdated`)
  until the owner renews the device from the portal. Going back to the previous settings makes those devices
  current again. Order: **change the settings here, let the devices reinstall, then change the controllers** — the other way
  round, devices drop off at once. The password backup profile (EAP-TTLS/PAP) has no device record: it is not
  versioned or refused; new downloads use the current mode.

- **IP column on the admin page**: `WIFI_IP_LOOKUP=omada` (TP-Link Omada Open API, viewer role) or `unifi`
  (Ubiquiti UniFi Network Integration API key, **not tested on real hardware**); unset = Omada when all `WIFI_OMADA_*`
  are set, else none. How to create the credentials: [access-points.md](access-points.md). Without a controller the
  column shows "—".
- **Several sites**: one portal can serve several Omada/UniFi installations. Sites are managed in the web UI under
  **Admin → Sites**: add a site, change its display name or access point subnets, make it the default, disable or enable it.
  A site name (lower-case letters, digits, dash, at most 32) cannot be changed after creation, and sites are never
  deleted, only disabled. Exactly one enabled site is the default, and the default and the last enabled site cannot be
  disabled. Every change is written to the audit log, and the other replicas apply it within about 10 seconds.
  **Admin → Users** is read-only: it shows each user's allowed sites and VLANs, which come only from the identity
  provider (see below).

  Which site serves a RADIUS request:
  1. If the request names a `site`, that site is used, and the NAS address must be in its subnets (if it has any).
  2. If it names none, the enabled site whose access point subnets contain the NAS-IP-Address (the AP) is used.
  3. If none matches, the default site is used only when the default has no subnets. Otherwise the request is
     rejected as `site_mismatch`.

  Access point subnets (`nas_subnets`, the RADIUS NAS addresses) may be left empty only while a single site is enabled. With two or more enabled sites every enabled
  site needs subnets, and the subnets of enabled sites must not overlap. A site that breaks this (for example after the
  import below) is marked "Needs attention" on the page. Set the subnets of the default **before** creating a second
  site.

  **First start and `WIFI_SITES_FILE`.** The sites live in the database. On the first start, when the database has no
  sites, they are imported once from `WIFI_SITES_FILE` (the first entry becomes the default), or, without the file,
  one site called `WIFI_DEFAULT_SITE` (default `default`) with no subnets is created. The import is lenient: it
  stores what the file says, even if it would not pass the form (a display name longer than 64 characters is cut).
  After that the file is no longer used for the site list, and editing it changes nothing there; a startup warning
  names each site whose display name or subnets in the file differ from the database. If set, the file is still read
  and validated at every start (for the IP lookups below), so it must stay in place and valid: a missing or broken
  file stops the startup.

  **IP lookup** (the admin IP column) is still configured outside the UI, and the pages do not show it. It is read at
  startup, so restart the portal to apply a change. It is keyed by site name: for a sites file, the `ip_lookup` block
  of each entry (the file must stay in place and valid); without a file, the single-site `WIFI_OMADA_*` / `WIFI_UNIFI_*`
  settings apply to the site called `WIFI_DEFAULT_SITE`. Secrets are never in the file, only the names of the
  environment variables that hold them (a missing variable disables that site's IP column and logs a warning):

  ```json
  [{"name": "site-a", "display": "Site A", "nas_subnets": ["10.0.70.0/24"],
    "ip_lookup": {"kind": "omada", "url": "https://omada.example.org", "omadac_id": "...", "site_id": "...",
                  "ca_cert_path": "/omada/site-a.crt",
                  "client_id_env": "WIFI_OMADA_SITE_A_CLIENT_ID",
                  "client_secret_env": "WIFI_OMADA_SITE_A_CLIENT_SECRET"}}]
  ```

  UniFi sites use `"kind": "unifi"`, `url`, optional `site_id` and `api_key_env`. See
  [access-points.md](access-points.md) for the controller side.

  **Rollout order**: sites first, identity-provider attributes after. With exactly one enabled site the sync ignores
  `wifi_sites` and `wifi_vlan_<site>` completely (every user gets all sites and no per-site VLAN), so setting them
  early locks nobody out, but they only take effect once a second site is enabled. Full steps:
  [rollout-multisite.md](rollout-multisite.md).
- **SMTP** (expiry e-mails): set `WIFI_SMTP_HOST` and `WIFI_SMTP_FROM` (plus port, STARTTLS, username, password).
  Owners with an e-mail address get one notice per threshold in `WIFI_EXPIRY_NOTICE_DAYS` and one after expiry.
  E-mails use the owner's own language, else the install default; with `auto` they are English (there is no browser to ask).

- **Configurazione** (**Admin → Configurazione**, always on): the portal checks its own installation and explains how
  to fix what is wrong: public URL, OIDC discovery, identity-provider sync and group VLANs, RADIUS requests with a
  wrong shared secret (the last 24 hours, rate-limited samples: at most one per source per minute), the FreeRADIUS
  instances seen (needs the optional `server` field), the RADIUS server certificate (needs
  `WIFI_RADIUS_SERVER_CERT_PATH`), the CA and signer expiry, the controller (access points and clients) and, with
  Omada, whether the SSID named `WIFI_SSID` uses the security mode of the profiles (read with GET requests only; the
  UniFi API does not expose it), SMTP and the default language, which an admin can change there. Each check has its
  own 3-second budget and results are kept for 2 minutes ("Check everything again" runs them now). No secret is
  shown: the shared secret appears only as its fingerprint, the first 12 hex characters of its SHA-256 in groups of
  four (`printf %s "$SECRET" | sha256sum | cut -c1-12 | sed 's/..../&·/g; s/·$//'` on the RADIUS server prints the
  same form). The bad-secret check groups attempts by source IP; the `server` name in the request body is only what
  the sender claims. With controllers defined only per site in `WIFI_SITES_FILE` (no `WIFI_OMADA_*` /
  `WIFI_UNIFI_*`), the controller and SSID checks show "checked per site" and this page does not query them: look
  at each site on the Sites page. Over plain `http://` the public URL check is only a warning in dev.
- **Install links** (always on, nothing to configure): "Send to another device" on the add-device page creates a
  one-time link instead of a certificate file, to share by e-mail, WhatsApp, Telegram or copy. The link carries no
  key: the certificate is created when the link is opened, after sign-in, by the same user (or an admin). Links
  expire after 24 h, at most 10 pending per user. The link (`/install?t=<token>`) is built from `WIFI_PUBLIC_URL`. The token
  is in the query string, never in the path, so access logs that record only the request path do not hold it; if
  your proxy logs query strings, exclude `/install`. Only its SHA-256 is stored in the database.
- **Download links**: a new certificate file is served from `/download/<token>/<file>`, and it contains the device's
  private key. The token is in the path, so **exclude `/download/` from your proxy's access logs**: whoever reads it
  there could fetch the file while the link is valid (10 minutes, 3 downloads). The portal's own log hides it.

### Rolling back

An older image ignores `replaced_by_id` and `grace_until`: after rolling back, a device that was renewed (the old
certificate still in its grace) stays valid next to its replacement. Revoke the superseded devices:

```sql
UPDATE devices SET revoked_at = now() WHERE replaced_by_id IS NOT NULL AND revoked_at IS NULL;
```

## 8. Secrets from Bitwarden on Kubernetes

With the Bitwarden Secrets Manager operator (`BitwardenSecret` resources), mind one trap: **a new mapping of a secret
that already existed in Bitwarden is not synced until some secret in the project changes**. The operator syncs on
changes it sees in Bitwarden, not on changes to your `BitwardenSecret` map. After adding a mapping, change any secret
in the project, then check that the Kubernetes Secret has the new key before rolling the
deployment.

Kubernetes mounts Secret files owned by root: give the portal pod `fsGroup: 10001` and the key volumes `defaultMode: 0440`, so uid 10001 can read them and nobody else can.

## 9. First start checklist

1. `/healthz` and `/readyz` answer `ok`; `/auth/dev-login` and `/api/docs` answer 404 (prod mode).
2. `https://<portal>/radius/authorize` and `https://<portal>/metrics` from the internet: 404 or blocked by the proxy.
3. Log in as a member of an access group: "My devices" opens. A user outside the groups sees "No access".
4. Admin page → Security: "Sync with authentik" is OK within a couple of minutes (otherwise check the token, §3.6).
5. Add one device per platform you use and join the network; the admin page shows "Last connected" and the VLAN.
6. Revoke a device: its next join is refused (at the latest after the hourly re-authentication). Do it once with a
   device that stays connected and see when it drops: some access points handle `Session-Timeout`, PMK caching or
   802.11r differently (see [access-points.md](access-points.md)).

Then keep an eye on:

- **The authentik sync.** Alert well before 24 hours without a successful one (`stale_sync`, §3.6), for example on
  `time() - mazeid_sync_oldest_success_timestamp_seconds` from `/metrics`. An expiring API token stops it.
- **Response headers**: have the reverse proxy set HSTS, `X-Content-Type-Options: nosniff` and
  `Content-Security-Policy: frame-ancestors 'none'` for the portal.
- **Updates**: with more than one replica, replace them one at a time so RADIUS always has a portal to ask.
- **The issuing CA**: renew it when **Admin → CA** says so (§2). Certificates are not shortened to its end date.
- **Windows profiles**: if the public CA of the RADIUS certificate changes its root, update
  `WIFI_WINDOWS_TRUSTED_ROOT_THUMBPRINTS` before the change reaches your certificate.
