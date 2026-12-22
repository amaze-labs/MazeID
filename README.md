# MazeID

**A self-hosted Wi-Fi access portal: one certificate per device instead of one password for everyone.**

![The Authentications page, light theme: success rate, portal response time and distinct devices in the last 24 hours, a warning about a spike of rejections, and a bar chart of accepted and rejected sign-ins per hour](docs/images/authentications.png)

Every member of a household or small organization gets a per-device certificate (EAP-TLS), issued after an authentik
login and revocable at any time. FreeRADIUS asks the portal on every join whether a device's certificate is still
valid and which VLAN to assign.

## What it does

- **One certificate per device** — people add their own phones and computers after logging in; losing one means
  revoking that one, and nobody else changes anything.
- **Guided installation** — a profile for iPhone, iPad and Mac, a script for Windows and Linux, step-by-step values
  for Android, and a link to install on another device.
- **VLANs and limits from authentik** — groups decide who gets in, on which network and with how many devices; the
  portal only reads them.
- **Every attempt explained** — accepted or rejected, on which access point, by which RADIUS server and why.
- **Who is connected now** — state, access point and IP of each device, from RADIUS accounting and, optionally, from
  a TP-Link Omada or UniFi controller.
- **Several sites** — each with its own access point networks, in one portal.
- **Checks its own setup** — the Configuration page tests every piece of the installation and says how to fix what
  is wrong.
- **Warns in time** — e-mails before a certificate expires, a security page, Prometheus metrics.
- **Password backup** — an optional second path (EAP-TTLS/PAP) for devices that cannot use a certificate.

| | |
|:---:|:---:|
| ![My devices: active devices, next expiry, and a card per device with its connection and certificate](docs/images/my-devices.png) | ![A new certificate: download it, import it with the password shown once, add the network with the listed values](docs/images/certificate-ready.png) |
| **My devices**: each person manages their own | **A new device**: the steps for its system, in two minutes |
| ![All devices: counters and a table with owner, status, VLAN, last connection and expiry](docs/images/all-devices.png) | ![A rejected attempt, step by step: access point, FreeRADIUS, and the portal's decision with the reason](docs/images/attempt.png) |
| **All devices**: owner, state, connection, expiry | **An attempt**: every step, and the reason for a refusal |
| ![Configuration: 14 checks with their result, and how to configure the one that fails](docs/images/configuration.png) | ![Security, dark theme: certificates used by two devices at once, unknown certificates, and the state of the system](docs/images/security-dark.png) |
| **Configuration**: what is wrong and how to fix it | **Security**: what deserves a look (dark theme) |

## Before you start

- **[authentik](https://goauthentik.io) is required** as identity provider: login and the sync of users and groups
  use it. Other OIDC providers are not supported.
- The portal is one piece of the setup. **FreeRADIUS** and **access points with a WPA2/WPA3-Enterprise SSID** are
  set up separately; the guide explains what to change in each.

One installation serves one network. Everything that differs between installations is configuration (`WIFI_*`
environment variables) — no code changes, no fork. The interface ships in English and Italian.

## How it works

```
 device ──EAP-TLS──▶ access point ──RADIUS──▶ FreeRADIUS ──POST /radius/authorize──▶ portal ──▶ Postgres
                                                 │ trusts the private CA               │
 browser ──HTTPS──▶ reverse proxy ──▶ portal ────┘ (client certs only)                 └─ authentik + AP controller
```

- Device certificates are signed by a private two-level CA that **only** FreeRADIUS trusts, and only for client
  certificates. No CA is installed on any device.
- The RADIUS server presents a **public** certificate for its own name, which devices validate against their system
  trust store — so a device never trusts a private root to authenticate the network.
- Access, device limits and the VLAN each device lands on come from authentik groups, which the portal only reads.

## Install

**[docs/install.md](docs/install.md)** is the full guide: requirements, the private CA, the authentik objects, the
FreeRADIUS changes, the settings (annotated in [docs/example.env](docs/example.env)) and the start with docker compose.
Access points (Omada, UniFi and others): [docs/access-points.md](docs/access-points.md).

Quick start, on a Linux host with Docker, once you have authentik and a public certificate:

```sh
git clone https://github.com/amaze-labs/mazeid && cd mazeid
scripts/create-wifi-ca.sh --org "Example" --out ./wifi-ca     # the private CA (guide §2)
cp docs/example.env .env && chmod 600 .env                    # fill it in (guide §3 and §5)
# guide §6, steps 2-5: move wifi-ca/root.key offline, add ./signer, give both directories to uid 10001
docker compose up -d --build
curl http://127.0.0.1:8000/readyz
```

## Development

The tests need Docker (or any Postgres 17) and [uv](https://docs.astral.sh/uv/). They empty the database they use
and refuse one that does not look throwaway (port 55439 on localhost, or a database name containing `test`):

```sh
docker run -d --name mazeid-test-pg -e POSTGRES_USER=wifi -e POSTGRES_PASSWORD=wifi \
    -p 127.0.0.1:55439:5432 postgres:17-alpine
cd backend
uv sync --frozen
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest
```

Another database: set `WIFI_DATABASE_URL`. A persistent database for running the portal while developing is in
`compose.dev.yaml` (`docker compose -f compose.dev.yaml up -d`). The FreeRADIUS side has its own harness in
[radius-dev/](radius-dev/README.md).

Every push to `main` that passes the checks is a release: the pull request title, a
[Conventional Commit](https://www.conventionalcommits.org), decides its number (`feat:` minor, `!` major, anything
else patch), and the image is published as `ghcr.io/amaze-labs/mazeid:<version>` and `latest`, for amd64 and arm64.
The screenshots above come from sample data: [how to retake them](backend/tests/visual/README.md).

## License

[GNU Affero General Public License v3.0](LICENSE) (`AGPL-3.0-only`). The bundled Geist fonts are licensed under the
[SIL Open Font License 1.1](backend/mazeid/web/static/fonts/OFL.txt).
