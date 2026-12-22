# Access points and controllers

The portal needs only two things from the Wi-Fi equipment:

1. a **WPA2/WPA3-Enterprise SSID** that authenticates against your FreeRADIUS (§4 of `install.md`) and puts each
   client on the **VLAN the RADIUS reply assigns**;
2. optionally, a **read-only controller API** so the admin page can show each device's current IP.

The RADIUS reply for an accepted device always carries the RFC 2868 / RFC 3580 attributes `Tunnel-Type = VLAN` (13),
`Tunnel-Medium-Type = IEEE-802` (6), `Tunnel-Private-Group-Id = "<vlan>"`, plus `Session-Timeout = 3600`.

## Common to every vendor

- **RADIUS server**: the address FreeRADIUS listens on, **UDP 1812** (authentication; accounting on UDP 1813 is optional, see "Turn on accounting" below), and a
  long random shared secret (`openssl rand -base64 32`). The same secret goes into FreeRADIUS `clients.conf`.
- **`clients.conf`**: one `client` entry for the subnet the **access points** send RADIUS from (their management
  IPs, not the Wi-Fi clients' subnets), e.g. `ipaddr = 192.168.10.0/24`. Nothing else.
- **VLANs**: every VLAN the portal may assign (the `wifi_vlan` group attributes and `WIFI_ALLOWED_VLANS`) must exist on
  the gateway/router, be tagged on the switch ports towards the APs, and be known to the AP/controller. A VLAN that
  does not exist on the path silently leaves the client without network.
- **Message-Authenticator (Blast-RADIUS, CVE-2024-3596)**: FreeRADIUS 3.2.5 and later can require the
  Message-Authenticator attribute on every request from a client (`require_message_authenticator` in
  `clients.conf`). EAP requests carry it by definition (RFC 3579), so EAP-TLS and EAP-TTLS joins are not affected;
  once you have checked in `radiusd` logs that your APs send it, set `require_message_authenticator = yes` for the AP
  client. Keep RADIUS on a trusted management network either way.
- **WPA3 / PMF**: WPA3-Enterprise requires PMF (802.11w). What the device profiles ask for follows **Admin →
  Profiles** in the portal (see `install.md` §7): with the default "WPA3 only" the Windows profile uses `WPA3ENT` and
  the Linux commands set `pmf required`, so run the SSID as **WPA3-Enterprise or WPA2/WPA3 mixed with PMF "required"
  or at least "optional"**. Very old clients (Windows 10 before WPA3 support, old Android) may need the mixed mode:
  set it on the controllers and choose "WPA2/WPA3" in the portal. Change the portal first, let devices reinstall,
  then change the controllers.
- **Fast roaming (802.11r) and PMK caching** let a device roam without a full EAP exchange; the hourly
  `Session-Timeout` still forces a fresh check, but test revocation timing on your hardware if you enable them.

## Turn on accounting

Optional. Without it the portal knows when a device **joined** (every authentication reaches it) but not whether the
device is still connected, how long it stayed or how much it transferred; the connected state then comes from the
network controller (when one is linked), or is shown as unknown.

With accounting the access point reports each session to FreeRADIUS, which forwards it to the portal: the portal
shows a device as connected while its session is open, with the session time, traffic and the address it received.

1. **On the access point or controller**: in the same RADIUS profile, add an **accounting server**: the **same
   FreeRADIUS address**, **UDP port 1813**, the **same shared secret** as for authentication. Enable
   **interim updates** (periodic accounting updates) every **5 minutes** (300 s). The portal also sends
   `Acct-Interim-Interval = 300` in the Access-Accept (`WIFI_ACCT_INTERIM_S`), which most access points honour; set it on
   the access point too when the menu offers it.
2. **On FreeRADIUS**: the accounting listener and the `accounting` section that forwards to the portal, see
   `docs/install.md` section 4, step 7. The firewall between the access points and FreeRADIUS must allow **UDP 1813**
   next to 1812.
3. **On the portal**: accounting is on by default (`WIFI_ACCOUNTING`).

**NAS-Identifier must be unique per access point** (or left empty, then the portal tells them apart by the NAS IP
address). Access points that share one NAS-Identifier count as a single access point, and when one of them sends
Accounting-On (after a reboot) the portal closes the open sessions of all of them.

If the portal is down, FreeRADIUS still answers every accounting packet, so the access points keep working; the
sessions of that period are not recorded.

## TP-Link Omada (tested)

Menu names from Omada Controller / Network Application 5.x; they move between versions.

1. **RADIUS profile**: Settings → Profiles → RADIUS Profile → Create (Settings → Authentication on some versions). Authentication server = FreeRADIUS IP,
   port 1812, the shared secret. Tick **"Enable VLAN Assignment for Wireless Network"** (dynamic VLAN; see TP-Link's
   guide <https://www.tp-link.com/support/faq/3152/>).
2. **SSID**: Settings → Wireless Networks → Create (or edit). Security **WPA-Enterprise**, version WPA2/WPA3 (or
   WPA3), encryption AES, the RADIUS profile above. PMF as discussed above.
3. **VLANs**: create the networks (Settings → Wired Networks → LAN) for every VLAN the portal assigns, and make sure
   the switch ports to the APs carry them tagged.
4. **AP subnet for `clients.conf`**: the management network of the EAPs (where they get their IP).
5. **IP column (optional)**: Settings → Platform Integration → Open API → Add New App: mode **Client**
   (client credentials), role **Viewer**, access to your site. Copy client id and secret; the "Omada ID" (omadacId)
   and the site id are shown there and in the controller URL. Set `WIFI_OMADA_*` (see `example.env`) and leave
   `WIFI_IP_LOOKUP` unset or `omada`. The viewer role can read sites, devices and clients, including SSID settings,
   which may contain PSKs: the portal never logs response bodies.

## Ubiquiti UniFi (NOT tested on real hardware)

> **Not tested on real hardware.** The RADIUS steps follow Ubiquiti's help articles and common practice; the IP
> lookup was written and unit-tested only against Ubiquiti's published API document. Please report what differs.

1. **VLANs first**: Settings → Networks: one network per VLAN the portal assigns (VLAN ID set), carried to the APs.
2. **RADIUS profile**: Settings → Profiles → RADIUS → Create New. Authentication server = FreeRADIUS IP, port 1812,
   shared secret. Enable **"RADIUS Assigned VLAN"** for wireless networks (menu wording varies by version; Ubiquiti:
   <https://help.ui.com/hc/en-us/articles/360015268353>, <https://help.ui.com/hc/en-us/articles/29887064407319>).
   Accounting is optional (see "Turn on accounting" above).
3. **WiFi**: Settings → WiFi → Create New. Security protocol **WPA2 Enterprise**, **WPA3 Enterprise** or the
   WPA2/WPA3 mixed option, with the RADIUS profile above. PMF as discussed above.
4. **AP subnet for `clients.conf`**: the network the UniFi APs have their management IP on. If a UniFi gateway is
   configured as the RADIUS client instead, use its address.
5. **IP column (optional)**: uses the official **UniFi Network Integration API** with an API key.
   - Create the key in the UniFi Network application's **Integrations** section (Settings → Control Plane →
     Integrations on recent versions). A key has no scopes of its own: it acts with the role of the admin who
     created it, so create it while signed in as a **View Only** admin. With that role the key can read sites,
     devices and connected clients (names, IPs, MACs) and nothing else; the portal only reads
     `GET /v1/sites` and `GET /v1/sites/{siteId}/clients`.
   - Settings: `WIFI_IP_LOOKUP=unifi`, `WIFI_UNIFI_URL=https://<console-ip>` (the portal adds
     `/proxy/network/integration`), `WIFI_UNIFI_API_KEY`, `WIFI_UNIFI_SITE_ID` (a site UUID, or its name/internal
     reference, default `default`). Consoles use a self-signed certificate: save it as PEM and set
     `WIFI_UNIFI_CA_CERT_PATH` (pinned, hostname not checked), or `WIFI_UNIFI_VERIFY_TLS=false`.
   - A **self-hosted Network Application** (no UniFi OS): Ubiquiti does not document the path; third-party clients use
     `https://<host>:8443/integration`. Set `WIFI_UNIFI_URL` to that full URL (ending in `/integration`), and check that
     your version offers API keys at all.
   - The UniFi list has only **connected** clients, without the AP name: the column shows the IP or "not connected".

API references used: <https://developer.ui.com/network/v9.4.19/openapi.json> (servers, endpoints, paging
`offset`/`limit` ≤ 200, fields `macAddress` / `ipAddress`), <https://developer.ui.com/network/v9.3.43/gettingstarted>,
<https://developer.ui.com/site-manager-api/> (header `X-API-KEY`).

## Other systems

- **Wi-Fi part**: any AP or controller that does WPA2/WPA3-Enterprise with an external RADIUS server **and** applies
  the RADIUS-assigned VLAN (RFC 3580 `Tunnel-*` attributes, often called "dynamic VLAN" or "RADIUS VLAN assignment")
  works: MikroTik, Aruba Instant On, Cisco, OpenWrt with `hostapd` (`dynamic_vlan=1`), and so on. Without VLAN
  assignment every device lands on the SSID's default VLAN, so per-group VLANs do nothing.
- **IP column**: without a supported controller (`WIFI_IP_LOOKUP=none`, the default) it shows "—". Everything else
  (certificates, revocation, VLANs, last connection, MAC and AP name from the RADIUS request) works the same.
