# Rolling out multi-site and renewal

Do the steps in this order.

1. **Deploy this image.** The `site` field of the RADIUS request is optional, so FreeRADIUS needs no change. On the
   first start the sites are imported automatically into the database: from `WIFI_SITES_FILE` if set, else one site
   called `WIFI_DEFAULT_SITE`. Set `WIFI_DEFAULT_SITE=<your-site-name>` before this first start if you have no file, so
   that the name matches your `last_site` values and IP lookup. Requests that name no site are served by the default.
2. **Open Admin → Sites** and look for "Needs attention". An imported site is not checked against the form rules.
   **Add access point subnets (RADIUS NAS addresses) to the default site before you create a second one**: with two or more enabled sites every site
   needs subnets. A default site without subnets accepts any request that names no site and that no other site's
   subnets claim; a non-default site without subnets is never chosen for a request that names no site. Then create the
   other sites. IP lookup stays in the environment / the `ip_lookup` blocks of the file, keyed by site name; restart to
   apply.
3. **Only then add `wifi_sites` / `wifi_vlan_<site>` in the identity provider.** While exactly one site is enabled the
   sync ignores these attributes (allowed sites stay "all", no per-site VLANs, nothing is logged), so attributes set too
   early cannot lock anyone out, but they have no effect until a second site is enabled. Site restrictions set on a
   device are likewise ignored by RADIUS while one site is enabled, and apply again as soon as a second one is.
   Admin → Users shows the result (read-only).
4. **Rolling back.** An older image ignores `replaced_by_id` / `grace_until`, so after a rollback the devices that were
   renewed are still valid next to their replacements. Revoke the superseded ones:

   ```sql
   UPDATE devices SET revoked_at = now() WHERE replaced_by_id IS NOT NULL AND revoked_at IS NULL;
   ```

## One RADIUS server per site

Every site can authenticate its own access points, so a site keeps working when it cannot reach the others. The
portal can run anywhere both sites reach; FreeRADIUS asks it on every join. With the configuration in this
repository ([install.md](install.md), section 4) a join is **refused while the portal does not answer**, so every site
needs a working path to the portal (or several replicas behind one address). Keeping the last answer for a while, so
that devices already seen can still join, needs an extra FreeRADIUS `cache` module, which this repository does not
include; a revoked device would then keep joining until its cached answer ends.

1. **One server name for every site.** Profiles trust one name (Admin → Profiles, "RADIUS server"). Give every
   site's FreeRADIUS its own public certificate for that same name (e.g. ACME DNS-01 on each site): no private key is
   copied between sites. If the profiles trust a site-specific name today, first add the new name to that site's
   certificate next to the old one, then change the name in Admin → Profiles and wait until "To reinstall" is 0.
2. **Add the new FreeRADIUS** with the same `raddb` (the `rest` module pointing at the portal's URL and
   `X-Radius-Secret`), a `clients.conf` entry for that site's access points, and its own `RADIUS_INSTANCE` name: the
   Configurazione page lists every server that called the portal in the last 24 hours.
3. **Point that site's access points** at their local FreeRADIUS (primary) and, if the sites are connected, at
   another site's (secondary).
4. **Only then** drop the old name from the first site's certificate.
