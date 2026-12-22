# scripts

## create-wifi-ca.sh

Creates the private CA of the Wi-Fi portal. It is only used for the EAP-TLS client certificates of the devices:
devices never receive it and never trust it. The CA is stored in Bitwarden Secrets Manager, or written as PEM files.

    scripts/create-wifi-ca.sh --dry-run                      # generates in a temporary directory and checks the chain
    scripts/create-wifi-ca.sh --org "Example" --root-cn "Example Wi-Fi Root CA" \
        --issuing-cn "Example Wi-Fi Issuing CA 1" --bitwarden-project <project-id>   # stored in Bitwarden
    scripts/create-wifi-ca.sh --org "Example" ... --out ./wifi-ca    # 4 PEM files for any other secret store:
                                                                     # root.key root.crt issuing.key issuing.crt

`--bitwarden-project` has no default: it is required whenever Bitwarden is used. Bitwarden needs the `bws` CLI and an
access token in `$BWS_ACCESS_TOKEN` or, on macOS, in the Keychain item `bws-access-token`. The script refuses to
start if one of the four secrets already exists. It prints only subjects, validity, SHA-256 fingerprints and the ids
of the secrets, never a key.

`--out` wants a new or empty directory (mode 700, files 600) and excludes `--bitwarden-project`. Afterwards put the
files where the portal and FreeRADIUS read them and keep `root.key` offline (see [docs/install.md](../docs/install.md)).
With `--dry-run`, `--out` copies the files for testing only.

| Bitwarden secret       | Content                                                  |
| ---------------------- | -------------------------------------------------------- |
| `mazeid/ROOT_KEY`      | ECDSA P-384 root key (only to sign new issuing CAs)      |
| `mazeid/ROOT_CERT`     | root certificate, 10 years, CA:true                      |
| `mazeid/ISSUING_KEY`   | ECDSA P-256 issuing key (used by the portal)             |
| `mazeid/ISSUING_CERT`  | issuing certificate, 3 years, CA:true pathlen:0          |

Default subjects: `CN=Example Wi-Fi Root CA, O=Example` and `CN=Example Wi-Fi Issuing CA 1, O=Example`.
If storing fails half way, the secrets already created remain: delete them (`bws secret delete`) before running again.

## Rotating the issuing CA

Do it 365 days before the issuing CA ends (3 years), or when the issuing key is compromised. The portal page
`/admin/ca` shows the date and the same steps; the portal never runs the script.

    scripts/create-wifi-ca.sh --rotate-issuing --issuing-cn "Example Wi-Fi Issuing CA 2" --org "Example" \
        --bitwarden-project <project-id>
    scripts/create-wifi-ca.sh --rotate-issuing --issuing-cn "..." --root-key-file F --root-cert-file F --out DIR
    scripts/create-wifi-ca.sh --rotate-issuing --dry-run --root-key-file F --root-cert-file F ...   # no Bitwarden

The script signs a NEW issuing CA (same extensions and lifetime) with the existing root and checks the chain.
With Bitwarden it reads `mazeid/ROOT_KEY` and `ROOT_CERT` from the project into a `mktemp -d` directory (700, removed
on exit; values go through files, never argv) and stores `mazeid/ISSUING_KEY_<n>` and `ISSUING_CERT_<n>` (n = first
free number, 2 the first time), reading them back and comparing hashes; nothing is overwritten. With `--out` the root
comes from `--root-key-file`/`--root-cert-file` (only read, never copied) and `issuing-<n>.key` / `.crt` (n = 2) go
to a new or empty directory. Then:

1. Add the new issuing certificate to FreeRADIUS' `ca_file` (old + new + root) and reload it.
2. Switch the portal to the new pair (`WIFI_ISSUING_CERT_PATH` / `WIFI_ISSUING_KEY_PATH`) and put the old issuing
   certificate, only the certificate, in `WIFI_EXTRA_ISSUING_CERT_PATHS`: old device certificates keep working, new
   ones come from the new CA.
3. Users renew their devices from the portal before the old issuing CA ends.
4. After it has ended, remove it from `ca_file` and from `WIFI_EXTRA_ISSUING_CERT_PATHS`, and archive its secrets.

## store-wifi-secrets.sh

Stores the portal's other secrets in a Bitwarden Secrets Manager project (never printed, never overwritten). The
project is required; the token is read as above.

    scripts/store-wifi-secrets.sh generate --bitwarden-project <project-id>              # random SECRET_KEY, DB_PASSWORD,
                                                                                         # RADIUS_SHARED_SECRET, OIDC_CLIENT_SECRET
    scripts/store-wifi-secrets.sh set AUTHENTIK_TOKEN --bitwarden-project <project-id>   # asks without showing the value
    scripts/store-wifi-secrets.sh set OMADA_CLIENT_ID --bitwarden-project <project-id>
    scripts/store-wifi-secrets.sh set OMADA_CLIENT_SECRET --bitwarden-project <project-id>
