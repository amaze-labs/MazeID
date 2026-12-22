#!/usr/bin/env bash
# Runs inside the eapol_test image (has openssl). Generates ONLY throwaway material into /work. Never committed.
set -euo pipefail
cd /work
mkdir -p private-ca foreign-ca server-ca server clients

ca() { # outdir name issuer-dir issuer-name   (self-signed when no issuer)
  openssl ecparam -name prime256v1 -genkey -noout -out "$1/$2.key"
  if [ -z "${3:-}" ]; then
    openssl req -new -x509 -key "$1/$2.key" -sha256 -days 30 -subj "/CN=Spike $1 $2" \
      -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -out "$1/$2.pem"
  else
    openssl req -new -key "$1/$2.key" -subj "/CN=Spike $1 $2" -out "$1/$2.csr"
    printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n' > "$1/$2.ext"
    openssl x509 -req -in "$1/$2.csr" -CA "$3/$4.pem" -CAkey "$3/$4.key" -set_serial "0x$(openssl rand -hex 8)" \
      -days 30 -sha256 -extfile "$1/$2.ext" -out "$1/$2.pem" 2>/dev/null
  fi
}
leaf() { # name issuer-dir issuer-name serial-hex cn eku
  openssl ecparam -name prime256v1 -genkey -noout -out "clients/$1.key"
  openssl req -new -key "clients/$1.key" -subj "/CN=$5" -out "clients/$1.csr"
  printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=%s\n' "$6" > "clients/$1.ext"
  openssl x509 -req -in "clients/$1.csr" -CA "$2/$3.pem" -CAkey "$2/$3.key" -set_serial "0x$4" -days 30 -sha256 \
    -extfile "clients/$1.ext" -out "clients/$1.pem" 2>/dev/null
}

# portal's private CA: root + issuing; FreeRADIUS gets issuing+root as ca_file
ca private-ca root
ca private-ca issuing private-ca root
cat private-ca/issuing.pem private-ca/root.pem > private-ca/ca-chain.pem

# unrelated CA ("someone else's PKI")
ca foreign-ca root

# stands in for Let's Encrypt: a "public" CA that signs the server cert (and, for one negative case, a client cert)
ca server-ca root
openssl ecparam -name prime256v1 -genkey -noout -out server/tls.key
openssl req -new -key server/tls.key -subj "/CN=radius.test" -out server/tls.csr
printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:radius.test\n' > server/tls.ext
openssl x509 -req -in server/tls.csr -CA server-ca/root.pem -CAkey server-ca/root.key -set_serial "0x$(openssl rand -hex 8)" \
  -days 30 -sha256 -extfile server/tls.ext -out server/leaf.pem 2>/dev/null
cat server/leaf.pem > server/tls.crt   # LE serves leaf + intermediates; the stand-in has no intermediate
# serials start with a zero nibble on purpose: exercises the "lower-case hex, no 0x" normalisation
leaf good       private-ca issuing 0a1b2c3d4e5f60718293a4b5c6d7e8f1 11111111-1111-4111-8111-111111111111 clientAuth
leaf unknown    private-ca issuing 0b1b2c3d4e5f60718293a4b5c6d7e8f2 22222222-2222-4222-8222-222222222222 clientAuth
leaf foreign    foreign-ca root    0c1b2c3d4e5f60718293a4b5c6d7e8f3 33333333-3333-4333-8333-333333333333 clientAuth
leaf publicca   server-ca  root    0d1b2c3d4e5f60718293a4b5c6d7e8f4 44444444-4444-4444-8444-444444444444 clientAuth
leaf noeku      private-ca issuing 0e1b2c3d4e5f60718293a4b5c6d7e8f5 55555555-5555-4555-8555-555555555555 serverAuth

# CA bundle for a client that does NOT trust the server's CA (stale/foreign profile): the unrelated foreign root only
cp foreign-ca/root.pem clients/distrust-ca.pem

# hash-named copy of the stand-in public root, installed into the FreeRADIUS container system trust store
openssl x509 -in server-ca/root.pem -noout -hash > server-ca/hash
chmod -R a+rX /work
chmod a+r /work/*/*.key
for n in good unknown; do
  echo "$n serial=$(openssl x509 -in clients/$n.pem -noout -serial | cut -d= -f2 | tr A-Z a-z)"
done
