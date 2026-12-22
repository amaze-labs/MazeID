#!/usr/bin/env bash
# Start a built MazeID image and check that it works:
#   ./smoke-test-image.sh <image> [<version the image should report>]
# With a throwaway Postgres, on a network of its own. Publishes no port (it asks
# from inside the container), so it runs next to anything else. Used by
# verify-image.yml; runs locally too (needs Docker and openssl).
set -euo pipefail

image=${1:?usage: smoke-test-image.sh <image> [<version>]}
version=${2:-}
root=$(cd "$(dirname "$0")/../.." && pwd)
name="mazeid-smoke-$$"
db="$name-db"
work=$(mktemp -d)
cleanup() {
  docker rm -fv "$name" "$db" >/dev/null 2>&1 || true
  docker volume rm -f "$name" >/dev/null 2>&1 || true
  docker network rm "$name" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

fail() {
  echo "::error::$1"
  docker logs --tail 50 "$name" 2>&1 || true
  exit 1
}
# get <path>: "<status> <location or ->", then the body. Redirects are not followed.
get() {
  docker exec -i "$name" python - "$1" <<'PY'
import http.client
import sys

c = http.client.HTTPConnection("127.0.0.1", 8000, timeout=5)
c.request("GET", sys.argv[1])
r = c.getresponse()
print(r.status, r.getheader("location") or "-")
print(r.read().decode("utf-8", "replace"))
PY
}
# expect <path> <pattern> <what is wrong otherwise>. The whole answer is read
# first: a grep that stops early would break the pipe and fail the check.
expect() {
  local answer
  answer=$(get "$1") || fail "$1 does not answer"
  grep -q "$2" <<<"$answer" || fail "$3"
}
secret() { openssl rand -hex 32; }

echo "1. Without settings it refuses to start and names what is missing"
docker run -d --name "$name" "$image" >/dev/null
for _ in $(seq 60); do
  [ "$(docker inspect -f '{{.State.Running}}' "$name")" = true ] || break
  sleep 1
done
status=$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' "$name")
[[ $status == exited\ [1-9]* ]] || fail "expected a refusal to start, got: $status"
output=$(docker logs "$name" 2>&1)
for setting in WIFI_SECRET_KEY WIFI_DATABASE_URL WIFI_RADIUS_SHARED_SECRET; do
  grep -q "$setting" <<<"$output" || fail "the refusal does not name $setting"
done
docker rm "$name" >/dev/null

echo "2. It starts on an empty database, migrated, as the guide runs it"
"$root/scripts/create-wifi-ca.sh" --org Smoke --out "$work/wifi-ca" >/dev/null
mkdir "$work/signer"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=radius.example.org \
  -keyout "$work/signer/tls.key" -out "$work/signer/tls.crt" 2>/dev/null
password=$(secret)
docker network create "$name" >/dev/null
docker run -d --name "$db" --network "$name" --network-alias db \
  -e POSTGRES_USER=wifi -e POSTGRES_PASSWORD="$password" postgres:17-alpine >/dev/null
# Over TCP: the server that runs the first-start scripts listens on the socket only.
for _ in $(seq 60); do
  docker exec "$db" pg_isready -q -h 127.0.0.1 -U wifi && break
  sleep 1
done

# The annotated example is the configuration, with its blanks filled in.
{
  grep -vE '^(WIFI_DATABASE_URL|WIFI_SECRET_KEY|WIFI_OIDC_CLIENT_SECRET|WIFI_AUTHENTIK_TOKEN|WIFI_RADIUS_SHARED_SECRET)=' \
    "$root/docs/example.env"
  echo "WIFI_DATABASE_URL=postgresql+asyncpg://wifi:$password@db:5432/wifi"
  echo "WIFI_SECRET_KEY=$(secret)"
  echo "WIFI_OIDC_CLIENT_SECRET=$(secret)"
  echo "WIFI_AUTHENTIK_TOKEN=$(secret)"
  echo "WIFI_RADIUS_SHARED_SECRET=$(secret)"
} >"$work/env"

# The keys go through a volume, owned by the image's user (uid 10001).
docker volume create "$name" >/dev/null
rm "$work/wifi-ca/root.key"
tar -C "$work" -cf - wifi-ca signer | docker run --rm -i --user 0 --entrypoint sh -v "$name:/keys" "$image" \
  -c 'tar -C /keys -xf - && chown -R 10001:10001 /keys'

docker run -d --name "$name" --network "$name" --env-file "$work/env" \
  --read-only --tmpfs /tmp -v "$name:/run/secrets:ro" "$image" >/dev/null

wait_ready() {
  for _ in $(seq 60); do
    get /readyz 2>/dev/null | grep -q '"status":"ok"' && return 0
    [ "$(docker inspect -f '{{.State.Running}}' "$name")" = true ] || fail "the container stopped"
    sleep 1
  done
  fail "not ready after 60 s"
}
wait_ready

echo "3. It serves the portal"
expect /healthz '^200 ' "/healthz is not 200"
expect /devices '^302 /auth/login' "a page without a session does not go to the login"
expect /static/style.css '^200 ' "the stylesheet is not served"
expect /api/openapi.json '^404 ' "the API map is public"
if [ -n "$version" ]; then
  expect /metrics "^mazeid_build_info{version=\"$version\"}" "/metrics does not report version $version"
fi

echo "4. It starts again on the same database"
docker restart "$name" >/dev/null
wait_ready
echo "The image starts and works."
