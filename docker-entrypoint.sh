#!/bin/sh
set -eu

alembic upgrade head
# Log config: uvicorn's defaults plus the mazeid logger tree at INFO with logger names
# (radius rejects, sync and prune). Root/httpx stay at WARNING: httpx logs URLs with usernames.
exec uvicorn mazeid.main:create_app --factory --host 0.0.0.0 --port 8000 \
    --proxy-headers --forwarded-allow-ips='*' --log-config /app/mazeid/log-config.json
