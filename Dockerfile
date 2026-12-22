# syntax=docker/dockerfile:1

FROM python:3.13-slim@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90
COPY --from=ghcr.io/astral-sh/uv:0.11.14@sha256:1025398289b62de8269e70c45b91ffa37c373f38118d7da036fb8bb8efc85d97 /uv /usr/local/bin/uv

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    UV_PROJECT_ENVIRONMENT=/app/.venv \
    UV_LINK_MODE=copy \
    PATH="/app/.venv/bin:$PATH" \
    PYTHONPATH=/app

RUN useradd --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin wifi \
    && mkdir -p /app \
    && chown wifi:wifi /app
WORKDIR /app

# The backend has no build-system: install the dependencies only and run from the source dir.
COPY backend/pyproject.toml backend/uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-dev --no-install-project

COPY backend/alembic.ini ./
COPY backend/migrations ./migrations
COPY backend/mazeid ./mazeid
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

# Shown as mazeid_build_info{version} on /metrics (otherwise the pyproject version).
ARG APP_VERSION=""
ENV APP_VERSION=$APP_VERSION

USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s --retries=3 \
    CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/healthz', timeout=2)"]
ENTRYPOINT ["docker-entrypoint.sh"]
