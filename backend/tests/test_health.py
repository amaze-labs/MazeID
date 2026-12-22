import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import ValidationError

from mazeid.config import Settings
from mazeid.main import create_app


async def _get(settings: Settings, path: str):
    app = create_app(settings)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
        return await c.get(path)


async def test_healthz(settings):
    r = await _get(settings, "/healthz")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


async def test_readyz_ok_when_db_reachable(settings):
    r = await _get(settings, "/readyz")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


async def test_readyz_503_when_db_unreachable():
    s = Settings(env="dev", database_url="postgresql+asyncpg://x:x@127.0.0.1:1/x")
    r = await _get(s, "/readyz")
    assert r.status_code == 503


def test_allowed_vlans_default_and_env(monkeypatch):
    assert Settings(env="dev").allowed_vlans == [100, 80, 107]
    monkeypatch.setenv("WIFI_ALLOWED_VLANS", "10, 20")
    assert Settings(env="dev").allowed_vlans == [10, 20]


def test_prod_requires_secrets():
    with pytest.raises(ValidationError):
        Settings(env="prod")
