import asyncio
import logging

import httpx
import pytest
from pydantic import SecretStr

from mazeid.config import Settings
from mazeid.main import create_app
from mazeid.services.omada import OmadaClient
from mazeid.services.omada_types import ClientInfo
from tests.factories import SAMPLE

SECRET_BODY = "SUPER-SECRET-PSK-xyz"


def make_settings(**kw):
    return Settings(
        env="dev",
        omada_url="https://omada.test:8043",
        omada_omadac_id="OID",
        omada_site_id="SID",
        omada_client_id="cid",
        omada_client_secret=SecretStr("csecret"),
        **kw,
    )


def row(mac, ip="10.0.0.5", active=True):
    return {
        "mac": mac,
        "ip": ip,
        "ssid": "S",
        "apName": "AP1",
        "hostName": "host-1",
        "model": "Model-1",
        "active": active,
        "psk": SECRET_BODY,
    }


class Fake:
    def __init__(self, rows=None, expires_in=7200, total=None, page_size_cap=None):
        self.rows = rows if rows is not None else []
        self.expires_in = expires_in
        self.total = total
        self.cap = page_size_cap
        self.token_calls = 0
        self.client_calls = 0
        self.pages: list[int] = []
        self.auth_seen: list[str] = []
        self.fail_clients_once: dict | None = None
        self.clients_status = 200
        self.token_error = 0
        self.delay = 0.0
        self.n = 0

    async def handler(self, req: httpx.Request) -> httpx.Response:
        if req.url.path == "/openapi/authorize/token":
            self.token_calls += 1
            assert req.url.params["grant_type"] == "client_credentials"
            import json

            body = json.loads(req.content)
            assert body == {"omadacId": "OID", "client_id": "cid", "client_secret": "csecret"}
            if self.token_error:
                return httpx.Response(200, json={"errorCode": self.token_error, "msg": SECRET_BODY})
            self.n += 1
            return httpx.Response(
                200,
                json={
                    "errorCode": 0,
                    "result": {"accessToken": f"tok{self.n}", "expiresIn": self.expires_in},
                },
            )
        assert req.url.path == "/openapi/v1/OID/sites/SID/clients"
        self.client_calls += 1
        self.auth_seen.append(req.headers["authorization"])
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.fail_clients_once is not None:
            r, self.fail_clients_once = self.fail_clients_once, None
            return httpx.Response(**r)
        if self.clients_status != 200:
            return httpx.Response(self.clients_status, text=SECRET_BODY)
        page = int(req.url.params["page"])
        size = self.cap or int(req.url.params["pageSize"])
        self.pages.append(page)
        data = self.rows[(page - 1) * size : page * size]
        total = self.total if self.total is not None else len(self.rows)
        return httpx.Response(
            200, json={"errorCode": 0, "result": {"totalRows": total, "data": data}}
        )


def build(fake, clock=None, **kw):
    http = httpx.AsyncClient(transport=httpx.MockTransport(fake.handler))
    return OmadaClient(make_settings(), http, clock=clock or (lambda: 0.0), **kw)


async def test_normalises_macs_and_returns_info():
    fake = Fake([row("02-AA-BB-00-00-01")])
    res = await build(fake).lookup(["02:aa:bb:00:00:01"])
    assert res == {
        "02-AA-BB-00-00-01": ClientInfo("10.0.0.5", "AP1", "S", True, "host-1", "Model-1")
    }
    assert fake.auth_seen == ["AccessToken=tok1"]


async def test_missing_device_not_connected():
    fake = Fake([row("02-AA-BB-00-00-01")])
    res = await build(fake).lookup(["AA-BB-CC-DD-EE-FF"])
    assert res == {"AA-BB-CC-DD-EE-FF": ClientInfo(None, None, None, False)}


async def test_inactive_client_not_connected():
    fake = Fake([row("02-AA-BB-00-00-01", active=False)])
    res = await build(fake).lookup(["02-AA-BB-00-00-01"])
    assert res["02-AA-BB-00-00-01"].connected is False


async def test_http_error_returns_none():
    fake = Fake()
    fake.clients_status = 500
    assert await build(fake).lookup(["AA-BB-CC-DD-EE-FF"]) is None


async def test_error_code_nonzero_is_error():
    fake = Fake()
    fake.token_error = -1
    assert await build(fake).lookup(["AA-BB-CC-DD-EE-FF"]) is None


async def test_transport_exception_returns_none():
    def boom(req):
        raise httpx.ConnectError("nope " + SECRET_BODY)

    http = httpx.AsyncClient(transport=httpx.MockTransport(boom))
    assert await OmadaClient(make_settings(), http).lookup(["AA-BB-CC-DD-EE-FF"]) is None


async def test_never_logs_body(caplog):
    caplog.set_level(logging.DEBUG)
    fake = Fake()
    fake.clients_status = 500
    await build(fake).lookup(["AA-BB-CC-DD-EE-FF"])
    fake2 = Fake()
    fake2.token_error = -1
    await build(fake2).lookup(["AA-BB-CC-DD-EE-FF"])

    def boom(req):
        raise httpx.ConnectError("nope " + SECRET_BODY)

    http = httpx.AsyncClient(transport=httpx.MockTransport(boom))
    await OmadaClient(make_settings(), http).lookup(["AA-BB-CC-DD-EE-FF"])
    assert SECRET_BODY not in caplog.text
    assert "500" in caplog.text


async def test_cache_60s():
    now = [0.0]
    fake = Fake([row("02-AA-BB-00-00-01")])
    c = build(fake, clock=lambda: now[0])
    await c.lookup(["02-AA-BB-00-00-01"])
    now[0] = 59
    await c.lookup(["02-AA-BB-00-00-01"])
    assert fake.client_calls == 1
    now[0] = 61
    await c.lookup(["02-AA-BB-00-00-01"])  # answers from the stale list at once
    assert c.clients.task is not None  # and refreshes behind it
    await c.clients.task
    assert fake.client_calls == 2


async def test_concurrent_lookups_share_fetch():
    fake = Fake([row("02-AA-BB-00-00-01")])
    fake.delay = 0.05
    c = build(fake)
    await asyncio.gather(*(c.lookup(["02-AA-BB-00-00-01"]) for _ in range(5)))
    assert fake.client_calls == 1
    assert fake.token_calls == 1


async def test_token_refreshed_before_expiry():
    now = [0.0]
    fake = Fake([row("02-AA-BB-00-00-01")], expires_in=1000)
    c = build(fake, clock=lambda: now[0])
    await c.lookup(["02-AA-BB-00-00-01"])
    now[0] = 100  # cache expired, token still valid
    await c.lookup(["02-AA-BB-00-00-01"])
    assert fake.token_calls == 1
    now[0] = 1000  # inside the safety margin
    await c.lookup(["02-AA-BB-00-00-01"])
    assert fake.token_calls == 2
    assert fake.auth_seen[-1] == "AccessToken=tok2"


@pytest.mark.parametrize(
    "resp",
    [{"status_code": 401}, {"status_code": 200, "json": {"errorCode": -44112, "msg": "x"}}],
)
async def test_retries_once_on_auth_failure(resp):
    fake = Fake([row("02-AA-BB-00-00-01")])
    fake.fail_clients_once = resp
    res = await build(fake).lookup(["02-AA-BB-00-00-01"])
    assert res["02-AA-BB-00-00-01"].connected is True
    assert fake.token_calls == 2


async def test_pagination():
    rows = [row(f"00-00-00-00-00-{i:02X}", ip=f"10.0.0.{i}") for i in range(5)]
    fake = Fake(rows, page_size_cap=2)
    macs = [r["mac"] for r in rows]
    res = await build(fake).lookup(macs)
    assert fake.pages == [1, 2, 3]
    assert all(res[m].connected for m in macs)


async def test_pagination_stops_on_empty_page():
    fake = Fake([row("02-AA-BB-00-00-01")], total=99)
    res = await build(fake).lookup(["02-AA-BB-00-00-01"])
    assert fake.pages == [1, 2]
    assert res["02-AA-BB-00-00-01"].connected


def _prod(**kw):
    base = dict(
        env="prod",
        public_url="https://p",
        database_url="postgresql+asyncpg://x",
        secret_key="k" * 32,
        oidc_issuer="https://i",
        oidc_client_id="c",
        oidc_client_secret="s",
        radius_shared_secret="r",
        authentik_url="https://a",
        authentik_token="t",
        issuing_cert_path="/a",
        issuing_key_path="/a",
        root_cert_path="/a",
        profile_signer_cert_path="/a",
        profile_signer_key_path="/a",
        **SAMPLE,
    )
    return Settings(**{**base, **kw})


def test_omada_optional_in_prod_and_tls_defaults():
    s = _prod()
    assert s.omada_url == "" and s.omada_verify_tls is True and s.omada_ca_cert_path == ""


def test_ip_lookup_wired_only_when_configured():
    assert create_app(_prod()).state.ip_lookup is None
    app = create_app(make_settings())
    assert isinstance(app.state.ip_lookup, OmadaClient)
    partial = Settings(env="dev", omada_url="https://omada.test")
    assert create_app(partial).state.ip_lookup is None


def _self_signed_pem() -> bytes:
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def _ssl_context(client: httpx.AsyncClient):
    return client._transport._pool._ssl_context  # type: ignore[attr-defined]


async def test_build_client_pins_the_controller_cert_without_hostname_check(tmp_path):
    import ssl

    from mazeid.services.omada import build_client

    pem = tmp_path / "omada.crt"
    pem.write_bytes(_self_signed_pem())
    s = Settings(env="dev", omada_url="https://192.0.2.10", omada_ca_cert_path=str(pem))
    async with build_client(s) as client:
        ctx = _ssl_context(client)
        assert ctx.verify_mode == ssl.CERT_REQUIRED
        assert ctx.check_hostname is False
        # The pinned certificate is the only trust anchor (no system CAs).
        assert ctx.cert_store_stats()["x509"] == 1


async def test_build_client_default_verifies_hostname():
    import ssl

    from mazeid.services.omada import build_client

    async with build_client(Settings(env="dev", omada_url="https://omada.example")) as client:
        ctx = _ssl_context(client)
        assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname is True
