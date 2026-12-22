"""UniFi Network Integration API lookup, against payloads shaped like Ubiquiti's OpenAPI document
(developer.ui.com/network/v9.4.19/openapi.json). Not tested on real hardware."""

import logging
import ssl

import httpx
import pytest
from pydantic import ValidationError

from mazeid.main import create_app
from mazeid.services import unifi
from mazeid.services.omada import OmadaClient
from mazeid.services.omada_types import ClientInfo
from mazeid.services.unifi import UnifiClient, api_base, build_client
from tests.factories import sample

KEY = "unifi-api-key-SECRET"
SITE_ID = "88f7af54-98f8-306a-a1c7-c9349722b1f6"


def settings(**kw):
    base = {
        "ip_lookup": "unifi",
        "unifi_url": "https://192.168.1.1",
        "unifi_api_key": KEY,
        "unifi_site_id": "default",
    }
    return sample(**{**base, **kw})


def site_page(sites):
    return {"offset": 0, "limit": 200, "count": len(sites), "totalCount": len(sites), "data": sites}


SITES = [
    {"id": SITE_ID, "internalReference": "default", "name": "Default"},
    {"id": "11111111-98f8-306a-a1c7-c9349722b1f6", "internalReference": "x7k2", "name": "Garage"},
]


def wireless(mac, ip="192.168.1.50"):
    c = {
        "type": "WIRELESS",
        "id": "497f6eca-6276-4993-bfeb-53cbbbba6f08",
        "name": "iPhone",
        "connectedAt": "2026-11-17T08:00:00Z",
        "macAddress": mac,
        "uplinkDeviceId": "c2692e57-1e51-4519-bb90-c2bdad5882ca",
        "access": {"type": "DEFAULT"},
    }
    if ip is not None:
        c["ipAddress"] = ip
    return c


VPN = {
    "type": "VPN",
    "id": "5f0b1b4c-0000-4000-8000-000000000001",
    "name": "vpn user",
    "ipAddress": "10.8.0.2",
    "access": {"type": "DEFAULT"},
}


class Fake:
    def __init__(self, clients=None, sites=SITES, total=None, status=200):
        self.clients = clients if clients is not None else []
        self.sites = sites
        self.total = total
        self.status = status
        self.requests: list[httpx.Request] = []

    def handler(self, req: httpx.Request) -> httpx.Response:
        self.requests.append(req)
        if self.status != 200:
            return httpx.Response(self.status, json={"statusCode": self.status, "message": KEY})
        path = req.url.path
        offset = int(req.url.params.get("offset", 0))
        limit = int(req.url.params.get("limit", 25))
        if path == "/proxy/network/integration/v1/sites":
            return httpx.Response(200, json=site_page(self.sites))
        if path == f"/proxy/network/integration/v1/sites/{SITE_ID}/clients":
            data = self.clients[offset : offset + limit]
            total = self.total if self.total is not None else len(self.clients)
            return httpx.Response(
                200,
                json={
                    "offset": offset,
                    "limit": limit,
                    "count": len(data),
                    "totalCount": total,
                    "data": data,
                },
            )
        return httpx.Response(404, json={"statusCode": 404})


def build(fake, clock=None, **kw):
    s = settings(**kw)
    http = httpx.AsyncClient(
        transport=httpx.MockTransport(fake.handler),
        base_url=api_base(s.unifi_url),
        headers={"X-API-KEY": KEY},
    )
    return UnifiClient(s, http, clock=clock) if clock else UnifiClient(s, http)


async def test_lookup_by_mac_resolves_site_and_normalises():
    fake = Fake([wireless("aa:bb:cc:dd:ee:01"), wireless("aa:bb:cc:dd:ee:02", ip=None), VPN])
    res = await build(fake).lookup(["AA-BB-CC-DD-EE-01", "aa:bb:cc:dd:ee:02", "aa:bb:cc:dd:ee:99"])
    assert res == {
        "AA-BB-CC-DD-EE-01": ClientInfo("192.168.1.50", None, None, True, "iPhone"),
        "AA-BB-CC-DD-EE-02": ClientInfo(None, None, None, True, "iPhone"),
        "AA-BB-CC-DD-EE-99": ClientInfo(None, None, None, False),
    }
    paths = [r.url.path for r in fake.requests]
    assert paths == [
        "/proxy/network/integration/v1/sites",
        f"/proxy/network/integration/v1/sites/{SITE_ID}/clients",
    ]
    assert all(r.headers["X-API-KEY"] == KEY for r in fake.requests)


@pytest.mark.parametrize("site", ["Garage", "x7k2"])
async def test_site_by_name_or_internal_reference(site):
    fake = Fake([])
    fake.sites = [SITES[1] | {"id": SITE_ID}]
    assert await build(fake, unifi_site_id=site).lookup([]) == {}


async def test_site_uuid_skips_the_sites_call():
    fake = Fake([wireless("aa:bb:cc:dd:ee:01")])
    await build(fake, unifi_site_id=SITE_ID).lookup(["aa:bb:cc:dd:ee:01"])
    assert [r.url.path for r in fake.requests] == [
        f"/proxy/network/integration/v1/sites/{SITE_ID}/clients"
    ]


async def test_unknown_site_returns_none():
    assert await build(Fake([]), unifi_site_id="nowhere").lookup(["aa:bb:cc:dd:ee:01"]) is None


async def test_pagination_offset_limit_200():
    clients = [wireless(f"aa:bb:cc:dd:{i // 256:02x}:{i % 256:02x}") for i in range(450)]
    fake = Fake(clients)
    res = await build(fake, unifi_site_id=SITE_ID).lookup(["aa:bb:cc:dd:01:c1"])
    assert res["AA-BB-CC-DD-01-C1"].connected
    pages = [(r.url.params["offset"], r.url.params["limit"]) for r in fake.requests]
    assert pages == [("0", "200"), ("200", "200"), ("400", "200")]


async def test_pagination_stops_on_empty_page():
    fake = Fake([wireless("aa:bb:cc:dd:ee:01")], total=999)
    await build(fake, unifi_site_id=SITE_ID).lookup([])
    assert len(fake.requests) == 2


@pytest.mark.parametrize("status", [401, 403, 500])
async def test_http_error_returns_none_and_never_logs_key_or_body(caplog, status):
    caplog.set_level(logging.DEBUG)
    assert await build(Fake(status=status)).lookup(["aa:bb:cc:dd:ee:01"]) is None
    assert KEY not in caplog.text
    assert f"HTTP {status}" in caplog.text


async def test_bad_payload_returns_none():
    def handler(req):
        return httpx.Response(200, json={"data": "nope"})

    http = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="https://x")
    assert await UnifiClient(settings(unifi_site_id=SITE_ID), http).lookup(["a"]) is None


async def test_transport_error_returns_none():
    def handler(req):
        raise httpx.ConnectError("boom")

    http = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="https://x")
    assert await UnifiClient(settings(), http).lookup(["a"]) is None


async def test_cache_60s():
    t = [0.0]
    fake = Fake([wireless("aa:bb:cc:dd:ee:01")])
    client = build(fake, clock=lambda: t[0], unifi_site_id=SITE_ID)
    await client.lookup([])
    t[0] = 59.0
    await client.lookup([])
    assert len(fake.requests) == 1
    t[0] = 61.0
    await client.lookup([])  # the stale list at once, refreshed behind it
    assert client.clients.task is not None
    await client.clients.task
    assert len(fake.requests) == 2


# ---- settings and wiring -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "base"),
    [
        ("https://192.168.1.1", "https://192.168.1.1/proxy/network/integration"),
        ("https://unifi.example/", "https://unifi.example/proxy/network/integration"),
        ("https://ctl.example:8443/integration", "https://ctl.example:8443/integration"),
        (
            "https://api.ui.com/v1/connector/consoles/abc/proxy/network/integration/",
            "https://api.ui.com/v1/connector/consoles/abc/proxy/network/integration",
        ),
    ],
)
def test_api_base(url, base):
    assert api_base(url) == base


async def test_build_client_sends_key_and_verifies_by_default():
    async with build_client(settings()) as http:
        assert http.headers["X-API-KEY"] == KEY
        assert str(http.base_url) == "https://192.168.1.1/proxy/network/integration/"


async def test_build_client_pins_cert_without_hostname_check(tmp_path):
    from tests.test_omada import _self_signed_pem, _ssl_context

    pem = tmp_path / "unifi.pem"
    pem.write_bytes(_self_signed_pem())
    async with build_client(settings(unifi_ca_cert_path=str(pem))) as http:
        ctx = _ssl_context(http)
        assert ctx.check_hostname is False and ctx.verify_mode == ssl.CERT_REQUIRED


def test_ip_lookup_selection():
    omada = {
        "omada_url": "https://o",
        "omada_omadac_id": "c",
        "omada_site_id": "s",
        "omada_client_id": "i",
        "omada_client_secret": "x",
    }
    assert sample().ip_lookup_kind == "none"
    assert sample(**omada).ip_lookup_kind == "omada"  # unset + Omada set = omada (compat)
    assert sample(ip_lookup="none", **omada).ip_lookup_kind == "none"
    assert settings().ip_lookup_kind == "unifi"
    with pytest.raises(ValidationError, match="WIFI_UNIFI_API_KEY"):
        sample(ip_lookup="unifi", unifi_url="https://u")
    with pytest.raises(ValidationError, match="WIFI_OMADA_URL"):
        sample(ip_lookup="omada")


def test_app_wires_the_chosen_lookup():
    assert isinstance(create_app(settings()).state.ip_lookup, UnifiClient)
    assert create_app(sample()).state.ip_lookup is None
    omada = sample(
        omada_url="https://o",
        omada_omadac_id="c",
        omada_site_id="s",
        omada_client_id="i",
        omada_client_secret="x",
    )
    assert isinstance(create_app(omada).state.ip_lookup, OmadaClient)
    assert unifi.unifi_configured(settings())


async def test_hostname_preferred_over_name():
    c = wireless("aa:bb:cc:dd:ee:01")
    c["hostname"] = "host-1"
    res = await build(Fake([c])).lookup(["AA-BB-CC-DD-EE-01"])
    assert res["AA-BB-CC-DD-EE-01"].host_name == "host-1"
