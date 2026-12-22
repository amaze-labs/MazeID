"""Configurazione: each installation check with a passing and a failing fixture, timeouts, the cache
and the shared-secret fingerprint (services/checks.py)."""

import asyncio
import datetime as dt
import hashlib
import json
import os
import re
import time
from pathlib import Path

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from mazeid.models import AuthEvent, AuthResult, ProfileVersion, RadiusBadSecret, WifiGroup
from mazeid.services import checks
from tests.factories import ISSUER, METADATA, make_user, sample

NOW = dt.datetime.now(dt.UTC)
H = dt.timedelta(hours=1)
RADIUS_SECRET = "radius-sentinel-7f1e2d"
PSK_SENTINEL = "psk-sentinel-91ab"
OMADA_SECRET = "omada-sentinel-c0ffee"
OMADA = "https://omada.example.test"
OMADA_BASE = f"{OMADA}/openapi/v1/oc1/sites/site1"


def cfg(**kw):
    return sample(
        oidc_issuer=ISSUER,
        oidc_client_id="mazeid",
        **kw,
    )


def by_id(results):
    return {c.id: c for c in results}


async def run(session, settings, http=None, controller_http=None, timeout=1.0, sites=("default",)):
    http = http or oidc_http()
    return by_id(
        await checks.run_checks(
            session,
            settings,
            http,
            controller_http=controller_http,
            site_names=list(sites),
            now=NOW,
            timeout=timeout,
        )
    )


def oidc_http(status=200, body=None, delay=0.0):
    async def handler(req: httpx.Request) -> httpx.Response:
        if delay:
            await asyncio.sleep(delay)
        assert req.url.path.endswith("/.well-known/openid-configuration")
        payload = METADATA if body is None else body
        return httpx.Response(
            status, json={k: v for k, v in payload.items() if not k.startswith("_")}
        )

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


# ---- fingerprint ----------------------------------------------------------------------------


def test_fingerprint_is_sha256_first_12_hex_grouped_by_4():
    fp = checks.fingerprint(RADIUS_SECRET)
    assert re.fullmatch(r"[0-9a-f]{4}·[0-9a-f]{4}·[0-9a-f]{4}", fp)
    assert fp.replace("·", "") == hashlib.sha256(RADIUS_SECRET.encode()).hexdigest()[:12]
    assert RADIUS_SECRET not in fp


# ---- OIDC -----------------------------------------------------------------------------------


async def test_oidc_ok(session):
    c = (await run(session, cfg(), oidc_http()))["oidc"]
    assert c.state == "ok" and c.group == "idp"
    assert c.source_setting == "WIFI_OIDC_ISSUER · WIFI_OIDC_CLIENT_ID"


async def test_oidc_issuer_mismatch_is_bad(session):
    body = {**METADATA, "issuer": "https://other.example.test/"}
    c = (await run(session, cfg(), oidc_http(body=body)))["oidc"]
    assert c.state == "bad" and c.detail_key == "cfg.oidc.issuer_mismatch"


async def test_oidc_http_error_is_bad(session):
    c = (await run(session, cfg(), oidc_http(status=500)))["oidc"]
    assert c.state == "bad" and c.params == {"status": 500}


async def test_oidc_not_configured_is_todo(session):
    c = (await run(session, sample()))["oidc"]
    assert c.state == "todo"


async def test_oidc_timeout_is_unknown_within_budget(session):
    t0 = time.monotonic()
    c = (await run(session, cfg(), oidc_http(delay=5), timeout=0.2))["oidc"]
    assert c.state == "unknown" and c.detail_key == "cfg.unknown"
    assert time.monotonic() - t0 < 2


async def test_any_exception_is_unknown_with_generic_detail(session, monkeypatch):
    async def boom(*a, **kw):
        raise RuntimeError("secret detail that must not show")

    monkeypatch.setitem(checks.HTTP_CHECKS, "oidc", boom)
    c = (await run(session, cfg()))["oidc"]
    assert c.state == "unknown" and c.detail_key == "cfg.unknown" and c.params == {}


# ---- RADIUS shared secret -------------------------------------------------------------------


async def test_bad_secret_none_is_ok_and_carries_fingerprint(session):
    c = (await run(session, cfg(radius_shared_secret=RADIUS_SECRET)))["bad_secret"]
    assert c.state == "ok" and c.group == "radius" and c.guide_id == "freeradius"
    assert c.params["fingerprint"] == checks.fingerprint(RADIUS_SECRET)
    assert RADIUS_SECRET not in json.dumps(c.params)


async def test_bad_secret_attempts_grouped_by_source_ip_with_claimed_server(session):
    session.add_all(
        [RadiusBadSecret(at=NOW - H, source_ip="10.20.10.5", server="radius-b") for _ in range(3)]
        + [RadiusBadSecret(at=NOW - H, source_ip="10.20.10.9", server="radius-b")]
        + [RadiusBadSecret(at=NOW - 30 * H, source_ip="10.20.10.7", server="old")]
    )
    await session.commit()
    c = (await run(session, cfg(radius_shared_secret=RADIUS_SECRET)))["bad_secret"]
    assert c.state == "bad" and c.title_key == "cfg.bad_secret.title_bad"
    # The title names what the portal saw (the IP); the body's server is only a claim.
    assert c.params["source"] == "10.20.10.5" and c.params["count"] == 3
    assert c.params["claimed"] == "radius-b" and c.detail_key == "cfg.bad_secret.bad_named"
    assert c.params["sources"] == 2 and c.params["total"] == 4


async def test_bad_secret_without_server_names_only_the_source_ip(session):
    session.add(RadiusBadSecret(at=NOW - H, source_ip="10.20.10.9", server=None))
    await session.commit()
    c = (await run(session, cfg(radius_shared_secret=RADIUS_SECRET)))["bad_secret"]
    assert c.state == "bad" and c.params["source"] == "10.20.10.9"
    assert "claimed" not in c.params and c.detail_key == "cfg.bad_secret.bad_one"


async def test_bad_secret_unset_is_todo_without_fingerprint(session):
    c = (await run(session, cfg()))["bad_secret"]
    assert c.state == "todo" and "fingerprint" not in c.params


# ---- FreeRADIUS servers seen ----------------------------------------------------------------


def event(ago, **kw):
    return AuthEvent(at=NOW - ago, serial="ab" * 16, result=AuthResult.accept, **kw)


async def test_servers_seen_in_24_hours_most_recent_first(session):
    session.add_all(
        [
            event(H / 4, server="radius-a"),
            event(H / 2, server="radius-b"),
            event(20 * H, server="radius-c"),  # quiet overnight, still listed
            event(25 * H, server="radius-old"),
        ]
    )
    await session.commit()
    c = (await run(session, cfg()))["radius_servers"]
    assert c.state == "ok" and c.params["count"] == 3
    assert [n for n, _ in c.params["servers"]] == ["radius-a", "radius-b", "radius-c"]
    assert c.params["servers"][0][1] == NOW - H / 4


async def test_servers_unknown_without_server_field(session):
    session.add(event(H / 4))
    await session.commit()
    c = (await run(session, cfg()))["radius_servers"]
    assert c.state == "unknown" and c.detail_key == "cfg.radius_servers.no_field"


async def test_servers_unknown_without_requests(session):
    session.add(event(25 * H, server="radius-a"))
    await session.commit()
    c = (await run(session, cfg()))["radius_servers"]
    assert c.state == "unknown" and c.detail_key == "cfg.radius_servers.no_requests"


# ---- RADIUS server certificate --------------------------------------------------------------


def server_cert(tmp_path, name, days=200, cn=None, issuer_cn="Example Issuer"):
    key = ec.generate_private_key(ec.SECP256R1())
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn or name)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - dt.timedelta(days=400))
        .not_valid_after(NOW + dt.timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
    )
    cert = builder.sign(key, hashes.SHA256())
    from cryptography.hazmat.primitives import serialization

    path = tmp_path / "radius.pem"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return str(path)


async def test_radius_cert_unset_is_todo_with_guide(session):
    c = (await run(session, cfg()))["radius_cert"]
    assert c.state == "todo" and c.guide_id == "radius_cert"


async def test_radius_cert_matching_name_is_ok(session, tmp_path):
    path = server_cert(tmp_path, "radius.sample.test")
    c = (await run(session, cfg(radius_server_cert_path=path)))["radius_cert"]
    assert c.state == "ok"
    assert c.params["name"] == "radius.sample.test" and c.params["issuer"] == "Example Issuer"


async def test_radius_cert_other_name_is_bad(session, tmp_path):
    path = server_cert(tmp_path, "radius.other.test")
    c = (await run(session, cfg(radius_server_cert_path=path)))["radius_cert"]
    assert c.state == "bad" and c.detail_key == "cfg.radius_cert.name_mismatch"


async def test_radius_cert_expiring_warns_and_expired_is_bad(session, tmp_path):
    soon = server_cert(tmp_path, "radius.sample.test", days=5)
    assert (await run(session, cfg(radius_server_cert_path=soon)))["radius_cert"].state == "warn"
    gone = server_cert(tmp_path, "radius.sample.test", days=-2)
    assert (await run(session, cfg(radius_server_cert_path=gone)))["radius_cert"].state == "bad"


async def test_radius_cert_unreadable_is_bad(session, tmp_path):
    c = await run(session, cfg(radius_server_cert_path=str(tmp_path / "nope.pem")))
    assert c["radius_cert"].state == "bad"


# ---- CA and signer --------------------------------------------------------------------------


async def test_ca_and_signer_ok(session, web_settings):
    results = await run(session, web_settings)
    # The test CAs end in about 365 days: the issuing CA is at the CA page's warn line (365 days
    # left), the signer is fine.
    issuing = results["ca_issuing"]
    assert issuing.state in ("ok", "warn") and issuing.group == "services"
    assert issuing.params["devices"] == 0 and isinstance(issuing.params["date"], dt.datetime)
    assert results["ca_signer"].state == "ok"


@pytest.mark.skipif(os.getuid() == 0, reason="root reads any file")
@pytest.mark.parametrize(
    "path,check,variant",
    [
        ("issuing_key_path", "ca_issuing", "key_unreadable"),
        ("root_cert_path", "ca_issuing", "root_unreadable"),
        ("profile_signer_key_path", "ca_signer", "key_unreadable"),
    ],
)
async def test_unreadable_ca_file_is_bad(session, web_settings, tmp_path, path, check, variant):
    locked = tmp_path / "locked"
    locked.write_bytes(Path(getattr(web_settings, path)).read_bytes())
    locked.chmod(0)
    results = await run(session, web_settings.model_copy(update={path: str(locked)}))
    result = results[check]
    assert result.state == "bad" and result.detail_key == f"cfg.{check}.{variant}"
    assert result.params == {"setting": f"WIFI_{path.upper()}", "uid": os.getuid()}


async def test_ca_missing_is_bad(session):
    results = await run(session, cfg())
    assert results["ca_issuing"].state == "bad" and results["ca_signer"].state == "bad"


# ---- identity provider sync and groups ------------------------------------------------------


def idp(**kw):
    return cfg(authentik_url="https://auth.example.test", authentik_token="tok-sentinel", **kw)


async def _groups(session, **attrs):
    for name in ("wifi-admin", "family", "wifi-guest"):
        session.add(WifiGroup(name=name, attributes=attrs.get(name, {"wifi_vlan": 100})))
    await session.flush()


async def test_idp_not_configured_is_todo(session):
    assert (await run(session, cfg()))["idp_sync"].state == "todo"


async def test_idp_sync_fresh_and_groups_found_is_ok(session):
    await _groups(session)
    await make_user(session, last_sync_ok_at=NOW - dt.timedelta(minutes=5))
    await session.commit()
    c = (await run(session, idp()))["idp_sync"]
    assert c.state == "ok" and c.params["groups"] == 3 and c.params["users"] == 1


async def test_idp_group_missing_is_bad(session):
    await _groups(session)
    await session.execute(
        WifiGroup.__table__.update().where(WifiGroup.name == "family").values(found=False)
    )
    await session.commit()
    c = (await run(session, idp()))["idp_sync"]
    assert c.state == "bad" and c.params["group"] == "family"


async def test_idp_stale_sync_is_bad(session):
    await _groups(session)
    await make_user(session, last_sync_ok_at=NOW - dt.timedelta(hours=30))
    await session.commit()
    assert (await run(session, idp()))["idp_sync"].state == "bad"


async def test_group_vlans_allowed_ok_and_not_allowed_warns(session):
    await _groups(session)
    await session.commit()
    assert (await run(session, idp()))["group_vlans"].state == "ok"
    await session.execute(
        WifiGroup.__table__.update()
        .where(WifiGroup.name == "wifi-guest")
        .values(attributes={"wifi_vlan": 85})
    )
    await session.commit()
    c = (await run(session, idp()))["group_vlans"]
    assert c.state == "warn" and c.params == {"group": "wifi-guest", "vlan": 85}


async def test_group_vlans_unknown_before_any_sync(session):
    assert (await run(session, idp()))["group_vlans"].state == "unknown"


# ---- controller -----------------------------------------------------------------------------


def omada_settings(**kw):
    return cfg(
        omada_url=OMADA,
        omada_omadac_id="oc1",
        omada_site_id="site1",
        omada_client_id="client-id",
        omada_client_secret=OMADA_SECRET,
        **kw,
    )


def omada_http(ssid_detail=None, fail_path=None, status=500, ssid_name="Sample-ID"):
    detail = ssid_detail or {
        "ssidId": "s1",
        "name": ssid_name,
        "security": 2,
        "pmfMode": 1,
        "entSetting": {"versionEnt": 4, "encryptionEnt": 3},
        "pskSetting": {"securityKey": PSK_SENTINEL},
    }

    def ok(result):
        return httpx.Response(200, json={"errorCode": 0, "msg": "", "result": result})

    def handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if fail_path and path.endswith(fail_path):
            return httpx.Response(status)
        if path == "/openapi/authorize/token":
            return ok({"accessToken": "tok", "expiresIn": 7200})
        assert req.method == "GET", f"only GET on data endpoints: {req.method} {path}"
        if path == "/openapi/v1/oc1/sites/site1/devices":
            rows = [
                {"mac": "AA-BB-CC-00-00-01", "type": "ap", "name": "AP Hall"},
                {"mac": "AA-BB-CC-00-00-02", "type": "ap", "name": "AP Garden"},
                {"mac": "AA-BB-CC-00-00-03", "type": "switch", "name": "SW"},
            ]
            return ok({"totalRows": len(rows), "data": rows})
        if path == "/openapi/v1/oc1/sites/site1/clients":
            rows = [
                {"mac": f"11-22-33-44-55-0{i}", "active": i != 3, "ip": "10.0.0.1"}
                for i in range(1, 4)
            ]
            return ok({"totalRows": len(rows), "data": rows})
        if path == "/openapi/v1/oc1/sites/site1/wireless-network/wlans":
            return ok([{"wlanId": "w1", "name": "Default"}])
        if path == "/openapi/v1/oc1/sites/site1/wireless-network/wlans/w1/ssids":
            rows = [{"ssidId": "s1", "name": ssid_name}, {"ssidId": "s2", "name": "Guest"}]
            return ok({"totalRows": 2, "data": rows})
        if path == "/openapi/v1/oc1/sites/site1/wireless-network/wlans/w1/ssids/s1":
            return ok(detail)
        return httpx.Response(404)

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_controller_not_configured_is_todo(session):
    results = await run(session, cfg())
    assert results["controller"].state == "todo"
    assert results["ssid_security"].state == "todo"


async def test_controller_omada_counts_aps_and_clients(session):
    c = (await run(session, omada_settings(), controller_http=omada_http()))["controller"]
    assert c.state == "ok" and c.params == {"kind": "Omada", "aps": 2, "clients": 2}
    assert c.source_setting == "WIFI_OMADA_URL"


async def test_controller_500_is_bad_and_other_checks_still_answer(session):
    results = await run(session, omada_settings(), controller_http=omada_http(fail_path="/devices"))
    assert results["controller"].state == "bad"
    assert results["oidc"].state == "ok"


def _detail(version=4, pmf=1, security=2, encryption=3):
    return {
        "ssidId": "s1",
        "name": "Sample-ID",
        "security": security,
        "pmfMode": pmf,
        "entSetting": {"versionEnt": version, "encryptionEnt": encryption},
    }


async def _profile(session, security):
    session.add(ProfileVersion(version=2, security=security))
    await session.commit()


async def test_ssid_transition_matches_wpa3_profile(session):
    # versionEnt 4 + AES: the controller UI's "WPA2/WPA3-Enterprise".
    c = (await run(session, omada_settings(), controller_http=omada_http()))["ssid_security"]
    assert c.state == "ok" and c.group == "radius"
    assert c.params["ssid_mode_key"] == "cfg.mode.wpa2_wpa3"
    assert PSK_SENTINEL not in json.dumps(c.params)


async def test_ssid_wpa2_with_wpa3_profile_is_bad(session):
    http = omada_http(ssid_detail=_detail(version=2, pmf=2))
    c = (await run(session, omada_settings(), controller_http=http))["ssid_security"]
    assert c.state == "bad" and c.params["ssid_mode_key"] == "cfg.mode.wpa2"


async def test_ssid_transition_with_wpa2_profile_is_ok(session):
    await _profile(session, "wpa2")
    c = (await run(session, omada_settings(), controller_http=omada_http()))["ssid_security"]
    assert c.state == "ok"


async def test_ssid_wpa2_with_wpa2_profile_is_ok(session):
    await _profile(session, "wpa2")
    http = omada_http(ssid_detail=_detail(version=2, pmf=3))
    assert (await run(session, omada_settings(), controller_http=http))[
        "ssid_security"
    ].state == "ok"


async def test_ssid_transition_with_transition_profile_is_ok(session):
    await _profile(session, "wpa2_wpa3")
    c = (await run(session, omada_settings(), controller_http=omada_http()))["ssid_security"]
    assert c.state == "ok"


@pytest.mark.parametrize(
    "detail",
    [
        _detail(version=9),  # an enum value we do not know
        _detail(
            encryption=4
        ),  # versionEnt 4 with another cipher (WPA3-only variants): not verified
        _detail(encryption=None),
        {"ssidId": "s1", "name": "Sample-ID", "security": 2, "pmfMode": 1},  # no entSetting
        _detail(pmf="1"),  # wrong type
        _detail(version=True),
    ],
)
async def test_ssid_unknown_shape_is_unknown_never_a_guess(session, detail):
    http = omada_http(ssid_detail=detail)
    c = (await run(session, omada_settings(), controller_http=http))["ssid_security"]
    assert c.state == "unknown"


async def test_ssid_not_enterprise_is_bad(session):
    http = omada_http(ssid_detail=_detail(security=3))
    c = (await run(session, omada_settings(), controller_http=http))["ssid_security"]
    assert c.state == "bad" and c.detail_key == "cfg.ssid_security.not_enterprise"


async def test_ssid_missing_on_controller_warns(session):
    http = omada_http(ssid_name="Something-Else")
    c = (await run(session, omada_settings(), controller_http=http))["ssid_security"]
    assert c.state == "warn" and c.detail_key == "cfg.ssid_security.not_found"


async def test_ssid_api_failure_is_unknown(session):
    http = omada_http(fail_path="/wireless-network/wlans")
    c = (await run(session, omada_settings(), controller_http=http))["ssid_security"]
    assert c.state == "unknown"


async def test_ssid_on_unifi_is_unknown(session):
    s = cfg(ip_lookup="unifi", unifi_url="https://unifi.example.test", unifi_api_key="k-sentinel")
    http = httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda r: httpx.Response(200, json={"data": [], "totalCount": 0})
        )
    )
    c = (await run(session, s, controller_http=http))["ssid_security"]
    assert c.state == "unknown" and c.detail_key == "cfg.ssid_security.unifi"


# ---- SMTP -----------------------------------------------------------------------------------


async def test_smtp_todo_and_ok(session):
    assert (await run(session, cfg()))["smtp"].state == "todo"
    s = cfg(smtp_host="smtp.example.test", smtp_from="wifi@example.test")
    c = (await run(session, s))["smtp"]
    assert c.state == "ok" and c.params == {"host": "smtp.example.test"}


# ---- per-request checks ---------------------------------------------------------------------


def test_public_url_https_and_matching_host():
    s = cfg(public_url="https://wifi.example.test")
    assert checks.public_url_check(s, "wifi.example.test").state == "ok"
    assert checks.public_url_check(s, "other.example.test").state == "warn"
    dev_http = cfg(public_url="http://wifi.example.test")
    c = checks.public_url_check(dev_http, "x")
    assert c.state == "warn" and c.detail_key == "cfg.public_url.not_https_dev"
    prod_http = dev_http.model_copy(update={"env": "prod"})
    assert checks.public_url_check(prod_http, "x").state == "bad"
    assert checks.public_url_check(cfg(), "x").state == "todo"


async def test_language_check_names_the_source(session):
    from mazeid.services.app_settings import set_install_language

    c = await checks.language_check(session, cfg())
    assert c.state == "ok" and c.params["source_key"] == "cfg.language.from_env"
    admin = await make_user(session, groups=("wifi-admin",))
    await set_install_language(session, "en", admin)
    c = await checks.language_check(session, cfg())
    assert c.params == {"lang_key": "account.lang_en", "source_key": "cfg.language.from_db"}


# ---- a slow database ------------------------------------------------------------------------


async def test_slow_db_check_is_unknown_and_the_next_one_still_answers(session, monkeypatch):
    from sqlalchemy import text

    async def slow(session, ctx):
        await session.execute(text("SELECT pg_sleep(5)"))
        raise AssertionError("not reached")

    monkeypatch.setitem(checks.DB_CHECKS, "bad_secret", slow)
    session.add(event(H / 4, server="radius-a"))
    await session.commit()
    t0 = time.monotonic()
    results = await run(session, cfg(radius_shared_secret=RADIUS_SECRET), timeout=0.3)
    assert time.monotonic() - t0 < 3
    assert results["bad_secret"].state == "unknown"
    assert results["radius_servers"].state == "ok"  # same session, still usable


# ---- cache ----------------------------------------------------------------------------------


async def test_cache_runs_once_until_cleared():
    calls = 0

    async def fn():
        nonlocal calls
        calls += 1
        return [checks.Check("smtp", "services", "ok", "t", "d")]

    cache = checks.ChecksCache()
    assert cache.peek() is None
    first = await cache.get_or_run(fn)
    second = await cache.get_or_run(fn)
    assert calls == 1 and first is second and cache.peek() is first
    cache.clear()
    await cache.get_or_run(fn)
    assert calls == 2


async def test_cache_expires_after_two_minutes():
    clock = [1000.0]
    cache = checks.ChecksCache(clock=lambda: clock[0])

    async def fn():
        return []

    a = await cache.get_or_run(fn)
    clock[0] += checks.CACHE_TTL_S - 1
    assert await cache.get_or_run(fn) is a
    clock[0] += 2
    assert await cache.get_or_run(fn) is not a
    assert checks.CACHE_TTL_S == 120


async def test_oidc_transport_timeout_is_unknown_not_bad(session):
    def handler(req):
        raise httpx.ReadTimeout("slow", request=req)

    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    assert (await run(session, cfg(), http))["oidc"].state == "unknown"


def test_every_check_text_key_exists_in_both_languages():
    """Every title/detail key a check can produce (including the variants picked at run time)."""
    import inspect

    from mazeid.i18n import get_translator

    src = inspect.getsource(checks)
    keys = {f"cfg.{id}.title" for id in checks.SPECS} | {"cfg.unknown", "cfg.bad_secret.title_bad"}
    keys |= {
        f"cfg.{id}.{variant}"
        for id, variant in re.findall(r'make\(\s*"(\w+)",\s*"\w+",\s*"(\w+)"', src)
    }
    keys |= {f"cfg.ssid_security.{v}" for v in checks._SSID_VARIANT.values()}
    keys |= {f"cfg.bad_secret.{v}" for v in ("bad", "bad_one", "bad_named", "bad_one_named")}
    keys |= {"cfg.idp_sync.stale"}
    keys |= {f"cfg.{id}.{v}" for id in ("ca_issuing", "ca_signer") for v in ("ok", "expired")}
    keys |= {f"cfg.mode.{m}" for m in ("wpa3", "wpa2_wpa3", "wpa2")}
    keys |= {"cfg.language.from_db", "cfg.language.from_env"}
    keys |= {f"cfg.accounting.{v}" for v in ("missing", "missing_mixed", "missing_covered")}
    assert len(keys) > 60
    for lang in ("it", "en"):
        t = get_translator(lang)
        missing = sorted(k for k in keys if not t.has(k))
        assert not missing, (lang, missing)


# ---- review round 1 ---------------------------------------------------------------------------


async def test_blocking_cert_file_read_is_unknown_and_never_stalls_the_loop(session, monkeypatch):
    def hung(settings, now, name=None):
        time.sleep(1.5)  # a hung mount, in the worker thread
        raise AssertionError("not reached in time")

    monkeypatch.setattr(checks, "check_radius_cert", hung)
    ticks = 0

    async def ticker():
        nonlocal ticks
        while True:
            await asyncio.sleep(0.02)
            ticks += 1

    t = asyncio.create_task(ticker())
    t0 = time.monotonic()
    results = await run(session, cfg(), timeout=0.3)
    elapsed = time.monotonic() - t0
    t.cancel()
    assert results["radius_cert"].state == "unknown"
    assert elapsed < 1.4 and ticks > 5  # the loop kept running


async def test_blocking_ca_file_read_is_unknown(session, monkeypatch, web_settings):
    def hung(settings):
        time.sleep(1.5)
        raise AssertionError("not reached in time")

    monkeypatch.setattr(checks, "load_ca_files", hung)
    t0 = time.monotonic()
    results = await run(session, web_settings, timeout=0.3)
    assert time.monotonic() - t0 < 1.4
    assert results["ca_issuing"].state == "unknown" and results["ca_signer"].state == "unknown"


async def test_db_phase_has_one_overall_deadline(session, monkeypatch):
    from sqlalchemy import text

    calls: list[str] = []

    def slow(name):
        async def fn(session, ctx):
            calls.append(name)
            await session.execute(text("SELECT pg_sleep(5)"))
            return []

        return fn

    for step in ("bad_secret", "radius_servers", "idp_sync", "group_vlans"):
        monkeypatch.setitem(checks.DB_CHECKS, step, slow(step))
    t0 = time.monotonic()
    results = await run(session, idp(), timeout=0.3)
    assert time.monotonic() - t0 < 0.3 * checks.DB_PHASE_FACTOR + 1.5
    assert len(calls) < 4  # later steps were not started once the phase ran out
    assert all(results[s].state == "unknown" for s in ("idp_sync", "group_vlans"))


async def test_per_site_controllers_are_unknown_without_the_env_guide(session):
    s = cfg(sites_file="/sites.json")
    results = await run(session, s)
    for id in ("controller", "ssid_security"):
        c = results[id]
        assert c.state == "unknown" and c.detail_key == f"cfg.{id}.per_site"
        assert c.guide_id is None


async def test_ssid_unknown_when_too_many_wlan_groups_and_no_match(session, monkeypatch):
    from mazeid.services import omada

    monkeypatch.setattr(omada, "MAX_WLANS", 0)
    c = (await run(session, omada_settings(), controller_http=omada_http()))["ssid_security"]
    assert c.state == "unknown"


def test_rank_covers_every_state():
    assert set(checks._RANK) == set(checks.STATES)


async def test_run_reports_profile_mode_for_the_page(session):
    info: dict = {}
    await checks.run_checks(session, cfg(), oidc_http(), now=NOW, timeout=1.0, info=info)
    assert info == {"profile_mode": "wpa3", "server_name": "radius.sample.test"}


async def test_recheck_forgets_controller_outcomes_and_reads_again(monkeypatch):
    reads = checks.ControllerReads()
    reads._reads["counts"] = checks.Read(time.monotonic(), failed=True)  # "unreachable", fresh
    assert reads.peek("counts") is not None and reads.fresh()
    runs = []

    async def run(settings, http):
        runs.append(settings)
        reads._reads["counts"] = checks.Read(time.monotonic(), (2, 5))

    monkeypatch.setattr(reads, "_run", run)
    monkeypatch.setattr(checks.ControllerReads, "wanted", staticmethod(lambda s: True))
    reads.invalidate(cfg(), None)
    assert reads.peek("counts") is None  # the old outcome is never shown again
    got = await reads.get("counts", cfg(), None)  # the next page joins the new run
    assert len(runs) == 1 and got is not None and got.value == (2, 5) and not got.failed
    await reads.aclose()


# ---- accounting -----------------------------------------------------------------------------


async def _aps(session, *rows):
    from mazeid.models import WifiAp

    for key, site, ago in rows:
        at = None if ago is None else NOW - ago
        session.add(WifiAp(nas_key=key, site=site, first_seen=NOW, last_seen=NOW, last_acct_at=at))
    await session.flush()


async def _acct(session, settings, sites=("default",), lookup_sites=()):
    return by_id(
        await checks.run_checks(
            session,
            settings,
            oidc_http(),
            site_names=list(sites),
            lookup_sites=set(lookup_sites),
            now=NOW,
            timeout=1.0,
        )
    )["accounting"]


async def test_accounting_ok_when_every_site_has_a_fresh_ap(session):
    await _aps(session, ("ap-1", "a", H / 2), ("ap-2", "b", dt.timedelta(minutes=5)))
    c = await _acct(session, cfg(), sites=("a", "b"))
    assert c.state == "ok" and c.group == "radius" and c.guide_id == "freeradius"
    assert c.detail_key == "cfg.accounting.ok"
    assert c.source_setting == "WIFI_ACCOUNTING · sites-enabled/default"


async def test_accounting_warns_and_says_which_sites_the_controller_covers(session):
    await _aps(session, ("ap-1", "a", H / 2), ("old", "b", 3 * H), ("never", "c", None))
    c = await _acct(session, cfg(), sites=("a", "b", "c", "d"), lookup_sites=("b",))
    assert c.state == "warn" and c.detail_key == "cfg.accounting.missing_mixed"
    assert c.params["covered"] == "b"
    assert c.params["uncovered"] == "c, d"


async def test_accounting_warn_when_the_controller_covers_every_missing_site(session):
    c = await _acct(session, cfg(), sites=("a", "b"), lookup_sites=("a", "b"))
    assert c.state == "warn" and c.detail_key == "cfg.accounting.missing_covered"
    assert c.params["covered"] == "a, b"


async def test_accounting_off_variant(session):
    c = await _acct(session, cfg(accounting=False), sites=("a",))
    assert c.state == "todo" and c.detail_key == "cfg.accounting.off"
    import json
    from pathlib import Path

    for lang in ("en", "it"):
        text = json.loads(
            (Path(__file__).parent.parent / "mazeid/i18n" / f"{lang}.json").read_text()
        )
        assert "only from" not in text["cfg.accounting.off"]
        assert "solo dal" not in text["cfg.accounting.off"]


async def test_accounting_without_enabled_sites_is_todo(session):
    c = await _acct(session, cfg(), sites=())
    assert c.state == "todo" and c.detail_key == "cfg.accounting.no_sites"


async def test_accounting_warn_names_only_uncovered_sites(session):
    c = await _acct(session, cfg(), sites=("a", "b"))
    assert c.state == "warn" and c.detail_key == "cfg.accounting.missing"
    assert c.params["uncovered"] == "a, b" and c.params["covered"] == ""
