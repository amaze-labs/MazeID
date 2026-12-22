import json
from ipaddress import IPv4Network

import pytest

from mazeid.config import Settings
from mazeid.main import create_app
from mazeid.services.omada import OmadaClient
from mazeid.services.unifi import UnifiClient
from mazeid.sites import (
    Site,
    SiteError,
    build_ip_lookups,
    load_lookup_configs,
    load_site_seeds,
    resolve_site,
)


def _settings(**kw) -> Settings:
    return Settings(env="dev", **kw)


def _file(tmp_path, data) -> str:
    p = tmp_path / "sites.json"
    p.write_text(json.dumps(data))
    return str(p)


OMADA = {
    "kind": "omada",
    "url": "https://192.0.2.10",
    "omadac_id": "oc",
    "site_id": "sid",
    "client_id_env": "T_CID",
    "client_secret_env": "T_SEC",
}


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("T_CID", "the-id")
    monkeypatch.setenv("T_SEC", "hunter2-secret")


def test_no_file_is_one_default_site_from_single_site_settings():
    (site,) = load_site_seeds(_settings())
    assert (site.name, site.display, site.nas_subnets) == ("default", "default", ())
    assert load_lookup_configs(_settings()) == {}
    omada = _settings(
        omada_url="https://c",
        omada_omadac_id="o",
        omada_site_id="s",
        omada_client_id="i",
        omada_client_secret="x",
        default_site="home",
    )
    (site,) = load_site_seeds(omada)
    cfg = load_lookup_configs(omada).get("home")
    assert site.name == "home" and cfg is not None and cfg.kind == "omada"
    assert cfg.url == "https://c" and cfg.client_secret.get_secret_value() == "x"
    unifi = _settings(ip_lookup="unifi", unifi_url="https://u", unifi_api_key="k")
    cfg = load_lookup_configs(unifi)["default"]
    assert cfg is not None and cfg.kind == "unifi" and cfg.site_id == "default"


def test_default_site_name_is_validated():
    with pytest.raises(ValueError, match="site name"):
        load_site_seeds(_settings(default_site="Bad Name"))


def test_file_sites_parse_and_secrets_come_from_env(tmp_path, env):
    path = _file(
        tmp_path,
        [
            {
                "name": "alpha",
                "display": "Alpha",
                "nas_subnets": ["10.0.70.0/24"],
                "ip_lookup": OMADA,
            }
        ],
    )
    settings = _settings(sites_file=path)
    (site,) = load_site_seeds(settings)
    assert site.nas_subnets == (IPv4Network("10.0.70.0/24"),)
    cfg = load_lookup_configs(settings).get("alpha")
    assert cfg is not None
    assert cfg.client_id == "the-id" and cfg.client_secret.get_secret_value() == "hunter2-secret"
    assert "hunter2-secret" not in repr(site) and "hunter2-secret" not in str(cfg)


def test_unifi_site_reads_api_key_from_env(tmp_path, monkeypatch):
    monkeypatch.setenv("T_KEY", "unifi-key-value")
    lookup = {"kind": "unifi", "url": "https://u", "api_key_env": "T_KEY"}
    path = _file(tmp_path, [{"name": "u1", "ip_lookup": lookup}])
    settings = _settings(sites_file=path)
    (site,) = load_site_seeds(settings)
    cfg = load_lookup_configs(settings).get("u1")
    assert site.display == "u1" and cfg is not None
    assert cfg.api_key.get_secret_value() == "unifi-key-value"
    assert "unifi-key-value" not in repr(site)


def test_missing_secret_env_disables_that_lookup_only(tmp_path, monkeypatch, caplog):
    monkeypatch.delenv("T_CID", raising=False)
    monkeypatch.delenv("T_SEC", raising=False)
    path = _file(tmp_path, [{"name": "a", "ip_lookup": OMADA}, {"name": "b"}])
    settings = _settings(sites_file=path)
    assert [s.name for s in load_site_seeds(settings)] == ["a", "b"]
    assert load_lookup_configs(settings) == {}
    assert "site a" in caplog.text


@pytest.mark.parametrize(
    "data, match",
    [
        ([{"name": "Alpha"}], "site name"),
        ([{"name": "a" * 33}], "site name"),
        ([{"name": ""}], "site name"),
        ([{"name": "a_b"}], "site name"),
        ([{"name": "a"}, {"name": "a"}], "twice"),
        ([{"name": "a", "nas_subnets": ["nope"]}], "nas_subnets"),
        ([{"name": "a", "ip_lookup": {"kind": "x"}}], "kind"),
        ([{"name": "a", "ip_lookup": {"kind": "omada", "url": "u"}}], "omadac_id"),
        ([], "at least one"),
        ({"name": "a"}, "at least one"),
    ],
)
def test_bad_file_is_refused(tmp_path, data, match):
    with pytest.raises(ValueError, match=match):
        settings = _settings(sites_file=_file(tmp_path, data))
        load_site_seeds(settings)
        load_lookup_configs(settings)


def test_unreadable_or_invalid_json_is_refused(tmp_path):
    with pytest.raises(ValueError, match="WIFI_SITES_FILE"):
        load_site_seeds(_settings(sites_file=str(tmp_path / "missing.json")))
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(ValueError, match="WIFI_SITES_FILE"):
        load_site_seeds(_settings(sites_file=str(bad)))


def _site(name, *nets):
    return Site(name, name.title(), tuple(IPv4Network(n) for n in nets))


S = (_site("alpha", "10.0.0.0/16"), _site("bravo", "10.20.0.0/16"))


def test_unnamed_resolves_by_subnet():
    assert resolve_site(S, "", "10.20.70.1") == S[1]
    assert resolve_site(S, "", "10.0.70.5") == S[0]


def test_unnamed_outside_every_subnet_is_mismatch():
    assert resolve_site(S, "", "192.0.2.1") == SiteError("site_mismatch")
    assert resolve_site(S, "", "") == SiteError("site_mismatch")
    assert resolve_site(S, "", "fe80::1") == SiteError("site_mismatch")


def test_unnamed_single_site_without_subnets_is_default():
    only = (_site("alpha"),)
    assert resolve_site(only, "", "192.0.2.1") == only[0]
    assert resolve_site(only, "", "") == only[0]


def test_unnamed_default_without_subnets_catches_rest():
    sites = (_site("alpha"), _site("bravo", "10.20.0.0/16"))
    assert resolve_site(sites, "", "10.20.70.1") == sites[1]
    assert resolve_site(sites, "", "192.0.2.1") == sites[0]


def test_named_site_still_wins_and_is_checked():
    assert resolve_site(S, "alpha", "10.20.70.1") == SiteError("site_mismatch")
    assert resolve_site(S, "bravo", "10.20.70.1") == S[1]
    assert resolve_site(S, "Bravo", "10.20.0.1") == S[1]
    assert resolve_site(S, "nope", "10.0.70.5") == SiteError("unknown_site")
    assert resolve_site(S, "alpha", "") == SiteError("site_mismatch")
    assert resolve_site(S, "alpha", "fe80::1") == SiteError("site_mismatch")
    open_ = (_site("open"),)
    assert resolve_site(open_, "open", "192.0.2.1") == open_[0]


def test_lookup_configs_by_name(tmp_path, monkeypatch, env):
    monkeypatch.setenv("T_KEY", "k")
    path = _file(
        tmp_path,
        [
            {"name": "a", "ip_lookup": OMADA},
            {"name": "b"},
            {
                "name": "c",
                "ip_lookup": {"kind": "unifi", "url": "https://u", "api_key_env": "T_KEY"},
            },
        ],
    )
    settings = _settings(sites_file=path)
    configs = load_lookup_configs(settings)
    assert set(configs) == {"a", "c"}
    lookups, clients = build_ip_lookups(settings, configs)
    assert isinstance(lookups["a"], OmadaClient) and isinstance(lookups["c"], UnifiClient)
    assert len(clients) == 2


def test_app_builds_one_lookup_per_site(tmp_path, monkeypatch, env):
    monkeypatch.setenv("T_KEY", "k")
    path = _file(
        tmp_path,
        [
            {"name": "a", "ip_lookup": OMADA},
            {"name": "b"},
            {
                "name": "c",
                "ip_lookup": {"kind": "unifi", "url": "https://u", "api_key_env": "T_KEY"},
            },
        ],
    )
    app = create_app(_settings(sites_file=path, database_url="postgresql+asyncpg://x/y"))
    assert [s.name for s in app.state.sites] == ["a", "b", "c"]
    assert set(app.state.ip_lookups) == {"a", "c"}
    assert isinstance(app.state.ip_lookups["a"], OmadaClient)
    assert isinstance(app.state.ip_lookups["c"], UnifiClient)
    assert app.state.ip_lookup is app.state.ip_lookups["a"]


def test_app_without_file_keeps_single_site_behaviour():
    app = create_app(_settings(database_url="postgresql+asyncpg://x/y"))
    assert [s.name for s in app.state.sites] == ["default"]
    assert app.state.ip_lookups == {} and app.state.ip_lookup is None


def test_create_app_production_path_has_the_default_site_lookup():
    app = create_app(
        _settings(
            omada_url="https://c",
            omada_omadac_id="o",
            omada_site_id="s",
            omada_client_id="i",
            omada_client_secret="x",
            default_site="alpha",
        )
    )
    assert list(app.state.ip_lookups) == ["alpha"]
    assert isinstance(app.state.ip_lookups["alpha"], OmadaClient)
    assert app.state.ip_lookup is app.state.ip_lookups["alpha"]
