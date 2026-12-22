"""The per-pod site registry: lazy first load, interval-gated refresh, last good state on errors."""

import asyncio
import json
from ipaddress import IPv4Network
from types import SimpleNamespace

import pytest
from prometheus_client import REGISTRY

from mazeid.models import SiteRow
from mazeid.services import site_store
from mazeid.services.site_store import SiteInput
from mazeid.site_registry import SiteRegistry
from mazeid.sites import Site
from tests.factories import make_app, make_client, make_user


def _site(name: str, *subnets: str) -> Site:
    return Site(name, name.title(), tuple(IPv4Network(s) for s in subnets))


SEEDS = (_site("alpha", "10.0.0.0/16"), _site("bravo", "10.20.0.0/16"))


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def _state() -> SimpleNamespace:
    return SimpleNamespace(ip_lookups={}, ip_lookup=None, sites=(), site_labels={})


def _names(state) -> list[str]:
    return [s.name for s in state.sites]


@pytest.fixture
def multi(web_settings, tmp_path):
    path = tmp_path / "sites.json"
    path.write_text(
        json.dumps(
            [
                {"name": "alpha", "display": "Alpha", "nas_subnets": ["10.0.0.0/16"]},
                {"name": "bravo", "display": "Bravo", "nas_subnets": ["10.20.0.0/16"]},
            ]
        )
    )
    return web_settings.model_copy(update={"sites_file": str(path)})


async def test_first_use_imports_and_loads(multi, session):
    app = make_app(multi, session)
    registry = app.state.site_registry
    assert not registry.loaded
    await registry.ensure_fresh(session)
    rows = await site_store.load_all(session)
    assert [(r.name, r.is_default) for r in rows] == [("alpha", True), ("bravo", False)]
    assert _names(app.state) == ["alpha", "bravo"]
    assert app.state.site_labels == {"alpha": "Alpha", "bravo": "Bravo"}
    assert registry.enabled_names() == ["alpha", "bravo"]


async def test_first_request_loads_sites_lazily(multi, session):
    admin = await make_user(session, groups=("wifi-admin",))
    await session.commit()
    app = make_app(multi, session)
    from tests.factories import auth_client

    async with auth_client(multi, session, admin, app=app) as c:
        assert (await c.get("/admin")).status_code == 200
    assert app.state.site_registry.loaded
    assert await session.get(SiteRow, "alpha") is not None


async def test_other_pod_sees_change_after_interval(session):
    clock = Clock()
    a_state, b_state = _state(), _state()
    a = SiteRegistry(a_state, SEEDS, clock=clock)
    b = SiteRegistry(b_state, SEEDS, clock=clock)
    await a.ensure_fresh(session)
    await b.ensure_fresh(session)
    actor = await make_user(session, groups=("wifi-admin",))

    await site_store.create_site(session, SiteInput("charlie", "Charlie", ["10.30.0.0/16"]), actor)
    await session.commit()
    await a.refresh_now(session)
    assert _names(a_state) == ["alpha", "bravo", "charlie"]

    clock.t += 9.9
    await b.ensure_fresh(session)
    assert _names(b_state) == ["alpha", "bravo"]  # within the interval: no version read
    clock.t += 0.1
    await b.ensure_fresh(session)
    assert _names(b_state) == ["alpha", "bravo", "charlie"]
    assert b_state.site_labels["charlie"] == "Charlie"

    await site_store.set_enabled(session, "charlie", False, actor)
    await session.commit()
    await a.refresh_now(session)
    assert _names(a_state) == ["alpha", "bravo"]
    await b.ensure_fresh(session)
    assert "charlie" in _names(b_state)  # interval not elapsed yet
    clock.t += 10
    await b.ensure_fresh(session)
    assert _names(b_state) == ["alpha", "bravo"]
    assert b_state.site_labels["charlie"] == "Charlie"  # history keeps the label


async def test_check_now_ignores_the_interval(session):
    clock = Clock()
    a, b = SiteRegistry(_state(), SEEDS, clock=clock), SiteRegistry(_state(), SEEDS, clock=clock)
    await a.ensure_fresh(session)
    await b.ensure_fresh(session)
    actor = await make_user(session, groups=("wifi-admin",))
    await site_store.create_site(session, SiteInput("delta", "Delta", ["10.40.0.0/16"]), actor)
    await session.commit()
    await b.check_now(session)
    assert b.enabled_names() == ["alpha", "bravo", "delta"]


async def test_refresh_failure_keeps_last_good(session, monkeypatch, caplog):
    clock = Clock()
    state = _state()
    registry = SiteRegistry(state, SEEDS, clock=clock)
    await registry.ensure_fresh(session)
    before = (state.sites, state.site_labels)

    calls = []

    async def boom(sess):
        calls.append(1)
        raise RuntimeError("db gone")

    monkeypatch.setattr(site_store, "read_version", boom)
    clock.t += 10
    await registry.ensure_fresh(session)  # no exception
    assert calls == [1]
    assert (state.sites, state.site_labels) == before
    assert "RuntimeError" in caplog.text
    await registry.ensure_fresh(session)  # the failed check counts: no retry within the interval
    assert calls == [1]
    # the session is usable again after the rollback
    assert await session.get(SiteRow, "alpha") is not None


async def test_never_loaded_raises(session, monkeypatch):
    async def boom(sess, seeds):
        raise RuntimeError("db gone")

    monkeypatch.setattr(site_store, "import_if_empty", boom)
    state = _state()
    registry = SiteRegistry(state, SEEDS, clock=Clock())
    with pytest.raises(RuntimeError):
        await registry.ensure_fresh(session)
    assert not registry.loaded
    assert state.sites == ()


async def test_new_site_series_precreated(session):
    labels = {"result": "accept", "reason": "none", "site": "charlie-series"}
    name = "mazeid_radius_requests_total"
    assert REGISTRY.get_sample_value(name, labels) is None
    registry = SiteRegistry(_state(), SEEDS, clock=Clock())
    await registry.ensure_fresh(session)
    actor = await make_user(session, groups=("wifi-admin",))
    await site_store.create_site(session, SiteInput("charlie-series", "C", ["10.50.0.0/16"]), actor)
    await session.commit()
    await registry.refresh_now(session)
    assert REGISTRY.get_sample_value(name, labels) == 0.0
    reject = {"result": "reject", "reason": "no_vlan", "site": "charlie-series"}
    assert REGISTRY.get_sample_value(name, reject) == 0.0


async def test_ip_lookup_follows_default_site(session):
    state = _state()
    state.ip_lookups = {"alpha": "A", "bravo": "B"}
    state.ip_lookup = "A"
    registry = SiteRegistry(state, SEEDS, clock=Clock())
    await registry.ensure_fresh(session)
    assert state.ip_lookup == "A"
    actor = await make_user(session, groups=("wifi-admin",))
    await site_store.make_default(session, "bravo", actor)
    await session.commit()
    await registry.refresh_now(session)
    assert state.ip_lookup == "B"
    assert registry.enabled_names()[0] == "bravo"


async def test_fresh_sites_dependency_on_devices_page(multi, session):
    user = await make_user(session, groups=("family",))
    await session.commit()
    app = make_app(multi, session)
    from tests.factories import auth_client

    async with auth_client(multi, session, user, app=app) as c:
        assert (await c.get("/devices")).status_code == 200
    assert app.state.site_registry.loaded


async def test_healthz_does_not_load_sites(multi, session):
    app = make_app(multi, session)
    async with make_client(app) as c:
        assert (await c.get("/healthz")).status_code == 200
    assert not app.state.site_registry.loaded


async def test_lifespan_loads_sites_before_serving(multi, session):
    from mazeid.main import create_app

    app = create_app(multi)
    async with app.router.lifespan_context(app):
        assert app.state.site_registry.loaded
        assert app.state.site_labels == {"alpha": "Alpha", "bravo": "Bravo"}
    session.expire_all()
    assert await session.get(SiteRow, "bravo") is not None


async def test_slow_load_never_replaces_a_later_one(session, monkeypatch):
    """A load that started first but finishes last must not revert the list a later load
    installed."""
    state = _state()
    registry = SiteRegistry(state, SEEDS, clock=Clock())
    await registry.ensure_fresh(session)
    real_load_all = site_store.load_all
    release = asyncio.Event()
    slow_reading = asyncio.Event()
    calls = 0

    async def load_all(sess):
        nonlocal calls
        calls += 1
        rows = await real_load_all(sess)
        if calls == 1:  # the slow load: holds the list from before the edit
            stale = [r.name for r in rows]
            slow_reading.set()
            await release.wait()
            return [r for r in await real_load_all(sess) if r.name in stale]
        return rows

    monkeypatch.setattr(site_store, "load_all", load_all)
    slow = asyncio.create_task(registry.refresh_now(session))
    await slow_reading.wait()
    actor = await make_user(session, groups=("wifi-admin",))
    await site_store.create_site(session, SiteInput("echo", "Echo", ["10.60.0.0/16"]), actor)
    await session.flush()
    await registry.refresh_now(session)  # started later, finishes first
    assert registry.enabled_names() == ["alpha", "bravo", "echo"]
    release.set()
    await slow
    assert registry.enabled_names() == ["alpha", "bravo", "echo"]


async def test_lower_database_version_installs(session, monkeypatch):
    """After a database restore the version goes back: the next check still installs."""
    clock = Clock()
    registry = SiteRegistry(_state(), SEEDS, clock=clock)
    await registry.ensure_fresh(session)
    actor = await make_user(session, groups=("wifi-admin",))
    await site_store.create_site(session, SiteInput("echo", "Echo", ["10.60.0.0/16"]), actor)
    await session.commit()
    await registry.refresh_now(session)
    newest = await site_store.read_version(session)
    real_load_all = site_store.load_all

    async def restored_version(sess):
        return newest - 1

    async def restored_rows(sess):
        return [r for r in await real_load_all(sess) if r.name != "echo"]

    monkeypatch.setattr(site_store, "read_version", restored_version)
    monkeypatch.setattr(site_store, "load_all", restored_rows)
    clock.t += 10
    await registry.ensure_fresh(session)
    assert registry.enabled_names() == ["alpha", "bravo"]


async def test_first_load_warns_when_file_differs(session, caplog):
    first = SiteRegistry(_state(), SEEDS, from_file=True, clock=Clock())
    await first.ensure_fresh(session)  # imports: nothing differs
    assert "differs" not in caplog.text
    actor = await make_user(session, groups=("wifi-admin",))
    await site_store.update_site(session, "bravo", "Bravo Two", ["10.20.0.0/16"], actor)
    await session.commit()

    caplog.clear()
    no_file = SiteRegistry(_state(), SEEDS, clock=Clock())
    await no_file.ensure_fresh(session)
    assert "differs" not in caplog.text

    caplog.clear()
    restarted = SiteRegistry(_state(), SEEDS, from_file=True, clock=Clock())
    await restarted.ensure_fresh(session)
    lines = [r.getMessage() for r in caplog.records if "differs" in r.getMessage()]
    assert lines == ["sites file differs from the database for site bravo; the database is used"]
    await restarted.refresh_now(session)
    await restarted.check_now(session)
    assert len([r for r in caplog.records if "differs" in r.getMessage()]) == 1


async def test_first_load_warns_about_unused_ip_lookups(session, caplog):
    state = _state()
    state.ip_lookups = {"alpha": "A", "zulu": "Z"}
    registry = SiteRegistry(state, SEEDS, clock=Clock())
    await registry.ensure_fresh(session)
    lines = [r.getMessage() for r in caplog.records if "ip_lookup" in r.getMessage()]
    assert lines == ["ip_lookup configured for zulu, which is not an enabled site; it is unused"]
    await registry.refresh_now(session)
    assert len([r for r in caplog.records if "ip_lookup" in r.getMessage()]) == 1
