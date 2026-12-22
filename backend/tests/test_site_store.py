import asyncio
import datetime as dt
import os
from ipaddress import IPv4Network

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from mazeid.models import AuditLog, AuthEvent, AuthResult, SiteRow, SitesVersion
from mazeid.services import site_store
from mazeid.services.site_store import SiteInput, SiteStoreError
from mazeid.sites import Site
from tests.factories import make_user

NOW = dt.datetime(2026, 11, 25, 12, 0, tzinfo=dt.UTC)


def _site(name: str, *subnets: str) -> Site:
    return Site(name, name.title(), tuple(IPv4Network(s) for s in subnets))


async def _seed(session, *sites: Site) -> None:
    assert await site_store.import_if_empty(session, sites)


async def _snapshot(session) -> tuple:
    rows = (await session.execute(select(SiteRow).order_by(SiteRow.name))).scalars().all()
    audits = (await session.execute(select(func.count()).select_from(AuditLog))).scalar_one()
    return (
        [(r.name, r.display, list(r.nas_subnets), r.is_default, r.enabled) for r in rows],
        audits,
        await site_store.read_version(session),
    )


async def _audits(session, action: str) -> list[AuditLog]:
    return list(
        (await session.execute(select(AuditLog).where(AuditLog.action == action))).scalars()
    )


def _event(site: str, nas_ip: str | None, hours: float, result=AuthResult.accept) -> AuthEvent:
    return AuthEvent(
        at=NOW - dt.timedelta(hours=hours), serial="ab", nas_ip=nas_ip, result=result, site=site
    )


# ---- import ---------------------------------------------------------------------------------


async def test_read_version_is_zero_without_row(session):
    assert await site_store.read_version(session) == 0


async def test_import_is_lenient(session):
    seeds = (_site("alpha", "10.0.0.0/16"), _site("bravo", "10.0.1.0/24"))
    assert await site_store.import_if_empty(session, seeds) is True
    rows = await site_store.load_all(session)
    assert [(r.name, r.is_default, r.position) for r in rows] == [
        ("alpha", True, 0),
        ("bravo", False, 1),
    ]
    assert rows[0].nas_subnets == ["10.0.0.0/16"]
    assert await site_store.read_version(session) == 1
    assert all(site_store.site_problems(r, rows) for r in rows)
    imports = await _audits(session, "site.import")
    assert len(imports) == 1
    assert imports[0].actor_id is None
    assert imports[0].detail["names"] == ["alpha", "bravo"]

    before = await _snapshot(session)
    assert await site_store.import_if_empty(session, (_site("charlie"),)) is False
    assert await _snapshot(session) == before


async def test_import_without_subnets_two_sites_needs_attention(session):
    await _seed(session, _site("alpha"), _site("bravo"))
    rows = await site_store.load_all(session)
    assert site_store.site_problems(rows[0], rows) == [("error.site_subnets_required", {})]


def test_to_sites_enabled_only_default_first():
    rows = [
        SiteRow(name="a", display="A", nas_subnets=[], is_default=False, enabled=True, position=0),
        SiteRow(
            name="b",
            display="B",
            nas_subnets=["10.0.0.0/24"],
            is_default=True,
            enabled=True,
            position=1,
        ),
        SiteRow(name="c", display="C", nas_subnets=[], is_default=False, enabled=False, position=2),
    ]
    sites = site_store.to_sites(rows)
    assert [s.name for s in sites] == ["b", "a"]
    assert sites[0].nas_subnets == (IPv4Network("10.0.0.0/24"),)


def test_site_problems_empty_for_disabled_row():
    a = SiteRow(
        name="a",
        display="A",
        nas_subnets=["10.0.0.0/24"],
        is_default=True,
        enabled=True,
        position=0,
    )
    b = SiteRow(
        name="b",
        display="B",
        nas_subnets=["10.0.0.0/24"],
        is_default=False,
        enabled=False,
        position=1,
    )
    assert site_store.site_problems(b, [a, b]) == []
    assert site_store.site_problems(a, [a, b]) == []


# ---- parse_subnets --------------------------------------------------------------------------


def test_parse_subnets():
    assert site_store.parse_subnets("10.0.0.5/24\n 10.1.0.0/16 , 192.168.1.0/24\n\n") == [
        "10.0.0.0/24",
        "10.1.0.0/16",
        "192.168.1.0/24",
    ]
    assert site_store.parse_subnets("  ") == []
    with pytest.raises(SiteStoreError) as exc:
        site_store.parse_subnets("10.0.0.0/24\nnope")
    assert exc.value.key == "error.site_subnet"
    assert exc.value.params == {"value": "nope"}


# ---- create ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("data", "key"),
    [
        (SiteInput("Bad Name", "X", ["10.9.0.0/24"]), "error.site_name"),
        (SiteInput("bad\n", "X", ["10.9.0.0/24"]), "error.site_name"),
        (SiteInput("alpha", "X", ["10.9.0.0/24"]), "error.site_exists"),
        (SiteInput("old", "X", ["10.9.0.0/24"]), "error.site_exists"),
        (SiteInput("new", "  ", ["10.9.0.0/24"]), "error.site_display"),
        (SiteInput("new", "x" * 65, ["10.9.0.0/24"]), "error.site_display"),
        (SiteInput("new", "a\x00b", ["10.9.0.0/24"]), "error.site_display"),
        (SiteInput("new", "New", ["10.9.0.0/33"]), "error.site_subnet"),
        (SiteInput("new", "New", ["10.0.0.128/25"]), "error.site_overlap"),
        (SiteInput("new", "New", []), "error.site_subnets_required"),
    ],
)
async def test_create_validates(session, data, key):
    actor = await make_user(session)
    await _seed(session, _site("alpha", "10.0.0.0/24"), _site("old", "10.5.0.0/24"))
    await site_store.set_enabled(session, "old", False, actor)
    await session.commit()
    before = await _snapshot(session)
    with pytest.raises(SiteStoreError) as exc:
        await site_store.create_site(session, data, actor)
    assert exc.value.key == key
    if key == "error.site_overlap":
        assert exc.value.params == {"other": "alpha"}
    await session.commit()
    assert await _snapshot(session) == before


async def test_create_second_site_while_default_has_no_subnets(session):
    actor = await make_user(session)
    await _seed(session, _site("alpha"))
    await session.commit()
    before = await _snapshot(session)
    with pytest.raises(SiteStoreError) as exc:
        await site_store.create_site(session, SiteInput("bravo", "B", ["10.1.0.0/24"]), actor)
    assert exc.value.key == "error.site_subnets_required"
    await session.commit()
    assert await _snapshot(session) == before


async def test_overlap_with_disabled_site_is_allowed(session):
    actor = await make_user(session)
    await _seed(session, _site("alpha", "10.0.0.0/24"), _site("old", "10.5.0.0/24"))
    await site_store.set_enabled(session, "old", False, actor)
    row = await site_store.create_site(session, SiteInput("new", "New", ["10.5.0.0/16"]), actor)
    await session.commit()
    assert row.enabled and not row.is_default
    assert row.nas_subnets == ["10.5.0.0/16"]


async def test_create_audits_and_bumps_version(session):
    actor = await make_user(session)
    await _seed(session, _site("alpha", "10.0.0.0/24"), _site("bravo", "10.1.0.0/24"))
    version = await site_store.read_version(session)
    row = await site_store.create_site(
        session, SiteInput("charlie", " Charlie ", ["10.2.0.9/24"]), actor
    )
    await session.commit()
    assert (row.display, row.nas_subnets, row.position) == ("Charlie", ["10.2.0.0/24"], 2)
    assert await site_store.read_version(session) == version + 1
    (audit,) = await _audits(session, "site.create")
    assert audit.actor_id == actor.id
    assert audit.target == "site:charlie"
    assert audit.detail == {"display": "Charlie", "nas_subnets": ["10.2.0.0/24"]}


# ---- update ---------------------------------------------------------------------------------


async def test_update_cannot_rename(session):
    actor = await make_user(session)
    await _seed(session, _site("alpha", "10.0.0.0/24"), _site("bravo", "10.1.0.0/24"))
    version = await site_store.read_version(session)
    row = await site_store.update_site(session, "bravo", "Bravo HQ", ["10.1.0.0/23"], actor)
    await session.commit()
    assert (row.name, row.display, row.nas_subnets) == ("bravo", "Bravo HQ", ["10.1.0.0/23"])
    assert await site_store.read_version(session) == version + 1
    (audit,) = await _audits(session, "site.update")
    assert audit.target == "site:bravo"
    assert audit.detail == {
        "old": {"display": "Bravo", "nas_subnets": ["10.1.0.0/24"]},
        "new": {"display": "Bravo HQ", "nas_subnets": ["10.1.0.0/23"]},
    }
    with pytest.raises(TypeError):
        await site_store.update_site(  # type: ignore[call-arg]
            session, "bravo", "B", [], actor, new_name="x"
        )


async def test_update_validates_and_writes_nothing(session):
    actor = await make_user(session)
    await _seed(session, _site("alpha", "10.0.0.0/24"), _site("bravo", "10.1.0.0/24"))
    await session.commit()
    before = await _snapshot(session)
    for args, key in [
        (("bravo", "B", ["10.0.0.0/16"]), "error.site_overlap"),
        (("bravo", "B", []), "error.site_subnets_required"),
        (("bravo", "", ["10.1.0.0/24"]), "error.site_display"),
        (("nope", "B", ["10.9.0.0/24"]), "error.site_not_found"),
    ]:
        with pytest.raises(SiteStoreError) as exc:
            await site_store.update_site(session, *args, actor)
        assert exc.value.key == key
    await session.commit()
    assert await _snapshot(session) == before


async def test_update_fixes_imported_sites_one_at_a_time(session):
    actor = await make_user(session)
    await _seed(session, _site("alpha"), _site("bravo"))
    await site_store.update_site(session, "alpha", "Alpha", ["10.0.0.0/24"], actor)
    await site_store.update_site(session, "bravo", "Bravo", ["10.1.0.0/24"], actor)
    rows = await site_store.load_all(session)
    assert not any(site_store.site_problems(r, rows) for r in rows)


async def test_update_sees_rows_changed_by_another_session(session):
    """Rows already in the identity map are re-read after the lock (populate_existing)."""
    actor = await make_user(session)
    await _seed(session, _site("alpha", "10.0.0.0/24"), _site("bravo", "10.1.0.0/24"))
    await session.commit()
    await site_store.load_all(session)  # alpha now cached in this session
    engine = create_async_engine(os.environ["WIFI_DATABASE_URL"])
    try:
        async with AsyncSession(engine) as other:
            await site_store.update_site(other, "alpha", "Alpha", ["10.2.0.0/24"], actor)
            await other.commit()
    finally:
        await engine.dispose()
    await session.commit()
    with pytest.raises(SiteStoreError) as exc:
        await site_store.update_site(session, "bravo", "Bravo", ["10.2.0.0/25"], actor)
    assert exc.value.params == {"other": "alpha"}


# ---- enable / disable -----------------------------------------------------------------------


async def test_disable_rules(session):
    actor = await make_user(session)
    await _seed(session, _site("alpha"))
    with pytest.raises(SiteStoreError) as exc:
        await site_store.set_enabled(session, "alpha", False, actor)
    assert exc.value.key == "error.site_last_enabled"

    await site_store.update_site(session, "alpha", "Alpha", ["10.0.0.0/24"], actor)
    await site_store.create_site(session, SiteInput("bravo", "B", ["10.1.0.0/24"]), actor)
    with pytest.raises(SiteStoreError) as exc:
        await site_store.set_enabled(session, "alpha", False, actor)
    assert exc.value.key == "error.site_default_disabled"

    version = await site_store.read_version(session)
    row = await site_store.set_enabled(session, "bravo", False, actor)
    assert row.enabled is False
    assert await site_store.read_version(session) == version + 1
    (audit,) = await _audits(session, "site.disable")
    assert audit.target == "site:bravo"
    assert audit.detail == {"old": {"enabled": True}, "new": {"enabled": False}}

    # While bravo is disabled a new site takes an overlapping subnet; enabling bravo is refused.
    await site_store.create_site(session, SiteInput("charlie", "C", ["10.1.0.0/16"]), actor)
    await session.commit()
    before = await _snapshot(session)
    with pytest.raises(SiteStoreError) as exc:
        await site_store.set_enabled(session, "bravo", True, actor)
    assert (exc.value.key, exc.value.params) == ("error.site_overlap", {"other": "charlie"})
    await session.commit()
    assert await _snapshot(session) == before

    await site_store.update_site(session, "charlie", "C", ["10.2.0.0/24"], actor)
    row = await site_store.set_enabled(session, "bravo", True, actor)
    assert row.enabled is True
    assert len(await _audits(session, "site.enable")) == 1


async def test_enable_second_site_requires_subnets_everywhere(session):
    actor = await make_user(session)
    await _seed(session, _site("alpha", "10.0.0.0/24"), _site("bravo", "10.1.0.0/24"))
    await site_store.set_enabled(session, "bravo", False, actor)
    await site_store.update_site(session, "alpha", "Alpha", [], actor)
    with pytest.raises(SiteStoreError) as exc:
        await site_store.set_enabled(session, "bravo", True, actor)
    assert exc.value.key == "error.site_subnets_required"


async def test_set_enabled_unknown_site(session):
    actor = await make_user(session)
    await _seed(session, _site("alpha"))
    with pytest.raises(SiteStoreError) as exc:
        await site_store.set_enabled(session, "nope", False, actor)
    assert exc.value.key == "error.site_not_found"


# ---- default --------------------------------------------------------------------------------


async def _defaults(session) -> list[str]:
    q = select(SiteRow.name).where(SiteRow.is_default, SiteRow.enabled)
    return list((await session.execute(q)).scalars())


async def test_make_default_swaps(session):
    actor = await make_user(session)
    await _seed(
        session,
        _site("alpha", "10.0.0.0/24"),
        _site("bravo", "10.1.0.0/24"),
        _site("charlie", "10.2.0.0/24"),
    )
    for target in ("charlie", "alpha", "bravo", "alpha", "charlie"):
        version = await site_store.read_version(session)
        await site_store.make_default(session, target, actor)
        await session.commit()
        assert await _defaults(session) == [target]
        assert await site_store.read_version(session) == version + 1
    audits = await _audits(session, "site.default")
    assert len(audits) == 5
    assert audits[0].target == "site:charlie"
    assert audits[0].detail == {"old": "alpha", "new": "charlie"}


async def test_make_default_refuses_unknown_and_disabled(session):
    actor = await make_user(session)
    await _seed(session, _site("alpha", "10.0.0.0/24"), _site("bravo", "10.1.0.0/24"))
    await site_store.set_enabled(session, "bravo", False, actor)
    await session.commit()
    before = await _snapshot(session)
    for name, key in [("nope", "error.site_not_found"), ("bravo", "error.site_default_disabled")]:
        with pytest.raises(SiteStoreError) as exc:
            await site_store.make_default(session, name, actor)
        assert exc.value.key == key
    await session.commit()
    assert await _snapshot(session) == before


async def test_concurrent_default_leaves_one_default(session):
    actor = await make_user(session)
    await _seed(
        session,
        _site("alpha", "10.0.0.0/24"),
        _site("bravo", "10.1.0.0/24"),
        _site("charlie", "10.2.0.0/24"),
    )
    await session.commit()
    engine = create_async_engine(os.environ["WIFI_DATABASE_URL"])

    async def make(name: str) -> None:
        async with AsyncSession(engine) as s:
            await site_store.make_default(s, name, actor)
            await s.commit()

    try:
        for _ in range(5):
            await asyncio.wait_for(asyncio.gather(make("bravo"), make("charlie")), timeout=10)
            assert len(await _defaults(session)) == 1
            await session.commit()
    finally:
        await engine.dispose()
    version = (await session.execute(select(SitesVersion.version))).scalar_one()
    assert version == 1 + 10


async def test_import_truncates_long_display(session):
    long = "x" * 65
    await _seed(session, Site("alpha", long, ()))
    (row,) = await site_store.load_all(session)
    assert row.display == "x" * 64
    assert site_store.site_problems(row, [row]) == []


async def test_import_drops_characters_postgres_refuses(session):
    await _seed(session, Site("alpha", "Al\x00ph\ud800a", ()))
    (row,) = await site_store.load_all(session)
    assert row.display == "Alpha"


def test_site_problems_flags_bad_display():
    def row(display: str) -> SiteRow:
        return SiteRow(
            name="alpha", display=display, nas_subnets=[], is_default=True, enabled=True, position=0
        )

    for bad in ("x" * 65, "Al\u200bpha", "Al\npha", "  "):
        assert site_store.site_problems(row(bad), []) == [("error.site_display", {})], bad
    assert site_store.site_problems(row("Alpha"), []) == []
    disabled = row("x" * 65)
    disabled.enabled = False
    assert site_store.site_problems(disabled, []) == []


async def test_import_flags_bad_display(session):
    await _seed(session, Site("alpha", "Al\u200bpha", (IPv4Network("10.0.0.0/24"),)))
    rows = await site_store.load_all(session)
    assert site_store.site_problems(rows[0], rows) == [("error.site_display", {})]


# ---- impact ---------------------------------------------------------------------------------


def _kinds(impacts) -> dict[str, dict]:
    return {i.kind: i.params for i in impacts}


async def test_impact_second_and_single_site(session):
    actor = await make_user(session)
    await _seed(session, _site("alpha", "10.0.0.0/24"))
    rows = await site_store.load_all(session)
    kw = dict(new_subnets=["10.1.0.0/24"], becomes_default=False, sync_minutes=15, now=NOW)
    new = await site_store.impact_of(session, rows, name=None, enabling=None, **kw)
    assert _kinds(new) == {"second_site": {"minutes": 15}}

    await site_store.create_site(session, SiteInput("bravo", "B", ["10.1.0.0/24"]), actor)
    rows = await site_store.load_all(session)
    third = await site_store.impact_of(
        session, rows, name=None, enabling=None, **{**kw, "new_subnets": ["10.2.0.0/24"]}
    )
    assert _kinds(third) == {}

    off = await site_store.impact_of(
        session,
        rows,
        name="bravo",
        new_subnets=None,
        enabling=False,
        becomes_default=False,
        sync_minutes=15,
        now=NOW,
    )
    assert _kinds(off) == {"single_site": {}, "nas_quiet": {}}  # no joins at bravo in 24 h

    await site_store.set_enabled(session, "bravo", False, actor)
    rows = await site_store.load_all(session)
    on = await site_store.impact_of(
        session,
        rows,
        name="bravo",
        new_subnets=None,
        enabling=True,
        becomes_default=False,
        sync_minutes=15,
        now=NOW,
    )
    assert _kinds(on) == {"second_site": {"minutes": 15}}

    default = await site_store.impact_of(
        session,
        rows,
        name="alpha",
        new_subnets=None,
        enabling=None,
        becomes_default=True,
        sync_minutes=15,
        now=NOW,
    )
    assert _kinds(default) == {}
    await site_store.set_enabled(session, "bravo", True, actor)
    rows = await site_store.load_all(session)
    default = await site_store.impact_of(
        session,
        rows,
        name="bravo",
        new_subnets=None,
        enabling=None,
        becomes_default=True,
        sync_minutes=15,
        now=NOW,
    )
    assert _kinds(default) == {"default_change": {}}


async def test_impact_nas_lost_counts_addresses(session):
    await _seed(session, _site("alpha", "10.0.0.0/16"), _site("bravo", "10.1.0.0/24"))
    session.add_all(
        [
            _event("alpha", "10.0.0.2", 1),
            _event("alpha", "10.0.0.2", 2),
            _event("alpha", "10.0.5.3", 3, result=AuthResult.reject),
            _event("alpha", "10.0.9.4", 5),
            _event("alpha", None, 1),
            _event("alpha", "not-an-ip", 1),
            _event("alpha", "10.0.7.7", 30),  # older than 24 h
            _event("bravo", "10.1.0.2", 1),
        ]
    )
    await session.flush()
    rows = await site_store.load_all(session)
    common = dict(becomes_default=False, sync_minutes=15, now=NOW)

    narrowed = await site_store.impact_of(
        session, rows, name="alpha", new_subnets=["10.0.0.0/24"], enabling=None, **common
    )
    assert _kinds(narrowed) == {
        "nas_lost": {"addresses": ["10.0.0.2", "10.0.5.3", "10.0.9.4"], "lost": 2}
    }

    cleared = await site_store.impact_of(
        session, rows, name="alpha", new_subnets=[], enabling=None, **common
    )
    assert _kinds(cleared)["nas_lost"]["lost"] == 0

    off = await site_store.impact_of(
        session, rows, name="alpha", new_subnets=None, enabling=False, **common
    )
    assert _kinds(off)["nas_lost"] == {
        "addresses": ["10.0.0.2", "10.0.5.3", "10.0.9.4"],
        "lost": 3,
    }

    quiet = await site_store.impact_of(
        session,
        rows,
        name="bravo",
        new_subnets=["10.1.0.0/24"],
        enabling=None,
        **{**common, "now": NOW + dt.timedelta(days=2)},
    )
    assert _kinds(quiet) == {"nas_quiet": {}}

    quiet_off = await site_store.impact_of(
        session,
        rows,
        name="bravo",
        new_subnets=None,
        enabling=False,
        **{**common, "now": NOW + dt.timedelta(days=2)},
    )
    assert _kinds(quiet_off) == {"single_site": {}, "nas_quiet": {}}

    display_only = await site_store.impact_of(
        session, rows, name="bravo", new_subnets=None, enabling=None, **common
    )
    assert _kinds(display_only) == {}


async def test_suggest_subnets(session):
    await _seed(session, _site("alpha"))
    session.add_all(
        [
            _event("alpha", "10.0.1.20", 1),
            _event("alpha", "10.0.1.30", 24 * 3),
            _event("alpha", "192.168.5.9", 24 * 6),
            _event("alpha", "10.0.2.1", 1, result=AuthResult.reject),
            _event("alpha", "10.0.3.1", 24 * 8),
            _event("alpha", None, 1),
            _event("alpha", "bad", 1),
            _event("bravo", "10.0.4.1", 1),
        ]
    )
    await session.flush()
    assert await site_store.suggest_subnets(session, "alpha", NOW) == [
        "10.0.1.0/24",
        "192.168.5.0/24",
    ]
