"""Registro attività rows read as sentences: one catalog string per audit
action, named values from the detail, escaped; anything unreadable falls back to the raw pairs."""

import html
import re
import uuid
from pathlib import Path
from string import Formatter

import pytest
from sqlalchemy import delete, select

from mazeid.i18n import LANGUAGES, catalog, get_translator
from mazeid.models import AuditLog, Platform
from mazeid.services.app_settings import set_install_language
from mazeid.services.devices import revoke_device, set_device_sites, set_vlan_override
from mazeid.services.install_links import create_link, create_renew_link
from mazeid.services.profile_store import save_security
from mazeid.web.audit_text import ACTIONS, BADGE, KEY, RULES, Names, badge_label, sentence
from tests.factories import auth_client, make_app, make_user
from tests.test_admin_web import ADMIN, make_device

PKG = Path(__file__).resolve().parents[1] / "mazeid"
T = get_translator("it")
EN = get_translator("en")
OWNER = str(uuid.uuid4())
NAMES = Names(users={OWNER: "tommaso"}, sites={"bravo": "Bravo", "alpha": "Alpha"})


def test_every_action_the_code_writes_has_a_sentence_in_both_languages():
    written: set[str] = set()
    for path in (PKG / "services").glob("*.py"):
        written |= set(
            re.findall(
                r'"((?:ap|device|install_link|link|profile|site|settings|user)\.[a-z_]+)"',
                path.read_text(),
            )
        )
    assert written == set(ACTIONS) == set(RULES), written ^ set(ACTIONS)
    for lang in LANGUAGES:
        keys = catalog(lang)
        for action in ACTIONS:
            assert KEY + action in keys, (lang, action)
        for key in keys:  # every variant belongs to a known action
            if key.startswith(KEY):
                assert any(key == KEY + a or key.startswith(KEY + a + ".") for a in ACTIONS), key


def _fields(text: str) -> set[str]:
    return {f for _, f, _, _ in Formatter().parse(text) if f}


def _row(action: str, detail: dict, target: str = "x") -> AuditLog:
    return AuditLog(action=action, target=target, detail=detail)


DEV = {"owner": OWNER, "name": "Telefono vecchio", "platform": "android", "serial": "ab"}
LINK = {"owner": OWNER, "name": "Pixel di lavoro", "platform": None}

# (action, detail, target, Italian sentence) — the details have the shapes the services write.
CASES = [
    ("device.create", DEV, "device:1", "Ha aggiunto «Telefono vecchio» per tommaso"),
    (
        "device.create",
        {**DEV, "install_link": str(uuid.uuid4())},
        "device:1",
        "Ha aggiunto «Telefono vecchio» per tommaso",
    ),
    ("device.revoke", DEV, "device:1", "Ha revocato «Telefono vecchio» di tommaso"),
    (
        "device.revoke",
        {**DEV, "by": "system", "reason": "superseded"},
        "device:1",
        "Ha ritirato il certificato sostituito di «Telefono vecchio» di tommaso",
    ),
    ("device.archive", DEV, "device:1", "Ha tolto dall'elenco «Telefono vecchio» di tommaso"),
    (
        "device.archive",
        {**DEV, "bulk": "1"},
        "device:1",
        "Ha tolto dall'elenco «Telefono vecchio» di tommaso",
    ),
    (
        "device.renew",
        {**DEV, "replaces": str(uuid.uuid4())},
        "device:2",
        "Ha rinnovato «Telefono vecchio» di tommaso: nuovo certificato",
    ),
    (
        "device.vlan_override",
        {**DEV, "old": None, "new": "107"},
        "device:1",
        "Ha impostato la VLAN 107 come deroga per «Telefono vecchio»",
    ),
    (
        "device.vlan_override",
        {**DEV, "old": "107", "new": None},
        "device:1",
        "Ha tolto la deroga VLAN di «Telefono vecchio»",
    ),
    (
        "device.site_vlan",
        {**DEV, "site": "bravo", "old": None, "new": "30"},
        "device:1",
        "Ha impostato la VLAN 30 per «Telefono vecchio» sul sito Bravo",
    ),
    (
        "device.site_vlan",
        {**DEV, "site": "bravo", "old": "30", "new": None},
        "device:1",
        "Ha tolto la VLAN di «Telefono vecchio» sul sito Bravo",
    ),
    (
        "device.sites",
        {**DEV, "old": None, "new": "alpha,bravo"},
        "device:1",
        "Ha limitato «Telefono vecchio» ai siti: Alpha, Bravo",
    ),
    (
        "device.sites",
        {**DEV, "old": "alpha", "new": None},
        "device:1",
        "Ha permesso a «Telefono vecchio» tutti i siti",
    ),
    (
        "device.sites",
        {**DEV, "old": "alpha", "new": ""},
        "device:1",
        "Ha limitato «Telefono vecchio» ai siti: nessuno",
    ),
    (
        "install_link.create",
        LINK,
        "install_link:1",
        "Ha creato un link di installazione per «Pixel di lavoro» di tommaso",
    ),
    (
        "install_link.redeem",
        {**LINK, "device": str(uuid.uuid4())},
        "install_link:1",
        "Ha usato il link di installazione per «Pixel di lavoro» di tommaso",
    ),
    (
        "install_link.revoke",
        LINK,
        "install_link:1",
        "Ha revocato il link di installazione per «Pixel di lavoro» di tommaso",
    ),
    (
        "install_link.wrong_user",
        LINK,
        "install_link:1",
        "Ha aperto con il proprio account il link di tommaso per «Pixel di lavoro»",
    ),
    (
        "link.renew",
        {**LINK, "device": str(uuid.uuid4())},
        "install_link:1",
        "Ha creato un link di rinnovo per «Pixel di lavoro» di tommaso",
    ),
    (
        "profile.update",
        {"security": "wpa3", "previous": "wpa2_wpa3", "deadline_days": 14},
        "profile:3",
        "Ha cambiato la modalità di sicurezza da «WPA2 e WPA3» a «Solo WPA3»; "
        "i profili precedenti valgono ancora 14 giorni",
    ),
    (
        "profile.update",
        {"security": "wpa2", "previous": "wpa3", "deadline_days": 0},
        "profile:4",
        "Ha cambiato la modalità di sicurezza da «Solo WPA3» a «Solo WPA2»; "
        "i profili precedenti non valgono più",
    ),
    (
        "settings.language",
        {"language": "en", "previous": "it"},
        "settings:language",
        "Ha impostato la lingua predefinita su English (prima: Italiano)",
    ),
    (
        "settings.language",
        {"language": "auto", "previous": None},
        "settings:language",
        "Ha impostato la lingua predefinita su Automatico",
    ),
    (
        "site.import",
        {"names": ["alpha", "bravo"]},
        "site:*",
        "Ha importato i siti dalla configurazione: Alpha, Bravo",
    ),
    (
        "site.create",
        {"display": "Bravo", "nas_subnets": ["10.20.0.0/16"]},
        "site:bravo",
        "Ha creato il sito «Bravo» con le subnet 10.20.0.0/16",
    ),
    (
        "site.create",
        {"display": "Bravo", "nas_subnets": []},
        "site:bravo",
        "Ha creato il sito «Bravo» senza subnet",
    ),
    (
        "site.update",
        {
            "old": {"display": "Brav", "nas_subnets": []},
            "new": {"display": "Bravo", "nas_subnets": ["10.0.0.0/16", "10.20.0.0/16"]},
        },
        "site:bravo",
        "Ha modificato il sito «Bravo»: subnet 10.0.0.0/16, 10.20.0.0/16",
    ),
    (
        "site.enable",
        {"old": {"enabled": False}, "new": {"enabled": True}},
        "site:bravo",
        "Ha abilitato il sito «Bravo»",
    ),
    (
        "site.disable",
        {"old": {"enabled": True}, "new": {"enabled": False}},
        "site:bravo",
        "Ha disattivato il sito «Bravo»",
    ),
    (
        "site.default",
        {"old": "alpha", "new": "bravo"},
        "site:bravo",
        "Ha reso «Bravo» il sito predefinito (prima: «Alpha»)",
    ),
    (
        "site.default",
        {"old": None, "new": "bravo"},
        "site:bravo",
        "Ha reso «Bravo» il sito predefinito",
    ),
    (
        "ap.rename",
        {"nas_key": "ap-1", "name": "Hall", "previous": "Lobby"},
        "ap:1",
        "Ha chiamato l'access point ap-1 «Hall» (prima: «Lobby»)",
    ),
    (
        "ap.rename",
        {"nas_key": "ap-1", "name": "Hall", "previous": None},
        "ap:1",
        "Ha chiamato l'access point ap-1 «Hall»",
    ),
    (
        "ap.rename",
        {"nas_key": "ap-1", "name": None, "previous": "Hall"},
        "ap:1",
        "Ha rimosso il nome dell'access point ap-1",
    ),
    (
        "user.create",
        {"username": "giulia.verdi", "source": "admin"},
        "user:1",
        "Ha aggiunto giulia.verdi agli utenti del portale",
    ),
]


@pytest.mark.parametrize(("action", "detail", "target", "expected"), CASES)
def test_sentence_per_action(action, detail, target, expected):
    assert sentence(T, _row(action, detail, target), NAMES) == expected
    english = sentence(EN, _row(action, detail, target), NAMES)
    assert english and "{" not in english and english != expected


def test_every_action_family_is_covered_by_a_case():
    assert {a for a, *_ in CASES} == set(ACTIONS)


@pytest.mark.parametrize(
    ("action", "detail"),
    [
        ("device.revoke", {}),  # no name, no owner
        ("device.revoke", {"k": "v"}),
        ("device.revoke", {**DEV, "owner": str(uuid.uuid4())}),  # unknown owner
        ("device.revoke", {**DEV, "owner": "not-a-uuid"}),
        ("device.sites", {**DEV}),  # no "new" at all
        ("profile.update", {"security": "wpa3", "previous": "wpa2"}),  # no deadline
        ("site.update", {"new": "garbage"}),
        ("site.enable", {}),
        ("something.new", {"name": "x"}),  # an action this version does not know
    ],
)
def test_unreadable_rows_fall_back(action, detail):
    assert sentence(T, _row(action, detail, "x"), NAMES) is None


def test_unknown_profile_mode_and_language_show_the_raw_value():
    row = _row("profile.update", {"security": "wpa9", "previous": "wpa3", "deadline_days": 7})
    assert "«wpa9»" in (sentence(T, row, NAMES) or "")
    row = _row("settings.language", {"language": "de", "previous": "it"})
    assert "su de" in (sentence(T, row, NAMES) or "")


def test_catalog_variants_use_the_placeholders_the_rules_fill():
    filled = {KEY + a + v: set(p) for a, d, tg, _ in CASES for v, p in [_variant(a, d, tg)]}
    for key, params in filled.items():
        for lang in LANGUAGES:
            assert _fields(catalog(lang)[key]) == params, (lang, key)


def _variant(action, detail, target):
    from mazeid.web.audit_text import _Ctx

    return RULES[action](_Ctx(T, detail, target, NAMES))


# ---- the page --------------------------------------------------------------------------------


async def _audit_page(settings, session, admin, url="/admin/audit") -> str:
    app = make_app(settings, session)
    async with auth_client(settings, session, admin, app=app) as c:
        await c.get(url)  # first request imports the sites (an audit row of its own)
        await session.execute(delete(AuditLog).where(AuditLog.action == "site.import"))
        await session.commit()
        return (await c.get(url)).text


async def test_page_renders_sentences_from_real_service_rows(web_settings, session):
    admin = await make_user(session, groups=ADMIN, username="marco.verdi")
    owner = await make_user(session, username="tommaso")
    phone = await make_device(session, owner, "Telefono vecchio")
    laptop = await make_device(session, owner, "ThinkPad X1", platform=Platform.windows)
    await session.commit()
    await revoke_device(session, phone, admin)
    await set_vlan_override(session, laptop, 107, admin, allowed=[107])
    await set_device_sites(session, laptop, None, admin, allowed=["alpha"])  # no change: no row
    await create_renew_link(session, laptop, admin)
    await create_link(
        session, owner, "Pixel di lavoro", Platform.android, settings=web_settings, actor=admin
    )
    await set_install_language(session, "it", admin)
    await save_security(session, "wpa2_wpa3", 14, admin)
    await session.commit()
    written = set((await session.execute(select(AuditLog.action))).scalars())
    page = html.unescape(await _audit_page(web_settings, session, admin))
    for text in (
        "Ha revocato «Telefono vecchio» di tommaso",
        "Ha impostato la VLAN 107 come deroga per «ThinkPad X1»",
        "Ha creato un link di rinnovo per «ThinkPad X1» di tommaso",
        "Ha creato un link di installazione per «Pixel di lavoro» di tommaso",
        "Ha impostato la lingua predefinita su Italiano",
        "«Solo WPA3» a «WPA2 e WPA3»; i profili precedenti valgono ancora 14 giorni",
    ):
        assert text in page, text
    for action in written:
        assert action in page  # the badge keeps the action code (filters and search use it)


async def test_page_escapes_values_and_keeps_the_raw_fallback(web_settings, session):
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session, username="ann")
    session.add_all(
        [
            AuditLog(
                actor_id=admin.id,
                action="device.archive",
                target="device:1",
                detail={**DEV, "owner": str(owner.id), "name": "<script>alert(1)</script>"},
            ),
            AuditLog(
                actor_id=admin.id, action="device.revoke", target="device:2", detail={"k": "v"}
            ),
            AuditLog(actor_id=admin.id, action="future.thing", target="t", detail={"a": "<b>"}),
        ]
    )
    await session.commit()
    page = await _audit_page(web_settings, session, admin)
    assert "<script>alert(1)" not in page and "<b>" not in page
    assert "«&lt;script&gt;alert(1)&lt;/script&gt;» di ann" in page
    assert '<span class="k">k</span> <span class="v">v</span>' in page  # unreadable: raw pairs
    assert '<span class="k">a</span> <span class="v">&lt;b&gt;</span>' in page


# ---- badges ----------------------------------------------------------------------------------


def test_every_action_has_a_short_badge_label_in_both_languages():
    for lang in LANGUAGES:
        keys = catalog(lang)
        for action in ACTIONS:
            assert keys.get(BADGE + action), (lang, action)
        assert {k for k in keys if k.startswith(BADGE)} == {BADGE + a for a in ACTIONS}
    assert badge_label(T, "device.revoke") == "Revoca"
    assert badge_label(EN, "device.revoke") == "Revoke"
    assert badge_label(T, "future.thing") == "future.thing"  # unknown: the code


async def test_page_badges_show_labels_and_keep_the_code(web_settings, session):
    admin = await make_user(session, groups=ADMIN)
    session.add_all(
        [
            AuditLog(actor_id=admin.id, action="device.revoke", target="d", detail={}),
            AuditLog(actor_id=admin.id, action="future.<thing>", target="t", detail={}),
        ]
    )
    await session.commit()
    page = await _audit_page(web_settings, session, admin, "/admin/audit?cat=device")
    assert re.search(
        r'<span title="device\.revoke"><span class="badge" data-tone="bad"><i></i>'
        r"<span>Revoca</span></span></span>",
        page,
    )
    page = await _audit_page(web_settings, session, admin, "/admin/audit?q=future")
    assert "<span>future.&lt;thing&gt;</span>" in page and "future.<thing>" not in page
    # the category filter still works on codes (the device.* row is not under Impostazioni)
    page = await _audit_page(web_settings, session, admin, "/admin/audit?cat=settings")
    assert "device.revoke" not in page
