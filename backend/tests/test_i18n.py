"""Italian + English UI: same keys in both catalogs, no literal text left in the
templates, WIFI_LANGUAGE / Accept-Language selection."""

import ast
import datetime as dt
import re
import uuid
from pathlib import Path
from string import Formatter

import pytest
from markupsafe import Markup

from mazeid.i18n import LANGUAGES, catalog, get_translator, mail_language, pick_language
from tests.factories import auth_client, make_user

PKG = Path(__file__).resolve().parents[1] / "mazeid"
TEMPLATES = PKG / "web" / "templates"


def _fields(text: str) -> set[str]:
    return {f for _, f, _, _ in Formatter().parse(text) if f}


# ---- catalogs ------------------------------------------------------------------------------------


def test_catalogs_have_identical_keys():
    it, en = catalog("it"), catalog("en")
    assert set(it) == set(en), set(it) ^ set(en)
    assert LANGUAGES == ("it", "en")


def test_catalogs_use_the_same_placeholders():
    it, en = catalog("it"), catalog("en")
    for key in it:
        assert _fields(it[key]) == _fields(en[key]), key


def test_plurals_come_in_pairs():
    for lang in LANGUAGES:
        keys = set(catalog(lang))
        for key in keys:
            if key.endswith(".one"):
                assert key.removesuffix(".one") + ".other" in keys, key


def test_powershell_texts_are_ascii():
    """The Windows script must stay pure ASCII (PowerShell 5.1)."""
    for lang in LANGUAGES:
        for key, text in catalog(lang).items():
            if key.startswith("ps."):
                assert text.isascii(), (lang, key)


def test_html_keys_escape_their_params():
    t = get_translator("it")
    out = t("backup.apple_html", username="<script>")
    assert isinstance(out, Markup)
    assert "<script>" not in out and "&lt;script&gt;" in out
    assert "<code>" in out


def _template_keys() -> set[str]:
    keys = set()
    for f in TEMPLATES.glob("*.html"):
        src = f.read_text()
        keys |= set(re.findall(r'\bt\("([a-z0-9_.]+)"', src))
        keys |= {k + ".one" for k in re.findall(r'\btn\("([a-z0-9_.]+)"', src)}
    for f in PKG.rglob("*.py"):
        src = f.read_text()
        keys |= set(re.findall(r'\bt\(\s*"([a-z0-9_]+\.[a-z0-9_.]+)"', src))
        keys |= set(re.findall(r'(?:DeviceError|AccessDenied)\(\s*"([a-z0-9_.]+)"', src))
    return {k for k in keys if not k.endswith((".", "_"))}


def test_every_literal_key_exists():
    keys = _template_keys()
    assert len(keys) > 150
    for lang in LANGUAGES:
        missing = keys - set(catalog(lang))
        assert not missing, (lang, sorted(missing))


# ---- no untranslated literal text ----------------------------------------------------------------

_JINJA = re.compile(r"\{\{.*?\}\}|\{%.*?%\}", re.S)
_STR = re.compile(r"\"([^\"\\]*)\"|'([^'\\]*)'")
_ATTR = re.compile(r'\b(?:title|aria-label|placeholder|alt|data-label|summary)="([^"]*)"')
# Technical terms that are the same in every language.
_ALLOWED_WORDS = {
    "Wi-Fi",
    "VLAN",
    "IP",
    "MAC",
    "Serial",
    "NetworkManager",
    "TTLS",
    "PAP",
    "WPA2/WPA3-Enterprise",
    "anonymous",
}
_PROSE = re.compile(r"\b(di|il|la|le|un|una|e|a|da|per|non|the|of|to|and|a|an|is|for|your)\b")


def _looks_like_prose(literal: str) -> bool:
    if any(c.isalpha() and not c.isascii() for c in literal):
        return True
    if re.search(r"[A-Z]", literal):
        return True
    return " " in literal.strip() and bool(_PROSE.search(literal))


@pytest.mark.parametrize("path", sorted(TEMPLATES.glob("*.html")), ids=lambda p: p.name)
def test_template_has_no_literal_text(path):
    src = re.sub(r"\{#.*?#\}", "", path.read_text(), flags=re.S)
    for block in _JINJA.findall(src):
        for a, b in _STR.findall(block):
            literal = a or b
            assert not _looks_like_prose(literal), f"literal in Jinja code: {literal!r}"
    markup = _JINJA.sub(" ", src)
    for value in _ATTR.findall(markup):
        words = set(re.findall(r"[^\W\d_][\w'/-]*", value))
        assert words <= _ALLOWED_WORDS, f"attribute text: {value!r}"
    text = re.sub(r"<[^>]*>", " ", markup)
    words = set(re.findall(r"[^\W\d_][\w'/-]*", text))
    assert words <= _ALLOWED_WORDS, f"literal text: {sorted(words - _ALLOWED_WORDS)}"


def test_python_has_no_italian_literals():
    """UI text lives in the catalogs; code keeps only keys (docstrings and comments aside)."""
    italian = re.compile(
        r"\b(il|di|non|della|dei|una|per|con|che|alla|nel|più|dispositivo|certificato|rete)\b", re.I
    )
    found = []
    for f in PKG.rglob("*.py"):
        tree = ast.parse(f.read_text())
        docs = {
            id(n.body[0].value)
            for n in ast.walk(tree)
            if isinstance(n, ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef)
            and n.body
            and isinstance(n.body[0], ast.Expr)
            and isinstance(n.body[0].value, ast.Constant)
        }
        for n in ast.walk(tree):
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs:
                v = n.value
                if any(c.isalpha() and not c.isascii() for c in v) or italian.search(v):
                    found.append(f"{f.name}:{n.lineno}: {v[:60]!r}")
    assert not found, found


# ---- language selection --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("setting", "header", "lang"),
    [
        ("it", "en-US,en;q=0.9", "it"),
        ("en", "it-IT,it;q=0.9", "en"),
        ("auto", "it-IT,it;q=0.9,en;q=0.8", "it"),
        ("auto", "en-GB,en;q=0.9,it;q=0.8", "en"),
        ("auto", "de-DE,de;q=0.9,it;q=0.5", "it"),
        ("auto", "fr-FR,de;q=0.9", "en"),
        ("auto", "it;q=0.2, en;q=0.8", "en"),
        ("auto", "it;q=0", "en"),
        ("auto", "", "en"),
        ("auto", None, "en"),
    ],
)
def test_pick_language(setting, header, lang):
    assert pick_language(setting, header) == lang


def test_mail_language():
    assert mail_language("it") == "it"
    assert mail_language("en") == "en"
    assert mail_language("auto") == "en"


async def _devices_page(web_settings, session, issuing_ca, header=None, **overrides):
    from mazeid.models import Platform
    from mazeid.services.devices import create_device

    s = web_settings.model_copy(update=overrides)
    me = await make_user(session, groups=["family"], username="anna", display_name="Anna Rossi")
    await create_device(session, me, "Telefono", Platform.apple, ca=issuing_ca, settings=s)
    await session.commit()
    headers = {"accept-language": header} if header else {}
    async with auth_client(s, session, me) as c:
        return await c.get("/devices", headers=headers)


async def test_auto_english_without_header(web_settings, session, issuing_ca):
    r = await _devices_page(web_settings, session, issuing_ca, language="auto")
    assert r.status_code == 200
    assert '<html lang="en">' in r.text
    assert "My devices" in r.text and "I miei dispositivi" not in r.text
    today = dt.datetime.now(dt.UTC).strftime("%Y-%m-")
    assert today in r.text  # ISO dates in English


async def test_auto_italian_from_browser(web_settings, session, issuing_ca):
    r = await _devices_page(web_settings, session, issuing_ca, "it-IT,it;q=0.9", language="auto")
    assert '<html lang="it">' in r.text and "I miei dispositivi" in r.text
    assert dt.datetime.now(dt.UTC).strftime("/%m/%Y") in r.text


async def test_pinned_italian_ignores_browser(web_settings, session, issuing_ca):
    r = await _devices_page(web_settings, session, issuing_ca, "en-US", language="it")
    assert '<html lang="it">' in r.text and "Ciao, Anna" in r.text


@pytest.mark.parametrize("lang", ["it", "en"])
async def test_every_page_renders_in_both_languages(web_settings, session, issuing_ca, lang):
    """Smoke test: a missing key or placeholder in either catalog would raise here."""
    from mazeid.models import AuditLog, Platform
    from mazeid.services.devices import create_device

    s = web_settings.model_copy(update={"language": lang})
    me = await make_user(session, groups=["wifi-admin"], username="admin", display_name="Ada L")
    gone = await make_user(session, groups=["wifi-guest"], username="ospite", is_active=False)
    await create_device(session, me, "Telefono", Platform.apple, ca=issuing_ca, settings=s)
    await create_device(session, gone, "Vecchio", Platform.android, ca=issuing_ca, settings=s)
    session.add(AuditLog(actor_id=None, action="x", target="y", detail={"k": None}))
    await session.commit()
    ua = {"user-agent": "Mozilla/5.0 (Linux; Android 15; Pixel 9) Mobile Safari"}
    async with auth_client(s, session, me) as c:
        for path in (
            "/devices",
            "/devices/new",
            "/devices/send",
            "/password-backup",
            "/admin",
            "/admin/audit",
            "/admin/security",
            "/auth/denied",
        ):
            r = await c.get(path, headers=ua)
            assert r.status_code in (200, 403), path
            assert f'<html lang="{lang}">' in r.text, path
        for platform in ("android", "linux"):
            r = await c.post(
                "/devices",
                data={
                    "csrf_token": "test-csrf-token",
                    "name": f"x-{uuid.uuid4().hex[:6]}",
                    "platform": platform,
                },
            )
            assert r.status_code == 200, platform
        r = await c.post("/devices/send", data={"csrf_token": "test-csrf-token", "name": "T"})
        assert r.status_code == 200
        token = re.search(r'id="install-url"[^>]*value="[^"]*/install\?t=([^"]+)"', r.text)
        assert token is not None
        page = await c.get("/install", params={"t": token.group(1)}, headers=ua)
        assert page.status_code == 200
        assert (await c.get("/install", params={"t": "unknown"}, headers=ua)).status_code == 404
        r = await c.post("/devices", data={"csrf_token": "test-csrf-token", "name": ""})
        assert r.status_code == 422
    en_only = "Add device" if lang == "en" else "Aggiungi dispositivo"
    assert en_only in r.text


async def test_english_bundles_and_mail(web_settings):
    from mazeid.bundles import apple, windows
    from mazeid.services import notifications

    s = web_settings.model_copy(update={"language": "auto", "smtp_from": "w@example.test"})
    t = get_translator("en")
    import plistlib

    from cryptography import x509

    cn = str(uuid.uuid4())
    prof = plistlib.loads(
        apple.build_profile("Mac", cn, b"x", "pw", settings=s, t=t, security="wpa3")
    )
    assert prof["PayloadDescription"].startswith("Wi-Fi network Sample-ID")
    script = windows.build_script(
        "PC", cn, b"x", "pw", x509.Name([]), settings=s, t=t, security="wpa3"
    )
    assert script.isascii() and "Press Enter to close" in script
    now = dt.datetime(2026, 11, 17, 10, 0, tzinfo=dt.UTC)
    due = notifications._Due(uuid.uuid4(), "iPhone", now + dt.timedelta(days=1), "a@b.c", "", "x")
    msg = notifications.build_message(due, s, now)
    assert msg["Subject"] == "The Wi-Fi certificate of “iPhone” expires in 1 day"
    assert "Hello," in msg.get_content() and "2026-11-18 at 11:00" in msg.get_content()
