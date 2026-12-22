import re
from pathlib import Path

from tests.factories import auth_client, make_user

STATIC = Path(__file__).parent.parent / "mazeid" / "web" / "static"


def _html_tag(html: str) -> str:
    m = re.search(r"<html[^>]*>", html)
    assert m
    return m.group(0)


async def _devices(web_settings, session, cookie: str | None) -> str:
    user = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        if cookie is not None:
            c.headers["cookie"] += f"; mazeid_theme={cookie}"
        r = await c.get("/devices")
    assert r.status_code == 200
    return r.text


def test_tokens_have_both_themes():
    css = (STATIC / "tokens.css").read_text()
    assert "--color-primary:#0C1118" in css
    assert css.count("--color-primary:#7FD45C") == 2
    assert "@media (prefers-color-scheme: dark)" in css
    assert ':root[data-theme="dark"]' in css


def _luminance(colour: str) -> float:
    channels = [int(colour[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    r, g, b = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def test_text_colours_are_readable_in_both_themes():
    """WCAG AA (4.5:1) for the text and fill pairs of the brand colours."""
    css = (STATIC / "tokens.css").read_text()
    light, *darks = [
        dict(re.findall(r"--color-([\w-]+):(#[0-9A-F]{6})", block))
        for block in re.findall(r":root[^{]*\{([^}]*)\}", css)
    ]
    assert len(darks) == 2 and darks[0] == darks[1]
    pairs = [("on-primary", "primary"), ("on-mark", "mark"), ("surface", "ok")]
    pairs += [("accent-text", bg) for bg in ("ground", "surface", "accent-soft")]
    for theme in (light, light | darks[0]):
        for text, fill in pairs:
            hi, lo = sorted((_luminance(theme[text]), _luminance(theme[fill])), reverse=True)
            assert (hi + 0.05) / (lo + 0.05) >= 4.5, (text, fill, theme[text], theme[fill])


def test_brand_mark_matches_the_favicon():
    svg = (STATIC / "favicon.svg").read_text()
    css = (STATIC / "tokens.css").read_text().lower()
    fill, stroke = re.findall(r'(?:fill|stroke)="(#[0-9a-f]{6})"', svg)
    assert f"--color-mark:{fill};" in css and f"--color-on-mark:{stroke};" in css


async def test_theme_cookie_sets_html_attribute(web_settings, session):
    assert 'data-theme="dark"' in _html_tag(await _devices(web_settings, session, "dark"))
    assert 'data-theme="light"' in _html_tag(await _devices(web_settings, session, "light"))
    assert "data-theme" not in _html_tag(await _devices(web_settings, session, None))
    assert "data-theme" not in _html_tag(await _devices(web_settings, session, "system"))


async def test_unknown_theme_cookie_is_system(web_settings, session):
    page = await _devices(web_settings, session, "purple")
    assert "data-theme" not in _html_tag(page)
    assert "purple" not in page


async def test_fonts_and_assets_served(web_settings, session):
    page = await _devices(web_settings, session, None)
    tokens = page.index("/static/tokens.css?v=")
    style = page.index("/static/style.css?v=")
    assert tokens < style
    user = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        for path in (
            "/static/fonts/Geist[wght].woff2",
            "/static/fonts/GeistMono[wght].woff2",
            "/static/theme.js",
        ):
            assert (await c.get(path)).status_code == 200, path


async def test_icons_linked_and_served(web_settings, session):
    page = await _devices(web_settings, session, None)
    icons = re.findall(r'<link rel="(?:icon|apple-touch-icon)" href="([^"]+)"', page)
    assert [i.split("?")[0] for i in icons] == [
        "/static/favicon.svg",
        "/static/favicon-96.png",
        "/static/apple-touch-icon.png",
    ]
    user = await make_user(session)
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        for path in icons:
            r = await c.get(path)
            assert r.status_code == 200, path
            assert r.headers["content-type"].startswith("image/"), path


async def test_no_external_requests(web_settings, session):
    page = await _devices(web_settings, session, None)
    refs = re.findall(r"<(?:link|script|img)\b[^>]*?(?:src|href)=\"([^\"]+)\"", page)
    assert refs
    assert not [r for r in refs if r.startswith(("http://", "https://", "//"))]


def test_accent_fills_never_hardcode_white_text():
    """A fill painted with --color-accent or --color-primary is light green in dark mode: its text
    must use --color-on-primary, never a literal white."""
    css = re.sub(r"/\*.*?\*/", "", (STATIC / "style.css").read_text(), flags=re.S)
    bad = []
    for selector, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
        fills = re.search(r"background(?:-color)?:\s*var\(--color-(?:accent|primary)\)", body)
        white = re.search(r"(?<![-\w])color:\s*(?:#fff\b|#ffffff\b|white\b)", body)
        if fills and white:
            bad.append(selector.strip())
    assert not bad, bad


def test_every_css_variable_is_defined():
    """No legacy alias left behind: each var(--x) in the stylesheet, templates and scripts is a
    token from tokens.css or a custom property the stylesheet sets itself."""
    css = (STATIC / "style.css").read_text()
    defined = set(re.findall(r"(--[\w-]+)\s*:", (STATIC / "tokens.css").read_text() + css))
    web = STATIC.parent
    sources = [css] + [p.read_text() for p in (web / "templates").rglob("*.html")]
    sources += [p.read_text() for p in STATIC.glob("*.js")]
    used = {v for s in sources for v in re.findall(r"var\((--[\w-]+)", s)}
    assert not used - defined, sorted(used - defined)


def test_no_colour_literal_outside_tokens():
    """Colours come from tokens.css; only shadows keep their rgba."""
    css = re.sub(r"/\*.*?\*/", "", (STATIC / "style.css").read_text(), flags=re.S)
    bad = []
    for decl in re.split(r"[;{}]", css):
        if re.match(r"\s*box-shadow\s*:", decl):
            continue
        literal = r"#[0-9a-fA-F]{3,8}\b|rgba?\(|hsla?\(|(?<![-\w])(?:white|black)(?![-\w])"
        if re.search(literal, decl.split(":", 1)[-1]):
            bad.append(decl.strip())
    assert not bad, bad
