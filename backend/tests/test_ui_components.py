"""UI macro library (ui/primitives.html, ui/icons.html), rendered through the app's Jinja env."""

import re
from pathlib import Path

import pytest

from mazeid.web.templating import _env

EVIL = "<script>alert(1)</script>"
NAMES = (
    "button badge field option_card segment_group segment toggle stat notice kv step "
    "copy_field code_block toast empty_state avatar page_header panel"
).replace(" ", ", ")
IMPORT = '{% from "ui/primitives.html" import ' + NAMES + " %}"


def render(src: str) -> str:
    return _env.from_string(IMPORT + '{% from "ui/icons.html" import icon %}' + src).render()


def test_button_variants():
    html = render('{{ button("Salva", tone="secondary", size="sm") }}')
    assert re.search(r'<button class="btn" data-tone="secondary" data-size="sm"', html)
    link = render('{{ button("Vai", href="/x") }}')
    assert re.search(r'<a class="btn" data-tone="primary" data-size="md" href="/x"', link)
    assert "<button" not in link


def test_button_attrs_and_icon():
    html = render(
        '{{ button("Ok", icon="check", type="submit", attrs={"form": "f1", "disabled": True}) }}'
    )
    assert 'type="submit"' in html and 'form="f1"' in html and " disabled" in html
    assert "<path" in html


def test_option_card_is_a_radio():
    html = render(
        '{{ option_card("WPA3", "Più sicuro", "security", "wpa3", checked=True, tag="attuale") }}'
    )
    assert '<input type="radio" name="security" value="wpa3" checked' in html
    assert "<input" in render('{{ option_card("a", "b", "n", "v") }}')
    assert " checked" not in render('{{ option_card("a", "b", "n", "v") }}')


def test_stat_keeps_kpi_hooks():
    html = render('{{ stat("Attivi", 1, "…", of=4) }}')
    assert 'class="kpi-value">1<span class="kpi-of">/ 4</span>' in html
    assert "kpi-of" not in render('{{ stat("Attivi", 1, "x") }}')


def test_copy_field_password_hook():
    html = render('{{ copy_field("Password", "abc", cls="password") }}')
    assert '<code class="password"' in html
    assert "<code>" in render('{{ copy_field("Link", "abc") }}')


def test_toggle_and_segments():
    html = render('{{ toggle("Avvisi", "notify", true, hint="h") }}')
    assert '<input type="checkbox" name="notify"' in html and "checked" in html
    seg = render(
        "{% call segment_group() %}"
        '{{ segment("Tutti", "/a", active=True, count=3) }}{{ segment("Altri", "/b") }}'
        "{% endcall %}"
    )
    assert 'class="sgg"' in seg and 'data-active="true"' in seg and 'data-active="false"' in seg


def test_call_block_macros():
    assert "<b>x</b>" in render('{% call step(1, "Titolo") %}<b>x</b>{% endcall %}')
    assert "<i>a</i>" in render('{% call empty_state("T", "t") %}<i>a</i>{% endcall %}')
    assert "<i>a</i>" in render('{% call page_header("E", "T", "s") %}<i>a</i>{% endcall %}')
    p = render(
        '{% call panel("Titolo", note="n", actions="<u>act</u>"|safe) %}<b>body</b>{% endcall %}'
    )
    assert "<b>body</b>" in p and "<u>act</u>" in p and "<h2>Titolo</h2>" in p


@pytest.mark.parametrize(
    "call",
    [
        "button(EVIL)",
        "badge(EVIL)",
        'field(EVIL, "n", value=EVIL, hint=EVIL)',
        'option_card(EVIL, EVIL, "n", "v", tag=EVIL)',
        'segment(EVIL, "/x")',
        'toggle(EVIL, "n", true, hint=EVIL)',
        "stat(EVIL, EVIL, EVIL, of=EVIL)",
        "notice(EVIL, EVIL)",
        "kv(EVIL, EVIL)",
        "copy_field(EVIL, EVIL)",
        "code_block(EVIL, EVIL)",
        "toast(EVIL)",
        "avatar(EVIL)",
    ],
)
def test_macros_escape(call):
    html = _env.from_string(IMPORT + "{{ " + call + " }}").render(EVIL=EVIL)
    assert "<script>" not in html
    assert "&lt;script&gt;" in html


def test_call_macros_escape_params():
    for src in (
        "{% call step(1, EVIL) %}{% endcall %}",
        "{% call empty_state(EVIL, EVIL) %}{% endcall %}",
        "{% call page_header(EVIL, EVIL, EVIL) %}{% endcall %}",
        "{% call panel(EVIL, note=EVIL) %}{% endcall %}",
    ):
        html = _env.from_string(IMPORT + src).render(EVIL=EVIL)
        assert "<script>" not in html and "&lt;script&gt;" in html


def test_no_key_icon():
    assert render('{{ icon("key") }}').strip() == ""
    assert "<path" in render('{{ icon("lock") }}')


def test_icons_come_from_ui_icons_only():
    """The _icons.html shim is gone: every template imports the icons from ui/icons.html."""
    templates = Path(__file__).parent.parent / "mazeid" / "web" / "templates"
    assert not (templates / "_icons.html").exists()
    assert not [p.name for p in templates.rglob("*.html") if "_icons.html" in p.read_text()]


def test_checked_state_is_css_only():
    """Selected/on state must come from the real input (:has(:checked)), never a stale attribute."""
    card = render('{{ option_card("a", "b", "n", "v", checked=True) }}')
    sw = render('{{ toggle("a", "n", true) }}')
    assert "data-selected" not in card and "data-on" not in sw
    css = (Path(__file__).parent.parent / "mazeid" / "web" / "static" / "style.css").read_text()
    assert "[data-selected" not in css and "[data-on" not in css
