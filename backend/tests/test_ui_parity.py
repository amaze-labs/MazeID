"""Visual parity pass: the short date forms the mockup uses and the phone labels of buttons."""

import datetime as dt
import re
from pathlib import Path

from mazeid.web.templating import _env

WEB = Path(__file__).parent.parent / "mazeid" / "web"
NOW = dt.datetime(2026, 11, 27, 18, 0, tzinfo=dt.UTC)  # 19:00 in Rome


def _r(src: str, lang: str = "it", **ctx: object) -> str:
    return _env.from_string(src).render(lang=lang, **ctx).strip()


def test_ago_steps():
    def ago(delta: dt.timedelta, lang: str = "it") -> str:
        return _r("{{ v | ago }}", lang, v=NOW - delta, now=NOW)

    assert ago(dt.timedelta(seconds=20)) == "adesso"
    assert ago(dt.timedelta(minutes=2)) == "2 min fa"
    assert ago(dt.timedelta(hours=1)) == "1 ora fa"
    assert ago(dt.timedelta(hours=3)) == "3 ore fa"
    assert ago(dt.timedelta(hours=21)) == "ieri, 22:00"  # yesterday in Rome
    assert ago(dt.timedelta(days=5)) == "5 giorni fa"
    assert ago(dt.timedelta(days=30)) == "28 ott"
    assert ago(dt.timedelta(days=400)) == "23 ott 2025"  # another year: the year is shown
    assert ago(dt.timedelta(hours=3), "en") == "3 hours ago"
    assert _r("{{ v | ago }}", v=None) == "mai"


def test_short_dates():
    v = dt.datetime(2028, 3, 12, 10, 0, tzinfo=dt.UTC)
    assert _r("{{ v | short_date }}", v=v) == "12 mar"
    assert _r("{{ v | short_date(year=True) }}", v=v) == "12 mar 2028"
    assert _r("{{ v | short_date(year=True) }}", "en", v=v) == "12 Mar 2028"
    assert _r("{{ v | day_month }}", v=NOW) == "venerdì 27 novembre"


def test_day_label_today_and_older():
    def label(v: dt.datetime) -> str:
        return _r("{{ v | day_label }}", v=v, now=NOW)

    assert label(NOW) == "Oggi · venerdì 27 novembre"
    assert label(NOW - dt.timedelta(days=1)) == "Ieri · giovedì 26 novembre"
    assert label(dt.datetime(2025, 3, 3, 12, 0, tzinfo=dt.UTC)) == "lunedì 3 marzo 2025"


def test_tablet_rail_keeps_the_theme_switch():
    """768-1199 px: no top bar, but the theme switch stays in the rail as a column of buttons."""
    css = (WEB / "static" / "style.css").read_text()
    start = css.index("@media (max-width: 1199px) {")
    rail = css[start : css.index("\n}\n", start)]
    hidden = [r for r in re.findall(r"([^{}]+)\{[^{}]*display:\s*none", rail)]
    assert not [h for h in hidden if re.search(r"\.sb-theme|\.theme-switch|\.ts-opt\b(?! span)", h)]
    assert re.search(r"\.theme-switch\s*\{\s*flex-direction:\s*column", rail)
    assert re.search(r"\.ts-opt\s*\{[^}]*width:\s*32px", rail)


def test_button_short_label_on_phones():
    html = _r(
        '{% from "ui/primitives.html" import button %}'
        '{{ button("Aggiungi dispositivo", href="/x", short="Aggiungi") }}'
    )
    assert '<span class="btn-long">Aggiungi dispositivo</span>' in html
    assert '<span class="btn-short">Aggiungi</span>' in html
    plain = _r('{% from "ui/primitives.html" import button %}{{ button("Salva") }}')
    assert "btn-short" not in plain and "<span>Salva</span>" in plain
