"""UI text in Italian and English: two flat JSON catalogs (it.json, en.json) with the same keys.

`Translator(lang)(key, **params)` fills `{name}` placeholders with str.format. Keys ending in
`_html` hold trusted markup from the catalog: `markup()` returns Markup and escapes the params.
Plurals are two keys, `<key>.one` and `<key>.other` (`plural()`), and get `n`.

The language of a page, in order: the person's own choice (users.language), for a logged-out
visitor the `mazeid_lang` cookie (footer switch), the installation default (the `app_settings`
row, else WIFI_LANGUAGE: `it`, `en`, or `auto` = the browser's Accept-Language, falling back to
English). Code below the web layer never translates: it raises or returns keys
(DeviceError, AccessDenied, security findings) that the page translates.
"""

import json
from functools import cache
from importlib.resources import files
from typing import Any, Literal, Protocol

from markupsafe import Markup

Lang = Literal["it", "en"]
LANGUAGES: tuple[Lang, ...] = ("it", "en")
FALLBACK: Lang = "en"
InstallLanguage = Literal["auto", "it", "en"]
INSTALL_LANGUAGES: tuple[InstallLanguage, ...] = ("auto", "it", "en")
LANG_COOKIE = "mazeid_lang"


@cache
def catalog(lang: Lang) -> dict[str, str]:
    data = json.loads(files(__package__).joinpath(f"{lang}.json").read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in data.items()
    ):
        raise ValueError(f"i18n catalog {lang}.json must be a flat object of strings")
    return data


class Translator:
    def __init__(self, lang: Lang) -> None:
        self.lang: Lang = lang
        self._cat = catalog(lang)

    def __repr__(self) -> str:
        return f"Translator({self.lang!r})"

    def has(self, key: str) -> bool:
        return key in self._cat

    def raw(self, key: str) -> str:
        """The catalog text with its `{placeholders}` unfilled."""
        return self._cat[key]

    def __call__(self, key: str, **params: Any) -> str:
        if key.endswith("_html"):
            return self.markup(key, **params)
        text = self._cat[key]
        return text.format(**params) if params else text

    def markup(self, key: str, **params: Any) -> Markup:
        return Markup(self._cat[key]).format(**params)

    def plural(self, key: str, n: int, **params: Any) -> str:
        return self(f"{key}.{'one' if n == 1 else 'other'}", n=n, **params)


@cache
def get_translator(lang: Lang) -> Translator:
    return Translator(lang)


def _parse_accept_language(header: str) -> list[tuple[float, str]]:
    out: list[tuple[float, str]] = []
    for i, part in enumerate(header.split(",")):
        tag, _, rest = part.strip().partition(";")
        q = 1.0
        rest = rest.strip()
        if rest.startswith("q="):
            try:
                q = float(rest[2:])
            except ValueError:
                q = 0.0
        if tag and q > 0:
            # Stable order for equal q: earlier entries first.
            out.append((q - i * 1e-6, tag.lower().split("-")[0]))
    return sorted(out, reverse=True)


def pick_language(setting: str, accept_language: str | None) -> Lang:
    """`it`/`en` as configured; `auto` = the first supported language in Accept-Language, else
    English."""
    if setting == "it":
        return "it"
    if setting == "en":
        return "en"
    for _, primary in _parse_accept_language(accept_language or ""):
        if primary == "it":
            return "it"
        if primary == "en":
            return "en"
    return FALLBACK


def mail_language(setting: str) -> Lang:
    """E-mails go out from the background loop, with no browser to ask: `it` only when the
    installation is pinned to Italian."""
    return "it" if setting == "it" else FALLBACK


class HasLanguage(Protocol):
    """A person (or a mail recipient) with an optional own language."""

    @property
    def language(self) -> str | None: ...


def effective_language(
    user: HasLanguage | None,
    install_default: InstallLanguage,
    accept_language: str | None,
    cookie: str | None,
) -> Lang:
    """The person's own choice; else (logged out only) the footer cookie; else the installation
    default, where `auto` follows the browser and ends in English (today's behaviour). Mails pass
    no browser and no cookie."""
    if user is not None:
        if user.language in LANGUAGES:
            return "it" if user.language == "it" else "en"
    elif cookie in LANGUAGES:
        return "it" if cookie == "it" else "en"
    return pick_language(install_default, accept_language)
