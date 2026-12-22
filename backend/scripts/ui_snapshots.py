"""Screenshots of every portal page with sample data, for the visual comparison with the mockup.

Starts the app (dev settings, a throwaway PKI, two sample sites) against the throwaway test
Postgres, fills it with sample users and devices, and captures each page at 1440, 1180, 834, 390
and 360 px, light and dark, with Playwright. It also reports any page wider than its viewport
(horizontal scroll). See tests/visual/README.md.

    cd backend
    uv run --with playwright python -m playwright install chromium   # once
    uv run --with playwright python scripts/ui_snapshots.py [--out DIR] [--only NAME ...]

It DROPS AND RECREATES every table of the database it uses: it refuses anything but the test
Postgres on localhost:55439 (or a database named *test*), like the test suite. Screenshots go to
a temporary directory outside the repository unless --out says otherwise.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import json
import os
import socket
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))
os.environ.setdefault(
    "WIFI_DATABASE_URL", "postgresql+asyncpg://wifi:wifi@localhost:55439/postgres"
)

from tests.conftest import _ca_cert, _write_pem, assert_throwaway_db  # noqa: E402
from tests.factories import COOKIE, sample, session_cookie  # noqa: E402

WIDTHS = (1440, 1180, 834, 390, 360)  # 1180: iPad landscape
THEMES = ("light", "dark")
NOW = dt.datetime.now(dt.UTC).replace(minute=0, second=0, microsecond=0)  # stable captures
DAY = dt.timedelta(days=1)
INSPECTED = 100000  # the id of the fully detailed attempt the inspector shots open


@dataclass
class Shot:
    """One page: `url` for a GET, or `form` (selector + field values) submitted from `url`."""

    name: str
    url: str
    who: str = "owner"  # "owner" or "admin"
    form: str | None = None
    values: dict[str, str] = field(default_factory=dict)
    follow: str | None = None  # after the form: open the URL in this input's value
    click: str | None = None  # then click this (opens a popover confirm)
    tall: bool = True  # viewport as tall as the page; False keeps 900 px (overlays, menus)
    wait: str | None = None  # after the click: wait for this selector (a dialog filled by fetch)
    press: str | None = None  # then press this key chord (opens the search palette)
    typing: str | None = None  # then type this into the focused element


SHOTS = [
    Shot("owner-devices", "/devices"),
    Shot("owner-devices-confirm", "/devices", click=".confirm-trigger", tall=False),
    Shot("owner-nav-menu", "/devices#nav", tall=False),
    Shot("owner-device-new", "/devices/new"),
    Shot(
        "owner-device-ready",
        "/devices/new",
        who="maker",
        form="form[action='/devices']",
        values={"name": "Test phone", "platform": "android"},
    ),
    Shot("owner-send", "/devices/send"),
    Shot(
        "owner-link-ready",
        "/devices/send",
        who="maker",
        form="form[action='/devices/send']",
        values={"name": "Living room tablet", "platform": "android"},
    ),
    Shot(
        "owner-link-confirm",
        "/devices/send",
        who="maker",
        form="form[action='/devices/send']",
        values={"name": "Living room tablet", "platform": "android"},
        follow="#install-url",
    ),
    Shot("owner-password-backup", "/password-backup"),
    Shot("owner-account", "/account"),
    Shot("owner-search", "/search?q=iphone"),
    Shot("owner-empty", "/devices", who="newcomer"),
    Shot("message-403", "/admin", who="owner"),
    Shot("admin-devices", "/admin", who="admin"),
    Shot("admin-devices-confirm", "/admin", who="admin", click=".confirm-trigger", tall=False),
    Shot("admin-device-new", "/admin/devices/new", who="admin"),
    Shot("admin-users", "/admin/users", who="admin"),
    Shot("admin-sites", "/admin/sites", who="admin"),
    Shot("admin-sites-saved", "/admin/sites?saved=1", who="admin", tall=False),
    Shot(
        "admin-sites-confirm",
        "/admin/sites",
        who="admin",
        form="form[action='/admin/sites/bravo/disable']",
    ),
    Shot("admin-site-form", "/admin/sites/bravo", who="admin"),
    Shot("admin-site-new", "/admin/sites/new", who="admin"),
    Shot("admin-network", "/admin/network", who="admin"),
    Shot("admin-profiles", "/admin/profiles", who="admin"),
    Shot(
        "admin-profiles-confirm",
        "/admin/profiles",
        who="admin",
        form="form.ap-prof-form",
        values={"security": "wpa2_wpa3"},
    ),
    Shot("admin-ca", "/admin/ca", who="admin"),
    Shot("admin-config", "/admin/config", who="admin"),
    Shot("admin-config-guide", "/admin/config?guide=freeradius#guida", who="admin"),
    Shot("admin-config-saved", "/admin/config?saved=1", who="admin", tall=False),
    Shot("admin-search", "/search?q=giulia", who="admin"),
    Shot(
        "admin-palette",
        "/admin",
        who="admin",
        press="Control+k",
        typing="giu",
        tall=False,
        wait="#gs-list [role='option']",
    ),
    Shot("admin-security", "/admin/security", who="admin"),
    Shot("admin-auth", "/admin/auth", who="admin"),
    Shot("admin-auth-7d", "/admin/auth?window=7d", who="admin"),
    Shot("admin-auth-event", f"/admin/auth/events/{INSPECTED}", who="admin"),
    Shot(
        "admin-auth-drawer",
        "/admin/auth",
        who="admin",
        click=f".au-ar[data-id='{INSPECTED}']",
        tall=False,
        wait=".in-drawer .in-root",
    ),
    Shot("admin-audit", "/admin/audit", who="admin"),
    Shot("admin-audit-device", "/admin/audit?cat=device", who="admin"),
]


# Radios are visually hidden inside option cards: set values in the DOM, then submit.
FILL_AND_SUBMIT = """(f, values) => {
  for (const [k, v] of Object.entries(values)) {
    const radio = f.querySelector(`[name="${k}"][value="${v}"]`);
    if (radio) radio.checked = true; else f.querySelector(`[name="${k}"]`).value = v;
  }
  f.submit();
}"""


# What sticks out on the right: the document, a visible element past the viewport, or content
# wider than its panel or card (clipped).
OVERFLOW = """() => {
  const w = window.innerWidth, out = [];
  const sw = document.documentElement.scrollWidth;
  if (sw > w) out.push(`scrollWidth ${sw}`);
  for (const el of document.querySelectorAll("body *")) {
    const r = el.getBoundingClientRect();
    if (r.width && r.height && r.right > w + 0.5 && getComputedStyle(el).visibility !== "hidden"
        && !el.closest("[hidden], .sr-only, .visually-hidden")) {
      const name = `${el.tagName.toLowerCase()}.${[...el.classList].join(".")}`;
      out.push(`${name} right ${Math.round(r.right)}`);
      if (out.length > 5) break;
    }
  }
  // Clipped inside a box: a panel, table wrapper or card wider inside than it shows.
  for (const el of document.querySelectorAll(".panel, .ap-tw, .ap-sc, .card, .stat, .ph")) {
    if (el.scrollWidth > el.clientWidth + 1 && el.getBoundingClientRect().width) {
      const box = `${el.tagName.toLowerCase()}.${[...el.classList].join(".")}`;
      out.push(`${box} clips ${el.scrollWidth}`);
    }
  }
  return out;
}"""


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _pki(d: Path) -> dict[str, str]:
    from cryptography.hazmat.primitives.asymmetric import ec

    root_key = ec.generate_private_key(ec.SECP384R1())
    root = _ca_cert("Sample Root CA", root_key, path_len=1)
    iss_key = ec.generate_private_key(ec.SECP384R1())
    iss = _ca_cert("Sample Issuing CA", iss_key, root, root_key, path_len=0)
    s_root_key = ec.generate_private_key(ec.SECP256R1())
    s_root = _ca_cert("Sample Signer Root", s_root_key, path_len=1)
    s_int_key = ec.generate_private_key(ec.SECP256R1())
    s_int = _ca_cert("Sample Signer Intermediate", s_int_key, s_root, s_root_key, path_len=0)
    s_leaf_key = ec.generate_private_key(ec.SECP256R1())
    s_leaf = _ca_cert("radius.sample.test", s_leaf_key, s_int, s_int_key)
    return {
        "issuing_cert_path": str(_write_pem(d / "issuing.pem", cert=iss)),
        "issuing_key_path": str(_write_pem(d / "issuing.key", key=iss_key)),
        "root_cert_path": str(_write_pem(d / "root.pem", cert=root)),
        "profile_signer_cert_path": str(_write_pem(d / "signer.pem", cert=s_leaf, extra=[s_int])),
        "profile_signer_key_path": str(_write_pem(d / "signer.key", key=s_leaf_key)),
    }


def _settings(work: Path, port: int, lang: str):
    sites = work / "sites.json"
    sites.write_text(
        json.dumps(
            [
                {"name": "alpha", "display": "Home", "nas_subnets": ["10.0.0.0/16"]},
                {"name": "bravo", "display": "Office", "nas_subnets": ["10.20.0.0/16"]},
            ]
        )
    )
    return sample(
        database_url=os.environ["WIFI_DATABASE_URL"],
        public_url=f"http://127.0.0.1:{port}",
        language=lang,
        secret_key="snapshot-secret-key-snapshot-secret-key-0123",
        oidc_issuer="https://auth.example.test/application/o/wifi/",
        oidc_client_id="mazeid",
        oidc_client_secret="client-secret",
        sites_file=str(sites),
        radius_shared_secret="radius-sample-secret",
        **_pki(work),
    )


async def _seed(url: str) -> dict[str, object]:
    """Fresh schema plus the sample installation: an admin, an owner with devices, a newcomer."""
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

    from mazeid.models import (
        AuditLog,
        AuthEvent,
        AuthResult,
        Base,
        Device,
        Platform,
        ProfileVersion,
        RadiusBadSecret,
        User,
        WifiAp,
        WifiGroup,
        WifiSession,
    )

    engine = create_async_engine(url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.execute(text("DROP TABLE IF EXISTS alembic_version"))
        await conn.run_sync(Base.metadata.create_all)
    users: dict[str, User] = {}
    async with AsyncSession(engine, expire_on_commit=False) as s:
        s.add(ProfileVersion(version=1, security="wpa2_wpa3", created_at=NOW - 200 * DAY))
        s.add(
            ProfileVersion(
                version=2,
                security="wpa3",
                created_at=NOW - 3 * DAY,
                older_valid_until=NOW + 11 * DAY,
            )
        )
        people = [
            ("admin", "anna.rossi", "Anna Rossi", ["wifi-admin"]),
            ("owner", "giulia.verdi", "Giulia Verdi", ["family"]),
            ("newcomer", "luca.bianchi", "Luca Bianchi", ["family"]),
            ("guest", "guest.marco", None, ["wifi-guest"]),
            ("maker", "sara.neri", "Sara Neri", ["family"]),  # the form flows; reset after each
        ]
        for key, username, display, groups in people:
            u = User(
                sub=f"sub-{username}",
                username=username,
                email=f"{username}@example.org",
                display_name=display,
                groups=groups,
                last_sync_ok_at=NOW - dt.timedelta(minutes=20),
            )
            s.add(u)
            users[key] = u
        await s.flush()
        for name in ("wifi-admin", "family", "wifi-guest"):
            s.add(WifiGroup(name=name, attributes={"wifi_vlan": 100}))

        macs = (f"a4:83:e7:12:34:{n:02x}" for n in range(0x50, 0x70))

        def dev(
            owner,
            name,
            plat,
            days,
            seen=None,
            site="alpha",
            version=2,
            revoked=None,
            ap="AA-BB-CC-00-00-01:Sample",
        ):
            serial = uuid.uuid4().hex[:16]
            return Device(
                owner_id=owner.id,
                name=name,
                platform=plat,
                serial=serial,
                cert_cn=f"cn-{serial}",
                not_after=NOW + days * DAY,
                created_at=NOW - 60 * DAY,
                last_seen_at=None if seen is None else NOW - seen,
                last_mac=next(macs) if seen else None,
                last_ap=ap if seen else None,
                last_site=site if seen else None,
                profile_version=version,
                revoked_at=revoked,
                revoked_by=users["admin"].id if revoked else None,
            )

        o, a, g = users["owner"], users["admin"], users["guest"]
        devices = [
            dev(o, "Giulia's iPhone", Platform.apple, 470, dt.timedelta(minutes=2)),
            dev(o, "MacBook Air", Platform.apple, 190, dt.timedelta(hours=14)),
            dev(o, "Kitchen iPad", Platform.apple, 300, dt.timedelta(hours=3), version=1),
            dev(o, "Work Pixel", Platform.android, 20, 5 * DAY, site="bravo"),
            dev(o, "Old laptop", Platform.windows, 90, None, revoked=NOW - 40 * DAY),
            dev(a, "Admin laptop", Platform.apple, 330, dt.timedelta(minutes=9)),
            dev(a, "Anna's phone", Platform.android, 12, dt.timedelta(hours=1)),
            dev(a, "Office printer", Platform.linux, -3, 4 * DAY, site="bravo"),
            dev(
                g,
                "Guest tablet with a long name, truncated",
                Platform.android,
                25,
                2 * DAY,
                site="bravo",
                ap="AA-BB-CC-00-00-04:Sample",
            ),
        ]
        s.add_all(devices)
        await s.flush()
        # Who is connected now: RADIUS accounting sessions on named access points. The last one
        # never sends accounting, so the guest's tablet shows as unknown. A long interim interval
        # keeps the sessions live for the whole run.
        live = dt.datetime.now(dt.UTC)
        aps = {
            key: WifiAp(
                nas_key=key,
                name=key,
                site=site,
                bssids=[bssid],
                first_seen=NOW - 60 * DAY,
                last_seen=live,
                last_acct_at=live if reports else None,
                interim_s=3600,
            )
            for key, site, bssid, reports in (
                ("ap-living-room", "alpha", "aa:bb:cc:00:00:01", True),
                ("ap-upstairs", "alpha", "aa:bb:cc:00:00:02", True),
                ("ap-office", "bravo", "aa:bb:cc:00:00:03", True),
                ("ap-warehouse", "bravo", "aa:bb:cc:00:00:04", False),
            )
        }
        s.add_all(aps.values())
        await s.flush()
        for n, (d, key) in enumerate(
            (
                (devices[0], "ap-living-room"),
                (devices[1], "ap-upstairs"),
                (devices[5], "ap-upstairs"),
                (devices[6], "ap-living-room"),
            )
        ):
            s.add(
                WifiSession(
                    nas_key=key,
                    session_id=f"sample-{n}",
                    device_id=d.id,
                    bound_by="class",
                    mac=d.last_mac,
                    site=aps[key].site,
                    ap_id=aps[key].id,
                    framed_ip=f"10.0.100.{21 + n}",
                    started_at=NOW - dt.timedelta(hours=n + 1),
                    last_update_at=live,
                )
            )
        # A renewed device: the old certificate stays valid until grace_until, shown with the long
        # "Being replaced: valid until <date>" state (it once widened the card on an iPad).
        renewed = dev(o, "MacBook Air", Platform.apple, 365, None)
        s.add(renewed)
        await s.flush()
        devices[1].replaced_by_id = renewed.id
        devices[1].grace_until = NOW + 30 * DAY
        for i, d in enumerate(devices[:4]):
            s.add(
                AuditLog(
                    at=NOW - dt.timedelta(hours=5 * i + 1),
                    actor_id=o.id,
                    action="device.create",
                    target=f"device:{d.id}",
                    # the shape services/devices.py writes (the Registro reads it as a sentence)
                    detail={
                        "owner": str(d.owner_id),
                        "name": d.name,
                        "platform": str(d.platform),
                        "serial": d.serial,
                    },
                )
            )
        s.add(
            AuditLog(
                at=NOW - 40 * DAY,
                actor_id=a.id,
                action="device.revoke",
                target=f"device:{devices[4].id}",
                detail={
                    "owner": str(devices[4].owner_id),
                    "name": devices[4].name,
                    "platform": str(devices[4].platform),
                    "serial": devices[4].serial,
                },
            )
        )
        for i, d in enumerate(devices[:4]):
            s.add(
                AuthEvent(
                    at=NOW - dt.timedelta(hours=i + 1),
                    serial=d.serial,
                    device_id=d.id,
                    mac=d.last_mac,
                    nas_ip="10.0.0.5" if i % 2 == 0 else "10.20.0.5",
                    result=AuthResult("accept"),
                    vlan=100,
                    site="alpha" if i % 2 == 0 else "bravo",
                )
            )
        # The Autenticazioni page: a day of traffic, two servers, two pods, a burst of rejects.
        rejects = ("profile_outdated", "unknown_serial", "site_not_allowed", "expired")
        traffic = []
        for n in range(240):
            minutes = (n * 37) % (24 * 60)
            bad = n % 11 == 0 or 840 <= minutes <= 900 and n % 3 == 0
            d = devices[n % 4]
            traffic.append(
                AuthEvent(
                    at=NOW - dt.timedelta(minutes=minutes),
                    serial=d.serial,
                    device_id=d.id,
                    mac=d.last_mac,
                    called_station=f"AA-BB-CC-00-00-0{n % 3 + 1}:Sample",
                    result=AuthResult("reject" if bad else "accept"),
                    reason=rejects[n % 4] if bad else None,
                    vlan=None if bad else 100,
                    site="alpha" if n % 4 else "bravo",
                    duration_ms=6 + n % 40,
                    server="radius-a" if n % 3 else "radius-b",
                    portal_instance=f"portal-{n % 2}",
                )
            )
        # Oldest first, so ids follow time as they do on a real installation (the feed is by id).
        for ev in sorted(traffic, key=lambda ev: ev.at):
            s.add(ev)
            await s.flush()
        # The inspector: one attempt with every optional field FreeRADIUS may send.
        d = devices[0]
        s.add(
            AuthEvent(
                id=INSPECTED,
                at=NOW - dt.timedelta(minutes=1),
                serial=d.serial,
                device_id=d.id,
                mac="3C-6A-2B-91-0E-77",
                called_station="AA-BB-CC-00-00-01:Sample",
                nas_ip="10.0.0.5",
                result=AuthResult("reject"),
                reason="profile_outdated",
                site="alpha",
                duration_ms=7,
                portal_instance="portal-1",
                server="radius-a",
                tls_version="TLS 1.3",
                tls_cipher="TLS_AES_256_GCM_SHA384",
                cert_issuer="Sample Issuing CA",
                started_at=NOW - dt.timedelta(minutes=1, milliseconds=48),
                trace=[
                    {"check": "unknown_serial", "ok": True, "detail": {}},
                    {"check": "revoked", "ok": True, "detail": {"superseded": False}},
                    {
                        "check": "expired",
                        "ok": True,
                        "detail": {"not_after": d.not_after.isoformat()},
                    },
                    {"check": "profile_outdated", "ok": False, "detail": {"profile_version": 1}},
                    *[
                        {"check": c, "ok": None, "detail": {"skipped": True}}
                        for c in ("user_inactive", "no_wifi_group", "stale_sync")
                    ],
                ],
                reply={"code": "reject", "reason": "profile_outdated"},
            )
        )
        # Configurazione: one FreeRADIUS instance with a wrong shared secret (sampled rows).
        s.add_all(
            RadiusBadSecret(
                at=NOW - dt.timedelta(minutes=5 * i), source_ip="10.20.10.5", server="radius-b"
            )
            for i in range(12)
        )
        await s.commit()
    await engine.dispose()
    return {k: u for k, u in users.items()}


async def _forget(url: str, owner_id: uuid.UUID) -> None:
    """Drop what a form flow created, so every capture shows the same data."""
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine

    engine = create_async_engine(url)
    async with engine.begin() as conn:
        ids = "SELECT id FROM devices WHERE owner_id = :o"
        await conn.execute(text("DELETE FROM audit_log WHERE actor_id = :o"), {"o": owner_id})
        await conn.execute(text("DELETE FROM install_links WHERE owner_id = :o"), {"o": owner_id})
        await conn.execute(text(f"DELETE FROM devices WHERE id IN ({ids})"), {"o": owner_id})
    await engine.dispose()


def _serve(app, port: int) -> None:
    import uvicorn

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    threading.Thread(target=uvicorn.Server(config).run, daemon=True).start()
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("the app did not start")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--out",
        type=Path,
        default=Path(tempfile.gettempdir()) / "mazeid-ui-shots",
        help="where the PNGs go (default: a temporary directory outside the repository)",
    )
    parser.add_argument("--only", nargs="*", help="page names to capture (default: all)")
    parser.add_argument("--widths", nargs="*", type=int, default=list(WIDTHS))
    parser.add_argument("--themes", nargs="*", default=list(THEMES), choices=THEMES)
    parser.add_argument("--lang", default="it", choices=("it", "en"), help="interface language")
    parser.add_argument(
        "--viewport-only",
        action="store_true",
        help="capture the first 900 px of each page, not all of it (the README images)",
    )
    args = parser.parse_args()
    out: Path = args.out.resolve()
    if out.is_relative_to(BACKEND.parent):
        parser.error("--out must be outside the repository")
    out.mkdir(parents=True, exist_ok=True)

    from playwright.sync_api import sync_playwright

    from mazeid.main import create_app

    url = os.environ["WIFI_DATABASE_URL"]
    assert_throwaway_db(url)
    port = _free_port()
    with tempfile.TemporaryDirectory() as work:
        settings = _settings(Path(work), port, args.lang)
        users = asyncio.run(_seed(url))
        _serve(create_app(settings), port)
        base = f"http://127.0.0.1:{port}"
        wide: list[str] = []
        shots = [s for s in SHOTS if not args.only or s.name in args.only]
        with sync_playwright() as p:
            browser = p.chromium.launch()
            for theme in args.themes:
                for width in args.widths:
                    ctx = browser.new_context(
                        viewport={"width": width, "height": 900}, reduced_motion="reduce"
                    )
                    for shot in shots:
                        cookie = session_cookie(settings, users[shot.who])  # type: ignore[arg-type]
                        ctx.clear_cookies()
                        ctx.add_cookies(
                            [
                                {"name": COOKIE, "value": cookie, "url": base},
                                {"name": "mazeid_theme", "value": theme, "url": base},
                            ]
                        )
                        page = ctx.new_page()
                        page.goto(base + shot.url)
                        if shot.form:
                            with page.expect_navigation():
                                page.locator(shot.form).first.evaluate(FILL_AND_SUBMIT, shot.values)
                        if shot.follow:
                            page.goto(page.locator(shot.follow).input_value())
                        if shot.click:
                            page.locator(f"{shot.click} >> visible=true").first.click()
                        if shot.press:
                            page.keyboard.press(shot.press)
                        if shot.typing:
                            page.keyboard.type(shot.typing)
                        if shot.wait:
                            page.wait_for_selector(shot.wait)
                            page.wait_for_timeout(400)
                        # The whole page in one viewport: the sticky sidebar spans it, as on screen.
                        if shot.tall and not args.viewport_only:
                            height = page.evaluate("document.documentElement.scrollHeight")
                            page.set_viewport_size({"width": width, "height": max(height, 900)})
                        wide.extend(
                            f"{shot.name} {theme} {width}px: {what}"
                            for what in page.evaluate(OVERFLOW)
                        )
                        page.screenshot(path=out / f"{shot.name}-{width}-{theme}.png")
                        page.set_viewport_size({"width": width, "height": 900})
                        page.close()
                        if shot.form and shot.who == "maker":
                            maker = users["maker"].id  # type: ignore[attr-defined]
                            # Playwright's sync API owns this thread's event loop.
                            with ThreadPoolExecutor(1) as pool:
                                pool.submit(asyncio.run, _forget(url, maker)).result()
                    ctx.close()
            browser.close()
    print(f"screenshots in {out}")
    for line in wide:
        print("HORIZONTAL SCROLL:", line)
    return 1 if wide else 0


if __name__ == "__main__":
    raise SystemExit(main())
