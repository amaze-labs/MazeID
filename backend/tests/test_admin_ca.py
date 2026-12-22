"""The CA page: certificate overview (thresholds, device counts per issuing CA, rotation date,
renewal command), admin only, both languages, public data only."""

import datetime as dt
import uuid

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from mazeid.models import Device, Platform
from mazeid.pki import IssuingCA, cert_fingerprint
from mazeid.services.ca import (
    backfill_issuer,
    ca_overview,
    describe,
    next_issuing_cn,
    rotate_command,
)
from mazeid.services.devices import create_device, renew_device
from tests.factories import auth_client, make_app, make_client, make_user

ADMIN = ("wifi-admin",)
NOW = dt.datetime(2026, 11, 17, 12, 0, tzinfo=dt.UTC)


def make_cert(cn: str, days: float, *, ca: bool = True) -> x509.Certificate:
    """Self-signed certificate ending `days` days after NOW (fractions allowed)."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - dt.timedelta(days=1000))
        .not_valid_after(NOW + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )


def write_cert(path, cert):
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return str(path)


# ---- thresholds ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("role", "days", "status"),
    [
        ("issuing", 365, "ok"),
        ("issuing", 364, "warn"),
        ("issuing", 180, "warn"),
        ("issuing", 179, "alarm"),
        ("issuing", -1, "alarm"),
        ("root", 730, "ok"),
        ("root", 729, "warn"),
        ("root", -1, "alarm"),
        ("signer", 21, "ok"),
        ("signer", 20, "warn"),
        ("signer", -1, "alarm"),
    ],
)
def test_status_at_the_thresholds(role, days, status):
    # An hour past midnight of the day count: days_left is the whole days still to go.
    c = describe(role, make_cert("x", days + 1 / 24), NOW)
    assert c.days_left == days
    assert c.status == status


def test_extra_issuing_warns_only_while_devices_depend_on_it():
    cert = make_cert("old", 30)
    assert describe("extra", cert, NOW, devices=0).status == "ok"
    assert describe("extra", cert, NOW, devices=2).status == "warn"
    assert describe("extra", make_cert("old", 200), NOW, devices=2).status == "ok"
    assert describe("extra", make_cert("old", -3), NOW, devices=2).status == "alarm"


def test_describe_missing_certificate_is_an_alarm():
    c = describe("root", None, NOW)
    assert not c.loaded and c.status == "alarm" and c.days_left is None


def test_describe_reports_public_facts():
    cert = make_cert("My CA", 400)
    c = describe("issuing", cert, NOW, devices=3)
    assert c.subject == "CN=My CA"
    assert c.fingerprint == cert_fingerprint(cert) and len(c.fingerprint) == 64
    assert c.not_after == cert.not_valid_after_utc and c.devices == 3


# ---- next name and command -----------------------------------------------------------------------


def test_next_issuing_cn_raises_the_highest_number():
    assert (
        next_issuing_cn("Org", [make_cert("Sample Wi-Fi Issuing CA 1", 1)])
        == "Sample Wi-Fi Issuing CA 2"
    )
    certs = [make_cert("Acme Issuing CA 2", 1), make_cert("Acme Issuing CA 1", 1)]
    assert next_issuing_cn("Org", certs) == "Acme Issuing CA 3"
    assert next_issuing_cn("Org", [make_cert("No number", 1)]) == "Org Wi-Fi Issuing CA 2"
    assert next_issuing_cn("Org", []) == "Org Wi-Fi Issuing CA 2"
    assert next_issuing_cn("Org", [make_cert("a=b 1", 1)]) == "Org Wi-Fi Issuing CA 2"


def test_rotate_command_is_the_exact_script_call():
    assert rotate_command("Sample Org", "Sample Wi-Fi Issuing CA 2") == (
        "scripts/create-wifi-ca.sh --rotate-issuing "
        '--issuing-cn "Sample Wi-Fi Issuing CA 2" --org "Sample Org"'
        " --bitwarden-project '<project-id>'"
    )
    quoted = rotate_command("A $(x)", "B")
    assert "'A $(x)'" in quoted  # never double-quoted when the shell would expand it


# ---- overview ------------------------------------------------------------------------------------


async def add_device(session, owner, fp, *, days=100, **kw):
    n = uuid.uuid4().hex
    d = Device(
        owner_id=owner.id,
        name="d",
        platform=Platform.android,
        serial=n,
        cert_cn=str(uuid.uuid4()),
        not_after=NOW + dt.timedelta(days=days),
        issuer_fingerprint=fp,
        **kw,
    )
    session.add(d)
    await session.flush()
    return d


@pytest.fixture
def pki_files(tmp_path, test_pki):
    old = make_cert("Test Issuing CA 0", 200)
    return {"old": old, "old_path": write_cert(tmp_path / "old.crt", old)}


async def test_overview_counts_devices_per_issuing_ca(web_settings, session, pki_files, test_pki):
    s = web_settings.model_copy(update={"extra_issuing_cert_paths": [pki_files["old_path"]]})
    owner = await make_user(session)
    active_fp = cert_fingerprint(test_pki["issuing"])
    old_fp = cert_fingerprint(pki_files["old"])
    mk = lambda fp, **kw: add_device(session, owner, fp, **kw)  # noqa: E731
    now = dt.datetime.now(dt.UTC)
    for fp, kw in [
        (active_fp, {}),
        (None, {}),  # no issuer recorded: unknown, not the current CA
        (old_fp, {}),
        (old_fp, {}),
        ("f" * 64, {}),  # a CA nobody configured
        (old_fp, {"revoked_at": now}),  # revoked: not counted
        (old_fp, {"days": -1}),  # expired: not counted
    ]:
        await mk(fp, **kw)
    replaced = await mk(old_fp)
    new = await mk(active_fp)
    replaced.replaced_by_id = new.id  # in grace on the old CA: still counted under the old CA
    await session.commit()
    o = await ca_overview(s, session, now)
    assert o.issuing.devices == 2  # active_fp x2 (one is `new`); a NULL is never "active"
    assert [c.devices for c in o.extra] == [3]  # two plus the superseded one still in grace
    assert o.older_devices == 3 and o.unknown_devices == 2  # the NULL row and the "f" CA
    assert o.issuing.fingerprint == active_fp and o.extra[0].fingerprint == old_fp
    assert o.extra[0].status == "ok"  # 200 days left


async def test_overview_dates_and_command(web_settings, session, test_pki):
    now = dt.datetime.now(dt.UTC)
    o = await ca_overview(web_settings, session, now)
    ends = test_pki["issuing"].not_valid_after_utc
    assert o.rotation_date == ends - dt.timedelta(days=365)
    assert o.retire_date == ends
    assert o.next_cn == "Sample Wi-Fi Issuing CA 2"
    assert o.command == (
        "scripts/create-wifi-ca.sh --rotate-issuing "
        '--issuing-cn "Sample Wi-Fi Issuing CA 2" --org "Sample"'
        " --bitwarden-project '<project-id>'"
    )
    assert o.root.loaded and o.signer.loaded and o.extra == []
    assert o.issuing.devices == 0


async def test_overview_retire_date_is_the_older_ca_still_in_use(
    web_settings, session, pki_files, test_pki
):
    s = web_settings.model_copy(update={"extra_issuing_cert_paths": [pki_files["old_path"]]})
    owner = await make_user(session)
    await add_device(session, owner, cert_fingerprint(pki_files["old"]))
    await session.commit()
    o = await ca_overview(s, session, dt.datetime.now(dt.UTC))
    assert o.retire_date == pki_files["old"].not_valid_after_utc
    assert o.next_cn == "Test Issuing CA 1"  # one above the highest configured number


async def test_overview_tolerates_unreadable_files(web_settings, session, tmp_path):
    bad = tmp_path / "bad.crt"
    bad.write_text("not a certificate")
    s = web_settings.model_copy(
        update={
            "root_cert_path": str(bad),
            "issuing_cert_path": "",
            "extra_issuing_cert_paths": [str(bad), str(tmp_path / "missing.crt")],
            "profile_signer_cert_path": "",
        }
    )
    o = await ca_overview(s, session, dt.datetime.now(dt.UTC))
    assert not o.root.loaded and not o.issuing.loaded and not o.signer.loaded and o.extra == []
    assert o.rotation_date is None and o.issuing.devices is None


# ---- issuer fingerprint is stored ----------------------------------------------------------------


async def test_new_and_renewed_devices_record_the_issuing_ca(web_settings, session, issuing_ca):
    owner = await make_user(session, groups=ADMIN)
    dev, _ = await create_device(
        session, owner, "Phone", Platform.android, ca=issuing_ca, settings=web_settings
    )
    assert dev.issuer_fingerprint == cert_fingerprint(issuing_ca.cert) == issuing_ca.fingerprint
    new, _ = await renew_device(session, dev, owner, ca=issuing_ca, settings=web_settings)
    assert new.issuer_fingerprint == issuing_ca.fingerprint


# ---- the page ------------------------------------------------------------------------------------


@pytest.mark.parametrize("groups", [("family",), ("wifi-guest",), ()])
async def test_page_is_admin_only(web_settings, session, groups):
    user = await make_user(session, groups=groups)
    await session.commit()
    async with auth_client(web_settings, session, user) as c:
        assert (await c.get("/admin/ca")).status_code == 403


async def test_page_redirects_anonymous(web_settings, session):
    async with make_client(make_app(web_settings, session)) as c:
        r = await c.get("/admin/ca")
    assert r.status_code == 302 and r.headers["location"].startswith("/auth/login")


@pytest.mark.parametrize("lang", ["it", "en"])
async def test_page_renders_public_data_only(web_settings, session, pki_files, test_pki, lang):
    s = web_settings.model_copy(
        update={"language": lang, "extra_issuing_cert_paths": [pki_files["old_path"]]}
    )
    admin = await make_user(session, groups=ADMIN)
    owner = await make_user(session)
    await add_device(session, owner, cert_fingerprint(pki_files["old"]))
    await session.commit()
    async with auth_client(s, session, admin) as c:
        r = await c.get("/admin/ca")
        other = await c.get("/admin")
    assert r.status_code == 200 and f'<html lang="{lang}">' in r.text
    for needle in (
        cert_fingerprint(test_pki["issuing"]),
        cert_fingerprint(test_pki["root"]),
        cert_fingerprint(pki_files["old"]),
        "scripts/create-wifi-ca.sh --rotate-issuing --issuing-cn",
        "WIFI_EXTRA_ISSUING_CERT_PATHS",
        "ca-chain",
        "Test Issuing CA",
    ):
        assert needle in r.text, needle
    assert 'href="/admin/ca"' in r.text and 'href="/admin/ca"' in other.text
    # No secrets: no PEM, no key path, no key bytes.
    key_pem = test_pki["issuing_key"].read_text()
    for forbidden in (
        "PRIVATE KEY",
        "BEGIN CERTIFICATE",
        str(test_pki["issuing_key"]),
        str(test_pki["issuing_cert"]),
        key_pem.splitlines()[1],
    ):
        assert forbidden not in r.text, forbidden
    # Language specific text.
    assert ("Rinnovo della CA" if lang == "it" else "Renewing the issuing CA") in r.text
    assert ("1 dispositivo attivo" if lang == "it" else "1 active device") in r.text


async def test_page_without_certificates_still_renders(web_settings, session):
    s = web_settings.model_copy(
        update={"root_cert_path": "", "issuing_cert_path": "", "profile_signer_cert_path": ""}
    )
    admin = await make_user(session, groups=ADMIN)
    await session.commit()
    async with auth_client(s, session, admin) as c:
        r = await c.get("/admin/ca")
    assert r.status_code == 200
    assert "scripts/create-wifi-ca.sh" in r.text


def test_issuing_ca_load_ignores_extras_for_signing(test_pki, tmp_path):
    old = make_cert("Older Issuing CA 0", 100)
    path = write_cert(tmp_path / "old.crt", old)
    dup = write_cert(tmp_path / "dup.crt", test_pki["issuing"])  # the active one again
    ca = IssuingCA.load(
        test_pki["issuing_cert"],
        test_pki["issuing_key"],
        test_pki["root_cert"],
        extra_paths=[path, dup, tmp_path / "missing.crt"],
    )
    assert ca.extra == (old,)  # the duplicate and the unreadable file are dropped
    issued = ca.issue(str(uuid.uuid4()))
    assert issued.cert.issuer == test_pki["issuing"].subject  # never the older CA
    issued.cert.verify_directly_issued_by(test_pki["issuing"])
    assert "Older" not in repr(ca)


# ---- startup backfill and the post-rotation count ------------------------------------------------


async def test_backfill_fills_nulls_only_without_extra_ca(web_settings, session, test_pki):
    owner = await make_user(session)
    null1 = await add_device(session, owner, None)
    null2 = await add_device(session, owner, None)
    other = await add_device(session, owner, "a" * 64)
    await session.commit()
    active_fp = cert_fingerprint(test_pki["issuing"])
    with_extra = web_settings.model_copy(update={"extra_issuing_cert_paths": ["/some/old.crt"]})
    assert await backfill_issuer(session, with_extra) == 0
    await session.refresh(null1)
    assert null1.issuer_fingerprint is None  # an older CA is configured: nothing is guessed
    assert await backfill_issuer(session, web_settings) == 2
    for d in (null1, null2, other):
        await session.refresh(d)
    assert null1.issuer_fingerprint == null2.issuer_fingerprint == active_fp
    assert other.issuer_fingerprint == "a" * 64  # existing values are never touched
    assert await backfill_issuer(session, web_settings) == 0  # idempotent


async def test_backfill_needs_a_readable_active_certificate(web_settings, session):
    owner = await make_user(session)
    d = await add_device(session, owner, None)
    await session.commit()
    s = web_settings.model_copy(update={"issuing_cert_path": "/missing.crt"})
    assert await backfill_issuer(session, s) == 0
    await session.refresh(d)
    assert d.issuer_fingerprint is None


async def test_after_rotation_the_old_ca_keeps_its_devices(
    web_settings, session, test_pki, tmp_path
):
    owner = await make_user(session)
    for _ in range(3):
        await add_device(session, owner, None)
    await session.commit()
    assert await backfill_issuer(session, web_settings) == 3  # CA 1 is active: first start
    ca2 = make_cert("Test Issuing CA 2", 900)
    rotated = web_settings.model_copy(
        update={
            "issuing_cert_path": write_cert(tmp_path / "ca2.crt", ca2),
            "extra_issuing_cert_paths": [str(test_pki["issuing_cert"])],
        }
    )
    o = await ca_overview(rotated, session, dt.datetime.now(dt.UTC))
    assert o.issuing.devices == 0
    assert [c.devices for c in o.extra] == [3] and o.older_devices == 3
    assert o.unknown_devices == 0


async def test_leftover_null_after_rotation_is_unknown_and_shown(
    web_settings, session, test_pki, tmp_path
):
    owner = await make_user(session)
    admin = await make_user(session, groups=ADMIN)
    await add_device(session, owner, None)  # never backfilled, rotation happened first
    await session.commit()
    ca2 = make_cert("Test Issuing CA 2", 900)
    rotated = web_settings.model_copy(
        update={
            "language": "en",
            "issuing_cert_path": write_cert(tmp_path / "ca2.crt", ca2),
            "extra_issuing_cert_paths": [str(test_pki["issuing_cert"])],
        }
    )
    o = await ca_overview(rotated, session, dt.datetime.now(dt.UTC))
    assert o.issuing.devices == 0 and o.extra[0].devices == 0 and o.unknown_devices == 1
    async with auth_client(rotated, session, admin) as c:
        r = await c.get("/admin/ca")
    assert "Unknown issuer" in r.text and "1 active device has no recorded issuer" in r.text


async def test_org_is_escaped_in_the_html_texts(web_settings, session):
    s = web_settings.model_copy(update={"org_name": "<b>x", "language": "en"})
    admin = await make_user(session, groups=ADMIN)
    await session.commit()
    async with auth_client(s, session, admin) as c:
        r = await c.get("/admin/ca")
    assert r.status_code == 200
    assert "<b>x" not in r.text and "&lt;b&gt;x" in r.text


def test_fallback_cn_is_never_unsafe():
    assert next_issuing_cn("A/B", []) == "Wi-Fi Issuing CA 2"
    assert next_issuing_cn("x" * 60, []) == "Wi-Fi Issuing CA 2"
    assert next_issuing_cn("Org", []) == "Org Wi-Fi Issuing CA 2"


async def test_superseded_device_in_grace_counts_on_its_old_ca(
    web_settings, session, pki_files, test_pki
):
    """A renewed device whose old certificate (old CA) is still valid keeps that CA at 1, so the
    old CA is not shown as retirable during the grace."""
    s = web_settings.model_copy(update={"extra_issuing_cert_paths": [pki_files["old_path"]]})
    owner = await make_user(session)
    old_fp = cert_fingerprint(pki_files["old"])
    new = await add_device(session, owner, cert_fingerprint(test_pki["issuing"]))
    old = await add_device(session, owner, old_fp, replaced_by_id=new.id)
    await session.commit()
    now = dt.datetime.now(dt.UTC)
    o = await ca_overview(s, session, now)
    assert [c.devices for c in o.extra] == [1] and o.issuing.devices == 1
    assert o.retire_date == pki_files["old"].not_valid_after_utc
    old.revoked_at = now  # grace over: the old CA is free
    await session.commit()
    o = await ca_overview(s, session, now)
    assert [c.devices for c in o.extra] == [0]
