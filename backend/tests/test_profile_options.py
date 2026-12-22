"""Hidden SSID and MAC address policy: profile settings carried into every platform's bundle, and
the Linux installer script."""

import os
import plistlib
import stat
import subprocess
import uuid
import xml.etree.ElementTree as ET

import pytest

from mazeid.bundles import android, apple, linux, windows
from mazeid.i18n import get_translator
from mazeid.pki import build_p12
from mazeid.services import profile_store as ps
from tests.factories import sample

S = sample()
T = get_translator("it")
WLAN_NS = {
    "w": "http://www.microsoft.com/networking/WLAN/profile/v1",
    "w3": "http://www.microsoft.com/networking/WLAN/profile/v3",
}


@pytest.fixture
def device(issuing_ca):
    cn = str(uuid.uuid4())
    return cn, issuing_ca.issue(cn)


def _wifi(device, **kw):
    cn, issued = device
    p12 = build_p12(issued, b"pw", legacy=True, name="x")
    prof = plistlib.loads(
        apple.build_profile("Mac", cn, p12, "pw", settings=S, t=T, security="wpa2", **kw)
    )
    return next(p for p in prof["PayloadContent"] if p["PayloadType"] == "com.apple.wifi.managed")


def test_apple_defaults_visible_and_device_mac(device):
    wifi = _wifi(device)
    assert wifi["HIDDEN_NETWORK"] is False
    assert "DisableAssociationMACRandomization" not in wifi


def test_apple_hidden_and_fixed_mac(device):
    wifi = _wifi(device, hidden=True, fixed_mac=True)
    assert wifi["HIDDEN_NETWORK"] is True
    assert wifi["DisableAssociationMACRandomization"] is True


def test_apple_password_profile_follows_the_settings():
    prof = plistlib.loads(
        apple.build_password_profile(
            "mario", settings=S, t=T, security="wpa2", hidden=True, fixed_mac=True
        )
    )
    wifi = prof["PayloadContent"][0]
    assert wifi["HIDDEN_NETWORK"] is True and wifi["DisableAssociationMACRandomization"] is True


@pytest.mark.parametrize("hidden,fixed", [(False, False), (True, True), (True, False)])
def test_windows_profile(hidden, fixed):
    root = ET.fromstring(windows.wlan_profile_xml(S, "wpa2", hidden, fixed))
    assert root.findtext("w:SSIDConfig/w:nonBroadcast", namespaces=WLAN_NS) == str(hidden).lower()
    rnd = root.find("w3:MacRandomization/w3:enableRandomization", WLAN_NS)
    assert (rnd is not None and rnd.text == "false") is fixed


def test_android_adds_advanced_options_only_when_set():
    plain = android.instructions(str(uuid.uuid4()), settings=S, t=T, security="wpa2")
    assert "hidden" not in plain and "privacy" not in plain
    both = android.instructions(
        str(uuid.uuid4()), settings=S, t=T, security="wpa2", hidden=True, fixed_mac=True
    )
    assert both["hidden"] == T("android.hidden_yes")
    assert both["privacy"] == T("android.privacy_device_mac")


# ---- Linux installer ---------------------------------------------------------------------------


def _script(device, settings=S, **kw):
    cn, issued = device
    return linux.build_installer("Portatile", cn, issued, settings=settings, t=T, **kw)


def test_installer_is_valid_sh_and_carries_the_identity(device):
    script = _script(device, security="wpa3")
    subprocess.run(["sh", "-n"], input=script.encode(), check=True)
    assert script.startswith("#!/bin/sh\n")
    assert "BEGIN PRIVATE KEY" in script and "BEGIN CERTIFICATE" in script
    assert "BEGIN CERTIFICATE-----" in script.split("MAZEID_IDENTITY_PEM")[1]
    assert script.count("BEGIN CERTIFICATE") == 1  # never a CA certificate
    assert "PMF=required" in script


@pytest.mark.parametrize("hidden,fixed", [(False, False), (True, True)])
def test_installer_settings(device, hidden, fixed):
    script = _script(device, security="wpa2", hidden=hidden, fixed_mac=fixed)
    assert f"HIDDEN={'yes' if hidden else 'no'}\n" in script
    assert f"MAC_POLICY={'fixed' if fixed else 'device'}\n" in script


def _fake_nmcli(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    nmcli = bin_dir / "nmcli"
    nmcli.write_text(
        "#!/bin/sh\n"
        'printf "%s\\n" "$*" >> "$NM_LOG"\n'
        'case "$1 $2 $3 $4" in\n'
        '  "-t -f RUNNING general") echo running ;;\n'
        '  "-t -f NAME connection") cat "$NM_STATE" 2>/dev/null ;;\n'
        "esac\n"
        'case "$1 $2" in\n'
        '  "connection delete") : > "$NM_STATE" ;;\n'
        '  "connection add") printf "%s\\n" "$6" > "$NM_STATE" ;;\n'
        "esac\n"
    )
    nmcli.chmod(0o755)
    return bin_dir


def _run(script, tmp_path, bin_dir):
    env = {
        "PATH": f"{bin_dir}:/usr/bin:/bin",
        "HOME": str(tmp_path / "home"),
        "NM_LOG": str(tmp_path / "nm.log"),
        "NM_STATE": str(tmp_path / "nm.state"),
    }
    os.makedirs(env["HOME"], exist_ok=True)
    return subprocess.run(["sh", "-c", script], env=env, capture_output=True, text=True)


def test_installer_runs_with_networkmanager_and_replaces_on_rerun(device, tmp_path):
    settings = sample(ssid="Casa $(touch pwned) 'q'")
    bin_dir = _fake_nmcli(tmp_path)
    script = _script(device, settings=settings, security="wpa2", hidden=True, fixed_mac=True)
    first = _run(script, tmp_path, bin_dir)
    assert first.returncode == 0, first.stderr
    second = _run(script, tmp_path, bin_dir)
    assert second.returncode == 0, second.stderr
    assert not (tmp_path / "home" / "pwned").exists() and not (tmp_path / "pwned").exists()
    pem = tmp_path / "home" / ".config" / "sample-id" / "wifi-identity.pem"
    assert stat.S_IMODE(pem.stat().st_mode) == 0o600
    assert "BEGIN PRIVATE KEY" in pem.read_text()
    log = (tmp_path / "nm.log").read_text().splitlines()
    adds = [line for line in log if line.startswith("connection add")]
    assert len(adds) == 2
    assert "connection delete id Casa $(touch pwned) 'q'" in log  # the rerun replaced it
    add = adds[-1]
    assert "ssid Casa $(touch pwned) 'q'" in add
    assert "wifi.hidden yes" in add and "wifi.cloned-mac-address stable" in add
    assert f"802-1x.identity {device[0]}" in add
    assert "802-1x.domain-suffix-match radius.sample.test" in add
    assert f"802-1x.private-key {pem}" in add


def test_installer_stops_without_a_network_manager(device, tmp_path):
    script = _script(device, security="wpa2")
    empty = tmp_path / "empty"
    empty.mkdir()
    real = [f"{d}/{n}" for d in ("/usr/bin", "/bin") for n in ("nmcli", "iwctl")]
    if any(os.path.exists(p) for p in real):
        pytest.skip("this machine has a real network manager")
    r = _run(script, tmp_path, empty)
    assert r.returncode != 0 and T("sh.no_manager") in r.stderr


# ---- Settings versions -------------------------------------------------------------------------


def test_hidden_or_mac_change_puts_devices_on_reinstall():
    import datetime as dt

    now = dt.datetime(2026, 11, 29, tzinfo=dt.UTC)
    vs = [
        ps.VersionInfo(1, "wpa2", now, None),
        ps.VersionInfo(2, "wpa2", now, now + dt.timedelta(days=14), hidden=True),
    ]
    assert ps.profile_state(1, vs, now).status == "to_reinstall"
    assert ps.profile_state(2, vs, now).status == "current"
    undo = [*vs, ps.VersionInfo(3, "wpa2", now, now, hidden=False)]
    assert ps.profile_state(1, undo, now).status == "current"


async def test_save_settings_writes_a_version_and_keeps_others(session):
    from tests.factories import make_user

    actor = await make_user(session)
    v2 = await ps.save_settings(session, ps.ProfileSettings("wpa3", True, "fixed"), 7, actor)
    assert v2 is not None and v2.settings == ps.ProfileSettings("wpa3", True, "fixed")
    assert await ps.save_settings(session, v2.settings, 7, actor) is None  # unchanged
    v3 = await ps.save_security(session, "wpa2", 7, actor)
    assert v3 is not None and v3.settings == ps.ProfileSettings("wpa2", True, "fixed")
    assert await ps.settings_of(session, 3) == v3.settings
    with pytest.raises(ValueError):
        await ps.save_settings(session, ps.ProfileSettings("wpa2", False, "rotating"), 7, actor)


# ---- RADIUS server name ------------------------------------------------------------------------


def test_server_name_change_puts_devices_on_reinstall():
    import datetime as dt

    now = dt.datetime(2026, 11, 29, tzinfo=dt.UTC)
    vs = [
        ps.VersionInfo(1, "wpa2", now, None, server_name="radius.old.test"),
        ps.VersionInfo(2, "wpa2", now, now + dt.timedelta(days=14), server_name="radius.new.test"),
    ]
    assert ps.profile_state(1, vs, now).status == "to_reinstall"
    assert ps.profile_state(2, vs, now).status == "current"


def test_server_name_must_be_a_lowercase_dns_name():
    ps.ProfileSettings("wpa2", server_name="radius.new.test").validate()
    ps.ProfileSettings("wpa2").validate()  # "" = WIFI_RADIUS_SERVER_NAME
    for bad in ("radius", "Radius.New.Test", "radius .test", "-x.test", "a" * 250 + ".test"):
        with pytest.raises(ValueError):
            ps.ProfileSettings("wpa2", server_name=bad).validate()
    assert ps.ProfileSettings("wpa2").server_name_or("radius.cfg.test") == "radius.cfg.test"


def test_bundle_config_takes_the_version_name():
    from mazeid.web.devices import bundle_config

    assert bundle_config(S, ps.ProfileSettings("wpa2")) is S
    named = bundle_config(S, ps.ProfileSettings("wpa2", server_name="radius.new.test"))
    assert named.radius_server_name == "radius.new.test" and named.ssid == S.ssid
    assert S.radius_server_name == "radius.sample.test"  # the configuration is not touched


ADMIN = ("wifi-admin",)


def _form(**kw):
    from tests.factories import CSRF

    return {"csrf_token": CSRF, "security": "wpa3", "deadline_days": "14", **kw}


async def _save_name(c, name):
    panel = await c.post("/admin/profiles", data=_form(server_name=name))
    saved = await c.post(
        "/admin/profiles", data=_form(server_name=name, confirm="1", base_version="1")
    )
    return panel, saved


async def test_admin_changes_the_server_name_and_new_devices_trust_it(web_settings, session):
    from tests.factories import auth_client, make_user

    admin = await make_user(session, groups=ADMIN)
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        page = await c.get("/admin/profiles")
        assert 'name="server_name" value="radius.sample.test"' in page.text
        panel, saved = await _save_name(c, " Radius.Example.Test. ")
        assert panel.status_code == 200
        assert 'name="server_name" value="radius.example.test"' in panel.text
        assert T("profiles.confirm_cert_unknown") in panel.text  # no certificate path in tests
        assert saved.headers["location"] == "/admin/profiles?saved=1"
        script = await c.post("/devices", data={**_form(), "name": "Pc", "platform": "linux"})
    versions = await ps.load_versions(session)
    assert [v.server_name for v in versions] == ["", "radius.example.test"]
    assert "SERVER_NAME=radius.example.test\n" in script.text


async def test_admin_server_name_unchanged_or_invalid(web_settings, session):
    from tests.factories import auth_client, make_user

    admin = await make_user(session, groups=ADMIN)
    await session.commit()
    async with auth_client(web_settings, session, admin) as c:
        same = await c.post("/admin/profiles", data=_form(server_name="RADIUS.sample.test"))
        empty = await c.post("/admin/profiles", data=_form(server_name=""))
        bad = await c.post("/admin/profiles", data=_form(server_name="not a name"))
    assert same.headers["location"] == "/admin/profiles?unchanged=1"
    assert empty.headers["location"] == "/admin/profiles?unchanged=1"
    assert bad.status_code == 422 and T("profiles.invalid_server_name") in bad.text
    assert len(await ps.load_versions(session)) == 1


def test_radius_cert_check_uses_the_profile_name(tmp_path):
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from mazeid.services import checks

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "radius.old.test")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=80))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("radius.old.test"), x509.DNSName("radius.new.test")]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    path = tmp_path / "tls.crt"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    cfg = S.model_copy(update={"radius_server_cert_path": str(path)})
    assert checks.check_radius_cert(cfg, now).state == "bad"  # radius.sample.test
    assert checks.check_radius_cert(cfg, now, name="radius.new.test").state == "ok"
    assert checks.check_radius_cert(cfg, now, name="radius.other.test").state == "bad"
