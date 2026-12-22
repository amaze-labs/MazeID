"""The CA creation script's --dry-run output must load in the portal's IssuingCA and issue certs."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

from mazeid.pki import IssuingCA

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "create-wifi-ca.sh"

pytestmark = pytest.mark.skipif(
    shutil.which("openssl") is None or not SCRIPT.exists(), reason="needs openssl and the script"
)


def test_dry_run_output_loads_and_issues(tmp_path):
    out = tmp_path / "ca"
    res = subprocess.run(
        [str(SCRIPT), "--dry-run", "--out", str(out)], capture_output=True, text=True, check=True
    )
    assert "chain ok" in res.stdout
    assert "PRIVATE KEY" not in res.stdout + res.stderr
    ca = IssuingCA.load(out / "issuing.crt", out / "issuing.key", out / "root.crt")
    assert isinstance(ca.key, ec.EllipticCurvePrivateKey) and ca.key.curve.name == "secp256r1"
    bc = ca.cert.extensions.get_extension_for_class(x509.BasicConstraints)
    assert bc.critical and bc.value.ca and bc.value.path_length == 0
    issued = ca.issue("11111111-2222-4333-8444-555555555555")
    issued.cert.verify_directly_issued_by(ca.cert)
    assert (ca.cert.not_valid_after_utc - ca.cert.not_valid_before_utc).days == 1095


def _no_bitwarden_env(tmp_path):
    """PATH with bws and security shims that record any call and fail: a parsing bug must never
    reach the real Bitwarden project."""
    shim_dir = tmp_path / "nobw"
    shim_dir.mkdir()
    for name in ("bws", "security"):
        shim = shim_dir / name
        shim.write_text(f'#!/bin/bash\ntouch "{shim_dir}/{name}.called"\nexit 99\n')
        shim.chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k != "BWS_ACCESS_TOKEN"}
    return shim_dir, {**env, "PATH": f"{shim_dir}:{os.environ['PATH']}"}


def _run(args, env=None):
    return subprocess.run(
        [str(SCRIPT), *args], capture_output=True, text=True, check=False, env=env
    )


def test_out_and_bitwarden_project_are_exclusive(tmp_path):
    shims, env = _no_bitwarden_env(tmp_path)
    res = _run(
        [
            "--out",
            str(tmp_path / "x"),
            "--bitwarden-project",
            "00000000-0000-0000-0000-000000000000",
        ],
        env,
    )
    assert res.returncode == 2 and not (tmp_path / "x").exists()
    assert not list(shims.glob("*.called"))


def test_out_writes_the_four_pems_without_bitwarden(tmp_path):
    shims, env = _no_bitwarden_env(tmp_path)
    out = tmp_path / "ca"
    res = _run(
        [
            "--out",
            str(out),
            "--org",
            "Casa Rossi",
            "--root-cn",
            "Rossi Wi-Fi Root CA",
            "--issuing-cn",
            "Rossi Wi-Fi Issuing CA 1",
        ],
        env,
    )
    assert res.returncode == 0, res.stderr
    assert not list(shims.glob("*.called"))  # neither bws nor the Keychain was touched
    assert "PRIVATE KEY" not in res.stdout + res.stderr
    assert sorted(p.name for p in out.iterdir()) == [
        "issuing.crt",
        "issuing.key",
        "root.crt",
        "root.key",
    ]
    assert out.stat().st_mode & 0o777 == 0o700
    for f in out.iterdir():
        assert f.stat().st_mode & 0o777 == 0o600, f.name
    ca = IssuingCA.load(out / "issuing.crt", out / "issuing.key", out / "root.crt")
    assert ca.cert.subject.rfc4514_string() == "CN=Rossi Wi-Fi Issuing CA 1,O=Casa Rossi"
    assert ca.root.subject.rfc4514_string() == "CN=Rossi Wi-Fi Root CA,O=Casa Rossi"
    ca.issue("11111111-2222-4333-8444-555555555555").cert.verify_directly_issued_by(ca.cert)


@pytest.mark.parametrize("extra", [[], ["--dry-run"]])
def test_out_refuses_a_non_empty_directory(tmp_path, extra):
    shims, env = _no_bitwarden_env(tmp_path)
    out = tmp_path / "ca"
    out.mkdir()
    (out / "root.key").write_text("old")
    res = _run([*extra, "--out", str(out)], env)
    assert res.returncode == 1 and (out / "root.key").read_text() == "old"
    assert sorted(p.name for p in out.iterdir()) == ["root.key"]
    assert not list(shims.glob("*.called"))


def test_default_subjects_unchanged(tmp_path):
    out = tmp_path / "ca"
    res = _run(["--dry-run", "--out", str(out)])
    assert res.returncode == 0, res.stderr
    ca = IssuingCA.load(out / "issuing.crt", out / "issuing.key", out / "root.crt")
    assert ca.cert.subject.rfc4514_string() == "CN=Example Wi-Fi Issuing CA 1,O=Example"
    assert ca.root.subject.rfc4514_string() == "CN=Example Wi-Fi Root CA,O=Example"


@pytest.mark.parametrize(
    "args",
    [
        ["--org", "a/CN=evil"],
        ["--root-cn", "x=y"],
        ["--issuing-cn", ""],
        ["--org", "x" * 65],
        ["--bitwarden-project", "not-a-uuid"],
        ["--bogus"],
    ],
)
def test_bad_arguments_refused(tmp_path, args):
    shims, env = _no_bitwarden_env(tmp_path)
    out = tmp_path / "ca"
    res = _run(["--dry-run", "--out", str(out), *args], env)
    assert res.returncode == 2 and not out.exists()
    assert not list(shims.glob("*.called"))


def _failing_pubin_path(tmp_path):
    """PATH with an openssl shim that fails (no output) for `pkey -pubin` (a broken key read)."""
    real = shutil.which("openssl")
    shim_dir = tmp_path / "shim"
    shim_dir.mkdir()
    shim = shim_dir / "openssl"
    shim.write_text(
        f'#!/bin/bash\nfor a in "$@"; do [[ $a == -pubin ]] && exit 1; done\nexec "{real}" "$@"\n'
    )
    shim.chmod(0o755)
    return {**os.environ, "PATH": f"{shim_dir}:{os.environ['PATH']}"}


def test_failing_pubkey_hash_is_not_a_match(tmp_path):
    """Two failing pipelines both digest empty input: that must abort, not print "chain ok"."""
    res = subprocess.run(
        [str(SCRIPT), "--dry-run"],
        capture_output=True,
        text=True,
        check=False,
        env=_failing_pubin_path(tmp_path),
    )
    assert res.returncode != 0
    assert "chain ok" not in res.stdout
    assert "unreadable" in res.stderr or "missing" in res.stderr


# ---- --rotate-issuing ------------------------------------------------------------

PROJECT = "00000000-0000-0000-0000-000000000000"
BW = ["--bitwarden-project", PROJECT]
FAKE_BWS = '''#!/usr/bin/env python3
"""Stand-in for bws backed by a JSON file; logs every argv. Never talks to a network."""
import json, os, sys, uuid
d = os.environ["FAKE_BWS_DIR"]
with open(d + "/argv.log", "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\\n")
path = d + "/store.json"
store = json.load(open(path))
args = sys.argv[1:]
if args[:2] == ["secret", "list"]:
    print(json.dumps([{"id": i, "key": s["key"], "value": s["value"]} for i, s in store.items()]))
elif args[:2] == ["secret", "get"]:
    s = store[args[2]]
    print(json.dumps({"id": args[2], "key": s["key"], "value": s["value"]}))
elif args[:2] == ["secret", "create"]:
    key, value, project = args[args.index("--") + 1:][:3]
    if any(s["key"] == key for s in store.values()):
        sys.exit("duplicate key")
    i = str(uuid.uuid4())
    store[i] = {"key": key, "value": value}
    json.dump(store, open(path, "w"))
    print(json.dumps({"id": i}))
else:
    sys.exit(2)
'''


def _root(tmp_path):
    """A fresh root + first issuing CA made by the script; returns the directory."""
    d = tmp_path / "ca1"
    subprocess.run([str(SCRIPT), "--dry-run", "--out", str(d)], capture_output=True, check=True)
    return d


def _rotate_dry(tmp_path, root, *extra, out=None):
    env = _no_bitwarden_env(tmp_path)
    out = out or tmp_path / "ca2"
    res = _run(
        [
            "--rotate-issuing",
            "--dry-run",
            "--issuing-cn",
            "Example Wi-Fi Issuing CA 2",
            "--root-key-file",
            str(root / "root.key"),
            "--root-cert-file",
            str(root / "root.crt"),
            "--out",
            str(out),
            *extra,
        ],
        env[1],
    )
    return env[0], res, out


def test_rotate_dry_run_signs_a_chain_valid_ca_with_the_given_root(tmp_path):
    root = _root(tmp_path)
    shims, res, out = _rotate_dry(tmp_path, root)
    assert res.returncode == 0, res.stderr
    assert "chain ok" in res.stdout
    assert "ISSUING_KEY_<n>" in res.stdout and "computed at run time" in res.stdout
    assert "PRIVATE KEY" not in res.stdout + res.stderr
    assert not list(shims.glob("*.called"))
    assert sorted(p.name for p in out.iterdir()) == ["issuing-2.crt", "issuing-2.key"]  # no root
    ca = IssuingCA.load(out / "issuing-2.crt", out / "issuing-2.key", root / "root.crt")
    assert ca.cert.subject.rfc4514_string() == "CN=Example Wi-Fi Issuing CA 2,O=Example"
    bc = ca.cert.extensions.get_extension_for_class(x509.BasicConstraints)
    assert bc.critical and bc.value.ca and bc.value.path_length == 0
    assert (ca.cert.not_valid_after_utc - ca.cert.not_valid_before_utc).days == 1095
    assert isinstance(ca.key, ec.EllipticCurvePrivateKey) and ca.key.curve.name == "secp256r1"
    ca.issue("11111111-2222-4333-8444-555555555555").cert.verify_directly_issued_by(ca.cert)
    # The old issuing CA is untouched and a different key.
    old = IssuingCA.load(root / "issuing.crt", root / "issuing.key", root / "root.crt")
    assert old.cert != ca.cert and old.cert.public_key() != ca.cert.public_key()


def test_rotate_org_applies_to_the_new_subject(tmp_path):
    root = _root(tmp_path)
    _, res, out = _rotate_dry(tmp_path, root, "--org", "Casa Rossi")
    assert res.returncode == 0, res.stderr
    cert = x509.load_pem_x509_certificate((out / "issuing-2.crt").read_bytes())
    assert cert.subject.rfc4514_string() == "CN=Example Wi-Fi Issuing CA 2,O=Casa Rossi"


def test_rotate_out_writes_private_files_and_refuses_non_empty(tmp_path):
    root = _root(tmp_path)
    shims, env = _no_bitwarden_env(tmp_path)
    out = tmp_path / "new"
    args = [
        "--rotate-issuing",
        "--issuing-cn",
        "Example Wi-Fi Issuing CA 2",
        "--root-key-file",
        str(root / "root.key"),
        "--root-cert-file",
        str(root / "root.crt"),
        "--out",
        str(out),
    ]
    res = _run(args, env)
    assert res.returncode == 0, res.stderr
    assert out.stat().st_mode & 0o777 == 0o700
    for f in out.iterdir():
        assert f.stat().st_mode & 0o777 == 0o600, f.name
    before = (out / "issuing-2.key").read_bytes()
    again = _run(args, env)  # never overwrites
    assert again.returncode == 1 and (out / "issuing-2.key").read_bytes() == before
    assert not list(shims.glob("*.called"))


@pytest.mark.parametrize(
    "args",
    [
        ["--rotate-issuing", "--dry-run"],  # no root: dry-run never reads Bitwarden
        ["--rotate-issuing", "--out", "OUT"],
        ["--rotate-issuing", "--dry-run", "--root-key-file", "ROOTKEY"],  # cert missing
        ["--dry-run", "--root-key-file", "ROOTKEY", "--root-cert-file", "ROOTCRT"],
        [
            "--rotate-issuing",
            "--root-key-file",
            "ROOTKEY",
            "--root-cert-file",
            "ROOTCRT",
            "--bitwarden-project",
            PROJECT,
        ],
        ["--rotate-issuing", "--root-key-file", "ROOTKEY", "--root-cert-file", "ROOTCRT"],
    ],
)
def test_rotate_bad_arguments_refused(tmp_path, args):
    root = _root(tmp_path)
    shims, env = _no_bitwarden_env(tmp_path)
    out = tmp_path / "x"
    if "--rotate-issuing" in args:
        args = [*args, "--issuing-cn", "Example Wi-Fi Issuing CA 2"]
    args = [
        {"OUT": str(out), "ROOTKEY": str(root / "root.key"), "ROOTCRT": str(root / "root.crt")}.get(
            a, a
        )
        for a in args
    ]
    res = _run(args, env)
    assert res.returncode == 2, res.stderr
    assert not out.exists() and not list(shims.glob("*.called"))


def test_rotate_refuses_a_root_that_does_not_match_its_certificate(tmp_path):
    root = _root(tmp_path)
    other = tmp_path / "other"
    subprocess.run([str(SCRIPT), "--dry-run", "--out", str(other)], capture_output=True, check=True)
    bad = tmp_path / "bad"
    shims, env = _no_bitwarden_env(tmp_path)
    res = _run(
        [
            "--rotate-issuing",
            "--issuing-cn",
            "Example Wi-Fi Issuing CA 2",
            "--out",
            str(bad),
            "--root-key-file",
            str(other / "root.key"),
            "--root-cert-file",
            str(root / "root.crt"),
        ],
        env,
    )
    assert res.returncode != 0 and not bad.exists()


def _fake_bitwarden(tmp_path, secrets):
    d = tmp_path / "bw"
    d.mkdir()
    (d / "store.json").write_text(
        json.dumps({f"id-{i}": {"key": k, "value": v} for i, (k, v) in enumerate(secrets.items())})
    )
    shim_dir = tmp_path / "bwbin"
    shim_dir.mkdir()
    bws = shim_dir / "bws"
    bws.write_text(FAKE_BWS)
    bws.chmod(0o755)
    sec = shim_dir / "security"
    sec.write_text("#!/bin/bash\nexit 99\n")
    sec.chmod(0o755)
    tmp = tmp_path / "tmpdir"
    tmp.mkdir()
    env = {
        **os.environ,
        "PATH": f"{shim_dir}:{os.environ['PATH']}",
        "BWS_ACCESS_TOKEN": "fake",
        "FAKE_BWS_DIR": str(d),
        "TMPDIR": str(tmp),
    }
    return d, tmp, env


def _store(d):
    return {s["key"]: s["value"] for s in json.loads((d / "store.json").read_text()).values()}


def test_rotate_bitwarden_stores_the_next_free_numbered_keys(tmp_path):
    root = _root(tmp_path)
    secrets = {
        "mazeid/ROOT_KEY": (root / "root.key").read_text(),
        "mazeid/ROOT_CERT": (root / "root.crt").read_text(),
        "mazeid/ISSUING_KEY": (root / "issuing.key").read_text(),
        "mazeid/ISSUING_CERT": (root / "issuing.crt").read_text(),
        "mazeid/OTHER": "x",
    }
    d, tmp, env = _fake_bitwarden(tmp_path, secrets)
    for n in (2, 3):
        res = _run(
            [
                "--rotate-issuing",
                "--issuing-cn",
                f"Example Wi-Fi Issuing CA {n}",
                "--org",
                "X",
                *BW,
            ],
            env,
        )
        assert res.returncode == 0, res.stderr
        assert f"ok mazeid/ISSUING_KEY_{n}" in res.stdout
        assert f"ok mazeid/ISSUING_CERT_{n}" in res.stdout
        assert "PRIVATE KEY" not in res.stdout + res.stderr
        stored = _store(d)
        key, cert = stored[f"mazeid/ISSUING_KEY_{n}"], stored[f"mazeid/ISSUING_CERT_{n}"]
        crt = tmp_path / f"n{n}.crt"
        crt.write_text(cert)
        k = tmp_path / f"n{n}.key"
        k.write_text(key)
        ca = IssuingCA.load(crt, k, root / "root.crt")
        assert ca.cert.subject.rfc4514_string().startswith(f"CN=Example Wi-Fi Issuing CA {n},")
    # Everything that was there before is intact; the root never went through argv; temp is empty.
    after = _store(d)
    for k, v in secrets.items():
        assert after[k] == v
    argv = (d / "argv.log").read_text()
    assert secrets["mazeid/ROOT_KEY"].strip() not in argv.replace("\\n", "\n")
    assert "BEGIN EC PRIVATE KEY" not in "".join(
        line for line in argv.splitlines() if '"get"' in line or '"list"' in line
    )
    assert list(tmp.iterdir()) == []


def test_rotate_bitwarden_without_root_creates_nothing(tmp_path):
    d, tmp, env = _fake_bitwarden(tmp_path, {"mazeid/OTHER": "x"})
    res = _run(["--rotate-issuing", "--issuing-cn", "Example Wi-Fi Issuing CA 2", *BW], env)
    assert res.returncode == 1
    assert list(_store(d)) == ["mazeid/OTHER"]
    assert list(tmp.iterdir()) == []


# ---- the new CN is explicit and new ----------------------------------------


def test_rotate_requires_an_explicit_issuing_cn(tmp_path):
    root = _root(tmp_path)
    shims, env = _no_bitwarden_env(tmp_path)
    out = tmp_path / "x"
    res = _run(
        [
            "--rotate-issuing",
            "--dry-run",
            "--root-key-file",
            str(root / "root.key"),
            "--root-cert-file",
            str(root / "root.crt"),
            "--out",
            str(out),
        ],
        env,
    )
    assert res.returncode == 2 and "--issuing-cn" in res.stderr and not out.exists()
    assert not list(shims.glob("*.called"))


def _rotate_out_args(root, out, cn, *extra):
    return [
        "--rotate-issuing",
        "--issuing-cn",
        cn,
        "--root-key-file",
        str(root / "root.key"),
        "--root-cert-file",
        str(root / "root.crt"),
        "--out",
        str(out),
        *extra,
    ]


def test_rotate_out_refuses_the_current_issuing_cn(tmp_path):
    root = _root(tmp_path)
    shims, env = _no_bitwarden_env(tmp_path)
    current = ["--current-issuing-cert-file", str(root / "issuing.crt")]
    same = tmp_path / "same"
    res = _run(_rotate_out_args(root, same, "Example Wi-Fi Issuing CA 1", *current), env)
    assert res.returncode == 1 and "already" in res.stderr and not same.exists()
    new = tmp_path / "new"
    res = _run(_rotate_out_args(root, new, "Example Wi-Fi Issuing CA 2", *current), env)
    assert res.returncode == 0, res.stderr
    assert (new / "issuing-2.crt").exists()


def test_current_issuing_cert_file_is_only_for_rotation(tmp_path):
    root = _root(tmp_path)
    res = _run(["--dry-run", "--current-issuing-cert-file", str(root / "issuing.crt")])
    assert res.returncode == 2


def test_rotate_bitwarden_refuses_a_cn_an_existing_issuing_ca_has(tmp_path):
    root = _root(tmp_path)
    secrets = {
        "mazeid/ROOT_KEY": (root / "root.key").read_text(),
        "mazeid/ROOT_CERT": (root / "root.crt").read_text(),
        "mazeid/ISSUING_KEY": (root / "issuing.key").read_text(),
        "mazeid/ISSUING_CERT": (root / "issuing.crt").read_text(),
    }
    d, tmp, env = _fake_bitwarden(tmp_path, secrets)
    res = _run(["--rotate-issuing", "--issuing-cn", "Example Wi-Fi Issuing CA 1", *BW], env)
    assert res.returncode == 1 and "already" in res.stderr
    assert _store(d) == secrets and list(tmp.iterdir()) == []
    ok = _run(["--rotate-issuing", "--issuing-cn", "Example Wi-Fi Issuing CA 2", *BW], env)
    assert ok.returncode == 0, ok.stderr
    # Now CA 2 exists too: it cannot be minted again.
    again = _run(["--rotate-issuing", "--issuing-cn", "Example Wi-Fi Issuing CA 2", *BW], env)
    assert again.returncode == 1 and "already" in again.stderr
    assert "mazeid/ISSUING_KEY_3" not in _store(d)


# ---- no default Bitwarden project ----------------------------------------------------------------

STORE = SCRIPT.parent / "store-wifi-secrets.sh"


@pytest.mark.parametrize(
    "args", [[], ["--rotate-issuing", "--issuing-cn", "Example Wi-Fi Issuing CA 2"]]
)
def test_bitwarden_without_a_project_is_refused(tmp_path, args):
    shims, env = _no_bitwarden_env(tmp_path)
    res = _run(args, env)
    assert res.returncode == 2 and "--bitwarden-project" in res.stderr
    assert not list(shims.glob("*.called"))


def _run_store(args, env):
    return subprocess.run(
        [str(STORE), *args], capture_output=True, text=True, check=False, env=env, input="v\n"
    )


@pytest.mark.parametrize(
    "args",
    [
        ["generate"],
        ["set", "AUTHENTIK_TOKEN"],
        ["generate", "--bitwarden-project", "nope"],
        ["generate", "--bitwarden-project"],
    ],
)
def test_store_secrets_without_a_project_is_refused(tmp_path, args):
    shims, env = _no_bitwarden_env(tmp_path)
    res = _run_store(args, env)
    assert res.returncode == 2 and "--bitwarden-project" in res.stderr
    assert not list(shims.glob("*.called"))


def test_store_secrets_uses_the_token_from_the_environment(tmp_path):
    d, _, env = _fake_bitwarden(tmp_path, {})  # its `security` shim fails: the Keychain is unused
    res = _run_store(["set", "AUTHENTIK_TOKEN", *BW], env)
    assert res.returncode == 0, res.stderr
    assert _store(d) == {"mazeid/AUTHENTIK_TOKEN": "v"}
