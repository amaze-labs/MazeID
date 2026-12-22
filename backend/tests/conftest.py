import os

import pytest

# Provide test values before anything imports Settings.
_TEST_ENV = {
    "WIFI_DATABASE_URL": "postgresql+asyncpg://wifi:wifi@localhost:55439/postgres",
}
for _k, _v in _TEST_ENV.items():
    os.environ.setdefault(_k, _v)
for _k in [k for k in os.environ if k.startswith("WIFI_") and k != "WIFI_DATABASE_URL"]:
    del os.environ[_k]  # tests must opt in to every other setting explicitly
# No background controller refresh in tests (an app that runs its lifespan would otherwise poll
# the fake controllers): a test that wants it passes controller_refresh=True.
os.environ["WIFI_CONTROLLER_REFRESH"] = "false"


def assert_throwaway_db(url: str) -> None:
    """The session fixture runs drop_all: refuse any DB that is not the throwaway test Postgres
    (localhost/127.0.0.1 on port 55439, or a database whose name contains "test")."""
    from sqlalchemy.engine import make_url

    u = make_url(url)
    local_test_port = u.host in ("localhost", "127.0.0.1") and u.port == 55439
    if not (local_test_port or "test" in (u.database or "")):
        raise RuntimeError(
            "refusing to drop_all on a non-test database "
            f"(host={u.host!r}, port={u.port!r}, db={u.database!r}): "
            "use the throwaway Postgres on localhost:55439 or a database named *test*"
        )


assert_throwaway_db(os.environ["WIFI_DATABASE_URL"])  # fail loudly at collection time


@pytest.fixture(autouse=True)
def _no_auth_stats_cache(monkeypatch):
    """The Autenticazioni statistics cache (per process, 45 s) would serve one test's numbers to
    the next request of the same app: tests see fresh numbers unless they opt back in."""
    from mazeid.web import auth_page

    monkeypatch.setattr(auth_page, "STATS_TTL_S", 0.0)


@pytest.fixture
def settings():
    from tests.factories import sample

    return sample(database_url=os.environ["WIFI_DATABASE_URL"])


@pytest.fixture
async def session():
    """Fresh schema per test on the real Postgres (metadata.create_all)."""
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

    from mazeid.models import Base

    url = os.environ["WIFI_DATABASE_URL"]
    assert_throwaway_db(url)
    engine = create_async_engine(url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
        # The migration's seed row (version 1, WPA3): devices default to it.
        await conn.execute(
            text("INSERT INTO profile_versions (version, security) VALUES (1, 'wpa3')")
        )
    async with AsyncSession(engine, expire_on_commit=False) as s:
        yield s
    await engine.dispose()


# ---- throwaway PKI (generated per test session, never committed) -------------------------------


def _ca_cert(subject_cn, key, issuer_cert=None, issuer_key=None, path_len=None):
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID

    now = dt.datetime.now(dt.UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    issuer = issuer_cert.subject if issuer_cert is not None else subject
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=path_len), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(issuer_key if issuer_key is not None else key, hashes.SHA384())
    )


def _write_pem(path, cert=None, key=None, extra=()):
    from cryptography.hazmat.primitives import serialization

    data = b""
    if key is not None:
        data += key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    for c in ([cert] if cert is not None else []) + list(extra):
        data += c.public_bytes(serialization.Encoding.PEM)
    path.write_bytes(data)
    path.chmod(0o600)
    return path


@pytest.fixture(scope="session")
def test_pki(tmp_path_factory):
    """Root (P-384) -> issuing CA (P-384), plus a profile signer leaf with an intermediate chain."""
    from cryptography.hazmat.primitives.asymmetric import ec

    d = tmp_path_factory.mktemp("pki")
    root_key = ec.generate_private_key(ec.SECP384R1())
    root = _ca_cert("Test Root CA", root_key, path_len=1)
    iss_key = ec.generate_private_key(ec.SECP384R1())
    iss = _ca_cert("Test Issuing CA", iss_key, root, root_key, path_len=0)

    # Profile signer: leaf issued by an intermediate, like the LE cert (leaf + chain in one PEM).
    s_root_key = ec.generate_private_key(ec.SECP256R1())
    s_root = _ca_cert("Test Signer Root", s_root_key, path_len=1)
    s_int_key = ec.generate_private_key(ec.SECP256R1())
    s_int = _ca_cert("Test Signer Intermediate", s_int_key, s_root, s_root_key, path_len=0)
    s_leaf_key = ec.generate_private_key(ec.SECP256R1())
    s_leaf = _ca_cert("radius.test", s_leaf_key, s_int, s_int_key)

    return {
        "root_cert": _write_pem(d / "root.pem", cert=root),
        "issuing_cert": _write_pem(d / "issuing.pem", cert=iss),
        "issuing_key": _write_pem(d / "issuing.key", key=iss_key),
        "signer_cert": _write_pem(d / "signer.pem", cert=s_leaf, extra=[s_int]),
        "signer_key": _write_pem(d / "signer.key", key=s_leaf_key),
        "signer_root": _write_pem(d / "signer-root.pem", cert=s_root),
        "issuing": iss,
        "root": root,
    }


@pytest.fixture(scope="session")
def issuing_ca(test_pki):
    from mazeid.pki import IssuingCA

    return IssuingCA.load(test_pki["issuing_cert"], test_pki["issuing_key"], test_pki["root_cert"])


@pytest.fixture
def web_settings(test_pki):
    """Settings for the web app: session secret, OIDC client and the throwaway PKI."""
    from tests.factories import sample

    return sample(
        database_url=os.environ["WIFI_DATABASE_URL"],
        public_url="http://localhost:8000",
        secret_key="test-secret-key-test-secret-key-0123456789",
        oidc_issuer="https://auth.example.test/application/o/wifi/",
        oidc_client_id="mazeid",
        oidc_client_secret="client-secret",
        issuing_cert_path=str(test_pki["issuing_cert"]),
        issuing_key_path=str(test_pki["issuing_key"]),
        root_cert_path=str(test_pki["root_cert"]),
        profile_signer_cert_path=str(test_pki["signer_cert"]),
        profile_signer_key_path=str(test_pki["signer_key"]),
    )
