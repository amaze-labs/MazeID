import datetime as dt
import subprocess
import uuid

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from mazeid.pki import IssuingCA, build_p12, serial_to_hex


def test_load_rejects_issuing_not_signed_by_root(test_pki, tmp_path):
    other = tmp_path / "other-root.pem"
    other.write_bytes(test_pki["issuing"].public_bytes(serialization.Encoding.PEM))
    with pytest.raises(ValueError):
        IssuingCA.load(test_pki["issuing_cert"], test_pki["issuing_key"], other)


def test_issue_cert_shape(issuing_ca, test_pki):
    cn = str(uuid.uuid4())
    before = dt.datetime.now(dt.UTC)
    issued = issuing_ca.issue(cn)
    cert = issued.cert

    # Signed by the issuing CA.
    cert.verify_directly_issued_by(test_pki["issuing"])
    assert cert.issuer == test_pki["issuing"].subject

    # ECDSA P-256, key matches the cert.
    assert isinstance(issued.key, ec.EllipticCurvePrivateKey)
    assert isinstance(issued.key.curve, ec.SECP256R1)
    assert cert.public_key() == issued.key.public_key()

    # Subject is exactly CN=<uuid>, nothing else.
    assert cert.subject == x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    # EKU clientAuth only; KU digitalSignature only; not a CA.
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert list(eku) == [ExtendedKeyUsageOID.CLIENT_AUTH]
    ku_ext = cert.extensions.get_extension_for_class(x509.KeyUsage)
    assert ku_ext.critical
    ku = ku_ext.value
    assert ku.digital_signature
    assert not (ku.key_encipherment or ku.key_cert_sign or ku.crl_sign or ku.content_commitment)
    bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert bc.ca is False

    # No SAN (no personal data anywhere but the random CN).
    with pytest.raises(x509.ExtensionNotFound):
        cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)

    # Validity exactly 365 days, starting 5 minutes before issuance (clock-skew tolerance).
    span = cert.not_valid_after_utc - cert.not_valid_before_utc
    assert span == dt.timedelta(days=365)
    backdate = before - cert.not_valid_before_utc
    assert dt.timedelta(minutes=4) <= backdate <= dt.timedelta(minutes=6)

    # Serial: >= 64 random bits, positive.
    assert cert.serial_number > 0
    assert cert.serial_number.bit_length() >= 64
    assert issued.serial_hex == serial_to_hex(cert.serial_number)


def test_serials_differ(issuing_ca):
    cn = str(uuid.uuid4())
    assert issuing_ca.issue(cn).serial_hex != issuing_ca.issue(cn).serial_hex


@pytest.mark.parametrize(
    ("serial", "expected"),
    [
        (0x0A1B2C3D4E5F6071, "0a1b2c3d4e5f6071"),  # leading zero nibble kept
        (0x80FF, "80ff"),  # high bit set: no DER sign byte
        (0x1, "01"),
        (0xABC, "0abc"),  # odd length padded
    ],
)
def test_serial_to_hex_formats_like_freeradius(serial, expected):
    assert serial_to_hex(serial) == expected


def test_serial_hex_matches_openssl(issuing_ca, tmp_path):
    """FreeRADIUS sends TLS-Client-Cert-Serial as openssl's serial, lower-cased (radius-dev)."""
    for _ in range(5):
        issued = issuing_ca.issue(str(uuid.uuid4()))
        pem = tmp_path / "c.pem"
        pem.write_bytes(issued.cert.public_bytes(serialization.Encoding.PEM))
        out = subprocess.run(
            ["openssl", "x509", "-in", str(pem), "-noout", "-serial"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        assert issued.serial_hex == out.strip().split("=", 1)[1].lower()


@pytest.mark.parametrize("legacy", [True, False])
def test_p12_has_no_ca(issuing_ca, legacy):
    issued = issuing_ca.issue(str(uuid.uuid4()))
    data = build_p12(issued, b"s3cret-pw", legacy=legacy, name="Sample-ID")
    p12 = pkcs12.load_pkcs12(data, b"s3cret-pw")
    assert p12.additional_certs == []
    assert p12.cert is not None and p12.cert.certificate == issued.cert
    assert p12.key is not None and p12.key.public_key() == issued.key.public_key()


def _p12_info(data: bytes, tmp_path) -> str:
    f = tmp_path / "x.p12"
    f.write_bytes(data)
    return subprocess.run(
        ["openssl", "pkcs12", "-in", str(f), "-info", "-noout", "-passin", "pass:s3cret-pw"],
        check=True,
        capture_output=True,
        text=True,
    ).stderr


def test_p12_legacy_and_modern_algorithms(issuing_ca, tmp_path):
    issued = issuing_ca.issue(str(uuid.uuid4()))
    legacy = _p12_info(build_p12(issued, b"s3cret-pw", legacy=True, name="Sample-ID"), tmp_path)
    modern = _p12_info(build_p12(issued, b"s3cret-pw", legacy=False, name="Sample-ID"), tmp_path)
    assert "pbeWithSHA1And3-KeyTripleDES-CBC" in legacy
    assert "MAC: sha1" in legacy
    assert "PBES2" not in legacy
    assert "PBES2" in modern and "AES-256-CBC" in modern
    assert "MAC: sha256" in modern
    assert "3-KeyTripleDES" not in modern


def test_validity_is_clamped_to_the_issuing_ca_end(issuing_ca):
    cert = issuing_ca.issue(str(uuid.uuid4()), days=36500).cert
    assert cert.not_valid_after_utc == issuing_ca.cert.not_valid_after_utc
