"""Device certificates from the private issuing CA, and their PKCS#12 packaging.

The private CA is trusted only by FreeRADIUS: nothing here ever puts a CA certificate into what a
device receives. Device keys live only in memory: the caller sends the bundle once and drops the
key.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable
from dataclasses import dataclass
from os import PathLike
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DEFAULT_DAYS = 365
NOT_BEFORE_BACKDATE = dt.timedelta(minutes=5)  # tolerate device clocks slightly behind
P12_KDF_ROUNDS = 50_000

type _Path = str | PathLike[str]
type _CAKey = ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey


def serial_to_hex(serial: int) -> str:
    """Serial as FreeRADIUS sends TLS-Client-Cert-Serial: lowercase hex of the magnitude bytes, no
    colons."""
    return serial.to_bytes(max(1, (serial.bit_length() + 7) // 8), "big").hex()


def cert_fingerprint(cert: x509.Certificate) -> str:
    """SHA-256 of the DER certificate, lowercase hex (what `openssl x509 -fingerprint -sha256`
    prints without the colons)."""
    return cert.fingerprint(hashes.SHA256()).hex()


def load_certs(paths: Iterable[_Path]) -> list[x509.Certificate]:
    """The first certificate of each PEM file; an unreadable file is skipped (public certs only:
    never pass a key path)."""
    out: list[x509.Certificate] = []
    for path in paths:
        try:
            out.append(x509.load_pem_x509_certificates(Path(path).read_bytes())[0])
        except (OSError, ValueError, IndexError):
            continue
    return out


@dataclass(frozen=True)
class IssuedCert:
    key: ec.EllipticCurvePrivateKey
    cert: x509.Certificate
    serial_hex: str

    def __repr__(self) -> str:  # never let a key reach a log line through repr()
        return f"IssuedCert(serial_hex={self.serial_hex!r})"


@dataclass(frozen=True)
class IssuingCA:
    cert: x509.Certificate
    key: _CAKey
    root: x509.Certificate
    # Older issuing CA certificates that are still trusted: never used to sign.
    extra: tuple[x509.Certificate, ...] = ()

    def __repr__(self) -> str:
        return f"IssuingCA(subject={self.cert.subject.rfc4514_string()!r})"

    @classmethod
    def load(
        cls,
        cert_path: _Path,
        key_path: _Path,
        root_path: _Path,
        extra_paths: Iterable[_Path] = (),
    ) -> IssuingCA:
        cert = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
        root = x509.load_pem_x509_certificate(Path(root_path).read_bytes())
        key = serialization.load_pem_private_key(Path(key_path).read_bytes(), password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey):
            raise ValueError("issuing CA key must be EC or RSA")
        if key.public_key() != cert.public_key():
            raise ValueError("issuing CA key does not match its certificate")
        try:
            cert.verify_directly_issued_by(root)
        except (InvalidSignature, ValueError, TypeError) as exc:
            raise ValueError("issuing CA is not signed by the root CA") from exc
        own = cert_fingerprint(cert)
        extra = tuple(c for c in load_certs(extra_paths) if cert_fingerprint(c) != own)
        return cls(cert=cert, key=key, root=root, extra=extra)

    @property
    def fingerprint(self) -> str:
        """Fingerprint of the active issuing certificate (stored on every device it signs)."""
        return cert_fingerprint(self.cert)

    def _hash(self) -> hashes.SHA256 | hashes.SHA384:
        if isinstance(self.key, ec.EllipticCurvePrivateKey) and self.key.curve.key_size >= 384:
            return hashes.SHA384()
        return hashes.SHA256()

    def issue(self, cn: str, days: int | None = DEFAULT_DAYS) -> IssuedCert:
        """`days=None` = until the issuing CA ends."""
        key = ec.generate_private_key(ec.SECP256R1())
        # Backdated a few minutes so a device whose clock runs slightly behind accepts it at once;
        # the validity span is `days`, but never past the issuing CA's own end (the chain would be
        # invalid from then on anyway).
        not_before = dt.datetime.now(dt.UTC).replace(microsecond=0) - NOT_BEFORE_BACKDATE
        ca_end = self.cert.not_valid_after_utc
        not_after = ca_end if days is None else min(not_before + dt.timedelta(days=days), ca_end)
        serial = x509.random_serial_number()  # 159 random bits
        try:
            ski = self.cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
            aki = x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski)
        except x509.ExtensionNotFound:
            aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key())
        ski_new = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
            .issuer_name(self.cert.subject)
            .public_key(key.public_key())
            .serial_number(serial)
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(ski_new, critical=False)
            .add_extension(aki, critical=False)
            .sign(self.key, self._hash())
        )
        return IssuedCert(key=key, cert=cert, serial_hex=serial_to_hex(serial))


def build_p12(issued: IssuedCert, password: bytes, legacy: bool, *, name: str) -> bytes:
    """PKCS#12 with only the device key and certificate (never a CA certificate).

    `name` is the friendly name some importers show (the brand). legacy=True: PBES1 3DES / SHA-1
    MAC, for importers that reject PBES2 (see P12_LEGACY_BY_PLATFORM). legacy=False: PBES2
    AES-256-CBC / PBKDF2 / SHA-256 MAC.
    """
    builder = serialization.PrivateFormat.PKCS12.encryption_builder().kdf_rounds(P12_KDF_ROUNDS)
    if legacy:
        builder = builder.key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC).hmac_hash(
            hashes.SHA1()
        )
    else:
        builder = builder.key_cert_algorithm(pkcs12.PBES.PBESv2SHA256AndAES256CBC).hmac_hash(
            hashes.SHA256()
        )
    return pkcs12.serialize_key_and_certificates(
        name=name.encode("utf-8"),
        key=issued.key,
        cert=issued.cert,
        cas=None,
        encryption_algorithm=builder.build(password),
    )
