from pathlib import Path

import pytest

from mazeid.radius_kinds import REJECT_KINDS, classify

DATA = Path(__file__).parent / "data" / "radiusd_failures.txt"
EXPECTED = {
    "client_distrusts_server": "client_rejected_server_cert",
    "foreign_ca": "client_cert_untrusted",
    "public_ca_client": "client_cert_untrusted",
    "wrong_eku": "client_cert_untrusted",
    "portal_down": "portal_error",
}


def _cases():
    rows = []
    for line in DATA.read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        case, failure, _user, serial = line.split("\t")
        rows.append((case, failure, serial != "-"))
    return rows


def test_every_captured_case_has_an_expectation():
    assert {c for c, _, _ in _cases()} == set(EXPECTED)


@pytest.mark.parametrize(("case", "failure", "cert_present"), _cases())
def test_captured_failures(case, failure, cert_present):
    assert classify(failure, cert_present=cert_present) == EXPECTED[case]


def test_text_wins_over_serial_presence():
    # public CA client: no serial, still an untrusted client cert
    assert classify("eap_tls: (TLS) OpenSSL says error 19 : x", cert_present=False) == (
        "client_cert_untrusted"
    )
    # a rest failure is the portal even when the cert is absent
    assert classify("rest: Request failed: 7 - refused", cert_present=False) == "portal_error"
    assert classify("rest: Request failed: 28 - Timeout was reached", cert_present=False) == (
        "portal_error"
    )


@pytest.mark.parametrize(
    "failure",
    [
        "eap_tls: (TLS) TLS - Alert read:fatal:unknown CA",
        "eap_tls: (TLS) TLS - Alert read:fatal:certificate unknown",
        "eap_tls: (TLS) TLS - Alert read:fatal:bad certificate",
        "EAP_TLS: (TLS) TLS - ALERT READ:FATAL:UNKNOWN CA",
    ],
)
def test_client_alerts(failure):
    assert classify(failure, cert_present=False) == "client_rejected_server_cert"


def test_other_kinds():
    assert classify("eap_tls: peer did not return a certificate", cert_present=False) == (
        "no_client_cert"
    )
    assert classify("eap_tls: No certificate presented", cert_present=False) == "no_client_cert"
    assert classify("eap: Timeout waiting for client", cert_present=False) == "eap_timeout"
    assert classify("eap: Timeout waiting for client", cert_present=True) == "portal_error"
    assert classify("", cert_present=False) == "other"
    assert classify("anything", cert_present=True) == "portal_error"
    assert classify("anything", cert_present=False) == "other"


def test_kinds_are_the_literal_values():
    assert set(REJECT_KINDS) == {
        "client_rejected_server_cert",
        "client_cert_untrusted",
        "no_client_cert",
        "eap_timeout",
        "portal_error",
        "other",
    }


def test_bare_verify_is_not_a_marker():
    assert classify("eap: could not verify something", cert_present=False) == "other"
    assert classify("tls: certificate verify failed", cert_present=False) == "client_cert_untrusted"
    assert classify("tls: verify error:num=20", cert_present=False) == "client_cert_untrusted"
