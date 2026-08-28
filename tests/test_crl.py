"""Certificate revocation, from the CRL a certificate names (`this.i` @oaqiekz).

The chain walk checked signatures, entitlement and validity windows, and never asked the one
question a validity window cannot answer: has this been revoked? A compromised signer is revoked
years before its ``notAfter``.

The EU leaf certificates carry ``cRLDistributionPoints`` and the CA publishes a real list with
real revocations in it, which is in ``tests/vectors/``. As with the status list, the pointer comes
from the certificate and the fetch comes from the caller.
"""

import datetime
import pathlib

import pytest
from cryptography import x509

from arf_interop import errors
from arf_interop.crl import distribution_points, read_crl

VECTORS = pathlib.Path(__file__).parent / "vectors"

# Inside the CRL's own window: thisUpdate 2026-08-27T15:49Z, nextUpdate 2026-08-29T15:49Z.
WHEN = datetime.datetime(2026, 8, 28, 12, 0, 0, tzinfo=datetime.timezone.utc)


def eu_crl() -> bytes:
    return (VECTORS / "eudi-pid-ca-ut-02.crl").read_bytes()


def eu_ca() -> x509.Certificate:
    return x509.load_pem_x509_certificate((VECTORS / "eudi-pid-issuer-ca-ut-02.pem").read_bytes())


def eu_leaf() -> x509.Certificate:
    import base64
    import json

    token = (VECTORS / "eudi-ehic-sd-jwt-vc.txt").read_text().strip()
    head = token.split("~")[0].split(".")[0]
    header = json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))
    return x509.load_der_x509_certificate(base64.b64decode(header["x5c"][0]))


# --- reading what the certificate points at ---

def test_the_eu_leaf_names_its_distribution_point():
    """The pointer is in the certificate, so nothing has to be configured to find it."""
    points = distribution_points(eu_leaf())
    assert points == ["https://preprod.pki.eudiw.dev/crl/pid_CA_UT_02.crl"]


def test_a_certificate_with_no_distribution_point_names_none(self_signed):
    """Absence is not an error. Plenty of certificates carry no CRL and are none the worse."""
    cert, _ = self_signed
    assert distribution_points(cert) == []


# --- reading the list ---

def test_the_real_eu_crl_parses_and_verifies_against_its_ca():
    """Signature first. A CRL trusted because it parsed lets anyone revoke anything."""
    found = read_crl(raw=eu_crl(), issuer=eu_ca(), now=WHEN)
    assert found.issuer.rfc4514_string().endswith("CN=PID Issuer CA - UT 02")
    assert len(found.revoked) == 2


def test_our_certificates_serial_is_not_on_it():
    """The EHIC signer is live, which is what makes the credential verifiable at all."""
    found = read_crl(raw=eu_crl(), issuer=eu_ca(), now=WHEN)
    assert eu_leaf().serial_number not in found.revoked


def test_the_serials_that_are_on_it_are_the_ones_the_ca_revoked():
    """Two real revocations, from 2025-06-26. A parser that returned an empty set would pass the
    row above and nothing else."""
    found = read_crl(raw=eu_crl(), issuer=eu_ca(), now=WHEN)
    assert 0x44E8FD79564DA111A882289DC699E579BB6B1BEB in found.revoked
    assert 0x1DCCF43EB80F7923C9EDA62468893573B6B3999E in found.revoked


def test_a_crl_signed_by_someone_else_is_refused(other_issuer, raises_code):
    with raises_code(errors.CRL_UNTRUSTED):
        read_crl(raw=eu_crl(), issuer=other_issuer.anchor, now=WHEN)


def test_a_stale_crl_is_refused_rather_than_read_as_empty(raises_code):
    """**The row that matters most.**

    ``nextUpdate`` is the CA saying how long the answer is good for. Treating an expired list as
    "no revocations found" would turn an outage at the CA into silent acceptance of revoked
    certificates, which is the exact failure this check exists to prevent.
    """
    past_it = datetime.datetime(2026, 9, 1, tzinfo=datetime.timezone.utc)
    with raises_code(errors.CRL_STALE):
        read_crl(raw=eu_crl(), issuer=eu_ca(), now=past_it)


def test_a_crl_from_the_future_is_refused(raises_code):
    """A list whose thisUpdate has not arrived is not one this clock can rely on."""
    too_early = datetime.datetime(2026, 8, 1, tzinfo=datetime.timezone.utc)
    with raises_code(errors.CRL_STALE):
        read_crl(raw=eu_crl(), issuer=eu_ca(), now=too_early)


def test_bytes_that_are_not_a_crl_are_refused(raises_code):
    with raises_code(errors.MALFORMED_CRL):
        read_crl(raw=b"not a crl at all", issuer=eu_ca(), now=WHEN)


# --- wired into verification ---

def test_without_a_resolver_the_verdict_says_certificates_went_unchecked():
    from arf_interop.verify import verify_eaa

    verdict = verify_eaa(token=(VECTORS / "eudi-ehic-sd-jwt-vc.txt").read_text().strip(),
                         anchors=[eu_ca()], now=WHEN)
    assert verdict.certificates_checked is False


def test_with_a_resolver_the_real_chain_is_checked_and_passes():
    """End to end against the Commission's PKI: read the pointer, fetch, verify, check the serial."""
    from arf_interop.verify import verify_eaa

    verdict = verify_eaa(token=(VECTORS / "eudi-ehic-sd-jwt-vc.txt").read_text().strip(),
                         anchors=[eu_ca()], now=WHEN, crl_resolver=lambda uri: eu_crl())
    assert verdict.certificates_checked is True
    assert verdict.claims["vct"] == "urn:eudi:ehic:1"


def test_a_revoked_signing_certificate_is_refused(revoked_issuer, raises_code):
    """The point of the whole exercise."""
    from arf_interop.verify import verify_eaa

    token, anchor, crl = revoked_issuer
    with raises_code(errors.CERTIFICATE_REVOKED):
        verify_eaa(token=token, anchors=[anchor],
                   now=datetime.datetime(2026, 8, 28, 12, 1, tzinfo=datetime.timezone.utc),
                   crl_resolver=lambda uri: crl)


def test_a_non_http_distribution_point_is_skipped_rather_than_choked_on():
    """A distribution point can name a directory or an LDAP entry, not only a URL.

    Those are legal and this cannot fetch them, so they are passed over. Choking would refuse a
    certificate for offering a pointer we happen not to speak, which is a worse failure than
    quietly not following it.
    """
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from tests.conftest import NOT_AFTER, NOT_BEFORE

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Directory DP")])
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER)
        .add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
            full_name=[x509.DirectoryName(name),
                       x509.UniformResourceIdentifier("https://ca.test/real.crl")],
            relative_name=None, reasons=None, crl_issuer=None)]), critical=False)
        .sign(key, hashes.SHA256())
    )

    assert distribution_points(cert) == ["https://ca.test/real.crl"]
