"""KERI governs the X.509 signer (plan M4).

The differentiating milestone, and the one with almost no prior art. VVP -02 section 7.2 called
this foundation mode and was dropped at -04; keripy carries no X.509 code at all; the one IETF
draft that puts an AID in a certificate extension is an unreviewed individual submission with a
TBD OID. So this establishes a pattern rather than profiling one.

Two properties together make the claim. The certificate certifies *the AID's own current signing
key*, so the binding is cryptographic rather than declarative and survives a verifier who has
never heard of KERI. And the certificate's digest is anchored in the AID's KEL, so the key history
is the issuance-and-revocation log — witnesses give duplicity detection over it for free, which is
a transparency property a certificate transparency log would otherwise have to supply.

Rotation is the interesting case rather than an edge one. A rotated AID no longer holds the key
the certificate certifies, so the certificate stops being governed the moment the KEL moves, and
this refuses rather than reporting stale confidence.
"""

import datetime

import pytest

from arf_interop.governance import (
    anchor_certificate,
    certificate_over_facet,
    check_governance,
)
from arf_interop import errors
from arf_interop.keri_signer import KeriSigner

ISSUED = datetime.datetime(2026, 8, 28, 12, 0, 0, tzinfo=datetime.timezone.utc)


# --- M4-1: the certificate certifies the AID's own key ---

async def test_the_certificate_subject_key_is_the_aids_current_key(p256_facet, test_ca):
    """The binding is the key itself, not an assertion about it.

    An extension saying "this belongs to AID X" would be a claim a certificate makes about itself.
    Certifying the AID's actual signing key means a verifier checking a signature is checking the
    KERI key state whether or not it knows that is what it is doing.
    """
    cert = certificate_over_facet(facet=p256_facet, ca=test_ca, not_before=ISSUED,
                                  not_after=ISSUED + datetime.timedelta(days=1))
    signer = KeriSigner(p256_facet)
    assert cert.public_key().public_numbers() == signer.public_key().public_numbers()


async def test_a_certificate_over_another_key_is_refused(p256_facet, test_ca, other_facet,
                                                         raises_code):
    """The check has to be able to fail, or the property is decorative."""
    stranger = certificate_over_facet(facet=other_facet, ca=test_ca, not_before=ISSUED,
                                      not_after=ISSUED + datetime.timedelta(days=1))
    with raises_code(errors.UNCERTIFIED_KEY):
        check_governance(facet=p256_facet, cert=stranger)


# --- M4-2: the KEL is the audit root ---

async def test_the_certificate_digest_is_anchored_in_the_kel(p256_facet, test_ca):
    """Issuance becomes an event in the key history rather than a fact known only to a CA."""
    cert = certificate_over_facet(facet=p256_facet, ca=test_ca, not_before=ISSUED,
                                  not_after=ISSUED + datetime.timedelta(days=1))
    before = p256_facet.key_state.sn
    await anchor_certificate(facet=p256_facet, cert=cert)
    assert p256_facet.key_state.sn == before + 1

    verdict = check_governance(facet=p256_facet, cert=cert)
    assert verdict.anchored is True
    assert verdict.anchored_at == p256_facet.key_state.sn


async def test_an_unanchored_certificate_is_reported_as_such(p256_facet, test_ca):
    """A certificate over the right key that nobody anchored is a different thing from a governed one.

    It still verifies signatures. What it lacks is the issuance record, so the honest answer is
    that the key matches and the anchor is absent, rather than one verdict covering both.
    """
    cert = certificate_over_facet(facet=p256_facet, ca=test_ca, not_before=ISSUED,
                                  not_after=ISSUED + datetime.timedelta(days=1))
    verdict = check_governance(facet=p256_facet, cert=cert)
    assert verdict.certifies_current_key is True
    assert verdict.anchored is False
    assert verdict.anchored_at is None


# --- M4-3: rotation is the whole point ---

async def test_rotating_the_aid_ends_the_certificates_governance(p256_facet, test_ca, raises_code):
    """**The row this milestone exists for.**

    A signer whose algorithm or key can change under a certificate that stays valid is what makes
    KERI governance worth having in the first place: the KEL moved, so the certificate is stale by
    construction and a check says so rather than continuing to pass.
    """
    cert = certificate_over_facet(facet=p256_facet, ca=test_ca, not_before=ISSUED,
                                  not_after=ISSUED + datetime.timedelta(days=1))
    await anchor_certificate(facet=p256_facet, cert=cert)
    assert check_governance(facet=p256_facet, cert=cert).certifies_current_key is True

    await p256_facet.rotate()

    with raises_code(errors.UNCERTIFIED_KEY):
        check_governance(facet=p256_facet, cert=cert)


async def test_the_algorithm_survives_the_rotation_that_ends_governance(p256_facet):
    """The certificate goes stale; the curve does not move.

    Without heti's @xln7d5dw and the keripy fixes under it, the facet would be Ed25519 here and a
    replacement certificate could not even be issued over the same algorithm.
    """
    from heti.anchored.produce import Algorithm

    await p256_facet.rotate()
    assert p256_facet.algorithm is Algorithm.P256


async def test_a_replacement_certificate_governs_again(p256_facet, test_ca):
    """Rotation is not a dead end: certify the new key, anchor it, and the property is restored."""
    await p256_facet.rotate()
    replacement = certificate_over_facet(facet=p256_facet, ca=test_ca, not_before=ISSUED,
                                         not_after=ISSUED + datetime.timedelta(days=1))
    await anchor_certificate(facet=p256_facet, cert=replacement)

    verdict = check_governance(facet=p256_facet, cert=replacement)
    assert verdict.certifies_current_key is True
    assert verdict.anchored is True


# --- M4-4: signing through the facet, which never surrenders the private key ---

async def test_a_token_signed_through_the_facet_verifies_under_the_certificate(p256_facet, test_ca):
    """End to end: heti holds the key, the certificate publishes it, an outsider checks the token.

    heti returns a CESR indexed signature and JOSE wants raw r||s base64url, so this row is also
    what proves that conversion. A verifier here uses only the certificate.
    """
    from joserfc import jws
    from joserfc.jwk import ECKey
    from cryptography.hazmat.primitives import serialization

    from arf_interop.registry import registry

    cert = certificate_over_facet(facet=p256_facet, ca=test_ca, not_before=ISSUED,
                                  not_after=ISSUED + datetime.timedelta(days=1))
    signer = KeriSigner(p256_facet)
    token = signer.sign_compact({"alg": "ES256", "typ": "dc+sd-jwt"}, b'{"vct":"x"}')

    public_pem = cert.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    checked = jws.deserialize_compact(token.encode(), ECKey.import_key(public_pem),
                                      registry=registry())
    assert checked.payload == b'{"vct":"x"}'


async def test_a_tampered_payload_does_not_verify(p256_facet, test_ca):
    """The other side of it, so the row above means something."""
    from joserfc import jws
    from joserfc.jwk import ECKey
    from joserfc.errors import BadSignatureError
    from cryptography.hazmat.primitives import serialization

    from arf_interop.registry import registry

    cert = certificate_over_facet(facet=p256_facet, ca=test_ca, not_before=ISSUED,
                                  not_after=ISSUED + datetime.timedelta(days=1))
    signer = KeriSigner(p256_facet)
    token = signer.sign_compact({"alg": "ES256", "typ": "dc+sd-jwt"}, b'{"vct":"x"}')

    head, body, sig = token.split(".")
    tampered = f"{head}.{body[:-4]}AAAA.{sig}"

    public_pem = cert.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    with pytest.raises(BadSignatureError):
        jws.deserialize_compact(tampered.encode(), ECKey.import_key(public_pem),
                                registry=registry())


async def test_the_signer_refuses_a_facet_on_the_wrong_curve(ed25519_facet, raises_code):
    """An Ed25519 facet cannot sign ES256, and the refusal belongs at construction.

    Discovering it at signing time would mean a token half-built. ARF OIA_03 is why this case
    exists at all: EdDSA is not on the ECCG list, so an Ed25519 facet is unusable here however
    well it works elsewhere in the estate.
    """
    with raises_code(errors.WRONG_CURVE):
        KeriSigner(ed25519_facet)


async def test_a_second_certificate_is_found_at_its_own_event(p256_facet, test_ca):
    """Two anchors in one key history, each located separately.

    A search that stopped at the first seal it saw would pass every row above, because each of
    them anchors exactly once. This is the row where the walk has to skip a seal that does not
    match and keep going.
    """
    first = certificate_over_facet(facet=p256_facet, ca=test_ca, not_before=ISSUED,
                                   not_after=ISSUED + datetime.timedelta(days=1))
    await anchor_certificate(facet=p256_facet, cert=first)
    at_first = p256_facet.key_state.sn

    second = certificate_over_facet(facet=p256_facet, ca=test_ca, not_before=ISSUED,
                                    not_after=ISSUED + datetime.timedelta(days=2))
    await anchor_certificate(facet=p256_facet, cert=second)
    at_second = p256_facet.key_state.sn

    assert at_second > at_first
    assert check_governance(facet=p256_facet, cert=first).anchored_at == at_first
    assert check_governance(facet=p256_facet, cert=second).anchored_at == at_second


async def test_the_signers_public_jwk_is_the_aids_key_without_the_private_half(p256_facet):
    """The JWK form, for a cnf claim or an issuer metadata document.

    The private half lives in the lockbox and heti never surrenders it, so there is nothing here
    that could leak it -- but a row asserting its absence is what keeps that true if the
    derivation ever changes.
    """
    from arf_interop.keri_signer import KeriSigner

    signer = KeriSigner(p256_facet)
    jwk = signer.public_jwk().as_dict(private=False)

    assert jwk["kty"] == "EC"
    assert jwk["crv"] == "P-256"
    assert "d" not in jwk

    from cryptography.hazmat.primitives import serialization
    from joserfc.jwk import ECKey

    pem = signer.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    assert ECKey.import_key(pem).as_dict(private=False)["x"] == jwk["x"]
