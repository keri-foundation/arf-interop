"""Our disclosure encoding, checked against an implementation nobody here wrote (`this.i` @olymsor).

The IETF reference implementation generated the examples in RFC 9901, so a disclosure it agrees
with is one the specification's own authors' code agrees with. It is a dev dependency and stays
one: it is dormant, classifies no Python past 3.12, and its released wheel has a non-conformant
JSON serialization in a path we do not use. It is here to disagree with us.

This exists because heti's suite records what its absence costs — its tick `7252` notes that no
KEL from a non-heti implementation has ever been verified there, so a bug shared between producer
and verifier hides in both. An interop repo that proved only self-consistency would be failing to
test the single property it is named for.
"""

import json

import pytest
from sd_jwt.common import SDJWTCommon

from arf_interop.disclosures import Disclosure, disclosures_from_aggregate

from .test_disclosures import AGGREGATE


@pytest.fixture
def reference():
    """The reference implementation's own hashing, reached without constructing an issuer."""
    return SDJWTCommon(serialization_format="compact")


@pytest.mark.parametrize(
    "salt,name,value",
    [
        ("0ABzZWRpYWdldmVjbm9uYzA0", "age_over_21", True),
        ("0ABzZWRpYWdldmVjbm9uYzA1", "age_over_65", False),
        ("0ABzZWRpYWdldmVjbm9uYzAy", "as_of", "2026-07-14"),
        ("0ABzZWRpYWdldmVjbm9uYzAx", "issuee", "EAb0-FaB5Z5lY56"),
    ],
)
def test_our_digest_matches_the_reference_implementations(reference, salt, name, value):
    """The digest is what a verifier compares against ``_sd``, so it is the claim that must hold.

    Ours is computed from our own encoding; theirs from the same encoding hashed by their code. If
    the two agree on every shape of value the credential carries — boolean true, boolean false,
    string, identifier — then our encoding is one their verifier will accept.
    """
    ours = Disclosure(salt=salt, name=name, value=value)
    theirs = reference._b64hash(ours.encoded().encode("ascii"))
    assert ours.digest() == theirs


def test_our_encoding_decodes_to_the_array_the_reference_expects(reference):
    """Round-trip through their decoder, not just their hasher.

    A digest match would still hold if both sides hashed the same malformed string, so this checks
    the string itself is the three-element array RFC 9901 defines.
    """
    for item in disclosures_from_aggregate(AGGREGATE):
        salt, name, value = json.loads(reference._base64url_decode(item.encoded()))
        assert (salt, name) == (item.salt, item.name)
        assert value == item.value


def test_every_disclosure_from_a_real_credential_survives_the_oracle(reference):
    """The whole fixture at once, so a per-claim test cannot pass while the set is wrong."""
    found = disclosures_from_aggregate(AGGREGATE)
    assert len(found) == 5

    digests = {item.digest() for item in found}
    theirs = {reference._b64hash(item.encoded().encode("ascii")) for item in found}
    assert digests == theirs
    assert len(digests) == 5, "distinct claims must produce distinct digests"


# --- M2b: the reference implementation verifies a token we minted end to end ---

def test_the_reference_verifier_accepts_a_token_we_minted(es256_private):
    """The whole point of the repo, in one row (`this.i` @olymsor).

    Not our digests against their hasher -- their *verifier*, given our serialization, recomputing
    every digest and matching it against the ``_sd`` we signed. If this passes, the disclosures,
    the payload bookkeeping, the ``~`` framing and the signature are all shapes their code accepts.
    """
    from cryptography.hazmat.primitives import serialization
    from joserfc.jwk import ECKey
    from jwcrypto.jwk import JWK
    from sd_jwt.verifier import SDJWTVerifier

    from arf_interop.disclosures import disclosures_from_aggregate
    from arf_interop.mint import sign_sd_jwt

    pem = es256_private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    signing_key = ECKey.import_key(pem)

    found = disclosures_from_aggregate(AGGREGATE)
    token = sign_sd_jwt(
        disclosures=found,
        claims={"vct": "urn:bakobo:sedi-age", "iss": "https://example.test"},
        key=signing_key,
    )

    public_pem = es256_private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    issuer_key = JWK.from_pem(public_pem)

    verified = SDJWTVerifier(token, lambda issuer, header: issuer_key).get_verified_payload()

    assert verified["vct"] == "urn:bakobo:sedi-age"
    assert verified["age_over_21"] is True
    assert verified["age_over_65"] is False
    assert verified["as_of"] == "2026-07-14"
    assert "_sd" not in verified, "their verifier resolves _sd into the claims themselves"
