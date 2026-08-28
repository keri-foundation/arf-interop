"""Six digest algorithms on the read side, one on the write side (T4, tick ``3k3y``).

RFC 9901 §4.1.1 does not fix a hash. It points ``_sd_alg`` at IANA's "Named Information Hash
Algorithm" registry, so a verifier that hardcodes sha-256 refuses a conformant credential *for being
conformant* — an interop failure with no security story behind it.

The evidence that this is real rather than hypothetical is `eudi-lib-jvm-sdjwt-kt`, which implements
all six of these, and its `src/test/resources/flat.json`, a `sha3-512` SD-JWT payload, vendored here
as `eudi-kt-flat-sha3-512.json`.

**What is foreign here and what is not.** The `sha3-512` payload is theirs. The round-trip cases are
ours, because the IETF reference implementation hardcodes sha-256 (`common.py:48`) and cannot
generate the others, so there was no oracle to be had. Said plainly rather than dressed up: this
milestone is thinner in foreign evidence than T2 or T3, and the honest claim is that we now
implement what the specification says and what the EU's own library implements.

**Agility is read-side only.** `mint.DIGEST_ALG` stays sha-256. Every algorithm you emit is one a
verifier has to have implemented, so breadth on the way in is a service and breadth on the way out
is a liability.
"""

import base64
import datetime
import hashlib
import json
import pathlib

import pytest

from arf_interop import errors
from arf_interop.disclosures import Disclosure
from arf_interop.mint import DIGEST_ALG
from arf_interop.verify import DEFAULT_DIGEST, DIGESTS, verify_eaa

FOREIGN = pathlib.Path(__file__).parent / "vectors" / "foreign"

ISSUED = datetime.datetime(2026, 8, 28, 12, 0, 0, tzinfo=datetime.timezone.utc)
SOON = ISSUED + datetime.timedelta(minutes=1)

DISCLOSURES = (
    Disclosure(salt="0ABzZWRpYWdldmVjbm9uYzA0", name="age_over_21", value=True),
    Disclosure(salt="0ABzZWRpYWdldmVjbm9uYzAy", name="as_of", value="2026-07-14"),
)


def test_the_registry_is_the_six_the_specification_points_at():
    """A fixed map, not a lookup into ``hashlib``.

    ``_sd_alg`` is attacker-controlled. ``getattr(hashlib, name)`` would accept ``md5`` and ``sha1``
    from a hostile payload, and a second preimage for a disclosure is a claim substitution — the
    one property the whole construction rests on.
    """
    assert set(DIGESTS) == {"sha-256", "sha-384", "sha-512",
                            "sha3-256", "sha3-384", "sha3-512"}
    assert DEFAULT_DIGEST == "sha-256"


@pytest.mark.parametrize("alg", sorted(DIGESTS))
def test_a_credential_digested_under_each_algorithm_verifies(alg, foreign_issuer):
    """Round trip: digests recomputed under ``alg``, resolved under whatever ``_sd_alg`` names."""
    token = foreign_issuer.remint_under(
        disclosures=DISCLOSURES, digest_alg=alg, hasher=DIGESTS[alg])

    verdict = verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON)

    assert verdict.claims["age_over_21"] is True
    assert verdict.claims["as_of"] == "2026-07-14"


@pytest.mark.parametrize("alg", sorted(DIGESTS))
def test_the_digests_are_the_declared_length_for_each_algorithm(alg, foreign_issuer):
    """A verifier that accepted the name and hashed with sha-256 anyway would pass the row above.

    It would not pass this one: the ``_sd`` entries are the wrong length. Asserting the digest size
    is what separates "we read `_sd_alg`" from "we ignored it and got lucky."
    """
    token = foreign_issuer.remint_under(
        disclosures=DISCLOSURES, digest_alg=alg, hasher=DIGESTS[alg])

    body = token.split("~")[0].split(".")[1]
    payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))

    expected = DIGESTS[alg]().digest_size
    assert payload["_sd_alg"] == alg
    assert all(len(base64.urlsafe_b64decode(d + "=" * (-len(d) % 4))) == expected
               for d in payload["_sd"])


def test_a_credential_that_names_no_algorithm_is_read_as_sha_256(foreign_issuer):
    """RFC 9901 §4.1.1's default, which is what a credential with no ``_sd_alg`` relies on."""
    token = foreign_issuer.mint(disclosures=DISCLOSURES)
    stripped = _without_sd_alg(token, foreign_issuer)

    assert verify_eaa(token=stripped, anchors=[foreign_issuer.anchor],
                      now=SOON).claims["age_over_21"] is True


def _without_sd_alg(token, issuer):
    """Re-sign the payload with ``_sd_alg`` removed, leaving the sha-256 digests in place."""
    from joserfc import jws
    from joserfc.jwk import ECKey
    from cryptography.hazmat.primitives import serialization

    from arf_interop.certs import x5c_values, x5t_s256
    from arf_interop.mint import TYP
    from arf_interop.registry import registry

    issuer_jwt, *rest = token.split("~")
    body = issuer_jwt.split(".")[1]
    payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    payload.pop("_sd_alg")

    signed = jws.serialize_compact(
        {"alg": "ES256", "typ": TYP,
         "x5c": x5c_values([issuer.leaf, issuer.anchor]), "x5t#S256": x5t_s256(issuer.leaf)},
        json.dumps(payload, separators=(",", ":")).encode(),
        ECKey.import_key(issuer.leaf_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())),
        registry=registry())
    return "~".join([signed, *rest])


# --- the refusals, which agility must not have loosened ---

@pytest.mark.parametrize("alg", ["sha-1", "md5", "sha-224", "blake2b", "SHA-256", ""])
def test_an_algorithm_outside_the_registry_is_still_refused(alg, foreign_issuer, raises_code):
    """Weak ones, unimplemented ones, and the right one spelled wrong.

    ``SHA-256`` is in the list on purpose. The IANA registry names are lower-case, and accepting a
    case variant would mean accepting a name the specification does not define — which is the crack
    that lets an attacker probe what a verifier will tolerate.
    """
    token = foreign_issuer.mint(disclosures=DISCLOSURES, digest_alg=alg)

    with raises_code(errors.UNKNOWN_DIGEST):
        verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON)


def test_an_sd_alg_that_is_not_a_string_is_refused(foreign_issuer, raises_code):
    """``{"_sd_alg": ["sha-256"]}`` must not reach a dict lookup as an unhashable type."""
    token = foreign_issuer.mint(disclosures=DISCLOSURES, digest_alg=["sha-256"])

    with raises_code(errors.UNKNOWN_DIGEST):
        verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON)


def test_naming_one_algorithm_and_digesting_with_another_is_refused(foreign_issuer, raises_code):
    """The failure mode a silent fallback to sha-256 would hide.

    ``_sd_alg`` says sha3-512 and the digests are sha-256. Refused as an unvouched disclosure,
    which is correct: under the algorithm the issuer named, nothing in ``_sd`` matches anything
    presented.
    """
    token = foreign_issuer.mint(disclosures=DISCLOSURES, digest_alg="sha3-512")

    with raises_code(errors.UNVOUCHED_DISCLOSURE):
        verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON)


def test_a_tampered_disclosure_is_caught_under_every_algorithm(foreign_issuer, raises_code):
    """Agility must not have turned a digest comparison into a name comparison anywhere."""
    for alg in sorted(DIGESTS):
        token = foreign_issuer.remint_under(
            disclosures=DISCLOSURES, digest_alg=alg, hasher=DIGESTS[alg])
        forged = Disclosure(salt="0ABzZWRpYWdldmVjbm9uYzA0", name="age_over_21", value=False)
        spliced = "~".join([token.split("~")[0], forged.encoded(), ""])

        with raises_code(errors.UNVOUCHED_DISCLOSURE):
            verify_eaa(token=spliced, anchors=[foreign_issuer.anchor], now=SOON)


# --- the foreign payload ---

def test_the_eu_libraries_own_sha3_512_payload_is_one_we_would_now_accept():
    """`eudi-lib-jvm-sdjwt-kt`'s `flat.json`, which we would have refused outright before this.

    It is a payload rather than a credential — nine digests, no disclosures and no signature — so it
    cannot be verified end to end. What it establishes is that a `sha3-512` SD-JWT is a thing a
    maintained EU library ships as a test resource, and that its digests are the length `sha3-512`
    produces, which is the check a verifier reading `_sd_alg` has to get right.
    """
    payload = json.loads((FOREIGN / "eudi-kt-flat-sha3-512.json").read_text())

    assert payload["_sd_alg"] == "sha3-512"
    assert payload["_sd_alg"] in DIGESTS

    digests = payload["credentialSubject"]["_sd"]
    assert len(digests) == 9
    assert all(len(base64.urlsafe_b64decode(d + "=" * (-len(d) % 4))) == 64 for d in digests)


def test_their_payload_carries_an_nbf_which_we_ignored_until_f5():
    """A second thing that vector was worth: it is `nbf`-bearing, and we ignored `nbf` until F5."""
    payload = json.loads((FOREIGN / "eudi-kt-flat-sha3-512.json").read_text())

    assert payload["nbf"] == 1541493724


# --- and the mint stays narrow ---

def test_the_mint_emits_sha_256_and_only_sha_256():
    """Breadth reading, narrowness writing. Recorded as a row so it is a decision, not a default."""
    assert DIGEST_ALG == "sha-256"
    assert hashlib.new(DIGEST_ALG.replace("-", "")).digest_size == 32
