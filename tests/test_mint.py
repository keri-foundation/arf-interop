"""Assembling disclosures into a signed SD-JWT (plan M2, second half).

The first half turned ACDC blocks into disclosures. This half puts them on the wire: digests into
``_sd``, the rest of the claims in the clear, a signature over the lot, and the ``~``-separated
serialization RFC 9901 defines.

The oracle rows live in ``test_oracle.py``. These prove the shape; those prove a foreign
implementation agrees with it.
"""

import json
from base64 import urlsafe_b64decode

import pytest

from arf_interop import errors
from arf_interop.disclosures import Disclosure
from arf_interop.mint import assemble, sign_sd_jwt

DISCLOSURES = (
    Disclosure(salt="0ABnonce01XXXXXXXXXXXXXX", name="age_over_21", value=True),
    Disclosure(salt="0ABnonce02XXXXXXXXXXXXXX", name="age_over_65", value=False),
    Disclosure(salt="0ABnonce03XXXXXXXXXXXXXX", name="as_of", value="2026-07-14"),
)


def payload_of(token: str) -> dict:
    """The issuer-signed JWT's payload, read without verifying — these rows are about shape."""
    body = token.split("~")[0].split(".")[1]
    return json.loads(urlsafe_b64decode(body + "=" * (-len(body) % 4)))


# --- M2b-1: the payload ---

def test_every_disclosure_contributes_its_digest_to_sd():
    claims = assemble(disclosures=DISCLOSURES, claims={"vct": "urn:example:age"})
    assert set(claims["_sd"]) == {item.digest() for item in DISCLOSURES}


def test_the_digest_algorithm_is_named_in_the_payload():
    """A verifier needs to know which hash to recompute with, and sha-256 is not the only option."""
    claims = assemble(disclosures=DISCLOSURES, claims={})
    assert claims["_sd_alg"] == "sha-256"


def test_digests_are_sorted_so_the_claim_order_is_not_leaked():
    """RFC 9901 requires the original order be hidden.

    Left alone, ``_sd`` would list digests in the order the ACDC listed its blocks, and a verifier
    holding one disclosure could infer the position -- and therefore the identity -- of the others
    from a schema it already knows. Sorting is the cheapest way to destroy that.
    """
    claims = assemble(disclosures=DISCLOSURES, claims={})
    assert claims["_sd"] == sorted(claims["_sd"])


def test_ordinary_claims_travel_in_the_clear():
    """Not everything is selectively disclosable. ``vct`` and ``exp`` are how a verifier routes."""
    claims = assemble(disclosures=(), claims={"vct": "urn:example:age", "exp": 1798761600})
    assert claims["vct"] == "urn:example:age"
    assert claims["exp"] == 1798761600


def test_a_claim_named_sd_is_refused_rather_than_overwritten(raises_code):
    """``_sd`` is ours. A caller supplying one is confused, and silently winning would hide it."""
    with raises_code(errors.RESERVED_CLAIM):
        assemble(disclosures=DISCLOSURES, claims={"_sd": ["nope"]})


def test_assembling_with_no_disclosures_omits_sd_entirely():
    """An empty ``_sd`` would advertise selective disclosure that is not there.

    RFC 9901 has no use for an empty array, and emitting one tells a verifier to go looking for
    disclosures that were never made.
    """
    claims = assemble(disclosures=(), claims={"vct": "urn:example:age"})
    assert "_sd" not in claims
    assert "_sd_alg" not in claims


# --- M2b-2: the serialization ---

def test_the_token_is_jwt_then_disclosures_then_a_trailing_tilde(es256_key):
    """``<JWT>~<disclosure>~...~`` -- the trailing separator is where a KB-JWT would go.

    Omitting it is the classic mistake: a verifier splitting on ``~`` then reads the last
    disclosure as a key-binding JWT and rejects the whole presentation.
    """
    token = sign_sd_jwt(disclosures=DISCLOSURES, claims={"vct": "x"}, key=es256_key)
    parts = token.split("~")
    assert len(parts) == 5, parts
    assert parts[0].count(".") == 2, "the first part is a compact JWS"
    assert parts[-1] == "", "a trailing tilde means no key binding"


def test_the_disclosures_in_the_token_are_the_ones_we_were_given(es256_key):
    token = sign_sd_jwt(disclosures=DISCLOSURES, claims={"vct": "x"}, key=es256_key)
    carried = set(token.split("~")[1:-1])
    assert carried == {item.encoded() for item in DISCLOSURES}


def test_the_signed_payload_carries_the_digests(es256_key):
    token = sign_sd_jwt(disclosures=DISCLOSURES, claims={"vct": "x"}, key=es256_key)
    assert set(payload_of(token)["_sd"]) == {item.digest() for item in DISCLOSURES}


def test_the_header_names_es256_and_the_sd_jwt_type(es256_key):
    """``dc+sd-jwt`` per draft-18. ``vc+sd-jwt`` is now a W3C registration and means something else."""
    import json as _json

    token = sign_sd_jwt(disclosures=DISCLOSURES, claims={"vct": "x"}, key=es256_key)
    head = token.split("~")[0].split(".")[0]
    header = _json.loads(urlsafe_b64decode(head + "=" * (-len(head) % 4)))
    assert header["alg"] == "ES256"
    assert header["typ"] == "dc+sd-jwt"
