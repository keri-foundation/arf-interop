"""Mapping an ACDC's selectively-disclosable blocks to SD-JWT disclosures (plan M2, first half).

A pure function over parsed JSON: no crypto, no I/O, no signing. Separated from assembly on
purpose, because this is where the subtle bugs live and a function with no side effects can be
driven much harder than one that signs.

The correspondence this rests on: an ACDC blinded block ``{d, u, ageOver21: true}`` and an SD-JWT
disclosure ``[salt, "age_over_21", true]`` are the same construction — a salted value whose digest
stands in for it until revealed. What differs is the encoding and the digest input, which is
exactly what this module exists to convert.
"""

import json

import pytest

from arf_interop import errors
from arf_interop.disclosures import Disclosure, disclosures_from_aggregate

# One SEDI age credential, shaped as bakobo/schema sedi-age/example.json is: an AGID at index 0,
# then blinded blocks. Two are withheld (bare SAIDs), which is the case that matters.
AGGREGATE = [
    "EPbZHLZnOjRb2NqL2osXNj_9Rb-lljgXY7sVNcEpax_8",
    {"d": "EP0Fox", "u": "0ABzZWRpYWdldmVjbm9uYzAx", "i": "EAb0-FaB5Z5lY56"},
    {"d": "EKkqka", "u": "0ABzZWRpYWdldmVjbm9uYzAy", "asOf": "2026-07-14"},
    {"d": "EMgsdo", "u": "0ABzZWRpYWdldmVjbm9uYzAz", "ageOver13": True},
    {"d": "EC0ys7", "u": "0ABzZWRpYWdldmVjbm9uYzA0", "ageOver21": True},
    {"d": "EG7nx_", "u": "0ABzZWRpYWdldmVjbm9uYzA1", "ageOver65": False},
]

WITHHELD = ["EPbZHLZ", "EP0Fox", "EKkqka", "EMgsdo"]


def names(items):
    return [item.name for item in items]


# --- M2a: what becomes a disclosure ---

def test_every_disclosed_block_becomes_exactly_one_disclosure():
    """The count is the property: one block in, one disclosure out, no duplication and no loss."""
    found = disclosures_from_aggregate(AGGREGATE)
    assert len(found) == 5, names(found)


def test_the_agid_at_index_zero_is_not_a_disclosure():
    """Index 0 is the aggregate's own identifier, not a claim about the subject."""
    found = disclosures_from_aggregate(AGGREGATE)
    assert AGGREGATE[0] not in [item.value for item in found]


def test_a_withheld_block_yields_no_disclosure():
    """A bare SAID is a block the holder did not reveal. There is nothing to disclose about it.

    This is the row that keeps the mint honest: emitting a claim for a block whose value we never
    saw would be inventing evidence, and it is the failure a length check alone would miss.
    """
    partly = [AGGREGATE[0], AGGREGATE[1], "EMgsdoBGihVB9LK3m3TBuCWxVP8g8abI1NFMkj2ccabf"]
    found = disclosures_from_aggregate(partly)
    assert names(found) == ["issuee"]


def test_a_fully_withheld_aggregate_yields_nothing():
    """The degenerate case is empty rather than an error: nothing was revealed, so nothing maps."""
    assert disclosures_from_aggregate(WITHHELD) == ()


# --- M2b: the names on the wire ---

def test_age_thresholds_take_their_iso_mdl_names():
    """``ageOver21`` becomes ``age_over_21``, which is what an EU verifier's DCQL will ask for.

    The schema says sedi-age was shaped to match the ISO mDL element, so the rename is realizing
    an intent the credential already had rather than imposing one.
    """
    found = {item.name: item.value for item in disclosures_from_aggregate(AGGREGATE)}
    assert found["age_over_13"] is True
    assert found["age_over_21"] is True
    assert found["age_over_65"] is False


def test_the_issuee_and_as_of_blocks_keep_meaningful_names():
    """The two non-threshold blocks are still claims and still need names a verifier can read."""
    found = {item.name: item.value for item in disclosures_from_aggregate(AGGREGATE)}
    assert found["issuee"] == "EAb0-FaB5Z5lY56"
    assert found["as_of"] == "2026-07-14"


def test_a_block_whose_claim_has_no_mapping_is_refused_rather_than_guessed(raises_code):
    """An unmapped claim means the schema moved and this module has not caught up.

    Passing it through under some derived name would put a claim on the wire that nobody chose the
    spelling of, and a verifier would receive it as though it were designed. Fail closed.
    """
    unknown = [AGGREGATE[0], {"d": "EXxxxx", "u": "0ABnonceXXXXXXXXXXXXXXXX", "shoeSize": 44}]
    with raises_code(errors.UNNAMED_CLAIM):
        disclosures_from_aggregate(unknown)


def test_a_block_carrying_two_claims_is_refused(raises_code):
    """One block, one claim. Two would make the mapping ambiguous and the digest meaningless."""
    doubled = [AGGREGATE[0], {"d": "EXxxxx", "u": "0ABnonceXXXXXXXXXXXXXXXX", "ageOver13": True, "ageOver21": True}]
    with raises_code(errors.BLOCK_CLAIM_COUNT):
        disclosures_from_aggregate(doubled)


# --- M2c: the salt is the ACDC's own nonce, and that is a decision ---

def test_the_disclosure_salt_is_the_blocks_own_nonce():
    """Reusing ``u`` rather than generating a fresh salt keeps the derivative bound to its source.

    Both constructions need a salt for the same reason — an unsalted digest of ``ageOver21: true``
    is guessable from a space of two. Taking the ACDC's own nonce means the disclosure's digest is
    a function of what the issuer already committed to, so a derivative cannot silently claim a
    value the source ACDC never blinded.
    """
    found = {item.name: item.salt for item in disclosures_from_aggregate(AGGREGATE)}
    assert found["age_over_21"] == "0ABzZWRpYWdldmVjbm9uYzA0"


def test_a_disclosure_serializes_as_a_three_element_json_array():
    """RFC 9901's wire shape: ``[salt, name, value]``, base64url of the UTF-8 JSON."""
    item = Disclosure(salt="0ABnonceXXXXXXXXXXXXXXXX", name="age_over_21", value=True)
    decoded = json.loads(item.decoded())
    assert decoded == ["0ABnonceXXXXXXXXXXXXXXXX", "age_over_21", True]


def test_the_digest_is_over_the_encoded_form_not_the_decoded_one():
    """RFC 9901 hashes the base64url *string*, not the JSON behind it.

    Getting this backwards produces disclosures that look right, verify against our own code, and
    are rejected by every other implementation — which is precisely why the oracle exists.
    """
    import hashlib
    from base64 import urlsafe_b64encode

    item = Disclosure(salt="0ABnonceXXXXXXXXXXXXXXXX", name="age_over_21", value=True)
    expected = urlsafe_b64encode(
        hashlib.sha256(item.encoded().encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")
    assert item.digest() == expected
