"""What the mint gives away by accident: the digest count, and the salts (T6 ``4pjp``, T9 ``3pqz``).

Both items are privacy rather than security, and the distinction is worth keeping straight. Nothing
here stops a forgery. What they stop is a verifier learning something the holder did not disclose —
by counting, or by comparing two presentations.

**The count.** `_sd` carried exactly as many entries as there were disclosures, so its length was
the number of selectively disclosable claims, readable without disclosing any of them. RFC 9901
§10.4 names the case that makes this bite: a claim present only when a condition holds, where its
absence *is* the disclosure. A premium membership number, or a `place_of_birth` an issuer only sets
for citizens.

`eudi-lib-jvm-sdjwt-kt`'s `DecoyTest.kt` is where the shape of the answer came from, and it is the
best test in any of the five implementations read for this work: issue a hundred credentials of two
different shapes and assert the digest-count distributions are indistinguishable. A statistical
privacy property written as a unit test. Copied here in that spirit rather than in its details.

**The salts.** Ours are not ours — they are the `u` nonces of the ACDC blocks a credential derives
from (`disclosures.py:96`), so the mint puts somebody else's randomness on the wire and until now
never looked at it. A reused salt makes two presentations linkable; a short one makes a boolean
claim brute-forceable.
"""

import collections
import datetime

import pytest

from arf_interop import errors
from arf_interop.disclosures import Disclosure
from arf_interop.mint import (
    DIGEST_ALG, MIN_SALT_CHARS, assemble, decoy_digest, sign_sd_jwt)
from arf_interop.verify import verify_eaa

ISSUED = datetime.datetime(2026, 8, 28, 12, 0, 0, tzinfo=datetime.timezone.utc)
SOON = ISSUED + datetime.timedelta(minutes=1)

BASE = {"vct": "urn:example:membership", "iss": "https://issuer.test",
        "iat": int(ISSUED.timestamp()), "exp": int(ISSUED.timestamp()) + 3600}


def named(*names) -> tuple[Disclosure, ...]:
    """One disclosure per name, each with its own salt, all comfortably over the floor."""
    return tuple(
        Disclosure(salt=f"0AB{name}".ljust(24, "z"), name=name, value=f"value-of-{name}")
        for name in names)


# --- the count, which was the whole shape of the credential ---

def test_without_decoys_the_digest_count_is_the_claim_count():
    """The leak, stated before it is fixed."""
    payload = assemble(disclosures=named("name", "premium_number"), claims=BASE)

    assert len(payload["_sd"]) == 2


def test_a_floor_pads_the_digest_count_up_to_it():
    payload = assemble(disclosures=named("name"), claims=BASE, minimum_digests=5)

    assert len(payload["_sd"]) == 5
    assert len(set(payload["_sd"])) == 5, "decoys must not collide with each other"


def test_two_credentials_of_different_shapes_become_indistinguishable_by_count():
    """**The row this item is for, in the shape `DecoyTest.kt` uses.**

    A hundred simple memberships and a hundred premium ones. Premium carries an extra claim, so
    without a floor the counts differ by one and a verifier reads membership tier off the length of
    an array. With a floor they are one number, twice.

    A hundred rather than two, because the property is about a *distribution* — a single pair could
    agree by accident, and the thing being asserted is that they always do.
    """
    simple = [assemble(disclosures=named("name"), claims=BASE, minimum_digests=5)
              for _ in range(100)]
    premium = [assemble(disclosures=named("name", "premium_number"), claims=BASE,
                        minimum_digests=5) for _ in range(100)]

    simple_counts = collections.Counter(len(p["_sd"]) for p in simple)
    premium_counts = collections.Counter(len(p["_sd"]) for p in premium)

    assert len(simple_counts) == 1, f"the count varied across issuances: {simple_counts}"
    assert len(premium_counts) == 1, f"the count varied across issuances: {premium_counts}"
    assert simple_counts == premium_counts


def test_and_without_the_floor_the_same_pair_is_trivially_distinguishable():
    """The counterweight, so the row above is measuring the floor rather than a coincidence."""
    simple = collections.Counter(
        len(assemble(disclosures=named("name"), claims=BASE)["_sd"]) for _ in range(100))
    premium = collections.Counter(
        len(assemble(disclosures=named("name", "premium_number"), claims=BASE)["_sd"])
        for _ in range(100))

    assert simple != premium


def test_the_decoys_themselves_differ_between_issuances():
    """Otherwise two credentials would share `_sd` entries and be linkable by the padding.

    A fixed decoy would equalise the count and introduce a correlation handle in its place, which
    is trading one leak for a worse one.
    """
    first = assemble(disclosures=named("name"), claims=BASE, minimum_digests=6)["_sd"]
    second = assemble(disclosures=named("name"), claims=BASE, minimum_digests=6)["_sd"]

    assert set(first) & set(second) == {named("name")[0].digest()}


def test_a_decoy_looks_exactly_like_a_real_digest():
    """Same length, same alphabet. A decoy a verifier can pick out is not a decoy."""
    real = named("name")[0].digest()
    decoy = decoy_digest()

    assert len(decoy) == len(real)
    assert set(decoy) <= set(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


# --- and a verifier must be unbothered by them ---

def test_a_verifier_resolves_a_padded_credential_to_the_same_claims(foreign_issuer):
    """Unsatisfied digests are the ordinary case: an undisclosed claim looks exactly like a decoy.

    That equivalence is the point. If a verifier could tell a decoy from a withheld disclosure, the
    padding would announce itself and buy nothing.
    """
    from arf_interop.certs import x5c_values, x5t_s256
    from cryptography.hazmat.primitives import serialization
    from joserfc.jwk import ECKey

    key = ECKey.import_key(foreign_issuer.leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    header = {"x5c": x5c_values([foreign_issuer.leaf, foreign_issuer.anchor]),
              "x5t#S256": x5t_s256(foreign_issuer.leaf)}

    plain = sign_sd_jwt(disclosures=named("name"), claims=BASE, key=key, header=header)
    padded = sign_sd_jwt(disclosures=named("name"), claims=BASE, key=key, header=header,
                         minimum_digests=8)

    anchors = [foreign_issuer.anchor]
    assert (verify_eaa(token=plain, anchors=anchors, now=SOON).claims
            == verify_eaa(token=padded, anchors=anchors, now=SOON).claims)


def test_padding_a_credential_with_no_disclosures_at_all_still_produces_sd(foreign_issuer):
    """The RFC §10.4 case at its purest: the condition was not met, so there is nothing to disclose.

    An empty ``_sd`` would announce that. A padded one says nothing, which is the whole request.
    """
    payload = assemble(disclosures=(), claims=BASE, minimum_digests=5)

    assert len(payload["_sd"]) == 5
    assert payload["_sd_alg"] == DIGEST_ALG


def test_a_credential_with_no_disclosures_and_no_floor_carries_no_sd_at_all():
    """Unchanged. An empty ``_sd`` advertises selective disclosure that never happened."""
    payload = assemble(disclosures=(), claims=BASE)

    assert "_sd" not in payload
    assert "_sd_alg" not in payload


# --- the caller-error cases ---

def test_a_floor_below_the_disclosure_count_is_refused(raises_code):
    """**Refused rather than quietly emitting the larger number.**

    A caller who set a floor to hide how many claims a credential carries, and got one that leaks
    it because the floor was too low, has no way to notice. Silence here is the failure mode the
    feature exists to prevent, wearing the feature's own clothes.
    """
    with raises_code(errors.MINIMUM_DIGESTS_TOO_LOW):
        assemble(disclosures=named("a", "b", "c"), claims=BASE, minimum_digests=2)


@pytest.mark.parametrize("value", [-1, "5", 5.0, True, None if False else object()])
def test_a_floor_that_is_not_a_count_is_refused(value, raises_code):
    """``True`` is in the list because ``isinstance(True, int)`` and a boolean floor is a typo."""
    with raises_code(errors.BAD_MINIMUM_DIGESTS):
        assemble(disclosures=named("a"), claims=BASE, minimum_digests=value)


def test_a_floor_of_zero_is_the_same_as_none():
    """Zero is a floor nothing can be below, so it changes nothing rather than erroring."""
    assert assemble(disclosures=named("a"), claims=BASE, minimum_digests=0)["_sd"] == \
        assemble(disclosures=named("a"), claims=BASE)["_sd"]


# --- salts, which arrive from an ACDC rather than from us ---

def test_two_disclosures_sharing_a_salt_are_refused(raises_code):
    """RFC 9901 §9.3: a fresh salt per claim, and this one is checked on evidence we did not make."""
    shared = "0ABshareddddddddddddddddd"[:24]
    disclosures = (Disclosure(salt=shared, name="a", value=1),
                   Disclosure(salt=shared, name="b", value=2))

    with raises_code(errors.REUSED_SALT):
        assemble(disclosures=disclosures, claims=BASE)


def test_the_refusal_names_both_claims_so_the_acdc_can_be_fixed(raises_code):
    """The salt came from somebody's aggregate block, and they need to know which two."""
    shared = "0ABshareddddddddddddddddd"[:24]
    disclosures = (Disclosure(salt=shared, name="age_over_21", value=True),
                   Disclosure(salt=shared, name="age_over_18", value=True))

    with pytest.raises(Exception) as caught:
        assemble(disclosures=disclosures, claims=BASE)

    assert "age_over_18" in str(caught.value) and "age_over_21" in str(caught.value)


@pytest.mark.parametrize("salt", ["", "0AB", "0ABshort", "x" * (MIN_SALT_CHARS - 1)])
def test_a_salt_shorter_than_the_floor_is_refused(salt, raises_code):
    """For a boolean claim a guessable salt means no privacy at all: two digests to try."""
    with raises_code(errors.WEAK_SALT):
        assemble(disclosures=(Disclosure(salt=salt, name="age_over_21", value=True),),
                 claims=BASE)


def test_a_salt_that_is_not_a_string_is_refused(raises_code):
    """An ACDC nonce arrives as JSON, so ``{"u": 12345}`` is a thing that can reach here."""
    with raises_code(errors.WEAK_SALT):
        assemble(disclosures=(Disclosure(salt=None, name="a", value=1),), claims=BASE)


def test_a_cesr_nonce_clears_the_floor_comfortably():
    """The real shape: a CESR ``0A`` nonce is 24 characters, and the floor is 22.

    Worth a row because the floor was chosen against 128 bits of RFC recommendation rather than
    against our own fixtures, and it would be easy to set one that quietly rejects real evidence.
    """
    nonce = "0ABzZWRpYWdldmVjbm9uYzA0"

    assert len(nonce) == 24
    assert len(nonce) >= MIN_SALT_CHARS
    assert assemble(disclosures=(Disclosure(salt=nonce, name="a", value=1),),
                    claims=BASE)["_sd"]


def test_the_floor_is_a_length_check_and_says_so():
    """No pretence that this measures entropy. Twenty-two ``a``s pass, and that is understood.

    Recorded as a row so nobody later reads ``MIN_SALT_CHARS`` as a randomness guarantee and builds
    on it. What it catches is the missing or truncated salt, which is the mistake that happens.
    """
    weak_but_long = "a" * MIN_SALT_CHARS

    assert assemble(disclosures=(Disclosure(salt=weak_but_long, name="a", value=1),),
                    claims=BASE)["_sd"]


# --- structural keys in claim values (found by the mutation property, fixed at the mint) ---

@pytest.mark.parametrize("key", ["_sd", "_sd_alg", "..."])
def test_a_claim_value_carrying_a_reserved_key_is_refused_at_the_mint(key, raises_code):
    """**A credential we could mint and could not verify.**

    RFC 9901 reserves these three. A verifier strips ``_sd`` and ``_sd_alg`` wherever they appear,
    and §4.2.4.2 says an array placeholder "MUST NOT" carry any key besides ``...`` — so an object
    holding one beside real data is malformed rather than data, and our own verifier refuses it.

    The generative round-trip property produced ``[{"0": None, "...": None}]`` as an ordinary claim
    value and got back a token this library rejects. The asymmetry was the bug, not the refusal,
    and the fix puts the failure in front of the party who can do something about it.
    """
    with raises_code(errors.STRUCTURAL_KEY_IN_CLAIM):
        assemble(disclosures=(Disclosure(salt="0ABzZWRpYWdldmVjbm9uYzA0",
                                         name="a", value={key: "x"}),),
                 claims=BASE)


@pytest.mark.parametrize("key", ["_sd", "..."])
def test_a_reserved_key_nested_deep_inside_a_value_is_refused_too(key, raises_code):
    """The check walks, because the verifier's stripping walks."""
    buried = {"a": [{"b": {"c": [{key: 1}]}}]}

    with raises_code(errors.STRUCTURAL_KEY_IN_CLAIM):
        assemble(disclosures=(Disclosure(salt="0ABzZWRpYWdldmVjbm9uYzA0",
                                         name="a", value=buried),),
                 claims=BASE)


def test_a_reserved_key_in_a_clear_claim_is_refused_at_any_depth(raises_code):
    """Not only in disclosures. A clear claim goes into the same payload and is walked the same."""
    with raises_code(errors.STRUCTURAL_KEY_IN_CLAIM):
        assemble(disclosures=(), claims={**BASE, "extra": {"nested": {"_sd_alg": "sha-256"}}})


def test_a_claim_value_nested_past_the_bound_is_refused(raises_code):
    """The mint's depth bound mirrors the verifier's, and for the same reason.

    Without it the recursion happens here instead of there — a ``RecursionError`` out of the mint
    rather than out of the verifier, which is the same escape from the error contract at the other
    end of the pipeline.
    """
    deep = value = {}
    for _ in range(200):
        value["n"] = {}
        value = value["n"]

    with raises_code(errors.CLAIM_TOO_DEEP):
        assemble(disclosures=(Disclosure(salt="0ABzZWRpYWdldmVjbm9uYzA0", name="a", value=deep),),
                 claims=BASE)


def test_an_ordinary_nested_value_is_untouched_by_either_check():
    """The counterweight: real nested data mints without complaint."""
    value = {"address": {"country": "AT", "lines": ["Trauner", "3331"]}}

    payload = assemble(
        disclosures=(Disclosure(salt="0ABzZWRpYWdldmVjbm9uYzA0", name="a", value=value),),
        claims=BASE)

    assert len(payload["_sd"]) == 1
