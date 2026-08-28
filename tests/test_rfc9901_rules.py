"""The Verifier rules RFC 9901 states as MUST, checked against the RFC's own words.

Our suite reached 100% branch coverage and none of these was in it, which is the honest limit of
that number: it proves every branch we wrote was executed, and says nothing about the branches we
never thought to write. These came from reading section 7.1 rather than from reading our own code.

Each row quotes the rule it enforces. All four were violated when this file was written.
"""

import base64
import hashlib
import json

import pytest

from arf_interop import errors
from arf_interop.verify import _resolve


def disclosure(*parts):
    """An encoded disclosure and its digest, as an issuer would emit them."""
    encoded = base64.urlsafe_b64encode(
        json.dumps(list(parts), separators=(",", ":")).encode()).rstrip(b"=").decode()
    digest = base64.urlsafe_b64encode(
        hashlib.sha256(encoded.encode()).digest()).rstrip(b"=").decode()
    return encoded, digest


def payload(**extra):
    return {"_sd_alg": "sha-256", **extra}


# --- §7.1 step 3(c)(ii)(3) ---

def test_a_disclosed_claim_may_not_overwrite_a_clear_one(raises_code):
    """**"If the claim name already exists at the level of the _sd key, the SD-JWT MUST be
    rejected."**

    The worst of the four. Without it a disclosed ``iss`` silently replaces the signed one, so a
    relying party branching on the issuer reads a value the holder chose to reveal rather than the
    one the signature covers. The same trick reaches ``cnf`` — and key binding is checked against
    the signed payload, so the verdict's claims and the binding could disagree about which key the
    credential names.
    """
    encoded, digest = disclosure("0ABsalt", "iss", "https://evil.test")

    with raises_code(errors.CLAIM_COLLISION):
        _resolve(payload(iss="https://real.test", _sd=[digest]), [encoded])


def test_two_disclosures_naming_the_same_claim_collide(raises_code):
    """The rule is about the level, not about the clear claims specifically."""
    first, first_digest = disclosure("0ABaaaaaaaaaaaaaaaaaaaaa", "age_over_21", True)
    second, second_digest = disclosure("0ABbbbbbbbbbbbbbbbbbbbbb", "age_over_21", False)

    with raises_code(errors.CLAIM_COLLISION):
        _resolve(payload(_sd=[first_digest, second_digest]), [first, second])


def test_a_collision_deeper_in_the_structure_is_caught_too(raises_code):
    """Recursive disclosures make this reachable at any depth, so the check cannot be top-level."""
    inner, inner_digest = disclosure("0ABi", "id", "disclosed")
    outer, outer_digest = disclosure("0ABo", "source", {"id": "clear", "_sd": [inner_digest]})

    with raises_code(errors.CLAIM_COLLISION):
        _resolve(payload(_sd=[outer_digest]), [outer, inner])


# --- §7.1 step 3(c)(ii)(2) ---

@pytest.mark.parametrize("name", ["_sd", "..."])
def test_a_disclosure_may_not_be_named_sd_or_ellipsis(name, raises_code):
    """**"If the claim name is _sd or ..., the SD-JWT MUST be rejected."**

    Those two names are the bookkeeping. A disclosure allowed to carry one would inject digests
    into the resolved claims, where they read as data and are not.
    """
    encoded, digest = disclosure("0ABsalt", name, ["injected"])

    with raises_code(errors.RESERVED_DISCLOSURE_NAME):
        _resolve(payload(_sd=[digest]), [encoded])


# --- §7.1 step 4 ---

def test_a_digest_appearing_twice_is_refused(raises_code):
    """**"If any digest value is encountered more than once in the Issuer-signed JWT payload
    (directly or recursively via other Disclosures), the SD-JWT MUST be rejected."**"""
    encoded, digest = disclosure("0ABsalt", "age_over_21", True)

    with raises_code(errors.DUPLICATE_DIGEST):
        _resolve(payload(_sd=[digest, digest]), [encoded])


def test_a_digest_repeated_across_levels_is_refused(raises_code):
    """Once anywhere means once everywhere, which is why the rule says recursively."""
    inner, inner_digest = disclosure("0ABi", "shared", 1)
    outer, outer_digest = disclosure("0ABo", "wrapper", {"_sd": [inner_digest]})

    with raises_code(errors.DUPLICATE_DIGEST):
        _resolve(payload(_sd=[outer_digest, inner_digest]), [outer, inner])


# --- §4 ---

def test_the_same_disclosure_sent_twice_is_refused(raises_code):
    """**"A Holder MUST NOT ... send a Disclosure more than once."**

    Keyed by digest, a repeat collapses into one entry and vanishes -- so the leftover check that
    catches an invented disclosure does not catch a duplicated one.
    """
    encoded, digest = disclosure("0ABsalt", "age_over_21", True)

    with raises_code(errors.DUPLICATE_DISCLOSURE):
        _resolve(payload(_sd=[digest]), [encoded, encoded])


# --- and the rules we already kept, so the fixes do not break them ---

def test_a_digest_with_no_disclosure_is_still_simply_ignored():
    """**"If no such Disclosure can be found, the digest MUST be ignored."** — the withheld case."""
    shown, shown_digest = disclosure("0ABaaaaaaaaaaaaaaaaaaaaa", "age_over_21", True)
    _, hidden_digest = disclosure("0ABbbbbbbbbbbbbbbbbbbbbb", "date_of_birth", "1980-01-01")

    resolved = _resolve(payload(_sd=[shown_digest, hidden_digest]), [shown])
    assert resolved == {"age_over_21": True}


def test_an_unreferenced_disclosure_is_still_rejected(raises_code):
    """**"If any Disclosure was not referenced by digest value ... the SD-JWT MUST be rejected."**"""
    _, real_digest = disclosure("0ABaaaaaaaaaaaaaaaaaaaaa", "age_over_21", True)
    invented, _ = disclosure("0ABz", "age_over_65", True)

    with raises_code(errors.UNVOUCHED_DISCLOSURE):
        _resolve(payload(_sd=[real_digest]), [invented])
