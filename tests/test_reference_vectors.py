"""Fifteen shapes from the IETF reference implementation, judged against its own oracle (T2, @olymsor).

`tests/test_oracle.py` already checks that our disclosure *encoding* agrees with theirs, one
disclosure at a time. This is the other half and the larger one: whole credentials they built,
resolved by us, compared against the claim set their verifier says those credentials mean.

An oracle for the output rather than only for the input. Everything else in this suite asserts what
we think a credential resolves to; `verified_contents.json` is what the specification authors' own
code thinks, and the two agreeing is a fact about interoperability rather than about our opinions.

**Provenance.** Generated from `openwallet-foundation-labs/sd-jwt-python` at `c5fda017` by running
its own `sd-jwt-generate testcase` over its own `tests/testcases/`. Apache-2.0. Salts, digests,
payloads and `verified_contents` are byte-reproducible — `settings.yml` pins `random_seed: 0`, both
key pairs, `iat` and `exp` — so regenerating proves nothing was doctored. Only the ECDSA signatures
and the key-binding `iat` differ run to run, and neither survives the re-wrapping below.

Note that the released 0.10.4 wheel and `c5fda017` are not the same code: the wheel's
`demo_utils.get_jwk` still wants a singular `issuer_key` and the committed settings supply
`issuer_keys`, so the generator has to be run from the checkout. Recorded because it is the sort of
thing that costs an hour on the second visit.

**What this proves and what it does not.** The signature on each of these is ours, because their
artifacts carry no `x5c` and could not otherwise reach the verifier. Everything downstream of the
signature — resolution, digests, array markers, recursion, data types — is judged against bytes
nobody here produced.

**The result was fifteen out of fifteen on the first run, and no bug was found.** Worth saying
plainly rather than presenting the corpus as a catch. What it establishes is that the recursion fix
the EU credential forced was general and not a patch shaped like one credential, and it puts nine
array shapes and every JSON scalar type under test where there were none.
"""

import datetime
import json
import pathlib

import pytest

from arf_interop import errors
from arf_interop.verify import verify_eaa

VECTORS = pathlib.Path(__file__).parent / "vectors" / "sd-jwt-python"

WHEN = datetime.datetime(2026, 8, 28, tzinfo=datetime.timezone.utc)
"""Inside the corpus's own window: every case pins `iat` 2023-05-02 and `exp` 2029-09-01."""

COMPACT = sorted(c.name for c in VECTORS.iterdir()
                 if c.is_dir() and (c / "sd_jwt_presentation.txt").exists())
"""The fifteen compact cases. The two JSON-serialized ones are handled separately, below."""

JSON_SERIALIZED = ["json_serialization_flattened", "json_serialization_general"]


def presentation(case: str) -> str:
    return (VECTORS / case / "sd_jwt_presentation.txt").read_text().strip()


def issuance(case: str) -> str:
    return (VECTORS / case / "sd_jwt_issuance.txt").read_text().strip()


def verified_contents(case: str) -> dict:
    return json.loads((VECTORS / case / "verified_contents.json").read_text())


def user_claims(case: str) -> dict:
    return json.loads((VECTORS / case / "user_claims.json").read_text())


def test_the_corpus_is_all_here():
    """Fifteen compact and two JSON-serialized, so a case silently lost shows up as a failure."""
    assert len(COMPACT) == 15
    assert all((VECTORS / c / "sd_jwt_presentation.json").exists() for c in JSON_SERIALIZED)


# --- the row this vendoring was for ---

@pytest.mark.parametrize("case", COMPACT)
def test_we_resolve_each_presentation_to_exactly_what_their_verifier_says(case, rewrap):
    """**The oracle.** Not "our claims look right" — "our claims are their claims."""
    token, anchor = rewrap(presentation(case))

    verdict = verify_eaa(token=token, anchors=[anchor], now=WHEN)

    assert verdict.claims == verified_contents(case)


@pytest.mark.parametrize("case", COMPACT)
def test_the_issuance_form_discloses_every_user_claim_the_specification_asked_for(case, rewrap):
    """A second, independent oracle: the full disclosure set against the input they started from.

    ``verified_contents`` is the *presented* subset, which for several cases is a fraction of what
    was issued — ``array_none_disclosed`` presents nothing at all. Resolving the issuance form and
    comparing against ``user_claims.json`` checks the other end, and catches a verifier that
    happens to be right about the disclosures a holder chose and wrong about the rest.
    """
    token, anchor = rewrap(issuance(case))

    verdict = verify_eaa(token=token, anchors=[anchor], now=WHEN)

    for name, value in user_claims(case).items():
        assert verdict.claims[name] == value, name


@pytest.mark.parametrize("case", COMPACT)
def test_no_bookkeeping_survives_into_the_claims(case, rewrap):
    """``_sd`` and ``_sd_alg`` gone at every depth, across nine array shapes and two recursion ones.

    The EU credential proved this for two levels of nesting. ``recursions`` goes further, and an
    ``_sd`` left behind reads to a caller as a claim whose value is a list of digests.
    """
    token, anchor = rewrap(presentation(case))

    rendered = json.dumps(verify_eaa(token=token, anchors=[anchor], now=WHEN).claims)
    assert '"_sd"' not in rendered
    assert "_sd_alg" not in rendered


# --- the shapes worth naming, because they are the ones we had never seen ---

def test_an_array_of_scalars_resolves_element_by_element(rewrap):
    """``{"...": digest}`` markers in an array, each replaced by its own disclosure."""
    token, anchor = rewrap(presentation("array_of_scalars"))

    claims = verify_eaa(token=token, anchors=[anchor], now=WHEN).claims
    assert claims["nationalities"] == ["CA", "DE"]


def test_an_array_whose_undisclosed_elements_simply_vanish(rewrap):
    """Undisclosed elements are removed, not left as markers and not left as nulls.

    A verifier that returned the marker would hand a caller a digest where a value belongs; one
    that returned ``None`` would say the issuer asserted a null. Both are wrong and they are wrong
    in different directions, which is why the reference implementation's answer is worth having.
    """
    token, anchor = rewrap(presentation("array_full_sd"))

    assert verify_eaa(token=token, anchors=[anchor], now=WHEN).claims["is_over"] == {
        "18": False}


def test_an_array_of_genuine_nulls_is_not_confused_with_an_absent_one(rewrap):
    """``null`` as a disclosed value, which is the case a truthiness test gets wrong."""
    token, anchor = rewrap(presentation("array_of_nulls"))

    assert verify_eaa(token=token, anchors=[anchor], now=WHEN).claims["null_values"] == [
        None, None]


def test_every_json_scalar_type_survives_a_round_trip(rewrap):
    """Null, integer, float, string, boolean, array and object, as disclosed values."""
    token, anchor = rewrap(presentation("array_data_types"))

    assert verify_eaa(token=token, anchors=[anchor], now=WHEN).claims["data_types"] == [
        None, 42, 3.14, "foo", True, ["Test"], {"foo": "bar"}]


def test_recursion_deeper_than_anything_the_eu_issues(rewrap):
    """Nineteen disclosures, nested objects inside nested arrays, vouched for at several levels.

    The Commission's EHIC credential nests twice. This one is what makes the recursive resolution
    a general answer rather than a fix cut to the shape of the credential that exposed it.
    """
    token, anchor = rewrap(presentation("recursions"))

    claims = verify_eaa(token=token, anchors=[anchor], now=WHEN).claims
    assert claims == verified_contents("recursions")
    assert claims["animals"]


def test_a_credential_with_no_selective_disclosure_at_all_still_verifies(rewrap):
    """``no_sd`` carries no ``_sd`` and no disclosures. A verifier may not require them."""
    token, anchor = rewrap(presentation("no_sd"))

    assert verify_eaa(token=token, anchors=[anchor], now=WHEN).claims == verified_contents("no_sd")


# --- and the shapes we refuse, refused on purpose ---

@pytest.mark.parametrize("case", JSON_SERIALIZED)
def test_a_json_serialized_sd_jwt_is_refused_rather_than_misread(case, raises_code):
    """We accept compact serialization only, and this is where that becomes explicit.

    RFC 9901 §8 defines a JSON serialization in which the disclosures live in an unprotected
    header member rather than after tildes. It is legitimate and we do not implement it. Refusing
    is right; refusing *by accident*, because the parser happened not to find a ``~``, is not
    something a caller could rely on, so it gets a row.
    """
    raw = (VECTORS / case / "sd_jwt_presentation.json").read_text().strip()

    with raises_code(errors.MALFORMED_FRAMING):
        verify_eaa(token=json.loads(raw), anchors=[], now=WHEN)


def test_the_reference_corpus_and_the_eu_credentials_disagree_about_typ(rewrap):
    """Worth pinning: their `typ` is `example+sd-jwt`, which we refuse, and the EU's is `dc+sd-jwt`.

    Which is why these artifacts are re-wrapped rather than verified as they stand, and why that
    re-wrapping is not hiding a failure — it is supplying a media type a test corpus had no reason
    to set. F2's refusal is what makes this visible rather than incidental.
    """
    import base64

    header = presentation("recursions").split("~")[0].split(".")[0]
    decoded = json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)))
    assert decoded["typ"] == "example+sd-jwt"

    token, anchor = rewrap(presentation("recursions"))
    assert verify_eaa(token=token, anchors=[anchor], now=WHEN).claims
