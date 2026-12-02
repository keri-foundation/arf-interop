"""The error registry, kept honest by a test rather than by memory.

Two disciplines the Bakobo error standard asks for, checked here so neither can rot. A code
nobody raises is a promise this repo never keeps, and a code that does not parse is one a caller
cannot prefix-match. The map below is a map rather than a count on purpose: deleting the test that
provokes a code makes this file fail, instead of quietly leaving the code unreachable.
"""

import re

import pytest
from bakobo.errors import ErrorCode

from arf_interop import caveats, errors

RAISED_BY = {
    "BLOCK_CLAIM_COUNT": "test_disclosures.py",
    "UNNAMED_CLAIM": "test_disclosures.py",
    "COMPACT_ATTRIBUTES": "test_pipeline.py",
    "RESERVED_CLAIM": "test_mint.py",
    "NAIVE_TIME": "test_eaa.py",
    "LIFETIME_OUT_OF_RANGE": "test_eaa.py",
    "WRONG_CURVE": "test_governance.py",
    "OVERSIZE_TOKEN": "test_verify.py",
    "MALFORMED_FRAMING": "test_verify.py",
    "MALFORMED_HEADER": "test_verify.py",
    "NO_CHAIN": "test_verify.py",
    "MALFORMED_CHAIN": "test_verify.py",
    "MALFORMED_DISCLOSURE": "test_verify.py",
    "BAD_SIGNATURE": "test_verify.py",
    "EXPIRED": "test_verify.py",
    "PREMATURE": "test_verify.py",
    "BROKEN_CHAIN": "test_verify.py",
    "NO_ANCHOR": "test_verify.py",
    "NOT_A_CA": "test_verify.py",
    "AMBIGUOUS_ANCHOR": "test_verify.py",
    "LAPSED_CERTIFICATE": "test_verify.py",
    "THUMBPRINT_MISMATCH": "test_verify.py",
    "UNVOUCHED_DISCLOSURE": "test_verify.py",
    "CLAIM_COLLISION": "test_rfc9901_rules.py",
    "ISSUER_NOT_CERTIFIED": "test_hardening.py",
    "ISSUER_UNBINDABLE": "test_hardening.py",
    "WRONG_TOKEN_TYPE": "test_hardening.py",
    "BINDING_UNDERSPECIFIED": "test_hardening.py",
    "MALFORMED_TIME": "test_hardening.py",
    "NOT_YET_VALID": "test_hardening.py",
    "MALFORMED_DIGEST_LIST": "test_hardening.py",
    "MALFORMED_ARRAY_MARKER": "test_hardening.py",
    "TOO_DEEP": "test_hardening.py",
    "NOT_A_SIGNING_CERTIFICATE": "test_hardening.py",
    "STATUS_LIST_MISMATCH": "test_status.py",
    "RESERVED_DISCLOSURE_NAME": "test_rfc9901_rules.py",
    "DUPLICATE_DIGEST": "test_rfc9901_rules.py",
    "DUPLICATE_DISCLOSURE": "test_rfc9901_rules.py",
    "UNCERTIFIED_KEY": "test_governance.py",
    "NOT_SEDI_CORE": "test_sedi_core.py",
    "WARD_CORE_NOT_DERIVED": "test_sedi_core.py",
    "CORE_BLOCK_SHAPE": "test_sedi_core.py",
    "LEAF_UNANCHORED": "test_sedi_core.py",
    "ISSUER_UNNAMED": "test_sedi_core.py",
    "OUTLIVES_CERTIFICATE": "test_sedi_core.py",
    "HOLDER_KEY_INVALID": "test_sedi_core.py",
    "POLICY_MISSING": "test_sedi_core.py",
    "NOT_A_DOCUMENT_SIGNER": "test_sedi_mdoc.py",
    "CORE_DATE_INVALID": "test_sedi_core.py",
    "CORE_NOT_IN_FORCE": "test_sedi_core.py",
    "DS_NOT_UNDER_IACA": "test_sedi_mdoc.py",
    "IACA_NOT_A_ROOT": "test_sedi_mdoc.py",
    "DID_DOCUMENT_INVALID": "test_sedi_w3c.py",
    "DID_DOCUMENT_UNANCHORED": "test_sedi_w3c.py",
    "CORE_UNTARGETED": "test_sedi_w3c.py",
    "CONTEXT_DIGEST_MISMATCH": "test_sedi_w3c.py",
    "NO_CREDENTIAL_TYPE": "test_inbound.py",
    "ISSUER_MALFORMED": "test_inbound.py",
    "LEAF_KEY_UNSUPPORTED": "test_sedi_core.py",
    "NOT_A_BINDING": "test_sedi_core.py",
    "BINDING_AID_MISMATCH": "test_sedi_core.py",
    "BINDING_REVOKED": "test_sedi_core.py",
    "BINDING_OUT_OF_WINDOW": "test_sedi_core.py",
    "BINDING_TIME_MALFORMED": "test_sedi_core.py",
    "NO_SUCH_DISCLOSURE": "test_key_binding.py",
    "NOT_BINDABLE": "test_key_binding.py",
    "POSITIONAL_DISCLOSURE": "test_key_binding.py",
    "KEY_BINDING_MISMATCH": "test_key_binding.py",
    "KEY_BINDING_ABSENT": "test_key_binding.py",
    "UNKNOWN_DIGEST": "test_verify.py",
    "NOT_A_STATUS_LIST": "test_status.py",
    "MALFORMED_STATUS_LIST": "test_status.py",
    "STATUS_INDEX_OUT_OF_RANGE": "test_status.py",
    "REVOKED": "test_status.py",
    "PATH_TOO_LONG": "test_path_constraints.py",
    "NAME_NOT_PERMITTED": "test_path_constraints.py",
    "UNSUPPORTED_NAME_CONSTRAINT": "test_path_constraints.py",
    "MALFORMED_CRL": "test_crl.py",
    "CRL_UNTRUSTED": "test_crl.py",
    "CRL_STALE": "test_crl.py",
    "CERTIFICATE_REVOKED": "test_crl.py",
    "REVOCATION_UNVERIFIABLE": "test_caveats.py",
    "CERTIFICATE_STANDING_UNVERIFIABLE": "test_caveats.py",
    "NEGATIVE_LEEWAY": "test_clock_skew.py",
    "BAD_MINIMUM_DIGESTS": "test_privacy.py",
    "MINIMUM_DIGESTS_TOO_LOW": "test_privacy.py",
    "REUSED_SALT": "test_privacy.py",
    "WEAK_SALT": "test_privacy.py",
    "OVERSIZE_STATUS_LIST": "test_status_vectors.py",
    "UNUSABLE_PUBLIC_KEY": "test_properties.py",
    "STRUCTURAL_KEY_IN_CLAIM": "test_privacy.py",
    "CLAIM_TOO_DEEP": "test_privacy.py",
    "CONTEXT_NOT_ALLOWED": "test_w3c_verify.py",
    "PROOF_UNSUPPORTED": "test_w3c_verify.py",
    "ISSUER_UNEXPECTED": "test_w3c_verify.py",
    "OFF_SHAPE": "test_w3c_verify.py",
    "DI_SIGNATURE_INVALID": "test_w3c_verify.py",
    "VALIDITY_MALFORMED": "test_w3c_verify.py",
    "VALIDITY_INVERTED": "test_w3c_verify.py",
    "CANONICAL_TOO_DEEP": "test_canon_bound.py",
    "CANONICAL_NOT_JSON": "test_canon_bound.py",
    "CANONICAL_INLINE_CONTEXT": "test_canon_bound.py",
    "CANONICAL_UNPINNED_CONTEXT": "test_context_cache.py",
    "CANONICAL_TOO_LARGE": "test_canon_bound.py",
    "CANONICAL_WORK_EXCEEDED": "test_canon_bound.py",
    "DISALLOWED_ALGORITHM": "test_attacks.py",
    "DISALLOWED_HEADER": "test_attacks.py",
}
"""Where each code is provoked by a real operation, rather than constructed in a registry test."""

_REGISTRY = [
    (name, value) for name, value in vars(errors).items()
    if isinstance(value, ErrorCode)
]

CODE_GRAMMAR = re.compile(r"^[ew]\.[a-z0-9]+(\.[a-z0-9-]+)*\.[frt]$")
"""``<sorter>.<descriptor>[.<sub>].<disposition>``, lower kebab-case, disposition last."""


def test_every_code_in_the_registry_has_a_raise_site():
    """A code nobody raises is a promise this repo never keeps."""
    assert set(RAISED_BY) == {name for name, _ in _REGISTRY}


def test_every_named_raise_site_actually_names_that_code():
    """The map is only worth having if it is checked against the files it names."""
    import pathlib

    here = pathlib.Path(__file__).parent
    for name, filename in sorted(RAISED_BY.items()):
        source = (here / filename).read_text(encoding="utf-8")
        assert f"errors.{name}" in source, (
            f"{filename} is named as the raise site for {name} and does not mention it"
        )


@pytest.mark.parametrize("name,code", _REGISTRY, ids=[name for name, _ in _REGISTRY])
def test_every_code_parses_as_the_grammar(name, code):
    """A code that does not parse is one a caller cannot prefix-match, which is the whole point."""
    assert CODE_GRAMMAR.match(code.code), f"{name} = {code.code!r}"


def test_nothing_here_claims_to_be_retryable():
    """Everything this repo refuses stays refused.

    A signature that does not verify will not verify on a retry, and a certificate outside its
    validity window does not come back inside it. Saying otherwise would invite a caller to loop.
    """
    for name, code in _REGISTRY:
        assert code.code.endswith(".f"), f"{name} = {code.code!r} claims to be retryable"


def test_codes_are_unique():
    """Globally unique across Bakobo starts with being unique here."""
    seen = {}
    for name, code in _REGISTRY:
        assert code.code not in seen, f"{name} and {seen[code.code]} share {code.code!r}"
        seen[code.code] = name


# --- caveats: the same registry discipline for the w. codes ---

REPORTED_BY = {
    "ISSUER_UNBOUND": "test_caveats.py",
    "HOLDER_UNBOUND": "test_caveats.py",
    "REVOCATION_UNCHECKED": "test_caveats.py",
    "CERTIFICATE_STANDING_UNCHECKED": "test_caveats.py",
}
"""Caveats are never raised, so ``RAISED_BY`` cannot hold them. The obligation is the same one."""

_CAVEATS = [
    (name, value) for name, value in vars(caveats).items()
    if isinstance(value, ErrorCode)
]


def test_every_caveat_has_a_report_site():
    """A caveat nobody emits is a promise about a check this repo never actually skips."""
    assert set(REPORTED_BY) == {name for name, _ in _CAVEATS}


@pytest.mark.parametrize("name,code", _CAVEATS, ids=[name for name, _ in _CAVEATS])
def test_every_caveat_parses_as_the_grammar(name, code):
    assert CODE_GRAMMAR.match(code.code), f"{name} = {code.code!r}"


@pytest.mark.parametrize("name,code", _CAVEATS, ids=[name for name, _ in _CAVEATS])
def test_every_caveat_is_a_warning_and_not_an_error(name, code):
    """The sorter is the whole distinction.

    ``dev/standards/error-codes.md`` puts a condition under ``w.`` when its consequences need
    judgment from a human or another system, which is exactly a check we could not run. Minting one
    of these as ``e.`` would say this library had decided something it is in no position to decide.
    """
    assert code.code.startswith("w."), f"{name} = {code.code!r}"


def test_a_caveat_and_its_strict_twin_differ_only_in_the_sorter():
    """Two of the caveats have an ``e.`` counterpart raised when the caller passes ``strict=``.

    Spelling them as one code with two sorters is the standard's own reading: same condition,
    differing only in whether the caller has told us its consequences are clear. A drift between
    the two spellings would quietly turn that into two different conditions.
    """
    pairs = [(caveats.REVOCATION_UNCHECKED, errors.REVOCATION_UNVERIFIABLE),
             (caveats.CERTIFICATE_STANDING_UNCHECKED, errors.CERTIFICATE_STANDING_UNVERIFIABLE)]
    for warning, error in pairs:
        assert warning.code[1:] == error.code[1:], f"{warning.code} vs {error.code}"


def test_no_caveat_shares_a_code_with_an_error():
    """One registry, so the uniqueness rule spans both halves of it."""
    errors_seen = {code.code for _, code in _REGISTRY}
    for name, code in _CAVEATS:
        assert code.code not in errors_seen, f"{name} collides with an error"
