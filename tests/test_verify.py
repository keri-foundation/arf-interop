"""Verifying an SD-JWT VC we did not mint (plan M5).

The inbound direction. Everything before this produced tokens; this consumes one, from an issuer
whose only introduction is the certificate chain in its own header.

Trust anchors are injected rather than fetched. That is how every mdoc and VC library does it, and
it is also the honest split here: *using* an anchor is this module's job, and *sourcing* one from
an EU trusted list is a separate problem with a separate shape. TS 119 612 lists now carry only
QEAA providers; everything else moved to a TS 119 602 List of Trusted Entities that no Python
library parses (`bakobo/interop` tick 4c56).

What this does not do is check revocation. Named in the module rather than left to be discovered.
"""

import datetime

import pytest

from arf_interop.disclosures import Disclosure
from arf_interop import errors
from arf_interop.verify import verify_eaa

ISSUED = datetime.datetime(2026, 8, 28, 12, 0, 0, tzinfo=datetime.timezone.utc)
SOON = ISSUED + datetime.timedelta(minutes=1)
LATER = ISSUED + datetime.timedelta(hours=2)

DISCLOSURES = (
    Disclosure(salt="0ABnonce01", name="age_over_21", value=True),
    Disclosure(salt="0ABnonce02", name="as_of", value="2026-07-14"),
)


# --- M5-1: the happy path ---

def test_a_well_formed_token_verifies_and_resolves_its_disclosures(foreign_issuer):
    """The disclosed claims come back alongside the ones that travelled in the clear."""
    token = foreign_issuer.mint(disclosures=DISCLOSURES)
    verdict = verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON)

    assert verdict.claims["vct"] == "urn:example:age"
    assert verdict.claims["age_over_21"] is True
    assert verdict.claims["as_of"] == "2026-07-14"
    assert verdict.issuer == "https://issuer.test"


def test_the_sd_array_is_not_left_in_the_resolved_claims(foreign_issuer):
    """``_sd`` is bookkeeping. Leaving it in invites a caller to treat a digest as a claim."""
    token = foreign_issuer.mint(disclosures=DISCLOSURES)
    verdict = verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON)
    assert "_sd" not in verdict.claims
    assert "_sd_alg" not in verdict.claims


def test_the_signing_certificate_is_reported(foreign_issuer):
    """A caller often needs the certificate itself -- to read a qcStatement, or to log what it trusted."""
    token = foreign_issuer.mint(disclosures=())
    verdict = verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON)
    assert verdict.certificate.subject == foreign_issuer.leaf.subject


# --- M5-2: the refusals, each by name ---

def test_a_tampered_payload_is_refused(foreign_issuer, raises_code):
    token = foreign_issuer.mint(disclosures=DISCLOSURES)
    head, body, rest = token.split(".", 2)
    tampered = f"{head}.{body[:-4]}AAAA.{rest}"
    with raises_code(errors.BAD_SIGNATURE):
        verify_eaa(token=tampered, anchors=[foreign_issuer.anchor], now=SOON)


def test_a_token_from_an_untrusted_chain_is_refused(foreign_issuer, other_issuer, raises_code):
    """The certificate is well-formed and the signature is good. Nobody vouches for the issuer."""
    token = other_issuer.mint(disclosures=())
    with raises_code(errors.NO_ANCHOR):
        verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON)


def test_an_expired_token_is_refused(foreign_issuer, raises_code):
    """``exp`` is the derivative's whole revocation posture, so ignoring it would undo the doctrine."""
    token = foreign_issuer.mint(disclosures=())
    with raises_code(errors.EXPIRED):
        verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=LATER)


def test_a_token_used_before_it_was_issued_is_refused(foreign_issuer, raises_code):
    """A clock disagreement is worth naming rather than tolerating silently."""
    token = foreign_issuer.mint(disclosures=())
    before = ISSUED - datetime.timedelta(hours=1)
    with raises_code(errors.PREMATURE):
        verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=before)


def test_a_disclosure_that_matches_no_digest_is_refused(foreign_issuer, raises_code):
    """**The row that makes selective disclosure mean anything.**

    Anyone can append a disclosure to a token; the ``~`` separator is not signed. What stops that
    from being a forgery is that every disclosure has to match a digest inside the signed payload.
    A verifier that resolved disclosures without checking them would accept invented claims.
    """
    token = foreign_issuer.mint(disclosures=DISCLOSURES)
    forged = Disclosure(salt="0ABforged", name="age_over_65", value=True)
    tampered = token[: token.rindex("~")] + "~" + forged.encoded() + "~"

    with raises_code(errors.UNVOUCHED_DISCLOSURE):
        verify_eaa(token=tampered, anchors=[foreign_issuer.anchor], now=SOON)


def test_a_token_with_an_expired_certificate_is_refused(expired_issuer, raises_code):
    """A signature that verifies under a certificate nobody should still be using."""
    token = expired_issuer.mint(disclosures=())
    with raises_code(errors.LAPSED_CERTIFICATE):
        verify_eaa(token=token, anchors=[expired_issuer.anchor], now=SOON)


def test_a_token_with_no_chain_in_the_header_is_refused(foreign_issuer, raises_code):
    """Without x5c there is nothing to check the signature against, and guessing is not an option."""
    token = foreign_issuer.mint(disclosures=(), omit_chain=True)
    with raises_code(errors.NO_CHAIN):
        verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON)


def test_a_thumbprint_that_disagrees_with_the_chain_is_refused(foreign_issuer, raises_code):
    """``x5t#S256`` is redundant with ``x5c`` until they disagree, and then it is a signal."""
    token = foreign_issuer.mint(disclosures=(), wrong_thumbprint=True)
    with raises_code(errors.THUMBPRINT_MISMATCH):
        verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON)


# --- M5-3: the round trip ---

def test_a_token_this_repo_minted_verifies_through_this_repos_verifier(bakobo_issuer):
    """Outbound and inbound meet.

    Weaker evidence than the oracle rows -- both halves are ours, so a shared misreading of
    RFC 9901 would hide in both, which is the trap heti's tick 7252 records. It earns its place
    by covering the seam the oracle cannot: our x5c, our chain validation, our temporal checks.
    """
    token = bakobo_issuer.mint(disclosures=DISCLOSURES)
    verdict = verify_eaa(token=token, anchors=[bakobo_issuer.anchor], now=SOON)
    assert verdict.claims["age_over_21"] is True


# --- M5-4: the malformed cases, which arrive from strangers and cannot be assumed away ---

def test_a_token_with_no_separator_is_refused(foreign_issuer, raises_code):
    """A bare JWS is not an SD-JWT, and treating it as one would silently skip disclosure checking."""
    token = foreign_issuer.mint(disclosures=())
    with raises_code(errors.MALFORMED_FRAMING):
        verify_eaa(token=token.split("~")[0], anchors=[foreign_issuer.anchor], now=SOON)


def test_a_presentation_with_a_key_binding_jwt_is_refused_rather_than_ignored(foreign_issuer, raises_code):
    """Key binding is unimplemented, and the honest response is to refuse rather than skip it.

    Ignoring a trailing KB-JWT would accept a presentation whose holder proof was never checked,
    which is worse than not supporting the flow at all.
    """
    token = foreign_issuer.mint(disclosures=DISCLOSURES) + "eyJhbGciOiJFUzI1NiJ9.e30.sig"
    with raises_code(errors.KEY_BINDING_DEFERRED):
        verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON)


def test_an_unparseable_header_is_refused(foreign_issuer, raises_code):
    token = foreign_issuer.mint(disclosures=())
    body = token.split("~", 1)[1]
    with raises_code(errors.MALFORMED_HEADER):
        verify_eaa(token=f"bm90LWpzb24.e30.sig~{body}", anchors=[foreign_issuer.anchor], now=SOON)


def test_an_x5c_entry_that_is_not_a_certificate_is_refused(foreign_issuer, raises_code):
    import json
    from base64 import urlsafe_b64encode

    token = foreign_issuer.mint(disclosures=())
    head = urlsafe_b64encode(
        json.dumps({"alg": "ES256", "x5c": ["bm90LWEtY2VydA=="]}).encode()
    ).rstrip(b"=").decode()
    rest = token.split(".", 1)[1]
    with raises_code(errors.MALFORMED_CHAIN):
        verify_eaa(token=f"{head}.{rest}", anchors=[foreign_issuer.anchor], now=SOON)


def test_a_chain_whose_link_is_forged_is_refused(foreign_issuer, other_issuer, raises_code):
    """A leaf claiming an issuer that did not sign it.

    The names line up and the certificates are well-formed; only the signature says otherwise,
    which is the whole reason each link is checked rather than trusted by name.
    """
    from arf_interop.verify import _check_issued_by

    with raises_code(errors.BROKEN_CHAIN):
        _check_issued_by(foreign_issuer.leaf, other_issuer.anchor)


def test_an_rsa_issuer_can_sign_a_chain(rsa_issuer):
    """EU issuers are not all on elliptic curves, and an RSA link has a different verify call."""
    token = rsa_issuer.mint(disclosures=DISCLOSURES)
    verdict = verify_eaa(token=token, anchors=[rsa_issuer.anchor], now=SOON)
    assert verdict.claims["age_over_21"] is True


def test_an_ed25519_issuer_can_sign_a_chain(ed25519_issuer):
    """Not usable for the attestation signature under OIA_03, and perfectly legal above it.

    The ECCG constraint is on the algorithms used to issue, present and verify attestations. A CA
    higher up the chain is a different question, and refusing one here would reject tokens the
    rules permit.
    """
    token = ed25519_issuer.mint(disclosures=DISCLOSURES)
    verdict = verify_eaa(token=token, anchors=[ed25519_issuer.anchor], now=SOON)
    assert verdict.claims["age_over_21"] is True


def test_an_unknown_digest_algorithm_is_refused(foreign_issuer, raises_code):
    """``_sd_alg`` is the issuer telling us how to recompute. An unknown one cannot be guessed at."""
    token = foreign_issuer.mint(disclosures=DISCLOSURES, digest_alg="sha3-256")
    with raises_code(errors.UNKNOWN_DIGEST):
        verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON)


def test_a_disclosure_that_is_not_a_json_array_is_refused(foreign_issuer, raises_code):
    token = foreign_issuer.mint(disclosures=DISCLOSURES)
    tampered = token[: token.rindex("~")] + "~bm90LWpzb24~"
    with raises_code(errors.MALFORMED_DISCLOSURE):
        verify_eaa(token=tampered, anchors=[foreign_issuer.anchor], now=SOON)


def test_an_oversized_presentation_is_refused_before_it_is_parsed(foreign_issuer, raises_code):
    """The door. Size, then shape, then meaning.

    A presentation arrives from a stranger, so nothing about it is trusted until its size has been
    checked -- including the parse. Without this, a hostile input decides how much memory the
    process allocates before a single check has run.
    """
    from arf_interop.verify import MAX_TOKEN_BYTES

    token = foreign_issuer.mint(disclosures=()) + "A" * MAX_TOKEN_BYTES
    with raises_code(errors.OVERSIZE_TOKEN):
        verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON)
