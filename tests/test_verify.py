"""Verifying an SD-JWT VC we did not mint (plan M5).

The inbound direction. Everything before this produced tokens; this consumes one, from an issuer
whose only introduction is the certificate chain in its own header.

Trust anchors are injected rather than fetched. That is how every mdoc and VC library does it, and
it is also the honest split here: *using* an anchor is this module's job, and *sourcing* one from
an EU trusted list is a separate problem with a separate shape. TS 119 612 lists now carry only
QEAA providers; everything else moved to a TS 119 602 List of Trusted Entities that no Python
library parses.

Revocation is checked only when the caller passes a status_resolver or crl_resolver; those paths
are tested in tests/test_status.py and tests/test_crl.py; their known gaps are in KNOWN-ISSUES.md.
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
    Disclosure(salt="0ABnonce01XXXXXXXXXXXXXX", name="age_over_21", value=True),
    Disclosure(salt="0ABnonce02XXXXXXXXXXXXXX", name="as_of", value="2026-07-14"),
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
    forged = Disclosure(salt="0ABforgedXXXXXXXXXXXXXXX", name="age_over_65", value=True)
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


def test_a_trailing_element_that_is_not_a_key_binding_jwt_is_refused(foreign_issuer,
                                                                    raises_code):
    """Anything in the key-binding slot has to be one.

    Key binding used to be refused wholesale here; it is implemented now (`this.i` @ufxlk2), so
    what this guards is the slot rather than the feature -- junk after the last disclosure is not
    quietly treated as absent.
    """
    token = foreign_issuer.mint(disclosures=DISCLOSURES) + "eyJhbGciOiJFUzI1NiJ9.e30.sig"
    with raises_code(errors.KEY_BINDING_MISMATCH):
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
        json.dumps({"alg": "ES256", "typ": "dc+sd-jwt",
                    "x5c": ["bm90LWEtY2VydA=="]}).encode()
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
    token = foreign_issuer.mint(disclosures=DISCLOSURES, digest_alg="sha-1")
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


# --- review findings, 2026-08-28 ---

def test_a_non_ca_certificate_cannot_act_as_an_issuer(forger, raises_code):
    """SEC-F1. **Issuer impersonation, and the worst thing the panel found.**

    Signature-checking each link is not enough. Anyone holding an ordinary end-entity certificate
    under a trusted anchor -- any relying party's own cert, say -- can sign a new certificate with
    that key, name themselves whatever issuer they like, and present the lot as a chain. Every link
    verifies, because every link really was signed by the one above it. What makes it a forgery is
    that a leaf was never entitled to certify anything, which is precisely what BasicConstraints
    says and what this had never read.
    """
    token, anchor = forger
    with raises_code(errors.NOT_A_CA):
        verify_eaa(token=token, anchors=[anchor], now=SOON)


def test_a_disclosure_is_digested_as_received_not_as_we_would_have_written_it(foreign_issuer):
    """TST-F1. RFC 9901 hashes the base64url string on the wire, not our idea of it.

    Two issuers can serialize the same [salt, name, value] array differently -- ``["a","b",1]`` and
    ``["a", "b", 1]`` are both valid JSON -- and each hashes whatever it actually emitted. Decoding
    a disclosure and re-encoding it before digesting silently assumes every issuer writes JSON the
    way we do, so a compliant issuer using compact separators has every disclosure rejected as
    unvouched.

    This passed the oracle rows only because the IETF reference implementation happens to use the
    spaced form. That is a coincidence, not a proof.
    """
    import base64
    import hashlib
    import json

    from arf_interop.mint import assemble, serialize
    from joserfc import jws
    from joserfc.jwk import ECKey
    from cryptography.hazmat.primitives import serialization as crypto_serialization

    from arf_interop.certs import x5c_values, x5t_s256

    # An issuer that writes compact JSON, which is the commoner choice.
    compact = json.dumps(["0ABsalt", "age_over_21", True], separators=(",", ":"))
    encoded = base64.urlsafe_b64encode(compact.encode()).rstrip(b"=").decode()
    digest = base64.urlsafe_b64encode(
        hashlib.sha256(encoded.encode()).digest()
    ).rstrip(b"=").decode()

    payload = {
        "vct": "urn:example:age", "iss": "https://issuer.test",
        "iat": int(ISSUED.timestamp()), "exp": int(ISSUED.timestamp()) + 3600,
        "_sd": [digest], "_sd_alg": "sha-256",
    }
    key = ECKey.import_key(foreign_issuer.leaf_key.private_bytes(
        crypto_serialization.Encoding.PEM, crypto_serialization.PrivateFormat.PKCS8,
        crypto_serialization.NoEncryption()))
    from arf_interop.registry import registry
    signed = jws.serialize_compact(
        {"alg": "ES256", "typ": "dc+sd-jwt",
         "x5c": x5c_values([foreign_issuer.leaf, foreign_issuer.anchor]),
         "x5t#S256": x5t_s256(foreign_issuer.leaf)},
        json.dumps(payload, separators=(",", ":")).encode(), key, registry=registry())
    token = f"{signed}~{encoded}~"

    verdict = verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON)
    assert verdict.claims["age_over_21"] is True


def test_a_verdict_says_whether_holder_binding_was_checked(foreign_issuer):
    """SEC-F2. ``cnf`` is minted and never enforced, so the verdict has to say so.

    A relying party reading ``cnf`` off the claims could reasonably assume the token was bound to
    a holder who proved possession. Nothing here checked that, and a bearer presentation of a
    cnf-bearing token verifies for anybody within its lifetime. Saying nothing lets the caller
    make an assumption this code has not earned.
    """
    token = foreign_issuer.mint(disclosures=DISCLOSURES)
    verdict = verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON)
    assert verdict.holder_bound is False


def test_two_anchors_sharing_a_subject_name_are_refused(foreign_issuer, other_issuer, raises_code):
    """SEC-F3. Keying anchors by subject DN silently drops one of a colliding pair.

    A DN is not unique -- two authorities can pick the same common name -- and quietly trusting
    whichever was passed last means a caller who supplied two anchors is relying on one they
    cannot identify. Refusing is honest; picking is not.
    """
    from tests.conftest import _certify
    from cryptography.hazmat.primitives.asymmetric import ec

    # A different authority that happens to have chosen the same common name.
    twin_key = ec.generate_private_key(ec.SECP256R1())
    twin = _certify(subject_key=twin_key, subject_name="Example EU CA",
                    issuer_key=twin_key, issuer_name="Example EU CA", ca=True)
    assert twin.subject == foreign_issuer.anchor.subject
    assert twin != foreign_issuer.anchor

    token = foreign_issuer.mint(disclosures=())
    with raises_code(errors.AMBIGUOUS_ANCHOR):
        verify_eaa(token=token, anchors=[foreign_issuer.anchor, twin], now=SOON)


def test_a_certificate_with_no_basic_constraints_cannot_certify(foreign_issuer, raises_code):
    """An unasserted CA is not one. BasicConstraints is optional in X.509 and its absence is a no.

    Treating "said nothing" as "is a CA" would leave the same forgery open through a certificate
    profile that simply omits the extension.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from arf_interop.verify import _demand_may_certify
    from tests.conftest import NOT_AFTER, NOT_BEFORE

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Silent CA")])
    bare = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER)
            .sign(key, hashes.SHA256()))

    with raises_code(errors.NOT_A_CA):
        _demand_may_certify(bare, signed=foreign_issuer.leaf)


def test_a_ca_without_key_cert_sign_cannot_certify(foreign_issuer, raises_code):
    """A CA whose keyUsage omits keyCertSign is telling you not to use it for this.

    keyUsage is optional, so its absence is not a refusal -- but present-and-withholding is.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from arf_interop.verify import _demand_may_certify
    from tests.conftest import NOT_AFTER, NOT_BEFORE

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Restricted CA")])
    restricted = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                  .public_key(key.public_key()).serial_number(x509.random_serial_number())
                  .not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER)
                  .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                  .add_extension(x509.KeyUsage(
                      digital_signature=True, content_commitment=False, key_encipherment=False,
                      data_encipherment=False, key_agreement=False, key_cert_sign=False,
                      crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
                  .sign(key, hashes.SHA256()))

    with raises_code(errors.NOT_A_CA):
        _demand_may_certify(restricted, signed=foreign_issuer.leaf)


def test_a_ca_that_declares_key_cert_sign_may_certify(foreign_issuer):
    """The permitting side of the keyUsage check, so the refusal above is discrimination.

    A real EU CA states keyUsage and includes keyCertSign. Without this row the check would pass
    its tests while rejecting every properly-profiled authority, and nothing would say so.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from arf_interop.verify import _demand_may_certify
    from tests.conftest import NOT_AFTER, NOT_BEFORE

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Properly Profiled CA")])
    proper = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
              .public_key(key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER)
              .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
              .add_extension(x509.KeyUsage(
                  digital_signature=False, content_commitment=False, key_encipherment=False,
                  data_encipherment=False, key_agreement=False, key_cert_sign=True,
                  crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
              .sign(key, hashes.SHA256()))

    _demand_may_certify(proper, signed=foreign_issuer.leaf)  # no refusal is the assertion


# --- recursive and array disclosures (RFC 9901), found by the real EU vector ---

def _sign_payload(issuer, payload, disclosures, typ="dc+sd-jwt"):
    """Sign an arbitrary payload as this issuer, so a shape can be tested that no minter emits."""
    import json

    from joserfc import jws
    from joserfc.jwk import ECKey
    from cryptography.hazmat.primitives import serialization

    from arf_interop.certs import x5c_values, x5t_s256
    from arf_interop.registry import registry

    key = ECKey.import_key(issuer.leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    signed = jws.serialize_compact(
        {"alg": "ES256", "typ": typ,
         "x5c": x5c_values([issuer.leaf, issuer.anchor]),
         "x5t#S256": x5t_s256(issuer.leaf)},
        json.dumps(payload, separators=(",", ":")).encode(), key, registry=registry())
    return "~".join([signed, *disclosures, ""])


def _disclosure(*parts):
    import base64
    import hashlib
    import json

    encoded = base64.urlsafe_b64encode(
        json.dumps(list(parts), separators=(",", ":")).encode()).rstrip(b"=").decode()
    digest = base64.urlsafe_b64encode(
        hashlib.sha256(encoded.encode()).digest()).rstrip(b"=").decode()
    return encoded, digest


def _base_claims(**extra):
    return {"vct": "urn:example:age", "iss": "https://issuer.test",
            "iat": int(ISSUED.timestamp()), "exp": int(ISSUED.timestamp()) + 3600,
            "_sd_alg": "sha-256", **extra}


def test_a_withheld_array_element_resolves_to_nothing(foreign_issuer):
    """``{"...": digest}`` with no matching disclosure is an element the holder did not reveal.

    The array keeps its other members and simply loses that one, which is what selective
    disclosure over a list means.
    """
    shown, shown_digest = _disclosure("0ABsalt1", "visible")
    payload = _base_claims(nationalities=["FC", {"...": shown_digest},
                                          {"...": "AAAAnosuchdisclosureAAAAAAAAAAAAAAAAAAAAAAA"}])
    token = _sign_payload(foreign_issuer, payload, [shown])

    verdict = verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON)
    assert verdict.claims["nationalities"] == ["FC", "visible"]


def test_a_disclosure_that_is_not_a_two_or_three_element_array_is_refused(
        foreign_issuer, raises_code):
    """RFC 9901 defines exactly two shapes. Anything else is not a disclosure."""
    encoded, digest = _disclosure("0ABsalt", "name", "value", "surplus")
    token = _sign_payload(foreign_issuer, _base_claims(_sd=[digest]), [encoded])

    with raises_code(errors.MALFORMED_DISCLOSURE):
        verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON)


def test_an_object_digest_naming_an_array_element_disclosure_is_refused(
        foreign_issuer, raises_code):
    """A digest in ``_sd`` promises a named claim; a two-element disclosure has no name.

    Accepting the mismatch would mean guessing what the claim was called.
    """
    encoded, digest = _disclosure("0ABsalt", "a bare value")
    token = _sign_payload(foreign_issuer, _base_claims(_sd=[digest]), [encoded])

    with raises_code(errors.MALFORMED_DISCLOSURE):
        verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON)


def test_an_array_marker_naming_a_named_disclosure_is_refused(foreign_issuer, raises_code):
    """And the mirror of it: an array slot has no name to give a three-element disclosure."""
    encoded, digest = _disclosure("0ABsalt", "name", "value")
    payload = _base_claims(nationalities=[{"...": digest}])
    token = _sign_payload(foreign_issuer, payload, [encoded])

    with raises_code(errors.MALFORMED_DISCLOSURE):
        verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON)


def test_a_withheld_claim_is_simply_absent(foreign_issuer):
    """**The ordinary case of selective disclosure, and it had no row until now.**

    A digest in ``_sd`` with no accompanying disclosure is a claim the holder chose not to reveal.
    It is not an error and not a forgery: the issuer signed a commitment to a value nobody is being
    shown. The claim is absent from the result, and everything the holder did reveal comes through
    beside it.

    This is what a real presentation looks like -- an issuer signs eight claims, a holder forwards
    two -- so a verifier that mishandled it would fail on nearly every credential it ever saw.
    """
    shown, shown_digest = _disclosure("0ABsalt1", "age_over_21", True)
    _, withheld_digest = _disclosure("0ABsalt2", "date_of_birth", "1980-01-01")

    payload = _base_claims(_sd=sorted([shown_digest, withheld_digest]))
    token = _sign_payload(foreign_issuer, payload, [shown])

    verdict = verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON)
    assert verdict.claims["age_over_21"] is True
    assert "date_of_birth" not in verdict.claims
