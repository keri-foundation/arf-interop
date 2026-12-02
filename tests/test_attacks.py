"""Every SD-JWT attack Fujie and Suzuki ran, as a named row asserting the code that refuses it.

arXiv:2611.04461 reports that SD-JWT VC rejected every attack the authors tried, and says plainly
why: their own verifier enforced an algorithm allowlist and per-disclosure digest checks. That is a
property of a verifier, not of the format, so the claim that ours has it is worth exactly as much as
a test that would fail if it stopped being true. This file is that test.

Each attack is one row. Where an earlier file already carried the row under another name, it is not
duplicated here; :data:`ELSEWHERE` names it, and a test below holds every name in that map to a test
function that still exists, so a rename elsewhere breaks this file rather than silently dropping an
attack from the catalogue.

Rows for the issuer JWT and the key-binding JWT are separate wherever an attack applies to both,
because the two are checked by different code under different keys (``x5c`` leaf and ``cnf``).

Written against joserfc 1.7.4. The header policy these rows exercise (@0tqp99lf) is checked by this
repo before joserfc sees the token, so a joserfc upgrade should not move any of them.
"""

import base64
import datetime
import hashlib
import hmac
import importlib
import json

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from arf_interop import errors
from arf_interop.disclosures import Disclosure
from arf_interop.verify import MAX_DEPTH, MAX_TOKEN_BYTES, verify_eaa
from tests.test_key_binding import bound_token
from tests.test_verify import _base_claims, _disclosure, _sign_payload

ISSUED = datetime.datetime(2026, 8, 28, 12, 0, 0, tzinfo=datetime.timezone.utc)
SOON = ISSUED + datetime.timedelta(minutes=1)
AUDIENCE, NONCE = "https://rp.test", "n-0S6_WzA2Mj"

DISCLOSURES = (
    Disclosure(salt="0ABnonce01XXXXXXXXXXXXXX", name="age_over_21", value=True),
    Disclosure(salt="0ABnonce02XXXXXXXXXXXXXX", name="as_of", value="2026-07-14"),
)

ELSEWHERE = {
    "disclosure whose digest is absent from the payload":
        "tests.test_verify::test_a_disclosure_that_matches_no_digest_is_refused",
    "digest duplicated in the payload":
        "tests.test_rfc9901_rules::test_a_digest_appearing_twice_is_refused",
    "digest duplicated across levels":
        "tests.test_rfc9901_rules::test_a_digest_repeated_across_levels_is_refused",
    "disclosure sent twice":
        "tests.test_rfc9901_rules::test_the_same_disclosure_sent_twice_is_refused",
    "disclosure named _sd or ...":
        "tests.test_rfc9901_rules::test_a_disclosure_may_not_be_named_sd_or_ellipsis",
    "_sd_alg naming an unregistered or weaker algorithm":
        "tests.test_digest_agility::test_an_algorithm_outside_the_registry_is_still_refused",
    "_sd_alg naming one algorithm while digesting with another":
        "tests.test_digest_agility::test_naming_one_algorithm_and_digesting_with_another_is_refused",
    "issuer JWT presented in the key-binding slot":
        "tests.test_key_binding::test_a_binding_whose_typ_is_wrong_is_refused",
    "status-list JWT presented as a credential":
        "tests.test_hardening::test_a_status_list_token_is_not_accepted_as_a_credential",
    "sd_hash mismatch after a disclosure is dropped":
        "tests.test_key_binding::test_a_presentation_re_cut_with_fewer_disclosures_is_refused",
    "key-binding JWT signed by a key other than cnf":
        "tests.test_key_binding::test_a_key_binding_jwt_signed_by_the_wrong_key_is_refused",
    "token past the size bound":
        "tests.test_verify::test_an_oversized_presentation_is_refused_before_it_is_parsed",
    "nesting far past the depth bound":
        "tests.test_hardening::test_a_deeply_nested_payload_is_refused_rather_than_overflowing",
}
"""Attacks whose row predates this file, by the name it was written under."""


def test_every_row_named_elsewhere_still_exists():
    """The catalogue is only complete if the rows it points at are still there."""
    for attack, where in ELSEWHERE.items():
        module, name = where.split("::")
        assert callable(getattr(importlib.import_module(module), name, None)), (
            f"{attack!r} points at {where}, which no longer exists")


# --- forging by hand, since a well-behaved signer refuses to produce most of these ---

def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _segment(value: dict) -> str:
    return _b64(json.dumps(value, separators=(",", ":")).encode())


def _es256(private: ec.EllipticCurvePrivateKey, signing_input: str) -> str:
    """A raw ES256 signature, so the header can say anything without a library vetting it."""
    r, s = decode_dss_signature(private.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256())))
    return _b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def _hs256(secret: bytes, signing_input: str) -> str:
    return _b64(hmac.new(secret, signing_input.encode(), hashlib.sha256).digest())


def _pem(public) -> bytes:
    return public.public_bytes(serialization.Encoding.PEM,
                               serialization.PublicFormat.SubjectPublicKeyInfo)


def _parts(token: str):
    """The issuer JWT's header as a dict, its payload segment, and everything after the JWT."""
    issuer_jwt, rest = token.split("~", 1)
    head, body, _ = issuer_jwt.split(".")
    return json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4))), body, rest


def _reissue(issuer, token: str, **changes) -> str:
    """The same credential, re-signed by the genuine issuer key under an edited header.

    Signed by the real leaf on purpose. If the verifier refuses the result, the header is the only
    thing that can be the reason.
    """
    header, body, rest = _parts(token)
    header.update(changes)
    signing_input = f"{_segment(header)}.{body}"
    return f"{signing_input}.{_es256(issuer.leaf_key, signing_input)}~{rest}"


def _verify(issuer, token, **extra):
    return verify_eaa(token=token, anchors=[issuer.anchor], now=SOON, **extra)


# --- the issuer JWT: algorithm ---

def test_issuer_jwt_alg_none_is_refused(foreign_issuer, raises_code):
    """**alg: none, with the signature segment empty, which is what RFC 7518 §3.6 says it is.**"""
    header, body, rest = _parts(foreign_issuer.mint(disclosures=DISCLOSURES))
    header["alg"] = "none"
    with raises_code(errors.DISALLOWED_ALGORITHM):
        _verify(foreign_issuer, f"{_segment(header)}.{body}.~{rest}")


def test_issuer_jwt_with_an_empty_signature_segment_is_refused(foreign_issuer, raises_code):
    """The algorithm left alone and the signature simply removed."""
    header, body, rest = _parts(foreign_issuer.mint(disclosures=DISCLOSURES))
    with raises_code(errors.BAD_SIGNATURE):
        _verify(foreign_issuer, f"{_segment(header)}.{body}.~{rest}")


def test_issuer_jwt_es256_swapped_to_hs256_under_the_issuer_public_key_is_refused(
        foreign_issuer, raises_code):
    """**Key confusion.** HMAC keyed with the leaf's public key, which anyone can read from x5c.

    A verifier that let the header choose the algorithm would hand the certificate's key to HMAC
    and find the MAC correct, because the attacker computed it with the same public bytes.
    """
    header, body, rest = _parts(foreign_issuer.mint(disclosures=DISCLOSURES))
    header["alg"] = "HS256"
    signing_input = f"{_segment(header)}.{body}"
    forged = _hs256(_pem(foreign_issuer.leaf_key.public_key()), signing_input)
    with raises_code(errors.DISALLOWED_ALGORITHM):
        _verify(foreign_issuer, f"{signing_input}.{forged}~{rest}")


def test_issuer_jwt_eddsa_is_refused(foreign_issuer, raises_code):
    """Ed25519 is outside ECCG ACM v2.0, so the EU ecosystem never signs an attestation with it."""
    with raises_code(errors.DISALLOWED_ALGORITHM):
        _verify(foreign_issuer, _reissue(foreign_issuer, foreign_issuer.mint(disclosures=()),
                                         alg="EdDSA"))


# --- the issuer JWT: header ---

def test_issuer_jwt_x5c_swapped_for_another_leaf_under_the_same_anchor_is_refused(
        two_leaves, raises_code):
    """The honest issuer's signature, presented under Mallory's chain, which the anchor also signed.

    The chain walks cleanly; it is a real certificate under the trusted CA. Only the signature
    check, under the key of the leaf now in x5c, can refuse it.
    """
    anchor, mallory, honest = two_leaves
    header, body, rest = _parts(honest)
    impostor, _, _ = _parts(mallory)
    header["x5c"], header["x5t#S256"] = impostor["x5c"], impostor["x5t#S256"]
    _, _, signature = honest.split("~")[0].split(".")
    with raises_code(errors.BAD_SIGNATURE):
        verify_eaa(token=f"{_segment(header)}.{body}.{signature}~{rest}", anchors=[anchor],
                   now=SOON)


def test_issuer_jwt_with_an_unregistered_crit_header_is_refused(foreign_issuer, raises_code):
    """RFC 7515 §4.1.11: a recipient that does not understand a crit extension must reject."""
    token = _reissue(foreign_issuer, foreign_issuer.mint(disclosures=()),
                     crit=["urn:example:policy"], **{"urn:example:policy": True})
    with raises_code(errors.DISALLOWED_HEADER):
        _verify(foreign_issuer, token)


def test_issuer_jwt_with_crit_naming_a_registered_header_is_refused(foreign_issuer, raises_code):
    """joserfc 1.7.4 accepts this; RFC 7515 §4.1.11 says crit must not list the spec's own names."""
    token = _reissue(foreign_issuer, foreign_issuer.mint(disclosures=()), crit=["kid"], kid="k1")
    with raises_code(errors.DISALLOWED_HEADER):
        _verify(foreign_issuer, token)


def test_issuer_jwt_asking_for_an_unencoded_payload_is_refused(foreign_issuer, raises_code):
    """RFC 7797's b64:false changes which bytes the signature covers; joserfc 1.7.4 honours it."""
    token = _reissue(foreign_issuer, foreign_issuer.mint(disclosures=()), b64=False, crit=["b64"])
    with raises_code(errors.DISALLOWED_HEADER):
        _verify(foreign_issuer, token)


def test_kb_jwt_presented_as_the_issuer_jwt_is_refused(foreign_issuer, holder_pair, raises_code):
    """**typ substitution.** The holder's own JWT, moved into the issuer's slot."""
    from arf_interop.holder import present

    jwk, _ = holder_pair
    shown = present(token=bound_token(foreign_issuer, jwk), holder_key=jwk, audience=AUDIENCE,
                    nonce=NONCE, issued_at=SOON)
    kb = shown.rsplit("~", 1)[1]
    with raises_code(errors.WRONG_TOKEN_TYPE):
        _verify(foreign_issuer, kb + "~")


def test_issuer_jwt_with_an_injected_jwk_is_refused(foreign_issuer, raises_code):
    """**jwk injection.** Mallory signs with her own key and names it in the header.

    Refused for the header before the signature is looked at. The verifier never takes a key from
    the header, so a jwk there can only be an attempt to have it do so.
    """
    mallory = ec.generate_private_key(ec.SECP256R1())
    header, body, rest = _parts(foreign_issuer.mint(disclosures=DISCLOSURES))
    from joserfc.jwk import ECKey
    header["jwk"] = ECKey.import_key(mallory.public_key()).as_dict()
    signing_input = f"{_segment(header)}.{body}"
    with raises_code(errors.DISALLOWED_HEADER):
        _verify(foreign_issuer, f"{signing_input}.{_es256(mallory, signing_input)}~{rest}")


@pytest.mark.parametrize("name", ["jku", "x5u"])
def test_issuer_jwt_pointing_at_a_remote_key_is_refused(name, foreign_issuer, raises_code):
    """A key URL the verifier would never fetch is still a URL a stranger chose."""
    token = _reissue(foreign_issuer, foreign_issuer.mint(disclosures=()),
                     **{name: "https://mallory.example/key"})
    with raises_code(errors.DISALLOWED_HEADER):
        _verify(foreign_issuer, token)


def test_issuer_jwt_with_an_injected_kid_is_still_judged_by_the_x5c_leaf(foreign_issuer,
                                                                          raises_code):
    """**kid injection.** kid is admitted, because the EU dev issuer sends one, and carries nothing.

    Mallory signs with her own key and names it by kid. The key is still the x5c leaf's.
    """
    mallory = ec.generate_private_key(ec.SECP256R1())
    header, body, rest = _parts(foreign_issuer.mint(disclosures=DISCLOSURES))
    header["kid"] = "mallory-key-1"
    signing_input = f"{_segment(header)}.{body}"
    with raises_code(errors.BAD_SIGNATURE):
        _verify(foreign_issuer, f"{signing_input}.{_es256(mallory, signing_input)}~{rest}")


def test_an_admitted_kid_does_not_stop_a_genuine_credential(foreign_issuer):
    """The other half of the kid row: the genuine issuer sending one verifies as before."""
    token = _reissue(foreign_issuer, foreign_issuer.mint(disclosures=DISCLOSURES), kid="leaf-1")
    assert _verify(foreign_issuer, token).claims["age_over_21"] is True


# --- disclosures ---

def test_a_disclosure_whose_value_was_altered_is_refused(foreign_issuer, raises_code):
    """The salt and name kept and only the value changed: the digest moves, and nothing vouches."""
    token = foreign_issuer.mint(disclosures=DISCLOSURES)
    altered = Disclosure(salt=DISCLOSURES[0].salt, name="age_over_21", value=False).encoded()
    issuer_jwt, _, kept, tail = token.split("~")
    with raises_code(errors.UNVOUCHED_DISCLOSURE):
        _verify(foreign_issuer, "~".join([issuer_jwt, altered, kept, tail]))


# --- the key-binding JWT ---

def _bound(issuer, holder_pair):
    """A bound credential and the claims an honest KB-JWT over it would carry."""
    from arf_interop.holder import sd_hash

    jwk, private = holder_pair
    body = bound_token(issuer, jwk, disclosures=DISCLOSURES).rsplit("~", 1)[0] + "~"
    claims = {"aud": AUDIENCE, "nonce": NONCE, "iat": int(SOON.timestamp()),
              "sd_hash": sd_hash(body)}
    return body, claims, private


def _verify_bound(issuer, token):
    return _verify(issuer, token, audience=AUDIENCE, nonce=NONCE)


def test_kb_jwt_alg_none_is_refused(foreign_issuer, holder_pair, raises_code):
    body, claims, _ = _bound(foreign_issuer, holder_pair)
    kb = f"{_segment({'alg': 'none', 'typ': 'kb+jwt'})}.{_segment(claims)}."
    with raises_code(errors.DISALLOWED_ALGORITHM):
        _verify_bound(foreign_issuer, body + kb)


def test_kb_jwt_with_an_empty_signature_segment_is_refused(foreign_issuer, holder_pair,
                                                           raises_code):
    body, claims, _ = _bound(foreign_issuer, holder_pair)
    kb = f"{_segment({'alg': 'ES256', 'typ': 'kb+jwt'})}.{_segment(claims)}."
    with raises_code(errors.KEY_BINDING_MISMATCH):
        _verify_bound(foreign_issuer, body + kb)


def test_kb_jwt_es256_swapped_to_hs256_under_the_cnf_key_is_refused(foreign_issuer, holder_pair,
                                                                     raises_code):
    """**Key confusion on the holder side.** cnf is in the payload, so its key is public too."""
    body, claims, private = _bound(foreign_issuer, holder_pair)
    signing_input = f"{_segment({'alg': 'HS256', 'typ': 'kb+jwt'})}.{_segment(claims)}"
    kb = f"{signing_input}.{_hs256(_pem(private.public_key()), signing_input)}"
    with raises_code(errors.DISALLOWED_ALGORITHM):
        _verify_bound(foreign_issuer, body + kb)


def test_kb_jwt_with_an_unregistered_crit_header_is_refused(foreign_issuer, holder_pair,
                                                            raises_code):
    body, claims, private = _bound(foreign_issuer, holder_pair)
    header = {"alg": "ES256", "typ": "kb+jwt", "crit": ["urn:example:x"], "urn:example:x": 1}
    signing_input = f"{_segment(header)}.{_segment(claims)}"
    with raises_code(errors.DISALLOWED_HEADER):
        _verify_bound(foreign_issuer, f"{body}{signing_input}.{_es256(private, signing_input)}")


def test_kb_jwt_with_an_injected_jwk_is_refused(foreign_issuer, holder_pair, raises_code):
    """The holder key is the one the issuer put in cnf, never one the presenter names."""
    from joserfc.jwk import ECKey

    body, claims, _ = _bound(foreign_issuer, holder_pair)
    mallory = ec.generate_private_key(ec.SECP256R1())
    header = {"alg": "ES256", "typ": "kb+jwt",
              "jwk": ECKey.import_key(mallory.public_key()).as_dict()}
    signing_input = f"{_segment(header)}.{_segment(claims)}"
    with raises_code(errors.DISALLOWED_HEADER):
        _verify_bound(foreign_issuer, f"{body}{signing_input}.{_es256(mallory, signing_input)}")


def test_an_honest_hand_built_kb_jwt_verifies(foreign_issuer, holder_pair):
    """The control for the rows above: the same construction, with nothing wrong, is accepted."""
    body, claims, private = _bound(foreign_issuer, holder_pair)
    signing_input = f"{_segment({'alg': 'ES256', 'typ': 'kb+jwt'})}.{_segment(claims)}"
    verdict = _verify_bound(foreign_issuer,
                            f"{body}{signing_input}.{_es256(private, signing_input)}")
    assert verdict.holder_bound is True


# --- the bounds, at the bounds ---

def _exactly(issuer, size: int) -> str:
    """A genuine token of exactly ``size`` bytes, padded inside a vouched disclosure.

    Padded in a disclosure rather than in the signed payload, so the row exercises the door with
    the issuer JWT at an ordinary size; the payload's own bound is the row after these two.
    """
    for clear in range(4):
        base = _base_claims(pad="x" * clear)
        probe, digest = _disclosure("0ABsalt", "filler", "")
        fixed = len(_sign_payload(issuer, {**base, "_sd": [digest]}, [probe])) - len(probe)
        wanted = size - fixed
        if wanted % 4 == 1:
            continue  # no byte count base64url-encodes to this length; shift the payload by one
        raw = wanted * 3 // 4  # the bytes whose unpadded base64url is exactly ``wanted`` long
        overhead = len(base64.urlsafe_b64decode(probe + "=" * (-len(probe) % 4)))
        encoded, digest = _disclosure("0ABsalt", "filler", "y" * (raw - overhead))
        token = _sign_payload(issuer, {**base, "_sd": [digest]}, [encoded])
        assert len(token.encode()) == size
        return token
    raise AssertionError(f"no padding reaches exactly {size} bytes")  # pragma: no cover


def test_a_token_exactly_at_the_size_bound_verifies(foreign_issuer):
    verdict = _verify(foreign_issuer, _exactly(foreign_issuer, MAX_TOKEN_BYTES))
    assert len(verdict.claims["filler"]) > MAX_TOKEN_BYTES // 2


def test_a_token_one_byte_past_the_size_bound_is_refused(foreign_issuer, raises_code):
    with raises_code(errors.OVERSIZE_TOKEN):
        _verify(foreign_issuer, _exactly(foreign_issuer, MAX_TOKEN_BYTES + 1))


def test_a_signed_payload_past_joserfcs_default_cap_but_inside_the_door_verifies(foreign_issuer):
    """@0dn2tvtq. The door is the only size bound on the verify path.

    joserfc's stock registry refuses a payload segment over 128000 bytes, and this verifier
    reported that as BAD_SIGNATURE: a size refusal wearing a forgery's code, for a token the door
    had just admitted. A payload of about 150 KB, in a token well under the door, now verifies.
    """
    token = _sign_payload(foreign_issuer, _base_claims(pad="x" * 150_000), [])
    body = token.split("~")[0].split(".")[1]
    assert 128_000 < len(body) and len(token.encode()) < MAX_TOKEN_BYTES
    assert len(_verify(foreign_issuer, token).claims["pad"]) == 150_000


def test_an_oversized_compact_jws_never_reaches_joserfc(foreign_issuer, raises_code, monkeypatch):
    """GHSA for joserfc < 1.7.6: its compact-JWS size guard split and allocated the attacker's
    segments before refusing them. That alert is harmless on this path only if our door runs first,
    so this pins that it does: joserfc is replaced with something that fails the test if called,
    and the oversized token, its bulk in the issuer JWT's own segments, is still refused by code.
    """
    from arf_interop import verify

    def reached(*_, **__):  # pragma: no cover - reaching it is the failure
        raise AssertionError("joserfc saw a token the door should have refused")

    monkeypatch.setattr(verify.jws, "deserialize_compact", reached)
    monkeypatch.setattr(verify.jws, "extract_compact", reached)
    issuer_jwt = ".".join(["A" * (MAX_TOKEN_BYTES // 2)] * 3)
    with raises_code(errors.OVERSIZE_TOKEN):
        _verify(foreign_issuer, f"{issuer_jwt}~")


def _nested(levels: int) -> dict:
    """``levels`` objects inside one another under the claim ``n``, innermost empty."""
    node: dict = {}
    for _ in range(levels):
        node = {"n": node}
    return node["n"]


def test_nesting_exactly_at_the_depth_bound_verifies(foreign_issuer):
    """The payload is depth 0, so its claim ``n`` sits at 1 and the innermost object at MAX_DEPTH."""
    token = _sign_payload(foreign_issuer, _base_claims(n=_nested(MAX_DEPTH)), [])
    assert "n" in _verify(foreign_issuer, token).claims


def test_nesting_one_level_past_the_depth_bound_is_refused(foreign_issuer, raises_code):
    token = _sign_payload(foreign_issuer, _base_claims(n=_nested(MAX_DEPTH + 1)), [])
    with raises_code(errors.TOO_DEEP):
        _verify(foreign_issuer, token)


# --- the policy is one policy, in both directions ---

def test_the_mint_refuses_a_header_its_own_verifier_would_refuse(foreign_issuer, raises_code):
    """A mint configured apart from its verifier is how it starts emitting what nobody accepts."""
    from arf_interop.mint import sign_sd_jwt
    from joserfc.jwk import ECKey

    key = ECKey.import_key(foreign_issuer.leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    with raises_code(errors.DISALLOWED_HEADER):
        sign_sd_jwt(disclosures=(), claims=_base_claims(), key=key,
                    header={"jwk": key.as_dict(private=False)})


def test_the_mint_refuses_an_algorithm_its_own_verifier_would_refuse(foreign_issuer, raises_code):
    from arf_interop.mint import sign_sd_jwt
    from joserfc.jwk import ECKey

    key = ECKey.import_key(foreign_issuer.leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    with raises_code(errors.DISALLOWED_ALGORITHM):
        sign_sd_jwt(disclosures=(), claims=_base_claims(), key=key, header={"alg": "HS256"})


def test_the_shared_registry_admits_exactly_the_allowed_headers():
    """joserfc's own check is the backstop behind ours, so it is configured from the same list."""
    from arf_interop.registry import HEADERS, registry

    assert set(registry().header_registry) == set(HEADERS)


def test_a_status_list_whose_thumbprint_contradicts_its_chain_is_refused(foreign_issuer,
                                                                        raises_code):
    """x5t#S256 is admitted on every JWT, so every reader that admits it has to compare it.

    The credential path always did. The status-list reader did not, until codex's hostile pass on
    this change signed a list under a genuine chain with the anchor's thumbprint and had it read as VALID.
    """
    from joserfc import jws
    from joserfc.jwk import ECKey

    from arf_interop.certs import x5c_values, x5t_s256
    from arf_interop.registry import registry
    from arf_interop.status import read_status_list

    key = ECKey.import_key(foreign_issuer.leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    token = jws.serialize_compact(
        {"alg": "ES256", "typ": "statuslist+jwt",
         "x5c": x5c_values([foreign_issuer.leaf, foreign_issuer.anchor]),
         "x5t#S256": x5t_s256(foreign_issuer.anchor)},
        json.dumps({"sub": "https://example.test/list/1",
                    "status_list": {"bits": 1, "lst": "eNoDAAAAAAE"}}).encode(),
        key, registry=registry())
    with raises_code(errors.THUMBPRINT_MISMATCH):
        read_status_list(token=token.encode(), anchors=[foreign_issuer.anchor], now=SOON)
