"""Assembling disclosures into a signed SD-JWT.

Two steps kept apart: ``assemble`` builds the payload and touches no keys, and ``sign_sd_jwt``
signs it. The split is so the payload can be inspected and tested without a signature getting in
the way, and so a caller who wants to sign some other way still gets the RFC 9901 bookkeeping.
"""

from __future__ import annotations

import hashlib
import secrets
from base64 import urlsafe_b64encode

from joserfc import jws

from . import errors
from .disclosures import Disclosure
from .registry import demand_admissible, registry

DIGEST_ALG = "sha-256"
"""The only hash we emit. RFC 9901 allows others; a verifier reads ``_sd_alg`` to know which."""

TYP = "dc+sd-jwt"
"""draft-ietf-oauth-sd-jwt-vc-18's media type.

Not ``vc+sd-jwt``, which IANA now records against the W3C Verifiable Credentials WG. Emitting
that would claim someone else's registration. A verifier should accept both on ingest, because
issuers in the field predate the rename.
"""

SEPARATOR = "~"

_RESERVED = ("_sd", "_sd_alg")

STRUCTURAL_KEYS = ("_sd", "_sd_alg", "...")
"""Keys RFC 9901 reserves for its own bookkeeping, at every depth rather than only at the top.

``_sd`` and ``_sd_alg`` are stripped by a verifier wherever they appear, and ``...`` marks a
withheld array element — §4.2.4.2 says the placeholder object "MUST NOT" carry any other key, so an
object with ``...`` beside real data is malformed rather than data, and the verifier refuses it
(``MALFORMED_ARRAY_MARKER``).

Which means a claim value containing any of these three is a credential we can mint and cannot
verify. Refusing at the mint puts the failure in front of the party who can fix it, rather than
leaving a holder to discover it at a relying party. Found by the mutation property in
``tests/test_properties.py``, which generated ``[{"0": None, "...": None}]`` as an ordinary claim
value and produced a token our own verifier rejected.
"""

MAX_CLAIM_DEPTH = 64
"""How deep a claim value may nest, matching the verifier's own bound."""

MIN_SALT_CHARS = 22
"""The shortest salt this mint will put on the wire: 22 base64url characters, 128 bits' worth.

RFC 9901 §9.3 makes the salt load-bearing for the whole construction — it is what stops a verifier
enumerating a small value space against a digest, so a weak salt on ``age_over_21`` means a boolean
anybody can brute-force — and recommends at least 128 bits of randomness.

**This is a length floor and not an entropy check, and the difference matters.** Twenty-two
characters of ``a`` would pass. Nothing here can measure randomness; what it catches is the salt
that is obviously too short or missing, which is the mistake that actually happens. The salts we
emit are not ours to begin with: they are the ``u`` nonces of the ACDC blocks we derive from, so
this is a check on evidence somebody else produced rather than on our own generator. A CESR ``0A``
nonce is 24 characters and clears it comfortably.
"""

DECOY_SALT_BYTES = 32
"""How much entropy goes into a decoy. RFC 9901 §4.2.5 recommends hashing a random number."""


def decoy_digest() -> str:
    """A digest with no disclosure behind it, indistinguishable from one that has.

    Hashed over 256 bits from ``secrets`` rather than being random bytes directly. The two are
    equally opaque to a verifier, and hashing is what §4.2.5 recommends — it also means a decoy
    cannot accidentally be a *valid* digest for anything, which random bytes of the right length
    could be in principle.
    """
    return urlsafe_b64encode(
        hashlib.sha256(secrets.token_bytes(DECOY_SALT_BYTES)).digest()
    ).rstrip(b"=").decode("ascii")


def assemble(*, disclosures, claims: dict, minimum_digests: int | None = None) -> dict:
    """Build the SD-JWT payload: digests into ``_sd``, everything else in the clear.

    ``disclosures`` are the selectively disclosable claims; ``claims`` are the ones a verifier
    reads without being given anything, like ``vct`` and ``exp``.

    With no disclosures, neither ``_sd`` nor ``_sd_alg`` appears. An empty array would advertise
    selective disclosure that was never performed, and send a verifier looking for disclosures
    that do not exist.

    ``minimum_digests`` pads ``_sd`` with decoys up to that count. **A floor, not a sprinkling**,
    and the difference is the whole privacy argument: random padding makes the count noisy, while a
    floor makes credentials of different shapes produce *identical* counts, so there is nothing to
    learn from counting rather than merely something harder. RFC 9901 §10.4 asks for exactly this
    case — a claim present only when a condition holds, where its absence is the disclosure.

    Off by default. Decoys cost bytes in every token forever, and this is a privacy control the
    issuer has to choose against a known side channel rather than a default that quietly inflates
    everything.
    """
    for reserved in _RESERVED:
        if reserved in claims:
            raise errors.RESERVED_CLAIM(claim=reserved)

    _demand_usable_salts(disclosures)
    for item in disclosures:
        _demand_no_structural_keys(item.value, where=item.name)
    for name, value in claims.items():
        _demand_no_structural_keys(value, where=name)

    if minimum_digests is not None:
        if isinstance(minimum_digests, bool) or not isinstance(minimum_digests, int):
            raise errors.BAD_MINIMUM_DIGESTS(value=minimum_digests)
        if minimum_digests < 0:
            raise errors.BAD_MINIMUM_DIGESTS(value=minimum_digests)
        if 0 < minimum_digests < len(disclosures):
            # Silently emitting more would give a caller a credential that leaks the count they
            # asked to hide, and they would have no way to notice. Zero is exempt because it means
            # "no floor" rather than "a floor of nothing", and refusing it would make the
            # off-switch an error.
            raise errors.MINIMUM_DIGESTS_TOO_LOW(
                wanted=minimum_digests, present=len(disclosures))

    payload = dict(claims)
    if disclosures or minimum_digests:
        # Sorted, because the order the ACDC listed its blocks in is itself information: a
        # verifier holding one disclosure could locate the others by position against a schema it
        # already knows. RFC 9901 requires the original order be hidden and sorting is the
        # cheapest way to do it.
        entries = [item.digest() for item in disclosures]
        entries += [decoy_digest() for _ in range(max((minimum_digests or 0) - len(entries), 0))]
        payload["_sd"] = sorted(entries)
        payload["_sd_alg"] = DIGEST_ALG
    return payload


def _demand_no_structural_keys(value, *, where: str, depth: int = 0) -> None:
    """Refuse a claim value carrying a key RFC 9901 reserves for its own bookkeeping.

    Recursive, because the verifier strips ``_sd`` and refuses a stray ``...`` at every depth, so a
    check that only looked at the top level would let through exactly the values that break.

    The depth bound mirrors the verifier's: an issuer handing us a claim value nested tens of
    thousands deep is not a case worth supporting, and recursing into it would exhaust the stack
    here instead of there.
    """
    if depth > MAX_CLAIM_DEPTH:
        raise errors.CLAIM_TOO_DEEP(claim=where, bound=MAX_CLAIM_DEPTH)
    if isinstance(value, dict):
        for key in value:
            if key in STRUCTURAL_KEYS:
                raise errors.STRUCTURAL_KEY_IN_CLAIM(claim=where, key=key)
        for nested in value.values():
            _demand_no_structural_keys(nested, where=where, depth=depth + 1)
    elif isinstance(value, list):
        for nested in value:
            _demand_no_structural_keys(nested, where=where, depth=depth + 1)


def _demand_usable_salts(disclosures) -> None:
    """Refuse to mint a credential whose salts undo what selective disclosure is for.

    Two rules, both from RFC 9901 §9.3, both about evidence we did not generate.

    A salt must be unique per claim. Reusing one across two disclosures makes the pair linkable —
    a verifier who sees one presentation and then another can tell they came from the same
    credential — and if the name and value also match, the two disclosures are simply identical and
    a verifier refuses the token as a duplicate. Either way the caller finds out at the wrong end.

    And a salt must be long enough to be unguessable. See ``MIN_SALT_CHARS`` for why that is a
    length floor rather than a real entropy test.
    """
    seen = {}
    for item in disclosures:
        if not isinstance(item.salt, str) or len(item.salt) < MIN_SALT_CHARS:
            raise errors.WEAK_SALT(claim=item.name, length=len(item.salt or ""),
                                   minimum=MIN_SALT_CHARS)
        if item.salt in seen:
            raise errors.REUSED_SALT(claim=item.name, other=seen[item.salt])
        seen[item.salt] = item.name


def serialize(*, issuer_jwt: str, disclosures) -> str:
    """Join the signed JWT and its disclosures into the presentation RFC 9901 defines.

    The trailing separator is load-bearing. ``<JWT>~<d1>~<d2>~`` says there is no key-binding JWT;
    without it a verifier splitting on ``~`` reads the last disclosure as one and rejects the
    presentation.
    """
    parts = [issuer_jwt, *(item.encoded() for item in disclosures), ""]
    return SEPARATOR.join(parts)


def sign_sd_jwt(*, disclosures, claims: dict, key, header: dict | None = None,
                minimum_digests: int | None = None) -> str:
    """Assemble, sign, and serialize in one call — the ordinary path.

    ``header`` adds to the protected header rather than replacing it, so a caller supplies ``x5c``
    and its kin without having to restate ``alg`` and ``typ``.

    ``key`` is either a joserfc key or anything that can sign a JWS itself — a ``KeriSigner``,
    whose private half lives in a heti lockbox and is never handed over. Duck-typed on
    ``sign_compact`` rather than checked by class, so the seam stays open to a hardware signer or
    a remote one without this module learning about either.
    """
    protected = {"alg": "ES256", "typ": TYP}
    protected.update(header or {})
    # Before signing, by either signer: a KeriSigner never consults the joserfc registry, so this
    # call is what holds both paths to the verifier's header policy (@0tqp99lf).
    demand_admissible(protected, token="credential being minted")

    payload = assemble(disclosures=disclosures, claims=claims,
                       minimum_digests=minimum_digests)
    if hasattr(key, "sign_compact"):
        issuer_jwt = key.sign_compact(protected, _json_bytes(payload))
    else:
        issuer_jwt = jws.serialize_compact(
            protected, _json_bytes(payload), key, registry=registry()
        )
    return serialize(issuer_jwt=issuer_jwt, disclosures=disclosures)


def _json_bytes(payload: dict) -> bytes:
    import json

    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
