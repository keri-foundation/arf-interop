"""Assembling disclosures into a signed SD-JWT.

Two steps kept apart: ``assemble`` builds the payload and touches no keys, and ``sign_sd_jwt``
signs it. The split is so the payload can be inspected and tested without a signature getting in
the way, and so a caller who wants to sign some other way still gets the RFC 9901 bookkeeping.
"""

from __future__ import annotations

from joserfc import jws

from .disclosures import Disclosure
from .registry import registry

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


def assemble(*, disclosures, claims: dict) -> dict:
    """Build the SD-JWT payload: digests into ``_sd``, everything else in the clear.

    ``disclosures`` are the selectively disclosable claims; ``claims`` are the ones a verifier
    reads without being given anything, like ``vct`` and ``exp``.

    With no disclosures, neither ``_sd`` nor ``_sd_alg`` appears. An empty array would advertise
    selective disclosure that was never performed, and send a verifier looking for disclosures
    that do not exist.
    """
    for reserved in _RESERVED:
        if reserved in claims:
            raise ValueError(
                f"{reserved} is computed from the disclosures and cannot be supplied as a claim"
            )

    payload = dict(claims)
    if disclosures:
        # Sorted, because the order the ACDC listed its blocks in is itself information: a
        # verifier holding one disclosure could locate the others by position against a schema it
        # already knows. RFC 9901 requires the original order be hidden and sorting is the
        # cheapest way to do it.
        payload["_sd"] = sorted(item.digest() for item in disclosures)
        payload["_sd_alg"] = DIGEST_ALG
    return payload


def serialize(*, issuer_jwt: str, disclosures) -> str:
    """Join the signed JWT and its disclosures into the presentation RFC 9901 defines.

    The trailing separator is load-bearing. ``<JWT>~<d1>~<d2>~`` says there is no key-binding JWT;
    without it a verifier splitting on ``~`` reads the last disclosure as one and rejects the
    presentation.
    """
    parts = [issuer_jwt, *(item.encoded() for item in disclosures), ""]
    return SEPARATOR.join(parts)


def sign_sd_jwt(*, disclosures, claims: dict, key, header: dict | None = None) -> str:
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

    payload = assemble(disclosures=disclosures, claims=claims)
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
