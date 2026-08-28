"""Verifying an SD-JWT VC from an issuer we did not mint for.

Trust anchors are injected. Using an anchor is this module's job; sourcing one from an EU trusted
list is a different problem with a different shape, and one no Python library currently solves for
the list that matters most — TS 119 612 now carries only QEAA providers, and everything else moved
to a TS 119 602 List of Trusted Entities (`bakobo/interop` tick 4c56).

**Revocation is not checked.** No CRL, no OCSP, no status list. Said here rather than left to be
discovered, because a verifier that silently skips revocation is worse than one that has none: the
first invites reliance the second never asks for. The doctrine this repo mints under is short
lifetimes rather than status lists, which makes the gap survivable for our own derivatives and
does nothing for anybody else's.
"""

from __future__ import annotations

import datetime
import json
from base64 import urlsafe_b64decode
from dataclasses import dataclass

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from joserfc import jws
from joserfc.jwk import ECKey

from .certs import x5t_s256
from .disclosures import Disclosure
from .registry import registry

DIGEST_KEY = "_sd"
DIGEST_ALG_KEY = "_sd_alg"
SEPARATOR = "~"


class VerificationError(Exception):
    """A token that did not survive checking, with the reason it failed."""


@dataclass(frozen=True)
class Verdict:
    """What the token said, once everything that could refuse it has declined to."""

    claims: dict
    """The payload with disclosures resolved into it and the bookkeeping removed."""

    issuer: str | None
    certificate: x509.Certificate
    """The leaf that signed it, for a caller that needs to read or record what it trusted."""


def _b64decode(value: str) -> bytes:
    return urlsafe_b64decode(value + "=" * (-len(value) % 4))


def verify_eaa(*, token: str, anchors, now: datetime.datetime) -> Verdict:
    """Check an SD-JWT VC end to end and return what it says.

    ``anchors`` are the certificates a caller has decided to trust. ``now`` is passed rather than
    read from the clock so a caller can verify against the moment a transaction happened, and so
    these checks are testable without waiting.
    """
    issuer_jwt, disclosures = _split(token)
    header = _header(issuer_jwt)
    chain = _chain(header)
    _check_thumbprint(header, chain[0])
    _check_chain(chain, anchors=anchors, now=now)
    payload = _check_signature(issuer_jwt, chain[0])
    _check_times(payload, now=now)
    claims = _resolve(payload, disclosures)
    return Verdict(claims=claims, issuer=claims.get("iss"), certificate=chain[0])


def _split(token: str):
    parts = token.split(SEPARATOR)
    if len(parts) < 2:
        raise VerificationError(
            "this is not an SD-JWT: there is no ~ separator, so nothing distinguishes the "
            "issuer-signed JWT from its disclosures"
        )
    if parts[-1] != "":
        raise VerificationError(
            "the presentation ends in a key-binding JWT, which this does not check yet; a token "
            "with no key binding ends in a trailing ~"
        )
    return parts[0], parts[1:-1]


def _header(issuer_jwt: str) -> dict:
    try:
        return json.loads(_b64decode(issuer_jwt.split(".")[0]))
    except Exception as failure:
        raise VerificationError(f"the protected header does not parse: {failure}") from failure


def _chain(header: dict) -> list[x509.Certificate]:
    from base64 import b64decode

    values = header.get("x5c")
    if not values:
        raise VerificationError(
            "the header carries no x5c, so there is no certificate to check the signature "
            "against. HAIP profiles x5c with the chain inline for exactly this reason."
        )
    try:
        # Standard base64 here, not base64url: RFC 7515 section 4.1.6 says so explicitly.
        return [x509.load_der_x509_certificate(b64decode(value)) for value in values]
    except Exception as failure:
        raise VerificationError(f"an x5c entry is not a DER certificate: {failure}") from failure


def _check_thumbprint(header: dict, leaf: x509.Certificate) -> None:
    """``x5t#S256`` is redundant with ``x5c`` right up until they disagree.

    A mismatch means the header was assembled from two different certificates, which is worth
    refusing even though the signature check would catch most ways of getting there.
    """
    stated = header.get("x5t#S256")
    if stated is not None and stated != x5t_s256(leaf):
        raise VerificationError(
            "the x5t#S256 thumbprint does not match the first certificate in x5c; the header "
            "names one certificate and carries another"
        )


def _check_chain(chain, *, anchors, now: datetime.datetime) -> None:
    """Walk the chain to a trusted anchor, checking each link and each validity window.

    Deliberately modest. This checks that each certificate was signed by the next, that the top is
    one a caller trusts, and that none has lapsed. It does not check revocation, name constraints,
    key usage, or path length. A caller needing those wants a real path validator
    (pyhanko-certvalidator is the maintained Python one) behind the same interface.
    """
    for cert in chain:
        if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
            raise VerificationError(
                f"a certificate in the chain is outside its validity window: "
                f"{cert.subject.rfc4514_string()} is good from {cert.not_valid_before_utc} to "
                f"{cert.not_valid_after_utc}, and this was checked at {now}"
            )

    trusted = {anchor.subject.rfc4514_string(): anchor for anchor in anchors}
    for lower, upper in zip(chain, list(chain[1:]) + [None]):
        issuer = upper or trusted.get(lower.issuer.rfc4514_string())
        if issuer is None:
            raise VerificationError(
                f"the chain ends at {lower.subject.rfc4514_string()}, issued by "
                f"{lower.issuer.rfc4514_string()}, which is not a trust anchor this caller "
                f"supplied"
            )
        _check_issued_by(lower, issuer)


def _check_issued_by(cert: x509.Certificate, issuer: x509.Certificate) -> None:
    key = issuer.public_key()
    try:
        if isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(cert.signature, cert.tbs_certificate_bytes,
                       ec.ECDSA(cert.signature_hash_algorithm))
        elif isinstance(key, rsa.RSAPublicKey):
            key.verify(cert.signature, cert.tbs_certificate_bytes,
                       padding.PKCS1v15(), cert.signature_hash_algorithm)
        else:
            # Ed25519 and friends take no hash argument.
            key.verify(cert.signature, cert.tbs_certificate_bytes)
    except InvalidSignature as failure:
        raise VerificationError(
            f"{cert.subject.rfc4514_string()} is not signed by "
            f"{issuer.subject.rfc4514_string()}, so the chain does not hold"
        ) from failure


def _check_signature(issuer_jwt: str, leaf: x509.Certificate) -> dict:
    pem = leaf.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    try:
        checked = jws.deserialize_compact(
            issuer_jwt.encode("ascii"), ECKey.import_key(pem), registry=registry()
        )
    except Exception as failure:
        raise VerificationError(
            f"the issuer signature does not verify under the certificate in x5c: {failure}"
        ) from failure
    return json.loads(checked.payload)


def _check_times(payload: dict, *, now: datetime.datetime) -> None:
    moment = int(now.timestamp())
    expiry = payload.get("exp")
    if expiry is not None and moment >= expiry:
        raise VerificationError(
            f"the attestation expired at {datetime.datetime.fromtimestamp(expiry, datetime.UTC)}, "
            f"and this was checked at {now}"
        )
    issued = payload.get("iat")
    if issued is not None and moment < issued:
        raise VerificationError(
            f"the attestation is not yet valid: it says it was issued at "
            f"{datetime.datetime.fromtimestamp(issued, datetime.UTC)}, which is after {now}"
        )


def _resolve(payload: dict, encoded) -> dict:
    """Fold each disclosure into the claims, refusing any that no digest vouches for.

    This is what makes selective disclosure mean anything. The ``~``-separated disclosures are not
    covered by the signature, so anyone can append one; what stops that being a forgery is that
    every disclosure has to match a digest inside the signed payload.
    """
    wanted = set(payload.get(DIGEST_KEY) or ())
    stated = payload.get(DIGEST_ALG_KEY, "sha-256")
    if stated != "sha-256":
        raise VerificationError(
            f"the payload asks for digest algorithm {stated!r}, and sha-256 is the only one "
            f"this understands"
        )

    claims = {key: value for key, value in payload.items()
              if key not in (DIGEST_KEY, DIGEST_ALG_KEY)}

    for value in encoded:
        try:
            salt, name, disclosed = json.loads(_b64decode(value))
        except Exception as failure:
            raise VerificationError(
                f"a disclosure does not decode to a [salt, name, value] array: {failure}"
            ) from failure

        digest = Disclosure(salt=salt, name=name, value=disclosed).digest()
        if digest not in wanted:
            raise VerificationError(
                f"the disclosure for {name!r} matches no digest in the signed payload, so it was "
                f"appended by somebody other than the issuer"
            )
        claims[name] = disclosed

    return claims
