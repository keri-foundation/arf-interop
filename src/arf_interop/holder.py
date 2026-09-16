"""The holder's side: turning an issued credential into a bound presentation (`this.i` @ufxlk2).

Small, and separate from the mint on purpose. Minting is what a bridging party does; presenting is
what a holder does, and they are different parties with different keys. Keeping them apart means
the mint never needs a holder's private key and this module never needs an issuer's.

A key-binding JWT is ``typ: kb+jwt`` over ``{aud, nonce, iat, sd_hash}``, signed by the key the
issuer named in ``cnf``, and appended where the trailing separator used to be. ``sd_hash`` digests
everything before it — issuer JWT and disclosures both — which is what stops a presentation being
re-cut with a different set of disclosures than the holder signed for.
"""

from __future__ import annotations

import datetime
import hashlib
import json
from base64 import urlsafe_b64decode, urlsafe_b64encode

from joserfc import jwt as jose_jwt

from . import errors

TYP = "kb+jwt"
SEPARATOR = "~"


def _b64(raw: bytes) -> str:
    return urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def sd_hash(presented: str) -> str:
    """The digest a KB-JWT commits to: SHA-256 over everything up to and including the last ``~``.

    Over the string, not over anything reconstructed from it — the same discipline the disclosure
    digests follow, and for the same reason.
    """
    return _b64(hashlib.sha256(presented.encode("ascii")).digest())


def present(*, token: str, holder_key, audience: str, nonce: str,
            issued_at: datetime.datetime, reveal=None, force: bool = False) -> str:
    """Bind an issued credential to this holder, for this relying party, for this exchange.

    ``audience`` and ``nonce`` come from the relying party. A nonce it did not choose, or chose
    predictably, buys nothing: the point is that this presentation cannot be replayed at another
    verifier or at the same one tomorrow.

    ``reveal`` names the claims to show, by name rather than by position -- ``("age_over_18",)``
    shows one threshold and withholds the rest (`this.i` @xuwtxyhu). A bare string names one claim.
    ``None`` shows every disclosure the credential carries, and ``()`` shows none of them, which is
    a legal presentation of the signed claims alone; the two are different acts and stay distinct.
    A name the credential does not carry is refused rather than ignored, because the alternative
    hands a holder an empty presentation that looks like a careful one.

    What this cannot do is unsee what the mint emitted. Withholding at the source, before
    derivation, is the stronger act and belongs to heti's ``disclose``.

    ``force`` skips the check that the holder key matches ``cnf``. It exists so a test can build
    the forgery a verifier has to refuse, and there is no other reason to pass it.
    """
    if issued_at.tzinfo is None:
        raise errors.NAIVE_TIME(field="issued_at")

    body, _, _ = token.rpartition(SEPARATOR)
    if not body:
        raise errors.MALFORMED_FRAMING()
    if reveal is not None:
        body = _reduced(body, (reveal,) if isinstance(reveal, str) else reveal)
    presented = body + SEPARATOR

    if not force:
        _demand_matches_cnf(token, holder_key)

    claims = {
        "aud": audience,
        "nonce": nonce,
        "iat": int(issued_at.timestamp()),
        "sd_hash": sd_hash(presented),
    }
    kb = jose_jwt.encode({"typ": TYP, "alg": "ES256"}, claims, holder_key)
    return presented + kb


def _reduced(body: str, reveal) -> str:
    """The issuer JWT and only the disclosures named in ``reveal``, in the order they arrived.

    Order is preserved rather than rewritten to match ``reveal``, because the digests in ``_sd``
    are unordered and a presentation that reordered them would differ from the issued token in a
    way no verifier asked for.

    A known limit: this selects over a flat disclosure list, which is what this repo's mint emits.
    An SD-JWT may nest -- a disclosure's value carrying the digests of further disclosures -- and
    withholding a parent there orphans its children. That does not produce a wrong presentation,
    because a verifier refuses an orphan as unvouched, but it does mean name selection over a
    foreign nested token can fail at the relying party rather than here (~3yyx).
    """
    issuer_jwt, *encoded = body.split(SEPARATOR)
    wanted, kept, carried = set(reveal), [], set()

    for value in encoded:
        try:
            parsed = json.loads(urlsafe_b64decode(value + "=" * (-len(value) % 4)))
        except Exception as failure:
            raise errors.MALFORMED_DISCLOSURE(cause=failure) from failure
        if not isinstance(parsed, list) or len(parsed) not in (2, 3):
            raise errors.MALFORMED_DISCLOSURE(
                cause=f"expected a 2- or 3-element array, got {type(parsed).__name__} "
                      f"of length {len(parsed) if isinstance(parsed, list) else 'n/a'}"
            )
        if len(parsed) == 2:
            raise errors.POSITIONAL_DISCLOSURE()
        carried.add(parsed[1])
        if parsed[1] in wanted:
            kept.append(value)

    absent = sorted(wanted - carried)
    if absent:
        raise errors.NO_SUCH_DISCLOSURE(claims=", ".join(absent),
                                        carried=", ".join(sorted(carried)) or "none")
    return SEPARATOR.join([issuer_jwt, *kept])


def _demand_matches_cnf(token: str, holder_key) -> None:
    """Refuse to bind a credential to a key its issuer did not name.

    A holder who could bind any key would be asserting the binding on the issuer's behalf, which
    is the thing ``cnf`` exists to prevent. Better to fail here than to build a presentation that
    every verifier will reject.
    """
    head, _, rest = token.partition(SEPARATOR)
    body = head.split(".")[1]
    payload = json.loads(urlsafe_b64decode(body + "=" * (-len(body) % 4)))

    from .verify import _member

    confirmed = _member(_member(payload, "cnf"), "jwk")
    if not isinstance(confirmed, dict):
        raise errors.NOT_BINDABLE()

    mine = holder_key.as_dict(private=False)
    if any(confirmed.get(part) != mine.get(part) for part in ("kty", "crv", "x", "y")):
        raise errors.NOT_BINDABLE()
