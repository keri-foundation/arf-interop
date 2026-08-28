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
            issued_at: datetime.datetime, force: bool = False) -> str:
    """Bind an issued credential to this holder, for this relying party, for this exchange.

    ``audience`` and ``nonce`` come from the relying party. A nonce it did not choose, or chose
    predictably, buys nothing: the point is that this presentation cannot be replayed at another
    verifier or at the same one tomorrow.

    ``force`` skips the check that the holder key matches ``cnf``. It exists so a test can build
    the forgery a verifier has to refuse, and there is no other reason to pass it.
    """
    if issued_at.tzinfo is None:
        raise errors.NAIVE_TIME(field="issued_at")

    body, _, _ = token.rpartition(SEPARATOR)
    if not body:
        raise errors.MALFORMED_FRAMING()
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
