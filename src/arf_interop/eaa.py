"""Minting an electronic attestation of attributes.

An EAA in eIDAS 2's own terms — Art. 3(44) defines one as "an attestation in electronic form that
allows attributes to be authenticated", with no restriction on who issues it. So this is an EAA
the day it is signed, without qualification and without anybody's permission. What qualification
buys is legal effect under Art. 45b(2), and what registration buys is the ability to talk to a
wallet; neither is needed to produce the artifact.

It is never PID. eIDAS 2 reserves person identification data to Member State schemes (Art. 3(3),
5a(2), 5a(5)(f)), which is what settles the header: CIR 2026/1731's ``x5u`` mandate is
PID-specific, and for an EAA the binding text is silent while HAIP 1.0 section 6.1.1 profiles
``x5c``. See `this.i` @5vqx6k.
"""

from __future__ import annotations

import datetime

from .certs import x5c_values, x5t_s256
from .mint import sign_sd_jwt

MAX_LIFETIME = datetime.timedelta(hours=24)
"""The longest derivative this will mint.

Bound in code rather than left to a comment, because the whole revocation posture rests on it.
CIR 2024/2979 recital 9 endorses limiting an attestation's lifetime as an alternative to
revocation identifiers, and that argument only holds while the lifetime is actually short. A
derivative that outlives its source's revocation is the "id.me problem" the dossier spec names.
"""


def mint_eaa(*, disclosures, vct: str, issuer: str, chain, key,
             issued_at: datetime.datetime, lifetime: datetime.timedelta,
             holder_key=None, claims: dict | None = None) -> str:
    """Mint a short-lived EAA as an SD-JWT VC.

    ``lifetime`` has no default on purpose. It is the one number that decides whether a derivative
    can outlive the evidence behind it, so a caller states it or does not mint.

    ``issued_at`` must carry a timezone: a naive datetime silently means local time, and ``exp``
    would then be wrong by however many hours the machine happens to be from UTC.

    ``holder_key`` binds the token to a holder through ``cnf``. Without one the result is a bearer
    artifact whose only protection is the short lifetime — a real choice, and one worth making
    deliberately rather than by omission.
    """
    if issued_at.tzinfo is None:
        raise ValueError(
            "issued_at needs a timezone; a naive datetime means local time and would put exp "
            "hours away from where the caller meant it"
        )
    if lifetime > MAX_LIFETIME:
        raise ValueError(
            f"lifetime {lifetime} exceeds the {MAX_LIFETIME} ceiling. A derivative is short-lived "
            f"because that is what stands in for revocation; a long one needs a status list and a "
            f"decision nobody has made."
        )
    if lifetime <= datetime.timedelta(0):
        raise ValueError(f"lifetime {lifetime} is not positive, so the token would expire at birth")

    issued = int(issued_at.timestamp())
    payload = {
        "vct": vct,
        "iss": issuer,
        "iat": issued,
        "exp": issued + int(lifetime.total_seconds()),
    }
    if holder_key is not None:
        # as_dict() without private=True gives the public half only. The private half reaching a
        # payload would publish the holder's key to every verifier they ever present to.
        payload["cnf"] = {"jwk": holder_key.as_dict(private=False)}
    payload.update(claims or {})

    header = {"x5c": x5c_values(chain), "x5t#S256": x5t_s256(chain[0])}
    return sign_sd_jwt(disclosures=disclosures, claims=payload, key=key, header=header)
