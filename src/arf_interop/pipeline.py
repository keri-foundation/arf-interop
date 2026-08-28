"""ACDC in, EU-consumable attestation out.

The seam every other module feeds. heti verifies the credential against its issuer's key history;
the attributes become disclosures; the result is minted under a KERI-governed signer.

Fail closed is the whole posture. heti's refusal is allowed to propagate rather than being caught
and softened, because a bridging party that minted from evidence it could not check would be
laundering a claim rather than bridging one. The dossier spec's rule is that an unverifiable
source means no wrapper, and this is that rule at the outbound end.
"""

from __future__ import annotations

import datetime
import json
import secrets
from base64 import urlsafe_b64encode

from keri.core import serdering

from . import errors
from .disclosures import Disclosure
from .eaa import mint_eaa
from .keri_signer import KeriSigner

RECENCY = 60.0
"""How stale heti's own observation of the issuer's key history may be, in seconds.

Stated because heti gives ``verify_acdc`` no default: how fresh a view of a KEL has to be is a
policy question about what a caller is willing to be wrong about, and a library that picked one
would be deciding it for everybody.
"""

ENVELOPE = ("d", "u", "i", "dt")
"""ACDC attribute-block fields that are structure rather than claims about the subject.

``d`` is the block's SAID, ``u`` its blinding nonce, ``i`` the issuee, ``dt`` the issuance
timestamp. Passing them through would put a SAID and a nonce on the wire dressed as attributes.
"""

SALT_BYTES = 16
"""128 bits, which is what RFC 9901 recommends and what the reference implementation uses."""


def _salt() -> str:
    return urlsafe_b64encode(secrets.token_bytes(SALT_BYTES)).rstrip(b"=").decode("ascii")


def disclosures_from_attributes(block: dict) -> tuple[Disclosure, ...]:
    """Map an ACDC attribute block to disclosures, minting a salt for each claim.

    Unlike the aggregate path, the salts are generated here. An aggregate carries a nonce per
    blinded block, so a disclosure's digest can be a function of something the issuer already
    committed to; an attribute block has one nonce for the whole block, so there is nothing
    per-claim to carry through and fresh salts are the honest substitute.

    Fresh on every call, rather than derived from the credential. Derived salts would make every
    derivative of one credential carry identical digests, and a verifier shown two presentations
    could tell they shared a source without being told.
    """
    return tuple(
        Disclosure(salt=_salt(), name=name, value=value)
        for name, value in block.items()
        if name not in ENVELOPE
    )


async def derive_from_acdc(*, acdc: bytes, tel: bytes, bridge, vct: str, issuer: str,
                           issued_at: datetime.datetime, lifetime: datetime.timedelta,
                           holder_key=None, recency: float = RECENCY) -> str:
    """Verify an ACDC and mint a short-lived attestation from what it says.

    ``bridge`` carries the lockbox that verifies, the facet whose key signs, and the certificate
    chain that publishes that key. Verification comes first and its refusal is not caught.

    The derivative records its source's SAID, so it stays bound to the evidence behind it. Without
    that a holder cannot get back to the credential and nobody can notice when it is revoked.
    """
    verdict = await bridge.lockbox.verify_acdc(acdc=acdc, tel=tel, recency=recency)

    block = _attributes(acdc)
    disclosures = disclosures_from_attributes(block)

    signer = KeriSigner(bridge.facet)
    return mint_eaa(
        disclosures=disclosures,
        vct=vct,
        issuer=issuer,
        chain=[bridge.cert],
        key=signer,
        issued_at=issued_at,
        lifetime=lifetime,
        holder_key=holder_key,
        claims={"source_said": verdict.said},
    )


def _attributes(acdc: bytes) -> dict:
    """The attribute section, read from the credential heti has already accepted.

    Parsed here rather than taken from the verdict because an ``AcdcVerdict`` carries the SAID,
    the schema and the standing, and deliberately not the payload — heti surfaces evidence and
    leaves reading it to whoever has a reason to.
    """
    marker = acdc.find(b'{"v":"ACDC')
    # The guard is load-bearing rather than defensive noise: bytes.find returns -1 when the marker
    # is absent, and acdc[-1:] is the last byte rather than the whole thing -- so dropping it turns
    # "no genus pin here" into a one-byte payload that fails much further downstream.
    body = acdc[marker:] if marker >= 0 else acdc
    block = serdering.SerderACDC(raw=body).sad.get("a")
    if not isinstance(block, dict):
        raise errors.COMPACT_ATTRIBUTES()
    return block
