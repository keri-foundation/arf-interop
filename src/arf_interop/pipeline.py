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
from .disclosures import Disclosure, disclosures_from_aggregate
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


def strip_genus(pinned: bytes) -> bytes:
    """The ACDC body, with any CESR genus-version counter ahead of it removed.

    heti accepts a credential genus-pinned or bare and hands back whichever it was given, so
    anything reading the bytes afterwards has to cope with both. Public and in one place because
    this repo had grown four copies of the same two lines — one here and three in the suite — and
    a rule about where a payload begins is not a thing to re-derive per call site.

    The guard is load-bearing rather than defensive noise: ``bytes.find`` returns -1 when the
    marker is absent, and ``pinned[-1:]`` is the last byte rather than the whole thing — so
    dropping it turns "no genus pin here" into a one-byte payload that fails much further
    downstream, where nothing points back to this decision.

    Ideally heti would not make anyone do this. It has already parsed the credential by the time
    it returns a verdict, and an ``AcdcVerdict`` that surfaced the parse the way it already
    surfaces ``rules`` as text would delete this function from every consumer at once. Raised
    there rather than worked around further (heti tick ``76zz``'s smaller sibling).
    """
    marker = pinned.find(b'{"v":"ACDC')
    return pinned[marker:] if marker >= 0 else pinned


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


async def derive_from_acdc(*, acdc: bytes, bridge, vct: str, issuer: str,
                           tel: bytes | None = None,
                           issued_at: datetime.datetime, lifetime: datetime.timedelta,
                           holder_key=None, recency: float = RECENCY) -> str:
    """Verify an ACDC and mint a short-lived attestation from what it says.

    ``bridge`` carries the lockbox that verifies, the facet whose key signs, and the certificate
    chain that publishes that key. Verification comes first and its refusal is not caught.

    The derivative does not name its source. A SAID is the same in every derivative of one
    credential, so carrying it would let two verifiers match what the holder showed each of them,
    and neither can resolve it anyway (@03qrl9vj). The holder knows what they derived from, and a
    revocation after the mint is answered by the lifetime ceiling rather than by tracing.
    """
    await bridge.lockbox.verify_acdc(acdc=acdc, tel=tel, recency=recency)

    section = _section(acdc)
    # An aggregate hands its own nonces through as salts; an attribute map has none to hand, so
    # the mint generates them. @a575agir holds why the first is the stronger of the two; it is also
    # the one whose digests repeat across derivatives of one aggregate (~6adm).
    disclosures = (
        disclosures_from_aggregate(section) if isinstance(section, list)
        else disclosures_from_attributes(section)
    )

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
    )


def _section(acdc: bytes) -> dict | list:
    """The disclosable section, read from the credential heti has already accepted.

    A ``dict`` for an attribute map (``a``) and a ``list`` for an ACDC v2 aggregate (``A``). The
    caller dispatches on which came back, because the two produce disclosures differently: an
    aggregate carries a nonce per block and an attribute map has one for the whole thing
    (`this.i` @a575agir).

    Parsed here rather than taken from the verdict because an ``AcdcVerdict`` carries the SAID,
    the schema and the standing, and deliberately not the payload — heti surfaces evidence and
    leaves reading it to whoever has a reason to.

    Both compact forms raise the same code. Compaction is one obstacle wearing two spellings — the
    payload is withheld and there is nothing to derive from — and Bakobo codes classify by the
    obstacle rather than by which field it was noticed in.
    """
    sad = serdering.SerderACDC(raw=strip_genus(acdc)).sad

    if "A" in sad:
        aggregate = sad["A"]
        # A compact aggregate is the AGID as a bare string, with no blocks behind it.
        if not isinstance(aggregate, list) or not aggregate:
            raise errors.COMPACT_ATTRIBUTES()
        return aggregate

    block = sad.get("a")
    if not isinstance(block, dict):
        raise errors.COMPACT_ATTRIBUTES()
    return block
