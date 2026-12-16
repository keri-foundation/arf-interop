"""Token Status List — revocation, for callers who choose to fetch it (`this.i` @litpri).

The EU reference issuer attaches one of these to everything it issues, so a verifier that ignores
them is not describing the world it operates in. What this module does *not* do is fetch: a caller
hands over the bytes. That is deliberate and it is not only about testability — a status-list fetch
tells the issuer when and where a credential was presented, which is exactly the correlation
hazard the bridging-party design is gated on, so whether to make that request belongs to a
deployment rather than to this module.

The list is verified before it is believed. It is a signed JWT with its own ``x5c``, and it goes
through the same chain walk as an attestation. A list trusted because it parsed would let anyone
who can answer an HTTP request revoke anybody's credential.

Wire format, per the Token Status List draft: a JWT with ``typ: statuslist+jwt`` whose payload
carries ``status_list.bits`` and ``status_list.lst``. ``lst`` is base64url of a zlib stream over a
packed array of ``bits``-wide entries, ``8 // bits`` to a byte, low-order first.
"""

from __future__ import annotations

import json
import zlib
from base64 import urlsafe_b64decode
from dataclasses import dataclass
from enum import IntEnum

from . import errors

TYP = "statuslist+jwt"

WIDTHS = (1, 2, 4, 8)
"""The entry widths the specification defines. Anything else makes the packing meaningless."""

MAX_PACKED_BYTES = 16 * 1024 * 1024
"""How large a decompressed status list may be. The door, again, one layer in.

``lst`` is a zlib stream, and zlib does not care how much it expands: 200 KB of compressed zeros
becomes 200 MB, and ``zlib.decompress`` with no bound will allocate all of it before anything gets
a chance to object. Every other boundary in this repo is bounded before it is trusted, and this one
was not.

The chain walk runs first, so a hostile list needs a certificate under an anchor the caller trusts —
which sounds like a limit until you remember there are thousands of end-entity certificates under
one member-state anchor. An issuer you trust to say "revoked" is not thereby an issuer you trust to
allocate memory in your process.

Sixteen mebibytes is sixteen times the largest list the specification's own test vectors use — 2^20
entries at 8 bits a piece is exactly 1 MiB — so it is nowhere near anything legitimate.
"""


class Status(IntEnum):
    """The statuses the specification names.

    Values outside these are reserved for an issuer's own use, so an unknown value is returned as
    a plain ``Status`` rather than refused — the issuer meant something by it and we should not
    pretend it said VALID.
    """

    VALID = 0x00
    INVALID = 0x01
    SUSPENDED = 0x02

    @classmethod
    def _missing_(cls, value):
        """Keep issuer-specific statuses inside the type rather than leaking a bare int.

        The specification reserves everything above SUSPENDED for an issuer's own use. A caller
        should be able to compare, log and branch on one exactly as it does on a named status, so
        it becomes a pseudo-member rather than falling out of the enum.
        """
        member = int.__new__(cls, value)
        member._name_ = f"ISSUER_SPECIFIC_{value}"
        member._value_ = value
        return member


@dataclass(frozen=True)
class StatusList:
    """A verified list, ready to be asked about an index."""

    uri: str
    """The list's own ``sub``, which a caller should compare against the credential's ``uri``."""

    bits: int
    size: int
    """How many entries the list holds. An index beyond it is refused rather than assumed valid."""

    _packed: bytes

    def status(self, index: int) -> Status:
        if index < 0 or index >= self.size:
            raise errors.STATUS_INDEX_OUT_OF_RANGE(index=index, size=self.size)
        per_byte = 8 // self.bits
        byte = self._packed[index // per_byte]
        shift = (index % per_byte) * self.bits
        return Status((byte >> shift) & ((1 << self.bits) - 1))


def read_status_list(*, token: bytes, anchors, now) -> StatusList:
    """Verify a status-list token and return the list it carries.

    ``anchors`` and ``now`` mean what they mean everywhere else here, and are checked the same way:
    the signature, the chain, the entitlement of every issuer in it, and the validity windows.
    """
    from .registry import demand_admissible
    from .verify import (_b64decode, _chain, _check_chain, _check_signature, _check_thumbprint,
                         _header)

    text = token.decode("ascii") if isinstance(token, bytes) else token
    header = _header(text)
    demand_admissible(header, token="status list JWT")
    if header.get("typ") != TYP:
        raise errors.NOT_A_STATUS_LIST(typ=header.get("typ"))

    chain = _chain(header)
    _check_thumbprint(header, chain[0])
    _check_chain(chain, anchors=anchors, now=now)
    payload = _check_signature(text, chain[0])

    body = payload.get("status_list")
    if not isinstance(body, dict) or "lst" not in body:
        raise errors.MALFORMED_STATUS_LIST(
            cause="the payload carries no status_list with an lst member")

    bits = body.get("bits", 1)
    if bits not in WIDTHS:
        raise errors.MALFORMED_STATUS_LIST(
            cause=f"an entry width of {bits} is not one of {WIDTHS}")

    packed = _inflate(body["lst"])

    return StatusList(uri=payload.get("sub", ""), bits=bits,
                      size=len(packed) * (8 // bits), _packed=packed)


def _inflate(lst: str) -> bytes:
    """Decompress ``lst``, refusing anything that expands past ``MAX_PACKED_BYTES``.

    Incremental rather than one shot, because ``zlib.decompress(data, max_length=...)`` truncates
    silently and returning a short list would answer questions about indices past the cut with
    ``STATUS_INDEX_OUT_OF_RANGE`` — a refusal, but for the wrong reason and pointing at the wrong
    party. One extra byte past the bound is asked for so the difference between "exactly the bound"
    and "more than the bound" is observable.
    """
    from .verify import _b64decode

    try:
        raw = _b64decode(lst)
    except Exception as failure:
        raise errors.MALFORMED_STATUS_LIST(
            cause=f"the lst member is not base64url: {failure}") from failure

    engine = zlib.decompressobj()
    try:
        packed = engine.decompress(raw, MAX_PACKED_BYTES + 1)
    except Exception as failure:
        raise errors.MALFORMED_STATUS_LIST(
            cause=f"the lst member does not decompress: {failure}") from failure

    if len(packed) > MAX_PACKED_BYTES:
        raise errors.OVERSIZE_STATUS_LIST(bound=MAX_PACKED_BYTES, compressed=len(raw))
    return packed
