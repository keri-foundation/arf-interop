"""ACDC blinded blocks to SD-JWT disclosures.

Pure: parsed JSON in, dataclasses out, no crypto beyond a digest and no I/O at all. The signing
half lives elsewhere, because this is where the subtle bugs are and a function with no side
effects can be driven much harder than one that signs.

The two constructions correspond closely enough that this is a re-encoding rather than a
translation. An ACDC aggregate block is ``{d, u, <claim>: <value>}`` — a SAID over a salted claim.
An SD-JWT disclosure is ``[salt, name, value]``, base64url-encoded, with the digest of *that
string* standing in for it in ``_sd``. Same idea, different spelling.
"""

from __future__ import annotations

import hashlib
import json
from base64 import urlsafe_b64encode
from dataclasses import dataclass

from . import errors

# What a claim inside an ACDC aggregate block is called on the wire.
#
# The age thresholds take their ISO mDL element names, which is what an EU verifier's DCQL query
# will ask for. bakobo/schema's sedi-age says it was shaped to match that element, so this is
# realizing an intent the credential already had rather than imposing a new one.
#
# A closed map rather than a derived spelling (camelCase to snake_case, say): a claim nobody chose
# the name of is a claim a verifier receives as though it were designed. When the schema grows a
# field, this map is what has to be updated, and the refusal below is what makes that impossible
# to forget.
CLAIM_NAMES = {
    "i": "issuee",
    "asOf": "as_of",
    "ageOver13": "age_over_13",
    "ageOver16": "age_over_16",
    "ageOver18": "age_over_18",
    "ageOver21": "age_over_21",
    "ageOver55": "age_over_55",
    "ageOver65": "age_over_65",
}

# The ACDC block fields that are structure rather than claim: the block's own SAID and its salt.
_STRUCTURAL = frozenset({"d", "u"})


@dataclass(frozen=True)
class Disclosure:
    """One selectively-disclosable claim, in the form RFC 9901 puts on the wire."""

    salt: str
    name: str
    value: object

    def decoded(self) -> str:
        """The JSON array before encoding: ``[salt, name, value]``.

        The separators are the **spaced** ones, which is json's own default and what the IETF
        reference implementation emits. They are stated rather than inherited because the encoded
        form is what gets hashed, so tightening them to ``(",", ":")`` would change the digest of
        every disclosure this mints -- a thing a maintainer might well do on sight, having noticed
        that ``mint._json_bytes`` uses the compact form for the payload.

        No verifier depends on this. A disclosure is digested as received rather than as we would
        have written it, so an issuer using either form interoperates. This governs only what we
        emit.
        """
        return json.dumps([self.salt, self.name, self.value], separators=(", ", ": "))

    def encoded(self) -> str:
        """Base64url of the UTF-8 JSON, unpadded — the string that appears after the ``~``."""
        return _b64(self.decoded().encode("utf-8"))

    def digest(self) -> str:
        """The ``_sd`` entry: base64url of SHA-256 over the **encoded** string.

        Over the encoded form, not the JSON behind it. Hashing the decoded bytes produces
        disclosures that verify against code which made the same mistake and against nothing else.
        """
        return _b64(hashlib.sha256(self.encoded().encode("ascii")).digest())


def _b64(raw: bytes) -> str:
    return urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def disclosures_from_aggregate(aggregate) -> tuple[Disclosure, ...]:
    """Map an ACDC v2 aggregate section to the disclosures a derivative can carry.

    ``aggregate`` is the uncompacted form: the AGID at index 0, then one entry per block, each
    either a mapping (revealed) or a bare SAID string (withheld).

    Withheld blocks map to nothing. That is the whole point of them, and emitting a claim for a
    value we never saw would be inventing evidence rather than deriving it.

    The salt is the block's own ``u`` nonce rather than a fresh one, so the disclosure's digest is
    a function of what the issuer already committed to. A derivative therefore cannot assert a
    blinding the source ACDC never made.
    """
    found = []
    for entry in aggregate[1:]:
        if not isinstance(entry, dict):
            continue  # a bare SAID: this block was withheld, so there is nothing to disclose
        claims = [key for key in entry if key not in _STRUCTURAL]
        if len(claims) != 1:
            raise errors.BLOCK_CLAIM_COUNT(count=len(claims), claims=sorted(claims))
        claim = claims[0]
        if claim not in CLAIM_NAMES:
            raise errors.UNNAMED_CLAIM(claim=claim)
        found.append(
            Disclosure(salt=entry["u"], name=CLAIM_NAMES[claim], value=entry[claim])
        )
    return tuple(found)
