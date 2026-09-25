"""Signing JOSE with a key heti never hands over.

heti's boundary is deliberate: ``OwnFacet.sign`` takes bytes and returns a CESR indexed signature
as qb64, and keripy's ``Siger`` stays inside. So this cannot hand joserfc a private key and let it
sign. It builds the JWS signing input itself, asks the facet for a signature over exactly those
bytes, and converts.

The conversion is smaller than it sounds. A CESR ECDSA signature's ``raw`` is already the 64-byte
``r || s`` that JOSE ES256 defines, so the work is parsing the qb64 envelope off the front and
base64url-encoding what is underneath — not re-encoding a DER structure, which is what the same
job costs coming from most other libraries.
"""

from __future__ import annotations

import json
from base64 import urlsafe_b64encode

from cryptography.hazmat.primitives.asymmetric import ec
from joserfc.jwk import ECKey
from keri.core import coring, indexing

from . import errors

# The CESR public-key code for secp256r1. heti names the algorithm; this module needs the wire
# code, because it reads the key state rather than asking heti to translate.
P256_KEY_CODE = "1AAJ"

CURVE = ec.SECP256R1()


def _b64(raw: bytes) -> str:
    return urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class KeriSigner:
    """A JOSE signer whose private key lives in a heti lockbox and never leaves it.

    Construction refuses anything but P-256, because that is the only curve the EU ecosystem
    accepts (ARF v3.0.0 ``OIA_03`` binds every actor to the ECCG Agreed Cryptographic Mechanisms
    v2.0, which omits EdDSA). Refusing here rather than at signing time means a caller finds out
    before a token is half-built.
    """

    def __init__(self, facet):
        keys = facet.key_state.keys
        if not keys or not keys[0].startswith(P256_KEY_CODE):
            raise errors.WRONG_CURVE(
                aid=facet.aid, code=keys[0][:4] if keys else "no key"
            )
        self._facet = facet

    def public_key(self) -> ec.EllipticCurvePublicKey:
        """The AID's current signing key, as ``cryptography`` wants it for a certificate.

        Read from the key state on every call rather than cached, so a signer held across a
        rotation reports what is true after it — the same posture heti's own facets take.
        """
        verfer = coring.Verfer(qb64=self._facet.key_state.keys[0])
        # CESR carries the compressed point, which is exactly what from_encoded_point reads.
        return ec.EllipticCurvePublicKey.from_encoded_point(CURVE, verfer.raw)

    def public_jwk(self) -> ECKey:
        """The same key as a JWK, for a ``cnf`` claim or an issuer metadata document."""
        from cryptography.hazmat.primitives import serialization

        pem = self.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return ECKey.import_key(pem)

    def sign_raw(self, data: bytes) -> bytes:
        """An ES256 signature over ``data`` as r || s, 32 bytes each: COSE_Sign1's encoding, which
        is also JOSE's, so the mDoc's MSO is signed the same way the SD-JWT is (@graxmlag)."""
        return indexing.Siger(qb64b=self._facet.sign(data=data)).raw

    def sign_compact(self, header: dict, payload: bytes) -> str:
        """Produce a compact JWS over ``payload``, signed by the facet.

        The signing input is ``base64url(header) || "." || base64url(payload)``, exactly as
        RFC 7515 defines it. Building it here rather than letting a JOSE library do it is what
        lets the private key stay behind heti's boundary.
        """
        head = _b64(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        body = _b64(payload)
        signing_input = f"{head}.{body}".encode("ascii")

        siger = indexing.Siger(qb64b=self._facet.sign(data=signing_input))
        # A CESR ECDSA signature's raw is r || s at 32 bytes each, which is the JOSE encoding
        # already. Nothing needs reordering or DER-unwrapping.
        return f"{head}.{body}.{_b64(siger.raw)}"
