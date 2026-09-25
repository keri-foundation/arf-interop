"""KeriSigner.sign_raw: r || s over arbitrary bytes, as COSE_Sign1 ES256 needs (@graxmlag)."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from arf_interop.keri_signer import KeriSigner


async def test_sign_raw_is_a_64_byte_es256_signature_under_the_facets_key(p256_facet):
    signer = KeriSigner(p256_facet)
    data = b"Sig_structure bytes, or anything"
    signature = signer.sign_raw(data)
    assert len(signature) == 64
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    signer.public_key().verify(encode_dss_signature(r, s), data, ec.ECDSA(hashes.SHA256()))
