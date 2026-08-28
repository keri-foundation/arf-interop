"""Certificate values for the JOSE header.

Two encodings, and they are not the same one. RFC 7515 section 4.1.6 says ``x5c`` entries are
base64 and says explicitly that they are *not* base64url; section 4.1.8 says ``x5t#S256`` is
base64url. Both are the same length over the same input, so a mix-up produces a header that looks
right, passes any length check, and is rejected by every verifier.
"""

from __future__ import annotations

import hashlib
from base64 import b64encode, urlsafe_b64encode

from cryptography.hazmat.primitives import serialization
from cryptography.x509 import Certificate


def _der(cert: Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def x5c_values(chain) -> list[str]:
    """The ``x5c`` header value: standard base64 of each certificate's DER, leaf first.

    Order is part of the meaning. The signing certificate comes first and each one after it
    certifies the one before, so a verifier can walk the chain without reordering it.

    Padding is kept, because standard base64 has it and stripping it is a base64url habit.
    """
    return [b64encode(_der(cert)).decode("ascii") for cert in chain]


def x5t_s256(cert: Certificate) -> str:
    """The ``x5t#S256`` header value: unpadded base64url of SHA-256 over the DER.

    Over the DER, not the PEM. Hashing the PEM gives a stable-looking value that no verifier
    anywhere computes, so it would agree with nothing but itself.
    """
    return urlsafe_b64encode(hashlib.sha256(_der(cert)).digest()).rstrip(b"=").decode("ascii")
