"""Fixtures the suite shares."""

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from joserfc.jwk import ECKey


@pytest.fixture
def es256_private():
    """A P-256 private key, which is the only curve the EU ecosystem leaves us (plan, M3)."""
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture
def es256_key(es256_private):
    """The same key as joserfc wants it."""
    return ECKey.import_key(
        es256_private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
