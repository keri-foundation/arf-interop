"""Fixtures the suite shares."""

import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from joserfc.jwk import ECKey

# Fixed, because a certificate whose validity window moves with the clock makes a failing test
# unreproducible tomorrow.
NOT_BEFORE = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
NOT_AFTER = datetime.datetime(2027, 1, 1, tzinfo=datetime.timezone.utc)


def _jose(private) -> ECKey:
    return ECKey.import_key(
        private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )


def _certify(*, subject_key, subject_name, issuer_key, issuer_name, ca: bool):
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_name)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_name)]))
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    return builder.sign(issuer_key, hashes.SHA256())


@pytest.fixture
def es256_private():
    """A P-256 private key, which is the only curve the EU ecosystem leaves us (plan, M3)."""
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture
def es256_key(es256_private):
    """The same key as joserfc wants it."""
    return _jose(es256_private)


@pytest.fixture
def self_signed(es256_private):
    """A certificate over the signing key, and that key in joserfc form.

    Self-signed is enough for every row about encoding and payload shape. Chain validation is M5's
    problem and wants a real issuer above it.
    """
    cert = _certify(
        subject_key=es256_private, subject_name="arf-interop test signer",
        issuer_key=es256_private, issuer_name="arf-interop test signer", ca=False,
    )
    return cert, _jose(es256_private)


@pytest.fixture
def chain():
    """A leaf certified by an intermediate — two certificates, which the 512-byte default cannot hold."""
    ca_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    intermediate = _certify(
        subject_key=ca_key, subject_name="arf-interop test CA",
        issuer_key=ca_key, issuer_name="arf-interop test CA", ca=True,
    )
    leaf = _certify(
        subject_key=leaf_key, subject_name="arf-interop test signer",
        issuer_key=ca_key, issuer_name="arf-interop test CA", ca=False,
    )
    _KEYS[leaf.fingerprint(hashes.SHA256())] = leaf_key
    return leaf, intermediate


_KEYS: dict = {}
"""Leaf fingerprint to private key, so a test holding a certificate can sign with it."""


def jose_key_for(cert) -> ECKey:
    """The joserfc key matching a certificate the ``chain`` fixture made."""
    return _jose(_KEYS[cert.fingerprint(hashes.SHA256())])


@pytest.fixture
def holder_jwk():
    """A holder's public key, for the ``cnf`` claim that makes a token non-replayable."""
    private = ec.generate_private_key(ec.SECP256R1())
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return ECKey.import_key(public_pem)


# --- heti facets, for the governance rows (M4) ---

@pytest.fixture
async def lockbox(tmp_path):
    """An open lockbox. No witnesses, which keeps the rows fast and is not a posture claim."""
    from heti.anchored.produce import Lockbox

    with Lockbox.create(path=str(tmp_path / "box"), passcode="0123456789abcdefghijk") as box:
        yield box


@pytest.fixture
async def p256_facet(lockbox):
    """A facet on the only curve the EU ecosystem leaves us (heti @xln7d5dw)."""
    from heti.anchored.produce import Algorithm

    return await lockbox.mint(witnesses=(), toad=0, algorithm=Algorithm.P256)


@pytest.fixture
async def other_facet(lockbox):
    """A second P-256 facet, so a certificate can be pointed at the wrong identifier."""
    from heti.anchored.produce import Algorithm

    return await lockbox.mint(witnesses=(), toad=0, algorithm=Algorithm.P256)


@pytest.fixture
async def ed25519_facet(lockbox):
    """heti's default. Fine everywhere in the estate except in front of an EU verifier."""
    return await lockbox.mint(witnesses=(), toad=0)


@pytest.fixture
def test_ca():
    """A certificate authority for the tests.

    Standing in for what M4 leaves open: whether the real CA is a delegated AID operating as an
    issuing CA, or an external one. The governance property under test does not depend on that
    choice, because it comes from the subject key and the KEL anchor rather than from the issuer.
    """
    ca_key = ec.generate_private_key(ec.SECP256R1())
    cert = _certify(subject_key=ca_key, subject_name="arf-interop test CA",
                    issuer_key=ca_key, issuer_name="arf-interop test CA", ca=True)
    return cert, ca_key
