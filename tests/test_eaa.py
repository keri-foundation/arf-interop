"""The EU shape: an electronic attestation of attributes a European verifier can consume (M3).

M2 produced a well-formed SD-JWT. This makes it an *attestation*: a type a verifier can route on,
an issuer it can identify, a lifetime it can enforce, a holder binding where one applies, and the
certificate chain that lets it check the signature without knowing anything about KERI.

What is deliberately not here is `x5u`. CIR 2026/1731 mandates `x5u` + `x5t#S256` for person
identification data, and nothing this repo emits can ever be PID (eIDAS 2 Art. 3(3), 5a(2),
5a(5)(f)). For an EAA the binding text is silent and HAIP 1.0 section 6.1.1 profiles `x5c` with
the chain inline, which is also the cheaper build. See `this.i` @5vqx6k.
"""

import datetime
import json
from base64 import urlsafe_b64decode

import pytest

from arf_interop import errors
from arf_interop.certs import x5c_values, x5t_s256
from arf_interop.eaa import mint_eaa

ISSUED = datetime.datetime(2026, 8, 28, 12, 0, 0, tzinfo=datetime.timezone.utc)


def header_of(token: str) -> dict:
    head = token.split("~")[0].split(".")[0]
    return json.loads(urlsafe_b64decode(head + "=" * (-len(head) % 4)))


def payload_of(token: str) -> dict:
    body = token.split("~")[0].split(".")[1]
    return json.loads(urlsafe_b64decode(body + "=" * (-len(body) % 4)))


# --- M3-1: the certificate encodings, which differ from each other ---

def test_x5c_is_standard_base64_not_base64url(self_signed):
    """RFC 7515 section 4.1.6 says base64, and says explicitly that it is not base64url.

    Confirmed against a real certificate rather than asserted: DER of any length produces `+` and
    `/` often enough that a base64url mix-up shows up here, and no length comparison would catch
    it because both encodings are the same length.
    """
    cert, _ = self_signed
    value = x5c_values([cert])[0]
    assert "-" not in value and "_" not in value, "base64url would use - and _ here"
    assert value.endswith("=") or len(value) % 4 == 0, "standard base64 keeps its padding"


def test_x5t_s256_is_unpadded_base64url(self_signed):
    """RFC 7515 section 4.1.8, and the other half of the asymmetry."""
    cert, _ = self_signed
    value = x5t_s256(cert)
    assert not value.endswith("="), "the thumbprint is unpadded"
    assert "+" not in value and "/" not in value, "standard base64 would use + and / here"
    assert len(value) == 43, "base64url of a 32-byte digest, unpadded"


def test_the_thumbprint_is_over_the_der_not_the_pem(self_signed):
    """Hashing the PEM would produce a stable-looking value that no verifier ever computes."""
    import hashlib
    from base64 import urlsafe_b64encode
    from cryptography.hazmat.primitives import serialization

    cert, _ = self_signed
    der = cert.public_bytes(serialization.Encoding.DER)
    expected = urlsafe_b64encode(hashlib.sha256(der).digest()).rstrip(b"=").decode()
    assert x5t_s256(cert) == expected


def test_a_chain_keeps_its_order_leaf_first(self_signed, chain):
    """RFC 7515: the signing certificate comes first, then each one that certifies the last."""
    leaf, intermediate = chain
    values = x5c_values([leaf, intermediate])
    assert values[0] == x5c_values([leaf])[0]
    assert len(values) == 2


# --- M3-2: the header the EU expects ---

def test_the_header_carries_the_chain_and_the_thumbprint(self_signed):
    cert, key = self_signed
    token = mint_eaa(disclosures=(), vct="urn:bakobo:sedi-age", issuer="https://bakobo.test",
                     chain=[cert], key=key, issued_at=ISSUED, lifetime=datetime.timedelta(minutes=5))
    header = header_of(token)
    assert header["x5c"] == x5c_values([cert])
    assert header["x5t#S256"] == x5t_s256(cert)


def test_the_header_does_not_carry_x5u(self_signed):
    """An EAA is not PID, so the PID-specific x5u mandate does not reach it (@5vqx6k)."""
    cert, key = self_signed
    token = mint_eaa(disclosures=(), vct="x", issuer="https://bakobo.test", chain=[cert],
                     key=key, issued_at=ISSUED, lifetime=datetime.timedelta(minutes=5))
    assert "x5u" not in header_of(token)


def test_a_full_chain_fits_in_the_header(chain):
    """The reason the registry raises joserfc's 512-byte ceiling (tick 3njv).

    Two certificates already exceed the default, and a real EU chain is longer. Left alone this
    surfaces as a token that signs and then cannot be read back.
    """
    from joserfc import jws
    from joserfc.errors import ExceededSizeError
    from joserfc.jws import JWSRegistry

    from tests.conftest import jose_key_for

    leaf, intermediate = chain
    token = mint_eaa(disclosures=(), vct="x", issuer="https://bakobo.test",
                     chain=[leaf, intermediate], key=jose_key_for(leaf), issued_at=ISSUED,
                     lifetime=datetime.timedelta(minutes=5))
    assert len(header_of(token)["x5c"]) == 2

    # And the reason, pinned rather than left implicit: a stock registry cannot read this back.
    stock = JWSRegistry(algorithms=["ES256"])
    with pytest.raises(ExceededSizeError):
        jws.extract_compact(token.split("~")[0].encode(), registry=stock)


# --- M3-3: the payload an attestation needs ---

def test_the_payload_carries_type_issuer_and_timestamps(self_signed):
    cert, key = self_signed
    token = mint_eaa(disclosures=(), vct="urn:bakobo:sedi-age", issuer="https://bakobo.test",
                     chain=[cert], key=key, issued_at=ISSUED,
                     lifetime=datetime.timedelta(minutes=5))
    payload = payload_of(token)
    assert payload["vct"] == "urn:bakobo:sedi-age"
    assert payload["iss"] == "https://bakobo.test"
    assert payload["iat"] == int(ISSUED.timestamp())
    assert payload["exp"] == int(ISSUED.timestamp()) + 300


def test_the_lifetime_has_no_default(self_signed):
    """A derivative's lifetime is the whole revocation posture, so nobody gets a silent one.

    The doctrine is short-lived derivatives over status lists, and a default would be the one
    number a caller never thought about.
    """
    cert, key = self_signed
    with pytest.raises(TypeError):
        mint_eaa(disclosures=(), vct="x", issuer="https://bakobo.test", chain=[cert],
                 key=key, issued_at=ISSUED)


def test_a_long_lifetime_is_refused(self_signed, raises_code):
    """Bound in the code rather than left to a comment.

    CIR 2024/2979 recital 9 endorses limiting an attestation's lifetime as an alternative to
    revocation identifiers, which only works if the lifetime is actually short.
    """
    cert, key = self_signed
    with raises_code(errors.LIFETIME_OUT_OF_RANGE):
        mint_eaa(disclosures=(), vct="x", issuer="https://bakobo.test", chain=[cert], key=key,
                 issued_at=ISSUED, lifetime=datetime.timedelta(days=2))


def test_an_issued_at_without_a_timezone_is_refused(self_signed, raises_code):
    """A naive datetime silently means local time, and exp would then be wrong by hours."""
    cert, key = self_signed
    with raises_code(errors.NAIVE_TIME):
        mint_eaa(disclosures=(), vct="x", issuer="https://bakobo.test", chain=[cert], key=key,
                 issued_at=datetime.datetime(2026, 8, 28, 12, 0, 0),
                 lifetime=datetime.timedelta(minutes=5))


# --- M3-4: holder binding ---

def test_a_holder_key_becomes_a_cnf_claim(self_signed, holder_jwk):
    """cnf is what makes the token non-replayable: the holder proves possession with a KB-JWT."""
    cert, key = self_signed
    token = mint_eaa(disclosures=(), vct="x", issuer="https://bakobo.test", chain=[cert], key=key,
                     issued_at=ISSUED, lifetime=datetime.timedelta(minutes=5),
                     holder_key=holder_jwk)
    cnf = payload_of(token)["cnf"]
    assert cnf["jwk"]["kty"] == "EC"
    assert cnf["jwk"]["crv"] == "P-256"
    assert "d" not in cnf["jwk"], "the private half must never reach the payload"


def test_without_a_holder_key_there_is_no_cnf(self_signed):
    """A bearer token is a real choice, and an empty cnf would misrepresent it as bound."""
    cert, key = self_signed
    token = mint_eaa(disclosures=(), vct="x", issuer="https://bakobo.test", chain=[cert], key=key,
                     issued_at=ISSUED, lifetime=datetime.timedelta(minutes=5))
    assert "cnf" not in payload_of(token)


def test_a_zero_or_negative_lifetime_is_refused(self_signed, raises_code):
    """A token that expires at or before the moment it is issued is nobody's intent.

    Worth its own refusal rather than letting the arithmetic produce it: exp <= iat reads to a
    verifier as an expired credential, so the mint would be manufacturing something dead and the
    caller would learn about it from the other side of the wire.
    """
    cert, key = self_signed
    for span in (datetime.timedelta(0), datetime.timedelta(seconds=-1)):
        with raises_code(errors.LIFETIME_OUT_OF_RANGE):
            mint_eaa(disclosures=(), vct="x", issuer="https://bakobo.test", chain=[cert],
                     key=key, issued_at=ISSUED, lifetime=span)
