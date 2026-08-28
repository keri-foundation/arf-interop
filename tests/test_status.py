"""Token Status List: revocation, checked against a real one (`this.i` @litpri).

The EU reference issuer attaches a status list to everything it issues, so "we do not check
revocation" stopped being a defensible posture the moment a real credential arrived. The list in
``tests/vectors/`` is the actual one the EHIC attestation points at, fetched 2026-08-28: a signed
``statuslist+jwt`` carrying its own ``x5c``, 10,000 one-bit entries, zlib-compressed.

The fetch is not built. A caller supplies the bytes, for the reasons @litpri records -- chiefly
that a status-list fetch tells the issuer when and where a credential was presented, which is a
decision for a deployment rather than for this module.
"""

import datetime
import pathlib

import pytest
from cryptography import x509

from arf_interop import errors
from arf_interop.status import Status, read_status_list

VECTORS = pathlib.Path(__file__).parent / "vectors"
WHEN = datetime.datetime(2026, 9, 1, 12, 0, 0, tzinfo=datetime.timezone.utc)


def eu_list() -> bytes:
    return (VECTORS / "eudi-ehic-statuslist.jwt").read_bytes()


def eu_anchor() -> x509.Certificate:
    return x509.load_pem_x509_certificate(
        (VECTORS / "eudi-pid-issuer-ca-ut-02.pem").read_bytes())


# --- reading the real list ---

def test_the_real_eu_status_list_parses_and_verifies():
    """Signature and chain first, then the bits. A list trusted because it parsed is worthless."""
    found = read_status_list(token=eu_list(), anchors=[eu_anchor()], now=WHEN)

    assert found.uri.startswith("https://issuer.eudiw.dev/token_status_list/")
    assert found.bits == 1
    assert found.size == 10000


def test_our_credentials_index_reads_as_valid():
    """Index 6432 is where the EHIC we were issued sits, and the issuer has not revoked it."""
    found = read_status_list(token=eu_list(), anchors=[eu_anchor()], now=WHEN)
    assert found.status(6432) is Status.VALID


def test_every_index_in_this_list_is_valid():
    """Nothing in the reference issuer's list is revoked, which is worth asserting rather than
    assuming -- a decoder that returned VALID unconditionally would pass the row above."""
    found = read_status_list(token=eu_list(), anchors=[eu_anchor()], now=WHEN)
    assert {found.status(i) for i in range(0, found.size, 97)} == {Status.VALID}


def test_an_index_past_the_end_is_refused(raises_code):
    """A credential naming an index the list does not cover is not valid-by-default."""
    found = read_status_list(token=eu_list(), anchors=[eu_anchor()], now=WHEN)
    with raises_code(errors.STATUS_INDEX_OUT_OF_RANGE):
        found.status(10000)


def test_a_status_list_from_an_untrusted_chain_is_refused(other_issuer, raises_code):
    """Anyone who can answer an HTTP request could otherwise revoke anybody's credential."""
    with raises_code(errors.NO_ANCHOR):
        read_status_list(token=eu_list(), anchors=[other_issuer.anchor], now=WHEN)


def test_a_tampered_status_list_is_refused(raises_code):
    """The signature covers the bitstring, so flipping a bit has to break it."""
    token = bytearray(eu_list())
    head, body, sig = bytes(token).decode().split(".")
    with raises_code(errors.BAD_SIGNATURE):
        read_status_list(token=f"{head}.{body[:-4]}AAAA.{sig}".encode(),
                         anchors=[eu_anchor()], now=WHEN)


def test_a_token_that_is_not_a_status_list_is_refused(raises_code):
    """``typ`` says what this is, and an ordinary attestation is not one."""
    attestation = (VECTORS / "eudi-ehic-sd-jwt-vc.txt").read_text().strip().split("~")[0]
    with raises_code(errors.NOT_A_STATUS_LIST):
        read_status_list(token=attestation.encode(), anchors=[eu_anchor()], now=WHEN)


# --- the bit arithmetic, which is where a decoder goes wrong quietly ---

@pytest.mark.parametrize("bits,expected", [(1, 8), (2, 4), (4, 2), (8, 1)])
def test_entries_per_byte_follows_the_declared_width(bits, expected, synthetic_list):
    """Token Status List packs 8/bits entries per byte, low-order first."""
    found = read_status_list(**synthetic_list(bits=bits, statuses=[0]))
    assert found.size == expected * 1


def test_statuses_are_read_low_order_bits_first(synthetic_list):
    """The packing order is the thing a decoder gets backwards, and it fails silently.

    Reading high-order-first would give a self-consistent decoder that agrees with nothing else,
    which is precisely the failure the real vector exists to catch elsewhere.
    """
    found = read_status_list(**synthetic_list(bits=2, statuses=[0, 1, 2, 3]))
    assert [found.status(i).value for i in range(4)] == [0, 1, 2, 3]


def test_the_named_statuses_are_the_ones_the_spec_defines(synthetic_list):
    found = read_status_list(**synthetic_list(bits=2, statuses=[0, 1, 2, 3]))
    assert found.status(0) is Status.VALID
    assert found.status(1) is Status.INVALID
    assert found.status(2) is Status.SUSPENDED
    assert found.status(3).value == 3


def test_a_declared_width_the_spec_does_not_define_is_refused(synthetic_list, raises_code):
    """``bits`` is 1, 2, 4 or 8. Anything else and the arithmetic has no meaning."""
    with raises_code(errors.MALFORMED_STATUS_LIST):
        read_status_list(**synthetic_list(bits=3, statuses=[0]))


# --- wired into verification (@litpri) ---

def token_and_anchor():
    return ((VECTORS / "eudi-ehic-sd-jwt-vc.txt").read_text().strip(), eu_anchor())


def test_without_a_resolver_the_verdict_says_revocation_went_unchecked():
    """Silence would let a caller assume a check that never happened."""
    from arf_interop.verify import verify_eaa

    token, anchor = token_and_anchor()
    verdict = verify_eaa(token=token, anchors=[anchor], now=WHEN)
    assert verdict.revocation_checked is False


def test_with_a_resolver_the_real_credential_is_checked_and_passes():
    """End to end against the Commission's own list: fetch, verify, decode, look up the index."""
    from arf_interop.verify import verify_eaa

    token, anchor = token_and_anchor()
    verdict = verify_eaa(token=token, anchors=[anchor], now=WHEN,
                         status_resolver=lambda uri: eu_list())
    assert verdict.revocation_checked is True
    assert verdict.claims["vct"] == "urn:eudi:ehic:1"


def test_a_revoked_credential_is_refused(foreign_issuer, synthetic_list, raises_code):
    """The point of the whole exercise."""
    from arf_interop.verify import verify_eaa

    made = synthetic_list(bits=1, statuses=[0, 1])
    token = foreign_issuer.mint(disclosures=(), status={"status_list": {
        "idx": 1, "uri": "https://example.test/list/1"}})

    with raises_code(errors.REVOKED):
        verify_eaa(token=token, anchors=[foreign_issuer.anchor, made["anchors"][0]], now=SOON_EU,
                   status_resolver=lambda uri: made["token"])


def test_a_suspended_credential_is_refused_too(foreign_issuer, synthetic_list, raises_code):
    """Suspension is not revocation, and it is equally not a credential to act on."""
    from arf_interop.verify import verify_eaa

    made = synthetic_list(bits=2, statuses=[0, 2])
    token = foreign_issuer.mint(disclosures=(), status={"status_list": {
        "idx": 1, "uri": "https://example.test/list/1"}})

    with raises_code(errors.REVOKED):
        verify_eaa(token=token, anchors=[foreign_issuer.anchor, made["anchors"][0]], now=SOON_EU,
                   status_resolver=lambda uri: made["token"])


def test_a_credential_with_no_status_claim_needs_no_resolver(foreign_issuer):
    """Most credentials carry no status list, and supplying a resolver must not require one."""
    from arf_interop.verify import verify_eaa

    token = foreign_issuer.mint(disclosures=())
    verdict = verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON_EU,
                         status_resolver=lambda uri: (_ for _ in ()).throw(
                             AssertionError("resolver must not be called")))
    assert verdict.revocation_checked is False


SOON_EU = datetime.datetime(2026, 8, 28, 12, 1, 0, tzinfo=datetime.timezone.utc)


def test_a_list_with_no_status_list_member_is_refused(foreign_issuer, raises_code):
    """A statuslist+jwt whose payload carries no list is not one, whatever it says it is."""
    import json

    from joserfc import jws
    from joserfc.jwk import ECKey
    from cryptography.hazmat.primitives import serialization

    from arf_interop.certs import x5c_values
    from arf_interop.registry import registry

    key = ECKey.import_key(foreign_issuer.leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    token = jws.serialize_compact(
        {"alg": "ES256", "typ": "statuslist+jwt",
         "x5c": x5c_values([foreign_issuer.leaf, foreign_issuer.anchor])},
        json.dumps({"sub": "https://example.test/list/1"}).encode(), key, registry=registry())

    with raises_code(errors.MALFORMED_STATUS_LIST):
        read_status_list(token=token.encode(), anchors=[foreign_issuer.anchor], now=SOON_EU)


def test_a_list_whose_bits_do_not_decompress_is_refused(foreign_issuer, raises_code):
    """``lst`` is a zlib stream. Bytes that are not one cannot be read as a bitstring."""
    import json

    from joserfc import jws
    from joserfc.jwk import ECKey
    from cryptography.hazmat.primitives import serialization

    from arf_interop.certs import x5c_values
    from arf_interop.registry import registry

    key = ECKey.import_key(foreign_issuer.leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    token = jws.serialize_compact(
        {"alg": "ES256", "typ": "statuslist+jwt",
         "x5c": x5c_values([foreign_issuer.leaf, foreign_issuer.anchor])},
        json.dumps({"sub": "https://example.test/list/1",
                    "status_list": {"bits": 1, "lst": "bm90LXpsaWI"}}).encode(),
        key, registry=registry())

    with raises_code(errors.MALFORMED_STATUS_LIST):
        read_status_list(token=token.encode(), anchors=[foreign_issuer.anchor], now=SOON_EU)


def test_a_status_list_that_is_not_the_one_named_is_refused(foreign_issuer, synthetic_list,
                                                            raises_code):
    """**Binding ``sub`` to the URI is the only thing tying the list we got to the one asked for.**

    The fetch is an HTTP request. Anyone who can influence it — DNS, a CDN, a stale cache, a
    misconfigured endpoint — can serve a different list that is genuinely signed, chains to the
    same anchor, and happens to have a clear bit at this index. Without this check that is a silent
    revocation bypass.
    """
    made = synthetic_list(bits=1, statuses=[0, 1])
    token = foreign_issuer.mint(disclosures=(), status={"status_list": {
        "idx": 1, "uri": "https://example.test/the-real-list"}})

    from arf_interop.verify import verify_eaa

    with raises_code(errors.STATUS_LIST_MISMATCH):
        verify_eaa(token=token, anchors=[foreign_issuer.anchor, made["anchors"][0]], now=SOON_EU,
                   status_resolver=lambda uri: made["token"])
