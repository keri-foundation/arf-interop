"""Generative tests: properties that must hold for inputs nobody thought to write (T8, ``3b2d``).

Every gap this repo has found came from an input somebody had not imagined. Two of them —
non-integer time claims and unbounded recursion — escaped as uncaught `TypeError` and
`RecursionError`, outside the error contract entirely, while branch coverage sat at 100% because
there was no branch to cover. That is precisely the shape Hypothesis is for, and none of the five
SD-JWT implementations read for this work uses it.

Four properties, in descending order of how much they would hurt to lose.

**Nothing escapes the error contract.** Any input at all either produces a `Verdict` or raises a
`BakoboError` with a code. `tests/test_registry.py` asserts this for every code we mint; this
asserts the other direction, that there is no input for which we mint nothing at all.

**A credential we mint is one we verify**, with the claims coming back equal to the claims that went
in — across arbitrary claim names and every JSON value shape.

**Mutation degrades safely.** A token with a byte changed either refuses with a code or resolves to
a subset of what the original resolved to. It may never gain a claim.

**The status-list packing round-trips** at every width, which is arithmetic and therefore exactly
what generative testing is best at.

The example database is not committed (`.gitignore`). A failure Hypothesis finds gets pinned as an
`@example` in the test that found it, which is readable and reviewable where a blob of shrunk inputs
is not — and it puts the regression in the same place as the reasoning about it.
"""

import datetime
import json

import pytest
from bakobo.errors import BakoboError
from hypothesis import HealthCheck, assume, example, given, settings
from hypothesis import strategies as st

from arf_interop.disclosures import Disclosure
from arf_interop.mint import MIN_SALT_CHARS, STRUCTURAL_KEYS
from arf_interop.status import WIDTHS
from arf_interop.verify import MAX_TOKEN_BYTES, verify_eaa

ISSUED = datetime.datetime(2026, 8, 28, 12, 0, 0, tzinfo=datetime.timezone.utc)
SOON = ISSUED + datetime.timedelta(minutes=1)

SLOW = settings(max_examples=60, deadline=None,
                suppress_health_check=[HealthCheck.function_scoped_fixture])
"""Sixty rather than Hypothesis's default hundred, and no deadline.

Every example here builds or verifies a real ECDSA-signed token, so these rows cost roughly a
thousand times what a pure-function property does. Sixty is the point where the suite still runs in
seconds; if a property here needs more, it wants a nightly job rather than a bigger number in a
test everyone waits on.
"""

# --- the strategies ---

object_keys = st.text(min_size=1, max_size=12).filter(
    lambda key: key not in STRUCTURAL_KEYS)
"""Keys inside a disclosed value, minus the three RFC 9901 reserves.

Excluded because the mint refuses them and is right to — a value carrying ``_sd`` or ``...`` is a
credential we could mint and could not verify. Their refusal has its own rows in
``test_privacy.py``; leaving them in the strategy would make the round-trip property fail on
correct behaviour, which is a strategy bug rather than a finding.

That distinction is the whole discipline of generative testing: when a property fails, decide
whether the code is wrong or the property claimed too much. Here the property claimed too much —
but only after the same strategy had found four things where the code was wrong.
"""

json_values = st.recursive(
    st.none() | st.booleans() | st.integers(min_value=-2**53, max_value=2**53)
    | st.floats(allow_nan=False, allow_infinity=False, width=32)
    | st.text(max_size=40),
    lambda children: st.lists(children, max_size=4) | st.dictionaries(
        object_keys, children, max_size=4),
    max_leaves=8,
)
"""Any value JSON can carry, nested up to a handful of leaves.

Nested on purpose: a disclosed value that is itself an object or array is where the resolution walk
and the bookkeeping-stripping have to agree with each other, and it is the shape that produced the
recursive-disclosure gap in the first place.
"""

claim_names = st.text(
    alphabet=st.characters(min_codepoint=33, max_codepoint=0x2FFF, blacklist_categories=("Cs",)),
    min_size=1, max_size=24,
).filter(lambda name: name not in STRUCTURAL_KEYS + ("vct", "iss", "iat", "exp"))
"""Claim names including non-ASCII, minus the ones that are reserved or would collide.

The reserved names have their own refusals in ``test_rfc9901_rules.py``; excluding them here keeps
this property about round-tripping rather than re-testing those.
"""

salts = st.text(alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
                min_size=MIN_SALT_CHARS, max_size=32)


@st.composite
def disclosure_sets(draw, max_size=4):
    """Disclosures with distinct names and distinct salts, as a real credential has."""
    count = draw(st.integers(min_value=0, max_value=max_size))
    names = draw(st.lists(claim_names, min_size=count, max_size=count, unique=True))
    chosen = draw(st.lists(salts, min_size=count, max_size=count, unique=True))
    values = draw(st.lists(json_values, min_size=count, max_size=count))
    return tuple(Disclosure(salt=s, name=n, value=v)
                 for s, n, v in zip(chosen, names, values))


# --- property 1: nothing escapes the error contract ---

@given(st.binary(max_size=400))
@example(b"")
@example(b"~")
@example(b"~~~~~~~~")
@example(b"." * 300)
@settings(max_examples=300, deadline=None)
def test_arbitrary_bytes_either_verify_or_raise_a_coded_error(raw):
    """**The invariant that matters most, from the other side.**

    ``test_registry.py`` asserts every code we mint has a raise site. This asserts there is no input
    for which we mint nothing at all — no bare ``TypeError``, no ``RecursionError``, no
    ``binascii.Error`` leaking out of a decoder. Two real findings were exactly that.

    Nothing here should ever reach a ``Verdict``: the anchors are empty, so a token that got as far
    as a chain walk has nowhere to walk to.
    """
    try:
        verify_eaa(token=raw.decode("latin-1"), anchors=[], now=SOON)
    except BakoboError as refusal:
        assert refusal.code
    else:  # pragma: no cover - reaching here is the failure this test exists to catch
        pytest.fail("an arbitrary byte string verified against no anchors")


@given(st.text(max_size=400))
@settings(max_examples=300, deadline=None)
def test_arbitrary_text_does_the_same(raw):
    """Separately from bytes, because the decoders in the path are string-oriented.

    ``latin-1`` above produces every byte and no interesting Unicode; this produces surrogates,
    combining marks and astral-plane characters, which is what a base64 decoder trips over.
    """
    try:
        verify_eaa(token=raw, anchors=[], now=SOON)
    except BakoboError as refusal:
        assert refusal.code
    else:  # pragma: no cover
        pytest.fail("arbitrary text verified against no anchors")


@given(st.lists(st.text(max_size=30), max_size=8))
@settings(max_examples=200, deadline=None)
def test_arbitrary_tilde_framing_does_the_same(parts):
    """Tokens shaped like the real thing — the right separators, nothing else right.

    Random bytes almost never contain a ``~``, so the framing path barely gets exercised by the two
    rows above. This aims straight at it.
    """
    try:
        verify_eaa(token="~".join(parts), anchors=[], now=SOON)
    except BakoboError as refusal:
        assert refusal.code
    else:  # pragma: no cover
        pytest.fail("a tilde-framed string verified against no anchors")


# --- property 2: what we mint, we verify ---

@given(disclosures=disclosure_sets())
@SLOW
def test_anything_we_mint_verifies_back_to_what_went_in(disclosures, foreign_issuer):
    """Round trip across arbitrary claim names, values and shapes.

    The one property a producer and a verifier in the same repository can genuinely establish about
    each other. It says nothing about interoperability — that is what the vendored corpora are for —
    and everything about the two halves not drifting apart.
    """
    token = foreign_issuer.mint(disclosures=disclosures)

    claims = verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON).claims

    for item in disclosures:
        assert claims[item.name] == item.value


@given(disclosures=disclosure_sets())
@SLOW
def test_no_bookkeeping_ever_survives_into_the_claims(disclosures, foreign_issuer):
    """``_sd`` and ``_sd_alg`` gone at every depth, for any shape of disclosed value.

    The nested cases are the point: a disclosed value can itself be an object, and a stripping pass
    that only looked at the top level would pass every hand-written fixture.
    """
    token = foreign_issuer.mint(disclosures=disclosures)

    claims = verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON).claims

    assert _structural_keys_in(claims) == set()


@given(disclosures=disclosure_sets(), floor=st.integers(min_value=0, max_value=12))
@SLOW
def test_padding_never_changes_what_resolves(disclosures, floor, foreign_issuer):
    """T6's guarantee as a property: decoys are invisible to a verifier, whatever the floor.

    A decoy a verifier could tell from a withheld disclosure would announce the padding and buy
    nothing, so this is the privacy claim rather than a nicety.
    """
    assume(floor == 0 or floor >= len(disclosures))
    from arf_interop.certs import x5c_values, x5t_s256
    from arf_interop.mint import sign_sd_jwt
    from cryptography.hazmat.primitives import serialization
    from joserfc.jwk import ECKey

    key = ECKey.import_key(foreign_issuer.leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    header = {"x5c": x5c_values([foreign_issuer.leaf, foreign_issuer.anchor]),
              "x5t#S256": x5t_s256(foreign_issuer.leaf)}
    claims = {"vct": "urn:example:age", "iss": "https://issuer.test",
              "iat": int(ISSUED.timestamp()), "exp": int(ISSUED.timestamp()) + 3600}

    plain = sign_sd_jwt(disclosures=disclosures, claims=claims, key=key, header=header)
    padded = sign_sd_jwt(disclosures=disclosures, claims=claims, key=key, header=header,
                         minimum_digests=floor)

    anchors = [foreign_issuer.anchor]
    assert (verify_eaa(token=plain, anchors=anchors, now=SOON).claims
            == verify_eaa(token=padded, anchors=anchors, now=SOON).claims)


def _structural_keys_in(node, found=None) -> set:
    """Reserved keys appearing as *keys*, at any depth.

    Structurally rather than by substring, which matters more than it looks: a legitimate claim
    whose *value* is the string ``"_sd"`` renders into the JSON and a substring check calls it a
    leak. The hand-written rows in ``test_reference_vectors.py`` search the rendered text and are
    fine there, because those fixtures have no such value — this one generates them.
    """
    found = set() if found is None else found
    if isinstance(node, dict):
        found |= {k for k in node if k in STRUCTURAL_KEYS}
        for value in node.values():
            _structural_keys_in(value, found)
    elif isinstance(node, list):
        for value in node:
            _structural_keys_in(value, found)
    return found


# --- property 3: mutation degrades safely ---

@given(disclosures=disclosure_sets(max_size=3),
       position=st.integers(min_value=0), flip=st.integers(min_value=1, max_value=255))
@SLOW
def test_a_mutated_token_never_gains_a_claim(disclosures, position, flip, foreign_issuer):
    """**The safety direction, which is the one worth stating as a property.**

    Change any byte and one of two things must happen: a coded refusal, or a verdict whose claims
    are a subset of the original's. Never a claim the issuer did not sign for, and never a value
    different from the one they did.

    A subset rather than equality because dropping a disclosure is a legitimate mutation — that is
    what selective disclosure *is*, and a holder does it on purpose.
    """
    token = foreign_issuer.mint(disclosures=disclosures)
    honest = verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON).claims

    raw = bytearray(token.encode("ascii"))
    raw[position % len(raw)] ^= flip
    mutated = raw.decode("latin-1")
    assume(mutated != token)

    try:
        claims = verify_eaa(token=mutated, anchors=[foreign_issuer.anchor], now=SOON).claims
    except BakoboError as refusal:
        assert refusal.code
        return

    for name, value in claims.items():
        assert name in honest, f"mutation introduced the claim {name!r}"
        assert honest[name] == value, f"mutation changed the value of {name!r}"


@given(disclosures=disclosure_sets(max_size=4), keep=st.data())
@SLOW
def test_dropping_disclosures_drops_exactly_those_claims(disclosures, keep, foreign_issuer):
    """Selective disclosure, generatively: any subset presents, and presents only itself.

    Hand-written rows check one subset. This checks that no particular subset is special — which is
    where an implementation that resolved by position rather than by digest would come apart.
    """
    token = foreign_issuer.mint(disclosures=disclosures)
    chosen = keep.draw(st.lists(st.sampled_from(disclosures), unique_by=lambda d: d.name)
                       if disclosures else st.just([]))

    parts = token.split("~")
    encoded = {d.encoded() for d in chosen}
    trimmed = "~".join([parts[0], *[p for p in parts[1:-1] if p in encoded], ""])

    claims = verify_eaa(token=trimmed, anchors=[foreign_issuer.anchor], now=SOON).claims

    for item in disclosures:
        if item in chosen:
            assert claims[item.name] == item.value
        else:
            assert item.name not in claims


# --- property 4: the status-list arithmetic ---

@given(bits=st.sampled_from(WIDTHS), statuses=st.data())
@settings(max_examples=100, deadline=None)
def test_a_packed_status_list_reads_back_entry_by_entry(bits, statuses):
    """Pure arithmetic over the packing, which is what generative testing is best at.

    The published vectors in ``test_status_vectors.py`` prove we agree with the specification about
    six particular lists. This proves the shift arithmetic holds for any list, at any width, at
    every index — including the byte boundaries a hand-picked example tends to miss.
    """
    from arf_interop.status import StatusList

    values = statuses.draw(st.lists(st.integers(min_value=0, max_value=(1 << bits) - 1),
                                    min_size=1, max_size=64))
    per_byte = 8 // bits
    packed = bytearray((len(values) + per_byte - 1) // per_byte)
    for i, value in enumerate(values):
        packed[i // per_byte] |= value << ((i % per_byte) * bits)

    listing = StatusList(uri="https://example.test/l", bits=bits,
                         size=len(packed) * per_byte, _packed=bytes(packed))

    for i, expected in enumerate(values):
        assert listing.status(i) == expected, f"index {i} at {bits} bits"


@given(bits=st.sampled_from(WIDTHS), index=st.integers(min_value=0, max_value=10_000))
@settings(max_examples=200, deadline=None)
def test_an_index_past_the_end_is_always_a_coded_refusal(bits, index):
    """Never an ``IndexError``, whatever the width and however far past the end."""
    from arf_interop import errors
    from arf_interop.status import StatusList

    listing = StatusList(uri="https://example.test/l", bits=bits,
                         size=8 // bits, _packed=b"\x00")
    assume(index >= listing.size)

    with pytest.raises(BakoboError) as caught:
        listing.status(index)

    assert caught.value.code == errors.STATUS_INDEX_OUT_OF_RANGE.code


# --- the door, which every property above depends on ---

@given(size=st.integers(min_value=MAX_TOKEN_BYTES + 1, max_value=MAX_TOKEN_BYTES + 4096))
@settings(max_examples=20, deadline=None)
def test_anything_past_the_size_bound_is_refused_before_it_is_parsed(size):
    """The bound is what keeps the properties above from being a way to spend a machine.

    Checked generatively because the interesting case is *just* past the boundary, and a
    hand-written row picks one value there.
    """
    from arf_interop import errors

    with pytest.raises(BakoboError) as caught:
        verify_eaa(token="a" * size, anchors=[], now=SOON)

    assert caught.value.code == errors.OVERSIZE_TOKEN.code


# --- pinned regressions: what the properties above found, as rows that always run ---
#
# A property that found a bug is a poor guard against it coming back, because it only re-finds it
# when the generator happens to. Each of these is the shrunk case, written out, so the fix has a
# test that fails deterministically -- and so the finding sits next to the property that produced
# it rather than in a database nobody reads.

def test_a_certificate_whose_public_key_is_corrupt_is_refused(foreign_issuer, raises_code):
    """A flipped bit in an EC point: the certificate loads, and the key will not.

    ``cryptography`` raises a bare ``ValueError: Invalid key`` from ``public_key()``. The third
    uncoded exception this repo has had, and the first found by a machine rather than by reading.
    """
    from arf_interop import errors

    corrupted = _with_corrupt_key(foreign_issuer)

    with raises_code(errors.UNUSABLE_PUBLIC_KEY):
        verify_eaa(token=corrupted, anchors=[foreign_issuer.anchor], now=SOON)


def test_a_header_that_is_valid_json_but_not_an_object_is_refused(raises_code):
    """``"M0"`` base64-decodes to the byte ``3``, which is the JSON integer 3.

    Every reader downstream then called ``.get`` on an int. Valid at one layer, a type nobody
    checked at the next — the fourth uncoded exception, and the same shape as the other three.
    """
    from arf_interop import errors

    with raises_code(errors.MALFORMED_HEADER):
        verify_eaa(token="M0.e30.x~", anchors=[], now=SOON)


def test_a_certificate_with_a_corrupt_issuer_name_is_refused(foreign_issuer, raises_code):
    """DER parsing is lazy, so a corrupt field surfaces from whichever check reads it first.

    Before ``_materialize`` this escaped as ``ValueError: error parsing asn1 value`` from the middle
    of the chain walk, pointing at a validity check rather than at a malformed certificate.
    """
    from arf_interop import errors

    with raises_code(errors.MALFORMED_CHAIN):
        verify_eaa(token=_with_corrupt_field(foreign_issuer),
                   anchors=[foreign_issuer.anchor], now=SOON)


def _rewrite_chain(issuer, mangle, index=0):
    """Re-sign a token whose ``x5c`` certificate at ``index`` has been altered by ``mangle``."""
    import base64 as b64

    parts = issuer.mint(disclosures=()).split("~")
    head, payload, signature = parts[0].split(".")
    header = json.loads(
        __import__("base64").urlsafe_b64decode(head + "=" * (-len(head) % 4)))
    der = bytearray(b64.b64decode(header["x5c"][index]))
    mangle(der)
    header["x5c"][index] = b64.b64encode(bytes(der)).decode("ascii")
    header.pop("x5t#S256", None)  # the thumbprint would refuse first, for a different reason
    rewritten = b64.urlsafe_b64encode(
        json.dumps(header, separators=(",", ":")).encode()).rstrip(b"=").decode("ascii")
    return "~".join([".".join([rewritten, payload, signature]), *parts[1:]])


def _with_corrupt_key(issuer):
    """Break the CA's SubjectPublicKeyInfo, which loads and then will not produce a key.

    The *CA* rather than the leaf, and the distinction is the whole reason this is reachable. A
    corrupt leaf key changes the leaf's own tbsCertificate, so its signature fails first and the
    verifier says ``BROKEN_CHAIN`` — correctly. Nothing verifies the top certificate's signature
    from inside the chain, so its key is asked for before anything has had cause to doubt it.
    """
    def mangle(der):
        # The BIT STRING holding an uncompressed EC point; 0x04 is the marker that says so.
        marker = der.rindex(b"\x03\x42\x00\x04")
        der[marker + 3] = 0x09
    return _rewrite_chain(issuer, mangle, index=1)


def _with_corrupt_field(issuer):
    """Break the issuer Name's inner encoding, which DER parsing only notices when asked."""
    def mangle(der):
        marker = der.index(b"Example EU CA")
        der[marker - 2] = 0x7F  # a length longer than the value that follows it
    return _rewrite_chain(issuer, mangle)


def test_a_status_claim_that_is_not_an_object_does_not_crash_the_verifier(foreign_issuer):
    """``status`` has structural meaning and is still just a claim, so it can be a boolean.

    ``(claims.get("status") or {}).get("status_list")`` reads ``True`` as truthy and then calls
    ``.get`` on it. The idiom is everywhere in JSON-handling code and is wrong wherever the value is
    attacker-influenced. Found generatively; the same shape in ``cnf`` was fixed alongside it.
    """
    token = foreign_issuer.mint(
        disclosures=(Disclosure(salt="0ABzZWRpYWdldmVjbm9uYzA0", name="status", value=True),))

    verdict = verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON,
                         status_resolver=lambda uri: b"never fetched")

    assert verdict.claims["status"] is True
    assert verdict.revocation_checked is False


def test_a_cnf_claim_that_is_not_an_object_does_not_crash_the_verifier(
        foreign_issuer, raises_code):
    """The same, in the claim that decides whether a key-binding JWT can be checked at all."""
    from arf_interop import errors

    token = foreign_issuer.mint(
        disclosures=(Disclosure(salt="0ABzZWRpYWdldmVjbm9uYzA0", name="cnf", value="not-a-key"),))
    presented = token.rsplit("~", 1)[0] + "~"

    with raises_code(errors.KEY_BINDING_MISMATCH):
        verify_eaa(token=presented + "a.b.c", anchors=[foreign_issuer.anchor], now=SOON)


def test_a_signed_payload_that_is_not_an_object_is_refused(foreign_issuer, raises_code):
    """The same type confusion one layer in, on bytes that carry a valid signature.

    A signature proves who wrote the bytes and nothing about their shape: an issuer under a trusted
    anchor can sign the number 3. Reached by re-signing a scalar payload with the issuer's own key,
    which is what makes it a different case from the header row above rather than the same one.
    """
    from arf_interop import errors

    with raises_code(errors.MALFORMED_HEADER):
        verify_eaa(token=_signing(foreign_issuer, b"3"),
                   anchors=[foreign_issuer.anchor], now=SOON)


def test_a_signed_payload_that_is_not_json_at_all_is_refused(foreign_issuer, raises_code):
    """And the neighbouring branch: signed bytes that no parser will read."""
    from arf_interop import errors

    with raises_code(errors.MALFORMED_HEADER):
        verify_eaa(token=_signing(foreign_issuer, b"not json"),
                   anchors=[foreign_issuer.anchor], now=SOON)


def test_a_key_binding_jwt_whose_payload_is_not_an_object_is_refused(
        foreign_issuer, holder_pair, raises_code):
    """Third instance of the same shape, in the holder's proof rather than the issuer's token."""
    from arf_interop import errors
    from joserfc import jws

    from arf_interop.registry import registry
    from .test_key_binding import bound_token

    jwk, _ = holder_pair
    issued = bound_token(foreign_issuer, jwk)
    presented = issued.rsplit("~", 1)[0] + "~"
    kb = jws.serialize_compact({"alg": "ES256", "typ": "kb+jwt"}, b"3", jwk, registry=registry())

    with raises_code(errors.KEY_BINDING_MISMATCH):
        verify_eaa(token=presented + kb, anchors=[foreign_issuer.anchor], now=SOON,
                   audience="https://rp.test", nonce="n-0S6_WzA2Mj")


def _signing(issuer, payload: bytes) -> str:
    """A token whose payload is exactly ``payload``, signed by this issuer's real leaf key."""
    from cryptography.hazmat.primitives import serialization
    from joserfc import jws
    from joserfc.jwk import ECKey

    from arf_interop.certs import x5c_values, x5t_s256
    from arf_interop.mint import TYP
    from arf_interop.registry import registry

    key = ECKey.import_key(issuer.leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    signed = jws.serialize_compact(
        {"alg": "ES256", "typ": TYP,
         "x5c": x5c_values([issuer.leaf, issuer.anchor]), "x5t#S256": x5t_s256(issuer.leaf)},
        payload, key, registry=registry())
    return signed + "~"
