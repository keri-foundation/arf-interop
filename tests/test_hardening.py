"""Refusals found by reading other implementations' suites, then confirmed against ours.

Three explorer agents read the test suites of the EU's Kotlin and Swift libraries, the IETF
reference implementation, the Italian EUDI toolchain and sd-jwt-js, and reported what those suites
test that ours did not. Every case below was then run against our verifier before being written —
several reported gaps turned out to be already closed, and these are the ones that were real.

Two of them were not refusals at all but uncaught exceptions escaping ``verify_eaa``, which breaks
the invariant ``test_registry.py`` asserts globally: every refusal carries a registered code.
"""

import datetime

import pytest

from arf_interop import errors
from arf_interop.verify import _check_times, _resolve, verify_eaa

NOW = datetime.datetime(2026, 9, 1, 12, 0, tzinfo=datetime.timezone.utc)
ISSUED = datetime.datetime(2026, 8, 28, 12, 0, 0, tzinfo=datetime.timezone.utc)
SOON = ISSUED + datetime.timedelta(minutes=1)


def payload(**extra):
    return {"_sd_alg": "sha-256", **extra}


# --- nbf, which we never read at all ---

def test_a_credential_not_yet_in_force_is_refused(raises_code):
    """``nbf`` is the issuer saying when a credential starts counting, and we ignored it.

    A credential valid from 2030 verified today. This is the cleanest illustration of what 100%
    branch coverage does not buy: ``_check_times`` had no ``nbf`` branch, so there was nothing
    uncovered to notice.
    """
    with raises_code(errors.NOT_YET_VALID):
        _check_times({"nbf": 1893456000, "exp": 4102444800}, now=NOW)


def test_a_credential_already_in_force_passes():
    """The other side, so the check discriminates rather than always refusing."""
    _check_times({"nbf": 1756000000, "exp": 4102444800}, now=NOW)


# --- time claims of the wrong type ---

@pytest.mark.parametrize("claim", ["exp", "iat", "nbf"])
def test_a_time_claim_that_is_not_a_number_is_refused_not_crashed(claim, raises_code):
    """**These escaped as a bare TypeError, with no code and no registry entry.**

    ``moment >= "100"`` raises in Python 3, and the exception left ``verify_eaa`` uncaught. A
    caller catching ``BakoboError`` — which is what the error standard tells them to do — would
    not have caught it.
    """
    with raises_code(errors.MALFORMED_TIME):
        _check_times({claim: "100"}, now=NOW)


@pytest.mark.parametrize("value", [True, [], {}, 1.5, "100"])
def test_only_integers_are_accepted_as_times(value, raises_code):
    """Booleans especially: ``True >= 0`` is valid Python and would silently mean 1970."""
    with raises_code(errors.MALFORMED_TIME):
        _check_times({"exp": value}, now=NOW)


# --- malformed digest containers ---

def test_an_sd_member_that_is_not_a_list_is_refused(raises_code):
    """``_sd`` is an array of digests. A string iterates as characters and matched nothing.

    It happened to be refused, but for the wrong reason — the repeated characters tripped the
    duplicate-digest rule. A refusal that arrives by accident is one a small change can remove.
    """
    with raises_code(errors.MALFORMED_DIGEST_LIST):
        _resolve(payload(_sd="not-a-list"), [])


def test_an_sd_member_containing_a_non_string_is_refused(raises_code):
    """This one was accepted outright and returned empty claims."""
    with raises_code(errors.MALFORMED_DIGEST_LIST):
        _resolve(payload(_sd=[123]), [])


def test_an_array_marker_carrying_extra_keys_is_refused(raises_code):
    """``{"...": digest, "extra": true}`` is not an array-element placeholder.

    We treated it as ordinary data and handed the caller an object containing a raw digest as
    though it were a claim.
    """
    import base64
    import hashlib
    import json

    encoded = base64.urlsafe_b64encode(
        json.dumps(["0ABs", "x"], separators=(",", ":")).encode()).rstrip(b"=").decode()
    digest = base64.urlsafe_b64encode(
        hashlib.sha256(encoded.encode()).digest()).rstrip(b"=").decode()

    with raises_code(errors.MALFORMED_ARRAY_MARKER):
        _resolve(payload(a=[{"...": digest, "extra": True}]), [encoded])


# --- unbounded recursion ---

def test_a_deeply_nested_payload_is_refused_rather_than_overflowing(raises_code):
    """**A RecursionError escaped ``verify_eaa`` uncaught.**

    ``_walk`` recurses per level and the size bound permits tens of thousands of them, so a
    hostile payload could exhaust the stack. The door bounds bytes; this bounds shape.
    """
    deep = payload()
    node = deep
    for _ in range(3000):
        node["n"] = {}
        node = node["n"]

    with raises_code(errors.TOO_DEEP):
        _resolve(deep, [])


def test_an_ordinary_nesting_depth_is_fine():
    """The EU credentials nest two deep; the bound must not be near anything real."""
    nested = payload()
    node = nested
    for _ in range(20):
        node["n"] = {}
        node = node["n"]

    _resolve(nested, [])


# --- a certificate authority presenting itself as the signing certificate ---

def test_a_ca_certificate_cannot_be_its_own_signing_leaf(raises_code):
    """A chain of one, where that one is a trust anchor, validated itself and passed.

    The anchor is its own issuer, so every check found what it was looking for. What is missing is
    the question of whether this certificate is entitled to sign a *credential* — the EU leaf says
    so with ``ca=False`` and ``keyUsage=digitalSignature``, and its CA says the opposite.
    """
    import pathlib

    from cryptography import x509

    from arf_interop.verify import _check_chain

    ca = x509.load_pem_x509_certificate(
        (pathlib.Path(__file__).parent / "vectors" / "eudi-pid-issuer-ca-ut-02.pem").read_bytes())

    with raises_code(errors.NOT_A_SIGNING_CERTIFICATE):
        _check_chain([ca], anchors=[ca],
                     now=datetime.datetime(2026, 8, 28, tzinfo=datetime.timezone.utc))


def test_a_leaf_whose_key_usage_forbids_signing_is_refused(foreign_issuer, raises_code):
    """A certificate that declares itself for something other than signing is not a signer."""
    import pathlib

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from arf_interop.verify import _check_chain
    from tests.conftest import NOT_AFTER, NOT_BEFORE

    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Encipher Only")]))
        .issuer_name(foreign_issuer.anchor.subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=False, content_commitment=False, key_encipherment=True,
            data_encipherment=False, key_agreement=False, key_cert_sign=False,
            crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .sign(foreign_issuer.ca_key, hashes.SHA256())
    )

    with raises_code(errors.NOT_A_SIGNING_CERTIFICATE):
        _check_chain([leaf, foreign_issuer.anchor], anchors=[foreign_issuer.anchor], now=SOON)


# --- a disclosure lifted from one credential and appended to another ---

def test_a_disclosure_stolen_from_another_credential_is_refused(foreign_issuer, raises_code):
    """The most legible attack in the suite, and the invariant nothing asserted.

    Our digest check should catch it, and does — but it was never written down, and an untested
    invariant is one a refactor can remove without anything going red.
    """
    from arf_interop.disclosures import Disclosure

    theirs = Disclosure(salt="0ABtheirsXXXXXXXXXXXXXXX", name="age_over_21", value=True)
    victim = foreign_issuer.mint(disclosures=())
    spliced = victim[:victim.rindex("~")] + "~" + theirs.encoded() + "~"

    with raises_code(errors.UNVOUCHED_DISCLOSURE):
        verify_eaa(token=spliced, anchors=[foreign_issuer.anchor], now=SOON)


# --- the issuer identity, which we established rigorously and then did not check ---

def test_a_certificate_holder_cannot_assert_someone_elses_issuer_identity(two_leaves, raises_code):
    """**The worst finding of the review, and it defeats the point of the chain walk.**

    In a national PKI there are thousands of end-entity certificates under one anchor: relying
    parties, wallet providers, other attestation providers. We proved a certificate chained to a
    trusted anchor and then reported an ``iss`` that certificate never asserted, so any holder of
    any one of them could claim to be a member state's PID provider.
    """
    anchor, mallory_token, _ = two_leaves

    with raises_code(errors.ISSUER_NOT_CERTIFIED):
        verify_eaa(token=mallory_token, anchors=[anchor], now=SOON,
                   require_issuer_binding=True)


def test_an_issuer_matching_its_certificate_is_accepted(two_leaves):
    """The other side: a certificate that does assert the identity it claims."""
    anchor, _, honest_token = two_leaves

    verdict = verify_eaa(token=honest_token, anchors=[anchor], now=SOON,
                         require_issuer_binding=True)
    assert verdict.issuer_bound is True


def test_a_mismatch_is_refused_even_without_the_flag(two_leaves, raises_code):
    """A certificate that names an identity and a token that claims a different one is a forgery.

    The flag governs what happens when the certificate says *nothing*, not whether a positive
    contradiction is tolerated.
    """
    anchor, mallory_token, _ = two_leaves

    with raises_code(errors.ISSUER_NOT_CERTIFIED):
        verify_eaa(token=mallory_token, anchors=[anchor], now=SOON)


def test_the_real_eu_credentials_cannot_bind_their_issuer_at_all():
    """**And this is why the obvious fix would have been wrong.**

    Not one of the six certificates harvested from the Commission's *preprod* issuer carries a
    subjectAltName, so ``iss`` cannot be checked against them by any verifier. Requiring a match —
    which is what the EU's own Kotlin library's contract states — would refuse all six.

    Narrowed since first written: their *dev* issuer's ``PID DS - 03`` does carry one, and
    ``tests/test_foreign_vectors.py`` binds against it. The EU's PKI is inconsistent with itself
    here, which is a more useful fact than the one this row originally recorded.

    So an absent SAN reports ``issuer_bound=False`` and a caller who needs the binding asks for it.
    Recording the fact here because it is a real gap in the reference implementation, not ours.
    """
    import pathlib

    from cryptography import x509

    vectors = pathlib.Path(__file__).parent / "vectors"
    ca = x509.load_pem_x509_certificate((vectors / "eudi-pid-issuer-ca-ut-02.pem").read_bytes())
    when = datetime.datetime(2026, 9, 1, 12, tzinfo=datetime.timezone.utc)

    verdict = verify_eaa(token=(vectors / "eudi-ehic-sd-jwt-vc.txt").read_text().strip(),
                         anchors=[ca], now=when)
    assert verdict.issuer_bound is False

    with raises_binding_required():
        verify_eaa(token=(vectors / "eudi-ehic-sd-jwt-vc.txt").read_text().strip(),
                   anchors=[ca], now=when, require_issuer_binding=True)


def raises_binding_required():
    import contextlib

    from bakobo.errors import BakoboError

    @contextlib.contextmanager
    def expecting():
        with pytest.raises(BakoboError) as caught:
            yield
        assert caught.value.code == errors.ISSUER_UNBINDABLE.code, caught.value.code

    return expecting()


# --- typ on the issuer JWT, which we checked everywhere except where it counts ---

def test_a_status_list_token_is_not_accepted_as_a_credential(raises_code):
    """**Cross-protocol confusion, and we have two token types under one anchor.**

    A ``statuslist+jwt`` is signed by the same EU chain as the credentials. It passes the chain
    walk, the thumbprint and the signature. Only ``typ`` distinguishes it — and we read ``typ`` on
    the key-binding JWT and on the status list, and never on the credential itself.
    """
    import pathlib

    from cryptography import x509

    vectors = pathlib.Path(__file__).parent / "vectors"
    ca = x509.load_pem_x509_certificate((vectors / "eudi-pid-issuer-ca-ut-02.pem").read_bytes())
    status_token = (vectors / "eudi-ehic-statuslist.jwt").read_text().strip()

    with raises_code(errors.WRONG_TOKEN_TYPE):
        verify_eaa(token=status_token + "~", anchors=[ca],
                   now=datetime.datetime(2026, 8, 28, 12, tzinfo=datetime.timezone.utc))


@pytest.mark.parametrize("typ", ["dc+sd-jwt", "vc+sd-jwt"])
def test_both_media_types_in_the_wild_are_accepted(typ, foreign_issuer):
    """``dc+sd-jwt`` is draft-18's; ``vc+sd-jwt`` is what issuers predating the rename emit.

    Accepting both on ingest while minting only the first is the compatibility posture tick 7ytt
    settled on.
    """
    from tests.test_verify import _sign_payload, _base_claims

    token = _sign_payload(foreign_issuer, _base_claims(), [], typ=typ)
    verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON)


# --- key binding that a caller can accidentally ask for and not get ---

def test_requiring_binding_without_an_audience_is_refused(foreign_issuer, holder_pair,
                                                          raises_code):
    """``require_binding=True`` with no audience or nonce verifies almost nothing.

    Some holder signed some presentation at some time. The caller believes they demanded replay
    protection and received none, which is the kind of hole an integrator falls into rather than
    has to be attacked through.
    """
    from arf_interop.holder import present
    from tests.test_key_binding import bound_token

    jwk, _ = holder_pair
    shown = present(token=bound_token(foreign_issuer, jwk), holder_key=jwk,
                    audience="https://rp.test", nonce="n", issued_at=SOON)

    with raises_code(errors.BINDING_UNDERSPECIFIED):
        verify_eaa(token=shown, anchors=[foreign_issuer.anchor], now=SOON,
                   require_binding=True)


def test_a_leaf_with_no_basic_constraints_may_still_sign(foreign_issuer):
    """BasicConstraints is optional on an end entity, and its absence is not a claim to be a CA."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from arf_interop.verify import _demand_signing_certificate
    from tests.conftest import NOT_AFTER, NOT_BEFORE

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Bare Leaf")])
    bare = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER)
            .sign(key, hashes.SHA256()))

    _demand_signing_certificate(bare)


def test_a_credential_with_no_nbf_is_unaffected():
    """Most credentials carry none, and the new check must not invent one."""
    _check_times({"exp": 4102444800}, now=NOW)
