"""Caveats: the checks that could not be performed, and ``strict=`` refusing them (@xj4nfg).

``docs/threat-model.md`` rests on one invariant — nothing this verifier cannot establish is ever
silently tolerated. Until now that was carried by four booleans on the ``Verdict``, which is a
promise kept only for a caller who knows which four to read. A caller who read "``verify_eaa``
returned without raising" got a materially weaker guarantee and was told nothing.

So there are two things to test here and they pull in opposite directions. That the caveats are
complete — every soft path emits one, and the set can never disagree with the booleans it
duplicates. And that ``strict=True`` refuses instead, which is the setting for a deployment that
has decided a caveat is not something it will act on.

The row that matters most is the last one: strict refuses all six of the Commission's credentials.
That is not a bug in strict and not a bug in the EU. It is the price of the doctrine, measured.
"""

import datetime
import pathlib

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from joserfc.jwk import ECKey

from arf_interop import caveats, errors
from arf_interop.holder import present
from arf_interop.verify import verify_eaa

from .conftest import NOT_AFTER, NOT_BEFORE

VECTORS = pathlib.Path(__file__).parent / "vectors"

ISSUED = datetime.datetime(2026, 8, 28, 12, 0, 0, tzinfo=datetime.timezone.utc)
SOON = ISSUED + datetime.timedelta(minutes=1)

EU_WHEN = datetime.datetime(2026, 8, 28, 12, 0, 0, tzinfo=datetime.timezone.utc)
"""Inside the EU CRL's window (nextUpdate 2026-08-29T15:49Z) as well as the credentials'."""

EU_TYPES = ["eudi-ehic-sd-jwt-vc.txt", "eudi-pid-sd-jwt-vc.txt", "eudi-iban-sd-jwt-vc.txt",
            "eudi-tax-sd-jwt-vc.txt", "eudi-msisdn-sd-jwt-vc.txt", "eudi-por-sd-jwt-vc.txt"]


def eu_anchor() -> x509.Certificate:
    return x509.load_pem_x509_certificate(
        (VECTORS / "eudi-pid-issuer-ca-ut-02.pem").read_bytes())


# --- an impeccable credential, so "no caveats" is reachable at all ---

def _impeccable(test_ca, synthetic_list, *, san=True):
    """Everything checkable, checked: a SAN that matches ``iss``, a CRL, a status list, a holder.

    Assembling this is the point rather than an inconvenience. A caveat-free verdict is only
    meaningful if one is *possible*, and building it is what proves the four caveats are conditions
    rather than a permanent state of the world. Nothing the EU issues can reach here today, and the
    gap between this fixture and their credentials is exactly what the caveats describe.
    """
    from arf_interop.certs import x5c_values, x5t_s256
    from arf_interop.mint import sign_sd_jwt

    ca_cert, ca_key = test_ca
    issuer_url = "https://impeccable.test"
    crl_url = "https://impeccable.test/ca.crl"

    leaf_key = ec.generate_private_key(ec.SECP256R1())
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Impeccable Signer")]))
        .issuer_name(ca_cert.subject).public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
            full_name=[x509.UniformResourceIdentifier(crl_url)],
            relative_name=None, reasons=None, crl_issuer=None)]), False)
    )
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName(
            [x509.UniformResourceIdentifier(issuer_url)]), False)
    leaf = builder.sign(ca_key, hashes.SHA256())

    empty_crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(ISSUED - datetime.timedelta(days=1))
        .next_update(ISSUED + datetime.timedelta(days=1))
        .sign(ca_key, hashes.SHA256())
    ).public_bytes(serialization.Encoding.DER)

    holder_private = ec.generate_private_key(ec.SECP256R1())
    holder = ECKey.import_key(holder_private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))

    listing = synthetic_list(bits=1, statuses=[0, 0, 0, 0])
    issued = sign_sd_jwt(
        disclosures=(),
        claims={"vct": "urn:example:age", "iss": issuer_url,
                "iat": int(ISSUED.timestamp()), "exp": int(ISSUED.timestamp()) + 3600,
                "cnf": {"jwk": holder.as_dict(private=False)},
                "status": {"status_list": {"uri": "https://example.test/list/1", "idx": 2}}},
        key=ECKey.import_key(leaf_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())),
        header={"x5c": x5c_values([leaf, ca_cert]), "x5t#S256": x5t_s256(leaf)})

    shown = present(token=issued, holder_key=holder, audience="https://rp.test",
                    nonce="n-0S6_WzA2Mj", issued_at=SOON)

    return {
        "token": shown,
        "anchors": [ca_cert],
        "now": SOON,
        "audience": "https://rp.test",
        "nonce": "n-0S6_WzA2Mj",
        "status_resolver": lambda uri: listing["token"],
        "crl_resolver": lambda uri: empty_crl,
    }


@pytest.fixture
def impeccable(test_ca, synthetic_list):
    return _impeccable(test_ca, synthetic_list)


@pytest.fixture
def unnamed_signer(test_ca, synthetic_list):
    """The same credential from a certificate with no subjectAltName.

    One extension apart from ``impeccable``, and that one extension is the only difference between
    a verifiable issuer identity and every certificate the EU reference issuer uses.
    """
    return _impeccable(test_ca, synthetic_list, san=False)


def test_a_credential_with_nothing_left_unchecked_carries_no_caveats(impeccable):
    """The floor. Without this row, "no caveats" could be unreachable and nobody would know."""
    verdict = verify_eaa(**impeccable)

    assert verdict.caveats == ()
    assert verdict.issuer_bound and verdict.holder_bound
    assert verdict.revocation_checked and verdict.certificates_checked


def test_strict_accepts_it_too(impeccable):
    """``strict=True`` is not a stricter *judgment*, only a refusal to report instead of judging.

    A credential that leaves nothing unchecked verifies identically either way, which is what
    makes strict a deployment setting rather than a different verifier.
    """
    assert verify_eaa(**impeccable, strict=True).claims["vct"] == "urn:example:age"


# --- each caveat, provoked one at a time ---

def test_dropping_the_status_resolver_notes_that_revocation_went_unchecked(impeccable):
    verdict = verify_eaa(**{**impeccable, "status_resolver": None})

    assert [c.code for c in verdict.caveats] == [caveats.REVOCATION_UNCHECKED.code]
    assert verdict.revocation_checked is False
    assert "no status_resolver was supplied" in verdict.caveats[0].detail


def test_dropping_the_crl_resolver_notes_that_certificate_standing_went_unchecked(impeccable):
    verdict = verify_eaa(**{**impeccable, "crl_resolver": None})

    assert [c.code for c in verdict.caveats] == [caveats.CERTIFICATE_STANDING_UNCHECKED.code]
    assert verdict.certificates_checked is False


def test_a_credential_naming_no_status_list_says_so_in_its_own_words(foreign_issuer):
    """Two different reasons share one code, and the detail is what tells them apart.

    "You did not ask" and "there was nothing to ask about" are both unchecked revocation, and a
    caller deciding whether to worry needs to know which.
    """
    token = foreign_issuer.mint(disclosures=())
    verdict = verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON,
                         status_resolver=lambda uri: b"never called")

    reasons = [c.detail for c in verdict.caveats if c.code == caveats.REVOCATION_UNCHECKED.code]
    assert reasons == ["the credential names no status list, so there is nothing to consult"]


def test_a_chain_naming_no_distribution_point_says_so_too(foreign_issuer):
    token = foreign_issuer.mint(disclosures=())
    verdict = verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON,
                         crl_resolver=lambda uri: b"never called")

    reasons = [c.detail for c in verdict.caveats
               if c.code == caveats.CERTIFICATE_STANDING_UNCHECKED.code]
    assert reasons == ["no certificate in the chain names a CRL distribution point to fetch"]


def test_an_issuance_form_credential_notes_that_nobody_proved_possession(impeccable):
    """Strip the key binding and the caveat appears where ``holder_bound=False`` was."""
    issuance = impeccable["token"].rsplit("~", 1)[0] + "~"
    verdict = verify_eaa(**{**impeccable, "token": issuance})

    assert caveats.HOLDER_UNBOUND.code in {c.code for c in verdict.caveats}
    assert verdict.holder_bound is False


def test_a_certificate_with_no_san_notes_that_the_issuer_is_unbindable(foreign_issuer):
    """The finding that needed all three dispositions, in its reporting one."""
    token = foreign_issuer.mint(disclosures=())
    verdict = verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON)

    noted = [c for c in verdict.caveats if c.code == caveats.ISSUER_UNBOUND.code]
    assert noted and "https://issuer.test" in noted[0].detail
    assert verdict.issuer_bound is False


# --- the invariant the doctrine actually rests on ---

PAIRS = [
    ("issuer_bound", caveats.ISSUER_UNBOUND),
    ("holder_bound", caveats.HOLDER_UNBOUND),
    ("revocation_checked", caveats.REVOCATION_UNCHECKED),
    ("certificates_checked", caveats.CERTIFICATE_STANDING_UNCHECKED),
]
"""Each boolean on the verdict and the caveat that must accompany it being ``False``."""


@pytest.mark.parametrize("drop", [None, "status_resolver", "crl_resolver", "audience", "nonce"])
def test_the_booleans_and_the_caveats_can_never_disagree(impeccable, drop):
    """The invariant, checked across every combination we can reach from one fixture.

    Two representations of the same fact drift apart the moment somebody adds a check and updates
    only one. This is the test that stops the caveat register becoming decoration.
    """
    verdict = verify_eaa(**{**impeccable, **({drop: None} if drop else {})})
    present_codes = {c.code for c in verdict.caveats}

    for field, code in PAIRS:
        assert getattr(verdict, field) is (code.code not in present_codes), (
            f"{field}={getattr(verdict, field)} and {code.code} "
            f"{'present' if code.code in present_codes else 'absent'}")


@pytest.mark.parametrize("filename", EU_TYPES)
def test_the_invariant_holds_on_the_commissions_own_credentials_too(filename):
    """The same property against artifacts nobody here produced, which is the only test that counts."""
    verdict = verify_eaa(token=(VECTORS / filename).read_text().strip(),
                         anchors=[eu_anchor()], now=EU_WHEN)
    present_codes = {c.code for c in verdict.caveats}

    for field, code in PAIRS:
        assert getattr(verdict, field) is (code.code not in present_codes)


def test_a_caveat_carries_enough_to_act_on_without_reading_this_repo(foreign_issuer):
    """Title, detail and hint, and the hint names the argument that turns it into a refusal."""
    verdict = verify_eaa(token=foreign_issuer.mint(disclosures=()),
                         anchors=[foreign_issuer.anchor], now=SOON)

    unbound = next(c for c in verdict.caveats if c.code == caveats.ISSUER_UNBOUND.code)
    assert "require_issuer_binding=True" in unbound.hint
    assert str(unbound).startswith("w.proof.identity.unbindable.f: ")


def test_a_caveat_with_nothing_to_interpolate_still_renders():
    """``HOLDER_UNBOUND`` takes no arguments, and the detail is a fixed sentence."""
    note = caveats.note(caveats.HOLDER_UNBOUND)
    assert note.detail.startswith("The credential names a cnf key")


# --- what strictness costs, stated rather than implied ---

def eu_crl() -> bytes:
    return (VECTORS / "eudi-pid-ca-ut-02.crl").read_bytes()


def eu_status_list() -> bytes:
    return (VECTORS / "eudi-ehic-statuslist.jwt").read_bytes()


def test_strict_refuses_the_eu_credential_before_it_reads_a_single_claim(raises_code):
    """The first thing strict cannot establish is certificate standing, because the chain is first.

    Order matters here and is worth pinning: a caller who supplies no resolvers at all learns that
    the certificates were never checked, not that the holder was never proved. Both are true; the
    earlier one is the one worth acting on.
    """
    with raises_code(errors.CERTIFICATE_STANDING_UNVERIFIABLE):
        verify_eaa(token=(VECTORS / "eudi-ehic-sd-jwt-vc.txt").read_text().strip(),
                   anchors=[eu_anchor()], now=EU_WHEN, strict=True)


@pytest.mark.parametrize("filename", EU_TYPES)
def test_strict_refuses_every_credential_the_commission_issues(filename, raises_code):
    """**The measured price of the doctrine, and the reason is the worst finding we had.**

    The Commission's own CRL is supplied here, so the certificates are genuinely checked and the
    refusal is about the credential rather than about a caller who forgot an argument. What stops
    all six is ``ISSUER_UNBINDABLE``: none of the preprod issuer's certificates carries a
    subjectAltName, so ``iss`` can be bound to nothing, and strict will not report what it cannot
    establish. Their dev issuer's certificates do carry one — see ``test_foreign_vectors.py`` — so
    this is a fact about these six credentials rather than about the EU.

    Recorded per credential rather than once, so a change making any of them strictly verifiable
    shows up as a failing test rather than as nobody noticing.
    """
    with raises_code(errors.ISSUER_UNBINDABLE):
        verify_eaa(token=(VECTORS / filename).read_text().strip(),
                   anchors=[eu_anchor()], now=EU_WHEN, strict=True,
                   crl_resolver=lambda uri: eu_crl())


def test_the_gaps_strictness_would_find_next_are_real_too(raises_code):
    """Strict stops at the first one, so the rest are shown with the individual flags.

    Relaxing the issuer binding — which strict does not permit, deliberately — the EHIC credential
    is still in issuance form and nobody has proved possession of the key it names. Two independent
    reasons a European credential cannot be verified strictly, not one with a queue behind it.
    """
    with raises_code(errors.KEY_BINDING_ABSENT):
        verify_eaa(token=(VECTORS / "eudi-ehic-sd-jwt-vc.txt").read_text().strip(),
                   anchors=[eu_anchor()], now=EU_WHEN,
                   require_binding=True, audience="https://rp.test", nonce="n-0S6_WzA2Mj",
                   crl_resolver=lambda uri: eu_crl())


def test_everything_else_about_the_ehic_credential_does_check_out():
    """And the counterweight: with both fetches made, only the two unbindable facts remain.

    Certificates checked against the Commission's CRL, standing read from the Commission's own
    status list, disclosures resolved. The caveat set is exactly the two things the EU's own
    deployment makes impossible, which is what a caller needs to see to decide whether it matters.
    """
    verdict = verify_eaa(token=(VECTORS / "eudi-ehic-sd-jwt-vc.txt").read_text().strip(),
                         anchors=[eu_anchor()], now=EU_WHEN,
                         crl_resolver=lambda uri: eu_crl(),
                         status_resolver=lambda uri: eu_status_list())

    assert verdict.certificates_checked and verdict.revocation_checked
    assert {c.code for c in verdict.caveats} == {
        caveats.ISSUER_UNBOUND.code, caveats.HOLDER_UNBOUND.code}


def test_strict_refuses_a_credential_whose_standing_it_could_not_learn(impeccable, raises_code):
    """Unchecked revocation, promoted from a ``w.`` caveat to its ``e.`` twin."""
    with raises_code(errors.REVOCATION_UNVERIFIABLE):
        verify_eaa(**{**impeccable, "status_resolver": None}, strict=True)


def test_strict_refuses_a_chain_whose_standing_it_could_not_learn(impeccable, raises_code):
    """Same again for the certificates, which fails earlier because the chain is walked first."""
    with raises_code(errors.CERTIFICATE_STANDING_UNVERIFIABLE):
        verify_eaa(**{**impeccable, "crl_resolver": None}, strict=True)


def test_strict_refuses_a_chain_that_names_no_distribution_point(foreign_issuer, raises_code):
    """A certificate that says nothing about revocation is not thereby unrevoked."""
    with raises_code(errors.CERTIFICATE_STANDING_UNVERIFIABLE):
        verify_eaa(token=foreign_issuer.mint(disclosures=()), anchors=[foreign_issuer.anchor],
                   now=SOON, strict=True, crl_resolver=lambda uri: b"never called")


def test_strict_refuses_an_issuer_it_cannot_bind(unnamed_signer, raises_code):
    """``strict`` implies ``require_issuer_binding``, so a SAN-less certificate refuses.

    Everything else about this credential is impeccable — CRL, status list, holder proof — which
    is what isolates the missing extension as the cause.
    """
    with raises_code(errors.ISSUER_UNBINDABLE):
        verify_eaa(**unnamed_signer, strict=True)


def test_without_strict_the_same_credential_verifies_with_one_caveat(unnamed_signer):
    """And the report is the whole difference between the two settings."""
    verdict = verify_eaa(**unnamed_signer)

    assert [c.code for c in verdict.caveats] == [caveats.ISSUER_UNBOUND.code]
