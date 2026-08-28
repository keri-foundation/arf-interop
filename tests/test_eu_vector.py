"""A credential the European Commission issued, verified by us (plan M5's real exit criterion).

Everything else in this suite is something we made, or something the IETF reference implementation
made with a chain we built around its key. This is the one artifact in the tree that no part of
this project produced: an EHIC attestation from the Commission's own EUDI Wallet reference issuer,
obtained through an OpenID4VCI pre-authorized-code flow on 2026-08-28.

It found a real gap the moment it arrived. The credential uses **recursive disclosures** — the
values of ``authentic_source`` and ``issuing_authority`` carry their own ``_sd`` arrays, and the
``id`` and ``name`` disclosures are vouched for there rather than at the top level. RFC 9901
allows exactly this and our verifier only ever read the top level, so a credential from the EU's
own issuer was refused as though somebody had forged it. Every synthetic fixture agreed with us
because we wrote both sides; this one did not, which is the whole reason it is here.

See ``tests/vectors/README.md`` for provenance and why it carries no personal data.
"""

import datetime
import json
import pathlib

from cryptography import x509

from arf_interop.verify import verify_eaa

VECTORS = pathlib.Path(__file__).parent / "vectors"

# Pinned inside the credential's own validity window rather than read off the clock, so a green
# test does not turn red on a date nobody chose. iat is 2026-08-27T23:00Z, exp 2026-11-26T00:00Z.
WHEN = datetime.datetime(2026, 9, 1, 12, 0, 0, tzinfo=datetime.timezone.utc)


def token() -> str:
    return (VECTORS / "eudi-ehic-sd-jwt-vc.txt").read_text().strip()


def anchor() -> x509.Certificate:
    return x509.load_pem_x509_certificate(
        (VECTORS / "eudi-pid-issuer-ca-ut-02.pem").read_bytes()
    )


def test_the_commissions_own_credential_verifies():
    """**The row this milestone was really for.**

    Signature, chain, entitlement, validity windows, temporal claims and every disclosure — against
    an artifact from an issuer that has never heard of us.
    """
    verdict = verify_eaa(token=token(), anchors=[anchor()], now=WHEN)

    assert verdict.claims["vct"] == "urn:eudi:ehic:1"
    assert verdict.issuer == "https://backend.issuer.eudiw.dev"
    assert verdict.certificate.subject.rfc4514_string().endswith("CN=PID DS - 002")


def test_recursive_disclosures_resolve_into_their_parents():
    """The gap the vector exposed, asserted rather than described.

    ``authentic_source`` is a list whose single element is an object with its own ``_sd``; the
    ``id`` and ``name`` disclosures belong to that nested array. A verifier reading only the
    top-level ``_sd`` sees two disclosures vouched for by nothing and refuses the credential.
    """
    verdict = verify_eaa(token=token(), anchors=[anchor()], now=WHEN)

    source = verdict.claims["authentic_source"]
    assert source == [{"id": "TEST-AUTHENTIC-SOURCE-01", "name": "Bakobo Interop Test"}]

    authority = verdict.claims["issuing_authority"]
    assert authority == {"id": "issuer12345", "name": "Test QEAA Issuer"}


def test_the_flat_claims_come_through_too():
    """The ordinary disclosures, so the recursive fix did not cost the simple case."""
    verdict = verify_eaa(token=token(), anchors=[anchor()], now=WHEN)

    assert verdict.claims["personal_administrative_number"] == "BAKOBO-TEST-0001"
    assert verdict.claims["issuing_country"] == "FC"
    assert verdict.claims["starting_date"] == "2026-08-28"
    assert verdict.claims["ending_date"] == "2027-08-28"


def test_no_bookkeeping_leaks_into_the_resolved_claims():
    """``_sd`` and ``_sd_alg`` are removed at every depth, not just the top.

    Leaving a nested ``_sd`` behind would hand a caller a claim whose value is a list of digests,
    which reads as data and is not.
    """
    verdict = verify_eaa(token=token(), anchors=[anchor()], now=WHEN)

    rendered = json.dumps(verdict.claims)
    assert "_sd_alg" not in rendered
    assert '"_sd"' not in rendered


def test_the_status_claim_survives_untouched(raises_code):
    """The EU issuer attaches a Token Status List reference, and we neither read nor drop it.

    Revocation is not checked here (``verify`` says so at the top), so passing the claim through
    is what lets a caller act on it. Quietly discarding it would hide the one signal the issuer
    gave us about revocation.
    """
    verdict = verify_eaa(token=token(), anchors=[anchor()], now=WHEN)

    assert verdict.claims["status"]["status_list"]["uri"].startswith("https://issuer.eudiw.dev/")
    assert verdict.holder_bound is False, "cnf is present and we still check no holder proof"


def test_the_vector_is_refused_after_it_expires(raises_code):
    """The same credential, checked past its own exp, so the fixture proves the refusal too."""
    from arf_interop import errors

    with raises_code(errors.EXPIRED):
        verify_eaa(token=token(), anchors=[anchor()],
                   now=datetime.datetime(2027, 1, 1, tzinfo=datetime.timezone.utc))


def test_the_vector_is_refused_without_its_anchor(other_issuer, raises_code):
    """And that trusting it is a decision, not an accident of it being well-formed."""
    from arf_interop import errors

    with raises_code(errors.NO_ANCHOR):
        verify_eaa(token=token(), anchors=[other_issuer.anchor], now=WHEN)
