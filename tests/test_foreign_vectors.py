"""Two artifacts from outside: RFC 9901's own example, and a EUDI PID from a different environment.

The reference corpus in `test_reference_vectors.py` found nothing, which was worth knowing and was
not worth much. These two found a bug in the first hour, and it was one we had introduced ourselves
three commits earlier.

**The RFC's example** is the artifact its authors chose to publish. Assembled from the RFC text
rather than copied from a library: header, payload, signature and all ten disclosures are located
in `rfc9901.txt` by exact substring after whitespace is stripped, so nothing here is anybody's
transcription. It carries `nationalities` as two array-element disclosures, which is the shape the
specification's prose spends the most words on.

**The EUDI PID** comes from `eu-digital-identity-wallet/eudi-lib-sdjwt-swift`'s test constants
(Apache-2.0), and is a genuine credential from the Commission's *dev* issuer —
`https://dev.issuer-backend.eudiw.dev` — signed by `PID DS - 03` under `PID Issuer CA - UT 02`, the
same anchor already vendored here. That last fact is why it is worth having: a second signer under
an anchor we already trust is exactly the situation F1's impersonation attack is about, and this is
the real thing rather than a fixture.

It is also the correction to a claim this repo had started repeating. **`PID DS - 03` carries a
subjectAltName and `PID DS - 002` does not.** "No EU certificate carries a SAN" was true of the six
credentials harvested from the preprod issuer and false of the EU's PKI, and the difference matters:
it means issuer binding is achievable there, so `require_issuer_binding=True` is a setting some
deployments can actually turn on rather than a permanently theoretical one.
"""

import base64
import datetime
import json
import pathlib

import pytest
from cryptography import x509

from arf_interop import caveats, errors
from arf_interop.verify import verify_eaa

VECTORS = pathlib.Path(__file__).parent / "vectors"
FOREIGN = VECTORS / "foreign"

RFC_WHEN = datetime.datetime(2026, 8, 28, tzinfo=datetime.timezone.utc)
"""Inside the RFC example's own window: `iat` 2023-05-02, `exp` 2029-09-01."""

SYNTHETIC_WHEN = datetime.datetime(2026, 8, 28, 12, 1, tzinfo=datetime.timezone.utc)
"""For the ``dns_signed`` fixtures, which mint at 2026-08-28 11:59Z."""

PID_WHEN = datetime.datetime(2026, 1, 15, tzinfo=datetime.timezone.utc)
"""The one interval where both the credential and its signer are live.

The credential runs 2025-11-20 to 2026-11-20 and `PID DS - 03` expires 2026-07-04, so the signer
lapses months before the credential it signed does. Pinned rather than read off the clock, and
worth noticing: after July this credential is unverifiable by anyone, which is a fact about the EU's
own certificate lifecycle rather than about us.
"""


def rfc_example() -> str:
    return (FOREIGN / "rfc9901-issuance-example.txt").read_text().strip()


def eudi_dev_pid() -> str:
    return (FOREIGN / "eudi-dev-pid-sd-jwt-vc.txt").read_text().strip()


def eudi_anchor() -> x509.Certificate:
    return x509.load_pem_x509_certificate(
        (VECTORS / "eudi-pid-issuer-ca-ut-02.pem").read_bytes())


# --- RFC 9901's published example ---

def test_the_specifications_own_example_resolves_to_what_its_prose_says(rewrap):
    """Ten disclosures including the two array elements, against the artifact the authors chose."""
    token, anchor = rewrap(rfc_example())

    claims = verify_eaa(token=token, anchors=[anchor], now=RFC_WHEN).claims

    assert claims["given_name"] == "John"
    assert claims["family_name"] == "Doe"
    assert claims["email"] == "johndoe@example.com"
    assert claims["phone_number"] == "+1-202-555-0101"
    assert claims["phone_number_verified"] is True
    assert claims["birthdate"] == "1940-01-01"
    assert claims["updated_at"] == 1570000000
    assert claims["address"] == {"street_address": "123 Main St", "locality": "Anytown",
                                 "region": "Anystate", "country": "US"}


def test_the_examples_array_elements_resolve_in_the_order_the_issuer_put_them(rewrap):
    """``nationalities`` is two ``{"...": digest}`` markers, and order is part of the claim.

    An array is not a set. A verifier that resolved markers by iterating a dict of disclosures
    would produce ``["DE", "US"]`` some of the time and be right about the contents and wrong about
    the value.
    """
    token, anchor = rewrap(rfc_example())

    assert verify_eaa(token=token, anchors=[anchor], now=RFC_WHEN).claims["nationalities"] == [
        "US", "DE"]


def test_the_example_still_carries_the_claims_that_were_never_selectively_disclosed(rewrap):
    """``sub`` and ``iss`` are in the payload in the clear, and must survive resolution untouched."""
    token, anchor = rewrap(rfc_example())

    claims = verify_eaa(token=token, anchors=[anchor], now=RFC_WHEN).claims
    assert claims["sub"] == "user_42"
    assert claims["iss"] == "https://issuer.example.com"
    assert "_sd" not in json.dumps(claims)


def test_dropping_one_disclosure_from_the_example_leaves_the_rest_intact(rewrap):
    """Selective disclosure is the point, so removing one must remove exactly one.

    The digest stays in ``_sd`` with nothing to satisfy it, which is the ordinary case rather than
    an error — an undisclosed claim is undisclosed, not missing.
    """
    def is_email(encoded: str) -> bool:
        raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        return json.loads(raw)[1:2] == ["email"]

    parts = rfc_example().split("~")
    without_email = "~".join(
        [parts[0], *[d for d in parts[1:-1] if not is_email(d)], ""])
    token, anchor = rewrap(without_email)

    claims = verify_eaa(token=token, anchors=[anchor], now=RFC_WHEN).claims
    assert "email" not in claims
    assert claims["given_name"] == "John"


# --- the EUDI dev PID: a second signer under an anchor we already trust ---

def test_a_pid_from_a_second_eu_signer_verifies_against_the_anchor_we_already_had():
    """No re-wrapping: this one arrives with its own ``x5c`` and reaches the verifier as it stands.

    Twenty-three claims through a chain we did not build, an anchor we vendored for a different
    credential, and a signer we had never seen.
    """
    verdict = verify_eaa(token=eudi_dev_pid(), anchors=[eudi_anchor()], now=PID_WHEN)

    assert verdict.claims["vct"] == "urn:eudi:pid:1"
    assert verdict.claims["family_name"] == "Neal"
    assert verdict.claims["given_name"] == "Tyler"
    assert verdict.claims["birthdate"] == "1955-04-12"
    assert verdict.certificate.subject.rfc4514_string().endswith("CN=PID DS - 03")


def test_this_is_the_first_credential_whose_issuer_identity_is_actually_bound():
    """**The correction.** ``PID DS - 03`` carries a subjectAltName, and ``PID DS - 002`` does not.

    Every credential in this repo until now reported ``issuer_bound=False``, and the conclusion
    drawn from that — that no EU certificate carries a name to bind ``iss`` against — was drawn from
    six credentials out of one issuer environment. It is wrong about the PKI. Which matters, because
    it makes ``require_issuer_binding=True`` a setting a deployment can turn on rather than one that
    refuses everything real.
    """
    verdict = verify_eaa(token=eudi_dev_pid(), anchors=[eudi_anchor()], now=PID_WHEN,
                         require_issuer_binding=True)

    assert verdict.issuer_bound is True
    assert verdict.issuer == "https://dev.issuer-backend.eudiw.dev"
    assert caveats.ISSUER_UNBOUND.code not in {c.code for c in verdict.caveats}


def test_the_certificate_asserts_a_dns_name_and_the_credential_claims_a_url():
    """**And this is the bug it found, which was ours.**

    The SAN is a ``dNSName`` — ``dev.issuer-backend.eudiw.dev`` — and ``iss`` is
    ``https://dev.issuer-backend.eudiw.dev``. Our first cut at F1 compared the two as strings, so a
    genuine EU PID chaining to an anchor we trust was refused as an impersonation.

    Half the point of a hard rule is that it fails closed; the other half is that it fails closed
    only on forgeries. This is why a strictness rule is not safe until it has met somebody else's
    bytes, and it is the second time this repo has learned that from a real credential.
    """
    header = eudi_dev_pid().split("~")[0].split(".")[0]
    decoded = json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)))
    leaf = x509.load_der_x509_certificate(base64.b64decode(decoded["x5c"][0]))

    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert [type(n).__name__ for n in san] == ["DNSName"]
    assert [n.value for n in san] == ["dev.issuer-backend.eudiw.dev"]


def test_the_recursive_disclosures_in_a_real_pid_resolve_into_their_parents():
    """``address`` and ``place_of_birth`` each carry their own ``_sd``, two levels deep."""
    claims = verify_eaa(token=eudi_dev_pid(), anchors=[eudi_anchor()], now=PID_WHEN).claims

    assert claims["place_of_birth"] == {"country": "AT", "locality": "101 Trauner"}
    assert claims["address"] == {
        "country": "AT", "house_number": "101 ", "locality": "Gemeinde Biberbach",
        "postal_code": "3331", "region": "Lower Austria", "street_address": "Trauner"}


def test_a_nested_array_inside_a_recursive_disclosure_resolves_too():
    """``nationalities`` is an array of markers, and the array itself is a disclosure."""
    claims = verify_eaa(token=eudi_dev_pid(), anchors=[eudi_anchor()], now=PID_WHEN).claims

    assert claims["nationalities"] == ["AT"]


def test_the_signer_lapses_before_the_credential_does():
    """Recorded because it is surprising and it is theirs, not ours.

    ``PID DS - 03`` expires 2026-07-04 and the credential it signed runs to 2026-11-20, so for four
    months the credential is inside its own validity window and unverifiable by anybody walking the
    chain. A verifier that checked only the credential's ``exp`` would accept it throughout.
    """
    with pytest.raises(Exception) as caught:
        verify_eaa(token=eudi_dev_pid(), anchors=[eudi_anchor()],
                   now=datetime.datetime(2026, 9, 1, tzinfo=datetime.timezone.utc))

    assert getattr(caught.value, "code", None) == errors.LAPSED_CERTIFICATE.code


def test_it_is_refused_under_an_anchor_that_did_not_issue_it(other_issuer, raises_code):
    """Trusting it is a decision, as it is for everything else here."""
    with raises_code(errors.NO_ANCHOR):
        verify_eaa(token=eudi_dev_pid(), anchors=[other_issuer.anchor], now=PID_WHEN)


# --- what the new matching rule will and will not accept ---

def test_a_dns_san_does_not_vouch_for_a_plain_http_issuer(two_leaves, raises_code):
    """Only ``https``. An ``iss`` over HTTP puts the binding behind a channel anyone can rewrite.

    Accepting it would launder a downgrade into a verified issuer identity, so the DNS form is
    honoured for HTTPS and nothing else. SD-JWT VC requires HTTPS for the same reason.
    """
    from .conftest import dns_signed

    token, anchor = dns_signed(host="issuer.test", claimed="http://issuer.test")
    with raises_code(errors.ISSUER_NOT_CERTIFIED):
        verify_eaa(token=token, anchors=[anchor], now=SYNTHETIC_WHEN)


def test_a_dns_san_does_not_vouch_for_a_different_host(raises_code):
    """The host has to match, and a suffix is not a match."""
    from .conftest import dns_signed

    token, anchor = dns_signed(host="issuer.test", claimed="https://evil-issuer.test")
    with raises_code(errors.ISSUER_NOT_CERTIFIED):
        verify_eaa(token=token, anchors=[anchor], now=SYNTHETIC_WHEN)


def test_a_dns_san_ignores_the_port_and_path_the_way_a_host_comparison_should():
    """``urlsplit().hostname`` is what is compared, so a port does not defeat the binding."""
    from .conftest import dns_signed

    token, anchor = dns_signed(host="issuer.test", claimed="https://issuer.test:8443/x")
    assert verify_eaa(token=token, anchors=[anchor], now=SYNTHETIC_WHEN).issuer_bound is True


def test_a_non_string_iss_binds_to_nothing(raises_code):
    """A payload can carry anything, and ``{"iss": 42}`` must not reach a URL parser."""
    from .conftest import dns_signed

    token, anchor = dns_signed(host="issuer.test", claimed=42)
    with raises_code(errors.ISSUER_NOT_CERTIFIED):
        verify_eaa(token=token, anchors=[anchor], now=SYNTHETIC_WHEN)


def test_a_san_form_we_do_not_understand_binds_to_nothing(raises_code):
    """An email SAN is a name, and it is not a statement about an ``iss``.

    Silently treating one as a match would be worse than refusing: it would report
    ``issuer_bound=True`` on a certificate that never asserted the identity claimed.
    """
    from .conftest import dns_signed

    token, anchor = dns_signed(host=None, email="ca@issuer.test",
                               claimed="https://issuer.test")
    with raises_code(errors.ISSUER_NOT_CERTIFIED):
        verify_eaa(token=token, anchors=[anchor], now=SYNTHETIC_WHEN)
