"""Path length and name constraints (`this.i` @kfjykq3v).

Two checks a CA can impose on what may appear beneath it, and which a validator that ignores them
silently overrides. The EU CA sets one of them: ``CN=PID Issuer CA - UT 02`` declares
``pathLenConstraint 0``, meaning it may issue end-entity certificates and no sub-CAs at all.

Name constraints are enforced for the name forms implemented here and **refused** for the rest. A
constraint we skip is one the CA imposed and we ignored, so an unimplemented form is a refusal.
That is deliberately awkward: a chain we cannot fully judge is one we decline.
"""

import datetime
import pathlib

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from arf_interop import errors
from arf_interop.verify import _check_chain

VECTORS = pathlib.Path(__file__).parent / "vectors"
NOW = datetime.datetime(2026, 8, 28, 12, 0, tzinfo=datetime.timezone.utc)
FROM = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
UNTIL = datetime.datetime(2027, 1, 1, tzinfo=datetime.timezone.utc)


def certify(*, subject, issuer_name, issuer_key, key, ca, path_length=None, extensions=()):
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject if isinstance(subject, x509.Name)
                      else x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .issuer_name(issuer_name if isinstance(issuer_name, x509.Name)
                     else x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_name)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(FROM).not_valid_after(UNTIL)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=path_length), critical=True)
    )
    for ext, critical in extensions:
        builder = builder.add_extension(ext, critical=critical)
    return builder.sign(issuer_key, hashes.SHA256())


@pytest.fixture
def keys():
    return [ec.generate_private_key(ec.SECP256R1()) for _ in range(4)]


# --- path length, which the EU CA actually sets ---

def test_the_eu_ca_declares_path_length_zero():
    """Read off the real certificate, so the check below is answering a real constraint."""
    ca = x509.load_pem_x509_certificate((VECTORS / "eudi-pid-issuer-ca-ut-02.pem").read_bytes())
    basic = ca.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert basic.ca is True
    assert basic.path_length == 0


def test_a_sub_ca_under_a_path_length_zero_root_is_refused(keys, raises_code):
    """**The constraint the EU CA imposes, enforced.**

    pathLenConstraint 0 says this authority may certify end entities and nothing that certifies
    further. A validator ignoring it would accept an intermediate the CA forbade.
    """
    root_key, sub_key, leaf_key, _ = keys
    root = certify(subject="Root", issuer_name="Root", issuer_key=root_key, key=root_key,
                   ca=True, path_length=0)
    sub = certify(subject="Sub CA", issuer_name="Root", issuer_key=root_key, key=sub_key,
                  ca=True, path_length=None)
    leaf = certify(subject="Leaf", issuer_name="Sub CA", issuer_key=sub_key, key=leaf_key,
                   ca=False)

    with raises_code(errors.PATH_TOO_LONG):
        _check_chain([leaf, sub], anchors=[root], now=NOW)


def test_a_leaf_directly_under_a_path_length_zero_root_is_fine(keys):
    """The constraint permits exactly this, so enforcing it must not refuse it."""
    root_key, leaf_key, _, _ = keys
    root = certify(subject="Root", issuer_name="Root", issuer_key=root_key, key=root_key,
                   ca=True, path_length=0)
    leaf = certify(subject="Leaf", issuer_name="Root", issuer_key=root_key, key=leaf_key,
                   ca=False)

    _check_chain([leaf], anchors=[root], now=NOW)


def test_one_intermediate_is_allowed_where_path_length_is_one(keys):
    """And the arithmetic is a count rather than a boolean."""
    root_key, sub_key, leaf_key, _ = keys
    root = certify(subject="Root", issuer_name="Root", issuer_key=root_key, key=root_key,
                   ca=True, path_length=1)
    sub = certify(subject="Sub CA", issuer_name="Root", issuer_key=root_key, key=sub_key,
                  ca=True, path_length=None)
    leaf = certify(subject="Leaf", issuer_name="Sub CA", issuer_key=sub_key, key=leaf_key,
                   ca=False)

    _check_chain([leaf, sub], anchors=[root], now=NOW)


def test_two_intermediates_are_refused_where_path_length_is_one(keys, raises_code):
    root_key, a_key, b_key, leaf_key = keys
    root = certify(subject="Root", issuer_name="Root", issuer_key=root_key, key=root_key,
                   ca=True, path_length=1)
    a = certify(subject="CA A", issuer_name="Root", issuer_key=root_key, key=a_key, ca=True)
    b = certify(subject="CA B", issuer_name="CA A", issuer_key=a_key, key=b_key, ca=True)
    leaf = certify(subject="Leaf", issuer_name="CA B", issuer_key=b_key, key=leaf_key, ca=False)

    with raises_code(errors.PATH_TOO_LONG):
        _check_chain([leaf, b, a], anchors=[root], now=NOW)


# --- name constraints ---

def dns_constraints(permitted=None, excluded=None):
    return x509.NameConstraints(
        permitted_subtrees=[x509.DNSName(n) for n in permitted] if permitted else None,
        excluded_subtrees=[x509.DNSName(n) for n in excluded] if excluded else None)


def san(*names):
    return x509.SubjectAlternativeName([x509.DNSName(n) for n in names])


def test_a_leaf_inside_the_permitted_subtree_is_accepted(keys):
    root_key, leaf_key, _, _ = keys
    root = certify(subject="Root", issuer_name="Root", issuer_key=root_key, key=root_key,
                   ca=True, extensions=[(dns_constraints(permitted=["example.test"]), True)])
    leaf = certify(subject="Leaf", issuer_name="Root", issuer_key=root_key, key=leaf_key,
                   ca=False, extensions=[(san("issuer.example.test"), False)])

    _check_chain([leaf], anchors=[root], now=NOW)


def test_a_leaf_outside_the_permitted_subtree_is_refused(keys, raises_code):
    """**A CA constrained to a namespace should not be able to vouch outside it.**

    Without this, a CA that a relying party trusts only for its own domain can certify anything
    at all, which is most of the point of constraining it.
    """
    root_key, leaf_key, _, _ = keys
    root = certify(subject="Root", issuer_name="Root", issuer_key=root_key, key=root_key,
                   ca=True, extensions=[(dns_constraints(permitted=["example.test"]), True)])
    leaf = certify(subject="Leaf", issuer_name="Root", issuer_key=root_key, key=leaf_key,
                   ca=False, extensions=[(san("issuer.elsewhere.test"), False)])

    with raises_code(errors.NAME_NOT_PERMITTED):
        _check_chain([leaf], anchors=[root], now=NOW)


def test_a_leaf_in_an_excluded_subtree_is_refused(keys, raises_code):
    root_key, leaf_key, _, _ = keys
    root = certify(subject="Root", issuer_name="Root", issuer_key=root_key, key=root_key,
                   ca=True, extensions=[(dns_constraints(excluded=["banned.test"]), True)])
    leaf = certify(subject="Leaf", issuer_name="Root", issuer_key=root_key, key=leaf_key,
                   ca=False, extensions=[(san("issuer.banned.test"), False)])

    with raises_code(errors.NAME_NOT_PERMITTED):
        _check_chain([leaf], anchors=[root], now=NOW)


def test_subtree_matching_is_on_label_boundaries(keys, raises_code):
    """``evil-example.test`` is not inside ``example.test``, however much it looks like it.

    Substring matching here is the classic way a name constraint gets defeated.
    """
    root_key, leaf_key, _, _ = keys
    root = certify(subject="Root", issuer_name="Root", issuer_key=root_key, key=root_key,
                   ca=True, extensions=[(dns_constraints(permitted=["example.test"]), True)])
    leaf = certify(subject="Leaf", issuer_name="Root", issuer_key=root_key, key=leaf_key,
                   ca=False, extensions=[(san("evil-example.test"), False)])

    with raises_code(errors.NAME_NOT_PERMITTED):
        _check_chain([leaf], anchors=[root], now=NOW)


def test_a_name_constraint_form_we_do_not_implement_is_refused(keys, raises_code):
    """**Fail closed on our own ignorance.**

    A constraint we skip is one the CA imposed and we overrode. Refusing means a chain we cannot
    fully judge is one we decline, and somebody has to come and say so.
    """
    root_key, leaf_key, _, _ = keys
    constraints = x509.NameConstraints(
        permitted_subtrees=[x509.IPAddress(__import__("ipaddress").ip_network("10.0.0.0/8"))],
        excluded_subtrees=None)
    root = certify(subject="Root", issuer_name="Root", issuer_key=root_key, key=root_key,
                   ca=True, extensions=[(constraints, True)])
    leaf = certify(subject="Leaf", issuer_name="Root", issuer_key=root_key, key=leaf_key,
                   ca=False)

    with raises_code(errors.UNSUPPORTED_NAME_CONSTRAINT):
        _check_chain([leaf], anchors=[root], now=NOW)


def test_the_real_eu_chain_still_validates(keys):
    """The EU CA carries no name constraints, so none of this may cost it anything."""
    import base64
    import json

    ca = x509.load_pem_x509_certificate((VECTORS / "eudi-pid-issuer-ca-ut-02.pem").read_bytes())
    token = (VECTORS / "eudi-ehic-sd-jwt-vc.txt").read_text().strip()
    head = token.split("~")[0].split(".")[0]
    header = json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))
    leaf = x509.load_der_x509_certificate(base64.b64decode(header["x5c"][0]))

    _check_chain([leaf], anchors=[ca], now=NOW)


# --- the other name forms this implements ---

def test_an_email_constraint_matches_on_the_host_part(keys, raises_code):
    """A bare domain in an rfc822Name constraint covers addresses at that domain and below it."""
    root_key, ok_key, bad_key, _ = keys
    root = certify(subject="Root", issuer_name="Root", issuer_key=root_key, key=root_key, ca=True,
                   extensions=[(x509.NameConstraints(
                       permitted_subtrees=[x509.RFC822Name("example.test")],
                       excluded_subtrees=None), True)])

    inside = certify(subject="Inside", issuer_name="Root", issuer_key=root_key, key=ok_key,
                     ca=False, extensions=[(x509.SubjectAlternativeName(
                         [x509.RFC822Name("issuer@mail.example.test")]), False)])
    _check_chain([inside], anchors=[root], now=NOW)

    outside = certify(subject="Outside", issuer_name="Root", issuer_key=root_key, key=bad_key,
                      ca=False, extensions=[(x509.SubjectAlternativeName(
                          [x509.RFC822Name("issuer@elsewhere.test")]), False)])
    with raises_code(errors.NAME_NOT_PERMITTED):
        _check_chain([outside], anchors=[root], now=NOW)


def test_an_email_constraint_naming_a_whole_address_matches_only_that_address(keys, raises_code):
    """A constraint containing ``@`` is one mailbox, not a domain."""
    root_key, ok_key, bad_key, _ = keys
    root = certify(subject="Root", issuer_name="Root", issuer_key=root_key, key=root_key, ca=True,
                   extensions=[(x509.NameConstraints(
                       permitted_subtrees=[x509.RFC822Name("only@example.test")],
                       excluded_subtrees=None), True)])

    exact = certify(subject="Exact", issuer_name="Root", issuer_key=root_key, key=ok_key,
                    ca=False, extensions=[(x509.SubjectAlternativeName(
                        [x509.RFC822Name("only@example.test")]), False)])
    _check_chain([exact], anchors=[root], now=NOW)

    other = certify(subject="Other", issuer_name="Root", issuer_key=root_key, key=bad_key,
                    ca=False, extensions=[(x509.SubjectAlternativeName(
                        [x509.RFC822Name("someone@example.test")]), False)])
    with raises_code(errors.NAME_NOT_PERMITTED):
        _check_chain([other], anchors=[root], now=NOW)


def test_a_uri_constraint_matches_on_the_authority(keys, raises_code):
    """Constraints on URIs apply to the host, not the whole string.

    The parsing has to survive a userinfo section and a port, both of which can be used to make a
    URI look like it belongs to a domain it does not.
    """
    root_key, ok_key, bad_key, _ = keys
    root = certify(subject="Root", issuer_name="Root", issuer_key=root_key, key=root_key, ca=True,
                   extensions=[(x509.NameConstraints(
                       permitted_subtrees=[x509.UniformResourceIdentifier("example.test")],
                       excluded_subtrees=None), True)])

    inside = certify(subject="Inside", issuer_name="Root", issuer_key=root_key, key=ok_key,
                     ca=False, extensions=[(x509.SubjectAlternativeName(
                         [x509.UniformResourceIdentifier(
                             "https://user@api.example.test:8443/x")]), False)])
    _check_chain([inside], anchors=[root], now=NOW)

    outside = certify(subject="Outside", issuer_name="Root", issuer_key=root_key, key=bad_key,
                      ca=False, extensions=[(x509.SubjectAlternativeName(
                          [x509.UniformResourceIdentifier(
                              "https://example.test@evil.test/x")]), False)])
    with raises_code(errors.NAME_NOT_PERMITTED):
        _check_chain([outside], anchors=[root], now=NOW)


def test_a_constraint_on_one_form_does_not_bind_names_of_another(keys):
    """RFC 5280: a permitted subtree constrains only names of its own type.

    A DNS constraint says nothing about an email address, and treating it as a blanket permission
    list would refuse certificates for carrying a name form the CA never mentioned.
    """
    root_key, leaf_key, _, _ = keys
    root = certify(subject="Root", issuer_name="Root", issuer_key=root_key, key=root_key, ca=True,
                   extensions=[(dns_constraints(permitted=["example.test"]), True)])
    leaf = certify(subject="Leaf", issuer_name="Root", issuer_key=root_key, key=leaf_key,
                   ca=False, extensions=[(x509.SubjectAlternativeName([
                       x509.DNSName("a.example.test"),
                       x509.RFC822Name("anyone@anywhere.test")]), False)])

    _check_chain([leaf], anchors=[root], now=NOW)


def test_a_certificate_with_no_subject_alternative_name_is_unconstrained(keys):
    """Nothing to check against, which is the EU leaf's own situation for DNS names."""
    root_key, leaf_key, _, _ = keys
    root = certify(subject="Root", issuer_name="Root", issuer_key=root_key, key=root_key, ca=True,
                   extensions=[(dns_constraints(permitted=["example.test"]), True)])
    leaf = certify(subject="Leaf", issuer_name="Root", issuer_key=root_key, key=leaf_key, ca=False)

    _check_chain([leaf], anchors=[root], now=NOW)


def test_an_authority_with_no_basic_constraints_imposes_no_path_length(keys):
    """Absent means unstated, and unstated is not zero."""
    root_key, leaf_key, _, _ = keys
    root = certify(subject="Root", issuer_name="Root", issuer_key=root_key, key=root_key, ca=True)
    leaf = certify(subject="Leaf", issuer_name="Root", issuer_key=root_key, key=leaf_key, ca=False)

    _check_chain([leaf], anchors=[root], now=NOW)


def test_an_exclusion_that_does_not_match_lets_the_name_through(keys):
    """Exclusions are checked against every name, and most of them will not match.

    Without this the excluded-subtree loop is only ever exercised by a name that trips it, and a
    version that refused everything it looked at would pass the tests above.
    """
    root_key, leaf_key, _, _ = keys
    root = certify(subject="Root", issuer_name="Root", issuer_key=root_key, key=root_key, ca=True,
                   extensions=[(dns_constraints(excluded=["banned.test"]), True)])
    leaf = certify(subject="Leaf", issuer_name="Root", issuer_key=root_key, key=leaf_key,
                   ca=False, extensions=[(san("fine.example.test"), False)])

    _check_chain([leaf], anchors=[root], now=NOW)


def test_an_exclusion_of_one_name_form_does_not_reach_another(keys):
    """An excluded email domain says nothing about a DNS name, and must not silently bind one."""
    root_key, leaf_key, _, _ = keys
    root = certify(subject="Root", issuer_name="Root", issuer_key=root_key, key=root_key, ca=True,
                   extensions=[(x509.NameConstraints(
                       permitted_subtrees=None,
                       excluded_subtrees=[x509.RFC822Name("banned.test")]), True)])
    leaf = certify(subject="Leaf", issuer_name="Root", issuer_key=root_key, key=leaf_key,
                   ca=False, extensions=[(san("banned.test"), False)])

    _check_chain([leaf], anchors=[root], now=NOW)
