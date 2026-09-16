"""Key binding: proving the holder holds the key the issuer bound the credential to (@ufxlk2).

``cnf`` was minted from the start and never enforced, and the verifier compounded that by refusing
every KB-JWT outright. The combination was the worst of both — a relying party reading ``cnf``
could assume a holder proved possession, while a captured token stripped of its KB-JWT replayed
for anyone inside its lifetime.

It also blocks the outbound oracle. EUDIW requires key binding in presentations, so nothing this
repo mints can be presented to a real EU verifier until it can produce one.

A KB-JWT is ``typ: kb+jwt`` over ``{aud, nonce, iat, sd_hash}``, signed by the holder key in
``cnf``, appended after the last disclosure. ``sd_hash`` is the digest of everything before it —
which is what stops a presentation being re-cut with different disclosures.
"""

import datetime
import json

import pytest

from arf_interop import errors
from arf_interop.holder import present
from arf_interop.verify import verify_eaa

ISSUED = datetime.datetime(2026, 8, 28, 12, 0, 0, tzinfo=datetime.timezone.utc)
SOON = ISSUED + datetime.timedelta(minutes=1)


def bound_token(issuer, holder_jwk, disclosures=()):
    from arf_interop.certs import x5c_values, x5t_s256
    from arf_interop.mint import sign_sd_jwt
    from cryptography.hazmat.primitives import serialization
    from joserfc.jwk import ECKey

    key = ECKey.import_key(issuer.leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    return sign_sd_jwt(
        disclosures=disclosures,
        claims={"vct": "urn:example:age", "iss": "https://issuer.test",
                "iat": int(ISSUED.timestamp()), "exp": int(ISSUED.timestamp()) + 3600,
                "cnf": {"jwk": holder_jwk.as_dict(private=False)}},
        key=key,
        header={"x5c": x5c_values([issuer.leaf, issuer.anchor]),
                "x5t#S256": x5t_s256(issuer.leaf)})


# --- the holder side ---

def test_a_presentation_carries_a_key_binding_jwt(foreign_issuer, holder_pair):
    """``present`` turns an issued credential into a presentation bound to this holder."""
    jwk, _ = holder_pair
    issued = bound_token(foreign_issuer, jwk)

    shown = present(token=issued, holder_key=jwk, audience="https://rp.test",
                    nonce="n-0S6_WzA2Mj", issued_at=SOON)

    assert shown.startswith(issued.rsplit("~", 1)[0])
    assert shown.split("~")[-1].count(".") == 2, "a KB-JWT sits where the trailing gap was"


def test_the_key_binding_jwt_commits_to_everything_before_it(foreign_issuer, holder_pair):
    """``sd_hash`` covers the issuer JWT and the disclosures, so a presentation cannot be re-cut."""
    import base64
    import hashlib
    import json

    jwk, _ = holder_pair
    issued = bound_token(foreign_issuer, jwk)
    shown = present(token=issued, holder_key=jwk, audience="https://rp.test",
                    nonce="n-0S6_WzA2Mj", issued_at=SOON)

    body, kb = shown.rsplit("~", 1)
    payload = json.loads(base64.urlsafe_b64decode(
        kb.split(".")[1] + "=" * (-len(kb.split(".")[1]) % 4)))
    expected = base64.urlsafe_b64encode(
        hashlib.sha256((body + "~").encode()).digest()).rstrip(b"=").decode()
    assert payload["sd_hash"] == expected
    assert payload["aud"] == "https://rp.test"
    assert payload["nonce"] == "n-0S6_WzA2Mj"


def test_a_credential_without_cnf_cannot_be_presented_bound(foreign_issuer, holder_pair,
                                                            raises_code):
    """Binding a credential the issuer never bound would be the holder asserting it for them."""
    jwk, _ = holder_pair
    unbound = foreign_issuer.mint(disclosures=())

    with raises_code(errors.NOT_BINDABLE):
        present(token=unbound, holder_key=jwk, audience="https://rp.test",
                nonce="n", issued_at=SOON)


# --- the verifier side ---

def test_a_bound_presentation_verifies_and_says_so(foreign_issuer, holder_pair):
    jwk, _ = holder_pair
    shown = present(token=bound_token(foreign_issuer, jwk), holder_key=jwk,
                    audience="https://rp.test", nonce="n-0S6_WzA2Mj", issued_at=SOON)

    verdict = verify_eaa(token=shown, anchors=[foreign_issuer.anchor], now=SOON,
                         audience="https://rp.test", nonce="n-0S6_WzA2Mj")
    assert verdict.holder_bound is True


def test_a_presentation_for_a_different_audience_is_refused(foreign_issuer, holder_pair,
                                                            raises_code):
    """**Replay across relying parties, which is what ``aud`` exists to stop.**

    A presentation captured by one relying party and forwarded to another is the attack key
    binding is for, and it is not stopped by checking the signature alone.
    """
    jwk, _ = holder_pair
    shown = present(token=bound_token(foreign_issuer, jwk), holder_key=jwk,
                    audience="https://rp.test", nonce="n", issued_at=SOON)

    with raises_code(errors.KEY_BINDING_MISMATCH):
        verify_eaa(token=shown, anchors=[foreign_issuer.anchor], now=SOON,
                   audience="https://other-rp.test", nonce="n")


def test_a_replayed_nonce_is_refused(foreign_issuer, holder_pair, raises_code):
    """The relying party chose the nonce; a presentation quoting a different one is an old one."""
    jwk, _ = holder_pair
    shown = present(token=bound_token(foreign_issuer, jwk), holder_key=jwk,
                    audience="https://rp.test", nonce="yesterday", issued_at=SOON)

    with raises_code(errors.KEY_BINDING_MISMATCH):
        verify_eaa(token=shown, anchors=[foreign_issuer.anchor], now=SOON,
                   audience="https://rp.test", nonce="today")


def test_a_presentation_re_cut_with_fewer_disclosures_is_refused(foreign_issuer, holder_pair,
                                                                 raises_code):
    """``sd_hash`` is what makes the KB-JWT cover the disclosures and not just the issuer JWT.

    Without it, anyone holding a bound presentation could drop disclosures and the binding would
    still check out -- which sounds harmless until you notice they could also *add* them.
    """
    from arf_interop.disclosures import Disclosure

    jwk, _ = holder_pair
    issued = bound_token(foreign_issuer, jwk, disclosures=(
        Disclosure(salt="0ABaaaaaaaaaaaaaaaaaaaaa", name="age_over_21", value=True),
        Disclosure(salt="0ABbbbbbbbbbbbbbbbbbbbbb", name="as_of", value="2026-07-14")))
    shown = present(token=issued, holder_key=jwk, audience="https://rp.test",
                    nonce="n", issued_at=SOON)

    parts = shown.split("~")
    recut = "~".join([parts[0], parts[1], parts[-1]])   # one disclosure dropped

    with raises_code(errors.KEY_BINDING_MISMATCH):
        verify_eaa(token=recut, anchors=[foreign_issuer.anchor], now=SOON,
                   audience="https://rp.test", nonce="n")


def test_a_key_binding_jwt_signed_by_the_wrong_key_is_refused(foreign_issuer, holder_pair,
                                                              raises_code):
    """The holder is whoever holds the key in ``cnf``, and nobody else."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import serialization
    from joserfc.jwk import ECKey

    jwk, _ = holder_pair
    impostor_key = ec.generate_private_key(ec.SECP256R1())
    impostor = ECKey.import_key(impostor_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))

    issued = bound_token(foreign_issuer, jwk)
    forged = present(token=issued, holder_key=impostor, audience="https://rp.test",
                     nonce="n", issued_at=SOON, force=True)

    with raises_code(errors.KEY_BINDING_MISMATCH):
        verify_eaa(token=forged, anchors=[foreign_issuer.anchor], now=SOON,
                   audience="https://rp.test", nonce="n")


def test_a_caller_that_asks_for_binding_and_gets_none_is_refused(foreign_issuer, raises_code):
    """Requiring binding has to mean something, or a stripped KB-JWT downgrades to bearer."""
    token = foreign_issuer.mint(disclosures=())
    with raises_code(errors.KEY_BINDING_ABSENT):
        verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON,
                   audience="https://rp.test", nonce="n", require_binding=True)


def test_an_issuance_form_credential_still_verifies_unbound(foreign_issuer):
    """The EU issues credentials with no KB-JWT, and refusing those would reject the real thing."""
    token = foreign_issuer.mint(disclosures=())
    verdict = verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON)
    assert verdict.holder_bound is False


def test_a_binding_whose_typ_is_wrong_is_refused(foreign_issuer, holder_pair, raises_code):
    """``kb+jwt`` says what the trailing element is; another JWT type in that slot is not one."""
    from joserfc import jwt as jose_jwt

    jwk, _ = holder_pair
    issued = bound_token(foreign_issuer, jwk)
    body = issued.rsplit("~", 1)[0] + "~"
    wrong = jose_jwt.encode({"typ": "JWT", "alg": "ES256"}, {"aud": "https://rp.test"}, jwk)

    with raises_code(errors.KEY_BINDING_MISMATCH):
        verify_eaa(token=body + wrong, anchors=[foreign_issuer.anchor], now=SOON,
                   audience="https://rp.test", nonce="n")


def test_a_binding_on_a_credential_with_no_cnf_is_refused(foreign_issuer, holder_pair,
                                                          raises_code):
    """A presentation claiming to be bound, on a credential the issuer never bound.

    The holder cannot supply the binding the issuer withheld, so a KB-JWT here is either confusion
    or an attempt to make a bearer credential look bound.
    """
    jwk, _ = holder_pair
    unbound = foreign_issuer.mint(disclosures=())
    forged = present(token=unbound, holder_key=jwk, audience="https://rp.test",
                     nonce="n", issued_at=SOON, force=True)

    with raises_code(errors.KEY_BINDING_MISMATCH):
        verify_eaa(token=forged, anchors=[foreign_issuer.anchor], now=SOON,
                   audience="https://rp.test", nonce="n")


def test_presenting_with_a_naive_timestamp_is_refused(foreign_issuer, holder_pair, raises_code):
    """Same rule as the mint: a naive datetime means local time and moves ``iat`` silently."""
    jwk, _ = holder_pair
    with raises_code(errors.NAIVE_TIME):
        present(token=bound_token(foreign_issuer, jwk), holder_key=jwk,
                audience="https://rp.test", nonce="n",
                issued_at=datetime.datetime(2026, 8, 28, 12, 0, 0))


def test_presenting_something_that_is_not_an_sd_jwt_is_refused(holder_pair, raises_code):
    """No separator, nothing to append a binding to."""
    jwk, _ = holder_pair
    with raises_code(errors.MALFORMED_FRAMING):
        present(token="not-an-sd-jwt", holder_key=jwk, audience="https://rp.test",
                nonce="n", issued_at=SOON)


def test_binding_a_credential_bound_to_someone_else_is_refused(foreign_issuer, holder_pair,
                                                               raises_code):
    """A holder who could bind any key would be asserting the binding for the issuer.

    Distinct from the credential having no ``cnf`` at all: here the issuer did name a key, and it
    is not this one. Refusing at presentation beats building something every verifier rejects.
    """
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import serialization
    from joserfc.jwk import ECKey

    jwk, _ = holder_pair
    other = ec.generate_private_key(ec.SECP256R1())
    other_jwk = ECKey.import_key(other.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))

    theirs = bound_token(foreign_issuer, other_jwk)
    with raises_code(errors.NOT_BINDABLE):
        present(token=theirs, holder_key=jwk, audience="https://rp.test",
                nonce="n", issued_at=SOON)


# --- withholding at presentation time (@xuwtxyhu) ---

def _three(issuer, jwk):
    """One issued credential carrying three disclosures, which a holder can show fewer of."""
    from arf_interop.disclosures import Disclosure

    return bound_token(issuer, jwk, disclosures=(
        Disclosure(salt="0ABaaaaaaaaaaaaaaaaaaaaa", name="age_over_18", value=True),
        Disclosure(salt="0ABbbbbbbbbbbbbbbbbbbbbb", name="age_over_21", value=True),
        Disclosure(salt="0ABcccccccccccccccccccc0", name="as_of", value="2026-07-14")))


def test_a_presentation_can_reveal_one_claim_of_several(foreign_issuer, holder_pair):
    """@xuwtxyhu's point: selective disclosure the holder can actually exercise.

    A verifier asking whether the subject is over 18 gets that and nothing else. The withheld
    claims are not merely unasserted -- their disclosures are absent from the wire, so there is
    nothing for the verifier to read even if it wanted to.
    """
    jwk, _ = holder_pair
    issued = _three(foreign_issuer, jwk)

    shown = present(token=issued, holder_key=jwk, audience="https://rp.test", nonce="n",
                    issued_at=SOON, reveal=("age_over_18",))

    verdict = verify_eaa(token=shown, anchors=[foreign_issuer.anchor], now=SOON,
                         audience="https://rp.test", nonce="n")
    assert verdict.claims["age_over_18"] is True
    assert "age_over_21" not in verdict.claims
    assert "as_of" not in verdict.claims
    assert verdict.holder_bound is True, "withholding does not cost the binding"


def test_the_binding_commits_to_the_reduced_presentation(foreign_issuer, holder_pair, raises_code):
    """``sd_hash`` is over what was shown, so a withheld disclosure cannot be added back.

    The attack this forecloses is the inverse of the re-cut one: a holder shows one threshold, and
    somebody who intercepts the presentation puts the others back to make it say more.
    """
    jwk, _ = holder_pair
    issued = _three(foreign_issuer, jwk)

    shown = present(token=issued, holder_key=jwk, audience="https://rp.test", nonce="n",
                    issued_at=SOON, reveal=("age_over_18",))
    withheld = [part for part in issued.split("~")[1:-1] if part not in shown.split("~")]
    parts = shown.split("~")
    restored = "~".join(parts[:-1] + withheld + [parts[-1]])

    with raises_code(errors.KEY_BINDING_MISMATCH):
        verify_eaa(token=restored, anchors=[foreign_issuer.anchor], now=SOON,
                   audience="https://rp.test", nonce="n")


def test_revealing_nothing_is_different_from_not_asking(foreign_issuer, holder_pair):
    """``()`` shows the signed claims alone; ``None`` shows everything the credential carries."""
    jwk, _ = holder_pair
    issued = _three(foreign_issuer, jwk)

    bare = present(token=issued, holder_key=jwk, audience="https://rp.test", nonce="n",
                   issued_at=SOON, reveal=())
    every = present(token=issued, holder_key=jwk, audience="https://rp.test", nonce="n",
                    issued_at=SOON)

    assert len(bare.split("~")) == 2, "the JWT and the binding, with no disclosure between them"
    assert len(every.split("~")) == 5, "three disclosures, unchanged by the default"

    verdict = verify_eaa(token=bare, anchors=[foreign_issuer.anchor], now=SOON,
                         audience="https://rp.test", nonce="n")
    assert "age_over_18" not in verdict.claims
    assert verdict.claims["vct"] == "urn:example:age", "the signed claims are still there"


def test_revealing_a_claim_the_credential_does_not_carry_is_refused(foreign_issuer, holder_pair,
                                                                    raises_code):
    """A typo must not become a presentation that looks privacy-preserving and asserts nothing.

    Silently ignoring the name would hand the holder an empty presentation and let them discover
    at the relying party -- or never, if the claim was optional -- that they revealed nothing.
    """
    jwk, _ = holder_pair
    issued = _three(foreign_issuer, jwk)

    with raises_code(errors.NO_SUCH_DISCLOSURE):
        present(token=issued, holder_key=jwk, audience="https://rp.test", nonce="n",
                issued_at=SOON, reveal=("age_over_65",))


def test_one_claim_can_be_named_as_a_bare_string(foreign_issuer, holder_pair):
    """``reveal="age_over_18"`` is the same act as ``reveal=("age_over_18",)``.

    Coerced rather than refused because there is no ambiguity in it: a string is a claim name, and
    nothing else in this API takes one where a sequence belongs.
    """
    jwk, _ = holder_pair
    issued = _three(foreign_issuer, jwk)

    shown = present(token=issued, holder_key=jwk, audience="https://rp.test", nonce="n",
                    issued_at=SOON, reveal="age_over_18")

    verdict = verify_eaa(token=shown, anchors=[foreign_issuer.anchor], now=SOON,
                         audience="https://rp.test", nonce="n")
    assert verdict.claims["age_over_18"] is True
    assert "age_over_21" not in verdict.claims


def test_withholding_from_an_array_element_disclosure_is_refused(foreign_issuer, holder_pair,
                                                                 raises_code):
    """A 2-element disclosure hides one entry of an array, so it has no name to select it by.

    Refused rather than decided for the caller. Dropping it silently would withhold something
    nobody asked to withhold, and keeping it silently would show something nobody asked to show;
    this repo does not mint them, so the honest answer is that name selection does not apply.
    """
    from arf_interop.disclosures import _b64

    jwk, _ = holder_pair
    issued = _three(foreign_issuer, jwk)
    positional = _b64(json.dumps(["0ABddddddddddddddddddddd", "hidden"]).encode())
    head, _, rest = issued.partition("~")
    spiked = f"{head}~{positional}~{rest}"

    with raises_code(errors.POSITIONAL_DISCLOSURE):
        present(token=spiked, holder_key=jwk, audience="https://rp.test", nonce="n",
                issued_at=SOON, reveal=("age_over_18",))


def test_withholding_from_an_unreadable_disclosure_is_refused(foreign_issuer, holder_pair,
                                                              raises_code):
    """Bytes that do not decode to an array are not a disclosure, whatever the framing says."""
    jwk, _ = holder_pair
    issued = _three(foreign_issuer, jwk)
    head, _, rest = issued.partition("~")

    with raises_code(errors.MALFORMED_DISCLOSURE):
        present(token=f"{head}~!!!not-base64!!!~{rest}", holder_key=jwk,
                audience="https://rp.test", nonce="n", issued_at=SOON, reveal=("age_over_18",))


def test_withholding_from_a_disclosure_of_the_wrong_shape_is_refused(foreign_issuer, holder_pair,
                                                                     raises_code):
    """Decodable, an array, and still not a disclosure: SD-JWT names two lengths and no others."""
    from arf_interop.disclosures import _b64

    jwk, _ = holder_pair
    issued = _three(foreign_issuer, jwk)
    wrong = _b64(json.dumps(["0ABeeeeeeeeeeeeeeeeeeeee", "name", True, "extra"]).encode())
    head, _, rest = issued.partition("~")

    with raises_code(errors.MALFORMED_DISCLOSURE):
        present(token=f"{head}~{wrong}~{rest}", holder_key=jwk, audience="https://rp.test",
                nonce="n", issued_at=SOON, reveal=("age_over_18",))
