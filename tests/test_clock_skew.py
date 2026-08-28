"""Clock leeway, because exact comparison is an interop failure dressed as a control (T5, ``6r2z``).

Two hosts never agree about the time. An issuer two seconds fast mints a credential whose ``iat``
is in the future, and a verifier comparing exactly refuses it as ``PREMATURE`` — a perfectly good
credential rejected with a security-sounding error code, on a machine where every test passes
because the test set both clocks itself.

That is the worst shape a defect can take here, and it is why this is a tranche item rather than a
polish task. RFC 7519 §4.1.4 anticipates it and allows "some small leeway, usually no more than a
few minutes". `eudi-lib-jvm-sdjwt-kt` takes a `skew: Duration` and defaults key-binding tolerance to
five seconds. We had none at all.

The boundary is what these rows are for. A parameter that widens a window is only worth having if
the window still has an edge, so every case is asserted on both sides of it.
"""

import datetime

import pytest

from arf_interop import errors
from arf_interop.disclosures import Disclosure
from arf_interop.holder import present
from arf_interop.verify import LEEWAY, verify_eaa

ISSUED = datetime.datetime(2026, 8, 28, 12, 0, 0, tzinfo=datetime.timezone.utc)
"""What ``_Issuer.mint`` stamps as ``iat``; ``exp`` is an hour later."""

SECOND = datetime.timedelta(seconds=1)

DISCLOSURES = (Disclosure(salt="0ABzZWRpYWdldmVjbm9uYzA0", name="age_over_21", value=True),)


def test_the_default_is_thirty_seconds_and_is_a_decision():
    """Pinned as a row so changing it is deliberate rather than a passing thought in a diff."""
    assert LEEWAY == datetime.timedelta(seconds=30)


# --- iat: the issuer's clock is fast ---

def test_a_credential_minted_seconds_in_the_future_is_accepted(foreign_issuer):
    """**The row this whole item exists for.**

    Before leeway, an issuer whose host ran a few seconds ahead produced credentials this verifier
    refused, and the error said ``PREMATURE`` as though the issuer had done something wrong.
    """
    token = foreign_issuer.mint(disclosures=DISCLOSURES)

    verdict = verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=ISSUED - 5 * SECOND)

    assert verdict.claims["age_over_21"] is True


def test_a_credential_at_the_far_edge_of_the_leeway_is_accepted(foreign_issuer):
    token = foreign_issuer.mint(disclosures=DISCLOSURES)

    assert verify_eaa(token=token, anchors=[foreign_issuer.anchor],
                      now=ISSUED - LEEWAY).claims["age_over_21"] is True


def test_a_credential_one_second_past_the_leeway_is_still_refused(foreign_issuer, raises_code):
    """The window still has an edge, which is the only thing that makes widening it defensible."""
    token = foreign_issuer.mint(disclosures=DISCLOSURES)

    with raises_code(errors.PREMATURE):
        verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=ISSUED - LEEWAY - SECOND)


def test_with_leeway_switched_off_a_single_second_is_enough_to_refuse(foreign_issuer, raises_code):
    """``leeway=timedelta(0)`` restores exact comparison for a caller who wants it."""
    token = foreign_issuer.mint(disclosures=DISCLOSURES)

    with raises_code(errors.PREMATURE):
        verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=ISSUED - SECOND,
                   leeway=datetime.timedelta(0))


# --- exp: our clock is fast ---

EXPIRY = ISSUED + datetime.timedelta(hours=1)


def test_a_credential_just_past_its_expiry_is_accepted_within_the_leeway(foreign_issuer):
    """Symmetric on purpose. A just-past ``exp`` may be our clock rather than their intent."""
    token = foreign_issuer.mint(disclosures=DISCLOSURES)

    assert verify_eaa(token=token, anchors=[foreign_issuer.anchor],
                      now=EXPIRY + 10 * SECOND).claims["age_over_21"] is True


def test_a_credential_past_expiry_by_more_than_the_leeway_is_refused(foreign_issuer, raises_code):
    token = foreign_issuer.mint(disclosures=DISCLOSURES)

    with raises_code(errors.EXPIRED):
        verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=EXPIRY + LEEWAY + SECOND)


def test_a_caller_minting_short_lived_credentials_should_turn_it_off(foreign_issuer, raises_code):
    """Thirty seconds is nothing against a 90-day EU credential and a tenth of a five-minute one.

    This repo's own derivatives are short-lived by construction (`this.i` @oaop5pts), so a caller
    verifying one of ours wants ``leeway=timedelta(0)`` and the docstring on ``LEEWAY`` says so.
    Asserted rather than only written down.
    """
    token = foreign_issuer.mint(disclosures=DISCLOSURES)

    with raises_code(errors.EXPIRED):
        verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=EXPIRY + SECOND,
                   leeway=datetime.timedelta(0))


# --- nbf ---

def test_a_credential_not_yet_in_force_is_accepted_within_the_leeway():
    """``nbf`` gets the same tolerance as ``iat``; both mean "not yet" and both are clock-sensitive.

    Checked against ``_check_times`` directly, as the ``nbf`` rows in ``test_hardening.py`` are:
    the mint has no way to set an ``nbf`` and giving it one to serve a test would be adding a
    feature nothing else wants.
    """
    from arf_interop.verify import _check_times

    _check_times({"nbf": int(ISSUED.timestamp()) + 20, "exp": 4102444800}, now=ISSUED)


def test_a_credential_not_in_force_for_an_hour_is_still_refused(raises_code):
    from arf_interop.verify import _check_times

    with raises_code(errors.NOT_YET_VALID):
        _check_times({"nbf": int(ISSUED.timestamp()) + 3600, "exp": 4102444800}, now=ISSUED)


# --- the key-binding JWT, which had no freshness check at all ---

def test_a_presentation_signed_slightly_in_the_future_is_accepted(foreign_issuer, holder_pair):
    """The holder's clock is a third clock, and it is the one furthest outside anyone's control."""
    from .test_key_binding import bound_token

    jwk, _ = holder_pair
    shown = present(token=bound_token(foreign_issuer, jwk), holder_key=jwk,
                    audience="https://rp.test", nonce="n-0S6_WzA2Mj",
                    issued_at=ISSUED + 10 * SECOND)

    verdict = verify_eaa(token=shown, anchors=[foreign_issuer.anchor], now=ISSUED,
                         audience="https://rp.test", nonce="n-0S6_WzA2Mj")

    assert verdict.holder_bound is True


def test_a_presentation_signed_next_year_is_refused(foreign_issuer, holder_pair, raises_code):
    """**A gap this item found rather than fixed a tolerance for.**

    The key-binding JWT's ``iat`` was never read. A holder could sign a proof dated far in the
    future and bank it, and the only thing standing in the way was that they would have to guess
    the nonce. Guessing the nonce is the attack a nonce is supposed to make hard, not the only
    defence a verifier has.
    """
    from .test_key_binding import bound_token

    jwk, _ = holder_pair
    shown = present(token=bound_token(foreign_issuer, jwk), holder_key=jwk,
                    audience="https://rp.test", nonce="n-0S6_WzA2Mj",
                    issued_at=ISSUED + datetime.timedelta(days=365))

    with raises_code(errors.KEY_BINDING_MISMATCH):
        verify_eaa(token=shown, anchors=[foreign_issuer.anchor], now=ISSUED,
                   audience="https://rp.test", nonce="n-0S6_WzA2Mj")


def test_a_presentation_whose_iat_is_not_a_number_is_refused(foreign_issuer, holder_pair,
                                                             raises_code):
    """``{"iat": "soon"}`` in a KB-JWT, which must be a coded refusal and not a ``TypeError``.

    The same shape as F6 one layer down. The credential's time claims were type-checked and the
    presentation's were not, because nothing had ever read them.
    """
    from .test_key_binding import bound_token

    jwk, _ = holder_pair
    shown = _rebind_with_iat(bound_token(foreign_issuer, jwk), jwk, "soon")

    with raises_code(errors.KEY_BINDING_MISMATCH):
        verify_eaa(token=shown, anchors=[foreign_issuer.anchor], now=ISSUED,
                   audience="https://rp.test", nonce="n-0S6_WzA2Mj")


def _rebind_with_iat(token, holder_key, value):
    """Re-sign a key-binding JWT with an arbitrary ``iat``, keeping ``sd_hash`` correct."""
    from joserfc import jwt as jose_jwt

    from arf_interop.holder import SEPARATOR, TYP, sd_hash

    presented = token.rpartition(SEPARATOR)[0] + SEPARATOR
    kb = jose_jwt.encode(
        {"typ": TYP, "alg": "ES256"},
        {"aud": "https://rp.test", "nonce": "n-0S6_WzA2Mj", "iat": value,
         "sd_hash": sd_hash(presented)},
        holder_key)
    return presented + kb


# --- the caller-error case ---

@pytest.mark.parametrize("bad", [datetime.timedelta(seconds=-1), datetime.timedelta(days=-1)])
def test_a_negative_leeway_is_refused(bad, foreign_issuer, raises_code):
    """It would narrow every window rather than widening one, which nobody means to do.

    Refused at the caller rather than silently taken as an absolute value: a verifier that quietly
    reinterpreted an argument would be deciding something the caller thought they had decided.
    """
    token = foreign_issuer.mint(disclosures=DISCLOSURES)

    with raises_code(errors.NEGATIVE_LEEWAY):
        verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=ISSUED, leeway=bad)


def test_a_leeway_of_zero_is_allowed(foreign_issuer):
    """Zero is exact comparison, which is a choice and not an error."""
    token = foreign_issuer.mint(disclosures=DISCLOSURES)

    assert verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=ISSUED,
                      leeway=datetime.timedelta(0)).claims["age_over_21"] is True


# --- and what leeway does not touch ---

def test_leeway_does_not_widen_a_certificates_validity_window(expired_issuer, raises_code):
    """Deliberately not applied to X.509.

    A certificate's window is a statement by a CA about a key's working life, measured in years,
    and RFC 5280 has no notion of leeway. A few seconds cannot be the difference for one, so
    stretching it would be borrowing a JWT convention to loosen a PKI rule.
    """
    token = expired_issuer.mint(disclosures=DISCLOSURES)

    with raises_code(errors.LAPSED_CERTIFICATE):
        verify_eaa(token=token, anchors=[expired_issuer.anchor], now=ISSUED,
                   leeway=datetime.timedelta(days=365))
