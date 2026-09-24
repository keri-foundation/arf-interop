"""Verdict.checks: the checks that ran on this token, and only those (`this.i` @kzjj3bkv)."""

import datetime
import json
import pathlib

from cryptography import x509

from arf_interop.verify import CHECKS, verify_eaa

VECTORS = pathlib.Path(__file__).parent / "vectors"
WHEN = datetime.datetime(2026, 9, 1, 12, 0, 0, tzinfo=datetime.timezone.utc)
ALWAYS = ("size-bound", "framing", "typ", "chain", "signature", "time-window",
          "disclosure-digests")


def _pid() -> str:
    return (VECTORS / "eudi-pid-sd-jwt-vc.txt").read_text().strip()


def _eu_ca() -> x509.Certificate:
    return x509.load_pem_x509_certificate((VECTORS / "eudi-pid-issuer-ca-ut-02.pem").read_bytes())


def test_the_vocabulary_is_the_foreign_evidence_schemas():
    """Shared with bakobo/schema foreign-evidence, whose enum is closed (@vho4mibp)."""
    schema = json.loads((VECTORS / "foreign-evidence.schema.json").read_text())
    enum = schema["properties"]["a"]["oneOf"][1]["properties"]["checks"]["items"]["enum"]
    assert list(CHECKS) == enum


def test_the_eu_pid_with_only_its_anchor_runs_the_unconditional_checks():
    """No x5t#S256 in its header, no SAN on its leaf, no fetches, no KB-JWT: none of those ran."""
    verdict = verify_eaa(token=_pid(), anchors=[_eu_ca()], now=WHEN)
    assert verdict.checks == ALWAYS


def test_supplying_the_crl_adds_certificate_revocation_in_its_place():
    crl = (VECTORS / "eudi-pid-ca-ut-02.crl").read_bytes()
    # Inside the harvested CRL's own window (27-29 August); at WHEN it is stale and refused.
    inside = datetime.datetime(2026, 8, 28, 12, 0, 0, tzinfo=datetime.timezone.utc)
    verdict = verify_eaa(token=_pid(), anchors=[_eu_ca()], now=inside,
                         crl_resolver=lambda uri: crl)
    assert verdict.checks == ("size-bound", "framing", "typ", "chain", "certificate-revocation",
                              "signature", "time-window", "disclosure-digests")


def test_checks_come_out_in_vocabulary_order_without_repeats():
    verdict = verify_eaa(token=_pid(), anchors=[_eu_ca()], now=WHEN)
    positions = [CHECKS.index(name) for name in verdict.checks]
    assert positions == sorted(set(positions))


def test_a_check_that_ran_is_never_also_a_caveat():
    """The booleans, the caveats and the checks describe one verification and cannot disagree."""
    verdict = verify_eaa(token=_pid(), anchors=[_eu_ca()], now=WHEN)
    assert ("status-list" in verdict.checks) == verdict.revocation_checked
    assert ("certificate-revocation" in verdict.checks) == verdict.certificates_checked
    assert ("key-binding" in verdict.checks) == verdict.holder_bound
    assert ("issuer-binding" in verdict.checks) == verdict.issuer_bound
    assert verdict.caveats, "the EU PID leaves revocation unchecked, and says so"


def test_a_bound_presentation_with_a_thumbprint_runs_those_checks(foreign_issuer, holder_pair):
    """x5t#S256 in the header and a KB-JWT on the end: thumbprint and key binding both ran."""
    from arf_interop.holder import present

    from .test_key_binding import SOON, bound_token

    jwk, _ = holder_pair
    shown = present(token=bound_token(foreign_issuer, jwk), holder_key=jwk,
                    audience="https://rp.test", nonce="n-0S6_WzA2Mj", issued_at=SOON)
    verdict = verify_eaa(token=shown, anchors=[foreign_issuer.anchor], now=SOON,
                         audience="https://rp.test", nonce="n-0S6_WzA2Mj")
    assert "x5t-thumbprint" in verdict.checks and "key-binding" in verdict.checks
    assert "issuer-binding" not in verdict.checks, "this fixture's leaf carries no SAN"
