"""ACDC in, EU-consumable attestation out (plan M1, and the seam every other milestone feeds).

M2 through M5 each proved a stage. This is the stage that has to come first and was deferred until
the substrate was ready: heti verifies the ACDC KERI-natively, its attributes become disclosures,
and the result is minted and verified. Nothing here trusts an unverified credential, which is the
fail-closed posture the whole bridging-party design rests on -- an unverifiable source means no
derivative, not a derivative with a caveat.

The fixture is a heti-issued attribute-map credential rather than the SEDI age aggregate. heti's
verifier accepts ``Ilks.acm`` and ``Ilks.act`` only, so an ACDC v2 aggregate is refused as not an
ACDC at all, and widening that tuple is not a one-line change to make on the way past (ticks 5uf2,
7o46). What the aggregate would buy is carrying the issuer's own per-claim nonces through as
disclosure salts; an attribute block has one nonce for the whole block, so the mint generates
salts instead. That difference is real and is asserted below rather than hidden.
"""

import datetime

import pytest

from arf_interop import errors
from arf_interop.pipeline import derive_from_acdc
from arf_interop.verify import verify_eaa

ISSUED = datetime.datetime(2026, 8, 28, 12, 0, 0, tzinfo=datetime.timezone.utc)
SOON = ISSUED + datetime.timedelta(minutes=1)


# --- M1-1: heti verifies, and the pipeline refuses to move without it ---

async def test_a_verified_credential_becomes_an_attestation(issued_credential, bridge):
    """The whole path in one row: verify KERI-natively, then mint what a European verifier reads."""
    token = await derive_from_acdc(
        acdc=issued_credential.acdc, tel=issued_credential.tel,
        bridge=bridge, vct="urn:bakobo:test", issuer="https://bakobo.test",
        issued_at=ISSUED, lifetime=datetime.timedelta(minutes=5),
    )

    verdict = verify_eaa(token=token, anchors=[bridge.anchor], now=SOON)
    assert verdict.claims["vct"] == "urn:bakobo:test"
    assert verdict.claims["name"] == "Zork"


async def test_an_unverifiable_credential_yields_no_derivative(issued_credential, bridge):
    """**Fail closed.**

    A bridging party that minted from evidence it could not check would be laundering a claim
    rather than bridging one. The refusal comes from heti and is allowed to propagate, because
    softening it here is exactly how that happens.
    """
    from bakobo.errors import BakoboError

    corrupted = issued_credential.acdc.replace(b"Zork", b"Zqrk")
    with pytest.raises(BakoboError):
        await derive_from_acdc(
            acdc=corrupted, tel=issued_credential.tel, bridge=bridge,
            vct="urn:bakobo:test", issuer="https://bakobo.test",
            issued_at=ISSUED, lifetime=datetime.timedelta(minutes=5),
        )


# --- M1-2: what crosses from the ACDC, and what does not ---

async def test_the_envelope_fields_do_not_become_claims(issued_credential, bridge):
    """``d``, ``u``, ``i`` and ``dt`` are ACDC structure, not attributes about the subject.

    Passing them through would put a SAID and a blinding nonce on the wire as though they were
    claims, which tells a verifier nothing and tells anyone watching rather more.
    """
    token = await derive_from_acdc(
        acdc=issued_credential.acdc, tel=issued_credential.tel, bridge=bridge,
        vct="urn:bakobo:test", issuer="https://bakobo.test",
        issued_at=ISSUED, lifetime=datetime.timedelta(minutes=5),
    )
    verdict = verify_eaa(token=token, anchors=[bridge.anchor], now=SOON)
    for structural in ("d", "u", "i", "dt"):
        assert structural not in verdict.claims


async def test_the_derivative_records_the_credential_it_came_from(issued_credential, bridge):
    """A derivative bound to its source, per the dossier spec's rule for one.

    Without this the attestation is a free-floating assertion, and nobody holding it can get back
    to the evidence or notice when that evidence is revoked.
    """
    token = await derive_from_acdc(
        acdc=issued_credential.acdc, tel=issued_credential.tel, bridge=bridge,
        vct="urn:bakobo:test", issuer="https://bakobo.test",
        issued_at=ISSUED, lifetime=datetime.timedelta(minutes=5),
    )
    verdict = verify_eaa(token=token, anchors=[bridge.anchor], now=SOON)
    assert verdict.claims["source_said"] == issued_credential.said


async def test_salts_are_generated_and_differ_between_claims(issued_credential, bridge):
    """An attribute block has one nonce for the whole block, so per-claim salts are minted here.

    Worth asserting because it is a real difference from the aggregate path, where the salt is the
    issuer's own per-block nonce and the disclosure digest is therefore a function of something
    the issuer already committed to. Here it is not, and two disclosures sharing a salt would make
    a dictionary attack across them cheaper than it should be.
    """
    from arf_interop.pipeline import disclosures_from_attributes

    block = {"d": "EAbc", "u": "0ABnonceXXXXXXXXXXXXXXXX", "i": "EHolder", "dt": "2026-08-28T00:00:00+00:00",
             "name": "Zork", "rank": "captain"}
    found = disclosures_from_attributes(block)

    salts = {item.salt for item in found}
    assert len(salts) == 2, "each claim gets its own salt"
    assert all(len(salt) >= 22 for salt in salts), "128 bits, base64url-encoded"


async def test_two_derivations_of_one_credential_differ(issued_credential, bridge):
    """Fresh salts every time, so two presentations are not linkable by their digests.

    If the salts were derived from the credential, every derivative of it would carry identical
    ``_sd`` entries and a verifier seeing two presentations could tell they came from one source
    without being shown anything.
    """
    made = [
        await derive_from_acdc(
            acdc=issued_credential.acdc, tel=issued_credential.tel, bridge=bridge,
            vct="urn:bakobo:test", issuer="https://bakobo.test",
            issued_at=ISSUED, lifetime=datetime.timedelta(minutes=5),
        )
        for _ in range(2)
    ]
    assert made[0] != made[1]

    for token in made:
        verdict = verify_eaa(token=token, anchors=[bridge.anchor], now=SOON)
        assert verdict.claims["name"] == "Zork"


async def test_a_compact_credential_has_nothing_to_disclose(issued_credential, bridge,
                                                            raises_code):
    """An ACDC whose attribute section is a bare SAID carries no readable claims.

    Compaction is legitimate -- it is how an ACDC travels when the payload is withheld -- so this
    is not a malformed credential. It is simply not one a derivative can be made from, and saying
    so beats minting an attestation with nothing in it.
    """
    from keri.core import serdering

    from arf_interop.pipeline import _attributes

    marker = issued_credential.acdc.find(b'{"v":"ACDC')
    sad = serdering.SerderACDC(raw=issued_credential.acdc[marker:]).sad
    # Compaction replaces the expanded block with its SAID, which is a legal ACDC. Rebuilt through
    # the serder rather than re-serialized by hand, because the version string carries the size
    # and editing the body without it produces bytes nothing can parse.
    sad["a"] = "EBlockSaidStandingInForTheWithheldAttributes"
    compact = serdering.SerderACDC(sad=sad, makify=True).raw

    with raises_code(errors.COMPACT_ATTRIBUTES):
        _attributes(compact)
