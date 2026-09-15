"""ACDC in, EU-consumable attestation out (plan M1, and the seam every other milestone feeds).

M2 through M5 each proved a stage. This is the stage that has to come first and was deferred until
the substrate was ready: heti verifies the ACDC KERI-natively, its attributes become disclosures,
and the result is minted and verified. Nothing here trusts an unverified credential, which is the
fail-closed posture the whole bridging-party design rests on -- an unverifiable source means no
derivative, not a derivative with a caveat.

Both source shapes are exercised here, and they are not equally good. An ACDC v2 aggregate carries
a nonce per blinded block, so a disclosure's salt is one the issuer already committed to; an
attribute map has one nonce for the whole block, so the mint generates salts instead and cannot
promise the same thing. `this.i` @a575agir holds why, and the difference is asserted below rather
than described.

The aggregate fixture is `bakobo/schema`'s published `sedi-age`, issued into a registry by heti as
an `acg` with an E1E edge. It was a `sedi-age`-shaped stand-in anchored directly in its issuer's
KEL for as long as heti could verify an aggregate without issuing one; that cost revocation at the
source, and the cost is gone with the stand-in (`this.i` @o2rwvtrb). The edge rides along unwalked,
and nothing here reads it (@ozshmvc3).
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

    from arf_interop.pipeline import _section, strip_genus

    sad = serdering.SerderACDC(raw=strip_genus(issued_credential.acdc)).sad
    # Compaction replaces the expanded block with its SAID, which is a legal ACDC. Rebuilt through
    # the serder rather than re-serialized by hand, because the version string carries the size
    # and editing the body without it produces bytes nothing can parse.
    sad["a"] = "EBlockSaidStandingInForTheWithheldAttributes"
    compact = serdering.SerderACDC(sad=sad, makify=True).raw

    with raises_code(errors.COMPACT_ATTRIBUTES):
        _section(compact)


# --- M1-2: the aggregate path, where the salts are the issuer's own (this.i @a575agir, @o2rwvtrb) ---

async def test_an_aggregate_source_becomes_an_attestation(issued_aggregate, bridge):
    """The path this repo wanted from the start, and now takes against the published schema.

    The source is a real `sedi-age`: an ``acg`` heti issued into a registry, so it carries a TEL,
    vets to ``issued``, and can be revoked (@o2rwvtrb). It was registry-less for as long as heti
    could verify an aggregate without issuing one, and that stand-in is gone rather than kept.
    """
    token = await derive_from_acdc(
        acdc=issued_aggregate.acdc, tel=issued_aggregate.tel,
        bridge=bridge, vct="urn:bakobo:sedi-age", issuer="https://bakobo.test",
        issued_at=ISSUED, lifetime=datetime.timedelta(minutes=5),
    )

    verdict = verify_eaa(token=token, anchors=[bridge.anchor], now=SOON)
    assert verdict.claims["vct"] == "urn:bakobo:sedi-age"
    assert verdict.claims["age_over_21"] is True
    assert verdict.claims["age_over_65"] is False
    assert verdict.claims["as_of"] == "2026-07-14"
    assert verdict.claims["source_said"] == issued_aggregate.said


async def test_a_reduced_source_mints_a_reduced_derivative(issued_aggregate, bridge):
    """A holder can withhold at the source, and the mint never sees what was withheld.

    heti's ``produce.disclose`` reduces the credential itself: withheld blocks travel as their
    bare SAIDs and the ACDC keeps its own SAID, so the same TEL and issuer signature stand behind
    the reduction. Handing that to the mint needs no argument here -- a bare SAID is not a block,
    so it yields no disclosure -- and this row pins that, because the alternative reading is that
    a reduced source quietly mints the full claim set.

    Stronger than withholding at presentation time, and available today rather than designed: a
    claim withheld here never reaches the bridging party's output at all, so nothing downstream
    can leak what it never received. Presentation-time withholding is a different capability
    (tick ``7huq``) and neither replaces the other.
    """
    from heti.anchored.produce import disclose

    reduced = disclose(acdc=issued_aggregate.acdc, reveal=[3])  # ageOver18 alone

    token = await derive_from_acdc(
        acdc=reduced, tel=issued_aggregate.tel,
        bridge=bridge, vct="urn:bakobo:sedi-age", issuer="https://bakobo.test",
        issued_at=ISSUED, lifetime=datetime.timedelta(minutes=5),
    )

    verdict = verify_eaa(token=token, anchors=[bridge.anchor], now=SOON)
    assert verdict.claims["age_over_18"] is True
    assert "age_over_21" not in verdict.claims, "withheld at the source, so never minted"
    assert "age_over_65" not in verdict.claims
    assert "as_of" not in verdict.claims
    assert verdict.claims["source_said"] == issued_aggregate.said, (
        "reduction does not change the credential's SAID, so the derivative still names its source"
    )


async def test_the_salts_are_the_issuers_own_nonces(issued_aggregate, bridge):
    """The whole reason to prefer the aggregate, asserted rather than assumed.

    Each disclosure's salt is the ``u`` of the block it came from, so the digest in ``_sd`` is a
    function of a nonce the issuer committed to when it built the aggregate. A derivative
    therefore cannot assert a blinding the source never made -- which is exactly what the
    attribute path, minting its own salts, has no way to promise.
    """
    from keri.core import serdering

    from arf_interop.disclosures import disclosures_from_aggregate
    from arf_interop.pipeline import _section, strip_genus

    section = serdering.SerderACDC(raw=strip_genus(issued_aggregate.acdc)).sad["A"]
    committed = {block["u"] for block in section[1:] if isinstance(block, dict)}

    found = disclosures_from_aggregate(_section(issued_aggregate.acdc))

    assert found, "the fixture discloses something"
    assert {item.salt for item in found} <= committed
    assert all(item.salt in committed for item in found)


async def test_two_derivations_of_an_aggregate_share_their_digests(issued_aggregate, bridge):
    """The cost of carrying the issuer's nonces, stated where somebody will trip over it.

    Fresh salts make two derivatives of one attribute credential unlinkable by their ``_sd``
    entries. Aggregate salts are the issuer's, so they do not change between derivations and two
    presentations of the same source ARE linkable to each other by digest. That is inherent to
    committing to the issuer's blinding rather than a defect here, and it is the trade @a575agir
    accepts -- but it is a real correlation surface and a caller presenting twice should know.
    """
    first = await derive_from_acdc(
        acdc=issued_aggregate.acdc, tel=issued_aggregate.tel, bridge=bridge,
        vct="urn:bakobo:sedi-age", issuer="https://bakobo.test",
        issued_at=ISSUED, lifetime=datetime.timedelta(minutes=5),
    )
    second = await derive_from_acdc(
        acdc=issued_aggregate.acdc, tel=issued_aggregate.tel, bridge=bridge,
        vct="urn:bakobo:sedi-age", issuer="https://bakobo.test",
        issued_at=ISSUED, lifetime=datetime.timedelta(minutes=5),
    )

    assert first.split("~")[1:] == second.split("~")[1:], (
        "the issuer's nonces do not change, so the disclosures do not either"
    )


async def test_a_compact_aggregate_has_nothing_to_disclose(issued_aggregate, raises_code):
    """The same refusal from the other section, because compaction is one obstacle not two.

    A compact aggregate is its AGID as a bare string: a legal ACDC, fully verifiable, and with no
    blocks behind it to derive anything from. It earns the same code as a compact attribute map
    rather than one of its own -- Bakobo codes name the obstacle, and the obstacle here is that
    the payload is withheld, not which letter the section is spelled with.
    """
    from keri.core import serdering

    from arf_interop.pipeline import _section, strip_genus

    sad = serdering.SerderACDC(raw=strip_genus(issued_aggregate.acdc)).sad
    sad["A"] = sad["A"][0]  # the AGID alone, which is exactly what compaction leaves
    compact = serdering.SerderACDC(sad=sad, makify=True).raw

    with raises_code(errors.COMPACT_ATTRIBUTES):
        _section(compact)


async def test_an_edge_section_cannot_reach_a_disclosure(issued_aggregate):
    """@ozshmvc3's guard: the sections this repo reads are the attribute map and the aggregate.

    heti will hand back a credential whose E1E edge it surfaced and did not judge, and this repo
    mints from it anyway. That is only safe while nothing in the derivative reads the edge, so the
    property is pinned here rather than left as an intention.

    The edge is hostile in the one way that would matter: it carries a claim name
    ``disclosures.CLAIM_NAMES`` knows and the fixture does not assert, so a mint that ever fed the
    section through would emit ``age_over_13`` on an attestation whose issuer signed no such block.
    This goes red the day somebody teaches the pipeline to read an edge.
    """
    from keri.core import serdering

    from arf_interop.disclosures import disclosures_from_aggregate
    from arf_interop.pipeline import _section, strip_genus

    honest = disclosures_from_aggregate(_section(issued_aggregate.acdc))

    sad = serdering.SerderACDC(raw=strip_genus(issued_aggregate.acdc)).sad
    aggregate = sad["A"]
    sad["e"] = {"d": "", "identity": {"d": "", "n": sad["i"], "o": "E1E", "ageOver13": True}}
    edged = serdering.SerderACDC(sad=sad, makify=True).raw

    assert _section(edged) == aggregate, "the edge did not change which section is read"

    found = disclosures_from_aggregate(_section(edged))
    assert {(item.name, item.value) for item in found} == {
        (item.name, item.value) for item in honest
    }
    assert "age_over_13" not in {item.name for item in found}
