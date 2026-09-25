"""A SEDI Core in, an ISO 18013-5 mDoc out, through the shared path (`this.i` @graxmlag).

The oracles are pyMDOC-CBOR and @owf/mdoc, both named in the summit's R7. pyMDOC-CBOR never reads
the MSO's validityInfo, so its expiry row pins that gap; @owf/mdoc carries the expiry falsifier.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import pathlib
import subprocess

import cbor2
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from arf_interop import errors, mdoc

from .test_sedi_core import (GUY, HOUR, POLICY, DemoBridge, Graph, _block, _demo_bridge,  # noqa: F401
                             _now, graph, holder)

ROOT = pathlib.Path(__file__).resolve().parent.parent
ORACLE = ROOT / "tools" / "mdoc-oracle"
NS = mdoc.NAMESPACE


async def _ds_bridge(lockbox, *, iaca=None, ds_days=30):
    """A demo-ca IACA and a document signer over the bridge facet's P-256 key, anchored in its KEL."""
    from demo_ca import profiles
    from heti.anchored.produce import Algorithm

    from arf_interop.governance import anchor_certificate
    from arf_interop.keri_signer import KeriSigner

    if iaca is None:
        key = ec.generate_private_key(ec.SECP256R1())
        iaca = (profiles.iaca_root(key=key, not_before=_now() - 2 * datetime.timedelta(days=1)),
                key)
    facet = await lockbox.mint(witnesses=(), toad=0, algorithm=Algorithm.P256)
    ds = profiles.document_signer(issuer=iaca, subject_key=KeriSigner(facet).public_key(),
                                  not_before=_now() - datetime.timedelta(days=1),
                                  lifetime=datetime.timedelta(days=ds_days))
    await anchor_certificate(facet=facet, cert=ds)
    return DemoBridge(lockbox=lockbox, facet=facet, cert=ds, root=iaca[0])


@pytest.fixture
async def ds_bridge(lockbox):
    return await _ds_bridge(lockbox)


async def _derive(graph, bridge, holder, **overrides):
    arguments = dict(acdc=graph.core.acdc, tel=graph.core.chain, far=graph.far, bridge=bridge,
                     policy=POLICY, bindkey=holder.acdc, bindkey_tel=holder.chain, lifetime=HOUR)
    arguments.update(overrides)
    return await mdoc.derive_sedi_core_mdoc(**arguments)


def _decoded(issuer_signed: bytes):
    doc = cbor2.loads(issuer_signed)
    protected, unprotected, payload, signature = doc["issuerAuth"]
    mso = cbor2.loads(cbor2.loads(payload).value)
    items = {}
    for tagged in doc["nameSpaces"][NS]:
        item = cbor2.loads(tagged.value)
        items[item["elementIdentifier"]] = (item, tagged)
    return doc, mso, items, (protected, unprotected, payload, signature)


# --- the document ---

async def test_it_is_a_bakobo_doctype_never_the_mdl_one(graph, ds_bridge, holder):
    doc, mso, items, _ = _decoded(await _derive(graph, ds_bridge, holder))
    assert mso["docType"] == mdoc.DOCTYPE == "com.bakobo.demo.sedi.identity.1"
    assert "org.iso.18013.5.1.mDL" not in json.dumps(mso, default=str)
    assert list(doc["nameSpaces"]) == [NS]
    assert "issuing_authority" not in items and "issuing_jurisdiction" not in items


async def test_the_core_claims_become_elements(graph, ds_bridge, holder):
    _, _, items, _ = _decoded(await _derive(graph, ds_bridge, holder))
    value = lambda name: items[name][0]["elementValue"]  # noqa: E731
    assert value("given_name") == GUY["givenName"]
    assert value("family_name") == GUY["familyName"]
    assert value("birth_date") == datetime.date.fromisoformat(GUY["birthDate"])
    assert value("legal_presence_status") == GUY["legalPresenceStatus"]
    assert value("facial_image_proof") == GUY["facialImageProof"]


async def test_the_age_booleans_are_computed_as_of_the_signing_date(graph, ds_bridge, holder):
    """Born 1990-04-01. Signed 2026-10-01: 36. Over 13, 16, 18, 21; not 55 or 65."""
    signed = datetime.datetime(2026, 10, 1, 12, 0, tzinfo=datetime.UTC)
    _, _, items, _ = _decoded(await _derive(graph, ds_bridge, holder))
    today = _now().date()
    born = datetime.date(1990, 4, 1)
    age = today.year - born.year - ((today.month, today.day) < (born.month, born.day))
    for threshold in (13, 16, 18, 21, 55, 65):
        assert items[f"age_over_{threshold}"][0]["elementValue"] is (age >= threshold)
    assert mdoc.age_on(born, signed.date()) == 36


def test_age_on_counts_a_birthday_only_once_it_arrives():
    born = datetime.date(2008, 3, 1)
    assert mdoc.age_on(born, datetime.date(2026, 2, 28)) == 17
    assert mdoc.age_on(born, datetime.date(2026, 3, 1)) == 18
    leap = datetime.date(2008, 2, 29)
    assert mdoc.age_on(leap, datetime.date(2026, 2, 28)) == 17
    assert mdoc.age_on(leap, datetime.date(2026, 3, 1)) == 18


async def test_a_withheld_birth_date_yields_no_birth_date_and_no_age_booleans(lockbox, ds_bridge):
    blocks = {k: _block(v) for k, v in GUY.items()}
    blocks["birthDate"] = blocks["birthDate"]["d"]
    graph = await Graph.issue(lockbox, attributes=blocks)
    _, _, items, _ = _decoded(await _derive(graph, ds_bridge, await graph.issue_binding()))
    assert not any(name == "birth_date" or name.startswith("age_over_") for name in items)
    assert "given_name" in items


async def test_the_evidence_element_names_the_core_and_the_policy(graph, ds_bridge, holder):
    _, _, items, _ = _decoded(await _derive(graph, ds_bridge, holder))
    evidence = items["evidence"][0]["elementValue"]
    assert evidence["policy"] == POLICY and evidence["type"] == "keri-acdc-verification"
    assert evidence["acdc"].startswith("E") and len(evidence["acdc"]) == 44


async def test_every_element_is_digested_in_the_mso(graph, ds_bridge, holder):
    _, mso, items, _ = _decoded(await _derive(graph, ds_bridge, holder))
    assert mso["digestAlgorithm"] == "SHA-256" and mso["version"] == "1.0"
    digests = mso["valueDigests"][NS]
    for name, (item, tagged) in items.items():
        assert digests[item["digestID"]] == hashlib.sha256(cbor2.dumps(tagged)).digest(), name
        assert len(item["random"]) >= 16
    assert len({item["digestID"] for item, _ in items.values()}) == len(items)


async def test_the_device_key_is_the_bindings_key(graph, ds_bridge, holder):
    import base64

    _, mso, _, _ = _decoded(await _derive(graph, ds_bridge, holder))
    key = mso["deviceKeyInfo"]["deviceKey"]
    pad = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))  # noqa: E731
    assert key[1] == 2 and key[-1] == 1
    assert key[-2] == pad(holder.jwk["x"]) and key[-3] == pad(holder.jwk["y"])


async def test_validity_is_the_shared_paths_start_and_end(graph, ds_bridge, holder):
    reading = _now() + datetime.timedelta(milliseconds=250)
    _, mso, _, _ = _decoded(await _derive(graph, ds_bridge, holder, clock=lambda: reading))
    start = reading.replace(microsecond=0) + datetime.timedelta(seconds=1)
    validity = mso["validityInfo"]
    assert validity["signed"] == validity["validFrom"] == start
    assert validity["validUntil"] == start + HOUR


async def test_the_times_are_tagged_as_iso_18013_5_requires(graph, ds_bridge, holder):
    """tdate (tag 0) without fractional seconds, and full-date (tag 1004) for the date elements,
    checked in the encoded bytes because cbor2 decodes both tags into Python objects."""
    import re

    raw = await _derive(graph, ds_bridge, holder)
    _, _, _, (_, _, payload, _) = _decoded(raw)
    mso_bytes = cbor2.loads(payload).value
    tdates = re.findall(rb"\xc0\x74(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)", mso_bytes)
    assert len(tdates) == 3, "signed, validFrom, validUntil: each a 20-character tdate"
    items = b"".join(tagged.value for tagged in cbor2.loads(raw)["nameSpaces"][NS])
    assert b"\xd9\x03\xec\x6a" + GUY["birthDate"].encode() in items


async def test_the_issuer_auth_is_es256_by_the_ds_over_the_mso(graph, ds_bridge, holder):
    _, _, _, (protected, unprotected, payload, signature) = _decoded(
        await _derive(graph, ds_bridge, holder))
    assert cbor2.loads(protected) == {1: -7}
    assert unprotected[33] == ds_bridge.cert.public_bytes(serialization.Encoding.DER)
    to_be_signed = cbor2.dumps(["Signature1", protected, b"", payload])
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    ds_bridge.cert.public_key().verify(encode_dss_signature(r, s), to_be_signed,
                                       ec.ECDSA(hashes.SHA256()))


def _tamper_first_element(issuer_signed: bytes, value) -> bytes:
    """The same document with its first element's value changed and its digest left as it was."""
    doc = cbor2.loads(issuer_signed)
    items = doc["nameSpaces"][NS]
    item = cbor2.loads(items[0].value)
    item["elementValue"] = value
    items[0] = cbor2.CBORTag(24, cbor2.dumps(item))
    return cbor2.dumps(doc)


# --- refusals ---

async def test_an_sdjwt_leaf_is_not_a_document_signer(graph, lockbox, holder, raises_code):
    leaf_bridge = await _demo_bridge(lockbox)
    with raises_code(errors.NOT_A_DOCUMENT_SIGNER):
        await _derive(graph, leaf_bridge, holder)


async def test_the_lifetime_ceiling_applies(graph, ds_bridge, holder, raises_code):
    with raises_code(errors.LIFETIME_OUT_OF_RANGE):
        await _derive(graph, ds_bridge, holder, lifetime=25 * HOUR)
    with raises_code(errors.LIFETIME_OUT_OF_RANGE):
        await _derive(graph, ds_bridge, holder, lifetime=datetime.timedelta(0))


async def test_the_binding_window_applies_exactly_as_for_sdjwt(graph, ds_bridge, raises_code):
    short = await graph.issue_binding(valid_from=_now() - HOUR, valid_until=_now() + 30 * 60 *
                                      datetime.timedelta(seconds=1))
    with raises_code(errors.BINDING_OUT_OF_WINDOW):
        await _derive(graph, ds_bridge, short)


async def test_a_ds_that_would_lapse_before_validuntil_is_refused(graph, lockbox, holder,
                                                                  raises_code):
    """The DS window is checked like the SD-JWT leaf's: exp may not outlive it."""
    from demo_ca import profiles
    from heti.anchored.produce import Algorithm

    from arf_interop.governance import anchor_certificate
    from arf_interop.keri_signer import KeriSigner

    key = ec.generate_private_key(ec.SECP256R1())
    iaca = profiles.iaca_root(key=key, not_before=_now() - 2 * datetime.timedelta(days=1))
    facet = await lockbox.mint(witnesses=(), toad=0, algorithm=Algorithm.P256)
    ending = _now() - datetime.timedelta(days=1) + datetime.timedelta(days=1, minutes=30)
    ds = profiles.document_signer(issuer=(iaca, key), subject_key=KeriSigner(facet).public_key(),
                                  not_before=_now() - datetime.timedelta(days=1),
                                  lifetime=ending - (_now() - datetime.timedelta(days=1)))
    await anchor_certificate(facet=facet, cert=ds)
    with raises_code(errors.OUTLIVES_CERTIFICATE):
        await _derive(graph, DemoBridge(lockbox=lockbox, facet=facet, cert=ds, root=iaca),
                      holder)


# --- oracle 1: pyMDOC-CBOR ---

def _pymdoc(issuer_signed: bytes):
    from pymdoccbor.mdoc.verifier import MdocCbor

    reader = MdocCbor()
    reader.loads(mdoc.device_response(issuer_signed).hex())
    return reader


async def test_pymdoccbor_verifies_it_against_our_iaca(graph, ds_bridge, holder):
    assert _pymdoc(await _derive(graph, ds_bridge, holder)).verify(
        trusted_root_certs=[ds_bridge.root]) is True


async def test_pymdoccbor_refuses_a_tampered_element(graph, ds_bridge, holder):
    tampered = _tamper_first_element(await _derive(graph, ds_bridge, holder), "Mallory")
    assert _pymdoc(tampered).verify(trusted_root_certs=[ds_bridge.root]) is False
    # The digest is what refused it: with hash checking off, the same bytes pass.
    assert _pymdoc(tampered).verify(trusted_root_certs=[ds_bridge.root],
                                    verify_hashes=False) is True


async def test_pymdoccbor_refuses_a_ds_not_chained_to_the_trusted_iaca(graph, ds_bridge, lockbox,
                                                                       holder):
    stranger = (await _ds_bridge(lockbox)).root
    signed = await _derive(graph, ds_bridge, holder)
    assert _pymdoc(signed).verify(trusted_root_certs=[stranger]) is False
    assert _pymdoc(signed).verify(trusted_root_certs=[ds_bridge.root]) is True


async def test_pymdoccbor_does_not_check_validuntil_and_this_pins_it(graph, ds_bridge, holder):
    """The gap, recorded rather than hidden (@graxmlag): an mDoc whose validUntil passed an hour
    ago still verifies, because pyMDOC-CBOR 1.4.0 never reads validityInfo. @owf/mdoc refuses it."""
    then = _now() - 2 * HOUR
    binding = await holder_valid_from(graph, then)
    expired = await _derive(graph, ds_bridge, binding, clock=lambda: then)
    assert _pymdoc(expired).verify(trusted_root_certs=[ds_bridge.root]) is True


async def holder_valid_from(graph, moment):
    return await graph.issue_binding(valid_from=moment - HOUR, valid_until=_now() + HOUR)


# --- oracle 2: @owf/mdoc (Node), run in CI ---

needs_node_oracle = pytest.mark.skipif(
    not (ORACLE / "node_modules").exists() and os.environ.get("ARF_REQUIRE_MDOC_ORACLE") != "1",
    reason="the @owf/mdoc oracle is not installed: cd tools/mdoc-oracle && npm ci",
)


def _owf(issuer_signed: bytes, trusted: x509.Certificate, now: datetime.datetime):
    job = json.dumps({"issuerSigned": issuer_signed.hex(),
                      "trusted": [trusted.public_bytes(serialization.Encoding.DER).hex()],
                      "now": now.isoformat()})
    done = subprocess.run(["node", "oracle.ts"], cwd=ORACLE, input=job, capture_output=True,
                          text=True, timeout=120)
    if done.returncode == 2:
        pytest.fail(f"the @owf/mdoc harness failed rather than judging:\\n{done.stderr}")
    return done.returncode, json.loads(done.stdout)


@needs_node_oracle
async def test_owf_mdoc_accepts_it_under_our_iaca(graph, ds_bridge, holder):
    code, verdict = _owf(await _derive(graph, ds_bridge, holder), ds_bridge.root, _now())
    assert code == 0, verdict
    assert verdict["accepted"] is True


@needs_node_oracle
async def test_owf_mdoc_refuses_it_after_validuntil(graph, ds_bridge, holder):
    signed = await _derive(graph, ds_bridge, holder)
    code, verdict = _owf(signed, ds_bridge.root, _now() + HOUR + datetime.timedelta(seconds=2))
    assert code == 1, verdict
    assert "must be valid at the time of verification" in verdict["error"]


@needs_node_oracle
async def test_owf_mdoc_refuses_a_tampered_element(graph, ds_bridge, holder):
    tampered = _tamper_first_element(await _derive(graph, ds_bridge, holder), "Mallory")
    code, verdict = _owf(tampered, ds_bridge.root, _now())
    assert code == 1, verdict
    assert "calculated digest" in verdict["error"] and "given_name" in verdict["error"]


@needs_node_oracle
async def test_owf_mdoc_refuses_a_ds_not_chained_to_the_trusted_iaca(graph, ds_bridge, lockbox,
                                                                     holder):
    stranger = (await _ds_bridge(lockbox)).root
    code, verdict = _owf(await _derive(graph, ds_bridge, holder), stranger, _now())
    assert code == 1, verdict
    assert "No trusted certificate" in verdict["error"]
