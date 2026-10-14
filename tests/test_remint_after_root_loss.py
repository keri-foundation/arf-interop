"""A lost derivative root can be replaced using unchanged SEDI evidence."""

from __future__ import annotations

from cryptography.hazmat.primitives import serialization
from heti.anchored.produce import Registry

from arf_interop import errors
from arf_interop.verify import verify_eaa

from .test_sedi_core import (_demo_bridge, _now, _parts, graph, holder,  # noqa: F401
                             _derive as derive_sdjwt)
from .test_sedi_mdoc import (_decoded, _derive as derive_mdoc, _ds_bridge, _pymdoc)


async def test_derivatives_can_be_reminted_after_both_signing_roots_are_lost(
        graph, holder, lockbox, monkeypatch, raises_code):
    """Rotate the signer and IACA; only derivative keys and trust anchors change."""
    core_acdc, core_tel = graph.core.acdc, graph.core.chain
    agent_acdc, agent_tel = graph.agent.acdc, graph.agent.chain
    binding_acdc, binding_tel = holder.acdc, holder.chain
    tel_heads = tuple(registry.chain() for registry in
                      (graph.agent_registry, graph.core_registry, holder.registry))

    async def no_sedi_issuance(*args, **kwargs):
        raise AssertionError("Re-minting must not issue another SEDI ACDC or TEL event.")

    monkeypatch.setattr(Registry, "issue", no_sedi_issuance)

    old_sd_signer = await _demo_bridge(lockbox)
    old_ds = await _ds_bridge(lockbox)
    old_sd = await derive_sdjwt(graph, old_sd_signer, holder)
    old_mdoc = await derive_mdoc(graph, old_ds, holder)

    new_sd_signer = await _demo_bridge(lockbox)
    new_ds = await _ds_bridge(lockbox)
    new_sd = await derive_sdjwt(graph, new_sd_signer, holder)
    new_mdoc = await derive_mdoc(graph, new_ds, holder)

    der = serialization.Encoding.DER
    assert old_sd_signer.root.public_bytes(der) != new_sd_signer.root.public_bytes(der)
    assert old_sd_signer.cert.public_bytes(der) != new_sd_signer.cert.public_bytes(der)
    assert old_ds.root.public_bytes(der) != new_ds.root.public_bytes(der)
    assert old_ds.cert.public_bytes(der) != new_ds.cert.public_bytes(der)

    now = _now()
    old_claims = verify_eaa(token=old_sd, anchors=[old_sd_signer.root], now=now).claims
    new_claims = verify_eaa(token=new_sd, anchors=[new_sd_signer.root], now=now).claims
    assert old_claims["evidence"] == new_claims["evidence"]
    assert _parts(old_sd)[1]["_sd"] != _parts(new_sd)[1]["_sd"]
    with raises_code(errors.BROKEN_CHAIN):
        verify_eaa(token=old_sd, anchors=[new_sd_signer.root], now=now)
    with raises_code(errors.BROKEN_CHAIN):
        verify_eaa(token=new_sd, anchors=[old_sd_signer.root], now=now)

    assert _pymdoc(old_mdoc).verify(trusted_root_certs=[old_ds.root]) is True
    assert _pymdoc(old_mdoc).verify(trusted_root_certs=[new_ds.root]) is False
    assert _pymdoc(new_mdoc).verify(trusted_root_certs=[new_ds.root]) is True
    assert _pymdoc(new_mdoc).verify(trusted_root_certs=[old_ds.root]) is False
    assert _decoded(old_mdoc)[2]["evidence"][0]["elementValue"] == \
           _decoded(new_mdoc)[2]["evidence"][0]["elementValue"]

    assert (graph.core.acdc, graph.core.chain) == (core_acdc, core_tel)
    assert (graph.agent.acdc, graph.agent.chain) == (agent_acdc, agent_tel)
    assert (holder.acdc, holder.chain) == (binding_acdc, binding_tel)
    assert tuple(registry.chain() for registry in
                 (graph.agent_registry, graph.core_registry, holder.registry)) == tel_heads
