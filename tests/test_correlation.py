"""Two verifiers holding derivatives of one copy find nothing in common that the holder did not show
(`this.i` @03qrl9vj; tick 3oax, why-acdc G3).

The property is defined by population rather than by a list of fields. Two derivatives are minted
from one Core copy for two verifiers, and a third from another resident's Core under the same state
issuer and reissuer but an agent credential of its own, since nothing makes a state issuer reuse one
and a value tied to it would otherwise pass for one the whole population shares. A value both of the first two carry is innocent when the
third carries it too, since it then says nothing about the copy (iss, vct, the leaf, the schema, the
policy, the minting second), or when it is an attribute value the holder disclosed. Anything else is
a correlator. Every leaf is compared, so a field added later is covered without being named here.

Two verifiers means two bindkeys: the key in cnf or deviceKey is the one the holder chose to hand
over, and showing one bindkey to two verifiers is the holder choosing to be linked.
"""

from __future__ import annotations

import base64
import datetime
import json

import cbor2

from arf_interop import sedi, w3c

from .test_sedi_core import (GUY, HOUR, POLICY, Graph, _core_blocks, _derive,  # noqa: F401
                             _now, _said, demo_bridge, graph)
from .test_sedi_mdoc import _decoded, _derive as _derive_mdoc, ds_bridge  # noqa: F401
from .test_sedi_w3c import _derive as _derive_w3c, issuer  # noqa: F401

ANN = {
    "givenName": "Ann",
    "middleName": "Beth",
    "familyName": "Other",
    "nameSuffix": "III",
    "birthDate": "1984-11-30T00:00:00.000000+00:00",
    "facialImageProof": "EAnnSkn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z",
}


class Neighbour:
    """Another resident's Core, issued by the same state issuer under its own agent credential."""

    def __init__(self, aid, core, binding, agent):
        self.core, self.binding, self.aid = core, binding, aid
        self.far = [(agent.acdc, agent.chain)]


async def _neighbour(graph) -> Neighbour:
    resident = await graph.lockbox.mint(witnesses=(), toad=0)
    agent = await graph.agent_registry.issue(
        schema=graph.agency_schema, attributes={"agency": "Driver License Division"},
        issuee=graph.state.aid)
    core = await graph.core_registry.issue(
        schema=graph.core_schema, attributes=_core_blocks(**ANN), issuee=resident.aid,
        edge={"utahAgent": {"n": _said(agent), "s": graph.agency_schema, "o": "DI2I"}},
        rules={"d": "", "l": ""}, compact_rules=True)
    return Neighbour(resident.aid, core, await graph.issue_binding(issuer=resident), agent)


def _leaves(value) -> set[str]:
    """Every scalar in a decoded structure, typed so that "1" and 1 are not the same value."""
    found: set[str] = set()

    def walk(node):
        if isinstance(node, dict):
            for key, child in node.items():
                walk(child)
        elif isinstance(node, (list, tuple)):
            for child in node:
                walk(child)
        elif isinstance(node, cbor2.CBORTag):
            walk(node.value)
        elif isinstance(node, (bytes, bytearray)):
            found.add(f"bytes:{bytes(node).hex()}")
        elif isinstance(node, (datetime.date, datetime.datetime)):
            found.add(f"date:{node.isoformat()}")
        else:
            found.add(f"{type(node).__name__}:{node}")

    walk(value)
    return found


def _unpad(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _sdjwt(token: str) -> tuple[set[str], set[str]]:
    """(every leaf of the token, the leaves of the attribute values it discloses)."""
    jws, *disclosures = [part for part in token.split("~") if part]
    header, payload, signature = jws.split(".")
    decoded = [json.loads(_unpad(d)) for d in disclosures]
    everything = (_leaves(json.loads(_unpad(header))) | _leaves(json.loads(_unpad(payload)))
                  | _leaves(decoded) | {f"str:{d}" for d in disclosures}
                  | {f"bytes:{_unpad(signature).hex()}"})
    return everything, _leaves([d[-1] for d in decoded])


def _mdoc(issuer_signed: bytes) -> tuple[set[str], set[str]]:
    doc, mso, items, (protected, unprotected, payload, signature) = _decoded(issuer_signed)
    everything = (_leaves(mso) | _leaves([item for item, _ in items.values()])
                  | _leaves([tagged for _, tagged in items.values()])
                  | _leaves([protected, unprotected, payload, signature]))
    disclosed = _leaves([item["elementValue"] for name, (item, _) in items.items()
                         if name != "evidence"])
    return everything, disclosed


def _correlators(first, second, population) -> set[str]:
    (one, shown_one), (two, shown_two), (others, _) = first, second, population
    return (one & two) - others - (shown_one & shown_two)


async def test_two_sd_jwt_derivatives_of_one_copy_share_nothing_the_holder_did_not_show(
        graph, demo_bridge):
    neighbour = await _neighbour(graph)
    one, two = await graph.issue_binding(), await graph.issue_binding()
    moment = _now()
    first = await _derive(graph, demo_bridge, one, issued_at=moment)
    second = await _derive(graph, demo_bridge, two, issued_at=moment)
    population = await _derive(graph, demo_bridge, neighbour.binding, issued_at=moment,
                               acdc=neighbour.core.acdc, tel=neighbour.core.chain,
                               far=neighbour.far)

    assert _correlators(_sdjwt(first), _sdjwt(second), _sdjwt(population)) == set()


async def test_two_mdoc_derivatives_of_one_copy_share_nothing_the_holder_did_not_show(
        graph, ds_bridge):
    neighbour = await _neighbour(graph)
    one, two = await graph.issue_binding(), await graph.issue_binding()
    moment = _now()
    first = await _derive_mdoc(graph, ds_bridge, one, clock=lambda: moment)
    second = await _derive_mdoc(graph, ds_bridge, two, clock=lambda: moment)
    population = await _derive_mdoc(graph, ds_bridge, neighbour.binding, clock=lambda: moment,
                                    acdc=neighbour.core.acdc, tel=neighbour.core.chain,
                                    far=neighbour.far)

    assert _correlators(_mdoc(first), _mdoc(second), _mdoc(population)) == set()


async def test_a_w3c_derivative_of_one_copy_is_linked_by_its_subject_alone(graph, lockbox, issuer):
    """The W3C leg's holder binding is the copy's did:webs (@i6ixxd5b), so two of its derivatives
    share it by construction and D5's copy per verifier is the answer there. It is the only per-copy
    value, which is what this asserts. The two are a second apart because the credential is a
    deterministic function of the copy and the instant, so same-second twins share their proof."""
    neighbour = await _neighbour(graph)
    moment = _now()
    first = await _derive_w3c(graph, lockbox, issuer, clock=lambda: moment)
    second = await _derive_w3c(graph, lockbox, issuer,
                               clock=lambda: moment + datetime.timedelta(seconds=1))
    population = await _derive_w3c(graph, lockbox, issuer, clock=lambda: moment,
                                   acdc=neighbour.core.acdc, tel=neighbour.core.chain,
                                   far=neighbour.far)

    def parts(credential):
        subject = {k: v for k, v in credential["credentialSubject"].items() if k != "id"}
        return _leaves(credential), _leaves(subject)

    assert _correlators(parts(first), parts(second), parts(population)) == {
        "str:" + w3c.SUBJECT_PREFIX + graph.guy.aid}


async def test_no_derivative_carries_the_cores_said(graph, demo_bridge, ds_bridge, lockbox,
                                                    issuer):
    """The direct statement of what the population test implies, so a failure names the culprit."""
    said = _said(graph.core)
    sdjwt = await _derive(graph, demo_bridge, await graph.issue_binding())
    issuer_signed = await _derive_mdoc(graph, ds_bridge, await graph.issue_binding())
    credential = await _derive_w3c(graph, lockbox, issuer)

    assert said not in json.dumps(sorted(_sdjwt(sdjwt)[0] | _mdoc(issuer_signed)[0]))
    assert said not in json.dumps(credential)
    assert said.encode() not in issuer_signed


async def test_the_evidence_keeps_the_schema_and_the_policy_alone(graph, demo_bridge):
    """What survives: "verified per policy Y" (R5), from a Core of this schema. Not the walked agent
    credential, which is per copy whenever the state issuer issues one per Core."""
    from .test_sedi_core import _parts

    _, payload = _parts(await _derive(graph, demo_bridge, await graph.issue_binding()))
    assert payload["evidence"] == [{"type": sedi.EVIDENCE_TYPE, "schema": graph.core_schema,
                                    "policy": POLICY}]
