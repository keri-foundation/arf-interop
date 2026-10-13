"""A SEDI Core in, a short-lived SD-JWT VC out, under a demo-ca leaf (`this.i` @ozm3bqrv).

The graph is Sam Smith's shape, issued for real through heti: Utah issues the state issuer a Utah
agent credential, and the state issuer issues Guy's Core with a ``utahAgent`` edge whose operator is
``DI2I``, as Sam's vectors and the demo carry it (one row keeps ``I2I``; @6ecn200l). heti walks that edge only when the agent credential is presented beside the Core
(@5qe45mgn), so every positive row here passes it as a far node, and one row proves that leaving it
out mints nothing.

The Utah agent credential's schema is local to this file, like heti's own chain suite: bakobo/schema
publishes none yet, and Sam's module points the edge at a digest of a byte string.

The signing certificate is a real demo-ca SD-JWT leaf over the bridge facet's own P-256 key, under a
real demo-ca SD-JWT VC root, with the leaf's digest anchored in the facet's KEL.
"""

from __future__ import annotations

import base64
import datetime
import json
import pathlib
import secrets
import subprocess

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from joserfc.jwk import ECKey
from bakobo.errors import BakoboError

from arf_interop import errors, sedi
from arf_interop.verify import verify_eaa

VECTORS = pathlib.Path(__file__).parent / "vectors"
CORE_0_1 = (VECTORS / "sedi-core-0.1.0.schema.json").read_bytes()
CORE_0_2 = (VECTORS / "sedi-core-0.2.0.schema.json").read_bytes()
CORE_SAM = (VECTORS / "sedi-core-927c0cb8.schema.json").read_bytes()
"""Sam Smith's Core at keripy 927c0cb8, the only one derived from (@6ecn200l)."""
CORE_80F7 = (VECTORS / "sedi-core-80f77b73.schema.json").read_bytes()
CORE_9A8B = (VECTORS / "sedi-core-9a8b7aa7.schema.json").read_bytes()
BINDKEY_RAW = (VECTORS / "bindkey-private.schema.json").read_bytes()
BINDKEY_RULES = json.loads((VECTORS / "bindkey-private.rules.json").read_text())
ISS = "https://trust.bakobo.com/demo/reissuer"
POLICY = "https://trust.bakobo.com/demo/policy/sedi-core-derivation"
HOUR = datetime.timedelta(hours=1)

GUY = {
    "givenName": "Guy",
    "middleName": "Quincy",
    "familyName": "Example",
    "nameSuffix": "Jr",
    # Sam's date form: RFC 3339 with an offset and the time zero ("time MBZ", keripy ec307cd74
    # tests/sedi/test_sedi.py:2179-2195).
    "birthDate": "1990-04-01T00:00:00.000000+00:00",
    "facialImageProof": "EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z",
    "legalPresenceStatus": "citizen",
    "issuedDate": "2020-08-22T00:00:00.000000+00:00",
    "expirationDate": "2031-09-01T00:00:00.000000+00:00",
}
WIRE = {
    "given_name": "Guy",
    "middle_name": "Quincy",
    "family_name": "Example",
    "name_suffix": "Jr",
    "birthdate": GUY["birthDate"],
    "facial_image_proof": "EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z",
    "legal_presence_status": "citizen",
    "issuance_date": GUY["issuedDate"],
    "expiry_date": GUY["expirationDate"],
}


def _agency_schema_raw() -> bytes:
    from keri.core import scheming

    sed = {
        "$id": "",
        "title": "Utah agent authorization (arf-interop test stand-in)",
        "type": "object",
        "properties": {"a": {"type": "object", "properties": {"agency": {"type": "string"}},
                             "required": ["agency"]}},
        "required": ["a"],
    }
    return scheming.Schemer(sed=sed).raw


AGENCY_RAW = _agency_schema_raw()


def _block(value) -> dict:
    """One of Core's nested attribute blocks, ``{d, u, value}``, saidified as the schema requires."""
    from keri.core.coring import Saider

    nonce = "0AB" + base64.urlsafe_b64encode(secrets.token_bytes(16)).decode()[:21]
    _, sad = Saider.saidify(sad={"d": "", "u": nonce, "value": value}, label="d")
    return sad


def _core_blocks(**values):
    """Guy's Core attributes in Sam's shape: primary (a bulk-issued copy), then one block each."""
    return {"primary": False, **{k: _block(v) for k, v in {**GUY, **values}.items()}}


def _said(issuance) -> str:
    from keri.core import serdering

    from arf_interop.pipeline import strip_genus

    return serdering.SerderACDC(raw=strip_genus(issuance.acdc)).said


class Graph:
    """Utah -> state issuer (agent credential); state issuer -> Guy (Core, DI2I to the agent)."""

    @classmethod
    async def issue(cls, lockbox, *, core_schema=CORE_SAM, attributes=None, issuee="guy",
                    operator="DI2I"):
        self = cls()
        self.lockbox = lockbox
        self.core_schema = lockbox.learn_schema(raw=core_schema)
        self.agency_schema = lockbox.learn_schema(raw=AGENCY_RAW)
        self.utah = await lockbox.mint(witnesses=(), toad=0)
        self.state = await lockbox.mint(witnesses=(), toad=0)
        self.guy = await lockbox.mint(witnesses=(), toad=0)
        self.agent_registry = await self.utah.create_registry()
        self.agent = await self.agent_registry.issue(
            schema=self.agency_schema, attributes={"agency": "Department of Government Operations"},
            issuee=self.state.aid)
        self.core_registry = await self.state.create_registry()
        blocks = attributes if attributes is not None else _core_blocks()
        self.core = await self.core_registry.issue(
            schema=self.core_schema, attributes=blocks,
            issuee=self.guy.aid if issuee == "guy" else issuee,
            edge={"utahAgent": {"n": _said(self.agent), "s": self.agency_schema, "o": operator}},
            rules={"d": "", "l": ""}, compact_rules=True)
        return self

    @property
    def far(self):
        return [(self.agent.acdc, self.agent.chain)]

    def agent_as_binding(self):
        """An edge-free credential under another schema, handed in where a binding belongs."""
        return Binding(acdc=self.agent.acdc, chain=self.agent.chain, jwk=None, registry=None)

    async def issue_binding(self, issuer=None, *, issuee=None, jwk=None, valid_from=None,
                            valid_until=None, declared=None):
        """A bindkey-private: the holder declares, to itself, a P-256 key for derivation."""
        issuer = issuer or self.guy
        if jwk is None:
            public = ECKey.import_key(ec.generate_private_key(ec.SECP256R1()).public_key())
            jwk = {k: public.as_dict(private=False)[k] for k in ("kty", "crv", "x", "y")}
        now = _now()
        attributes = {
            "dt": (declared or now).isoformat(), "purpose": "holderBindingForDerivation",
            "pubkey": jwk, "keyFormat": "jwk",
            "validUntil": (valid_until if isinstance(valid_until, str)
                           else (valid_until or now + datetime.timedelta(days=1)).isoformat()),
        }
        if valid_from is not None:
            attributes["validFrom"] = valid_from.isoformat()
        registry = await issuer.create_registry()
        issuance = await registry.issue(schema=self.lockbox.learn_schema(raw=BINDKEY_RAW),
                                        attributes=attributes,
                                        issuee=(issuee or issuer).aid, rules=BINDKEY_RULES)
        return Binding(acdc=issuance.acdc, chain=issuance.chain, jwk=jwk, registry=registry)


class Binding:
    def __init__(self, *, acdc, chain, jwk, registry):
        self.acdc, self.chain, self.jwk, self.registry = acdc, chain, jwk, registry


@pytest.fixture
async def graph(lockbox):
    return await Graph.issue(lockbox)


def _now() -> datetime.datetime:
    """Now, rounded up to the second, as a reissuer dates a derivative: a binding issued earlier in
    the same second starts at the next whole second (Codex on #6), and flooring would precede it."""
    return sedi.ceil_second(datetime.datetime.now(datetime.UTC))


class DemoBridge:
    """The bridging party: a lockbox, a P-256 facet, and a demo-ca leaf over the facet's key."""

    def __init__(self, *, lockbox, facet, cert, root):
        self.lockbox = lockbox
        self.facet = facet
        self.cert = cert
        self.root = root


def _demo_root():
    from demo_ca import profiles

    key = ec.generate_private_key(ec.SECP256R1())
    return profiles.sdjwt_root(key=key, not_before=_now() - 2 * datetime.timedelta(days=1)), key


async def _demo_bridge(lockbox, *, anchored=True, iss=ISS, root=None, leaf_days=21):
    from demo_ca import profiles
    from heti.anchored.produce import Algorithm

    from arf_interop.governance import anchor_certificate
    from arf_interop.keri_signer import KeriSigner

    root = root or _demo_root()
    facet = await lockbox.mint(witnesses=(), toad=0, algorithm=Algorithm.P256)
    leaf = profiles.sdjwt_leaf(issuer=root, subject_key=KeriSigner(facet).public_key(), iss=iss,
                               not_before=_now() - datetime.timedelta(days=1),
                               lifetime=datetime.timedelta(days=leaf_days))
    if anchored:
        await anchor_certificate(facet=facet, cert=leaf)
    return DemoBridge(lockbox=lockbox, facet=facet, cert=leaf, root=root[0])


@pytest.fixture
async def demo_bridge(lockbox):
    return await _demo_bridge(lockbox)


@pytest.fixture
async def holder(graph):
    """Guy's private bindkey: the P-256 key the derivative's cnf is bound to (this.i @owfbhhwv)."""
    return await graph.issue_binding()


async def _derive(graph, bridge, holder, **overrides):
    """Derive, with ``issued_at=`` meaning "the reissuer's clock reads this" (@owfbhhwv)."""
    if "issued_at" in overrides:
        moment = overrides.pop("issued_at")
        overrides.setdefault("clock", lambda: moment)
    arguments = dict(acdc=graph.core.acdc, tel=graph.core.chain, far=graph.far, bridge=bridge,
                     policy=POLICY, bindkey=holder.acdc, bindkey_tel=holder.chain, lifetime=HOUR)
    arguments.update(overrides)
    return await sedi.derive_sedi_core(**arguments)


def _parts(token: str):
    jws = token.split("~", 1)[0]
    header, payload, _ = jws.split(".")
    pad = lambda s: s + "=" * (-len(s) % 4)  # noqa: E731
    return (json.loads(base64.urlsafe_b64decode(pad(header))),
            json.loads(base64.urlsafe_b64decode(pad(payload))))


# --- the derivative ---

async def test_a_walked_core_becomes_a_verifiable_attestation(graph, demo_bridge, holder):
    token = await _derive(graph, demo_bridge, holder)
    verdict = verify_eaa(token=token, anchors=[demo_bridge.root], now=_now(),
                         require_issuer_binding=True, leeway=datetime.timedelta(0))
    assert "issuer-binding" in verdict.checks, "the demo-ca leaf's SAN binds iss"
    for name, value in WIRE.items():
        assert verdict.claims[name] == value
    assert verdict.claims["iss"] == ISS
    assert verdict.claims["vct"] == sedi.VCT


async def test_x5c_carries_the_demo_leaf_alone(graph, demo_bridge, holder):
    header, _ = _parts(await _derive(graph, demo_bridge, holder))
    assert header["x5c"] == [base64.b64encode(
        demo_bridge.cert.public_bytes(serialization.Encoding.DER)).decode()]


async def test_iss_is_the_leaf_san(graph, lockbox, holder):
    other = "https://trust.bakobo.com/demo/another-reissuer"
    bridge = await _demo_bridge(lockbox, iss=other)
    _, payload = _parts(await _derive(graph, bridge, holder))
    assert payload["iss"] == other


async def test_evidence_names_the_cores_schema_the_walked_agent_and_the_policy(
        graph, demo_bridge, holder):
    """Not the Core itself, whose SAID would join every derivative of one copy (@03qrl9vj)."""
    _, payload = _parts(await _derive(graph, demo_bridge, holder))
    assert payload["evidence"] == [{
        "type": sedi.EVIDENCE_TYPE,
        "schema": graph.core_schema,
        "walked": [_said(graph.agent)],
        "policy": POLICY,
    }]
    assert "source_said" not in payload


async def test_cnf_is_the_key_the_binding_declares_and_there_is_no_sub(graph, demo_bridge,
                                                                        holder):
    _, payload = _parts(await _derive(graph, demo_bridge, holder))
    assert payload["cnf"] == {"jwk": holder.jwk}
    assert "sub" not in payload


async def test_the_smaid_never_reaches_the_token(graph, demo_bridge, holder):
    token = await _derive(graph, demo_bridge, holder)
    verdict = verify_eaa(token=token, anchors=[demo_bridge.root], now=_now())
    assert graph.guy.aid not in json.dumps(verdict.claims)
    assert graph.guy.aid not in token
    for encoded in token.split("~")[1:]:
        if encoded:
            decoded = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
            assert graph.guy.aid.encode() not in decoded


async def test_every_core_claim_is_selectively_disclosable(graph, demo_bridge, holder):
    _, payload = _parts(await _derive(graph, demo_bridge, holder))
    assert not set(WIRE) & set(payload), "claims travel as disclosures, not in the clear"
    assert len(payload["_sd"]) == len(WIRE)


async def test_salts_are_fresh_per_derivation(graph, demo_bridge, holder):
    one = _parts(await _derive(graph, demo_bridge, holder))[1]["_sd"]
    two = _parts(await _derive(graph, demo_bridge, holder))[1]["_sd"]
    assert not set(one) & set(two)


def test_only_sams_current_core_is_accepted():
    assert set(sedi.CORE_SCHEMAS) == {json.loads(CORE_SAM)["$id"]}
    assert json.loads(CORE_0_1)["$id"] not in sedi.CORE_SCHEMAS
    assert json.loads(CORE_0_2)["$id"] not in sedi.CORE_SCHEMAS
    assert json.loads(CORE_9A8B)["$id"] not in sedi.CORE_SCHEMAS
    assert json.loads(CORE_80F7)["$id"] not in sedi.CORE_SCHEMAS
    assert json.loads(CORE_SAM)["$id"] == "EN0JtdzBmFuTUzyJG9CXZhtdu-bW0V6L95bsVBzi-cY-"


@pytest.mark.parametrize("operator", ["DI2I", "I2I"])
async def test_a_core_derives_under_either_issuee_operator(lockbox, demo_bridge, operator):
    """heti resolves delegators, so DI2I verifies as I2I does (@6ecn200l)."""
    from keri.core import serdering

    graph = await Graph.issue(lockbox, operator=operator)
    assert serdering.SerderACDC(raw=sedi.strip_genus(graph.core.acdc)).sad["e"]["utahAgent"]["o"] \
        == operator
    derived = await _derive(graph, demo_bridge, await graph.issue_binding())
    assert _parts(derived)[1]["_sd"]


async def test_a_compacted_block_is_withheld(lockbox, demo_bridge):
    blocks = _core_blocks()
    blocks["birthDate"] = blocks["birthDate"]["d"]
    graph = await Graph.issue(lockbox, attributes=blocks)
    token = await _derive(graph, demo_bridge, await graph.issue_binding())
    verdict = verify_eaa(token=token, anchors=[demo_bridge.root], now=_now())
    assert "birthdate" not in verdict.claims
    assert verdict.claims["family_name"] == "Example"


# --- nothing is minted from a chain that was not walked ---

async def test_without_the_far_node_nothing_is_minted(graph, demo_bridge, holder, raises_code):
    from heti.anchored.produce import errors as heti_errors

    with raises_code(heti_errors.EDGE_BEARING):
        await _derive(graph, demo_bridge, holder, far=None)


async def test_a_revoked_agent_credential_mints_nothing(graph, demo_bridge, holder, raises_code):
    from heti.anchored.produce import errors as heti_errors

    revocation = await graph.agent_registry.revoke(said=_said(graph.agent))
    with raises_code(heti_errors.FAR_NODE_REVOKED):
        await _derive(graph, demo_bridge, holder,
                      far=[(graph.agent.acdc, revocation.chain)])


async def test_a_revoked_core_mints_nothing(graph, demo_bridge, holder, raises_code):
    from heti.anchored.produce import errors as heti_errors

    revocation = await graph.core_registry.revoke(said=_said(graph.core))
    with raises_code(heti_errors.ACDC_REVOKED):
        await _derive(graph, demo_bridge, holder, tel=revocation.chain)


async def test_a_credential_that_is_not_core_is_refused(lockbox, demo_bridge, holder,
                                                        raises_code):
    issuer = await lockbox.mint(witnesses=(), toad=0)
    registry = await issuer.create_registry()
    other = await registry.issue(schema=lockbox.learn_schema(raw=AGENCY_RAW),
                                 attributes={"agency": "x"}, issuee=issuer.aid)
    with raises_code(errors.NOT_SEDI_CORE):
        await sedi.derive_sedi_core(acdc=other.acdc, tel=other.chain, far=None,
                                    bridge=demo_bridge, policy=POLICY, bindkey=holder.acdc,
                                    bindkey_tel=holder.chain, lifetime=HOUR)


# --- the bridge has to be what the posture says it is ---

async def test_an_unanchored_leaf_is_refused(graph, lockbox, holder, raises_code):
    bridge = await _demo_bridge(lockbox, anchored=False)
    with raises_code(errors.LEAF_UNANCHORED):
        await _derive(graph, bridge, holder)


async def test_a_leaf_over_another_key_is_refused(graph, lockbox, demo_bridge, holder,
                                                  raises_code):
    other = await _demo_bridge(lockbox)
    demo_bridge.cert = other.cert
    with raises_code(errors.UNCERTIFIED_KEY):
        await _derive(graph, demo_bridge, holder)


async def test_a_leaf_without_one_san_uri_is_refused(graph, demo_bridge, holder, raises_code):
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID

    from arf_interop.governance import anchor_certificate
    from arf_interop.keri_signer import KeriSigner

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "no san")])
    bare = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(KeriSigner(demo_bridge.facet).public_key())
            .serial_number(1).not_valid_before(_now() - HOUR).not_valid_after(_now() + 24 * HOUR)
            .sign(key, hashes.SHA256()))
    await anchor_certificate(facet=demo_bridge.facet, cert=bare)
    demo_bridge.cert = bare
    with raises_code(errors.ISSUER_UNNAMED):
        await _derive(graph, demo_bridge, holder)


async def test_a_token_may_not_outlive_its_leaf(graph, lockbox, raises_code):
    bridge = await _demo_bridge(lockbox, leaf_days=1)
    ends = bridge.cert.not_valid_after_utc
    holder = await graph.issue_binding(valid_from=bridge.cert.not_valid_before_utc - 2 * HOUR,
                                       valid_until=ends + HOUR)
    at = lambda moment: (lambda: moment)  # noqa: E731 -- the reissuer's clock, as the row needs it
    await _derive(graph, bridge, holder, issued_at=ends - HOUR, lifetime=HOUR,
                  clock=at(ends - HOUR))
    with raises_code(errors.OUTLIVES_CERTIFICATE):
        await _derive(graph, bridge, holder, issued_at=ends - HOUR, lifetime=2 * HOUR,
                      clock=at(ends - HOUR))
    early = bridge.cert.not_valid_before_utc - HOUR
    with raises_code(errors.OUTLIVES_CERTIFICATE):
        await _derive(graph, bridge, holder, issued_at=early, lifetime=HOUR, clock=at(early))


# --- what the caller hands in ---

# --- the holder binding (this.i @owfbhhwv) ---

async def test_a_binding_from_another_aid_is_refused(graph, lockbox, demo_bridge, raises_code):
    """Gal's binding, or another copy's, cannot be attached to this copy of Guy's Core."""
    gal = await lockbox.mint(witnesses=(), toad=0)
    with raises_code(errors.BINDING_AID_MISMATCH):
        await _derive(graph, demo_bridge, await graph.issue_binding(gal))


async def test_a_binding_not_issued_to_itself_is_refused(graph, lockbox, demo_bridge,
                                                         raises_code):
    gal = await lockbox.mint(witnesses=(), toad=0)
    with raises_code(errors.BINDING_AID_MISMATCH):
        await _derive(graph, demo_bridge, await graph.issue_binding(issuee=gal))


async def test_a_revoked_binding_is_refused_by_name(graph, demo_bridge, holder, raises_code):
    revocation = await holder.registry.revoke(said=_said(holder))
    with raises_code(errors.BINDING_REVOKED):
        await _derive(graph, demo_bridge, holder, bindkey_tel=revocation.chain)


async def test_any_other_refusal_of_the_binding_is_heti_s_own(graph, demo_bridge, holder):
    """Only revocation is renamed; every other refusal propagates as heti raised it."""
    from bakobo.errors import BakoboError

    with pytest.raises(BakoboError) as caught:
        await _derive(graph, demo_bridge, holder, bindkey_tel=graph.core.chain)
    assert caught.value.code not in {errors.BINDING_REVOKED.code, errors.NOT_A_BINDING.code}


async def test_a_derivative_may_not_outlive_its_binding(graph, demo_bridge, raises_code):
    now = _now()
    # An explicit start: without one the window opens at the binding's exact registry issuance,
    # which can land milliseconds after now was taken, and the first derivation would then be
    # refused for starting too early rather than accepted.
    ending = await graph.issue_binding(valid_from=now - HOUR, valid_until=now + 2 * HOUR)
    await _derive(graph, demo_bridge, ending, issued_at=now, lifetime=HOUR)
    with raises_code(errors.BINDING_OUT_OF_WINDOW):
        await _derive(graph, demo_bridge, ending, issued_at=now + HOUR,
                      lifetime=HOUR + datetime.timedelta(seconds=1))


async def test_an_expired_binding_is_refused(graph, demo_bridge, raises_code):
    now = _now()
    expired = await graph.issue_binding(valid_until=now - datetime.timedelta(seconds=1))
    with raises_code(errors.BINDING_OUT_OF_WINDOW):
        await _derive(graph, demo_bridge, expired, issued_at=now)


async def test_a_binding_that_has_not_started_is_refused(graph, demo_bridge, raises_code):
    now = _now()
    later = await graph.issue_binding(valid_from=now + HOUR, valid_until=now + 3 * HOUR)
    with raises_code(errors.BINDING_OUT_OF_WINDOW):
        await _derive(graph, demo_bridge, later, issued_at=now)
    await _derive(graph, demo_bridge, later, issued_at=now + HOUR)


async def test_a_credential_that_is_not_a_bindkey_is_refused(graph, demo_bridge, raises_code):
    with raises_code(errors.NOT_A_BINDING):
        await _derive(graph, demo_bridge, graph.agent_as_binding())


def test_only_an_issued_binding_is_live(raises_code):
    import types

    sedi.demand_live_binding(types.SimpleNamespace(state="issued", said="E" * 44))
    for state in ("anchored", "revoked", "unknown"):
        with raises_code(errors.BINDING_REVOKED):
            sedi.demand_live_binding(types.SimpleNamespace(state=state, said="E" * 44))


def _jwk(curve=ec.SECP256R1()):
    public = ECKey.import_key(ec.generate_private_key(curve).public_key())
    return {k: public.as_dict(private=False)[k] for k in ("kty", "crv", "x", "y")}


def test_a_jwk_binding_yields_its_public_key():
    jwk = _jwk()
    assert sedi.bound_key({"keyFormat": "jwk", "pubkey": jwk}).as_dict(private=False) == jwk


def test_a_cesr_binding_yields_the_same_key_as_a_jwk():
    from keri.core import signing
    from keri.core.coring import MtrDex

    for transferable in (True, False):
        signer = signing.Signer(code=MtrDex.ECDSA_256r1_Seed, transferable=transferable)
        key = sedi.bound_key({"keyFormat": "cesr", "pubkey": signer.verfer.qb64})
        public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), signer.verfer.raw)
        assert key.as_dict(private=False) == ECKey.import_key(public).as_dict(private=False)


@pytest.mark.parametrize("attributes", [
    {"keyFormat": "jwk", "pubkey": {**_jwk(), "crv": "P-384"}},
    {"keyFormat": "jwk", "pubkey": _jwk(ec.SECP384R1())},
    {"keyFormat": "jwk", "pubkey": {**_jwk(), "d": "A" * 43}},
    {"keyFormat": "jwk", "pubkey": "not a key"},
    {"keyFormat": "cesr", "pubkey": "DA7Fm_kxxP4ZXb7iuVQoJJdTZkcn0vafa8KdcMjpS0Wy"},
    {"keyFormat": "cesr", "pubkey": "not cesr"},
    {"keyFormat": "cesr", "pubkey": {"kty": "EC"}},
    {"keyFormat": "pem", "pubkey": "x"},
    {},
], ids=["crv-p384-label", "p384-key", "private-member", "jwk-string", "ed25519", "bad-cesr",
        "cesr-object", "pem", "empty"])
def test_anything_but_a_public_p256_key_is_refused(attributes, raises_code):
    with raises_code(errors.HOLDER_KEY_INVALID):
        sedi.bound_key(attributes)


async def test_policy_is_required(graph, demo_bridge, holder, raises_code):
    """Copilot on #5: only falsy values were refused, so True, 1 or a mapping was signed into
    evidence.policy. A policy is a non-empty string."""
    for bad in ("", None, True, 1, {"id": "x"}, ["x"], b"policy"):
        with raises_code(errors.POLICY_MISSING):
            await _derive(graph, demo_bridge, holder, policy=bad)


async def test_naive_issued_at_is_refused(graph, demo_bridge, holder, raises_code):
    with raises_code(errors.NAIVE_TIME):
        await _derive(graph, demo_bridge, holder, issued_at=datetime.datetime(2026, 10, 1))


def test_claim_names_cover_sams_core_exactly():
    """The closed map is written against the schema's field names; this goes red if they move."""
    fields = set(json.loads(CORE_SAM)["properties"]["a"]["oneOf"][1]["properties"])
    assert fields - sedi.ENVELOPE == set(sedi.CORE_CLAIMS)
    assert "primary" in sedi.ENVELOPE  # structure about the copy, never disclosed


def test_a_block_without_a_value_is_refused(raises_code):
    with raises_code(errors.CORE_BLOCK_SHAPE):
        sedi.claims_from_core({"givenName": {"d": "E" * 44, "u": "0A" * 12}})


def test_an_unknown_attribute_is_refused(raises_code):
    with raises_code(errors.UNNAMED_CLAIM):
        sedi.claims_from_core({"nickname": _block("G")})


def test_a_compact_attribute_section_is_refused(raises_code):
    with raises_code(errors.COMPACT_ATTRIBUTES):
        sedi.claims_from_core("E" + "A" * 43)


# --- the falsifier: the Commission's own library, given the demo root ---

from .test_eu_oracle import BINARY, needs_harness  # noqa: E402


def _ask(token: str, anchor: x509.Certificate) -> tuple[int, dict]:
    job = json.dumps({"token": token,
                      "anchors": [anchor.public_bytes(serialization.Encoding.DER).hex()],
                      "expectedIssuer": ISS})
    done = subprocess.run([str(BINARY)], input=job, capture_output=True, text=True, timeout=180)
    if done.returncode == 2:
        pytest.fail(f"the EU oracle harness failed rather than judging:\n{done.stderr}")
    return done.returncode, json.loads(done.stdout)


@needs_harness
async def test_the_eu_library_accepts_the_derivative_under_the_demo_root(
        graph, demo_bridge, holder):
    code, verdict = _ask(await _derive(graph, demo_bridge, holder), demo_bridge.root)
    assert code == 0, verdict.get("error")
    assert verdict["claims"]["given_name"] == "Guy"
    assert verdict["claims"]["evidence"][0]["schema"] == graph.core_schema
    assert "jdk:san-bound-to-iss" in verdict["checks"]


@needs_harness
async def test_the_eu_library_refuses_the_derivative_after_it_expires(graph, demo_bridge):
    back_dated = await graph.issue_binding(valid_from=_now() - 3 * HOUR)
    then = _now() - 2 * HOUR
    token = await _derive(graph, demo_bridge, back_dated, issued_at=then, lifetime=HOUR,
                          clock=lambda: then)
    code, verdict = _ask(token, demo_bridge.root)
    assert code == 1
    assert "Expired" in verdict["error"]


@needs_harness
async def test_the_eu_library_refuses_the_derivative_under_another_root(
        graph, demo_bridge, holder):
    stranger, _ = _demo_root()
    assert stranger.subject == demo_bridge.root.subject, "same profile, different key"
    code, verdict = _ask(await _derive(graph, demo_bridge, holder), stranger)
    assert code == 1
    assert "JDK refused the chain" in verdict["error"]


@pytest.mark.parametrize("key", [
    lambda: __import__("cryptography.hazmat.primitives.asymmetric.ed25519",
                       fromlist=["x"]).Ed25519PrivateKey.generate(),
    lambda: ec.generate_private_key(ec.SECP384R1()),
], ids=["ed25519", "p384"])
async def test_a_leaf_whose_key_is_not_p256_is_refused_by_name(graph, demo_bridge, holder, key,
                                                              raises_code):
    """Copilot on #5: an Ed25519 leaf reached an EC-only attribute and escaped uncoded."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID

    subject = key()
    issuer = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "wrong curve")])
    leaf = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(subject.public_key()).serial_number(1)
            .not_valid_before(_now() - HOUR).not_valid_after(_now() + 24 * HOUR)
            .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(ISS)]),
                           critical=False)
            .sign(issuer, hashes.SHA256()))
    demo_bridge.cert = leaf
    with raises_code(errors.LEAF_KEY_UNSUPPORTED):
        await _derive(graph, demo_bridge, holder)


# --- ordering and shape (Copilot on #6) ---

def _compacted(issuance):
    """The same credential with its attribute section compacted to its SAID, as a holder may send it."""
    from keri.core import serdering

    from arf_interop.pipeline import strip_genus

    sad = dict(serdering.SerderACDC(raw=strip_genus(issuance.acdc)).sad)
    sad["a"] = sad["a"]["d"]
    return serdering.SerderACDC(sad=sad, makify=True).raw


async def test_a_compacted_core_is_refused_before_the_binding_is_judged(graph, demo_bridge,
                                                                        holder, raises_code):
    """A withheld attribute section is COMPACT_ATTRIBUTES, not a binding mismatch against None."""
    with raises_code(errors.COMPACT_ATTRIBUTES):
        await _derive(graph, demo_bridge, holder, acdc=_compacted(graph.core))


async def test_a_malformed_binding_is_refused_by_heti_with_a_code(graph, demo_bridge, holder):
    """The binding is verified before it is parsed, so garbage meets heti's coded refusal."""
    from bakobo.errors import BakoboError

    with pytest.raises(BakoboError):
        await _derive(graph, demo_bridge, holder, bindkey=b"not an acdc at all")


async def test_a_compacted_binding_is_refused_by_name(graph, demo_bridge, holder, raises_code):
    """The schema permits a compact a-section, and heti verifies one; there is no key to bind."""
    with raises_code(errors.COMPACT_ATTRIBUTES):
        await _derive(graph, demo_bridge, holder, bindkey=_compacted(holder))


async def test_without_valid_from_the_window_starts_at_the_verified_issuance(graph, demo_bridge,
                                                                            raises_code):
    """Copilot on #6: the declared dt is the holder's own word. The registry's issuance event is
    the record heti verified, so a backdated dt cannot open the window earlier."""
    now = _now()
    backdated = await graph.issue_binding(declared=now - 3 * HOUR)
    with raises_code(errors.BINDING_OUT_OF_WINDOW):
        await _derive(graph, demo_bridge, backdated, issued_at=now - HOUR, clock=lambda: now - HOUR)
    await _derive(graph, demo_bridge, backdated, issued_at=_now() + datetime.timedelta(seconds=1))


# --- the reissuer's clock dates the derivative (Codex on #6) ---

class _SlowLockbox:
    """Verifies for real, and the reissuer's clock advances by ``delay`` during each verification."""

    def __init__(self, lockbox, now: list, delay: datetime.timedelta):
        self._lockbox, self._now, self._delay = lockbox, now, delay

    async def verify_acdc(self, **kwargs):
        verdict = await self._lockbox.verify_acdc(**kwargs)
        self._now[0] += self._delay
        return verdict


async def test_the_clock_is_read_after_verification_and_is_the_iat(graph, demo_bridge, holder):
    """A slow verification cannot sign an iat that was stale before signing began."""
    start = _now()
    now = [start]
    demo_bridge.lockbox = _SlowLockbox(demo_bridge.lockbox, now, delay=2 * datetime.timedelta(
        minutes=1))
    _, payload = _parts(await _derive(graph, demo_bridge, holder, clock=lambda: now[0]))
    assert now[0] == start + 4 * datetime.timedelta(minutes=1), "two verifications, two delays"
    assert payload["iat"] == int(now[0].timestamp())
    assert payload["exp"] == payload["iat"] + int(HOUR.total_seconds())


async def test_the_default_clock_is_the_system_clock(graph, demo_bridge, holder):
    before = datetime.datetime.now(datetime.UTC)
    _, payload = _parts(await _derive(graph, demo_bridge, holder))
    after = datetime.datetime.now(datetime.UTC)
    assert int(before.timestamp()) <= payload["iat"] <= int(after.timestamp()) + 1


async def test_a_sub_second_start_is_compared_as_encoded(graph, demo_bridge, raises_code):
    """The encoded iat is whole seconds, so a fractional comparison could admit one below the start."""
    whole = _now() + HOUR
    starts = whole + datetime.timedelta(milliseconds=500)
    binding = await graph.issue_binding(valid_from=starts, valid_until=whole + 3 * HOUR)
    later_in_that_second = whole + datetime.timedelta(milliseconds=700)
    _, payload = _parts(await _derive(graph, demo_bridge, binding,
                                      issued_at=later_in_that_second))
    assert payload["iat"] == int(whole.timestamp()) + 1, "rounded up, never truncated below"
    assert payload["iat"] >= starts.timestamp()
    earlier_in_the_second_before = whole - datetime.timedelta(milliseconds=300)
    with raises_code(errors.BINDING_OUT_OF_WINDOW):
        await _derive(graph, demo_bridge, binding, issued_at=earlier_in_the_second_before)


async def test_a_naive_clock_is_refused(graph, demo_bridge, holder, raises_code):
    with raises_code(errors.NAIVE_TIME):
        await _derive(graph, demo_bridge, holder, clock=lambda: datetime.datetime(2026, 10, 1))


def test_the_registry_time_is_rounded_up_to_the_second():
    """Codex on #6: flooring opened the window up to a second before the issuance."""
    whole = datetime.datetime(2026, 9, 24, 12, 0, 0, tzinfo=datetime.UTC)
    assert sedi.ceil_second(whole) == whole
    assert sedi.ceil_second(whole + datetime.timedelta(microseconds=1)) == whole + \
        datetime.timedelta(seconds=1)
    assert sedi.ceil_second(whole + datetime.timedelta(microseconds=999_999)) == whole + \
        datetime.timedelta(seconds=1)


async def test_a_derivative_in_the_issuance_second_but_before_it_is_refused(graph, demo_bridge,
                                                                            raises_code):
    """The sub-second boundary, end to end: the whole second before the rounded-up issuance fails."""
    binding = await graph.issue_binding()
    issued = sedi.registry_issuance(binding.chain)
    if issued.microsecond == 0:
        pytest.skip("heti issued on a whole second, so there is no sub-second boundary to test")
    floor = issued.replace(microsecond=0)
    with raises_code(errors.BINDING_OUT_OF_WINDOW):
        await _derive(graph, demo_bridge, binding, clock=lambda: floor - datetime.timedelta(
            microseconds=1))
    await _derive(graph, demo_bridge, binding, clock=lambda: issued)



def _off_curve_cesr() -> str:
    """A 1AAJ CESR key whose compressed point has an x with no point on P-256."""
    from keri.core.coring import Matter, MtrDex

    for x in range(1, 256):
        raw = b"\x02" + x.to_bytes(32, "big")
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
        except ValueError:
            return Matter(raw=raw, code=MtrDex.ECDSA_256r1).qb64
    raise AssertionError("no off-curve x found")  # pragma: no cover


@pytest.mark.parametrize("attributes", [
    {"keyFormat": "jwk", "pubkey": {"kty": "EC", "crv": "P-256", "x": "A" * 43, "y": "A" * 43}},
    {"keyFormat": "cesr", "pubkey": _off_curve_cesr()},
], ids=["jwk-origin", "cesr-off-curve"])
def test_an_off_curve_key_is_refused(attributes, raises_code):
    """schema#11 Copilot finding, declined there because joserfc and cryptography already refuse
    these; this pins that they do, so a library change cannot silently let one through."""
    with raises_code(errors.HOLDER_KEY_INVALID):
        sedi.bound_key(attributes)


# --- time zones and exact starts (Codex on #6, third round) ---

NEW_YORK = __import__("zoneinfo").ZoneInfo("America/New_York")


async def _bridge_around(lockbox, moment: datetime.datetime):
    """A demo-ca root and leaf whose windows cover ``moment``, however far from today it is."""
    from demo_ca import profiles
    from heti.anchored.produce import Algorithm

    from arf_interop.governance import anchor_certificate
    from arf_interop.keri_signer import KeriSigner

    key = ec.generate_private_key(ec.SECP256R1())
    utc = moment.astimezone(datetime.UTC).replace(microsecond=0)
    root = profiles.sdjwt_root(key=key, not_before=utc - 10 * datetime.timedelta(days=1))
    facet = await lockbox.mint(witnesses=(), toad=0, algorithm=Algorithm.P256)
    leaf = profiles.sdjwt_leaf(issuer=(root, key), subject_key=KeriSigner(facet).public_key(),
                               iss=ISS, not_before=utc - 5 * datetime.timedelta(days=1),
                               lifetime=10 * datetime.timedelta(days=1))
    await anchor_certificate(facet=facet, cert=leaf)
    return DemoBridge(lockbox=lockbox, facet=facet, cert=leaf, root=root)


async def test_spring_forward_exp_is_checked_in_epoch_seconds(graph, lockbox, raises_code):
    """New York 2026-03-08 01:30 EST plus two hours is 04:30 EDT on the epoch but 03:30 on the wall.
    A window checked in wall time let exp outlive it by the lost hour."""
    clock_reading = datetime.datetime(2026, 3, 8, 1, 30, tzinfo=NEW_YORK)
    utc = clock_reading.astimezone(datetime.UTC)
    bridge = await _bridge_around(lockbox, clock_reading)
    # Ends at 08:00Z: after the wall-clock end (03:30 EDT = 07:30Z), before the real exp (08:30Z).
    binding = await graph.issue_binding(valid_from=utc - HOUR,
                                        valid_until=utc + datetime.timedelta(minutes=90))
    with raises_code(errors.BINDING_OUT_OF_WINDOW):
        await _derive(graph, bridge, binding, clock=lambda: clock_reading, lifetime=2 * HOUR)
    roomy = await graph.issue_binding(valid_from=utc - HOUR, valid_until=utc + 3 * HOUR)
    _, payload = _parts(await _derive(graph, bridge, roomy, clock=lambda: clock_reading,
                                      lifetime=2 * HOUR))
    assert payload["iat"] == int(utc.timestamp())
    assert payload["exp"] == int(utc.timestamp()) + 2 * 3600


async def test_fall_back_rounding_never_backdates_iat(graph, lockbox):
    """2026-11-01 01:00:00.5 with fold=1 is EST, 06:00:00.5Z. Rounding in local time dropped the fold
    and dated iat an hour early, at 05:00:01Z."""
    clock_reading = datetime.datetime(2026, 11, 1, 1, 0, 0, 500_000, tzinfo=NEW_YORK, fold=1)
    utc = clock_reading.astimezone(datetime.UTC)
    assert utc == datetime.datetime(2026, 11, 1, 6, 0, 0, 500_000, tzinfo=datetime.UTC)
    bridge = await _bridge_around(lockbox, clock_reading)
    binding = await graph.issue_binding(valid_from=utc - HOUR, valid_until=utc + 3 * HOUR)
    _, payload = _parts(await _derive(graph, bridge, binding, clock=lambda: clock_reading))
    assert payload["iat"] == int(utc.timestamp()) + 1


def test_ceil_second_works_in_utc_whatever_the_zone():
    folded = datetime.datetime(2026, 11, 1, 1, 0, 0, 500_000, tzinfo=NEW_YORK, fold=1)
    rounded = sedi.ceil_second(folded)
    assert rounded.utcoffset() == datetime.timedelta(0)
    assert rounded == datetime.datetime(2026, 11, 1, 6, 0, 1, tzinfo=datetime.UTC)


async def test_signing_before_an_exact_valid_from_is_refused(graph, demo_bridge, raises_code):
    """now .200 against validFrom .500: rounding both up made them equal and let it through."""
    whole = _now() + HOUR
    binding = await graph.issue_binding(valid_from=whole + datetime.timedelta(milliseconds=500),
                                        valid_until=whole + 3 * HOUR)
    with raises_code(errors.BINDING_OUT_OF_WINDOW):
        await _derive(graph, demo_bridge, binding,
                      clock=lambda: whole + datetime.timedelta(milliseconds=200))
    await _derive(graph, demo_bridge, binding,
                  clock=lambda: whole + datetime.timedelta(milliseconds=500))


# --- a binding time without an offset is refused, never read as server-local (Codex on #6) ---

@pytest.fixture
def east_of_utc(monkeypatch):
    """Run in a zone that is not UTC, so reading a naive time as local would visibly shift it."""
    import time

    monkeypatch.setenv("TZ", "Europe/Athens")
    time.tzset()
    assert datetime.datetime(2026, 9, 24, 10, 0).astimezone().utcoffset() != datetime.timedelta(0)
    yield
    monkeypatch.undo()
    time.tzset()


@pytest.mark.parametrize("field", ["valid_from", "valid_until"])
async def test_heti_refuses_to_issue_an_offsetless_binding_time(graph, field):
    """heti now checks date-time formats at issue (@o4nwae2b), so the malformed binding that
    _instant guards against can no longer be minted here; the guard is tested directly below."""
    now = datetime.datetime.now(datetime.UTC)
    times = {"valid_from": now - HOUR, "valid_until": now + 3 * HOUR}
    times[field] = times[field].replace(tzinfo=None)
    with pytest.raises(BakoboError) as caught:
        await graph.issue_binding(**times)
    assert caught.value.code == "e.input.format.acdc.f"


@pytest.mark.parametrize("text", ["the day after tomorrow", "2026-09-24T10:00:00+24:00"],
                         ids=["unparseable", "offset-out-of-range"])
async def test_heti_refuses_to_issue_a_binding_time_that_is_not_a_date_time(graph, text):
    with pytest.raises(BakoboError) as caught:
        await graph.issue_binding(valid_until=text)
    assert caught.value.code == "e.input.format.acdc.f"


def test_an_offsetless_binding_time_is_refused(raises_code, east_of_utc):
    """Read as local time on a UTC+3 box it would move the window three hours."""
    with raises_code(errors.NAIVE_TIME):
        sedi._instant("2026-09-24T10:00:00", "validUntil")


@pytest.mark.parametrize("text", ["the day after tomorrow", "2026-09-24T10:00:00+24:00",
                                  "0001-01-01T00:00:00+01:00"],
                         ids=["unparseable", "offset-out-of-range", "overflows-utc"])
def test_a_time_that_cannot_be_placed_is_refused_with_a_code(raises_code, text):
    """Codex on #6: these escaped as ValueError from utcoffset and OverflowError from astimezone."""
    with raises_code(errors.BINDING_TIME_MALFORMED):
        sedi._instant(text, "validUntil")


async def test_a_parseable_time_that_overflows_utc_is_refused_end_to_end(graph, demo_bridge,
                                                                         raises_code):
    """heti accepts this date-time, so the reissuer's own refusal is what stops it."""
    binding = await graph.issue_binding(valid_until="0001-01-01T00:00:00+01:00")
    with raises_code(errors.BINDING_TIME_MALFORMED):
        await _derive(graph, demo_bridge, binding)


class _Evasive(datetime.tzinfo):
    """A tzinfo that is present and still declines to say its offset."""

    def utcoffset(self, moment):
        return None

    def dst(self, moment):
        return None

    def tzname(self, moment):
        return "evasive"


async def test_a_clock_whose_zone_gives_no_offset_is_refused(graph, demo_bridge, holder,
                                                             raises_code):
    reading = datetime.datetime(2026, 10, 1, 12, 0, tzinfo=_Evasive())
    assert reading.tzinfo is not None and reading.utcoffset() is None
    with raises_code(errors.NAIVE_TIME):
        await _derive(graph, demo_bridge, holder, clock=lambda: reading)



# --- the Core's own validity bounds every derivative (Codex on #8) ---

def _core_with(**dates):
    """GUY's blocks, with any date replaced (a str) or withheld (None: compacted to its SAID)."""
    blocks = _core_blocks()
    for field, value in dates.items():
        blocks[field] = blocks[field]["d"] if value is None else _block(value)
    return blocks


def _rfc3339(moment: datetime.datetime) -> str:
    return moment.astimezone(datetime.UTC).strftime("%Y-%m-%dT00:00:00.000000+00:00")


async def test_a_core_not_yet_in_force_derives_nothing(lockbox, demo_bridge, raises_code):
    later = _rfc3339(_now() + 3 * datetime.timedelta(days=1))
    graph = await Graph.issue(lockbox, attributes=_core_with(issuedDate=later))
    with raises_code(errors.CORE_NOT_IN_FORCE):
        await _derive(graph, demo_bridge, await graph.issue_binding())


async def test_an_expired_core_derives_nothing(lockbox, demo_bridge, raises_code):
    earlier = _rfc3339(_now() - 3 * datetime.timedelta(days=1))
    graph = await Graph.issue(lockbox, attributes=_core_with(expirationDate=earlier))
    with raises_code(errors.CORE_NOT_IN_FORCE):
        await _derive(graph, demo_bridge, await graph.issue_binding())


async def test_a_derivative_may_not_outlive_the_core(lockbox, demo_bridge, raises_code):
    """The Core expires at the next UTC midnight; a derivative ending after it is refused, and
    one ending before it is accepted."""
    midnight = (_now() + datetime.timedelta(days=1)).replace(hour=0, minute=0, second=0)
    graph = await Graph.issue(lockbox, attributes=_core_with(expirationDate=_rfc3339(midnight)))
    binding = await graph.issue_binding(valid_from=midnight - 3 * datetime.timedelta(days=1),
                                        valid_until=midnight + HOUR)
    before = midnight - 2 * HOUR
    await _derive(graph, demo_bridge, binding, clock=lambda: before, lifetime=HOUR)
    with raises_code(errors.CORE_NOT_IN_FORCE):
        await _derive(graph, demo_bridge, binding, clock=lambda: before, lifetime=3 * HOUR)


@pytest.mark.parametrize("field", ["issuedDate", "expirationDate"])
@pytest.mark.parametrize("value", [
    None, "2020-08-22", "2020-08-22T00:00:00", "2020-08-22junk", "2020-08-22T12:00:00+00:00",
    "not a date", "2020-08-22T00:00:00.0000001+00:00", "2020-W34-6T00:00:00+00:00",
    "2020-08-22T00:00:00+05:00", "2020-08-22T00:00:00Z", "2020-02-30T00:00:00+00:00",
    "2020-08-22T00:00:00.000000+00:00 ",
], ids=["withheld", "date-only", "naive", "junk", "time-not-zero", "prose",
        "seven-digit-fraction", "week-date", "plus-five-midnight", "zulu", "no-such-day",
        "trailing-space"])
async def test_the_cores_dates_must_be_present_and_in_sams_form(lockbox, demo_bridge, field,
                                                                value, raises_code):
    """Present, an RFC 3339 date-time with an offset, and the time zero, as Sam's schema says."""
    graph = await Graph.issue(lockbox, attributes=_core_with(**{field: value}))
    with raises_code(errors.CORE_DATE_INVALID):
        await _derive(graph, demo_bridge, await graph.issue_binding())


@pytest.mark.parametrize("value", ["2008-03-01junk", "2008-03-01", "2008-03-01T00:00:00",
                                   "2008-03-01T08:00:00+00:00", "2008-03-01T00:00:00.0000001+00:00",
                                   "2008-W09-6T00:00:00+00:00", "1990-04-01T00:00:00+05:00"],
                         ids=["junk", "date-only", "naive", "time-not-zero",
                              "seven-digit-fraction", "week-date", "plus-five-midnight"])
async def test_a_birth_date_not_in_sams_form_derives_nothing(lockbox, demo_bridge, value,
                                                             raises_code):
    """Codex on #8: [:10] turned '2008-03-01junk' into a birth date that drove the age booleans."""
    graph = await Graph.issue(lockbox, attributes=_core_with(birthDate=value))
    with raises_code(errors.CORE_DATE_INVALID):
        await _derive(graph, demo_bridge, await graph.issue_binding())



@pytest.mark.parametrize("fraction", ["", ".0", ".000000", ".000000000"])
def test_an_all_zero_fraction_of_any_length_is_sams_form(fraction):
    """'time MBZ': the fraction may be absent or any run of zeros; the date is the literal one."""
    moment = sedi.core_date({"issuedDate": {"value": f"2020-08-22T00:00:00{fraction}+00:00"}},
                            "issuedDate", required=True)
    assert moment == datetime.datetime(2020, 8, 22, tzinfo=datetime.UTC)


async def test_a_wards_core_is_not_derived(lockbox, demo_bridge, raises_code):
    """Codex on #11: its guardians group would sign a guardianship SAID into the evidence. The
    guardianship is Sam Smith's own at 927c0cb8: the state issues it to the parent, names the ward
    by AID in a.ward, and edges it to the Utah agent credential alone (@6ecn200l)."""
    graph = await Graph.issue(lockbox)
    guardian_schema = lockbox.learn_schema(
        raw=(VECTORS / "sedi-guardian-927c0cb8.schema.json").read_bytes())
    assert guardian_schema == "EDJzXg34opr6-odFix6lpiccfHF7ksITHuIES_MQRH4b"
    gal = await lockbox.mint(witnesses=(), toad=0)
    guardian = await (await graph.state.create_registry()).issue(
        schema=guardian_schema, issuee=gal.aid,
        attributes={"role": "parent", "ward": graph.guy.aid,
                    "issuedDate": _block("2012-06-21T00:00:00.000000+00:00"),
                    "expirationDate": _block("2030-06-21T00:00:00.000000+00:00")},
        edge={"utahAgent": {"n": _said(graph.agent), "s": graph.agency_schema, "o": "DI2I"}},
        rules={"d": "", "l": ""}, compact_rules=True)
    ward = await graph.core_registry.issue(
        schema=graph.core_schema, attributes=_core_blocks(), issuee=graph.guy.aid,
        edge={"utahAgent": {"n": _said(graph.agent), "s": graph.agency_schema, "o": "DI2I"},
              "guardians": {"o": "OR", "first": {"n": guardian.said, "s": guardian_schema,
                                                 "o": "NI2I"}}},
        rules={"d": "", "l": ""}, compact_rules=True)
    graph.core = ward
    # The ward's Core verifies with its guardianship beside it; the refusal is the derivation's.
    verdict = await lockbox.verify_acdc(acdc=ward.acdc, tel=ward.chain, recency=0.001,
                                        far=[(guardian.acdc, guardian.chain), *graph.far])
    assert guardian.said in verdict.walked
    with raises_code(errors.WARD_CORE_NOT_DERIVED) as caught:
        await _derive(graph, demo_bridge, await graph.issue_binding(),
                      far=[(guardian.acdc, guardian.chain), *graph.far])
    assert ward.said in caught.value.detail


async def test_a_core_with_a_compacted_edge_section_is_refused(graph, demo_bridge, holder):
    """Copilot on #11: a compact edge section would hide a guardians group from the ward check.
    heti cannot judge a compacted section, so it refuses before derivation sees the Core."""
    from bakobo.errors import BakoboError
    from keri.core import serdering

    full = serdering.SerderACDC(raw=sedi.strip_genus(graph.core.acdc))
    compact = serdering.SerderACDC(sad={**full.sad, "e": full.sad["e"]["d"]}, makify=True)
    assert compact.said == full.said
    with pytest.raises(BakoboError) as caught:
        await _derive(graph, demo_bridge, holder, acdc=compact.raw)
    assert caught.value.code.startswith("e.proof.chain.edge") or \
        caught.value.code.startswith("e.feature.unsupported.acdc.edges")
