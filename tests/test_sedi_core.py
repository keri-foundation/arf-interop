"""A SEDI Core in, a short-lived SD-JWT VC out, under a demo-ca leaf (`this.i` @ozm3bqrv).

The graph is Sam Smith's shape, issued for real through heti: Utah issues the state issuer a Utah
agent credential, and the state issuer issues Guy's Core with a ``utahAgent`` edge whose operator is
``I2I``. heti walks that edge only when the agent credential is presented beside the Core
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

from arf_interop import errors, sedi
from arf_interop.verify import verify_eaa

VECTORS = pathlib.Path(__file__).parent / "vectors"
CORE_0_1 = (VECTORS / "sedi-core-0.1.0.schema.json").read_bytes()
CORE_0_2 = (VECTORS / "sedi-core-0.2.0.schema.json").read_bytes()
ISS = "https://trust.bakobo.com/demo/reissuer"
POLICY = "https://trust.bakobo.com/demo/policy/sedi-core-derivation"
HOUR = datetime.timedelta(hours=1)

GUY = {
    "givenName": "Guy",
    "middleName": "Quincy",
    "familyName": "Example",
    "birthDate": "1990-04-01",
    "facialImageProof": "EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z",
    "legalPresenceStatus": "citizen",
    "issuedDate": "2026-09-01",
    "expirationDate": "2031-09-01",
}
WIRE = {
    "given_name": "Guy",
    "middle_name": "Quincy",
    "family_name": "Example",
    "birthdate": "1990-04-01",
    "facial_image_proof": "EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z",
    "legal_presence_status": "citizen",
    "issuance_date": "2026-09-01",
    "expiry_date": "2031-09-01",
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


def _said(issuance) -> str:
    from keri.core import serdering

    from arf_interop.pipeline import strip_genus

    return serdering.SerderACDC(raw=strip_genus(issuance.acdc)).said


class Graph:
    """Utah -> state issuer (agent credential); state issuer -> Guy (Core, I2I to the agent)."""

    @classmethod
    async def issue(cls, lockbox, *, core_schema=CORE_0_2, attributes=None):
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
        blocks = attributes if attributes is not None else {k: _block(v) for k, v in GUY.items()}
        self.core = await self.core_registry.issue(
            schema=self.core_schema, attributes=blocks, issuee=self.guy.aid,
            edge={"utahAgent": {"n": _said(self.agent), "s": self.agency_schema, "o": "I2I"}},
            rules={"d": "", "l": ""}, compact_rules=True)
        return self

    @property
    def far(self):
        return [(self.agent.acdc, self.agent.chain)]


@pytest.fixture
async def graph(lockbox):
    return await Graph.issue(lockbox)


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC).replace(microsecond=0)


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
def holder():
    return ECKey.import_key(ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))


async def _derive(graph, bridge, holder, **overrides):
    arguments = dict(acdc=graph.core.acdc, tel=graph.core.chain, far=graph.far, bridge=bridge,
                     policy=POLICY, holder_key=holder, issued_at=_now(), lifetime=HOUR)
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


async def test_evidence_names_the_core_its_schema_the_walked_agent_and_the_policy(
        graph, demo_bridge, holder):
    _, payload = _parts(await _derive(graph, demo_bridge, holder))
    assert payload["evidence"] == [{
        "type": sedi.EVIDENCE_TYPE,
        "acdc": _said(graph.core),
        "schema": graph.core_schema,
        "walked": [_said(graph.agent)],
        "policy": POLICY,
    }]
    assert "source_said" not in payload


async def test_cnf_is_the_supplied_holder_key_and_there_is_no_sub(graph, demo_bridge, holder):
    _, payload = _parts(await _derive(graph, demo_bridge, holder))
    assert payload["cnf"] == {"jwk": holder.as_dict(private=False)}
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


def test_only_the_compact_capable_core_is_accepted():
    assert set(sedi.CORE_SCHEMAS) == {json.loads(CORE_0_2)["$id"]}
    assert json.loads(CORE_0_1)["$id"] not in sedi.CORE_SCHEMAS


async def test_a_compacted_block_is_withheld(lockbox, demo_bridge, holder):
    blocks = {k: _block(v) for k, v in GUY.items()}
    blocks["birthDate"] = blocks["birthDate"]["d"]
    graph = await Graph.issue(lockbox, attributes=blocks)
    token = await _derive(graph, demo_bridge, holder)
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
                                    bridge=demo_bridge, policy=POLICY, holder_key=holder,
                                    issued_at=_now(), lifetime=HOUR)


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


async def test_a_token_may_not_outlive_its_leaf(graph, lockbox, holder, raises_code):
    bridge = await _demo_bridge(lockbox, leaf_days=1)
    ends = bridge.cert.not_valid_after_utc
    await _derive(graph, bridge, holder, issued_at=ends - HOUR, lifetime=HOUR)
    with raises_code(errors.OUTLIVES_CERTIFICATE):
        await _derive(graph, bridge, holder, issued_at=ends - HOUR, lifetime=2 * HOUR)
    with raises_code(errors.OUTLIVES_CERTIFICATE):
        await _derive(graph, bridge, holder,
                      issued_at=bridge.cert.not_valid_before_utc - HOUR, lifetime=HOUR)


# --- what the caller hands in ---

async def test_holder_key_is_required_public_and_p256(graph, demo_bridge, raises_code):
    private = ECKey.generate_key("P-256", private=True)
    p384 = ECKey.generate_key("P-384", private=False)
    for bad in (None, private, p384, "not a key"):
        with raises_code(errors.HOLDER_KEY_INVALID):
            await _derive(graph, demo_bridge, bad)


async def test_policy_is_required(graph, demo_bridge, holder, raises_code):
    """Copilot on #5: only falsy values were refused, so True, 1 or a mapping was signed into
    evidence.policy. A policy is a non-empty string."""
    for bad in ("", None, True, 1, {"id": "x"}, ["x"], b"policy"):
        with raises_code(errors.POLICY_MISSING):
            await _derive(graph, demo_bridge, holder, policy=bad)


async def test_naive_issued_at_is_refused(graph, demo_bridge, holder, raises_code):
    with raises_code(errors.NAIVE_TIME):
        await _derive(graph, demo_bridge, holder, issued_at=datetime.datetime(2026, 10, 1))


def test_claim_names_cover_both_schemas_exactly():
    """The closed map is written against the schemas' field names; this goes red if they move."""
    for raw in (CORE_0_1, CORE_0_2):
        fields = set(json.loads(raw)["properties"]["a"]["oneOf"][1]["properties"])
        assert fields - sedi.ENVELOPE == set(sedi.CORE_CLAIMS)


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
    assert verdict["claims"]["evidence"][0]["acdc"] == _said(graph.core)
    assert "jdk:san-bound-to-iss" in verdict["checks"]


@needs_harness
async def test_the_eu_library_refuses_the_derivative_after_it_expires(
        graph, demo_bridge, holder):
    token = await _derive(graph, demo_bridge, holder, issued_at=_now() - 2 * HOUR, lifetime=HOUR)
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
