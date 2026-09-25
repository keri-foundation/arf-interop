"""A SEDI Core in, a W3C VC out, under a plain did:web through the shared path (`this.i` @i6ixxd5b).

Oracles: Digital Bazaar's @digitalbazaar/vc (in CI) and Spruce ssi (local, with an ageing
attestation), each resolving the issuer's did:web through its own resolver against a local host.
"""

from __future__ import annotations

import base64
import contextlib
import datetime
import hashlib
import http.server
import json
import os
import pathlib
import ssl
import subprocess
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID
from keri.core import coring

from arf_interop import errors, w3c

from .test_sedi_core import GUY, HOUR, POLICY, Graph, _now, graph  # noqa: F401

ROOT = pathlib.Path(__file__).resolve().parent.parent
JS_ORACLE = ROOT / "tools" / "w3c-oracle-js"
SSI_ORACLE = ROOT / "tools" / "w3c-oracle-ssi" / "target" / "release" / "w3c-oracle-ssi"
SSI_ATTESTATION = ROOT / "tools" / "w3c-oracle-ssi" / "attestation.json"


# --- a local did:web host ---

class _Host:
    """Serves one did.json for did:web:localhost%3A<port>:demo:reissuer, over HTTP or HTTPS."""

    def __init__(self, tls: tuple[str, str] | None):
        self.document = b""
        host = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                if self.path == "/demo/reissuer/did.json" and host.document:
                    self.send_response(200)
                    self.send_header("content-type", "application/json")
                    self.end_headers()
                    self.wfile.write(host.document)
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*tls)
            self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.did = f"did:web:localhost%3A{self.server.server_address[1]}:demo:reissuer"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture(scope="module")
def tls(tmp_path_factory):
    """A throwaway CA and a localhost server certificate, for the HTTPS host Digital Bazaar needs."""
    folder = tmp_path_factory.mktemp("tls")
    ca_key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "arf-interop test did:web CA")])
    start = datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=1)
    ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(start).not_valid_after(start + datetime.timedelta(days=3))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
            .issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(start).not_valid_after(start + datetime.timedelta(days=3))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]),
                           critical=False)
            .sign(ca_key, hashes.SHA256()))
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM)  # noqa: E731
    (folder / "ca.pem").write_bytes(pem(ca))
    (folder / "leaf.pem").write_bytes(pem(leaf))
    (folder / "leaf.key").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    return str(folder / "leaf.pem"), str(folder / "leaf.key"), str(folder / "ca.pem")


@contextlib.contextmanager
def _hosted(tls=None):
    host = _Host(tls[:2] if tls else None)
    try:
        yield host
    finally:
        host.close()


# --- the issuer ---

class Issuer:
    def __init__(self, facet, did, document):
        self.facet, self.did, self.document = facet, did, document


async def _issuer(lockbox, did="did:web:trust.bakobo.com:demo:reissuer", *, anchored=True):
    facet = await lockbox.mint(witnesses=(), toad=0)
    document = w3c.did_web_document(did=did, facet=facet,
                                    also_known_as=f"did:webs:dids.bakobo.com:demo:{facet.aid}")
    if anchored:
        await w3c.anchor_document(facet=facet, document=document)
    return Issuer(facet, did, document)


@pytest.fixture
async def issuer(lockbox):
    return await _issuer(lockbox)


async def _derive(graph, lockbox, issuer, **overrides):
    arguments = dict(acdc=graph.core.acdc, tel=graph.core.chain, far=graph.far, lockbox=lockbox,
                     facet=issuer.facet, issuer_document=issuer.document, policy=POLICY,
                     lifetime=HOUR)
    arguments.update(overrides)
    return await w3c.derive_sedi_core_w3c(**arguments)


# --- the credential ---

async def test_the_credential_names_the_issuer_the_subject_and_the_claims(graph, lockbox, issuer):
    credential = await _derive(graph, lockbox, issuer)
    assert credential["issuer"] == issuer.did
    assert credential["type"] == ["VerifiableCredential", "SediCoreDerivedCredential"]
    subject = credential["credentialSubject"]
    assert subject["id"] == "did:webs:dids.bakobo.com:demo:" + graph.guy.aid
    assert subject["givenName"] == "Guy" and subject["additionalName"] == "Quincy"
    assert subject["birthDate"] == "1990-04-01" and subject["issuedDate"] == "2020-08-22"
    assert subject["legalPresenceStatus"] == "citizen"


async def test_a_withheld_claim_is_absent_from_the_subject(lockbox, issuer):
    """A block the holder compacted to its SAID is not disclosed here either."""
    from .test_sedi_core import _core_with

    graph = await Graph.issue(lockbox, attributes=_core_with(birthDate=None))
    subject = (await _derive(graph, lockbox, issuer))["credentialSubject"]
    assert "birthDate" not in subject and subject["givenName"] == "Guy"


async def test_the_evidence_names_the_core_and_the_policy(graph, lockbox, issuer):
    evidence = (await _derive(graph, lockbox, issuer))["evidence"]
    assert evidence[0]["type"] == ["KeriAcdcVerification"] and evidence[0]["policy"] == POLICY
    assert evidence[0]["acdc"].startswith("E") and evidence[0]["walked"]


async def test_validity_is_the_shared_paths_start_and_end(graph, lockbox, issuer):
    reading = _now() + datetime.timedelta(milliseconds=250)
    credential = await _derive(graph, lockbox, issuer, clock=lambda: reading)
    start = reading.replace(microsecond=0) + datetime.timedelta(seconds=1)
    assert credential["validFrom"] == start.strftime("%Y-%m-%dT%H:%M:%SZ")
    assert credential["validUntil"] == (start + HOUR).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert credential["proof"]["created"] == credential["validFrom"]


async def test_the_proof_is_eddsa_rdfc_2022_by_the_documents_method(graph, lockbox, issuer):
    credential = await _derive(graph, lockbox, issuer)
    proof = credential["proof"]
    method = json.loads(issuer.document)["verificationMethod"][0]
    assert proof["cryptosuite"] == "eddsa-rdfc-2022" and proof["type"] == "DataIntegrityProof"
    assert proof["verificationMethod"] == method["id"] and proof["proofPurpose"] == "assertionMethod"
    # Our own check, before the oracles': the signature verifies under the facet's key.
    options = {"@context": credential["@context"],
               **{k: v for k, v in proof.items() if k != "proofValue"}}
    unsigned = {k: v for k, v in credential.items() if k != "proof"}
    data = (hashlib.sha256(w3c._canonical(options)).digest()
            + hashlib.sha256(w3c._canonical(unsigned)).digest())
    raw = coring.Verfer(qb64=issuer.facet.key_state.keys[0]).raw
    ed25519.Ed25519PublicKey.from_public_bytes(raw).verify(_unbase58(proof["proofValue"]), data)


def _unbase58(text: str) -> bytes:
    assert text.startswith("z")
    number = 0
    for character in text[1:]:
        number = number * 58 + w3c.ALPHABET.index(character)
    return number.to_bytes(64, "big")


async def test_the_document_is_one_absolute_multikey_method_aka_the_did_webs(lockbox, issuer):
    document = json.loads(issuer.document)
    [method] = document["verificationMethod"]
    raw = coring.Verfer(qb64=issuer.facet.key_state.keys[0]).raw
    assert method["id"] == f"{issuer.did}#{issuer.facet.key_state.keys[0]}"
    assert method["type"] == "Multikey" and method["controller"] == issuer.did
    assert _unbase58_key(method["publicKeyMultibase"]) == b"\xed\x01" + raw
    assert document["assertionMethod"] == [method["id"]]
    assert document["alsoKnownAs"] == [f"did:webs:dids.bakobo.com:demo:{issuer.facet.aid}"]


def _unbase58_key(text: str) -> bytes:
    number = 0
    for character in text[1:]:
        number = number * 58 + w3c.ALPHABET.index(character)
    return number.to_bytes(34, "big")


def test_multibase_keeps_leading_zero_bytes():
    assert w3c._multibase(b"\x00\x00\x01") == "z112"


# --- refusals ---

async def test_an_unanchored_document_is_refused(graph, lockbox, raises_code):
    unanchored = await _issuer(lockbox, anchored=False)
    with raises_code(errors.DID_DOCUMENT_UNANCHORED):
        await _derive(graph, lockbox, unanchored)


def _edited(document: bytes, edit) -> bytes:
    parsed = json.loads(document)
    edit(parsed)
    return json.dumps(parsed).encode()


@pytest.mark.parametrize("edit", [
    lambda d: d.update(id="did:webs:dids.bakobo.com:demo:x"),
    lambda d: d["verificationMethod"].append(dict(d["verificationMethod"][0])),
    lambda d: d["verificationMethod"][0].update(id="#" + d["verificationMethod"][0]["id"]
                                                .split("#")[1]),
    lambda d: d["verificationMethod"][0].update(type="JsonWebKey"),
    lambda d: d["verificationMethod"][0].update(publicKeyMultibase="z6Mkabc"),
    lambda d: d.update(assertionMethod=[]),
    lambda d: d.update(verificationMethod="none"),
], ids=["not-did-web", "two-methods", "relative-id", "jsonwebkey", "other-key",
        "not-for-assertion", "methods-not-a-list"])
async def test_a_document_not_in_the_approved_shape_is_refused(graph, lockbox, issuer, edit,
                                                              raises_code):
    document = _edited(issuer.document, edit)
    await w3c.anchor_document(facet=issuer.facet, document=document)
    with raises_code(errors.DID_DOCUMENT_INVALID):
        await _derive(graph, lockbox, issuer, issuer_document=document)


async def test_a_document_that_is_not_json_is_refused(graph, lockbox, issuer, raises_code):
    with raises_code(errors.DID_DOCUMENT_INVALID):
        await _derive(graph, lockbox, issuer, issuer_document=b"not json")


async def test_a_p256_facet_cannot_publish_the_ed25519_document(lockbox, raises_code):
    from heti.anchored.produce import Algorithm

    facet = await lockbox.mint(witnesses=(), toad=0, algorithm=Algorithm.P256)
    with raises_code(errors.DID_DOCUMENT_INVALID):
        w3c.did_web_document(did="did:web:x", facet=facet, also_known_as="did:webs:x")


async def test_the_lifetime_ceiling_applies(graph, lockbox, issuer, raises_code):
    with raises_code(errors.LIFETIME_OUT_OF_RANGE):
        await _derive(graph, lockbox, issuer, lifetime=25 * HOUR)


async def test_an_expired_core_derives_no_w3c_vc_either(lockbox, issuer, raises_code):
    from .test_sedi_core import _core_with, _rfc3339

    earlier = _rfc3339(_now() - 3 * datetime.timedelta(days=1))
    graph = await Graph.issue(lockbox, attributes=_core_with(expirationDate=earlier))
    with raises_code(errors.CORE_NOT_IN_FORCE):
        await _derive(graph, lockbox, issuer)


async def test_canonicalization_never_fetches_a_context(raises_code):
    from pyld import jsonld

    with pytest.raises(jsonld.JsonLdError):
        w3c._canonical({"@context": "https://example.org/elsewhere", "name": "x"})


# --- oracle 1: Digital Bazaar (Node), in CI ---

needs_js_oracle = pytest.mark.skipif(
    not (JS_ORACLE / "node_modules").exists() and os.environ.get("ARF_REQUIRE_W3C_ORACLE") != "1",
    reason="the Digital Bazaar oracle is not installed: cd tools/w3c-oracle-js && npm ci",
)


def _js(credential: dict, ca: str, now: datetime.datetime):
    done = subprocess.run(["node", "verify.mjs"], cwd=JS_ORACLE, capture_output=True, text=True,
                          input=json.dumps({"credential": credential, "now": now.isoformat()}),
                          env={**os.environ, "NODE_EXTRA_CA_CERTS": ca}, timeout=120)
    if done.returncode == 2:
        pytest.fail(f"the Digital Bazaar harness failed rather than judging:\n{done.stderr}")
    return done.returncode, json.loads(done.stdout)


async def _served_credential(graph, lockbox, host, **overrides):
    issued = await _issuer(lockbox, did=host.did)
    host.document = issued.document
    return await _derive(graph, lockbox, issued, **overrides)


def _tampered(credential: dict) -> dict:
    return {**credential, "credentialSubject": {**credential["credentialSubject"],
                                                "givenName": "Mallory"}}


@needs_js_oracle
async def test_digital_bazaar_accepts_it_through_its_did_web_driver(graph, lockbox, tls):
    with _hosted(tls) as host:
        credential = await _served_credential(graph, lockbox, host)
        code, verdict = _js(credential, tls[2], _now())
    assert code == 0, verdict


@needs_js_oracle
async def test_digital_bazaar_refuses_a_tampered_claim(graph, lockbox, tls):
    with _hosted(tls) as host:
        credential = await _served_credential(graph, lockbox, host)
        code, verdict = _js(_tampered(credential), tls[2], _now())
    assert code == 1 and any("Invalid signature" in r for r in verdict["reasons"]), verdict


@needs_js_oracle
async def test_digital_bazaar_refuses_it_after_validuntil(graph, lockbox, tls):
    with _hosted(tls) as host:
        credential = await _served_credential(graph, lockbox, host)
        code, verdict = _js(credential, tls[2], _now() + HOUR + datetime.timedelta(seconds=2))
    assert code == 1 and any("validUntil" in r for r in verdict["reasons"]), verdict


# --- oracle 2: Spruce ssi (Rust), local, with an ageing attestation (@ecnja3ub) ---

needs_ssi_oracle = pytest.mark.skipif(
    not SSI_ORACLE.exists(),
    reason="the Spruce ssi oracle is not built: cd tools/w3c-oracle-ssi && cargo build --release",
)
MAX_ATTESTATION_AGE = datetime.timedelta(days=90)


def _await_valid_from(credential: dict) -> None:
    """Wait until validFrom has arrived. It is the signing instant rounded up to the second
    (@owfbhhwv), so up to a second ahead of the clock, and ssi allows no skew: presented within that
    second it reads as premature. A real holder receives the credential after that second has
    passed; this models that rather than hiding the property (@i6ixxd5b)."""
    import time

    start = datetime.datetime.fromisoformat(credential["validFrom"].replace("Z", "+00:00"))
    delay = (start - datetime.datetime.now(datetime.UTC)).total_seconds()
    if delay > 0:
        time.sleep(delay + 0.05)


def _ssi(credential: dict, tmp_path):
    _await_valid_from(credential)
    path = tmp_path / "credential.json"
    path.write_text(json.dumps(credential))
    done = subprocess.run([str(SSI_ORACLE), str(path)], capture_output=True, text=True,
                          timeout=120)
    if done.returncode == 2:
        pytest.fail(f"the Spruce harness failed rather than judging:\n{done.stderr}")
    return done.returncode, json.loads(done.stdout)


@needs_ssi_oracle
async def test_spruce_ssi_accepts_it_through_its_did_web_resolver(graph, lockbox, tmp_path):
    with _hosted() as host:
        credential = await _served_credential(graph, lockbox, host)
        code, verdict = _ssi(credential, tmp_path)
    assert code == 0, verdict
    commit = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True,
                            text=True, check=True).stdout.strip()
    SSI_ATTESTATION.write_text(json.dumps({
        "passed_at": datetime.datetime.now(datetime.UTC).replace(microsecond=0).isoformat()
        .replace("+00:00", "Z"), "library": verdict["library"], "commit": commit,
        "checks": ["did-web-resolution", "multikey", "eddsa-rdfc-2022", "valid-until"]},
        indent=2) + "\n")


@needs_ssi_oracle
async def test_spruce_ssi_refuses_a_tampered_claim(graph, lockbox, tmp_path):
    with _hosted() as host:
        credential = await _served_credential(graph, lockbox, host)
        code, verdict = _ssi(_tampered(credential), tmp_path)
    assert code == 1 and "invalid signature" in verdict["error"], verdict


@needs_ssi_oracle
async def test_spruce_ssi_refuses_it_after_validuntil(graph, lockbox, tmp_path):
    """ssi reads the system clock, so the credential is derived two hours ago for one hour."""
    then = _now() - 2 * HOUR
    with _hosted() as host:
        credential = await _served_credential(graph, lockbox, host, clock=lambda: then)
        code, verdict = _ssi(credential, tmp_path)
    assert code == 1 and "expired" in verdict["error"], verdict


def test_the_spruce_attestation_has_not_gone_stale():
    """The manual oracle's pass must be recent, or CI goes red (@ecnja3ub)."""
    assert SSI_ATTESTATION.exists(), (
        "tools/w3c-oracle-ssi/attestation.json is missing. Build and run the Spruce oracle: "
        "cd tools/w3c-oracle-ssi && cargo build --release && uv run pytest tests/test_sedi_w3c.py")
    recorded = json.loads(SSI_ATTESTATION.read_text())
    passed_at = datetime.datetime.fromisoformat(recorded["passed_at"].replace("Z", "+00:00"))
    assert datetime.datetime.now(datetime.UTC) - passed_at <= MAX_ATTESTATION_AGE



@needs_ssi_oracle
async def test_spruce_ssi_reads_a_credential_presented_in_its_first_second_as_premature(
        graph, lockbox, tmp_path):
    """The property the wait above models, pinned: validFrom is rounded up, so a zero-skew verifier
    refuses the credential until that second arrives (@i6ixxd5b)."""
    reading = _now() + 30 * datetime.timedelta(seconds=1) + datetime.timedelta(milliseconds=400)
    with _hosted() as host:
        credential = await _served_credential(graph, lockbox, host, clock=lambda: reading)
        path = tmp_path / "early.json"
        path.write_text(json.dumps(credential))
        done = subprocess.run([str(SSI_ORACLE), str(path)], capture_output=True, text=True,
                              timeout=120)
    assert done.returncode == 1 and "premature" in json.loads(done.stdout)["error"]
