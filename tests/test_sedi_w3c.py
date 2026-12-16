"""A SEDI Core in, a W3C VC out, under a plain did:web through the shared path (`this.i` @i6ixxd5b).

Oracles: Digital Bazaar's @digitalbazaar/vc and Spruce ssi, both in CI, each resolving the issuer's did:web through its own resolver against a local host.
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
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID
from keri.core import coring

from arf_interop import errors, w3c

from .test_sedi_core import GUY, HOUR, POLICY, Graph, _now, graph  # noqa: F401

ROOT = pathlib.Path(__file__).resolve().parent.parent
JS_ORACLE = ROOT / "tools" / "w3c-oracle-js"
SSI_ORACLE = ROOT / "tools" / "w3c-oracle-ssi" / "target" / "release" / "w3c-oracle-ssi"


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

AGES = {f"ageOver{n}": True for n in (13, 16, 18, 21)} | {"ageOver55": False, "ageOver65": False}


async def test_every_subject_claim_is_the_cores_own(graph, lockbox, issuer):
    """The whole subject, compared with the Core: each disclosed value, each date as the literal
    YYYY-MM-DD of Sam's date-time, and the age booleans the mDoc carries (Codex on #9)."""
    credential = await _derive(graph, lockbox, issuer)
    assert credential["issuer"] == issuer.did
    assert credential["type"] == ["VerifiableCredential", "SediCoreDerivedCredential"]
    assert credential["credentialSubject"] == {
        "id": "did:webs:dids.bakobo.com:demo:" + graph.guy.aid,
        "givenName": GUY["givenName"], "additionalName": GUY["middleName"],
        "familyName": GUY["familyName"], "honorificSuffix": GUY["nameSuffix"],
        "birthDate": GUY["birthDate"][:10],
        "facialImageProof": GUY["facialImageProof"],
        "legalPresenceStatus": GUY["legalPresenceStatus"],
        "issuedDate": GUY["issuedDate"][:10], "expirationDate": GUY["expirationDate"][:10],
        **AGES,
    }


def test_the_w3c_and_mdoc_legs_read_the_core_through_one_helper():
    """Neither leg maps Core values itself, so their dates and ages cannot diverge (Codex on #9)."""
    from arf_interop import mdoc, sedi

    assert w3c.core_values is mdoc.core_values is sedi.core_values


@pytest.mark.parametrize("signed,age", [
    (datetime.datetime(2026, 3, 31, 23, 59, 59, tzinfo=datetime.UTC), 35),
    (datetime.datetime(2026, 4, 1, 0, 0, 0, tzinfo=datetime.UTC), 36),
], ids=["the-day-before", "the-birthday"])
async def test_the_age_booleans_are_computed_as_of_the_signing_date(graph, lockbox, issuer, signed,
                                                                    age):
    """As the mDoc's: born 1990-04-01, so the age turns over at midnight UTC on 1 April."""
    subject = (await _derive(graph, lockbox, issuer, clock=lambda: signed))["credentialSubject"]
    for threshold in (13, 16, 18, 21, 55, 65):
        assert subject[f"ageOver{threshold}"] is (age >= threshold)


async def test_the_subject_is_the_verified_cores_issuee_and_not_an_argument(graph, lockbox,
                                                                           issuer):
    """The W3C leg's holder binding is its subject, the did:webs of copy k's own AID, in place of
    the other legs' bindkey (@i6ixxd5b). The AID is read from the Core heti has just verified, and
    the caller cannot supply or re-prefix it."""
    import inspect

    assert "subject_prefix" not in inspect.signature(w3c.derive_sedi_core_w3c).parameters
    subject = (await _derive(graph, lockbox, issuer))["credentialSubject"]
    assert subject["id"] == w3c.SUBJECT_PREFIX + graph.guy.aid


async def test_a_core_whose_issuee_is_not_an_aid_derives_no_w3c_vc(lockbox, issuer, raises_code):
    """Core 0.2.0 requires a.i but types it only as a string, so heti verifies a Core whose issuee
    names no AID; there is then no did:webs to make the subject. (An untargeted Core fails the
    schema, before this leg sees it.)"""
    graph = await Graph.issue(lockbox, issuee="not-an-aid")
    with raises_code(errors.CORE_UNTARGETED):
        await _derive(graph, lockbox, issuer)


async def test_a_withheld_claim_is_absent_from_the_subject(lockbox, issuer):
    """A block the holder compacted to its SAID is not disclosed here either."""
    from .test_sedi_core import _core_with

    graph = await Graph.issue(lockbox, attributes=_core_with(birthDate=None))
    subject = (await _derive(graph, lockbox, issuer))["credentialSubject"]
    assert "birthDate" not in subject and subject["givenName"] == "Guy"


async def test_the_evidence_names_the_cores_schema_and_the_policy(graph, lockbox, issuer):
    evidence = (await _derive(graph, lockbox, issuer))["evidence"]
    assert evidence[0]["type"] == ["KeriAcdcVerification"] and evidence[0]["policy"] == POLICY
    assert evidence[0]["acdcSchema"] == graph.core_schema
    assert "acdc" not in evidence[0] and "walked" not in evidence[0], (
        "the Core's SAID and its agent credential's would each join derivatives of one copy")


@pytest.mark.parametrize("term", ["acdc", "walked"])
async def test_a_forged_evidence_term_the_vc_no_longer_carries_breaks_its_proof(graph, lockbox,
                                                                              issuer, term):
    """The context keeps both terms though nothing emits them: canonicalization drops a field whose
    term is undefined, so a forged one would leave the proof valid (@03qrl9vj, codex on #14)."""
    credential = await _derive(graph, lockbox, issuer)
    assert _verifies(credential, issuer.facet)
    credential["evidence"][0][term] = ["Eattacker"] if term == "walked" else "Eattacker"
    assert not _verifies(credential, issuer.facet)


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
    assert _verifies(credential, issuer.facet)


def _bare_canonical(document: dict) -> bytes:
    from pyld import jsonld

    return jsonld.normalize(document, {"algorithm": "URDNA2015", "format": "application/n-quads",
                                       "documentLoader": w3c._loader()}).encode("utf-8")


def _verifies(credential: dict, facet) -> bool:
    proof = credential["proof"]
    options = {"@context": credential["@context"],
               **{k: v for k, v in proof.items() if k != "proofValue"}}
    unsigned = {k: v for k, v in credential.items() if k != "proof"}
    # The bare check a verifier without our door would make: pyld's own canonicalization, under the
    # pinned loader, so a forgery the door refuses (an inline context) still shows what it defeats.
    data = (hashlib.sha256(_bare_canonical(options)).digest()
            + hashlib.sha256(_bare_canonical(unsigned)).digest())
    raw = coring.Verfer(qb64=facet.key_state.keys[0]).raw
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(raw).verify(_unbase58(proof["proofValue"]), data)
    except InvalidSignature:
        return False
    return True


async def test_the_signature_covers_every_subject_claim(graph, lockbox, issuer):
    """Tampering any one claim, not only givenName, breaks the proof (Codex on #9)."""
    credential = await _derive(graph, lockbox, issuer)
    for name, value in credential["credentialSubject"].items():
        changed = (not value if isinstance(value, bool) else
                   "1999-01-01" if name.endswith("Date") else value + "x")
        tampered = {**credential, "credentialSubject": {**credential["credentialSubject"],
                                                        name: changed}}
        assert not _verifies(tampered, issuer.facet), name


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


def _renamed(document: dict, method: str) -> None:
    """The same key under another fragment, everywhere the document names it."""
    document["verificationMethod"][0]["id"] = method
    document["assertionMethod"] = document["authentication"] = [method]


@pytest.mark.parametrize("edit", [
    lambda d: d.update(id="did:webs:dids.bakobo.com:demo:x"),
    lambda d: d["verificationMethod"].append(dict(d["verificationMethod"][0])),
    lambda d: d["verificationMethod"][0].update(id="#" + d["verificationMethod"][0]["id"]
                                                .split("#")[1]),
    lambda d: d["verificationMethod"][0].update(type="JsonWebKey"),
    lambda d: d["verificationMethod"][0].update(publicKeyMultibase="z6Mkabc"),
    lambda d: d.update(assertionMethod=[]),
    lambda d: d.update(assertionMethod=True),
    lambda d: d.update(verificationMethod="none"),
    lambda d: _renamed(d, d["id"] + "#key-1"),
    lambda d: d.pop("alsoKnownAs"),
    lambda d: d.update(alsoKnownAs="did:webs:dids.bakobo.com:demo:" + d["id"]),
    lambda d: d.update(alsoKnownAs=["did:webs:dids.bakobo.com:demo:EOther"]),
    lambda d: d.update(alsoKnownAs=[d["alsoKnownAs"][0].replace("did:webs:", "did:web:")]),
], ids=["not-did-web", "two-methods", "relative-id", "jsonwebkey", "other-key",
        "not-for-assertion", "assertion-not-a-list", "methods-not-a-list", "id-not-the-key-qb64",
        "no-also-known-as",
        "also-known-as-not-a-list", "also-known-as-another-aid", "also-known-as-not-did-webs"])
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


def test_each_vendored_context_is_pinned_by_its_sha256():
    for url, (path, digest) in w3c.CONTEXTS.items():
        assert hashlib.sha256(path.read_bytes()).hexdigest() == digest, url


@pytest.mark.parametrize("url", sorted(w3c.CONTEXTS))
async def test_a_modified_vendored_context_is_refused(graph, lockbox, issuer, tmp_path,
                                                      monkeypatch, raises_code, url):
    path, digest = w3c.CONTEXTS[url]
    edited = tmp_path / path.name
    edited.write_bytes(path.read_bytes().replace(b'"@protected": true', b'"@protected": false', 1))
    monkeypatch.setitem(w3c.CONTEXTS, url, (edited, digest))
    with raises_code(errors.CONTEXT_DIGEST_MISMATCH):
        await _derive(graph, lockbox, issuer)


async def test_canonicalization_never_fetches_a_context(raises_code, monkeypatch):
    def fetch(*args, **kwargs):
        raise AssertionError("an unpinned context reached pyld")
    monkeypatch.setattr(w3c.jsonld, "to_rdf", fetch)
    with raises_code(errors.CANONICAL_UNPINNED_CONTEXT):
        w3c._canonical({"@context": "https://example.org/elsewhere", "name": "x"})


def test_the_loader_still_refuses_an_unpinned_url():
    """The door refuses first; the loader is the second wall behind it."""
    from pyld import jsonld

    with pytest.raises(jsonld.JsonLdError):
        w3c._loader()("https://example.org/elsewhere")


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


# --- oracle 2: Spruce ssi (Rust), in CI ---

needs_ssi_oracle = pytest.mark.skipif(
    os.environ.get("ARF_SKIP_SSI_ORACLE") == "1",
    reason="ARF_SKIP_SSI_ORACLE=1: the Spruce ssi rows are skipped on this machine",
)
"""Absent is a failure, not a skip, so CI cannot pass without running ssi (Codex on #9). A local run
without the Rust build opts out explicitly."""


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


def _ssi_binary() -> str:
    if not SSI_ORACLE.exists():
        pytest.fail("the Spruce ssi oracle is not built: cd tools/w3c-oracle-ssi && cargo build "
                    "--release, or set ARF_SKIP_SSI_ORACLE=1 to skip it on this machine")
    return str(SSI_ORACLE)


def _ssi(credential: dict, tmp_path):
    binary = _ssi_binary()
    _await_valid_from(credential)
    path = tmp_path / "credential.json"
    path.write_text(json.dumps(credential))
    done = subprocess.run([binary, str(path)], capture_output=True, text=True, timeout=120)
    if done.returncode == 2:
        pytest.fail(f"the Spruce harness failed rather than judging:\n{done.stderr}")
    return done.returncode, json.loads(done.stdout)


@needs_ssi_oracle
async def test_spruce_ssi_accepts_it_through_its_did_web_resolver(graph, lockbox, tmp_path):
    with _hosted() as host:
        credential = await _served_credential(graph, lockbox, host)
        code, verdict = _ssi(credential, tmp_path)
    assert code == 0, verdict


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
        done = subprocess.run([_ssi_binary(), str(path)], capture_output=True, text=True,
                              timeout=120)
    assert done.returncode == 1 and "premature" in json.loads(done.stdout)["error"]
