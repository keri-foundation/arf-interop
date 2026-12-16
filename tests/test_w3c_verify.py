"""The W3C VC verifier a relying party runs (`this.i` @79jk0f9c).

Each forgery below is first shown to pass the bare eddsa-rdfc-2022 signature check, so the row
proves the verifier refuses something the signature alone would have let through, rather than
something that was already broken.
"""

from __future__ import annotations

import copy
import datetime
import json

import pytest

from arf_interop import errors, w3c

from .test_sedi_core import HOUR, _now, graph  # noqa: F401
from .test_sedi_w3c import _derive, _verifies, issuer  # noqa: F401

V2 = "https://www.w3.org/ns/credentials/v2"


@pytest.fixture
async def signed(graph, lockbox, issuer):  # noqa: F811
    return await _derive(graph, lockbox, issuer)


def _verify(credential, issuer, **overrides):  # noqa: F811
    arguments = dict(issuer=issuer.did, issuer_document=issuer.document)
    arguments.update(overrides)
    return w3c.verify_sedi_w3c(credential, **arguments)


def _forbid_loading(monkeypatch):
    """Fail the test if anything reads a context, vendored or otherwise: every loader is built from
    _pinned_contexts, so a refusal that reaches it has done work it should not have."""
    def refuse():
        raise AssertionError("a context was loaded before the refusal")
    monkeypatch.setattr(w3c, "_pinned_contexts", refuse)


@pytest.fixture(name="no_loading")
def _no_loading(monkeypatch):
    _forbid_loading(monkeypatch)


# --- the genuine credential ---

async def test_the_genuine_credential_verifies_and_its_claims_come_back(signed,
                                                                       issuer):  # noqa: F811
    verified = _verify(signed, issuer)
    assert verified == {k: v for k, v in signed.items() if k != "proof"}


async def test_the_credential_names_its_contexts_by_url(signed):
    assert signed["@context"] == [V2, w3c.SEDI_CONTEXT_URL]
    assert w3c.SEDI_CONTEXT_URL.startswith("https://trust.bakobo.com/demo/")
    assert set(w3c.CONTEXTS) == {V2, w3c.SEDI_CONTEXT_URL}


def test_the_vendored_sedi_context_defines_every_term_the_credential_uses():
    """The terms moved out of the code unchanged: the claim names, the age booleans, and the two
    evidence terms nothing emits but a forged value must not drop out of (@03qrl9vj)."""
    path, _ = w3c.CONTEXTS[w3c.SEDI_CONTEXT_URL]
    context = json.loads(path.read_bytes())["@context"]
    assert context["@protected"] is True
    from arf_interop.sedi import AGE_THRESHOLDS

    expected = set(w3c.CLAIMS.values()) | {f"ageOver{n}" for n in AGE_THRESHOLDS} | {
        "SediCoreDerivedCredential", "KeriAcdcVerification", "acdc", "acdcSchema", "walked",
        "policy"}
    assert set(context) - {"@protected"} == expected
    assert all(str(v if isinstance(v, str) else v["@id"]).startswith(("https://schema.org/",
                                                                       w3c.VOCAB))
               for k, v in context.items() if k != "@protected")


# --- §4.6: the contexts, before anything is loaded ---

def _with_context(credential, context):
    return {**credential, "@context": context}


def _swap_names(context, credential):
    """Swap givenName's and familyName's IRIs in the context and their values in the subject: the
    same quads, so the same proof, and the JSON now reads the family name as the given one."""
    context["givenName"], context["familyName"] = context["familyName"], context["givenName"]
    subject = credential["credentialSubject"]
    subject["givenName"], subject["familyName"] = subject["familyName"], subject["givenName"]


def _undefine_acdc(context, credential):
    """Undefine acdc and add a forged one, which then drops out of canonicalization (@03qrl9vj)."""
    del context["acdc"]
    credential["evidence"][0]["acdc"] = "Eattacker"


@pytest.mark.parametrize("edit", [_swap_names, _undefine_acdc], ids=["swap-terms", "undefine-term"])
async def test_the_3qeh_forgery_an_edited_inline_context_is_refused(signed, issuer, edit,
                                                                   monkeypatch, raises_code):
    """The original attack: the holder replaces the context URL with an edited inline copy. The
    bare signature check accepts both edits."""
    path, _ = w3c.CONTEXTS[w3c.SEDI_CONTEXT_URL]
    context = json.loads(path.read_bytes())["@context"]
    forged = copy.deepcopy(signed)
    edit(context, forged)
    forged["@context"] = [V2, context]
    assert _verifies(forged, issuer.facet), "the forgery should defeat the bare signature check"
    _forbid_loading(monkeypatch)
    with raises_code(errors.CONTEXT_NOT_ALLOWED):
        _verify(forged, issuer)


@pytest.mark.parametrize("context", [
    [V2, "https://evil.example/sedi.jsonld"],
    [V2, w3c.SEDI_CONTEXT_URL, "https://evil.example/extra.jsonld"],
    [V2, w3c.SEDI_CONTEXT_URL, {"@vocab": "https://evil.example/#"}],
    [w3c.SEDI_CONTEXT_URL, V2],
    [V2],
    V2,
    "http://169.254.169.254/latest/meta-data/",
], ids=["unknown-url", "extra-url", "extra-inline", "reordered", "missing-sedi", "a-string",
        "ssrf"])
async def test_any_other_context_list_is_refused_without_a_fetch(signed, issuer, context,
                                                                 no_loading, raises_code):
    with raises_code(errors.CONTEXT_NOT_ALLOWED):
        _verify(_with_context(signed, context), issuer)


async def test_a_credential_that_is_not_an_object_is_refused(issuer, raises_code):  # noqa: F811
    with raises_code(errors.OFF_SHAPE):
        _verify([], issuer)


# --- the proof's shape, before canonicalization ---

def _proof(credential, **changes):
    proof = {**credential["proof"], **changes}
    return {**credential, "proof": {k: v for k, v in proof.items() if v is not None}}


@pytest.mark.parametrize("change", [
    dict(type="Ed25519Signature2020"),
    dict(cryptosuite="ecdsa-rdfc-2019"),
    dict(cryptosuite="eddsa-jcs-2022"),
    dict(proofPurpose="authentication"),
    dict(created=None),
    dict(proofValue=None),
    dict(nonce="extra"),
    dict(**{"@context": V2}),
    dict(proofValue="uAAAA"),
    dict(proofValue="z" + "1" * 10),
    dict(proofValue="z0OIl"),
    dict(verificationMethod=7),
], ids=["type", "cryptosuite", "jcs", "purpose", "no-created", "no-value", "extra-member",
        "own-context", "not-base58btc", "short-signature", "not-base58", "method-not-string"])
async def test_a_proof_not_in_the_shape_we_emit_is_refused(signed, issuer, change, no_loading,
                                                           raises_code):
    with raises_code(errors.PROOF_UNSUPPORTED):
        _verify(_proof(signed, **change), issuer)


@pytest.mark.parametrize("proof", [None, [], "proof"], ids=["absent", "a-list", "a-string"])
async def test_a_credential_without_exactly_one_proof_object_is_refused(signed, issuer, proof,
                                                                        no_loading, raises_code):
    credential = {k: v for k, v in signed.items() if k != "proof"}
    if proof is not None:
        credential["proof"] = proof
    with raises_code(errors.PROOF_UNSUPPORTED):
        _verify(credential, issuer)


# --- the issuer and its method, before canonicalization ---

async def test_a_credential_from_another_issuer_is_refused(signed, issuer, no_loading,
                                                           raises_code):
    with raises_code(errors.ISSUER_UNEXPECTED):
        _verify({**signed, "issuer": "did:web:evil.example"}, issuer)


async def test_a_method_under_another_did_is_refused(signed, issuer, no_loading, raises_code):
    method = "did:web:evil.example#" + signed["proof"]["verificationMethod"].split("#")[1]
    with raises_code(errors.ISSUER_UNEXPECTED):
        _verify(_proof(signed, verificationMethod=method), issuer)


async def test_a_method_the_document_does_not_list_for_assertion_is_refused(signed, issuer,
                                                                            no_loading,
                                                                            raises_code):
    document = json.loads(issuer.document)
    document["assertionMethod"] = []
    with raises_code(errors.ISSUER_UNEXPECTED):
        _verify(signed, issuer, issuer_document=json.dumps(document).encode())


async def test_a_document_for_another_did_is_refused(signed, issuer, no_loading, raises_code):
    document = json.loads(issuer.document)
    document["id"] = "did:web:evil.example"
    with raises_code(errors.ISSUER_UNEXPECTED):
        _verify(signed, issuer, issuer_document=json.dumps(document).encode())


async def test_a_method_absent_from_the_document_is_refused(signed, issuer, no_loading,
                                                            raises_code):
    method = signed["proof"]["verificationMethod"] + "x"
    with raises_code(errors.ISSUER_UNEXPECTED):
        _verify(_proof(signed, verificationMethod=method), issuer)


@pytest.mark.parametrize("edit", [
    lambda d: d["verificationMethod"][0].update(type="JsonWebKey"),
    lambda d: d["verificationMethod"][0].update(controller="did:web:evil.example"),
    lambda d: d["verificationMethod"][0].update(publicKeyMultibase="z6Mk"),
    lambda d: d["verificationMethod"][0].update(publicKeyMultibase="u" + "A" * 46),
    lambda d: d["verificationMethod"][0].update(publicKeyMultibase=7),
    lambda d: d.update(verificationMethod="none"),
    lambda d: d["verificationMethod"].insert(0, "not-a-method"),
    lambda d: d["verificationMethod"].append(dict(d["verificationMethod"][0])),
], ids=["not-multikey", "other-controller", "short-key", "not-base58btc", "key-not-string",
        "methods-not-a-list", "method-not-an-object", "method-twice"])
async def test_a_document_whose_method_is_not_an_ed25519_multikey_is_refused(signed, issuer, edit,
                                                                            no_loading,
                                                                            raises_code):
    document = json.loads(issuer.document)
    edit(document)
    with raises_code(errors.DID_DOCUMENT_INVALID):
        _verify(signed, issuer, issuer_document=json.dumps(document).encode())


@pytest.mark.parametrize("document", [b"not json", b"[]"], ids=["not-json", "not-an-object"])
async def test_a_document_that_is_not_a_json_object_is_refused(signed, issuer, document,
                                                               no_loading, raises_code):
    with raises_code(errors.DID_DOCUMENT_INVALID):
        _verify(signed, issuer, issuer_document=document)


# --- the validity window, before canonicalization ---

async def test_an_expired_credential_is_refused(signed, issuer, no_loading, raises_code):
    later = _now() + HOUR + datetime.timedelta(minutes=1)
    with raises_code(errors.EXPIRED):
        _verify(signed, issuer, now=later)


async def test_a_credential_not_yet_valid_is_refused(signed, issuer, no_loading, raises_code):
    with raises_code(errors.NOT_YET_VALID):
        _verify(signed, issuer, now=_now() - datetime.timedelta(minutes=5))


async def test_a_negative_leeway_is_refused(signed, issuer, raises_code):
    with raises_code(errors.NEGATIVE_LEEWAY):
        _verify(signed, issuer, leeway=datetime.timedelta(seconds=-1))


class _NoOffset(datetime.tzinfo):
    def utcoffset(self, moment):
        return None


@pytest.mark.parametrize("now", [datetime.datetime.now(),
                                 datetime.datetime.now().replace(tzinfo=_NoOffset())],
                         ids=["no-tzinfo", "tzinfo-without-an-offset"])
async def test_a_naive_now_is_refused(signed, issuer, now, raises_code):
    with raises_code(errors.NAIVE_TIME):
        _verify(signed, issuer, now=now)


async def test_the_leeway_is_the_callers(signed, issuer, raises_code):
    """With no leeway the first second after signing may read as premature, as Spruce ssi does
    (@i6ixxd5b); the default thirty seconds is the SD-JWT verifier's."""
    start = datetime.datetime.fromisoformat(signed["validFrom"])
    _verify(signed, issuer, now=start, leeway=datetime.timedelta(0))
    with raises_code(errors.NOT_YET_VALID):
        _verify(signed, issuer, now=start - datetime.timedelta(seconds=1),
                leeway=datetime.timedelta(0))


@pytest.mark.parametrize("field,value", [
    ("validFrom", None), ("validUntil", None), ("validFrom", "yesterday"),
    ("validUntil", "2026-11-04T00:00:00"), ("validFrom", 1730000000),
    ("validUntil", "2026-13-40T00:00:00Z"),
    ("validFrom", "0001-01-01T00:00:00+00:01"), ("validUntil", "9999-12-31T23:59:59-00:01"),
], ids=["no-valid-from", "no-valid-until", "not-a-date", "no-offset", "a-number",
        "impossible-date", "before-year-one-in-utc", "after-9999-in-utc"])
async def test_a_window_that_is_not_two_xsd_date_times_is_refused(signed, issuer, field, value,
                                                                  no_loading, raises_code):
    credential = {**signed, field: value}
    if value is None:
        del credential[field]
    with raises_code(errors.VALIDITY_MALFORMED):
        _verify(credential, issuer)


# --- members canonicalization would drop (3zhh) ---

def _forge(credential, edit):
    forged = copy.deepcopy(credential)
    edit(forged)
    return forged


DROPPED = {
    "undefined-subject-claim": lambda c: c["credentialSubject"].update(nationality="Utopia"),
    "undefined-top-level": lambda c: c.update(trustLevel="high"),
    "undefined-evidence-term": lambda c: c["evidence"][0].update(verifiedBy="State"),
    "keyword-key": lambda c: c["credentialSubject"].update({"@note": "x"}),
    "keyword-key-top-level": lambda c: c.update({"@note": "x"}),
    "embedded-context": lambda c: c["credentialSubject"].update(
        {"@context": {"nationality": None}, "nationality": "Utopia"}),
    "blank-node-key": lambda c: c["credentialSubject"].update({"_:b0": "x"}),
    "null-value": lambda c: c["evidence"][0].update(acdc=None),
    "empty-array": lambda c: c["evidence"][0].update(walked=[]),
    "repeated-item": lambda c: c["evidence"][0]["type"].append("KeriAcdcVerification"),
    # Gemini's hostile pass on this change: the same quads, different JSON.
    "boolean-as-string": lambda c: c["credentialSubject"].update(ageOver65="false"),
    "scalar-in-a-list": lambda c: c["credentialSubject"].update(givenName=["Guy"]),
    "type-reordered": lambda c: c.update(type=list(reversed(c["type"]))),
    "included-empty": lambda c: c["credentialSubject"].update(included={}),
    "included-node": lambda c: c.update(included={"id": "urn:forged:claim"}),
}

REFUSED_BY_SHAPE = {
    "undefined-type": lambda c: c["type"].append("GovernmentId"),
    "undefined-evidence-type": lambda c: c["evidence"][0]["type"].append("Notarized"),
    "repeated-object": lambda c: c["evidence"].append(dict(c["evidence"][0])),
    "forged-acdc": lambda c: c["evidence"][0].update(acdc="Eattacker"),
    "relative-policy": lambda c: c["evidence"][0].update(policy="UNRESTRICTED"),
    "policy-with-a-space": lambda c: c["evidence"][0].update(policy="https://p/x y"),
    "subject-id-with-a-space": lambda c: c["credentialSubject"].update(
        id=c["credentialSubject"]["id"] + " x"),
    "subject-not-a-did": lambda c: c["credentialSubject"].update(id="guy"),
    "subject-not-an-object": lambda c: c.update(credentialSubject="did:webs:x"),
    "evidence-not-a-list": lambda c: c.update(evidence=c["evidence"][0]),
    "evidence-not-an-object": lambda c: c.update(evidence=["https://evil.example/e"]),
    "acdc-schema-not-a-string": lambda c: c["evidence"][0].update(acdcSchema=7),
    "missing-member": lambda c: c.pop("evidence"),
    "claim-not-a-string": lambda c: c["credentialSubject"].update(givenName=7),
    "age-not-a-boolean": lambda c: c["credentialSubject"].update(ageOver18=1),
}
"""These change the canonical form, so the signature would refuse them too; they are refused by the
same rules before any canonicalization runs, which is the point of running those rules first."""


@pytest.mark.parametrize("edit", DROPPED.values(), ids=DROPPED.keys())
async def test_a_member_canonicalization_would_drop_is_refused(signed, issuer, edit,
                                                               raises_code):
    forged = _forge(signed, edit)
    assert _verifies(forged, issuer.facet), "the forgery should defeat the bare signature check"
    with raises_code(errors.OFF_SHAPE):
        _verify(forged, issuer)


@pytest.mark.parametrize("edit", REFUSED_BY_SHAPE.values(), ids=REFUSED_BY_SHAPE.keys())
async def test_a_member_outside_the_shape_is_refused_before_canonicalization(signed, issuer, edit,
                                                                            monkeypatch,
                                                                            raises_code):
    monkeypatch.setattr(w3c, "_canonical", lambda document: pytest.fail("canonicalized"))
    with raises_code(errors.OFF_SHAPE):
        _verify(_forge(signed, edit), issuer)


async def test_the_proof_object_is_held_to_the_same_rule(signed, issuer, raises_code):
    """The proof options canonicalize under the same contexts, so an undefined member there would
    drop too; the proof's exact key set refuses it first."""
    with raises_code(errors.PROOF_UNSUPPORTED):
        _verify(_proof(signed, comment="unsigned"), issuer)


async def test_a_deep_context_is_refused_without_recursing(signed, issuer, no_loading,
                                                          raises_code):
    deep = []
    for _ in range(100_000):
        deep = [deep]
    with raises_code(errors.CONTEXT_NOT_ALLOWED) as caught:
        _verify(_with_context(signed, [V2, deep]), issuer)
    assert "[[[[...]]]]" in str(caught.value) and len(str(caught.value)) < 400


async def test_a_proof_with_a_non_string_member_name_is_refused(signed, issuer, no_loading,
                                                                raises_code):
    proof = {**signed["proof"], 1: "x"}
    with raises_code(errors.PROOF_UNSUPPORTED):
        _verify({**signed, "proof": proof}, issuer)


async def test_a_proof_created_that_is_not_a_date_time_is_refused(signed, issuer, no_loading,
                                                                  raises_code):
    with raises_code(errors.PROOF_UNSUPPORTED):
        _verify(_proof(signed, created="yesterday"), issuer)


def test_every_member_the_shape_allows_is_defined_by_the_pinned_contexts():
    """The allowlist is the safe mode: expanded under a sentinel @vocab appended after the pinned
    contexts, no allowed member or type lands under it, so none is a term they leave undefined."""
    from pyld import jsonld

    sentinel = "urn:arf-interop:undefined#"
    subject = {"id": "did:webs:x"} | {
        claim: (True if claim.startswith("ageOver") else "x") for claim in w3c.SUBJECT_CLAIMS}
    document = {"@context": [*w3c.CREDENTIAL_CONTEXT, {"@vocab": sentinel}],
                "type": list(w3c.CREDENTIAL_TYPE), "issuer": "did:web:x",
                "validFrom": "2026-01-01T00:00:00Z", "validUntil": "2026-01-02T00:00:00Z",
                "credentialSubject": subject,
                "evidence": [{"type": list(w3c.EVIDENCE_TYPE), "acdcSchema": "E",
                              "policy": "https://p"}]}
    expanded = json.dumps(jsonld.expand(document, {"documentLoader": w3c._loader()}))
    assert sentinel not in expanded
    assert all(claim in expanded for claim in ("schema.org/givenName", "vocab#ageOver65"))


# --- codex's hostile pass ---

@pytest.mark.parametrize("length", [100_000, 200_000])
async def test_an_oversized_proof_value_is_refused_before_it_is_decoded(signed, issuer, length,
                                                                       no_loading, raises_code):
    import time

    started = time.monotonic()
    with raises_code(errors.PROOF_UNSUPPORTED):
        _verify(_proof(signed, proofValue="z" + "2" * length), issuer)
    assert time.monotonic() - started < 1.0


async def test_an_oversized_public_key_is_refused_before_it_is_decoded(signed, issuer,
                                                                      no_loading, raises_code):
    document = json.loads(issuer.document)
    document["verificationMethod"][0]["publicKeyMultibase"] = "z" + "2" * 200_000
    with raises_code(errors.DID_DOCUMENT_INVALID):
        _verify(signed, issuer, issuer_document=json.dumps(document).encode())


async def test_the_returned_claims_do_not_share_objects_with_the_input(signed, issuer):
    verified = _verify(signed, issuer)
    signed["credentialSubject"]["ageOver18"] = False
    signed["evidence"][0]["policy"] = "https://evil.example/p"
    assert verified["credentialSubject"]["ageOver18"] is True
    assert verified["evidence"][0]["policy"] != "https://evil.example/p"


@pytest.mark.parametrize("edit", [
    lambda c: c["credentialSubject"].update(givenName="Guy\ud800"),
    lambda c: c["credentialSubject"].update(id=c["credentialSubject"]["id"] + "\ud800"),
], ids=["claim", "subject-id"])
async def test_text_that_is_not_valid_unicode_is_refused_by_code(signed, issuer, edit,
                                                                 raises_code):
    with raises_code(errors.OFF_SHAPE):
        _verify(_forge(signed, edit), issuer)


# --- Copilot's review ---

@pytest.mark.parametrize("seconds", [20, 0], ids=["before", "equal"])
async def test_a_window_that_ends_before_it_starts_is_refused(signed, issuer, seconds, no_loading,
                                                              raises_code):
    """Inside the leeway, neither end alone would refuse it."""
    start = datetime.datetime.fromisoformat(signed["validFrom"])
    end = (start - datetime.timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with raises_code(errors.VALIDITY_INVERTED):
        _verify({**signed, "validUntil": end}, issuer,
                now=start - datetime.timedelta(seconds=10))


@pytest.mark.parametrize("edit", [
    lambda c: c["evidence"][0].update(policy="https://p/x\x01y"),
    lambda c: c["credentialSubject"].update(id=c["credentialSubject"]["id"] + "\x1f"),
], ids=["policy", "subject-id"])
async def test_an_iri_with_a_control_character_is_refused(signed, issuer, edit, raises_code):
    with raises_code(errors.OFF_SHAPE):
        _verify(_forge(signed, edit), issuer)


@pytest.mark.parametrize("created", ["2026-99-99T99:99:99Z", "0001-01-01T00:00:00+00:01"],
                         ids=["impossible", "before-year-one-in-utc"])
async def test_a_proof_created_that_is_no_real_moment_is_refused(signed, issuer, created,
                                                                 no_loading, raises_code):
    with raises_code(errors.PROOF_UNSUPPORTED):
        _verify(_proof(signed, created=created), issuer)


# --- the signature, last ---

async def test_a_changed_claim_is_refused_at_the_signature(signed, issuer, raises_code):
    forged = _forge(signed, lambda c: c["credentialSubject"].update(givenName="Mallory"))
    with raises_code(errors.DI_SIGNATURE_INVALID):
        _verify(forged, issuer)


async def test_a_signature_by_another_key_is_refused(lockbox, signed, issuer,  # noqa: F811
                                                     raises_code):
    """The document names the proof's method id, but over another facet's key."""
    from .test_sedi_w3c import _issuer

    other = json.loads((await _issuer(lockbox)).document)
    method = signed["proof"]["verificationMethod"]
    other["verificationMethod"][0]["id"] = method
    other["assertionMethod"] = [method]
    with raises_code(errors.DI_SIGNATURE_INVALID):
        _verify(signed, issuer, issuer_document=json.dumps(other).encode())
