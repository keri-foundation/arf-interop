"""A SEDI Core in, a W3C VC out (plan M8, `this.i` @i6ixxd5b).

VCDM 2.0, secured with Data Integrity eddsa-rdfc-2022 by the reissuer AID's Ed25519 key (D4, D6),
under a plain did:web document that carries one absolute Multikey method over that key and is
anchored in the reissuer's KEL. The verification and the time are
:func:`sedi.verify_core_for_derivation`'s, shared with the SD-JWT and mDoc derivations; this module
only builds the issuer document and the credential.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import pathlib

from keri.core import coring, indexing
from pyld import jsonld

from . import errors
from .governance import _anchored_at
from .pipeline import RECENCY
from .sedi import core_date, verify_core_for_derivation

CONTEXTS = {
    "https://www.w3.org/ns/credentials/v2":
        pathlib.Path(__file__).parent / "contexts" / "credentials-v2.jsonld",
}
"""The only remote contexts canonicalization may load, vendored and never fetched: a signature over
a context fetched at signing time would depend on whatever the network said then."""

DID_CONTEXT = ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"]
SUBJECT_PREFIX = "did:webs:dids.bakobo.com:demo:"
"""The holder's per-copy did:webs, from D1's dids.bakobo.com and /demo/ path (brief 7, D5)."""

VOCAB = "https://trust.bakobo.com/demo/vocab#"
SCHEMA = "https://schema.org/"
SEDI_CONTEXT = {
    "@protected": True,
    "SediCoreDerivedCredential": VOCAB + "SediCoreDerivedCredential",
    "KeriAcdcVerification": VOCAB + "KeriAcdcVerification",
    "givenName": SCHEMA + "givenName",
    "additionalName": SCHEMA + "additionalName",
    "familyName": SCHEMA + "familyName",
    "birthDate": {"@id": SCHEMA + "birthDate", "@type": "http://www.w3.org/2001/XMLSchema#date"},
    "facialImageProof": VOCAB + "facialImageProof",
    "legalPresenceStatus": VOCAB + "legalPresenceStatus",
    "issuedDate": {"@id": VOCAB + "issuedDate", "@type": "http://www.w3.org/2001/XMLSchema#date"},
    "expirationDate": {"@id": VOCAB + "expirationDate",
                       "@type": "http://www.w3.org/2001/XMLSchema#date"},
    "acdc": VOCAB + "acdc",
    "acdcSchema": VOCAB + "acdcSchema",
    # A set, not an @list: the order of walked far nodes means nothing, and Spruce ssi 0.16.0
    # canonicalizes an RDF list differently from pyld and Digital Bazaar's jsonld.js, which agree,
    # so a list made every ssi check fail with "invalid signature" (@i6ixxd5b, measured).
    "walked": VOCAB + "walked",
    "policy": {"@id": VOCAB + "policy", "@type": "@id"},
}
"""Core's claims under schema.org terms where schema.org has them, and a demo vocabulary otherwise.
Inline and @protected, so no verifier fetches it and no later context can redefine a term."""

CLAIMS = {
    "givenName": "givenName",
    "middleName": "additionalName",
    "familyName": "familyName",
    "birthDate": "birthDate",
    "facialImageProof": "facialImageProof",
    "legalPresenceStatus": "legalPresenceStatus",
    "issuedDate": "issuedDate",
    "expirationDate": "expirationDate",
}
DATES = frozenset({"birthDate", "issuedDate", "expirationDate"})

ED25519_CODES = frozenset({coring.MtrDex.Ed25519, coring.MtrDex.Ed25519N})
MULTIKEY_ED25519 = b"\xed\x01"
ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


# --- the issuer's did:web document ---

def did_web_document(*, did: str, facet, also_known_as: str) -> bytes:
    """The exact bytes to serve as the issuer's did.json, and to anchor.

    One absolute Multikey method, the fragment the key's CESR qb64 as did-webs names its methods,
    over the facet's current Ed25519 key, and alsoKnownAs the reissuer's did:webs.
    """
    key = _ed25519_key(facet)
    method = f"{did}#{key.qb64}"
    document = {
        "@context": DID_CONTEXT,
        "id": did,
        "verificationMethod": [{"id": method, "type": "Multikey", "controller": did,
                                "publicKeyMultibase": _multibase(MULTIKEY_ED25519 + key.raw)}],
        "authentication": [method],
        "assertionMethod": [method],
        "alsoKnownAs": [also_known_as],
    }
    return json.dumps(document, indent=2, sort_keys=True).encode("utf-8") + b"\n"


def document_digest(document: bytes) -> str:
    """A CESR Blake3-256 digest over the served bytes, the value a KEL seal carries."""
    return coring.Diger(ser=document).qb64


async def anchor_document(*, facet, document: bytes):
    """Seal the document's digest into the facet's KEL, as every certificate is (D2)."""
    return await facet.anchor(seals=[{"d": document_digest(document)}])


class DidWebSigner:
    """The W3C leg's signer for the shared path: a did:web document instead of a certificate."""

    def __init__(self, document: bytes, facet):
        self.document, self._facet = document, facet
        self.did = self.method = None

    def check(self) -> None:
        try:
            parsed = json.loads(self.document)
        except ValueError:
            raise errors.DID_DOCUMENT_INVALID(reason="is not JSON") from None
        did = parsed.get("id") if isinstance(parsed, dict) else None
        if not (isinstance(did, str) and did.startswith("did:web:")):
            raise errors.DID_DOCUMENT_INVALID(reason="does not name a did:web subject")
        methods = parsed.get("verificationMethod")
        if not (isinstance(methods, list) and len(methods) == 1 and isinstance(methods[0], dict)):
            raise errors.DID_DOCUMENT_INVALID(reason="does not carry exactly one method")
        method = methods[0]
        key = _ed25519_key(self._facet)
        if not (method.get("type") == "Multikey" and method.get("controller") == did
                and isinstance(method.get("id"), str) and method["id"].startswith(did + "#")
                and method.get("publicKeyMultibase") == _multibase(MULTIKEY_ED25519 + key.raw)):
            raise errors.DID_DOCUMENT_INVALID(
                reason="is not one absolute Multikey method over the facet's current Ed25519 key")
        if method["id"] not in (parsed.get("assertionMethod") or ()):
            raise errors.DID_DOCUMENT_INVALID(reason="does not list its method for assertionMethod")
        digest = document_digest(self.document)
        if _anchored_at(facet=self._facet, digest=digest) is None:
            raise errors.DID_DOCUMENT_UNANCHORED(aid=self._facet.aid, digest=digest)
        self.did, self.method = did, method["id"]

    def fit(self, now: datetime.datetime, end: datetime.datetime) -> None:
        """A DID document has no validity window to fit; rotation of the key ends it instead."""


# --- the credential ---

async def derive_sedi_core_w3c(*, acdc: bytes, tel: bytes | None, far, lockbox, facet,
                               issuer_document: bytes, policy: str,
                               lifetime: datetime.timedelta, subject_prefix: str = SUBJECT_PREFIX,
                               recency: float = RECENCY, clock=None) -> dict:
    """Verify a SEDI Core, then return a VCDM 2.0 credential signed eddsa-rdfc-2022 by ``facet``.

    ``issuer_document`` is the exact did.json served for the issuer, built by
    :func:`did_web_document` and anchored by :func:`anchor_document`. The subject is the holder's
    per-copy did:webs, the Core's own issuee. There is no holder bindkey on this leg (@i6ixxd5b).
    """
    from .eaa import MAX_LIFETIME

    if not (datetime.timedelta(0) < lifetime <= MAX_LIFETIME):
        raise errors.LIFETIME_OUT_OF_RANGE(lifetime=lifetime, ceiling=MAX_LIFETIME)
    signer = DidWebSigner(issuer_document, facet)
    core = await verify_core_for_derivation(
        acdc=acdc, tel=tel, far=far, lockbox=lockbox, signer=signer, policy=policy,
        lifetime=lifetime, binding=None, recency=recency, clock=clock)

    subject = {"id": subject_prefix + core.section["i"]}
    for field, term in CLAIMS.items():
        block = core.section.get(field)
        if isinstance(block, dict) and "value" in block:
            subject[term] = (core_date(core.section, field, required=True).date().isoformat()
                             if field in DATES else block["value"])
    evidence = core.evidence
    credential = {
        "@context": ["https://www.w3.org/ns/credentials/v2", SEDI_CONTEXT],
        "type": ["VerifiableCredential", "SediCoreDerivedCredential"],
        "issuer": signer.did,
        "validFrom": _xsd(core.issued_at),
        "validUntil": _xsd(core.expires_at),
        "credentialSubject": subject,
        "evidence": [{"type": ["KeriAcdcVerification"], "acdc": evidence["acdc"],
                      "acdcSchema": evidence["schema"], "walked": evidence["walked"],
                      "policy": evidence["policy"]}],
    }
    return _sign(credential, facet, signer.method, _xsd(core.issued_at))


def _sign(credential: dict, facet, method: str, created: str) -> dict:
    """eddsa-rdfc-2022: canonical proof options and document, each SHA-256, signed together."""
    proof = {"type": "DataIntegrityProof", "cryptosuite": "eddsa-rdfc-2022", "created": created,
             "verificationMethod": method, "proofPurpose": "assertionMethod"}
    options = {"@context": credential["@context"], **proof}
    data = (hashlib.sha256(_canonical(options)).digest()
            + hashlib.sha256(_canonical(credential)).digest())
    signature = indexing.Siger(qb64b=facet.sign(data=data)).raw
    return {**credential, "proof": {**proof, "proofValue": _multibase(signature)}}


def _canonical(document: dict) -> bytes:
    return jsonld.normalize(document, {"algorithm": "URDNA2015", "format": "application/n-quads",
                                       "documentLoader": _loader}).encode("utf-8")


def _loader(url, options=None):
    """Vendored contexts only. A URL outside them is refused, never fetched."""
    if url not in CONTEXTS:
        raise jsonld.JsonLdError(f"refusing to fetch {url}", "loading document failed")
    return {"contextUrl": None, "documentUrl": url,
            "document": json.loads(CONTEXTS[url].read_text())}


def _xsd(moment: datetime.datetime) -> str:
    return moment.astimezone(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ed25519_key(facet):
    key = coring.Verfer(qb64=facet.key_state.keys[0])
    if key.code not in ED25519_CODES:
        raise errors.DID_DOCUMENT_INVALID(reason=f"would name a {key.code} key, and this needs "
                                                 "Ed25519")
    return key


def _multibase(raw: bytes) -> str:
    """base58btc with the 'z' multibase prefix."""
    number, text = int.from_bytes(raw, "big"), ""
    while number:
        number, rest = divmod(number, 58)
        text = ALPHABET[rest] + text
    return "z" + "1" * (len(raw) - len(raw.lstrip(b"\0"))) + text
