"""A SEDI Core in, a W3C VC out (plan M8, `this.i` @i6ixxd5b).

VCDM 2.0, secured with Data Integrity eddsa-rdfc-2022 by the reissuer AID's Ed25519 key (D4, D6),
under a plain did:web document that carries one absolute Multikey method over that key and is
anchored in the reissuer's KEL. The verification and the time are
:func:`sedi.verify_core_for_derivation`'s, shared with the SD-JWT and mDoc derivations; this module
only builds the issuer document and the credential.
"""

from __future__ import annotations

import copy
import datetime
import hashlib
import json
import pathlib
import re
import reprlib
import threading

from keri.core import coring, indexing
from keri.kering import KeriError
from cachetools import LRUCache
from pyld import jsonld
from pyld.canon import URDNA2015, permutations
from pyld.context_resolver import ContextResolver

from . import errors
from .governance import _anchored_at
from .pipeline import RECENCY
from .verify import LEEWAY
from .sedi import AGE_THRESHOLDS, core_values, verify_core_for_derivation

V2_CONTEXT_URL = "https://www.w3.org/ns/credentials/v2"
SEDI_CONTEXT_URL = "https://trust.bakobo.com/demo/contexts/sedi-core-derived-v1.jsonld"
"""Core's claims under schema.org terms where schema.org has them, and the demo vocabulary
otherwise, @protected so no later context can redefine a term (@79jk0f9c). It was inline until a
holder was shown able to edit it; by URL it can only be one pinned file.

It defines acdc and walked though no credential carries them any more (@03qrl9vj): canonicalization
drops a field whose term is undefined, so without them a forged acdc or walked would leave the proof
valid. walked is a set, not an @list: Spruce ssi 0.16.0 canonicalizes an RDF list differently from
pyld and Digital Bazaar's jsonld.js, which agree (@i6ixxd5b, measured). Not yet published at its
URL, so a verifier that resolves it rather than loading the vendored file fails
closed."""

CREDENTIAL_CONTEXT = (V2_CONTEXT_URL, SEDI_CONTEXT_URL)
"""The exact @context every credential carries, and the only one :func:`verify_sedi_w3c` accepts,
in this order (VC Data Integrity §4.6)."""

_CONTEXT_DIR = pathlib.Path(__file__).parent / "contexts"
CONTEXTS = {
    V2_CONTEXT_URL: (_CONTEXT_DIR / "credentials-v2.jsonld",
                     "59955ced6697d61e03f2b2556febe5308ab16842846f5b586d7f1f7adec92734"),
    SEDI_CONTEXT_URL: (_CONTEXT_DIR / "sedi-core-derived-v1.jsonld",
                       "112596db19b04de6a56c3b0ef2d81379631f81ebd016ea0c107866e7b8de5942"),
}
"""The only remote contexts canonicalization may load, each vendored with the SHA-256 of its bytes
and never fetched: a signature over a context fetched at signing time would depend on whatever the
network said then, and one over an edited file on whatever the edit said (Codex on #9)."""

DID_CONTEXT = ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"]
SUBJECT_PREFIX = "did:webs:dids.bakobo.com:demo:"
"""The holder's per-copy did:webs, from D1's dids.bakobo.com and /demo/ path (brief 7, D5). Fixed,
not an argument: the subject is this leg's holder binding (@i6ixxd5b)."""

VOCAB = "https://trust.bakobo.com/demo/vocab#"

CLAIMS = {
    "givenName": "givenName",
    "middleName": "additionalName",
    "familyName": "familyName",
    "nameSuffix": "honorificSuffix",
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
    over the facet's current Ed25519 key, and alsoKnownAs the reissuer's did:webs, which must name
    the facet's own AID (:meth:`DidWebSigner.check` refuses anything else).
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
                and method.get("id") == f"{did}#{key.qb64}"
                and method.get("publicKeyMultibase") == _multibase(MULTIKEY_ED25519 + key.raw)):
            raise errors.DID_DOCUMENT_INVALID(
                reason="is not one Multikey method with the id <did>#<key qb64> over the facet's "
                       "current Ed25519 key")
        assertion = parsed.get("assertionMethod")
        if not (isinstance(assertion, list) and method["id"] in assertion):
            raise errors.DID_DOCUMENT_INVALID(reason="does not list its method for assertionMethod")
        aliases = parsed.get("alsoKnownAs")
        if not (isinstance(aliases, list) and any(
                isinstance(alias, str) and alias.startswith("did:webs:")
                and alias.rsplit(":", 1)[-1] == self._facet.aid for alias in aliases)):
            raise errors.DID_DOCUMENT_INVALID(
                reason=f"is not alsoKnownAs a did:webs of the reissuer {self._facet.aid}")
        digest = document_digest(self.document)
        if _anchored_at(facet=self._facet, digest=digest) is None:
            raise errors.DID_DOCUMENT_UNANCHORED(aid=self._facet.aid, digest=digest)
        self.did, self.method = did, method["id"]

    def fit(self, now: datetime.datetime, end: datetime.datetime) -> None:
        """A DID document has no validity window to fit; rotation of the key ends it instead."""


# --- the credential ---

async def derive_sedi_core_w3c(*, acdc: bytes, tel: bytes | None, far, lockbox, facet,
                               issuer_document: bytes, policy: str,
                               lifetime: datetime.timedelta, recency: float = RECENCY,
                               clock=None) -> dict:
    """Verify a SEDI Core, then return a VCDM 2.0 credential signed eddsa-rdfc-2022 by ``facet``.

    ``issuer_document`` is the exact did.json served for the issuer, built by
    :func:`did_web_document` and anchored by :func:`anchor_document`.

    The holder binding on this leg is the subject, not a bindkey (@i6ixxd5b): the did:webs of the
    AID the verified Core was issued to, copy k's own, read from that Core and never from the
    caller. So no bindkey window bounds the VC; the Core's does, on the shared path. A Core with no
    issuee has no holder to name, and is refused.
    """
    from .eaa import MAX_LIFETIME

    if not (datetime.timedelta(0) < lifetime <= MAX_LIFETIME):
        raise errors.LIFETIME_OUT_OF_RANGE(lifetime=lifetime, ceiling=MAX_LIFETIME)
    signer = DidWebSigner(issuer_document, facet)
    core = await verify_core_for_derivation(
        acdc=acdc, tel=tel, far=far, lockbox=lockbox, signer=signer, policy=policy,
        lifetime=lifetime, binding=None, recency=recency, clock=clock)

    holder = core.section.get("i")
    try:
        coring.Prefixer(qb64=holder)
    except (KeriError, TypeError, ValueError):
        raise errors.CORE_UNTARGETED(said=core.said, issuee=repr(holder)) from None
    subject = {"id": SUBJECT_PREFIX + holder}
    for field, value in core_values(core.section, CLAIMS, DATES, core.issued_at.date()).items():
        subject[CLAIMS.get(field, field)] = (value.isoformat() if isinstance(value, datetime.date)
                                             else value)
    evidence = core.evidence
    credential = {
        "@context": list(CREDENTIAL_CONTEXT),
        "type": ["VerifiableCredential", "SediCoreDerivedCredential"],
        "issuer": signer.did,
        "validFrom": _xsd(core.issued_at),
        "validUntil": _xsd(core.expires_at),
        "credentialSubject": subject,
        "evidence": [{"type": ["KeriAcdcVerification"],
                      "acdcSchema": evidence["schema"], "policy": evidence["policy"]}],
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


# --- verifying it (@79jk0f9c) ---

PROOF_MEMBERS = frozenset({"type", "cryptosuite", "created", "verificationMethod", "proofPurpose",
                           "proofValue"})
"""Exactly the members :func:`_sign` writes. Any other would canonicalize into the proof options,
or drop out of them, and neither is ours to accept."""

CREDENTIAL_TYPE = ("VerifiableCredential", "SediCoreDerivedCredential")
EVIDENCE_TYPE = ("KeriAcdcVerification",)
CREDENTIAL_MEMBERS = frozenset({"@context", "type", "issuer", "validFrom", "validUntil",
                                "credentialSubject", "evidence", "proof"})
EVIDENCE_MEMBERS = frozenset({"type", "acdcSchema", "policy"})
SUBJECT_CLAIMS = {**{claim: str for claim in CLAIMS.values()},
                  **{f"ageOver{n}": bool for n in AGE_THRESHOLDS}}
"""Every claim a subject may carry, with the JSON type :func:`derive_sedi_core_w3c` writes it as.
The quads do not fix the JSON type: "false" and false are one xsd:boolean quad (Gemini on this
change), so the verifier fixes it instead."""

_ABSOLUTE_IRI = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:[^\x00-\x20<>\"{}|\\^`\s]+")
"""An absolute IRI with none of the characters RDF's IRIREF forbids. pyld drops a triple whose IRI
has one, and a subject id with a space takes every claim with it (measured on this change)."""

_XSD_DATE_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})")
_ECHO = 120
_MAX_SIGNATURE_CHARS = 90
"""Room for a 64-byte Ed25519 signature in base58btc, at most 88 characters, plus the prefix."""
_MAX_KEY_CHARS = 50
"""Room for a 34-byte Ed25519 Multikey in base58btc, at most 47 characters, plus the prefix."""
_REPR = reprlib.Repr(maxlevel=4, maxlist=8, maxdict=8, maxstring=_ECHO, maxother=_ECHO)
"""Bounded in depth and breadth by construction, so a hostile value never recurses as far as a
stack limit, which varies by platform (repr of a 100,000-deep list raises here and passed in CI)."""


def verify_sedi_w3c(credential, *, issuer: str, issuer_document: bytes,
                    now: datetime.datetime | None = None,
                    leeway: datetime.timedelta = LEEWAY) -> dict:
    """Verify a W3C VC from :func:`derive_sedi_core_w3c` as a relying party should, and return it
    without its proof.

    ``issuer`` is the did:web the caller trusts, and ``issuer_document`` that DID's resolved
    did.json. The checks run cheapest first, because RDFC canonicalization is the expensive step and
    happens before the signature can say anything (Fujie and Suzuki): the @context is exactly
    :data:`CREDENTIAL_CONTEXT` (VC Data Integrity §4.6), the proof is the one shape we emit, the
    issuer and its method are the expected ones, and the window holds. Then the JSON must be in the
    exact shape we write, because the proof signs the quads and many JSON edits keep them, and
    only then is the document canonicalized, from the pinned contexts alone, and
    the signature checked.
    """
    if leeway < datetime.timedelta(0):
        raise errors.NEGATIVE_LEEWAY(leeway=leeway)
    if now is not None and now.utcoffset() is None:
        raise errors.NAIVE_TIME(field="now")
    if not isinstance(credential, dict):
        raise errors.OFF_SHAPE(path="$", reason="is not a JSON object")
    if credential.get("@context") != list(CREDENTIAL_CONTEXT):
        raise errors.CONTEXT_NOT_ALLOWED(found=_echo(credential.get("@context")),
                                         expected=list(CREDENTIAL_CONTEXT))
    proof = credential.get("proof")
    signature = _check_proof(proof)
    method = proof["verificationMethod"]
    if credential.get("issuer") != issuer:
        raise errors.ISSUER_UNEXPECTED(
            reason=f"names the issuer {_echo(credential.get('issuer'))}, not {issuer}")
    if not method.startswith(issuer + "#"):
        raise errors.ISSUER_UNEXPECTED(
            reason=f"is signed under {_echo(method)}, which is not a method of {issuer}")
    _check_window(credential, now or datetime.datetime.now(datetime.UTC), leeway)
    key = _issuer_key(issuer_document, issuer=issuer, method=method)
    _check_shape(credential)
    # A private copy from here on, so the caller's objects can change neither what is checked nor
    # what is returned (codex, in review). The shape check has bounded its depth, so copying is safe.
    credential = copy.deepcopy(credential)
    _check_shape(credential)
    try:  # ensure_ascii=False is load-bearing: escaping would let a lone surrogate through
        json.dumps(credential, ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError:
        raise errors.OFF_SHAPE(path="$", reason="carries text that is not valid Unicode, such as a "
                                                "lone surrogate") from None
    proof = credential["proof"]

    unsigned = {k: v for k, v in credential.items() if k != "proof"}
    options = {"@context": credential["@context"],
               **{k: v for k, v in proof.items() if k != "proofValue"}}
    data = (hashlib.sha256(_canonical(options)).digest()
            + hashlib.sha256(_canonical(unsigned)).digest())
    if not coring.Verfer(raw=key, code=coring.MtrDex.Ed25519).verify(signature, data):
        raise errors.DI_SIGNATURE_INVALID(method=method)
    return unsigned


def _check_proof(proof) -> bytes:
    """The proof's shape, and its signature's 64 bytes."""
    if not isinstance(proof, dict):
        raise errors.PROOF_UNSUPPORTED(reason="is not exactly one proof object")
    if set(proof) != PROOF_MEMBERS:
        raise errors.PROOF_UNSUPPORTED(
            reason=f"has the members {_echo(list(proof))}, not {sorted(PROOF_MEMBERS)}")
    for member, expected in (("type", "DataIntegrityProof"), ("cryptosuite", "eddsa-rdfc-2022"),
                             ("proofPurpose", "assertionMethod")):
        if proof[member] != expected:
            raise errors.PROOF_UNSUPPORTED(
                reason=f"gives {member} as {_echo(proof[member])}, not {expected}")
    if not isinstance(proof["verificationMethod"], str):
        raise errors.PROOF_UNSUPPORTED(reason="gives verificationMethod as something other than a "
                                              "string")
    if _instant(proof["created"]) is None:
        raise errors.PROOF_UNSUPPORTED(reason=f"gives created as {_echo(proof['created'])}, not "
                                              "an xsd:dateTime")
    signature = _unmultibase(proof["proofValue"], limit=_MAX_SIGNATURE_CHARS)
    if signature is None or len(signature) != 64:
        raise errors.PROOF_UNSUPPORTED(reason="has a proofValue that is not a base58btc Ed25519 "
                                              "signature")
    return signature


def _issuer_key(issuer_document: bytes, *, issuer: str, method: str) -> bytes:
    """The raw Ed25519 key of ``method`` in the issuer's document, which must list it for
    assertionMethod as a Multikey the issuer controls."""
    try:
        document = json.loads(issuer_document)
    except ValueError:
        raise errors.DID_DOCUMENT_INVALID(reason="is not JSON") from None
    if not isinstance(document, dict):
        raise errors.DID_DOCUMENT_INVALID(reason="is not a JSON object")
    if document.get("id") != issuer:
        raise errors.ISSUER_UNEXPECTED(
            reason=f"is checked against the document of {_echo(document.get('id'))}, not {issuer}")
    methods = document.get("verificationMethod")
    if not (isinstance(methods, list) and all(isinstance(m, dict) for m in methods)):
        raise errors.DID_DOCUMENT_INVALID(reason="does not list its methods as objects")
    found = [m for m in methods if m.get("id") == method]
    if not found:
        raise errors.ISSUER_UNEXPECTED(
            reason=f"names the method {_echo(method)}, which its issuer's document does not carry")
    if len(found) > 1:
        raise errors.DID_DOCUMENT_INVALID(reason=f"carries the method {method} more than once")
    assertion = document.get("assertionMethod")
    if not (isinstance(assertion, list) and method in assertion):
        raise errors.ISSUER_UNEXPECTED(
            reason=f"names the method {method}, which its issuer does not list for assertionMethod")
    entry = found[0]
    if not (entry.get("type") == "Multikey" and entry.get("controller") == issuer):
        raise errors.DID_DOCUMENT_INVALID(
            reason=f"does not give {method} as a Multikey controlled by {issuer}")
    raw = _unmultibase(entry.get("publicKeyMultibase"), limit=_MAX_KEY_CHARS)
    if raw is None or len(raw) != 34 or raw[:2] != MULTIKEY_ED25519:
        raise errors.DID_DOCUMENT_INVALID(
            reason=f"does not give {method} an Ed25519 Multikey publicKeyMultibase")
    return raw[2:]


def _check_window(credential: dict, now: datetime.datetime, leeway: datetime.timedelta) -> None:
    start, end = _moment(credential, "validFrom"), _moment(credential, "validUntil")
    if end <= start:
        # Checked before the leeway widens either end, or a window inside it would hold.
        raise errors.VALIDITY_INVERTED(start=start, end=end)
    if now + leeway < start:
        raise errors.NOT_YET_VALID(start=start, checked=now)
    if now - leeway >= end:
        raise errors.EXPIRED(expiry=end, checked=now)


def _moment(credential: dict, field: str) -> datetime.datetime:
    value = credential.get(field)
    moment = _instant(value)
    if moment is None:
        raise errors.VALIDITY_MALFORMED(field=field, found=_echo(value))
    return moment


def _instant(value) -> datetime.datetime | None:
    """An xsd:dateTimeStamp as an instant in UTC, or None if it is not a real one: the lexical form
    alone admits 2026-99-99T99:99:99Z (Copilot, in review)."""
    try:
        if isinstance(value, str) and _XSD_DATE_TIME.fullmatch(value):
            return datetime.datetime.fromisoformat(value).astimezone(datetime.UTC)
    except (ValueError, OverflowError):
        pass
    return None


def _check_shape(credential: dict) -> None:
    """Every member where :func:`derive_sedi_core_w3c` puts it, with the JSON type it writes.

    This is the safe mode pyld 3.3.0 lacks and more: a member outside the allowlist is refused, so
    no term the pinned contexts leave undefined can reach canonicalization and drop out of it,
    and a member inside it cannot be re-encoded into another JSON form of the same
    quad. The @context, proof, issuer and window are checked before this."""
    if set(credential) != CREDENTIAL_MEMBERS:
        raise errors.OFF_SHAPE(path="$", reason=f"has the members {_echo(list(credential))}, not "
                                                f"{sorted(CREDENTIAL_MEMBERS)}")
    if credential["type"] != list(CREDENTIAL_TYPE):
        raise errors.OFF_SHAPE(path="$.type", reason=f"is not {list(CREDENTIAL_TYPE)}")
    subject = credential["credentialSubject"]
    if not isinstance(subject, dict):
        raise errors.OFF_SHAPE(path="$.credentialSubject", reason="is not an object")
    subject_id = subject.get("id")
    if not (isinstance(subject_id, str) and subject_id.startswith("did:")
            and _ABSOLUTE_IRI.fullmatch(subject_id)):
        raise errors.OFF_SHAPE(path="$.credentialSubject.id", reason="is not a DID")
    for claim, value in subject.items():
        if claim == "id":
            continue
        kind = SUBJECT_CLAIMS.get(claim)
        if kind is None or type(value) is not kind:
            raise errors.OFF_SHAPE(
                path=_echo(f"$.credentialSubject.{claim}"),
                reason="is not a claim this issuer writes, in the JSON type it writes it")
    evidence = credential["evidence"]
    if not (isinstance(evidence, list) and len(evidence) == 1 and isinstance(evidence[0], dict)):
        raise errors.OFF_SHAPE(path="$.evidence", reason="is not a list of one object")
    [item] = evidence
    if set(item) != EVIDENCE_MEMBERS:
        raise errors.OFF_SHAPE(path="$.evidence[0]", reason=f"has the members {_echo(list(item))}, "
                                                           f"not {sorted(EVIDENCE_MEMBERS)}")
    if item["type"] != list(EVIDENCE_TYPE):
        raise errors.OFF_SHAPE(path="$.evidence[0].type", reason=f"is not {list(EVIDENCE_TYPE)}")
    if not isinstance(item["acdcSchema"], str):
        raise errors.OFF_SHAPE(path="$.evidence[0].acdcSchema", reason="is not a string")
    if not (isinstance(item["policy"], str) and _ABSOLUTE_IRI.fullmatch(item["policy"])):
        raise errors.OFF_SHAPE(path="$.evidence[0].policy", reason="is not an absolute IRI")


def _echo(value) -> str:
    """A bounded rendering of an untrusted value for an error's detail."""
    text = _REPR.repr(value)
    return text if len(text) <= _ECHO else text[:_ECHO] + "…"


def _unmultibase(text, *, limit: int) -> bytes | None:
    """The bytes of a base58btc multibase string of at most ``limit`` characters, or None if it is
    not one. The bound comes first: decoding is quadratic, and 200,000 characters took ten seconds
    to refuse (codex, in review)."""
    if not (isinstance(text, str) and text.startswith("z") and 1 < len(text) <= limit):
        return None
    number = 0
    for character in text[1:]:
        position = ALPHABET.find(character)
        if position < 0:
            return None
        number = number * 58 + position
    body = text[1:]
    zeros = len(body) - len(body.lstrip("1"))
    return b"\0" * zeros + number.to_bytes((number.bit_length() + 7) // 8, "big")


# --- the canonicalization door (@95528re3) ---

MAX_CANONICAL_DEPTH = 32
"""Containers a document may nest, counting its own top-level object, and counting a caller's
tuples as arrays because json.dumps does. A credential this repo writes nests four. Checked first,
so that serializing the document to measure it cannot exhaust the stack."""

MAX_CANONICAL_BYTES = 65_536
"""A flood guard on the compact UTF-8 JSON, checked before expansion. A credential this repo writes
is about 2 kB; the corpus's shallow, wide document of 68,012 bytes is refused by it, and one at the
bound canonicalizes."""

WORK_PER_QUAD = 64
MAX_WORK = 65_536
"""RDFC-1.0's work budget: WORK_PER_QUAD units for every quad in the dataset, never more than
MAX_WORK. The unit is charged inside N-degree hashing: one per quad a call reads, and for each
permutation one plus the size of the issuer it copies plus the number of nodes it walks. At 64 a
quad every positive case of the W3C RDFC-1.0 test suite canonicalizes except 044 to 046, its
"poison - evil" graphs, while symmetric graphs of five or more blank nodes are refused within
milliseconds. The cap is what bounds a small poison graph padded
with cheap quads to buy itself budget."""


def _canonical(document: dict) -> bytes:
    """RDFC-1.0 N-Quads of ``document``, and the only way into the canonicalizer, for minting and
    verifying alike. Depth, size and inline contexts in one walk, then the exact size, then work.
    The bounds are refused with ``e.input.range.`` codes, because each is a deterministic function
    of the document."""
    _check_extent(document)
    try:
        size = len(json.dumps(document, separators=(",", ":"), ensure_ascii=False,
                              allow_nan=False).encode("utf-8"))
    except (TypeError, ValueError):  # UnicodeEncodeError, for a lone surrogate, is a ValueError
        raise errors.CANONICAL_NOT_JSON() from None
    if size > MAX_CANONICAL_BYTES:
        raise errors.CANONICAL_TOO_LARGE(size=size, limit=MAX_CANONICAL_BYTES)
    # The pinned loader always, and never a caller's: the inline-context refusal assumes every URL
    # is either a vendored context or refused (glm, in review). The resolver is ours too, over a cache
    # only that loader fills, never pyld's process-wide one (@2zt6jlu7).
    loader = _loader()

    def static(url, options=None):  # the tag is what makes pyld keep a context in the cache
        return {**loader(url, options), "tag": "static"}

    dataset = jsonld.to_rdf(document, {"documentLoader": static,
                                       "contextResolver": ContextResolver(_context_cache(), static)})
    quads = sum(len(triples) for triples in dataset.values())
    canonicalizer = _BoundedRDFC(min(WORK_PER_QUAD * quads, MAX_WORK))
    return canonicalizer.main(dataset, {"format": "application/n-quads"}).encode("utf-8")


def _check_extent(document) -> None:
    """Depth, a lower bound on the compact size, and the contexts, in one walk without recursion.

    The size is counted per occurrence, so containers that share children are counted as often as
    json.dumps would write them, and the walk stops at the bound rather than following them all
    (codex, in review). Each occurrence is counted at no more than it serializes to, so a document the
    walk refuses is one json.dumps would have measured past the bound too."""
    pending = [(document, 1)]
    size = 0
    while pending:
        value, depth = pending.pop()
        # Depth first, so a container past the bound is refused for that before its contents are
        # judged (gemini, in review).
        if depth > MAX_CANONICAL_DEPTH and isinstance(value, (dict, list, tuple)):
            raise errors.CANONICAL_TOO_DEEP(limit=MAX_CANONICAL_DEPTH)
        if isinstance(value, str):
            size += len(value) + 2
        elif isinstance(value, dict):
            if not all(isinstance(key, str) for key in value):
                raise errors.CANONICAL_NOT_JSON()  # json.dumps would coerce them; JSON-LD would not
            children = value.values()
            size += 1 + sum(len(key) + 4 for key in value) if value else 2
            # By presence, not value: a null @context resets the active context (Copilot, in review).
            if "@context" in value:
                _check_context(value["@context"])
        elif isinstance(value, (list, tuple)):  # json.dumps recurses into a tuple too
            children = value
            size += 1 + len(value) if value else 2
        elif isinstance(value, int) and not isinstance(value, bool):
            # At most the decimal digits json.dumps would write, without converting (glm, in review).
            size += max(1, value.bit_length() * 3 // 10)
        else:
            size += 1
        if size > MAX_CANONICAL_BYTES:
            raise errors.CANONICAL_TOO_LARGE(size=size, limit=MAX_CANONICAL_BYTES)
        if isinstance(value, (dict, list, tuple)):
            pending.extend((child, depth + 1) for child in children)


def _check_context(context) -> None:
    """A context the door admits names pinned contexts only. An object would be inline, which the
    loader's allowlist cannot see and whose terms can multiply the document in expansion (codex, in
    review); a string outside CONTEXTS would be fetched, or answered from pyld's cache by whatever key
    an earlier call stored there (codex, in review)."""
    if not _is_context_urls(context):
        raise errors.CANONICAL_INLINE_CONTEXT()
    for url in [context] if isinstance(context, str) else context:
        if url not in CONTEXTS:
            raise errors.CANONICAL_UNPINNED_CONTEXT(found=_echo(url), pinned=sorted(CONTEXTS))


def _is_context_urls(context) -> bool:
    """A context the door admits: a URL, or a list of URLs. An object would be an inline context,
    which the loader's allowlist cannot see and whose terms can multiply the document in expansion
    (codex, in review)."""
    if isinstance(context, str):
        return True
    return isinstance(context, list) and all(isinstance(item, str) for item in context)


class _BoundedRDFC(URDNA2015):
    """pyld 3.3.0's RDFC-1.0, with a work budget checked inside N-degree hashing.

    pyld offers no limit, so :meth:`hash_n_degree_quads` is pyld 3.3.0's own (canon.py, steps 1 to
    6 of RDFC-1.0 §4.8), changed only by the two calls to :meth:`_spend`. pyproject pins pyld
    exactly for that reason, and a test holds the output equal to ``jsonld.normalize``'s. rdf-
    canonize's maxWorkFactor counts calls instead; ported that way, its factor 2 still refuses
    suite cases 044 to 046 under pyld, whose permutation order prunes less, and a call's cost grows
    with the graph, so a count of calls bounds no wall-clock time (@95528re3)."""

    def __init__(self, budget: int):
        super().__init__()
        self.budget = self.remaining = budget

    def _spend(self, units: int) -> None:
        self.remaining -= units
        if self.remaining < 0:
            raise errors.CANONICAL_WORK_EXCEEDED(budget=self.budget)

    def hash_n_degree_quads(self, id_, issuer):
        self._spend(len(self.blank_node_info[id_]["quads"]))
        hash_to_related = self.create_hash_to_related(id_, issuer)
        md = self.create_hash()
        for hash_, blank_nodes in sorted(hash_to_related.items()):
            md.update(hash_.encode("utf8"))
            chosen_path = ""
            chosen_issuer = None
            for permutation in permutations(blank_nodes):
                self._spend(1 + len(issuer.order) + len(permutation))
                issuer_copy = copy.deepcopy(issuer)
                path = ""
                recursion_list = []
                skip = False
                for related in permutation:
                    if self.canonical_issuer.has_id(related):
                        path += self.canonical_issuer.get_id(related)
                    else:
                        if not issuer_copy.has_id(related):
                            recursion_list.append(related)
                        path += issuer_copy.get_id(related)
                    if _beyond(path, chosen_path):
                        skip = True
                        break
                if skip:
                    continue
                for related in recursion_list:
                    result = self.hash_n_degree_quads(related, issuer_copy)
                    path += issuer_copy.get_id(related)
                    path += "<" + result["hash"] + ">"
                    issuer_copy = result["issuer"]
                    if _beyond(path, chosen_path):
                        skip = True
                        break
                if skip:
                    continue
                if len(chosen_path) == 0 or path < chosen_path:
                    chosen_path = path
                    chosen_issuer = issuer_copy
            md.update(chosen_path.encode("utf8"))
            issuer = chosen_issuer
        return {"hash": md.hexdigest(), "issuer": issuer}


def _beyond(path: str, chosen_path: str) -> bool:
    """RDFC-1.0 §4.8 steps 5.4.4.3 and 5.4.5.5: this permutation can no longer beat the chosen
    one."""
    return len(chosen_path) != 0 and len(path) >= len(chosen_path) and path > chosen_path


CONTEXT_CACHE_SIZE = 32
"""Room for the two pinned contexts and the scoped contexts inside them, 13 entries today, with
headroom. The keys can only be those, since only the pinned loader fills the cache; the bound
holds regardless."""

_LOCAL = threading.local()
"""Each thread's cache of pyld's resolved and processed contexts, and the pins it was filled
under (@2zt6jlu7). Per thread, because cachetools' LRU reorders itself on every read."""


def _context_cache() -> LRUCache:
    if not hasattr(_LOCAL, "cache"):
        _LOCAL.cache, _LOCAL.pins = LRUCache(maxsize=CONTEXT_CACHE_SIZE), ()
    return _LOCAL.cache


def _loader():
    """Vendored contexts only, each checked against its pin. A URL outside them is refused, never
    fetched.

    The bytes are checked on every call, warm cache or cold, and parsed only when pyld asks for
    them. The thread's cache is emptied when the pins differ from the ones it was filled under, so
    it never serves one pin's contexts under another."""
    pinned = _pinned_contexts()
    pins = tuple(sorted((url, digest) for url, (_, digest) in CONTEXTS.items()))
    cache = _context_cache()
    if pins != _LOCAL.pins:
        cache.clear()
        _LOCAL.pins = pins

    def loader(url, options=None):
        if url not in pinned:
            raise jsonld.JsonLdError(f"refusing to fetch {url}", "loading document failed")
        return {"contextUrl": None, "documentUrl": url, "document": json.loads(pinned[url])}

    return loader


def _pinned_contexts() -> dict:
    """Every vendored context's bytes, read once and checked against its pin before any is used.
    Checked here rather than in the loader, because pyld rewraps a loader's exception as its own."""
    pinned = {}
    for url, (path, expected) in CONTEXTS.items():
        raw = path.read_bytes()
        actual = hashlib.sha256(raw).hexdigest()
        if actual != expected:
            raise errors.CONTEXT_DIGEST_MISMATCH(url=url, expected=expected, actual=actual)
        pinned[url] = raw
    return pinned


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
