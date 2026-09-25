"""A SEDI Core in, an ISO 18013-5 mDoc out (plan M8, `this.i` @graxmlag).

The verification and the time are :func:`sedi.verify_core_for_derivation`'s, shared with the SD-JWT
derivation, so this module only encodes: an IssuerSigned whose MSO is signed COSE_Sign1 ES256 by
the reissuer AID's P-256 key through KeriSigner, under a demo-ca document signer that certifies
that key and is anchored in the reissuer's KEL (D2).

The doctype is Bakobo's (D3): never the mDL doctype, and no issuing authority or jurisdiction.
"""

from __future__ import annotations

import datetime
import hashlib
import secrets

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import errors
from .eaa import MAX_LIFETIME
from .keri_signer import KeriSigner
from .pipeline import RECENCY
from .sedi import verify_core_for_derivation

DOCTYPE = "com.bakobo.demo.sedi.identity.1"
NAMESPACE = DOCTYPE
"""One namespace, named like the doctype, as ISO's mDL does with org.iso.18013.5.1."""

DS_EKU = x509.ObjectIdentifier("1.0.18013.5.1.2")

ELEMENTS = {
    "givenName": "given_name",
    "middleName": "middle_name",
    "familyName": "family_name",
    "birthDate": "birth_date",
    "facialImageProof": "facial_image_proof",
    "legalPresenceStatus": "legal_presence_status",
    "issuedDate": "issue_date",
    "expirationDate": "expiry_date",
}
"""Core's field names to element identifiers, taking ISO 18013-5's names where one exists. A
closed map, for the reason ``sedi.CORE_CLAIMS`` is one."""

DATES = frozenset({"birthDate", "issuedDate", "expirationDate"})
"""Fields encoded as CBOR full-date (tag 1004), the form ISO 18013-5 gives these elements."""

AGE_THRESHOLDS = (13, 16, 18, 21, 55, 65)
"""Sam's thresholds (keripy test_cp_disclosure). The booleans are the reissuer's computation from
the verified birth date, as of the signing date."""

RANDOM_BYTES = 16
"""ISO 18013-5 asks for at least 16 bytes of randomness per IssuerSignedItem."""


async def derive_sedi_core_mdoc(*, acdc: bytes, tel: bytes | None, far, bridge, policy: str,
                                bindkey: bytes, bindkey_tel: bytes | None,
                                lifetime: datetime.timedelta, recency: float = RECENCY,
                                clock=None) -> bytes:
    """Verify a SEDI Core and its holder binding, then return an encoded IssuerSigned.

    The inputs and every refusal are :func:`sedi.derive_sedi_core`'s; ``bridge.cert`` must be an
    ISO 18013-5 document signer rather than an SD-JWT leaf.
    """
    if not (datetime.timedelta(0) < lifetime <= MAX_LIFETIME):
        raise errors.LIFETIME_OUT_OF_RANGE(lifetime=lifetime, ceiling=MAX_LIFETIME)
    core = await verify_core_for_derivation(
        acdc=acdc, tel=tel, far=far, bridge=bridge, policy=policy, bindkey=bindkey,
        bindkey_tel=bindkey_tel, lifetime=lifetime, recency=recency, clock=clock,
        check_signer=_demand_document_signer)

    items = _items(core.section, core.issued_at.date(), core.evidence)
    tagged = [cbor2.CBORTag(24, cbor2.dumps(item)) for item in items]
    mso = {
        "version": "1.0",
        "digestAlgorithm": "SHA-256",
        "valueDigests": {NAMESPACE: {item["digestID"]: hashlib.sha256(cbor2.dumps(tag)).digest()
                                     for item, tag in zip(items, tagged)}},
        "deviceKeyInfo": {"deviceKey": _cose_key(core.holder_key)},
        "docType": DOCTYPE,
        "validityInfo": {"signed": _tdate(core.issued_at), "validFrom": _tdate(core.issued_at),
                         "validUntil": _tdate(core.expires_at)},
    }
    return cbor2.dumps({"nameSpaces": {NAMESPACE: tagged},
                        "issuerAuth": _sign1(mso, bridge)})


def device_response(issuer_signed: bytes) -> bytes:
    """``issuer_signed`` as the single document of an ISO 18013-5 DeviceResponse, status 0."""
    return cbor2.dumps({"version": "1.0", "status": 0, "documents": [
        {"docType": DOCTYPE, "issuerSigned": cbor2.loads(issuer_signed)}]})


def age_on(born: datetime.date, on: datetime.date) -> int:
    """Whole years from ``born`` to ``on``. A 29 February birthday arrives on 1 March in a non-leap
    year, which is how the comparison of (month, day) pairs falls out."""
    return on.year - born.year - ((on.month, on.day) < (born.month, born.day))


def _items(section: dict, signed_on: datetime.date, evidence: dict) -> list[dict]:
    values = {}
    for field, name in ELEMENTS.items():
        block = section.get(field)
        if isinstance(block, dict) and "value" in block:
            values[name] = (cbor2.CBORTag(1004, block["value"][:10]) if field in DATES
                            else block["value"])
    if "birth_date" in values:
        born = datetime.date.fromisoformat(values["birth_date"].value)
        for threshold in AGE_THRESHOLDS:
            values[f"age_over_{threshold}"] = age_on(born, signed_on) >= threshold
    values["evidence"] = evidence
    return [{"digestID": index, "random": secrets.token_bytes(RANDOM_BYTES),
             "elementIdentifier": name, "elementValue": value}
            for index, (name, value) in enumerate(values.items())]


def _cose_key(jwk) -> dict:
    """A P-256 public key as a COSE_Key: kty EC2, crv P-256, x and y."""
    import base64

    raw = jwk if isinstance(jwk, dict) else jwk.as_dict(private=False)
    unpad = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))  # noqa: E731
    return {1: 2, -1: 1, -2: unpad(raw["x"]), -3: unpad(raw["y"])}


def _tdate(moment: datetime.datetime) -> cbor2.CBORTag:
    """A tdate without fractional seconds, as ISO 18013-5 requires; the moment is whole-second UTC."""
    return cbor2.CBORTag(0, moment.astimezone(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"))


def _sign1(mso: dict, bridge) -> list:
    """COSE_Sign1 over MobileSecurityObjectBytes, ES256, the DS in x5chain, signed via KeriSigner."""
    protected = cbor2.dumps({1: -7})
    payload = cbor2.dumps(cbor2.CBORTag(24, cbor2.dumps(mso)))
    to_be_signed = cbor2.dumps(["Signature1", protected, b"", payload])
    signature = KeriSigner(bridge.facet).sign_raw(to_be_signed)
    return [protected, {33: bridge.cert.public_bytes(serialization.Encoding.DER)}, payload,
            signature]


def _demand_document_signer(cert: x509.Certificate) -> None:
    try:
        usage = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    except x509.ExtensionNotFound:
        usage = None
    if usage is None or not usage.critical or DS_EKU not in usage.value:
        raise errors.NOT_A_DOCUMENT_SIGNER(subject=cert.subject.rfc4514_string())
