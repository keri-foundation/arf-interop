"""A SEDI Core in, a short-lived SD-JWT VC out (`this.i` @ozm3bqrv).

The proxy reissuer verifies Guy's Core KERI-natively, walking its ``utahAgent`` edge to the Utah
agent credential presented beside it, and only then signs a derivative under the X.509 leaf that
certifies its own KEL-governed key. What a European verifier learns is that the reissuer vouches for
these claims, having verified the named Core under the named policy (R5).
"""

from __future__ import annotations

import datetime

from cryptography import x509
from keri.core import serdering

from . import errors
from .eaa import mint_eaa
from .governance import check_governance
from .keri_signer import KeriSigner
from .pipeline import RECENCY, _salt, strip_genus
from .disclosures import Disclosure

CORE_SCHEMAS = {
    "ELNhZbCUiafPrMFnL2vRGEjylRu8zug-3M-goUft8bfh": "0.2.0",
}
"""bakobo/schema's compact-capable amendment of Sam Smith's Core. Sam's own 0.1.0 is not here:
heti cannot issue under it, so there is nothing to test it against (@ozm3bqrv)."""

CORE_CLAIMS = {
    "givenName": "given_name",
    "middleName": "middle_name",
    "familyName": "family_name",
    "birthDate": "birthdate",
    "facialImageProof": "facial_image_proof",
    "legalPresenceStatus": "legal_presence_status",
    "issuedDate": "issuance_date",
    "expirationDate": "expiry_date",
}
"""Core's field names to wire names. The first four follow OpenID Connect, which the EU PID
rulebook's SD-JWT encoding also uses; issuance and expiry take the PID rulebook's names for a
credential's administrative dates. A closed map, for the reason ``disclosures.CLAIM_NAMES`` is one."""

ENVELOPE = frozenset({"d", "u", "i", "rd"})
"""Attribute-section fields that are structure: the section's SAID and nonce, the issuee (the
SMAID, correlating by design and never disclosed), and the issuee's presentation registry."""

VCT = "https://trust.bakobo.com/demo/vct/sedi-core-derived"
EVIDENCE_TYPE = "keri-acdc-verification"


async def derive_sedi_core(*, acdc: bytes, tel: bytes | None, far, bridge, policy: str,
                           holder_key, issued_at: datetime.datetime,
                           lifetime: datetime.timedelta, vct: str = VCT,
                           recency: float = RECENCY) -> str:
    """Verify a SEDI Core with its far nodes, then mint a derivative under the bridge's leaf.

    ``far`` is what ``verify_acdc`` takes: ``(acdc, tel)`` pairs for the credentials Core's edges
    point at, which for Core is the Utah agent credential. Without it heti refuses the I2I edge,
    and that refusal is allowed to propagate.

    ``bridge`` carries ``lockbox``, ``facet`` and ``cert``: the leaf must certify the facet's
    current key and be anchored in its KEL. The token's ``iss`` is read from that leaf.
    """
    _demand_holder_key(holder_key)
    # A non-empty string, not merely truthy: True, 1 or a mapping would be signed into the
    # evidence claim as though it named a policy.
    if not (isinstance(policy, str) and policy):
        raise errors.POLICY_MISSING()
    if issued_at.tzinfo is None:
        raise errors.NAIVE_TIME(field="issued_at")
    issuer = _issuer_uri(bridge.cert)
    _demand_inside(bridge.cert, issued_at, issued_at + lifetime)
    _demand_p256_leaf(bridge.cert)
    governance = check_governance(facet=bridge.facet, cert=bridge.cert)
    if not governance.anchored:
        raise errors.LEAF_UNANCHORED(aid=governance.aid)

    verdict = await bridge.lockbox.verify_acdc(acdc=acdc, tel=tel, recency=recency, far=far)
    if verdict.schema not in CORE_SCHEMAS:
        raise errors.NOT_SEDI_CORE(said=verdict.said, schema=verdict.schema,
                                   accepted=", ".join(CORE_SCHEMAS))

    section = serdering.SerderACDC(raw=strip_genus(acdc)).sad.get("a")
    evidence = {
        "type": EVIDENCE_TYPE,
        "acdc": verdict.said,
        "schema": verdict.schema,
        "walked": list(verdict.walked or ()),
        "policy": policy,
    }
    return mint_eaa(
        disclosures=claims_from_core(section),
        vct=vct,
        issuer=issuer,
        chain=[bridge.cert],
        key=KeriSigner(bridge.facet),
        issued_at=issued_at,
        lifetime=lifetime,
        holder_key=holder_key,
        claims={"evidence": [evidence]},
    )


def claims_from_core(section) -> tuple[Disclosure, ...]:
    """Core's nested ``{d, u, value}`` blocks as disclosures, with fresh salts.

    A block compacted to its SAID is one the holder withheld, so it is left out rather than refused.
    """
    if not isinstance(section, dict):
        raise errors.COMPACT_ATTRIBUTES()
    disclosures = []
    for name, block in section.items():
        if name in ENVELOPE:
            continue
        if name not in CORE_CLAIMS:
            raise errors.UNNAMED_CLAIM(claim=name)
        if isinstance(block, str):
            continue
        if not (isinstance(block, dict) and "value" in block):
            raise errors.CORE_BLOCK_SHAPE(claim=name)
        disclosures.append(Disclosure(salt=_salt(), name=CORE_CLAIMS[name], value=block["value"]))
    return tuple(disclosures)


def _issuer_uri(cert: x509.Certificate) -> str:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        uris = san.get_values_for_type(x509.UniformResourceIdentifier)
    except x509.ExtensionNotFound:
        uris = []
    if len(uris) != 1:
        raise errors.ISSUER_UNNAMED(count=len(uris))
    return uris[0]


def _demand_p256_leaf(cert: x509.Certificate) -> None:
    """Refuse a leaf that does not certify a P-256 key, before anything reads EC-only fields."""
    from cryptography.hazmat.primitives.asymmetric import ec

    key = cert.public_key()
    if not (isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1)):
        curve = getattr(key, "curve", None)
        raise errors.LEAF_KEY_UNSUPPORTED(
            found=type(key).__name__ + (f" on {curve.name}" if curve is not None else ""))


def _demand_inside(cert: x509.Certificate, start: datetime.datetime,
                   end: datetime.datetime) -> None:
    cert_start, cert_end = cert.not_valid_before_utc, cert.not_valid_after_utc
    if start < cert_start or end > cert_end:
        raise errors.OUTLIVES_CERTIFICATE(start=start.isoformat(), end=end.isoformat(),
                                          cert_start=cert_start.isoformat(),
                                          cert_end=cert_end.isoformat())


def _demand_holder_key(key) -> None:
    from joserfc.jwk import ECKey

    if not isinstance(key, ECKey):
        raise errors.HOLDER_KEY_INVALID(found=type(key).__name__)
    if key.is_private or key.as_dict(private=False).get("crv") != "P-256":
        raise errors.HOLDER_KEY_INVALID(
            found=("a private key" if key.is_private
                   else f"a {key.as_dict(private=False).get('crv')} key"))
