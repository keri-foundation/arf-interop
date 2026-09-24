"""A foreign credential in, an evidence ACDC out (plan M9, `this.i` @kzjj3bkv).

The credential is verified by its own rules with :func:`verify_eaa`, against anchors the caller
chose, and only then does the reissuer issue a bakobo/schema ``foreign-evidence`` ACDC to the
presenter. The record names the format, the type, the issuer, every certificate in the chain and
the anchor it ended in, every check in the vocabulary with its outcome (an unperformed check
carrying the caveat that explains it), and when. It carries no
claim value from the foreign credential and no digest of it (bakobo/schema @vho4mibp).

Fail closed: the verifier's refusal propagates, so a credential that does not verify yields no
record at all rather than a record saying it failed.
"""

from __future__ import annotations

import datetime
import hashlib

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import caveats, errors
from .verify import CHECKS, verify_eaa

FOREIGN_EVIDENCE_RULES = "ELGhB_hackGxbEGXJFS5joB4w1FsBHCxvYsF14cOltoL"
"""The SAID of foreign-evidence's rules document, carried compacted: the language lives in
bakobo/schema and every record points at it."""


async def record_foreign_evidence(*, token: str, anchors, now: datetime.datetime, registry,
                                  schema: str, issuee: str, crl_resolver=None,
                                  status_resolver=None, audience: str | None = None,
                                  nonce: str | None = None,
                                  rules: str = FOREIGN_EVIDENCE_RULES):
    """Verify ``token`` by its own rules, then issue the evidence ACDC into ``registry``.

    ``anchors`` are the foreign issuer's trust anchors, which the caller chooses: for the EU
    reference issuer, the Commission's published test CA. ``crl_resolver`` and
    ``status_resolver`` are passed through, and whether they were used shows up in the record as
    checks or as caveats.

    ``audience`` and ``nonce`` are what the reissuer chose for this presentation, and are passed
    to the verifier. A presentation carrying a key-binding JWT is refused unless both are given,
    because without them a KB-JWT made for another relying party or an earlier transaction would
    be recorded as a fresh proof of possession (Copilot on #7).
    """
    if now.tzinfo is None:
        raise errors.NAIVE_TIME(field="now")
    verdict = verify_eaa(token=token, anchors=anchors, now=now, crl_resolver=crl_resolver,
                         status_resolver=status_resolver, audience=audience, nonce=nonce)
    if verdict.holder_bound and (audience is None or nonce is None):
        raise errors.BINDING_UNDERSPECIFIED()
    vct = verdict.claims.get("vct")
    if not (isinstance(vct, str) and vct):
        raise errors.NO_CREDENTIAL_TYPE(found=repr(vct))
    # Present means named: an empty, null or non-string iss is refused, not recorded as absent.
    if "iss" in verdict.claims and not (isinstance(verdict.issuer, str) and verdict.issuer):
        raise errors.ISSUER_MALFORMED(found=repr(verdict.claims["iss"]))

    attributes = {
        "dt": now.isoformat(),
        "format": verdict.typ,
        "credentialType": vct,
        "issuerChain": [_named(cert) for cert in verdict.chain],
        "trustAnchor": _named(verdict.anchor),
        "checks": _outcomes(verdict),
        "verifiedAt": now.isoformat(),
    }
    if "iss" in verdict.claims:
        attributes["foreignIssuer"] = verdict.issuer
    return await registry.issue(schema=schema, attributes=attributes, issuee=issuee, rules=rules)


CHECK_FOR_CAVEAT = {
    caveats.CERTIFICATE_STANDING_UNCHECKED.code: "certificate-revocation",
    caveats.ISSUER_UNBOUND.code: "issuer-binding",
    caveats.HOLDER_UNBOUND.code: "key-binding",
    caveats.REVOCATION_UNCHECKED.code: "status-list",
}
"""Each warning the verifier can emit, and the one check it explains. foreign-evidence pins the
same pairs, so a record's caveat always sits on the check it belongs to (@vho4mibp)."""


def _outcomes(verdict) -> list[dict]:
    """Every check in the vocabulary, in order, with its outcome.

    passed when it ran; not-performed with its caveat when the verifier skipped it and said why;
    not-applicable when there was nothing to check, which only an absent x5t#S256 produces. There
    is no failed: a failed check refused the credential before this runs.
    """
    skipped = {CHECK_FOR_CAVEAT[caveat.code]: caveat.code for caveat in verdict.caveats}
    outcomes = []
    for name in CHECKS:
        if name in verdict.checks:
            outcomes.append({"name": name, "outcome": "passed"})
        elif name in skipped:
            outcomes.append({"name": name, "outcome": "not-performed", "caveat": skipped[name]})
        else:
            outcomes.append({"name": name, "outcome": "not-applicable"})
    return outcomes


def _named(cert: x509.Certificate) -> dict:
    der = cert.public_bytes(serialization.Encoding.DER)
    return {"subject": cert.subject.rfc4514_string(), "sha256": hashlib.sha256(der).hexdigest()}

