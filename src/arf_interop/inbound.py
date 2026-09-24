"""A foreign credential in, an evidence ACDC out (plan M9, `this.i` @kzjj3bkv).

The credential is verified by its own rules with :func:`verify_eaa`, against anchors the caller
chose, and only then does the reissuer issue a bakobo/schema ``foreign-evidence`` ACDC to the
presenter. The record names the format, the type, the issuer, every certificate in the chain and
the anchor it ended in, every check in the vocabulary with its outcome, the caveats, and when. It carries no
claim value from the foreign credential and no digest of it (bakobo/schema @vho4mibp).

Fail closed: the verifier's refusal propagates, so a credential that does not verify yields no
record at all rather than a record saying it failed.
"""

from __future__ import annotations

import datetime
import hashlib

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import errors
from .verify import CHECKS, verify_eaa

FOREIGN_EVIDENCE_RULES = "ELGhB_hackGxbEGXJFS5joB4w1FsBHCxvYsF14cOltoL"
"""The SAID of foreign-evidence's rules document, carried compacted: the language lives in
bakobo/schema and every record points at it."""


async def record_foreign_evidence(*, token: str, anchors, now: datetime.datetime, registry,
                                  schema: str, issuee: str, crl_resolver=None,
                                  status_resolver=None, rules: str = FOREIGN_EVIDENCE_RULES):
    """Verify ``token`` by its own rules, then issue the evidence ACDC into ``registry``.

    ``anchors`` are the foreign issuer's trust anchors, which the caller chooses: for the EU
    reference issuer, the Commission's published test CA. ``crl_resolver`` and
    ``status_resolver`` are passed through, and whether they were used shows up in the record as
    checks or as caveats.
    """
    if now.tzinfo is None:
        raise errors.NAIVE_TIME(field="now")
    verdict = verify_eaa(token=token, anchors=anchors, now=now, crl_resolver=crl_resolver,
                         status_resolver=status_resolver)

    attributes = {
        "dt": now.isoformat(),
        "format": verdict.typ,
        "credentialType": verdict.claims["vct"],
        "issuerChain": [_named(cert) for cert in verdict.chain],
        "trustAnchor": _named(verdict.anchor),
        # Every check in the vocabulary, in order, with its outcome. There is no "failed": a
        # failed check refused the credential above, so it never reaches a record (@vho4mibp).
        "checks": [{"name": name, "outcome": "passed" if name in verdict.checks
                    else "not-performed"} for name in CHECKS],
        "caveats": [caveat.code for caveat in verdict.caveats],
        "verifiedAt": now.isoformat(),
    }
    if verdict.issuer:
        attributes["foreignIssuer"] = verdict.issuer
    return await registry.issue(schema=schema, attributes=attributes, issuee=issuee, rules=rules)


def _named(cert: x509.Certificate) -> dict:
    der = cert.public_bytes(serialization.Encoding.DER)
    return {"subject": cert.subject.rfc4514_string(), "sha256": hashlib.sha256(der).hexdigest()}

