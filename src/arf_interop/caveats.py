"""What a verdict could not establish, said out loud rather than left to inference (`this.i` @xj4nfg).

Three of this verifier's checks cannot be performed against the credentials the European Commission
actually issues. The preprod issuer's certificates carry no subjectAltName, so ``iss`` has nothing
to bind against there; its issuance-form credentials carry no key-binding JWT, so nobody has proved
possession; and
revocation is a fetch we deliberately do not make. Refusing on any of those would refuse the real
thing, so the verifier reports instead — and ``docs/threat-model.md`` rests on the claim that
nothing is ever *silently* tolerated.

Until now that claim was carried by four booleans on the ``Verdict``. A caller who read only
"``verify_eaa`` returned without raising" got a materially weaker guarantee than one who read the
verdict, and nothing told them so. A caveat is the same fact in a form a caller can handle without
knowing which four fields exist this month: log the set, assert it is empty, gate on a prefix.

**These are ``w.`` codes, and that is the standard's own reading rather than a convenience.**
``dev/standards/error-codes.md`` defines a warning as a condition whose "consequences are not
obvious to us; evaluating them needs judgment from a human or another system" — which is exactly a
check we could not run. Whether an unbound ``iss`` matters depends on how many end-entity
certificates share the caller's anchor and what they are willing to lose, and this library is in no
position to know either. They are ``.f`` because retrying changes nothing: a certificate with no
SAN will not grow one.

The paired refusal for each is named in its ``hint``, so a caller reading a caveat learns what to
pass to make it a refusal instead.
"""

from __future__ import annotations

from dataclasses import dataclass

from bakobo.errors import ErrorCode

ISSUER_UNBOUND = ErrorCode(
    "w.proof.identity.unbindable.f",
    "Nothing tied that issuer name to the certificate that signed it.",
    detail="The credential claims iss {claimed}, and its signing certificate asserts no "
           "subjectAltName to check that against.",
    args=("claimed",),
    hint="The chain proves some certificate under a trusted anchor signed this, not which one. "
         "The EU's preprod signer is in this position and its dev signer is not, so this is worth "
         "checking rather than assuming. Pass require_issuer_binding=True to make it "
         "ISSUER_UNBINDABLE instead.",
)

HOLDER_UNBOUND = ErrorCode(
    "w.proof.binding.absent.f",
    "Nobody proved possession of the key this credential is bound to.",
    detail="The credential names a cnf key and carries no key-binding JWT, so the holder is "
           "whoever is holding it.",
    args=(),
    hint="This is the form a credential is issued in, and the EU issues exactly these. Pass "
         "require_binding=True with an audience and a nonce to make it KEY_BINDING_ABSENT.",
)

REVOCATION_UNCHECKED = ErrorCode(
    "w.proof.revocation.unchecked.f",
    "Nobody asked whether that credential has been revoked.",
    detail="{reason}",
    args=("reason",),
    hint="The fetch is the caller's because it is a disclosure: asking an issuer about a "
         "credential tells them it was just presented. Pass status_resolver to make it, or "
         "strict=True to refuse a credential whose standing is unknown.",
)

CERTIFICATE_STANDING_UNCHECKED = ErrorCode(
    "w.proof.certificate.revocation.unchecked.f",
    "Nobody asked whether those certificates have been revoked.",
    detail="{reason}",
    args=("reason",),
    hint="A compromised signer is revoked years before its notAfter, so validity windows do not "
         "answer this. Pass crl_resolver to make the fetch, or strict=True to refuse.",
)


@dataclass(frozen=True)
class Caveat:
    """One check that could not be performed, rendered for a caller to log or match on."""

    code: str
    title: str
    detail: str
    hint: str

    def __str__(self) -> str:
        return f"{self.code}: {self.detail or self.title}"


def note(code: ErrorCode, **args) -> Caveat:
    """Render a caveat from a registry entry, the way raising renders an error.

    Deliberately parallel to how errors are minted, so a caveat and a refusal carry the same fields
    and a caller can format both with one function.
    """
    detail = code.detail.format(**args) if code.detail and args else (code.detail or "")
    return Caveat(code=code.code, title=code.title, detail=detail, hint=code.hint)
