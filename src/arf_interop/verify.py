"""Verifying an SD-JWT VC from an issuer we did not mint for.

Trust anchors are injected. Using an anchor is this module's job; sourcing one from an EU trusted
list is a different problem with a different shape, and one no Python library currently solves for
the list that matters most — TS 119 612 now carries only QEAA providers, and everything else moved
to a TS 119 602 List of Trusted Entities (`bakobo/interop` tick 4c56).

Two revocation questions, both answered when a caller supplies the fetch and both reported when it
does not: **Token Status List** for the credential (`this.i` @litpri) and **CRL** for the
certificates that signed it (@oaqiekz). What is still absent is OCSP, which these certificates do
not offer, and full path validation — name constraints, path length, policy processing. Named here
rather than left to be discovered, because a verifier that silently skips a check is worse than one
that has none: the first invites reliance the second never asks for.
"""

from __future__ import annotations

import datetime
import hashlib
import json
from base64 import urlsafe_b64decode, urlsafe_b64encode
from dataclasses import dataclass

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from joserfc import jws
from joserfc.jwk import ECKey

from . import errors
from .certs import x5t_s256
from .registry import registry

DIGEST_KEY = "_sd"
DIGEST_ALG_KEY = "_sd_alg"
SEPARATOR = "~"


MAX_TOKEN_BYTES = 262144
"""The door. Nothing crosses this boundary unbounded.

A presentation arrives from a stranger, so its size is the first thing checked -- size, then
shape, then meaning, each only trustworthy if the one before it ran. The bound is a flood guard
rather than an opinion about credential length: it sits far above any real attestation, including
one carrying a long chain, and exists so a hostile input cannot make us allocate without limit.
"""


@dataclass(frozen=True)
class Verdict:
    """What the token said, once everything that could refuse it has declined to."""

    claims: dict
    """The payload with disclosures resolved into it and the bookkeeping removed."""

    issuer: str | None
    certificate: x509.Certificate
    """The leaf that signed it, for a caller that needs to read or record what it trusted."""

    certificates_checked: bool
    """Whether any certificate in the chain had its revocation list consulted.

    ``False`` means nobody looked, for the same reason and with the same caveat as
    ``revocation_checked``: a caller who declined the fetch and one who forgot look identical here.
    """

    revocation_checked: bool
    """Whether a status list was consulted.

    ``False`` means nobody looked, not that the credential is good. Reported rather than omitted
    because a caller who forgot the resolver and one who deliberately declined to make the fetch
    look identical from here, and only one of them should be surprised.
    """

    holder_bound: bool
    """Whether a holder proved possession of the key in ``cnf``.

    Always ``False`` today, because key binding is not implemented. It is reported rather than
    omitted precisely because a ``cnf`` claim reaches the caller through ``claims``: a relying
    party reading one could otherwise assume a holder proof was checked, and nothing checked it.
    """


def _b64decode(value: str) -> bytes:
    return urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _b64(raw: bytes) -> str:
    return urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def verify_eaa(*, token: str, anchors, now: datetime.datetime,
               status_resolver=None, crl_resolver=None, audience: str | None = None,
               nonce: str | None = None, require_binding: bool = False) -> Verdict:
    """Check an SD-JWT VC end to end and return what it says.

    ``anchors`` are the certificates a caller has decided to trust. ``now`` is passed rather than
    read from the clock so a caller can verify against the moment a transaction happened, and so
    these checks are testable without waiting.

    ``audience`` and ``nonce`` are what this relying party chose for this exchange. Supply them
    and any key-binding JWT is checked against them; a presentation captured elsewhere, or replayed
    from yesterday, fails here. ``require_binding`` turns a missing KB-JWT into a refusal, which a
    caller wants whenever it solicited the presentation itself.

    ``crl_resolver`` turns a CRL distribution point into the bytes of that list, and answers the
    one question a validity window cannot: whether a certificate has been revoked since it was
    issued.

    ``status_resolver`` turns a status-list URI into the bytes of that list. Supply one and a
    credential carrying a ``status`` claim gets its revocation checked; omit it and the verdict
    says revocation went unchecked. The fetch is the caller's because it is a disclosure: asking
    an issuer about a credential tells them it was just presented (@litpri).
    """
    _demand_bounded(token)
    issuer_jwt, disclosures, binding = _split(token)
    header = _header(issuer_jwt)
    chain = _chain(header)
    _check_thumbprint(header, chain[0])
    _check_chain(chain, anchors=anchors, now=now)
    certificates_checked = _check_certificates(chain, anchors=anchors, resolver=crl_resolver,
                                               now=now)
    payload = _check_signature(issuer_jwt, chain[0])
    _check_times(payload, now=now)
    claims = _resolve(payload, disclosures)
    bound = _check_binding(token, binding, payload, audience=audience, nonce=nonce,
                           now=now, required=require_binding)
    checked = _check_revocation(claims, anchors=anchors, now=now, resolver=status_resolver)
    return Verdict(claims=claims, issuer=claims.get("iss"), certificate=chain[0],
                   certificates_checked=certificates_checked,
                   revocation_checked=checked, holder_bound=bound)


def _check_certificates(chain, *, anchors, resolver, now) -> bool:
    """Walk the chain against its revocation lists, anchor included.

    The anchor is appended so the last certificate in ``x5c`` has something above it to have its
    own list verified against — without that, the topmost link is the one nobody checks.
    """
    from .crl import demand_not_revoked

    trusted = {a.subject.rfc4514_string(): a for a in anchors}
    top = chain[-1]
    above = trusted.get(top.issuer.rfc4514_string())
    full = [*chain, above] if above is not None and above is not top else list(chain)
    return demand_not_revoked(full, resolver=resolver, now=now)


def _check_revocation(claims: dict, *, anchors, now, resolver) -> bool:
    """Consult the status list a credential names, when a caller has given us a way to reach it.

    Returns whether a check happened. A credential with no ``status`` claim is not unchecked so
    much as uncheckable, and reports ``False`` for the same reason: nothing was consulted.
    """
    from .status import Status, read_status_list

    reference = (claims.get("status") or {}).get("status_list")
    if resolver is None or not isinstance(reference, dict):
        return False

    found = read_status_list(token=resolver(reference.get("uri")), anchors=anchors, now=now)
    standing = found.status(reference.get("idx"))
    if standing is not Status.VALID:
        raise errors.REVOKED(index=reference.get("idx"), status=standing.name)
    return True


def _demand_bounded(token: str) -> None:
    size = len(token.encode("utf-8"))
    if size > MAX_TOKEN_BYTES:
        raise errors.OVERSIZE_TOKEN(size=size, bound=MAX_TOKEN_BYTES)


def _split(token: str):
    """Issuer JWT, disclosures, and the key-binding JWT if there is one.

    A trailing empty part means no key binding; anything else there is a KB-JWT. Both are legal:
    the EU issues credentials in the first form and expects presentations in the second.
    """
    parts = token.split(SEPARATOR)
    if len(parts) < 2:
        raise errors.MALFORMED_FRAMING()
    binding = parts[-1] or None
    return parts[0], parts[1:-1], binding


def _check_binding(token: str, binding, payload: dict, *, audience, nonce, now, required) -> bool:
    """Check the holder's proof of possession, and report whether one was checked.

    Absent is not the same as failed. An issuance-form credential legitimately carries no KB-JWT,
    and refusing those would reject exactly what the EU issues — so a caller that needs binding
    says so, and one that does not gets told what it got.
    """
    from .holder import TYP as KB_TYP, sd_hash

    if binding is None:
        if required:
            raise errors.KEY_BINDING_ABSENT()
        return False

    confirmed = (payload.get("cnf") or {}).get("jwk")
    if not confirmed:
        raise errors.KEY_BINDING_MISMATCH(
            cause="the presentation is bound but the credential names no cnf key")

    header = _header(binding)
    if header.get("typ") != KB_TYP:
        raise errors.KEY_BINDING_MISMATCH(
            cause=f"the trailing element declares typ {header.get('typ')!r}, not {KB_TYP!r}")

    from joserfc.jwk import ECKey
    try:
        checked = jws.deserialize_compact(binding.encode("ascii"), ECKey.import_key(confirmed),
                                          registry=registry())
    except Exception as failure:
        raise errors.KEY_BINDING_MISMATCH(
            cause=f"it does not verify under the cnf key: {failure}") from failure

    claims = json.loads(checked.payload)

    presented = token.rsplit(SEPARATOR, 1)[0] + SEPARATOR
    if claims.get("sd_hash") != sd_hash(presented):
        raise errors.KEY_BINDING_MISMATCH(
            cause="sd_hash does not cover this presentation, so its disclosures were changed "
                  "after the holder signed for them")

    if audience is not None and claims.get("aud") != audience:
        raise errors.KEY_BINDING_MISMATCH(
            cause=f"it was bound to audience {claims.get('aud')!r}, not {audience!r}")

    if nonce is not None and claims.get("nonce") != nonce:
        raise errors.KEY_BINDING_MISMATCH(
            cause="it quotes a nonce this relying party did not choose")

    return True


def _header(issuer_jwt: str) -> dict:
    try:
        return json.loads(_b64decode(issuer_jwt.split(".")[0]))
    except Exception as failure:
        raise errors.MALFORMED_HEADER(cause=failure) from failure


def _chain(header: dict) -> list[x509.Certificate]:
    from base64 import b64decode

    values = header.get("x5c")
    if not values:
        raise errors.NO_CHAIN()
    try:
        # Standard base64 here, not base64url: RFC 7515 section 4.1.6 says so explicitly.
        return [x509.load_der_x509_certificate(b64decode(value)) for value in values]
    except Exception as failure:
        raise errors.MALFORMED_CHAIN(cause=failure) from failure


def _check_thumbprint(header: dict, leaf: x509.Certificate) -> None:
    """``x5t#S256`` is redundant with ``x5c`` right up until they disagree.

    A mismatch means the header was assembled from two different certificates, which is worth
    refusing even though the signature check would catch most ways of getting there.
    """
    stated = header.get("x5t#S256")
    if stated is not None and stated != x5t_s256(leaf):
        raise errors.THUMBPRINT_MISMATCH()


def _check_chain(chain, *, anchors, now: datetime.datetime) -> None:
    """Walk the chain to a trusted anchor, checking each link and each validity window.

    Checks that each certificate was signed by the next, that whoever did the signing was entitled
    to (``_demand_may_certify``), that the top is one a caller trusts, and that none has lapsed.

    Still not a full path validator: no revocation, no name constraints, no path-length arithmetic,
    no policy processing. The 2026-08-28 review found that the entitlement check being absent was
    not a missing nicety but a total issuer-impersonation hole, which is why it is now here and why
    the remaining gaps are listed rather than summarized. A caller needing them wants
    pyhanko-certvalidator behind the same interface.
    """
    for cert in chain:
        if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
            raise errors.LAPSED_CERTIFICATE(
                subject=cert.subject.rfc4514_string(), start=cert.not_valid_before_utc,
                end=cert.not_valid_after_utc, checked=now,
            )

    trusted = {}
    for anchor in anchors:
        name = anchor.subject.rfc4514_string()
        if name in trusted and trusted[name] != anchor:
            raise errors.AMBIGUOUS_ANCHOR(subject=name)
        trusted[name] = anchor

    for lower, upper in zip(chain, list(chain[1:]) + [None]):
        issuer = upper or trusted.get(lower.issuer.rfc4514_string())
        if issuer is None:
            raise errors.NO_ANCHOR(
                subject=lower.subject.rfc4514_string(), issuer=lower.issuer.rfc4514_string()
            )
        _demand_may_certify(issuer, signed=lower)
        _check_issued_by(lower, issuer)


def _demand_may_certify(issuer: x509.Certificate, *, signed: x509.Certificate) -> None:
    """Refuse an issuer that was never entitled to certify anything.

    Checking each link's signature is necessary and nowhere near sufficient. Any end-entity
    certificate under a trusted anchor -- a relying party's own, say -- can sign a new certificate
    naming its subject whatever it likes, and every link in the resulting chain verifies because
    every link really was signed by the one above it. BasicConstraints is what separates "signed
    this" from "was allowed to sign this", and reading it is the whole defence.

    ``keyUsage`` is checked too where present. It is optional in X.509, so its absence is not a
    refusal; ``keyCertSign`` being absent when the extension *is* present is.
    """
    try:
        basic = issuer.extensions.get_extension_for_class(x509.BasicConstraints).value
        is_ca = basic.ca
    except x509.ExtensionNotFound:
        # No BasicConstraints means no assertion of CA-ness, and an unasserted CA is not one.
        is_ca = False

    if not is_ca:
        raise errors.NOT_A_CA(
            subject=issuer.subject.rfc4514_string(), signed=signed.subject.rfc4514_string()
        )

    try:
        usage = issuer.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        return
    if not usage.key_cert_sign:
        raise errors.NOT_A_CA(
            subject=issuer.subject.rfc4514_string(), signed=signed.subject.rfc4514_string()
        )


def _check_issued_by(cert: x509.Certificate, issuer: x509.Certificate) -> None:
    key = issuer.public_key()
    try:
        if isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(cert.signature, cert.tbs_certificate_bytes,
                       ec.ECDSA(cert.signature_hash_algorithm))
        elif isinstance(key, rsa.RSAPublicKey):
            key.verify(cert.signature, cert.tbs_certificate_bytes,
                       padding.PKCS1v15(), cert.signature_hash_algorithm)
        else:
            # Ed25519 and friends take no hash argument.
            key.verify(cert.signature, cert.tbs_certificate_bytes)
    except InvalidSignature as failure:
        raise errors.BROKEN_CHAIN(
            subject=cert.subject.rfc4514_string(), issuer=issuer.subject.rfc4514_string()
        ) from failure


def _check_signature(issuer_jwt: str, leaf: x509.Certificate) -> dict:
    pem = leaf.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    try:
        checked = jws.deserialize_compact(
            issuer_jwt.encode("ascii"), ECKey.import_key(pem), registry=registry()
        )
    except Exception as failure:
        raise errors.BAD_SIGNATURE(cause=failure) from failure
    return json.loads(checked.payload)


def _check_times(payload: dict, *, now: datetime.datetime) -> None:
    moment = int(now.timestamp())
    expiry = payload.get("exp")
    if expiry is not None and moment >= expiry:
        raise errors.EXPIRED(
            expiry=datetime.datetime.fromtimestamp(expiry, datetime.UTC), checked=now
        )
    issued = payload.get("iat")
    if issued is not None and moment < issued:
        raise errors.PREMATURE(
            issued=datetime.datetime.fromtimestamp(issued, datetime.UTC), checked=now
        )


ARRAY_ELEMENT_KEY = "..."
"""How RFC 9901 marks a withheld element inside an array: ``{"...": "<digest>"}``."""


def _resolve(payload: dict, encoded) -> dict:
    """Fold every disclosure into the claims, refusing any that no digest vouches for.

    This is what makes selective disclosure mean anything. The ``~``-separated disclosures are not
    covered by the signature, so anyone can append one; what stops that being a forgery is that
    every disclosure has to be reachable from a digest inside the signed payload.

    *Reachable*, not *listed at the top*. A disclosed value may itself carry an ``_sd`` array, and
    the disclosures it vouches for are legitimate even though the outer payload never names them —
    RFC 9901 calls these recursive disclosures, and the EU reference issuer emits them. Resolution
    therefore walks: each disclosure that is consumed can bring more into scope, and only when the
    walk finishes is a leftover disclosure a forgery.

    Arrays get the same treatment through their own marker, ``{"...": digest}``, whose disclosure
    is a two-element ``[salt, value]`` rather than three.
    """
    stated = payload.get(DIGEST_ALG_KEY, "sha-256")
    if stated != "sha-256":
        raise errors.UNKNOWN_DIGEST(alg=stated)

    available = {}
    for value in encoded:
        try:
            parsed = json.loads(_b64decode(value))
        except Exception as failure:
            raise errors.MALFORMED_DISCLOSURE(cause=failure) from failure
        if not isinstance(parsed, list) or len(parsed) not in (2, 3):
            raise errors.MALFORMED_DISCLOSURE(
                cause=f"expected a 2- or 3-element array, got {type(parsed).__name__} "
                      f"of length {len(parsed) if isinstance(parsed, list) else 'n/a'}"
            )
        # Over the string as received, never over a re-encoding of what it decoded to. Two issuers
        # can serialize one array differently and each hashes what it actually emitted, so
        # rebuilding the JSON here would reject every disclosure from an issuer whose separators
        # differ from ours.
        available[_b64(hashlib.sha256(value.encode("ascii")).digest())] = parsed

    used = set()
    claims = _walk(payload, available, used)

    for digest, parsed in available.items():
        if digest not in used:
            name = parsed[1] if len(parsed) == 3 else "(array element)"
            raise errors.UNVOUCHED_DISCLOSURE(claim=name)

    return claims


def _walk(node, available, used):
    """Resolve one node, pulling in whatever its own ``_sd`` and ``...`` markers vouch for."""
    if isinstance(node, dict):
        resolved = {}
        for key, value in node.items():
            if key in (DIGEST_KEY, DIGEST_ALG_KEY):
                continue
            resolved[key] = _walk(value, available, used)

        for digest in node.get(DIGEST_KEY) or ():
            parsed = available.get(digest)
            if parsed is None:
                # A digest with no disclosure is the ordinary case: that claim was withheld.
                continue
            if len(parsed) != 3:
                raise errors.MALFORMED_DISCLOSURE(
                    cause="an object digest resolved to an array-element disclosure"
                )
            used.add(digest)
            _, name, value = parsed
            resolved[name] = _walk(value, available, used)
        return resolved

    if isinstance(node, list):
        out = []
        for item in node:
            if isinstance(item, dict) and set(item) == {ARRAY_ELEMENT_KEY}:
                parsed = available.get(item[ARRAY_ELEMENT_KEY])
                if parsed is None:
                    continue  # withheld element
                if len(parsed) != 2:
                    raise errors.MALFORMED_DISCLOSURE(
                        cause="an array digest resolved to an object disclosure"
                    )
                used.add(item[ARRAY_ELEMENT_KEY])
                out.append(_walk(parsed[1], available, used))
            else:
                out.append(_walk(item, available, used))
        return out

    return node
