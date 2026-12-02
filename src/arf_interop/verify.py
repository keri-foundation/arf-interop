"""Verifying an SD-JWT VC from an issuer we did not mint for.

Trust anchors are injected. Using an anchor is this module's job; sourcing one from an EU trusted
list is a different problem with a different shape, and one no Python library currently solves for
the list that matters most — TS 119 612 now carries only QEAA providers, and everything else moved
to a TS 119 602 List of Trusted Entities.

What is checked, precisely, because a verifier that silently skips one is worse than one that has
none — the first invites reliance the second never asks for.

*On the token:* that ``typ`` names an SD-JWT VC at all, before anything else — the EUDI stack
signs status lists, request objects and wallet attestations with one PKI, and without this any of
them replays as a credential.

*On the chain:* every link's signature; that the leaf is entitled to sign a credential rather than
being a CA presented as its own leaf; that each issuer was entitled to certify (BasicConstraints,
and KeyUsage where present); validity windows; ``pathLenConstraint``; and name constraints for
DNS, email and URI names.

*On the issuer:* ``iss`` against the names its certificate asserts — a subjectAltName URI compared
whole, or a subjectAltName dNSName compared to the host of an ``https`` ``iss``. A mismatch always
refuses; a certificate carrying no subjectAltName cannot be checked and reports
``issuer_bound=False``, since requiring it would refuse every credential the EU *preprod* issuer
emits. Their dev issuer does carry one and does bind. A name-constraint form outside that set is **refused**
rather than skipped, since skipping means overriding a limit the CA imposed (@kfjykq3v).

*On revocation:* Token Status List for the credential (@litpri) and CRL for the certificates
(@oaqiekz), each when a caller supplies the fetch, each reported when they do not.

*What could not be checked* is on the verdict as a ``w.`` caveat rather than left to inference,
and ``strict=True`` refuses it instead of reporting (@xj4nfg). Strict refuses every credential the
EU reference issuer emits, which is the measured price of the doctrine rather than a bug in
either.

*Not done:* RFC 5280 policy processing, which is a state machine over policy trees and inhibit
flags that is easy to get subtly wrong and which no certificate in the EU chain would exercise;
and OCSP, because every certificate in that PKI carries an AIA with ``caIssuers`` only and no
responder, so it could be tested against nothing but our own mock. A caller needing either wants a
real path validator — ``pyhanko-certvalidator`` is the maintained Python one, though note it pulls
``oscrypto``, unreleased since 2022.
"""

from __future__ import annotations

import datetime
import hashlib
import json
from base64 import urlsafe_b64decode, urlsafe_b64encode
from urllib.parse import urlsplit
from dataclasses import dataclass

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from joserfc import jws
from joserfc.jwk import ECKey

from . import errors
from . import caveats
from .caveats import Caveat, note
from .certs import x5t_s256
from .registry import demand_admissible, registry

DIGEST_KEY = "_sd"
DIGEST_ALG_KEY = "_sd_alg"
SEPARATOR = "~"

LEEWAY = datetime.timedelta(seconds=30)
"""How far two clocks may disagree before a timestamp becomes a refusal.

Exact comparison is an interop failure wearing the costume of a security control, which is the worst
kind: it looks correct in every test you wrote, because you set both clocks. An issuer whose host is
two seconds fast mints a credential whose ``iat`` is in the future, and a verifier comparing exactly
refuses a perfectly good credential as ``PREMATURE``. RFC 7519 §4.1.4 anticipates this and allows
"some small leeway, usually no more than a few minutes"; ``eudi-lib-jvm-sdjwt-kt`` takes a ``skew``
and defaults key-binding tolerance to five seconds.

Thirty seconds, applied symmetrically to ``nbf``, ``iat`` and ``exp``. Symmetric because the
asymmetry cuts both ways — a future ``iat`` is the issuer's clock and a just-past ``exp`` may be
ours, and neither is a decision about validity.

**A caller minting short-lived credentials should pass ``leeway=timedelta(0)``.** Thirty seconds is
negligible against a 90-day EU credential and is a tenth of the life of a five-minute derivative,
where the whole point of the short window is that it is short.
"""

DEFAULT_DIGEST = "sha-256"
"""What ``_sd_alg`` means when absent, per RFC 9901 §4.1.1."""

DIGESTS = {
    "sha-256": hashlib.sha256,
    "sha-384": hashlib.sha384,
    "sha-512": hashlib.sha512,
    "sha3-256": hashlib.sha3_256,
    "sha3-384": hashlib.sha3_384,
    "sha3-512": hashlib.sha3_512,
}
"""The digest algorithms this verifier recomputes, keyed by their ``_sd_alg`` name.

RFC 9901 §4.1.1 points ``_sd_alg`` at the IANA "Named Information Hash Algorithm" registry rather
than fixing a value, so a verifier that hardcodes sha-256 refuses a conformant credential for being
conformant. These six are what ``eudi-lib-jvm-sdjwt-kt`` implements, and its
``src/test/resources/flat.json`` is a real ``sha3-512`` credential — so this is an interop gap with
a foreign vector behind it rather than a hypothetical.

**Read-side only.** The mint emits sha-256 and nothing else (``mint.DIGEST_ALG``): agility is a
thing you need when reading somebody else's credential and a liability when writing your own, since
every additional algorithm you emit is one more a verifier has to have implemented.

Everything named here is collision-resistant at 128 bits or better. That bound is the security
property the whole construction rests on — a second preimage for a disclosure is a claim
substitution — so the registry is a fixed map rather than a lookup into ``hashlib``, which would
accept ``md5`` and ``sha1`` from an attacker-controlled field.
"""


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

    ``False`` for an issuance-form credential, which legitimately carries no key-binding JWT — the
    EU issues exactly those. Reported rather than omitted because a ``cnf`` claim reaches the
    caller through ``claims``, and a relying party reading one would otherwise assume a holder
    proof was checked.
    """

    chain: tuple[x509.Certificate, ...]
    """The certificates the token carried in ``x5c``, leaf first."""

    anchor: x509.Certificate
    """The trust anchor the chain was validated against: one the caller supplied."""

    typ: str
    """The media type the protected header declared, one of :data:`CREDENTIAL_TYPES`."""

    checks: tuple[str, ...]
    """The checks that ran on this token, named from :data:`CHECKS` and in that order.

    Built from the same calls and return values that decide the verdict, so it cannot list a
    check that did not run (@kzjj3bkv). The conditional ones appear only when they did: the
    thumbprint when the header carries ``x5t#S256``, revocation when a resolver was supplied,
    issuer binding when the leaf names ``iss``, key binding when a KB-JWT was checked.
    """

    caveats: tuple[Caveat, ...]
    """Every check that could not be performed, as ``w.`` codes from ``caveats.py``.

    This is the same information the four booleans above carry, in a form a caller can handle
    without knowing which four exist. Log the set, assert it is empty, or match a prefix — and
    ``strict=True`` refuses rather than reporting. The booleans stay because they read better at a
    call site; a test asserts the two can never disagree.
    """

    issuer_bound: bool
    """Whether ``iss`` was checked against a name the signing certificate asserts.

    ``False`` means the certificate carried no subjectAltName to check against, not that a check
    failed — a mismatch is always a refusal. The six credentials harvested from the EU's preprod
    issuer are all in this position, so this cannot be required by default without rejecting the
    real thing; a PID from their dev issuer binds cleanly, so it is not a permanent state.
    """


def _b64decode(value: str) -> bytes:
    return urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _b64(raw: bytes) -> str:
    return urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def verify_eaa(*, token: str, anchors, now: datetime.datetime,
               status_resolver=None, crl_resolver=None, audience: str | None = None,
               nonce: str | None = None, require_binding: bool = False,
               require_issuer_binding: bool = False, strict: bool = False,
               leeway: datetime.timedelta = LEEWAY) -> Verdict:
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

    ``strict`` refuses anything this verifier could not establish, rather than reporting it on the
    verdict: it implies ``require_binding`` and ``require_issuer_binding``, and turns unchecked
    revocation into a refusal. It is the setting for a deployment that has decided it will not act
    on a caveat, and it will refuse every credential the EU reference issuer emits — which is the
    honest measure of what strictness costs, recorded in ``docs/threat-model.md``.
    """
    require_binding = require_binding or strict
    require_issuer_binding = require_issuer_binding or strict
    if leeway < datetime.timedelta(0):
        raise errors.NEGATIVE_LEEWAY(leeway=leeway)
    _demand_bounded(token)
    issuer_jwt, disclosures, binding = _split(token)
    header = _header(issuer_jwt)
    demand_admissible(header, token="issuer JWT")
    _demand_credential_type(header)
    chain = _chain(header)
    _check_thumbprint(header, chain[0])
    anchor = _check_chain(chain, anchors=anchors, now=now)
    certificates_checked, standing = _check_certificates(
        chain, anchors=anchors, resolver=crl_resolver, now=now, strict=strict)
    payload = _check_signature(issuer_jwt, chain[0])
    _check_times(payload, now=now, leeway=leeway)
    issuer_bound, unbound = _check_issuer(payload, chain[0], required=require_issuer_binding)
    claims = _resolve(payload, disclosures)
    bound, unproven = _check_binding(token, binding, payload, audience=audience, nonce=nonce,
                                     now=now, required=require_binding, leeway=leeway)
    checked, unknown = _check_revocation(claims, anchors=anchors, now=now,
                                         resolver=status_resolver, strict=strict)
    noted = tuple(c for c in (unbound, unproven, unknown, standing) if c is not None)
    ran = {"size-bound", "framing", "typ", "chain", "signature", "time-window",
           "disclosure-digests"}
    ran |= {name for name, did in (("x5t-thumbprint", header.get("x5t#S256") is not None),
                                   ("certificate-revocation", certificates_checked),
                                   ("issuer-binding", issuer_bound),
                                   ("key-binding", bound),
                                   ("status-list", checked)) if did}
    return Verdict(claims=claims, issuer=claims.get("iss"), certificate=chain[0],
                   certificates_checked=certificates_checked,
                   revocation_checked=checked, holder_bound=bound,
                   issuer_bound=issuer_bound, caveats=noted, chain=tuple(chain),
                   anchor=anchor, typ=header["typ"],
                   checks=tuple(name for name in CHECKS if name in ran))


CHECKS = ("size-bound", "framing", "typ", "x5t-thumbprint", "chain", "certificate-revocation",
          "signature", "time-window", "issuer-binding", "disclosure-digests", "key-binding",
          "status-list")
"""Every check :func:`verify_eaa` can run, in the order it runs them.

The same closed vocabulary as bakobo/schema foreign-evidence's ``checks`` enum (@vho4mibp),
held equal by a test, so an evidence record can only name a check this verifier performs.
"""

CREDENTIAL_TYPES = ("dc+sd-jwt", "vc+sd-jwt")
"""``dc+sd-jwt`` is draft-18's media type; ``vc+sd-jwt`` is what issuers predating the rename emit.

Both are accepted on ingest and only the first is minted. Checking at
all is the point: the EUDI stack signs status lists, request objects and wallet attestations with
the same PKI, and without this any of them replays as a credential.
"""


def _demand_credential_type(header: dict) -> None:
    typ = header.get("typ")
    if typ not in CREDENTIAL_TYPES:
        raise errors.WRONG_TOKEN_TYPE(typ=typ, expected=", ".join(CREDENTIAL_TYPES))


def _check_issuer(payload: dict, leaf: x509.Certificate, *,
                  required: bool) -> tuple[bool, Caveat | None]:
    """Bind the ``iss`` claim to a name the signing certificate actually asserts.

    The chain walk proves *a* certificate under a trusted anchor signed this. It says nothing about
    which identity that certificate was issued for, and a national PKI has thousands of end-entity
    certificates under one anchor — so without this, any holder of any of them can claim to be a
    member state's PID provider.

    A certificate carrying no subjectAltName cannot be checked against, which is not a forgery but
    an absence. The EU's preprod signer ``PID DS - 002`` is in that position and its dev signer
    ``PID DS - 03`` is not, so the binding is achievable in that PKI but not universal — requiring
    it by default would still refuse the six credentials this repo was built against. The caller
    asks instead.
    """
    claimed = payload.get("iss")
    names = _names_of(leaf)

    if not names:
        if required:
            raise errors.ISSUER_UNBINDABLE(claimed=claimed)
        return False, note(caveats.ISSUER_UNBOUND, claimed=claimed)

    if not any(_asserts(name, claimed) for name in names):
        raise errors.ISSUER_NOT_CERTIFIED(
            claimed=claimed, names=", ".join(n.value for n in names))
    return True, None


def _asserts(name, claimed) -> bool:
    """Whether one subjectAltName entry vouches for this ``iss``.

    Two forms, because the EU's own PKI uses both and an exact string comparison accepts neither
    reliably. A ``uniformResourceIdentifier`` is compared to ``iss`` whole. A ``dNSName`` is
    compared to the *host* of ``iss``, which is what draft-ietf-oauth-sd-jwt-vc §3.5 specifies and
    what ``eudi-lib-jvm-sdjwt-kt`` documents — a certificate for ``dev.issuer-backend.eudiw.dev``
    is asserting the identity behind ``https://dev.issuer-backend.eudiw.dev``, and a verifier that
    demanded the scheme in the certificate would refuse a genuine credential.

    Only ``https`` is honoured for the DNS form. ``iss`` over plain HTTP would put the binding
    behind a channel anyone can rewrite, and SD-JWT VC requires HTTPS for exactly that reason, so
    accepting it here would launder a downgrade into a verified issuer identity.
    """
    if not isinstance(claimed, str):
        return False
    if isinstance(name, x509.UniformResourceIdentifier):
        return name.value == claimed
    if isinstance(name, x509.DNSName):
        parsed = urlsplit(claimed)
        return parsed.scheme == "https" and bool(parsed.hostname) and (
            parsed.hostname.lower() == name.value.lower())
    return False


def _check_certificates(chain, *, anchors, resolver, now,
                        strict: bool = False) -> tuple[bool, Caveat | None]:
    """Walk the chain against its revocation lists, anchor included.

    The anchor is appended so the last certificate in ``x5c`` has something above it to have its
    own list verified against — without that, the topmost link is the one nobody checks.
    """
    from .crl import demand_not_revoked

    trusted = {a.subject.rfc4514_string(): a for a in anchors}
    top = chain[-1]
    above = trusted.get(top.issuer.rfc4514_string())
    full = [*chain, above] if above is not None and above is not top else list(chain)
    if demand_not_revoked(full, resolver=resolver, now=now):
        return True, None

    reason = ("no crl_resolver was supplied, so no revocation list was fetched"
              if resolver is None else
              "no certificate in the chain names a CRL distribution point to fetch")
    if strict:
        raise errors.CERTIFICATE_STANDING_UNVERIFIABLE(reason=reason)
    return False, note(caveats.CERTIFICATE_STANDING_UNCHECKED, reason=reason)


def _check_revocation(claims: dict, *, anchors, now, resolver,
                      strict: bool = False) -> tuple[bool, Caveat | None]:
    """Consult the status list a credential names, when a caller has given us a way to reach it.

    Returns whether a check happened. A credential with no ``status`` claim is not unchecked so
    much as uncheckable, and reports ``False`` for the same reason: nothing was consulted.
    """
    from .status import Status, read_status_list

    # ``or {}`` is not enough: a claim named ``status`` can carry any JSON value at all, and
    # ``True or {}`` is ``True``. The generative rows found this by disclosing a boolean ``status``.
    reference = _member(_member(claims, "status"), "status_list")
    if resolver is None or not isinstance(reference, dict):
        reason = ("no status_resolver was supplied, so no status list was fetched"
                  if resolver is None else
                  "the credential names no status list, so there is nothing to consult")
        if strict:
            raise errors.REVOCATION_UNVERIFIABLE(reason=reason)
        return False, note(caveats.REVOCATION_UNCHECKED, reason=reason)

    wanted = reference.get("uri")
    found = read_status_list(token=resolver(wanted), anchors=anchors, now=now)
    if found.uri != wanted:
        # The only thing tying the list we received to the list the credential asked for. Without
        # it, anyone who can influence that fetch serves a different, genuinely signed, anchor-
        # valid list whose bit at this index happens to be clear.
        raise errors.STATUS_LIST_MISMATCH(wanted=wanted, found=found.uri)
    standing = found.status(reference.get("idx"))
    if standing is not Status.VALID:
        raise errors.REVOKED(index=reference.get("idx"), status=standing.name)
    return True, None


def _member(node, name: str):
    """``node[name]`` when ``node`` is an object, and ``None`` for anything else.

    Every claim in a resolved payload is attacker-influenced, including the ones with structural
    meaning: ``status`` and ``cnf`` can arrive as a boolean, a string or a list, and the idiomatic
    ``(x.get(k) or {}).get(j)`` reads ``True`` as truthy and then calls ``.get`` on it. Two crashes
    of exactly that shape, found by the generative rows.
    """
    return node.get(name) if isinstance(node, dict) else None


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


def _check_binding(token: str, binding, payload: dict, *, audience, nonce, now,
                   required, leeway: datetime.timedelta = LEEWAY) -> tuple[bool, Caveat | None]:
    """Check the holder's proof of possession, and report whether one was checked.

    Absent is not the same as failed. An issuance-form credential legitimately carries no KB-JWT,
    and refusing those would reject exactly what the EU issues — so a caller that needs binding
    says so, and one that does not gets told what it got.
    """
    from .holder import TYP as KB_TYP, sd_hash

    if required and (audience is None or nonce is None):
        raise errors.BINDING_UNDERSPECIFIED()

    if binding is None:
        if required:
            raise errors.KEY_BINDING_ABSENT()
        return False, note(caveats.HOLDER_UNBOUND)

    confirmed = _member(_member(payload, "cnf"), "jwk")
    if not isinstance(confirmed, dict):
        raise errors.KEY_BINDING_MISMATCH(
            cause="the presentation is bound but the credential names no cnf key")

    header = _header(binding)
    demand_admissible(header, token="key-binding JWT")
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

    claims = _object(checked.payload, errors.KEY_BINDING_MISMATCH,
                     cause="its payload is not a JSON object")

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

    signed_at = claims.get("iat")
    if isinstance(signed_at, bool) or not isinstance(signed_at, int):
        raise errors.KEY_BINDING_MISMATCH(
            cause=f"its iat is {signed_at!r}, which is not a number of seconds")
    if signed_at > int(now.timestamp()) + int(leeway.total_seconds()):
        # A proof dated in the future is not a proof of anything yet. The nonce is what stops a
        # replay, and this stops a holder from banking presentations against a nonce they expect
        # to be given later.
        raise errors.KEY_BINDING_MISMATCH(
            cause=f"it was signed at {datetime.datetime.fromtimestamp(signed_at, datetime.UTC)}, "
                  f"which is after {now}")

    return True, None


def _header(issuer_jwt: str) -> dict:
    """The protected header, which has to be a JSON object and not merely valid JSON.

    ``"M0"`` decodes to the byte ``3``, which ``json.loads`` reads as the integer 3, and every
    reader downstream then calls ``.get`` on an int. The fourth uncoded exception this repo has
    had — found by the generative rows in ``tests/test_properties.py`` — and the same shape as the
    other three: valid at one layer, a type nobody checked at the next.
    """
    try:
        parsed = json.loads(_b64decode(issuer_jwt.split(".")[0]))
    except Exception as failure:
        raise errors.MALFORMED_HEADER(cause=failure) from failure
    if not isinstance(parsed, dict):
        raise errors.MALFORMED_HEADER(
            cause=f"the header decodes to a JSON {type(parsed).__name__}, not an object")
    return parsed


def _chain(header: dict) -> list[x509.Certificate]:
    from base64 import b64decode

    values = header.get("x5c")
    if not values:
        raise errors.NO_CHAIN()
    try:
        # Standard base64 here, not base64url: RFC 7515 section 4.1.6 says so explicitly.
        chain = [x509.load_der_x509_certificate(b64decode(value)) for value in values]
        for cert in chain:
            _materialize(cert)
    except Exception as failure:
        raise errors.MALFORMED_CHAIN(cause=failure) from failure
    return chain


def _materialize(cert: x509.Certificate) -> None:
    """Touch every field the chain walk will read, so a lazy parse failure lands here.

    ``load_der_x509_certificate`` parses lazily: a certificate with a corrupt issuer name loads
    without complaint and raises ``ValueError: error parsing asn1 value`` several checks later,
    from whichever line happened to ask for the field first. That escaped the error contract
    entirely — a caller's ``except BakoboError`` would not catch it, and the traceback pointed at a
    validity check rather than at a malformed certificate.

    Found by the mutation property in ``tests/test_properties.py``, and it is the same
    bound-before-you-trust rule the token size check follows: force the parse at the boundary, so
    everything downstream is reading a certificate that is known to parse.

    ``public_key()`` is deliberately absent. It has its own refusal (``UNUSABLE_PUBLIC_KEY``), which
    says something more specific than "this certificate is malformed", and folding it in here would
    lose that.
    """
    cert.subject.rfc4514_string()
    cert.issuer.rfc4514_string()
    cert.not_valid_before_utc, cert.not_valid_after_utc
    cert.serial_number, cert.signature, cert.tbs_certificate_bytes
    cert.signature_hash_algorithm
    list(cert.extensions)


def _check_thumbprint(header: dict, leaf: x509.Certificate) -> None:
    """``x5t#S256`` is redundant with ``x5c`` right up until they disagree.

    A mismatch means the header was assembled from two different certificates, which is worth
    refusing even though the signature check would catch most ways of getting there.
    """
    stated = header.get("x5t#S256")
    if stated is not None and stated != x5t_s256(leaf):
        raise errors.THUMBPRINT_MISMATCH()


def _check_chain(chain, *, anchors, now: datetime.datetime) -> x509.Certificate:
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

    _demand_signing_certificate(chain[0])

    for depth, (lower, upper) in enumerate(zip(chain, list(chain[1:]) + [None])):
        issuer = upper or trusted.get(lower.issuer.rfc4514_string())
        if issuer is None:
            raise errors.NO_ANCHOR(
                subject=lower.subject.rfc4514_string(), issuer=lower.issuer.rfc4514_string()
            )
        _demand_may_certify(issuer, signed=lower)
        _demand_within_path_length(issuer, below=depth)
        _demand_names_permitted(issuer, signed=lower)
        _check_issued_by(lower, issuer)
    # The last link's issuer is the anchor: the trusted certificate the top of the chain names,
    # which is the chain's own last element when x5c carries the anchor.
    return issuer


def _demand_within_path_length(issuer: x509.Certificate, *, below: int) -> None:
    """Refuse a chain deeper than an authority in it permits.

    ``pathLenConstraint`` counts the intermediate CAs that may appear *below* this certificate,
    not counting the end entity. ``below`` is this issuer's depth in the chain, which is exactly
    that count: at depth 0 the issuer sits directly above the leaf with nothing between them, and
    each step up adds one intermediate.

    The EU CA sets this to 0, meaning end entities and no sub-CAs, so it is a live constraint here
    rather than a theoretical one.
    """
    # No ExtensionNotFound guard: _demand_may_certify runs first and refuses any issuer without
    # BasicConstraints, so by here the extension is present. A second guard would be unreachable
    # code that reads like a real case.
    basic = issuer.extensions.get_extension_for_class(x509.BasicConstraints).value
    if basic.path_length is None:
        return

    intermediates = below
    if intermediates > basic.path_length:
        raise errors.PATH_TOO_LONG(
            subject=issuer.subject.rfc4514_string(),
            allowed=basic.path_length, found=intermediates)


# The name forms this evaluates. Anything else a CA constrains is refused rather than skipped,
# because skipping means overriding a limit the CA imposed (@kfjykq3v).
_SUPPORTED_CONSTRAINTS = (x509.DNSName, x509.RFC822Name, x509.UniformResourceIdentifier)


def _demand_names_permitted(issuer: x509.Certificate, *, signed: x509.Certificate) -> None:
    """Apply the issuer's name constraints to what it signed."""
    try:
        constraints = issuer.extensions.get_extension_for_class(x509.NameConstraints).value
    except x509.ExtensionNotFound:
        return

    for subtree in list(constraints.permitted_subtrees or ()) + \
                   list(constraints.excluded_subtrees or ()):
        if not isinstance(subtree, _SUPPORTED_CONSTRAINTS):
            raise errors.UNSUPPORTED_NAME_CONSTRAINT(
                subject=issuer.subject.rfc4514_string(), form=type(subtree).__name__)

    for name in _names_of(signed):
        for excluded in constraints.excluded_subtrees or ():
            if _within(name, excluded):
                raise errors.NAME_NOT_PERMITTED(
                    name=name.value, subject=issuer.subject.rfc4514_string())

        permitted = [s for s in (constraints.permitted_subtrees or ())
                     if isinstance(s, type(name))]
        if permitted and not any(_within(name, s) for s in permitted):
            raise errors.NAME_NOT_PERMITTED(
                name=name.value, subject=issuer.subject.rfc4514_string())


def _names_of(cert: x509.Certificate):
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []
    return [n for n in san if isinstance(n, _SUPPORTED_CONSTRAINTS)]


def _within(name, subtree) -> bool:
    """Whether a name falls inside a constraint subtree.

    On label boundaries for DNS, per RFC 5280: ``example.test`` covers ``a.example.test`` and
    itself, and does not cover ``evil-example.test``. Substring matching here is the classic way
    a name constraint is defeated.
    """
    if not isinstance(name, type(subtree)):
        return False
    value, limit = name.value.lower(), subtree.value.lower()
    if isinstance(name, x509.DNSName):
        return value == limit or value.endswith("." + limit)
    if isinstance(name, x509.RFC822Name):
        if "@" in limit:
            return value == limit
        host = value.rpartition("@")[2]
        return host == limit or host.endswith("." + limit)
    host = value.partition("://")[2].partition("/")[0].rpartition("@")[2].partition(":")[0]
    return host == limit or host.endswith("." + limit)


def _demand_signing_certificate(leaf: x509.Certificate) -> None:
    """Refuse a certificate that is not entitled to sign a credential.

    A trust anchor handed to us as its own leaf validates itself and passes everything else — it
    really is its own issuer, it really is a CA, and a chain of one has no intermediates. What it
    is not is a signer of attestations, which its own extensions say: the EU leaf carries
    ``ca=False`` and ``keyUsage=digitalSignature``, and its CA carries the opposite of both.
    """
    try:
        basic = leaf.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        basic = None
    if basic is not None and basic.ca:
        raise errors.NOT_A_SIGNING_CERTIFICATE(
            subject=leaf.subject.rfc4514_string(),
            because="a certificate authority, not an end entity")

    try:
        usage = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        return
    if not usage.digital_signature:
        raise errors.NOT_A_SIGNING_CERTIFICATE(
            subject=leaf.subject.rfc4514_string(),
            because="declared for something other than signing")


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


def _public_key(cert: x509.Certificate):
    """The certificate's public key, or a coded refusal if it does not have a usable one.

    ``load_der_x509_certificate`` parses the structure and does not check that the
    SubjectPublicKeyInfo holds a key that can actually be used. A single flipped bit in an EC point
    produces a certificate that loads fine and then raises a bare ``ValueError: Invalid key`` from
    ``cryptography`` the first time anyone asks for the key.

    Found by the mutation property in ``tests/test_properties.py`` — the third uncoded exception
    this repo has had, after a ``TypeError`` on non-integer time claims and a ``RecursionError`` on
    deep nesting. All three broke the same invariant: everything this library refuses, it refuses
    with a code a caller can match on.
    """
    try:
        return cert.public_key()
    except Exception as failure:
        raise errors.UNUSABLE_PUBLIC_KEY(
            subject=cert.subject.rfc4514_string(), cause=failure) from failure


def _check_issued_by(cert: x509.Certificate, issuer: x509.Certificate) -> None:
    key = _public_key(issuer)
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
    pem = _public_key(leaf).public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    try:
        checked = jws.deserialize_compact(
            issuer_jwt.encode("ascii"), ECKey.import_key(pem), registry=registry()
        )
    except Exception as failure:
        raise errors.BAD_SIGNATURE(cause=failure) from failure
    return _object(checked.payload, errors.MALFORMED_HEADER,
                   cause="the signed payload is not a JSON object")


def _object(raw: bytes, code, *, cause: str) -> dict:
    """Parse a signed body and insist it is an object, with a code rather than a stack trace.

    A signature proves who wrote the bytes and nothing about their shape, so this runs after
    verification and is no less necessary for that: an issuer under a trusted anchor can still sign
    the number 3.
    """
    try:
        parsed = json.loads(raw)
    except Exception as failure:
        raise code(cause=f"{cause}: {failure}") from failure
    if not isinstance(parsed, dict):
        raise code(cause=f"{cause} but a JSON {type(parsed).__name__}")
    return parsed


def _seconds(payload: dict, claim: str):
    """A time claim as an integer, refusing anything that is not one.

    ``bool`` is excluded deliberately: it is an ``int`` in Python, so ``exp: true`` would compare
    as 1 and silently mean 1970. Comparing against a string raises instead, and that exception
    escaped as a bare TypeError with no code — breaking the promise that every refusal carries one.
    """
    value = payload.get(claim)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise errors.MALFORMED_TIME(claim=claim, found=repr(value))
    return value


def _check_times(payload: dict, *, now: datetime.datetime,
                 leeway: datetime.timedelta = LEEWAY) -> None:
    """The credential's own window, widened by ``leeway`` at both ends (see ``LEEWAY``)."""
    moment = int(now.timestamp())
    slack = int(leeway.total_seconds())

    start = _seconds(payload, "nbf")
    if start is not None and moment + slack < start:
        raise errors.NOT_YET_VALID(
            start=datetime.datetime.fromtimestamp(start, datetime.UTC), checked=now)

    expiry = _seconds(payload, "exp")
    if expiry is not None and moment - slack >= expiry:
        raise errors.EXPIRED(
            expiry=datetime.datetime.fromtimestamp(expiry, datetime.UTC), checked=now
        )
    issued = _seconds(payload, "iat")
    if issued is not None and moment + slack < issued:
        raise errors.PREMATURE(
            issued=datetime.datetime.fromtimestamp(issued, datetime.UTC), checked=now
        )


ARRAY_ELEMENT_KEY = "..."
"""How RFC 9901 marks a withheld element inside an array: ``{"...": "<digest>"}``."""

MAX_DEPTH = 64
"""How deep a payload may nest.

The size bound limits bytes; this limits shape. 256 KiB of ``[[[[`` is tens of thousands of levels
and ``_walk`` recurses per level, so without this a hostile payload exhausts the stack and the
RecursionError escapes uncaught — outside the error contract entirely. Real credentials nest two
or three deep, so this is nowhere near anything legitimate.
"""

RESERVED_NAMES = (DIGEST_KEY, ARRAY_ELEMENT_KEY)
"""Names a disclosure may never carry — they are structure, not claims (§7.1 step 3(c)(ii)(2))."""


def _resolve(payload: dict, encoded) -> dict:
    """Fold every disclosure into the claims, enforcing RFC 9901 §7.1's rules for a Verifier.

    Reachability is what makes selective disclosure mean anything: the ``~``-separated disclosures
    are not covered by the signature, so anyone can append one, and what stops that being a forgery
    is that every disclosure must be reachable from a digest inside the signed payload. Reachable
    rather than listed at the top — a disclosed value may carry its own ``_sd``, which the EU
    reference issuer does — so resolution walks, and only a leftover at the end is a forgery.

    Four further rules the specification states as MUST, each of which this once got wrong. A
    digest may appear only once anywhere (step 4). A disclosure may be sent only once (§4). A
    disclosure may not be named ``_sd`` or ``...`` (step 3(c)(ii)(2)). And a disclosed claim may
    not collide with one already present at its level (step 3(c)(ii)(3)) — that last is the one
    that matters most, because without it a disclosed ``iss`` quietly replaces the signed one and
    the resolved claims stop agreeing with the signature about who issued the credential.
    """
    stated = payload.get(DIGEST_ALG_KEY, DEFAULT_DIGEST)
    if not isinstance(stated, str) or stated not in DIGESTS:
        raise errors.UNKNOWN_DIGEST(alg=stated, known=", ".join(DIGESTS))
    hasher = DIGESTS[stated]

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
        if len(parsed) == 3 and parsed[1] in RESERVED_NAMES:
            raise errors.RESERVED_DISCLOSURE_NAME(claim=parsed[1])

        # Over the string as received, never over a re-encoding of what it decoded to. Two issuers
        # can serialize one array differently and each hashes what it actually emitted.
        digest = _b64(hasher(value.encode("ascii")).digest())
        if digest in available:
            raise errors.DUPLICATE_DISCLOSURE()
        available[digest] = parsed

    seen, used = set(), set()
    claims = _walk(payload, available, used, seen, depth=0)

    for digest, parsed in available.items():
        if digest not in used:
            name = parsed[1] if len(parsed) == 3 else "(array element)"
            raise errors.UNVOUCHED_DISCLOSURE(claim=name)

    return claims


def _note(digest: str, seen: set) -> None:
    """Record a digest reference, refusing a second sighting anywhere in the structure."""
    if digest in seen:
        raise errors.DUPLICATE_DIGEST(digest=digest)
    seen.add(digest)


def _walk(node, available, used, seen, *, depth):
    """Resolve one node, pulling in whatever its own ``_sd`` and ``...`` markers vouch for."""
    if depth > MAX_DEPTH:
        raise errors.TOO_DEEP(limit=MAX_DEPTH)

    if isinstance(node, dict):
        resolved = {}
        for key, value in node.items():
            if key in (DIGEST_KEY, DIGEST_ALG_KEY):
                continue
            resolved[key] = _walk(value, available, used, seen, depth=depth + 1)

        listed = node.get(DIGEST_KEY)
        if listed is not None and (
                not isinstance(listed, list)
                or any(not isinstance(d, str) for d in listed)):
            raise errors.MALFORMED_DIGEST_LIST(found=repr(listed)[:80])

        for digest in listed or ():
            _note(digest, seen)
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
            if name in resolved:
                raise errors.CLAIM_COLLISION(claim=name)
            resolved[name] = _walk(value, available, used, seen, depth=depth + 1)
        return resolved

    if isinstance(node, list):
        out = []
        for item in node:
            if isinstance(item, dict) and ARRAY_ELEMENT_KEY in item:
                if set(item) != {ARRAY_ELEMENT_KEY}:
                    # A placeholder carries the marker and nothing else. Walked as ordinary data,
                    # the raw digest reaches the caller dressed as a claim.
                    raise errors.MALFORMED_ARRAY_MARKER()
                digest = item[ARRAY_ELEMENT_KEY]
                _note(digest, seen)
                parsed = available.get(digest)
                if parsed is None:
                    continue  # withheld element
                if len(parsed) != 2:
                    raise errors.MALFORMED_DISCLOSURE(
                        cause="an array digest resolved to an object disclosure"
                    )
                used.add(digest)
                out.append(_walk(parsed[1], available, used, seen, depth=depth + 1))
            else:
                out.append(_walk(item, available, used, seen, depth=depth + 1))
        return out

    return node
