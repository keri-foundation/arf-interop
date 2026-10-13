"""A SEDI Core in, a short-lived SD-JWT VC out (`this.i` @ozm3bqrv).

The proxy reissuer verifies Guy's Core KERI-natively, walking its ``utahAgent`` edge to the Utah
agent credential presented beside it, and only then signs a derivative under the X.509 leaf that
certifies its own KEL-governed key. What a European verifier learns is that the reissuer vouches for
these claims, having verified a Core of the named schema under the named policy (R5). Which Core it
was is left out, since a SAID no verifier can resolve is only a key to join derivatives on
(@03qrl9vj).
"""

from __future__ import annotations

import datetime
import re
from dataclasses import dataclass

from cryptography import x509
from keri.core import serdering

from . import errors
from .eaa import mint_eaa
from .governance import check_governance
from .keri_signer import KeriSigner
from .pipeline import RECENCY, _salt, strip_genus
from .disclosures import Disclosure

CORE_SCHEMAS = {
    "EN0JtdzBmFuTUzyJG9CXZhtdu-bW0V6L95bsVBzi-cY-": "keripy 927c0cb8",
}
"""Sam Smith's Core at keripy 927c0cb8, the last re-pin planned before the Summit's freeze, which
bakobo/schema carries byte for byte (@o4nwae2b, @qw57juu5, @6ecn200l).
Bakobo's 0.2.0 amendment and Sam's earlier 0.1.0 are superseded, and the State issues neither."""

CORE_CLAIMS = {
    "givenName": "given_name",
    "middleName": "middle_name",
    "familyName": "family_name",
    "nameSuffix": "name_suffix",
    "birthDate": "birthdate",
    "facialImageProof": "facial_image_proof",
    "legalPresenceStatus": "legal_presence_status",
    "issuedDate": "issuance_date",
    "expirationDate": "expiry_date",
}
"""Core's field names to wire names. The names other than name_suffix follow OpenID Connect, which the EU PID
rulebook's SD-JWT encoding also uses; issuance and expiry take the PID rulebook's names for a
credential's administrative dates. A closed map, for the reason ``disclosures.CLAIM_NAMES`` is one."""

ENVELOPE = frozenset({"d", "u", "i", "rd", "primary"})
"""Attribute-section fields that are structure: the section's SAID and nonce, the issuee (the
SMAID, correlating by design and never disclosed), the issuee's presentation registry, and Sam's
primary flag, which says which copy this is rather than anything about the person (@o4nwae2b)."""

VCT = "https://trust.bakobo.com/demo/vct/sedi-core-derived"
EVIDENCE_TYPE = "keri-acdc-verification"


BINDKEY_SCHEMA = "EEOlXEm4qnRfnZMEOmK9dI-ZzPWpGzq4zSr8V_Lbg9uA"
"""bakobo/schema bindkey-private 1.0.0: the holder's private P-256 key for derivation."""


@dataclass(frozen=True)
class VerifiedCore:
    """What both derivation formats sign: the verified Core, the bound key, and the one time."""

    section: dict
    """The Core's expanded attribute section, as heti accepted it."""
    holder_key: object
    """The P-256 key the verified private bindkey declares (@owfbhhwv), or ``None`` when the
    format binds the holder otherwise (@i6ixxd5b)."""
    issued_at: datetime.datetime
    """The whole-second UTC instant to encode as the derivative's start: iat, or validFrom/signed."""
    expires_at: datetime.datetime
    """The whole-second UTC instant to encode as its end: exp, or validUntil."""
    evidence: dict
    """The evidence claim every format carries: the Core's schema, the walked far nodes, the policy.
    Not the Core's SAID, which would let two verifiers match derivatives of one copy (@03qrl9vj)."""
    said: str
    """The verified Core's SAID, for refusals that name it; never signed into a derivative."""


class X509Signer:
    """A signer published as an X.509 certificate over the facet's P-256 key: the SD-JWT leaf or
    the mDoc document signer (@graxmlag, @i6ixxd5b).

    ``check_profile`` is the format's own check of the certificate, the leaf's SAN or the DS
    profile, run before the checks every certificate shares, so the order of refusals is the same
    for both formats.
    """

    def __init__(self, cert, facet, check_profile):
        self.cert, self._facet, self._check_profile = cert, facet, check_profile

    def check(self) -> None:
        self._check_profile(self.cert)
        _demand_p256_leaf(self.cert)
        governance = check_governance(facet=self._facet, cert=self.cert)
        if not governance.anchored:
            raise errors.LEAF_UNANCHORED(aid=governance.aid)

    def fit(self, now: datetime.datetime, end: datetime.datetime) -> None:
        _demand_inside(self.cert, now, end)


async def verify_core_for_derivation(*, acdc: bytes, tel: bytes | None, far, lockbox, signer,
                                     policy: str, lifetime: datetime.timedelta,
                                     binding: tuple[bytes, bytes | None] | None,
                                     recency: float = RECENCY, clock=None) -> VerifiedCore:
    """Everything a SEDI Core derivation verifies, in one place every format calls (@graxmlag).

    ``signer`` is checked before the Core is verified and fitted to the derivative's start and end
    after the clock is read (@i6ixxd5b). ``binding`` is the holder's private bindkey and its
    registry evidence, required by the SD-JWT and mDoc formats and ``None`` for the W3C VC, whose
    subject is the holder's did:webs instead.

    There is no issued_at: ``clock`` (the system clock by default) is read once, after both
    credentials are verified and immediately before signing, and that reading rounded up to the
    whole second is the derivative's start. Every window is checked against the exact
    whole-second values that are encoded (@owfbhhwv, Codex on #6).
    """
    # A non-empty string, not merely truthy: True, 1 or a mapping would be signed into the
    # evidence claim as though it named a policy.
    if not (isinstance(policy, str) and policy):
        raise errors.POLICY_MISSING()
    signer.check()
    verdict = await lockbox.verify_acdc(acdc=acdc, tel=tel, recency=recency, far=far)
    if verdict.schema not in CORE_SCHEMAS:
        raise errors.NOT_SEDI_CORE(said=verdict.said, schema=verdict.schema,
                                   accepted=", ".join(CORE_SCHEMAS))

    sad = serdering.SerderACDC(raw=strip_genus(acdc)).sad
    # After verification, so the bytes are bounded and parsed (Codex on #11), and before anything
    # is signed: a ward's guardianships would be signed into the evidence claim.
    if isinstance(sad.get("e"), dict) and "guardians" in sad["e"]:
        raise errors.WARD_CORE_NOT_DERIVED(said=verdict.said)
    section = sad.get("a")
    # The Core's own shape first: a withheld attribute section has no issuee to bind to, and
    # judging the binding against nothing would report the wrong obstacle.
    if not isinstance(section, dict):
        raise errors.COMPACT_ATTRIBUTES()
    # The Core's own dates, strictly: both window dates must be disclosed, and every date present
    # must be in Sam's form, so no truncation turns junk into a date (Codex on #8).
    issued = core_date(section, "issuedDate", required=True)
    expires = core_date(section, "expirationDate", required=True)
    core_date(section, "birthDate", required=False)
    if binding is not None:
        holder_key, valid_from, valid_until = await _verified_binding(
            lockbox, bindkey=binding[0], tel=binding[1], holder=section.get("i"), recency=recency)

    # One reading of the reissuer's clock, after every verification and just before signing,
    # converted to UTC at once so no later step does wall-clock arithmetic in a zone with DST or
    # loses a fold in a repeated hour. The raw reading is compared with the exact starts; only
    # then is it rounded up to the whole-second start, and the start and end, the values encoded,
    # are compared with the ends (@owfbhhwv, Codex on #6).
    now = (clock or _system_now)()
    if now.tzinfo is None or now.utcoffset() is None:
        raise errors.NAIVE_TIME(field="clock")
    now = now.astimezone(datetime.UTC)
    start = ceil_second(now)
    end = start + datetime.timedelta(seconds=int(lifetime.total_seconds()))
    signer.fit(now, end)
    if now < issued or end > expires:
        raise errors.CORE_NOT_IN_FORCE(start=now.isoformat(), end=end.isoformat(),
                                       issued=issued.isoformat(), expires=expires.isoformat())
    if binding is None:
        holder_key = None
    elif now < valid_from or end > valid_until:
        raise errors.BINDING_OUT_OF_WINDOW(start=now.isoformat(), end=end.isoformat(),
                                           valid_from=valid_from.isoformat(),
                                           valid_until=valid_until.isoformat())
    evidence = {
        "type": EVIDENCE_TYPE,
        "schema": verdict.schema,
        "walked": list(verdict.walked or ()),
        "policy": policy,
    }
    return VerifiedCore(section=section, holder_key=holder_key, issued_at=start, expires_at=end,
                        evidence=evidence, said=verdict.said)


async def derive_sedi_core(*, acdc: bytes, tel: bytes | None, far, bridge, policy: str,
                           bindkey: bytes, bindkey_tel: bytes | None,
                           lifetime: datetime.timedelta, vct: str = VCT,
                           recency: float = RECENCY, clock=None) -> str:
    """Verify a SEDI Core with its far nodes, then mint an SD-JWT VC under the bridge's leaf.

    ``far`` is what ``verify_acdc`` takes: ``(acdc, tel)`` pairs for the credentials Core's edges
    point at: every credential they reach, which for a citizen's Core is the Utah agent
    credential. Without them heti refuses the edge, and that refusal is allowed to propagate. A
    ward's Core, whose guardians group reaches guardianships, verifies only with those too, and is
    then refused here by name (@qw57juu5); so is any Core whose edge section arrives compacted,
    which heti refuses before derivation can see it.

    ``bridge`` carries ``lockbox``, ``facet`` and ``cert``: the leaf must certify the facet's
    current key and be anchored in its KEL. The token's ``iss`` is read from that leaf.

    ``bindkey`` and ``bindkey_tel`` are the holder's private bindkey and its registry evidence.
    heti verifies it, it must be live, issued by the Core's own issuee to itself, and valid for
    the whole derivative lifetime, and its P-256 key becomes ``cnf`` (@owfbhhwv). The
    verification and the time are :func:`verify_core_for_derivation`'s.
    """
    issuer = []
    core = await verify_core_for_derivation(
        acdc=acdc, tel=tel, far=far, lockbox=bridge.lockbox, policy=policy,
        binding=(bindkey, bindkey_tel), lifetime=lifetime, recency=recency, clock=clock,
        signer=X509Signer(bridge.cert, bridge.facet,
                          lambda cert: issuer.append(_issuer_uri(cert))))
    return mint_eaa(
        disclosures=claims_from_core(core.section),
        vct=vct,
        issuer=issuer[0],
        chain=[bridge.cert],
        key=KeriSigner(bridge.facet),
        issued_at=core.issued_at,
        lifetime=lifetime,
        holder_key=core.holder_key,
        claims={"evidence": [core.evidence]},
    )


CORE_DATE = re.compile(r"(\d{4}-\d{2}-\d{2})T00:00:00(?:\.0+)?\+00:00")
"""Sam's date form, matched literally: RFC 3339 with the time textually zero ("time MBZ") and the
offset +00:00, the only one his vectors use (keripy ec307cd74 tests/sedi/test_sedi.py:2179-2195).
Matched as text because fromisoformat truncates a seven-digit fraction, accepts week dates, and a
conversion to UTC would move a non-zero offset's midnight onto the previous day (Codex on #8)."""


def core_date(section: dict, field: str, *, required: bool) -> datetime.datetime | None:
    """A Core date as the UTC midnight of its literal date, or ``None`` when optional and absent.

    The value must match :data:`CORE_DATE` in full, and its YYYY-MM-DD must be a real calendar
    date; the date is read from that literal prefix and never after a zone conversion. A withheld
    required date, or anything else, is refused rather than coerced.
    """
    block = section.get(field)
    # An optional date may be withheld, compacted to its SAID, and is then simply absent.
    if not required and (block is None or isinstance(block, str)):
        return None
    if not (isinstance(block, dict) and "value" in block):
        raise errors.CORE_DATE_INVALID(field=field, value="withheld",
                                       reason="it must be disclosed to bound the derivative")
    text = block["value"]
    match = CORE_DATE.fullmatch(text) if isinstance(text, str) else None
    if match is None:
        raise errors.CORE_DATE_INVALID(
            field=field, value=repr(text),
            reason="it is not an RFC 3339 date-time with a zero time and the offset +00:00")
    try:
        day = datetime.date.fromisoformat(match.group(1))
    except ValueError:
        raise errors.CORE_DATE_INVALID(field=field, value=repr(text),
                                       reason="its date is not a calendar date") from None
    return datetime.datetime(day.year, day.month, day.day, tzinfo=datetime.UTC)


AGE_THRESHOLDS = (13, 16, 18, 21, 55, 65)
"""Sam's thresholds (keripy test_cp_disclosure). The booleans are the reissuer's computation from
the verified birth date, as of the signing date."""


def age_on(born: datetime.date, on: datetime.date) -> int:
    """Whole years from ``born`` to ``on``. A 29 February birthday arrives on 1 March in a non-leap
    year, which is how the comparison of (month, day) pairs falls out."""
    return on.year - born.year - ((on.month, on.day) < (born.month, born.day))


def core_values(section: dict, fields, dates, signed_on: datetime.date) -> dict:
    """The disclosed values of ``fields``, keyed by Core field name, for a leg to rename.

    A date in ``dates`` is :func:`core_date`'s literal YYYY-MM-DD, never read after a zone
    conversion. With a disclosed birth date come ``ageOver{N}`` for each of :data:`AGE_THRESHOLDS`,
    as of ``signed_on``. One helper for every leg that re-encodes values, so the mDoc and the W3C
    VC cannot disagree about a date or an age (Codex on #9).
    """
    values = {}
    for field in fields:
        block = section.get(field)
        if isinstance(block, dict) and "value" in block:
            values[field] = (core_date(section, field, required=True).date() if field in dates
                             else block["value"])
    if "birthDate" in values:
        for threshold in AGE_THRESHOLDS:
            values[f"ageOver{threshold}"] = age_on(values["birthDate"], signed_on) >= threshold
    return values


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


async def _verified_binding(lockbox, *, bindkey: bytes, tel, holder, recency):
    """A verified, live, self-issued binding from ``holder``: its key and its window.

    Both ends are exact instants in UTC. The caller checks the window once the derivative's time
    is known, comparing the raw clock reading with the start and the encoded exp with the end.
    """
    from bakobo.errors import BakoboError
    from heti.anchored.produce import errors as heti_errors

    # Verified before it is parsed, so malformed input meets heti's coded refusal rather than a
    # parser exception.
    try:
        verdict = await lockbox.verify_acdc(acdc=bindkey, tel=tel, recency=recency)
    except BakoboError as refusal:
        # Two credentials are verified in one derivation; say which one was revoked. heti has
        # parsed it by now, so the SAID can be read back.
        if refusal.code == heti_errors.ACDC_REVOKED.code:
            said = serdering.SerderACDC(raw=strip_genus(bindkey)).said
            raise errors.BINDING_REVOKED(said=said, state="revoked") from None
        raise
    serder = serdering.SerderACDC(raw=strip_genus(bindkey))
    if verdict.schema != BINDKEY_SCHEMA:
        raise errors.NOT_A_BINDING(said=verdict.said, schema=verdict.schema,
                                   expected=BINDKEY_SCHEMA)
    demand_live_binding(verdict)

    sad = serder.sad
    attributes = sad["a"]
    # The schema permits a compact attribute section and heti verifies one, but a withheld section
    # declares no key, so there is nothing to bind.
    if not isinstance(attributes, dict):
        raise errors.COMPACT_ATTRIBUTES()
    if not (sad["i"] == attributes.get("i") == holder):
        raise errors.BINDING_AID_MISMATCH(issuer=sad["i"], issuee=attributes.get("i"),
                                          holder=holder)
    # validFrom when stated; otherwise the issuance recorded in the registry event heti verified,
    # not the credential's own dt, which is only the holder's word (Copilot on #6).
    valid_from = (_instant(attributes["validFrom"], "validFrom") if "validFrom" in attributes
                  else registry_issuance(tel, verdict.head_said))
    valid_until = _instant(attributes["validUntil"], "validUntil")
    return bound_key(attributes), valid_from, valid_until


def registry_issuance(tel: bytes, head_said: str | None = None) -> datetime.datetime:
    """The dt of a registry event: the one heti accepted as the live head, or else the last.

    KERI key events carry no time, so this is the most authoritative time the binding has. It is
    still set by the holder, who issued the binding to itself, which is why the reissuer's own
    clock bounds the derivative from below as well (Codex on #6).
    """
    stream = strip_genus(tel)
    events, position, last = {}, 0, None
    while (start := stream.find(b'{"v":"ACDC', position)) >= 0:
        event = serdering.SerderACDC(raw=stream[start:])
        events[event.said] = last = event.sad
        position = start + event.size
    return _instant((events[head_said] if head_said else last)["dt"], "registry dt")


def ceil_second(moment: datetime.datetime) -> datetime.datetime:
    """``moment`` rounded up to the whole second.

    A JWT's times are whole seconds, and rounding down would date a derivative before the moment
    it was made. The arithmetic is done in UTC, because rounding a local time in a repeated
    fall-back hour can drop its fold and move it an hour (Codex on #6).
    """
    moment = moment.astimezone(datetime.UTC)
    whole = moment.replace(microsecond=0)
    return whole if whole == moment else whole + datetime.timedelta(seconds=1)


def _system_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC)


def demand_live_binding(verdict) -> None:
    """Only a binding whose registry says issued is live; anchored-only or revoked is not."""
    if verdict.state != "issued":
        raise errors.BINDING_REVOKED(said=verdict.said, state=verdict.state)


def _instant(text: str, field: str) -> datetime.datetime:
    """An RFC 3339 time as an instant in UTC, so every comparison is in one zone.

    A time with no offset is refused, never read as local time: astimezone would take the server's
    zone, and a binding would open or close hours away from where its holder put it (Codex on #6).
    heti now checks date-time formats at issue and verification, so these refusals are defence in
    depth against a binding that reached here some other way (@o4nwae2b).
    """
    try:
        moment = datetime.datetime.fromisoformat(text)
        offset = moment.utcoffset()
        if offset is None:
            raise errors.NAIVE_TIME(field=field)
        # Parsing is not placing: an offset outside +/-24h fails in utcoffset on some builds, and
        # a time near year 1 or 9999 overflows on the way to UTC. Both are refused by name.
        return moment.astimezone(datetime.UTC)
    except (TypeError, ValueError, OverflowError):
        raise errors.BINDING_TIME_MALFORMED(field=field, text=text) from None


def bound_key(attributes: dict):
    """The public P-256 key a binding declares, as a joserfc key, whatever its keyFormat."""
    from joserfc.jwk import ECKey

    key_format, pubkey = attributes.get("keyFormat"), attributes.get("pubkey")
    try:
        if key_format == "jwk" and isinstance(pubkey, dict) and "d" not in pubkey:
            key = ECKey.import_key(pubkey)
        elif key_format == "cesr" and isinstance(pubkey, str):
            key = _cesr_key(pubkey)
        else:
            raise errors.HOLDER_KEY_INVALID(found=f"a {key_format!r} key")
    except (ValueError, TypeError) as cause:
        raise errors.HOLDER_KEY_INVALID(found=f"unreadable ({cause})") from None
    if key.is_private or key.as_dict(private=False).get("crv") != "P-256":
        raise errors.HOLDER_KEY_INVALID(found=f"a {key.as_dict(private=False).get('crv')} key")
    return key


def _cesr_key(qb64: str):
    """A CESR ECDSA secp256r1 verification key (1AAJ or 1AAI) as a joserfc key."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from joserfc.jwk import ECKey
    from keri.core.coring import MtrDex, Verfer

    try:
        verfer = Verfer(qb64=qb64)
    except Exception as cause:  # keripy raises its own hierarchy for malformed CESR
        raise ValueError(f"not CESR: {cause}") from None
    if verfer.code not in (MtrDex.ECDSA_256r1, MtrDex.ECDSA_256r1N):
        raise errors.HOLDER_KEY_INVALID(found=f"a CESR key with code {verfer.code}")
    return ECKey.import_key(ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),
                                                                         verfer.raw))
