"""This repo's error registry.

The grammar is Bakobo's: ``<sorter>.<descriptor>[.<sub>].<disposition>``, lower kebab-case, growing
more specific left to right, with retryability in the trailing token so a caller can prefix-match a
whole branch. Codes classify by what the *obstacle* was rather than by which module raised it, and
recipients match by prefix — a handler written against ``e.proof.`` keeps handling leaves minted
after it. Full standard: ``dev/standards/error-codes.md``.

Everything here is ``.f``. Nothing this repo refuses becomes true by trying again: a token whose
signature does not verify will not verify on a retry, and a certificate outside its validity window
does not come back inside it.

Two branches carry most of the weight, and the split between them is the useful one for a caller.
``e.input.`` means the artifact was malformed — it never got as far as being judged. ``e.proof.``
means it was well-formed and the judgment went against it. A relying party usually wants to log the
first and act on the second.
"""

from __future__ import annotations

from bakobo.errors import BakoboError, ErrorCode

__all__ = ["BakoboError"]

# --- reading an ACDC's claims out ---

BLOCK_CLAIM_COUNT = ErrorCode(
    "e.input.format.disclosure.claims.f",
    "An aggregate block has to carry exactly one claim, and this one does not.",
    detail="This aggregate block carries {count} claims ({claims}), and a disclosure is one "
           "salted claim.",
    args=("count", "claims"),
    hint="Two claims in one block would make the disclosure ambiguous and its digest meaningless: "
         "a verifier could not tell which claim the digest vouches for.",
)

UNNAMED_CLAIM = ErrorCode(
    "e.input.format.disclosure.claim.unnamed.f",
    "I have no wire name for that claim, so I will not put it on the wire.",
    detail="No wire name is defined for the claim {claim}.",
    args=("claim",),
    hint="Add it to CLAIM_NAMES. Deriving a spelling would send a verifier a claim whose name "
         "nobody chose, and it would arrive looking designed.",
)

COMPACT_ATTRIBUTES = ErrorCode(
    "e.input.format.acdc.compact.f",
    "That credential's attributes are withheld, so there is nothing to derive from.",
    hint="Compaction is legitimate — it is how an ACDC travels when the payload is not being "
         "shown — but a derivative needs the expanded form.",
)

# --- building an attestation ---

RESERVED_CLAIM = ErrorCode(
    "e.input.format.claims.reserved.f",
    "That claim is computed from the disclosures and cannot be supplied.",
    detail="{claim} is computed from the disclosures and cannot be supplied as a claim.",
    args=("claim",),
    hint="Supplying it would either be overwritten silently or corrupt the digest bookkeeping, "
         "and neither is a thing to let a caller do by accident.",
)

NAIVE_TIME = ErrorCode(
    "e.input.format.time.naive.f",
    "That timestamp carries no timezone, so I cannot tell what moment it names.",
    detail="{field} has no tzinfo. A naive datetime means local time, and the machine's offset "
           "would silently move every timestamp derived from it.",
    args=("field",),
    hint="Pass an aware datetime — datetime.now(datetime.UTC), or your own zone.",
)

LIFETIME_OUT_OF_RANGE = ErrorCode(
    "e.input.range.lifetime.f",
    "That lifetime is outside what a short-lived derivative may have.",
    detail="A lifetime of {lifetime} is outside the permitted range: it must be positive and no "
           "more than {ceiling}.",
    args=("lifetime", "ceiling"),
    hint="A derivative is short-lived because that is what stands in for revocation. Anything "
         "longer needs a status list and a decision nobody has made.",
)

WRONG_CURVE = ErrorCode(
    "e.input.format.facet.curve.f",
    "That identifier signs with an algorithm no European verifier will accept.",
    detail="The facet {aid} signs with {code}, and this needs P-256.",
    args=("aid", "code"),
    hint="Mint it with algorithm=Algorithm.P256. EdDSA is absent from the ECCG Agreed "
         "Cryptographic Mechanisms v2.0, which ARF v3.0.0 OIA_03 binds every EU actor to.",
)

# --- the door: what arrives from a stranger ---

OVERSIZE_TOKEN = ErrorCode(
    "e.input.format.attestation.oversize.f",
    "That attestation is larger than anything I will read.",
    detail="The presentation is {size} bytes and the bound is {bound}.",
    args=("size", "bound"),
    hint="This is a flood guard rather than an opinion about how long a credential should be. It "
         "sits well above any real attestation, and its job is to stop an unbounded read.",
)

MALFORMED_FRAMING = ErrorCode(
    "e.input.format.attestation.framing.f",
    "That is not an SD-JWT: nothing separates the signed part from its disclosures.",
    hint="An SD-JWT is <JWT>~<disclosure>~...~ — the tildes are the framing, and a bare JWS "
         "read as one would skip disclosure checking entirely.",
)

MALFORMED_HEADER = ErrorCode(
    "e.input.format.attestation.header.f",
    "The protected header does not parse, so I cannot tell what signed this.",
    detail="The protected header does not parse: {cause}.",
    args=("cause",),
)

NO_CHAIN = ErrorCode(
    "e.input.format.attestation.chain.missing.f",
    "The header carries no certificate chain, so there is nothing to check the signature against.",
    hint="HAIP 1.0 §6.1.1 profiles x5c with the chain inline for exactly this reason. Guessing at "
         "an issuer key is not an option a verifier has.",
)

MALFORMED_CHAIN = ErrorCode(
    "e.input.format.attestation.chain.der.f",
    "An entry in the certificate chain is not a certificate.",
    detail="An x5c entry does not read as a DER certificate: {cause}.",
    args=("cause",),
    hint="x5c is standard base64 over DER, per RFC 7515 §4.1.6 — not base64url, which is what "
         "x5t#S256 uses.",
)

MALFORMED_DISCLOSURE = ErrorCode(
    "e.input.format.attestation.disclosure.f",
    "A disclosure does not read as a [salt, name, value] array.",
    detail="A disclosure does not decode to a [salt, name, value] array: {cause}.",
    args=("cause",),
)

# --- binding what the token claims to what the certificate says ---

ISSUER_NOT_CERTIFIED = ErrorCode(
    "e.proof.issuer.uncertified.f",
    "The signing certificate does not vouch for the issuer this token claims.",
    detail="The token claims iss {claimed}, and its certificate names {names}.",
    args=("claimed", "names"),
    hint="A chain walk proves some certificate under a trusted anchor signed this. It does not "
         "prove which identity that certificate was issued for — and in a national PKI there are "
         "thousands of end-entity certificates under one anchor.",
)

ISSUER_UNBINDABLE = ErrorCode(
    "e.proof.issuer.unbindable.f",
    "The signing certificate names nothing the issuer claim could be checked against.",
    detail="The token claims iss {claimed} and its certificate carries no subjectAltName.",
    args=("claimed",),
    hint="Not a forgery — an absence. The EU reference issuer's own certificates carry no SAN, so "
         "requiring the binding refuses them. Ask for it only where your issuers profile it.",
)

WRONG_TOKEN_TYPE = ErrorCode(
    "e.input.format.attestation.typ.f",
    "That token is not an SD-JWT VC.",
    detail="The header declares typ {typ}; an SD-JWT VC declares one of {expected}.",
    args=("typ", "expected"),
    hint="The EUDI stack signs many JWT types with one PKI — status lists, request objects, "
         "wallet attestations. Without this check any of them replays as a credential.",
)

BINDING_UNDERSPECIFIED = ErrorCode(
    "e.input.missing.binding.f",
    "Holder binding was required without saying what it should be bound to.",
    hint="require_binding with no audience and no nonce verifies that some holder signed some "
         "presentation at some time. Supply both, so a presentation captured elsewhere or "
         "replayed later fails.",
)

# --- shapes that must be what they say they are ---

MALFORMED_TIME = ErrorCode(
    "e.input.format.attestation.time.f",
    "A time claim is not a whole number of seconds.",
    detail="The claim {claim} is {found}, which is not an integer timestamp.",
    args=("claim", "found"),
    hint="Comparing an int against a string raises rather than refuses, so the exception escaped "
         "as a TypeError with no code — which breaks the promise that every refusal carries one.",
)

NOT_YET_VALID = ErrorCode(
    "e.proof.attestation.notyet.f",
    "That attestation is not in force yet.",
    detail="It becomes valid at {start}, and this was checked at {checked}.",
    args=("start", "checked"),
    hint="nbf is the issuer post-dating a credential deliberately, which is different from a "
         "clock disagreement over iat.",
)

MALFORMED_DIGEST_LIST = ErrorCode(
    "e.input.format.attestation.sd.f",
    "An _sd member is not a list of digest strings.",
    detail="_sd is {found}.",
    args=("found",),
    hint="A string iterates as characters and a dict as keys, so neither refuses — they simply "
         "match nothing, which is a silent accept.",
)

MALFORMED_ARRAY_MARKER = ErrorCode(
    "e.input.format.attestation.marker.f",
    "An array element carries a disclosure marker alongside other keys.",
    hint='{"...": digest} is a placeholder for a withheld element and nothing else. Treated as '
         "ordinary data, the raw digest reaches the caller dressed as a claim.",
)

TOO_DEEP = ErrorCode(
    "e.input.range.attestation.depth.f",
    "That payload nests deeper than I will walk.",
    detail="Nesting exceeds {limit} levels.",
    args=("limit",),
    hint="The size bound limits bytes and this limits shape. Without it a hostile payload "
         "exhausts the stack and the RecursionError escapes uncaught.",
)

NOT_A_SIGNING_CERTIFICATE = ErrorCode(
    "e.proof.chain.leaf.f",
    "The certificate that signed this is not entitled to sign credentials.",
    detail="{subject} is {because}.",
    args=("subject", "because"),
    hint="A trust anchor presented as its own leaf validates itself and passes every other check, "
         "because it really is its own issuer.",
)

STATUS_LIST_MISMATCH = ErrorCode(
    "e.proof.statuslist.subject.f",
    "The status list served does not identify itself as the one the credential named.",
    detail="The credential points at {wanted}; the list says it is {found}.",
    args=("wanted", "found"),
    hint="Binding sub to the URI is the only thing tying the list you received to the list the "
         "credential asked for. Without it, anyone who can influence that fetch can serve a "
         "different genuinely-signed list whose bit is clear.",
)

# --- the rules RFC 9901 §7.1 states as MUST ---

CLAIM_COLLISION = ErrorCode(
    "e.input.format.attestation.disclosure.collision.f",
    "A disclosed claim would replace one that already exists beside it.",
    detail="The disclosure for {claim} collides with a claim already present at that level.",
    args=("claim",),
    hint="RFC 9901 §7.1 step 3(c)(ii)(3) says reject. Overwriting would let a disclosed iss or cnf "
         "silently replace the signed one, so the resolved claims and the signature would disagree "
         "about who issued the credential or which key it is bound to.",
)

RESERVED_DISCLOSURE_NAME = ErrorCode(
    "e.input.format.attestation.disclosure.reserved.f",
    "A disclosure claims a name reserved for bookkeeping.",
    detail="A disclosure is named {claim}, which is structure rather than a claim.",
    args=("claim",),
    hint="RFC 9901 §7.1 step 3(c)(ii)(2). Allowing it would inject digests into the resolved "
         "claims, where they read as data and are not.",
)

DUPLICATE_DIGEST = ErrorCode(
    "e.input.format.attestation.digest.dup.f",
    "The same digest appears more than once in the credential.",
    detail="The digest {digest} is referenced more than once.",
    args=("digest",),
    hint="RFC 9901 §7.1 step 4, and it says directly or recursively — so once anywhere means once "
         "everywhere.",
)

DUPLICATE_DISCLOSURE = ErrorCode(
    "e.input.format.attestation.disclosure.dup.f",
    "The same disclosure was sent more than once.",
    hint="RFC 9901 §4. Keyed by digest a repeat collapses into one entry and disappears, so the "
         "check that catches an invented disclosure would not catch a duplicated one.",
)

# --- the judgments ---

BAD_SIGNATURE = ErrorCode(
    "e.proof.attestation.sig.f",
    "The issuer signature does not verify under the certificate the token names.",
    detail="The issuer signature does not verify under the certificate in x5c: {cause}.",
    args=("cause",),
)

EXPIRED = ErrorCode(
    "e.proof.attestation.expired.f",
    "That attestation has expired.",
    detail="The attestation expired at {expiry}, and it was checked at {checked}.",
    args=("expiry", "checked"),
    hint="A short lifetime is what stands in for a status list, so honouring it is not optional.",
)

PREMATURE = ErrorCode(
    "e.proof.attestation.premature.f",
    "That attestation says it was issued in the future.",
    detail="The attestation says it was issued at {issued}, which is after {checked}.",
    args=("issued", "checked"),
    hint="Usually a clock disagreement rather than an attack, and worth naming either way.",
)

BROKEN_CHAIN = ErrorCode(
    "e.proof.chain.link.f",
    "A certificate in the chain was not signed by the one above it.",
    detail="{subject} is not signed by {issuer}, so the chain does not hold.",
    args=("subject", "issuer"),
    hint="The names line up and only the signature says otherwise, which is why each link is "
         "checked rather than trusted by name.",
)

NO_ANCHOR = ErrorCode(
    "e.proof.chain.anchor.f",
    "The chain does not reach a trust anchor this caller supplied.",
    detail="The chain ends at {subject}, issued by {issuer}, which is not among the trust "
           "anchors given.",
    args=("subject", "issuer"),
    hint="The certificate may be perfectly good. Nobody you trust vouches for it.",
)

NOT_A_CA = ErrorCode(
    "e.proof.chain.not-a-ca.f",
    "A certificate in the chain issued another without being entitled to.",
    detail="{subject} signed {signed}, but its BasicConstraints do not make it a CA.",
    args=("subject", "signed"),
    hint="Checking each link's signature is not enough on its own. Any end-entity certificate "
         "under a trusted anchor can sign a new one, so a chain that never asks who was allowed "
         "to certify lets any holder of an ordinary leaf impersonate any issuer.",
)

AMBIGUOUS_ANCHOR = ErrorCode(
    "e.input.format.anchor.ambiguous.f",
    "Two of the trust anchors given share a subject name, so I cannot tell them apart.",
    detail="More than one supplied trust anchor has the subject {subject}.",
    args=("subject",),
    hint="A distinguished name is not unique. Picking one silently would mean trusting an anchor "
         "the caller cannot identify, so this refuses instead.",
)

LAPSED_CERTIFICATE = ErrorCode(
    "e.proof.chain.expired.f",
    "A certificate in the chain is outside its validity window.",
    detail="{subject} is valid from {start} to {end}, and this was checked at {checked}.",
    args=("subject", "start", "end", "checked"),
)

THUMBPRINT_MISMATCH = ErrorCode(
    "e.proof.thumbprint.f",
    "The header names one certificate and carries another.",
    hint="x5t#S256 is redundant with x5c right up until they disagree, and a disagreement means "
         "the header was assembled from two different certificates.",
)

UNVOUCHED_DISCLOSURE = ErrorCode(
    "e.proof.disclosure.unvouched.f",
    "A disclosure matches no digest in the signed payload.",
    detail="The disclosure for {claim} matches no digest in the signed payload, so it was "
           "appended by somebody other than the issuer.",
    args=("claim",),
    hint="The ~ separator is not covered by the signature, so anyone can append a disclosure. "
         "Matching a digest is the whole of what makes selective disclosure mean anything.",
)

UNCERTIFIED_KEY = ErrorCode(
    "e.proof.key.uncertified.f",
    "That certificate does not certify this identifier's current signing key.",
    detail="The certificate does not certify {aid}'s current signing key.",
    args=("aid",),
    hint="Either it was issued over a different identifier, or this AID has rotated since — in "
         "which case the certificate is stale by construction and wants reissuing.",
)

# --- revocation, when a caller asks for it ---

NOT_A_STATUS_LIST = ErrorCode(
    "e.input.format.statuslist.typ.f",
    "That token is not a status list.",
    detail="The token declares typ {typ}, and a status list declares statuslist+jwt.",
    args=("typ",),
    hint="Reading an ordinary attestation as a status list would find a bitstring in whatever "
         "happened to be there.",
)

MALFORMED_STATUS_LIST = ErrorCode(
    "e.input.format.statuslist.f",
    "That status list does not read as one.",
    detail="The status list is malformed: {cause}.",
    args=("cause",),
)

STATUS_INDEX_OUT_OF_RANGE = ErrorCode(
    "e.input.range.statuslist.index.f",
    "The credential names an index this status list does not cover.",
    detail="Index {index} is outside a list of {size} entries.",
    args=("index", "size"),
    hint="Treating an uncovered index as valid would let a credential escape revocation by "
         "naming a position past the end.",
)

REVOKED = ErrorCode(
    "e.proof.attestation.revoked.f",
    "The issuer has revoked that attestation.",
    detail="The status list says index {index} is {status}.",
    args=("index", "status"),
)

# --- what a CA permits beneath it ---

PATH_TOO_LONG = ErrorCode(
    "e.proof.chain.pathlen.f",
    "The chain is deeper than a certificate authority in it allows.",
    detail="{subject} sets pathLenConstraint {allowed}, and {found} intermediate CAs follow it.",
    args=("subject", "allowed", "found"),
    hint="pathLenConstraint is the CA stating how much further it is willing to be trusted. "
         "Ignoring it silently overrides a limit that authority chose to impose on itself.",
)

NAME_NOT_PERMITTED = ErrorCode(
    "e.proof.chain.name.f",
    "A certificate names something the authority above it was constrained against.",
    detail="{name} is outside what {subject} permits.",
    args=("name", "subject"),
    hint="A CA constrained to a namespace should not be able to vouch outside it, which is most "
         "of the point of constraining one.",
)

UNSUPPORTED_NAME_CONSTRAINT = ErrorCode(
    "e.feature.unsupported.nameconstraint.f",
    "A certificate authority imposed a kind of name constraint I do not check.",
    detail="{subject} constrains {form} names, which this does not evaluate.",
    args=("subject", "form"),
    hint="Skipping it would mean overriding a limit the CA imposed. Refusing means a chain that "
         "cannot be fully judged is declined rather than half-checked.",
)

# --- certificate revocation ---

MALFORMED_CRL = ErrorCode(
    "e.input.format.crl.f",
    "Those bytes do not read as a revocation list.",
    detail="The revocation list does not parse as DER or PEM: {cause}.",
    args=("cause",),
)

CRL_UNTRUSTED = ErrorCode(
    "e.proof.crl.sig.f",
    "That revocation list was not signed by the authority it claims to speak for.",
    detail="The list does not verify under {issuer}.",
    args=("issuer",),
    hint="A list trusted because it parsed would let anyone revoke anybody's certificate, or "
         "hide a revocation by serving an empty one.",
)

CRL_STALE = ErrorCode(
    "e.proof.crl.stale.f",
    "That revocation list is outside the window its issuer vouched for.",
    detail="The list covers {start} to {end}, and this was checked at {checked}.",
    args=("start", "end", "checked"),
    hint="nextUpdate is the CA saying how long the answer is good for. Reading an expired list as "
         "'no revocations found' turns an outage at the CA into silent acceptance of revoked "
         "certificates.",
)

CERTIFICATE_REVOKED = ErrorCode(
    "e.proof.chain.revoked.f",
    "A certificate in the chain has been revoked by its issuer.",
    detail="{subject} (serial {serial}) is on its issuer's revocation list.",
    args=("subject", "serial"),
    hint="A validity window cannot express this: a compromised signer is revoked long before its "
         "notAfter.",
)

# --- withholding at presentation time (`this.i` @xuwtxyhu) ---

NO_SUCH_DISCLOSURE = ErrorCode(
    "e.input.format.attestation.disclosure.absent.f",
    "That credential carries no disclosure for a claim you asked to reveal.",
    detail="Asked to reveal {claims}, which this credential does not carry; it carries "
           "{carried}.",
    args=("claims", "carried"),
    hint="Revealing nothing for a name nobody recognized would hand you a presentation that "
         "looks careful and asserts less than you meant. If you did mean to show nothing, "
         "reveal=() says so.",
)

POSITIONAL_DISCLOSURE = ErrorCode(
    "e.input.format.attestation.disclosure.positional.f",
    "This credential discloses array elements, which have no name to select them by.",
    hint="A 2-element disclosure hides one entry of an array, so it is positional rather than "
         "named. Selecting by name over a credential carrying one would silently decide what to "
         "do with it; present the credential whole instead, or withhold at the source.",
)

# --- what is deferred, refused by name rather than skipped ---

NOT_BINDABLE = ErrorCode(
    "e.input.format.attestation.cnf.f",
    "That credential cannot be bound to this holder.",
    hint="Either the issuer named no cnf key, or it named a different one. Binding a credential "
         "the issuer never bound would be the holder asserting it on the issuer's behalf, which "
         "is the thing cnf exists to prevent.",
)

KEY_BINDING_MISMATCH = ErrorCode(
    "e.proof.keybinding.f",
    "The key-binding proof does not hold.",
    detail="The key-binding JWT failed: {cause}.",
    args=("cause",),
    hint="This covers the holder's signature, the audience, the nonce, and the digest over "
         "everything the holder signed for — a presentation captured at one relying party and "
         "forwarded to another fails here and nowhere else.",
)

KEY_BINDING_ABSENT = ErrorCode(
    "e.proof.keybinding.absent.f",
    "Holder binding was required and this presentation carries none.",
    hint="Without this refusal a captured token could be stripped of its key-binding JWT and "
         "presented as a bearer credential, which is the downgrade the requirement exists to stop.",
)

UNKNOWN_DIGEST = ErrorCode(
    "e.feature.unsupported.digest.f",
    "That payload asks for a digest algorithm I do not implement.",
    detail="The payload names digest algorithm {alg}, and I recompute {known}.",
    args=("alg", "known"),
    hint="Refused rather than falling back to sha-256, because a fallback would let an attacker "
         "name an algorithm nobody checks and have the digests compared under one they chose. "
         "Weak algorithms are absent from the map deliberately: a second preimage for a disclosure "
         "is a claim substitution.",
)

DISALLOWED_ALGORITHM = ErrorCode(
    "e.feature.unsupported.alg.jose.f",
    "That token is signed with an algorithm I do not accept.",
    detail="The {token} names alg {alg!r}, and I accept only {allowed}.",
    args=("token", "alg", "allowed"),
    hint="Judged from the header before any certificate is parsed (@0tqp99lf). none is not a "
         "signature, and HS256 under an issuer's public key is the classic key-confusion forgery: "
         "a verifier that let the token choose its algorithm would check an HMAC keyed with bytes "
         "anyone can read from x5c.",
)

DISALLOWED_HEADER = ErrorCode(
    "e.feature.unsupported.header.jose.f",
    "That token's header carries a parameter I do not accept.",
    detail="The {token} header carries {names}, and I accept only {allowed}.",
    args=("token", "names", "allowed"),
    hint="The key always comes from the x5c leaf or the cnf claim, so jwk, jku and x5u could only "
         "mislead, and crit and b64 name extensions this verifier does not implement. Refused "
         "rather than ignored, so nothing a stranger put in the header waits for a later change "
         "to start trusting it (@0tqp99lf).",
)

# --- strict verification: a check that could not be performed, when the caller said refuse ---
#
# These two are deliberately the ``e.`` twins of caveats.py's ``w.`` codes, identical below the
# sorter. The condition is the same one; what differs is whether the caller has told us their
# consequences are clear. That is exactly the distinction dev/standards/error-codes.md draws
# between a warning and an error, and spelling it as one code with two sorters says so.

REVOCATION_UNVERIFIABLE = ErrorCode(
    "e.proof.revocation.unchecked.f",
    "Strict verification, and there was no way to learn whether that credential is revoked.",
    detail="{reason}",
    args=("reason",),
    hint="Supply status_resolver, or drop strict= and read Verdict.caveats instead. Refusing is "
         "the honest answer to a caller who said they would not act on unchecked standing.",
)

CERTIFICATE_STANDING_UNVERIFIABLE = ErrorCode(
    "e.proof.certificate.revocation.unchecked.f",
    "Strict verification, and there was no way to learn whether those certificates are revoked.",
    detail="{reason}",
    args=("reason",),
    hint="Supply crl_resolver, or drop strict=. A chain that checks dates and signatures and stops "
         "there keeps trusting a certificate its own CA has disowned.",
)


NEGATIVE_LEEWAY = ErrorCode(
    "e.input.format.leeway.f",
    "Clock leeway cannot be negative.",
    detail="A leeway of {leeway} would narrow every validity window rather than widening it.",
    args=("leeway",),
    hint="Leeway exists so two clocks slightly out of step still agree about a credential. A "
         "negative value refuses credentials that are inside their own window, which is a "
         "surprising thing to do by arithmetic rather than by decision.",
)


# --- decoy digests (`this.i` @4pjp's decision node) ---

BAD_MINIMUM_DIGESTS = ErrorCode(
    "e.input.format.decoys.f",
    "A minimum digest count has to be a whole number of digests, and not negative.",
    detail="minimum_digests was {value!r}.",
    args=("value",),
    hint="It is a floor on how many entries _sd carries, so a credential's shape cannot be read "
         "off its digest count.",
)

MINIMUM_DIGESTS_TOO_LOW = ErrorCode(
    "e.input.format.decoys.short.f",
    "That floor is below the number of digests this credential already has.",
    detail="minimum_digests is {wanted} and there are {present} disclosures to carry.",
    args=("wanted", "present"),
    hint="Refused rather than emitting the larger count anyway: a caller who set a floor to hide "
         "how many claims a credential has would get one that leaks it, with nothing to notice.",
)


# --- salts, which we inherit from an ACDC rather than generate ---

REUSED_SALT = ErrorCode(
    "e.input.format.salt.reused.f",
    "Two disclosures share a salt, which makes them linkable.",
    detail="The salt on {claim} is the same one {other} carries.",
    args=("claim", "other"),
    hint="RFC 9901 §9.3 requires a fresh salt per claim. A shared one lets a verifier who sees two "
         "presentations tell they came from one credential -- and if the name and value match too, "
         "the disclosures are identical and every verifier refuses the token.",
)

WEAK_SALT = ErrorCode(
    "e.input.format.salt.short.f",
    "That salt is too short to hide what it is salting.",
    detail="The salt on {claim} is {length} characters and the floor is {minimum}.",
    args=("claim", "length", "minimum"),
    hint="The salt is what stops a verifier enumerating a small value space against the digest. "
         "For a boolean claim, a guessable salt means no privacy at all. RFC 9901 §9.3 recommends "
         "at least 128 bits, which is 22 base64url characters.",
)


OVERSIZE_STATUS_LIST = ErrorCode(
    "e.input.size.statuslist.f",
    "That status list expands to more than I will hold in memory.",
    detail="{compressed} compressed bytes decompress past the {bound}-byte bound.",
    args=("compressed", "bound"),
    hint="zlib does not care how far it expands -- 200 KB of compressed zeros becomes 200 MB. "
         "The chain walk runs first, so this needs a certificate under a trusted anchor, and in a "
         "national PKI there are thousands of those.",
)


UNUSABLE_PUBLIC_KEY = ErrorCode(
    "e.input.format.certificate.key.f",
    "That certificate parses but has no key anyone can use.",
    detail="{subject} carries a SubjectPublicKeyInfo that will not load: {cause}.",
    args=("subject", "cause"),
    hint="Parsing a certificate does not check that its public key is a valid point on its curve, "
         "so a single flipped bit produces one that loads and then fails the first time a "
         "signature is checked against it. Coded rather than left as the library's ValueError, "
         "because a caller matching on this repo's errors would not catch that one.",
)


STRUCTURAL_KEY_IN_CLAIM = ErrorCode(
    "e.input.format.claims.structural.f",
    "That claim value contains a key RFC 9901 reserves for its own bookkeeping.",
    detail="The value of {claim} carries the key {key!r}.",
    args=("claim", "key"),
    hint="_sd and _sd_alg are stripped by a verifier wherever they appear, and an object holding "
         "'...' beside other keys is a malformed array placeholder rather than data. Minting one "
         "would produce a credential this library cannot verify, so the refusal belongs here "
         "rather than at a relying party.",
)

CLAIM_TOO_DEEP = ErrorCode(
    "e.input.format.claims.depth.f",
    "That claim value nests deeper than I will walk.",
    detail="{claim} nests past {bound} levels.",
    args=("claim", "bound"),
    hint="The same bound the verifier applies. A value this deep is not a credential anybody "
         "meant to issue, and recursing into it exhausts the stack rather than refusing.",
)

# --- deriving from a SEDI Core (@ozm3bqrv) ---

WARD_CORE_NOT_DERIVED = ErrorCode(
    "e.feature.unsupported.ward-core-derivation.f",
    "That Core is a ward's, and I do not derive from a ward's Core.",
    detail="The credential {said} carries a guardians edge group, and a derivative would sign the "
           "guardianships it reaches into its evidence claim.",
    args=("said",),
    hint="Derive from a Core without a guardians group. A ward's derivative needs its own policy "
         "for what guardianship evidence it may carry (@qw57juu5).",
)

NOT_SEDI_CORE = ErrorCode(
    "e.input.format.acdc.schema.core.f",
    "That credential is not a SEDI Core, so I have no claim table for it.",
    detail="The credential {said} is issued under schema {schema}, and SEDI Core is one of "
           "{accepted}.",
    args=("said", "schema", "accepted"),
    hint="The claim names are written against the two published SEDI Core schemas. Another "
         "schema's fields would reach the wire under names nobody chose.",
)

CORE_BLOCK_SHAPE = ErrorCode(
    "e.input.format.acdc.block.value.f",
    "A SEDI Core attribute block carries no value.",
    detail="The block {claim} is neither a compacted SAID nor a {{d, u, value}} object.",
    args=("claim",),
)

LEAF_UNANCHORED = ErrorCode(
    "e.proof.certificate.unanchored.f",
    "The signing certificate has not been anchored in the reissuer's key history.",
    detail="No event in {aid}'s KEL seals the digest of the signing certificate.",
    args=("aid",),
    hint="The posture decided for November is leaf-governed and root-attested (plan D2): every "
         "certificate is sealed in the reissuer's KEL before it signs. demo-ca prints the anchor "
         "command for it.",
)

ISSUER_UNNAMED = ErrorCode(
    "e.input.format.certificate.san.f",
    "The signing certificate does not name exactly one issuer URI.",
    detail="The certificate carries {count} subjectAltName URIs, and iss is read from exactly one.",
    args=("count",),
    hint="SD-JWT VC -19 §2.5 makes the issuer the subject of this certificate, so iss comes from "
         "its SAN rather than from the caller, and cannot disagree with it.",
)

OUTLIVES_CERTIFICATE = ErrorCode(
    "e.input.range.lifetime.certificate.f",
    "That derivative would be valid outside its signing certificate's window.",
    detail="It would run from {start} to {end}, and the certificate runs from {cert_start} to "
           "{cert_end}.",
    args=("start", "end", "cert_start", "cert_end"),
    hint="Every verifier fails a token once its certificate has lapsed, so the token's own exp "
         "would be a promise nobody could keep.",
)

HOLDER_KEY_INVALID = ErrorCode(
    "e.input.format.holder-key.f",
    "The holder binding does not declare a public P-256 key.",
    detail="The binding's key is {found}.",
    args=("found",),
    hint="Holder binding is how a derivative stops being a bearer token, and the EU profile it "
         "targets requires P-256. A private key is refused because it should never have left the "
         "holder.",
)

POLICY_MISSING = ErrorCode(
    "e.input.missing.policy.f",
    "A derivative has to name the policy it was verified under.",
    hint="'Verified per policy Y' is the whole of what a proxy reissuer attests. Without Y the "
         "evidence claim says nothing.",
)

LEAF_KEY_UNSUPPORTED = ErrorCode(
    "e.input.format.certificate.key.curve.f",
    "The signing certificate's key is not a P-256 key, so it cannot sign this derivative.",
    detail="The certificate certifies {found}, and a derivative is signed with ES256 over P-256.",
    args=("found",),
    hint="The leaf must certify the reissuer AID's P-256 key (plan D6); demo-ca issues exactly "
         "that. EdDSA is outside the EU crypto profile the derivative targets.",
)

# --- the holder binding (@owfbhhwv) ---

NOT_A_BINDING = ErrorCode(
    "e.input.format.acdc.schema.bindkey.f",
    "The holder binding is not a private bindkey credential.",
    detail="The credential {said} is issued under schema {schema}, and a holder binding is "
           "issued under {expected}.",
    args=("said", "schema", "expected"),
    hint="bakobo/schema bindkey-private is the credential a holder uses to declare the key a "
         "derivative binds to. A public bindkey is refused too, because it is correlatable.",
)

BINDING_AID_MISMATCH = ErrorCode(
    "e.proof.binding.aid.f",
    "The holder binding was not issued by the holder of this credential, to itself.",
    detail="The binding was issued by {issuer} to {issuee}, and this Core's issuee is {holder}.",
    args=("issuer", "issuee", "holder"),
    hint="A derivative from bulk copy k binds to the key copy k's own AID declares. A binding from "
         "any other AID, another copy's included, would attach someone else's key.",
)

BINDING_REVOKED = ErrorCode(
    "e.proof.binding.revoked.f",
    "The holder binding is not live: it has been revoked or was never issued into a registry.",
    detail="The binding {said} is in state {state}.",
    args=("said", "state"),
    hint="A binding is revoked when its key is lost or retired. The holder issues a new one.",
)

BINDING_OUT_OF_WINDOW = ErrorCode(
    "e.proof.binding.window.f",
    "The derivative would be valid outside the holder binding's validity window.",
    detail="The derivative would run from {start} to {end}, and the binding holds from {valid_from} "
           "to {valid_until}.",
    args=("start", "end", "valid_from", "valid_until"),
    hint="A derivative must not outlive the key binding it carries, or its cnf would name a key "
         "the holder no longer vouches for.",
)

BINDING_TIME_MALFORMED = ErrorCode(
    "e.input.format.binding.time.f",
    "A time in the holder binding is not an RFC 3339 date-time.",
    detail="The binding's {field} is {text!r}, which does not parse as a date-time.",
    args=("field", "text"),
    hint="The bindkey-private schema declares these as format date-time, but heti validates "
         "without a format checker, so a malformed value can arrive here and is refused by name.",
)

NO_CREDENTIAL_TYPE = ErrorCode(
    "e.input.format.attestation.vct.f",
    "That credential declares no type, so there is nothing to record it as.",
    detail="The verified credential's vct is {found}, and an SD-JWT VC's vct is a non-empty "
           "string.",
    args=("found",),
    hint="SD-JWT VC makes vct required. A foreign-evidence record names the credential's type, "
         "so one without it is refused rather than recorded with a guess.",
)

ISSUER_MALFORMED = ErrorCode(
    "e.input.format.attestation.iss.f",
    "The credential's iss is present but is not an issuer name.",
    detail="iss is {found}, and when present it must be a non-empty string.",
    args=("found",),
    hint="An absent iss is legal when x5c carries the issuer. A present but empty or non-string "
         "one is not, and recording it as absent would hide what the credential actually said "
         "(Copilot on #7).",
)

# --- the mDoc derivation (@graxmlag) ---

NOT_A_DOCUMENT_SIGNER = ErrorCode(
    "e.input.format.certificate.ds.f",
    "The signing certificate is not an ISO 18013-5 document signer.",
    detail="The certificate {subject} does not carry the critical document-signer extended key "
           "usage 1.0.18013.5.1.2.",
    args=("subject",),
    hint="An mDoc's MSO is signed under a document signer that chains to an IACA. demo-ca's "
         "document_signer profile issues one over the reissuer AID's key; an SD-JWT leaf is not one.",
)

CORE_DATE_INVALID = ErrorCode(
    "e.input.format.acdc.core.date.f",
    "A date in the SEDI Core is missing or not in the form its schema gives.",
    detail="The Core's {field} is {value}: {reason}.",
    args=("field", "value", "reason"),
    hint="Sam's schema gives each date as an RFC 3339 date-time with an offset and the time zero "
         "('time MBZ'), e.g. 2002-08-22T00:00:00.000000+00:00. issuedDate and expirationDate must "
         "be disclosed, because they bound every derivative (Codex on #8).",
)

CORE_NOT_IN_FORCE = ErrorCode(
    "e.proof.core.window.f",
    "The derivative would fall outside the SEDI Core's own validity.",
    detail="The derivative would run from {start} to {end}, and the Core holds from {issued} to "
           "{expires}.",
    args=("start", "end", "issued", "expires"),
    hint="A derivative may not start before the Core was issued or outlive its expiry, the same "
         "rule as the binding's and the signer's windows.",
)

DS_NOT_UNDER_IACA = ErrorCode(
    "e.proof.chain.ds.f",
    "The document signer is not issued by the configured IACA.",
    detail="The document signer {subject} does not chain to the IACA {iaca}.",
    args=("subject", "iaca"),
    hint="An mDoc's trust comes from the IACA its document signer chains to. A self-signed DS, or "
         "one from another CA, over the right key would still be refused by every reader.",
)

IACA_NOT_A_ROOT = ErrorCode(
    "e.input.format.certificate.iaca.f",
    "The configured IACA is not an ISO 18013-5 IACA root.",
    detail="{subject} {reason}.",
    args=("subject", "reason"),
    hint="An IACA is self-signed, a CA with pathLenConstraint 0, and allows keyCertSign and cRLSign, "
         "each critical; demo-ca's iaca_root profile issues one.",
)

# --- the W3C VC derivation (@i6ixxd5b) ---

DID_DOCUMENT_INVALID = ErrorCode(
    "e.input.format.did.document.f",
    "The issuer's DID document is not the plain did:web document this derivation signs under.",
    detail="The DID document {reason}.",
    args=("reason",),
    hint="It must be a did:web document with exactly one Multikey method, id <did>#<key qb64>, over "
         "the reissuer AID's current Ed25519 key, listed for assertionMethod, and alsoKnownAs a "
         "did:webs of that AID; did_web_document builds one.",
)

DID_DOCUMENT_UNANCHORED = ErrorCode(
    "e.proof.did.document.unanchored.f",
    "The issuer's DID document has not been anchored in the reissuer's key history.",
    detail="No event in {aid}'s KEL seals the digest {digest} of the DID document.",
    args=("aid", "digest"),
    hint="The document is root-attested like every certificate (D2): anchor_document writes its "
         "digest into the reissuer's KEL before anything is signed under it.",
)

CORE_UNTARGETED = ErrorCode(
    "e.input.missing.core.issuee.f",
    "The SEDI Core names no holder AID, so a W3C VC has no subject to bind to.",
    detail="The Core {said} gives {issuee} as its issuee, and a W3C VC's subject must be the "
           "did:webs of an AID.",
    args=("said", "issuee"),
    hint="On the W3C leg the holder binding is the subject: the did:webs of the AID copy k was "
         "issued to (@i6ixxd5b). An untargeted Core cannot supply one.",
)

CONTEXT_DIGEST_MISMATCH = ErrorCode(
    "e.proof.context.digest.f",
    "A vendored JSON-LD context does not match the digest it is pinned to.",
    detail="The context for {url} has SHA-256 {actual}, and it is pinned to {expected}.",
    args=("url", "expected", "actual"),
    hint="A signature is over the canonical form a context produces, so an edited context changes "
         "what is signed. Restore the file, or re-vendor it from its URL and update the pin in "
         "w3c.CONTEXTS.",
)

# --- verifying the W3C VC (@79jk0f9c) ---

CONTEXT_NOT_ALLOWED = ErrorCode(
    "e.input.format.context.unlisted.f",
    "The credential's @context is not the exact list of contexts this verifier accepts.",
    detail="The @context is {found}, and it must be exactly {expected}.",
    args=("found", "expected"),
    hint="VC Data Integrity §4.6: a verifier accepts only the context URLs it knows, in order, and "
         "loads them from pinned copies. An inline or extra context could undefine a term, and a "
         "field whose term is undefined drops out of what the proof signs.",
)

PROOF_UNSUPPORTED = ErrorCode(
    "e.input.format.proof.shape.f",
    "The credential's proof is not the one Data Integrity proof this verifier accepts.",
    detail="The proof {reason}.",
    args=("reason",),
    hint="It must be one DataIntegrityProof, cryptosuite eddsa-rdfc-2022, proofPurpose "
         "assertionMethod, with created, verificationMethod and a base58btc proofValue and nothing "
         "else. These are checked before canonicalization, which is the expensive step.",
)

ISSUER_UNEXPECTED = ErrorCode(
    "e.proof.issuer.unexpected.f",
    "The credential is not signed under the issuer the caller expects.",
    detail="The credential {reason}.",
    args=("reason",),
    hint="The caller names the DID it trusts and supplies that DID's resolved document. The "
         "credential's issuer must be that DID, and its proof must name one of that document's "
         "assertion methods.",
)

OFF_SHAPE = ErrorCode(
    "e.input.format.attestation.shape.f",
    "The credential is not in the exact shape its issuer writes.",
    detail="At {path}, the credential {reason}.",
    args=("path", "reason"),
    hint="eddsa-rdfc-2022 signs the canonical RDF, not the JSON, and many JSON edits leave the "
         "RDF unchanged: an undefined term drops out, and a boolean sent as a string "
         "or a value wrapped in a list gives the same quad. So every member is pinned to the shape "
         "derive_sedi_core_w3c writes, and anything else is refused rather than read.",
)

DI_SIGNATURE_INVALID = ErrorCode(
    "e.proof.attestation.sig.di.f",
    "The credential's Data Integrity signature does not verify.",
    detail="The eddsa-rdfc-2022 signature does not verify under {method}.",
    args=("method",),
    hint="Either a signed value was changed, or the proof was made by a key other than the one the "
         "issuer's document names.",
)

VALIDITY_MALFORMED = ErrorCode(
    "e.input.format.attestation.time.datetime.f",
    "The credential's validity window is not two XML Schema date-times with an offset.",
    detail="{field} is {found}, and it must be an xsd:dateTimeStamp such as "
           "2026-11-04T00:00:00Z.",
    args=("field", "found"),
    hint="Our issuer always writes validFrom and validUntil, in UTC, so a missing or malformed one "
         "is refused rather than read as unbounded.",
)

VALIDITY_INVERTED = ErrorCode(
    "e.input.format.attestation.time.window.f",
    "The credential's validity window ends before it starts.",
    detail="validFrom is {start} and validUntil is {end}.",
    args=("start", "end"),
    hint="Checked before any leeway is applied: leeway widens both ends, so a window that ends a "
         "few seconds before it starts would otherwise hold at a moment between them (review).",
)

# --- the canonicalization door (@95528re3) ---

CANONICAL_TOO_DEEP = ErrorCode(
    "e.input.range.jsonld.depth.f",
    "That document nests deeper than I will canonicalize.",
    detail="It nests more than {limit} levels deep.",
    args=("limit",),
    hint="Checked first and without recursion, so that measuring the document's size cannot run "
         "out of stack. A credential this repo writes is four levels deep.",
)

CANONICAL_NOT_JSON = ErrorCode(
    "e.input.format.jsonld.json.f",
    "That document is not JSON, so I will not canonicalize it.",
    hint="It holds a key that is not a string, or a value strict JSON has no form for, such as a "
         "set, NaN, the infinity json.loads makes of 1e999, or text with a lone surrogate.",
)

CANONICAL_INLINE_CONTEXT = ErrorCode(
    "e.input.format.jsonld.context.inline.f",
    "That document carries an inline @context, and I canonicalize only under contexts named by "
    "URL.",
    hint="A URL is loaded from a pinned, vendored copy or refused; an inline context is neither, "
         "and its terms can redefine the document or expand it far past the size bound. Name the "
         "context by a URL the loader pins.",
)

CANONICAL_UNPINNED_CONTEXT = ErrorCode(
    "e.input.format.jsonld.context.unpinned.f",
    "That document names a context I have no pinned copy of, so I will not canonicalize it.",
    detail="It names {found}, and the only contexts I load are {pinned}.",
    args=("found", "pinned"),
    hint="Contexts load only from vendored files checked against their SHA-256, never from the "
         "network, and the door refuses any other name before JSON-LD processing starts, so the "
         "answer cannot depend on what an earlier canonicalization left cached (@2zt6jlu7).",
)

CANONICAL_TOO_LARGE = ErrorCode(
    "e.input.range.jsonld.size.f",
    "That document is larger than I will canonicalize.",
    detail="Its compact JSON is at least {size} bytes, and the bound is {limit}.",
    args=("size", "limit"),
    hint="The bound is a flood guard, checked before JSON-LD expansion begins. A credential this "
         "repo writes is about 2 kB, and canonicalization's cost grows at least with size.",
)

CANONICAL_WORK_EXCEEDED = ErrorCode(
    "e.input.range.jsonld.work.f",
    "Canonicalizing that document would take more work than I will spend on it.",
    detail="RDFC-1.0's N-degree hashing exhausted its budget of {budget} units.",
    args=("budget",),
    hint="Blank nodes whose references are symmetric make RDFC-1.0 recurse over their "
         "permutations, so a document of a few hundred bytes can cost seconds (Fujie and Suzuki, "
         "arXiv:2611.04461). The budget is counted inside the algorithm, so the work stops when it "
         "runs out, and the same document is refused on every machine.",
)
