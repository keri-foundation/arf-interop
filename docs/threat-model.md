# Threat model, and the register of what we found

*Written 2026-08-28, after the hardening pass in `b94917a`. Kept current: a finding that changes
the verifier gets a row here in the same commit.*

This exists because the findings were arriving faster than the reasoning behind them, and because
several of them could not be fixed the obvious way without refusing credentials the European
Commission actually issues. That tension is the substance of this document. The register at the
bottom is the audit trail; the doctrine in the middle is how to decide the next one.

---

## What is being defended, and against whom

The verifier's job is to turn a string somebody handed us into a set of claims a relying party may
act on, and to refuse when it cannot honestly do that. Everything below follows from taking the
input as hostile and the network as untrusted.

**The token is attacker-controlled in full.** Every byte — header, payload, signature, disclosures,
key-binding JWT, and the `x5c` chain itself. A chain that validates proves that *some* certificate
under a trusted anchor signed this. It proves nothing about which one, or what that certificate was
issued for. Treating "the chain validated" as "the issuer is who it says" is the mistake that
produced the most serious finding here.

**The anchors are the only trusted input.** They arrive by a decision the caller made out of band.
Nothing in a token can add to them, and a token that would need a new one is refused rather than
accommodated.

**Fetches are the caller's, not ours.** Status lists and CRLs are resolved by a callback the caller
supplies. This is a privacy boundary before it is a testing convenience: a status-list request tells
an issuer when and where a credential was presented, which is the correlation hazard the whole
bridging-party design is gated on. It is also a security boundary — the verifier makes no outbound
request, so there is no SSRF surface in it at all.

**Whatever comes back from a fetch is attacker-controlled too.** A status list is verified against
the same anchors as a credential, and bound to the URI the credential named. An out-of-date CRL is
a refusal rather than an absence of revocations, so an outage at a CA cannot be converted into
silent acceptance of a revoked signer.

**Out of scope, and named so.** We do not defend the caller's anchor store, the holder's device, or
the issuer's key material. We do not attempt traffic analysis resistance beyond not making the
requests ourselves. RFC 5280 certificate policy processing is declined on the record (`this.i`
@kfjykq3v) rather than half-built.

---

## The doctrine: refuse, report, or ask

Every finding lands in one of three dispositions, and choosing among them is the whole difficulty.
The rule that decides it:

**Refuse** when the specification is unambiguous *and* no real-world issuer violates it. Cost of
being wrong here is an interop failure that looks like a security posture, which is the worst kind
because it is invisible until a real credential arrives.

**Report** when the check cannot be performed against real-world data at all. The verdict carries a
field saying so. The caller is never left to infer it from silence.

**Ask** when strictness is right for some deployments and fatal for others. A keyword argument
turns the report into a refusal. The default is whatever verifies the credentials the EU actually
issues; the strict setting is one argument away and documented next to the field it hardens.

**The invariant that holds all three together: nothing is ever silently tolerated.** There is no
case where a check was skipped and the verdict looks the same as if it had passed. If that property
ever breaks, the doctrine has failed, whatever the individual decision was.

The unwelcome corollary is that a caller who reads only `verify_eaa` returning without an exception
is getting a weaker guarantee than one who reads the verdict. `Verdict.caveats` closes that: every
"report" path emits a `w.` code from the same registry as the errors, so a caller can log the set,
assert it is empty, or match a prefix without knowing which booleans exist this month. `strict=True`
refuses instead of reporting.

**What strictness costs, measured rather than estimated.** With the Commission's own CRL supplied,
`strict=True` refuses all six of its credentials, and the thing that stops every one of them is
`ISSUER_UNBINDABLE` — F1 below, seen from the other side. Relax that and the EHIC credential is
still refused for `KEY_BINDING_ABSENT`. Two independent reasons a real European credential cannot
be verified strictly, both in `tests/test_caveats.py` as rows rather than as claims.

---

## Why we are stricter than the field, and what it costs

Five open-source implementations were read during this work. Ours is materially stricter on
certificates — name constraints, CRL staleness-as-refusal, ambiguous anchors, path length — and was
materially weaker on claim binding until `b94917a`. Neither of those is a coincidence: we started
from X.509 and they started from JOSE.

Strictness has a real price, and it has already been paid twice:

**The recursive-disclosure refusal.** Our verifier read only the top-level `_sd`, which every
synthetic fixture agreed with because we wrote both sides. The Commission's own EHIC credential
uses recursive disclosures, which RFC 9901 permits, and we refused it as though it were forged.

**The `iss`-binding trap.** The EU's own Kotlin library documents an `iss`-to-certificate-SAN match
as its contract. Implementing that as a hard rule would refuse all six of the credentials the
Commission's *preprod* reference issuer gave us, because none of `PID DS - 002`'s certificates
carries a subjectAltName. The obvious hardening and the observable world disagree, and the world
wins by default with the hardening one argument away.

**And then the same rule, implemented, refused a genuine credential — see F11.** A PID from the
Commission's *dev* issuer does carry a SAN, as a `dNSName`, and we compared it to an `https://`
`iss` as a string. So the corrected claim is narrower and more useful than the one this document
first recorded: the EU's PKI is inconsistent about subjectAltNames across its own signers, binding
is achievable there rather than theoretical, and a verifier has to handle both forms and both
absences.

The lesson that generalizes: **a strictness rule is only safe to make hard once it has been run
against artifacts nobody here produced.** That is what the vector tranche is for, and it is why
every finding in the register below has an interop-cost column.

---

## Register

Ten findings from the pass of 2026-08-28. Each was reproduced against our code before being
believed; several plausible reports from the same review were already closed by `ac8648d` and are
not listed. Codes are the ones in `src/arf_interop/errors.py`.

### F1 — Issuer impersonation: `iss` was never bound to the certificate

**Severity: critical.** We walked the chain rigorously and then reported an `iss` the certificate
never asserted. Demonstrated with a leaf issued to `CN=Mallory Ltd RP`, SAN
`https://mallory.example`, signing a credential claiming `iss: https://pid-provider.gov.example` —
accepted, with the verdict reporting Mallory's claim as the issuer. In a national PKI there are
thousands of legitimate end-entity certificates under one anchor, held by relying parties and
wallet providers, so any of them could have done this.

**Disposition: refuse, report and ask, all three.** A mismatch is always `ISSUER_NOT_CERTIFIED`. An
absent SAN reports `Verdict.issuer_bound == False`. `require_issuer_binding=True` turns that into
`ISSUER_UNBINDABLE`.

**Interop cost of going further:** total. A hard requirement refuses every credential the EU
reference issuer emits.

### F2 — Token type confusion: a status list replayed as a credential

We checked `typ` on the key-binding JWT and on the status list, and never on the credential. The
EUDI stack signs status lists, request objects and wallet attestations with the same PKI, so any of
them presented as a credential passed the chain walk and the signature check.

**Disposition: refuse** — `WRONG_TOKEN_TYPE`. Both `dc+sd-jwt` (draft-18) and `vc+sd-jwt` (issuers
predating the rename) are accepted. **Interop cost: none observed**; all six EU credentials carry
one of the two.

### F3 — Status-list substitution: the list's `sub` was unbound

A status list was verified against the anchors and then believed, without checking that its `sub`
was the URI the credential named. Anyone able to influence that fetch — DNS, a proxy, a
compromised CDN, or an issuer with more than one list — could serve a different, genuinely signed,
anchor-valid list whose bit at that index happens to be clear.

**Disposition: refuse** — `STATUS_LIST_MISMATCH`. **Interop cost: none**; the check only runs when
a caller supplied a resolver at all.

### F4 — Vacuous key binding

`require_binding=True` with no `audience` and no `nonce` returned `holder_bound=True` having
verified that *some* holder signed *something* at *some* time. Replay across verifiers and across
days was unconstrained, and the verdict said the presentation was bound.

**Disposition: refuse** — `BINDING_UNDERSPECIFIED`, raised at the caller rather than at the
credential. **Interop cost: none**; it is a misuse of our own API.

### F5 — `nbf` was never read

A credential valid from 2030 verified today. `exp` and `iat` were checked and the third temporal
claim was not.

**Disposition: refuse** — `NOT_YET_VALID`. **Interop cost: none observed**; no harvested credential
carries an `nbf` in the future.

### F6 — Non-integer time claims escaped as `TypeError`

`{"exp": "soon"}` crashed with a bare `TypeError` carrying no error code, breaking the invariant
`tests/test_registry.py` asserts globally: every refusal this library makes is coded.

**Disposition: refuse** — `MALFORMED_TIME`.

### F7 — `_sd` was not shape-checked

`{"_sd": "not-a-list"}` and `{"_sd": [42]}` reached the digest comparison as whatever they were.

**Disposition: refuse** — `MALFORMED_DIGEST_LIST`.

### F8 — Array markers carrying extra keys

RFC 9901 defines an array-element placeholder as an object whose *only* member is `...`. We read
the `...` and ignored anything beside it, so an attacker could smuggle data through a position a
verifier believes is a single digest.

**Disposition: refuse** — `MALFORMED_ARRAY_MARKER`.

### F9 — Unbounded recursion depth

Deeply nested recursive disclosures exhausted the Python stack and escaped as `RecursionError` —
again uncoded, and a cheap denial of service against any verifier that treats an uncaught exception
as different from a refusal.

**Disposition: refuse** — `TOO_DEEP`, at 64 levels. **Interop cost: none plausible**; the deepest
real credential we hold nests twice.

### F10 — A CA presented as its own signing leaf

A certificate with `BasicConstraints(ca=True)` placed at position 0 of `x5c` validated itself and
signed a credential, so possession of any intermediate key in the PKI was equivalent to possession
of an issuing identity.

**Disposition: refuse** — `NOT_A_SIGNING_CERTIFICATE`, from BasicConstraints and, where present,
KeyUsage. **Interop cost: none observed.**

---

### F11 — Our own fix for F1 refused a genuine EU credential

**Found by T3's vectors, three commits after the fix that caused it.** `PID DS - 03`, the
Commission's dev PID signer, carries a `dNSName` subjectAltName of `dev.issuer-backend.eudiw.dev`,
and the credential claims `iss: https://dev.issuer-backend.eudiw.dev`. We compared the two as
strings, so a real EU PID chaining to an anchor we already trust was refused as an impersonation.

**Disposition: fixed.** A subjectAltName URI is compared to `iss` whole; a `dNSName` is compared to
the *host* of an `https` `iss`, which is what draft-ietf-oauth-sd-jwt-vc §3.5 specifies and what the
EU's Kotlin library documents. Plain HTTP is not honoured for the DNS form, since an `iss` over a
channel anyone can rewrite would launder a downgrade into a verified issuer identity.

**Why it is in this register rather than quietly patched.** Half the value of a hard rule is that it
fails closed; the other half is that it fails closed *only on forgeries*. F1's fix satisfied the
first and not the second, and 100% branch coverage said nothing, because we had never written the
branch. It is the second time a real credential has taught this repo that a strictness rule is not
safe until it has met somebody else's bytes — the recursive-disclosure refusal was the first.

---

### F12 — A signed status list could expand to whatever the sender liked

**Found while vendoring T7's vectors.** `read_status_list` called `zlib.decompress` with no bound.
200 KB of compressed zeros is 200 MB, allocated before anything can object.

The chain walk runs first, so a hostile list needs a certificate under an anchor the caller trusts.
That sounds like a limit until you remember there are thousands of end-entity certificates under one
member-state anchor — the same observation that made F1 worth fixing. An issuer you trust to say
"revoked" is not thereby an issuer you trust to allocate memory in your process.

**Disposition: refuse** — `OVERSIZE_STATUS_LIST`, at 16 MiB, sixteen times the largest list the
specification's own test vectors use. Decompressed incrementally rather than with
`zlib.decompress(data, max_length=…)`, which truncates silently: a short list would answer questions
about indices past the cut with `STATUS_INDEX_OUT_OF_RANGE`, a refusal for the wrong reason pointing
at the wrong party. **Interop cost: none plausible.**

### F13–F17 — Six crashes a machine found that nobody had thought to write

**All from the generative rows in `tests/test_properties.py` (T8), across about two hours.** Each is
the same shape as F6 (`TypeError` on a non-integer time claim) and F9 (`RecursionError` on deep
nesting): an uncaught exception, outside the error contract, invisible at 100% branch coverage
because there was no branch to cover. A caller's `except BakoboError` catches none of them.

- **F13, an unusable public key.** A flipped bit in an EC point produces a certificate that loads
  and then raises a bare `ValueError: Invalid key` when anyone asks for the key. Now
  `UNUSABLE_PUBLIC_KEY`.
- **F14, a header that is valid JSON and not an object.** `"M0"` decodes to the byte `3`, which
  `json.loads` reads as the integer 3, and every reader downstream called `.get` on an int. Now a
  coded `MALFORMED_HEADER`, and the same check on the signed payload and the key-binding payload —
  a signature proves who wrote the bytes and nothing about their shape.
- **F15, lazy DER parsing.** `load_der_x509_certificate` parses lazily, so a certificate with a
  corrupt issuer name loads without complaint and raises `ValueError: error parsing asn1 value` from
  the middle of the chain walk. Fixed by materializing every field at the boundary — the same
  bound-before-you-trust rule the token size check follows.
- **F16, `status` and `cnf` read as objects without being checked.** `(claims.get("status") or
  {}).get("status_list")` reads `True` as truthy and calls `.get` on it. Both claims are
  attacker-influenced and can arrive as any JSON value. The idiom is common and is wrong wherever
  the value is not yours.
- **F17, a credential we could mint and could not verify.** A claim value containing `_sd`,
  `_sd_alg` or `...` produces a token our own verifier rejects — the verifier is right (RFC 9901
  §4.2.4.2 says a placeholder "MUST NOT" carry any other key), and the asymmetry was the bug. Now
  refused at the mint, where the party who can fix it will see it.

The lesson is narrower than "use fuzzing" and worth stating exactly. **Every one of these is a type
confusion at a layer boundary** — valid at the layer that produced it, unchecked at the layer that
consumed it. Base64 decodes, so JSON parses, so it must be an object. DER loads, so its fields must
read. The claim is called `status`, so it must be a status. Nothing in a review catches these
reliably, because reading code is how they got written.

---

---

## Two privacy leaks, which are not in the register above because they are not attacks

Neither of these lets anyone forge anything. What they let a verifier do is learn something the
holder did not disclose, which is a different kind of harm and belongs in a different list.

**The digest count was the shape of the credential.** `_sd` carried exactly as many entries as there
were disclosures, so its length was the number of selectively disclosable claims, readable without
disclosing any of them. RFC 9901 §10.4 names the case: a claim present only when a condition holds,
where its absence *is* the disclosure. Fixed with `minimum_digests`, a floor rather than a
sprinkling — random padding makes the count noisy, a floor makes different shapes produce identical
counts. Off by default, because decoys cost bytes in every token forever.

**The salts were never looked at, and they are not ours.** They are the `u` nonces of the ACDC
blocks a credential derives from, so the mint puts somebody else's randomness on the wire. A reused
salt makes two presentations linkable; a short one makes a boolean claim brute-forceable by anyone
who can hash two candidates. Both now refused at mint. The length floor is a length floor and not an
entropy test, and the code says so — eight of our own test fixtures had 4-to-10-character salts,
which is the finding as much as anything else.

---

## Disclosure: what we owe other people

**Nothing here is a CVE, and filing one would be wrong.** Every finding above is a defect in this
repository's own code, found before any release, in a private repo with no downstream consumers.
CVE identifiers exist to warn users of shipped software; there are none to warn. Filing would put
noise in a database that costs other people attention.

**Two observations about third-party code are worth reporting in good faith, and neither is a
vulnerability either.**

The EU's `eudi-lib-jvm-sdjwt-kt` documents `iss`-to-SAN binding as the contract of its x5c
verification path — `NimbusSdJwtVcVerifierFactory.kt:119-123` promises the key is used only "if it
is trusted & it contains a SAN DNS equal to `iss` FQDN". The implementation does not do this. It
passes the chain and the claim set to a caller-supplied `X509CertificateTrust` function and
believes whatever that returns. The delegation is defensible and the default fails closed
(`X509CertificateTrust.None` returns false, and a null trust raises
`UnsupportedVerificationMethod`). But a caller who writes the obvious trust function — walk to an
anchor, return true — gets F1 exactly, while reading documentation that says otherwise. That is a
contract-clarity defect worth an upstream issue.

And the Commission's issuers are inconsistent with each other: `PID DS - 002` on preprod carries no
subjectAltName, so the binding its own library documents is unperformable against those credentials,
while `PID DS - 03` on dev carries a `dNSName` and binds. Worth telling them, because it is the kind
of thing that gets discovered at conformance time by everyone independently.

**If we ever do find a real vulnerability in released software,** the route is the vendor's
security policy and coordinated disclosure, with the identifier coming from the vendor or MITRE at
their pace — not a CVE request from us. And per standing practice, Bakobo's outward communication
is Daniel's: findings get drafted here and he posts them.
