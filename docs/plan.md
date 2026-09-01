# The build plan: from a SEDI ACDC to an SD-JWT VC a European verifier accepts

*Written 2026-08-28; superseded in part the same day and left standing as the record of the
sequence rather than of the state.*

---

**Read this first — where the work actually is, as of 2026-08-28.**

M1–M5 all landed, and then three passes went well beyond them. **This file no longer describes the
codebase.** For the current state, in this order:

1. [`vector-tranche.md`](vector-tranche.md) — the nine-item programme built after the milestones,
   all nine done, each with what it found and where the plan was wrong. **Its "What is next" section
   is the answer to "what should I do?"**
2. [`threat-model.md`](threat-model.md) — trust boundaries, the refuse/report/ask doctrine, and a
   register of seventeen findings with dispositions and interop costs.
3. [`../this.i`](../this.i) — every decision, with what was rejected and what it cost.

**546 tests at 100% branch coverage**, against eight real European credentials, RFC 9901's own
published example, seventeen shapes from the IETF reference implementation, and the Token Status
List draft's six published vectors.

*What this file is still good for:* why the milestones are in this order, why the fixture is
`sedi-age`, why the signer is P-256 and the header carries `x5c`, and what was deliberately left
out. The "deliberately absent" section at the bottom is **stale** — revocation and key binding were
both built after it was written.*

---

*Originally written 2026-08-28. The legal ground under this is
[`bakobo/interop docs/eidas-arf-interop-story-2026-08-27.md`](../../interop/docs/eidas-arf-interop-story-2026-08-27.md);
the repo's own reasoning is in [`this.i`](../this.i). This file is the sequence, the oracles, and
what counts as done.*

---

## What is being built, in one paragraph

Bakobo, as the bridging party, verifies a Utah SEDI credential KERI-natively and then issues its
own short-lived SD-JWT VC attesting to what it verified. That artifact is an **electronic
attestation of attributes** in eIDAS 2's own terms (Art. 3(44) — "an attestation in electronic form
that allows attributes to be authenticated", with no issuer restriction), signed under an X.509
identity whose key lifecycle is governed by a KERI AID. It is never PID, and it is not qualified.
The complementary direction — verifying an SD-JWT VC issued in Europe — rides on the same
machinery and lands later in the sequence.

## Two decisions already made, so they are not re-litigated per milestone

**The signer is P-256, not Ed25519.** ARF v3.0.0 `OIA_03` binds wallets, providers and relying
parties to the ECCG Agreed Cryptographic Mechanisms v2.0, and that list agrees EC-DSA and omits
EdDSA entirely. ETSI TS 119 312 v2.1.1 (June 2026) does recommend EdDSA, and says in its own
Table 2 NOTE 1 that it is doing so independently of the ECCG list — which is exactly the kind of
divergence that does not help you in front of a verifier. heti gained `Algorithm.P256` for this
(`heti this.i` @xln7d5dw), which required two fixes in `bakobo/keripy` first: carrying a facet's
algorithm across rotation, and letting an encrypted key store hold a non-Ed25519 seed.

**The token carries `x5c`, not `x5u`.** CIR 2026/1731 mandates `x5u` + `x5t#S256` for **PID only**,
and is silent for EAAs; HAIP 1.0 §6.1.1 fills that silence with `x5c`, chain inline. Since nothing
this repo emits can ever be PID, `x5c` is what applies — and it is the cheaper build, deleting a
certificate-hosting endpoint, a fetch, an SSRF surface and a set of network-failure branches.
Recorded as `this.i` @5vqx6k.

---

## The fixture, and why it is this one

`bakobo/schema` `sedi-age/` — a SEDI age attestation. An ACDC v2 **aggregate** section (`acg`) of
individually-blinded boolean flags, `ageOver13/16/18/21/55/65`, each block carrying its own nonce
`u` and SAID `d`, with a ready-made `examples/prove-over-21.json`. The schema's own description
says it was shaped to match the ISO mDL `age_over_NN` element.

It is the right fixture for three reasons. The mapping to SD-JWT is near-identity: an ACDC blinded
block `{d, u, ageOver21: true}` and an SD-JWT disclosure `[salt, "age_over_21", true]` with its
digest in `_sd` are the same construction — salted hash, selectively revealed. Age verification is
the ARF's own canonical use case, so the demo lands on something a European audience already
recognises. And the attribute set is small enough to drive to 100% branch coverage without the
fixture becoming the work.

**The known risk — settled 2026-08-28, and the answer is no.** heti's verifier accepts two message
ilks and an aggregate is not among them:

```python
_ACDC_ILKS = (Ilks.acm, Ilks.act)   # src/heti/anchored/produce/verifying.py:39
...
if serder.ilk not in _ACDC_ILKS:    # :171
    raise errors.NOT_AN_ACDC(cause=f"ilk {serder.ilk} is not an ACDC message")
```

So a `sedi-age` credential — an ACDC v2 aggregate, `Ilks.acg` — is refused as not an ACDC at all.
The pinned keripy *does* carry aggregates (`acdcagg()` at `keri/acdc/messaging.py:282`), so the
substrate is there and heti has simply never grown the surface; it issues via `acdcmap`, the `acm`
ilk, and mentions aggregates nowhere in its source.

heti also refuses edge-bearing ACDCs by name (`verifying.py:127`, its tick `2esz`), which
independently rules out `sedi-present-age-portrait` — that one carries I2I edges to `sedi-id` and
`sedi-age`.

**Taking the fallback, and not widening heti unilaterally.** Adding `Ilks.acg` to that tuple is a
one-line change and would be the wrong one on its own: the `A` section has different semantics from
`a`, blinded aggregate blocks are judged differently, and heti's whole posture is that it refuses
rather than half-verifies. Widening the ilk list without working through aggregate semantics would
buy a green test and a false verdict. Tracked as ticks `5uf2` (the decision) and `7o46` (re-point
the fixture once it lands).

> **Superseded 2026-09-01.** heti settled this on 2026-08-28 in `189ade0`, and did it the way this section asked for rather than the way it warned against: `_ACDC_ILKS` gained `acg`, and `_aggregated` was added alongside, enforcing that an aggregate derives the AGID it presents itself under — a check keripy does *not* make, because an ACDC's SAID is computed over its most compact form and so does not cover the label a disclosure presents. This repo's pin moved to `bee476f` in `dff495d`, so the refusal quoted above no longer happens here.
>
> One thing this section did not anticipate, and it is why `7o46` did not simply fall out of the pin bump: **heti verifies aggregates but does not issue them.** `Registry.issue` builds `messaging.acdcmap` and nothing else, so there is no heti API that mints an `acg`. The real `sedi-age` schema requires `rd`, so it wants a registry it cannot yet be issued into. The path taken instead is the one heti's own suite uses to test this: build the aggregate with keripy's `Aggor(makify=True)` and `acdcagg`, anchor it directly in the issuer's KEL with `facet.anchor(seals=({"d": acdc.said},))`, and verify it registry-lessly to the `anchored` state. That gives a real KERI-verified aggregate without a registry, at the cost of a fixture whose schema is `sedi-age`-shaped rather than `sedi-age` itself.

**Fallback if M1 says no:** heti's own GCD 3.0.0 end-to-end chain (`tests/produce/test_end_to_end.py`,
the `life` fixture) is a real, verified, witnessed credential. The mint does not care what the
attributes mean, so the pipeline can be proved on GCD and re-pointed at `sedi-age` when heti grows
aggregates. Losing the fixture would cost the demo its story, not the milestone its evidence.

---

## Milestones

Each ends in something demonstrable. Each is gated by tests before it counts. TDD throughout, at
the 100% branch coverage this estate uses — and note that the gate is in `addopts`, so it fires on
every local run and not only in CI.

### M1 — It verifies

Load a SEDI age ACDC and its TEL from bytes, verify it through heti, and read the disclosed blocks
out as structured data.

*Entry points:* `Lockbox.verify_acdc(acdc=, tel=, recency=)` returns an `AcdcVerdict`. Note it
requires an open lockbox and the issuer's OOBI already resolved, and that `recency` has no default
— a caller must state how stale an observation it will accept. The verdict carries `said`, `schema`,
`state`, `registry` and `rules` but **not** attributes, so reading the payload is a second step
via `serdering.SerderACDC(raw=...).sad`.

*Success:* verification passes on the good fixture and fails closed on a tampered one; withheld
blocks are reported as withheld rather than absent; the aggregate question above is answered in
writing, with the fallback taken if the answer is no.

*Demonstrable:* the `heti` TUI showing the credential and its standing.

### M2 — It mints

A pure mapping from the ACDC aggregate to a disclosure set, then a well-formed SD-JWT.

Two stages, deliberately separated: the mapping is a pure function over parsed JSON with no crypto
and no I/O, so it can be property-tested hard; the assembly is salt, digest, sort, concatenate.

*Success, and this is the non-negotiable one:* an **independent** implementation verifies our
output and recomputes every digest. `sd-jwt` from the IETF reference implementation, as a dev
dependency, is the oracle — it generated the examples in RFC 9901. Property tests: every disclosed
block yields exactly one disclosure, every withheld block yields none, and the mapping is total
over the schema. This is `this.i` @olymsor, and it exists because heti's own suite records the
cost of not having it (its tick `7252`: no KEL from a non-heti implementation has ever been
verified, so a bug shared between producer and verifier hides in both).

*Demonstrable:* paste the token into a public SD-JWT debugger and watch the disclosures resolve.

### M3 — It is EU-shaped

Add `vct`, `iss`, a short `exp`, `cnf`, and sign with a P-256 key whose certificate chain rides in
`x5c`.

*Depends on:* the heti ECDSA work, which is done (`heti` @xln7d5dw). This is why that came first.

*Watch the encodings — they differ, and the difference is silent.* Per RFC 7515, `x5c` is
**standard** base64 over the DER and explicitly not base64url; `x5t#S256` is **base64url**,
unpadded, of the SHA-256 over the DER. Confirmed empirically 2026-08-28: a single self-signed
P-256 certificate produced an `x5c` value containing both `+` and `/`, which base64url would have
rendered differently and no test comparing lengths would have caught. Assert both against a
fixture.

*joserfc caps the protected header at 512 bytes, and `x5c` blows through it.* Found in the same
smoke test: signing succeeded and `extract_compact` then raised `ExceededSizeError` on a header
carrying one self-signed certificate. `JWSRegistry.max_header_length` is writable and raising it
makes sign, extract and verify all round-trip with a large chain. So the mint and the verifier
must share a configured registry — which they should anyway, since the verifier needs a header
allowlist (below) and a registry is where that lives. Left at the default this would have surfaced
as a mysterious failure in M5 against real EU tokens, whose chains are longer than anything we
mint.

*Also decide here:* `typ`. Draft-18 wants `dc+sd-jwt`; `vc+sd-jwt` is now a **W3C**-registered
media type, so emitting it claims someone else's registration. Mint `dc+sd-jwt`, accept both on
ingest (`bakobo/interop` tick `7ytt`).

*Success:* a verifier that knows nothing about KERI validates the token end to end from the chain
in the header alone; `exp` is short; `cnf` binds a holder key when one is supplied.

### M4 — KERI governs the signer

The certificate's lifecycle anchored to a KERI AID, with the KEL as audit root — VVP's foundation
mode, generalized from SHAKEN to JOSE.

*Prior art is thinner than it looks and should be cited honestly.* VVP -02 §7.2 is the real
statement of the idea and it was dropped in -04. `draft-hood-agtp-lei-00` does define ASN.1 for an
AID in an X.509 extension, but it is an unreviewed individual submission with a `TBD` OID, and it
is the only IETF document that cites `draft-ssmith-keri` at all. keripy has no X.509 code
anywhere. So this is establishing a pattern, not profiling one — which is worth saying plainly in
the mini-spec rather than claiming novelty or claiming precedent.

*Design options are sketched, not chosen* — anchoring the cert digest in an `ixn` seal, deriving
the cert key from the AID's current signing key, publishing alongside did:webs, or a delegated-AID
CA. The first two compose and are the cheap combination for a KERI-aware counterparty; the last is
the only one that reaches an X.509-only verifier, at the cost of rebuilding a CA.

*Success:* a test proves the certificate is anchored in the KEL and that rotating the AID forces
certificate rotation. Feeds `bakobo/interop` tick `3dsq`.

### M5 — It round-trips

Verify an SD-JWT VC we did not mint.

*Trust anchors are two jobs, not one.* TS 119 612 trusted lists now carry only QEAA providers;
everything else moved to a TS 119 602 List of Trusted Entities that no Python library parses
(`bakobo/interop` tick `4c56`). pyHanko has the only correct TS 119 612 implementation, anchored
to the certificates published in OJ C/2026/1944 — but it *collects* non-fatal errors rather than
raising, so it must sit behind a narrow interface tested against a recorded fixture rather than
against the network, or the coverage gate will be met by paths nobody exercised.

*Success:* verify a real third-party test vector; reject tampered, expired and wrong-issuer
variants by name.

*Done, 2026-08-28, and the vector earned its place immediately.* `tests/vectors/` holds an EHIC
attestation from the European Commission's own reference issuer, obtained through an OpenID4VCI
pre-authorized-code flow at `issuer.eudiw.dev`. It was refused on arrival: the credential uses
**recursive disclosures**, where a disclosed value carries its own `_sd` array and vouches for
further disclosures the outer payload never names. RFC 9901 allows that and the verifier only read
the top level, so a credential from the EU's own issuer looked like a forgery. Every synthetic
fixture had agreed with us because we wrote both sides.

It also confirmed three choices independently: `typ` is `dc+sd-jwt`, the signature is `ES256`, and
the chain rides in `x5c` — for an EAA, exactly as §2 argued from the legal text.

---

## Sequencing rationale

M1 before M2 because a mint fed by an unverified credential is a liability, and fail-closed is
easier to build in than to retrofit. M2 before M3 because the disclosure algebra is where the
subtle bugs live and it deserves an oracle before signatures obscure it. M3 before M4 because a
correct token signed by an ungoverned key is useful and a governed key producing a malformed token
is not. M5 last because it is the only milestone with no dependency on the others and can absorb
schedule pressure without blocking anything.

M1–M3 is the demonstrable core. M4 is where this stops being a format exercise and becomes the
thing nobody else has shipped.

## What this plan does not cover

Anything that talks to a certified EUDI Wallet Unit, in either direction. That needs a registered
relying party or attestation provider, an access certificate and a registration certificate, and
all three need an establishment in a Member State — which is the separate subsidiary initiative,
not this repo. See the interop memo §1 and §2.2.

---

## What was learned building it

Recorded here because a plan that does not say where it was wrong is worth less on the second
reading than on the first.

**M4's certificate cannot be self-signed, and that turned out to be the right shape.** heti never
surrenders a private key, so `CertificateBuilder.sign` cannot be handed one. The certificate is
therefore issued by an authority *over* the AID's key rather than by the key itself — which is
what a chain wants anyway. The governance property comes from the subject key plus the KEL anchor,
so it does not depend on who the authority is, and whether that authority is itself a delegated
AID stays an open question rather than a blocker.

**A KERI digest seal carries a `Diger`, not a hex string.** heti refuses anything else, correctly:
a seal whose `d` is not self-describing leaves a later reader unable to tell what produced it.

**heti's `events()` reports a seal count, not the seals.** Right for a screen, not enough for an
audit root — a log whose entries cannot be read is not one. The anchor search parses the stream
`kel()` exports rather than reaching into heti's store.

**The two ACDC shapes disclose differently, and the aggregate is the better one.** An aggregate
carries a nonce per blinded block, so a disclosure's digest can be a function of something the
issuer already committed to. An attribute block has one nonce for the whole block, so the mint
generates salts and that binding is lost. This is a second, independent reason to want `Ilks.acg`
support beyond the SEDI fixture (ticks `5uf2`, `7o46`).

**joserfc's 512-byte header ceiling is not theoretical.** One certificate lands at 505 bytes and
two at 916, which is why nothing caught it until a chain appeared.

## What is deliberately absent

**Revocation checking.** No CRL, no OCSP, no status list. The verifier's module docstring says so
at the top. Our own derivatives are short-lived by construction, which makes the gap survivable
for what we mint and does nothing for what we consume.

**Key binding.** A presentation carrying a KB-JWT is refused rather than ignored, because
accepting one whose holder proof was never checked is worse than not supporting the flow.

**Trust-anchor sourcing.** Anchors are injected. TS 119 612 now carries only QEAA providers, and
the TS 119 602 LoTE that carries everything else has no Python implementation (tick `4c56`).

**RFC 5280 policy processing**, and **OCSP**. Everything else in path validation is now done —
signatures, entitlement, validity, `pathLenConstraint`, and name constraints for DNS, email and
URI, with unimplemented constraint forms refused rather than skipped. Policy processing is declined
because it is a state machine that is easy to get subtly wrong and nothing in the EU chain would
exercise it; OCSP because no certificate in that PKI offers a responder, so it could only ever be
tested against our own mock. `pyhanko-certvalidator` is the escape hatch, with the caveat that it
pulls `oscrypto`, unreleased since 2022. See `this.i` @kfjykq3v.
