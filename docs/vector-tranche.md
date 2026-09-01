# The vector tranche: what other people's artifacts should force us to build

*Written 2026-08-28, after reading five open-source SD-JWT implementations. Each item carries its tick; this file is the reasoning and the exit criteria.*

The recurring lesson of this repo, now confirmed four separate ways: **100% branch coverage proves
every branch we wrote was executed, and says nothing about branches we never wrote.** Every real
gap so far — recursive disclosures, issuer impersonation, token type confusion — was invisible to a
suite at full coverage and became obvious the moment an artifact arrived from outside.

So the organising principle is not "more tests". It is **more producers**. Each item below brings
in bytes made by somebody who has never heard of us, and the work is whatever it takes to accept
them or refuse them for a reason we can defend.

## What is next

*All nine items are done as of 2026-08-28, at 546 tests and 100% branch coverage. This section is
the handover: if you are picking this repo up cold, start here.*

**Nothing in the EU-inbound direction is blocked on code.** The verifier reads eight real European
credentials from two of the Commission's issuer environments, and the last three passes closed
seventeen findings. The remaining work is in three piles, and they are not equally ready.

**The largest remaining gap: an outbound oracle that reads the EU profile.** *(Corrected 2026-08-31. This paragraph previously said "nothing this repo mints has ever been accepted by an implementation nobody here wrote", which is false and would have sent a cold reader to rebuild something that partly exists.)*

`tests/test_oracle.py:80` already has the IETF reference implementation's verifier accept a token our mint produced, end to end — the disclosures, the `~` framing and the signature are all shapes their code accepts. What it does not exercise is anything eIDAS-specific. That verifier is handed the issuer key through a callback (`lambda issuer, header: issuer_key`), so it never reads `x5c`, never walks a chain, and never looks at `typ`, `vct`, `cnf` or `status`. The open gap is therefore narrower and more specific than the old wording claimed: **no EU-profile consumer has ever accepted our output.**

The EU's own reference verifier is unreachable — `verifier-backend.eudiw.dev` returns `400 MissingRegistrationCertificate`, and per Art 5b the certificate needs establishment in a Member State — so the move is an EU-profile library run outside the EU's hosted infrastructure: `eudi-lib-jvm-sdjwt-kt` or `eudi-lib-sdjwt-swift`. Note what is *not* worth doing: pointing `sd-jwt-python`'s verifier at a chain-checking callback buys almost nothing, because the callback would be ours, and our chain logic checking our chain is the self-reference `this.i` @olymsor exists to forbid.

Budget it as more than the day the old text promised. It needs a JVM or Swift toolchain, a build, and a harness to carry tokens across the language boundary. It is still the only item here that could falsify something.

**Done, 2026-08-31** — `tools/eu-oracle/` and `tests/test_eu_oracle.py`, `this.i` @sc67n9go. `eudi-lib-jvm-sdjwt-kt:0.20.1` accepts a token this repo minted: framing, `typ`, the disclosure digests, and the issuer signature taken from the leaf of our own `x5c`. It runs on demand rather than in CI, and a pass writes a committed attestation that a always-running test ages out at ninety days, so forgetting it reddens the build instead of passing unnoticed.

Three things came out differently from the plan, and the first changes what the oracle is worth.

The EU library **does not validate the certificate chain at all**. `X509CertificateTrust` is a caller-supplied predicate, the only shipped implementation refuses everything, and the SAN-versus-`iss` check its own KDoc describes at `NimbusSdJwtVcVerifierFactory.kt:119` is implemented nowhere in the source. A trust callback of ours would have left our chain judged by our own logic while the test looked thorough. The harness therefore runs the **JDK's** `CertPathValidator` and does the SAN comparison itself — foreign code either way, but the JDK's rather than the Commission's. Revocation, name constraints, path-length and the caveat register remain unjudged by anything outside this repo.

Nimbus needs BouncyCastle for `JWK.parse(X509Certificate)`, and neither it nor the EU library declares it, so following the library's own documentation gets you a `NoClassDefFoundError` on the first `x5c`-bearing token — which for an EAA under HAIP is every token. Worth reporting alongside the SAN gap.

And the harness's own exit contract was wrong on the first build in exactly the way it warns about: an uncaught exception exited 1, which the contract reserves for "the EU library refused it", so a crash read as a verdict. Caught because the negative controls were written before the harness existed.

**Blocked on heti, and the reason the SEDI direction is not demonstrable.** The mint runs against a
placeholder rather than the real `sedi-age` aggregate, because heti's `verify_acdc` refuses
`Ilks.acg` (`verifying.py:39`). Ticks `5uf2` and `7o46`. Daniel was working on this in heti; nothing
here should touch that repo.

**Scoped and unbuilt: trust-anchor sourcing.** Anchors are injected, which is correct for a library
and insufficient for a deployment. TS 119 612 now carries only QEAA providers and the TS 119 602
LoTE that carries everything else has no Python implementation (`bakobo/interop` tick `4c56`).

**Two smaller things, both cheap.** `vct` and type metadata resolution is declined on the record
below and worth revisiting if we ever consume a credential type we do not already know. And the
`iss`-binding work opened a question nobody has answered: `PID DS - 03` carries a subjectAltName
and `PID DS - 002` does not, which is worth reporting to the EUDI team along with the Kotlin
library's documented-but-unimplemented SAN check (`threat-model.md`, disclosure section). Both are
drafts for Daniel to post, not things to post.

---

## What was surveyed

| Repository | License | What it is good for here |
|---|---|---|
| `openwallet-foundation-labs/sd-jwt-python` @ `c5fda01` | Apache-2.0 | The IETF reference implementation. Seventeen test-case shapes, generated deterministically. Already a dev dependency (`this.i` @olymsor). |
| `eu-digital-identity-wallet/eudi-lib-jvm-sdjwt-kt` | Apache-2.0 | Six digest algorithms, a `sha3-512` vector, clock skew, and a decoy-distribution test that is the most interesting test in any of the five. |
| `eu-digital-identity-wallet/eudi-lib-sdjwt-swift` | Apache-2.0 | Carries RFC 9901's own published example tokens as string constants. |

Two earlier claims from the survey did not survive checking and are recorded here so they are not
repeated: `sd-jwt-python` does **not** commit generated artifacts — the test-case directories hold
only `specification.yml`, and the artifacts come from running the generator. And the Swift repo
does **not** hold seven national PID CAs or a set of foreign `x5c`-bearing credentials; there is
exactly one embedded certificate in the whole tree.

---

## T1 — A machine-readable caveat register, and a `strict=` profile  `~4mts`

**Not a vector item. It goes first because the threat model depends on it.**

`docs/threat-model.md` rests on an invariant: nothing is ever silently tolerated. Today that is
honoured by fields on the `Verdict` — `issuer_bound`, `holder_bound`, `revocation_checked`,
`certificates_checked`. A caller who reads only "`verify_eaa` returned without raising" gets a
materially weaker guarantee than one who reads the verdict, and nothing tells them so.

Build a `Verdict.caveats`: a tuple of coded caveats drawn from the same registry as the errors, one
per check that could not be performed. A caller can then log, assert or gate on the whole set
uniformly instead of remembering which four booleans exist this month. And `strict=True` turns
every "ask" on at once, so that a deployment that only ever talks to well-formed issuers can say so
in one place.

**Exit:** every soft path emits a caveat; a test asserts the caveat set and the boolean fields
cannot disagree; `strict=True` refuses the six EU credentials, and the reason is recorded rather
than assumed.

**Done** — `caveats.py`, `Verdict.caveats`, `strict=`, and `tests/test_caveats.py`. One thing
came out differently from the plan: the exit criterion assumed strict would refuse each credential
for a *different* reason, and it does not. With the Commission's CRL supplied, all six stop at
`ISSUER_UNBINDABLE` — F1 from the other side — and the later gaps only become visible once that one
is relaxed. Recorded because "each for its own reason" was a guess and this is the measurement.

## T2 — The reference implementation's seventeen shapes  `~4z5s`

`sd-jwt-python`'s `tests/testcases/` covers ground our fixtures do not: `array_data_types`,
`array_full_sd`, `array_in_sd`, `array_nested_in_plain`, `array_none_disclosed`, `array_of_nulls`,
`array_of_objects`, `array_of_scalars`, `array_recursive_sd`, `array_recursive_sd_some_disclosed`,
`no_sd`, `object_data_types`, `recursions`, `key_binding`, `header_mod`, and two JSON
serializations.

Generation is deterministic — `settings.yml` pins `random_seed: 0`, both key pairs, `iat` and
`exp` — so the artifacts can be produced once, committed with the upstream SHA, and regenerated
identically to prove they were not doctored. The generator also emits `verified_contents`, which is
the reference implementation's own statement of what the credential resolves to: **an oracle for
the output, not only for the input.** Nothing we have today checks our resolved claims against a
third party's.

The awkward part is that these artifacts carry no `x5c`; they are signed by a bare EC key. Two
tests come out of it rather than one — the disclosure layer checked directly against
`verified_contents`, and an end-to-end path where the payload is re-signed under a chain we build
around the reference key, which leaves every disclosure byte untouched and exercises the whole
verifier.

**Exit:** all seventeen shapes resolve to exactly `verified_contents`, or are refused with a code
and a comment saying why that shape is out of scope. The two JSON serializations are expected to be
refusals — we accept compact only — and that refusal becomes explicit rather than incidental.

**Done** — `tests/vectors/sd-jwt-python/` and `tests/test_reference_vectors.py`, 55 rows. Fifteen
compact shapes resolve to exactly `verified_contents`; the two JSON serializations refuse with
`MALFORMED_FRAMING`. **Fifteen out of fifteen on the first run, and no bug was found** — worth
recording, because a corpus that finds nothing is evidence and a corpus presented as a catch when it
was not is spin. What it establishes is that the recursive resolution the EU credential forced is
general rather than shaped to one credential, and it puts nine array shapes and every JSON scalar
type under test where there were none.

One thing the plan got wrong: the artifacts are not committed upstream, so they had to be generated
— and the released 0.10.4 wheel cannot run the generator, because its `demo_utils.get_jwk` expects
`issuer_key` where the committed settings supply `issuer_keys`. Same version string, different code.
Recorded in the vendored README.

## T3 — RFC 9901's own example tokens  `~6je4`

`eudi-lib-sdjwt-swift`'s `Tests/Helpers/Constants.swift` carries the specification's published
example credentials as literals, including the array-element form with `nationalities` disclosed as
two `{"...": digest}` markers, plus the key-binding examples. These are the artifacts the RFC's
authors chose to publish, which makes disagreement with them unambiguous.

**Exit:** each example resolves to the claim set the RFC's own prose says it does.

**Done, and it went differently and better than planned** — `tests/vectors/foreign/` and
`tests/test_foreign_vectors.py`, 16 rows. The RFC example was taken from `rfc9901.txt` itself rather
than from the Swift copy, which turns out to carry the same header, payload and disclosures under a
*different signature*. And the Swift constants held something the survey had missed entirely: a
genuine EUDI PID from the Commission's **dev** issuer, arriving with its own `x5c`, signed by
`PID DS - 03` under `PID Issuer CA - UT 02` — the anchor already vendored here for a different
signer.

That credential found F11: our own fix for the issuer-impersonation finding refused it. Its SAN is a
`dNSName` and its `iss` is an `https` URL, and we compared them as strings. It also corrected a claim
this repo had begun repeating — "no EU certificate carries a SAN" was true of the six preprod
credentials and false of the EU's PKI. Every place that claim appeared has been narrowed.

## T4 — Digest agility  `~3k3y`

We hardcode `sha-256`. RFC 9901 points `_sd_alg` at an IANA registry, and the EU's Kotlin library
implements six: `sha-256`, `sha-384`, `sha-512`, `sha3-256`, `sha3-384`, `sha3-512`. Its
`src/test/resources/flat.json` is a `sha3-512` credential, so there is a foreign vector to prove
the work rather than only our own round trip.

This is squarely an interop item and not a security one, with one security edge: an unrecognised
`_sd_alg` must remain a refusal, and adding five algorithms must not turn it into a silent fallback
to sha-256.

**Exit:** all six accepted, the `sha3-512` foreign vector verifies, an unknown `_sd_alg` still
refuses with a code, and minting still emits `sha-256` only.

**Done** — `verify.DIGESTS`, `tests/test_digest_agility.py`, 26 rows, `this.i` @pw6kzt. One
correction: the exit criterion said "the `sha3-512` foreign vector verifies", and it cannot. The
EU library's `flat.json` is a *payload* — nine digests, no disclosures, no signature — so it proves
the algorithm is one a maintained EU library ships and that its digests are the right length, and
nothing end to end. The round-trip cases are ours, because the IETF reference implementation
hardcodes sha-256 and cannot generate the others. Thinner in foreign evidence than T2 or T3, and
said so in the module docstring rather than dressed up.

## T5 — Clock skew  `~6r2z`

We compare timestamps exactly. Kotlin takes a `skew: Duration` and defaults key-binding `iat`
tolerance to five seconds. A credential minted one second in the future by a well-behaved issuer on
a slightly fast clock is currently refused as `PREMATURE`, which is an interop failure wearing the
costume of a security control — the worst kind, because it looks correct in every test we wrote.

**Exit:** a `leeway` argument, defaulting to something defensible and small; tests at the boundary
on both sides for `exp`, `nbf`, `iat` and key-binding `iat`; and a refusal that still happens when
the skew is exceeded.

**Done** — `verify.LEEWAY`, 30 seconds, `tests/test_clock_skew.py`, 17 rows, `this.i` @hn2vqe.
Deliberately not applied to X.509 validity windows. It also turned up a gap rather than a tolerance:
the key-binding JWT's `iat` was never read at all, so a holder could sign a proof dated next year
and bank it, with only the nonce standing in the way — which is the attack a nonce exists to make
hard, not the only defence a verifier should have.

## T6 — Decoy digests, and the test that proves they work  `~4pjp`

The mint emits exactly as many digests as there are disclosures, so the count of `_sd` entries
leaks the number of selectively-disclosable claims, and the shape of a credential is fingerprintable
even when nothing is disclosed. RFC 9901 §5.2.3 provides for decoys precisely here.

The Kotlin suite's `DecoyTest.kt` has the best test I saw anywhere in the survey: it issues a
hundred credentials of two different shapes and asserts the digest-count distributions are
indistinguishable. That is a statistical privacy property written as a unit test, and it is worth
copying as much as the feature is.

**Exit:** decoys at mint, off by default and documented as a privacy control rather than a security
one; a distribution test in that shape; and a verifier-side assertion that decoys change nothing
about what resolves.

**Done** — `mint.minimum_digests`, `tests/test_privacy.py`, `this.i` @2eqxwr. A floor rather than
random padding, which is the design `DecoyTest.kt` uses and is strictly better: noise makes counting
harder, a floor makes it useless.

## T7 — Status lists at widths we have never seen  `~5wl7`

Our `bits=2/4/8` handling is tested against lists our own packer produced, which is the
producer-and-verifier-share-a-bug situation `this.i` @olymsor exists to avoid. The Token Status
List draft publishes examples, and the EU issuer serves real lists.

**Exit:** third-party bytes at each of the four widths, with at least one nonzero entry per width so
the shift arithmetic is exercised rather than confirmed against zeros.

**Done, and it found F12** — `tests/vectors/foreign/token-status-list-vectors.json` and
`tests/test_status_vectors.py`. The plan assumed we would have to build these; the Token Status List
draft publishes six, four at 2^20 entries across all four widths plus two small worked examples
whose byte layout it draws out bit by bit. All six read back exactly. Reading them surfaced the
unbounded `zlib.decompress`.

## T8 — Property-based testing  `~3b2d`

None of the five implementations surveyed uses it. The invariant `tests/test_registry.py` already
asserts — every refusal is coded — is exactly the shape Hypothesis is for, and F6 and F9 were both
uncoded exceptions that a generative pass would have found in seconds without anyone thinking of
the specific input.

Two properties to start: any byte string either verifies or raises a coded error, never anything
else; and any credential we mint, we verify, with the claims coming back equal to the claims that
went in.

**Exit:** both properties, with a pinned example database so a failure found in CI is reproducible
rather than a story about a seed.

**Done, and it earned its place** — `tests/test_properties.py`, `this.i` @j4wr2n. Six crashes in
about two hours of hunting, all the same shape as F6 and F9 and none of them a thing anyone would
have thought to write down. They are F13–F17 in the threat model.

One correction to the plan. The exit criterion asked for a committed example database; that is the
wrong artifact. A blob of shrunk inputs is unreviewable and rots against the strategies. Each
finding is instead pinned as a deterministic row in the same file, next to the property that found
it, and `.hypothesis/` is gitignored.

Worth recording honestly: three of the failures the sweep produced were the *property* claiming too
much rather than the code being wrong — a strategy generating reserved keys, and an assertion
searching rendered JSON by substring when a legitimate claim value was the string `"_sd"`. Deciding
which of the two is wrong is the whole discipline, and a run that has never made you fix a property
probably is not generating anything interesting.

## T9 — Duplicate salts at mint  `~3pqz`

The verifier refuses duplicate disclosures. The mint will happily produce two disclosures sharing a
salt if a caller manages it, which breaks unlinkability across presentations — the property the
salts exist for. Cheap, and it belongs with T6 as the other half of the privacy story.

**Done, with a second rule alongside it** — `mint._demand_usable_salts`, `this.i` @2eqxwr. Duplicate
salts refused, and a 22-character floor for RFC 9901 §9.3's 128-bit recommendation. Recorded plainly
in the code as a length check and not an entropy check. Eight of this repo's own fixtures carried
4-to-10-character salts and had to be lengthened.

---

## Sequence

T1 first, because the threat model is written against it. Then T2 and T3 together, since both are
foreign artifacts through the same seam and T2 is the largest single increase in what we have been
tested against. T4 and T5 next as the two interop gaps most likely to be hit by a real European
issuer. T6, T7, T9 after. T8 last, because a generative pass is most valuable once the surface it
generates against has stopped moving.

## Deliberately not in the tranche

**A conformance suite of our own.** Tempting, and premature: we would be publishing a statement
about the specification while still discovering what it says.

**`vct` and type metadata resolution.** The Swift library implements retrieval and `extends`
chaining. It is a network fetch on the verification path, which the fetch-boundary reasoning in the
threat model argues against, and it earns nothing until we consume a credential whose type we do
not already know.

**Chasing the Kotlin library's JSON serializations.** We accept compact and should keep saying so.
