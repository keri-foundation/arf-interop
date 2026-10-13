# Test vectors

Artifacts this repo did not produce, kept so its claims about interoperating with other
implementations rest on something other than its own output.

**How to get more.** The flow that produced these is committed at
[`tools/harvest/`](../../tools/harvest/) — eleven undocumented steps against a web UI, worth keeping
because these credentials expire and because deriving it a second time would cost what it cost the
first.

## The six `eudi-*-sd-jwt-vc.txt` credentials

One of each SD-JWT VC type we took from the European Commission's EUDI Wallet reference issuer at
`issuer.eudiw.dev`, through OpenID4VCI pre-authorized-code flows on 2026-08-28: EHIC, PID, IBAN,
tax number, MSISDN and power of representation. All six are `ES256`, `typ: dc+sd-jwt`, signed under
`CN=PID Issuer CA - UT 02`, and all six carry a `cnf` holder key on the P-256 curve.

Five of the six carry a Token Status List reference. Tax number does not — worth knowing, because
a verifier that required one, or read its absence as suspicious, would refuse a credential the
Commission issues.

Six shapes rather than one on purpose. The recursive-disclosure gap that the EHIC exposed was
invisible until a second shape existed, and a verifier tested against exactly the fixture it was
written for has been tested against nothing.

None carries personal data. Every attribute was typed into the issuer's own test form — `Testsson`,
`Bakobo`, `FC00BAKO0000000000001234`, issuing country `FC`, a signer under `C=UT`.

## `eudi-ehic-sd-jwt-vc.txt` in particular

A European Health Insurance Card attestation, `vct: urn:eudi:ehic:1`, issued 2026-08-28 by the
European Commission's own EUDI Wallet reference issuer at `issuer.eudiw.dev` through an
OpenID4VCI pre-authorized-code flow. `ES256`, `typ: dc+sd-jwt`, eight top-level disclosures, two
of which are recursive.

It carries no personal data. Every attribute was typed into the issuer's own test form and says
so: `BAKOBO-TEST-0001`, `Bakobo Interop Test`, issuing country `FC` and a signer under
`C=UT` — the reference implementation's placeholder jurisdictions.

**Verify it against a pinned instant, not the clock.** It has an `exp`, and the suite fixes `now`
so a passing test does not quietly become a failing one on a date nobody chose.

## `eudi-pid-issuer-ca-ut-02.pem`

The issuing CA, `CN=PID Issuer CA - UT 02`, fetched from the AIA extension of the certificate in
the token's own `x5c` (`https://preprod.pki.eudiw.dev/aia/PIDIssuerCA02-UT.cacert.pem`). Held
here so the vector verifies without a network call, and so what the suite trusts is visible in
the tree rather than fetched at runtime.


## `eudi-pid-ca-ut-02.crl`

The certificate revocation list the vectors' signing certificate names in its own
`cRLDistributionPoints`, fetched 2026-08-28 from `https://preprod.pki.eudiw.dev/crl/pid_CA_UT_02.crl`.
Signed by `CN=PID Issuer CA - UT 02`, covering 2026-08-27T15:49Z to 2026-08-29T15:49Z, with two
genuinely revoked serials on it from 2025-06-26.

Neither revocation is our signer, so the real list can only prove the passing case; the failing one
is built in the `revoked_issuer` fixture. **Its window is two days wide**, so the CRL tests pin
`now` to 2026-08-28T12:00Z rather than reusing the vectors' own instant — the same discipline, for
a much narrower window.


## `sedi-age.schema.json`

The published SEDI age attestation schema, copied verbatim from `bakobo/schema` at `afd25af`
(2026-09-15), where its SAID is `EBaOk8MWJv-mMOer7VySiiPMqBZbzLW7FQsZJR-lGCfu`.

Here for the same reason the EU credentials are: a schema this repo did not write, so the mint is
proved against the artifact bakobo actually publishes rather than against a local copy shaped to
suit it. The suite used to carry exactly such a copy — a `sedi-age`-shaped schema, deliberately not
equal to the published one because nothing in the estate could issue against that (`this.i`
@o2rwvtrb, now rewritten). Two schemas that drift apart is the defect heti's `76zz` named, and a
vendored copy is how this one is kept honest: it is bytes from the other repo, not a reconstruction.

Vendored rather than read from a sibling checkout so the suite is hermetic, and pinned to a commit
for the reason `pyproject.toml` pins heti — a correctness claim is about a specific substrate. When
`bakobo/schema` changes the schema, its SAID changes with it, so a stale copy here announces itself
as a SAID mismatch rather than passing quietly.

## `sedi-core-927c0cb8.schema.json`

Sam Smith's SEDI Core at keripy `927c0cb8`, the last re-pin planned before the Summit's 2026-10-16 freeze, copied verbatim from `bakobo/schema` at `06b60f02` (`sedi-core/sedi-core.schema.json`, SAID `EN0JtdzBmFuTUzyJG9CXZhtdu-bW0V6L95bsVBzi-cY-`). It differs from the revision below only in schema text: its `utahAgent` edge block no longer requires `d` and `u`, and four descriptions correct "Presense" to "Presence". `tests/test_sedi_core.py` issues Guy's Core under it with a `DI2I` `utahAgent` edge, as Sam's vectors carry it, and it is the only Core the derivation accepts (`this.i` @6ecn200l).

## `sedi-core-80f77b73.schema.json`

Sam Smith's SEDI Core at keripy `80f77b73`, copied verbatim from `bakobo/schema` at `cfcbdcc7` (`sedi-core/sedi-core.schema.json`, SAID `ECxPtf9IpBUT1pRZK4eaLA8O2jlc1oXYioYjcHo09eUC`). It adds an optional `guardians` edge group to the revision below. Superseded by the revision above; `tests/test_sedi_core.py` reads it only to check that the derivation refuses it (`this.i` @qw57juu5, @6ecn200l).

## `sedi-core-9a8b7aa7.schema.json`

Sam Smith's SEDI Core at keripy `9a8b7aa7`, copied verbatim from `bakobo/schema` at `65809c85` (`sedi-core/sedi-core.schema.json`, SAID `EAyyREL1r5OL8Z9HGl47df26rn_JRLsC7PVDBH5RtwLs`). Superseded by the revisions above; `tests/test_sedi_core.py` reads it only to check that the derivation refuses it. It adds a `nameSuffix` block and a `primary` flag to the earlier revisions below.

## `sedi-core-0.2.0.schema.json` and `sedi-core-0.1.0.schema.json`

SEDI Core, copied verbatim from `bakobo/schema` at `1ad7659` (2026-09-23): `sedi-core/sedi-core.schema.json`, the compact-capable 0.2.0 with SAID `ELNhZbCUiafPrMFnL2vRGEjylRu8zug-3M-goUft8bfh`, and `sedi-core-0.1.0/sedi-core-0.1.0.schema.json`, Sam Smith's exact bytes with SAID `ED7zRxzpuvv89c6jDwgyBNOoW06Ut0wm_8jJQRqKYv_5`. Both are superseded; `tests/test_sedi_core.py` reads them only to check that the derivation refuses them (`this.i` @o4nwae2b).

## `bindkey-private.schema.json` and `bindkey-private.rules.json`

bakobo/schema's `bindkey-private` 1.0.0, copied verbatim from `main` at `74bb4a8` (2026-09-24), SAID `EEOlXEm4qnRfnZMEOmK9dI-ZzPWpGzq4zSr8V_Lbg9uA`, together with its rules document. `tests/test_sedi_core.py` has Guy issue one to himself, and `derive_sedi_core` verifies it and binds `cnf` to its key (`this.i` @owfbhhwv).

## `foreign-evidence.schema.json` and `foreign-evidence.rules.json`

bakobo/schema's `foreign-evidence` 1.0.0, copied verbatim from `main` at `74bb4a8` (2026-09-24), SAID `EH4PDqEiMgA6gO0hjC5bnbosnBdGjUKug60yhx9CtUAO`, and its rules document, SAID `ELGhB_hackGxbEGXJFS5joB4w1FsBHCxvYsF14cOltoL`. `tests/test_inbound.py` issues it for the Commission's test PID, and `tests/test_checks.py` holds its `checks` vocabulary equal to `verify.CHECKS`.

## `sedi-guardian-927c0cb8.schema.json`

Sam Smith's own Guardian schema at keripy `927c0cb8`, copied verbatim from `bakobo/schema` at `06b60f02` (`sedi-guardian/sedi-guardian.schema.json`, SAID `EDJzXg34opr6-odFix6lpiccfHF7ksITHuIES_MQRH4b`). It replaces Bakobo's guardian 3.0.0 and its rules document, which this directory carried until then. `tests/test_sedi_core.py` issues a parent guardianship under it so that a ward's Core verifies and the derivation's own refusal of it can be tested (`this.i` @qw57juu5, @6ecn200l).
