# Test vectors

Artifacts this repo did not produce, kept so its claims about interoperating with other
implementations rest on something other than its own output.

## `eudi-ehic-sd-jwt-vc.txt`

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
