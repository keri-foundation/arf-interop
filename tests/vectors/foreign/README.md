# Artifacts from outside, with their provenance

Two credentials neither this repo nor the issuer we harvested from produced, plus one certificate
extracted from the second for convenience.

## `rfc9901-issuance-example.txt`

**RFC 9901's own published example**, in Combined Format for Issuance. Assembled from
`https://www.rfc-editor.org/rfc/rfc9901.txt` rather than copied from any implementation: the
protected header, the payload, the signature and all ten disclosures are located in the RFC text by
exact substring match after whitespace is stripped, and the disclosures are ordered by their first
appearance in the document. Nothing here is a transcription.

Signed by the specification's example key, `typ: example+sd-jwt`, `iss: https://issuer.example.com`,
`iat` 2023-05-02, `exp` 2029-09-01. It carries no `x5c`, so `tests/conftest.py`'s `rewrap` re-signs
the payload under a chain of ours to get it past a verifier that requires one — every disclosure
byte and every digest untouched.

Worth noting: `eudi-lib-sdjwt-swift`'s `Tests/Helpers/Constants.swift` carries the same header,
payload and disclosures under a **different signature**. Their copy was re-signed at some point.
Ours is the RFC's.

## `eudi-dev-pid-sd-jwt-vc.txt`

A genuine EUDI PID from the Commission's **dev** issuer, `https://dev.issuer-backend.eudiw.dev`,
lifted from `eu-digital-identity-wallet/eudi-lib-sdjwt-swift` (Apache-2.0) where it sits as a test
constant. `typ: dc+sd-jwt`, `vct: urn:eudi:pid:1`, twenty-three claims including two levels of
recursive disclosure and a nested array.

It is here for three reasons. It arrives with its own `x5c` and needs no re-wrapping. It is signed
by `PID DS - 03` under `PID Issuer CA - UT 02` — **the anchor already vendored in the parent
directory for a different signer** — which is the second-signer-under-one-anchor situation that
makes issuer impersonation possible in a real PKI. And its certificate carries a `dNSName`
subjectAltName, where the six preprod credentials carry none, which is the fact that corrected this
repo's over-general claim about the EU's PKI and exposed a bug in our own `iss` matching.

The credential holds synthetic data ("Tyler Neal", born 1955, Lower Austria) published by the
Commission for testing.

**Both the credential and its signer are only live together between 2025-11-20 and 2026-07-04** —
`PID DS - 03` expires four months before the credential does. Tests pin `now` inside that window.

## `eudi-pid-ds-03.pem`

The leaf from the credential above, extracted to PEM so a test can read its extensions without
decoding the token first. Byte-identical to `x5c[0]`.
