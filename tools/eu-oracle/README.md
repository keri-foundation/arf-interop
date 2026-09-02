# The EU-profile outbound oracle

The Commission's own SD-JWT VC library, wrapped in a CLI so that a Python test suite can put a token to it and read the answer. `this.i` @ecnja3ub holds the reasoning; this file is how to run it and what it does and does not prove.

## Running it

```sh
cd tools/eu-oracle
./gradlew installDist          # needs a JDK and network access to Maven Central
cd ../.. && uv run pytest tests/test_eu_oracle.py
```

The three oracle tests skip when `build/install/eu-oracle/bin/eu-oracle` is absent, which is why CI stays green without a JVM. A pass rewrites `attestation.json`, which is committed; `test_the_oracle_attestation_has_not_gone_stale` fails once that file is more than ninety days old, so neglecting the oracle turns CI red instead of turning it silent. **Commit the attestation after a successful run** — an uncommitted pass is one nobody else can see.

## The contract

One job in as JSON on stdin, one verdict out as JSON on stdout:

```json
{"token": "<compact SD-JWT>", "anchors": ["<hex DER>"], "expectedIssuer": "https://…"}
```

Exit `0` is acceptance, `1` is a reasoned refusal, `2` is the harness failing to reach a verdict at all. The third code is the point: an oracle that cannot say "I broke" will eventually report its own breakage as your bug. This was not hypothetical — see the BouncyCastle note below.

## What it actually proves

Two independent foreign judgements come back from one call, and neither is our code.

`eudi-lib-jvm-sdjwt-kt` parses the SD-JWT, enforces `typ == dc+sd-jwt`, takes the issuer key from the leaf of our `x5c`, checks the signature under it, and recomputes every disclosure digest. The **JDK's** `CertPathValidator` then walks our chain to the supplied anchor under RFC 5280, and the leaf's subjectAltName is compared against `iss`.

The second half is in this harness rather than in the EU library because **the library does not do it**. `X509CertificateTrust` is a caller-supplied predicate; the only implementation shipped is `None`, which refuses everything; and the SAN behaviour described in its own KDoc at `NimbusSdJwtVcVerifierFactory.kt:119` exists nowhere in the source. Handing it a predicate that returned `true` would have made the chain half of this oracle decorative while looking thorough — the exact failure `this.i` @olymsor is written against.

Not covered here, and ours alone: revocation, name constraints, path-length limits, and the caveat register. Nothing foreign in this harness has an opinion about any of them.

## Two things found while building it

**Nimbus needs BouncyCastle on the `x5c` path, and nobody says so.** `JWK.parse(X509Certificate)` reaches for `org.bouncycastle.cert.jcajce.JcaX509CertificateHolder`. Nimbus declares BouncyCastle optional and `eudi-lib-jvm-sdjwt-kt` does not pull it in, so a consumer following the library's own documentation gets `NoClassDefFoundError` on the first token carrying an `x5c` — which, for an EAA under HAIP, is every token. Hence the explicit `bcpkix-jdk18on` dependency in `build.gradle.kts`.

**The library version is pinned, not ranged.** An oracle that silently changes its mind between runs is not an oracle. Bumping the pin should come with a fresh attestation in the same commit.
