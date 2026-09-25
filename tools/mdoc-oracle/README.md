# The mDoc oracle

[`@owf/mdoc`](https://github.com/openwallet-foundation-labs/identity-common-ts/tree/main/packages/mdoc) 0.8.0, the OpenWallet Foundation's ISO 18013-5 library, judging the mDoc that `arf_interop.mdoc` derives from a SEDI Core. `this.i` @graxmlag holds the reasoning.

## Running it

```sh
cd tools/mdoc-oracle
npm ci --ignore-scripts        # needs Node 24, which runs oracle.ts by stripping its types
cd ../.. && uv run pytest tests/test_sedi_mdoc.py
```

CI runs it wherever the workflow runs, on pushes to `main`, on pull requests and on manual dispatch, with `ARF_REQUIRE_MDOC_ORACLE=1` so the rows fail rather than skip if the install is missing. Locally they skip without `node_modules`.

## The contract

One job on stdin, `{"issuerSigned": "<hex CBOR>", "trusted": ["<hex DER>"], "now": "<ISO 8601>"}`, one verdict on stdout. Exit `0` is acceptance, `1` a reasoned refusal, `2` the harness failing to reach a verdict: the same three-way contract as `tools/eu-oracle`. `IssuerSigned.verify` has no validity flag. It throws a `VerificationError` on any failed check and returns the trusted chain when it validates. So acceptance requires that non-empty chain, a refusal is exactly a `VerificationError` (reported with its failed check), and anything else, an unrecognised result included, is exit `2`. The tests assert the reason as well as the exit code.

## What it proves, and what is ours

`IssuerSigned.verify` checks the MSO's validity window against `now`, recomputes every element digest, and checks the chain to the trusted IACA and the COSE signature. It delegates COSE and X.509 operations to a caller-supplied context. [`context.ts`](context.ts) is the upstream project's own test context, vendored verbatim from tag `mdoc-v0.8.0` with one change, the import path of the package itself, so the chain and signature checks remain someone else's code (`@peculiar/x509`, `jose`, `@noble/curves`). Do not edit it; re-vendor it when bumping the pin.

Status lists are not checked (`disableStatusValidation`), because the derivative carries none: its short life stands in for revocation (`this.i` @oaop5pts).

## The other oracle

`pymdoccbor` 1.4.0, a Python dev dependency, verifies the same document in `tests/test_sedi_mdoc.py`. It never reads the MSO's `validityInfo`, so it cannot refuse an expired mDoc. A test pins that gap, and this oracle carries the expiry falsifier.
