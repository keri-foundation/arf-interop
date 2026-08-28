# arf-interop

[![CI](https://github.com/bakobo/arf-interop/actions/workflows/ci.yml/badge.svg)](https://github.com/bakobo/arf-interop/actions/workflows/ci.yml)

Mint EU-consumable derivatives from KERI/ACDC evidence, and verify them coming back.

Given an ACDC that has been verified KERI-natively, this produces a short-lived **SD-JWT VC** a
European relying party can consume — an electronic attestation of attributes in eIDAS 2's own
terms, signed under an X.509 identity whose key lifecycle is governed by a KERI AID. It is the
outbound half of the [interop program](https://github.com/bakobo/interop).

Doctrine in one line: lossless ACDC master, lossy derivatives on demand; the derivative is short-
lived, bound to its source, and issued by the **bridging party** rather than by the holder.

## Where things stand

Bootstrapping. [`docs/plan.md`](docs/plan.md) is the sequence, the oracles, and what counts as
done for each milestone; nothing is built yet.

## What decided the shape of this

- **It is its own repo, not a heti module.** The mint is a policy artifact (it chooses which
  claims are disclosable) and a derived artifact (it is not evidence), and heti's recorded doctrine
  excludes both. See [`this.i`](this.i) @bjtqkfze.
- **It is not a wallet feature.** A wallet-minted credential is the holder asserting their own
  attributes — a different trust object, and not one a European relying party accepts in place of
  an issuer-signed one.
- **The signer is P-256.** ARF v3.0.0 `OIA_03` binds every actor to the ECCG Agreed Cryptographic
  Mechanisms v2.0, which omits EdDSA. This is why `heti` grew `Algorithm.P256`.
- **The token carries `x5c`.** The `x5u` mandate in CIR 2026/1731 is PID-specific, and nothing
  here can ever be PID. See @5vqx6k.
- **Correctness is proved against a foreign implementation**, never against our own verifier
  agreeing with our own minter. See @olymsor.

The legal groundwork sits in
[`bakobo/interop docs/eidas-arf-interop-story-2026-08-27.md`](https://github.com/bakobo/interop),
with primary sources in [`bakobo/eidas-eudi`](https://github.com/bakobo/eidas-eudi). This repo
links to those and asserts nothing they do not support.

## From a fresh clone to passing tests

Requires [uv](https://docs.astral.sh/uv/) and Python 3.14+.

```sh
uv sync          # create the venv and install deps (incl. dev)
uv run pytest    # run the suite with the 100% branch-coverage gate
```

## Work items

In the `tick` ledger (`tick ls`). Program-level items live in
[`bakobo/interop`](https://github.com/bakobo/interop).
