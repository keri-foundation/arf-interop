# arf-interop

[![CI](https://github.com/keri-foundation/arf-interop/actions/workflows/ci.yml/badge.svg)](https://github.com/keri-foundation/arf-interop/actions/workflows/ci.yml)
[![CodeQL](https://github.com/keri-foundation/arf-interop/actions/workflows/codeql.yml/badge.svg)](https://github.com/keri-foundation/arf-interop/actions/workflows/codeql.yml)

Mint EU-consumable derivatives from KERI/ACDC evidence, and verify them coming back.

> **Status: pre-release.** arf-interop is published under Apache-2.0. Interfaces may still change, and the confirmed defects still open are listed in [`KNOWN-ISSUES.md`](KNOWN-ISSUES.md). It builds on [heti](https://github.com/keri-foundation/heti) for KERI/ACDC verification and uses [demo-ca](https://github.com/keri-foundation/demo-ca) as its test X.509 authority. To contribute, see [`CONTRIBUTING.md`](CONTRIBUTING.md); to report a vulnerability, [`SECURITY.md`](SECURITY.md).

Given an ACDC that has been verified KERI-natively, this produces a short-lived **SD-JWT VC** a
European relying party can consume — an electronic attestation of attributes in eIDAS 2's own
terms, signed under an X.509 identity whose key lifecycle is governed by a KERI AID. It is the
outbound half of Bakobo's KERI-to-EU interoperability work.

Doctrine in one line: lossless ACDC master, lossy derivatives on demand; the derivative is short-
lived, bound to its source, and issued by the **bridging party** rather than by the holder.

## Where things stand

**Both directions are built, at 550 tests and 100% branch coverage** (2026-09-01). The verifier
reads eight real European credentials from two of the Commission's issuer environments; the mint
produces tokens from KERI-governed keys, and the Commission's own Kotlin library accepts them
([`tools/eu-oracle`](tools/eu-oracle) — run it locally; the committed attestation goes stale after
ninety days and CI says so). Seventeen findings have been closed, six of them by a machine rather
than by reading. A review on 2026-08-31 opened twelve more. The open ones a user needs to
know about are in [`KNOWN-ISSUES.md`](KNOWN-ISSUES.md).

Three documents, in the order to read them:

- [`docs/vector-tranche.md`](docs/vector-tranche.md) — **start here.** Its "What is next" section is
  the handover, and the nine items below it record what each pass found and where the plan was
  wrong.
- [`docs/threat-model.md`](docs/threat-model.md) — trust boundaries, the refuse / report / ask
  doctrine, and the findings register with dispositions and interop costs.
- [`docs/plan.md`](docs/plan.md) — the original milestone sequence. Kept as the record of why
  things are in this order; **it no longer describes the codebase.**

The mint's source fixture is a `sedi-age` credential proper, issued by heti against the schema
`bakobo/schema` publishes: an `acg` in a registry, carrying an E1E identity edge that heti surfaces
without walking. It was a `sedi-age`-*shaped* stand-in, assembled with keripy and anchored directly
in the issuer's KEL, for as long as heti could verify an ACDC v2 aggregate without issuing one.
heti's `e4ed997` closed that gap, and the stand-in is deleted rather than kept as a second path
(`this.i` @o2rwvtrb).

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

The primary legal sources are collected in
[`bakobo/eidas-eudi`](https://github.com/bakobo/eidas-eudi). This repo asserts nothing they do
not support.

## Verifying the W3C VC

A SEDI Core also derives a VCDM 2.0 credential signed eddsa-rdfc-2022 (`this.i` @i6ixxd5b). A relying party should verify it with `arf_interop.w3c.verify_sedi_w3c(credential, issuer=<the did:web you trust>, issuer_document=<its resolved did.json>)` rather than with a general Data Integrity library at its defaults, because RDF canonicalization drops any member its contexts leave undefined, so a field can be added or changed without breaking the proof (`this.i` @79jk0f9c). The function accepts only the exact context list `["https://www.w3.org/ns/credentials/v2", "https://trust.bakobo.com/demo/contexts/sedi-core-derived-v1.jsonld"]`, loads both from the SHA-256-pinned copies in `src/arf_interop/contexts/`, refuses every member the proof would not sign, and checks the proof's shape, the issuer's method and the validity window before it canonicalizes anything. The SEDI context is not yet published at its URL, so a verifier that resolves it over the network fails closed; give it the vendored file instead, as both oracles in `tools/` do.

## From a fresh clone to passing tests

Requires [uv](https://docs.astral.sh/uv/) and Python 3.14+.

```sh
uv sync          # create the venv and install deps (incl. dev)
uv run pytest    # run the suite with the 100% branch-coverage gate
```

## Work items

Open defects a user should know about are listed in [`KNOWN-ISSUES.md`](KNOWN-ISSUES.md).
