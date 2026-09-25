# The W3C VC oracle: Spruce ssi

[`ssi`](https://github.com/spruceid/ssi) 0.16.0, pinned exactly, judging the credential `arf_interop.w3c` derives from a SEDI Core. It resolves the issuer's did:web through its own `AnyDidMethod` resolver. `this.i` @i6ixxd5b holds the reasoning.

## Running it

```sh
cd tools/w3c-oracle-ssi
cargo build --release          # several minutes the first time
cd ../.. && uv run pytest tests/test_sedi_w3c.py
```

It is not built in CI, because the Rust build takes minutes on every run. Instead, a pass rewrites `attestation.json`, which is committed, and `test_the_spruce_attestation_has_not_gone_stale` fails once it is more than ninety days old. This is the EU oracle's pattern (`this.i` @ecnja3ub). Commit the attestation after a successful run.

Its resolver fetches did:web over plain HTTP for `localhost`, so the tests serve the issuer's did.json without TLS for this oracle.

## The contract

One credential path as the argument. Exit `0` is acceptance, `1` a refusal with its reason, and `2` the harness failing before a verdict. ssi reads the system clock, so the expiry row derives a credential two hours in the past for one hour.
