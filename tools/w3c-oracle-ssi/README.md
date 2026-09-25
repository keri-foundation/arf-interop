# The W3C VC oracle: Spruce ssi

[`ssi`](https://github.com/spruceid/ssi) 0.16.0, pinned exactly, judging the credential `arf_interop.w3c` derives from a SEDI Core. It resolves the issuer's did:web through its own `AnyDidMethod` resolver. `this.i` @i6ixxd5b holds the reasoning.

## Running it

```sh
cd tools/w3c-oracle-ssi
cargo build --release          # several minutes the first time
cd ../.. && uv run pytest tests/test_sedi_w3c.py   # or ARF_SKIP_SSI_ORACLE=1 to skip these rows
```

CI builds it from the committed `Cargo.lock` (`--locked`, cached between runs) and runs its rows. Without the binary they fail rather than skip, so CI cannot pass without ssi judging the credential. On a machine without the Rust build, set `ARF_SKIP_SSI_ORACLE=1` to skip them explicitly.

Its resolver fetches did:web over plain HTTP for `localhost`, so the tests serve the issuer's did.json without TLS for this oracle.

## The contract

One credential path as the argument. Exit `0` is acceptance, `1` a refusal with its reason, and `2` the harness failing before a verdict. ssi reads the system clock, so the expiry row derives a credential two hours in the past for one hour.
