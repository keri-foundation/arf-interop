# The W3C VC oracle: Digital Bazaar

[`@digitalbazaar/vc`](https://github.com/digitalbazaar/vc) 7.3.0 with the `eddsa-rdfc-2022` cryptosuite, judging the credential `arf_interop.w3c` derives from a SEDI Core. It resolves the issuer's did:web through Digital Bazaar's own driver, `@digitalbazaar/did-method-web`, so resolution is someone else's code too. `this.i` @i6ixxd5b holds the reasoning.

## Running it

```sh
cd tools/w3c-oracle-js
npm ci --ignore-scripts
cd ../.. && uv run pytest tests/test_sedi_w3c.py
```

CI runs it wherever the workflow runs, with `ARF_REQUIRE_W3C_ORACLE=1` so its rows fail rather than skip if the install is missing. The tests serve the issuer's did.json from a local HTTPS host with a throwaway CA, passed to Node as `NODE_EXTRA_CA_CERTS`, because the driver resolves did:web over HTTPS only.

## The contract

One job on stdin, `{"credential": {...}, "now": "<ISO 8601>"}`. Exit `0` means `verifyCredential` returned `verified: true`. Exit `1` means it returned `verified: false`, with the reasons. Exit `2` means anything else, including an unrecognised result. The clock skew is one second, not zero, because the library treats equal times as out of order at zero skew, which would refuse a credential checked in the second of its `validFrom`.
