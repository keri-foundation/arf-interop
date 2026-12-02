# Mint and verify cost per leg

`bench.py` times each derivative this repo mints, SD-JWT VC, mDoc and W3C VC, on the suite's own Core, bridges and issuer, and verifies each one. It exists to answer whether the W3C leg's JSON-LD canonicalization makes it more than twice as costly as the SD-JWT leg, and it is kept so the question can be asked again after a pyld upgrade or a change to the contexts (`this.i` @2zt6jlu7).

Run it from the repo root, under `nice` if the box is shared:

```sh
nice -n 19 uv run python tools/bench/bench.py --runs 200
```

It is not part of the coverage-gated suite, and it imports the suite's fixtures from `tests/`, so a change to those changes what it measures.

Every derivation starts with the same heti walk of the Core, its far node and (for SD-JWT and mDoc) the bindkey. That walk is timed once on its own, and each leg's mint is timed with it replaced by a stub that runs the leg's own signer check and returns a Core verified once up front. So the "format step" rows are each format's own work: claims, encoding, canonicalization and signature. mDoc verification is pyMDOC-CBOR's, the suite's oracle, because arf-interop verifies no inbound mDoc; it is shown for scale.

## Results, 2026-11-05

Medians over 200 runs after 10 warm-up runs, in milliseconds, on a shared 8-core machine (shared with other sessions; load average 7 to 12 during this round, so the p95s are wide). "Before" is the code with the canonicalization bound (@95528re3) and no cache, and "after" adds the cache, run back to back.

| | before | after |
|---|---|---|
| shared Core verification, with bindkey | 188 | 197 |
| shared Core verification, no bindkey | 136 | 145 |
| mint SD-JWT VC (format step) | 3.18 | 3.40 |
| mint mDoc (format step) | 3.78 | 4.13 |
| mint W3C VC (format step) | 7.44 | 5.84 |
| verify SD-JWT VC (`verify_eaa`) | 1.05 | 1.05 |
| verify mDoc (pyMDOC-CBOR, oracle) | 4.48 | 4.76 |
| verify W3C VC (`verify_sedi_w3c`) | 4.95 | 3.36 |
| one `_canonical` of the credential | 2.45 | 1.62 |
| one `_pinned_contexts` | 0.18 | 0.06 |
| W3C / SD-JWT mint, format step | 2.34x | 1.71x |
| W3C / SD-JWT verify | 4.72x | 3.22x |
| W3C / SD-JWT mint, whole derivation | 0.75x | 0.75x |

Two earlier rounds, with the cache but before `_pinned_contexts` stopped parsing on every call, put the format-step mint ratio at 2.31x and 2.36x before and 1.89x and 1.91x after, so the direction does not depend on the load.

The W3C leg's own mint was 2.3x SD-JWT's, over the 2x line set before measuring, and is now 1.7x. Of one canonicalization's 2.4 ms before the change, RDFC-1.0 itself was 0.1 ms, reading, hashing and parsing the pinned files 0.18 ms, and re-processing the two contexts about 0.7 ms. The cache removes most of the processing (pyld still processes one scoped context per call, against a fresh active context), and the parse now happens only on a cache miss. W3C verification is still about three times SD-JWT's, and the rest is the expansion of the document itself, two canonicalizations, and the shape checks before them, none of which a context cache touches. Over a whole derivation the heti walk dominates every leg, and the W3C leg is the cheapest, since it walks no bindkey.
