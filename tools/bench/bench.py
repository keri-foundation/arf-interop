"""Mint and verify cost per leg: SD-JWT VC, mDoc, W3C VC (`this.i` @2zt6jlu7).

Run from the repo root: ``uv run python tools/bench/bench.py [--runs N]``. Not part of the
coverage-gated suite; it reuses the suite's own fixtures, so what it times is the Core, bridge and
issuer the tests derive from.

Every leg's derivation starts with ``verify_core_for_derivation``, which walks the Core, its far
node and (for SD-JWT and mDoc) the bindkey through heti. That step is the same work whichever
format comes out, so it is timed once on its own, and each leg's mint is timed with it replaced by
a stub that runs the leg's own signer check and returns a Core verified once up front. The mint
column is therefore the format's own cost and nothing else: claims, encoding, canonicalization
and signature, exactly as production code does them.

mDoc verification is pyMDOC-CBOR's, the suite's oracle, since arf-interop verifies no inbound mDoc
(mdoc-interop does). It is shown for scale and is not our code.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime
import pathlib
import statistics
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from heti.anchored.produce import Lockbox  # noqa: E402

from arf_interop import mdoc, sedi, w3c  # noqa: E402
from arf_interop.verify import verify_eaa  # noqa: E402
from tests.test_sedi_core import HOUR, POLICY, Graph, _demo_bridge  # noqa: E402
from tests.test_sedi_mdoc import _ds_bridge, _pymdoc  # noqa: E402
from tests.test_sedi_w3c import _issuer  # noqa: E402


def _stats(samples):
    ms = sorted(s / 1e6 for s in samples)
    q = statistics.quantiles(ms, n=20)
    return {"median": statistics.median(ms), "p5": q[0], "p95": q[-1],
            "iqr": statistics.quantiles(ms, n=4)[2] - statistics.quantiles(ms, n=4)[0]}


async def _time(fn, runs, warmup):
    for _ in range(warmup):
        await fn()
    samples = []
    for _ in range(runs):
        start = time.perf_counter_ns()
        await fn()
        samples.append(time.perf_counter_ns() - start)
    return _stats(samples)


def _sync(fn):
    async def run():
        fn()
    return run


async def main(runs: int, warmup: int) -> None:
    real = sedi.verify_core_for_derivation
    with tempfile.TemporaryDirectory() as tmp, \
            Lockbox.create(path=f"{tmp}/box", passcode="0123456789abcdefghijk") as lockbox:
        graph = await Graph.issue(lockbox)
        holder = await graph.issue_binding()
        sd_bridge = await _demo_bridge(lockbox)
        ds_bridge = await _ds_bridge(lockbox)
        issuer = await _issuer(lockbox)

        common = dict(acdc=graph.core.acdc, tel=graph.core.chain, far=graph.far, policy=POLICY,
                      lifetime=HOUR)
        bound = dict(common, bindkey=holder.acdc, bindkey_tel=holder.chain)

        async def sd_jwt():
            return await sedi.derive_sedi_core(bridge=sd_bridge, **bound)

        async def mdoc_leg():
            return await mdoc.derive_sedi_core_mdoc(bridge=ds_bridge, **bound)

        async def w3c_leg():
            return await w3c.derive_sedi_core_w3c(lockbox=lockbox, facet=issuer.facet,
                                                  issuer_document=issuer.document, **common)

        token, issuer_signed, credential = await sd_jwt(), await mdoc_leg(), await w3c_leg()
        rows = {}

        # The shared step, once with a binding (SD-JWT, mDoc) and once without (W3C).
        cores = {}

        async def shared(binding, key, signer):
            core = await real(acdc=graph.core.acdc, tel=graph.core.chain, far=graph.far,
                              lockbox=lockbox, signer=signer, policy=POLICY, lifetime=HOUR,
                              binding=binding)
            cores[key] = core
            return core

        sd_signer = sedi.X509Signer(sd_bridge.cert, sd_bridge.facet, lambda cert: None)
        w3c_signer = w3c.DidWebSigner(issuer.document, issuer.facet)
        rows["shared Core verification, with bindkey"] = await _time(
            lambda: shared((holder.acdc, holder.chain), "bound", sd_signer), runs, warmup)
        rows["shared Core verification, no bindkey"] = await _time(
            lambda: shared(None, "unbound", w3c_signer), runs, warmup)

        # Each leg's own mint: the real derive with the shared step stubbed to its cached result.
        def stub(key):
            async def verified(*, signer, **_):
                signer.check()
                core = cores[key]
                signer.fit(core.issued_at, core.expires_at)
                return core
            return verified

        try:
            sedi.verify_core_for_derivation = stub("bound")
            mdoc.verify_core_for_derivation = stub("bound")
            w3c.verify_core_for_derivation = stub("unbound")
            rows["mint SD-JWT VC (format step)"] = await _time(sd_jwt, runs, warmup)
            rows["mint mDoc (format step)"] = await _time(mdoc_leg, runs, warmup)
            rows["mint W3C VC (format step)"] = await _time(w3c_leg, runs, warmup)
        finally:
            sedi.verify_core_for_derivation = real
            mdoc.verify_core_for_derivation = real
            w3c.verify_core_for_derivation = real

        now = sedi.ceil_second(datetime.datetime.now(datetime.UTC))
        rows["verify SD-JWT VC (verify_eaa)"] = await _time(_sync(lambda: verify_eaa(
            token=token, anchors=[sd_bridge.root], now=now, require_issuer_binding=True,
            leeway=datetime.timedelta(0))), runs, warmup)
        rows["verify mDoc (pyMDOC-CBOR, oracle)"] = await _time(_sync(lambda: _pymdoc(
            issuer_signed).verify(trusted_root_certs=[ds_bridge.root])), runs, warmup)
        rows["verify W3C VC (verify_sedi_w3c)"] = await _time(_sync(lambda: w3c.verify_sedi_w3c(
            credential, issuer=issuer.did, issuer_document=issuer.document, now=now)),
            runs, warmup)

        # Inside the W3C leg: one canonicalization, and the part a context cache could remove.
        unsigned = {k: v for k, v in credential.items() if k != "proof"}
        rows["  W3C: one _canonical(credential)"] = await _time(
            _sync(lambda: w3c._canonical(unsigned)), runs, warmup)
        rows["  W3C: one _pinned_contexts() (read + SHA-256; parse only before the cache)"] = await _time(
            _sync(w3c._pinned_contexts), runs, warmup)

    width = max(map(len, rows))
    print(f"runs={runs} warmup={warmup}  times in ms")
    print(f"{'':{width}}  {'median':>8} {'p5':>8} {'p95':>8} {'IQR':>8}")
    for name, s in rows.items():
        print(f"{name:{width}}  {s['median']:8.3f} {s['p5']:8.3f} {s['p95']:8.3f} {s['iqr']:8.3f}")
    sd, w = rows["mint SD-JWT VC (format step)"]["median"], rows["mint W3C VC (format step)"]["median"]
    vs, vw = (rows["verify SD-JWT VC (verify_eaa)"]["median"],
              rows["verify W3C VC (verify_sedi_w3c)"]["median"])
    shared_b = rows["shared Core verification, with bindkey"]["median"]
    shared_u = rows["shared Core verification, no bindkey"]["median"]
    print()
    print(f"W3C / SD-JWT, format step only:  mint {w / sd:5.2f}x   verify {vw / vs:5.2f}x")
    print(f"W3C / SD-JWT, whole derivation:  mint {(shared_u + w) / (shared_b + sd):5.2f}x")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--runs", type=int, default=200, help="timed runs per row, at least 2")
    parser.add_argument("--warmup", type=int, default=10)
    arguments = parser.parse_args()
    if arguments.runs < 2 or arguments.warmup < 0:
        parser.error("--runs must be at least 2 (the spread needs two samples) and --warmup "
                     "at least 0")
    asyncio.run(main(arguments.runs, arguments.warmup))
