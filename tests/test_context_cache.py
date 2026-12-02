"""The processed-context cache under the canonicalization door (`this.i` @2zt6jlu7).

pyld 3.3.0 re-processed both pinned contexts on every canonicalization, about 0.7 ms of the 2.4 ms
one costs (tools/bench/bench.py). The cache keeps the processed contexts, and keeps them where
only the pinned loader can fill them; the digest check still runs on every call.
"""

from __future__ import annotations

import hashlib
import json
import threading

import pytest
from pyld import jsonld
from pyld.resolved_context import ResolvedContext

from arf_interop import errors, w3c

from .test_sedi_core import graph  # noqa: F401
from .test_sedi_w3c import _derive, issuer  # noqa: F401

CREDENTIAL = {
    "@context": list(w3c.CREDENTIAL_CONTEXT),
    "type": ["VerifiableCredential", "SediCoreDerivedCredential"],
    "issuer": "did:web:trust.bakobo.com:demo:reissuer",
    "validFrom": "2026-11-05T00:00:00Z",
    "validUntil": "2026-11-05T01:00:00Z",
    "credentialSubject": {"id": "did:webs:dids.bakobo.com:demo:Eabc", "givenName": "Guy",
                          "birthDate": "1990-04-01"},
}


@pytest.fixture
def cold():
    """Start from an empty cache, whatever an earlier row in this worker left in it."""
    w3c._context_cache().clear()
    yield


@pytest.fixture
def loads(monkeypatch):
    """Every URL the pinned loader is asked for, in order."""
    asked = []
    real = w3c._loader

    def counting():
        inner = real()

        def loader(url, options=None):
            asked.append(url)
            return inner(url, options)
        return loader

    monkeypatch.setattr(w3c, "_loader", counting)
    return asked


def _uncached(document) -> bytes:
    """pyld's own canonicalization with a fresh resolver over an empty cache: the oracle."""
    from pyld.context_resolver import ContextResolver

    loader = w3c._loader()
    return jsonld.normalize(document, {
        "algorithm": "URDNA2015", "format": "application/n-quads", "documentLoader": loader,
        "contextResolver": ContextResolver({}, loader)}).encode("utf-8")


def test_a_second_canonicalization_loads_no_context(cold, loads):
    w3c._canonical(CREDENTIAL)
    assert sorted(loads) == sorted(w3c.CREDENTIAL_CONTEXT)
    loads.clear()
    w3c._canonical(CREDENTIAL)
    assert loads == []


def test_a_warm_canonicalization_equals_a_cold_one(cold):
    cold_bytes = w3c._canonical(CREDENTIAL)
    assert w3c._canonical(CREDENTIAL) == cold_bytes == _uncached(CREDENTIAL)


async def test_a_credential_minted_warm_verifies_and_matches_the_oracle(graph, lockbox, issuer,
                                                                        cold):
    first = await _derive(graph, lockbox, issuer)
    second = await _derive(graph, lockbox, issuer)
    for credential in (first, second):
        unsigned = w3c.verify_sedi_w3c(credential, issuer=issuer.did,
                                       issuer_document=issuer.document)
        assert w3c._canonical(unsigned) == _uncached(unsigned)


def test_the_digest_check_still_runs_when_the_cache_is_warm(cold, tmp_path, monkeypatch,
                                                            raises_code):
    w3c._canonical(CREDENTIAL)
    path, digest = w3c.CONTEXTS[w3c.SEDI_CONTEXT_URL]
    edited = tmp_path / path.name
    edited.write_bytes(path.read_bytes().replace(b"https://schema.org/givenName",
                                                 b"https://example.org/givenName"))
    monkeypatch.setitem(w3c.CONTEXTS, w3c.SEDI_CONTEXT_URL, (edited, digest))
    with raises_code(errors.CONTEXT_DIGEST_MISMATCH):
        w3c._canonical(CREDENTIAL)


def test_a_new_pin_is_never_served_the_old_pins_contexts(cold, tmp_path, monkeypatch):
    before = w3c._canonical(CREDENTIAL)
    path, _ = w3c.CONTEXTS[w3c.SEDI_CONTEXT_URL]
    edited = tmp_path / path.name
    edited.write_bytes(path.read_bytes().replace(b"https://schema.org/givenName",
                                                 b"https://example.org/givenName"))
    monkeypatch.setitem(w3c.CONTEXTS, w3c.SEDI_CONTEXT_URL,
                        (edited, hashlib.sha256(edited.read_bytes()).hexdigest()))
    after = w3c._canonical(CREDENTIAL)
    assert b"<https://example.org/givenName>" in after
    assert b"<https://schema.org/givenName>" in before
    assert after == _uncached(CREDENTIAL)


def test_pyld_s_own_cache_is_never_consulted(cold, monkeypatch):
    """An entry another pyld caller left for one of our URLs must not stand in for the pinned file."""
    forged = ResolvedContext({"@context": {"givenName": "https://example.org/forged"}})
    monkeypatch.setitem(jsonld._resolved_context_cache, w3c.SEDI_CONTEXT_URL,
                        {"static": forged})
    canonical = w3c._canonical(CREDENTIAL)
    assert b"forged" not in canonical
    assert canonical == _uncached(CREDENTIAL)


def test_canonicalization_leaves_pyld_s_own_cache_alone(cold, monkeypatch):
    monkeypatch.setattr(jsonld, "_resolved_context_cache", {})
    w3c._canonical(CREDENTIAL)
    assert jsonld._resolved_context_cache == {}


def test_the_cache_is_bounded_by_construction(cold):
    w3c._canonical(CREDENTIAL)
    cache = w3c._context_cache()
    assert 0 < len(cache) <= cache.maxsize == w3c.CONTEXT_CACHE_SIZE


def test_a_warm_canonicalization_reuses_processed_contexts(cold, monkeypatch):
    """Not loading a context is not enough: pyld must also skip processing it (gemini on this
    change). One scoped context is processed again on every call, against a fresh active context,
    and that is pyld's; the rest are reused."""
    processed = []
    real = ResolvedContext.set_processed

    def counting(self, active, ctx):
        processed.append(ctx)
        return real(self, active, ctx)

    monkeypatch.setattr(ResolvedContext, "set_processed", counting)
    w3c._canonical(CREDENTIAL)
    cold_count = len(processed)
    processed.clear()
    w3c._canonical(CREDENTIAL)
    assert len(processed) <= 1 < cold_count


def test_a_warm_canonicalization_parses_no_context(cold, monkeypatch):
    """The bytes are read and hashed on every call, and parsed only when pyld asks for them."""
    pinned = {path.read_bytes() for path, _ in w3c.CONTEXTS.values()}
    parsed = []
    real = json.loads

    def counting(text, *args, **kwargs):
        if text in pinned:
            parsed.append(text)
        return real(text, *args, **kwargs)

    monkeypatch.setattr(json, "loads", counting)
    w3c._canonical(CREDENTIAL)
    assert len(parsed) == len(w3c.CONTEXTS)
    parsed.clear()
    w3c._canonical(CREDENTIAL)
    assert parsed == []


def test_each_thread_canonicalizes_through_its_own_cache(cold):
    """cachetools' LRU reorders itself on every read, so a cache two threads share is one they
    can corrupt between them (gemini on this change)."""
    ours = w3c._context_cache()
    w3c._canonical(CREDENTIAL)
    seen, outputs = [], []

    def work():
        seen.append(w3c._context_cache())
        outputs.extend(w3c._canonical(CREDENTIAL) for _ in range(3))

    threads = [threading.Thread(target=work) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len({id(cache) for cache in seen + [ours]}) == 5
    assert set(outputs) == {w3c._canonical(CREDENTIAL)}


@pytest.mark.parametrize("where", ["top", "nested", "in-a-list", "node-in-an-array"])
def test_a_cache_key_named_as_a_context_is_refused_warm_or_cold(cold, raises_code, where):
    """Codex in review: pyld answers a string @context from the cache before the loader, and caches
    a scoped context under its canonical JSON, so that JSON named as a context was accepted warm
    and refused cold. The door now names the URLs, so both are refused alike."""
    w3c._canonical(CREDENTIAL)
    key = next(k for k in w3c._context_cache() if k not in w3c.CONTEXTS)
    context = [w3c.V2_CONTEXT_URL, key] if where == "in-a-list" else key
    node = {"@context": context, "id": "urn:x"}
    document = {"nested": {"http://example.org/p": node},
                "node-in-an-array": {"http://example.org/p": [node]}}.get(where, node)
    for _ in ("warm", "cold"):
        with raises_code(errors.CANONICAL_UNPINNED_CONTEXT):
            w3c._canonical(document)
        w3c._context_cache().clear()
