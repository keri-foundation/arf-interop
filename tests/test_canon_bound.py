"""The canonicalization door's three bounds (`this.i` @95528re3).

RDFC-1.0's N-degree hashing step recurses over permutations of symmetric blank nodes, so a document
of a few hundred bytes can cost seconds (Fujie and Suzuki, arXiv:2611.04461). The cost inputs are
taken byte for byte from a shared hostile corpus of JSON-LD and canonicalization inputs. Each refusal is timed, because a bound that refuses after the work is done is not one.
"""

from __future__ import annotations

import importlib.metadata
import json
import pathlib
import time
import tomllib

import pytest
from pyld import jsonld

from arf_interop import errors, w3c

from .test_sedi_core import graph  # noqa: F401
from .test_sedi_w3c import _derive, issuer  # noqa: F401

REFUSAL_SECONDS = 1.0
"""How long a refusal may take. The corpus inputs are refused in milliseconds here; a second leaves
room for a loaded CI runner and is still far below the 105 ms to 7.3 s the unbounded work costs."""

WORST_CASE_SECONDS = 3.0
"""How long the most expensive document the size bound admits may take to be refused."""

LINK = "http://example.org/link"
NODE = "http://example.org/Node"
K5 = ('{"@graph":[{"@id":"_:b0","http://example.org/link":[{"@id":"_:b1"},{"@id":"_:b2"},'
      '{"@id":"_:b3"},{"@id":"_:b4"}]},{"@id":"_:b1","http://example.org/link":[{"@id":"_:b0"},'
      '{"@id":"_:b2"},{"@id":"_:b3"},{"@id":"_:b4"}]},{"@id":"_:b2","http://example.org/link":'
      '[{"@id":"_:b0"},{"@id":"_:b1"},{"@id":"_:b3"},{"@id":"_:b4"}]},{"@id":"_:b3",'
      '"http://example.org/link":[{"@id":"_:b0"},{"@id":"_:b1"},{"@id":"_:b2"},{"@id":"_:b4"}]},'
      '{"@id":"_:b4","http://example.org/link":[{"@id":"_:b0"},{"@id":"_:b1"},{"@id":"_:b2"},'
      '{"@id":"_:b3"}]}]}')
"""hc-res-symmetric-blank-nodes, the small instance, exactly as the corpus prints it."""


def _compact(document) -> str:
    return json.dumps(document, separators=(",", ":"))


def _clique(n: int) -> dict:
    """The corpus generator for hc-res-symmetric-blank-nodes."""
    return {"@graph": [{"@id": f"_:b{i}", LINK: [{"@id": f"_:b{j}"} for j in range(n) if j != i]}
                       for i in range(n)]}


def _wide(trees: int) -> dict:
    """The corpus generator for hc-res-shallow-wide-document."""
    return {"@graph": [{"@type": NODE, LINK: [{"@type": NODE}, {"@type": NODE}]}
                       for _ in range(trees)]}


def _ring(n: int) -> dict:
    return {"@graph": [{"@id": f"_:b{i}", LINK: {"@id": f"_:b{(i + 1) % n}"}} for i in range(n)]}


def _bipartite(n: int) -> dict:
    return {"@graph": [{"@id": f"_:a{i}", LINK: [{"@id": f"_:c{j}"} for j in range(n)]}
                       for i in range(n)]}


def _digraph(edges: dict) -> dict:
    return {"@graph": [{"@id": f"_:b{i}", LINK: [{"@id": f"_:b{j}"} for j in targets]}
                       for i, targets in edges.items()]}


CANONICAL_RELATED = _digraph({0: [2, 3], 1: [2], 2: [1, 4, 5], 3: [0, 2, 4], 4: [2, 3, 5],
                              5: [1, 2, 4]})
"""A graph in which N-degree hashing meets a related node that already has its canonical id. Found
by searching random small graphs, as is the next one."""

PRUNED_AFTER_RECURSION = _digraph({0: [1, 2, 3], 1: [0, 2, 3], 2: [0, 3], 3: [1, 2]})
"""A graph in which a permutation is abandoned after recursing, RDFC-1.0 §4.8 step 5.4.5.5."""


def _timed(raises_code, code, document):
    start = time.perf_counter()
    with raises_code(code):
        w3c._canonical(document)
    return time.perf_counter() - start


def _normalize(document) -> bytes:
    """pyld's own canonicalization, unbounded: the oracle the door's output must equal."""
    return jsonld.normalize(document, {"algorithm": "URDNA2015", "format": "application/n-quads",
                                       "documentLoader": w3c._loader()}).encode("utf-8")


def _rdfc(document, budget: int) -> bytes:
    dataset = jsonld.to_rdf(document, {"documentLoader": w3c._loader()})
    return w3c._BoundedRDFC(budget).main(dataset, {"format": "application/n-quads"}).encode()


# --- the corpus ---

def test_the_corpus_bytes_are_what_its_generator_makes():
    assert _compact(_clique(5)) == K5
    assert len(K5) == 527
    assert len(_compact(_clique(8))) == 1196
    assert len(_compact(_wide(500))) == 68012


@pytest.mark.parametrize("n", [5, 8])
def test_a_symmetric_blank_node_graph_is_refused_by_the_work_bound(raises_code, n):
    """hc-res-symmetric-blank-nodes. Unbounded, pyld 3.3.0 spends about 105 ms on five nodes and
    7.3 s on seven; eight was never run to completion."""
    assert _timed(raises_code, errors.CANONICAL_WORK_EXCEEDED, _clique(n)) < REFUSAL_SECONDS


def test_the_refusal_names_the_budget_and_not_the_document(raises_code):
    with raises_code(errors.CANONICAL_WORK_EXCEEDED) as caught:
        w3c._canonical(_clique(5))
    assert "1280" in str(caught.value)
    assert "_:b" not in str(caught.value)


def test_a_shallow_wide_document_past_the_size_bound_is_refused_before_parsing(raises_code,
                                                                                monkeypatch):
    """hc-res-shallow-wide-document: 68,012 bytes, refused without being expanded at all."""
    def refuse(*args, **kwargs):
        raise AssertionError("the document was parsed before the size bound refused it")
    monkeypatch.setattr(jsonld, "to_rdf", refuse)
    assert _timed(raises_code, errors.CANONICAL_TOO_LARGE, _wide(500)) < REFUSAL_SECONDS


def test_a_shallow_wide_document_at_the_size_bound_canonicalizes_without_tripping_the_work_bound():
    """Its cost grows with its size, so the size bound is what holds it, and below that bound the
    work bound must not refuse a document that merely has many blank nodes."""
    trees = max(n for n in range(1, 500) if len(_compact(_wide(n))) <= w3c.MAX_CANONICAL_BYTES)
    document = _wide(trees)
    assert len(_compact(document)) > w3c.MAX_CANONICAL_BYTES - 200
    assert w3c._canonical(document) == _normalize(document)


def test_the_size_bound_admits_a_document_at_it_and_refuses_one_byte_past_it(raises_code):
    filler = {"@graph": [{"@id": "http://example.org/s", "http://example.org/p": ""}]}
    room = w3c.MAX_CANONICAL_BYTES - len(_compact(filler))
    filler["@graph"][0]["http://example.org/p"] = "x" * room
    assert len(_compact(filler)) == w3c.MAX_CANONICAL_BYTES
    w3c._canonical(filler)
    filler["@graph"][0]["http://example.org/p"] += "x"
    with raises_code(errors.CANONICAL_TOO_LARGE):
        w3c._canonical(filler)


def test_the_size_is_measured_in_utf8_bytes_not_characters(raises_code):
    filler = {"@graph": [{"@id": "http://example.org/s", "http://example.org/p": ""}]}
    room = w3c.MAX_CANONICAL_BYTES - len(_compact(filler))
    filler["@graph"][0]["http://example.org/p"] = "é" * (room // 2 + 1)
    with raises_code(errors.CANONICAL_TOO_LARGE):
        w3c._canonical(filler)


# --- depth, so that measuring the size cannot exhaust the stack ---

def _nested(depth: int) -> dict:
    """One object holding ``depth - 1`` nested arrays, so ``depth`` containers in all."""
    value = "leaf"
    for _ in range(depth - 1):
        value = [value]
    return {"http://example.org/p": value}


def test_a_document_at_the_depth_bound_canonicalizes():
    w3c._canonical(_nested(w3c.MAX_CANONICAL_DEPTH))


def test_a_document_past_the_depth_bound_is_refused(raises_code):
    with raises_code(errors.CANONICAL_TOO_DEEP):
        w3c._canonical(_nested(w3c.MAX_CANONICAL_DEPTH + 1))


@pytest.mark.parametrize("innermost", [{"@context": {}}, {1: "v"}], ids=["inline-context", "non-json"])
def test_a_container_past_the_depth_bound_is_refused_for_depth_before_anything_else(
        innermost, raises_code):
    """Gemini's hostile pass: the walk judged a container's contents before its depth, so one past
    the bound was refused under the code for whatever it carried rather than CANONICAL_TOO_DEEP."""
    value = innermost
    for _ in range(w3c.MAX_CANONICAL_DEPTH - 1):
        value = [value]
    with raises_code(errors.CANONICAL_TOO_DEEP):
        w3c._canonical({"http://example.org/p": value})


def test_a_document_deeper_than_the_stack_is_refused_and_not_a_recursion_error(raises_code):
    deep = leaf = []
    for _ in range(200_000):
        inner = []
        leaf.append(inner)
        leaf = inner
    start = time.perf_counter()
    with raises_code(errors.CANONICAL_TOO_DEEP):
        w3c._canonical({"http://example.org/p": deep})
    assert time.perf_counter() - start < REFUSAL_SECONDS


def test_tuples_count_as_arrays_because_json_dumps_recurses_into_them(raises_code):
    """The ds hostile pass: a caller's nested tuples passed the depth walk and then overflowed the
    stack inside json.dumps."""
    deep = ()
    for _ in range(5_000):
        deep = (deep,)
    with raises_code(errors.CANONICAL_TOO_DEEP):
        w3c._canonical({"http://example.org/p": deep})


@pytest.mark.parametrize("value", [{1, 2}, object(), float("nan"), float("inf")],
                         ids=["set", "object", "nan", "infinity"])
def test_a_value_json_has_no_form_for_is_refused(raises_code, value):
    with raises_code(errors.CANONICAL_NOT_JSON):
        w3c._canonical({"http://example.org/p": value})


@pytest.mark.parametrize("key", [1, True, None, object()], ids=["int", "bool", "none", "object"])
def test_a_key_that_is_not_a_string_is_refused(raises_code, key):
    """glm in review: json.dumps coerces such keys, and len() on one raised an uncoded TypeError."""
    with raises_code(errors.CANONICAL_NOT_JSON):
        w3c._canonical({key: "v"})


def test_a_lone_surrogate_is_refused_and_not_an_encoding_error(raises_code):
    """Copilot in review: surrogatepass let one through the size check, and N-Quads encoding then
    raised an uncoded UnicodeEncodeError."""
    with raises_code(errors.CANONICAL_NOT_JSON):
        w3c._canonical({"http://example.org/p": "\ud800"})


def test_infinity_from_strict_json_text_is_refused(raises_code):
    with raises_code(errors.CANONICAL_NOT_JSON):
        w3c._canonical(json.loads('{"http://example.org/p":1e999}'))


def test_an_integer_is_counted_by_its_digits_before_it_is_serialized(raises_code, monkeypatch):
    """glm in review: an integer counted as one byte reached json.dumps whatever its length."""
    def refuse(*args, **kwargs):
        raise AssertionError("the integer was serialized before the size bound refused it")
    monkeypatch.setattr(w3c.json, "dumps", refuse)
    with raises_code(errors.CANONICAL_TOO_LARGE):
        w3c._canonical({"http://example.org/p": 10 ** 70_000})


@pytest.mark.parametrize("value", [9, 10, 99, 2 ** 64, -(10 ** 30), 10 ** 4000 - 1])
def test_the_integer_estimate_never_exceeds_what_json_writes(value):
    assert max(1, value.bit_length() * 3 // 10) <= len(json.dumps(value))


def test_no_vendored_context_aliases_the_context_keyword():
    """The inline-context check matches the literal key, so a vendored term aliasing @context
    would walk past it (glm, in review)."""
    def keywords(node):
        if isinstance(node, dict):
            for value in node.values():
                yield from keywords(value)
        elif isinstance(node, list):
            for value in node:
                yield from keywords(value)
        elif isinstance(node, str):
            yield node
    for path, _ in w3c.CONTEXTS.values():
        assert "@context" not in set(keywords(json.loads(path.read_bytes())["@context"]))


def test_a_container_that_contains_itself_is_refused_without_looping(raises_code):
    document = {"http://example.org/p": []}
    document["http://example.org/p"].append(document)
    with raises_code(errors.CANONICAL_TOO_DEEP):
        w3c._canonical(document)


def test_shared_containers_are_refused_before_they_are_serialized(raises_code):
    """Codex's hostile pass in review: 24 levels of lists whose two children are one object serialize
    to 2**24 leaves, and the walk and json.dumps both took more than 15 s to get there."""
    shared = ["x"]
    for _ in range(24):
        shared = [shared, shared]
    assert _timed(raises_code, errors.CANONICAL_TOO_LARGE,
                  {"http://example.org/p": shared}) < REFUSAL_SECONDS


def test_one_long_string_shared_many_times_is_refused_before_it_is_serialized(raises_code):
    long = "x" * 60_000
    start = time.perf_counter()
    with raises_code(errors.CANONICAL_TOO_LARGE):
        w3c._canonical({"http://example.org/p": [long] * 10_000})
    assert time.perf_counter() - start < REFUSAL_SECONDS


@pytest.mark.parametrize("context", [{"a": "http://example.org/" + "x" * 1000},
                                     ["https://www.w3.org/ns/credentials/v2", {"a": "urn:a"}]],
                         ids=["object", "object-in-a-list"])
def test_an_inline_context_is_refused_before_expansion(raises_code, monkeypatch, context):
    """Codex's hostile pass in review: a term mapped to a long IRI turned 65,513 bytes of input into
    42 MB of N-Quads, since the size bound measures the compact form."""
    def refuse(*args, **kwargs):
        raise AssertionError("an inline context reached expansion")
    monkeypatch.setattr(jsonld, "to_rdf", refuse)
    with raises_code(errors.CANONICAL_INLINE_CONTEXT):
        w3c._canonical({"@context": context, "a": "v"})


def test_a_null_context_is_refused_because_it_resets_the_active_context(raises_code):
    """Copilot in review: a null @context was read as no @context at all."""
    with raises_code(errors.CANONICAL_INLINE_CONTEXT):
        w3c._canonical({"@context": None, "http://example.org/p": "v"})


def test_an_inline_context_is_refused_wherever_it_is_nested(raises_code):
    document = {"@id": "http://example.org/s",
                "http://example.org/p": {"@context": {"a": "urn:a"}, "a": "v"}}
    with raises_code(errors.CANONICAL_INLINE_CONTEXT):
        w3c._canonical(document)


# --- the worst case the bounds admit ---

def _hubs(d: int) -> dict:
    """Two hubs alike at first degree, each linked to d neighbours alike at first degree, which a
    chain of one to three nodes tells apart only at depth: the shape the ds hostile pass proposed
    for permutations that are pruned after one recursion, walking d nodes for few units."""
    graph = []
    for h in range(2):
        graph.append({"@id": f"_:h{h}", LINK: [{"@id": f"_:h{h}n{i}"} for i in range(d)]})
        for i in range(d):
            graph.append({"@id": f"_:h{h}n{i}", LINK: {"@id": f"_:h{h}n{i}t0"}})
            length = i % 3 + 1
            for j in range(length):
                after = f"_:h{h}n{i}t{j + 1}" if j + 1 < length else "http://example.org/end"
                graph.append({"@id": f"_:h{h}n{i}t{j}", LINK: {"@id": after}})
    return {"@graph": graph}


def test_wide_hubs_whose_neighbours_differ_only_at_depth_are_refused_in_time(raises_code):
    d = max(n for n in range(1, 200) if len(_compact(_hubs(n))) <= w3c.MAX_CANONICAL_BYTES)
    assert _timed(raises_code, errors.CANONICAL_WORK_EXCEEDED, _hubs(d)) < WORST_CASE_SECONDS



def test_the_most_expensive_document_the_size_bound_admits_is_still_refused_in_time(raises_code):
    """The budget grows with the dataset, so padding a clique with cheap quads buys it more work.
    The cap on the budget is what keeps this case bounded."""
    document = _clique(40)
    padding = [{"@id": f"http://example.org/s{i}", "http://example.org/p": "v"}
               for i in range(1000)]
    document["@graph"].extend(padding)
    while len(_compact(document)) > w3c.MAX_CANONICAL_BYTES:
        padding.pop()
        document["@graph"].pop()
    assert len(_compact(document)) > w3c.MAX_CANONICAL_BYTES - 100
    assert _timed(raises_code, errors.CANONICAL_WORK_EXCEEDED, document) < WORST_CASE_SECONDS


# --- the copied algorithm is pyld's, under a budget ---

@pytest.mark.parametrize("document", [_clique(3), _clique(5), _ring(2), _ring(6), _bipartite(3),
                                      _bipartite(4), _wide(20),
                                      {"@graph": _clique(4)["@graph"] + _ring(4)["@graph"]},
                                      CANONICAL_RELATED, PRUNED_AFTER_RECURSION],
                         ids=["K3", "K5", "ring2", "ring6", "K3,3", "K4,4", "wide", "K4+ring4",
                              "canonical-related", "pruned-after-recursion"])
def test_given_enough_budget_the_door_canonicalizes_exactly_as_pyld_does(document):
    assert _rdfc(document, budget=10**9) == _normalize(document)


def test_a_document_with_no_blank_nodes_spends_nothing():
    document = {"@id": "http://example.org/s", "http://example.org/p": "v"}
    assert _rdfc(document, budget=0) == _normalize(document)


def test_budget_exhaustion_is_checked_inside_the_algorithm(raises_code):
    with raises_code(errors.CANONICAL_WORK_EXCEEDED):
        _rdfc(_clique(3), budget=1)


async def test_the_genuine_credential_canonicalizes_through_the_door_as_pyld_does(
        graph, lockbox, issuer):  # noqa: F811
    signed = await _derive(graph, lockbox, issuer)
    unsigned = {k: v for k, v in signed.items() if k != "proof"}
    options = {"@context": signed["@context"],
               **{k: v for k, v in signed["proof"].items() if k != "proofValue"}}
    for document in (unsigned, options):
        assert w3c._canonical(document) == _normalize(document)


# --- the cheap checks run before the door is reached ---

async def test_a_poison_graph_in_a_well_formed_proof_never_reaches_canonicalization(
        graph, lockbox, issuer, raises_code, monkeypatch):  # noqa: F811
    """The corpus asks for the cost case in a well-formed proof with an accepted cryptosuite and
    verificationMethod and a random proofValue. The verifier's shape check refuses it first, as
    @79jk0f9c orders, so the door is never asked."""
    signed = await _derive(graph, lockbox, issuer)
    forged = {**signed, "@graph": _clique(8)["@graph"]}

    def refuse(*args, **kwargs):
        raise AssertionError("the poison graph reached canonicalization")
    monkeypatch.setattr(w3c, "_canonical", refuse)
    start = time.perf_counter()
    with raises_code(errors.OFF_SHAPE):
        w3c.verify_sedi_w3c(forged, issuer=issuer.did, issuer_document=issuer.document)
    assert time.perf_counter() - start < REFUSAL_SECONDS


# --- the pin ---

def test_pyld_is_pinned_exactly_to_the_version_the_copied_method_came_from():
    project = tomllib.loads((pathlib.Path(__file__).parents[1] / "pyproject.toml").read_text())
    assert "pyld==3.3.0" in project["project"]["dependencies"]
    assert importlib.metadata.version("pyld") == "3.3.0"
