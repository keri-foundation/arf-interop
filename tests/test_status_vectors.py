"""The Token Status List draft's own published vectors, at all four widths (T7, tick ``5wl7``).

Our bit arithmetic was tested against lists our own packer produced, which is the
producer-and-verifier-share-a-bug situation `this.i` @olymsor exists to prevent. The real EU list
does not help: it is 10,000 entries all reading VALID, so it proves the format parses and proves
nothing about packing order or the non-zero statuses.

draft-ietf-oauth-status-list-13 publishes `lst` values together with the statuses they encode —
four in its test-vector appendix at 2^20 entries each, and two small worked examples in §4.2 whose
byte layout the draft draws out bit by bit. Six third-party lists, none of them ours, with an
expected answer attached.

**What is theirs and what is ours.** The `lst` strings, the compression, the packing and every
status. The signature is ours, because `read_status_list` verifies a chain before believing a list
and the draft publishes no key — the same trade as `rewrap` in `test_reference_vectors.py`.

Reading them found F12: `zlib.decompress` was unbounded, so a signed list could expand to whatever
the sender liked.
"""

import base64
import datetime
import json
import pathlib
import zlib

import pytest

from arf_interop import errors
from arf_interop.status import MAX_PACKED_BYTES, Status, read_status_list

VECTORS = json.loads(
    (pathlib.Path(__file__).parent / "vectors" / "foreign"
     / "token-status-list-vectors.json").read_text())

APPENDIX = VECTORS["appendix"]
"""Four lists of 2^20 entries, at 1, 2, 4 and 8 bits. Everything unmentioned is VALID."""

SECTION_4_2 = VECTORS["section_4_2"]
"""The two small worked examples, 16 entries at 1 bit and 12 at 2, drawn out byte by byte."""

WHILE_MINTED = datetime.datetime(2026, 8, 28, 12, 1, tzinfo=datetime.timezone.utc)
"""Inside the window ``_Issuer.mint`` stamps, for the two end-to-end rows."""


def test_all_six_vectors_are_present():
    """A vector silently lost would make the rows below pass by not running."""
    assert sorted(APPENDIX) == ["1", "2", "4", "8"]
    assert sorted(SECTION_4_2) == ["1", "2"]


@pytest.mark.parametrize("bits", sorted(APPENDIX))
def test_every_published_status_reads_back_as_the_draft_says(bits, foreign_status_list):
    """**The row this item is for.** Their bytes, their expected answers, our shift arithmetic.

    Eleven to two hundred and fifty-six statuses per list, scattered across a million entries, so
    the indices exercise byte boundaries and sub-byte offsets rather than the first few slots.
    """
    case = APPENDIX[bits]
    found = read_status_list(**foreign_status_list(bits=case["bits"], lst=case["lst"]))

    for index, expected in case["statuses"].items():
        assert found.status(int(index)) == expected, f"index {index}"


@pytest.mark.parametrize("bits", sorted(SECTION_4_2))
def test_the_small_worked_examples_read_back_entry_by_entry(bits, foreign_status_list):
    """These are the ones the draft draws as a bit diagram, so every entry has a stated value.

    The appendix vectors say what a handful of indices are and leave the rest implied; here the
    whole list is published, which catches an off-by-one that happened to miss the named indices.
    """
    case = SECTION_4_2[bits]
    found = read_status_list(**foreign_status_list(bits=case["bits"], lst=case["lst"]))

    for index, expected in case["statuses"].items():
        assert found.status(int(index)) == expected, f"index {index}"


@pytest.mark.parametrize("bits", sorted(APPENDIX))
def test_everything_the_draft_does_not_mention_is_valid(bits, foreign_status_list):
    """"All values that are not mentioned can be assumed to be 0 (VALID)" — the appendix's words.

    Checked on a sample rather than a million entries, and on indices adjacent to the named ones,
    which is where a shift that is off by one width would show up.
    """
    case = APPENDIX[bits]
    found = read_status_list(**foreign_status_list(bits=case["bits"], lst=case["lst"]))
    named = {int(i) for i in case["statuses"]}

    for index in sorted(named):
        for neighbour in (index - 1, index + 1):
            if 0 <= neighbour < found.size and neighbour not in named:
                assert found.status(neighbour) is Status.VALID, f"index {neighbour}"


@pytest.mark.parametrize("bits", sorted(APPENDIX))
def test_each_list_holds_the_million_entries_the_appendix_says(bits, foreign_status_list):
    """"All examples are initialized with a size of 2^20 entries." A size we compute, they state."""
    case = APPENDIX[bits]
    found = read_status_list(**foreign_status_list(bits=case["bits"], lst=case["lst"]))

    assert found.size == 2 ** 20


def test_the_four_bit_list_carries_statuses_the_specification_does_not_name(foreign_status_list):
    """Values 4 through 15 are reserved for the issuer, and must survive as themselves.

    Returning VALID for an unrecognised value would be the worst possible reading — the issuer said
    something and we would report that they said nothing was wrong.
    """
    case = APPENDIX["4"]
    found = read_status_list(**foreign_status_list(bits=4, lst=case["lst"]))

    fifteen = next(int(i) for i, v in case["statuses"].items() if v == 15)
    standing = found.status(fifteen)

    assert standing == 15
    assert standing is not Status.VALID
    assert standing.name == "ISSUER_SPECIFIC_15"


def test_the_eight_bit_list_covers_every_value_a_byte_can_hold(foreign_status_list):
    """Two hundred and fifty-six statuses, 0 through 255, one of each."""
    case = APPENDIX["8"]
    found = read_status_list(**foreign_status_list(bits=8, lst=case["lst"]))

    seen = {found.status(int(i)) for i in case["statuses"]}

    assert len(case["statuses"]) == 256
    assert seen == set(range(256))
    assert {Status.VALID, Status.INVALID, Status.SUSPENDED} <= seen


def test_a_credential_pointing_into_a_published_list_is_refused_when_revoked(
        foreign_issuer, foreign_status_list, raises_code):
    """End to end through ``verify_eaa``, against a list from the draft rather than our packer."""
    from arf_interop.verify import verify_eaa

    case = APPENDIX["2"]
    revoked = next(int(i) for i, v in case["statuses"].items() if v == 1)
    listing = foreign_status_list(bits=2, lst=case["lst"], under=foreign_issuer)

    token = foreign_issuer.mint(
        disclosures=(),
        status={"status_list": {"uri": "https://example.test/statuslists/1", "idx": revoked}})

    with raises_code(errors.REVOKED):
        verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=WHILE_MINTED,
                   status_resolver=lambda uri: listing["token"])


def test_and_accepted_when_the_same_list_says_valid(foreign_issuer, foreign_status_list):
    """The counterweight, from the same list, so the row above is reading a bit and not failing."""
    from arf_interop.verify import verify_eaa

    case = APPENDIX["2"]
    listing = foreign_status_list(bits=2, lst=case["lst"], under=foreign_issuer)
    unmentioned = 7

    token = foreign_issuer.mint(
        disclosures=(),
        status={"status_list": {"uri": "https://example.test/statuslists/1", "idx": unmentioned}})

    verdict = verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=WHILE_MINTED,
                         status_resolver=lambda uri: listing["token"])

    assert verdict.revocation_checked is True


# --- F12: the bound the vectors made obvious ---

def test_a_list_that_expands_past_the_bound_is_refused(foreign_status_list, raises_code):
    """**A signed list is not a list you should let allocate whatever it likes.**

    200 KB of compressed zeros is 200 MB decompressed, and ``zlib.decompress`` with no bound
    allocates all of it before anything can object. The chain walk runs first, so this needs a
    certificate under a trusted anchor — which sounds like a limit until you remember there are
    thousands of end-entity certificates under one member-state anchor, which is the same
    observation that made issuer impersonation worth fixing.
    """
    bomb = _compressed_zeros(MAX_PACKED_BYTES + 4096)

    with raises_code(errors.OVERSIZE_STATUS_LIST):
        read_status_list(**foreign_status_list(bits=8, lst=bomb))


def test_a_list_exactly_at_the_bound_is_accepted(foreign_status_list):
    """The edge, so the bound is a bound rather than an approximation."""
    exact = _compressed_zeros(MAX_PACKED_BYTES)

    found = read_status_list(**foreign_status_list(bits=8, lst=exact))

    assert found.size == MAX_PACKED_BYTES


def test_the_bound_is_far_above_the_largest_published_vector(foreign_status_list):
    """Sixteen mebibytes against the draft's own 1 MiB worst case, so nothing real is near it."""
    case = APPENDIX["8"]
    found = read_status_list(**foreign_status_list(bits=8, lst=case["lst"]))

    assert found.size == 2 ** 20
    assert MAX_PACKED_BYTES == 16 * found.size


@pytest.mark.parametrize("lst,why", [
    ("a", "an impossible base64 length"),
    ("é" * 8, "characters outside ASCII"),
    ("bm90LWNvbXByZXNzZWQ", "valid base64 that is not a zlib stream"),
])
def test_an_lst_that_cannot_be_read_is_refused(lst, why, foreign_status_list, raises_code):
    """Three ways ``lst`` can be unusable, all of them the same accusation and none a crash.

    Worth parametrizing rather than picking one: ``urlsafe_b64decode`` silently *discards*
    characters outside the alphabet, so ``"not~valid~base64!!"`` decodes to garbage and fails at
    the decompression step instead. Only a bad length or a non-ASCII byte reaches the decoder's own
    refusal, which is not obvious and is the sort of thing a single case would hide.
    """
    with raises_code(errors.MALFORMED_STATUS_LIST):
        read_status_list(**foreign_status_list(bits=1, lst=lst))


def _compressed_zeros(size: int) -> str:
    """``size`` zero bytes, compressed and base64url-encoded, as an ``lst`` would be."""
    return base64.urlsafe_b64encode(
        zlib.compress(b"\x00" * size, 9)).rstrip(b"=").decode("ascii")
