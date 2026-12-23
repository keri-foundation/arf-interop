## Engineering standards

This repository was developed at Bakobo and donated to the KERI Foundation. It keeps the engineering practices it was built under, and this section states them in full. Some rules were first written down in Bakobo's internal standards, which are not public; the rule as stated here is the whole of what applies.

- **Intent-first** development and **strict TDD at 100% branch coverage of new code**: see the sections below. A new `this.i` node's id is a `nid:`, 8 digit-first bech32 characters minted by `i id` or `i add` and never typed or generated any other way; a legacy `id:` (base32, hand-made, older) is grandfathered and never rewritten.
- **Fail closed.** Untrusted input never carries authority; when something can't be checked, the effect does not land.
- **High-quality errors.** Every error carries a stable symbolic code, says whether retrying could help (permanent vs. transient), and reads as complete, plain sentences, never "something went wrong."
- **Error codes are named, not invented.** A code is `<sorter>.<descriptor>[.<sub>].<disposition>` (`e.state.conflict.r`, `w.feature.deprecated.f`), classified by what the *obstacle* was rather than by which component raised it, with retryability in the trailing token so a caller can prefix-match a whole branch of meaning. Codes are unique within the repository and declared as module-scope literals. Declarative configuration is in scope and carries its code as a literal prefix on the message, `"<code>: <sentence>"`; test-assertion messages are the one exclusion.
- **Repo layout.** Architecture and developer docs live in `docs/`; the root holds only repo-level files (`README`, `LICENSE`, `CONTRIBUTING`), the instruction and config files, build manifests, and `this.i` as the source of truth. Don't leave `design.md` loose at the root.
- **Terminology.** Where a word is doing the work of a KERI, ACDC or CESR concept, use the term those specifications define, and don't let a general word masquerade as a formal term. Look a term up before relying on it; ordinary English doing ordinary work needs no definition.
- **No security reviews in the tree.** This repository is public, and a security review is a map of a running system's weak points. Review output does not get committed here; open findings become ticks whose titles say where to look, not how it breaks.
- **Input is bounded before it is trusted.** Size, then shape, then meaning, each only trustworthy if the one before it ran. Nothing crosses a boundary unbounded, every input kind enters through a named door, and the set of doors is kept complete by a test rather than by memory.
- **Tasks and tech debt in `tick`**: see the tick stanza below, not an external tracker.

## Intent methodology

This repository develops intent-first. Its source of truth for design decisions is `this.i` (the intent tree) at the repository root; code and `docs/` are derived from it. Record each consequential decision in `this.i` **first**, in its own commit, **before** the code commit it justifies. A decision's `why` has to be specific enough that a reader could reply "I disagree because ___"; a `why` nobody could disagree with explains nothing. Everything a maintainer needs must also be stated in plain prose under `docs/`, so `this.i` may record why a rule exists but is never the only place the rule lives.

## Testing Protocol

Strict TDD. Write the failing test first and observe it fail, then implement until it passes.
Cover the happy path and the unhappy ones for every requirement. Never check in without proving
the suite is green: `uv run pytest`, which carries the 100% branch-coverage gate in `addopts` and
so fires on every local run rather than only in CI. Aim for 100% of all new code, and leave
existing code better tested than you found it.

Assert on the error **code**, never on the exception class — there is one class across Bakobo and
callers branch on the code. The `raises_code` fixture in `tests/conftest.py` is how.

`tests/test_registry.py` keeps the error registry honest: every code has a named raise site, every
code parses as the grammar, and none claims to be retryable. Adding a code without a test that
provokes it fails the suite.

## CI and Documentation

CI is `.github/workflows/ci.yml`. It mints a Dependency Reader App token for the private `heti`
dependency, proves the credential reaches it with `git ls-remote` before `uv sync` can fail for a
different reason, and runs the suite. `persist-credentials: false` on checkout is load-bearing —
without it the extraheader beats the URL-embedded token and every fetch authenticates as one that
cannot see `heti`.

When writing or modifying GitHub Actions workflows, use the latest stable release of each action
and avoid anything still on the Node.js 16 or 20 runtimes.

<!-- >>> tick stanza >>> (managed by `tick init`) -->

## Task tracking: `tick`

This repo tracks tasks, tech debt, and ideas in a local [`tick`](https://github.com/dhh1128/tick)
ledger (an orphan `tick` branch; the `tick` CLI is the interface). Reads are plain
files — do **not** use an external API for task tracking.

- **First, if a `tick` command says the repo isn't initialized**, run `tick init`
  once to connect this clone to the ledger — it adopts the existing remote ledger
  if a colleague already set one up, or creates a new one otherwise.
- **A tick mark is the sigil `~` immediately followed by a digit-first 4-char
  base32 id** (the id part looks like `4mz3`, so the full mark is that id with a
  leading `~`). It pins a tick to a code location.
- **Before editing a file**, grep it for marks and read what they reference:
  `rg '~[2-7][a-z2-7]{3}\b' <file>` then `tick show <id>`. A mark means recorded
  context exists for that spot — read it first.
- **Search** existing ticks with `tick grep <text>`; **list** with `tick ls`.
- **Capture** new work with `tick add "<title>"` and place the printed mark
  (`~` + the new id) at the relevant code spot.
- When your change **resolves** a tick, run `tick off <id>` and **delete the
  mark(s)** it reports still in the code.

<!-- <<< tick stanza <<< -->
