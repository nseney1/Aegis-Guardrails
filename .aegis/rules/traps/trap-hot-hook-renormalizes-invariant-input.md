---
id: trap-hot-hook-renormalizes-invariant-input
domain: efficiency
type: trap
enforcement: advisory
hypothesis: "A hook that runs for every instrumented operation and re-derives a value that cannot change within the session, such as a normalized file path, multiplies a small cost by the number of operations and stack frames until it dominates the run."
prediction: Counting calls to path normalization and similar pure derivations inside per-operation hooks, on a run of a few hundred tests, finds every hook whose derivation count exceeds its distinct inputs by more than a hundredfold.
falsification: Retire if ten profiled per-operation hooks in a row spend under five percent of their time in repeated derivations of session-invariant inputs.
expiry_sessions: 15
expiry_days: 60
created: "2026-12-01T14:44:37Z"
impact_weight: 1.0
tags:
  - performance
  - testing
target_paths:
  - "tests/conftest.py"
  - "tests/**"
  - "aegis_core/**"
lineage:
  parent_id: null
  created_by: manual
  generation: 0
  siblings: []
---
## Do

Derive a session-invariant value once per distinct input inside any hook that runs per operation or per stack frame, and reuse it.

Before adding a check to a wrapper, tracer or guard that fires on every call, count how often it will run on a realistic selection and how many distinct inputs it will see. When the ratio is large, compute the derived value once per distinct input and keep only plain data in the cache: strings or numbers, never an authorization decision or a snapshot of mutable state. Bound the cache, clear it when the session ends, and bypass it whenever the rule that makes the value invariant can change, for example a different working directory or path flavour.

Read each frame attribute once per check. Normalizing the same filename separately for each predicate turns one derivation into several.

Prove the saving with a count, not with a source-shape assertion: run a real guarded child session and assert that the number of derivations stays bounded by the number of distinct inputs. Keep every enforcement test passing unchanged, and add a case showing that a stale cached string cannot grant what a fresh derivation would refuse.

## Evidence

- 2026-12-01 — In `tests/conftest.py`, `_hook_origin_allowed` ran 345,228 times while collecting 550 tests and called `posixpath.abspath` 10,443,589 times (27.3 of 73.1 seconds), normalizing the same frame filename up to three times per frame. Collection took 83.5 seconds with the guard against 2.5 without, on each of seven workers. A proposal that normalizes once per frame and reuses bounded absolute-path spellings cut those calls to 6,402 and collection of 3,955 tests from 298 to 135 seconds, with the 74 enforcement cases unchanged.
- 2026-12-01 — A full guarded run projected from those measurements at about 11,200 seconds exceeded its 10,800 second limit; three guarded landing runs were lost at that limit and no lane merged for four days.

Catalog comparison: nearest are trap-test-fixed-cost-at-its-limit (measure a fixed cost before it gates anything) and trap-digest-cache-skips-verification (a cache must not replace a verification); neither covers repeated derivation of an invariant input inside a per-operation hook.
