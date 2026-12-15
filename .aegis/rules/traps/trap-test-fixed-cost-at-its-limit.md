---
id: trap-test-fixed-cost-at-its-limit
domain: testing
type: trap
enforcement: advisory
hypothesis: "A test or test-run mode whose cold cost sits near its time limit fails by ordering and selection rather than by defect, and each such failure is read as load or flakiness until someone measures it."
prediction: Recording cold and warm durations for whole-tree tests and for each run mode before setting a limit finds every case whose cold cost exceeds half of its limit.
falsification: Retire if twenty time-limit kills in a row are traced to host load or a real hang and none to a measured fixed cost near the limit.
expiry_sessions: 15
expiry_days: 60
created: "2026-12-01T13:06:24Z"
impact_weight: 1.0
tags:
  - performance
  - testing
target_paths:
  - "tests/**"
  - pyproject.toml
lineage:
  parent_id: null
  created_by: manual
  generation: 0
  siblings: []
---
## Do

Measure a test's cold cost on the slowest supported runner before giving it a per-test limit, and keep the cost under half of that limit.

When a test scans or parses the whole repository, share one parse per session and worker through a fixture keyed by content, so the test costs the same whether it runs first or last. A test that is fast only because an earlier test warmed a cache has an order-dependent cost: it passes in a full run and is killed when a shard, a selection or a rerun starts it cold.

When a mode of the test run (a guard, a tracer, a plugin) adds work per collected item or per hook call, measure collection and execution with the mode on and off before that mode gates anything, and set the budget of the gated run from the measured cost.

Treat a test killed by a time limit without an assertion as a cost finding. Read its recorded durations across runs before rerunning it or blaming the host.

## Evidence

- 2026-12-01 — `tests/contract/test_process_ratchets.py::test_process_census_matches_reviewed_sites` walks the whole tree. Across 995 recorded Python 3.9 runs its duration was bimodal: 358 runs under 30 seconds after an earlier test in the same worker had parsed the tree, 345 runs over 270 seconds cold, median 247 seconds, against a 300 second per-test limit. 225 run logs carried the limit's stack dump inside the test's own parse, and four lanes lost qualification runs to it in one day.
- 2026-12-01 — With the runtime patch guard enabled, collecting 4,282 tests took 258 to 271 seconds per worker against 7 seconds without it, and the slice ran in 375 seconds against 64. The guarded run had been made a required landing step three days earlier with the budget of an ordinary run; every landing stopped on it and no lane merged for four days.

Catalog comparison: nearest are trap-retry-budget (retries that outlast one deadline) and trap-census-contracts-not-run-locally (running the census contracts before a remote run); neither covers a test or run mode whose fixed cost sits at its own limit.
