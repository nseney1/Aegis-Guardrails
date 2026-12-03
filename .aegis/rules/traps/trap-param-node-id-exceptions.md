---
id: trap-param-node-id-exceptions
domain: testing
type: trap
enforcement: advisory
hypothesis: A table keyed by pytest node IDs that omits fixture or parametrize suffixes never matches a collected node, so the check that reads it fails or silently skips the test.
prediction: "Tables derived from a real collection, with a check that every entry matches a collected node, catch stale or unparametrized IDs before a full run."
falsification: Retire if twenty changes to node-ID tables pass their first full run with no stale or unparametrized entry.
expiry_sessions: 15
expiry_days: 60
created: "2026-12-03T00:01:59Z"
impact_weight: 1.0
tags:
  - testing
  - pytest
target_paths:
  - "tests/**"
lineage:
  parent_id: null
  created_by: manual
  generation: 0
  siblings: []
---
## Do

Write node IDs in exception, allow and skip tables exactly as pytest collects them, including every fixture parameter and parametrize suffix in collection order (for example `[adapter-store_field]`).

Derive the entries from a real collection on each supported interpreter, and keep a check that fails, naming the entry, when an entry matches no collected node.

When a fixture gains parameters, update every table that names its tests in the same change.

## Evidence

- 2026-12-02 — A conformance gate's version-exception table named four contract tests without the adapter and codec fixture parameters their module adds. The real-tree check stopped with "a reviewed version exception has no collected node", and the lane needed another writer round.
