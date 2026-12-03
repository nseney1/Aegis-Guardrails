---
id: trap-doc-outcome-scope-overclaim
domain: documentation
type: trap
enforcement: advisory
hypothesis: A documented table of command outcomes that states a wider scope than the code paths behind it sends operators to output the command does not produce.
prediction: "A test that runs each documented invocation, including parser errors under every error policy the command line can select, finds overclaimed rows before review does."
falsification: Retire if twenty documentation changes that state command outcomes each ship a test for every documented row and no review finds an overclaimed row.
expiry_sessions: 15
expiry_days: 60
created: "2026-12-03T00:01:59Z"
impact_weight: 1.0
tags:
  - documentation
  - cli
target_paths:
  - "docs/**"
  - "aegis_cli/**"
lineage:
  parent_id: null
  created_by: manual
  generation: 0
  siblings: []
---
## Do

Before documenting what a command prints or how it exits, find every code path that can produce an outcome for that invocation: nested parsers, error policies selected by raw tokens anywhere on the command line, and workspace or path resolution that refuses before the command runs. Scope each table row to the paths it was checked against, or list the exceptions next to it.

Add a test for each documented row that runs the exact invocation and asserts its exit status and which stream carries the output, in both output modes when the command has two.

When a review finds one overclaimed row, check the whole table for the same class before the next round.

## Evidence

- 2026-12-02 — A container isolation guide went through three review rounds on the same class. Its rows promised one error shape on standard error, while nested parser errors under a raw model token printed a different JSON error on standard output; the error-policy selection applied beyond the parser stage the guide named; and denied workspace roots (the home directory and the filesystem root) were missing from the listed refusals.
