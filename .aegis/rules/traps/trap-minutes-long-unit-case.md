---
id: trap-minutes-long-unit-case
domain: testing
type: trap
enforcement: advisory
hypothesis: A unit test case that runs for minutes slows every gate that selects its file and turns time limits into refusals of correct changes.
prediction: Bounding generated inputs per case and moving exhaustive sweeps to a slow tier keeps impact-selected gates short without losing coverage before merge.
falsification: Retire if across thirty gate runs no selected unit test file takes more than a tenth of the run.
expiry_sessions: 15
expiry_days: 60
created: "2026-11-30T16:46:22Z"
impact_weight: 1.0
tags:
  - testing
  - test_creation
target_paths:
  - "tests/**"
lineage:
  parent_id: null
  created_by: manual
  generation: 0
  siblings: []
---
## Do

Keep each unit test case to seconds on the reference runner. When a case generates its inputs, bound the generated set to the smallest sample that still covers each class, and put the exhaustive sweep in a separately selected slow tier that the full suite runs before merge.

Split a case that loops over many generated combinations into parametrized cases with a stated bound, so a slow combination is visible by name. When adding or widening generated cases, read the slowest-durations report for the file and state the cost in the change.

A test file imported by many modules is selected by every impact-based gate; its slowest case sets the floor for all of them.

## Evidence

- 2026-11-30 — Three generated display-safety cases in one command-line unit test file took about 250 to 300 seconds each on a desktop and about 176 seconds each on the hosted runner. The file was selected as a consumer of common modules into a local pre-qualification gate, where it accounted for 58 to 63 percent of a forty-minute run that finished within two percent of its time limit; two runs timed out under ordinary load and the candidate was blameless both times.

Catalog comparison: nearest is trap-test-wall-clock-pass-condition, which covers a clock used as a pass condition, not the cost of a single case; trap-test-coverage-horizon covers what is tested, not how long it takes.
