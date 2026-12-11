---
id: contract-committed-publication-reports-committed
domain: correctness
type: contract
enforcement: advisory
hypothesis: "Operations that turn a failure raised after their commit point, such as releasing a lock or closing a descriptor, into a refusal report a committed change as refused, so a caller who retries with its original expectation gets a stale result."
prediction: "Injecting an error into lock or descriptor teardown after the ref and receipt are written returns the committed result with a warning, and the ref and receipt stay in place."
falsification: Retire if twenty publishing paths each carry a fault-injection test for post-commit teardown and no review finds a committed change reported as refused within 60 days.
expiry_sessions: 15
expiry_days: 60
created: "2026-12-09T23:50:12Z"
impact_weight: 1.0
tags:
  - correctness
  - teams
target_paths:
  - aegis_core/team.py
  - aegis_core/team_lease_lock.py
  - aegis_core/team_writer_binding.py
  - aegis_core/team_claims.py
lineage:
  parent_id: null
  created_by: manual
  generation: 0
  siblings: []
---
## Do

Report a change as committed once its ref, receipt or record is durably written. A failure releasing a lock, closing a descriptor or removing a temporary file after that point is a warning on the committed result, never a refusal.

Refuse only before the commit point: lock acquisition, eligibility checks and validation refuse with no side effect. Never raise an exception the caller reads as a refusal after it.

Scope a refusal handler to context entry (acquisition), not to the whole guarded block and its teardown.

Verify: a test injects an operating-system error into teardown after publication (closing the lock file and its parent directory descriptor) and asserts that the caller gets the committed result with the warning, that the ref and receipt are in place, and that no retry with the original expected value is needed.

Owner instructions and existing approval and release boundaries remain authoritative.

## Evidence

- t-beta, 2026-12-09, P2 (verified by the correctness review): a lease transfer returned `lease_unavailable` when closing the common lock file or its parent directory descriptor raised after the ref update and receipt append. The transfer had committed, and a retry with the original object ID returned `stale`. The next round limited acquisition refusals to context entry and returned the completed transfer with a cleanup warning; every lens accepted and it merged as #967.
