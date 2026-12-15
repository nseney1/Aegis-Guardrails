---
id: trap-refusal-advice-cannot-succeed
domain: correctness
type: trap
enforcement: advisory
hypothesis: A refusal whose named next step cannot succeed from the refused state leaves the operator with no supported way forward.
prediction: "A test that follows each refusal's named next step from the refused state finds dead ends before release."
falsification: Retire if twenty new refusals each ship a test that follows the named step to success or to a different named refusal.
expiry_sessions: 15
expiry_days: 60
created: "2026-11-30T16:46:23Z"
impact_weight: 1.0
tags:
  - error_handling
  - cli
target_paths:
  - "aegis_core/**"
  - "aegis_cli/**"
  - "tools/**"
lineage:
  parent_id: null
  created_by: manual
  generation: 0
  siblings: []
---
## Do

When a refusal names a next step, check that the step exists and that, from exactly the refused state, it either succeeds or refuses for a different, stated reason. Two commands must never name each other as the way forward.

Write the advice as fixed text that names the transition that clears the refusal, such as recording a missing completion or starting a fresh request, rather than repeating the refused request or naming a step the refused record can no longer take.

Add a test for each such refusal that builds the refused state, follows the named transition from that state, and asserts the resulting eligibility or the different hold. Build the state the refusal describes: a retry after an expiry, a rotation or a cap has to run after it, not before. A test that pins only the advice wording does not check that the advice works. When no supported step exists, say so in the refusal and name who decides, instead of pointing at a command that will refuse again.

Treat a state that only a hand edit of stored records could leave as a defect in the commands, not as an operator procedure.

## Evidence

- 2026-11-30 — A review round was adopted for a change while one of its two lenses had produced no verdict. The command that starts a review refused because a round was already adopted and advised waiting and then delivering; delivery refused because the round was incomplete and advised rerunning the review. No command could rerun the missing lens, an earlier handoff had named the refusing command three times as the next step, and the only way forward was a hand edit of stored state, which the operator's permission layer rightly declined.
- 2026-12-02 — A lifecycle refusal module gave fixed advice for authority, prerequisite and succession refusals, and a formal review verified that following it led back into the same refusals. Approving the same grant again cannot change the expiry, start budget or scope that the request bytes fix. Recording a prerequisite's delivery leaves the dependent request blocked until the prerequisite's canonical completion is recorded. Rebinding a registered plan after a participant rotates is refused. The new test pinned the advice wording, and its expired-authority retry used a timestamp before the expiry, so it never exercised recovery from the refused state.

Catalog comparison: nearest are trap-platform-refusal-after-effects (a refusal after side effects) and trap-unobserved-work (work nobody is told about); neither covers a refusal whose advice cannot succeed.
