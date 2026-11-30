---
id: trap-ambient-refusal-hides-names
domain: correctness
type: trap
enforcement: advisory
hypothesis: A guard that refuses ambient input without carrying the refused names to its caller turns one misconfigured runner into thousands of identical, unexplained failures.
prediction: "A test that triggers each ambient-input refusal through its public caller finds the refused names missing from the caller's error before release."
falsification: Retire if twenty new ambient-input refusals each ship a test asserting that the caller's error lists the refused names.
expiry_sessions: 15
expiry_days: 60
created: "2026-11-30T20:49:38Z"
impact_weight: 1.0
tags:
  - error_handling
  - environment
target_paths:
  - "aegis_core/**"
  - "aegis_cli/**"
  - "tests/**"
lineage:
  parent_id: null
  created_by: manual
  generation: 0
  siblings: []
---
## Do

When a check refuses because of ambient input (environment variables, inherited descriptors, configuration found on the host), carry the refused names, never their values, through every wrapper to the error the caller sees. A wrapper that maps the refusal to its own error type keeps the names.

Add a test for each such refusal that triggers it through the public caller and asserts that the names are in the caller's error. Cover names that the check refuses by class as well as by prefix: a program-selecting variable such as `PYTHONPATH` is refused by the same strict check as a Git variable, and nothing in a bare code tells the reader which one it was.

A test runner must give the code under test the environment that code accepts. Do not export interpreter or tool path variables into a process that runs strict Git operations; pass import paths another way.

## Evidence

- 2026-11-30 — A test runner exported `PYTHONPATH` into its pytest session. The strict Git environment check refuses that variable and its wrapper reported only the code `ambient_git_environment`, so two full remote runs each failed 1,881 test nodes in eight Git test files without naming a variable. A first fix removed every `GIT_`-prefixed name on the assumption that one of them had leaked, was installed, and failed identically seventy minutes later; the cause was found only when a fixture reproduced the refusal one variable at a time.

Catalog comparison: nearest are trap-refusal-advice-cannot-succeed (a refusal whose named step cannot succeed) and trap-new-core-module-registry-rows (a known registry step); neither covers a refusal that hides which ambient input it refused.
