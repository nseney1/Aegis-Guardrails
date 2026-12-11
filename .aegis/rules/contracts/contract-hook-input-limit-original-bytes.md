---
id: contract-hook-input-limit-original-bytes
domain: security
type: contract
enforcement: advisory
hypothesis: "A hook route that decodes, re-encodes or normalizes standard input before applying its byte limit, or reads standard input without a bound and measures it afterwards, admits a payload over the limit on that route, while tests that check only the decoded text keep passing."
prediction: "On every direct and registered hook route, a payload of limit+1 original bytes, including an invalid UTF-8 payload and a payload that starts with a byte order mark, is refused, no more than limit+1 bytes are read, and a payload of exactly limit bytes is admitted."
falsification: Retire if every hook entry point carries a limit+1 original-byte test on each of its routes and no review finds a standard input limit applied after decoding within 60 days.
expiry_sessions: 15
expiry_days: 60
created: "2026-12-10T11:43:04Z"
impact_weight: 1.0
tags:
  - security
  - hooks
target_paths:
  - aegis_cli/hooks/runtime.py
  - aegis_cli/hooks/pretool.py
  - aegis_cli/hooks/safety.py
lineage:
  parent_id: null
  created_by: manual
  generation: 0
  siblings: []
---
## Do

Apply a hook input limit to the original bytes read from standard input, before any decoding, re-encoding, or byte order mark or newline normalization.

Apply the same limit on every hook route: direct invocation and registered dispatch alike. Read at most limit+1 bytes; never read standard input without a bound and measure it afterwards.

Refuse a payload of limit+1 original bytes on each route, including invalid UTF-8 and a payload that starts with a byte order mark.

Verify: for each route, a non-seekable standard input witness supplies limit+1 original bytes in invalid UTF-8 and byte-order-mark forms; the test asserts the refusal and that no more than limit+1 bytes were read. A reader decorated to decode and re-encode its input, or to read without a bound, must fail that test.

Owner instructions and existing approval and release boundaries remain authoritative.

## Evidence

- codex-d, 2026-12-09, formal review lead-codex-d-formal-1741 (security and correctness requested changes, class stdin-boundary): with the reader changed to decode and re-encode standard input, and the registered safety-gate route changed to read standard input without a bound first, an invalid UTF-8 payload and a byte-order-mark payload of limit+1 bytes changed outcome (exit 0 to exit 2) while the 12 targeted standard input tests still passed. The next round's behavioural byte-budget tests failed 18 of 321 against those changed readers and passed 321 of 321 on the clean code; both lenses accepted and it merged as #973.
