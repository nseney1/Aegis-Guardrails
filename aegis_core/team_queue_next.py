"""Recovery guidance for public queue refusal codes."""

__all__ = ["CLAIM_BRANCH_ACTIONS", "CLAIM_DRIFT_ACTIONS", "NEXT_ACTIONS"]

CLAIM_BRANCH_ACTIONS = {
    "done": "Complete any unfinished dependents, then run aegis team queue compact; completed IDs remain reserved.",
    "claimed": "Run aegis team queue release with this item's current --expect revision and --lane from list, then re-claim with a supported local --branch.",
    "queued": "Claim this queued item with its current --expect revision and a supported local --branch.",
}

CLAIM_DRIFT_ACTIONS = {
    "queue": "Queue bytes changed. List the queue and reload the item and its current revision before retrying.",
    "lanes": "Lane configuration changed. Inspect the team lanes before retrying.",
    "policy": "Claim policy changed. Inspect the team profile before retrying.",
    "leases": "Lease refs changed. Reconcile Git custody before retrying.",
    "branch": "Branch tip changed. Reconcile Git custody before retrying.",
}

NEXT_ACTIONS = {
    "invalid_item": "Supply a bounded queue item with the documented fields and single-line values.",
    "credential_like_text": "Rephrase the field without credential-assignment syntax (for example, use 'Update login flow'); never include credentials.",
    "invalid_arguments": "Use the documented queue arguments and the revision returned by list.",
    "invalid_queue_state": "Ask the coordinator to repair the queue state from trusted evidence.",
    "unsupported_platform": "Use a platform supporting descriptor-relative no-follow file operations.",
    "queue_size_limit": "Run aegis team queue compact to reduce readable retained state; if the queue already exceeds the 1 MiB file or reader limits, ask the coordinator to repair it from trusted evidence.",
    "queue_history_limit": "Ask the coordinator to archive and reconcile completed-ID history before further compaction; completed IDs must remain reserved.",
    "brief_outside_scope": "Correct brief_paths to name only files admitted by the item's paths, then add the item again.",
    "queue_live_limit": "Complete unfinished work before adding more than 256 unfinished items.",
    "queue_lock_timeout": "Wait for the workspace writer to finish, then list and retry with its current revision.",
    "queue_io_unavailable": "Check the trusted workspace and queue paths, then list before retrying a mutation.",
    "claim_restore_unconfirmed": "Claim restoration is unconfirmed. List the queue and reconcile the actual item state with the coordinator before retrying.",
    "profile_unavailable": "Correct the layered team profile before claiming work.",
    "claim_inputs_changed": "List the queue and reconcile its policy, leases and branch before retrying.",
    "registry_conflict": "Exclude shared registry files from the write scope and submit reviewed rows separately.",
    "item_exists": "Run aegis team queue list --include-done to inspect existing items and completed_ids; use a new stable id for different work.",
    "item_missing": "List the queue and select an existing item id.",
    "stale_revision": "List the item again and decide whether to retry with its current revision.",
    "already_claimed": "Wait for release or lease expiry; then list and claim the current revision.",
    "lane_busy": "Release or complete the lane's current queue claim before claiming another item.",
    "lane_required": "Pass --lane with the current claim's lane from list before releasing or completing live work.",
    "lane_mismatch": "Use the current claim's lane from list, or ask its holder to release the work.",
    "not_claimed": "Claim the queued item before releasing or completing it.",
    "lease_expired": "List and claim the item again before completing it.",
    "item_done": "Select unfinished work; completed IDs remain reserved, including compacted history.",
    "capability_mismatch": "Select an item matching the team's declared capability labels.",
    "capacity_full": "Release or complete live work before claiming another writer slot.",
    "blocked": "Resolve the listed blockers, then list and retry the current revision.",
    "lease_overlap_hold": "Reconcile the listed blockers, then list and retry with the current revision.",
    "lease_overlap_wait": "Retry the claim with the current revision after the covering leases clear.",
    "unclaim_lease_refused": "Inspect the named lease and its release command; reconcile ownership, then retry unclaim with the unchanged queue revision.",
    "writer_not_stopped": "Stop the lane's writer and queued jobs, verify their liveness in the host layer, then explicitly acknowledge this with --writer-stopped.",
    "writer_live": "Stop the bound writer, then retry unclaim; --writer-stopped cannot override a verified live writer.",
    "identity_unavailable": "Verify the bound writer has stopped, then retry unclaim with --writer-stopped; process identity could not be verified.",
    "binding_scope_mismatch": "Reconcile the writer binding's boot and PID namespace, verify the writer has stopped, then retry unclaim with --writer-stopped.",
    "bindings_unavailable": "Repair the owner-managed writer binding or verify the writer has stopped, then retry unclaim with --writer-stopped.",
    "writer_absent": "Verify the writer and queued jobs have stopped, then explicitly acknowledge this with --writer-stopped.",
    "writer_replaced": "Verify the original writer and queued jobs have stopped, then explicitly acknowledge this with --writer-stopped.",
    "unclaim_event_unavailable": "Ask the coordinator to reconcile unreadable or inconsistent private unclaim receipts in .aegis/state/unclaim-receipts from trusted evidence, then retry the queue operation.",
    "unclaim_recovery_required": "Use the concrete unclaim retry command and recorded caller in blockers after reconciling changed leases or private receipts in .aegis/state/unclaim-receipts; any pending intent remains reserved.",
}
