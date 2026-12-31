# SPDX-License-Identifier: Apache-2.0
"""Tool names, texts and closed argument schemas of the team mail connections."""
from __future__ import annotations

from aegis_core.team_mailbox_primitives import GIT_ID, MESSAGE_TYPES, STAGES

__all__ = ["MAIL_TOOLS", "PUBLISH_PROPERTIES"]

# Keep readiness/result schemas equal to the pinned validators; tests compare their source.
GIT_PATTERN = "^%s$" % GIT_ID.pattern
TEXT = {"type": "string", "minLength": 1, "maxLength": 4096}
READINESS_SCHEMA = {
    "type": "object", "additionalProperties": False,
    "description": "A writing lane's acceptance of its dispatch; a reviewer sends none.",
    "required": ["worktree", "branch", "base_revision", "lease_ref", "lease_oid", "lease_expires_at", "owned_paths",
                 "scan_workspace", "scan_evidence", "enforcement_tier", "hook_evidence"],
    "properties": {
        "worktree": {**TEXT, "description": "absolute path of the lane worktree's root"},
        "branch": {"type": "string", "minLength": 1, "maxLength": 256, "description": "the worktree's current branch"},
        "base_revision": {"type": "string", "pattern": GIT_PATTERN, "description": "an ancestor of the worktree HEAD"},
        "lease_ref": {"type": "string", "pattern": "^refs/aegis/lanes/[a-z0-9][a-z0-9_-]{0,79}$"},
        "lease_oid": {"type": "string", "pattern": GIT_PATTERN},
        "lease_expires_at": {"type": "string", "maxLength": 64,
                             "pattern": r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$",
                             "description": "UTC, as 2026-11-06T12:00:00Z; later than now"},
        "owned_paths": {"type": "array", "minItems": 1, "maxItems": 256, "items": TEXT,
                        "description": "repository-relative paths or patterns"},
        "scan_workspace": {**TEXT, "description": "the same path as worktree"},
        "scan_evidence": TEXT,
        "enforcement_tier": {"type": "string", "enum": ["advisory", "best-effort"]},
        "hook_evidence": TEXT}}
RESULT_SCHEMA = {
    "type": "object", "additionalProperties": False,
    "description": "Completion evidence on a result or review that replies to the accepted dispatch. Nothing else "
                   "goes in result; put paths, digests and test detail in body.",
    "required": ["source_revision", "source_tree", "checks"],
    "properties": {
        "source_revision": {"type": "string", "pattern": GIT_PATTERN},
        "source_tree": {"type": "string", "pattern": GIT_PATTERN},
        "lane_check": {**TEXT, "description": "a reference to the lane's own check; required for every lane except "
                                              "the reviewer"},
        "checks": {"type": "array", "minItems": 1, "maxItems": 256, "items": {
            "type": "object", "additionalProperties": False, "required": ["check", "outcome", "reference"],
            "properties": {"check": TEXT, "outcome": {"type": "string", "enum": ["pass", "fail", "not_run", "partial"]},
                           "reference": TEXT}}}}}
PUBLISH_DESCRIPTION = (
    "Publish information under the configured sender; grants no approval or verified completion. Answering a "
    "dispatch takes this order: 1. type ack, acknowledgment accepted, in reply to the dispatch (a writing lane adds "
    "readiness; a reviewer adds none); 2. then type result or review in reply to the same dispatch, with result; "
    "3. on a refusal, read its text and fix exactly the field it names; never re-send unchanged.")
PUBLISH_PROPERTIES = {
    "message_id": {"type": "string", "maxLength": 80},
    "to": {"type": "string", "maxLength": 256},
    "type": {"type": "string", "enum": sorted(MESSAGE_TYPES)},
    "body": {"type": "string", "maxLength": 65536},
    "brief": {"type": "object"}, "in_reply_to": {"type": "string", "maxLength": 80},
    "acknowledgment": {"type": "string", "enum": sorted(STAGES)},
    "readiness": READINESS_SCHEMA, "result": RESULT_SCHEMA, "receipt": {"type": "object"},
}
INBOX_DESCRIPTION = (
    "Read this endpoint's inbox; include_briefs adds verified texts. After a flushed response of moderate size, "
    "later responses carry only brief checks and a short binding. Use briefs=full after compaction or truncation. "
    "binding_only returns just the binding, a hash check per checkpoint brief and the message count. Receipts cover "
    "returned messages only.")
# Name -> (reads only, description, properties, required).
MAIL_TOOLS = {
    "mailbox_inbox": (True, INBOX_DESCRIPTION, {
        "include_briefs": {"type": "boolean"}, "limit": {"type": "integer", "minimum": 1, "maximum": 100},
        "after_message_id": {"type": "string", "maxLength": 80, "description":
                             "Exclusive; keep order and since fixed. On refusal, restart without this cursor."},
        "binding_only": {"type": "boolean", "description": "true, and no other argument"},
        "order": {"type": "string", "enum": ["oldest", "newest"],
                  "description": "Default oldest; newest reverses (created_at, message_id)."},
        "since": {"type": "string", "enum": ["current_generation"],
                  "description": "Only mail from the start of this binding, plus pending ids; counts what it leaves "
                                 "out. On refusal, read oldest without since."},
        "briefs": {"type": "string", "enum": ["full"],
                   "description": "Forces texts and the full binding; implies include_briefs."}}, []),
    "mailbox_publish": (False, PUBLISH_DESCRIPTION, PUBLISH_PROPERTIES, ["message_id", "to", "type", "body"]),
    "mailbox_ack_handoff": (
        False, "Acknowledge this configured successor's checkpoint; grants no owner approval.",
        {"checkpoint_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"}}, ["checkpoint_sha256"]),
    "mailbox_self": (
        True, "Show what this connection is configured as: endpoint, role, host, session and generation, whether "
              "it is the current binding and has acknowledged its checkpoint, and the tools it offers. The identity "
              "is configuration, not authentication. Changes nothing.", {}, []),
}
