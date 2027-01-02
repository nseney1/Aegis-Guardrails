# SPDX-License-Identifier: Apache-2.0
"""The journal connection: ROOT's approve or deny and the Decider's delegated record.

Both tools only write one record in the lifecycle journal. Neither merges, starts or stops anything.
"""
from __future__ import annotations

from aegis_core import team_roles
from aegis_core.team_lifecycle import evidence, validate_policy
from aegis_core.team_lifecycle_writers import Lifecycle, load_json
from aegis_core.team_mailbox_primitives import SHA256, SLUG, matching, require, text
from aegis_core.team_mailbox_records import wait_for_lock
from aegis_core.team_mailbox_store import Store

from .mail_gate import Gate
from .mail_server import launch_parser, run

__all__ = ["JOURNAL_TOOLS", "JournalConnection", "main"]

NAME = {"type": "string", "maxLength": 80}
HASH = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
REASON = {"type": "string", "maxLength": 1024}
REFERENCE = {"type": "object", "properties": {"path": {"type": "string", "maxLength": 4096}, "sha256": HASH},
             "required": ["path", "sha256"], "additionalProperties": False}
# Name -> (reads only, description, properties, required).
JOURNAL_TOOLS = {
    "root_decide": (
        False, "Record ROOT's approve or deny on an existing canonical request in the lifecycle journal, under this "
               "connection's configured ROOT actor. The actor is configuration, not an authenticated identity. "
               "Approval is not admission, start, acceptance or delivery. Retrying the same event_id with the same "
               "values returns the original receipt.",
        {"event_id": NAME, "request_id": NAME, "request_sha256": HASH,
         "decision": {"type": "string", "enum": ["approve", "deny"]}, "reason": REASON},
        ["event_id", "request_id", "request_sha256", "decision", "reason"]),
    "decider_record": (
        False, "Record the team Decider's approve or escalate on a canonical request, within a ROOT-approved "
               "delegation, under this connection's configured decider actor. The actor is configuration, not an "
               "authenticated identity. An approval admits nothing; the journal checks the scope, budget and expiry. "
               "Retrying the same event_id with the same values returns the original receipt while ROOT custody is "
               "unchanged; after a ROOT succession, record with a new event_id.",
        {"event_id": NAME, "request_id": NAME, "request_sha256": HASH, "delegation_id": NAME,
         "delegation_sha256": HASH, "commit": {"type": "string", "maxLength": 64},
         "review": {"type": "array", "minItems": 1, "maxItems": 64, "items": REFERENCE},
         "decision": {"type": "string", "enum": ["approve", "escalate"]}, "reason": REASON},
        ["event_id", "request_id", "request_sha256", "delegation_id", "delegation_sha256", "commit", "review",
         "decision", "reason"]),
}


def _check(arguments, choices):
    """Typed here, so a malformed value never reaches the journal's own code."""
    for key in ("event_id", "request_id", "delegation_id"):
        if key in arguments:
            matching(arguments[key], SLUG, key)
    for key in ("request_sha256", "delegation_sha256"):
        if key in arguments:
            matching(arguments[key], SHA256, key)
    require(arguments["decision"] in choices)
    text(arguments["reason"], "decision reason", 1024)


class JournalConnection:
    """One configured actor of the journal's policy, bound to the gate's current binding. No mail tool."""
    instructions = ("The lifecycle journal for one configured actor. A tool records one decision and nothing else: "
                    "it never executes, merges, starts or stops anything. The actor is configuration, not an "
                    "authenticated identity.")

    def __init__(self, gate, path, actor):
        if gate.entry["provision"]["adapter"] == "decision":
            name, self.role, handler = "root_decide", "root", self._decide
        else:
            require("decider_record" in team_roles.lifecycle_tools(gate.entry), reason="unauthorized")
            name, self.role, handler = "decider_record", "decider", self._delegate
        matching(actor, SLUG, "actor")
        self.gate, self.actor = gate, actor
        # A store reaches only its own folder and the parent of it. A run keeps the journal further away.
        self.store = Store(path)
        try:
            # The policy names no mailbox, so the place ties the two: the folder that holds the journal also holds
            # the mailbox, directly or further down.
            require(self.store.root.parent in gate.mailbox.root.parents, reason="scope")
            self.lifecycle = Lifecycle(self.store.root, mailbox=gate.mailbox, store=self.store)
            self._policy_actor()
        except BaseException:
            self.store.close()
            raise
        self.tools = {name: (JOURNAL_TOOLS[name], handler)}

    def close(self):
        self.store.close()
        self.gate.mailbox.close()

    def begin(self):
        """Nothing waits for delivery here."""

    delivered = begin

    def _policy_actor(self):
        # The policy is written once. Whether the actor still holds custody is the journal's own check.
        policy = validate_policy(load_json(self.lifecycle.root / "policy.json", store=self.store))
        actor = policy["actors"].get(self.actor)
        require(actor is not None and actor["role"] == self.role, reason="unauthorized")
        return actor

    def _record(self, kind, arguments, custody):
        """Under the journal's and the account's writer locks. Every product mailbox writer also takes the second, so
        no rebinding can land between the binding check and the record. Taking the mailbox lock here would always be
        refused as busy: the journal's store holds the account lock already.
        """
        with wait_for_lock(self.store.lock_reservation(self.lifecycle.root)):
            self.gate.fence(ready=True)
            actor = self._policy_actor()
            event = {key: value for key, value in arguments.items() if key != "event_id"}
            receipt = self.lifecycle.record({
                "id": arguments["event_id"], "actor": self.actor, "generation": actor["generation"],
                "custody": custody(actor), "event": {"type": kind, **event}})
        return {"receipt": receipt, "identity": "configured", "authenticated": False, "execution_enabled": False}

    def _decide(self, arguments, _render):
        _check(arguments, ("approve", "deny"))
        return self._record("decision", arguments,
                            lambda actor: {"cid": self.actor, "generation": actor["generation"]})

    def _delegate(self, arguments, _render):
        _check(arguments, ("approve", "escalate"))
        text(arguments["commit"], "reviewed commit", 64)
        evidence(arguments["review"])

        def custody(_actor):
            policy, state = self.lifecycle.load()
            target = state["requests"].get(arguments["request_id"])
            # The journal refuses this too; here the Decider gets the plain reason.
            require(arguments["decision"] != "approve" or target is None
                    or target["request"]["operation"] == "merge", reason="unauthorized")
            root = state["current"]["root"]
            return {"cid": root, "generation": policy["actors"][root]["generation"]}
        return self._record("delegated_decision", arguments, custody)


def main(argv=None):
    parser = launch_parser("aegis-mcp-journal", "Journal tool for one configured actor")
    parser.add_argument("--lifecycle", required=True, help="Absolute path of the lifecycle journal")
    parser.add_argument("--actor", required=True, help="Actor in the journal policy")

    def connect(args, binding, **options):
        gate = Gate(*binding, **options)
        try:
            return JournalConnection(gate, args.lifecycle, args.actor)
        except BaseException:
            gate.mailbox.close()
            raise
    return run(parser, connect, argv)
