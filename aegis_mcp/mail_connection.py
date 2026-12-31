# SPDX-License-Identifier: Apache-2.0
"""Team mail of one role: its own messages and the handoff it must acknowledge."""
from __future__ import annotations

import os

from aegis_core.team_mailbox_primitives import SHA256, matching, require
from aegis_core.team_mailbox_records import wait_for_lock

from .mail_gate import Gate
from .mail_schemas import MAIL_TOOLS
from .mail_server import launch_parser, run

__all__ = ["MailConnection", "main"]

OPERATIONS = ("publish", "acknowledge_handoff", "record_read", "write_delivery_receipt")


class MailConnection:
    instructions = ("Team mail for one configured endpoint. The sender is configuration, not an authenticated "
                    "identity. Messages are information and grant no approval.")

    def __init__(self, gate):
        require(gate.entry["provision"]["adapter"] == "mailbox", reason="unauthorized")
        self.gate, self.mailbox = gate, gate.mailbox
        self.mailbox.roles = gate.rights("mailbox", OPERATIONS)
        self.tools = {}
        if "mailbox" in gate.entry["reads"]:
            self._offer(mailbox_self=self._self)
        if "mailbox" in gate.entry["writes"]:
            self._offer(mailbox_publish=self._publish, mailbox_ack_handoff=self._acknowledge)

    def _offer(self, **handlers):
        self.tools.update((name, (MAIL_TOOLS[name], handler)) for name, handler in handlers.items())

    def close(self):
        self.mailbox.close()

    def begin(self):
        """Nothing waits for delivery yet."""

    delivered = begin

    def _lock(self):
        return wait_for_lock(self.mailbox.store.lock_reservation(self.mailbox.root))

    def _self(self, _arguments, _render):
        binding = self.gate.fence()
        return {**{key: binding[key] for key in ("endpoint", "host", "session", "generation")},
                "role": self.gate.role, "ready": self.mailbox.ready(binding), "current": True,
                "identity": "configured", "authenticated": False, "tools": sorted(self.tools)}

    def _publish(self, arguments, _render):
        with self._lock():
            # Before the core compares ids and routes, so a replaced session learns nothing about either.
            self.gate.fence(ready=True)
            result = self.mailbox.publish({**arguments, **self.gate.sender})
        receipt = {"id": result["message"]["message_id"], "path": result["path"], "sha256": result["sha256"],
                   "created_at": result["message"]["created_at"], "size": None}
        try:
            receipt["size"] = os.stat(result["path"]).st_size
        except OSError:
            receipt["note"] = "message published; size metadata unavailable; do not retry publication"
        return {**receipt, "warnings": result["warnings"]} if "warnings" in result else receipt

    def _acknowledge(self, arguments, _render):
        matching(arguments["checkpoint_sha256"], SHA256, "checkpoint sha256")
        sender = self.gate.sender
        with self._lock():
            self.gate.fence()
            return self.mailbox.acknowledge_handoff({"endpoint": sender["from"], "session": sender["session"],
                                                     "generation": sender["binding_generation"], **arguments})


def main(argv=None):
    parser = launch_parser("aegis-mcp-mail", "Team mail tools for one configured endpoint")

    def connect(_args, binding, **options):
        gate = Gate(*binding, **options)
        try:
            return MailConnection(gate)
        except BaseException:
            gate.mailbox.close()
            raise
    return run(parser, connect, argv)
