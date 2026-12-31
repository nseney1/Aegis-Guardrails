# SPDX-License-Identifier: Apache-2.0
"""The role gate of the team connections: one launch endpoint, one role, one current binding.

The launch names an endpoint and its binding. The role comes from the mailbox manifest and the packaged role
registry, never from a tool argument. Every operation is checked again against the current binding and against the
manifest seen at the start. The identity is configuration, not authentication: a process of the same user that may
start programs can start a connection for another endpoint, so the sandbox of a role must exclude that.
"""
from __future__ import annotations

from dataclasses import replace

from aegis_core import team_roles
from aegis_core.team_mailbox import Mailbox
from aegis_core.team_mailbox_primitives import digest, require

__all__ = ["Gate", "PinnedMailbox"]


class PinnedMailbox(Mailbox):
    """Refuse every operation once the manifest differs from the one this connection opened with."""

    def __init__(self, root, **options):
        super().__init__(root, **options)
        self._pin = digest(self.manifest)

    def refresh(self):
        super().refresh()
        require(digest(self.manifest) == self._pin, reason="binding")


class Gate:
    """Resolve the launch endpoint to its registry role and hold the mailbox of its binding."""

    def __init__(self, root, endpoint, host, session, generation, *, clock, hosts, delivery_dir=None):
        self.sender = {"from": endpoint, "host": host, "session": session, "binding_generation": generation}
        self.clock, self.hosts = clock, hosts
        self.tables = replace(team_roles.role_tables(), writes={})
        self.mailbox = PinnedMailbox(root, clock=clock, roles=self.tables, hosts=hosts, caller_role="none", host=host,
                                     delivery_roots=() if delivery_dir is None else (delivery_dir,))
        try:
            self.kind = self.mailbox.endpoint(endpoint).get("kind")
            self.role, self.entry = team_roles.role_name(endpoint, self.kind), team_roles.role(endpoint, self.kind)
            self.mailbox.caller_role = self.role
            self.fence()
        except BaseException:
            self.mailbox.close()
            raise

    def rights(self, word, operations):
        """This role's own rights, if its registry entry writes that word.

        The registry speaks of "mailbox" and "board"; the core checks operation names, and both have a "publish".
        So each store gets a table of its own.
        """
        return replace(self.tables, writes={self.role: operations if word in self.entry["writes"] else ()})

    def fence(self, *, ready=False):
        """The current binding, or a refusal. A write also needs the acknowledged handoff."""
        return self.mailbox.fence(self.sender, ready=ready)
