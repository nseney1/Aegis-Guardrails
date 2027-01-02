# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Read a proposed seat and, optionally, its current mailbox binding."""
from typing import NamedTuple, Optional, Tuple

from aegis_core import storage_confined, team_host_plan, team_host_registry, team_profile
from aegis_core.team_mailbox import Mailbox
from aegis_core.team_mailbox_primitives import fields
from aegis_core.team_mailbox_refusals import refusal_boundary

__all__ = ["Seat", "SeatRefusal", "resolve_seat"]


class Seat(NamedTuple):
    """The proposal and the observed binding may identify different hosts."""

    label: Optional[str]
    kind: Optional[str]
    native: bool
    labels: Tuple[str, ...]
    binding: Optional[Tuple[str, str, int]]


_ACTIONS = {
    "invalid_request": "correct the seat request",
    "invalid_workspace": "supply an existing absolute workspace",
    "invalid_profile": "repair the team profile",
    "unknown_host": "register the label in the team profile, move to a new base or start a new run if planned",
    "invalid_native": "omit native or supply a boolean",
    "native_unsupported": "omit native or choose a capable host",
    "invalid_mailbox": "verify the endpoint and repair the mailbox",
}


class SeatRefusal(ValueError):
    """A fixed refusal with no request, storage or profile diagnostics."""

    def __init__(self, code):
        self.code = self.reason = code
        self.next_action = _ACTIONS[code]
        super().__init__(code)


def _request(selection, endpoint, mailbox):
    if (endpoint is None) != (mailbox is None):
        raise SeatRefusal("invalid_request")
    if endpoint is not None and (type(endpoint) is not str or selection is None):
        raise SeatRefusal("invalid_request")
    if selection is None:
        return
    if type(selection) is not dict or len(selection) > 2 or any(type(key) is not str for key in selection):
        raise SeatRefusal("invalid_request")
    try:
        with refusal_boundary(translate=lambda family, reason: ValueError(reason)):
            fields(selection, {"host"}, {"native"})
        return
    except ValueError:
        pass
    raise SeatRefusal("invalid_request")


def _hosts(workspace, user_root):
    try:
        path = team_host_plan.absolute_path(workspace)
        with storage_confined.open_directory(None, path, retain_ancestors=True) as anchor:
            anchor.check()
            try:
                hosts = team_profile.load(path, user_root=user_root)["profile"]["model_settings"]["hosts"]
            except (team_profile.ProfileError, OSError):
                hosts = None
            anchor.check()
    except (team_host_registry.HostRefusal, storage_confined.ConfinedFileError, OSError):
        failure = "invalid_workspace"
    else:
        if hosts is not None:
            return hosts
        failure = "invalid_profile"
    raise SeatRefusal(failure)


def _binding(mailbox, endpoint, labels):
    if not isinstance(mailbox, Mailbox) or mailbox.store.warnings:
        raise SeatRefusal("invalid_mailbox")
    if mailbox.hosts.keys() != set(labels):
        raise SeatRefusal("unknown_host")

    # status validates messages and every generation, including unrelated seats.
    try:
        with refusal_boundary(translate=lambda family, reason: ValueError(reason)):
            bindings = mailbox.status()["bindings"]
    except ValueError as error:
        failure = "unknown_host" if error.args == ("unknown_host",) else "invalid_mailbox"
    else:
        if endpoint in bindings:
            current = bindings[endpoint]
            if current is None:
                return None
            return current["host"], current["session"], current["generation"]
        failure = "invalid_mailbox"
    raise SeatRefusal(failure)


def resolve_seat(workspace, selection, *, native_capable, endpoint=None, mailbox=None, user_root=None) -> Seat:
    """Discover labels or resolve a proposal, optionally checking a caller-owned open mailbox.

    The caller supplies a trusted capability predicate and holds exclusion when
    using the observation to bind. A preview grants no permission to bind or launch.
    """
    _request(selection, endpoint, mailbox)
    hosts = _hosts(workspace, user_root)
    if not hosts:
        raise SeatRefusal("unknown_host")
    labels = tuple(hosts)
    if selection is None:
        return Seat(None, None, False, labels, None)

    label = selection["host"]
    if type(label) is not str or label not in labels:
        raise SeatRefusal("unknown_host")
    try:
        row = team_host_registry.entry(hosts[label]["kind"])
    except team_host_registry.HostRefusal:
        row = None
    if row is None:
        raise SeatRefusal("unknown_host")

    kind = row["kind"]
    native = selection.get("native", False)
    if "native" in selection:
        if type(native) is not bool:
            raise SeatRefusal("invalid_native")
        if not callable(native_capable) or native_capable(row) is not True:
            raise SeatRefusal("native_unsupported")
    binding = None if mailbox is None else _binding(mailbox, endpoint, labels)
    return Seat(label, kind, native, labels, binding)
