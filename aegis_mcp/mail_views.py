# SPDX-License-Identifier: Apache-2.0
"""Read-only views a role may add to its mail connection: workspace facts and committed source."""
from __future__ import annotations

from functools import partial

from aegis_core import team, team_paths, team_roles
from aegis_core.team_mailbox_primitives import require, text
from aegis_core.team_source import TOOL_SPECS, SourceViews
from aegis_core.team_workspace_display import WorkspaceRefusal
from aegis_core.team_workspace_store import WorkspaceStore, capacity_view, check_paths, initiative_view

__all__ = ["WORKSPACE_TOOLS", "source_tools", "workspace_tools"]

MAX_OVERLAP_PATHS, MAX_OVERLAP_PATH_CHARS = 64, 1024
# Name -> (reads only, description, properties, required).
WORKSPACE_TOOLS = {
    "workspace_capacity": (
        True, "Read shared writer and heavy-job capacity and the queue. Grants nothing.", {}, []),
    "workspace_initiative": (
        True, "Read this connection's own initiative record. Changes nothing.", {}, []),
    "workspace_path_overlap": (
        True, "Check paths against live leases in every registered clone of this repository. A conflict is a normal "
              "answer. A clear result is advice: it claims nothing and is not a lock.",
        {"paths": {"type": "array", "minItems": 1, "maxItems": MAX_OVERLAP_PATHS,
                   "items": {"type": "string", "maxLength": MAX_OVERLAP_PATH_CHARS}}}, ["paths"]),
}
# The store asks for its lease readers as (any, team, team_paths).
LEASE_PORTS = (None, team, team_paths)


def workspace_tools(gate, path, initiative):
    """The workspace tools of this role, for the one initiative named at launch."""
    names = team_roles.workspace_tools(gate.entry)
    require(bool(names), reason="unauthorized")
    store = WorkspaceStore(path)
    try:
        try:
            ledger = store.load()
        except WorkspaceRefusal as error:
            # A session keeps its mail when the workspace records are damaged; the workspace tools then refuse
            # themselves. A store that is not there is a wrong launch.
            if error.reason != "invalid_record":
                raise
        else:
            ledger.initiative(initiative)
    except BaseException:
        store.close()
        raise

    def view(name, arguments, _render):
        gate.fence()
        if name == "workspace_path_overlap":
            for item in arguments["paths"] if type(arguments["paths"]) is list else [None]:
                text(item, "path", MAX_OVERLAP_PATH_CHARS)
            require(len(arguments["paths"]) <= MAX_OVERLAP_PATHS)
            return check_paths(store.load(), initiative, arguments["paths"], lease_ports=LEASE_PORTS)[1]
        ledger = store.load()
        return capacity_view(ledger) if name == "workspace_capacity" else initiative_view(ledger, initiative)
    return {name: (WORKSPACE_TOOLS[name], partial(view, name)) for name in names}, (store,)


def source_tools(gate, repository):
    """Read committed files of the one repository named at launch."""
    team_roles.require_source_views(gate.sender["from"], gate.kind)
    views = SourceViews(repository)

    def view(name, arguments, _render):
        gate.fence()
        return views.call(name, arguments)
    return {name: ((True, *TOOL_SPECS[name]), partial(view, name)) for name in team_roles.SOURCE_VIEW_TOOLS}
