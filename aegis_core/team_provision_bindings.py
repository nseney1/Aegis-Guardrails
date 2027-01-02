# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Validate the shipped provisioning policy from already pinned bytes."""
import hashlib

from aegis_core import model_select
from aegis_core.primitives import json_preflight
from aegis_core.team_host_registry import TEAM_HOSTS
from aegis_core.team_review_files import strict_json

__all__ = ["BindingRefusal", "shipped_bindings"]


class BindingRefusal(ValueError):
    """Provisioning refusal without a policy locator or parser diagnostic."""

    def __init__(self, code):
        self.reason = self.code = code
        self.next_action = "repair model-bindings.json"
        super().__init__(code)


def shipped_bindings(raw, *, host=None):
    """Return fresh role and host tables and the digest of the validated bytes."""
    cap = model_select.MAX_INPUT_BYTES
    if type(raw) is not bytes or len(raw) > cap:
        raise BindingRefusal("invalid_bindings")

    try:
        # Like the source reader, refuse a number of more than 128 digits before it is converted.
        data = strict_json(json_preflight(raw, max_bytes=cap, max_depth=cap, max_nodes=cap,
                                          max_items=cap, max_string=cap, max_atom=128))
        # A string would instruct the selector to open a path.
        if type(data) is not dict:
            raise ValueError
        roles, hosts = model_select.validate_bindings(data, host_kinds=TEAM_HOSTS)
    except model_select.ModelSelectionError as error:
        code = ("binding_not_admitted" if str(error).startswith("binding_not_admitted: ")
                else "invalid_bindings")
    except (ValueError, RecursionError):
        code = "invalid_bindings"
    else:
        if host is not None and any(row["host"] == host and row.get("host_status") == "planned"
                                    for row in hosts.values()):
            raise BindingRefusal("host_planned")
        return roles, hosts, hashlib.sha256(raw).hexdigest()

    # Raise outside the handlers so even __context__ carries no diagnostic.
    raise BindingRefusal(code)
