# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Provisioning may narrow the native list without changing either source grant."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import pytest

from aegis_core import team_roles as roles
from tools import hierarchy_roles as legacy


READ = ["Read", "Glob", "Grep"]
WRITE = ["Edit", "Write"]
READER = (True, False)
BOTH = (True, True)
MARKER = "private-marker"
TOOL_ACTIONS = {
    "invalid_rights": "Check the role registry.",
    "invalid_tools": "Supply a nonempty tools string.",
    "unsupported_tool": "Use supported file tools.",
    "not_permitted": "Request only tools granted to this role.",
}
ROLE_ACTIONS = {
    "invalid_registry": "Restore a complete registry matching the role schema and retry.",
    "unknown_endpoint": "Use a registered endpoint and its manifest lane kind and retry.",
    "not_permitted": "Use a role permitted for the requested capability and retry.",
    "too_large": "Reduce the registry or input to the documented size limits and retry.",
}


def _tool_error(adapter, code, *args, **kwargs):
    before = deepcopy((args, kwargs))
    with pytest.raises(adapter.ToolRefusal) as caught:
        adapter.native_tools(*args, **kwargs)
    error = caught.value
    assert isinstance(error, ValueError)
    assert error.reason == error.code == str(error) == code
    assert error.args == (code,) and error.next_action == TOOL_ACTIONS[code]
    assert error.__cause__ is error.__context__ is None
    assert MARKER not in repr(error) + error.next_action
    assert (args, kwargs) == before
    assert adapter.native_tools(READER, "Read") == (["Read"], False)


def _role_error(code, operation, *args, action=None):
    before = deepcopy(args)
    with pytest.raises(roles.RoleRefusal) as caught:
        operation(*args)
    error = caught.value
    assert error.as_dict() == {"reason": code, "code": 1, "status": "refused",
                               "next_action": action or ROLE_ACTIONS[code]}
    assert error.args == ("role registry refused: " + code,)
    assert MARKER not in str(error) + repr(error.as_dict()) + repr(error.__context__)
    if code == "not_permitted":
        assert error.__cause__ is error.__context__ is None
    assert args == before
    if operation is roles.require_file_tools:
        assert operation("alpha/root", None, ["Read"]) is None
    elif operation is _provision:
        assert operation("alpha/root", None, None) == (READ, False)
    else:
        expected = READER if operation is roles.source_rights else READ
        assert operation({"reads": ["source"], "writes": []}) == expected


def _provision(endpoint, kind, requested):
    from aegis_core.team_provision_permissions import native_tools

    mailbox = SimpleNamespace(endpoint=lambda _: {"kind": kind})
    entry = roles.role(endpoint, mailbox.endpoint(endpoint).get("kind"))
    return native_tools(roles.source_rights(entry), requested)


def _registry_parity(adapter, provision, data):
    class Request(str):
        pass

    for entry in data["roles"].values():
        rights = roles.source_rights(entry=entry)
        assert rights == ("source" in entry["reads"], "source" in entry["writes"])
        assert adapter.native_tools(rights) == (legacy.file_tools(entry), legacy.writer(entry))
        assert roles.file_tools(entry) == legacy.file_tools(entry)
        definition = entry["endpoint"]
        if definition is None:
            continue
        kind = definition.get("lane_kind")
        endpoint = "alpha/" + definition["role"] + ("/worker" if kind else "")
        mailbox = SimpleNamespace(endpoint=lambda _: {"kind": kind})
        assert roles.role(endpoint, kind) == entry
        for request in (None, ",,", Request("Read"), "Edit", ",Write,Read,,Write,", "Edit," + MARKER, ""):
            try:
                expected = provision.role_tools(endpoint, mailbox, request)
            except ValueError as error:
                assert type(error) is ValueError
                if request == "":
                    assert str(error) == "invalid tools"
                    code = "invalid_tools"
                elif MARKER in request:
                    assert str(error) == "unsupported tool: " + MARKER
                    code = "unsupported_tool"
                else:
                    assert "does not permit file tool" in str(error)
                    code = "not_permitted"
            else:
                assert _provision(endpoint, kind, request) == expected
                assert roles.require_file_tools(endpoint, kind, expected[0]) is None
                continue
            _tool_error(adapter, code, rights, request)
            if code == "not_permitted":
                names = [name for name in request.split(",") if name]
                _role_error(code, roles.require_file_tools, endpoint, kind, names)


def _rights_matrix(adapter):
    for read, write, allowed in ((False, False, []), (True, False, READ),
                                 (False, True, WRITE), (True, True, READ + WRITE)):
        entry = {"reads": ["source"] if read else [], "writes": ["source"] if write else []}
        rights = roles.source_rights(entry)
        assert rights == (read, write)
        assert roles.writer({"writes": entry["writes"]}) is write
        assert roles.source_views(entry) is (read and not write)
        assert roles.file_tools(entry) == allowed
        defaults, writer = adapter.native_tools(rights)
        assert defaults == allowed and writer is write
        for names in ([], allowed[::-1], allowed * 2):
            assert adapter.native_tools(rights, "," + ",".join(names)) == (names, write)
            assert adapter.native_tools(rights, names=names, limit=1) == (names, write)
        for name in READ + WRITE:
            if name not in allowed:
                _tool_error(adapter, "not_permitted", rights, name)
                _tool_error(adapter, "not_permitted", rights, names=[name])
        _tool_error(adapter, "unsupported_tool", rights, MARKER)
        _tool_error(adapter, "not_permitted", rights, names=[MARKER])


def _requests(adapter):
    assert adapter.native_tools(BOTH, ",Write,Read,,Write,") == (["Write", "Read", "Write"], True)
    assert adapter.native_tools(BOTH, ",,") == ([], True)
    assert adapter.native_tools(BOTH, "Read") == (["Read"], True)
    _tool_error(adapter, "not_permitted", READER, "Edit")
    for request in ("Edit," + MARKER, " Read", "Read ", "read", "Read\n", "Read;Write"):
        _tool_error(adapter, "unsupported_tool", READER, request)
    for request in ("", 1, b"Read", MARKER + "\x00", "," * 4097):
        _tool_error(adapter, "invalid_tools", BOTH, request)
    for rights in ((1, False), (True, 0), [True, False], (), None, (True,), BOTH + (True,)):
        _tool_error(adapter, "invalid_rights", rights)
        _tool_error(adapter, "invalid_rights", rights, "")
    for limit in (True, 0, -1, 1.5, None):
        _tool_error(adapter, "invalid_tools", BOTH, limit=limit)
    _tool_error(adapter, "invalid_tools", BOTH, MARKER, names=[])
    _tool_error(adapter, "invalid_tools", BOTH, names="Read")
    _tool_error(adapter, "invalid_tools", BOTH, "Read", limit=3)
    assert adapter.native_tools(BOTH, "," * 4096) == ([], True)
    assert adapter.native_tools(READER, "Read", limit=4) == (["Read"], False)
    assert adapter.native_tools(READER, "," * 4097, limit=4097) == ([], False)


def _compatibility(adapter):
    for container in (list, tuple, set, frozenset):
        names = container(["Read", "Grep"])
        assert roles.require_file_tools("alpha/root", None, names) is None
        assert adapter.native_tools(READER, names=names) == (list(names), False)
        for member in (1, MARKER, "Read,Grep", "", "Edit"):
            bad = container(["Read", member])
            _role_error("not_permitted", roles.require_file_tools, "alpha/root", None, bad)
            _tool_error(adapter, "not_permitted", READER, names=bad)
    _role_error("invalid_registry", roles.require_file_tools, MARKER, None, "Read")
    _role_error("unknown_endpoint", roles.require_file_tools, "alpha/lane/a", MARKER, [MARKER])
    _role_error("unknown_endpoint", _provision, "alpha/lane/a", MARKER, "")
    for operation in (roles.source_rights, roles.file_tools):
        for group in ("reads", "writes"):
            entry = {"reads": [], "writes": []}
            for bad in (("source",), MARKER, [1]):
                _role_error("invalid_registry", operation, {**entry, group: bad},
                            action="Use the field types required by the role schema and retry.")
            _role_error("too_large", operation, {**entry, group: ["a"] * 10001})
        _role_error("invalid_registry", operation, {"writes": []},
                    action="Restore the required registry fields and retry.")
        _role_error("too_large", operation, {"reads": [], "writes": [], "extra": "a" * 262145})


def _owned_results(adapter, data):
    assert adapter.READ_TOOLS == roles.READ_TOOLS == READ
    assert adapter.WRITE_TOOLS == roles.WRITE_TOOLS == WRITE
    for key, expected in (("read_tools", READ), ("write_tools", WRITE)):
        roles.capability_vocabulary()[key].clear()
        assert roles.capability_vocabulary()[key] == expected
    supplied = ["Read"]
    adapter.native_tools(READER, names=supplied)[0].clear()
    assert supplied == ["Read"]
    for principal, grants in data["git_capabilities"].items():
        assert roles.git_capabilities(principal) == tuple(grants)

    def select(rights):
        result, writer = adapter.native_tools(rights)
        result.clear()
        with pytest.raises(adapter.ToolRefusal, match="^unsupported_tool$"):
            adapter.native_tools(rights, MARKER)
        return adapter.native_tools(rights), writer

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(select, [READER, BOTH] * 4, timeout=15))
    assert results == [((READ, False), False), ((READ + WRITE, True), True)] * 4


def test_source_permissions(capsys):
    """Check the same installed policy through provisioning, roles and the adapter."""
    from aegis_core import team_provision_permissions as adapter
    from tools import hierarchy_provision as provision

    root = Path(__file__).resolve().parents[3]
    files = [root / folder / "role-registry.json"
             for folder in ("aegis_core/team_templates", "tools/hierarchy_templates")]
    before = [path.read_bytes() for path in files]
    data = roles.registry()
    _registry_parity(adapter, provision, data)
    _rights_matrix(adapter)
    _requests(adapter)
    _compatibility(adapter)
    _owned_results(adapter, data)
    assert data == roles.registry()
    assert [path.read_bytes() for path in files] == before
    assert capsys.readouterr() == ("", "")
