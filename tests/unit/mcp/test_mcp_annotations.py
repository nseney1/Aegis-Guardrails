"""MCP tool annotations (author decision 2026-10-17, R-evidence-48): every tool is either a read
tool, which declares all four hints (read-only, not destructive, idempotent, closed world) plus a
title, or a write tool, which declares only ``readOnlyHint: false`` plus a title. Hosts treat
annotations as untrusted hints, so a write tool claims nothing more and the MCP defaults make the
host prompt. The dicts are exact; the contract snapshot (tests/contract/mcp_tools.json) pins them too.
"""
from __future__ import annotations

import copy
import json
import re
from typing import Dict, List

import pytest

from aegis_core import credit
import aegis_mcp.server as server_module
from aegis_mcp.server import handle_request

_HINTS = ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint")
_READ_HINTS = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
READ = {"aegis_scan": "Scan JIT Rules", "aegis_list_rules": "List Rules", "aegis_create_rule": "Create Rule",
        "aegis_msg_read": "Read Message", "aegis_team_config": "Team Config", "aegis_team_queue": "Team Queue",
        "aegis_team_hosts": "Team Hosts", "aegis_team_isolation_report": "Team Isolation Report"}
WRITE = {"aegis_report_outcome": "Report Outcome", "aegis_capture_insight": "Capture Insight",
         "aegis_msg_write": "Write Message", "aegis_team_model": "Team Model"}


@pytest.fixture
def tools(monkeypatch):
    monkeypatch.setattr(server_module, "_session_id", None)
    handle_request({"jsonrpc": "2.0", "id": 0, "method": "initialize"})
    resp = handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    return {t["name"]: t for t in resp["result"]["tools"]}


def _classification_errors(tools: Dict[str, dict]) -> List[str]:
    """One line per tool whose annotations are not exactly its class's, or that has no class."""
    errors = []
    for name in sorted(tools):
        if name in WRITE:
            expected = {"readOnlyHint": False, "title": WRITE[name]}
        elif name in READ:
            expected = {**_READ_HINTS, "title": READ[name]}
        else:
            errors.append(f"{name}: not classified as a read or a write tool")
            continue
        if tools[name].get("annotations") != expected:
            errors.append(f"{name}: annotations {tools[name].get('annotations')!r} are not {expected!r}")
    errors += [f"{name}: classified but not served" for name in sorted((set(READ) | set(WRITE)) - set(tools))]
    return errors


def test_every_tool_is_in_exactly_one_of_read_and_write():
    assert not set(READ) & set(WRITE)


def test_every_served_tool_has_exactly_the_annotations_of_its_class(tools):
    assert _classification_errors(tools) == []


def test_write_tools_claim_nothing_beyond_not_read_only(tools):
    writers = {n: t["annotations"] for n, t in tools.items() if t["annotations"].get("readOnlyHint") is not True}
    assert writers == {
        "aegis_report_outcome": {"readOnlyHint": False, "title": "Report Outcome"},
        "aegis_capture_insight": {"readOnlyHint": False, "title": "Capture Insight"},
        "aegis_msg_write": {"readOnlyHint": False, "title": "Write Message"},
        "aegis_team_model": {"readOnlyHint": False, "title": "Team Model"},
    }


@pytest.mark.parametrize("name,extra", [
    ("aegis_report_outcome", {"destructiveHint": False}),
    ("aegis_report_outcome", {"idempotentHint": True}),
    ("aegis_capture_insight", {"openWorldHint": False}),
])
def test_the_guard_names_a_write_tool_that_redeclares_a_hint(tools, name, extra):
    broken = copy.deepcopy(tools)
    broken[name]["annotations"].update(extra)
    assert [e.split(":", 1)[0] for e in _classification_errors(broken)] == [name]


@pytest.mark.parametrize("hint", _HINTS[1:])
def test_the_guard_names_a_read_tool_missing_a_hint(tools, hint):
    broken = copy.deepcopy(tools)
    del broken["aegis_list_rules"]["annotations"][hint]
    assert [e.split(":", 1)[0] for e in _classification_errors(broken)] == ["aegis_list_rules"]


def test_the_guard_names_an_unclassified_tool(tools):
    extra = dict(tools, aegis_new_tool={"name": "aegis_new_tool", "annotations": {**_READ_HINTS, "title": "New"}})
    assert _classification_errors(extra) == ["aegis_new_tool: not classified as a read or a write tool"]


def test_read_only_tools_are_never_destructive(tools):
    for name, tool in tools.items():
        ann = tool["annotations"]
        if ann["readOnlyHint"]:
            assert ann["destructiveHint"] is False, name
            assert ann["idempotentHint"] is True, name
            assert ann["openWorldHint"] is False, name


def test_every_input_schema_property_has_a_short_description(tools):
    for name, tool in tools.items():
        if name in ("aegis_team_config", "aegis_team_hosts"):
            assert tool["inputSchema"] == {"type": "object", "properties": {}, "additionalProperties": False}
            continue
        props = tool.get("inputSchema", {}).get("properties", {})
        assert props, f"{name}: empty inputSchema properties"
        for prop_name, prop_schema in props.items():
            desc = prop_schema.get("description")
            limit = 120 if prop_name == "view" else 160
            assert isinstance(desc, str) and 0 < len(desc.strip()) <= limit, (
                f"{name}.inputSchema.properties.{prop_name}: {desc!r}"
            )


def test_tools_list_declares_no_output_schema(tools):
    """D-mcp-schema: no tool declares an outputSchema, so a result key needs no schema edit."""
    assert [name for name, tool in tools.items() if "outputSchema" in tool] == []
    assert len(json.dumps(list(tools.values()))) <= 11_500  # MR-3b adds the selector schema.


def test_isolation_report_requires_exact_role_and_host_ids(tools):
    identifier = {"type": "string", "minLength": 1, "maxLength": 64, "pattern": "^[a-z0-9][a-z0-9._-]{0,63}$"}
    assert tools["aegis_team_isolation_report"]["inputSchema"] == {
        "type": "object",
        "properties": {
            "role": dict(identifier, description="Installed Teams role ID."),
            "host_kind": dict(identifier, description="Admitted Teams host ID."),
        },
        "required": ["role", "host_kind"],
        "additionalProperties": False,
    }


def test_queue_connection_annotations_and_budget():
    from aegis_mcp.registry import QUEUE_TOOL_DEFINITIONS

    queue, claim = QUEUE_TOOL_DEFINITIONS
    assert queue["annotations"] == {**_READ_HINTS, "title": "Team Queue"}
    assert claim["annotations"] == {"readOnlyHint": False, "title": "Claim Queue Item"}
    assert len(json.dumps(QUEUE_TOOL_DEFINITIONS).encode("utf-8")) <= 11500
    assert all("outputSchema" not in tool for tool in QUEUE_TOOL_DEFINITIONS)
    for tool in QUEUE_TOOL_DEFINITIONS:
        assert tool["inputSchema"]["additionalProperties"] is False
        assert all(0 < len(spec["description"]) <= 160 for spec in tool["inputSchema"]["properties"].values())


@pytest.fixture
def governed(tmp_path, monkeypatch):
    ws = tmp_path / "ws"
    rules_dir = ws / ".aegis" / "rules" / "invariants"
    rules_dir.mkdir(parents=True)
    (rules_dir / "invariant-sample.md").write_text(
        "---\n"
        "type: invariant\n"
        "domain: correctness\n"
        "enforcement: gate\n"
        "hypothesis: Sample hypothesis for the result shape\n"
        "prediction: Sample prediction for the result shape\n"
        "falsification: Sample falsification for the result shape\n"
        "target_paths:\n"
        "  - '**'\n"
        "---\n"
        "# Sample Rule\n\n"
        "Sample body.\n",
        encoding="utf-8",
    )
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setattr(server_module, "_canonical_workspace", str(ws))
    monkeypatch.setattr(server_module, "_session_id", None)
    handle_request({"jsonrpc": "2.0", "id": 0, "method": "initialize"})
    return ws


def _tool_call(req_id: int, name: str, arguments: dict) -> dict:
    return handle_request(
        {"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
    )["result"]


_REPORT = {"outcome": "success", "rules_used": ["invariant-sample"]}


@pytest.mark.parametrize("name,arguments", [
    ("aegis_scan", {"files": ["app.py"]}),
    ("aegis_scan", {"files": ["app.py"], "view": "full"}),
    ("aegis_scan", {"files": ["app.py"], "view": "summary"}),
    ("aegis_scan", {"files": ["app.py"], "view": "ids"}),
    ("aegis_list_rules", {}),
    ("aegis_list_rules", {"view": "summary"}),
    ("aegis_list_rules", {"view": "ids"}),
    ("aegis_create_rule", {"description": "Prevent raw SQL string interpolation"}),
    ("aegis_report_outcome", dict(_REPORT, idempotency_key="k-full", view="full")),
    ("aegis_report_outcome", dict(_REPORT, idempotency_key="k-summary", view="summary")),
    ("aegis_report_outcome", dict(_REPORT, idempotency_key="k-ids", view="ids")),
    ("aegis_capture_insight", {"quote": "Always keep one payload per answer", "paths": ["app.py"]}),
])
def test_a_tool_result_carries_its_payload_once(governed, name, arguments):
    result = _tool_call(10, name, arguments)
    assert set(result) == {"content", "isError"}, result
    assert result["isError"] is False, result
    assert isinstance(json.loads(result["content"][0]["text"]), dict)


def test_an_error_result_has_the_same_two_keys(governed):
    result = _tool_call(99, "aegis_create_rule", {"description": ""})
    assert set(result) == {"content", "isError"} and result["isError"] is True
    assert json.loads(result["content"][0]["text"]) == {
        "status": "FAIL", "error": "'description' must be a non-empty string."}


# The tool an agent could confuse each tool with, or should call next (D-mcp-schema).
SIBLINGS = {
    "aegis_scan": ("aegis_report_outcome", "aegis_list_rules"),
    "aegis_report_outcome": ("aegis_scan", "aegis_capture_insight"),
    "aegis_list_rules": ("aegis_scan",),
    "aegis_create_rule": ("aegis_list_rules",),
    "aegis_capture_insight": ("aegis_report_outcome",),
    "aegis_msg_read": ("aegis_msg_write",),
    "aegis_msg_write": ("aegis_msg_read",),
    "aegis_team_config": (),
    "aegis_team_hosts": (),
    "aegis_team_isolation_report": (),
    "aegis_team_model": (),
    "aegis_team_queue": (),
}


def _description_errors(tools: Dict[str, dict]) -> List[str]:
    """Config has one short sentence; other tools have 2 to 4 and name their siblings."""
    errors = []
    for name in sorted(tools):
        text = tools[name]["description"]
        sentences = re.split(r"(?<=[.!?])\s+", text.strip())
        minimum, maximum = (1, 1) if name == "aegis_team_config" else (2, 4)
        if not minimum <= len(sentences) <= maximum:
            errors.append(f"{name}: {len(sentences)} sentences")
        errors += [f"{name}: names no {sibling}" for sibling in SIBLINGS.get(name, ()) if sibling not in text]
    return errors


def test_every_description_has_its_admitted_sentence_count_and_names_its_siblings(tools):
    assert set(SIBLINGS) == set(tools)
    assert _description_errors(tools) == []


def test_the_report_description_states_the_limits_the_code_enforces(tools):
    text = tools["aegis_report_outcome"]["description"]
    calls, window = server_module._RATE_LIMITS["aegis_report_outcome"]
    assert f"{credit.MAX_REPORT_ROWS_PER_SESSION} report rows per session" in text
    assert f"{calls} calls per {window} seconds" in text


def test_tools_list_fits_the_handshake_budget(tools):
    # Measure the complete repository listing, including both Teams read reports.
    budget = 11_235
    assert budget <= 11_500
    assert len(json.dumps(list(tools.values()))) <= budget


@pytest.mark.parametrize("name,description,error", [
    ("aegis_list_rules", "One. Two. Three. Four. Five; see aegis_scan.", "aegis_list_rules: 5 sentences"),
    ("aegis_create_rule", "Drafts a rule. It writes nothing.", "aegis_create_rule: names no aegis_list_rules"),
    ("aegis_scan", "Call aegis_report_outcome and aegis_list_rules.", "aegis_scan: 1 sentences"),
    ("aegis_team_config", "Read config. Return provenance.", "aegis_team_config: 2 sentences"),
], ids=["five-sentences", "no-sibling", "one-sentence", "config-two-sentences"])
def test_the_description_guard_names_the_tool(tools, name, description, error):
    broken = copy.deepcopy(tools)
    broken[name]["description"] = description
    assert _description_errors(broken) == [error]


# ── one definition of the server-owned arguments (R-evidence-53) ────────────

# Names no tool schema has ever declared; a client value for them is dropped all the same.
LEGACY_OWNED = {"host", "session", "source", "platform", "client_host", "client_name", "client_version",
                "_client_platform", "_client_host"}


def test_the_server_owned_keys_are_the_injected_ones_plus_the_legacy_names():
    from aegis_mcp.tools import SERVER_INJECTED

    assert server_module.SERVER_OWNED_KEYS >= SERVER_INJECTED
    assert server_module.SERVER_OWNED_KEYS - SERVER_INJECTED == LEGACY_OWNED
    sent = {"host": "ci", "session": "s", "_session": "s", "_client_name": "x", "workspace": "/", "files": []}
    assert server_module.strip_server_owned(sent) == {"files": []}


def test_the_tools_module_exports_its_dispatch_only():
    import aegis_mcp.tools as tools

    assert tools.__all__ == ["execute_tool", "is_known_tool"]
    assert tools.TOOL_DEFINITIONS is server_module.TOOL_DEFINITIONS  # still importable
