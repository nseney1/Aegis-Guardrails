# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Role gate, stdio transport and the three tools of one configured team mail connection."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import sys
from threading import Event, Thread
from types import SimpleNamespace

import pytest

from aegis_core import team_mailbox as mail
from aegis_core import team_mailbox_records as records
from aegis_core import team_mailbox_store as store_module
from aegis_core import team_profile
from aegis_core import team_roles
from aegis_core.team_mailbox_primitives import MailboxRefusal
import aegis_mcp.mail_connection as mail_connection
import aegis_mcp.mail_server as mail_server
from aegis_mcp import server
from aegis_mcp.mail_connection import MailConnection, main
from aegis_mcp.mail_gate import Gate
from aegis_mcp.mail_schemas import MAIL_TOOLS
from aegis_mcp.mail_server import answer, serve
from tests.helpers_owner_plane import owner_plane

NOW = datetime(2026, 11, 16, 12, 0, tzinfo=timezone.utc)
HOST = "first"
TOOLS = ("mailbox_self", "mailbox_publish", "mailbox_ack_handoff")
IDENTITY = ("from", "role", "endpoint", "host", "session", "binding_generation", "root")
REV = "a" * 40
TREE = "b" * 40
DIGEST = "c" * 64
ENDPOINTS = {
    "alpha/front-door": {},
    "alpha/orchestrator": {},
    "alpha/router": {},
    "alpha/decider": {},
    "alpha/root": {},
    "alpha/lane/implementer": {"kind": "implementer"},
    "alpha/lane/integrator": {"kind": "integrator"},
    "alpha/lane/reviewer": {"kind": "reviewer"},
    "alpha/lane/spare": {"kind": "implementer"},
}
MAIL_ROLES = (
    ("alpha/front-door", "front-door"),
    ("alpha/orchestrator", "orchestrator"),
    ("alpha/router", "router"),
    ("alpha/decider", "decider"),
    ("alpha/lane/implementer", "implementer"),
    ("alpha/lane/integrator", "integrator"),
    ("alpha/lane/reviewer", "reviewer"),
)
PEERS = {
    "alpha/front-door": "alpha/orchestrator",
    "alpha/orchestrator": "alpha/front-door",
    "alpha/router": "alpha/orchestrator",
    "alpha/decider": "alpha/orchestrator",
    "alpha/lane/implementer": "alpha/orchestrator",
    "alpha/lane/integrator": "alpha/orchestrator",
    "alpha/lane/reviewer": "alpha/orchestrator",
}
BINDING_ADVICE = "refresh the connection from the current acknowledged endpoint binding"


def require_store():
    if not store_module.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")


def require_profile():
    if not team_profile.descriptor_supported():
        pytest.skip("anchored profile storage required")


def descriptors():
    if os.name != "posix":
        return None
    return set(os.listdir("/proc/self/fd"))


def owner_tables():
    names = {"initialize", "bind", "publish", "acknowledge_handoff", "draft_handoff", "source_witness"}
    return replace(team_roles.role_tables(), writes={"owner": names})


def manifest():
    return {"schema": "aegis.hierarchy-pilot/v1", "endpoints": ENDPOINTS,
            "counterparts": [], "writer_limit": 2}


def snapshot(root):
    return {str(path.relative_to(root)): path.read_bytes()
            for path in Path(root).rglob("*") if path.is_file()}


def brief_ref(directory):
    path = Path(directory) / "brief.md"
    path.write_bytes(b"lane brief\n")
    return {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def host_table(*names):
    return {name: object() for name in names}


@contextmanager
def owner_box(root, hosts=None):
    box = mail.Mailbox(root, clock=lambda: NOW, roles=owner_tables(), caller_role="owner",
                       hosts=hosts or host_table(HOST, "second", "primary", "third"))
    try:
        yield box
    finally:
        box.close()


def publish_arguments(endpoint, identifier="note", recipient=None):
    return {"message_id": identifier, "to": recipient or PEERS[endpoint], "type": "info",
            "body": "mentions alpha/root on host second"}


def readiness(directory):
    worktree = str(Path(directory) / "worktree")
    return {"worktree": worktree, "branch": "lane", "base_revision": REV,
            "lease_ref": "refs/aegis/lanes/work", "lease_oid": TREE,
            "lease_expires_at": "2099-01-01T00:00:00Z", "owned_paths": ["owned.py"],
            "scan_workspace": worktree, "scan_evidence": "scan", "enforcement_tier": "advisory",
            "hook_evidence": "hook"}


def observation_host():
    def git(path, *args):
        if args[:1] == ("branch",):
            return "lane"
        if args[-1:] == ("HEAD",):
            return REV
        if args[-1:] == ("HEAD^{tree}",):
            return TREE
        return ""

    def source_witness(path, evidence_dir):
        return {"worktree": str(path), "source_revision": REV, "source_tree": TREE,
                "dirty_state_sha256": DIGEST, "dirty_entries": 0}

    return SimpleNamespace(git=git, source_witness=source_witness, git_is_ancestor=lambda *_args: True,
                           observe_readiness=lambda _value: True)


@pytest.fixture
def team(tmp_path, owner_plane):
    require_store()
    root = tmp_path / "mail"
    mail.initialize(root, manifest(), roles=owner_tables(), caller_role="owner")
    with owner_box(root) as box:
        for endpoint in ENDPOINTS:
            if endpoint == "alpha/lane/spare":
                continue
            box.bind({"endpoint": endpoint, "host": HOST, "session": endpoint, "expected_generation": 0})
    workspace = tmp_path / "repo"
    workspace.mkdir()
    return SimpleNamespace(root=root, brief=brief_ref(tmp_path), tmp=tmp_path, workspace=workspace,
                           owner_plane=owner_plane)


@contextmanager
def connection_for(root, endpoint, *, host=HOST, session=None, generation=1, hosts=None):
    require_store()
    gate = Gate(str(root), endpoint, host, session or endpoint, generation, clock=lambda: NOW,
                hosts=hosts or host_table(HOST, "second"))
    try:
        connection = MailConnection(gate)
    except BaseException:
        gate.mailbox.close()
        raise
    try:
        yield connection
    finally:
        connection.close()


def replace_session(root, endpoint, session, brief, host=HOST):
    with owner_box(root) as box:
        draft = box.draft_handoff({"endpoint": endpoint, "host": host, "session": session,
                                    "outgoing_stopped": True, "briefs": [brief]})
        return box.bind({"endpoint": draft["endpoint"], "host": draft["host"], "session": draft["session"],
                         "expected_generation": draft["expected_generation"], "checkpoint": draft["checkpoint"]})


class ChunkWriter:
    def __init__(self, chunk=4, fail=None):
        self.chunk = chunk
        self.fail = fail
        self.parts = []

    def write(self, data):
        if self.fail is not None:
            raise self.fail
        data = data.tobytes() if isinstance(data, memoryview) else bytes(data)
        if not data:
            return 0
        count = min(self.chunk, len(data))
        self.parts.append(data[:count])
        return count

    def value(self):
        return b"".join(self.parts)


def frame(message):
    return (json.dumps(message) + "\n").encode("utf-8")


def parse_lines(raw):
    return [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]


def exchange(connection, messages, writer=None):
    writer = writer or ChunkWriter()
    serve(connection, io.BytesIO(b"".join(messages)), writer)
    return parse_lines(writer.value()), writer


def call_tool(connection, name, arguments, identifier=1):
    found, writer = exchange(connection, [frame({"jsonrpc": "2.0", "id": identifier, "method": "tools/call",
                                                 "params": {"name": name, "arguments": arguments}})])
    assert len(found) == 1
    assert len(writer.parts) > 1
    return found[0]


def tool_body(response):
    assert "error" not in response, response
    return json.loads(response["result"]["content"][0]["text"])


def refused(response):
    assert response["result"].get("isError") is True
    return tool_body(response)


def launch_argv(root, workspace, endpoint, host=HOST, session=None, generation=1):
    return ["--root", str(root), "--workspace", str(workspace), "--endpoint", endpoint, "--host", host,
            "--session", session or endpoint, "--generation", str(generation)]


def write_profile(workspace, document):
    path = Path(workspace).joinpath(*team_profile.REPO_PATH)
    path.parent.mkdir(mode=0o700, parents=True)
    path.write_text(json.dumps(document), encoding="utf-8")


def launch(monkeypatch, argv, *, stdin=b"", raw=True, fail=None):
    writer = ChunkWriter(fail=fail)
    buffer = SimpleNamespace(raw=writer) if raw else writer
    layout = store_module.UserLayout.current()
    fake_sys = SimpleNamespace(
        stdin=io.BytesIO(stdin), stdout=SimpleNamespace(buffer=buffer), stderr=io.StringIO())
    monkeypatch.setattr(team_profile, "UserLayout", SimpleNamespace(current=lambda: layout))
    monkeypatch.setattr(mail_server, "sys", fake_sys)
    code = main(argv)
    return code, writer.value(), fake_sys.stderr.getvalue()


def refusal_line(stderr):
    text = stderr.strip()
    assert text.startswith("aegis-mcp-mail: ")
    return json.loads(text.split(": ", 1)[1])


def profile_hosts():
    return {"version": 1, "preset": "ci-only", "model_settings": {
        "hosts": {"first": {"kind": "codex-cli"}, "second": {"kind": "codex-cli"}}}}


def hold_lock(root, started, release, errors, pause=None):
    try:
        with owner_box(root) as box:
            with box.store.lock(box.root):
                started.set()
                if pause is None:
                    assert release.wait(5)
                else:
                    release.wait(pause)
    except BaseException as error:
        errors.append(error)
        started.set()


def test_wait_for_lock_is_public():
    assert callable(records.wait_for_lock)
    assert not hasattr(records, "_wait_for_lock")


def test_store_probe_refuses_before_any_descriptor(tmp_path, monkeypatch):
    monkeypatch.setattr(store_module, "descriptor_supported", lambda: False)
    before = descriptors()
    with pytest.raises(MailboxRefusal) as caught:
        Gate(str(tmp_path / "mail"), "alpha/front-door", HOST, "alpha/front-door", 1,
             clock=lambda: NOW, hosts=host_table(HOST))
    assert caught.value.reason == "unsupported_platform"
    assert not (tmp_path / "mail").exists()
    if before is not None:
        assert descriptors() == before


def test_profile_probe_refuses_without_opening_a_mailbox(tmp_path, monkeypatch, owner_plane):
    monkeypatch.setattr(team_profile, "descriptor_supported", lambda: False)
    workspace = tmp_path / "repo"
    workspace.mkdir()
    root = tmp_path / "mail"
    code, _out, err = launch(monkeypatch, launch_argv(root, workspace, "alpha/front-door"))
    assert code == 1 and refusal_line(err)["reason"] == "invalid_profile"
    assert not root.exists()


def test_tool_definitions_match_the_scoped_adapter():
    saved = sys.path[:]
    try:
        import tools.hierarchy_mailbox_mcp as adapter
        previous = {item["name"]: item for item in adapter.definitions(inbox_pager=True)}
    finally:
        sys.path[:] = saved
    current = {name: {"name": name, "description": spec[1], "annotations": {"readOnlyHint": spec[0]},
                      "inputSchema": {"type": "object", "properties": spec[2], "required": spec[3],
                                      "additionalProperties": False}}
               for name, spec in MAIL_TOOLS.items()}
    for name in TOOLS:
        assert current[name] == previous[name]


def test_ordinary_server_lists_none_of_the_mail_tools():
    server._start(environ={})
    started = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert started["result"]["serverInfo"]["name"] == "aegis-mcp"
    listed = server.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    names = {item["name"] for item in listed["result"]["tools"]}
    assert names.isdisjoint(TOOLS)


@pytest.mark.parametrize("endpoint,role", MAIL_ROLES)
def test_each_mail_role_offers_only_its_three_tools(team, endpoint, role):
    with connection_for(team.root, endpoint) as connection:
        assert sorted(connection.tools) == sorted(TOOLS)
        assert set(connection.mailbox.roles.writes) == {role}
        assert "publish" in connection.mailbox.roles.writes[role]
        body = tool_body(call_tool(connection, "mailbox_self", {}))
    assert body["role"] == role and body["endpoint"] == endpoint and body["host"] == HOST
    assert body["session"] == endpoint and body["generation"] == 1 and body["ready"] is True
    assert body["current"] is True and body["identity"] == "configured" and body["authenticated"] is False
    assert body["tools"] == sorted(TOOLS)


@pytest.mark.parametrize("endpoint,reason", [
    ("alpha/root", "unauthorized"),
    ("alpha/lane/absent", "scope"),
    ("alpha/lane/spare", "binding"),
])
def test_start_refuses_root_unknown_and_unbound_endpoints(team, endpoint, reason):
    with pytest.raises(MailboxRefusal) as caught:
        with connection_for(team.root, endpoint):
            pass
    assert caught.value.reason == reason


@pytest.mark.parametrize("overrides", [
    {"host": "second"}, {"session": "other-session"}, {"generation": 4},
])
def test_a_mismatched_launch_binding_is_refused(team, overrides):
    with pytest.raises(MailboxRefusal) as caught:
        with connection_for(team.root, "alpha/lane/implementer", **overrides):
            pass
    assert caught.value.reason == "binding"
    assert caught.value.next_action == BINDING_ADVICE


@pytest.mark.parametrize("name", TOOLS)
def test_identity_arguments_are_refused_and_write_nothing(team, name):
    arguments = {} if name == "mailbox_self" else publish_arguments("alpha/lane/implementer")
    if name == "mailbox_ack_handoff":
        arguments = {"checkpoint_sha256": DIGEST}
    before = snapshot(team.root)
    with connection_for(team.root, "alpha/lane/implementer") as connection:
        for key in IDENTITY:
            body = refused(call_tool(connection, name, {**arguments, key: "alpha/root"}))
            assert body["reason"] == "invalid_record"
    assert snapshot(team.root) == before


@pytest.mark.parametrize("endpoint,role", MAIL_ROLES)
def test_publish_stores_the_launch_sender(team, endpoint, role):
    with connection_for(team.root, endpoint) as connection:
        receipt = tool_body(call_tool(connection, "mailbox_publish", publish_arguments(endpoint, "note")))
    assert receipt["id"] == "note" and isinstance(receipt["size"], int) and receipt["size"] > 0
    with owner_box(team.root) as box:
        message = box.messages()["note"]["message"]
    assert message["from"] == endpoint and message["from"].endswith(role)
    assert message["host"] == HOST and message["session"] == endpoint and message["binding_generation"] == 1
    assert message["body"] == "mentions alpha/root on host second"


def test_current_recipient_outside_the_routes_is_scope(team):
    before = snapshot(team.root)
    with connection_for(team.root, "alpha/front-door") as connection:
        body = refused(call_tool(connection, "mailbox_publish",
                                 publish_arguments("alpha/front-door", "side", "alpha/lane/implementer")))
    assert body["reason"] == "scope"
    assert snapshot(team.root) == before


def test_replaced_session_self_is_binding(team):
    with connection_for(team.root, "alpha/lane/implementer") as connection:
        replace_session(team.root, "alpha/lane/implementer", "alpha/lane/implementer-next", team.brief)
        body = refused(call_tool(connection, "mailbox_self", {}))
    assert body["reason"] == "binding" and body["next_action"] == BINDING_ADVICE


def test_replaced_session_publish_is_binding_for_new_existing_and_foreign_ids(team):
    endpoint = "alpha/lane/implementer"
    with connection_for(team.root, endpoint) as connection:
        tool_body(call_tool(connection, "mailbox_publish", publish_arguments(endpoint, "kept")))
        replace_session(team.root, endpoint, endpoint + "-next", team.brief)
        before = snapshot(team.root)
        for identifier, recipient in (("fresh", None), ("kept", None), ("side", "alpha/front-door")):
            body = refused(call_tool(connection, "mailbox_publish",
                                     publish_arguments(endpoint, identifier, recipient)))
            assert body["reason"] == "binding" and body["next_action"] == BINDING_ADVICE
    assert snapshot(team.root) == before


def test_replaced_session_acknowledge_is_binding(team):
    endpoint = "alpha/lane/implementer"
    with connection_for(team.root, endpoint) as connection:
        binding = replace_session(team.root, endpoint, endpoint + "-next", team.brief)
        before = snapshot(team.root)
        body = refused(call_tool(connection, "mailbox_ack_handoff",
                                 {"checkpoint_sha256": binding["checkpoint_sha256"]}))
    assert body["reason"] == "binding" and body["next_action"] == BINDING_ADVICE
    assert snapshot(team.root) == before


def test_successor_reads_before_acknowledgment_and_publishes_after(team):
    endpoint = "alpha/lane/implementer"
    binding = replace_session(team.root, endpoint, endpoint + "-next", team.brief)
    with connection_for(team.root, endpoint, session=binding["session"],
                        generation=binding["generation"]) as connection:
        body = tool_body(call_tool(connection, "mailbox_self", {}))
        assert body["ready"] is False and body["current"] is True and body["generation"] == 2
        before = snapshot(team.root)
        refused_publish = refused(call_tool(connection, "mailbox_publish", publish_arguments(endpoint, "early")))
        assert refused_publish["reason"] == "binding"
        assert snapshot(team.root) == before
        acknowledged = tool_body(call_tool(connection, "mailbox_ack_handoff",
                                           {"checkpoint_sha256": binding["checkpoint_sha256"]}))
        assert acknowledged["ready"] is True
        receipt = tool_body(call_tool(connection, "mailbox_publish", publish_arguments(endpoint, "after")))
    assert receipt["id"] == "after"


def test_changed_manifest_refuses_until_the_bytes_return(team):
    path = team.root / "manifest.json"
    original = path.read_bytes()
    mutated = original.replace(b'"writer_limit":2', b'"writer_limit":3', 1)
    assert mutated != original
    with connection_for(team.root, "alpha/front-door") as connection:
        tool_body(call_tool(connection, "mailbox_self", {}))
        path.write_bytes(mutated)
        before = snapshot(team.root)
        body = refused(call_tool(connection, "mailbox_self", {}))
        assert body["reason"] == "binding"
        assert snapshot(team.root) == before
        path.write_bytes(original)
        assert tool_body(call_tool(connection, "mailbox_self", {}))["current"] is True
        path.write_bytes(mutated)
        assert refused(call_tool(connection, "mailbox_publish",
                                 publish_arguments("alpha/front-door", "later")))["reason"] == "binding"
        with connection_for(team.root, "alpha/front-door") as renewed:
            assert tool_body(call_tool(renewed, "mailbox_self", {}))["current"] is True
        assert refused(call_tool(connection, "mailbox_self", {}))["reason"] == "binding"


def test_publish_retries_while_another_writer_holds_the_lock(team, monkeypatch):
    monkeypatch.setattr(records, "LOCK_WAIT_SECONDS", 1.0)
    started, release, errors = Event(), Event(), []
    thread = Thread(target=hold_lock, args=(team.root, started, release, errors, 0.05))
    thread.start()
    assert started.wait(5)
    try:
        with connection_for(team.root, "alpha/front-door") as connection:
            receipt = tool_body(call_tool(connection, "mailbox_publish",
                                          publish_arguments("alpha/front-door", "waited")))
    finally:
        release.set()
        thread.join(5)
    assert receipt["id"] == "waited" and not errors and not thread.is_alive()


def test_publish_returns_busy_when_the_lock_wait_expires(team, monkeypatch):
    monkeypatch.setattr(records, "LOCK_WAIT_SECONDS", 0.15)
    started, release, errors = Event(), Event(), []
    thread = Thread(target=hold_lock, args=(team.root, started, release, errors))
    thread.start()
    assert started.wait(5)
    try:
        before = snapshot(team.root)
        with connection_for(team.root, "alpha/front-door") as connection:
            body = refused(call_tool(connection, "mailbox_publish",
                                     publish_arguments("alpha/front-door", "blocked")))
        assert body["reason"] == "busy"
        assert snapshot(team.root) == before
    finally:
        release.set()
        thread.join(5)
    assert not errors and not thread.is_alive()


def test_a_missing_size_is_reported_once(team, monkeypatch):
    def broken(_path):
        raise OSError(2)

    monkeypatch.setattr(mail_connection, "os", SimpleNamespace(stat=broken))
    with connection_for(team.root, "alpha/front-door") as connection:
        receipt = tool_body(call_tool(connection, "mailbox_publish",
                                      publish_arguments("alpha/front-door", "unsized")))
    assert receipt["size"] is None
    assert receipt["note"] == "message published; size metadata unavailable; do not retry publication"
    with owner_box(team.root) as box:
        assert list(box.messages()) == ["unsized"]


def test_writer_acceptance_with_readiness_starts_nothing_and_stores_nothing(team):
    endpoint = "alpha/lane/implementer"
    with owner_box(team.root) as box:
        box.publish({"message_id": "dispatch", "from": "alpha/orchestrator", "to": endpoint,
                     "host": HOST, "session": "alpha/orchestrator", "binding_generation": 1,
                     "type": "dispatch", "body": "dispatch", "brief": team.brief})
    before = snapshot(team.root)
    with connection_for(team.root, endpoint) as connection:
        for value in connection.mailbox.hosts.values():
            assert type(value) is object
        body = refused(call_tool(connection, "mailbox_publish", {
            "message_id": "accepted", "to": "alpha/orchestrator", "type": "ack", "body": "accept",
            "in_reply_to": "dispatch", "acknowledgment": "accepted", "readiness": readiness(team.tmp)}))
    assert body["reason"] == "host_unavailable"
    assert snapshot(team.root) == before


def test_reviewer_acceptance_is_stored(team):
    endpoint = "alpha/lane/reviewer"
    with owner_box(team.root) as box:
        box.publish({"message_id": "dispatch", "from": "alpha/orchestrator", "to": endpoint,
                     "host": HOST, "session": "alpha/orchestrator", "binding_generation": 1,
                     "type": "dispatch", "body": "dispatch", "brief": team.brief})
    with connection_for(team.root, endpoint) as connection:
        receipt = tool_body(call_tool(connection, "mailbox_publish", {
            "message_id": "accepted", "to": "alpha/orchestrator", "type": "ack", "body": "accept",
            "in_reply_to": "dispatch", "acknowledgment": "accepted"}))
    assert receipt["id"] == "accepted"
    with owner_box(team.root) as box:
        message = box.messages()["accepted"]["message"]
    assert message["from"] == endpoint and message["acknowledgment"] == "accepted"
    assert "readiness" not in message


def test_successor_ack_of_an_accepted_writer_dispatch_is_host_unavailable(team):
    endpoint = "alpha/lane/implementer"
    hosts = host_table(HOST)
    hosts[HOST] = observation_host()
    with owner_box(team.root, hosts) as box:
        box.publish({"message_id": "dispatch", "from": "alpha/orchestrator", "to": endpoint,
                     "host": HOST, "session": "alpha/orchestrator", "binding_generation": 1,
                     "type": "dispatch", "body": "dispatch", "brief": team.brief})
        box.publish({"message_id": "accepted", "from": endpoint, "to": "alpha/orchestrator",
                     "host": HOST, "session": endpoint, "binding_generation": 1, "type": "ack",
                     "body": "accept", "in_reply_to": "dispatch", "acknowledgment": "accepted",
                     "readiness": readiness(team.tmp)})
        draft = box.draft_handoff({"endpoint": endpoint, "host": HOST, "session": endpoint + "-next",
                                    "outgoing_stopped": True, "briefs": [team.brief]})
        binding = box.bind({"endpoint": draft["endpoint"], "host": draft["host"], "session": draft["session"],
                            "expected_generation": draft["expected_generation"],
                            "checkpoint": draft["checkpoint"]})
    before = snapshot(team.root)
    with connection_for(team.root, endpoint, session=binding["session"],
                        generation=binding["generation"]) as connection:
        body = refused(call_tool(connection, "mailbox_ack_handoff",
                                 {"checkpoint_sha256": binding["checkpoint_sha256"]}))
    assert body["reason"] == "host_unavailable"
    assert snapshot(team.root) == before


def test_protocol_constants_ignore_a_replaced_binding(team):
    with connection_for(team.root, "alpha/front-door") as connection:
        replace_session(team.root, "alpha/front-door", "alpha/front-door-next", team.brief)
        found, _writer = exchange(connection, [
            frame({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}),
            frame({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
            frame({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
        ])
    assert [item["id"] for item in found] == [1, 2, 3]
    assert found[0]["result"]["serverInfo"]["name"] == "aegis-mcp-team"
    assert found[0]["result"]["instructions"] == MailConnection.instructions
    assert found[1]["result"] == {}
    assert {item["name"] for item in found[2]["result"]["tools"]} == set(TOOLS)
    direct = answer(connection, {"jsonrpc": "2.0", "method": "tools/call",
                                 "params": {"name": "mailbox_publish", "arguments": {}}})
    assert direct is None


def test_frames_recover_and_a_notification_writes_nothing(team):
    desk = SimpleNamespace(instructions="desk", tools={}, begin=lambda: None, delivered=lambda: None)
    oversized = b"x" * 262145 + b"\n"
    found, _writer = exchange(desk, [
        oversized,
        b"{]\n",
        b'{"jsonrpc":"2.0","id":1,"method":"ping","id":2}\n',
        b'{"jsonrpc":"2.0","id":true,"method":"ping"}\n',
        frame({"jsonrpc": "2.0", "id": 9, "method": "no-such-method"}),
        frame({"jsonrpc": "2.0", "id": 8, "method": "ping"}),
    ])
    assert [item["error"]["code"] for item in found[:5]] == [-32700, -32700, -32700, -32600, -32601]
    assert all(item["id"] is None for item in found[:4])
    assert found[4]["id"] == 9 and found[5]["result"] == {} and found[5]["id"] == 8
    endpoint = "alpha/front-door"
    before = snapshot(team.root)
    with connection_for(team.root, endpoint) as connection:
        found, _writer = exchange(connection, [
            frame({"jsonrpc": "2.0", "method": "tools/call", "params": {
                "name": "mailbox_publish", "arguments": publish_arguments(endpoint, "quiet")}}),
            frame({"jsonrpc": "2.0", "id": "other", "method": "tools/call",
                   "params": {"name": "mailbox_inbox", "arguments": {}}}),
            frame({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                   "params": {"name": "not-a-tool", "arguments": {}}}),
            frame({"jsonrpc": "2.0", "id": 5, "method": "ping"}),
        ])
    assert found[0]["id"] == "other" and found[0]["error"] == {"code": -32602, "message": "Unknown tool."}
    assert found[1]["id"] == 4 and found[1]["error"]["code"] == -32602
    assert found[2]["id"] == 5 and found[2]["result"] == {}
    assert snapshot(team.root) == before


def test_an_unexpected_error_hides_its_text_and_the_next_call_works(team, capsys):
    def explode(_arguments, _render):
        raise KeyError("secret detail")

    with connection_for(team.root, "alpha/front-door") as connection:
        spec, _handler = connection.tools["mailbox_self"]
        connection.tools["mailbox_self"] = (spec, explode)
        found, _writer = exchange(connection, [
            frame({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "mailbox_self", "arguments": {}}}),
            frame({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
        ])
    assert found[0]["error"] == {"code": -32603, "message": "Internal error"}
    assert "secret" not in json.dumps(found[0]) and "KeyError" not in json.dumps(found[0])
    assert found[1]["result"] == {}
    captured = capsys.readouterr().err
    assert "internal error in mailbox_self: KeyError" in captured
    assert "secret detail" not in captured


def test_closed_stdout_exits_zero_and_releases_descriptors(team, monkeypatch):
    require_profile()
    write_profile(team.workspace, profile_hosts())
    before = descriptors()
    code, _out, err = launch(
        monkeypatch, launch_argv(team.root, team.workspace, "alpha/front-door"),
        stdin=frame({"jsonrpc": "2.0", "id": 1, "method": "ping"}), fail=BrokenPipeError)
    assert code == 0 and err == ""
    if before is not None:
        assert descriptors() == before


def test_stdout_without_raw_still_answers(team, monkeypatch):
    require_profile()
    write_profile(team.workspace, profile_hosts())
    code, out, err = launch(
        monkeypatch, launch_argv(team.root, team.workspace, "alpha/front-door"),
        stdin=frame({"jsonrpc": "2.0", "id": 1, "method": "ping"}), raw=False)
    assert code == 0 and err == ""
    assert parse_lines(out) == [{"jsonrpc": "2.0", "id": 1, "result": {}}]


def test_main_with_profile_hosts_uses_plain_placeholders(team, monkeypatch):
    require_profile()
    write_profile(team.workspace, profile_hosts())
    seen = []
    original = MailConnection

    class Recording(original):
        def __init__(self, gate):
            seen.append(gate.mailbox.hosts)
            super().__init__(gate)

    monkeypatch.setattr(mail_connection, "MailConnection", Recording)
    code, out, err = launch(
        monkeypatch, launch_argv(team.root, team.workspace, "alpha/lane/implementer"),
        stdin=frame({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
    assert code == 0 and err == "" and parse_lines(out)[0]["result"] == {}
    assert list(seen[0]) == ["first", "second"]
    assert all(type(value) is object for value in seen[0].values())


def test_main_refuses_a_binding_host_the_profile_does_not_name(team, monkeypatch):
    require_profile()
    write_profile(team.workspace, profile_hosts())
    with owner_box(team.root) as box:
        box.bind({"endpoint": "alpha/lane/spare", "host": "third", "session": "alpha/lane/spare",
                  "expected_generation": 0})
    code, out, err = launch(monkeypatch, launch_argv(team.root, team.workspace, "alpha/lane/spare",
                                                     host="third"))
    assert code == 1 and out == b"" and refusal_line(err)["reason"] == "unknown_host"


def test_main_refuses_a_profile_that_names_no_host(team, monkeypatch):
    require_profile()
    write_profile(team.workspace, {"version": 1, "preset": "ci-only"})
    code, out, err = launch(monkeypatch, launch_argv(team.root, team.workspace, "alpha/front-door"))
    assert code == 1 and out == b"" and refusal_line(err)["reason"] == "unknown_host"


@pytest.mark.parametrize("host", ["second", "third"])
def test_main_refuses_a_host_that_differs_from_the_binding(team, monkeypatch, host):
    require_profile()
    write_profile(team.workspace, profile_hosts())
    code, out, err = launch(monkeypatch, launch_argv(team.root, team.workspace, "alpha/front-door", host=host))
    assert code == 1 and out == b"" and refusal_line(err)["reason"] == "binding"


def test_main_uses_the_built_in_profile_when_the_repository_has_none(tmp_path, monkeypatch, owner_plane):
    require_store()
    require_profile()
    root = tmp_path / "mail"
    mail.initialize(root, manifest(), roles=owner_tables(), caller_role="owner")
    with owner_box(root, host_table("primary")) as box:
        box.bind({"endpoint": "alpha/front-door", "host": "primary", "session": "alpha/front-door",
                  "expected_generation": 0})
    workspace = tmp_path / "repo"
    workspace.mkdir()
    code, out, err = launch(monkeypatch, launch_argv(root, workspace, "alpha/front-door", host="primary"),
                            stdin=frame({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
    assert code == 0 and err == "" and parse_lines(out)[0]["result"] == {}


@pytest.mark.parametrize("workspace_kind", ["missing", "file"])
def test_a_workspace_that_is_not_a_folder_is_usage(tmp_path, workspace_kind, capsys):
    workspace = tmp_path / "workspace"
    if workspace_kind == "file":
        workspace.write_text("profile", encoding="utf-8")
    with pytest.raises(SystemExit) as caught:
        main(launch_argv(tmp_path / "mail", workspace, "alpha/front-door"))
    assert caught.value.code == 2
    assert "--workspace" in capsys.readouterr().err


def test_a_role_option_is_usage_and_starts_no_server(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(mail_connection, "Gate", lambda *_args, **_kwargs: pytest.fail("server started"))
    argv = launch_argv(tmp_path / "mail", tmp_path, "alpha/root") + ["--role", "root"]
    with pytest.raises(SystemExit) as caught:
        main(argv)
    assert caught.value.code == 2
    assert "--role" in capsys.readouterr().err


def test_bad_checkpoint_and_missing_fields_write_nothing(team):
    before = snapshot(team.root)
    with connection_for(team.root, "alpha/front-door") as connection:
        assert refused(call_tool(connection, "mailbox_publish", {"message_id": "x"}))["reason"] == "invalid_record"
        assert refused(call_tool(connection, "mailbox_ack_handoff",
                                 {"checkpoint_sha256": "zz"}))["reason"] == "invalid_record"
        assert refused(call_tool(connection, "mailbox_ack_handoff",
                                 {"checkpoint_sha256": "ab" * 32}))["reason"] == "invalid_record"
    assert snapshot(team.root) == before
