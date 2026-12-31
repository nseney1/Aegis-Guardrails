# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Role gate, stdio transport, inbox, receipts and record tools of one team mail connection."""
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
import time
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
TOOLS = ("mailbox_inbox", "mailbox_self", "mailbox_publish", "mailbox_ack_handoff")
RECORD_TOOLS = ("mailbox_publish_record", "mailbox_read_record", "mailbox_digest")
SHORT_BINDING = {"endpoint", "host", "session", "generation", "checkpoint_sha256", "ready"}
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
def owner_box(root, hosts=None, delivery_roots=()):
    box = mail.Mailbox(root, clock=lambda: NOW, roles=owner_tables(), caller_role="owner",
                       hosts=hosts or host_table(HOST, "second", "primary", "third"),
                       delivery_roots=delivery_roots)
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
def connection_for(root, endpoint, *, host=HOST, session=None, generation=1, hosts=None,
                   delivery_dir=None, record_tools=False, brief_dedupe_bytes=60000):
    require_store()
    gate = Gate(str(root), endpoint, host, session or endpoint, generation, clock=lambda: NOW,
                hosts=hosts or host_table(HOST, "second"),
                delivery_dir=None if delivery_dir is None else str(delivery_dir))
    try:
        connection = MailConnection(gate, delivery_dir=None if delivery_dir is None else str(delivery_dir),
                                    records=record_tools, brief_dedupe_bytes=brief_dedupe_bytes)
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
    for name in ("mailbox_self", "mailbox_publish", "mailbox_ack_handoff"):
        assert current[name] == previous[name]
    inbox = current["mailbox_inbox"]["inputSchema"]["properties"]
    assert set(inbox) == {"include_briefs", "limit", "after_message_id", "binding_only", "order", "since", "briefs"}
    assert inbox["order"]["enum"] == ["oldest", "newest"]
    assert inbox["since"]["enum"] == ["current_generation"]
    assert inbox["briefs"]["enum"] == ["full"]
    assert "60000" not in current["mailbox_inbox"]["description"]


def test_ordinary_server_lists_none_of_the_mail_tools():
    server._start(environ={})
    started = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert started["result"]["serverInfo"]["name"] == "aegis-mcp"
    listed = server.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    names = {item["name"] for item in listed["result"]["tools"]}
    assert names.isdisjoint(TOOLS + RECORD_TOOLS)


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
    arguments = {} if name in ("mailbox_self", "mailbox_inbox") else publish_arguments("alpha/lane/implementer")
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
                   "params": {"name": "mailbox_digest", "arguments": {}}}),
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
        def __init__(self, gate, **kwargs):
            seen.append(gate.mailbox.hosts)
            super().__init__(gate, **kwargs)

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


def page_ids(page):
    return [row["message"]["message_id"] for row in page["messages"]]


def publish_many(root, sender, identifiers, recipient=None):
    with connection_for(root, sender) as connection:
        for identifier in identifiers:
            tool_body(call_tool(connection, "mailbox_publish",
                                publish_arguments(sender, identifier, recipient)))


def stored_ids(root):
    with owner_box(root) as box:
        return sorted(box.messages())


def delivery_states(root, folder, endpoint):
    with owner_box(root, delivery_roots=(folder,)) as box:
        rows, _summary = box.endpoint_delivery(str(folder), endpoint, box.messages())
    return {identifier: row["state"] for identifier, row in rows.items()}


def record_arguments(identifier, recipient):
    content = json.dumps({"fields": {}, "body": "evidence", "refs": {}})
    return {"message_id": identifier, "to": recipient, "type": "info", "kind": "text", "content": content}


def hold_account(root, started, release, errors, pause=None):
    try:
        with owner_box(root) as box:
            with box.store.evidence_transaction():
                started.set()
                if pause is None:
                    assert release.wait(5)
                else:
                    release.wait(pause)
    except BaseException as error:
        errors.append(error)
        started.set()


class ReplaceOnWrite(ChunkWriter):
    def __init__(self, replace):
        super().__init__()
        self._replace = replace
        self._armed = True

    def write(self, data):
        if self._armed:
            self._armed = False
            self._replace()
        return super().write(data)


def test_inbox_pages_follow_order_cursor_and_short_binding(team):
    sender, reader = "alpha/orchestrator", "alpha/front-door"
    publish_many(team.root, sender, ["a0", "a1", "a2", "a3"])
    before = snapshot(team.root)
    with connection_for(team.root, "alpha/decider") as connection:
        empty = tool_body(call_tool(connection, "mailbox_inbox", {}))
        assert empty["messages"] == [] and empty["remaining"] == 0 and empty["next_after"] is None
    with connection_for(team.root, reader) as connection:
        oldest = tool_body(call_tool(connection, "mailbox_inbox", {"limit": 2}))
        assert page_ids(oldest) == ["a0", "a1"] and oldest["remaining"] == 2
        assert oldest["next_after"] == "a1" and "created_at" in oldest["binding"]
        assert oldest["checkpoint_briefs"] == []
        follow = tool_body(call_tool(connection, "mailbox_inbox",
                                     {"limit": 2, "after_message_id": oldest["next_after"]}))
        assert page_ids(follow) == ["a2", "a3"] and follow["remaining"] == 0 and follow["next_after"] is None
        assert set(follow["binding"]) == SHORT_BINDING
        newest = tool_body(call_tool(connection, "mailbox_inbox", {"limit": 2, "order": "newest"}))
        assert page_ids(newest) == ["a3", "a2"] and newest["remaining"] == 2 and newest["order"] == "newest"
        since = tool_body(call_tool(connection, "mailbox_inbox", {"since": "current_generation", "limit": 4}))
        assert page_ids(since) == ["a0", "a1", "a2", "a3"] and since["since"] == "current_generation"
        assert since["excluded"] == 0
    assert snapshot(team.root) == before


def test_a_delivered_page_is_read_and_a_broken_pipe_is_not(team):
    sender, reader = "alpha/orchestrator", "alpha/front-door"
    publish_many(team.root, sender, ["a0", "a1", "a2", "b0"])
    delivery = team.tmp / "delivery"
    delivery.mkdir()
    with connection_for(team.root, reader, delivery_dir=delivery) as connection:
        first = tool_body(call_tool(connection, "mailbox_inbox", {"limit": 2}))
        assert page_ids(first) == ["a0", "a1"]
    assert delivery_states(team.root, delivery, reader) == {
        "a0": "read", "a1": "read", "a2": "published", "b0": "published"}
    with connection_for(team.root, reader, delivery_dir=delivery) as connection:
        request = frame({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                         "params": {"name": "mailbox_inbox", "arguments": {"limit": 2, "after_message_id": "a1"}}})
        with pytest.raises(BrokenPipeError):
            exchange(connection, [request], ChunkWriter(fail=BrokenPipeError()))
        again = tool_body(call_tool(connection, "mailbox_inbox", {"limit": 2, "after_message_id": "a1"}))
        assert page_ids(again) == ["a2", "b0"]
    publish_many(team.root, sender, ["c0"])
    with connection_for(team.root, reader, delivery_dir=delivery) as connection:
        dropped = frame({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                         "params": {"name": "mailbox_inbox", "arguments": {
                             "limit": 1, "after_message_id": "b0"}}})
        with pytest.raises(BrokenPipeError):
            exchange(connection, [dropped], ChunkWriter(fail=BrokenPipeError()))
        ping, _writer = exchange(connection, [frame({"jsonrpc": "2.0", "id": 5, "method": "ping"})])
        assert ping[0]["result"] == {}
        assert delivery_states(team.root, delivery, reader)["c0"] == "published"
    with connection_for(team.root, reader, delivery_dir=delivery) as renewed:
        page = tool_body(call_tool(renewed, "mailbox_inbox", {"limit": 1, "after_message_id": "b0"}))
    assert page_ids(page) == ["c0"]


def test_a_replaced_session_names_the_refused_receipt_on_stderr(team, capsys):
    sender, reader = "alpha/orchestrator", "alpha/front-door"
    publish_many(team.root, sender, ["d0"])
    delivery = team.tmp / "reads"
    delivery.mkdir()
    with connection_for(team.root, reader, delivery_dir=delivery) as connection:
        def replace():
            replace_session(team.root, reader, reader + "-next", team.brief)

        found, _writer = exchange(connection, [frame({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "mailbox_inbox", "arguments": {"limit": 1}}})], ReplaceOnWrite(replace))
    assert page_ids(tool_body(found[0])) == ["d0"]
    err = capsys.readouterr().err
    assert "read receipt not recorded:" in err and "binding" in err
    assert delivery_states(team.root, delivery, reader)["d0"] == "published"


def test_a_retained_lock_warning_is_printed_on_stderr(team, monkeypatch, capsys):
    sender, reader = "alpha/orchestrator", "alpha/front-door"
    publish_many(team.root, sender, ["e0"])
    delivery = team.tmp / "locks"
    delivery.mkdir()
    warning = {"status": "warning", "reason": "lock_release", "code": 0, "lock_path": "retained.lock",
               "next_action": "Inspect the lock before another write."}

    def warnings(self):
        return [warning]

    monkeypatch.setattr(store_module.Store, "drain_warnings", warnings)
    with connection_for(team.root, reader, delivery_dir=delivery) as connection:
        assert page_ids(tool_body(call_tool(connection, "mailbox_inbox", {"limit": 1}))) == ["e0"]
    assert "retained lock: " + json.dumps([warning], sort_keys=True) in capsys.readouterr().err
    assert delivery_states(team.root, delivery, reader)["e0"] == "read"


def test_brief_dedupe_limit_is_a_setting(team):
    reader = "alpha/lane/implementer"
    binding = replace_session(team.root, reader, reader + "-next", team.brief)
    with connection_for(team.root, reader, session=binding["session"], generation=binding["generation"]) as connection:
        found, writer = exchange(connection, [frame({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "mailbox_inbox", "arguments": {"include_briefs": True}}})])
        size = len(writer.value())
        first = tool_body(found[0])
        assert first["checkpoint_briefs"][0]["text"] == "lane brief\n"
        second = tool_body(call_tool(connection, "mailbox_inbox", {"include_briefs": True}))
        assert second["checkpoint_briefs"][0]["ok"] is True and "text" not in second["checkpoint_briefs"][0]
        forced = tool_body(call_tool(connection, "mailbox_inbox", {"briefs": "full"}))
        assert forced["checkpoint_briefs"][0]["text"] == "lane brief\n"
    assert size > 1
    with connection_for(team.root, reader, session=binding["session"], generation=binding["generation"],
                        brief_dedupe_bytes=size) as connection:
        tool_body(call_tool(connection, "mailbox_inbox", {"include_briefs": True}))
        at_limit = tool_body(call_tool(connection, "mailbox_inbox", {"include_briefs": True}))
        assert "text" not in at_limit["checkpoint_briefs"][0]
    with connection_for(team.root, reader, session=binding["session"], generation=binding["generation"],
                        brief_dedupe_bytes=size - 1) as connection:
        tool_body(call_tool(connection, "mailbox_inbox", {"include_briefs": True}))
        above = tool_body(call_tool(connection, "mailbox_inbox", {"include_briefs": True}))
        assert above["checkpoint_briefs"][0]["text"] == "lane brief\n"
    with connection_for(team.root, reader, session=binding["session"], generation=binding["generation"],
                        brief_dedupe_bytes=1) as connection:
        tool_body(call_tool(connection, "mailbox_inbox", {"include_briefs": True}))
        changed = tool_body(call_tool(connection, "mailbox_inbox", {"include_briefs": True}))
        assert changed["checkpoint_briefs"][0]["text"] == "lane brief\n"


def test_checkpoint_brief_status_keeps_the_page(team):
    reader = "alpha/lane/reviewer"
    binding = replace_session(team.root, reader, reader + "-next", team.brief)
    path = Path(team.brief["path"])
    with connection_for(team.root, reader, session=binding["session"], generation=binding["generation"]) as connection:
        first = tool_body(call_tool(connection, "mailbox_inbox", {"include_briefs": True}))
        assert first["checkpoint_briefs"][0]["text"] == "lane brief\n"
        path.write_bytes(b"changed brief\n")
        changed = tool_body(call_tool(connection, "mailbox_inbox", {"include_briefs": True}))
        assert changed["checkpoint_briefs"][0]["ok"] is False
        assert changed["checkpoint_briefs"][0]["reason"] == "brief_changed"
        assert "messages" in changed
        path.unlink()
        missing = tool_body(call_tool(connection, "mailbox_inbox", {"include_briefs": True}))
        assert missing["checkpoint_briefs"][0]["ok"] is False
        assert missing["checkpoint_briefs"][0]["reason"] == "brief_unavailable"
        assert missing["endpoint"] == reader


def test_binding_only_and_unknown_cursor_are_closed(team):
    reader = "alpha/front-door"
    publish_many(team.root, "alpha/orchestrator", ["a0"])
    before = snapshot(team.root)
    with connection_for(team.root, reader) as connection:
        view = tool_body(call_tool(connection, "mailbox_inbox", {"binding_only": True}))
        assert view["endpoint"] == reader and view["messages_total"] == 1
        assert view["binding"]["generation"] == 1
        for extra in ({"binding_only": True, "limit": 1}, {"binding_only": False},
                      {"binding_only": 1},
                      {"after_message_id": "missing"}, {"order": "sideways"},
                      {"since": "all"}, {"briefs": "partial"}):
            assert refused(call_tool(connection, "mailbox_inbox", extra))["reason"] == "invalid_record"
    assert snapshot(team.root) == before


def test_record_tools_are_absent_until_requested(team):
    saved = sys.path[:]
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
        import tools.hierarchy_mailbox_mcp as adapter
        previous = {item["name"]: item for item in adapter.definitions(records=True, inbox_pager=True)}
    finally:
        sys.path[:] = saved
    with connection_for(team.root, "alpha/front-door") as connection:
        for name in RECORD_TOOLS:
            found, _writer = exchange(connection, [frame({
                "jsonrpc": "2.0", "id": name, "method": "tools/call",
                "params": {"name": name, "arguments": {}}})])
            assert found[0]["error"] == {"code": -32602, "message": "Unknown tool."}
    with connection_for(team.root, "alpha/front-door", record_tools=True) as connection:
        found, _writer = exchange(connection, [frame({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})])
        current = {item["name"]: item for item in found[0]["result"]["tools"]}
        for name in RECORD_TOOLS:
            assert current[name] == previous[name]


def test_record_publish_read_and_digest_receipts(team):
    delivery = team.tmp / "record-delivery"
    delivery.mkdir()
    with connection_for(team.root, "alpha/front-door", record_tools=True) as sender:
        sent = tool_body(call_tool(sender, "mailbox_publish_record",
                                   record_arguments("noted", "alpha/orchestrator")))
    assert sent["message_id"] == "noted" and isinstance(sent["id"], str) and len(sent["id"]) == 64
    with connection_for(team.root, "alpha/orchestrator", record_tools=True) as recipient:
        view = tool_body(call_tool(recipient, "mailbox_read_record", {"message_id": "noted"}))
        assert view["from"] == "alpha/front-door"
    with connection_for(team.root, "alpha/router", record_tools=True) as stranger:
        foreign = refused(call_tool(stranger, "mailbox_read_record", {"message_id": "noted"}))
        unknown = refused(call_tool(stranger, "mailbox_read_record", {"message_id": "missing"}))
    assert foreign["error"]["code"] == "E_AUTH" and unknown["error"]["code"] == "E_AUTH"
    publish_many(team.root, "alpha/orchestrator", ["m0", "m1"], "alpha/front-door")
    with connection_for(team.root, "alpha/front-door", record_tools=True, delivery_dir=delivery) as reader:
        digest = tool_body(call_tool(reader, "mailbox_digest", {"limit": 1}))
        assert [row["message_id"] for row in digest["messages"]] == ["m0"]
    states = delivery_states(team.root, delivery, "alpha/front-door")
    assert states["m0"] == "read" and states["m1"] == "published"


def test_account_lock_lets_mail_wait_and_refuses_a_record_at_once(team):
    other = team.tmp / "other-mail"
    mail.initialize(other, manifest(), roles=owner_tables(), caller_role="owner")
    started, release, errors = Event(), Event(), []
    thread = Thread(target=hold_account, args=(other, started, release, errors, 0.3))
    thread.start()
    assert started.wait(5)
    try:
        with connection_for(team.root, "alpha/front-door") as connection:
            began = time.monotonic()
            receipt = tool_body(call_tool(connection, "mailbox_publish",
                                          publish_arguments("alpha/front-door", "waited")))
            elapsed = time.monotonic() - began
    finally:
        release.set()
        thread.join(5)
    assert receipt["id"] == "waited" and elapsed >= 0.15 and not errors and not thread.is_alive()
    started, release, errors = Event(), Event(), []
    thread = Thread(target=hold_account, args=(other, started, release, errors))
    thread.start()
    assert started.wait(5)
    try:
        before = stored_ids(team.root)
        with connection_for(team.root, "alpha/front-door", record_tools=True) as connection:
            began = time.monotonic()
            body = refused(call_tool(connection, "mailbox_publish_record",
                                     record_arguments("once", "alpha/orchestrator")))
            elapsed = time.monotonic() - began
            assert body["reason"] == "busy" and elapsed < 1
            assert stored_ids(team.root) == before
            release.set()
            thread.join(5)
            first = tool_body(call_tool(connection, "mailbox_publish_record",
                                        record_arguments("once", "alpha/orchestrator")))
            second = tool_body(call_tool(connection, "mailbox_publish_record",
                                         record_arguments("once", "alpha/orchestrator")))
    finally:
        release.set()
        thread.join(5)
    assert first == second and first["message_id"] == "once"
    assert stored_ids(team.root).count("once") == 1
    assert not errors and not thread.is_alive()


def test_replaced_session_publish_is_binding_and_inbox_reads_the_checkpoint(team):
    endpoint = "alpha/lane/implementer"
    with connection_for(team.root, endpoint) as connection:
        tool_body(call_tool(connection, "mailbox_publish", publish_arguments(endpoint, "kept")))
        binding = replace_session(team.root, endpoint, endpoint + "-next", team.brief)
        body = refused(call_tool(connection, "mailbox_publish", publish_arguments(endpoint, "kept")))
    assert body["reason"] == "binding" and body["next_action"] == BINDING_ADVICE
    with connection_for(team.root, endpoint, session=binding["session"],
                        generation=binding["generation"]) as successor:
        view = tool_body(call_tool(successor, "mailbox_inbox", {"binding_only": True}))
        page = tool_body(call_tool(successor, "mailbox_inbox", {}))
    assert view["binding"]["ready"] is False
    assert view["binding"]["checkpoint_sha256"] == binding["checkpoint_sha256"]
    assert page["binding"]["checkpoint"]["briefs"] == [team.brief]
    assert page["binding"]["ready"] is False


def test_changed_manifest_refuses_records_and_inbox_without_writes(team):
    path = team.root / "manifest.json"
    original = path.read_bytes()
    mutated = original.replace(b'"writer_limit":2', b'"writer_limit":3', 1)
    assert mutated != original
    record_directory = team.root.parent / "mailbox-records"
    with connection_for(team.root, "alpha/front-door", record_tools=True) as connection:
        path.write_bytes(mutated)
        before = snapshot(team.root)
        before_records = snapshot(record_directory) if record_directory.exists() else {}
        for name, arguments in (
                ("mailbox_publish_record", record_arguments("later", "alpha/orchestrator")),
                ("mailbox_read_record", {"message_id": "missing"}),
                ("mailbox_digest", {"limit": 1})):
            body = refused(call_tool(connection, name, arguments))
            assert body["error"]["code"] == "E_AUTH"
            assert body["error"]["next_action"] == BINDING_ADVICE
        inbox = refused(call_tool(connection, "mailbox_inbox", {}))
        assert inbox["reason"] == "binding" and inbox["next_action"] == BINDING_ADVICE
        assert snapshot(team.root) == before
        assert (snapshot(record_directory) if record_directory.exists() else {}) == before_records
    path.write_bytes(original)


def test_digest_limit_points_at_the_inbox(team):
    arguments = publish_arguments("alpha/orchestrator", "wide", "alpha/front-door")
    arguments["body"] = "x" * 200
    with connection_for(team.root, "alpha/orchestrator") as sender:
        tool_body(call_tool(sender, "mailbox_publish", arguments))
    with connection_for(team.root, "alpha/front-door", record_tools=True) as connection:
        response = call_tool(connection, "mailbox_digest", {"max_chars": 200})
    assert "error" not in response
    body = refused(response)
    assert body["error"]["code"] == "E_LIMIT"
    assert body["error"]["next_action"] == "read the ordinary message through the inbox path"
    assert "inbox retry could not be verified" not in json.dumps(body)


def test_root_with_records_is_refused_at_start(team, monkeypatch):
    require_profile()
    write_profile(team.workspace, profile_hosts())
    code, out, err = launch(monkeypatch, launch_argv(team.root, team.workspace, "alpha/root") + ["--records"])
    assert code == 1 and out == b"" and refusal_line(err)["reason"] == "unauthorized"


def test_invalid_delivery_dir_and_brief_budget_are_refused_at_start(team, monkeypatch):
    require_profile()
    write_profile(team.workspace, profile_hosts())
    blocked = team.tmp / "delivery-file"
    blocked.write_text("not a folder", encoding="utf-8")
    overlapped = launch(monkeypatch, launch_argv(team.root, team.workspace, "alpha/front-door")
                        + ["--delivery-dir", str(blocked)])
    assert overlapped[0] == 1 and overlapped[1] == b""
    assert refusal_line(overlapped[2])["reason"] == "unsafe_path"
    budget = launch(monkeypatch, launch_argv(team.root, team.workspace, "alpha/front-door")
                    + ["--brief-dedupe-bytes", "0"])
    assert budget[0] == 1 and budget[1] == b"" and refusal_line(budget[2])["reason"] == "invalid_record"
