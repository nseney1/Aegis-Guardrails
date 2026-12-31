# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""The board connection writes only for the launch endpoint while that binding is current."""

from __future__ import annotations
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
from threading import Thread
from types import SimpleNamespace
import pytest
from aegis_core import team_board as core
from aegis_core import team_mailbox as mail
from aegis_core import team_mailbox_store as store_module
from aegis_core import team_roles
from aegis_core.team_mailbox_primitives import MailboxRefusal, RoleTables, encoded
from aegis_core.team_roles import RoleRefusal
import aegis_mcp.mail_board as mail_board
import aegis_mcp.mail_gate as mail_gate
from aegis_mcp.mail_board import BoardConnection
from aegis_mcp.mail_gate import Gate
from aegis_mcp.mail_server import serve
from tests.helpers_owner_plane import owner_plane
NOW = datetime(2026, 11, 16, 12, 0, tzinfo=timezone.utc)
HOST = "first"
BINDING = "refresh the connection from the current acknowledged endpoint binding"
ALLOWED = (("alpha/front-door", None), ("alpha/orchestrator", None),
           ("alpha/lane/implementer", "implementer"), ("alpha/lane/integrator", "integrator"))
REFUSED = (("alpha/lane/reviewer", "reviewer"), ("alpha/router", None), ("alpha/decider", None), ("alpha/root", None))
SEAT, OTHER, PAGE_BUDGET = "alpha/lane/implementer", "beta/lane/implementer", 32768
CHANNEL = {"channel": "alpha", "orchestrator": "alpha/orchestrator", "source": "owner"}
def owner_tables():
    rights = team_roles.role_tables()
    owner = {"initialize", "bind", "publish", "acknowledge_handoff", "draft_handoff", "source_witness"}
    return replace(rights, writes={"owner": owner})
def board_options():
    owner = {"initialize", "configure", "publish", "disposition", "move_position"}
    return dict(clock=lambda: NOW, roles=RoleTables(writes={"owner": owner}), caller_role="owner",
                hosts={HOST: object(), "second": object()})
def manifest_for(endpoints):
    return {"schema": "aegis.hierarchy-pilot/v1", "endpoints": endpoints, "counterparts": [], "writer_limit": 2}
def endpoint_table(rows):
    return {name: {} if kind is None else {"kind": kind} for name, kind in rows}
def snapshot(root):
    return {path.relative_to(root).as_posix(): path.read_bytes() for path in Path(root).rglob('*') if path.is_file()}
def brief_ref(directory):
    target, payload = Path(directory, "brief.md"), b"lane brief\n"
    target.write_bytes(payload)
    return {"path": str(target), "sha256": hashlib.sha256(payload).hexdigest()}
def hosts():
    return {HOST: object(), "second": object()}
def owner_box(root):
    return mail.Mailbox(root, clock=lambda: NOW, roles=owner_tables(), caller_role="owner", hosts=hosts())
def prepare_mail(root, endpoints):
    mail.initialize(root, manifest_for(endpoints), roles=owner_tables(), caller_role="owner")
    with owner_box(root) as box:
        for endpoint in endpoints:
            box.bind({"endpoint": endpoint, "host": HOST, "session": endpoint, "expected_generation": 0})
def grant(board, endpoint, access):
    with core.Board(board, **board_options()) as opened:
        opened.configure("grant", {"channel": "alpha", "endpoint": endpoint, "access": access, "source": "owner"})
def note(key, kind="note", body="hello"):
    return {"channel": "alpha", "key": key, "kind": kind, "body": body}
class Pipe:
    def __init__(self, fail=None):
        self.fail, self.parts = fail, []
    def write(self, data):
        if self.fail is not None:
            raise self.fail
        blob = data.tobytes() if isinstance(data, memoryview) else bytes(data)
        self.parts.append(blob)
        return len(blob)
    def value(self):
        return b"".join(self.parts)
def call_tool(connection, name, arguments, pipe=None):
    pipe = pipe or Pipe()
    payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
    serve(connection, io.BytesIO((json.dumps(payload) + "\n").encode("utf-8")), pipe)
    found = [json.loads(line) for line in pipe.value().decode("utf-8").splitlines() if line.strip()]
    assert len(found) == 1
    return found[0], pipe
def parsed(response):
    assert "error" not in response, response
    return json.loads(response["result"]["content"][0]["text"])
def invoke(connection, name, arguments):
    response, pipe = call_tool(connection, name, arguments)
    assert response["result"].get("isError") is not True, response
    return parsed(response), pipe
def replace_session(root, endpoint, session, brief):
    with owner_box(root) as box:
        draft = box.draft_handoff({"endpoint": endpoint, "host": HOST, "session": session,
                                    "outgoing_stopped": True, "briefs": [brief]})
        return box.bind({"endpoint": draft["endpoint"], "host": draft["host"], "session": draft["session"],
                         "expected_generation": draft["expected_generation"], "checkpoint": draft["checkpoint"]})
def acknowledge(root, binding):
    with owner_box(root) as box:
        return box.acknowledge_handoff({"endpoint": binding["endpoint"], "generation": binding["generation"],
                                        "session": binding["session"], "checkpoint_sha256": binding["checkpoint_sha256"]})
def require_descriptors():
    if not store_module.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
@pytest.fixture
def world(tmp_path, owner_plane):
    require_descriptors()
    root, board = tmp_path / "mail", tmp_path / "board"
    prepare_mail(root, endpoint_table(ALLOWED + REFUSED))
    core.initialize(board, **board_options())
    with core.Board(board, **board_options()) as opened:
        opened.configure("channel", CHANNEL)
        for endpoint in (SEAT, "alpha/lane/integrator"):
            opened.configure("grant", {"channel": "alpha", "endpoint": endpoint, "access": "post", "source": "owner"})
    return SimpleNamespace(root=root, board=board, brief=brief_ref(tmp_path), tmp=tmp_path)
def open_board(root, board, endpoint, session=None, generation=1):
    require_descriptors()
    gate = Gate(str(root), endpoint, HOST, session or endpoint, generation, clock=lambda: NOW, hosts=hosts())
    try:
        return BoardConnection(gate, str(board))
    except BaseException:
        gate.mailbox.close()
        raise
@contextmanager
def seated(world, endpoint, session=None, generation=1, root=None):
    opened = open_board(root or world.root, world.board, endpoint, session, generation)
    try:
        yield opened
    finally:
        opened.close()
def binding_refusal(response):
    body = parsed(response)
    assert response["result"].get("isError") is True
    assert body["reason"] == "binding" and body["next_action"] == BINDING
def unchanged(world, connection, name, arguments):
    before = snapshot(world.board)
    response, _pipe = call_tool(connection, name, arguments)
    assert snapshot(world.board) == before
    return response

@pytest.mark.parametrize("endpoint,kind", ALLOWED)
def test_roles_with_board_access_open_the_connection(world, endpoint, kind):
    with seated(world, endpoint) as opened:
        assert set(opened.tools) == set(mail_board.BOARD_TOOLS) and opened.gate.kind == kind

@pytest.mark.parametrize("endpoint,kind", REFUSED)
def test_roles_without_board_access_are_not_permitted(world, endpoint, kind):
    with pytest.raises(RoleRefusal) as caught:
        with seated(world, endpoint):
            pass
    assert caught.value.reason == "not_permitted" and kind in (None, "reviewer")

def test_tool_definitions_match_the_hierarchy_board():
    from tools import hierarchy_board
    assert mail_board.BOARD_TOOLS == hierarchy_board.TOOL_SPECS

def test_a_post_carries_the_launch_endpoint_and_refuses_identity_fields(world):
    with seated(world, SEAT) as opened:
        for field in ("endpoint", "from", "role"):
            assert parsed(unchanged(world, opened, "board_publish", {**note("schema"), field: SEAT}))["reason"] == "invalid_record"
        stored, _pipe = invoke(opened, "board_publish", note("kept"))
    assert stored["from"] == SEAT and stored["replayed"] is False

def test_a_missing_grant_and_a_foreign_disposition_are_invalid(world):
    with seated(world, SEAT) as author:
        blocker, _pipe = invoke(author, "board_publish", note("block", kind="blocker"))
    with seated(world, "alpha/front-door") as stranger:
        for name, arguments in (("board_read_channel", {"channel": "alpha"}), ("board_publish", note("outsider"))):
            assert parsed(unchanged(world, stranger, name, arguments))["reason"] == "invalid_record"
    disposition = {"post_id": blocker["post_id"], "state": "resolved"}
    with seated(world, "alpha/lane/integrator") as integrator:
        assert parsed(unchanged(world, integrator, "board_disposition", disposition))["reason"] == "invalid_record"

def test_an_unacknowledged_successor_reads_and_cannot_write(world):
    with seated(world, SEAT) as author:
        posted, _pipe = invoke(author, "board_publish", note("seen"))
        blocker, _pipe = invoke(author, "board_publish", note("block", kind="blocker"))
    binding = replace_session(world.root, SEAT, SEAT + "-next", world.brief)
    with seated(world, SEAT, binding["session"], binding["generation"]) as successor:
        page, _pipe = invoke(successor, "board_read_channel", {"channel": "alpha"})
        assert [item["post_id"] for item in page["posts"]]
        thread, _pipe = invoke(successor, "board_read_thread", {"post_id": posted["post_id"]})
        assert thread["posts"][0]["post_id"] == posted["post_id"]
        again, _pipe = invoke(successor, "board_read_channel", {"channel": "alpha"})
        assert again["posts"] == []
        binding_refusal(unchanged(world, successor, "board_publish", note("early")))
        binding_refusal(unchanged(world, successor, "board_disposition",
                                   {"post_id": blocker["post_id"], "state": "resolved"}))
        acknowledge(world.root, binding)
        stored, _pipe = invoke(successor, "board_publish", note("early"))
    assert stored["from"] == SEAT and stored["replayed"] is False

def test_another_mailbox_follows_only_its_own_grant(world):
    with seated(world, SEAT) as home:
        invoke(home, "board_publish", note("shared"))
    root = world.tmp / "other-mail"
    prepare_mail(root, {"beta/front-door": {}, "beta/orchestrator": {}, OTHER: {"kind": "implementer"}})
    with seated(world, OTHER, root=root) as guest:
        for name, arguments in (("board_read_channel", {"channel": "alpha"}), ("board_publish", note("guest"))):
            assert parsed(unchanged(world, guest, name, arguments))["reason"] == "invalid_record"
    grant(world.board, OTHER, "read")
    with seated(world, OTHER, root=root) as guest:
        page, _pipe = invoke(guest, "board_read_channel", {"channel": "alpha"})
        assert page["posts"] and parsed(unchanged(world, guest, "board_publish", note("guest")))["reason"] == "invalid_record"
    grant(world.board, OTHER, "post")
    with seated(world, OTHER, root=root) as guest:
        stored, _pipe = invoke(guest, "board_publish", note("guest"))
    assert stored["from"] == OTHER and stored["replayed"] is False

def test_a_broken_delivery_offers_the_same_page_again(world):
    with seated(world, SEAT) as opened:
        first, _pipe = invoke(opened, "board_publish", note("one"))
        second, _pipe = invoke(opened, "board_publish", note("two"))
        payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "board_read_channel", "arguments": {"channel": "alpha"}}}
        with pytest.raises(BrokenPipeError):
            serve(opened, io.BytesIO((json.dumps(payload) + "\n").encode("utf-8")), Pipe(fail=BrokenPipeError()))
        page, _pipe = invoke(opened, "board_read_channel", {"channel": "alpha"})
        assert [item["post_id"] for item in page["posts"]] == [first["post_id"], second["post_id"]]
        assert invoke(opened, "board_read_channel", {"channel": "alpha"})[0]["posts"] == []

def test_a_browse_cursor_does_not_move_the_position(world):
    with seated(world, SEAT) as opened:
        first, _pipe = invoke(opened, "board_publish", note("one"))
        second, _pipe = invoke(opened, "board_publish", note("two"))
        browsed, _pipe = invoke(opened, "board_read_channel", {"channel": "alpha", "after_post_id": first["post_id"]})
        assert [item["post_id"] for item in browsed["posts"]] == [second["post_id"]]
        caught, _pipe = invoke(opened, "board_read_channel", {"channel": "alpha"})
        assert [item["post_id"] for item in caught["posts"]] == [first["post_id"], second["post_id"]]

def test_a_replaced_session_posts_nothing(world):
    with seated(world, SEAT) as opened:
        replace_session(world.root, SEAT, SEAT + "-next", world.brief)
        binding_refusal(unchanged(world, opened, "board_publish", note("stale")))

def test_a_session_replaced_before_the_lock_posts_nothing(world, monkeypatch):
    original, seen = mail_gate.Gate.fence, {"count": 0}
    def fence(self, *args, **kwargs):
        seen["count"] += 1
        result = original(self, *args, **kwargs)
        if seen["count"] == 1:
            replace_session(world.root, "alpha/orchestrator", "alpha/orchestrator-next", world.brief)
        return result
    with seated(world, "alpha/orchestrator") as opened:
        monkeypatch.setattr(mail_gate.Gate, "fence", fence)
        binding_refusal(unchanged(world, opened, "board_publish", note("between")))
        assert seen["count"] >= 2

def test_a_rebind_during_the_guard_is_busy_and_the_post_keeps_its_seat(world, monkeypatch):
    original, caught = mail_gate.Gate.fence, []
    def fence(self, *args, **kwargs):
        result = original(self, *args, **kwargs)
        if kwargs.get("ready") is True:
            def attempt():
                try:
                    replace_session(world.root, SEAT, SEAT + "-other", world.brief)
                except MailboxRefusal as error:
                    caught.append(error)
            worker = Thread(target=attempt)
            worker.start()
            worker.join(5)
            assert not worker.is_alive()
        return result
    monkeypatch.setattr(mail_gate.Gate, "fence", fence)
    with seated(world, SEAT) as opened:
        stored, _pipe = invoke(opened, "board_publish", note("held"))
    assert [error.reason for error in caught] == ["busy"] and stored["from"] == SEAT
    with owner_box(world.root) as box:
        current = box.current_binding(SEAT)
    assert current["generation"] == 1 and current["session"] == SEAT

def test_a_changed_manifest_refuses_every_board_tool(world):
    path = world.root / "manifest.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    document["writer_limit"] = 3
    arguments = {"board_publish": note("later"), "board_read_channel": {"channel": "alpha"},
                 "board_read_thread": {"post_id": "post-00000002"},
                 "board_disposition": {"post_id": "post-00000002", "state": "resolved"}}
    with seated(world, SEAT) as opened:
        path.write_bytes(encoded(document) + b"\n")
        for name in mail_board.BOARD_TOOLS:
            binding_refusal(unchanged(world, opened, name, arguments[name]))

def test_multibyte_posts_split_under_the_page_budget(world):
    body = "🙂" * 875
    assert len(body.encode("utf-8")) == 3500
    with seated(world, SEAT) as opened:
        for index in range(10):
            invoke(opened, "board_publish", note("wide-%d" % index, body=body))
        seen, partial = [], False
        for _turn in range(12):
            page, pipe = invoke(opened, "board_read_channel", {"channel": "alpha"})
            assert len(pipe.value()) <= PAGE_BUDGET
            partial = partial or (bool(page["posts"]) and page["remaining"] > 0)
            if not page["posts"]:
                break
            seen.extend(item["post_id"] for item in page["posts"])
        else:
            raise AssertionError("channel page did not drain")
    assert partial and len(seen) == 10 and len(set(seen)) == 10
