# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Workspace and source views offered by one team mail connection."""
from __future__ import annotations
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import sys
from types import SimpleNamespace
import pytest
from aegis_core import team as leases, team_paths, team_profile, team_roles
from aegis_core import team_mailbox as mail
from aegis_core import team_mailbox_store as store_module
from aegis_core import team_workspace_store as workspace
from aegis_core.team_mailbox_primitives import MailboxRefusal
from aegis_core.team_roles import RoleRefusal
from aegis_core.team_source import TOOL_SPECS
import aegis_mcp.mail_server as mail_server
import aegis_mcp.mail_views as mail_views
from aegis_mcp.mail_connection import MailConnection, main
from aegis_mcp.mail_gate import Gate
from aegis_mcp.mail_server import serve
from aegis_mcp.mail_views import WORKSPACE_TOOLS, source_tools, workspace_tools
from tests.helpers_owner_plane import owner_plane
from tests.helpers_team_git import owned_commit, owned_git
NOW = datetime(2026, 11, 16, 12, 0, tzinfo=timezone.utc)
HOST, STAMP = "first", "2026-11-17T14:00:00.000000Z"
MAIL_TOOLS = ("mailbox_inbox", "mailbox_self", "mailbox_publish", "mailbox_ack_handoff")
LIMITS = {"writer_limit": 5, "heavy_limit": 3, "heavy_tests_limit": 1}
INITIATIVE = {"id": "alpha", "project": "project", "repository": "repo", "priority": 1, "target_branch": "main"}
ROLES = (("alpha/front-door", None), ("alpha/orchestrator", None), ("alpha/router", None),
         ("alpha/decider", None), ("alpha/lane/implementer", "implementer"),
         ("alpha/lane/integrator", "integrator"), ("alpha/lane/reviewer", "reviewer"))
SOURCE_YES = ("alpha/orchestrator", "alpha/lane/reviewer", "alpha/decider")
SOURCE_NO = ("alpha/front-door", "alpha/lane/implementer", "alpha/lane/integrator", "alpha/router")
@pytest.fixture(autouse=True)
def trusted_ancestors(monkeypatch, tmp_path):
    """Report remapped sandbox ancestors as a private root through the store's os seam."""
    if os.name != "posix":
        return
    euid, root_uid = os.geteuid(), Path(Path.cwd().anchor).stat().st_uid
    softened, adopted = set(), set()
    for path in (*Path.cwd().parents, *tmp_path.parents):
        info = path.stat()
        token = (info.st_dev, info.st_ino)
        softened.add(token) if info.st_uid == euid and info.st_mode & 0o020 and not info.st_mode & 0o002 else None
        adopted.add(token) if info.st_uid == root_uid and info.st_uid != euid else None
    native = os.fstat
    def fstat(fd):
        info = native(fd)
        token = (info.st_dev, info.st_ino)
        if token not in softened and token not in adopted:
            return info
        mode = info.st_mode & ~0o020 if token in softened else info.st_mode
        return SimpleNamespace(st_dev=info.st_dev, st_ino=info.st_ino, st_mode=mode,
                               st_uid=0 if token in adopted else info.st_uid, st_size=info.st_size,
                               st_mtime_ns=info.st_mtime_ns, st_ctime_ns=info.st_ctime_ns, st_nlink=info.st_nlink)
    monkeypatch.setattr(workspace, "os", SimpleNamespace(**{**vars(os), "fstat": fstat}))
def owner_rights():
    names = {"initialize", "bind", "publish", "acknowledge_handoff", "draft_handoff", "source_witness"}
    return replace(team_roles.role_tables(), writes={"owner": names})
@pytest.fixture
def team(tmp_path, owner_plane):
    if not store_module.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    root, rights = tmp_path / "mail", owner_rights()
    endpoints = {name: {} if kind is None else {"kind": kind} for name, kind in (*ROLES, ("alpha/root", None))}
    mail.initialize(root, {"schema": "aegis.hierarchy-pilot/v1", "endpoints": endpoints,
                           "counterparts": [], "writer_limit": 2}, roles=rights, caller_role="owner")
    box = mail.Mailbox(root, clock=lambda: NOW, roles=rights, caller_role="owner",
                       hosts={HOST: object(), "second": object()})
    try:
        for name, _kind in (*ROLES, ("alpha/root", None)):
            box.bind({"endpoint": name, "host": HOST, "session": name, "expected_generation": 0})
    finally:
        box.close()
    profile = tmp_path / "profile"
    profile.mkdir()
    return SimpleNamespace(root=root, tmp=tmp_path, profile=profile, rights=rights)
def write_store(path, checkout=None):
    path.mkdir(mode=0o700)
    (path / "events").mkdir(mode=0o700)
    data = dict(INITIATIVE)
    if checkout is not None:
        data["checkouts"], data["lanes"] = [checkout.as_posix()], []
    for seq, kind, payload in ((1, "init", dict(LIMITS)), (2, "register", data)):
        row = {"schema": workspace.EVENT_SCHEMA, "seq": seq, "at": STAMP, "kind": kind, "data": payload}
        (path / "events" / ("%08d.json" % seq)).write_bytes(workspace.encoded(row) + b"\n")
    return path
def event_bytes(path):
    return tuple(sorted((item.name, item.read_bytes()) for item in (path / "events").iterdir()))
def live_lease(lane, paths):
    return leases.Lease(lane=lane, role="implementer", owner="holder", claim_id="ab" * 8, gen=1, branch="lane",
                      paths=(), ts=4_000_000_000, ttl_s=3600, oid="c" * 40, parsed=team_paths.claim_paths(paths))
@contextmanager
def opened(root, endpoint, *, store=None, initiative=None, repository=None):
    gate = Gate(str(root), endpoint, HOST, endpoint, 1, clock=lambda: NOW, hosts={HOST: object(), "second": object()})
    connection = None
    try:
        connection = MailConnection(gate)
        if store is not None or initiative is not None:
            if store is None or initiative is None:
                raise MailboxRefusal("invalid_record")
            connection.extend(*workspace_tools(gate, store, initiative))
        if repository is not None:
            connection.extend(source_tools(gate, repository), ())
        yield connection
    finally:
        (gate.mailbox if connection is None else connection).close()
def call_tool(connection, name, arguments, failed=False):
    writer = io.BytesIO()
    payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
    serve(connection, io.BytesIO((json.dumps(payload) + "\n").encode()), writer)
    found = [json.loads(line) for line in writer.getvalue().decode().splitlines() if line.strip()]
    assert len(found) == 1 and (found[0]["result"].get("isError") is True) is failed
    return json.loads(found[0]["result"]["content"][0]["text"])
def launch(monkeypatch, root, profile_root, endpoint, extra):
    path = Path(profile_root).joinpath(*team_profile.REPO_PATH)
    path.parent.mkdir(mode=0o700, parents=True)
    path.write_text(json.dumps({"version": 1, "preset": "ci-only", "model_settings": {"hosts": {
        HOST: {"kind": "codex-cli"}, "second": {"kind": "codex-cli"}}}}), encoding="utf-8")
    argv = ["--root", str(root), "--workspace", str(profile_root), "--endpoint", endpoint, "--host", HOST,
            "--session", endpoint, "--generation", "1", *extra]
    fake = SimpleNamespace(stdin=io.BytesIO(b""), stdout=SimpleNamespace(buffer=io.BytesIO()), stderr=io.StringIO())
    layout = store_module.UserLayout.current()
    monkeypatch.setattr(team_profile, "UserLayout", SimpleNamespace(current=lambda: layout))
    monkeypatch.setattr(mail_server, "sys", fake)
    code = main(argv)
    err = fake.stderr.getvalue().strip()
    assert err.startswith("aegis-mcp-mail: "), err
    return code, json.loads(err.split(": ", 1)[1])
def replace_session(root, endpoint, rights):
    brief_path = root.parent / "brief.md"
    brief_path.write_bytes(b"lane brief\n")
    brief = {"path": str(brief_path), "sha256": hashlib.sha256(brief_path.read_bytes()).hexdigest()}
    box = mail.Mailbox(root, clock=lambda: NOW, roles=rights, caller_role="owner", hosts={HOST: object(), "second": object()})
    try:
        draft = box.draft_handoff({"endpoint": endpoint, "host": HOST, "session": endpoint + "-next",
                                    "outgoing_stopped": True, "briefs": [brief]})
        box.bind({"endpoint": draft["endpoint"], "host": draft["host"], "session": draft["session"],
                  "expected_generation": draft["expected_generation"], "checkpoint": draft["checkpoint"]})
    finally:
        box.close()
def test_workspace_specs_match_the_old_server():
    saved = sys.path[:]
    try:
        import tools.hierarchy_mailbox_mcp as old
        specs = old.WORKSPACE_TOOL_SPECS
    finally:
        sys.path[:] = saved
    assert {name: value[1:] for name, value in WORKSPACE_TOOLS.items()} == specs
@pytest.mark.parametrize("endpoint,kind", ROLES)
def test_option_not_given_offers_mail_only(team, endpoint, kind):
    with opened(team.root, endpoint) as connection:
        assert tuple(connection.tools) == MAIL_TOOLS and team_roles.role_name(endpoint, kind)
@pytest.mark.parametrize("endpoint,kind", ROLES)
def test_workspace_option_follows_the_registry(team, endpoint, kind):
    root = write_store(team.tmp / ("role-" + endpoint.replace("/", "-")))
    names = team_roles.workspace_tools(team_roles.role(endpoint, kind))
    if not names:
        with pytest.raises(MailboxRefusal) as caught:
            with opened(team.root, endpoint, store=str(root), initiative="alpha"):
                pass
        assert caught.value.reason == "unauthorized"
        return
    with opened(team.root, endpoint, store=str(root), initiative="alpha") as connection:
        assert set(connection.tools) == set(MAIL_TOOLS) | set(names)
        assert all(connection.tools[name][0] == WORKSPACE_TOOLS[name] for name in names)
def test_root_has_no_mail_connection(team):
    with pytest.raises(MailboxRefusal) as caught:
        with opened(team.root, "alpha/root", store=str(write_store(team.tmp / "root-store")), initiative="alpha"):
            pass
    assert caught.value.reason == "unauthorized"
@pytest.mark.parametrize("endpoint", SOURCE_NO)
def test_source_option_refuses_roles_without_source_views(team, endpoint):
    with pytest.raises(RoleRefusal) as caught:
        with opened(team.root, endpoint, repository=str(team.tmp)):
            pass
    assert caught.value.reason == "not_permitted"
@pytest.mark.parametrize("endpoint,extra,reason,closes", [
    ("alpha/orchestrator", ["--workspace-store", "{tmp}"], "invalid_record", None),
    ("alpha/orchestrator", ["--initiative", "alpha"], "invalid_record", None),
    ("alpha/orchestrator", ["--workspace-store", "{absent}", "--initiative", "alpha"], "missing", None),
    ("alpha/orchestrator", ["--workspace-store", "{present}", "--initiative", "other"], "unknown_initiative", None),
    ("alpha/front-door", ["--source-repo", "{repo}"], "not_permitted", 0),
    ("alpha/lane/implementer", ["--workspace-store", "{present}", "--initiative", "alpha", "--source-repo", "{repo}"],
     "not_permitted", 1),
])
def test_launch_refusals_close_what_they_opened(team, monkeypatch, endpoint, extra, reason, closes):
    present = write_store(team.tmp / ("launch-" + reason + "-" + endpoint.replace("/", "-")))
    made, closed = [], []
    class Counting(mail_views.WorkspaceStore):
        def __init__(self, path, **kwargs):
            made.append(path)
            super().__init__(path, **kwargs)
        def close(self):
            closed.append(self)
            super().close()
    monkeypatch.setattr(mail_views, "WorkspaceStore", Counting)
    words = [word.format(tmp=str(team.tmp / "ignored"), absent=str(team.tmp / "absent"), present=str(present),
                         repo=str(team.tmp / "repo")) for word in extra]
    code, body = launch(monkeypatch, team.root, team.profile, endpoint, words)
    assert code == 1 and body["reason"] == reason
    if closes == 0:
        assert made == [] and closed == []
    elif closes == 1:
        assert len(closed) == 1 and closed[0].storage.fd is None
@pytest.mark.parametrize("when", ["before", "after"])
def test_damaged_record_keeps_mail_and_refuses_capacity(team, when):
    root = write_store(team.tmp / ("store-" + when))
    if when == "before":
        (root / "events" / "00000002.json").write_bytes(b"{\n")
    with opened(team.root, "alpha/orchestrator", store=str(root), initiative="alpha") as connection:
        if when == "after":
            assert "queue" in call_tool(connection, "workspace_capacity", {}, failed=False)
            (root / "events" / "00000001.json").write_bytes(b"{\n")
        assert call_tool(connection, "mailbox_inbox", {}, failed=False)["messages"] == []
        assert call_tool(connection, "workspace_capacity", {}, failed=True)["reason"] == "invalid_record"
def test_views_read_the_launch_record_and_name_a_conflicting_lane(team, monkeypatch):
    checkout = team.tmp / "clone"
    checkout.mkdir()
    facts, overlap = write_store(team.tmp / "facts"), write_store(team.tmp / "overlap", checkout)
    before = event_bytes(facts), event_bytes(overlap)
    monkeypatch.setattr(leases, "read_leases", lambda root, observe=None: leases.LeaseSet(
        leases=(live_lease("other", ["src/owned.py"]),)))
    with opened(team.root, "alpha/orchestrator", store=str(facts), initiative="alpha") as connection:
        assert "queue" in call_tool(connection, "workspace_capacity", {}, failed=False)
        assert call_tool(connection, "workspace_initiative", {}, failed=False)["id"] == "alpha"
        for name in ("workspace_capacity", "workspace_initiative"):
            foreign = {"initiative": "beta", "repository": "else", "endpoint": "alpha/root"}
            assert call_tool(connection, name, foreign, failed=True)["reason"] == "invalid_record"
    with opened(team.root, "alpha/lane/implementer", store=str(overlap), initiative="alpha") as connection:
        answer = call_tool(connection, "workspace_path_overlap", {"paths": ["src/owned.py"]}, failed=False)
        assert answer["conflict"] is True and answer["conflicts"][0]["lane"] == "other"
        assert all(type(item) is str for item in answer["conflicts"][0]["paths"])
        assert call_tool(connection, "workspace_path_overlap", {"paths": ["src/owned.py"]}, failed=False) == answer
        bad = ({"paths": "src/owned.py"}, {"paths": []}, {"paths": ["a.py"] * 65},
               {"paths": ["src/owned.py"], "initiative": "beta", "repository": "else", "endpoint": "alpha/root"})
        for arguments in bad:
            assert call_tool(connection, "workspace_path_overlap", arguments, failed=True)["reason"] == "invalid_record"
    assert (event_bytes(facts), event_bytes(overlap)) == before
def test_replaced_session_gets_binding_from_each_view(team):
    root = write_store(team.tmp / "bound")
    repo = oid = None
    if shutil.which("git") is not None:
        repo = team.tmp / "bound-repo"
        repo.mkdir()
        owned_git(repo, "init", "-q")
        oid = owned_commit(repo, "note.txt", b"note\n")
    with opened(team.root, "alpha/orchestrator", store=str(root), initiative="alpha",
                repository=None if repo is None else str(repo)) as connection:
        replace_session(team.root, "alpha/orchestrator", team.rights)
        for name in ("workspace_capacity", "workspace_initiative"):
            assert call_tool(connection, name, {}, failed=True)["reason"] == "binding"
        if oid is not None:
            assert call_tool(connection, "source_show", {"commit": oid, "path": "note.txt"}, failed=True)["reason"] == "binding"
            assert call_tool(connection, "source_grep", {"commit": oid, "pattern": "note"}, failed=True)["reason"] == "binding"
    with opened(team.root, "alpha/lane/implementer", store=str(root), initiative="alpha") as connection:
        replace_session(team.root, "alpha/lane/implementer", team.rights)
        assert call_tool(connection, "workspace_path_overlap", {"paths": ["a.py"]}, failed=True)["reason"] == "binding"
@pytest.mark.parametrize("endpoint", SOURCE_YES)
def test_source_tools_match_specs_and_read_a_commit(team, endpoint):
    if shutil.which("git") is None:
        pytest.skip("needs git")
    repo = team.tmp / ("src-" + endpoint.replace("/", "-"))
    repo.mkdir()
    owned_git(repo, "init", "-q")
    oid = owned_commit(repo, "note.txt", b"note\n")
    with opened(team.root, endpoint, repository=str(repo)) as connection:
        assert all(connection.tools[name][0] == (True, *TOOL_SPECS[name]) for name in team_roles.SOURCE_VIEW_TOOLS)
        if endpoint != "alpha/orchestrator":
            return
        shown = call_tool(connection, "source_show", {"commit": oid, "path": "note.txt"}, failed=False)
        assert shown["lines"] == ["note"] and shown["commit"] == oid
        found = call_tool(connection, "source_grep", {"commit": oid, "pattern": "note"}, failed=False)
        assert any(row["text"] == "note" for row in found["matches"])
        short = call_tool(connection, "source_show", {"commit": "abcd", "path": "note.txt"}, failed=True)
        climbed = call_tool(connection, "source_show", {"commit": oid, "path": ".."}, failed=True)
        foreign = call_tool(connection, "source_grep", {"commit": oid, "pattern": "note", "repository": "else"}, failed=True)
        assert short["reason"] == "invalid_commit" and climbed["reason"] == "invalid_path"
        assert foreign["reason"] == "invalid_record"
