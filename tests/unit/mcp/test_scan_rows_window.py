"""aegis_scan scan rows for the scan-before-edit hook (v4.1 spec §2 "Behaviour" 1,
prerequisites (a) and (c)).

(a) A rescan of the same files in the same aegis-mcp session writes a new row once the
    previous row is older than half of ``jit.scan_window_s``. Otherwise a long session
    (aegis-mcp outlives Claude ``/clear``) could never satisfy the hook again: the hook
    asks for a scan, and the scan would write nothing.
(c) A file that does not exist yet can be scanned, so creating it can be scanned first.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

import pytest

from aegis_core import scan_compliance
import aegis_mcp.server as server
from aegis_core.workspace.binding import Registry
from aegis_core.yaml_engine.serializer import dump_frontmatter


@pytest.fixture
def ws(tmp_path, monkeypatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    root = tmp_path / "ws"
    rules = root / ".aegis" / "rules" / "traps"
    rules.mkdir(parents=True)
    fm = {"id": "trap-x", "type": "trap", "target_paths": ["src/*.py"], "hypothesis": "h", "prediction": "p"}
    (rules / "trap-x.md").write_text(dump_frontmatter(fm, body="Body\n"), encoding="utf-8")
    (root / "src").mkdir()
    (root / "src" / "a.py").write_text("a\n", encoding="utf-8")
    return root.resolve()


class _Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 10, 16, 12, 0, 0, tzinfo=timezone.utc)

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


@pytest.fixture
def clock(monkeypatch):
    """The wall clock the activity rows are stamped with, moved by hand. aegis-mcp's
    re-record decision must read the same clock: the hook compares the rows' stamps."""
    moved = _Clock()
    monkeypatch.setattr(scan_compliance, "utc_now", lambda: moved.now)
    return moved


def _initialize(client="claude-code"):
    server.handle_request({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                           "params": {"clientInfo": {"name": client, "version": "1"}}})
    return server._session_id


def _scan(files, req_id=1):
    response = server.handle_request({"jsonrpc": "2.0", "id": req_id, "method": "tools/call",
                                      "params": {"name": "aegis_scan", "arguments": {"files": files}}})
    return response["result"]["isError"], json.loads(response["result"]["content"][0]["text"])


def _rows(ws: Path) -> list:
    path = ws / ".aegis" / "state" / "activity.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _pin(monkeypatch, ws: Path) -> None:
    monkeypatch.setattr(server, "_canonical_workspace", str(ws))


# ── (a) re-record after half the window ──────────────────────────────────────

def test_a_rescan_writes_a_new_row_after_half_the_default_window(ws, monkeypatch, clock):
    _pin(monkeypatch, ws)
    session = _initialize()
    _scan(["src/a.py"])
    clock.advance(1799)
    _scan(["src/a.py"], 2)
    assert len(_rows(ws)) == 1
    clock.advance(1)
    _scan(["src/a.py"], 3)
    rows = _rows(ws)
    assert [(r["event"], r["session"], r["files"]) for r in rows] == [("scan", session, ["src/a.py"])] * 2
    clock.advance(10)
    _scan(["./src/a.py"], 4)
    assert len(_rows(ws)) == 2  # the new row restarts the half window


def test_a_rescan_after_a_suspend_writes_a_row_the_hook_counts(ws, monkeypatch, clock):
    """A laptop sleeps for hours: the wall clock jumps, a monotonic clock would not. The
    old row has left the window, so the scan the hook asks for must write a new one."""
    _pin(monkeypatch, ws)
    _initialize()
    _scan(["src/a.py"])
    clock.advance(3 * 3600)
    assert not scan_compliance.scan_covers(ws, ["src/a.py"], 3600, clock.now)
    _scan(["src/a.py"], 2)
    assert len(_rows(ws)) == 2
    assert scan_compliance.scan_covers(ws, ["src/a.py"], 3600, clock.now)


def test_a_wall_clock_set_back_writes_a_row_again(ws, monkeypatch, clock):
    """The previous row now lies in the future, where the hook does not count it."""
    _pin(monkeypatch, ws)
    _initialize()
    _scan(["src/a.py"])
    clock.advance(-2 * 3600)
    _scan(["src/a.py"], 2)
    assert len(_rows(ws)) == 2
    assert scan_compliance.scan_covers(ws, ["src/a.py"], 3600, clock.now)


def test_the_half_window_follows_jit_scan_window_s(ws, monkeypatch, clock):
    (ws / ".aegis" / "config.json").write_text(json.dumps({"jit": {"scan_window_s": 120}}), encoding="utf-8")
    _pin(monkeypatch, ws)
    _initialize()
    _scan(["src/a.py"])
    clock.advance(59)
    _scan(["src/a.py"], 2)
    assert len(_rows(ws)) == 1
    clock.advance(1)
    _scan(["src/a.py"], 3)
    assert len(_rows(ws)) == 2


def test_other_files_or_another_session_are_recorded_at_once(ws, monkeypatch, clock):
    _pin(monkeypatch, ws)
    first = _initialize()
    _scan(["src/a.py"])
    _scan(["src/a.py", "src/b.py"], 2)
    second = _initialize()
    _scan(["src/a.py"], 3)
    assert [(r["session"], r["files"]) for r in _rows(ws)] == [
        (first, ["src/a.py"]), (first, ["src/a.py", "src/b.py"]), (second, ["src/a.py"]),
    ]


def test_a_row_that_failed_to_write_is_retried_on_the_next_scan(ws, monkeypatch, clock, capsys):
    _pin(monkeypatch, ws)
    state = ws / ".aegis" / "state"
    state.mkdir(parents=True)
    (state / "activity.jsonl").mkdir()  # cannot be appended to
    _initialize()
    is_error, _ = _scan(["src/a.py"])
    assert not is_error and "scan event not recorded" in capsys.readouterr().err
    (state / "activity.jsonl").rmdir()
    _scan(["src/a.py"], 2)
    assert len(_rows(ws)) == 1


# ── a bounded map of recorded scans (R-evidence-53 e) ───────────────────────

@pytest.fixture
def small_map(monkeypatch):
    """The re-record map holds two keys: a third evicts the one recorded longest ago."""
    from aegis_mcp.handlers import core

    monkeypatch.setattr(core, "_MAX_RECORDED", 2)
    monkeypatch.setattr(core, "_RECORDED", {})
    return core


def test_a_forgotten_key_costs_one_row_never_the_scan(ws, monkeypatch, clock, small_map):
    _pin(monkeypatch, ws)
    _initialize()
    for i, name in enumerate(("src/a.py", "src/b.py", "src/c.py")):
        _scan([name], i)
    assert len(_rows(ws)) == 3 and len(small_map._RECORDED) == 2
    _scan(["src/c.py"], 4)
    _scan(["src/b.py"], 5)
    assert len(_rows(ws)) == 3
    is_error, payload = _scan(["src/a.py"], 6)
    assert not is_error and [r["name"] for r in payload["relevant_rules"]] == ["trap-x"]
    assert [r["files"] for r in _rows(ws)][-1] == ["src/a.py"] and len(_rows(ws)) == 4


def test_a_re_recorded_key_is_the_newest(ws, monkeypatch, clock, small_map):
    _pin(monkeypatch, ws)
    _initialize()
    _scan(["src/a.py"])
    clock.advance(600)
    _scan(["src/b.py"], 2)
    clock.advance(1200)
    _scan(["src/a.py"], 3)  # half the default window has passed: a is recorded again, newest
    _scan(["src/c.py"], 4)  # evicts b, not a
    assert len(_rows(ws)) == 4
    _scan(["src/a.py"], 5)
    assert len(_rows(ws)) == 4
    _scan(["src/b.py"], 6)  # live (1200 s old) but forgotten: one extra row
    assert len(_rows(ws)) == 5


# ── (c) a file that does not exist yet ───────────────────────────────────────

@pytest.mark.parametrize("name", ["src/new.py", "newdir/deeper/new.py"])
def test_a_pinned_session_scans_and_records_a_file_that_does_not_exist_yet(ws, monkeypatch, name):
    _pin(monkeypatch, ws)
    _initialize()
    is_error, payload = _scan([name])
    assert not is_error, payload
    assert [r["files"] for r in _rows(ws)] == [[name]]
    assert not (ws / name).exists()


def test_claude_project_dir_sessions_scan_a_new_file_relative_or_absolute(ws, monkeypatch):
    monkeypatch.setattr(server, "_claude_project_dir", str(ws))
    _initialize("claude-code")
    assert _scan(["src/new.py"])[0] is False
    assert _scan([str(ws / "src" / "other.py")], 2)[0] is False
    assert [(r["binding"], r["files"]) for r in _rows(ws)] == [
        ("claude_project_dir", ["src/new.py"]), ("claude_project_dir", ["src/other.py"]),
    ]


def test_a_server_started_in_the_workspace_scans_a_new_file(ws, monkeypatch):
    monkeypatch.setattr(server, "_server_cwd", str(ws / "src"))
    _initialize("codex-mcp-client")
    is_error, payload = _scan(["src/new.py"])
    assert not is_error, payload
    assert [(r["binding"], r["files"]) for r in _rows(ws)] == [("walk_up", ["src/new.py"])]


def test_a_registered_workspace_is_chosen_by_an_absolute_new_file(ws, monkeypatch, tmp_path):
    """A server started outside every repository (agy) binds through the registry; an
    absolute path selects it even before the file exists."""
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    monkeypatch.setattr(server, "_server_cwd", str(outside))
    monkeypatch.setattr(server, "_registry", lambda: Registry((ws,)))
    _initialize("antigravity")
    is_error, payload = _scan([str(ws / "src" / "new.py")])
    assert not is_error, payload
    assert [(r["binding"], r["files"]) for r in _rows(ws)] == [("registry", ["src/new.py"])]


def test_a_new_file_outside_the_workspace_is_still_refused(ws, monkeypatch):
    _pin(monkeypatch, ws)
    _initialize()
    is_error, payload = _scan(["../outside/new.py"])
    assert is_error and "path traversal blocked" in payload["error"]
    assert _rows(ws) == []


def _hex_revision(value):
    import re
    assert isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value), value
    return value


def test_every_registered_host_records_the_same_rules_revision(ws, monkeypatch, clock):
    """Slot profiles differ by host. The row's rules_revision does not."""
    from aegis_core.hosts import HOSTS

    _pin(monkeypatch, ws)
    rule = ws / ".aegis" / "rules" / "traps" / "trap-x.md"
    rule.write_text(dump_frontmatter(
        {"id": "trap-x", "type": "trap", "target_paths": ["src/*.py"], "hypothesis": "h", "prediction": "p"},
        body="Use ${SLOT.TOOL_READ}.\n",
    ), encoding="utf-8")
    guidances = []
    for host in HOSTS:
        monkeypatch.setattr(server, "env_client", lambda host_id=host.id: host_id)
        _initialize("claude-code")
        is_error, payload = _scan(["src/a.py"])
        assert not is_error, payload
        guidances.append(payload.get("guidance"))
        assert _rows(ws)[-1]["host"] == host.id
    revisions = [_hex_revision(row["rules_revision"]) for row in _rows(ws)]
    assert revisions == [revisions[0]] * len(HOSTS)
    assert len(set(guidances)) > 1


@pytest.mark.parametrize("mutate", ["text", "target_paths", "forbid_ast", "enforcement", "add", "retire"])
def test_a_changed_served_rule_writes_a_new_row_at_once(ws, monkeypatch, clock, mutate):
    _pin(monkeypatch, ws)
    _initialize()
    assert _scan(["src/a.py"])[0] is False
    path = ws / ".aegis" / "rules" / "traps" / "trap-x.md"
    base = {"id": "trap-x", "type": "trap", "target_paths": ["src/*.py"], "hypothesis": "h", "prediction": "p"}
    if mutate == "text":
        path.write_text(dump_frontmatter(base, body="Body changed\n"), encoding="utf-8")
    elif mutate == "target_paths":
        path.write_text(dump_frontmatter({**base, "target_paths": ["src/**"]}, body="Body\n"), encoding="utf-8")
    elif mutate == "forbid_ast":
        path.write_text(dump_frontmatter({**base, "forbid_ast": {"calls": ["eval"]}}, body="Body\n"), encoding="utf-8")
    elif mutate == "enforcement":
        path.write_text(dump_frontmatter({**base, "enforcement": "gate"}, body="Body\n"), encoding="utf-8")
    elif mutate == "add":
        (path.parent / "trap-y.md").write_text(dump_frontmatter(
            {**base, "id": "trap-y"}, body="Body\n"), encoding="utf-8")
    else:
        path.unlink()
    assert _scan(["src/a.py"], 2)[0] is False
    rows = _rows(ws)
    assert len(rows) == 2
    assert _hex_revision(rows[0]["rules_revision"]) != _hex_revision(rows[1]["rules_revision"])


def test_a_change_and_change_back_inside_the_window_writes_three_rows(ws, monkeypatch, clock):
    _pin(monkeypatch, ws)
    _initialize()
    path = ws / ".aegis" / "rules" / "traps" / "trap-x.md"
    original = path.read_bytes()
    assert _scan(["src/a.py"])[0] is False
    path.write_bytes(original.replace(b"Body\n", b"Other\n"))
    assert _scan(["src/a.py"], 2)[0] is False
    path.write_bytes(original)
    assert _scan(["src/a.py"], 3)[0] is False
    rows = _rows(ws)
    assert len(rows) == 3
    assert rows[0]["rules_revision"] == rows[2]["rules_revision"] != rows[1]["rules_revision"]


def test_an_unchanged_rule_set_records_one_row_with_a_rules_revision(ws, monkeypatch, clock):
    _pin(monkeypatch, ws)
    _initialize()
    assert _scan(["src/a.py"])[0] is False
    assert _scan(["src/a.py"], 2)[0] is False
    rows = _rows(ws)
    assert len(rows) == 1
    _hex_revision(rows[0]["rules_revision"])


_BAD_REVISIONS = [
    "",
    "A" * 64,
    "g" * 64,
    "a" * 63,
    "a" * 65,
    "line-one\nline-two-not-a-single-joined-revision",
    "not-a-digest",
    12345,
    b"a" * 64,
]


@pytest.mark.parametrize("bad", _BAD_REVISIONS, ids=[
    "empty", "upper", "nonhex", "short", "long", "multiline", "words", "int", "bytes",
])
def test_record_refuses_a_malformed_rules_revision_and_writes_nothing(ws, bad):
    scan_compliance.record(ws, "scan", host="claude-code", session="s", files=["src/a.py"])
    path = ws / ".aegis" / "state" / "activity.jsonl"
    before = path.read_bytes()
    with pytest.raises(ValueError) as err:
        scan_compliance.record(
            ws, "scan", host="claude-code", session="s2", files=["src/a.py"], rules_revision=bad)
    message = str(err.value)
    assert message == "rules_revision must be 64 lower-case hex digits"
    assert "\n" not in message
    shown = bad.decode("ascii", "replace") if isinstance(bad, bytes) else str(bad)
    assert not shown or shown not in message
    assert path.read_bytes() == before


def test_record_writes_rules_revision_only_when_a_value_is_given(ws):
    omitted = scan_compliance.record(
        ws, "scan", host="claude-code", session="s0", files=["src/a.py"], rules_revision=None)
    assert "rules_revision" not in omitted
    good = "ab" * 32
    written = scan_compliance.record(
        ws, "scan", host="claude-code", session="s1", files=["src/a.py"], rules_revision=good)
    assert written["rules_revision"] == good
    assert [row["rules_revision"] if "rules_revision" in row else None for row in _rows(ws)] == [None, good]


def test_two_sessions_record_rules_revisions_at_the_same_time(ws):
    import threading

    revision = "cd" * 32
    barrier = threading.Barrier(2)
    errors = []

    def write(session):
        try:
            barrier.wait(5)
            scan_compliance.record(
                ws, "scan", host="claude-code", session=session, files=["src/a.py"], rules_revision=revision)
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=write, args=(name,)) for name in ("s-1", "s-2")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
        assert thread.is_alive() is False
    assert errors == []
    rows = _rows(ws)
    assert sorted(row["session"] for row in rows) == ["s-1", "s-2"]
    assert {row["rules_revision"] for row in rows} == {revision}


def test_a_plain_dictionary_result_records_no_rules_revision(ws):
    from aegis_core.workspace.base import Workspace
    from aegis_mcp.handlers.core import _record_scan

    _record_scan(Workspace(root=ws), {"_session": "sess", "_host": "claude-code"}, ["src/a.py"], {"guidance": "plain"})
    (row,) = _rows(ws)
    assert row["files"] == ["src/a.py"] and "rules_revision" not in row


def test_a_bad_revision_on_the_result_does_not_fail_the_scan_and_is_retried(ws, capsys):
    from aegis_core.guidance_projection import GuidanceResult
    from aegis_core.workspace.base import Workspace
    from aegis_mcp.handlers.core import _record_scan

    class _Result(GuidanceResult):
        def __init__(self, revision):
            super().__init__({})
            self._revision = revision

        def with_registry(self, registry):
            return self

        def ruleset_revision(self):
            return self._revision

    workspace = Workspace(root=ws)
    args = {"_session": "sess", "_host": "claude-code"}
    _record_scan(workspace, args, ["src/a.py"], _Result("nope"))
    assert _rows(ws) == []
    err = capsys.readouterr().err
    assert "scan event not recorded" in err and "nope" not in err
    assert err.split("scan event not recorded:", 1)[-1].count("\n") == 1
    good = "ef" * 32
    _record_scan(workspace, args, ["src/a.py"], _Result(good))
    (row,) = _rows(ws)
    assert row["rules_revision"] == good
