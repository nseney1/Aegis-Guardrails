"""`aegis hook run pre-tool --host <h>`: the per-host PreToolUse handler (v4.1 spec §2).

Contract on every host: one JSON payload on stdin, and exit
- 0 to allow, and on any internal error, the 5 s deadline, an unusable payload, an
  unknown host or event, or an ungoverned workspace (fail-open is the design);
- 2 to block on Claude Code and Codex CLI, with the reason on stderr and nothing
  on stdout;
- 0 to block on Antigravity (agy 1.6.7), with one stdout line
  ``{"decision": "deny", "reason": <reason>}`` and that same reason on stderr.
  Every other outcome writes nothing on stdout.

Scan-before-edit: an edit passes when one scan row (any host or session, the CLI's
included) names every edited path within jit.scan_window_s; otherwise every host
refuses. Files under ``.aegis/rules/`` are only recorded. Destructive guard: the
block set blocks, the record set is recorded. Each outcome is an events-log row:
scan_gate{result}, guard_match{tier, action}.
Payload shapes follow the host docs (cited in tests/unit/core/test_hook_events.py).
"""
from __future__ import annotations

import codecs
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from functools import wraps
import gc
import io
import json
import os
from pathlib import Path
import shlex
import signal
import subprocess
import sys
from threading import Barrier
import time
from types import SimpleNamespace

import pytest

from aegis_cli import cli
from aegis_cli.hooks import pretool, runtime
from aegis_core import events, scan_compliance

REPO = next(p for p in Path(__file__).resolve().parents if (p / "pyproject.toml").exists())
NOW = datetime(2026, 10, 16, 12, 0, 0, tzinfo=timezone.utc)


@pytest.fixture
def ws(tmp_path) -> Path:
    root = tmp_path / "ws"
    (root / ".aegis" / "rules").mkdir(parents=True)
    (root / "src").mkdir()
    (root / "src" / "a.py").write_text("a\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    return root.resolve()


# Claude Code: https://code.claude.com/docs/en/hooks (PreToolUse input).
def claude(ws: Path, tool: str, tool_input: dict, cwd=None) -> dict:
    return {"session_id": "s", "transcript_path": "t", "cwd": str(cwd or ws), "permission_mode": "default",
            "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input,
            "tool_use_id": "toolu_1"}


# Codex CLI: https://learn.chatgpt.com/docs/hooks; source rust-v0.162.1 (hooks/src/schema.rs).
def codex(ws: Path, tool: str, command: str) -> dict:
    return {"session_id": "s", "turn_id": "t", "transcript_path": "t", "cwd": str(ws), "model": "m",
            "hook_event_name": "PreToolUse", "permission_mode": "default", "tool_name": tool,
            "tool_input": {"command": command}, "tool_use_id": "call_1"}


# Antigravity PreToolUse stdin as agy 1.6.7 sends it. lastUserInput is the user's prompt
# and is never a command. write_file and edit_file carry Path; Edits is not a path.
def agy(ws: Path, name: str, args: dict, **extra) -> dict:
    payload = {
        "artifactDirectoryPath": str(ws / "artifacts"),
        "conversationId": "c-1",
        "cwd": str(ws),
        "hookEventName": "PreToolUse",
        "lastUserInput": "please tidy the readme",
        "modelName": "m",
        "rootConversationId": "root-1",
        "stepIdx": 3,
        "toolCall": {"args": args, "id": "tc-1", "name": name},
        "transcriptPath": str(ws / "transcript.jsonl"),
        "workspacePaths": [str(ws)],
    }
    payload.update(extra)
    return payload


_PUSH_REASON = (
    "aegis: blocked git-push-force: force push (--force, -f, --force-with-lease) "
    "overwrites the remote branch. If it is intended, ask the user to run it."
)
_DD_REASON = (
    "aegis: blocked dd-device: dd of=/dev/... overwrites a device. "
    "If it is intended, ask the user to run it."
)
_RM_REASON = (
    "aegis: blocked rm-recursive-dangerous: recursive rm of /, ~, $HOME, *, . or ... "
    "If it is intended, ask the user to run it."
)
_SCAN_REASON = "aegis: call aegis_scan with src/a.py before editing (or run: aegis scan src/a.py)"


def _deny_line(reason: str) -> str:
    """The one stdout line agy 1.6.7 obeys. Hand-built from the reason, not from the handler."""
    return json.dumps({"decision": "deny", "reason": reason}) + "\n"


def _run(capsys, host, payload, environ=None, now=NOW):
    data = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
    code = pretool.run_pre_tool(host, data, environ or {}, now=now)
    out, err = capsys.readouterr()
    return code, out, err


def _events(ws: Path, kind=None):
    return [(r["event"], r.get("host"), r["result"], r["detail"]) for r in events.read(ws, kind).rows]


def _scan_row(ws: Path, files, host="claude-code", ago=0):
    scan_compliance.record(ws, "scan", host=host, session="s-1", files=files)
    if ago:  # age the row: rewrite its timestamp
        path = scan_compliance.activity_path(ws)
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        rows[-1]["ts"] = (NOW - timedelta(seconds=ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
        path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")


def _fresh_row(ws: Path, files, host="claude-code"):
    path = scan_compliance.activity_path(ws)
    path.parent.mkdir(parents=True, exist_ok=True)
    row = {"v": 1, "ts": NOW.strftime("%Y-%m-%dT%H:%M:%SZ"), "event": "scan", "host": host,
           "session": "s-1", "files": files}
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(row) + "\n")


# ── scan-before-edit ─────────────────────────────────────────────────────────

def test_claude_blocks_an_edit_nobody_scanned(ws, capsys):
    code, out, err = _run(capsys, "claude-code", claude(ws, "Write", {"file_path": str(ws / "src" / "a.py"), "content": "x"}))
    assert (code, out) == (2, "")
    assert err == "aegis: call aegis_scan with src/a.py before editing (or run: aegis scan src/a.py)\n"
    assert _events(ws) == [("scan_gate", "claude-code", "block", {"paths": 1})]


def test_codex_blocks_an_unscanned_patch_naming_every_path(ws, capsys):
    patch = "*** Begin Patch\n*** Update File: src/a.py\n@@\n-a\n+b\n*** Add File: src/my new.py\n+x\n*** End Patch\n"
    code, out, err = _run(capsys, "codex-cli", codex(ws, "apply_patch", patch))
    assert (code, out) == (2, "")
    assert err == ("aegis: call aegis_scan with src/a.py 'src/my new.py' before editing "
                   "(or run: aegis scan src/a.py 'src/my new.py')\n")
    assert _events(ws) == [("scan_gate", "codex-cli", "block", {"paths": 2})]


def test_a_codex_apply_patch_heredoc_is_gated_as_an_edit(ws, capsys):
    command = "apply_patch <<'EOF'\n*** Begin Patch\n*** Update File: src/a.py\n@@\n-a\n+b\n*** End Patch\nEOF\n"
    code, _, err = _run(capsys, "codex-cli", codex(ws, "Bash", command))
    assert code == 2 and "aegis scan src/a.py" in err


def test_a_pure_quoted_apply_patch_heredoc_with_destructive_diff_line_is_only_scan_gated(ws, capsys):
    command = (
        "apply_patch <<'EOF'\n"
        "*** Begin Patch\n"
        "*** Update File: a.sh\n"
        "@@\n"
        "+git reset --hard\n"
        "*** End Patch\n"
        "EOF"
    )
    code, out, err = _run(capsys, "codex-cli", codex(ws, "Bash", command))
    assert (code, out) == (2, "")
    assert "aegis scan a.sh" in err
    assert _events(ws) == [("scan_gate", "codex-cli", "block", {"paths": 1})]
    _fresh_row(ws, ["a.sh"], host="codex-cli")
    assert _run(capsys, "codex-cli", codex(ws, "Bash", command)) == (0, "", "")
    assert _events(ws)[-1] == ("scan_gate", "codex-cli", "pass", {"paths": 1})


@pytest.mark.parametrize("command", [
    "apply_patch <<'EOF'\n*** Begin Patch\n*** Add File: a.py\n+x = 1\n*** End Patch\nEOF\ngit reset --hard",
    "apply_patch <<'EOF' && git reset --hard\n*** Begin Patch\n*** Add File: a.py\n+x = 1\n*** End Patch\nEOF",
    "apply_patch '*** Begin Patch\n*** Add File: a.py\n+x = 1\n*** End Patch' && git reset --hard",
    "apply_patch <<EOF\n*** Begin Patch\n*** Add File: a.py\n+$(git reset --hard)\n*** End Patch\nEOF",
    'apply_patch <<EOF\n*** Begin Patch\n*** Add File: a.py\n+$(echo ")" && git reset --hard)\n*** End Patch\nEOF',
])
def test_codex_apply_patch_command_chaining_and_unquoted_substitutions_are_blocked_by_guard(ws, capsys, command):
    _fresh_row(ws, ["a.py"], host="codex-cli")
    code, out, err = _run(capsys, "codex-cli", codex(ws, "Bash", command))
    assert (code, out) == (2, "")
    assert err.startswith("aegis: blocked git-reset-hard")
    assert _events(ws) == [("guard_match", "codex-cli", "block", {"tier": "block", "action": "block", "rule": "git-reset-hard"})]


def test_a_compound_benign_apply_patch_command_is_still_gated_by_scan_before_edit(ws, capsys):
    command = (
        "apply_patch <<'EOF'\n"
        "*** Begin Patch\n"
        "*** Add File: a.py\n"
        "+x = 1\n"
        "*** End Patch\n"
        "EOF\n"
        "echo done"
    )
    code, out, err = _run(capsys, "codex-cli", codex(ws, "Bash", command))
    assert (code, out) == (2, "")
    assert "aegis scan a.py" in err
    assert _events(ws) == [("scan_gate", "codex-cli", "block", {"paths": 1})]
    _fresh_row(ws, ["a.py"], host="codex-cli")
    assert _run(capsys, "codex-cli", codex(ws, "Bash", command)) == (0, "", "")
    assert _events(ws)[-1] == ("scan_gate", "codex-cli", "pass", {"paths": 1})


@pytest.mark.parametrize("tool,args", [
    ("edit_file", {"Path": "src/a.py", "Edits": [{"old": "a", "new": "b"}]}),
    ("write_file", {"Path": None}),  # filled with the absolute path below when Path is None
    ("write_to_file", {"TargetFile": "src/a.py"}),
])
def test_agy_refuses_an_unscanned_edit_and_passes_the_same_edit_after_a_scan(ws, capsys, tool, args):
    if args.get("Path") is None and "TargetFile" not in args:
        args = {"Path": str(ws / "src" / "a.py")}
    payload = agy(ws, tool, args)
    code, out, err = _run(capsys, "antigravity", payload)
    assert code == 0
    assert out == _deny_line(_SCAN_REASON)
    assert err == _SCAN_REASON + "\n"
    assert json.loads(out) == {"decision": "deny", "reason": _SCAN_REASON}
    assert _events(ws) == [("scan_gate", "antigravity", "block", {"paths": 1})]
    _fresh_row(ws, ["src/a.py"])
    assert _run(capsys, "antigravity", payload) == (0, "", "")
    assert _events(ws)[-1] == ("scan_gate", "antigravity", "pass", {"paths": 1})


@pytest.mark.parametrize("host", ["claude-code", "codex-cli", "antigravity", scan_compliance.CLI_HOST])
def test_a_scan_row_from_any_host_lets_the_edit_pass(ws, capsys, host):
    _fresh_row(ws, ["src/a.py", "src/b.py"], host=host)
    payload = claude(ws, "Edit", {"file_path": str(ws / "src" / "a.py"), "old_string": "a", "new_string": "b"})
    assert _run(capsys, "claude-code", payload) == (0, "", "")
    assert _events(ws) == [("scan_gate", "claude-code", "pass", {"paths": 1})]


def test_a_scan_older_than_the_window_no_longer_counts(ws, capsys):
    _scan_row(ws, ["src/a.py"], ago=3601)
    payload = claude(ws, "Write", {"file_path": str(ws / "src" / "a.py")})
    assert _run(capsys, "claude-code", payload)[0] == 2
    (ws / ".aegis" / "config.json").write_text(json.dumps({"jit": {"scan_window_s": 7200}}), encoding="utf-8")
    assert _run(capsys, "claude-code", payload)[0] == 0


def test_the_real_clock_is_used_without_an_injected_one(ws, capsys):
    scan_compliance.record(ws, "scan", host="cli", session="c", files=["src/a.py"])
    payload = claude(ws, "Write", {"file_path": str(ws / "src" / "a.py")})
    assert _run(capsys, "claude-code", payload, now=None) == (0, "", "")


def test_a_notebook_edit_is_gated_on_its_notebook_path(ws, capsys):
    payload = claude(ws, "NotebookEdit", {"notebook_path": str(ws / "nb.ipynb"), "new_source": "x"})
    code, _, err = _run(capsys, "claude-code", payload)
    assert code == 2 and "aegis_scan with nb.ipynb" in err


def test_an_edit_outside_the_workspace_is_not_gated(ws, tmp_path, capsys):
    payload = claude(ws, "Write", {"file_path": str(tmp_path / "elsewhere.py")})
    assert _run(capsys, "claude-code", payload) == (0, "", "")
    assert _events(ws) == []


def test_only_the_paths_inside_the_workspace_are_gated(ws, tmp_path, capsys):
    patch = f"*** Begin Patch\n*** Add File: {tmp_path / 'out.py'}\n+x\n*** Update File: src/a.py\n*** End Patch\n"
    _fresh_row(ws, ["src/a.py"])
    assert _run(capsys, "codex-cli", codex(ws, "apply_patch", patch)) == (0, "", "")


def test_an_agy_relative_target_resolves_against_the_workspace_path(ws, capsys):
    _fresh_row(ws, ["src/a.py"])
    assert _run(capsys, "antigravity", agy(ws, "replace_file_content", {"TargetFile": "src/a.py"})) == (0, "", "")
    assert _events(ws) == [("scan_gate", "antigravity", "pass", {"paths": 1})]


def test_claude_resolves_the_workspace_from_its_project_dir_before_the_cwd(ws, tmp_path, capsys):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    payload = claude(ws, "Write", {"file_path": str(ws / "src" / "a.py")}, cwd=elsewhere)
    assert _run(capsys, "claude-code", payload)[0] == 0  # the cwd alone governs nothing
    assert _run(capsys, "claude-code", payload, {"CLAUDE_PROJECT_DIR": str(ws)})[0] == 2


def test_the_governed_root_is_the_nearest_aegis_directory(ws, capsys):
    """A workspace in a monorepo package: paths are relative to it, rows are its own."""
    pkg = ws / "pkg"
    (pkg / ".aegis").mkdir(parents=True)
    (pkg / "sub").mkdir()
    _fresh_row(pkg, ["sub/m.py"])
    payload = claude(ws, "Write", {"file_path": str(pkg / "sub" / "m.py")}, cwd=pkg / "sub")
    assert _run(capsys, "claude-code", payload) == (0, "", "")
    assert _events(pkg) == [("scan_gate", "claude-code", "pass", {"paths": 1})]


def test_an_edit_through_a_symlink_is_gated_on_its_target(ws, capsys):
    from tests.conftest import symlink_or_skip

    symlink_or_skip(ws / "src" / "a.py", ws / "src" / "link.py")
    _fresh_row(ws, ["src/a.py"])
    assert _run(capsys, "claude-code", claude(ws, "Edit", {"file_path": str(ws / "src" / "link.py")}))[0] == 0


# A broken rule file makes every scan fail closed (no scan row), so blocking its repair
# would leave the gate unsatisfiable: edits of the rules tree are recorded, never blocked.

@pytest.mark.parametrize("host", ["claude-code", "codex-cli", "antigravity"])
def test_an_unscanned_edit_of_a_rule_file_is_recorded_not_blocked(ws, capsys, host):
    rule = ws / ".aegis" / "rules" / "traps" / "trap-x.md"
    if host == "claude-code":
        payload = claude(ws, "Edit", {"file_path": str(rule), "old_string": "a", "new_string": "b"})
    elif host == "codex-cli":
        payload = codex(ws, "apply_patch", "*** Begin Patch\n*** Update File: .aegis/rules/traps/trap-x.md\n@@\n-a\n+b\n*** End Patch\n")
    else:
        payload = agy(ws, "edit_file", {"Path": ".aegis/rules/traps/trap-x.md"})
    assert _run(capsys, host, payload) == (0, "", "")
    assert _events(ws) == [("scan_gate", host, "record", {"paths": 1})]


def test_a_scanned_rule_edit_passes(ws, capsys):
    _fresh_row(ws, [".aegis/rules/traps/trap-x.md"])
    payload = claude(ws, "Write", {"file_path": str(ws / ".aegis" / "rules" / "traps" / "trap-x.md")})
    assert _run(capsys, "claude-code", payload) == (0, "", "")
    assert _events(ws) == [("scan_gate", "claude-code", "pass", {"paths": 1})]


def test_a_patch_of_a_rule_and_a_source_file_is_gated_on_the_source_file(ws, capsys):
    patch = ("*** Begin Patch\n*** Update File: .aegis/rules/traps/trap-x.md\n@@\n-a\n+b\n"
             "*** Update File: src/a.py\n@@\n-a\n+b\n*** End Patch\n")
    code, out, err = _run(capsys, "codex-cli", codex(ws, "apply_patch", patch))
    assert (code, out) == (2, "")
    assert err == "aegis: call aegis_scan with src/a.py before editing (or run: aegis scan src/a.py)\n"
    _fresh_row(ws, ["src/a.py"])
    assert _run(capsys, "codex-cli", codex(ws, "apply_patch", patch)) == (0, "", "")
    assert [e[2] for e in _events(ws)] == ["block", "record"]


@pytest.mark.parametrize("name", [".aegis/config.json", ".aegis/rulesx/a.md", "rules/a.md", "src/rules/a.md"])
def test_other_paths_near_the_rules_tree_are_still_gated(ws, capsys, name):
    assert _run(capsys, "claude-code", claude(ws, "Write", {"file_path": str(ws / name)}))[0] == 2


def test_a_broken_rule_file_can_be_repaired_through_the_hook(ws, home):
    """The deadlock: the scan of the broken rule fails closed and records nothing, and the
    Edit that would repair it must still be allowed."""
    broken = ws / ".aegis" / "rules" / "traps" / "trap-broken.md"
    broken.parent.mkdir(parents=True, exist_ok=True)
    broken.write_text("---\nid: [unclosed\n---\nbody\n", encoding="utf-8")
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home))
    env["PYTHONPATH"] = os.pathsep.join(p for p in (str(REPO), env.get("PYTHONPATH", "")) if p)
    env.pop("AEGIS_WORKSPACE", None)
    scan = subprocess.run([sys.executable, "-m", "aegis_cli", "scan", ".aegis/rules/traps/trap-broken.md"],
                          cwd=str(ws), env=env, capture_output=True, timeout=60)
    assert scan.returncode == 1 and b"cannot be served" in scan.stderr
    assert not scan_compliance.activity_path(ws).exists()
    payload = claude(ws, "Edit", {"file_path": str(broken), "old_string": "[unclosed", "new_string": "trap-broken"})
    proc = _cli(["pre-tool", "--host", "claude-code"], payload, ws, home)
    assert (proc.returncode, proc.stdout, proc.stderr) == (0, b"", b"")


# ── destructive-command guard ────────────────────────────────────────────────

@pytest.mark.parametrize("host,payload_of,expected", [
    ("claude-code", lambda ws, c: claude(ws, "Bash", {"command": c}), 2),
    ("claude-code", lambda ws, c: claude(ws, "PowerShell", {"command": c}), 2),
    ("codex-cli", lambda ws, c: codex(ws, "Bash", c), 2),
])
def test_a_block_set_command_is_blocked_with_the_hosts_exit_code(ws, capsys, host, payload_of, expected):
    code, out, err = _run(capsys, host, payload_of(ws, "git push --force origin feat"))
    assert (code, out) == (expected, "")
    assert err.startswith("aegis: blocked git-push-force: force push") and err.endswith("\n")
    assert _events(ws) == [("guard_match", host, "block", {"tier": "block", "action": "block", "rule": "git-push-force"})]


@pytest.mark.parametrize("host,payload_of,expected", [
    ("claude-code", lambda ws, c: claude(ws, "Bash", {"command": c}), 2),
    ("codex-cli", lambda ws, c: codex(ws, "Bash", c), 2),
])
def test_a_dd_device_spelled_with_a_double_slash_is_blocked(ws, capsys, host, payload_of, expected):
    code, out, err = _run(capsys, host, payload_of(ws, "dd if=image.iso of=//dev/sda bs=4M"))
    assert (code, out) == (expected, "")
    assert err.startswith("aegis: blocked dd-device: ")
    assert _events(ws) == [("guard_match", host, "block", {"tier": "block", "action": "block", "rule": "dd-device"})]


@pytest.mark.parametrize("host,payload_of", [
    ("claude-code", lambda ws, c: claude(ws, "Bash", {"command": c})),
    ("codex-cli", lambda ws, c: codex(ws, "Bash", c)),
    ("antigravity", lambda ws, c: agy(ws, "run_command", {"CommandLine": c})),
])
def test_a_record_set_command_runs_and_is_recorded(ws, capsys, host, payload_of):
    assert _run(capsys, host, payload_of(ws, "git merge lane/x")) == (0, "", "")
    assert _events(ws) == [("guard_match", host, "record", {"tier": "record", "action": "record", "rule": "git-merge"})]


@pytest.mark.parametrize("host,payload_of", [
    ("claude-code", lambda ws, c: claude(ws, "Bash", {"command": c})),
    ("codex-cli", lambda ws, c: codex(ws, "Bash", c)),
    ("antigravity", lambda ws, c: agy(ws, "run_command", {"CommandLine": c})),
])
def test_destructive_sql_in_a_client_heredoc_runs_and_is_recorded(ws, capsys, host, payload_of):
    command = "psql -d app <<'EOF'\nDROP TABLE users;\nEOF\n"
    assert _run(capsys, host, payload_of(ws, command)) == (0, "", "")
    assert _events(ws) == [("guard_match", host, "record", {"tier": "record", "action": "record", "rule": "sql-destructive"})]


def test_a_command_line_git_alias_for_a_force_push_is_blocked(ws, capsys):
    code, out, err = _run(capsys, "claude-code", claude(ws, "Bash", {"command": "git -c alias.p='push -f' p origin feat"}))
    assert (code, out) == (2, "")
    assert err.startswith("aegis: blocked git-push-force: force push")
    assert _events(ws) == [("guard_match", "claude-code", "block", {"tier": "block", "action": "block", "rule": "git-push-force"})]


@pytest.mark.parametrize("command", ["git status", "rm -rf build/", "", "   ", "git reset --hard 'unclosed"])
def test_other_empty_or_unparseable_commands_pass_silently_and_unrecorded(ws, capsys, command):
    assert _run(capsys, "claude-code", claude(ws, "Bash", {"command": command})) == (0, "", "")
    assert _events(ws) == []


def test_a_read_only_tool_passes_without_a_trace(ws, capsys):
    assert _run(capsys, "claude-code", claude(ws, "Read", {"file_path": str(ws / "src" / "a.py")})) == (0, "", "")
    assert _run(capsys, "antigravity", agy(ws, "view_file", {"AbsolutePath": str(ws / "src" / "a.py")})) == (0, "", "")
    assert _events(ws) == []


@pytest.mark.parametrize("command,reason,rule", [
    ("git push --force origin feat", _PUSH_REASON, "git-push-force"),
    ("dd if=image.iso of=//dev/sda bs=4M", _DD_REASON, "dd-device"),
])
def test_agy_block_set_command_is_one_deny_line_and_exit_0(ws, capsys, command, reason, rule):
    code, out, err = _run(capsys, "antigravity", agy(ws, "run_command", {"CommandLine": command}))
    assert code == 0
    assert out == _deny_line(reason)
    assert out.count("\n") == 1
    assert list(json.loads(out)) == ["decision", "reason"]
    assert json.loads(out)["reason"] == reason
    assert err == reason + "\n"
    assert command not in out and command not in err
    assert _events(ws) == [("guard_match", "antigravity", "block",
                            {"tier": "block", "action": "block", "rule": rule})]


def test_an_antigravity_denial_flushes_the_json_line_before_stderr_and_the_event(ws, monkeypatch):
    seen = []

    class _Out:
        def write(self, data):
            seen.append(("stdout", data))
            return len(data)

        def flush(self):
            seen.append(("stdout", "flush"))

    class _Err:
        def write(self, data):
            seen.append(("stderr", data))
            return len(data)

        def flush(self):
            seen.append(("stderr", "flush"))

    monkeypatch.setattr(pretool, "sys", SimpleNamespace(stdout=_Out(), stderr=_Err(), stdin=sys.stdin))
    real_append = events.append

    def spy(*args, **kwargs):
        seen.append(("event",))
        return real_append(*args, **kwargs)

    monkeypatch.setattr(events, "append", spy)
    code = pretool.run_pre_tool(
        "antigravity",
        json.dumps(agy(ws, "run_command", {"CommandLine": "git push --force origin feat"})).encode(),
        {},
        now=NOW,
    )
    assert code == 0
    assert seen[:5] == [
        ("stdout", _deny_line(_PUSH_REASON)),
        ("stdout", "flush"),
        ("stderr", _PUSH_REASON + "\n"),
        ("stderr", "flush"),
        ("event",),
    ]


def test_an_antigravity_refusal_does_not_stick_to_the_next_call(ws, capsys):
    code, out, err = _run(capsys, "antigravity", agy(ws, "run_command", {"CommandLine": "git push --force origin feat"}))
    assert (code, out, err) == (0, _deny_line(_PUSH_REASON), _PUSH_REASON + "\n")
    assert _run(capsys, "antigravity", agy(ws, "run_command", {"CommandLine": "git status"})) == (0, "", "")


def test_agy_writes_nothing_when_the_call_is_not_a_refusal(ws, capsys, tmp_path):
    assert _run(capsys, "antigravity", agy(ws, "run_command", {"CommandLine": "git status"})) == (0, "", "")
    assert _run(capsys, "antigravity", agy(ws, "run_command", {"CommandLine": "git merge lane/x"})) == (0, "", "")
    assert _events(ws) == [("guard_match", "antigravity", "record",
                            {"tier": "record", "action": "record", "rule": "git-merge"})]
    assert _run(capsys, "antigravity", b"\xff\xfe") == (0, "", "")
    assert _run(capsys, "antigravity", agy(ws, "read_file", {"Path": "src/a.py"})) == (0, "", "")
    assert _run(capsys, "antigravity", agy(ws, "list_dir", {"Path": "src"})) == (0, "", "")
    plain = tmp_path / "plain"
    plain.mkdir()
    subprocess.run(["git", "init", "-q", str(plain)], check=True)
    assert _run(capsys, "antigravity", agy(plain, "run_command", {"CommandLine": "rm -rf /"})) == (0, "", "")
    assert not (plain / ".aegis").exists()


def test_an_agy_edit_outside_the_workspace_is_left_alone(ws, tmp_path, capsys):
    payload = agy(ws, "write_file", {"Path": str(tmp_path / "elsewhere.py"), "Content": "x"})
    assert _run(capsys, "antigravity", payload) == (0, "", "")
    assert _events(ws) == []


def test_a_prompt_that_names_a_blocked_command_does_not_refuse_a_harmless_call(ws, capsys):
    prompt = "git push --force origin main\nrm -rf /\n"
    payload = agy(ws, "run_command", {"CommandLine": "git status"}, lastUserInput=prompt)
    code, out, err = _run(capsys, "antigravity", payload)
    assert (code, out, err) == (0, "", "")
    assert _events(ws) == []
    assert "git push" not in out and "git push" not in err
    assert "rm -rf" not in out and "rm -rf" not in err


class _ClosedStdout:
    def write(self, data):
        raise OSError(5, "stdout closed")

    def flush(self):
        raise OSError(5, "stdout closed")


def test_an_unwritable_stdout_allows_the_antigravity_call_with_no_block_trace(ws, capsys, monkeypatch):
    stderr = io.StringIO()
    monkeypatch.setattr(pretool, "sys", SimpleNamespace(stdout=_ClosedStdout(), stderr=stderr, stdin=sys.stdin))
    code = pretool.run_pre_tool(
        "antigravity",
        json.dumps(agy(ws, "run_command", {"CommandLine": "git push --force origin feat"})).encode(),
        {},
        now=NOW,
    )
    captured = capsys.readouterr()
    assert code == 0
    assert stderr.getvalue() == ""
    assert captured == ("", "")
    assert _events(ws) == []


@pytest.mark.timing
@pytest.mark.skipif(not hasattr(signal, "setitimer"), reason="the deadline uses SIGALRM (POSIX)")
def test_a_passed_antigravity_deadline_allows_with_an_empty_stdout(ws, capsys, monkeypatch):
    monkeypatch.setattr(pretool, "DEADLINE_SECONDS", 0.2)
    monkeypatch.setattr(scan_compliance, "scan_covers", lambda *a, **k: time.sleep(5))
    code, out, err = _run(capsys, "antigravity", agy(ws, "edit_file", {"Path": "src/a.py"}))
    assert (code, out, err) == (0, "", "")
    assert _events(ws) == []


# ── fail-open ────────────────────────────────────────────────────────────────

def test_an_ungoverned_workspace_is_a_silent_no_op(tmp_path, capsys):
    plain = tmp_path / "plain"
    plain.mkdir()
    subprocess.run(["git", "init", "-q", str(plain)], check=True)
    assert _run(capsys, "claude-code", claude(plain, "Bash", {"command": "git push --force"})) == (0, "", "")
    assert _run(capsys, "claude-code", claude(plain, "Write", {"file_path": str(plain / "a.py")})) == (0, "", "")
    assert _run(capsys, "antigravity", agy(plain, "run_command", {"CommandLine": "rm -rf /"})) == (0, "", "")
    assert not (plain / ".aegis").exists()
    assert not (plain / ".git" / "aegis").exists()


def test_a_payload_without_a_workspace_is_a_silent_no_op(ws, capsys):
    payload = codex(ws, "Bash", "git push --force")
    del payload["cwd"]
    assert _run(capsys, "codex-cli", payload) == (0, "", "")


@pytest.mark.parametrize("data", [b"", b"   ", b"not json", b"[1, 2]", b'"Bash"', b"\xff\xfe\x00", b'{"tool_name": 3}'])
def test_an_unusable_payload_exits_0_silently(ws, capsys, data):
    assert _run(capsys, "claude-code", data) == (0, "", "")


@pytest.mark.parametrize("host", ["gemini-cli", "", "claude"])
def test_an_unknown_host_exits_0_silently(ws, capsys, host):
    assert _run(capsys, host, claude(ws, "Bash", {"command": "git push --force"})) == (0, "", "")
    assert _events(ws) == []


def test_an_oversized_payload_is_not_read_and_exits_0(ws, capsys, monkeypatch):
    monkeypatch.setattr(pretool, "MAX_PAYLOAD_BYTES", 64)
    payload = claude(ws, "Bash", {"command": "git push --force"})
    assert _run(capsys, "claude-code", payload) == (0, "", "")


class _ObservedHookBytes(bytes):
    """See dispatched bytes.decode only. Outcome cases cover codecs, str and text wrappers."""

    def __new__(cls, data, decode_calls):
        value = super().__new__(cls, data)
        value.decode_calls = decode_calls
        return value

    def decode(self, encoding="utf-8", errors="strict"):
        self.decode_calls.append(encoding)
        return super().decode(encoding, errors)


class RecordingHookStdin(io.BytesIO):
    """An in-memory witness with the non-seekable surface of piped stdin."""

    def __init__(self, data: bytes):
        super().__init__(data)
        self.reads = []
        self.decode_calls = []
        self.position = 0
        self.seek_attempts = []

    def seekable(self):
        return False

    def seek(self, offset, whence=0):
        self.seek_attempts.append((offset, whence))
        raise io.UnsupportedOperation("stdin is not seekable")

    def tell(self):
        raise io.UnsupportedOperation("stdin is not seekable")

    def _observe_bytes(self, data):
        self.position = super().tell()
        return _ObservedHookBytes(data, self.decode_calls)

    def read(self, size=-1):
        self.reads.append(("read", size))
        return self._observe_bytes(super().read(size))

    def read1(self, size=-1):
        self.reads.append(("read1", size))
        return self._observe_bytes(super().read1(size))

    def readinto(self, buffer):
        self.reads.append(("readinto", memoryview(buffer).nbytes))
        size = super().readinto(buffer)
        self.position = super().tell()
        return size

    def readinto1(self, buffer):
        self.reads.append(("readinto1", memoryview(buffer).nbytes))
        size = super().readinto1(buffer)
        self.position = super().tell()
        return size

    def readline(self, size=-1):
        self.reads.append(("readline", size))
        return self._observe_bytes(super().readline(size))

    def readlines(self, hint=-1):
        self.reads.append(("readlines", hint))
        lines = super().readlines(hint)
        self.position = super().tell()
        return lines

    def __iter__(self):
        self.reads.append(("iter", -1))
        return self

    def __next__(self):
        self.reads.append(("next", -1))
        line = self._observe_bytes(super().readline())
        if not line:
            raise StopIteration
        return line

    def getvalue(self):
        self.reads.append(("getvalue", -1))
        raise io.UnsupportedOperation("stdin does not expose its contents")

    def getbuffer(self):
        self.reads.append(("getbuffer", -1))
        raise io.UnsupportedOperation("stdin does not expose its contents")


def assert_hook_stdin_read(stream, limit, size):
    """The byte budget permits one sentinel byte before refusing oversized input."""
    assert stream.reads == [("read", limit + 1)], "unexpected stdin read request"
    assert stream.seek_attempts == [], "unexpected stdin seek"
    assert stream.position == min(size, limit + 1)
    if size > limit:
        assert stream.decode_calls == [], "oversized stdin reached bytes.decode"


HOOK_STDIN_EDGES = ("invalid-utf8-short", "bom-exact", "bom-over", "crlf-exact", "crlf-over", "split-utf8")
HOOK_STDIN_CONTROLS = (
    pytest.param("unbounded", "unexpected stdin read request", id="unbounded"),
    pytest.param("iterate", "unexpected stdin read request", id="iterate"),
    pytest.param("rewind", "unexpected stdin seek", id="rewind"),
    pytest.param("decode-reencode", "unexpected stdin decision", id="decode-reencode"),
)


def hook_stdin_edge(case, body):
    """Build a byte budget from the original input, ahead of any decoding."""
    if case == "invalid-utf8-short":
        return body.replace(b"marker", b"\xff"), len(body) + 8, False
    if case.startswith("bom-"):
        data = codecs.BOM_UTF8 + body
        return data, len(data) - (case == "bom-over"), case == "bom-exact"
    if case.startswith("crlf-"):
        data = b"\r\n" + body
        return data, len(data) - (case == "crlf-over"), case == "crlf-exact"
    assert case == "split-utf8"
    character = "€".encode("utf-8")
    data = body.replace(b"marker", character)
    return data, data.index(character) + 1, False


def hook_stdin_reader_control(reader, control):
    @wraps(reader)
    def wrapped(payload):
        limit = pretool.MAX_PAYLOAD_BYTES
        if control == "unbounded":
            return reader(payload.read())
        if control == "iterate":
            return reader(b"".join(payload))
        data = payload.read(limit + 1)
        if control == "rewind":
            payload.seek(0)
            return reader(payload)
        assert control == "decode-reencode"
        return reader(codecs.decode(data, "utf-8-sig", "replace").encode("utf-8"))

    return wrapped


@pytest.fixture
def run_hook_stdin(entry, ws, monkeypatch):
    monkeypatch.setattr(pretool, "os", SimpleNamespace(path=os.path, environ={"AEGIS_WORKSPACE": str(ws)}))
    args = SimpleNamespace(event="pre-tool", host="claude-code")

    def run(stdin):
        streams = SimpleNamespace(stdin=stdin, stdout=sys.stdout, stderr=sys.stderr)
        monkeypatch.setattr(pretool, "sys", streams)
        if entry == "direct":
            return pretool.run_hook_run(args)
        monkeypatch.setattr(cli, "sys", streams)
        monkeypatch.setattr(runtime, "sys", streams)
        argv = ["hook", "run", args.event, "--host", args.host]
        if entry == "parsed":
            argv = ["--workspace", str(ws), "--plain", *argv]
        return cli.main(argv)

    return run


def _check_hook_stdin(run, capsys, ws, data, limit, blocks, *, block=False):
    with RecordingHookStdin(data) as stream, io.TextIOWrapper(stream, encoding="utf-8") as stdin:
        code = run(stdin)
        assert_hook_stdin_read(stream, limit, len(data))
    out, err = capsys.readouterr()
    if block:
        assert (code, out, err) == (
            2, "", "aegis: blocked git-push-force: force push (--force, -f, --force-with-lease) "
            "overwrites the remote branch. If it is intended, ask the user to run it.\n",
        ), "unexpected stdin decision"
        blocks.append(("guard_match", "claude-code", "block",
                       {"tier": "block", "action": "block", "rule": "git-push-force"}))
    else:
        assert (code, out, err) == (0, "", ""), "unexpected stdin decision"
    assert _events(ws) == blocks


@pytest.mark.parametrize("encoding", ["ascii", "multibyte", "invalid-json", "invalid-utf8"])
@pytest.mark.parametrize("entry", ["direct", "registered", "parsed"])
def test_a_stdin_stream_is_read_up_to_the_cap_and_no_further(ws, capsys, monkeypatch, run_hook_stdin, encoding):
    payload = claude(ws, "Bash", {"command": "git push --force"})
    payload["session_id"] = "é" if encoding == "multibyte" else "marker"
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if encoding == "invalid-json":
        body = body[:-1]
    if encoding == "invalid-utf8":
        body = body.replace(b"marker", b"\xff")
    blocks = []
    _check_hook_stdin(run_hook_stdin, capsys, ws, b"", pretool.MAX_PAYLOAD_BYTES, blocks)

    limit = len(body) + 8
    monkeypatch.setattr(pretool, "MAX_PAYLOAD_BYTES", limit)
    for size in (limit - 1, limit, limit + 1, limit + 100):
        block = size <= limit and encoding in ("ascii", "multibyte")
        _check_hook_stdin(run_hook_stdin, capsys, ws, body.ljust(size), limit, blocks, block=block)

    with io.TextIOWrapper(io.BytesIO(), encoding="utf-8") as stdin:
        stdin.close()
        assert run_hook_stdin(stdin) == 0
    assert capsys.readouterr() == ("", "")
    assert _events(ws) == blocks


@pytest.mark.parametrize("case", HOOK_STDIN_EDGES)
@pytest.mark.parametrize("entry", ["direct", "registered", "parsed"])
def test_hook_stdin_uses_original_byte_budget(ws, capsys, monkeypatch, run_hook_stdin, case):
    payload = claude(ws, "Bash", {"command": "git push --force"})
    payload["session_id"] = "marker"
    body = json.dumps(payload).encode("utf-8")
    data, limit, block = hook_stdin_edge(case, body)
    monkeypatch.setattr(pretool, "MAX_PAYLOAD_BYTES", limit)
    _check_hook_stdin(run_hook_stdin, capsys, ws, data, limit, [], block=block)


@pytest.mark.parametrize("control, failure", HOOK_STDIN_CONTROLS)
@pytest.mark.parametrize("entry", ["direct", "registered", "parsed"])
def test_hook_stdin_witness_rejects_decorated_reader(ws, capsys, monkeypatch, run_hook_stdin, control, failure):
    body = json.dumps(claude(ws, "Bash", {"command": "git push --force"})).encode("utf-8")
    data, limit, _ = hook_stdin_edge("bom-over", body)
    if control in ("unbounded", "iterate"):
        data += b" extra bytes"
    monkeypatch.setattr(pretool, "MAX_PAYLOAD_BYTES", limit)
    monkeypatch.setattr(pretool, "read_hook_payload", hook_stdin_reader_control(pretool.read_hook_payload, control))
    with pytest.raises(AssertionError, match=failure):
        _check_hook_stdin(run_hook_stdin, capsys, ws, data, limit, [])


@pytest.mark.parametrize("error", [RuntimeError("boom"), KeyboardInterrupt(), SystemExit(2), MemoryError()])
def test_any_internal_error_exits_0_silently(ws, capsys, monkeypatch, error):
    def explode(*args, **kwargs):
        raise error

    monkeypatch.setattr(scan_compliance, "scan_covers", explode)
    assert _run(capsys, "claude-code", claude(ws, "Write", {"file_path": str(ws / "src" / "a.py")})) == (0, "", "")
    import aegis_core.command_safety as command_safety

    monkeypatch.setattr(command_safety, "classify_command", explode)
    assert _run(capsys, "claude-code", claude(ws, "Bash", {"command": "git push --force"})) == (0, "", "")


def test_a_failed_event_write_never_changes_the_decision(ws, capsys, monkeypatch):
    def unwritable(*args, **kwargs):
        raise OSError("read-only")

    monkeypatch.setattr(events, "append", unwritable)
    code, out, err = _run(capsys, "claude-code", claude(ws, "Bash", {"command": "git reset --hard"}))
    assert (code, out) == (2, "") and err.startswith("aegis: blocked git-reset-hard")
    assert _run(capsys, "claude-code", claude(ws, "Bash", {"command": "git merge x"})) == (0, "", "")


@pytest.mark.timing
@pytest.mark.skipif(not hasattr(signal, "setitimer"), reason="the deadline uses SIGALRM (POSIX)")
def test_the_deadline_fails_open(ws, capsys, monkeypatch):
    monkeypatch.setattr(pretool, "DEADLINE_SECONDS", 0.2)
    monkeypatch.setattr(scan_compliance, "scan_covers", lambda *a, **k: time.sleep(5))
    started = time.monotonic()
    assert _run(capsys, "claude-code", claude(ws, "Write", {"file_path": str(ws / "src" / "a.py")})) == (0, "", "")
    assert time.monotonic() - started < 2
    assert _events(ws) == []


@pytest.mark.timing
@pytest.mark.skipif(not hasattr(signal, "setitimer"), reason="the deadline uses SIGALRM (POSIX)")
def test_the_deadline_leaves_the_callers_timer_and_handler_as_they_were(ws, capsys):
    def mine(signum, frame):
        raise AssertionError("the caller's handler fired")

    previous = signal.signal(signal.SIGALRM, mine)
    try:
        signal.setitimer(signal.ITIMER_REAL, 30.0)
        _run(capsys, "claude-code", claude(ws, "Bash", {"command": "git merge x"}))
        remaining, _ = signal.getitimer(signal.ITIMER_REAL)
        assert signal.getsignal(signal.SIGALRM) is mine
        assert 25.0 < remaining <= 30.0
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
    _run(capsys, "claude-code", claude(ws, "Bash", {"command": "git merge x"}))
    assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)


# ── through the CLI ──────────────────────────────────────────────────────────

def _cli(args, payload, cwd, home, extra_env=None, timeout=60, *, action="run"):
    env = dict(os.environ)
    env.update({"HOME": str(home), "USERPROFILE": str(home)})
    env["PYTHONPATH"] = os.pathsep.join(p for p in (str(REPO), env.get("PYTHONPATH", "")) if p)
    for key in ("AEGIS_WORKSPACE", "CLAUDE_PROJECT_DIR"):
        env.pop(key, None)
    env.update(extra_env or {})
    data = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
    return subprocess.run([sys.executable, "-m", "aegis_cli", "hook", action, *args], input=data, cwd=str(cwd),
                          env=env, capture_output=True, timeout=timeout)


@pytest.fixture
def home(tmp_path) -> Path:
    path = tmp_path / "home"
    path.mkdir(exist_ok=True)
    return path


def test_the_cli_blocks_with_exit_2_and_nothing_on_stdout(ws, home):
    proc = _cli(["pre-tool", "--host", "claude-code"], claude(ws, "Bash", {"command": "git clean -fdx"}), ws, home)
    assert (proc.returncode, proc.stdout) == (2, b"")
    assert proc.stderr.decode().startswith("aegis: blocked git-clean-force")


def test_the_cli_retries_after_concurrent_unusable_stdin(ws, home):
    ready = Barrier(2, timeout=5)
    reason = "Unable to parse command — requesting confirmation"

    def run_manual_gate():
        ready.wait()
        bad = _cli([], b"\xff", ws, home, action="safety-gate")
        assert (bad.returncode, json.loads(bad.stdout), bad.stderr) == (
            0, {"decision": "force_ask", "reason": f"🛡️ Safety Gate: {reason}"}, b"",
        )
        good = _cli([], {"toolCall": {"args": {"CommandLine": "echo retry"}}}, ws, home, action="safety-gate")
        assert (good.returncode, json.loads(good.stdout), good.stderr) == (0, {"decision": "allow"}, b"")

    def run_registered_hook():
        argv = ["pre-tool", "--host", "codex-cli"]
        ready.wait()
        bad = _cli(argv, b"\xff", ws, home)
        assert (bad.returncode, bad.stdout, bad.stderr) == (0, b"", b"")
        good = _cli(argv, codex(ws, "Bash", "git push --force"), ws, home)
        assert (good.returncode, good.stdout) == (2, b"")
        assert good.stderr.decode().startswith("aegis: blocked git-push-force:")

    with ThreadPoolExecutor(max_workers=2) as pool:
        manual = pool.submit(run_manual_gate)
        registered = pool.submit(run_registered_hook)
        manual.result()
        registered.result()

    rows = (ws / ".aegis" / "state" / "gate_events.jsonl").read_text(encoding="utf-8").splitlines()
    assert [(row["command"], row["decision"], row.get("reason")) for row in map(json.loads, rows)] == [
        ("", "BLOCKED", reason), ("echo retry", "ALLOWED", None),
    ]
    assert _events(ws, "guard_match") == [
        ("guard_match", "codex-cli", "block", {"tier": "block", "action": "block", "rule": "git-push-force"}),
    ]


@pytest.mark.parametrize("route", ["write", "direct-patch", "shell", "pure-patch", "compound-patch"])
@pytest.mark.parametrize("covered", [True, False], ids=["scanned", "unscanned"])
def test_the_cli_loads_command_parsing_only_for_shell_routes(ws, home, tmp_path, route, covered):
    """Observe the real import boundary in a fresh CLI process, without replacing the
    parser: direct edits need only the scan gate; shell and shell-patch routes still
    classify destructive commands and distinguish patch content from commands."""
    if covered:
        scan_compliance.record(ws, "scan", host="cli", session="s", files=["src/a.py"])
    patch = "*** Begin Patch\n*** Update File: src/a.py\n@@\n-a\n+git reset --hard\n*** End Patch\n"
    command = "apply_patch <<'EOF'\n" + patch + "EOF"
    host = "claude-code" if route in ("write", "shell") else "codex-cli"
    payload = {
        "write": claude(ws, "Write", {"file_path": str(ws / "src" / "a.py")}),
        "direct-patch": codex(ws, "apply_patch", patch),
        "shell": claude(ws, "Bash", {"command": "git reset --hard"}),
        "pure-patch": codex(ws, "Bash", command),
        "compound-patch": codex(ws, "Bash", command + "\ngit reset --hard"),
    }[route]
    report = tmp_path / "imports.json"
    script = """
import builtins, json, runpy, sys
report, host = sys.argv[1:]
real_import = builtins.__import__
requested = []
def observe(name, globals=None, locals=None, fromlist=(), level=0):
    if name.startswith('aegis_core.command_safety') or (name == 'aegis_core' and 'command_safety' in (fromlist or ())):
        requested.append(name)
    return real_import(name, globals, locals, fromlist, level)
builtins.__import__ = observe
sys.argv = ['aegis', 'hook', 'run', 'pre-tool', '--host', host]
try:
    runpy.run_module('aegis_cli', run_name='__main__', alter_sys=True)
finally:
    with open(report, 'w', encoding='utf-8') as stream:
        json.dump(requested, stream)
"""
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home))
    env["PYTHONPATH"] = os.pathsep.join(p for p in (str(REPO), env.get("PYTHONPATH", "")) if p)
    for key in ("AEGIS_WORKSPACE", "CLAUDE_PROJECT_DIR"):
        env.pop(key, None)
    proc = subprocess.run([sys.executable, "-c", script, str(report), host], input=json.dumps(payload).encode("utf-8"),
                          cwd=str(ws), env=env, capture_output=True, timeout=60)
    guarded = route in ("shell", "compound-patch")
    expected = 2 if guarded or not covered else 0
    assert (proc.returncode, proc.stdout) == (expected, b""), proc.stderr
    reason = b"aegis: blocked git-reset-hard" if guarded else b"aegis: call aegis_scan with src/a.py"
    assert proc.stderr.startswith(reason) if expected else proc.stderr == b""
    rows = events.read(ws).rows
    assert [(r["event"], r["result"]) for r in rows] == [
        ("guard_match", "block") if guarded else ("scan_gate", "pass" if covered else "block")]
    assert bool(json.loads(report.read_text(encoding="utf-8"))) is (route not in ("write", "direct-patch"))


def test_the_cli_denies_agy_with_one_json_line_from_a_cwd_outside_the_repository(ws, home, tmp_path):
    """With the global agy hooks file the hook runs outside the repository (LIVE): the
    workspace comes from workspacePaths[0]. The deny line is on the process stdout, not
    the buffer the handler redirects for its own prints."""
    outside = tmp_path / "outside"
    outside.mkdir()
    proc = _cli(["pre-tool", "--host", "antigravity"], agy(ws, "run_command", {"CommandLine": "rm -rf ~"}), outside, home)
    assert proc.returncode == 0
    assert proc.stdout.replace(b"\r\n", b"\n") == _deny_line(_RM_REASON).encode()
    assert proc.stderr.replace(b"\r\n", b"\n") == (_RM_REASON + "\n").encode()


@pytest.mark.parametrize("args", [["post-tool", "--host", "claude-code"], ["pre-tool"], [], ["pre-tool", "--host", "gemini-cli"]])
def test_the_cli_exits_0_silently_for_an_unknown_event_or_host(ws, home, args):
    proc = _cli(args, claude(ws, "Bash", {"command": "git push --force"}), ws, home)
    assert (proc.returncode, proc.stdout, proc.stderr) == (0, b"", b"")


@pytest.fixture
def other_workspace(tmp_path) -> Path:
    path = tmp_path / "other-workspace"
    (path / ".aegis" / "rules").mkdir(parents=True)
    return path


@pytest.mark.parametrize("where", ["home", "other-workspace", "plain"])
def test_the_cli_decides_from_the_payload_whatever_the_process_cwd(ws, home, other_workspace, tmp_path, where):
    """User-scope hooks use the payload's workspace from home, another workspace,
    or a plain directory."""
    cwd = {"home": home, "other-workspace": other_workspace, "plain": tmp_path}[where]
    proc = _cli(["pre-tool", "--host", "antigravity"], agy(ws, "run_command", {"CommandLine": "rm -rf ~"}), cwd, home)
    assert proc.returncode == 0
    assert proc.stdout.replace(b"\r\n", b"\n") == _deny_line(_RM_REASON).encode()
    assert proc.stderr.replace(b"\r\n", b"\n") == (_RM_REASON + "\n").encode()
    proc = _cli(["pre-tool", "--host", "claude-code"], claude(ws, "Bash", {"command": "git push --force"}), cwd, home)
    assert (proc.returncode, proc.stdout) == (2, b"")
    assert proc.stderr.decode().startswith("aegis: blocked git-push-force")


def test_two_antigravity_hooks_refuse_and_allow_without_mixing_stdout(ws, home, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    deny = agy(ws, "run_command", {"CommandLine": "git push --force origin feat"})
    allow = agy(ws, "run_command", {"CommandLine": "git status"})
    with ThreadPoolExecutor(max_workers=2) as pool:
        blocked = pool.submit(_cli, ["pre-tool", "--host", "antigravity"], deny, outside, home)
        opened = pool.submit(_cli, ["pre-tool", "--host", "antigravity"], allow, outside, home)
        bad, good = blocked.result(), opened.result()
    assert bad.returncode == 0
    assert bad.stdout.replace(b"\r\n", b"\n") == _deny_line(_PUSH_REASON).encode()
    assert bad.stderr.replace(b"\r\n", b"\n") == (_PUSH_REASON + "\n").encode()
    assert (good.returncode, good.stdout, good.stderr) == (0, b"", b"")


@pytest.mark.skipif(os.name == "nt", reason="agy hooks are unavailable on Windows")
def test_the_installed_antigravity_command_line_prints_the_deny_line(ws, home, tmp_path):
    """`sh -c` of the command install writes, from outside the repository. A redirect of
    the handler's stdout would swallow the line."""
    from aegis_cli.hooks import registrar

    script = tmp_path / "aegis"
    script.write_text(
        "#!/bin/sh\n"
        "export PYTHONPATH=" + shlex.quote(str(REPO)) + "\n"
        "exec " + shlex.quote(sys.executable) + " -m aegis_cli \"$@\"\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    command = registrar.hook_group("antigravity", str(script))["hooks"][0]["command"]
    assert command == f"{script} hook run pre-tool --host antigravity; exit 0"
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home))
    for key in ("AEGIS_WORKSPACE", "CLAUDE_PROJECT_DIR", "PYTHONPATH"):
        env.pop(key, None)
    outside = tmp_path / "outside"
    outside.mkdir()
    payload = json.dumps(agy(ws, "run_command", {"CommandLine": "git push --force origin feat"})).encode()
    proc = subprocess.run(["sh", "-c", command], input=payload, cwd=str(outside), env=env,
                          capture_output=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == _deny_line(_PUSH_REASON).encode()
    assert proc.stderr.replace(b"\r\n", b"\n") == (_PUSH_REASON + "\n").encode()


def test_the_cli_is_silent_from_the_home_directory(ws, home):
    proc = _cli(["pre-tool", "--host", "claude-code"], claude(ws, "Bash", {"command": "ls"}, cwd=home), home, home)
    assert (proc.returncode, proc.stdout, proc.stderr) == (0, b"", b"")


def test_an_aegis_workspace_pin_at_an_ungoverned_directory_is_a_silent_no_op(ws, home, tmp_path):
    """The pin takes part in the resolution as it does for aegis-mcp: an ungoverned pin
    governs nothing, so the hook allows silently instead of failing in the CLI."""
    plain = tmp_path / "plain"
    plain.mkdir()
    proc = _cli(["pre-tool", "--host", "claude-code"], claude(ws, "Bash", {"command": "git push --force"}), ws, home,
                {"AEGIS_WORKSPACE": str(plain)})
    assert (proc.returncode, proc.stdout, proc.stderr) == (0, b"", b"")


@pytest.mark.parametrize("args", [
    ["pre-tool", "--host"],
    ["pre-tool", "--host", "claude-code", "--bogus"],
    ["pre-tool", "extra", "--host", "claude-code"],
    ["pre-tool", "--host", "claude-code", "--host", "codex-cli"],
    ["pre-tool", "--host", "claude-code", "--json"],
    ["-x"],
])
def test_a_malformed_invocation_exits_0_silently(ws, home, args):
    """A usage error is exit 2 in argparse, which Claude Code and Codex read as a block."""
    proc = _cli(args, claude(ws, "Bash", {"command": "git push --force"}), ws, home)
    assert (proc.returncode, proc.stdout, proc.stderr) == (0, b"", b"")


def test_the_host_may_be_given_as_one_word(ws, home, tmp_path):
    proc = _cli(["--host=claude-code", "pre-tool"], claude(ws, "Bash", {"command": "git push --force"}), tmp_path, home)
    assert (proc.returncode, proc.stdout) == (2, b"")


def test_hook_run_help_is_still_the_cli_help(ws, home):
    proc = _cli(["--help"], b"", home, home)
    assert proc.returncode == 0 and b"--host" in proc.stdout and proc.stderr == b""


def test_a_global_option_before_the_command_takes_the_full_cli_path(ws, home):
    """`aegis --plain hook run ...` is not the registered form: the CLI parses it and
    attaches the cwd's workspace first, then runs the same handler."""
    env_cmd = [sys.executable, "-m", "aegis_cli", "--plain", "hook", "run", "pre-tool", "--host", "claude-code"]
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home))
    env["PYTHONPATH"] = os.pathsep.join(p for p in (str(REPO), env.get("PYTHONPATH", "")) if p)
    for key in ("AEGIS_WORKSPACE", "CLAUDE_PROJECT_DIR"):
        env.pop(key, None)
    data = json.dumps(claude(ws, "Bash", {"command": "git push --force"})).encode("utf-8")
    proc = subprocess.run(env_cmd, input=data, cwd=str(ws), env=env, capture_output=True, timeout=60)
    assert (proc.returncode, proc.stdout) == (2, b"")
    assert proc.stderr.decode().startswith("aegis: blocked git-push-force")


def _busy_log(ws: Path, covering) -> None:
    """A large activity log, all of it inside the window: the scan row naming
    ``covering`` (when given) about 4 MiB from the end, then a busy hour of other scans."""
    path = scan_compliance.activity_path(ws)
    path.parent.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc) - timedelta(seconds=1800)
    row = {"v": 1, "ts": stamp.strftime("%Y-%m-%dT%H:%M:%SZ"), "event": "scan", "host": "claude-code",
           "session": "s-1", "files": [covering or "src/other.py"]}
    lines = [json.dumps(row, separators=(",", ":"))]
    for i in range(27000):
        other = dict(row, session=f"s-{i % 50}", files=[f"src/pkg{i % 97}/module_{i}.py", f"tests/test_{i}.py"])
        lines.append(json.dumps(other, separators=(",", ":")))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def overhead(timings, baseline) -> float:
    """Median of ``timings`` minus median of ``baseline``: what Aegis adds to a Python start,
    so a uniformly slow runner does not fail and a real regression still does."""
    def median(values):
        ordered = sorted(values)
        return ordered[len(ordered) // 2]

    return median(timings) - median(baseline)


@pytest.mark.parametrize("baseline, ok", [([0.4] * 12, False), ([0.7] * 12, True)], ids=["regression", "slow-runner"])
def test_overhead_subtracts_the_interpreter_start(baseline, ok):
    assert (overhead([0.9] * 12, baseline) < 0.25) is ok


@pytest.mark.timing
@pytest.mark.parametrize("covered", [True, False], ids=["deep-scan-row", "no-scan-row"])
def test_hook_run_overhead_is_under_250_ms(ws, home, covered):
    """One Python start per matching tool call (v4.1 §2 Behaviour 3), timed as the hosts
    run it (`aegis hook run pre-tool --host claude-code`, payload on stdin) on the
    expensive path: an edit in a governed repository whose activity log is a full, busy
    tail (the covering scan row deep in it, or none), and an event to append. The only
    wall-clock assertion on this path; the spawn counters in test_scan_spawn_budget pin the
    regression class."""
    _busy_log(ws, "src/a.py" if covered else None)
    assert scan_compliance.activity_path(ws).stat().st_size > 3.5 * 1024 * 1024
    data = json.dumps(claude(ws, "Write", {"file_path": str(ws / "src" / "a.py")})).encode("utf-8")
    expected = (0, b"", b"") if covered else (2, b"", b"aegis: call aegis_scan with src/a.py before editing "
                                                      b"(or run: aegis scan src/a.py)\n")

    def once() -> float:
        started = time.perf_counter()
        proc = _cli(["pre-tool", "--host", "claude-code"], data, ws, home)
        elapsed = time.perf_counter() - started
        assert (proc.returncode, proc.stdout, proc.stderr.replace(b"\r\n", b"\n")) == expected  # Windows text stderr
        return elapsed

    def noop() -> float:
        started = time.perf_counter()
        subprocess.run([sys.executable, "-c", "import sys"], cwd=str(ws), capture_output=True, timeout=60, check=True)
        return time.perf_counter() - started

    once()  # warm the OS file cache
    timings = [once() for _ in range(12)]
    baseline = [noop() for _ in range(12)]
    extra = overhead(timings, baseline)
    assert extra < 0.25, (f"Aegis adds {extra * 1000:.0f} ms over a Python start: "
                          f"{[round(t * 1000) for t in sorted(timings)]} vs {[round(t * 1000) for t in sorted(baseline)]}")
    assert [r["result"] for r in events.read(ws, "scan_gate").rows] == ["pass" if covered else "block"] * 13


# ── what the busy-log path costs, in counts (X-hook-windows-cost) ────────────
# Windows multiplies what the hook does besides deciding: every process it starts, file it
# opens and module it imports. These pin the counts; the test above stays the one clock.

def _counted(monkeypatch, fn):
    """Run ``fn``; return its result, the argv of every process started and every path
    opened (os.open and open), in order."""
    spawns, opens = [], []
    real_init, real_os_open, real_open = subprocess.Popen.__init__, os.open, open

    def init(self, args, *rest, **kwargs):
        spawns.append([os.fspath(a) for a in args] if isinstance(args, (list, tuple)) else [str(args)])
        return real_init(self, args, *rest, **kwargs)

    def os_opener(path, *rest, **kwargs):
        opens.append(os.fspath(path))
        return real_os_open(path, *rest, **kwargs)

    def opener(file, *rest, **kwargs):
        if not isinstance(file, int):
            opens.append(os.fspath(file))
        return real_open(file, *rest, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(subprocess.Popen, "__init__", init)
        patch.setattr(os, "open", os_opener)
        patch.setattr("builtins.open", opener)
        result = fn()
    return result, spawns, opens


def _busy_write(ws: Path, covered: bool) -> bytes:
    _busy_log(ws, "src/a.py" if covered else None)
    return json.dumps(claude(ws, "Write", {"file_path": str(ws / "src" / "a.py")})).encode("utf-8")


@pytest.mark.parametrize("covered", [True, False], ids=["deep-scan-row", "no-scan-row"])
def test_an_edit_on_a_busy_log_starts_one_git_and_reads_the_log_once(ws, capsys, monkeypatch, covered):
    """Given the busy log, when an edit is decided, then one process starts (git's layout
    question, asked once for the event row's worktree and shared state dir), the activity log
    is opened once, and the outcome is unchanged."""
    data = _busy_write(ws, covered)
    code, spawns, opens = _counted(monkeypatch, lambda: pretool.run_pre_tool("claude-code", data, {}))
    assert code == (0 if covered else 2)
    assert len(spawns) == 1 and "rev-parse" in spawns[0], spawns
    log = os.path.normcase(str(scan_compliance.activity_path(ws)))
    assert sum(1 for p in opens if os.path.normcase(p) == log) == 1, opens
    assert len(opens) <= 8, opens
    capsys.readouterr()
    assert [r["result"] for r in events.read(ws, "scan_gate").rows] == ["pass" if covered else "block"]


@pytest.mark.parametrize("stamp, counts", [
    ("2026-10-16T11:59:00Z", True),   # the writers' spelling
    ("2026-10-16T11:59:0Z", True),    # unpadded fields: strptime takes them, so the gate does
    ("2026-02-30T11:59:00Z", False),  # no such day
    ("2026-10-16T11:59:60Z", False),  # no leap second
    ("2026-10-16t11:59:00z", True),   # strptime matches literals ignoring case
    ("\u0662\u0660\u0662\u0666-10-16T11:59:00Z", True),  # and any Unicode decimal digit
    ("2026-10-16 11:59:00Z", False),
], ids=["canonical", "unpadded", "no-such-day", "second-60", "lower-case", "arabic-digits", "space"])
def test_a_scan_rows_time_is_read_as_strptime_reads_it(ws, capsys, stamp, counts):
    path = scan_compliance.activity_path(ws)
    path.parent.mkdir(parents=True, exist_ok=True)
    row = {"v": 1, "ts": stamp, "event": "scan", "host": "claude-code", "session": "s-1", "files": ["src/a.py"]}
    path.write_bytes((json.dumps(row) + "\n").encode("utf-8"))
    assert scan_compliance.scan_covers(ws, ["src/a.py"], 3600, NOW) is counts
    code, _, _ = _run(capsys, "claude-code", claude(ws, "Write", {"file_path": str(ws / "src" / "a.py")}))
    assert code == (0 if counts else 2)


# Measured on Linux, Python 3.12: 22 Aegis modules when this test was written, 28 after w14 split
# aegis_core.atomicio out of storage and aegis_cli.commands_table out of cli (moved code, not new
# code). The bounds leave room for another Python version and platform (Windows loads msvcrt,
# _winapi and nt-only modules), not for a new subsystem on the hook path. 29 after PATHLOOKUP-GIT-CACHE-SPLIT
# moved the ordinary-Git cache policy out of aegis_core.pathlookup into aegis_core.pathlookup_gitcache (moved code).
# Reviewed PROPOSAL-CLEAN-DELETED-VIEW round 3c: the pattern leaf adds one module;
# coordinator importtime measured 3.6-6.4 ms of regex compilation moved from the secret-masking module.
# Reviewed GITSAFE-LOSSLESS-PATHS: aegis_core.git_path_codec adds one module for
# lossless Git path decoding during busy-log event layout.
_HOOK_MODULES_MAX, _HOOK_AEGIS_MODULES_MAX = 130, 31


@pytest.mark.parametrize("covered", [True, False], ids=["deep-scan-row", "no-scan-row"])
def test_the_hook_imports_only_what_the_busy_log_path_needs(ws, home, covered):
    """Given the busy log, when the hook runs as the hosts run it, then it imports no time
    parser (strptime's first call imports _strptime and builds locale tables) and no more
    modules than measured, within a wide margin."""
    data = _busy_write(ws, covered)
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home), GIT_CONFIG_NOSYSTEM="1")
    env["PYTHONPATH"] = os.pathsep.join(p for p in (str(REPO), env.get("PYTHONPATH", "")) if p)
    for key in ("AEGIS_WORKSPACE", "CLAUDE_PROJECT_DIR", "CLAUDE_CONFIG_DIR", "CODEX_HOME"):
        env.pop(key, None)
    report = "import json, sys; sys.stdout.write(json.dumps(sorted(sys.modules)))"
    hook = ("from aegis_cli.cli import main; rc = main(['hook', 'run', 'pre-tool', '--host', 'claude-code']); "
            "import sys; sys.stderr.write('rc=%d\\n' % rc); " + report)

    def modules(code: str, stdin: bytes):
        proc = subprocess.run([sys.executable, "-c", code], input=stdin, cwd=str(ws), env=env,
                              capture_output=True, timeout=600, check=False)
        assert proc.returncode == 0, proc.stderr
        return set(json.loads(proc.stdout.decode("utf-8"))), proc.stderr

    bare, _ = modules(report, b"")
    loaded, err = modules(hook, data)
    assert err.replace(b"\r\n", b"\n").endswith(b"rc=%d\n" % (0 if covered else 2)), err
    extra = loaded - bare
    assert "_strptime" not in loaded
    assert len(extra) <= _HOOK_MODULES_MAX, sorted(extra)
    assert len([m for m in extra if m.split(".")[0] in ("aegis_cli", "aegis_core")]) <= _HOOK_AEGIS_MODULES_MAX, \
        sorted(extra)
    assert not {"aegis_core.rules", "aegis_core.scan", "aegis_core.credit", "aegis_core.fitness"} & loaded


@pytest.mark.timing
def test_the_hooks_cost_does_not_grow_with_the_log(ws, capsys):
    """Given the busy log, then a log eight times its size (past the tail the gate reads),
    when the same unscanned edit is decided in-process, the cost grows by far less than 24x
    (t(8N)/t(N), each the best of 3 with the collector off: about 1 for a bounded read, about
    8 for a whole-log read, about 64 for a quadratic one)."""
    data = _busy_write(ws, covered=False)
    path = scan_compliance.activity_path(ws)
    small = path.read_bytes()
    pretool.run_pre_tool("claude-code", data, {})  # imports and the OS file cache

    def best_of_3() -> float:
        best = float("inf")
        for _ in range(3):
            enabled = gc.isenabled()
            gc.disable()
            try:
                started = time.perf_counter()
                code = pretool.run_pre_tool("claude-code", data, {})
                took = time.perf_counter() - started
            finally:
                if enabled:
                    gc.enable()
            assert code == 2 and took < 600
            best = min(best, took)
        return best

    one = best_of_3()
    path.write_bytes(small * 8)
    eight = best_of_3()
    capsys.readouterr()
    assert eight / max(one, 1e-9) < 24, f"eight times the log multiplied the cost by {eight / max(one, 1e-9):.1f}"
