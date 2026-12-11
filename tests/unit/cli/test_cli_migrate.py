"""The supported migration CLI preserves its state-mode reporting."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys

import pytest

from aegis_cli.cli import main


def test_migrate_refuses_unsupported_layouts_without_writing(tmp_path, capsys):
    from tests.contract.test_legacy_ratchet import REQUIRED_WORDS

    retired = tmp_path / "retired" / ("." + REQUIRED_WORDS[0]) / "rules" / "old.md"
    retired.parent.mkdir(parents=True)
    retired.write_bytes(b"retired input")
    malformed = tmp_path / "malformed" / ".aegis"
    malformed.parent.mkdir()
    malformed.write_bytes(b"invalid workspace marker")
    empty = tmp_path / "empty"
    empty.mkdir()

    for root in (retired.parents[2], malformed.parent, empty):
        before = sorted(root.rglob("*"))
        for flags in ([], ["--dry-run"], ["--apply"], ["--apply"]):
            assert main(["migrate", "--workspace", str(root), *flags]) == 1
            captured = capsys.readouterr()
            expected = "Error: not an Aegis workspace (missing .aegis/); run aegis init\n"
            if root == malformed.parent:
                expected += "Move the invalid .aegis entry aside before initializing.\n"
            assert captured.err == expected
            assert captured.out == ""
            assert sorted(root.rglob("*")) == before
    assert retired.read_bytes() == b"retired input"
    assert malformed.read_bytes() == b"invalid workspace marker"


def _run_migrate(cwd, argv, *, pin=None):
    source = Path(__file__).resolve().parents[3]
    env = dict(os.environ, PYTHONPATH=str(source), PYTHONIOENCODING="utf-8")
    if pin is None:
        env.pop("AEGIS_WORKSPACE", None)
    else:
        env["AEGIS_WORKSPACE"] = str(pin)
    return subprocess.run([sys.executable, "-m", "aegis_cli", "migrate", *argv], cwd=cwd,
                          env=env, capture_output=True, encoding="utf-8", timeout=15)


@pytest.mark.parametrize("selection", ["cwd", "target"])
@pytest.mark.parametrize("marker", ["regular-file", "retired-directory"])
def test_migrate_reports_pin_conflict_before_layout_refusal(tmp_path, selection, marker):
    from tests.contract.test_legacy_ratchet import REQUIRED_WORDS

    pinned = tmp_path.resolve() / "pinned"
    rule = pinned / ".aegis/rules/traps/t.md"
    rule.parent.mkdir(parents=True)
    rule.write_bytes(b"---\nid: t\ntype: trap\nscore: 0.4\n---\nBody\n")
    other = tmp_path.resolve() / "other"
    (other / ".git").mkdir(parents=True)
    if marker == "regular-file":
        (other / ".aegis").write_bytes(b"invalid workspace marker")
    else:
        (other / ("." + REQUIRED_WORDS[0])).mkdir()
    before = {path: path.read_bytes() if path.is_file() else None for path in tmp_path.rglob("*")}

    argv = ["--json", "--apply"]
    if selection == "target":
        argv.extend(["--workspace", str(other)])
    result = _run_migrate(other if selection == "cwd" else tmp_path, argv, pin=pinned)

    assert result.returncode == 1
    assert {path: path.read_bytes() if path.is_file() else None for path in tmp_path.rglob("*")} == before
    assert result.stderr == ""
    hold = json.loads(result.stdout)
    assert hold["status"] == "hold"
    assert hold["root"] is None
    assert hold["source"] == "aegis migrate"
    assert hold["confidence"] is None
    assert hold["reason"] == f"pin_conflicts_with_{selection}"
    assert hold["message"]
    details = {"target": str(other)} if selection == "target" else {"cwd": str(other), "cwd_root": str(other)}
    assert hold["details"] == {"pin": str(pinned), **details}


@pytest.mark.parametrize("marker", ["regular-file", "supported"])
def test_migrate_keeps_pin_layout_outcomes(tmp_path, marker):
    pinned = tmp_path / "pinned"
    pinned.mkdir()
    argv = ["--json"]
    if marker == "regular-file":
        (pinned / ".aegis").write_bytes(b"invalid workspace marker")
    else:
        (pinned / ".aegis").mkdir()
        argv.extend(["--workspace", str(pinned)])

    result = _run_migrate(tmp_path, argv, pin=pinned)

    if marker == "regular-file":
        assert result.returncode == 1
        assert result.stdout == ""
        assert result.stderr == (
            "Error: not an Aegis workspace (missing .aegis/); run aegis init\n"
            "Move the invalid .aegis entry aside before initializing.\n"
        )
    else:
        assert result.returncode == 0
        assert result.stderr == ""
        assert json.loads(result.stdout)["status"] == "up_to_date"


@pytest.mark.parametrize("selection", ["cwd", "workspace", "pinned-cwd", "pinned-workspace"])
@pytest.mark.parametrize("flags", [(), ("--apply",), ("--json",), ("--apply", "--json")],
                         ids=["dry-run", "apply", "json", "apply-json"])
def test_migrate_refuses_nested_retired_layout(tmp_path, selection, flags):
    from tests.contract.test_legacy_ratchet import REQUIRED_WORDS

    rule = tmp_path / ".aegis/rules/traps/t.md"
    rule.parent.mkdir(parents=True)
    rule.write_bytes(b"---\nid: t\ntype: trap\nscore: 0.4\n---\nBody\n")
    retired = tmp_path / "retired"
    (retired / ("." + REQUIRED_WORDS[0])).mkdir(parents=True)
    start = retired / "child" if selection.endswith("workspace") else retired
    start.mkdir(exist_ok=True)
    before = {path: path.read_bytes() if path.is_file() else None for path in tmp_path.rglob("*")}
    pin = tmp_path if selection.startswith("pinned") else None
    argv = list(flags)
    if selection.endswith("workspace"):
        argv.extend(["--workspace", str(start)])
    cwd = tmp_path if selection.endswith("workspace") else start

    captured = _run_migrate(cwd, argv, pin=pin)
    assert captured.returncode == 1
    assert captured.stdout == ""
    assert captured.stderr == "Error: not an Aegis workspace (missing .aegis/); run aegis init\n"
    assert {path: path.read_bytes() if path.is_file() else None for path in tmp_path.rglob("*")} == before


@pytest.mark.parametrize("pinned", [False, True], ids=["unpinned", "pinned"])
def test_migrate_explains_how_to_replace_a_regular_workspace_marker(tmp_path, pinned):
    marker = tmp_path / ".aegis"
    marker.write_bytes(b"invalid workspace marker")
    pin = tmp_path if pinned else None
    captured = _run_migrate(tmp_path, ["--json", "--apply", "--workspace", str(tmp_path)], pin=pin)
    assert captured.returncode == 1
    assert captured.stdout == ""
    assert captured.stderr == (
        "Error: not an Aegis workspace (missing .aegis/); run aegis init\n"
        "Move the invalid .aegis entry aside before initializing.\n"
    )
    assert marker.read_bytes() == b"invalid workspace marker"
    assert list(tmp_path.iterdir()) == [marker]


def test_migrate_displays_distinct_unreadable_paths(tmp_path, capsys):
    rules = tmp_path / ".aegis/rules/traps"
    rules.mkdir(parents=True)
    names = ("a b.md", "a  b.md")
    for name in names:
        (rules / name).write_bytes(b"\xff")

    assert main(["migrate", "--workspace", str(tmp_path)]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    reports = [line for line in captured.out.splitlines() if line.startswith("  ! cannot read ")]
    assert sorted(reports) == sorted(f"  ! cannot read .aegis/rules/traps/{name}: left in place" for name in names)


def test_migrate_help_preserves_the_deferred_cli_contract(capsys):
    snapshot = Path(__file__).resolve().parents[2] / "contract/cli_tree.json"
    description = json.loads(snapshot.read_text())["parser"]["commands"]["migrate"]["description"]
    with pytest.raises(SystemExit) as status:
        main(["migrate", "--help"])
    assert status.value.code == 0
    text = " ".join(capsys.readouterr().out.split())
    assert " ".join(description.split()) in text


def test_refusal_documentation_allows_state_lock_bookkeeping():
    from aegis_cli import migrate

    assert "1 refused (no rule, config.json or .aegis/.gitignore was changed:" in migrate.__doc__
    assert "state directory and its lock may be created" in migrate.__doc__


def test_config_that_grows_before_apply_refuses_with_exit_1(tmp_path, monkeypatch, capsys):
    from aegis_core import migrate
    from aegis_core.config import MAX_CONFIG_BYTES

    source = tmp_path / ".aegis/rules/traps/t.md"
    source.parent.mkdir(parents=True)
    original = b"---\nid: t\ntype: trap\nscore: 0.4\n---\nBody\n"
    source.write_bytes(original)
    real_plan = migrate.plan

    def grow_after_planning(root):
        planned = real_plan(root)
        (tmp_path / ".aegis/config.json").write_bytes(b"x" * (MAX_CONFIG_BYTES + 1))
        return planned

    monkeypatch.setattr(migrate, "plan", grow_after_planning)
    assert main(["migrate", "--json", "--workspace", str(tmp_path), "--apply"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "refused"
    assert report["refusal"] == (
        f".aegis/config.json exceeds {MAX_CONFIG_BYTES} bytes; "
        "no rule, config.json or .aegis/.gitignore was changed"
    )
    assert source.read_bytes() == original


def test_config_read_failure_during_apply_is_a_refusal_without_echo(tmp_path, monkeypatch, capsys):
    source = tmp_path / ".aegis/rules/traps/t.md"
    source.parent.mkdir(parents=True)
    original = b"---\nid: t\ntype: trap\nscore: 0.4\n---\nBody\n"
    source.write_bytes(original)
    config = tmp_path / ".aegis/config.json"
    config.write_text('{"v": 1}', encoding="utf-8")
    real_open = os.open

    def deny_config(path, *args, **kwargs):
        if Path(path) == config:
            raise PermissionError("HOSTILE_MARKER")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", deny_config)
    assert main(["migrate", "--json", "--workspace", str(tmp_path), "--apply"]) == 1
    output = capsys.readouterr().out
    report = json.loads(output)
    assert "HOSTILE_MARKER" not in output
    assert report["status"] == "refused"
    assert report["refusal"] == (
        "workspace inputs could not be read; no rule, config.json or .aegis/.gitignore was changed"
    )
    assert source.read_bytes() == original


def test_default_pending_dry_run_writes_nothing_then_apply_is_idempotent(tmp_path, capsys):
    source = tmp_path / ".aegis/rules/traps/t.md"
    source.parent.mkdir(parents=True)
    original = b"---\nid: t\ntype: trap\nscore: 0.4\n---\nBody\n"
    source.write_bytes(original)
    before = {path.relative_to(tmp_path).as_posix(): path.read_bytes() for path in tmp_path.rglob("*") if path.is_file()}
    assert main(["migrate", "--workspace", str(tmp_path)]) == 0
    assert "dry run: nothing written" in capsys.readouterr().out
    assert {path.relative_to(tmp_path).as_posix(): path.read_bytes() for path in tmp_path.rglob("*") if path.is_file()} == before
    assert main(["migrate", "--json", "--workspace", str(tmp_path), "--apply"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "applied" and report["config"] == {"v": 1}
    assert json.loads((tmp_path / ".aegis/config.json").read_text()) == {"v": 1}
    assert source.read_bytes() == original.replace(b"score: 0.4\n", b"")
    backups = list((tmp_path / ".aegis/state").glob("migrate-backup-*"))
    assert len(backups) == 1
    assert main(["migrate", "--json", "--workspace", str(tmp_path), "--apply"]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "up_to_date"
    assert list((tmp_path / ".aegis/state").glob("migrate-backup-*")) == backups


def test_state_entry_link_refuses_both_cli_modes_with_nothing_pending(tmp_path, capsys):
    from tests.conftest import symlink_or_skip

    state = tmp_path / ".aegis/state"
    state.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.write_text("unchanged")
    symlink_or_skip(outside, state / "entry")
    for flags in ([], ["--apply"]):
        assert main(["migrate", "--json", "--workspace", str(tmp_path), *flags]) == 1
        report = json.loads(capsys.readouterr().out)
        assert report["status"] == "refused" and ".aegis/state/entry is a symlink" in report["refusal"]


def test_apply_and_dry_run_together_is_a_usage_error(tmp_path, capsys):
    (tmp_path / ".aegis/rules").mkdir(parents=True)
    assert main(["migrate", "--workspace", str(tmp_path), "--apply", "--dry-run"]) == 2
    assert "mutually exclusive" in capsys.readouterr().err
    assert not (tmp_path / ".aegis/state").exists()


def test_a_refusal_found_only_when_applying_is_a_json_report_and_exit_1(tmp_path, capsys, monkeypatch):
    from aegis_core import migrate
    from tests.conftest import symlink_or_skip

    root = tmp_path / "repo"
    rule = root / ".aegis/rules/traps/t.md"
    rule.parent.mkdir(parents=True)
    rule.write_text("---\nid: t\ntype: trap\nscore: 0.4\n---\nBody\n")
    before = rule.read_bytes()
    outside = tmp_path / "outside"
    outside.mkdir()
    real_plan = migrate.plan

    def plan_then_a_link_is_planted(workspace):
        planned = real_plan(workspace)
        state = root / ".aegis/state"
        state.mkdir()
        symlink_or_skip(outside / "lock", state / "lock")
        return planned

    monkeypatch.setattr(migrate, "plan", plan_then_a_link_is_planted)
    assert main(["--json", "migrate", "--workspace", str(root), "--apply"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "refused" and "lock: it is a symlink" in report["refusal"]
    assert list(outside.iterdir()) == []
    assert rule.read_bytes() == before


def test_modern_workspace_dry_run_is_idempotent(tmp_path, capsys):
    (tmp_path / ".aegis" / "rules").mkdir(parents=True)
    for flags in ([], ["--dry-run"], ["--apply"]):
        assert main(["migrate", "--json", "--workspace", str(tmp_path), *flags]) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["status"] == "up_to_date"
        assert report["backup"] is None
        assert report["rules"] == []


def test_applied_worktree_merge_reports_its_backup_and_preserves_the_ignore_file(tmp_path, capsys):
    from tests import helpers_humangate as hg
    from aegis_core.telemetry_engine import ledger

    repo = hg.make_repo(tmp_path)
    source = repo.root / ".aegis" / "state" / "ledger.jsonl"
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_text(json.dumps({"v": 2, "ts": "2026-10-01T00:00:00Z", "seq": 1,
                                  "rule": "trap-x", "outcome": "tp", "source": "ci", "key": "k1"}) + "\n")
    ignore = repo.root / ".aegis" / ".gitignore"
    before = b"# user notes\n"
    ignore.write_bytes(before)

    assert main(["migrate", "--workspace", str(repo.root), "--apply"]) == 0

    out = capsys.readouterr().out
    assert "migrated" in out and "backup:" in out and "dry run" not in out
    (backup,) = source.parent.glob("migrate-backup-*")
    assert (backup / ".aegis" / ".gitignore").read_bytes() == before
    assert "state/" in ignore.read_text()
    assert [(row["rule"], row["key"]) for row in ledger.read(repo.root).rows] == [("trap-x", "k1")]


# ── R-cli-38: --apply reports the modes it tightened ─────────────────────────

posix_git = pytest.mark.skipif(os.name == "nt" or shutil.which("git") is None,
                               reason="POSIX permission bits and git")


@pytest.fixture
def loose_ledger(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Given a v4 git workspace whose shared ledger is 0666."""
    from aegis_core import storage
    from tests import helpers_humangate as hg

    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path / "home"))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    for name in ("CLAUDE_CONFIG_DIR", "CODEX_HOME"):
        monkeypatch.delenv(name, raising=False)
    repo = hg.make_repo(tmp_path)
    site = storage.ledger_site(repo.root)
    storage.append_jsonl(site.path, [{"v": 2}])
    os.chmod(site.path, 0o666)
    return repo.root, site.path


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


@posix_git
def test_apply_says_it_tightened_the_loose_state_and_a_second_apply_says_nothing(loose_ledger, capsys):
    root, ledger = loose_ledger
    assert main(["migrate", "--workspace", str(root), "--apply"]) == 0
    out = capsys.readouterr().out
    assert _mode(ledger) == 0o600
    assert "state modes: tightened 1 of 1 loose entries" in out
    assert "looser" not in out and "tightens them" not in out

    assert main(["migrate", "--workspace", str(root), "--apply"]) == 0
    assert "state modes" not in capsys.readouterr().out


@posix_git
def test_a_dry_run_offers_to_tighten_and_changes_no_mode(loose_ledger, capsys):
    root, ledger = loose_ledger
    assert main(["migrate", "--workspace", str(root)]) == 0
    out = capsys.readouterr().out
    assert "state modes: 1 entries in the shared state are looser than 0700/0600 (--apply tightens them)" in out
    assert _mode(ledger) == 0o666


@posix_git
def test_a_chmod_that_fails_is_reported_as_not_tightened(loose_ledger, capsys, monkeypatch):
    from aegis_core import storage

    root, ledger = loose_ledger
    monkeypatch.setattr(storage, "_chmod_exact", lambda path, mode, is_dir: False)
    assert main(["migrate", "--workspace", str(root), "--apply"]) == 0
    out = capsys.readouterr().out
    assert "state modes: tightened 0 of 1 loose entries" in out and "tightens them" not in out
    assert _mode(ledger) == 0o666
