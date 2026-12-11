"""Tests for aegis status — Phase C test gate.

All tests use tmp_path to avoid touching the real filesystem.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta
import errno
import json
import os
import re
from threading import Barrier

import pytest

from pathlib import Path

from aegis_cli.status import run_status
from tests import helpers_verified as hv

REPO_ROOT = next(p for p in Path(__file__).resolve().parents if (p / "pyproject.toml").is_file())
_STATUS_TODAY = date(2026, 11, 10)


@pytest.fixture
def witness_receipt(status_policy_repo):
    from aegis_core.telemetry_engine import ledger

    repo, _ = status_policy_repo
    repo.write(".gitignore", ".aegis/state/\n")
    base = repo.commit("ignore generated evidence")
    repo.branch("witness")
    repo.write("src/app.py", "def app():\n    return 2\n")
    check = {
        "v": ledger.LEDGER_VERSION, "event": "check", "witness": "aegis",
        "id": "a" * 16, "tree": hv.tree_now(repo.root), "head": base, "base": base,
        "passed": True, "tests": {"exit": 0, "passed": 2, "failed": 0, "complete": True},
    }
    return repo, check


def _witness_status(repo, capsys, *flags):
    from aegis_cli.cli import main

    assert main(["status", "--workspace", str(repo.root), *flags]) == 0
    return capsys.readouterr().out


def test_status_distinguishes_unavailable_witness_snapshots(witness_receipt, capsys):
    repo, check = witness_receipt

    def qualification():
        return json.loads(_witness_status(repo, capsys, "--json")).get("qualification")

    assert qualification() is None
    assert "Rule witness" not in _witness_status(repo, capsys)
    path = hv.ledger_path(repo.root)
    path.mkdir(parents=True)
    inspection = "Inspect the witness ledger and its read diagnostics before retrying `aegis status`."
    assert qualification() == {"code": "evidence_unavailable", "next_action": inspection}
    assert f"Rule witness [evidence_unavailable]. {inspection}" in _witness_status(repo, capsys)
    path.rmdir()

    # Status can observe an append before its first check is complete.
    record = (json.dumps(check) + "\n").encode("ascii")
    prefix, suffix = record[:8], record[8:]
    path.write_bytes(prefix)
    retry = "Retry `aegis status` after the ledger append completes."
    assert qualification() == {"code": "evidence_unavailable", "next_action": retry}
    assert f"Rule witness [evidence_unavailable]. {retry}" in _witness_status(repo, capsys)
    assert path.read_bytes() == prefix
    with path.open("ab") as stream:
        stream.write(suffix)
    assert qualification()["code"] == "report_unknown"

    marker = "private metadata fixture"
    malformed = dict(check, id="invalid-check-id", head=[marker])
    path.write_text(json.dumps(malformed) + "\n", encoding="utf-8")
    owner = "Ask the workspace owner to inspect the recorded check metadata."
    output = _witness_status(repo, capsys, "--json")
    assert json.loads(output)["qualification"] == {"code": "evidence_unavailable", "next_action": owner}
    assert marker not in output and malformed["id"] not in output
    output = _witness_status(repo, capsys)
    assert f"Rule witness [evidence_unavailable]. {owner}" in output
    assert marker not in output and malformed["id"] not in output
    path.write_bytes(record)
    assert qualification()["code"] == "report_unknown"


@pytest.mark.parametrize("diagnostic,code", [
    ("absent", "report_unknown"),
    ("exact", "empty_join"),
    ("different_tree", "report_unknown"),
    ("different_check", "report_unknown"),
    ("invalid_check", "report_unknown"),
    ("has_outcome", "evidence_unavailable"),
])
def test_status_requires_diagnostic_for_the_exact_receipt(witness_receipt, capsys, diagnostic, code):
    from aegis_core.telemetry_engine import ledger

    repo, check = witness_receipt
    rows = [check]
    if diagnostic != "absent":
        row = {"v": ledger.LEDGER_VERSION, "kind": "empty_join", "check": check["id"], "tree": check["tree"]}
        row.update({
            "different_tree": {"tree": "b" * 40}, "different_check": {"check": "b" * 16},
            "invalid_check": {"check": ["unsafe\ntext"]}, "has_outcome": {"outcome": "tp"},
        }.get(diagnostic, {}))
        rows.append(row)
    ledger.append_rows(repo.root, rows)
    before = hv.ledger_path(repo.root).read_bytes()

    output = _witness_status(repo, capsys, "--json")
    payload = json.loads(output)
    qualification = payload["qualification"]
    assert qualification["code"] == code
    if code != "evidence_unavailable":
        assert qualification["check"] == check["id"] and qualification["tree"] == check["tree"]
        assert "aegis_scan" in qualification["next_action"]
    assert f"Rule witness [{code}]" in _witness_status(repo, capsys)
    assert _witness_status(repo, capsys, "--json") == output
    assert [rule["triggers"] for rule in payload["rules"]] == [0]
    assert hv.ledger_path(repo.root).read_bytes() == before


@pytest.mark.parametrize("language,updates,code,action", [
    pytest.param("go", {"timed_out": True, "complete": False, "exit": 124},
                 "tests_incomplete", "Investigate the Go test suite timeout", id="timeout"),
    pytest.param("go", {"complete": False, "reason": "timeout", "timeout_s": 91},
                 "tests_incomplete", "Configure a runner that produces a complete test report", id="partial"),
    pytest.param("go", {"complete": False, "incomplete_errors": ["deadline_exceeded"]},
                 "tests_incomplete", "Configure a runner that produces a complete test report",
                 id="deadline-marker-without-timeout"),
    pytest.param("go", {"timed_out": True, "incomplete_errors": "deadline_exceeded"},
                 "tests_incomplete", "Investigate the Go test suite timeout", id="scalar-deadline-marker"),
    pytest.param("go", {"timed_out": True, "incomplete_errors": ["private-runner-detail:deadline_exceeded"]},
                 "tests_incomplete", "Investigate the Go test suite timeout", id="embedded-deadline-marker"),
    pytest.param("rust", {}, "tests_runner_error",
                 "Resolve the Rust test runner's nonzero exit (exit code 2).", id="rust-exit"),
    pytest.param("private-suite\nRust", {}, "tests_runner_error",
                 "Resolve the test runner's nonzero exit.", id="unknown-label"),
    pytest.param(["private-suite"], {"timed_out": True}, "tests_incomplete",
                 "Configure a runner that produces a complete test report", id="malformed-label"),
    pytest.param(None, {}, "tests_runner_error",
                 "Resolve the test runner's nonzero exit.", id="legacy"),
    pytest.param("ts", {"exit_code": 9}, "tests_incomplete",
                 "Configure a runner that produces a complete test report", id="conflicting-exit"),
    pytest.param("ts", {"exit": True}, "tests_incomplete",
                 "Configure a runner that produces a complete test report", id="boolean-exit"),
    pytest.param("ts", {"exit": 1 << 64}, "tests_incomplete",
                 "Configure a runner that produces a complete test report", id="oversized-exit"),
])
def test_status_recovery_action_uses_only_validated_runner_context(
    witness_receipt, capsys, language, updates, code, action
):
    from aegis_core.telemetry_engine import ledger

    repo, check = witness_receipt
    tests = dict(_passing_suite(language), passed=2, exit=2, evidence=False,
                 detail="private-runner-detail")
    tests.update(updates)
    if language is not None:
        tests = dict(tests, languages=[tests])
    check.update(passed=False, tests=tests)
    ledger.append_rows(repo.root, [check])
    before = hv.ledger_path(repo.root).read_bytes()

    result = json.loads(_witness_status(repo, capsys, "--json"))["qualification"]
    assert result["code"] == code and result["next_action"].startswith(action)
    text = _witness_status(repo, capsys)
    assert result["next_action"] in text
    for private in ("private-suite", "private-runner-detail", "91"):
        assert private not in result["next_action"]
    assert hv.ledger_path(repo.root).read_bytes() == before


def test_status_prefers_the_whole_check_deadline_over_an_earlier_suite_timeout(witness_receipt, capsys):
    from aegis_core.telemetry_engine import ledger

    repo, check = witness_receipt
    expired = dict(_passing_suite("go"), exit=124, passed=0, timed_out=True, complete=False, evidence=False)
    deadline = dict(expired, language="ts", incomplete_errors=["deadline_exceeded", "private-runner-detail"])
    check.update(passed=False, tests=dict(expired, languages=[expired, deadline]))
    ledger.append_rows(repo.root, [check])

    result = json.loads(_witness_status(repo, capsys, "--json"))["qualification"]
    assert result["code"] == "tests_incomplete"
    assert result["next_action"].startswith("Investigate why the whole-check test deadline expired.")
    assert "private-runner-detail" not in result["next_action"]
    assert result["next_action"] in _witness_status(repo, capsys)


def test_check_and_status_reuse_one_assessment_per_suite(witness_receipt):
    from aegis_core import credit, witness_status
    from aegis_core.telemetry_engine import ledger

    class ObservedSuite(dict):
        assessments = 0

        def get(self, key, default=None):
            if key == "timed_out":
                self.assessments += 1
            return super().get(key, default)

    repo, check = witness_receipt
    projection = credit.CreditProjection((), ())
    runner_error = "tests_runner_error"
    incomplete = "tests_incomplete"
    nonzero = {"exit": 5, "evidence": False}
    timeout = {"timed_out": True, "complete": False, "evidence": False}
    rerun = " Run `aegis check --record --tests --base <base-ref>` against the intended diff."
    cases = [
        ({"ts": nonzero}, runner_error, "Resolve the TS/JS test runner's nonzero exit (exit code 5)."),
        ({"go": dict(nonzero, exit=2), "ts": nonzero}, runner_error,
         "Resolve the Go test runner's nonzero exit (exit code 2)."),
        ({"go": timeout}, incomplete, "Investigate the Go test suite timeout and review the runner's time budget."),
        ({"go": timeout, "ts": dict(timeout, incomplete_errors=["deadline_exceeded"])}, incomplete,
         "Investigate why the whole-check test deadline expired."),
        ({"go": {"complete": False}}, incomplete,
         "Configure a runner that produces a complete test report with passing tests."),
        ({"ts": dict(nonzero, language="unknown\nRust")}, runner_error, "Resolve the test runner's nonzero exit."),
    ]

    def qualify(surface, row, overlap):
        suites = [ObservedSuite(suite) for suite in row["tests"]["languages"]]
        observed = dict(row, tests=dict(row["tests"], languages=suites))
        overlap.wait()
        if surface == "check":
            qualification = witness_status.check_qualification(
                repo.root, "recorded", observed, project_snapshot=None, approval_lookup=None)
        else:
            view = ledger.LedgerView([], raw_rows=(observed,))
            qualification = witness_status.status_qualification(
                repo.root, view, projection, approval_lookup=None, passing_check=credit.passing_check, landed=None)
        return qualification, [suite.assessments for suite in suites]

    with ThreadPoolExecutor(max_workers=2) as workers:
        for index, (updates, code, advice) in enumerate(cases + cases[:1]):
            suites = [_passing_suite(language) for language in ("python", "go", "rust", "ts")]
            for suite in suites:
                suite.update(updates.get(suite["language"], {}))
            row = dict(check, id=f"{index:016x}", passed=False,
                       tests={"exit": 5, "passed": len(suites), "languages": suites})
            ledger.append_rows(repo.root, [row])
            overlap = Barrier(2, timeout=10)
            results = [workers.submit(qualify, surface, row, overlap) for surface in ("check", "status")]
            for result in results:
                qualification, counts = result.result(timeout=15)
                assert qualification == {"check": row["id"], "tree": row["tree"], "code": code,
                                         "next_action": advice + rerun}
                assert counts == [1] * len(suites)


def test_status_rechecks_tree_after_an_edit_and_after_a_revert(witness_receipt, capsys):
    from aegis_core.telemetry_engine import ledger

    repo, check = witness_receipt
    ledger.append_rows(repo.root, [check])
    repo.write("src/app.py", "def app():\n    return 3\n")
    status = json.loads(_witness_status(repo, capsys, "--json"))["qualification"]
    assert status["code"] == "wrong_tree" and status["tree"] == hv.tree_now(repo.root)
    assert "check" not in status and "aegis check --record --tests" in status["next_action"]
    repo.write("src/app.py", "def app():\n    return 2\n")
    assert json.loads(_witness_status(repo, capsys, "--json"))["qualification"]["code"] == "report_unknown"


@pytest.mark.parametrize("runner_retry", [False, True], ids=["report", "runner-retry"])
def test_status_uses_one_ledger_read_during_a_concurrent_report(
    witness_receipt, capsys, monkeypatch, runner_retry
):
    from concurrent.futures import ThreadPoolExecutor

    from aegis_core.telemetry_engine import ledger

    repo, check = witness_receipt
    appended = {"v": ledger.LEDGER_VERSION, "kind": "empty_join", "check": check["id"], "tree": check["tree"]}
    if runner_retry:
        timeout = dict(_passing_suite("go"), exit=124, passed=0, timed_out=True, complete=False, evidence=False)
        check.update(passed=False, tests=dict(timeout, languages=[timeout]))
        runner_error = dict(_passing_suite("rust"), exit=2, evidence=False)
        appended = dict(check, id="b" * 16, tests=dict(runner_error, languages=[runner_error]))
    ledger.append_rows(repo.root, [check])
    read, classify = ledger.read, ledger.credit_event_rows
    snapshots = []
    classifications = []

    def append_evidence():
        ledger.append_rows(repo.root, [appended])

    def read_with_append(root):
        snapshot = read(root)
        snapshots.append(snapshot)
        if len(snapshots) == 1:
            with ThreadPoolExecutor(max_workers=1) as pool:
                pool.submit(append_evidence).result(timeout=10)
        return snapshot

    def count_classifications(rows):
        if any(rows is snapshot.raw_rows for snapshot in snapshots):
            classifications.append(rows)
        return classify(rows)

    monkeypatch.setattr("aegis_core.telemetry_engine.ledger.read", read_with_append)
    monkeypatch.setattr("aegis_core.telemetry_engine.ledger.credit_event_rows", count_classifications)
    first = json.loads(_witness_status(repo, capsys, "--json"))
    if runner_retry:
        assert first["qualification"]["code"] == "tests_incomplete"
        assert first["qualification"]["check"] == check["id"]
        assert "Go test suite timeout" in first["qualification"]["next_action"]
    else:
        assert first["qualification"]["code"] == "report_unknown"
    assert [rule["triggers"] for rule in first["rules"]] == [0]
    assert len(snapshots) == 1
    second = json.loads(_witness_status(repo, capsys, "--json"))
    if runner_retry:
        assert second["qualification"]["code"] == "tests_runner_error"
        assert second["qualification"]["check"] == appended["id"]
        assert "Rust test runner's nonzero exit (exit code 2)" in second["qualification"]["next_action"]
    else:
        assert second["qualification"]["code"] == "empty_join"
    assert [rule["triggers"] for rule in second["rules"]] == [0]
    assert len(snapshots) == 2
    assert len(hv.ledger_rows(repo.root)) == 2
    assert classifications == [snapshot.raw_rows for snapshot in snapshots]


@pytest.mark.parametrize("snapshot_input", [False, True], ids=["ledger-view", "witness-snapshot"])
def test_unpopulated_view_reads_credit_from_root(witness_receipt, snapshot_input):
    from aegis_core import credit, fitness, rules
    from aegis_core.telemetry_engine import ledger
    from aegis_core.witness_status import WitnessSnapshot

    repo, check = witness_receipt
    claim = {"v": check["v"], "event": "claimed", "tree": check["tree"], "host": "fixture", "session": "writer"}
    ledger.append_rows(repo.root, [check, _reviewed_report(check), claim])
    commit = repo.commit("land the witnessed tree")
    repo.git("branch", "-f", "main", commit)
    credit.confirm(repo.root, client=hv.FakeCI([hv.ci_run(commit)]))

    unpopulated = WitnessSnapshot(rows=[]) if snapshot_input else ledger.LedgerView(rows=[])
    snapshot = WitnessSnapshot.from_view(unpopulated)
    projection = credit.project_credits(repo.root, view=snapshot)
    (observed,) = projection.credits
    assert projection.available and observed.counts
    assert (observed.check, observed.tree) == (check["id"], check["tree"])
    assert credit.claimed_summary(repo.root, view=snapshot)["claimed"] == 1
    fits = fitness.for_rules(repo.root, rules.load_rules(repo.root).rules, view=snapshot)
    assert fits["reviewed"].triggers == 1
    assert snapshot.raw_rows is None
    assert snapshot.witness_unavailable


def test_direct_unpopulated_snapshot_has_no_witness_evidence(witness_receipt, monkeypatch):
    from aegis_core import credit, witness_status

    repo, check = witness_receipt
    snapshot = witness_status.WitnessSnapshot(rows=[])
    assert snapshot.credit_events == ()
    assert snapshot.witness_unavailable
    monkeypatch.setattr("aegis_core.telemetry_engine.ledger.read", lambda root: snapshot)
    qualification = witness_status.check_qualification(
        repo.root, "recorded", check, project_snapshot=None, approval_lookup=credit.approval_lookup,
    )
    assert qualification["code"] == "evidence_unavailable"
    assert qualification["check"] == check["id"]


@pytest.mark.parametrize("snapshot_input", [False, True], ids=["ledger-view", "witness-snapshot"])
def test_status_keeps_failed_ledger_read_as_its_only_read(witness_receipt, capsys, monkeypatch, snapshot_input):
    from aegis_core import storage
    from aegis_core.telemetry_engine import ledger
    from aegis_core.witness_status import WitnessSnapshot

    repo, check = witness_receipt
    ledger.append_rows(repo.root, [check, _reviewed_report(check)])
    path = hv.ledger_path(repo.root)
    failure = "fixture ledger read refused"
    view_type = WitnessSnapshot if snapshot_input else ledger.LedgerView
    failed_read = view_type(rows=[], error=failure)
    reads = []
    read_jsonl = storage.read_jsonl

    def read_failed(root):
        reads.append(Path(root))
        return failed_read

    def watch_fallback(target, *args, **kwargs):
        if Path(target) == path:
            reads.append(path)
        return read_jsonl(target, *args, **kwargs)

    monkeypatch.setattr("aegis_core.telemetry_engine.ledger.read", read_failed)
    monkeypatch.setattr("aegis_core.credit.read_jsonl", watch_fallback)
    monkeypatch.setattr("aegis_core.storage.read_jsonl", watch_fallback)
    status = json.loads(_witness_status(repo, capsys, "--json"))
    assert reads == [repo.root]
    assert status["ledger"]["error"] == failure
    assert status["qualification"] == {
        "code": "evidence_unavailable",
        "next_action": "Inspect the witness ledger and its read diagnostics before retrying `aegis status`.",
    }
    (fit,) = status["rules"]
    assert fit["evidence_available"] is False
    assert fit["evidence_error"] == failure


@pytest.mark.parametrize("disposition,expected", [
    ("omitted", "tests_omitted"), ("incomplete", "tests_incomplete"), ("failed", "tests_failed"),
    ("void", "voided"), ("flake", "flaky"), ("unsigned", "approval_required"),
    ("unsigned_without_ci", "approval_required"), ("unverified_ci", "awaiting_ci"),
    ("forged_join", "report_unknown"),
])
def test_status_names_the_observed_blocker(witness_receipt, capsys, disposition, expected):
    from aegis_core import credit
    from aegis_core.telemetry_engine import ledger

    repo, check = witness_receipt
    rows = [check]
    if disposition == "omitted":
        check["tests"] = None
    elif disposition in ("incomplete", "failed"):
        check["passed"] = False
        check["tests"].update({"complete": False} if disposition == "incomplete" else {"failed": 1, "exit": 1})
    else:
        report = {"v": ledger.LEDGER_VERSION, "event": "report", "check": check["id"], "tree": check["tree"],
                  "rule": "reviewed", "result": "tp"}
        rows.append(report)
        if disposition == "void":
            rows.append({"v": ledger.LEDGER_VERSION, "event": "void", "check": check["id"],
                         "reason": "synthetic\nunsafe detail"})
        elif disposition == "flake":
            rows.append(dict(check, id="b" * 16, passed=False))
        elif disposition in ("unsigned", "unsigned_without_ci"):
            repo.write(".aegis/config.json", "{}\n")
            check.update(tree=hv.tree_now(repo.root), protected_changed=True, protected=["config"])
            report["tree"] = check["tree"]
        elif disposition == "forged_join":
            report["tree"] = "b" * 40
    ledger.append_rows(repo.root, rows)
    if disposition in ("unsigned", "unsigned_without_ci", "unverified_ci"):
        commit = repo.commit("landed change")
        repo.git("branch", "-f", "main", commit)
        if disposition == "unsigned":
            credit.confirm(repo.root, client=hv.FakeCI([hv.ci_run(commit)]))
        elif disposition == "unverified_ci":
            ledger.append_rows(repo.root, [{"v": ledger.LEDGER_VERSION, "event": "ci", "commit": commit,
                                           "ci_conclusion": "success", "run_id": 1, "ci_run_attempt": 1}])

    before = hv.ledger_path(repo.root).read_bytes()
    output = _witness_status(repo, capsys, "--json")
    assert "unsafe detail" not in output
    payload = json.loads(output)
    assert payload["qualification"]["code"] == expected
    assert payload["qualification"]["next_action"]
    if disposition == "unverified_ci":
        assert payload["qualification"]["next_action"].startswith("Run `aegis sync` to verify")
    assert f"Rule witness [{expected}]" in _witness_status(repo, capsys)
    assert [rule["triggers"] for rule in payload["rules"]] == [0]
    assert hv.ledger_path(repo.root).read_bytes() == before


def _reviewed_report(check):
    return {"v": check["v"], "event": "report", "check": check["id"], "tree": check["tree"],
            "rule": "reviewed", "result": "tp"}


def _empty_join_observation(check):
    return {"v": check["v"], "kind": "empty_join", "check": check["id"], "tree": check["tree"]}


def test_status_preserves_first_eligible_report_and_current_tree(witness_receipt, capsys):
    from aegis_core import credit
    from aegis_core.storage import append_jsonl
    from aegis_core.telemetry_engine import ledger
    from aegis_core.witness_status import WitnessSnapshot

    repo, check = witness_receipt
    repo.write("src/app.py", "def app():\n    return 3\n")
    other = dict(check, id="b" * 16, tree=hv.tree_now(repo.root))
    ledger.append_rows(repo.root, [check, other])
    # Historical duplicates must reach the reader. The current writer deduplicates them.
    append_jsonl(hv.ledger_path(repo.root), [
        dict(_reviewed_report(check), tree=other["tree"], result="trigger"),
        _reviewed_report(other),
        _reviewed_report(check),
        dict(_reviewed_report(check), result="trigger"),
    ])

    projection = credit.project_credits(repo.root, view=WitnessSnapshot.from_view(ledger.read(repo.root)))
    assert [(item.check, item.tree, item.result) for item in projection.credits] == [
        (other["id"], other["tree"], "tp"),
        (check["id"], check["tree"], "tp"),
    ]
    for current, value in ((other, 3), (check, 2)):
        repo.write("src/app.py", f"def app():\n    return {value}\n")
        qualification = json.loads(_witness_status(repo, capsys, "--json"))["qualification"]
        assert qualification["code"] == "awaiting_landing"
        assert (qualification["check"], qualification["tree"]) == (current["id"], current["tree"])


def test_status_preserves_legacy_report_and_refuses_torn_snapshot(witness_receipt, capsys):
    from aegis_core import credit
    from aegis_core.storage import append_jsonl
    from aegis_core.telemetry_engine import ledger
    from aegis_core.witness_status import WitnessSnapshot

    repo, check = witness_receipt
    legacy = {"v": check["v"], "event": "report", "check": check["id"], "for_rule": "reviewed", "result": "tp"}
    ledger.append_rows(repo.root, [check])
    append_jsonl(hv.ledger_path(repo.root), [legacy, dict(_reviewed_report(check), result="trigger")])
    projection = credit.project_credits(repo.root, view=WitnessSnapshot.from_view(ledger.read(repo.root)))
    (item,) = projection.credits
    assert (item.check, item.tree, item.rule, item.result) == (check["id"], check["tree"], "reviewed", "tp")
    assert json.loads(_witness_status(repo, capsys, "--json"))["qualification"]["code"] == "report_unknown"

    with hv.ledger_path(repo.root).open("ab") as stream:
        stream.write(b'{"v":2,')
    result = json.loads(_witness_status(repo, capsys, "--json"))
    assert result["ledger"]["torn_tail"] is True
    assert result["qualification"]["code"] == "evidence_unavailable"
    assert "check" not in result["qualification"]


def test_recorded_check_reads_post_append_links_and_only_lands_relevant_checks(
    status_policy_repo, capsys, monkeypatch,
):
    from aegis_cli.cli import main
    from aegis_core import checkrun, gitevidence
    from aegis_core.telemetry_engine import ledger

    repo, _ = status_policy_repo
    repo.write(".gitignore", ".aegis/state/\n")
    repo.write("run_checks.py", hv.PASSING)
    repo.commit("prepare the recorded check fixture")
    repo.branch("witness")
    repo.write("src/app.py", "def app():\n    return 2\n")
    hv.use_stub_runner(repo.home.path)
    commits = gitevidence.commits
    searches = []

    def count_history(*args, **kwargs):
        searches.append(None)
        return commits(*args, **kwargs)

    def run_record():
        assert main(["check", "--record", "--tests", "--workspace", str(repo.root),
                     "--base", "main", "--json"]) == 0
        return json.loads(capsys.readouterr().out)

    monkeypatch.setattr("aegis_core.gitevidence.commits", count_history)
    first = run_record()
    assert first["qualification"]["code"] == "report_same_session"
    ledger.append_rows(repo.root, [_reviewed_report(first["check"])])
    repo.write("src/app.py", "def app():\n    return 3\n")
    assert run_record()["qualification"]["code"] == "report_same_session"
    assert searches == []
    record = checkrun.record

    def record_then_link(*args, **kwargs):
        outcome = record(*args, **kwargs)
        ledger.append_rows(repo.root, [_reviewed_report(outcome.row)])
        return outcome

    monkeypatch.setattr("aegis_core.checkrun.record", record_then_link)
    linked = run_record()
    assert linked["qualification"]["code"] == "awaiting_landing"
    assert linked["qualification"]["check"] == linked["check"]["id"]
    assert len(searches) == 1


@pytest.mark.parametrize("passing_first", [True, False], ids=["pass-first", "fail-first"])
@pytest.mark.parametrize("evidence", ["absent", "report", "diagnostic", "void"])
def test_status_checks_consistency_before_report_guidance(witness_receipt, capsys, passing_first, evidence):
    from aegis_core.telemetry_engine import ledger

    repo, check = witness_receipt
    check.update(cmd_digest="recipe", env_class="local")
    failure = dict(check, id="b" * 16, passed=False, tests={"exit": 1, "passed": 0, "failed": 1})
    rows = [check, failure] if passing_first else [failure, check]
    if evidence == "report":
        rows.append(_reviewed_report(check))
    elif evidence == "diagnostic":
        rows.append(_empty_join_observation(check))
    elif evidence == "void":
        rows.append({"v": check["v"], "event": "void", "check": check["id"], "reason": "reverted"})
    ledger.append_rows(repo.root, rows)

    expected = "voided" if evidence == "void" else "flaky"
    document = json.loads(_witness_status(repo, capsys, "--json"))
    assert document["qualification"]["code"] == expected
    assert document["qualification"]["check"] == check["id"]
    assert "aegis_report_outcome" not in document["qualification"]["next_action"]
    assert f"Rule witness [{expected}]" in _witness_status(repo, capsys)
    assert [rule["triggers"] for rule in document["rules"]] == [0]


@pytest.mark.parametrize("field,different", [
    ("tree", "b" * 40), ("cmd_digest", "other-recipe"), ("env_class", "other-runtime"),
])
def test_status_consistency_uses_tree_command_and_environment(witness_receipt, capsys, field, different):
    from aegis_core.telemetry_engine import ledger

    repo, check = witness_receipt
    check.update(cmd_digest="recipe", env_class="local")
    failure = dict(check, id="b" * 16, passed=False)
    failure[field] = different
    retry = dict(check, id="c" * 16)
    ledger.append_rows(repo.root, [failure, check, retry])
    qualification = json.loads(_witness_status(repo, capsys, "--json"))["qualification"]
    assert qualification["code"] == "report_unknown"
    assert qualification["check"] == retry["id"]


def test_status_with_torn_retry_history_suppresses_reporting(witness_receipt, capsys):
    from aegis_core.telemetry_engine import ledger

    repo, check = witness_receipt
    ledger.append_rows(repo.root, [check, _reviewed_report(check), dict(check, id="b" * 16)])
    path = hv.ledger_path(repo.root)
    with path.open("ab") as stream:
        stream.write(b'{"v":2,')
    before = path.read_bytes()

    result = json.loads(_witness_status(repo, capsys, "--json"))
    assert result["ledger"]["torn_tail"] is True
    assert result["qualification"]["code"] == "evidence_unavailable"
    assert "aegis_report_outcome" not in result["qualification"]["next_action"]
    assert path.read_bytes() == before


@pytest.mark.parametrize("stage,expected,use_older", [
    ("landing", "awaiting_landing", True), ("ci", "awaiting_ci", True),
    ("approval", "approval_required", True), ("verified", "confirmed", True),
    ("void", "report_unknown", False), ("ci_void", "report_unknown", False),
    ("absent", "report_unknown", False), ("diagnostic", "empty_join", False),
    ("new_report", "awaiting_landing", False), ("different_tree", "report_unknown", False),
])
def test_status_retry_selects_the_newest_usable_exact_link(witness_receipt, capsys, stage, expected, use_older):
    from aegis_core import credit
    from aegis_core.telemetry_engine import ledger

    repo, check = witness_receipt
    if stage == "approval":
        repo.write(".aegis/config.json", "{}\n")
        check.update(tree=hv.tree_now(repo.root), protected_changed=True, protected=["config"])
    older = dict(check, id="d" * 16)
    retry = dict(check, id="b" * 16)
    report = _reviewed_report(check)
    rows = [older, check, retry]
    if stage != "absent":
        if stage == "different_tree":
            report["tree"] = "c" * 40
        rows.append(report)
    if stage == "landing":
        rows.append(_reviewed_report(older))
    if stage == "void":
        rows.append({"v": check["v"], "event": "void", "check": check["id"], "reason": "reverted"})
    elif stage == "diagnostic":
        rows.append(_empty_join_observation(retry))
    elif stage == "new_report":
        rows.append(_reviewed_report(retry))
    ledger.append_rows(repo.root, rows)
    if stage in ("ci", "approval", "verified", "ci_void"):
        commit = repo.commit("landed selected tree")
        repo.git("branch", "-f", "main", commit)
        if stage in ("verified", "ci_void"):
            conclusion = "success" if stage == "verified" else "failure"
            credit.confirm(repo.root, client=hv.FakeCI([hv.ci_run(commit, conclusion)]))

    before = hv.ledger_path(repo.root).read_bytes()
    document = json.loads(_witness_status(repo, capsys, "--json"))
    receipt = check if use_older else retry
    assert document["qualification"]["code"] == expected
    assert document["qualification"]["check"] == receipt["id"]
    assert receipt["id"] in _witness_status(repo, capsys)
    assert [rule["triggers"] for rule in document["rules"]] == [int(stage == "verified")]
    assert hv.ledger_path(repo.root).read_bytes() == before


def _passing_suite(language):
    return {"language": language, "exit": 0, "passed": 1, "failed": 0, "complete": True,
            "timed_out": False, "evidence": True}


@pytest.mark.parametrize("case,expected", [
    ("zero_passed", "tests_incomplete"), ("skipped_native", "tests_incomplete"),
    ("native_failure", "tests_failed"), ("negative", "tests_incomplete"),
    ("non_integer", "tests_incomplete"), ("boolean_count", "tests_incomplete"),
    ("empty_list", "tests_incomplete"), ("bad_suite", "tests_incomplete"),
    ("false_evidence", "tests_incomplete"), ("missing_complete", "tests_incomplete"),
    ("timeout", "tests_incomplete"), ("missing_timeout", "tests_incomplete"),
    ("inconsistent_counts", "tests_incomplete"), ("legacy", "report_unknown"), ("valid_suites", "report_unknown"),
])
def test_status_requires_supported_suite_evidence(witness_receipt, capsys, case, expected):
    from aegis_core.telemetry_engine import ledger

    repo, check = witness_receipt
    tests = check["tests"]
    native = _passing_suite("go")
    if case not in ("legacy", "zero_passed"):
        tests["languages"] = [_passing_suite("python"), native]
    updates = {
        "zero_passed": {"exit": 1, "passed": 0}, "negative": {"failed": -1},
        "non_integer": {"passed": "2"}, "boolean_count": {"passed": True},
        "empty_list": {"languages": []}, "bad_suite": {"languages": [native, "invalid"]},
        "inconsistent_counts": {"passed": 3},
    }
    tests.update(updates.get(case, {}))
    native.update({
        "skipped_native": {"passed": 0, "evidence": False, "skipped": 1},
        "native_failure": {"exit": 1, "failed": 1, "passed": 0, "evidence": False},
        "false_evidence": {"evidence": False}, "timeout": {"timed_out": True},
    }.get(case, {}))
    if case == "skipped_native":
        tests.update(exit=1, passed=1)
    elif case == "native_failure":
        tests.update(exit=1, passed=1, failed=1)
    elif case == "missing_complete":
        del native["complete"]
    elif case == "missing_timeout":
        del native["timed_out"]
    check["passed"] = case not in ("skipped_native", "native_failure", "zero_passed")
    ledger.append_rows(repo.root, [check])

    result = json.loads(_witness_status(repo, capsys, "--json"))["qualification"]
    assert result["code"] == expected
    assert ("aegis_report_outcome" in result["next_action"]) is (expected == "report_unknown")
    assert f"Rule witness [{expected}]" in _witness_status(repo, capsys)


def test_status_rejects_contradictory_receipt_with_verified_ci(witness_receipt, capsys):
    from aegis_core import credit
    from aegis_core.sync import sync
    from aegis_core.telemetry_engine import ledger

    repo, check = witness_receipt
    check["tests"]["languages"] = [_passing_suite("python"), dict(_passing_suite("go"), evidence=False)]
    ledger.append_rows(repo.root, [check])
    submitted = credit.submit_report(repo.root, tree=check["tree"], session="writer", host="fixture",
                                     key="historic-join", outcome="success", rules_for=lambda _: ["reviewed"])
    assert submitted["check"] == check["id"] and submitted["credited"] == ["reviewed"]
    commit = repo.commit("landed contradictory ledger fixture")
    repo.git("branch", "-f", "main", commit)
    forge = hv.FakeCI([hv.ci_run(commit)])

    for _ in range(2):
        credit.confirm(repo.root, client=forge)
        status = json.loads(_witness_status(repo, capsys, "--json"))
        qualification = status["qualification"]
        assert qualification["code"] == "tests_incomplete"
        assert "aegis_report_outcome" not in qualification["next_action"]
        assert [rule["triggers"] for rule in status["rules"]] == [0]
        assert sync(repo.root, ci_client=forge).derived["rules"]["reviewed"]["triggers"] == 0
    assert len(hv.rows_of(repo.root, "report")) == 1


@pytest.mark.parametrize("case", [
    "short_aggregate", "short_suite", "totals", "huge", "wrong_type", "alias", "inferred_skips", "inferred_collection",
])
def test_status_refuses_contradictory_producer_counts(witness_receipt, capsys, case):
    from aegis_core.telemetry_engine import ledger

    repo, check = witness_receipt
    tests = check["tests"]
    if case == "short_aggregate":
        tests["collected"] = 0
    else:
        suites = [dict(_passing_suite("python"), collected=1, deselected=2, skipped=0),
                  dict(_passing_suite("go"), collected=1, deselected=0, skipped=0)]
        tests.update(languages=suites, collected=2, deselected=2, skipped=0)
        if case == "short_suite":
            suites[1]["collected"] = 0
        elif case == "totals":
            tests["deselected"] = 1
        elif case == "huge":
            suites[1]["deselected"] = 2 ** 64
        elif case == "wrong_type":
            suites[1]["skipped"] = False
        elif case == "alias":
            suites[1]["exit_code"] = 1
        elif case == "inferred_skips":
            del tests["collected"]
            del suites[1]["skipped"]
            suites[1]["collected"] = 2
        elif case == "inferred_collection":
            del tests["skipped"]
            del suites[1]["collected"]
            suites[1]["skipped"] = 2
            tests["collected"] = 3
    ledger.append_rows(repo.root, [check])
    output = json.loads(_witness_status(repo, capsys, "--json"))["qualification"]
    assert output["code"] == "tests_incomplete"
    assert "aegis_report_outcome" not in output["next_action"]


@pytest.mark.parametrize("language", ["python", "global", "go", "rust", "ts"])
def test_status_accepts_compatible_producer_counts(witness_receipt, capsys, language):
    from aegis_core.telemetry_engine import ledger

    repo, check = witness_receipt
    tests = check["tests"]
    tests.update(passed=1, collected=2, skipped=1, deselected=2)
    if language != "global":
        suite = dict(_passing_suite(language), collected=2, skipped=1, deselected=2)
        if language != "python":
            suite["exit_code"] = 0
        tests["languages"] = [suite]
    ledger.append_rows(repo.root, [check])
    assert json.loads(_witness_status(repo, capsys, "--json"))["qualification"]["code"] == "report_unknown"


@pytest.mark.parametrize("other", ["skipped", "timeout"])
@pytest.mark.parametrize("reverse", [False, True], ids=["failure-first", "failure-last"])
def test_status_keeps_observed_case_failure_with_incomplete_suites(witness_receipt, capsys, other, reverse):
    from aegis_core.telemetry_engine import ledger

    repo, check = witness_receipt
    failed = dict(_passing_suite("python"), exit=1, failed=1, passed=0, evidence=False)
    skipped = dict(_passing_suite("go"), passed=0, skipped=1, evidence=False)
    if other == "timeout":
        skipped.update(timed_out=True, complete=False, exit=124, skipped=0)
    suites = [skipped, failed] if reverse else [failed, skipped]
    check.update(passed=False, tests={"exit": (suites[0]["exit"] or suites[1]["exit"]), "passed": 0,
                                    "failed": 1, "timed_out": other == "timeout",
                                    "complete": other != "timeout", "languages": suites})
    ledger.append_rows(repo.root, [check])
    result = json.loads(_witness_status(repo, capsys, "--json"))["qualification"]
    assert result["code"] == "tests_failed"
    assert "incomplete" in result["next_action"]
    assert "incomplete" in _witness_status(repo, capsys)


def test_status_distinguishes_runner_error_from_case_failure(witness_receipt, capsys):
    from aegis_core.telemetry_engine import ledger

    repo, check = witness_receipt
    suite = dict(_passing_suite("rust"), passed=2, exit=2, evidence=False)
    check["tests"].update(exit=2, languages=[suite])
    check["passed"] = False
    ledger.append_rows(repo.root, [check])
    result = json.loads(_witness_status(repo, capsys, "--json"))["qualification"]
    assert result["code"] == "tests_runner_error"
    assert "runner" in result["next_action"]


@pytest.mark.parametrize("shape", ["aggregate", "per-language"])
@pytest.mark.parametrize("updates,expected", [
    pytest.param({"passed": 1, "failed": 5}, "tests_failed", id="failed-cases"),
    pytest.param({"passed": 2}, "tests_runner_error", id="runner-error"),
    pytest.param({"passed": 0, "collected": 0}, "tests_incomplete", id="zero-collection"),
    pytest.param({"timed_out": True}, "tests_incomplete", id="timeout"),
    pytest.param({"complete": False}, "tests_incomplete", id="incomplete"),
    pytest.param({"evidence": True}, "tests_incomplete", id="nonzero-with-evidence"),
    pytest.param({"exit": 0, "evidence": True}, "report_unknown", id="clean-with-evidence"),
])
def test_status_classifies_exit_five_from_observed_cases(witness_receipt, capsys, shape, updates, expected):
    from aegis_core.telemetry_engine import ledger

    repo, check = witness_receipt
    tests = dict(check["tests"], exit=5, timed_out=False, evidence=False)
    tests.update(updates)
    if shape == "per-language":
        tests["languages"] = [dict(tests, language="ts")]
    check.update(passed=tests["exit"] == 0, tests=tests)
    ledger.append_rows(repo.root, [check])
    before = hv.ledger_path(repo.root).read_bytes()

    result = json.loads(_witness_status(repo, capsys, "--json"))["qualification"]
    assert result["code"] == expected
    assert result["check"] == check["id"] and result["tree"] == check["tree"]
    assert f"Rule witness [{expected}]" in _witness_status(repo, capsys)
    assert hv.ledger_path(repo.root).read_bytes() == before


@pytest.mark.parametrize("field", ["env_class", "head"])
def test_status_refuses_malformed_projection_history(witness_receipt, capsys, field):
    from aegis_core.telemetry_engine import ledger

    repo, check = witness_receipt
    malformed = dict(check, id="b" * 16, **{field: ["fixture"]})
    ledger.append_rows(repo.root, [check, _reviewed_report(check), malformed])
    result = json.loads(_witness_status(repo, capsys, "--json"))["qualification"]
    assert result["code"] == "evidence_unavailable"


@pytest.mark.parametrize("alternative", [False, True], ids=["retry", "alternative"])
def test_status_skips_stranded_head_after_squash(witness_receipt, capsys, alternative):
    from aegis_core import credit
    from aegis_core.telemetry_engine import ledger

    repo, check = witness_receipt
    stranded = dict(check, id="b" * 16, head=repo.commit("topic witness"))
    landing = repo.git("commit-tree", check["tree"], "-p", check["base"], "-m", "squashed witness")
    repo.git("update-ref", "refs/heads/main", landing)
    repo.git("checkout", "-q", "main")
    retry = dict(check, id="c" * 16, head=landing)
    if alternative:
        ledger.append_rows(repo.root, [check, _reviewed_report(check)])
    ledger.append_rows(repo.root, [stranded, _reviewed_report(stranded), retry])
    credit.confirm(repo.root, client=hv.FakeCI([hv.ci_run(landing)]))

    result = json.loads(_witness_status(repo, capsys, "--json"))["qualification"]
    assert result["code"] == ("confirmed" if alternative else "report_unknown")
    assert result["check"] == (check["id"] if alternative else retry["id"])
    assert result.get("commit") == (landing if alternative else None)


@pytest.fixture(autouse=True)
def _freeze_status_today(monkeypatch):
    """Freeze only the status clock, preserving the real date type."""
    monkeypatch.setattr("aegis_cli.status._today", lambda: _STATUS_TODAY)


@pytest.fixture
def mixed_service_states(tmp_path, monkeypatch):
    """One workspace lists served, retired, untargeted and shipped guidance."""
    import aegis_cli.init as init_module

    rules = tmp_path / ".aegis" / "rules" / "traps"
    rules.mkdir(parents=True)
    texts = {
        "served": "---\nid: served\ntarget_paths: ['*.py']\n---\n# Apply café\n",
        "retired": "---\nid: retired\ntarget_paths: ['*.py']\nexpired_at: 2026-01-01\n---\n" + "R" * 800,
        "untargeted": "---\nid: untargeted\n---\n" + "U" * 1200,
    }
    for name, text in texts.items():
        (rules / f"{name}.md").write_bytes(text.encode("utf-8-sig"))
    core = tmp_path / "rules"
    core.mkdir()
    guide = core / "guide.md"
    guide.write_text("---\nid: guide\n---\n" + "G" * 1600, encoding="utf-8")
    monkeypatch.setattr(init_module, "packaged_dir", lambda name: core)
    monkeypatch.setattr(init_module, "packaged_rules", lambda: {"guide": guide})
    return tmp_path, texts["served"]


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
@pytest.mark.parametrize("has_served", [True, False], ids=["mixed", "none-served"])
def test_status_cli_counts_only_served_rules(mixed_service_states, capsys, json_output, has_served):
    from aegis_cli.cli import main
    from aegis_core.taxonomy import CHARS_PER_TOKEN_ESTIMATE

    workspace, served_text = mixed_service_states
    if not has_served:
        (workspace / ".aegis" / "rules" / "traps" / "served.md").unlink()
    expected_count = int(has_served)
    expected_tokens = len(served_text) // CHARS_PER_TOKEN_ESTIMATE if has_served else 0
    states = {"guide": "not_loaded", "retired": "retired", "untargeted": "untargeted"}
    if has_served:
        states["served"] = "served"
    argv = ["status", "--workspace", str(workspace), "--plain"]
    if json_output:
        argv.append("--json")

    assert main(argv) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    if json_output:
        payload = json.loads(captured.out)
        assert payload["estimated_tokens"] == expected_tokens
        assert payload["core_rules"] == 0
        assert payload["adaptive_rules"] == expected_count
        assert payload["core_rules_shown"] == 1
        assert payload["adaptive_rules_shown"] == 2 + expected_count
        assert {r["name"]: r["service_state"] for r in payload["rules"]} == states
    else:
        assert "Core rules:     1 shown, 0 served" in captured.out
        assert f"Adaptive rules: {2 + expected_count} shown, {expected_count} served" in captured.out
        assert f"Context load:   ~{expected_tokens:,} tokens (pre-JIT max)" in captured.out
        budget = next(line for line in captured.out.splitlines() if "Token budget:" in line)
        assert f"{expected_tokens:,}/2,000" in budget
        for name, state in states.items():
            row = next(line for line in captured.out.splitlines() if line.lstrip().startswith(name + " "))
            assert re.split(r" {2,}", row.strip())[-2] == state


@pytest.fixture
def status_policy_repo(tmp_path, monkeypatch):
    """Build our own reviewed history; never depend on checkout history."""
    from tests import helpers_humangate as hg

    if not hg.git_ok():
        pytest.skip("needs git")
    home = hg.Home(tmp_path / "home")
    for name, value in home.env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("GIT_CONFIG_GLOBAL", raising=False)
    repo = hg.Repo(tmp_path / "project", home)
    text = "---\nid: reviewed\nenforcement: gate\ntarget_paths: ['src/*.py']\n---\n# Reviewed\n"
    repo.write(".aegis/rules/invariants/reviewed.md", text)
    repo.write("src/app.py", "value = 1\n")
    repo.commit("reviewed fixture policy")
    repo.git("update-ref", "refs/remotes/origin/main", repo.head())
    repo.git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
    return repo, text


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
@pytest.mark.parametrize("change", ["untargeted", "new-mandatory", "removed", "rewritten"])
def test_status_cli_uses_reviewed_policy(status_policy_repo, capsys, json_output, change):
    from aegis_cli.cli import main

    repo, reviewed = status_policy_repo
    path = ".aegis/rules/invariants/reviewed.md"
    if change == "untargeted":
        repo.write(path, reviewed.replace("target_paths: ['src/*.py']\n", ""))
    elif change == "new-mandatory":
        repo.write(".aegis/rules/invariants/pending.md", reviewed.replace("reviewed", "pending") + "pending\n" * 50)
    elif change == "removed":
        (repo.root / path).unlink()
    else:
        repo.write(path, reviewed + "branch-local body\n" * 50)
    assert main(["scan", str(repo.root / "src/app.py"), "--workspace", str(repo.root), "--json"]) == 0
    scan = json.loads(capsys.readouterr().out)
    assert [r["name"] for r in scan["relevant_rules"]] == ["reviewed"]
    expected_shown = 2 if change == "new-mandatory" else 0 if change == "removed" else 1
    expected_tokens = len(reviewed) // 4
    argv = ["status", "--workspace", str(repo.root), "--plain"] + (["--json"] if json_output else [])
    assert main(argv) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    if json_output:
        payload = json.loads(captured.out)
        assert payload["adaptive_rules"] == 1
        assert payload["adaptive_rules_shown"] == expected_shown
        assert payload["estimated_tokens"] == expected_tokens
        assert payload["rules_base"] == scan["rules_base"]
        expected_counts = {"new": 0, "changed": 0, "broken": 0, "removed": 0}
        expected_counts[{"untargeted": "changed", "new-mandatory": "new",
                         "removed": "removed", "rewritten": "changed"}[change]] = 1
        assert payload["unreviewed_counts"] == expected_counts
        assert "unreviewed_rules" not in payload
        assert payload["unreviewed_total"] == len(scan["unreviewed_rules"])
        assert payload["next_action"] == "Review rule changes with `aegis check --ci`."
        expected_states = {} if change == "removed" else {"reviewed": "served"}
        if change == "new-mandatory":
            expected_states["pending"] = "not_loaded"
        assert {r["name"]: r["service_state"] for r in payload["rules"]} == expected_states
        assert payload["untargeted"] == []
    else:
        assert f"Adaptive rules: {expected_shown} shown, 1 served" in captured.out
        assert f"Context load:   ~{expected_tokens} tokens (pre-JIT max)" in captured.out
        assert scan["rules_base"]["commit"] in captured.out
        assert "Unreviewed rules: 1 total" in captured.out
        assert "Unreviewed rule:" not in captured.out
        assert "No rules found" not in captured.out
        assert "rule(s) apply to no file" not in captured.out


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
def test_status_cli_without_repository_uses_workspace_policy(tmp_path, capsys, json_output):
    from aegis_cli.cli import main

    rules = tmp_path / ".aegis/rules/invariants"
    rules.mkdir(parents=True)
    text = "---\nid: local\nenforcement: gate\ntarget_paths: ['*.py']\n---\n# Local\n"
    (rules / "local.md").write_bytes(text.encode("utf-8"))
    argv = ["status", "--workspace", str(tmp_path), "--plain"] + (["--json"] if json_output else [])
    assert main(argv) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    if json_output:
        payload = json.loads(captured.out)
        assert payload["adaptive_rules"] == payload["adaptive_rules_shown"] == 1
        assert payload["estimated_tokens"] == len(text) // 4
        assert payload["rules"][0]["service_state"] == "served"
        assert "rules_base" not in payload and "unreviewed_counts" not in payload
    else:
        assert "Adaptive rules: 1 shown, 1 served" in captured.out
        assert f"Context load:   ~{len(text) // 4} tokens (pre-JIT max)" in captured.out


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
@pytest.mark.parametrize("detail", ["cannot read object", "git command timed out"])
def test_status_cli_refuses_unreadable_reviewed_policy(status_policy_repo, monkeypatch, capsys, json_output, detail):
    from types import SimpleNamespace
    from aegis_cli.cli import main
    from aegis_core import gitsafe, rule_integrity

    repo, reviewed = status_policy_repo
    repo.write(".aegis/rules/invariants/reviewed.md", reviewed + "working text\n")

    def refuse(*args, **kwargs):
        raise gitsafe.GitError(detail)

    monkeypatch.setattr(rule_integrity, "gitsafe", SimpleNamespace(**{**vars(gitsafe), "read_blobs": refuse}))
    expected = "the reviewed (base) version of the rules cannot be read, so none is served: " + detail
    argv = ["status", "--workspace", str(repo.root), "--plain"] + (["--json"] if json_output else [])
    assert main(argv) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    if json_output:
        payload = json.loads(captured.out)
        assert payload["status"] == "FAIL"
        assert payload["error"] == expected
        assert payload["adaptive_rules"] == payload["estimated_tokens"] == 0
        assert payload["adaptive_rules_shown"] == 1
        assert payload["rules"][0]["service_state"] == "not_loaded"
    else:
        assert expected in captured.out
        assert "Adaptive rules: 1 shown, 0 served" in captured.out
        assert "Context load:   ~0 tokens (pre-JIT max)" in captured.out


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
def test_status_cli_rule_error_serves_no_partial_policy(status_policy_repo, capsys, json_output):
    from aegis_cli.cli import main

    repo, reviewed = status_policy_repo
    repo.write(".aegis/rules/invariants/broken.md", reviewed.replace("reviewed", "broken").replace(
        "enforcement: gate\n", "enforcement: gate\nexpired_at: 2026-01-01\n"))
    assert main(["scan", str(repo.root / "src/app.py"), "--workspace", str(repo.root), "--json"]) == 1
    scan = json.loads(capsys.readouterr().out)
    assert scan["rule_errors"][0]["error"] == (
        "expired_at is not allowed on a rank 2+ rule (a gate, an invariant or enforcement: gate): "
        "retire it with a reviewed change, not by expiry"
    )
    argv = ["status", "--workspace", str(repo.root), "--plain"] + (["--json"] if json_output else [])
    assert main(argv) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    if json_output:
        payload = json.loads(captured.out)
        assert payload["adaptive_rules"] == payload["estimated_tokens"] == 0
        assert payload["adaptive_rules_shown"] == 1
        assert payload["rule_errors"] == scan["rule_errors"]
        assert payload["status"] == "FAIL" and payload["error"] == scan["error"]
        assert payload["rules"][0]["service_state"] == "not_loaded"
    else:
        assert "Adaptive rules: 1 shown, 0 served" in captured.out
        assert "Context load:   ~0 tokens (pre-JIT max)" in captured.out
        assert "rule file(s) cannot be loaded" in captured.out


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
def test_status_cli_redacts_policy_diagnostics_before_truncation(status_policy_repo, monkeypatch, capsys, json_output):
    from types import SimpleNamespace
    from aegis_cli.cli import main
    from aegis_core import gitsafe, rule_integrity

    repo, reviewed = status_policy_repo
    repo.write(".aegis/rules/invariants/pending.md", reviewed.replace("reviewed", "pending").replace(
        "# Reviewed", "# " + "A" * 68 + " token=ghp_" + "B" * 30))
    argv = ["status", "--workspace", str(repo.root), "--plain"] + (["--json"] if json_output else [])
    assert main(argv) == 0
    captured = capsys.readouterr()
    if json_output:
        payload = json.loads(captured.out)
        assert payload["unreviewed_counts"] == {"new": 1, "changed": 0, "broken": 0, "removed": 0}
        assert "unreviewed_rules" not in payload
    else:
        assert "Unreviewed rules: 1 total (new: 1, changed: 0, broken: 0, removed: 0)" in captured.out
    assert "A" * 68 not in captured.out
    assert "ghp_" not in captured.out

    def refuse(*args, **kwargs):
        raise gitsafe.GitError("cannot read object: password=\x1b[31mfixture-secret\x1b[0m " + "Z" * 1200)

    monkeypatch.setattr(rule_integrity, "gitsafe", SimpleNamespace(**{**vars(gitsafe), "read_blobs": refuse}))
    assert main(argv) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "fixture-secret" not in captured.out and "\\u001b" not in captured.out and "\x1b" not in captured.out
    error = json.loads(captured.out)["error"] if json_output else next(
        line.strip().removeprefix("❌ ") for line in captured.out.splitlines() if "cannot read object" in line
    )
    assert error.startswith("the reviewed (base) version of the rules cannot be read, so none is served: "
                            "cannot read object: password=REDACTED ")
    assert len(error) == 1024 and error.endswith("...")


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
@pytest.mark.parametrize("extra_pending", [0, 10], ids=["short", "over-display-limit"])
def test_status_cli_omits_all_unreviewed_rule_text(
    status_policy_repo, capsys, json_output, extra_pending
):
    from aegis_cli.cli import main

    repo, reviewed = status_policy_repo
    token = "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    # This is precisely the producer's lossy ESC -> space spelling. The printable
    # filename also exercises the same path on Windows, where ESC names are invalid.
    unsafe_id = "[31m" + token + " [0m"
    removed_path = ".aegis/rules/invariants/" + unsafe_id + ".md"
    repo.write(removed_path, reviewed.replace("id: reviewed\n", ""))
    repo.commit("reviewed rule with unsafe diagnostic identity")
    repo.git("update-ref", "refs/remotes/origin/main", repo.head())
    (repo.root / removed_path).unlink()
    for rule_id in ["Pending_84.v2"] + [f"pending-{index:02}" for index in range(extra_pending)]:
        repo.write(".aegis/rules/invariants/" + rule_id + ".md", reviewed.replace(
            "id: reviewed", "id: " + rule_id).replace("# Reviewed", "# \x1b[31m" + token + "\x1b[0m"))

    argv = ["status", "--workspace", str(repo.root), "--plain"] + (["--json"] if json_output else [])
    assert main(argv) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert token not in captured.out
    assert unsafe_id not in captured.out
    assert "\x1b" not in captured.out and "\\u001b" not in captured.out
    if json_output:
        payload = json.loads(captured.out)
        assert payload["unreviewed_total"] == extra_pending + 2
        assert payload["unreviewed_counts"] == {"new": extra_pending + 1, "changed": 0, "broken": 0, "removed": 1}
        assert "unreviewed_rules" not in payload
        assert "unreviewed_unnamed" not in payload
        assert payload["next_action"] == "Review rule changes with `aegis check --ci`."
        assert payload["adaptive_rules"] == 2
        assert payload["adaptive_rules_shown"] == extra_pending + 2
    else:
        assert (f"Unreviewed rules: {extra_pending + 2} total "
                f"(new: {extra_pending + 1}, changed: 0, broken: 0, removed: 1)") in captured.out
        assert "Next action: Review rule changes with `aegis check --ci`." in captured.out
        assert "Unreviewed rule:" not in captured.out


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
@pytest.mark.parametrize("unsafe_id", ["Well_formed-84.v2", "_leading", "embedded space", "pending+suffix", "A" * 81,
                                       "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"])
def test_status_cli_counts_removed_rules_without_identifiers(status_policy_repo, capsys, json_output, unsafe_id):
    from aegis_cli.cli import main

    repo, reviewed = status_policy_repo
    path = ".aegis/rules/invariants/" + unsafe_id + ".md"
    repo.write(path, reviewed.replace("id: reviewed\n", ""))
    repo.commit("reviewed diagnostic identity")
    repo.git("update-ref", "refs/remotes/origin/main", repo.head())
    (repo.root / path).unlink()
    argv = ["status", "--workspace", str(repo.root), "--plain"] + (["--json"] if json_output else [])

    assert main(argv) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert unsafe_id not in captured.out
    if json_output:
        payload = json.loads(captured.out)
        assert "unreviewed_rules" not in payload
        assert payload["unreviewed_total"] == 1
        assert payload["unreviewed_counts"] == {"new": 0, "changed": 0, "broken": 0, "removed": 1}
        assert payload["next_action"] == "Review rule changes with `aegis check --ci`."
    else:
        assert "Unreviewed rule:" not in captured.out
        assert "Unreviewed rules: 1 total (new: 0, changed: 0, broken: 0, removed: 1)" in captured.out
        assert "Next action: Review rule changes with `aegis check --ci`." in captured.out


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
@pytest.mark.parametrize("escape", ["M", "c"], ids=["reverse-index", "reset"])
def test_status_cli_omits_esc_filename_in_removed_diagnostic(status_policy_repo, capsys, json_output, escape):
    from aegis_cli.cli import main

    if os.name == "nt":
        pytest.skip("Windows forbids ESC in filenames")
    repo, reviewed = status_policy_repo
    token = "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    path = ".aegis/rules/invariants/\x1b" + escape + token + ".md"
    try:
        repo.write(path, reviewed.replace("id: reviewed\n", ""))
    except OSError as exc:
        if exc.errno in (errno.EINVAL, errno.ENOTSUP):
            pytest.skip("filesystem forbids ESC in filenames")
        raise
    repo.commit("reviewed ESC filename fixture")
    repo.git("update-ref", "refs/remotes/origin/main", repo.head())
    (repo.root / path).unlink()
    argv = ["status", "--workspace", str(repo.root), "--plain"] + (["--json"] if json_output else [])

    assert main(argv) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "ghp_" not in captured.out
    assert "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" not in captured.out
    assert "\x1b" not in captured.out and "\\u001b" not in captured.out
    if json_output:
        payload = json.loads(captured.out)
        assert "unreviewed_rules" not in payload
        assert payload["unreviewed_counts"] == {"new": 0, "changed": 0, "broken": 0, "removed": 1}
        assert payload["unreviewed_total"] == 1
        assert payload["next_action"] == "Review rule changes with `aegis check --ci`."
        assert payload["adaptive_rules"] == 2
        assert payload["adaptive_rules_shown"] == 1
    else:
        assert "Unreviewed rules: 1 total (new: 0, changed: 0, broken: 0, removed: 1)" in captured.out
        assert "Next action: Review rule changes with `aegis check --ci`." in captured.out


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
def test_status_cli_counts_every_unreviewed_state_without_titles(status_policy_repo, capsys, json_output):
    from aegis_cli.cli import main

    repo, reviewed = status_policy_repo
    token = "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    fixture_text = reviewed.replace("id: reviewed\n", "").replace("# Reviewed", "# \x1b[31m" + token + "\x1b[0m")
    for name in ("changed", "broken", "removed"):
        repo.write(f".aegis/rules/invariants/{name}.md", fixture_text)
    repo.commit("reviewed diagnostic state fixtures")
    repo.git("update-ref", "refs/remotes/origin/main", repo.head())
    repo.write(".aegis/rules/invariants/changed.md", fixture_text + "branch-local addition\n")
    repo.write(".aegis/rules/invariants/pending.md", fixture_text)
    (repo.root / ".aegis/rules/invariants/broken.md").write_bytes(b"\xff")
    (repo.root / ".aegis/rules/invariants/removed.md").unlink()
    argv = ["status", "--workspace", str(repo.root), "--plain"] + (["--json"] if json_output else [])

    assert main(argv) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "ghp_" not in captured.out
    assert "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" not in captured.out
    if json_output:
        payload = json.loads(captured.out)
        assert "unreviewed_rules" not in payload
        assert payload["unreviewed_counts"] == {"new": 1, "changed": 1, "broken": 1, "removed": 1}
        assert payload["unreviewed_total"] == 4
        assert payload["next_action"] == "Review rule changes with `aegis check --ci`."
        assert payload["status"] == "FAIL"
        assert payload["adaptive_rules"] == payload["estimated_tokens"] == 0
        assert "invalid UTF-8" in payload["error"]
    else:
        assert "Unreviewed rules: 4 total (new: 1, changed: 1, broken: 1, removed: 1)" in captured.out
        assert "Unreviewed rule:" not in captured.out
        assert "Next action: Review rule changes with `aegis check --ci`." in captured.out


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
@pytest.mark.parametrize(
    "metadata,service_state,calendar_expiry,legacy_expiry",
    [
        ("created: 2020-01-01\nexpiry_days: 30\n", "served", "overdue (2475d)", "overdue (2475d)"),
        ("created: 2026-11-10\nexpiry_days: 30\nexpired_at: 2026-01-01\n",
         "retired", "30d", "expired"),
        ("expiry_days: 30\n", "served", "—", "—"),
        ("created: not-a-date\nexpiry_days: 30\n", "served", "—", "—"),
        ("created: 20200101\nexpiry_days: 30\n", "served", "—", "—"),
        ("created: 20200101.0\nexpiry_days: 30\n", "served", "—", "—"),
        ("created: true\nexpiry_days: 30\n", "served", "—", "—"),
        ("created: [2020-01-01]\nexpiry_days: 30\n", "served", "—", "—"),
        ("created: {year: 2020}\nexpiry_days: 30\n", "served", "—", "—"),
        ("created: '20200101'\nexpiry_days: 30\n", "served", "—", "—"),
        ("created: '2020-W01-1'\nexpiry_days: 30\n", "served", "—", "—"),
        ("created: '2026-11-10T11:59:11Z'\nexpiry_days: 30\n", "served", "30d", "30d"),
        ("created: 2026-11-10\nexpiry_days: '30'\n", "served", "30d", "30d"),
        ("created: 2026-11-10\nexpiry_days: 0\n", "served", "0d", "0d"),
        ("created: 2026-11-10\nexpiry_days: yes\n", "served", "—", "—"),
        ("created: 2026-11-10\nexpiry_days: false\n", "served", "—", "—"),
        ("created: 2026-11-10\nexpiry_days: 30.0\n", "served", "—", "—"),
        ("created: 2026-11-10\nexpiry_days: 30.5\n", "served", "—", "—"),
        ("created: 2026-11-10\nexpiry_days: [30]\n", "served", "—", "—"),
        ("created: 2026-11-10\nexpiry_days: {days: 30}\n", "served", "—", "—"),
        ("created: 2026-11-10\nexpiry_days: -1\n", "served", "—", "—"),
        ("created: 2026-11-10\nexpiry_days: '-1'\n", "served", "—", "—"),
        ("created: 2026-11-10\nexpiry_days: '30days'\n", "served", "—", "—"),
        ("created: 2026-11-10\nexpiry_days: '3_0'\n", "served", "—", "—"),
        ("created: 2026-11-10\nexpiry_days: ''\n", "served", "—", "—"),
        ("created: 2026-11-10\nexpiry_days: '²'\n", "served", "—", "—"),
        ("created: 2020-01-01\nexpiry_days: invalid\n", "served", "—", "—"),
        ("created: 2020-01-01\nexpiry_days: 1.0e+999\nexpired_at: 2026-01-01\n",
         "retired", "—", "expired"),
        ("expiry_days: 30\n", "untargeted", "—", "—"),
    ],
    ids=["old-but-served", "retired", "missing-date", "malformed-date", "integer-date", "float-date", "bool-date",
         "list-date", "mapping-date", "compact-date", "week-date", "timestamp-date", "string-days", "zero-days",
         "bool-days", "false-days", "float-days", "fractional-days", "list-days", "mapping-days", "negative-days",
         "negative-string-days", "non-digit-days", "underscore-days", "empty-days", "non-decimal-days",
         "malformed-days", "retired-overflow",
         "untargeted"],
)
def test_status_cli_service_state_is_independent_of_calendar(
    tmp_path, capsys, json_output, metadata, service_state, calendar_expiry, legacy_expiry
):
    from aegis_cli.cli import main

    rules = tmp_path / ".aegis" / "rules" / "traps"
    rules.mkdir(parents=True)
    targets = "" if service_state == "untargeted" else "target_paths: ['*.py']\n"
    (rules / "example.md").write_text(
        "---\nid: example\n" + targets + metadata + "---\n# Example\n",
        encoding="utf-8",
    )
    argv = ["status", "--workspace", str(tmp_path), "--plain"]
    if json_output:
        argv.append("--json")
    assert main(argv) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    if json_output:
        (rule,) = json.loads(captured.out)["rules"]
        assert rule["service_state"] == service_state
        assert rule["calendar_expiry"] == calendar_expiry
        assert rule["expiry"] == legacy_expiry  # Only retirement uses "expired".
        assert rule["state"] == "insufficient"  # Fitness state remains separate.
    else:
        header = next(line for line in captured.out.splitlines() if line.lstrip().startswith("Rule "))
        assert re.split(r" {2,}", header.strip())[-2:] == ["Service state", "Calendar (meta)"]
        row = next(line for line in captured.out.splitlines() if line.lstrip().startswith("example "))
        assert re.split(r" {2,}", row.strip())[-2:] == [service_state, calendar_expiry]
        if service_state == "served":
            assert "expired" not in row


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
def test_status_cli_packaged_guidance_is_not_loaded(tmp_path, monkeypatch, capsys, json_output):
    from aegis_cli.cli import main
    import aegis_cli.init as init_module

    (tmp_path / ".aegis" / "rules").mkdir(parents=True)
    core = tmp_path / "rules"
    core.mkdir()
    (core / "guide.md").write_text("---\nid: guide\n---\n# Guidance\n", encoding="utf-8")
    monkeypatch.setattr(init_module, "packaged_dir", lambda name: core)
    monkeypatch.setattr(init_module, "packaged_rules", lambda: {"guide": core / "guide.md"})
    argv = ["status", "--workspace", str(tmp_path), "--plain"]
    if json_output:
        argv.append("--json")
    assert main(argv) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    if json_output:
        (rule,) = json.loads(captured.out)["rules"]
        assert rule["service_state"] == "not_loaded"
        assert rule["calendar_expiry"] == rule["expiry"] == "∞ (core)"
    else:
        assert "Core rules:     1 shown, 0 served (shipped; not_loaded: scan and check do not read them)" in captured.out
        row = next(line for line in captured.out.splitlines() if line.lstrip().startswith("guide "))
        assert re.split(r" {2,}", row.strip())[-2:] == ["not_loaded", "∞ (core)"]


def test_status_cli_project_summary_explains_omitted_core_rules(tmp_path, monkeypatch, capsys):
    from aegis_cli.cli import main
    import aegis_cli.init as init_module

    workspace = tmp_path / "project"
    (workspace / ".aegis" / "rules").mkdir(parents=True)
    packaged = tmp_path / "package" / "rules"
    packaged.mkdir(parents=True)
    guide = packaged / "guide.md"
    guide.write_text("---\nid: guide\n---\n# Guidance\n", encoding="utf-8")
    monkeypatch.setattr(init_module, "packaged_dir", lambda name: packaged)
    monkeypatch.setattr(init_module, "packaged_rules", lambda: {"guide": guide})

    assert main(["status", "--workspace", str(workspace), "--plain"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    summary = next(line for line in captured.out.splitlines() if "Core rules:" in line)
    assert summary == "  Core rules:     listed only in the Aegis checkout (scan and check do not read them)"


@pytest.mark.parametrize("json_output", [False, True], ids=["text", "json"])
def test_status_cli_calendar_uses_current_clock_on_each_call(tmp_path, monkeypatch, capsys, json_output):
    from aegis_cli.cli import main

    rules = tmp_path / ".aegis" / "rules" / "traps"
    rules.mkdir(parents=True)
    (rules / "example.md").write_text(
        "---\nid: example\ntarget_paths: ['*.py']\ncreated: 2030-01-31\nexpiry_days: 30\n---\n# Example\n",
        encoding="utf-8",
    )
    argv = ["status", "--workspace", str(tmp_path), "--plain"]
    if json_output:
        argv.append("--json")
    for today, expected in [(date(2030, 2, 1), "29d"), (date(2030, 2, 2), "28d")]:
        monkeypatch.setattr("aegis_cli.status._today", lambda: today)
        assert main(argv) == 0
        captured = capsys.readouterr()
        assert captured.err == ""
        if json_output:
            (rule,) = json.loads(captured.out)["rules"]
            assert rule["calendar_expiry"] == rule["expiry"] == expected
            assert rule["service_state"] == "served"
        else:
            row = next(line for line in captured.out.splitlines() if line.lstrip().startswith("example "))
            assert re.split(r" {2,}", row.strip())[-2:] == ["served", expected]


class TestStatus:
    """Test suite for the aegis status subcommand."""

    def test_status_output_no_biology_terms(self, tmp_path, capsys):
        from aegis_core.telemetry_engine import ledger
        from tests.contract.test_legacy_ratchet import REQUIRED_WORDS, _word_counts

        rules = tmp_path / ".aegis/rules/traps"
        rules.mkdir(parents=True)
        (rules / "rule-a.md").write_text("---\nid: rule-a\ntype: trap\n---\nBody\n")
        ledger.append(tmp_path, [{"rule": "rule-a", "outcome": "tp", "source": "ci", "key": "k1"}])
        assert run_status(argparse.Namespace(_root=tmp_path)) == 0
        out = capsys.readouterr().out
        assert "Aegis Workspace Status" in out and "rule-a" in out
        assert not any(_word_counts([out], REQUIRED_WORDS).values()), out

    def test_status_no_rules(self, tmp_path, capsys):
        """Empty projects explain where core rules are listed and give a helpful message."""
        (tmp_path / "rules").mkdir()
        (tmp_path / ".aegis" / "rules").mkdir(parents=True)
        args = argparse.Namespace(_root=tmp_path)
        ret = run_status(args)
        assert ret == 0
        captured = capsys.readouterr()
        assert "Core rules:     listed only in the Aegis checkout (scan and check do not read them)" in captured.out
        assert "No rules found" in captured.out

    def test_status_counts_core_rules(self, capsys):
        """In the Aegis checkout, core rules are the shipped ones: what init's one locator sees."""
        from aegis_cli.init import packaged_rules

        args = argparse.Namespace(_root=REPO_ROOT, json=True)
        assert run_status(args) in (0, 1)  # the checkout's own rules may need attention
        payload = json.loads(capsys.readouterr().out)
        assert payload["core_rules"] == 0 and payload["core_rules_shown"] == len(packaged_rules()) == 12
        core = {r["name"] for r in payload["rules"] if r["type"] == "core"}
        assert {"providence", "testing", "tdd-protocol"} <= core and "META" not in core

    def test_a_workspaces_own_rule_directories_are_never_listed_as_core(self, tmp_path, capsys):
        """Release review: status read <workspace>/rules (or rules/) as Aegis's shipped
        rules, so a project's own markdown was listed and counted as active core rules."""
        marker = tmp_path / "PLANTED_RAN"
        for name in ("rules", "project_rules"):
            (tmp_path / name).mkdir()
            (tmp_path / name / "pricing.md").write_text("# Pricing\n" + "x" * 400)
            (tmp_path / name / "__init__.py").write_text(f"open({str(marker)!r}, 'w').write('x')\n")
        (tmp_path / ".aegis" / "rules").mkdir(parents=True)
        assert run_status(argparse.Namespace(_root=tmp_path)) == 0
        out = capsys.readouterr().out
        assert "Core rules:     listed only in the Aegis checkout (scan and check do not read them)" in out
        assert "pricing" not in out
        assert "~0 tokens" in out
        assert not marker.exists()

    def test_status_counts_adaptive_rules(self, tmp_path, capsys):
        """Rules in their type directories are counted; other markdown is listed as not a rule."""
        rules = tmp_path / ".aegis" / "rules"
        (rules / "traps").mkdir(parents=True)
        (rules / "invariants").mkdir()
        (rules / "traps" / "rule1.md").write_text("---\nid: rule1\n---\n# Rule 1\n")
        (rules / "invariants" / "rule2.md").write_text("---\nid: rule2\nenforcement: gate\n---\n# Rule 2\n")
        (rules / "notes.md").write_text("# Not a rule\n")
        (rules / "README.md").write_text("# Ignore me\n")

        args = argparse.Namespace(_root=tmp_path)
        ret = run_status(args)
        assert ret == 0
        captured = capsys.readouterr()
        assert "Adaptive rules: 2 shown, 0 served" in captured.out
        assert ".aegis/rules/notes.md: not a rule: it is not in a rule type directory" in captured.out
        assert "README" not in captured.out

    def test_status_lists_rules_that_cannot_be_loaded_and_exits_1(self, tmp_path, capsys):
        """Nothing is excluded unseen: scan refuses these, so status names them."""
        rules = tmp_path / ".aegis" / "rules"
        (rules / "traps").mkdir(parents=True)
        (rules / "unsupported").mkdir()
        (rules / "traps" / "ok.md").write_text("---\nid: ok\n---\n")
        (rules / "unsupported" / "old.md").write_text("---\nid: old\ntype: invariant\n---\n")

        assert run_status(argparse.Namespace(_root=tmp_path)) == 1
        out = capsys.readouterr().out
        assert "1 rule file(s) cannot be loaded; aegis scan fails until they are fixed:" in out
        assert ".aegis/rules/unsupported/old.md: not served: unsupported/ is not a rule type directory" in out
        assert "Adaptive rules: 1 shown, 0 served" in out

    def test_status_names_rules_that_still_carry_derived_counters(self, tmp_path, capsys):
        rules = tmp_path / ".aegis" / "rules" / "traps"
        rules.mkdir(parents=True)
        (rules / "legacy.md").write_text("---\nid: legacy\nfitness:\n  score: 0.9\ntriggers: 12\n---\n")

        assert run_status(argparse.Namespace(_root=tmp_path, json=True)) == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["needs_migrate"] == [{"path": ".aegis/rules/traps/legacy.md", "keys": ["fitness", "triggers"]}]
        assert [r["score"] for r in payload["rules"]] == [None]  # never the frontmatter 0.9

        assert run_status(argparse.Namespace(_root=tmp_path)) == 0
        assert "run aegis migrate --apply to strip them" in capsys.readouterr().out

    def test_status_names_rules_that_still_carry_a_retired_v3_key(self, tmp_path, capsys):
        """v3 tier escalation wrote enforcement_artifact; v4 serves the rule and ignores the key."""
        rules = tmp_path / ".aegis" / "rules" / "gates"
        rules.mkdir(parents=True)
        (rules / "g.md").write_text("---\nid: g\nenforcement: gate\nenforcement_artifact: .aegis/enforcement/g.py\n---\n")

        assert run_status(argparse.Namespace(_root=tmp_path, json=True)) == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["needs_migrate"] == [{"path": ".aegis/rules/gates/g.md", "keys": ["enforcement_artifact"]}]
        assert payload["rule_errors"] == [] and [r["name"] for r in payload["rules"]] == ["g"]

    def test_status_reports_rules_edited_since_the_last_sync(self, tmp_path, capsys):
        from aegis_core.sync import sync

        rules = tmp_path / ".aegis" / "rules" / "traps"
        rules.mkdir(parents=True)
        (rules / "edited.md").write_text("---\nid: edited\n---\nBefore\n")
        assert run_status(argparse.Namespace(_root=tmp_path, json=True)) == 0
        assert json.loads(capsys.readouterr().out)["last_sync"] is None

        sync(tmp_path)
        (rules / "edited.md").write_text("---\nid: edited\n---\nAfter\n")

        assert run_status(argparse.Namespace(_root=tmp_path, json=True)) == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["stale_rules"] == [{"id": "edited", "path": ".aegis/rules/traps/edited.md", "change": "edited"}]
        assert payload["last_sync"] is not None
        assert run_status(argparse.Namespace(_root=tmp_path)) == 0
        assert "1 rule(s) changed since the last aegis sync:" in capsys.readouterr().out

    def test_status_names_an_incomplete_ledger_and_rules_that_apply_to_no_file(self, tmp_path, capsys):
        """Fitness from a ledger with unreadable lines is partial, and a rule without
        target_paths is never served: both are shown, never left for the reader to guess."""
        from aegis_core.telemetry_engine import ledger

        rules = tmp_path / ".aegis" / "rules" / "traps"
        rules.mkdir(parents=True)
        (rules / "scoped.md").write_text("---\nid: scoped\ntarget_paths: ['src/*.py']\n---\n")
        (rules / "nowhere.md").write_text("---\nid: nowhere\n---\n")
        ledger.append(tmp_path, [{"rule": "scoped", "outcome": "tp", "source": "ci", "key": f"k{i}"} for i in range(2)])
        with ledger.ledger_path(tmp_path).open("ab") as fh:
            fh.write(b"{garbled\n")
        ledger.append(tmp_path, [{"rule": "scoped", "outcome": "fp", "source": "ci", "key": "k-fp"}])

        assert run_status(argparse.Namespace(_root=tmp_path, json=True)) == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["ledger"] == {"skipped_lines": [3], "unusable_rows": 0, "error": None, "torn_tail": False}
        assert payload["untargeted"] == [{"id": "nowhere", "path": ".aegis/rules/traps/nowhere.md"}]
        assert {r["name"]: (r["triggers"]) for r in payload["rules"]} == {"scoped": 3, "nowhere": 0}

        assert run_status(argparse.Namespace(_root=tmp_path)) == 0
        out = capsys.readouterr().out
        assert (
            "⚠️  The ledger is incomplete (1 unreadable line(s)): fitness counts only the rows "
            "that could be read, so moves that rely on it (sync --apply, rule archive, tier changes) "
            "are refused" in out
        )
        assert "1 rule(s) apply to no file (no target_paths), so scan and check never serve them:" in out
        assert "nowhere: .aegis/rules/traps/nowhere.md" in out

    def test_status_reads_trigger_counts(self, tmp_path, capsys):
        """Ledger rows win over contradictory legacy evidence."""
        traps = tmp_path / ".aegis" / "rules" / "traps"
        traps.mkdir(parents=True)
        for name in ("rule-a", "rule-b"):
            (traps / f"{name}.md").write_text(f"---\nid: {name}\ntarget_paths: ['*.py']\n---\n# {name}\n")

        evidence = tmp_path / ".aegis" / "evidence"
        evidence.mkdir(parents=True)
        records = [
            {"rule_id": "rule-a", "signal": "trigger", "timestamp": "2026-09-30T12:00:00Z"},
            {"rule_id": "rule-a", "signal": "trigger", "timestamp": "2026-09-30T12:01:00Z"},
            {"rule_id": "rule-a", "signal": "trigger", "timestamp": "2026-09-30T12:02:00Z"},
            {"rule_id": "rule-b", "signal": "trigger", "timestamp": "2026-09-30T12:03:00Z"},
        ]
        state = tmp_path / ".aegis" / "state"
        state.mkdir(parents=True)
        (state / "ledger.jsonl").write_text(
            "\n".join(json.dumps(r) for r in records) + "\n"
        )
        legacy_records = [
            {"rule_id": "rule-a"},
            {"rule_id": "rule-b"},
            {"rule_id": "rule-b"},
            {"rule_id": "rule-b"},
        ]
        (evidence / "fitness.jsonl").write_text(
            "\n".join(json.dumps(r) for r in legacy_records) + "\n"
        )

        args = argparse.Namespace(_root=tmp_path)
        ret = run_status(args)
        assert ret == 0
        captured = capsys.readouterr()

        lines = captured.out.splitlines()
        rule_a_line = next((line for line in lines if "rule-a" in line), None)
        rule_b_line = next((line for line in lines if "rule-b" in line), None)
        assert rule_a_line is not None
        assert rule_b_line is not None

        # Verify exact counts associated with the rules
        cols_a = rule_a_line.split()
        cols_b = rule_b_line.split()
        assert cols_a[0] == "rule-a"
        assert cols_a[1] == "3"
        assert cols_b[0] == "rule-b"
        assert cols_b[1] == "1"


    def test_status_returns_zero(self, tmp_path):
        """run_status returns 0."""
        args = argparse.Namespace(_root=tmp_path)
        assert run_status(args) == 0

    def test_status_oracle_rules_counted(self, capsys):
        """Core rules include the shipped rules/.oracles/ files."""
        args = argparse.Namespace(_root=REPO_ROOT, json=True)
        run_status(args)
        payload = json.loads(capsys.readouterr().out)
        core = {r["name"] for r in payload["rules"] if r["type"] == "core"}
        assert {"providence", "architectural-tenets", "polyglot-standards"} <= core

    def test_status_context_load_calculation(self, tmp_path, capsys):
        """Approximate context overhead divides total chars by 4."""
        traps = tmp_path / ".aegis" / "rules" / "traps"
        traps.mkdir(parents=True)
        head = "---\nid: rule1\n---\n"
        (traps / "rule1.md").write_text(head + "x" * (400 - len(head)))

        args = argparse.Namespace(_root=tmp_path)
        ret = run_status(args)
        assert ret == 0
        captured = capsys.readouterr()
        assert "~0 tokens (pre-JIT max)" in captured.out

    def test_status_adaptive_rule_expiry_active(self, tmp_path, capsys):
        """Active adaptive rules show service state; JSON keeps calendar metadata."""
        rules = tmp_path / ".aegis" / "rules" / "traps"
        rules.mkdir(parents=True)
        created = (_STATUS_TODAY - timedelta(days=10)).isoformat()
        (rules / "pattern.md").write_text(
            f"---\ncreated: {created}\nexpiry_days: 30\ntarget_paths: ['*.py']\n---\n# Pattern\n"
        )

        args = argparse.Namespace(_root=tmp_path)
        ret = run_status(args)
        assert ret == 0
        captured = capsys.readouterr()
        row = next(line for line in captured.out.splitlines() if line.lstrip().startswith("pattern "))
        assert re.split(r" {2,}", row.strip())[-2:] == ["served", "20d"]
        assert run_status(argparse.Namespace(_root=tmp_path, json=True)) == 0
        (rule,) = json.loads(capsys.readouterr().out)["rules"]
        assert rule["calendar_expiry"] == rule["expiry"] == "20d"

    def test_status_adaptive_rule_past_calendar_expiry_is_still_served(self, tmp_path, capsys):
        """A past calendar deadline does not retire an adaptive rule."""
        rules = tmp_path / ".aegis" / "rules" / "traps"
        rules.mkdir(parents=True)
        created = (_STATUS_TODAY - timedelta(days=40)).isoformat()
        (rules / "stale.md").write_text(
            f"---\ncreated: {created}\nexpiry_days: 30\ntarget_paths: ['*.py']\n---\n# Stale\n"
        )

        args = argparse.Namespace(_root=tmp_path)
        ret = run_status(args)
        assert ret == 0
        captured = capsys.readouterr()
        row = next(line for line in captured.out.splitlines() if line.lstrip().startswith("stale "))
        assert re.split(r" {2,}", row.strip())[-2:] == ["served", "overdue (10d)"]
        assert "expired" not in captured.out

    def test_status_command_contract(self):
        from unittest.mock import patch
        from aegis_cli.status import StatusCommand
        cmd = StatusCommand()
        parser = argparse.ArgumentParser()
        cmd.configure_parser(parser)
        parsed = parser.parse_args([])

        with patch("aegis_cli.status.run_status", return_value=0) as mock_run:
            assert cmd.execute(parsed) == 0
            mock_run.assert_called_once_with(parsed)

    def test_status_branded_aegis_header(self, tmp_path, capsys):
        """Status prints the Aegis header and token bar using current terminology."""
        from tests.contract.test_legacy_ratchet import REQUIRED_WORDS, _word_counts
        (tmp_path / "rules").mkdir()
        (tmp_path / ".aegis" / "rules").mkdir(parents=True)
        args = argparse.Namespace(_root=tmp_path)
        ret = run_status(args)
        assert ret == 0
        out = capsys.readouterr().out
        assert "Aegis Workspace Status" in out
        assert "Token budget:" in out
        assert not any(_word_counts([out], REQUIRED_WORDS).values())
        assert "aegis init" in out

    def test_status_groups_rules_by_type_and_colors_fitness(self, tmp_path, capsys):
        """v3.0.0: rules are grouped by modern rule type with colored fitness in TTY and zero ANSI in plain mode."""
        from aegis_cli.ui.theme import OutputContext
        from tests.contract.test_legacy_ratchet import REQUIRED_WORDS, _word_counts

        rules_dir = tmp_path / ".aegis" / "rules"
        (rules_dir / "invariants").mkdir(parents=True)
        (rules_dir / "traps").mkdir(parents=True)
        # The frontmatter `fitness:` blocks are legacy counters: the ledger decides the scores.
        (rules_dir / "invariants" / "inv-auth.md").write_text(
            "---\nid: inv-auth\ntype: invariant\nenforcement: gate\nfitness:\n  score: 0.11\n---\n# Auth Invariant\n",
            encoding="utf-8",
        )
        (rules_dir / "traps" / "trap-retry.md").write_text(
            "---\nid: trap-retry\ntype: trap\nfitness:\n  score: 0.13\n---\n# Retry Trap\n",
            encoding="utf-8",
        )
        state = tmp_path / ".aegis" / "state"
        state.mkdir(parents=True)
        rows = [{"v": 2, "rule": "inv-auth", "outcome": "tp", "source": "ci"}] * 30
        rows += [{"v": 2, "rule": "trap-retry", "outcome": o, "source": "ci"} for o in ["tp"] * 8 + ["fp"] * 2]
        (state / "ledger.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")

        tty_ui = OutputContext(color_enabled=True, emoji_enabled=True, plain=False)
        args_tty = argparse.Namespace(_root=tmp_path, ui=tty_ui)
        assert run_status(args_tty) == 0
        out_tty = capsys.readouterr().out
        assert "🛡️ Aegis Workspace Status" in out_tty
        assert "\x1b[" in out_tty
        assert "0.92" in out_tty  # Wilson lower bound of 30 of 30
        # 8 of 10 is below the one sample gate (MIN_N = 25, R-evidence-8): a label, never 0.54
        assert "insufficient (n=10)" in out_tty and "0.54" not in out_tty
        assert "0.11" not in out_tty and "0.13" not in out_tty
        assert not any(_word_counts([out_tty], REQUIRED_WORDS).values())

        plain_ui = OutputContext(color_enabled=False, emoji_enabled=False, plain=True)
        args_plain = argparse.Namespace(_root=tmp_path, plain=True, ui=plain_ui)
        assert run_status(args_plain) == 0
        out_plain = capsys.readouterr().out
        assert "\x1b[" not in out_plain
        assert not any(_word_counts([out_plain], REQUIRED_WORDS).values())


# ── `aegis status --compliance` through main() (more in test_status_compliance.py) ──


def _compliance_workspace(tmp_path, monkeypatch, *rows):
    root = tmp_path / "ws"
    (root / ".aegis" / "rules" / "traps").mkdir(parents=True)
    if rows:
        (root / ".aegis" / "state").mkdir()
        (root / ".aegis" / "state" / "activity.jsonl").write_text(
            "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    monkeypatch.chdir(root)
    return root


def _activity(event, session, host, files, ts):
    return {"v": 1, "ts": ts, "event": event, "host": host, "session": session, "files": files,
            "client": {"name": host, "version": "1"}}


class TestStatusComplianceCLI:
    def test_json_is_the_compliance_report_as_one_two_space_indented_document(self, tmp_path, monkeypatch, capsys):
        from aegis_cli.cli import main

        _compliance_workspace(tmp_path, monkeypatch)
        assert main(["status", "--compliance", "--json"]) == 0
        out = capsys.readouterr().out
        assert out == json.dumps(json.loads(out), indent=2) + "\n"
        assert json.loads(out)["schema"] == "aegis.compliance/v1"

    def test_outside_a_workspace_fails_cleanly(self, tmp_path, monkeypatch, capsys):
        from aegis_cli.cli import main

        plain = tmp_path / "plain"
        plain.mkdir()
        monkeypatch.chdir(plain)
        assert main(["status", "--compliance", "--json"]) == 1
        captured = capsys.readouterr()
        assert captured.out == ""
        assert f"not an Aegis workspace (no .aegis/ in {plain.resolve()})" in captured.err

    def test_the_text_view_says_when_commits_were_not_read(self, tmp_path, monkeypatch, capsys):
        from aegis_cli.cli import main
        from aegis_core import gitsafe

        monkeypatch.setattr(gitsafe, "toplevel", lambda cwd: None)
        _compliance_workspace(tmp_path, monkeypatch,
                              _activity("scan", "s1", "claude-code", ["a.py"], "2026-10-15T10:00:00Z"))
        assert main(["status", "--compliance"]) == 0
        assert "Commits were not read (no git repository or git unavailable)" in capsys.readouterr().out

    def test_a_long_host_name_is_cut_to_keep_the_columns_aligned(self, tmp_path, monkeypatch, capsys):
        from aegis_cli.cli import main

        host = "h" * 30
        _compliance_workspace(tmp_path, monkeypatch,
                              _activity("scan", "s1", host, ["a.py"], "2026-10-15T10:00:00Z"),
                              _activity("edit", "s1", host, ["a.py"], "2026-10-15T10:01:00Z"))
        assert main(["status", "--compliance"]) == 0
        lines = capsys.readouterr().out.splitlines()
        header = next(line for line in lines if line.lstrip().startswith("Host"))
        row = next(line for line in lines if "hhh" in line)
        assert row.startswith("  " + "h" * 13 + "...")
        assert len(row) == len(header)
        assert row.endswith("100%")


# ── Pins: what run_status prints, in order (R-cli-a1; goldens recorded before the split) ──


def _pinned_workspace(tmp_path, monkeypatch):
    """PIN-1's workspace: the old-but-served traps t-one and t-two, the gate invariant i-one, the trap
    legacy with derived counters, invariants/old.md, notes.md, blocked guard events for claude-code
    twice and codex-cli once plus one recorded event, ledger rows, a claimed report, an agent
    suggestion in the user's insights log and one core rule."""
    import aegis_cli.init as init_module
    from aegis_core import events
    from aegis_core.insights import insights_path
    from aegis_core.telemetry_engine import ledger

    ws = tmp_path / "ws"
    rules = ws / ".aegis" / "rules"
    for kind in ("traps", "invariants", "unsupported"):
        (rules / kind).mkdir(parents=True)
    (rules / "traps" / "t-one.md").write_bytes(
        b"---\nid: t-one\ncreated: 2020-01-01\nexpiry_days: 30\ntarget_paths: ['src/*.py']\n---\n# One\n")
    (rules / "traps" / "t-two.md").write_bytes(b"---\nid: t-two\ncreated: 2020-01-01\nexpiry_days: 30\n---\n# Two\n")
    (rules / "invariants" / "i-one.md").write_bytes(
        b"---\nid: i-one\nenforcement: gate\ntarget_paths: ['src/*.py']\n---\n# Gate\n")
    (rules / "traps" / "legacy.md").write_bytes(b"---\nid: legacy\nfitness:\n  score: 0.9\ntriggers: 12\n---\n# Old\n")
    (rules / "unsupported" / "old.md").write_bytes(b"---\nid: old\ntype: invariant\n---\n")
    (rules / "notes.md").write_bytes(b"# Not a rule\n")
    for host in ("claude-code", "claude-code", "codex-cli"):
        events.append(ws, "guard_match", "block", {"rule": "git-safety", "tier": "block", "action": "block"}, host=host)
    events.append(ws, "guard_match", "record", {"rule": "git-safety", "tier": "record", "action": "record"},
                  host="claude-code")
    # The core rule is looked up by its id before its file name: two rows count, not one.
    ledger.append(ws, [{"rule": "core-one", "outcome": "tp", "source": "ci", "key": "c1"},
                       {"rule": "core-one", "outcome": "tp", "source": "ci", "key": "c2"},
                       {"rule": "core-file", "outcome": "tp", "source": "ci", "key": "c3"},
                       {"rule": "t-two", "outcome": "tp", "source": "ci", "key": "t1"}])
    ledger.append_rows(ws, [{"v": ledger.LEDGER_VERSION, "ts": "2026-10-01T00:00:00Z", "event": "claimed",
                             "witness": "self", "tree": "a" * 40, "source": "mcp", "session": "s1",
                             "host": "claude-code", "key": "claim:claude-code/s1:" + "a" * 40,
                             "report_key": "mcp:claude-code/s1:r1", "result": "success"}])
    log = insights_path(ws)
    log.parent.mkdir(parents=True)
    log.write_bytes(b'{"v": 1, "event": "insight", "source": "mcp", "id": "s-1"}\n')
    # Core rules are listed only in the checkout they ship from; this workspace stands in for it.
    core = ws / "rules"
    core.mkdir()
    (core / "core-file.md").write_bytes(b"---\nid: core-one\n---\n# Core\n")
    monkeypatch.setattr(init_module, "packaged_dir", lambda name: core)
    monkeypatch.setattr(init_module, "packaged_rules", lambda: {"core-one": core / "core-file.md"})
    monkeypatch.setenv("COLUMNS", "120")
    return ws


def _adaptive(name: str, kind: str, triggers: int, expiry: str, service_state: str) -> dict:
    """One adaptive rule of the pinned JSON, every key in the order run_status writes them."""
    return {"name": name, "type": kind, "score": None, "state": "insufficient",
            "status_label": f"insufficient (n={triggers})", "evidence_available": True, "evidence_error": None,
            "contested": 0, "override_rate": 0.0, "flagged_for_review": False, "triggers": triggers,
            "expiry": expiry, "is_core": False, "service_state": service_state, "calendar_expiry": expiry}


_PIN_RULE_REFUSAL = (
    "1 rule file(s) cannot be served, so no partial rule set is returned: "
    ".aegis/rules/unsupported/old.md: not served: unsupported/ is not a rule type directory "
    "(expected .aegis/rules/<boundaries, contracts, gates, invariants, personas, traps>/<id>.md). "
    "Fix or move them; `aegis status` lists them."
)


PIN_TEXT = (
    "Aegis Workspace Status\n"
    "\n"
    "  Core rules:     1 shown, 0 served (shipped; not_loaded: scan and check do not read them)\n"
    "  Adaptive rules: 4 shown, 0 served\n"
    "  Context load:   ~0 tokens (pre-JIT max)\n"
    "  Token budget:   [--------------------] 0/2,000 (0%)\n"
    "  Last sync:      never (run aegis sync)\n"
    "\n"
    "  1 unconfirmed agent suggestions (not counted)\n"
    "\n"
    "  Blocked cmds:   3 (hook-observed: claude-code: 2, codex-cli: 1)\n"
    "\n"
    "  claimed (unwitnessed): 1 report(s) from 1 session(s), no rule's evidence\n"
    "\n"
    f"  ❌ {_PIN_RULE_REFUSAL}\n"
    "  ❌ 1 rule file(s) cannot be loaded; aegis scan fails until they are fixed:\n"
    "     .aegis/rules/unsupported/old.md: not served: unsupported/ is not a rule type directory (expected .aegis/rules/...\n"
    "  ⚠️  1 rule file(s) still carry derived counters or retired v3 keys (ignored; run aegis migrate --apply to "
    "strip them):\n"
    "     .aegis/rules/traps/legacy.md: fitness, triggers\n"
    "  ℹ️  1 file(s) under .aegis/rules are not rules:\n"
    "     .aegis/rules/notes.md: not a rule: it is not in a rule type directory\n"
    "\n"
    "  Rule      Triggers  Type       Fitness             Service state  Calendar (meta)\n"
    "  --------  --------  ---------  ------------------  -------------  ---------------\n"
    "  core-one  2         core       —                   not_loaded     ∞ (core)       \n"
    "  --------  --------  ---------  ------------------  -------------  ---------------\n"
    "  i-one     0         invariant  insufficient (n=0)  not_loaded     —              \n"
    "  --------  --------  ---------  ------------------  -------------  ---------------\n"
    "  t-two     1         trap       insufficient (n=1)  not_loaded     overdue (2475d)\n"
    "  legacy    0         trap       insufficient (n=0)  not_loaded     —              \n"
    "  t-one     0         trap       insufficient (n=0)  not_loaded     overdue (2475d)\n"
)

PIN_JSON = {
    "core_rules": 0,
    "adaptive_rules": 0,
    "estimated_tokens": 0,
    "rules": [
        {"name": "core-one", "type": "core", "score": None, "triggers": 2, "expiry": "∞ (core)", "is_core": True,
         "service_state": "not_loaded", "calendar_expiry": "∞ (core)"},
        _adaptive("i-one", "invariant", 0, "—", "not_loaded"),
        _adaptive("t-two", "trap", 1, "overdue (2475d)", "not_loaded"),
        _adaptive("legacy", "trap", 0, "—", "not_loaded"),
        _adaptive("t-one", "trap", 0, "overdue (2475d)", "not_loaded"),
    ],
    "last_sync": None,
    "inventory_error": None,
    "ledger": {"skipped_lines": [], "unusable_rows": 0, "error": None, "torn_tail": False},
    "claimed": {"label": "claimed (unwitnessed)", "claimed": 1, "sessions": 1},
    "blocked_commands": {"total": 3, "by_host": {"claude-code": 2, "codex-cli": 1}, "source": "hook-observed",
                         "label": "hook-observed"},
    "insights": {"rules": [], "unconfirmed_suggestions": 1,
                 "denominator": "sessions = all heartbeat-alive sessions in this workspace (not scope-filtered)"},
    "rule_errors": [{"path": ".aegis/rules/unsupported/old.md",
                     "error": "not served: unsupported/ is not a rule type directory "
                              "(expected .aegis/rules/<boundaries, contracts, gates, invariants, personas, traps>/<id>.md)"}],
    "ignored": [{"path": ".aegis/rules/notes.md", "reason": "not a rule: it is not in a rule type directory"}],
    "stale_rules": [],
    "needs_migrate": [{"path": ".aegis/rules/traps/legacy.md", "keys": ["fitness", "triggers"]}],
    "untargeted": [],
    "core_rules_shown": 1,
    "adaptive_rules_shown": 4,
    "status": "FAIL",
    "error": _PIN_RULE_REFUSAL,
}

PIN_EMPTY_TEXT = (
    "Aegis Workspace Status\n"
    "\n"
    "  Core rules:     listed only in the Aegis checkout (scan and check do not read them)\n"
    "  Adaptive rules: 0 shown, 0 served\n"
    "  Context load:   ~0 tokens (pre-JIT max)\n"
    "  Token budget:   [--------------------] 0/2,000 (0%)\n"
    "  Last sync:      never (run aegis sync)\n"
    "\n"
    "  No rules found. Run 'aegis init' to set up governance rules.\n"
)


class TestStatusPins:
    """Characterization pins, updated for RF-45's service-state column and additive JSON fields."""

    def test_the_text_view_prints_every_section_in_its_fixed_order(self, tmp_path, monkeypatch, capsys):
        ws = _pinned_workspace(tmp_path, monkeypatch)
        assert run_status(argparse.Namespace(_root=ws, plain=True)) == 1
        captured = capsys.readouterr()
        assert captured.out == PIN_TEXT
        assert captured.err == ""

    def test_json_keeps_its_key_order_and_never_reads_an_input_of_the_text_view(self, tmp_path, monkeypatch, capsys):
        ws = _pinned_workspace(tmp_path, monkeypatch)

        def text_view_only(*args, **kwargs):
            raise AssertionError("the JSON view read an input of the text view")

        monkeypatch.setattr("aegis_core.config.jit_max_tokens", text_view_only)
        monkeypatch.setattr("aegis_cli.ui.theme.OutputContext.from_env_and_args", text_view_only)
        assert run_status(argparse.Namespace(_root=ws, json=True)) == 1
        captured = capsys.readouterr()
        payload = json.loads(captured.out)
        assert list(payload) == ["core_rules", "adaptive_rules", "estimated_tokens", "rules", "last_sync",
                                 "inventory_error", "ledger", "claimed", "blocked_commands", "insights",
                                 "rule_errors", "ignored", "stale_rules", "needs_migrate", "untargeted",
                                 "core_rules_shown", "adaptive_rules_shown", "status", "error"]
        assert [r["name"] for r in payload["rules"]] == ["core-one", "i-one", "t-two", "legacy", "t-one"]
        assert captured.out == json.dumps(PIN_JSON, indent=2) + "\n"
        assert captured.err == ""

    def test_an_empty_rules_directory_says_no_rules_found_and_exits_0(self, tmp_path, monkeypatch, capsys):
        (tmp_path / ".aegis" / "rules").mkdir(parents=True)
        monkeypatch.setenv("COLUMNS", "120")
        assert run_status(argparse.Namespace(_root=tmp_path, plain=True)) == 0
        assert capsys.readouterr().out == PIN_EMPTY_TEXT

    def test_a_symlinked_rule_type_directory_is_an_inventory_error_in_both_views(self, tmp_path, capsys):
        from conftest import symlink_or_skip

        rules = tmp_path / ".aegis" / "rules"
        rules.mkdir(parents=True)
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "t-out.md").write_bytes(b"---\nid: t-out\n---\n# Out\n")
        symlink_or_skip(elsewhere, rules / "traps", target_is_directory=True)

        assert run_status(argparse.Namespace(_root=tmp_path, plain=True)) == 1
        lines = capsys.readouterr().out.splitlines()
        (error,) = [line for line in lines if "cannot be read safely" in line]
        assert error.startswith("  ❌ The rules directory cannot be read safely: ")
        assert lines.index(error) > lines.index("  Last sync:      never (run aegis sync)")
        assert lines[-1] == "  No rules found. Run 'aegis init' to set up governance rules."
        assert "t-out" not in "\n".join(lines)

        assert run_status(argparse.Namespace(_root=tmp_path, json=True)) == 1
        payload = json.loads(capsys.readouterr().out)
        assert isinstance(payload["inventory_error"], str) and payload["inventory_error"]
        assert (payload["adaptive_rules"], payload["rules"], payload["rule_errors"]) == (0, [], [])

    def test_a_claimed_report_alone_prints_the_claimed_line_and_no_blocked_line(self, tmp_path, capsys):
        from aegis_core.telemetry_engine import ledger

        (tmp_path / ".aegis" / "rules").mkdir(parents=True)
        ledger.append_rows(tmp_path, [{"v": ledger.LEDGER_VERSION, "ts": "2026-10-01T00:00:00Z", "event": "claimed",
                                       "witness": "self", "tree": "b" * 40, "source": "mcp", "session": "s2",
                                       "host": "codex-cli", "key": "claim:codex-cli/s2:" + "b" * 40,
                                       "report_key": "mcp:codex-cli/s2:r1", "result": "failure"}])
        assert run_status(argparse.Namespace(_root=tmp_path, plain=True)) == 0
        lines = capsys.readouterr().out.splitlines()
        claimed = "  claimed (unwitnessed): 1 report(s) from 1 session(s), no rule's evidence"
        assert lines[lines.index(claimed) - 2:lines.index(claimed) + 2] == [
            "  Last sync:      never (run aegis sync)", "", claimed, ""]
        assert not [line for line in lines if "Blocked cmds:" in line]

    def test_blocked_commands_print_before_the_claimed_line(self, tmp_path, capsys):
        from aegis_core import events
        from aegis_core.telemetry_engine import ledger

        (tmp_path / ".aegis" / "rules").mkdir(parents=True)
        events.append(tmp_path, "guard_match", "block", {"rule": "git-safety", "tier": "block", "action": "block"},
                      host="codex-cli")
        ledger.append_rows(tmp_path, [{"v": ledger.LEDGER_VERSION, "ts": "2026-10-01T00:00:00Z", "event": "claimed",
                                       "witness": "self", "tree": "c" * 40, "source": "mcp", "session": "s3",
                                       "host": "codex-cli", "key": "claim:codex-cli/s3:" + "c" * 40,
                                       "report_key": "mcp:codex-cli/s3:r1", "result": "success"}])
        assert run_status(argparse.Namespace(_root=tmp_path, plain=True)) == 0
        lines = capsys.readouterr().out.splitlines()
        start = lines.index("  Last sync:      never (run aegis sync)")
        assert lines[start + 1:start + 6] == [
            "", "  Blocked cmds:   1 (hook-observed: codex-cli: 1)", "",
            "  claimed (unwitnessed): 1 report(s) from 1 session(s), no rule's evidence", ""]

    def test_an_incomplete_ledger_is_named_before_the_rule_table(self, tmp_path, monkeypatch, capsys):
        from aegis_core.telemetry_engine import ledger

        traps = tmp_path / ".aegis" / "rules" / "traps"
        traps.mkdir(parents=True)
        (traps / "t-one.md").write_bytes(b"---\nid: t-one\ntarget_paths: ['src/*.py']\n---\n# One\n")
        ledger.append(tmp_path, [{"rule": "t-one", "outcome": "tp", "source": "ci", "key": "k1"}])
        with ledger.ledger_path(tmp_path).open("ab") as fh:
            fh.write(b"{garbled\n")
        monkeypatch.setenv("COLUMNS", "120")
        assert run_status(argparse.Namespace(_root=tmp_path, plain=True)) == 0
        lines = capsys.readouterr().out.splitlines()
        start = lines.index("  Last sync:      never (run aegis sync)")
        assert lines[start + 1:] == [
            "",
            "  Rule witness [evidence_unavailable]. Inspect the witness ledger and its read diagnostics before retrying `aegis status`.",
            "",
            "  ⚠️  The ledger is incomplete (1 unreadable line(s)): fitness counts only the rows that could be read, "
            "so moves that rely on it (sync --apply, rule archive, tier changes) are refused",
            "",
            "  Rule   Triggers  Type  Fitness               Service state  Calendar (meta)",
            "  -----  --------  ----  --------------------  -------------  ---------------",
            "  t-one  1         trap  evidence unavailable  served         —              ",
        ]
