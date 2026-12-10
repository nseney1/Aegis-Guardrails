"""`aegis check --record [--tests]` through the real argument parser."""
from __future__ import annotations

import json
import os
import sys
import time
from textwrap import indent
from types import SimpleNamespace
from xml.etree import ElementTree as ET

import pytest

from aegis_cli import cli
from aegis_core import testexec
from aegis_core.verification import language_tests, snapshot_tests
from tests import helpers_humangate as hg
from tests import helpers_verified as hv
from tests.conftest import symlink_or_skip

needs_git = pytest.mark.skipif(not hg.git_ok(), reason="needs git")
ENVELOPE = ("source", "aegis_version", "checked_at", "scope")


@pytest.fixture(autouse=True)
def _env(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path / "home"))


def _run(repo, capsys, *flags):
    rc = cli.main(["check", "--record", "--workspace", str(repo.root), "--base", "main", *flags])
    return rc, capsys.readouterr()


@needs_git
def test_record_writes_one_row_and_prints_an_enveloped_document(tmp_path, capsys):
    repo = hv.make_project(tmp_path)
    hv.use_stub_runner(repo.home.path)
    repo.write("src/app.py", "def app():\n    return 2\n")
    rc, out = _run(repo, capsys, "--tests", "--json")
    doc = json.loads(out.out)
    assert rc == 0 and doc["status"] == "recorded" and doc["witness"] == "aegis"
    assert all(doc[k] for k in ENVELOPE) and doc["check"]["tests"]["passed"] == 3
    rows = hv.rows_of(repo.root, "check")
    assert len(rows) == 1 and rows[0]["run_ordinal"] == 1 and "attempt" not in rows[0]


@needs_git
def test_a_failing_run_is_recorded_and_exits_one(tmp_path, capsys):
    repo = hv.make_project(tmp_path, runner=hv.FAILING)
    hv.use_stub_runner(repo.home.path)
    repo.write("src/app.py", "def app():\n    return 2\n")
    rc, out = _run(repo, capsys, "--tests", "--json")
    assert rc == 1 and json.loads(out.out)["check"]["passed"] is False
    assert hv.rows_of(repo.root, "check")[0]["passed"] is False


@needs_git
def test_without_tests_only_layer_one_runs(tmp_path, capsys):
    repo = hv.make_project(tmp_path)
    repo.write("src/app.py", "def app():\n    return 2\n")
    rc, out = _run(repo, capsys)
    assert rc == 0 and "recorded" in out.out
    assert hv.rows_of(repo.root, "check")[0]["tests"] is None


@needs_git
def test_record_preserves_no_driver_language_and_reason(tmp_path, capsys):
    repo = hv.make_project(tmp_path)
    repo.write(".aegis/rules/invariants/no-reflection.md",
               '---\nid: no-reflection\ntype: invariant\nenforcement: gate\n'
               'target_paths: ["src/*.kt"]\nforbid_ast:\n  calls: [danger]\n---\n# No reflection\n')
    repo.write("src/app.kt", "danger()\n")

    rc, out = _run(repo, capsys, "--json")

    doc = json.loads(out.out)
    assert rc == 0 and doc["check"]["layer1"]["findings"] == 0
    note, = [row for row in doc["check"]["layer1"]["evidence"] if row.get("reason") == "no_driver:.kt"]
    assert note == {"tool": "forbid_ast_no_driver", "target": "src/app.kt", "verdict": True,
                    "language": "unknown", "reason": "no_driver:.kt"}
    assert hv.rows_of(repo.root, "check")[0]["layer1"]["evidence"] == doc["check"]["layer1"]["evidence"]


@needs_git
def test_record_preserves_too_large_language_and_reason(tmp_path, capsys):
    repo = hv.make_project(tmp_path)
    repo.write(".aegis/rules/invariants/no-danger.md",
               '---\nid: no-danger\ntype: invariant\nenforcement: gate\n'
               'target_paths: ["src/*.ts"]\nforbid_ast:\n  calls: [danger]\n---\n# No danger\n')
    repo.write("src/big.ts", "danger();\n" + "// pad\n" * (2 * 1024 * 1024 // 7 + 1))

    rc, out = _run(repo, capsys, "--json")

    doc = json.loads(out.out)
    assert rc == 0 and doc["check"]["layer1"]["findings"] == 0
    notes = [row for row in doc["check"]["layer1"]["evidence"] if row["tool"] == "ast_unverified"]
    assert notes and all(note == {"tool": "ast_unverified", "target": "src/big.ts", "verdict": True,
                                  "language": "typescript", "reason": "too_large"} for note in notes)
    assert hv.rows_of(repo.root, "check")[0]["layer1"]["evidence"] == doc["check"]["layer1"]["evidence"]


@needs_git
def test_record_preserves_the_language_of_a_failing_rule(tmp_path, capsys):
    repo = hv.make_project(tmp_path)
    repo.write(".aegis/rules/invariants/no-eval.md",
               '---\nid: no-eval\ntype: invariant\nenforcement: gate\n'
               'target_paths: ["src/*.py"]\nforbid_ast:\n  calls: [eval]\n---\n# No eval\n')
    repo.write("src/app.py", 'def app():\n    return eval("1")\n')

    rc, out = _run(repo, capsys, "--json")

    doc = json.loads(out.out)
    assert rc == 1 and doc["check"]["passed"] is False
    finding, = [row for row in doc["check"]["layer1"]["evidence"] if row["tool"] == "forbid_ast:no-eval"]
    assert finding["language"] == "python" and finding["verdict"] is False
    assert doc["check"]["layer1"]["findings"] >= 1


@needs_git
def test_an_unbindable_tree_writes_no_row_and_says_why(tmp_path, capsys):
    repo = hv.make_project(tmp_path)
    repo.git("update-index", "--assume-unchanged", "src/app.py")
    repo.write("src/app.py", "def app():\n    return 2\n")
    rc, out = _run(repo, capsys, "--json")
    doc = json.loads(out.out)
    assert rc == 1 and doc["status"] == "unbindable" and "assume-unchanged" in doc["reason"]
    assert hv.rows_of(repo.root, "check") == []


@needs_git
@pytest.mark.parametrize("flags,needle", [
    (["--full"], "--record does not combine with --full"),
    (["--hook"], "--record does not combine with --hook"),
    (["--lane", "x"], "--record does not combine with --lane"),
    (["--card"], "--record does not combine with --card"),
])
def test_record_refuses_options_it_would_ignore(tmp_path, capsys, flags, needle):
    repo = hv.make_project(tmp_path)
    rc = cli.main(["check", "--record", "--workspace", str(repo.root), *flags])
    assert rc == 2 and needle in capsys.readouterr().err
    assert hv.rows_of(repo.root, "check") == []


def test_tests_alone_is_a_usage_error(tmp_path, capsys):
    rc = cli.main(["check", "--tests", "--workspace", str(tmp_path)])
    assert rc == 2 and "--tests only applies with --record" in capsys.readouterr().err


@needs_git
@pytest.mark.parametrize("runner,flags,code,action,exit_code", [
    (hv.PASSING, [], "tests_omitted", "aegis check --record --tests", 0),
    (hv.PASSING, ["--tests"], "report_same_session", "aegis_report_outcome", 0),
    (hv.FAILING, ["--tests"], "tests_failed", "Fix the failing tests", 1),
    ("print('3 passed')\n", ["--tests"], "tests_incomplete", "complete test report", 1),
])
def test_record_names_the_next_witness_step_in_both_views(tmp_path, capsys, runner, flags, code, action, exit_code):
    repo = hv.make_project(tmp_path, runner=runner)
    hv.use_stub_runner(repo.home.path)
    repo.write("src/app.py", "def app():\n    return 2\n")

    rc, out = _run(repo, capsys, *flags)
    assert rc == exit_code
    assert f"Rule witness [{code}]" in out.out and action in out.out
    rc, out = _run(repo, capsys, *flags, "--json")
    doc = json.loads(out.out)
    assert rc == exit_code
    assert doc["qualification"]["code"] == code and action in doc["qualification"]["next_action"]
    assert doc["qualification"]["tree"] == doc["check"]["tree"]
    assert doc["qualification"]["check"] == doc["check"]["id"]
    assert len(hv.rows_of(repo.root, "check")) == 2


@needs_git
def test_record_refusal_has_a_safe_next_action_and_no_receipt(tmp_path, capsys):
    repo = hv.make_project(tmp_path)
    repo.git("update-index", "--assume-unchanged", "src/app.py")
    repo.write("src/app.py", "def app():\n    return 2\n")
    rc, out = _run(repo, capsys, "--tests", "--json")
    doc = json.loads(out.out)
    assert rc == 1 and doc["status"] == "unbindable"
    assert doc["qualification"]["code"] == "tree_unavailable"
    assert "aegis check --record --tests" in doc["qualification"]["next_action"]
    assert "check" not in doc["qualification"] and hv.rows_of(repo.root, "check") == []


@needs_git
@pytest.mark.parametrize("first_passed", [True, False], ids=["pass-first", "fail-first"])
def test_record_detects_opposite_results_before_a_report(tmp_path, capsys, first_passed):
    repo = hv.make_project(tmp_path)
    outcome = tmp_path / "runner-outcome"
    repo.write("run_checks.py", f"from pathlib import Path\nif Path({str(outcome)!r}).read_text() == 'pass':\n"
               + indent(hv.PASSING, "    ") + "\nelse:\n" + indent(hv.FAILING, "    "))
    hv.use_stub_runner(repo.home.path)
    repo.write("src/app.py", "def app():\n    return 2\n")
    outcome.write_text("pass" if first_passed else "fail", encoding="ascii")
    rc, first_out = _run(repo, capsys, "--tests", "--json")
    first = json.loads(first_out.out)
    assert rc == int(not first_passed)
    assert first["qualification"]["code"] == ("report_same_session" if first_passed else "tests_failed")

    outcome.write_text("fail" if first_passed else "pass", encoding="ascii")
    rc, out = _run(repo, capsys, "--tests")
    assert rc == int(first_passed) and "Rule witness [flaky]" in out.out
    rc, out = _run(repo, capsys, "--tests", "--json")
    retry = json.loads(out.out)
    assert rc == int(first_passed) and retry["check"]["passed"] is not first_passed
    assert retry["check"]["tree"] == first["check"]["tree"]
    assert retry["check"]["cmd_digest"] == first["check"]["cmd_digest"]
    assert retry["check"]["env_class"] == first["check"]["env_class"]
    assert retry["qualification"]["code"] == "flaky"
    assert retry["qualification"]["check"] == retry["check"]["id"]
    assert "aegis_report_outcome" not in retry["qualification"]["next_action"]
    assert hv.rows_of(repo.root, "report") == []


@needs_git
def test_record_with_incomplete_retry_history_suppresses_reporting(tmp_path, capsys):
    repo = hv.make_project(tmp_path)
    hv.use_stub_runner(repo.home.path)
    repo.write("src/app.py", "def app():\n    return 2\n")
    assert _run(repo, capsys, "--tests", "--json")[0] == 0
    with hv.ledger_path(repo.root).open("ab") as stream:
        stream.write(b'{"v":2,')

    rc, out = _run(repo, capsys, "--tests", "--json")
    doc = json.loads(out.out)
    assert rc == 0 and doc["check"]["passed"] is True and doc["check"]["run_ordinal"] == 2
    assert doc["qualification"]["code"] == "evidence_unavailable"
    assert "aegis_report_outcome" not in doc["qualification"]["next_action"]
    assert doc["qualification"]["next_action"] == (
        "Inspect the witness ledger and its read diagnostics before retrying `aegis status`."
    )
    assert len(hv.rows_of(repo.root, "check")) == 2


@needs_git
@pytest.mark.parametrize("defect, action", [
    ("unreadable", "Inspect the witness ledger and its read diagnostics before retrying `aegis status`."),
    ("torn", "Retry `aegis status` after the ledger append completes."),
    ("metadata", "Ask the workspace owner to inspect the recorded check metadata."),
], ids=["unreadable", "torn", "metadata"])
def test_record_advises_read_only_recovery_for_unavailable_witness(tmp_path, capsys, monkeypatch, defect, action):
    from aegis_core.telemetry_engine import ledger

    repo = hv.make_project(tmp_path)
    hv.use_stub_runner(repo.home.path)
    repo.write("src/app.py", "def app():\n    return 2\n")
    path = hv.ledger_path(repo.root)
    marker = "private history fixture"
    reads = []

    def observe_unavailable(root):
        reads.append(root)
        if defect == "unreadable":
            return ledger.LedgerView([], error=marker)
        original = path.read_bytes()
        if defect == "torn":
            tail = b'{"v":2,'
        else:
            check = hv.rows_of(repo.root, "check")[-1]
            tail = (json.dumps(dict(check, id="invalid-check-id", head=[marker])) + "\n").encode("ascii")
        try:
            with path.open("ab") as stream:
                stream.write(tail)
            return ledger.read(root)
        finally:
            path.write_bytes(original)

    reader = SimpleNamespace(**vars(ledger))
    reader.read = observe_unavailable
    monkeypatch.setattr("aegis_core.witness_status.ledger", reader)
    rc, output = _run(repo, capsys, "--tests", "--json")
    assert rc == 0 and marker not in output.out and "invalid-check-id" not in output.out
    document = json.loads(output.out)
    check = document["check"]
    assert document["qualification"] == {
        "code": "evidence_unavailable", "next_action": action, "check": check["id"], "tree": check["tree"],
    }
    assert len(reads) == 1

    assert cli.main(["status", "--workspace", str(repo.root), "--json"]) == 0
    recovered = json.loads(capsys.readouterr().out)["qualification"]
    assert recovered["code"] == "report_unknown" and recovered["check"] == check["id"]
    assert len(hv.rows_of(repo.root, "check")) == 1


@needs_git
def test_record_text_distinguishes_new_check_from_retained_link(tmp_path, capsys):
    from aegis_core.telemetry_engine import ledger

    repo = hv.make_project(tmp_path)
    hv.use_stub_runner(repo.home.path)
    repo.write("src/app.py", "def app():\n    return 2\n")
    rc, out = _run(repo, capsys, "--tests", "--json")
    assert rc == 0
    check = json.loads(out.out)["check"]
    ledger.append_rows(repo.root, [{"v": check["v"], "event": "report", "check": check["id"],
                                   "tree": check["tree"], "rule": "trap-sample", "result": "tp"}])

    rc, out = _run(repo, capsys, "--tests")
    first, retry = hv.rows_of(repo.root, "check")
    assert rc == 0 and first["id"] != retry["id"]
    assert f"Recorded check {retry['id']}." in out.out
    assert f"Rule witness [awaiting_landing]. Check {first['id']}." in out.out
    assert "aegis_report_outcome" not in out.out
    assert len(hv.rows_of(repo.root, "report")) == 1


@needs_git
@pytest.mark.parametrize("tag,code,reason", [
    ("skipped", "tests_incomplete", "no_tests_passed"),
    ("failure", "tests_failed", "failed_tests"),
])
def test_record_distinguishes_skipped_and_failing_native_suites(tmp_path, capsys, tag, code, reason):
    if not hv.hermetic_pytest_ok():
        pytest.skip("needs pytest in the hermetic interpreter")
    repo = hv.make_project(tmp_path, runner=None, real_tests=True)
    repo.write("tests/app.test.ts", "// Native fixture\n")
    (repo.root / "node_modules").mkdir()
    repo.write("runner.py", "import pathlib,sys,xml.etree.ElementTree as ET\n"
               "suite=ET.Element('testsuite', name='native', file=sys.argv[2], tests='1')\n"
               "case=ET.SubElement(suite, 'testcase', name='selected')\n"
               f"ET.SubElement(case, {tag!r})\n"
               "pathlib.Path(sys.argv[1]).write_text(ET.tostring(suite, encoding='unicode'))\n"
               f"raise SystemExit({int(tag == 'failure')})\n")
    hv.write_user_config(repo.home.path, tests={
        "languages": {"ts": {"command": [sys.executable, "runner.py", "{junit}", "{files}"]}},
    })

    rc, out = _run(repo, capsys, "--tests")
    assert rc == 1 and f"tests[ts]: {reason}" in out.out and f"Rule witness [{code}]" in out.out
    rc, out = _run(repo, capsys, "--tests", "--json")
    document = json.loads(out.out)
    assert rc == 1 and document["check"]["passed"] is False
    runs = {row["language"]: row for row in document["check"]["tests"]["languages"]}
    assert runs["python"]["evidence"] is True and runs["ts"]["evidence"] is False
    assert document["qualification"]["code"] == code


@needs_git
def test_record_reads_links_appended_between_receipt_and_guidance(tmp_path, capsys, monkeypatch):
    from aegis_core import checkrun, credit
    from aegis_core.sync import sync

    repo = hv.make_project(tmp_path)
    hv.use_stub_runner(repo.home.path)
    repo.write("src/app.py", "def app():\n    return 2\n")
    record = checkrun.record
    receipts = []

    def record_with_interleaving(*args, **kwargs):
        first = record(*args, **kwargs)
        linked = record(*args, **kwargs)
        submitted = credit.submit_report(repo.root, tree=linked.row["tree"], session="writer", host="fixture",
                                         key="joined", outcome="success", rules_for=lambda _: ["trap-sample"])
        assert submitted["check"] == linked.row["id"]
        later = record(*args, **kwargs)
        receipts.extend(item.row for item in (first, linked, later))
        return first

    monkeypatch.setattr("aegis_core.checkrun.record", record_with_interleaving)
    rc, out = _run(repo, capsys, "--tests", "--json")
    doc = json.loads(out.out)
    first, linked, later = receipts
    assert rc == 0 and doc["check"]["id"] == first["id"]
    assert doc["qualification"]["code"] == "awaiting_landing"
    assert doc["qualification"]["check"] == linked["id"]
    assert hv.rows_of(repo.root, "check")[-1]["id"] == later["id"]

    commit = repo.commit("land the shared tree")
    repo.git("branch", "-f", "main", commit)
    forge = hv.FakeCI([hv.ci_run(commit)])
    for _ in range(2):
        assert sync(repo.root, ci_client=forge).derived["rules"]["trap-sample"]["triggers"] == 1
        assert cli.main(["status", "--workspace", str(repo.root), "--json"]) == 0
        status = json.loads(capsys.readouterr().out)
        assert status["qualification"]["code"] == "confirmed"
        assert status["qualification"]["check"] == linked["id"]
        assert status["qualification"]["commit"] == commit
    assert len(hv.rows_of(repo.root, "report")) == 1


@needs_git
@pytest.mark.parametrize("history,flags,expected", [
    ("empty", ["--tests"], 0), ("unrelated", [], 0), ("unrelated", ["--tests"], 0),
    ("related", [], 0), ("related", ["--tests"], 1), ("both", ["--tests"], 1),
])
def test_record_limits_landing_work_to_relevant_links(tmp_path, capsys, monkeypatch, history, flags, expected):
    from aegis_core import gitevidence
    from aegis_core.telemetry_engine import ledger

    repo = hv.make_project(tmp_path)
    hv.use_stub_runner(repo.home.path)
    first = json.loads(_run(repo, capsys, "--tests", "--json")[1].out)["check"]
    repo.write("src/app.py", "def app():\n    return 2\n")
    second = json.loads(_run(repo, capsys, "--tests", "--json")[1].out)["check"]
    if history != "empty":
        linked = {"unrelated": [first], "related": [second], "both": [first, second]}[history]
        ledger.append_rows(repo.root, [{"v": check["v"], "event": "report", "check": check["id"],
                                       "tree": check["tree"], "rule": "trap-sample", "result": "tp"}
                                      for check in linked])
    calls = []
    commits = gitevidence.commits

    def count_history(*args, **kwargs):
        calls.append(None)
        return commits(*args, **kwargs)

    monkeypatch.setattr("aegis_core.gitevidence.commits", count_history)
    rc, out = _run(repo, capsys, *flags, "--json")
    doc = json.loads(out.out)
    assert rc == 0
    assert len(calls) == expected
    expected_code = "awaiting_landing" if expected else "report_same_session" if flags else "tests_omitted"
    assert doc["qualification"]["code"] == expected_code


@needs_git
def test_record_distinguishes_runner_exit_after_passing_cases(tmp_path, capsys):
    repo = hv.make_project(tmp_path, runner=hv.PASSING + "\n")
    repo.write("run_checks.py", hv.PASSING.replace("sys.exit(0)", "sys.exit(2)"))
    hv.use_stub_runner(repo.home.path)
    rc, out = _run(repo, capsys, "--tests")
    assert rc == 1 and "tests: nonzero_exit" in out.out
    assert "Rule witness [tests_runner_error]" in out.out
    rc, out = _run(repo, capsys, "--tests", "--json")
    doc = json.loads(out.out)
    assert rc == 1 and doc["check"]["tests"]["passed"] > 0
    assert doc["check"]["tests"]["failed"] == 0 and doc["check"]["tests"]["exit"] == 2
    assert doc["qualification"]["code"] == "tests_runner_error"


@needs_git
@pytest.mark.parametrize("language", ["aggregate", "ts"])
@pytest.mark.parametrize("passed,failed,reason,code", [
    pytest.param(1, 5, "failed_tests", "tests_failed", id="failed-cases"),
    pytest.param(2, 0, "nonzero_exit", "tests_runner_error", id="runner-error"),
])
def test_record_classifies_exit_five_from_observed_cases(tmp_path, capsys, language, passed, failed, reason, code):
    if language == "ts" and not hv.hermetic_pytest_ok():
        pytest.skip("needs pytest in the hermetic interpreter")
    repo = hv.make_project(tmp_path, runner=None, real_tests=language == "ts")
    test_file = "tests/app.test.ts"
    suite = ET.Element("testsuite", name="fixture", file=test_file, tests=str(passed + failed), failures=str(failed))
    for index in range(passed + failed):
        case = ET.SubElement(suite, "testcase", name=f"test_{index}")
        if index >= passed:
            ET.SubElement(case, "failure")
    report = ET.tostring(suite, encoding="unicode")
    repo.write("run_checks.py", "from pathlib import Path\nimport sys\n"
               f"Path(sys.argv[1]).write_text({report!r}, encoding='utf-8')\nraise SystemExit(5)\n")
    if language == "ts":
        repo.write(test_file, "// Native fixture\n")
        (repo.root / "node_modules").mkdir()
        hv.write_user_config(repo.home.path, tests={
            "languages": {"ts": {"command": [sys.executable, "run_checks.py", "{junit}"]}},
        })
    else:
        hv.use_stub_runner(repo.home.path)

    rc, out = _run(repo, capsys, "--tests", "--json")
    document = json.loads(out.out)
    assert rc == 1 and document["status"] == "recorded" and document["check"]["passed"] is False
    assert all(document[key] for key in ENVELOPE)
    tests = document["check"]["tests"]
    label = "tests"
    if language == "ts":
        runs = {run["language"]: run for run in tests["languages"]}
        assert runs["python"]["evidence"] is True and runs["ts"]["evidence"] is False
        tests = runs["ts"]
        label = "tests[ts]"
    assert (tests["exit"], tests["passed"], tests["failed"], tests["complete"]) == (5, passed, failed, True)
    assert document["qualification"]["code"] == code
    assert document["qualification"]["check"] == document["check"]["id"]
    action = document["qualification"]["next_action"]
    if failed:
        assert action.startswith("Fix the failing tests.")
    elif language == "ts":
        assert action.startswith("Resolve the TS/JS test runner's nonzero exit (exit code 5).")
    else:
        assert action.startswith("Resolve the test runner's nonzero exit.")

    assert cli.main(["status", "--workspace", str(repo.root), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["qualification"] == document["qualification"]

    rc, out = _run(repo, capsys, "--tests")
    assert rc == 1 and f"  {label}: {reason}\n" in out.out
    assert f"Rule witness [{code}]" in out.out
    assert action in out.out


@needs_git
def test_record_keeps_pytest_zero_collection_as_no_tests_passed(tmp_path, capsys):
    if not hv.hermetic_pytest_ok():
        pytest.skip("needs pytest in the hermetic interpreter")
    repo = hv.make_project(tmp_path, runner=None)

    rc, out = _run(repo, capsys, "--tests", "--json")
    document = json.loads(out.out)
    tests = document["check"]["tests"]
    assert rc == 1 and document["status"] == "recorded"
    assert (tests["exit"], tests["collected"], tests["passed"], tests["failed"]) == (5, 0, 0, 0)
    assert tests["complete"] is True and document["qualification"]["code"] == "tests_incomplete"

    rc, out = _run(repo, capsys, "--tests")
    assert rc == 1 and "  tests: no_tests_passed\n" in out.out
    assert "Rule witness [tests_incomplete]" in out.out


@needs_git
@pytest.mark.parametrize("stage", ["aggregate", "before-run", "during-run"])
def test_record_and_status_keep_the_observed_timeout_cause(tmp_path, capsys, monkeypatch, stage):
    repo = hv.make_project(tmp_path, runner=None)
    repo.write("runner.py", "from time import sleep\nsleep(10)\n")
    command = [sys.executable, "runner.py"]
    if stage == "aggregate":
        monkeypatch.setattr(testexec, "DEFAULT_TIMEOUT_S", 1.0)
        hv.write_user_config(repo.home.path, tests={"command": command})
        expected = "Investigate why the test runner timed out."
    else:
        repo.write("tests/app.test.ts", "// Native fixture\n")
        dependencies = repo.root / "node_modules"
        dependencies.mkdir()
        if os.name != "nt":
            symlink_or_skip(dependencies, tmp_path / "link-probe", target_is_directory=True)
        hv.write_user_config(repo.home.path, tests={"languages": {"ts": {"command": command}}})
        started = time.monotonic()
        deadline = started + testexec.DEFAULT_TIMEOUT_S
        ticks = iter((deadline - 2.0, deadline if stage == "before-run" else deadline - 1.0))
        monkeypatch.setattr(snapshot_tests, "time", SimpleNamespace(monotonic=lambda: started))
        monkeypatch.setattr(language_tests, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
        expected = "Investigate why the whole-check test deadline expired."

    rc, output = _run(repo, capsys, "--tests", "--json")
    document = json.loads(output.out)
    assert rc == 1 and document["status"] == "recorded"
    tests = document["check"]["tests"]
    assert tests["timed_out"] is True and tests["complete"] is False
    if stage == "aggregate":
        assert "languages" not in tests
    else:
        suite, = (suite for suite in tests["languages"] if suite["language"] == "ts")
        assert suite["timed_out"] is True
        expected_errors = ["deadline_exceeded"]
        if stage == "during-run":
            expected_errors.append("report_missing")
        assert suite["incomplete_errors"] == expected_errors
    qualification = document["qualification"]
    assert qualification["code"] == "tests_incomplete"
    assert cli.main(["status", "--workspace", str(repo.root), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["qualification"] == qualification
    assert qualification["next_action"] == (
        f"{expected} Run `aegis check --record --tests --base <base-ref>` against the intended diff."
    )
