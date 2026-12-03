"""Read-only guidance for qualifying an exact-tree rule witness."""
from __future__ import annotations

from dataclasses import replace
import re
from pathlib import Path
from typing import Any, Dict, Iterable, Mapping, NamedTuple, Optional, Sequence

from aegis_core.telemetry_engine import ledger
from aegis_core.telemetry_engine.ledger import LEDGER_VERSION, LedgerView
from aegis_core.treeid import tree_of

__all__ = ["assess_test_run", "assess_test_receipt", "check_qualification", "flaky_keys",
           "projection_checks_usable", "receipt_suites", "status_qualification", "qualification_line"]

_OID = re.compile(r"[0-9a-f]+")
_COUNTS = ("passed", "failed", "collected", "skipped", "deselected")
# Snapshot selection runs Python plus up to one suite per native adapter.
_MAX_SUITES = 4
_RECORD = "Run `aegis check --record --tests --base <base-ref>` against the intended diff."
_SCAN = "Scan the changed paths with `aegis_scan`."
_REPORT = "Use `aegis_report_outcome` in the session that served the matching rules before switching sessions."
_ACTIONS = {
    "tree_unavailable": f"Resolve the work tree binding, then rerun the recorded check. {_RECORD}",
    "check_unavailable": f"Resolve the recorded check error. {_RECORD}",
    "wrong_tree": f"The current tree has no recorded check. {_SCAN} {_RECORD}",
    "evidence_unavailable": "Resolve the incomplete ledger read and retry `aegis status`.",
    "tests_omitted": _RECORD,
    "tests_incomplete": f"Configure a runner that produces a complete test report with passing tests. {_RECORD}",
    "tests_failed": f"Fix the failing tests. {_RECORD}",
    "tests_runner_error": f"Resolve the test runner's nonzero exit. {_RECORD}",
    "check_failed": f"Resolve the check findings. {_RECORD}",
    "report_same_session": "If this session has yet to serve matching rules, scan the changed paths "
                           f"with `aegis_scan`. {_REPORT}",
    "report_unknown": f"The report link is unknown. {_SCAN} {_REPORT}",
    "empty_join": f"The report matched no exposed rule to the checked diff. {_SCAN} "
                  "If the scan serves a rule that matches the diff, report it from that session.",
    "awaiting_landing": "Land this tree on the protected branch after any required governance approval.",
    "awaiting_ci": "Run the configured required workflow on the landing commit, then run `aegis sync` to verify it.",
    "approval_required": "Have an authorized human approve the protected change for this tree, then run `aegis sync`.",
    "flaky": f"Resolve the inconsistent check outcomes and record the stable fix. {_RECORD}",
    "voided": f"Resolve the evidence problem. {_RECORD} Then report the new check.",
    "confirmed": "The linked rule witness is confirmed by the required CI.",
}
_CI_ACTIONS = {
    ("awaiting_ci", "unverified_ci"): "Run `aegis sync` to verify the recorded CI result on the landing commit.",
    ("awaiting_ci", "ci_unavailable"): "Restore access to the required CI run, then verify it with `aegis sync`.",
    ("voided", "ci_failed"): "Resolve the required CI failure, rerun the workflow, then verify it with `aegis sync`.",
}


def _hex(value: object, *lengths: int) -> bool:
    return isinstance(value, str) and len(value) in lengths and _OID.fullmatch(value) is not None


def _qualification(code: str, *, row: Optional[Mapping] = None, tree: Optional[str] = None,
                   credit: Any = None, incomplete_tests: bool = False) -> Dict[str, str]:
    action = _ACTIONS[code] if credit is None else _CI_ACTIONS.get((code, credit.reason), _ACTIONS[code])
    if incomplete_tests:
        action += " Resolve the incomplete test evidence as well."
    result = {"code": code, "next_action": action}
    if row is not None:
        result.update(check=row["id"], tree=row["tree"])
    elif _hex(tree, 40, 64):
        result["tree"] = tree
    if credit is not None and _hex(credit.commit, 40, 64):
        result["commit"] = credit.commit
    return result


def _is_check(row: Mapping) -> bool:
    return (_is_check_event(row) and row.get("witness") == "aegis"
            and _hex(row.get("id"), 16) and _hex(row.get("tree"), 40, 64))


def _is_check_event(row: Mapping) -> bool:
    return ledger.row_version(row) == LEDGER_VERSION and row.get("event") == "check"


class _TestAssessment(NamedTuple):
    reason: str
    incomplete: bool = False


def _count(value: object) -> bool:
    return type(value) is int and value >= 0 and value.bit_length() <= 64


def _run_counts_match(tests: Mapping, passed: int, failed: int) -> bool:
    if any(key in tests and not _count(tests[key]) for key in _COUNTS):
        return False
    classified = passed + failed + tests.get("skipped", 0)
    if not _count(classified):
        return False
    if "collected" not in tests:
        return True
    # Collected counts the executed or skipped cases. Deselection is separate.
    return tests["collected"] == classified if "skipped" in tests else tests["collected"] >= classified


def assess_test_run(tests: object, *, suite: bool = False) -> _TestAssessment:
    """Classify one runner result from its evidence, including legacy aggregate-only rows."""
    if not isinstance(tests, Mapping):
        return _TestAssessment("incomplete_report", True)
    timed_out = tests.get("timed_out", None if suite else False)
    if timed_out is True:
        return _TestAssessment("timeout", True)
    if timed_out is not False or tests.get("complete", not suite) is not True:
        return _TestAssessment("incomplete_report", True)
    exit_code = tests.get("exit")
    passed, failed = tests.get("passed"), tests.get("failed", None if suite else 0)
    if type(exit_code) is not int or exit_code.bit_length() > 64 or not _count(passed) or not _count(failed):
        return _TestAssessment("incomplete_report", True)
    alias = tests.get("exit_code", exit_code)
    consistent = type(alias) is int and alias == exit_code and _run_counts_match(tests, passed, failed)
    expected_evidence = exit_code == 0 and passed > 0 and failed == 0
    evidence = tests.get("evidence", None if suite else expected_evidence)
    consistent = consistent and evidence is expected_evidence
    if failed and exit_code != 5:
        return _TestAssessment("failed_tests", not consistent)
    if not consistent:
        return _TestAssessment("incomplete_report", True)
    if not passed or exit_code == 5:
        return _TestAssessment("no_tests_passed", True)
    return _TestAssessment("nonzero_exit" if exit_code else "")


def _count_bounds(tests: Mapping, key: str) -> tuple[int, Optional[int]]:
    if key in tests or key == "failed":
        count = tests.get(key, 0)
        return count, count
    run = tests["passed"] + tests.get("failed", 0)
    if key == "collected":
        total = run + tests.get("skipped", 0)
        return total, total if "skipped" in tests else None
    if key == "skipped" and "collected" in tests:
        skipped = tests["collected"] - run
        return skipped, skipped
    return 0, None


def _suite_totals_match(tests: Mapping, suites: Sequence[Mapping]) -> bool:
    for key in _COUNTS:
        low, high = _count_bounds(tests, key)
        bounds = [_count_bounds(suite, key) for suite in suites]
        if high is not None and sum(item[0] for item in bounds) > high:
            return False
        maxima = [maximum for _, maximum in bounds if maximum is not None]
        if len(maxima) == len(bounds) and sum(maxima) < low:
            return False
    return True


def receipt_suites(tests: Mapping) -> Sequence:
    """Return the bounded producer suite list, or an empty sequence for an invalid list."""
    suites = tests.get("languages")
    return suites if isinstance(suites, list) and 0 < len(suites) <= _MAX_SUITES else ()


def assess_test_receipt(tests: object) -> _TestAssessment:
    """Require matching aggregate totals and trusted evidence from every selected suite."""
    aggregate = assess_test_run(tests)
    if not isinstance(tests, Mapping) or "languages" not in tests:
        return aggregate
    suites = receipt_suites(tests)
    if not suites:
        return _TestAssessment("incomplete_report", True)
    assessments = [assess_test_run(suite, suite=True) for suite in suites]
    incomplete = aggregate.incomplete or any(item.incomplete for item in assessments)
    if not incomplete:
        incomplete = not _suite_totals_match(tests, suites)
    evidence = {item.reason for item in assessments}
    if "failed_tests" in evidence:
        return _TestAssessment("failed_tests", incomplete)
    if "nonzero_exit" in evidence:
        return _TestAssessment("nonzero_exit", incomplete)
    if incomplete or aggregate.reason:
        return _TestAssessment("incomplete_report", True)
    return _TestAssessment("")


def _receipt_code(row: Mapping) -> tuple[str, bool]:
    if row.get("partial"):
        return "tree_unavailable", False
    layer1 = row.get("layer1")
    if isinstance(layer1, dict) and layer1.get("findings", 0) != 0:
        return "check_failed", False
    tests = row.get("tests")
    if tests is None:
        return ("tests_omitted" if row.get("passed") is True else "check_failed"), False
    assessed = assess_test_receipt(tests)
    if assessed.reason in ("failed_tests", "nonzero_exit"):
        code = "tests_failed" if assessed.reason == "failed_tests" else "tests_runner_error"
        return code, assessed.incomplete
    if assessed.reason:
        return "tests_incomplete", False
    return ("report_same_session" if row.get("passed") is True else "check_failed"), False


def _history_unavailable(view: LedgerView) -> bool:
    return bool(view.incomplete or view.torn_tail or view.raw_rows is None
                or not projection_checks_usable(view.raw_rows))


def projection_checks_usable(rows: Sequence[Mapping]) -> bool:
    """Check shapes needed for run keys, ancestry and protected categories."""
    return all(all(value is None or isinstance(value, str) for value in (*_run_key(row), row.get("head")))
               and (not row.get("protected") or isinstance(row["protected"], (list, tuple)))
               for row in rows if _is_check_event(row))


def check_qualification(root: Path | str, status: str, row: Mapping, *,
                        project_snapshot, approval_lookup) -> Optional[Dict[str, str]]:
    """Describe the next operation supported by an actual recorded-check receipt."""
    if status == "recorded" and _is_check(row):
        view = ledger.read(root)
        rows = view.raw_rows or ()
        if _history_unavailable(view) or not any(_is_check(item) and item["id"] == row["id"]
                                                 and item["tree"] == row["tree"] for item in rows):
            return _qualification("evidence_unavailable", row=row)
        return _qualify_receipt(root, row, view, unlinked="report_same_session",
                                project_snapshot=project_snapshot, approval_lookup=approval_lookup)
    if status in ("unbindable", "error"):
        return _qualification("tree_unavailable" if status == "unbindable" else "check_unavailable")
    return None


def _current_check(rows: Sequence[Mapping], tree: str, passing_check) -> Optional[Mapping]:
    """Prefer the same receipt as the reporter, with the newest same-tree attempt as fallback."""

    latest = None
    for row in reversed(rows):
        if row.get("tree") != tree or not _is_check(row):
            continue
        if passing_check((row,), tree) is not None:
            return row
        if latest is None:
            latest = row
    return latest


def _exact_links(rows: Sequence[Mapping], tree: str) -> dict[tuple[str, str], Mapping]:
    """Use the projection's first valid report for each check/rule, with explicit tree equality."""
    relevant = [item for item in ledger.credit_event_rows(rows)
                if (item["event"] == "check" and item.get("tree") == tree)
                or (item["event"] == "report" and item.get("tree") in (None, tree))]
    return {identity: report for identity, report, check in ledger.checked_reports(relevant)
            if report.get("tree") == tree and _is_check(check)}


def _credit_code(root: Path | str, check: Mapping, credit: Any, approval_lookup) -> str:
    if credit.state == "voided":
        return "voided"
    if credit.flaky:
        return "flaky"
    if credit.reason == "protected_changed":
        return "approval_required"
    if credit.counts:
        return "confirmed"
    if credit.state == "landed" and check.get("protected_changed"):
        approved = approval_lookup(root, (check,), landed=lambda _tree, _head=None: credit.commit)
        if not approved(credit.check, credit.protected):
            return "approval_required"
    return "awaiting_ci" if credit.commit else "awaiting_landing"


def _empty_join(rows: Sequence[Mapping], check: Mapping) -> bool:
    return any(ledger.row_version(row) == LEDGER_VERSION and row.get("event") is None
               and row.get("observation", row.get("kind")) == "empty_join"
               and row.get("check") == check["id"] and row.get("tree") == check["tree"]
               and not any(field in row for field in ("rule", "for_rule", "outcome"))
               for row in rows)


def _run_key(row: Mapping) -> tuple:
    return row.get("tree"), row.get("cmd_digest"), row.get("env_class")


def flaky_keys(rows: Iterable[Mapping]) -> set[tuple]:
    """Identify conflicting outcomes for the same tree, command and environment."""
    seen: dict[tuple, set[bool]] = {}
    for row in rows:
        if row.get("event") == "check":
            seen.setdefault(_run_key(row), set()).add(bool(row.get("passed")))
    return {key for key, outcomes in seen.items() if len(outcomes) == 2}


def _linked_view(view: LedgerView, links, candidates) -> LedgerView:
    reports = {id(report) for (check_id, _), report in links.items() if check_id in candidates}
    raw = tuple(row for row in view.raw_rows if row.get("event") != "report" or id(row) in reports)
    return replace(view, raw_rows=raw)


def _retry_link(check, candidates, joined, look):
    """Keep the newest usable link, excluding heads stranded by a protected landing."""
    usable = [(row, joined[row["id"]]) for row in candidates.values()
              if row["id"] in joined and joined[row["id"]].state != "voided" and not joined[row["id"]].flaky]
    if not usable or usable[0][1].commit:
        return next(iter(usable), None)
    landed = next((item for item in usable if item[1].commit), None)
    if landed is not None:
        return landed
    head = check.get("head")
    return None if look(check["tree"], head or None) else usable[0]


def _qualify_receipt(root: Path | str, check: Mapping, view: LedgerView, *, unlinked: str,
                     approval_lookup, project_snapshot=None, projection: Any = None, landed=None) -> Dict[str, str]:
    rows = view.raw_rows or ()
    voided = {row["check"] for row in ledger.credit_event_rows(rows)
              if row["event"] == "void" and _hex(row.get("check"), 16)}
    if check["id"] in voided:
        return _qualification("voided", row=check)
    flakes = flaky_keys(ledger.credit_event_rows(rows))
    code, incomplete = _receipt_code(check)
    if _run_key(check) in flakes:
        code, incomplete = "flaky", False
    links = _exact_links(rows, check["tree"])
    linked_ids = {check_id for check_id, _ in links}
    own = check["id"] in linked_ids
    empty = _empty_join(rows, check)
    candidates = {check["id"]: check} if own else {}
    if not own and code == "report_same_session" and not empty and linked_ids:
        for row in reversed(rows):
            if (_is_check(row) and row["tree"] == check["tree"] and row["id"] in linked_ids
                    and row["id"] not in voided and _run_key(row) not in flakes
                    and _receipt_code(row)[0] == "report_same_session"):
                candidates.setdefault(row["id"], row)
    joined = {}
    if candidates:
        if projection is None:
            projection, landed = project_snapshot(_linked_view(view, links, candidates))
        if not projection.available:
            return _qualification("evidence_unavailable", row=check)
        for item in projection.credits:
            if item.tree == check["tree"] and (item.check, item.rule) in links and item.check in candidates:
                joined.setdefault(item.check, item)
    observed = joined.get(check["id"])
    if observed is not None and observed.state == "voided":
        return _qualification("voided", row=check, credit=observed)
    if code != "report_same_session":
        return _qualification(code, row=check, incomplete_tests=incomplete)
    if observed is not None:
        code = _credit_code(root, check, observed, approval_lookup)
        return _qualification(code, row=check, credit=observed)
    if empty:
        return _qualification("empty_join", row=check)
    prior = _retry_link(check, candidates, joined, landed) if joined else None
    if prior is None:
        return _qualification(unlinked, row=check)
    receipt, projected = prior
    code = _credit_code(root, receipt, projected, approval_lookup)
    return _qualification(code, row=receipt, credit=projected)


def status_qualification(root: Path, view: LedgerView, projection: Any, *,
                         approval_lookup, passing_check, landed) -> Optional[Dict[str, str]]:
    """Show the next step for the current tree from one read snapshot."""
    rows = view.raw_rows or ()
    if not any(_is_check(row) for row in rows):
        return None
    if _history_unavailable(view) or not projection.available:
        return _qualification("evidence_unavailable")
    binding = tree_of(root)
    if binding.status != "ok" or binding.tree is None:
        return _qualification("tree_unavailable")
    check = _current_check(rows, binding.tree, passing_check)
    if check is None:
        return _qualification("wrong_tree", tree=binding.tree)
    return _qualify_receipt(root, check, view, unlinked="report_unknown",
                            projection=projection, landed=landed, approval_lookup=approval_lookup)


def qualification_line(qualification: Mapping[str, str]) -> str:
    """Render the same fixed code and action as the JSON view."""
    check = qualification.get("check")
    identity = f" Check {check}." if _hex(check, 16) else ""
    return f"Rule witness [{qualification['code']}].{identity} {qualification['next_action']}"
