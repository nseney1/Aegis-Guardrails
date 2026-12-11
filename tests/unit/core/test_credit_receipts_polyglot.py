"""Incomplete structured test receipts never award confirmed rule credit."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess
import sys
from threading import Barrier

import pytest

from aegis_core import credit


def test_receipt_assessor_import_is_isolated_from_guidance_and_tree_binding():
    program = """
import sys
sys.path.insert(0, sys.argv[1])
from aegis_core import witness_receipt

assert witness_receipt.assess_test_receipt({"exit": 0, "passed": 2}) == ("", False)
assert "aegis_core.treeid" not in sys.modules
assert "aegis_core.witness_status" not in sys.modules

from aegis_core import witness_status
for name in ("assess_test_run", "assess_test_receipt", "receipt_suites"):
    assert getattr(witness_status, name) is getattr(witness_receipt, name)
"""
    root = Path(__file__).resolve().parents[3]
    result = subprocess.run([sys.executable, "-I", "-B", "-c", program, str(root)],
                            capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr


def _derive(tests):
    commit = "c" * 40
    rows = [
        {"event": "check", "id": "checked", "tree": "a" * 40,
         "passed": True, "tests": tests},
        {"event": "report", "check": "checked", "rule": "trap-sample", "result": "tp"},
        {"event": "ci", "commit": commit, "ci_conclusion": "success"},
    ]
    result, = credit.derive(rows, landed=lambda tree: commit, verified_ci={commit: "success"})
    return result


@pytest.mark.parametrize("complete", [False, None, "true", 1])
def test_a_partial_or_malformed_receipt_cannot_count_as_confirmed_credit(complete):
    result = _derive({"exit": 0, "passed": 2, "failed": 0, "complete": complete})
    assert (result.state, result.counts, result.reason) == ("confirmed", False, "no_tests")


@pytest.mark.parametrize("failed", [1, True, "0", -1])
def test_a_failed_or_malformed_result_cannot_be_laundered_by_exit_zero(failed):
    result = _derive({"exit": 0, "passed": 2, "failed": failed, "complete": True})
    assert (result.state, result.counts, result.reason) == ("confirmed", False, "no_tests")


@pytest.mark.parametrize("fields", [{}, {"complete": True, "failed": 0}])
def test_valid_receipts_preserve_historical_missing_optional_fields(fields):
    result = _derive({"exit": 0, "passed": 2, **fields})
    assert (result.state, result.counts, result.result, result.reason) == ("confirmed", True, "tp", "")


@pytest.mark.parametrize(("passed", "complete", "counts", "reason"), [
    (2, True, True, ""),
    (3, True, False, "no_tests"),
    (2, False, False, "no_tests"),
], ids=["coherent", "contradictory", "partial"])
def test_structured_receipts_count_only_with_coherent_complete_suites(passed, complete, counts, reason):
    suite = {"exit": 0, "passed": 1, "failed": 0, "timed_out": False, "evidence": True}
    receipt = {"exit": 0, "passed": passed, "failed": 0, "languages": [
        dict(suite, language="python", complete=True), dict(suite, language="go", complete=complete),
    ]}
    result = _derive(receipt)
    assert (result.state, result.counts, result.reason) == ("confirmed", counts, reason)


class _ObservedReceipt(dict):
    def __init__(self, passed):
        super().__init__(exit=0, passed=passed, failed=0, languages=[
            {"language": language, "exit": 0, "passed": 1, "failed": 0,
             "timed_out": False, "complete": True, "evidence": True}
            for language in ("python", "go", "rust", "javascript")
        ])
        self.suite_reads = 0

    def get(self, key, default=None):
        if key == "languages":
            self.suite_reads += 1
        return super().get(key, default)


def test_selected_receipt_is_assessed_once_per_projection():
    tree, commit = "a" * 40, "c" * 40

    def project(passed, overlap=None):
        selected, denied = _ObservedReceipt(passed), _ObservedReceipt(4)
        rows = [
            {"event": "check", "id": check, "tree": tree, "passed": True, "tests": receipt,
             "protected_changed": True, "protected": ["governance"]}
            for check, receipt in (("selected", selected), ("denied", denied))
        ]
        rows.extend({"event": "report", "check": check, "rule": rule, "result": "tp"}
                    for check, rule in (("selected", "trap-first"), ("denied", "trap-other"),
                                        ("selected", "trap-last")))
        rows.append({"event": "ci", "commit": commit, "ci_conclusion": "success"})
        approvals = []

        def landed(_tree):
            if overlap is not None:
                overlap.wait()
            return commit

        def approved(check, categories):
            approvals.append((check, categories))
            return check == "selected"

        credits = credit.derive(rows, landed=landed, approved=approved, verified_ci={commit: "success"})
        return credits, approvals, (selected.suite_reads, denied.suite_reads)

    before = project(3)
    overlap = Barrier(2, timeout=10)
    with ThreadPoolExecutor(max_workers=2) as workers:
        repaired = workers.submit(project, 4, overlap)
        still_invalid = workers.submit(project, 3, overlap)
        after, concurrent = repaired.result(timeout=15), still_invalid.result(timeout=15)

    denied = ("denied", ("governance",))
    approved = ("selected", ("governance",))
    for (credits, approvals, suite_reads), counts in ((before, False), (after, True), (concurrent, False)):
        reason = "" if counts else "no_tests"
        assert [(c.rule, c.state, c.counts, c.reason) for c in credits] == [
            ("trap-first", "confirmed", counts, reason),
            ("trap-other", "confirmed", False, "protected_changed"),
            ("trap-last", "confirmed", counts, reason),
        ]
        assert approvals == ([approved, denied, approved] if counts else [denied])
        assert suite_reads == (1, 1)
