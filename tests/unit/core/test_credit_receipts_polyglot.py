"""Incomplete structured test receipts never award confirmed rule credit."""
from __future__ import annotations

from pathlib import Path
import subprocess
import sys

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
