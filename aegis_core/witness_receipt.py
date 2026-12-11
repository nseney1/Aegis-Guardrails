"""Pure assessment of recorded test receipt evidence."""
from __future__ import annotations

from typing import Mapping, NamedTuple, Optional, Sequence

__all__ = ["TestRecovery", "assess_test_run", "assess_test_receipt", "assess_test_receipt_with_recovery", "receipt_suites"]

_COUNTS = ("passed", "failed", "collected", "skipped", "deselected")
# Snapshot selection runs Python plus up to one suite per native adapter.
_MAX_SUITES = 4
_SUITE_NAMES = {"python": "Python", "go": "Go", "rust": "Rust", "ts": "TS/JS"}


class _TestAssessment(NamedTuple):
    reason: str
    incomplete: bool = False


class TestRecovery(NamedTuple):
    """Validated runner details for witness recovery advice."""

    reason: str
    suite_name: str = ""
    exit_code: Optional[int] = None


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
    if failed:
        return _TestAssessment("failed_tests", not consistent)
    if not consistent:
        return _TestAssessment("incomplete_report", True)
    if not passed:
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


def _suite_recovery(suites: Sequence, assessments: Sequence[_TestAssessment], reason: str) -> Optional[TestRecovery]:
    first_timeout = None
    for suite, assessed in zip(suites, assessments):
        if assessed.reason != reason:
            continue
        language = suite.get("language")
        name = _SUITE_NAMES.get(language) if type(language) is str and len(language) <= len("python") else None
        if name is None:
            continue
        if reason == "nonzero_exit":
            return TestRecovery(reason, name, suite["exit"])
        errors = suite.get("incomplete_errors")
        if isinstance(errors, list) and "deadline_exceeded" in errors:
            return TestRecovery("deadline_exceeded")
        if first_timeout is None:
            first_timeout = TestRecovery(reason, name)
    return first_timeout


def _assess_test_receipt(tests: object) -> tuple[_TestAssessment, Sequence, Sequence[_TestAssessment]]:
    aggregate = assess_test_run(tests)
    if not isinstance(tests, Mapping) or "languages" not in tests:
        return aggregate, (), ()
    suites = receipt_suites(tests)
    if not suites:
        return _TestAssessment("incomplete_report", True), (), ()
    assessments = [assess_test_run(suite, suite=True) for suite in suites]
    incomplete = aggregate.incomplete or any(item.incomplete for item in assessments)
    if not incomplete:
        incomplete = not _suite_totals_match(tests, suites)
    evidence = {item.reason for item in assessments}
    if "failed_tests" in evidence:
        assessment = _TestAssessment("failed_tests", incomplete)
    elif "nonzero_exit" in evidence:
        assessment = _TestAssessment("nonzero_exit", incomplete)
    elif incomplete or aggregate.reason:
        assessment = _TestAssessment("incomplete_report", True)
    else:
        assessment = _TestAssessment("")
    return assessment, suites, assessments


def assess_test_receipt(tests: object) -> _TestAssessment:
    """Require matching aggregate totals and trusted evidence from every selected suite."""
    assessment, _, _ = _assess_test_receipt(tests)
    return assessment


def assess_test_receipt_with_recovery(tests: object) -> tuple[_TestAssessment, Optional[TestRecovery]]:
    """Assess the receipt and select recovery details from those same runner results."""
    assessment, suites, assessments = _assess_test_receipt(tests)
    if assessment.reason == "timeout":
        return assessment, TestRecovery("timeout")
    if assessment.reason == "nonzero_exit":
        return assessment, _suite_recovery(suites, assessments, "nonzero_exit")
    if assessment.reason == "incomplete_report":
        return assessment, _suite_recovery(suites, assessments, "timeout")
    return assessment, None
