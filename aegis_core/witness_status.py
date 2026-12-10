"""Read-only guidance for qualifying an exact-tree rule witness."""
from __future__ import annotations

from dataclasses import replace
from functools import cached_property
import re
from pathlib import Path
from typing import Any, Dict, Iterable, Mapping, Optional, Sequence

from aegis_core.telemetry_engine import ledger
from aegis_core.telemetry_engine.ledger import LEDGER_VERSION, LedgerView
from aegis_core.treeid import tree_of
from aegis_core.witness_receipt import assess_test_receipt, assess_test_run, receipt_suites

__all__ = ["assess_test_run", "assess_test_receipt", "check_qualification", "flaky_keys",
           "projection_checks_usable", "receipt_suites", "status_qualification", "qualification_line",
           "WitnessSnapshot"]

_OID = re.compile(r"[0-9a-f]+")
_RECORD = "Run `aegis check --record --tests --base <base-ref>` against the intended diff."
_SCAN = "Scan the changed paths with `aegis_scan`."
_REPORT = "Use `aegis_report_outcome` in the session that served the matching rules before switching sessions."
_ACTIONS = {
    "tree_unavailable": f"Resolve the work tree binding, then rerun the recorded check. {_RECORD}",
    "check_unavailable": f"Resolve the recorded check error. {_RECORD}",
    "wrong_tree": f"The current tree has no recorded check. {_SCAN} {_RECORD}",
    "evidence_unavailable": "Inspect the witness ledger and its read diagnostics before retrying `aegis status`.",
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
_SUITE_NAMES = {"python": "Python", "go": "Go", "rust": "Rust", "ts": "TS/JS"}


def _test_recovery(code: str, tests: object) -> Optional[str]:
    if not isinstance(tests, Mapping):
        return None
    reason = "timeout" if code == "tests_incomplete" else "nonzero_exit"
    if reason == "timeout" and "languages" not in tests and assess_test_run(tests).reason == "timeout":
        return f"Investigate why the test runner timed out. {_RECORD}"
    timeout_action = None
    for suite in receipt_suites(tests):
        if not isinstance(suite, Mapping):
            continue
        language = suite.get("language")
        name = _SUITE_NAMES.get(language) if type(language) is str and len(language) <= len("python") else None
        if name is None or assess_test_run(suite, suite=True).reason != reason:
            continue
        if reason == "nonzero_exit":
            return f"Resolve the {name} test runner's nonzero exit (exit code {suite['exit']}). {_RECORD}"
        errors = suite.get("incomplete_errors")
        if isinstance(errors, list) and "deadline_exceeded" in errors:
            return f"Investigate why the whole-check test deadline expired. {_RECORD}"
        if timeout_action is None:
            timeout_action = f"Investigate the {name} test suite timeout and review the runner's time budget. {_RECORD}"
    return timeout_action


def _hex(value: object, *lengths: int) -> bool:
    return isinstance(value, str) and len(value) in lengths and _OID.fullmatch(value) is not None


def _qualification(code: str, *, row: Optional[Mapping] = None, tree: Optional[str] = None,
                   credit: Any = None, incomplete_tests: bool = False, action: Optional[str] = None) -> Dict[str, str]:
    if action is None:
        action = _ACTIONS[code] if credit is None else _CI_ACTIONS.get((code, credit.reason), _ACTIONS[code])
    if row is not None and code in ("tests_incomplete", "tests_runner_error"):
        action = _test_recovery(code, row.get("tests")) or action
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


class WitnessSnapshot(LedgerView):
    """Classified witness evidence owned by one ledger read."""

    @classmethod
    def from_view(cls, view: LedgerView) -> WitnessSnapshot:
        # Even a failed read is the only read for this response.
        if view.raw_rows is None and view.incomplete is not None:
            view = replace(view, raw_rows=())
        return view if isinstance(view, cls) else cls(**vars(view))

    @cached_property
    def credit_events(self) -> tuple[dict, ...]:
        return tuple(ledger.credit_event_rows(self.raw_rows or ()))

    @cached_property
    def checks(self) -> tuple[dict, ...]:
        return tuple(row for row in self.credit_events if row["event"] == "check")

    @cached_property
    def checks_usable(self) -> bool:
        return _check_shapes_usable(self.checks)

    @cached_property
    def flakes(self) -> frozenset[tuple]:
        return frozenset(flaky_keys(self.checks))

    @cached_property
    def joined_reports(self) -> tuple:
        return tuple(ledger.checked_reports(self.credit_events))

    @property
    def witness_unavailable(self) -> bool:
        return self._unavailable_action is not None

    @property
    def _unavailable_action(self) -> Optional[str]:
        if self.raw_rows is None or self.incomplete:
            return _ACTIONS["evidence_unavailable"]
        if not self.checks_usable:
            return "Ask the workspace owner to inspect the recorded check metadata."
        if self.torn_tail:
            return "Retry `aegis status` after the ledger append completes."
        return None


def projection_checks_usable(rows: Sequence[Mapping]) -> bool:
    """Check shapes needed for run keys, ancestry and protected categories."""
    return _check_shapes_usable(row for row in rows if _is_check_event(row))


def _check_shapes_usable(checks: Iterable[Mapping]) -> bool:
    return all(all(value is None or isinstance(value, str) for value in (*_run_key(row), row.get("head")))
               and (not row.get("protected") or isinstance(row["protected"], (list, tuple)))
               for row in checks)


def check_qualification(root: Path | str, status: str, row: Mapping, *,
                        project_snapshot, approval_lookup) -> Optional[Dict[str, str]]:
    """Describe the next operation supported by an actual recorded-check receipt."""
    if status == "recorded" and _is_check(row):
        view = WitnessSnapshot.from_view(ledger.read(root))
        action = view._unavailable_action
        if action is not None:
            return _qualification("evidence_unavailable", row=row, action=action)
        if not any(_is_check(item) and item["id"] == row["id"]
                   and item["tree"] == row["tree"] for item in view.checks):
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


def _exact_links(events: Sequence[Mapping], tree: str) -> dict[tuple[str, str], Mapping]:
    """Use the projection's first valid report for each check/rule, with explicit tree equality."""
    relevant = [item for item in events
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
    if view.raw_rows is None:
        return view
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


def _qualify_receipt(root: Path | str, check: Mapping, view: WitnessSnapshot, *, unlinked: str,
                     approval_lookup, project_snapshot=None, projection: Any = None, landed=None) -> Dict[str, str]:
    if view.raw_rows is None:
        return _qualification("evidence_unavailable", row=check)
    voided = {row["check"] for row in view.credit_events
              if row["event"] == "void" and _hex(row.get("check"), 16)}
    if check["id"] in voided:
        return _qualification("voided", row=check)
    flakes = view.flakes
    code, incomplete = _receipt_code(check)
    if _run_key(check) in flakes:
        code, incomplete = "flaky", False
    links = _exact_links(view.credit_events, check["tree"])
    linked_ids = {check_id for check_id, _ in links}
    own = check["id"] in linked_ids
    empty = _empty_join(view.raw_rows, check)
    candidates = {check["id"]: check} if own else {}
    if not own and code == "report_same_session" and not empty and linked_ids:
        for row in reversed(view.checks):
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
    snapshot = WitnessSnapshot.from_view(view)
    action = snapshot._unavailable_action
    if action is not None or not projection.available:
        return _qualification("evidence_unavailable", action=action)
    if not any(_is_check(row) for row in snapshot.checks):
        return None
    binding = tree_of(root)
    if binding.status != "ok" or binding.tree is None:
        return _qualification("tree_unavailable")
    check = _current_check(snapshot.checks, binding.tree, passing_check)
    if check is None:
        return _qualification("wrong_tree", tree=binding.tree)
    return _qualify_receipt(root, check, snapshot, unlinked="report_unknown",
                            projection=projection, landed=landed, approval_lookup=approval_lookup)


def qualification_line(qualification: Mapping[str, str]) -> str:
    """Render the same fixed code and action as the JSON view."""
    check = qualification.get("check")
    identity = f" Check {check}." if _hex(check, 16) else ""
    return f"Rule witness [{qualification['code']}].{identity} {qualification['next_action']}"
