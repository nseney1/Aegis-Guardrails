"""Render the guide's unclaim reference from metadata exercised by regressions."""

import ast
from contextlib import closing
from dataclasses import dataclass
from enum import Enum
from functools import partial, update_wrapper
from inspect import getattr_static, isgeneratorfunction
from os.path import relpath
from pathlib import Path
from types import FunctionType, MappingProxyType
from typing import Optional

import pytest

__all__ = [
    "BEGIN", "END", "ExpectedState", "ObservedState", "Phase", "RefusalObservation", "RefusalReference",
    "regression_cases", "render_unclaim_refusals", "unclaim_regression",
]

BEGIN = "<!-- BEGIN GENERATED UNCLAIM REFUSALS -->"
END = "<!-- END GENERATED UNCLAIM REFUSALS -->"
_PYTEST_PARAMETER_SET = type(pytest.param(None))


class Phase(Enum):
    LEASE_PREFLIGHT = (None, "Lease preflight")
    INITIAL_RECEIPT = (None, "Receipt check before intent publication")
    BEFORE_PUBLICATION = ("before-publication", "Intent publication fails before writing")
    AFTER_PUBLICATION = ("after-publication", "Intent publication writes before failing")
    BEFORE_RELEASE = ("before-release", "Interrupted before lease removal")
    AFTER_RELEASE = ("after-release", "Interrupted after lease removal")
    AFTER_RECEIPT = ("after-receipt", "Interrupted after recording the receipt")
    RETRY_LEASE = (None, "Lease check sees a foreign covering lease or unreadable ref")
    RETRY_RECEIPT = (None, "Private receipt is unreadable or inconsistent")
    CLEANUP_UNLINK = ("unlink", "Receipt unlink fails after final queue publication")
    CLEANUP_FSYNC = ("fsync", "Receipt directory sync fails after final queue publication")
    CONCURRENT_LOSER = (None, "Losing call checks the revision after the winner commits")


_PRESERVATION = {
    "queue": "Queue bytes are unchanged.",
    "refs": "Lease refs are unchanged.",
    "receipts": "Receipt entries are unchanged.",
}


@dataclass(frozen=True)
class ObservedState:
    item: str
    intent: bool
    lease: bool
    queue: bytes
    refs: tuple
    receipts: tuple
    winners: Optional[int] = None
    events: Optional[int] = None


@dataclass(frozen=True)
class ExpectedState:
    item: str
    intent: bool
    lease: Optional[bool] = None
    receipt: Optional[bool] = None
    unchanged: tuple = ()
    winners: Optional[int] = None
    events: Optional[int] = None

    def __post_init__(self):
        if type(self.item) is not str or self.item not in ("claimed", "queued"):
            raise ValueError("invalid unclaim state item")
        if type(self.intent) is not bool:
            raise ValueError("invalid unclaim state intent")
        for field, value in (("lease", self.lease), ("receipt", self.receipt)):
            if value is not None and type(value) is not bool:
                raise ValueError(f"invalid unclaim state {field}")
        if type(self.unchanged) is not tuple or any(
            type(field) is not str or field not in _PRESERVATION for field in self.unchanged
        ):
            raise ValueError("invalid unclaim state unchanged")
        for field, value in (("winners", self.winners), ("events", self.events)):
            if value is not None and (type(value) is not int or value < 0):
                raise ValueError(f"invalid unclaim state {field}")

    def check(self, observed, before=None):
        assert self.item == observed.item, f"item: expected {self.item}, observed {observed.item}"
        assert self.intent is observed.intent, f"intent: expected {self.intent}, observed {observed.intent}"
        fields = (
            ("lease", self.lease, observed.lease),
            ("winners", self.winners, observed.winners),
            ("events", self.events, observed.events),
        )
        for field, expected, actual in fields:
            if expected is not None:
                assert actual == expected, f"{field}: expected {expected}, observed {actual}"
        if self.receipt is not None:
            assert bool(observed.receipts) is self.receipt, "receipt presence differs"
        if self.unchanged:
            assert before is not None, "preservation requires an entry snapshot"
            preserved = {
                "queue": observed.queue == before.queue,
                "refs": observed.refs == before.refs,
                "receipts": observed.receipts == before.receipts,
            }
            for field in self.unchanged:
                assert preserved[field], f"{field} changed"

    def describe(self):
        parts = [{"claimed": "Item is claimed.", "queued": "Item is queued."}[self.item],
                 "Saved intent is present." if self.intent else "No saved intent."]
        if self.lease is not None:
            parts.append("The claim lane's lease ref is present." if self.lease else "The claim lane's lease ref is gone.")
        if self.receipt is not None:
            parts.append("A receipt is present." if self.receipt else "No receipt is present.")
        parts.extend(_PRESERVATION[field] for field in self.unchanged)
        if self.winners is not None:
            parts.append(f"Successful calls: {self.winners}.")
        if self.events is not None:
            parts.append(f"Shared `unclaim` events: {self.events}.")
        return " ".join(parts)


@dataclass(frozen=True)
class RefusalObservation:
    result: dict
    step: Phase
    before: ObservedState
    after: ObservedState


@dataclass(frozen=True)
class RefusalReference:
    entry: ExpectedState
    phase: Phase
    reason: str
    next_action: str
    state_after: ExpectedState
    cause: Optional[str] = None
    action_prefix: bool = False

    def check_observed(self, result, step, before, after, record_property):
        assert step is self.phase, f"expected {self.phase.name}, reached {step.name}"
        self.entry.check(before)
        self.state_after.check(after, before)
        self.check_response(result)
        record_property("unclaim_reference_case", step.name)

    def check_response(self, result):
        assert result["refused"] and result["exit_code"] == 1, result
        assert result["reason"] == self.reason, result
        response = result
        if self.cause is not None:
            assert [blocker["reason"] for blocker in result["blockers"]] == [self.reason, self.cause], result
            response = result["blockers"][1]
        if self.action_prefix:
            assert response["next_action"].startswith(self.next_action), response
        else:
            assert response["next_action"] == self.next_action, response


def _run_refusal_regression(body, cases, parameter, /, **fixtures):
    key = None if parameter is None else fixtures[parameter]
    reference = cases[key]
    checked = False
    with closing(body(**fixtures)) as observations:
        for observation in observations:
            assert type(observation) is RefusalObservation, "expected an unclaim refusal observation"
            reference.check_observed(observation.result, observation.step, observation.before, observation.after,
                                     fixtures["record_property"])
            checked = True
    assert checked, "unclaim regression did not observe a refusal"


def unclaim_regression(cases, parameter=None):
    """Bind observations from the test body to the records used by the guide."""
    records = MappingProxyType(dict(cases))
    if not records:
        raise ValueError("missing unclaim refusal metadata")
    if parameter is None and tuple(records) != (None,):
        raise ValueError("a singleton unclaim regression requires one unnamed case")
    for key, record in records.items():
        phase_key, _ = record.phase.value
        if phase_key is not None and key != phase_key:
            raise ValueError(f"orphan unclaim refusal case: {key}")

    def bind(body):
        if not isgeneratorfunction(body):
            raise ValueError(f"unclaim regression must yield observations: {body.__name__}")
        # The partial's read-only positional arguments are both the attachment
        # read by the renderer and the inputs to the pytest runner.
        runner = update_wrapper(partial(_run_refusal_regression, body, records, parameter), body, updated=())
        if parameter is not None:
            runner = pytest.mark.parametrize(parameter, tuple(records))(runner)
        return runner

    return bind


def regression_cases(regression):
    if type(regression) is FunctionType:
        raise ValueError(f"missing unclaim refusal metadata for {regression.__name__}")
    if type(regression) is not partial or regression.func is not _run_refusal_regression:
        raise ValueError("expected a bound unclaim regression function")
    return regression.args[1]


def _definitions(source):
    tree = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
    return {node.name: node.lineno for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")}


def _link(guide, source, definitions, name):
    if name not in definitions:
        raise ValueError(f"missing regression definition: {name}")
    path = Path(relpath(source, guide.parent)).as_posix()
    return f"[`{name}`]({path}#L{definitions[name]})"


def _require_pytest_mark_enabled(mark, label, prefix=""):
    if not isinstance(mark, (pytest.Mark, pytest.MarkDecorator)):
        raise ValueError(f"{label} declares an invalid pytest mark")
    if mark.name in ("skip", "skipif", "xfail"):
        raise ValueError(f"{label} opts out of pytest via {prefix}{mark.name}")


def _require_pytest_enabled(target, kind):
    label = f"unclaim {kind} {target.__name__}"
    if not getattr_static(target, "__test__", True):
        raise ValueError(f"{label} opts out of pytest via __test__")
    marks = getattr_static(target, "pytestmark", [])
    for mark in marks if isinstance(marks, list) else (marks,):
        _require_pytest_mark_enabled(mark, label)
        if mark.name != "parametrize":
            continue
        values = mark.args[1] if len(mark.args) > 1 else mark.kwargs.get("argvalues")
        # A lazy iterator may be exhausted by collection and cannot be inspected without consuming it.
        if type(values) not in (list, tuple):
            raise ValueError(f"{label} has pytest parameters outside a list or tuple")
        if not values:
            raise ValueError(f"{label} has an empty pytest parameter set")
        for value in values:
            if isinstance(value, _PYTEST_PARAMETER_SET):
                for param_mark in value.marks:
                    _require_pytest_mark_enabled(param_mark, label, prefix="parameter ")


def render_unclaim_refusals(guide, regression_module, regressions, cli_source, cli_name):
    """Render rows from the exact regressions bound in the collected module."""
    if type(regressions) is not tuple:
        raise ValueError("expected an ordered tuple of unclaim regressions")
    _require_pytest_enabled(regression_module, "module")
    source = Path(regression_module.__file__)
    definitions = _definitions(source)
    if not regressions:
        raise ValueError("missing unclaim refusal metadata")
    cli_link = _link(guide, cli_source, _definitions(cli_source), cli_name)
    linked_cases = []
    for regression in regressions:
        if type(regression) is FunctionType:
            _link(guide, source, definitions, regression.__name__)
        cases = regression_cases(regression)
        name = regression.__name__
        link = _link(guide, source, definitions, name)
        collected = getattr_static(regression_module, name, None)
        if collected is None:
            raise ValueError("missing collected unclaim regression binding")
        if regression is not collected:
            if tuple(cases.items()) != tuple(regression_cases(collected).items()):
                raise ValueError("unclaim regression case metadata differs from the collected binding")
            raise ValueError("unclaim regression is not the collected binding")
        _require_pytest_enabled(regression, "regression")
        linked_cases.append((link, cases))

    lines = [
        BEGIN,
        "**Recovering an unclaim**",
        "",
        "Read the top-level `reason` and `next_action` in the JSON response. When",
        "`blockers` includes a recovery command, resolve the reported cause and use",
        "the recorded caller, item, lane and revision. The command can include an",
        f"explicit `--workspace` for retrying from another directory. {cli_link}.",
        "",
        "| State at entry | Phase reached | Top-level `reason` | Cause in `blockers` | `next_action` | State after refusal | Regression |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for link, cases in linked_cases:
        for case in dict.fromkeys(cases.values()):
            cause = f"`{case.cause}`" if case.cause else "—"
            owner = "Cause" if case.cause else "Top level"
            comparison = "starts with" if case.action_prefix else "says"
            action = f"{owner} {comparison} `{case.next_action}`"
            entry, state_after = case.entry.describe(), case.state_after.describe()
            _, phase = case.phase.value
            lines.append(f"| {entry} | {phase} | `{case.reason}` | {cause} | {action} | {state_after} | {link} |")
    return "\n".join([*lines, END])
