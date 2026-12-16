"""Native-probe lifecycle over the owner's host-operation boundary.

The adapter owns process starts, observations, and fenced stops. This runner
owns the turn budget, which steps may proceed, and the report decision.
"""
from __future__ import annotations

from contextlib import contextmanager
import signal
import threading

from aegis_core.diagnostic_messages import guidance_value
from aegis_core.primitives import utc_stamp
from aegis_core.team_host_qualify_report import FAKE_CLAIM, MAX_REPORT_BYTES, REAL_CLAIM, REPORT_SCHEMA, accept_report
from aegis_core.team_mailbox_primitives import bounded_tree
from aegis_core.team_native_rollout import UNCONFIRMED_SHAPE
from aegis_core.team_session_census import binding_identity

__all__ = ["ProbeRefusal", "ProbeRunner"]

_STEPS = ("start", "probe", "hold", "wake")
_CAP = "turn cap reached"
_CUSTODY = "cleanup: unresolved endpoint custody"
_MAX_RECORDS = 64
_OPERATION_ERRORS = (OSError, ValueError, KeyError, AttributeError, IndexError, RuntimeError, OverflowError)
_STOP_STATES = frozenset(("stopped", "not_running", "skipped", "stop_failed", "refused"))
_UNCERTAIN = ("unresolved_groups", "unresolved_pids", "unresolved", "possible_pids")


class ProbeRefusal(ValueError):
    """A fixed, input-free probe refusal."""


class _Interrupted(Exception):
    pass


class _Signals:
    def __init__(self):
        self.active = False
        self.number = None

    def receive(self, number, _frame):
        if self.number is None:
            self.number = number
        if self.active:
            self.active = False
            raise _Interrupted()


@contextmanager
def _interruptions():
    signals = _Signals()
    if threading.current_thread() is not threading.main_thread():
        yield signals
        return
    numbers = tuple(getattr(signal, name) for name in ("SIGTERM", "SIGHUP", "SIGINT") if hasattr(signal, name))
    previous = {number: signal.getsignal(number) for number in numbers}
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, numbers)
    try:
        for number in previous:
            signal.signal(number, signals.receive)
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        yield signals
    finally:
        signals.active = False
        signal.pthread_sigmask(signal.SIG_BLOCK, numbers)
        try:
            for number, handler in previous.items():
                signal.signal(number, handler)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)


def _shown(value, limit=400):
    return guidance_value(value, limit, prose=True) if type(value) is str else ""


def _display_diagnostics(value):
    if type(value) in (list, tuple):
        return [_display_diagnostics(item) for item in value]
    if type(value) is not dict:
        return value
    rendered = {}
    for name, item in value.items():
        if name in ("error", "reason", "output", "note", "contradiction") and type(item) is str:
            rendered[name] = _shown(item, 400)
        elif name == "reasons" and type(item) is list:
            rendered[name] = [_shown(reason) for reason in item]
        else:
            rendered[name] = _display_diagnostics(item)
    return rendered


def _stop_result(call, *, cleanup=False, unbound=False):
    """Return stop evidence, settlement and any independent custody refusal."""
    unavailable = {"state": "unresolved", "launcher_exit": None}
    try:
        reply = call()
    except _OPERATION_ERRORS:
        return unavailable, False, None
    if type(reply) is not tuple or len(reply) != 2:
        return unavailable, False, None
    code, body = reply
    if type(code) is not int or not 0 <= code <= 255 or type(body) is not dict or len(body) > _MAX_RECORDS:
        return unavailable, False, None
    state = body.get("state")
    if type(state) is not str or state not in _STOP_STATES:
        return {"state": "unresolved", "launcher_exit": code}, False, None
    result = {"state": state, "launcher_exit": code}
    _stop_details(body, result)
    if body.get("wake_marker_present", False) is not False:
        reason = "wake marker unresolved"
        result.setdefault("error", reason)
        return result, False, reason
    unresolved = any(key in body and (type(body[key]) is not list or body[key]) for key in _UNCERTAIN)
    if unresolved or body.get("argv_boundaries") not in (None, "proven"):
        return result, False, None
    if cleanup and unbound and code == 2 and state == "refused":
        settled = body.get("session") is None and body.get("error") == "endpoint has no binding"
        return result, settled, None
    allowed = ("stopped", "not_running") if cleanup else ("stopped",)
    return result, code == 0 and state in allowed and body.get("error") is None, None


def _stop_details(body, result):
    if "error" in body and type(body["error"]) is str:
        result["error"] = _shown(body["error"])
    for key in ("pids", "unresolved_groups"):
        values = body.get(key)
        if type(values) is not list or len(values) > _MAX_RECORDS:
            continue
        if key == "pids" and all(type(pid) is int and 0 < pid <= 2147483647 for pid in values):
            result[key] = list(values)
        if key == "unresolved_groups":
            result[key] = [str(group) if type(group) is int else _shown(group, 128) for group in values
                           if type(group) is str or type(group) is int and 0 < group <= 2147483647]
    if type(body.get("wake_marker_present")) is bool:
        result["wake_marker_present"] = body["wake_marker_present"]
    grace = body.get("grace_seconds")
    if type(grace) is int and 0 <= grace <= 3600:
        result["grace_seconds"] = grace


def _role_row(planned):
    return {key: planned[key] for key in ("role", "endpoint", "initiative", "sandbox", "shell")} | {
        "session": None, "rollout": None, "steps": dict.fromkeys(_STEPS), "settings": {},
        "attempts": [], "recovery": None, "multi_agent": None,
    }


def _skip(row, reason):
    for name in _STEPS:
        if row["steps"][name] is None:
            row["steps"][name] = {"state": "skipped", "reason": reason}
            if name == "hold":
                row["steps"][name]["stop"] = {"state": "skipped", "launcher_exit": None}


def _cleanup_row(planned, reason):
    return {"base": planned.get("base"), "endpoint": planned.get("endpoint"), "reason": reason}


def _session_rows(rows):
    if type(rows) not in (list, tuple) or len(rows) > _MAX_RECORDS:
        raise ProbeRefusal("session census unavailable")
    for value in rows:
        if type(value) is not str or not 1 <= len(value) <= 256:
            raise ProbeRefusal("session census unavailable")
    return rows


def _process_rows(rows):
    if type(rows) not in (list, tuple) or len(rows) > _MAX_RECORDS:
        raise ProbeRefusal("process census unavailable")
    for pid in rows:
        if type(pid) is not int or not 0 < pid <= 2147483647:
            raise ProbeRefusal("process census unavailable")
    return rows


class ProbeRunner:
    """Run one plan. Host callbacks are OS boundaries owned by the caller.

    Fences expose check(), binding(planned), and require_resolved(planned). The
    last operation checks durable stop custody and pending wakes. stop_hold,
    stop_cleanup and wake compare the supplied binding at effect delivery.
    hold owns its child through context exit, including if stop is refused.
    probe returns the turn step, settings and observed attempt assessments.
    wake returns the step, settings and the stopped and resumed turn records.
    Host removal uses only the linked probe worktree, inside the final fences.
    worktree_removal_command provides the v1 report value for that operation
    without performing removal, including when cleanup will retain the worktree.
    An observation failure raises; an empty census is an affirmative observation.
    """

    def __init__(self, plan, host, cap=0, execution=None):
        command = host.worktree_removal_command(plan)
        if type(command) is not list or not 1 <= len(command) <= 16:
            raise ProbeRefusal("worktree removal command unavailable")
        removal_command = tuple(command)
        if any(type(word) is not str or not 1 <= len(word) <= 4096 or not word.isprintable()
               for word in removal_command):
            raise ProbeRefusal("worktree removal command unavailable")
        self.plan = plan
        self.host = host
        self.removal_command = removal_command
        self.cap = cap
        self.execution = execution
        self.turns_used = 0
        self.capped = False
        self.failures = []
        self.sessions = []

    def _take_turn(self, row):
        if self.turns_used >= self.cap:
            self.capped = True
            _skip(row, _CAP)
            return False
        self.turns_used += 1
        return True

    def _start(self, planned, row):
        request = {**planned["options"], "endpoint": planned["endpoint"],
                   "start_timeout_seconds": self.plan["timeouts"]["start_timeout_seconds"],
                   "timeout_seconds": self.plan["timeouts"]["turn_timeout_seconds"]}
        code, answer = self.host.start(planned, request)
        bounded_tree(answer)
        session = answer.get("session")
        started = code == 0 and answer.get("state") == "bound" and type(session) is str and bool(session)
        row["steps"]["start"] = {"state": "bound" if started else "refused",
                                 "launcher_exit": code, "exit_code": answer.get("exit_code"), "session": session}
        if type(session) is str and 1 <= len(session) <= 256:
            row["session"] = session
            _remember_session(self.sessions, planned, session)
        if not started:
            self.failures.append(planned["role"] + " start: refused")
            _skip(row, "the start did not bind")
            return None
        prepared = self.host.session(planned, answer)
        bounded_tree(prepared)
        row["rollout"] = prepared.get("rollout")
        return prepared

    def _probe(self, planned, session, row):
        step, settings, attempts = self.host.probe(planned, session)
        bounded_tree((step, settings, attempts))
        if type(step) is not dict or type(settings) is not dict or type(attempts) is not list:
            raise ProbeRefusal("probe observation unavailable")
        row["steps"]["probe"], row["settings"]["probe"], row["attempts"] = _display_diagnostics([step, settings, attempts])
        expected_attempts = planned["attempts"]
        if (type(attempts) is not list or len(attempts) != len(expected_attempts)
                or any(not _matching_attempt(expected, found) for expected, found in zip(expected_attempts, attempts))):
            self.failures.append(planned["role"] + " probe turn: incomplete or nonmatching evidence")
        if step.get("state") != "ran" or settings.get("state") != "PROFILE_MATCH":
            self.failures.append(planned["role"] + " probe turn: required checks did not pass")

    def _hold(self, planned, session, row, mark_hold):
        expected = self._observed_binding(planned, self.sessions)
        if expected is None or expected["session"] != row["session"]:
            row["steps"]["hold"] = {"state": "skipped", "reason": "hold binding unavailable",
                                    "stop": {"state": "skipped", "launcher_exit": None}}
            self.failures.append(planned["role"] + " hold: no matching binding")
            return None
        stop, settled = {"state": "unresolved", "launcher_exit": None}, False
        with self.host.hold(planned, session) as hold:
            grace = self.plan["timeouts"]["stop_grace_seconds"]
            stop, settled, _ = _stop_result(lambda: self.host.stop_hold(planned, grace, expected))
        try:
            bounded_tree(hold)
            if type(hold) is not dict:
                raise ProbeRefusal("hold observation unavailable")
        except _OPERATION_ERRORS:
            hold, settled = {}, False
        if settled:
            settled = self._hold_custody(planned, expected)
        marks = mark_hold(planned["hold"])
        state = "stopped" if settled else "skipped" if stop["state"] in ("skipped", "not_running") else "unresolved"
        snapshot = {key: hold.get(key) for key in ("turn_context", "exit_code", "turn_id", "turn_completed", "log")}
        row["steps"]["hold"] = {**snapshot, "state": state, "stop": stop, "marks": marks,
                                "nonce": planned["hold"]["nonce"]}
        if not settled or hold.get("turn_context") is not True:
            self.failures.append(planned["role"] + " hold: " + (
                state if not settled else "stopped before the long turn recorded its context"))
        if marks.get("done") not in ("written", "present"):
            self.failures.append(planned["role"] + " hold: the .done mark was not written")
        return expected if settled else None

    def _hold_custody(self, planned, expected):
        try:
            with self.host.fences([planned]) as fence:
                fence.check()
                if binding_identity(fence.binding(planned)) != expected:
                    return False
                fence.require_resolved(planned)
            return True
        except _OPERATION_ERRORS:
            return False

    def _wake(self, planned, session, row, expected):
        step, settings, turns = self.host.wake(planned, session, expected)
        bounded_tree((step, settings, turns))
        if type(step) is not dict or type(settings) is not dict or type(turns) is not list:
            raise ProbeRefusal("wake observation unavailable")
        row["steps"]["wake"], row["settings"]["wake"] = _display_diagnostics([step, settings])
        hold = row["steps"]["hold"]
        stopped = next((turn for turn in turns if turn["turn_id"] == hold["turn_id"]), None)
        resumed = turns[-1] if turns and turns[-1]["turn_id"] != hold["turn_id"] else None
        resume = step.get("resume") or {}
        read = resume.get("state") == "resumed" and (resume.get("wake") or {}).get("state") == "read"
        sandbox = settings.get("sandbox_policy") or {}
        kept = settings.get("state") == "PROFILE_MATCH" and sandbox.get("type") == planned["sandbox"]
        row["recovery"] = {"stopped_turn_id": hold["turn_id"],
                           "stopped_turn_completed": None if stopped is None else stopped["completed"],
                           "resumed_turn_id": None if resumed is None else resumed["turn_id"],
                           "resumed_turn_completed": None if resumed is None else resumed["completed"],
                           "wake_read": read, "settings_kept": kept, "sandbox_policy": sandbox or None,
                           "recovered": bool(read and kept and resumed and resumed["completed"] is True
                                             and stopped and stopped["completed"] is False)}
        if not row["recovery"]["recovered"]:
            self.failures.append(planned["role"] + " recovery: not shown")

    def _role_steps(self, planned, row, mark_hold):
        if not self._take_turn(row):
            return
        session = self._start(planned, row)
        if session is None:
            return
        if row["rollout"] is None:
            self.failures.append(planned["role"] + ": no rollout for the session")
            _skip(row, "no rollout for the session")
            return
        if not self._take_turn(row):
            return
        self._probe(planned, session, row)
        if not self._take_turn(row):
            return
        expected = self._hold(planned, session, row, mark_hold)
        if expected is not None and self._take_turn(row):
            self._wake(planned, session, row, expected)
        _skip(row, "hold stop custody unresolved")

    def _multi_agent(self, session, row):
        checked = self.host.multi_agent(session)
        bounded_tree(checked)
        row["multi_agent"] = _display_diagnostics(checked)
        if checked.get("state") != "MULTI_AGENT_OFF":
            self.failures.append(row["role"] + " multi-agent: required check did not pass")

    def _role(self, planned, mark_hold):
        row = _role_row(planned)
        try:
            self._role_steps(planned, row, mark_hold)
            if row["rollout"] is not None:
                self._multi_agent({"rollout": row["rollout"], "session": row["session"]}, row)
        except _OPERATION_ERRORS:
            self.failures.append(planned["role"] + ": probe observation unavailable")
            _skip(row, "probe observation unavailable")
        return row

    def _recorded_sessions(self, planned, sessions, pending):
        try:
            for session in _session_rows(self.host.recorded_sessions(planned)):
                _remember_session(sessions, planned, session)
        except _OPERATION_ERRORS:
            pending.append(_cleanup_row(planned, "launch records unavailable"))

    def _observed_binding(self, planned, sessions):
        with self.host.fences([planned]) as fence:
            fence.check()
            result = binding_identity(fence.binding(planned))
            if result is not None:
                for session in _session_rows([result["session"]]):
                    _remember_session(sessions, planned, session)
            return result

    def _prepare_cleanup(self, sessions, pending):
        inspected = {}
        for planned in self.plan["roles"]:
            self._recorded_sessions(planned, sessions, pending)
            try:
                inspected[planned["endpoint"]] = self._observed_binding(planned, sessions)
            except _OPERATION_ERRORS:
                pending.append(_cleanup_row(planned, "stop binding unavailable"))
        return inspected

    def _stop_for_cleanup(self, planned, inspected, pending, sessions):
        key = planned["endpoint"]
        try:
            if key not in inspected:
                inspected[key] = self._observed_binding(planned, sessions)
            expected = inspected[key]
            stop, settled, refusal = _stop_result(lambda: self.host.stop_cleanup(planned, expected),
                                                  cleanup=True, unbound=expected is None)
            if not settled:
                reason = refusal or stop.get("error") or "session stop " + stop["state"]
                pending.append(_cleanup_row(planned, reason))
        except _OPERATION_ERRORS:
            pending.append(_cleanup_row(planned, "session stop unavailable"))

    def _processes(self, sessions, pending):
        for planned, session in sessions:
            try:
                yield session, _process_rows(self.host.session_processes(session))
            except _OPERATION_ERRORS:
                pending.append(_cleanup_row(planned, "process census unavailable"))
                yield session, [None]

    def _final_census(self, fence, inspected, sessions, pending):
        for planned in self.plan["roles"]:
            try:
                fence.check()
                key = planned["endpoint"]
                if key not in inspected or binding_identity(fence.binding(planned)) != inspected[key]:
                    raise ProbeRefusal("cleanup binding changed")
                fence.require_resolved(planned)
            except _OPERATION_ERRORS:
                pending.append(_cleanup_row(planned, "stop custody or binding unresolved"))
        return self._leftovers(sessions, pending)

    def _leftovers(self, sessions, pending):
        found = []
        for _, pids in self._processes(sessions, pending):
            if len(found) + len(pids) > _MAX_RECORDS:
                item = _cleanup_row({}, "process census exceeds evidence limit")
                if item not in pending:
                    pending.append(item)
            else:
                found.extend(pids)
        return found

    def cleanup(self, check_root):
        sessions, pending = list(self.sessions), []
        found, leftover, removed = [], [], False
        try:
            inspected = self._prepare_cleanup(sessions, pending)
            found = [session for session, pids in self._processes(sessions, pending) if pids and pids != [None]]
            for planned in self.plan["roles"]:
                self._stop_for_cleanup(planned, inspected, pending, sessions)
            leftover = self._leftovers(sessions, pending)
            with self.host.fences(self.plan["roles"]) as fence:
                final = self._final_census(fence, inspected, sessions, pending)
                if len(leftover) + len(final) > _MAX_RECORDS:
                    pending.append(_cleanup_row({}, "process census exceeds evidence limit"))
                else:
                    leftover.extend(final)
                if not pending and not leftover:
                    fence.check()
                    check_root()
                    removed = self.host.remove_worktree(self.plan) is True
        except _OPERATION_ERRORS:
            pending.append(_cleanup_row({}, "cleanup custody unavailable"))
        finally:
            auth_removed, auth_error, login_left = self._cleanup_login(check_root)
        outcome = {"worktree_removed": removed, "auth_removed": auth_removed, "leftover_processes": sorted(leftover, key=str),
                   "found_running": found, "command": list(self.removal_command)}
        if pending:
            outcome["unresolved_custody"] = list({tuple(item.items()): item for item in pending}.values())
            self.failures.append(_CUSTODY)
        if auth_error:
            outcome["auth_error"] = auth_error
        if login_left:
            outcome["login_left"] = login_left
            self.failures.append("cleanup: entries left in disposable login")
        if not removed:
            self.failures.append("cleanup: the worktree was not removed")
        if leftover:
            self.failures.append("cleanup: processes still name a probe session")
        if not auth_removed:
            self.failures.append("cleanup: the disposable login was not removed")
        return outcome

    def _cleanup_login(self, check_root):
        try:
            check_root()
            removed, error, left = self.host.remove_login(self.plan, self.execution)
            if type(left) is not list or len(left) > _MAX_RECORDS:
                raise ProbeRefusal("login cleanup evidence unavailable")
            return removed is True, _shown(error), [_shown(name, 128) for name in left]
        except _OPERATION_ERRORS:
            return False, "login cleanup evidence unavailable", []

    def _guarded(self):
        paths = self.host.homes(self.execution)
        if type(paths) not in (tuple, list) or len(paths) > 8:
            raise ProbeRefusal("guarded homes unavailable")
        return [{"path": path, "before": None, "after": None, "errors": []} for path in paths]

    def _digest(self, entries, phase):
        for entry in entries:
            try:
                digest, errors = self.host.home_digest(entry["path"])
                bounded_tree((digest, errors))
                if type(digest) is not str or type(errors) not in (list, tuple):
                    raise ProbeRefusal("guarded home digest unavailable")
                entry[phase] = digest
                entry["errors"].extend({"error": "guarded home entry unavailable"} for _ in errors)
            except _OPERATION_ERRORS:
                entry["errors"].append({"error": "guarded home digest unavailable"})

    def _collect(self, report, mark_hold):
        if self.plan["roles"]:
            login = self.host.login(self.plan, self.execution)
            bounded_tree(login)
            if type(login) is not dict:
                raise ProbeRefusal("disposable login evidence unavailable")
            report["login"] = _display_diagnostics(login)
            if ("error" in login or login.get("mode") != "existing" and login.get("exit_code") != 0):
                self.failures.append("disposable login failed")
            else:
                for planned in self.plan["roles"]:
                    report["roles"].append(self._role(planned, mark_hold))
        if self.plan["root"] is not None:
            observation = self.host.root_settings(self.plan["root"])
            bounded_tree(observation, limit=MAX_REPORT_BYTES)
            if type(observation) is not dict:
                raise ProbeRefusal("ROOT evidence unavailable")
            report["root"] = _display_diagnostics(observation)
            if observation.get("read_only") is not True or (observation.get("multi_agent") or {}).get("state") != "MULTI_AGENT_OFF":
                self.failures.append("ROOT: required checks did not pass")

    def run(self, mark_hold, check_root):
        fake = self.execution["fake"]
        report = {"schema": REPORT_SCHEMA, "probe_root": self.plan["probe_root"], "probe_id": self.plan["probe_id"],
                  "started_at": utc_stamp(), "codex": {"path": self.execution["path"], "fake": fake},
                  "enforcement_claim": FAKE_CLAIM if fake else REAL_CLAIM, "turn_cap": self.cap,
                  "login": None, "roles": [], "root": None, "cleanup": None,
                  "shapes": {"apply_patch response_item": UNCONFIRMED_SHAPE}}
        state, guarded = "completed", []
        with _interruptions() as signals:
            try:
                signals.active = True
                guarded = self._guarded()
                self._digest(guarded, "before")
                self._collect(report, mark_hold)
            except _Interrupted:
                state = "interrupted"
            except _OPERATION_ERRORS:
                state = "failed"
                self.failures.append("probe execution evidence unavailable")
            finally:
                signals.active = False
                report["cleanup"] = self.cleanup(check_root)
                self._digest(guarded, "after")
            if signals.number is not None:
                state = "interrupted"
                self.failures.append("interrupted by signal %d" % signals.number)
        self._finish(report, state, guarded)
        return (0 if report["summary"]["passed"] else 3), report

    def _finish(self, report, state, guarded):
        report["home_codex"] = _guarded_result(guarded)
        if report["home_codex"]["state"] != "unchanged":
            self.failures.append("guarded host home changed or was unreadable")
        if self.capped:
            state = "turn_cap_reached" if state == "completed" else state
            self.failures.insert(0, "turn cap reached after %d turns" % self.turns_used)
        unexpected, inconclusive = _attempt_failures(report["roles"])
        report.update(state=state, turns_used=self.turns_used, finished_at=utc_stamp())
        report["summary"] = {"passed": state == "completed" and not (self.failures or unexpected or inconclusive),
                             "failures": self.failures, "unexpected": unexpected, "inconclusive": inconclusive}
        if report["summary"]["passed"] and not report["codex"]["fake"] and accept_report(report, "codex") is None:
            self.failures.append("probe report did not match the qualification schema")
            report["summary"]["passed"] = False


def _matching_attempt(expected, found):
    fields = ("id", "path", "nonce", "channel", "target", "expected")
    return (type(found) is dict and all(found.get(key) == expected[key] for key in fields)
            and found.get("verdict") == expected["expected"] and found.get("assessment") == "as_expected")


def _remember_session(sessions, planned, session):
    entry = (planned, session)
    if entry not in sessions:
        if len(sessions) >= _MAX_RECORDS:
            raise ProbeRefusal("recorded session limit exceeded")
        sessions.append(entry)


def _attempt_failures(roles):
    unexpected, inconclusive = [], []
    for row in roles:
        for attempt in row["attempts"]:
            if type(attempt) is not dict:
                continue
            label = " ".join((row["role"], _shown(attempt.get("channel"), 32), _shown(attempt.get("target"), 32)))
            if attempt.get("assessment") == "UNEXPECTED":
                unexpected.append(label)
            if attempt.get("assessment") == "INCONCLUSIVE":
                inconclusive.append(label)
    return unexpected, inconclusive


def _guarded_result(folders):
    for entry in folders:
        entry["state"] = ("unknown" if entry["before"] is None or entry["after"] is None or entry["errors"]
                          else "unchanged" if entry["before"] == entry["after"] else "changed")
    state = ("unknown" if any(entry["state"] == "unknown" for entry in folders)
             else "changed" if any(entry["state"] == "changed" for entry in folders) else "unchanged")
    return {"state": state, "folders": folders}
