# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Checked OWN launches with planted login folders and a real linked worktree."""
from dataclasses import FrozenInstanceError, replace
from functools import partial
import json
import os
from pathlib import Path
import sys
import threading
from types import SimpleNamespace

import pytest

from aegis_core import gitsafe, team_host_registry as registry, team_lock_driver as driver
from aegis_core import team_run_child as child, team_write_lock as lock, team_writer_rules as rules
from tests.conftest import symlink_or_skip
from tests.unit.core.test_team_run_child import case
from tests.unit.core.test_team_write_lock import simulated_ring
from tests.unit.core.test_team_writer_rules import linked

ADVICE = {
    "keyring_unknown": "Check support for a private Linux session keyring.",
    "unsupported_platform": "Use a Linux computer with pidfd support.",
    "request_invalid": "Check the task, options and launch policy.",
    "rules_invalid": "Check writer rules and proof inputs.",
    "wrapped_pending": "Wait for wrapped login support.",
    "lock_program_missing": "Install the required lock programs.",
    "session_unknown": "Check the session binding.",
    "arguments_invalid": "Supply one consistent settings object and remove old switches.",
    "git_unknown": "Check the main Git folder.",
    "probe_failed": "Check the sandbox address controls.",
    "event_invalid": "Discard the turn and check the first event.",
    "start_failed": "Check the selected program and launch inputs.",
    "turn_failed": "Discard the turn and check child completion."
}
FACTS = dict(event="init", nullable=None, sandbox=dict(active=True, count=1), tools=["a", "b"])
ROW = rules.WriterRow("willow", rules.OWN, "2", ("local",),
                      ("--settings", '{"failIfUnavailable":true}', "--path=$temp"),
                      first_event=json.dumps(FACTS), old_switches=("--old",), leaves=("known",))
PROBED = replace(ROW, probe=("--flag", "--flag", "--"), addresses=("allowed.example", "second.example"))
OBSERVED = dict(FACTS, native="session-1", extra="EXTRA")


def line(obj):
    return json.dumps(obj, ensure_ascii=False).encode() + b"\r\n"


def denied(reason, request, *, started=False, added=None, code=None, **changes):
    with pytest.raises(lock.LockRefusal) as caught:
        driver.checked_start(**{**request, **changes})
    error = caught.value
    assert type(error) is driver.StartRefusal and str(error) == reason
    assert error.as_dict() == dict(reason=reason, status="refused", code=1, place=None,
                                   started=started, next_action=ADVICE[reason])
    assert error.started is started and error.added == added and error.returncode == code
    assert error.place is None and error.code == 1 and error.next_action == ADVICE[reason]
    assert "EXTRA" not in repr(error) and error.__cause__ is error.__context__ is None


def test_unsupported(monkeypatch):
    monkeypatch.setattr(lock, "descriptor_supported", lambda: False)
    denied("unsupported_platform", dict.fromkeys("row program worktree temp own_home login mode base task start policy".split()))


@pytest.fixture
def lab(tmp_path, monkeypatch):
    if not lock.descriptor_supported():
        pytest.skip("needs Linux descriptors")
    linked(tmp_path / "main", tmp_path / "tree")
    for folder in ("private", "own", "person"):
        (tmp_path / folder).mkdir()
    monkeypatch.setattr(rules, "login_places", lambda: lock.login_places([tmp_path / "person"]))
    monkeypatch.setattr(rules, "default_state_root", lambda: str(tmp_path / "state"))
    monkeypatch.setattr(rules, "read_checked_file", lambda root, parts, limit: (b"0123456789abcdef" * 2, None))
    joins, calls, looks = [], [], []
    monkeypatch.setattr(lock, "ctypes", simulated_ring(joins))

    def common(worktree):
        looks.append(worktree)
        return gitsafe.common_dir(worktree)

    monkeypatch.setattr(driver, "gitsafe", SimpleNamespace(common_dir=common))
    state = SimpleNamespace(root=tmp_path / "main/.git", calls=calls, joins=joins, looks=looks,
                            output=line(OBSERVED), code=0, effect=None)

    def start(**kw):
        calls.append(kw)
        assert threading.current_thread() is joins[-1][0]
        if state.effect:
            return state.effect(**kw)
        if "--control" in kw["argv"]:
            target = kw["argv"][-1]
            answer = "denied" if target == "foreign.example" else "reached"
            return child.ChildResult(0, line(dict(target=target, result=answer)), b"")
        if kw["first_line"]:
            kw["first_line"](state.output.partition(b"\n")[0].removesuffix(b"\r"))
        state.result = child.ChildResult(state.code, state.output, b"EXTRA")
        return state.result

    state.request = dict(row=ROW, program=sys.executable, worktree=str(tmp_path / "tree"),
                         temp=str(tmp_path / "private"), own_home=str(tmp_path / "own"), login="local",
                         mode="new", base=(), task=b"EXTRA", start=start, session_field="native",
                         policy=child.ChildPolicy("turn", "host-cli", "fresh", True, ROW.kind,
                                                  timeout=30, max_bytes=1048576))
    state.probe = ("foreign.example", lambda target: ("--control", target))
    state.go = lambda **kw: driver.checked_start(**{**state.request, **kw})
    state.bad = partial(denied, request=state.request)
    return state


def test_setup(lab):
    request = lab.request
    p = request["policy"]
    for options in (dict(task=b""), dict(task=True), dict(task="\ud800"), dict(task="-option"),
                    dict(task="\0"), dict(start=None), dict(base=[]), dict(base=("",)), dict(base=("a\0",))):
        lab.bad("request_invalid", **options)
    for change in (dict(kind="other"), dict(route="tool"), dict(purpose="no-host"), dict(write_locked=1),
                   dict(plan_state="unknown"), dict(timeout=float("nan")), dict(timeout=True),
                   dict(reap_timeout=True), dict(chunk_bytes=True), dict(max_bytes=True)):
        lab.bad("request_invalid", policy=replace(p, **change))
    for change in (dict(row=None), dict(login="other"), dict(mode="again"), dict(temp="relative"),
                   dict(program="/missing/EXTRA"), dict(reads=[]), dict(row=replace(ROW, first_event="{}")),
                   dict(row=replace(ROW, first_event="")), dict(row=replace(ROW, first_event='{"a":NaN}'))):
        lab.bad("rules_invalid", **change)
    lab.bad("wrapped_pending", row=replace(ROW, way=rules.AEGIS))
    lab.bad("lock_program_missing", row=replace(ROW, needs=("no-such-required-program-for-this-test",)))
    assert not lab.calls and not lab.looks and not lab.joins
    facts = rules.proof_facts(ROW, program=sys.executable, login="local", mode="new")
    answer = lab.go()
    assert not ROW.on and not facts.folder.exists() and answer.binding == facts.binding
    assert answer.result is lab.result and answer.session == "session-1" and answer.added == ()
    assert repr(answer) == "StartAnswer()" and len(lab.calls) == 1
    with pytest.raises(FrozenInstanceError):
        answer.session = "other"


def test_sessions(lab):
    for field in (None, "", True, "event"):
        lab.bad("session_unknown", session_field=field)
    for name in (None, "", True, "bad\n", "session-1", "x"*129):
        lab.bad("session_unknown", session=name, mode="resume")
    for base in (("session-12",), ("--id=x=session-1",), ("--id=session-1", "session-1")):
        lab.bad("session_unknown", session="session-1", base=base)
    assert not lab.calls
    for mode, base in (("resume", ("--id=session-1",)), ("new", ("--id", "session-1"))):
        answer = lab.go(session="session-1", mode=mode, base=base)
        assert answer.session == "session-1" and answer.binding.mode == mode
    lab.output = line(dict(FACTS, other="new-id"))
    assert lab.go(session_field="other").session == "new-id"
    lab.bad("event_invalid", session_field="other", session="old", base=("old",), started=True, added=(), code=0)
    assert len(lab.calls) == 4


def test_arguments(lab):
    settings = ROW.arguments[:2]
    for words in (("--settings",), ("--settings=file",), ("--settings=[]",), ("--settings", '{"a":1,"a":2}'),
                  settings*2, ("--old",), ("--old=1",), ("--",)):
        lab.bad("arguments_invalid", base=words)
        lab.bad("arguments_invalid", row=replace(ROW, arguments=words))
        if words != ("--",):
            lab.bad("arguments_invalid", row=replace(PROBED, probe=words), probe=lab.probe)
        if words[0] != "--":
            lab.bad("arguments_invalid", row=PROBED, probe=("foreign.example", lambda target: words))
    for value in ('{"failIfUnavailable":1}', '{}', '{"failIfUnavailable":true,"more":1}'):
        lab.bad("arguments_invalid", base=("--settings="+value,))
    bare = replace(ROW, arguments=("--plain",))
    lab.bad("arguments_invalid", base=settings, row=bare)
    assert not lab.calls and not lab.looks
    for task in (b"bytes", "go --old"):
        lab.go(base=("--model=M", '--settings={ "failIfUnavailable": true }'), task=task)
        call = lab.calls[-1]
        suffix = () if type(task) is bytes else (task,)
        argv = (sys.executable, "--model=M", *settings, "--path="+lab.request["temp"], *suffix)
        assert call == dict(argv=argv, route="turn", cwd=Path(lab.request["worktree"]), policy=lab.request["policy"],
                            input_bytes=None if suffix else task, first_line=call["first_line"])
    lab.go(row=bare)
    assert lab.calls[-1]["argv"] == (sys.executable, "--plain")


def test_git(lab, monkeypatch, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "other").touch()
    def create(**kw):
        (lab.root / "a/b").mkdir(parents=True)
        (lab.root / "a/b/file").touch()
        (lab.root / "known").touch()
        (lab.root / "transient").touch()
        (lab.root / "transient").unlink()
        symlink_or_skip(outside, lab.root / "link", True)
        kw["first_line"](line(OBSERVED)[:-2])
        return child.ChildResult(0, line(OBSERVED), b"")
    lab.effect = create
    assert lab.go().added == ("a", "a/b", "a/b/file", "known", "link")
    assert (lab.root / "known").exists() and (lab.root / "link").is_symlink()
    lab.bad("git_unknown", policy=replace(lab.request["policy"], max_bytes=1))
    original = lock.MAX_ENTRIES
    monkeypatch.setattr(lock, "MAX_ENTRIES", 1)
    lab.bad("git_unknown")
    monkeypatch.setattr(lock, "MAX_ENTRIES", original)
    def failed(fd):
        raise OSError("EXTRA")
    monkeypatch.setattr(driver, "os", SimpleNamespace(**{**vars(os), "scandir": failed}))
    lab.bad("git_unknown")
    monkeypatch.setattr(driver, "os", os)
    monkeypatch.setattr(driver, "gitsafe", SimpleNamespace(common_dir=lambda tree: None))
    lab.bad("git_unknown")
    assert len(lab.calls) == 1


def test_controls(lab):
    for probe in (None, ("foreign.example", None), ("second.example", str), ("Bad.example", str),
                  ("single", str), ("foreign.example", lambda target: ()), ("foreign.example", lambda target: [])):
        lab.bad("probe_failed", row=PROBED, probe=probe)
    assert not lab.calls
    answer = lab.go(row=PROBED, probe=lab.probe, mode="resume", session="session-1", base=("session-1",))
    assert answer.binding.mode == "resume" and answer.session == "session-1"
    assert len(lab.joins) == len(lab.calls) == len({j[0] for j in lab.joins}) == 3
    for call, target in zip(lab.calls, ("foreign.example", "allowed.example")):
        assert call["argv"] == (sys.executable, *PROBED.probe, "--control", target)
        assert call["first_line"] is call["input_bytes"] is None
    assert lab.calls[-1]["input_bytes"] == b"EXTRA"
    bare = replace(PROBED, first_event="", addresses=())
    lab.bad("session_unknown", row=bare, session_field=None, probe=lab.probe)
    assert lab.go(row=bare, probe=lab.probe, session_field=None, session="id", base=("id",)).session == "id"
    assert len(lab.calls) == 5 and lab.calls[-1]["first_line"] is None
    lab.go(row=bare, probe=lab.probe)
    assert len(lab.calls) == 7 and callable(lab.calls[-1]["first_line"])


def test_failed_controls(lab):
    good = line(dict(target="foreign.example", result="denied"))
    def control(**kw):
        (lab.root / name).touch()
        if isinstance(reply, Exception):
            raise reply
        return child.ChildResult(status, reply, b"")
    lab.effect = control
    for index, (status, reply) in enumerate(((2, good), (0, b"DNS error"), (0, b"{}"), (0, good+good),
                                            (0, line(dict(target="foreign.example", result="reached"))),
                                            (0, RuntimeError("EXTRA")), (0, child.TeamChildRefusal("child_timeout")),
                                            (0, good))):
        name = f"EXTRA{index}"
        lab.calls.clear()
        lab.looks.clear()
        lab.bad("probe_failed", row=PROBED, probe=lab.probe, added=(name,))
        assert len(lab.looks) == 2 and len(lab.calls) == (2 if reply == good and status == 0 else 1)


def test_denied_ring(lab, monkeypatch):
    monkeypatch.setattr(lock, "ctypes", simulated_ring(lab.joins, -1))
    for row in (PROBED, ROW):
        lab.bad("keyring_unknown", row=row, probe=lab.probe, added=())
    assert len(lab.looks) == 4 and len(lab.joins) == 2 and not lab.calls
    monkeypatch.setattr(lock, "ctypes", simulated_ring(lab.joins))
    assert lab.go().result.returncode == 0 and len(lab.calls) == 1


def test_bad_events(lab):
    invalid = [b"\xff", b"[]", b"NaN", b'{"a":1e999}', b'{"a":NaN}', b'{"a":'+b"["*20+b"]"*20+b"}",
               line(OBSERVED)[:-2]+b"{}", line(OBSERVED)[:-3]+b',"native":"again"}']
    invalid.extend(line({k: v for k, v in OBSERVED.items() if k != key}) for key in ("nullable", "native", "sandbox"))
    invalid.extend(line(dict(OBSERVED, sandbox=s)) for s in (
        dict(active=1, count=1), dict(active=True, count=1.0), dict(active=True, count=1, extra=2), {}))
    invalid.extend(line(dict(OBSERVED, tools=t)) for t in (["a"], ["a", "b", "c"], ["b", "a"]))
    invalid.extend(line(dict(OBSERVED, native=v)) for v in (1, "invalid\n", ""))
    for first in [*invalid, b'{"event":"tool"}', b"banner", b"", b"bad"]:
        lab.output = first.removesuffix(b"\r\n")+b"\n"+line(OBSERVED)
        lab.bad("event_invalid", started=True, code=0, added=())
    assert len(lab.calls) == len(invalid)+4
    for value in ("\u2028", "\u2029", "\u0085", "\f"):
        lab.output = line(dict(OBSERVED, extra=value))+b"bad\n"
        assert lab.go().result.stdout == lab.output


def test_contract(lab):
    raw = line(OBSERVED)
    def starter(first_line, **kw):
        for arg in args:
            first_line(arg)
        if isinstance(result, Exception):
            raise result
        return result
    lab.effect = starter
    result = child.ChildResult(4, raw, b"")
    for args in ([], [raw[:-2]]*2, [b"bad", raw[:-2]], [line(dict(OBSERVED, extra=1))[:-2]], [None]):
        lab.bad("event_invalid", started=True, added=(), code=4)
    args = [raw[:-2]]
    result = child.ChildResult(0, raw[:-2], b"")
    lab.bad("event_invalid", started=True, added=(), code=0)
    args = []
    for result, code in ((None, None), (child.ChildResult(True, raw, b""), None),
                         (child.ChildResult(2, "", b""), 2), (child.ChildResult(3, raw, None), 3),
                         (child.ChildResult(0, raw, b"x"*1048576), 0), (RuntimeError("EXTRA"), None)):
        lab.bad("turn_failed", started=True, added=(), code=code)
    for reason in ("child_limit", "child_timeout", "child_io"):
        result = child.TeamChildRefusal(reason)
        result.returncode = -9
        lab.bad("turn_failed", started=True, added=(), code=-9)
    for reason in ("start_failed", "child_environment", "invalid_start"):
        result = child.TeamChildRefusal(reason)
        lab.bad("start_failed", added=())
    assert len(lab.calls) == 18
    lab.effect = None
    lab.code = 7
    assert lab.go().result.returncode == 7


def test_final_observation(lab, monkeypatch):
    def changed(tree):
        lab.looks.append(tree)
        if len(lab.looks) == 2:
            raise OSError("EXTRA")
        return lab.root
    monkeypatch.setattr(driver, "gitsafe", SimpleNamespace(common_dir=changed))
    for reason, output in (("git_unknown", line(OBSERVED)), ("event_invalid", b"bad\n")):
        lab.looks.clear()
        lab.output = output
        lab.bad(reason, started=True, code=0)
        assert len(lab.looks) == 2
    assert len(lab.calls) == 2


def test_exchange(lab, tmp_path):
    def swap(**kw):
        lab.root.rename(tmp_path / "moved")
        lab.root.mkdir()
        kw["first_line"](line(OBSERVED)[:-2])
        return child.ChildResult(0, line(OBSERVED), b"")
    lab.effect = swap
    lab.bad("git_unknown", started=True, code=0)
    assert len(lab.calls) == 1 and len(lab.looks) == 2


def test_real_capture(lab, case, monkeypatch):
    lab.request.update(row=replace(ROW, kind=registry.CODEX, arguments=("plain",)),
                       policy=replace(lab.request["policy"], kind=registry.CODEX),
                       start=partial(child.start_child, case.run, source=case.source, path=os.environ["PATH"]))
    for mode in ("new", "resume"):
        code = ("import time; open("+repr(str(lab.root / mode))+",'x').close(); "
                f"print('EXTRA'); print({line(OBSERVED)!r},flush=True); time.sleep(8)")
        lab.bad("event_invalid", mode=mode, session="session-1", base=("-I", "-c", code, "session-1"),
                started=True, added=(mode,), code=-9)
        assert (lab.root / mode).exists()
    lab.bad("start_failed", added=(), start=partial(child.start_child, case.run, source={"BAD=": ""}))
    lab.bad("turn_failed", started=True, added=(), code=-9, base=("-c", "import time; time.sleep(5)"),
            policy=replace(lab.request["policy"], timeout=0.5))
    lab.bad("turn_failed", started=True, added=(), code=-9,
            base=("-c", "import time,os; os.write(2,b'x'*1100000); time.sleep(5)"))
    def broken(fd, size):
        raise OSError("EXTRA")
    monkeypatch.setattr(child, "os", SimpleNamespace(**{**vars(os), "read": broken}))
    lab.bad("turn_failed", started=True, added=(), code=-9,
            base=("-c", "import time; print(1, flush=True); time.sleep(5)"))
    assert len(lab.looks) == 12 and len(lab.joins) == 6


def test_separate_settings_in_probe(lab):
    prefix = ("--settings", '{"failIfUnavailable":true}', "--")
    lab.go(row=replace(PROBED, probe=prefix), probe=lab.probe)
    assert lab.calls[0]["argv"][1:4] == prefix
    lab.bad("arguments_invalid", row=replace(PROBED, probe=prefix+("--extra",)), probe=lab.probe)
    assert len(lab.calls) == 3


def test_replaced_parent(lab, tmp_path, monkeypatch):
    from aegis_core import storage_confined
    outer = lab.root / "outer"
    (outer / "nested").mkdir(parents=True)
    def exchange(*args, components, **kw):
        if components == ("outer", "nested"):
            outer.rename(tmp_path / "saved")
            outer.mkdir()
            (tmp_path / "saved/nested").rename(outer / "nested")
        return storage_confined.open_directory(*args, components=components, **kw)
    monkeypatch.setattr(driver, "storage_confined", SimpleNamespace(open_directory=exchange))
    lab.bad("git_unknown")
    assert not lab.calls


@pytest.mark.parametrize("mode", ["new", "resume"])
@pytest.mark.parametrize("delivery", ["stdin", "last"])
def test_turn_matrix(lab, monkeypatch, mode, delivery):
    task = b"EXTRA" if delivery == "stdin" else "EXTRA"
    reserved = dict(session="session-1", base=("--id=session-1",))
    for row in (ROW, PROBED):
        request = dict(mode=mode, task=task, row=row, probe=lab.probe, **reserved)
        count = 3 if row.probe else 1
        lab.bad("arguments_invalid", **{**request, "base": ("session-1", "--old")})
        assert not lab.calls
        monkeypatch.setattr(lock, "ctypes", simulated_ring(lab.joins, -1))
        lab.bad("keyring_unknown", added=(), **request)
        assert not lab.calls
        monkeypatch.setattr(lock, "ctypes", simulated_ring(lab.joins))
        lab.effect = None
        lab.output = line(OBSERVED)
        answer = lab.go(**request)
        assert answer.binding.mode == mode and answer.session == "session-1"
        assert len(lab.calls) == count
        writer = lab.calls[-1]
        assert writer["input_bytes"] == (task if delivery == "stdin" else None)
        assert (writer["argv"][-1] == "EXTRA") == (delivery == "last")
        lab.calls.clear()
        lab.output = b"EXTRA\n"+line(OBSERVED)
        lab.bad("event_invalid", started=True, code=0, added=(), **request)
        assert len(lab.calls) == count
        lab.calls.clear()

        def failed(argv, first_line, **kwargs):
            if first_line is None:
                target = argv[-1]
                result = "denied" if target == "foreign.example" else "reached"
                return child.ChildResult(0, line(dict(result=result, target=target)), b"")
            first_line(b"EXTRA")
            error = child.TeamChildRefusal(reason)
            error.returncode = -9
            raise error
        lab.effect = failed
        for reason, expected in (("child_io", "turn_failed"), ("invalid_start", "event_invalid")):
            lab.bad(expected, started=True, code=-9, added=(), **request)
            assert len(lab.calls) == count
            lab.calls.clear()
