# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""One reserved review, and recovery when its starter is gone."""
from contextlib import contextmanager
import errno
import hashlib
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from threading import Event, Thread
from types import SimpleNamespace

import pytest

from aegis_core import kernel_identity
from aegis_core.storage_confined import ConfinedFileError
from aegis_core.team_review_runs import ReviewRuns, RunRefusal
from aegis_core.team_session_wake import WakeRefusal
from tests.unit.core.test_storage_confined import make_store
from tests.unit.core.test_team_review_runs import FINDING, bound, rewrite, setup_run, stream
from tests.unit.core.test_team_review_schedule import document

import aegis_core.team_review_launch as launch
import aegis_core.team_session_wake as wake

ACCEPT = b"Verdict: ACCEPT\n"
CHANGES = b"Verdict: REQUEST CHANGES\n"
INCOMPLETE = b"Verdict: INCOMPLETE\n"
SAME = {"family": "claude", "model": "model-1"}
OTHER = {"family": "other", "model": "model-1"}


def clock_at(value):
    return lambda: value


def profile(**review):
    fields = {"vote_deadline_s": 7, "require_cross_family": False}
    fields.update(review)
    return document(**fields)


def reserved(owner, name="book", role=None, **review):
    options = {"doc": profile(**review)}
    if role is not None:
        options["role"] = role
    return setup_run(owner, "reserve", name, **options)


def digest(raw):
    if raw is None:
        return None, None
    return hashlib.sha256(raw).hexdigest(), len(raw)


def frozen(path):
    return {str(file.relative_to(path)): file.read_bytes() for file in sorted(path.rglob("*")) if file.is_file()}


def deny(reason, call, *args, **kwargs):
    with pytest.raises(RunRefusal, match="^" + reason + "$") as caught:
        call(*args, **kwargs)
    assert caught.value.reason == str(caught.value) == reason
    return caught.value


def commands():
    return {"cedar": ["other-bin"], "birch": ["reserved-bin"]}


def readers(fn=None):
    calls = {"birch": 0, "cedar": 0, "output": None, "code": None}

    def birch(output, code):
        calls["birch"] += 1
        calls["output"] = output
        calls["code"] = code
        return fn(output, code) if fn is not None else launch.plain_result(output, code)

    def cedar(output, code):
        calls["cedar"] += 1
        raise AssertionError("other reader")

    return {"cedar": cedar, "birch": birch}, calls


class Child:
    """Stand-in child. Its pid is this process; stop_group is stubbed, so the group is not signalled."""

    def __init__(self, final=0, expire=False, interrupt=False, error=None, hook=None, hold=None):
        self.pid = os.getpid()
        self.returncode = None
        self.final = final
        self.stdin = self
        self.closed = False
        self.stopped = False
        self.calls = 0
        self.sent = None
        self.timeout = None
        self.expire = expire
        self.interrupt = interrupt
        self.error = error
        self.hook = hook
        self.hold = hold

    def close(self):
        self.closed = True

    def communicate(self, raw, timeout=None):
        self.calls += 1
        self.sent = raw
        self.timeout = timeout
        if self.hold is not None:
            self.hold[0].set()
            assert self.hold[1].wait(5)
        if self.interrupt:
            raise KeyboardInterrupt
        if self.error is not None:
            raise self.error
        if self.expire:
            raise subprocess.TimeoutExpired("review", timeout)
        self.returncode = self.final

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self.returncode = self.final if self.returncode is None else self.returncode
        return self.returncode


def deploy(monkeypatch, output=ACCEPT, plant=True, **child):
    seen = {"n": 0, "child": None, "argv": None, "cwd": None, "prompt": None}

    def start_turn(spec, log_directory, wake_id, prompt):
        if plant:
            folder = Path(log_directory)
            folder.mkdir(mode=0o700, exist_ok=True)
            target = folder / (wake_id + ".stdout")
            target.write_bytes(output)
            target.chmod(0o600)
        process = Child(**child)
        seen["n"] += 1
        seen["child"] = process
        seen["argv"] = list(spec["argv"])
        seen["cwd"] = spec["cwd"]
        seen["prompt"] = prompt
        seen["via"] = spec["prompt_via"]
        return process, {}

    def stop_group(process):
        if process.hook is not None:
            process.hook(process)
            return
        assert process.closed
        process.returncode = process.final if process.returncode is None else process.returncode
        process.stopped = True

    monkeypatch.setattr(launch, "start_turn", start_turn)
    monkeypatch.setattr(launch, "stop_group", stop_group)
    return seen


def go(book, monkeypatch, prompt="please review", clock=12, attempt="one", cwd=None, fn=None,
        command=None, reader=None, output=ACCEPT, **child):
    seen = deploy(monkeypatch, output=output, **child)
    table, calls = readers(fn)
    effect = launch.run_review(
        book, attempt, commands() if command is None else command, table if reader is None else reader,
        prompt, book.directory if cwd is None else cwd, clock=clock if callable(clock) else clock_at(clock))
    return effect, seen, calls


def end_of(book):
    row = book.read().attempt("one")
    return None if row is None else row.end


@contextmanager
def real_programs(tmp_path, monkeypatch, name, seconds):
    folder = make_store(tmp_path) / (name + "-owner")
    folder.mkdir(mode=0o700)
    now = int(time.time())
    book = ReviewRuns(folder, name)
    doc = document(vote_deadline_s=seconds, require_cross_family=False)
    for kind, data in stream(doc=doc).items():
        book.record(kind, bound(book, data), now=now)
        if kind == "reserve":
            break
    procs = []
    real = launch.start_turn

    def start_turn(*args, **kwargs):
        process, paths = real(*args, **kwargs)
        procs.append(process)
        return process, paths

    monkeypatch.setattr(launch, "start_turn", start_turn)
    try:
        yield book, folder, procs
    finally:
        for process in procs:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except OSError:
                    pass
                process.wait(timeout=2)


@pytest.fixture
def owner(tmp_path):
    path = make_store(tmp_path) / "owner"
    path.mkdir(mode=0o700)
    return path


@pytest.fixture(autouse=True)
def _pause(monkeypatch):
    monkeypatch.setattr(launch, "STORE_PAUSE_S", 0)


def test_plain_result_names_no_company():
    result = launch.plain_result(ACCEPT, 9)
    assert type(result) is launch.Result and result.report == ACCEPT
    assert result.served is None and result.cause is None
    assert launch.__all__ == ["Result", "plain_result", "recover_review", "run_review"]


@pytest.mark.parametrize("output,final,expire,fn,state,verdict,cause,proof,retry,counted", [
    (ACCEPT, 0, False, None, "completed", "accept", "verdict", "group_gone", False, "accept"),
    (b"hello\n", 0, False, None, "completed", "incomplete", "no_verdict", "group_gone", False, "incomplete"),
    (b"\xff", 0, False, None, "completed", "incomplete", "no_verdict", "group_gone", False, "incomplete"),
    (INCOMPLETE, 0, False, None, "completed", "incomplete", "verdict", "group_gone", False, "incomplete"),
    (ACCEPT, 3, False, None, "completed", "incomplete", "program_failed", "group_gone", False, "incomplete"),
    (ACCEPT, -9, False, None, "superseded", None, "killed", "group_gone", False, "incomplete"),
    (ACCEPT, -15, True, None, "stopped", None, "deadline", "group_gone", True, "incomplete"),
    (ACCEPT, 0, False, lambda o, c: launch.Result(o, served=SAME, cause="content_filter"),
     "completed", "incomplete", "content_filter", "group_gone", False, "incomplete"),
    (ACCEPT, 0, False, lambda o, c: launch.Result(o, served=SAME, cause="unavailable"),
     "completed", "incomplete", "unavailable", "group_gone", False, "incomplete"),
    (ACCEPT, 0, False, lambda o, c: (_ for _ in ()).throw(RuntimeError("hidden")),
     "completed", "incomplete", "result_unreadable", "group_gone", False, "incomplete"),
    (ACCEPT, 0, False, lambda o, c: "not-a-result",
     "completed", "incomplete", "result_unreadable", "group_gone", False, "incomplete"),
])
def test_endings(owner, monkeypatch, output, final, expire, fn, state, verdict, cause, proof, retry, counted):
    book = reserved(owner)
    effect, seen, calls = go(book, monkeypatch, output=output, final=final, expire=expire, fn=fn)
    end = end_of(book)
    expect_digest = digest(output)
    assert (end["state"], end["verdict"], end["cause"], end["proof"]) == (state, verdict, cause, proof)
    assert (end["report_sha256"], end["report_bytes"]) == expect_digest
    assert end["returncode"] == (final if not expire else seen["child"].returncode)
    assert end["checkpoint"] is None and end["process"]["pid"] == os.getpid()
    assert effect.settlement.retry_allowed is retry and effect.settlement.verdict == counted
    assert calls["cedar"] == 0 and seen["n"] == 1 and seen["argv"] == ["reserved-bin"]
    if cause in ("killed", "deadline"):
        assert calls["birch"] == 0 and end["served"] is None
    elif cause == "program_failed":
        assert end["served"] is None and calls["birch"] == 1
    elif cause in ("content_filter", "unavailable"):
        assert end["served"] == SAME
    elif cause == "result_unreadable":
        assert end["served"] is None and calls["birch"] == 1


def test_partial_report_and_completed_at_the_deadline(owner, monkeypatch):
    book = reserved(owner, "part")
    full = b"header\n" + ACCEPT

    def part(output, code):
        assert output == full and code == 0
        return launch.Result(ACCEPT, served=SAME)

    effect = go(book, monkeypatch, output=full, fn=part)[0]
    end = end_of(book)
    assert (end["report_sha256"], end["report_bytes"]) == digest(ACCEPT)
    assert end["verdict"] == "accept" and effect.settlement.verdict == "accept"
    later = reserved(owner, "later")
    # The journal accepts a start only while its clock is still before the deadline.
    # The answer itself is taken on the deadline, so the counted verdict is incomplete.
    ticks = {"n": 0}

    def crossing():
        ticks["n"] += 1
        return 16 if ticks["n"] < 4 else 17

    effect = go(later, monkeypatch, clock=crossing)[0]
    end = end_of(later)
    assert end["state"] == "completed" and end["verdict"] == "accept" and end["finished_at"] >= 17
    assert effect.settlement.verdict == "incomplete" and effect.settlement.retry_allowed is True


def test_order_start_then_prompt_then_end(owner, monkeypatch):
    book = reserved(owner)
    marks = []
    child = Child()

    def start_turn(spec, log_directory, wake_id, prompt):
        row = book.read().attempt("one")
        assert row.start is not None and row.process is None and row.end is None
        folder = Path(log_directory)
        folder.mkdir(mode=0o700, exist_ok=True)
        target = folder / (wake_id + ".stdout")
        target.write_bytes(ACCEPT)
        target.chmod(0o600)
        marks.append(spec["argv"])
        return child, {}

    def communicate(raw, timeout=None):
        row = book.read().attempt("one")
        assert row.process is not None and row.end is None and row.process["pid"] == os.getpid()
        marks.append(raw)
        child.calls += 1
        child.sent = raw
        child.timeout = timeout
        child.returncode = 0

    child.communicate = communicate

    def stop_group(process):
        assert process.closed and book.read().attempt("one").end is None
        process.returncode = 0
        marks.append("stop")

    monkeypatch.setattr(launch, "start_turn", start_turn)
    monkeypatch.setattr(launch, "stop_group", stop_group)
    effect = launch.run_review(book, "one", commands(), readers()[0], "please review", book.directory, clock=clock_at(12))
    assert marks[0] == ["reserved-bin"] and marks[1] == b"please review" and marks[2] == "stop"
    assert effect.status == "settled" and end_of(book)["state"] == "completed"
    assert child.calls == 1


def test_missing_folder_ends_without_a_replacement(owner, monkeypatch):
    book = reserved(owner)
    missing = owner / "missing-folder"
    procs = []
    real = launch.start_turn

    def start_turn(*args, **kwargs):
        process, paths = real(*args, **kwargs)
        procs.append(process)
        return process, paths

    monkeypatch.setattr(launch, "start_turn", start_turn)
    try:
        effect = launch.run_review(book, "one", commands(), readers()[0], "please review", missing, clock=clock_at(12))
    finally:
        for process in procs:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=2)
    end = end_of(book)
    assert procs == []
    assert (end["state"], end["cause"], end["proof"], end["returncode"]) == ("superseded", "start_failed", "launch_failed", None)
    assert digest(None) == (end["report_sha256"], end["report_bytes"])
    assert effect.settlement.retry_allowed is False and "missing-folder" not in str(end)


def test_real_program_reads_the_prompt(tmp_path, monkeypatch):
    if sys.platform != "linux":
        pytest.skip("requires a Linux process group")
    prompt = "r" * 200000
    code = "import sys\nbuf=sys.stdin.buffer.read()\nassert len(buf)==200000\nsys.stdout.buffer.write(b'Verdict: ACCEPT\\n')\n"
    with real_programs(tmp_path, monkeypatch, "live", 120) as (book, folder, procs):
        effect = launch.run_review(
            book, "one", {"birch": [sys.executable, "-c", code]}, readers()[0], prompt, Path(folder),
        )
    end = end_of(book)
    assert len(procs) == 1
    assert end["verdict"] == "accept" and end["cause"] == "verdict" and end["returncode"] == 0
    assert effect.settlement.verdict == "accept" and effect.settlement.retry_allowed is False
    assert end["report_sha256"] == hashlib.sha256(ACCEPT).hexdigest()
    live = book.read().attempt("one").issued
    assert type(end["finished_at"]) is int and live["issued_at"] <= end["finished_at"] < live["deadline"]


def test_real_group_is_stopped_at_the_deadline(tmp_path, monkeypatch):
    if sys.platform != "linux":
        pytest.skip("requires a Linux process group")
    pidfile = tmp_path / "pids"
    code = (
        "import os, sys, time\n"
        "sys.stdin.buffer.read()\n"
        "pid = os.fork()\n"
        "if pid == 0:\n"
        "    time.sleep(60)\n"
        "    os._exit(0)\n"
        "open(sys.argv[1], 'w').write('%s\\n%s\\n' % (os.getpid(), pid))\n"
        "time.sleep(60)\n"
    )
    try:
        with real_programs(tmp_path, monkeypatch, "group", 3) as (book, folder, procs):
            effect = launch.run_review(
                book, "one", {"birch": [sys.executable, "-c", code, str(pidfile)]}, readers()[0], "go\n", Path(folder),
            )
            text = pidfile.read_text(encoding="ascii")
            pids = [int(line) for line in text.split()]
            for pid in pids:
                with pytest.raises(ProcessLookupError):
                    os.kill(pid, 0)
            end = end_of(book)
            assert (end["state"], end["cause"], end["proof"]) == ("stopped", "deadline", "group_gone")
            assert end["finished_at"] >= book.read().attempt("one").issued["deadline"]
            assert effect.settlement.retry_allowed is True and effect.next_action == "request_replacement_vote"
            again = launch.run_review(book, "one", {"birch": [sys.executable, "-c", "pass"]}, readers()[0], "go\n", folder)
            assert again.settlement.terminal == effect.settlement.terminal
            assert len(procs) == 1
    finally:
        if pidfile.exists():
            for line in pidfile.read_text(encoding="ascii").split():
                try:
                    os.kill(int(line), signal.SIGKILL)
                except OSError:
                    pass


def test_group_that_stays_writes_no_end(owner, monkeypatch):
    if os.name != "posix":
        pytest.skip("POSIX process groups required")
    book = reserved(owner)
    monkeypatch.setattr(wake, "os", SimpleNamespace(**{**vars(os), "killpg": lambda pid, sig: None}))
    monkeypatch.setattr(wake, "STOP_GRACE_SECONDS", 0)
    seen = deploy(monkeypatch, expire=True)
    monkeypatch.setattr(launch, "stop_group", wake.stop_group)
    deny("stop_unconfirmed", launch.run_review, book, "one", commands(), readers()[0], "please review",
         book.directory, clock=clock_at(12))
    row = book.read().attempt("one")
    assert row.end is None and row.start is not None and seen["n"] == 1
    deny("already_started", launch.run_review, book, "one", commands(), readers()[0], "please review",
         book.directory, clock=clock_at(12))
    assert seen["n"] == 1 and book.read().attempt("one").end is None


def _finish(book, now, *, proof, process, cause, state, verdict, served=None, digest_raw=ACCEPT):
    row = book.read().attempt("one")
    report_sha, report_bytes = digest(digest_raw if state == "completed" else None)
    if state != "completed":
        report_sha, report_bytes = None, None
    body = {
        "attempt": "one", "reservation": row.reservation, "state": state, "verdict": verdict, "cause": cause,
        "proof": proof, "process": process, "boot_id": (process or row.start["launcher"])["boot_id"],
        "finished_at": now, "report_sha256": report_sha, "report_bytes": report_bytes, "returncode": 0 if process else None,
        "served": served, "checkpoint": None,
    }
    return book.record("end", body, now=now)


def test_another_program_ends_the_attempt(owner, monkeypatch):
    book = reserved(owner)
    holder = {}
    child = Child()

    def start_turn(spec, log_directory, wake_id, prompt):
        folder = Path(log_directory)
        folder.mkdir(mode=0o700, exist_ok=True)
        target = folder / (wake_id + ".stdout")
        target.write_bytes(ACCEPT)
        target.chmod(0o600)
        return child, {}

    def communicate(raw, timeout=None):
        row = book.read().attempt("one")
        holder["effect"] = _finish(book, 12, proof="group_gone", process=row.process, cause="verdict",
                                   state="completed", verdict="accept", served=SAME)
        child.returncode = 0

    child.communicate = communicate
    monkeypatch.setattr(launch, "start_turn", start_turn)
    monkeypatch.setattr(launch, "stop_group", lambda process: None)
    effect = launch.run_review(book, "one", commands(), readers()[0], "please review", book.directory, clock=clock_at(12))
    assert effect.settlement.terminal.evidence == holder["effect"].settlement.terminal.evidence
    assert [event["kind"] for event in book.read().events].count("end") == 1

    other = reserved(owner, "gap")
    stored = {}

    class Gate:
        def __init__(self):
            self.directory, self.name, self.done = other.directory, other.name, False

        def read(self):
            return other.read()

        def record(self, kind, data, *, now):
            if kind == "running" and not self.done:
                self.done = True
                row = other.read().attempt("one")
                body = {
                    "attempt": "one", "reservation": row.reservation, "state": "superseded", "verdict": None,
                    "cause": "start_failed", "proof": "launch_failed", "process": None,
                    "boot_id": data["process"]["boot_id"], "finished_at": now, "report_sha256": None,
                    "report_bytes": None, "returncode": None, "served": None, "checkpoint": None,
                }
                stored["effect"] = other.record("end", body, now=now)
            return other.record(kind, data, now=now)

    monkeypatch.setattr(launch, "start_turn", start_turn)
    effect = launch.run_review(Gate(), "one", commands(), readers()[0], "please review", other.directory, clock=clock_at(12))
    assert effect.settlement.terminal.state == stored["effect"].settlement.terminal.state == "superseded"
    assert effect.settlement.terminal.evidence == stored["effect"].settlement.terminal.evidence
    assert [event["kind"] for event in other.read().events].count("end") == 1


def test_interruptions(owner, monkeypatch):
    book = reserved(owner, "wait")
    seen = deploy(monkeypatch, interrupt=True, final=-15)
    with pytest.raises(KeyboardInterrupt):
        launch.run_review(book, "one", commands(), readers()[0], "please review", book.directory, clock=clock_at(12))
    end = end_of(book)
    assert (end["cause"], end["proof"], end["state"]) == ("owner_stop", "group_gone", "superseded")
    assert end["returncode"] == -15 and seen["child"].stopped

    stuck = reserved(owner, "stuck")
    deploy(monkeypatch, interrupt=True, hook=lambda process: (_ for _ in ()).throw(WakeRefusal("io")))
    deny("stop_unconfirmed", launch.run_review, stuck, "one", commands(), readers()[0], "please review",
         stuck.directory, clock=clock_at(12))
    assert end_of(stuck) is None

    early = reserved(owner, "early")
    real = launch.process_identity
    count = {"n": 0}

    def identity(pid):
        count["n"] += 1
        if count["n"] > 1:
            raise KeyboardInterrupt
        return real(pid)

    monkeypatch.setattr(launch, "process_identity", identity)
    deploy(monkeypatch)
    with pytest.raises(KeyboardInterrupt):
        launch.run_review(early, "one", commands(), readers()[0], "please review", early.directory, clock=clock_at(12))
    end = end_of(early)
    assert (end["cause"], end["proof"]) == ("owner_stop", "launch_failed")
    assert end["returncode"] is None and end["report_sha256"] is None
    monkeypatch.setattr(launch, "process_identity", real)

    for name in ("stop", "reader"):
        book = reserved(owner, name)
        if name == "stop":
            deploy(monkeypatch, hook=lambda process: (_ for _ in ()).throw(KeyboardInterrupt))
            call_reader = None
        else:
            deploy(monkeypatch)

            def call_reader(output, code):
                raise KeyboardInterrupt

        with pytest.raises(KeyboardInterrupt):
            launch.run_review(book, "one", commands(), readers(call_reader)[0], "please review",
                              book.directory, clock=clock_at(12))
        assert end_of(book) is None
        deny("already_started", launch.run_review, book, "one", commands(), readers()[0], "x" * 300000,
             book.directory, clock=clock_at(12))


def test_two_starters_and_an_oversize_prompt(owner, monkeypatch):
    book = reserved(owner)
    started, release = Event(), Event()
    seen = deploy(monkeypatch, hold=(started, release))
    box = {}

    def first():
        try:
            box["effect"] = launch.run_review(
                book, "one", commands(), readers()[0], "please review", book.directory, clock=clock_at(12))
        except BaseException as error:
            box["error"] = error
        finally:
            release.set()

    worker = Thread(target=first)
    worker.start()
    assert started.wait(5)
    deny("already_started", launch.run_review, book, "one", commands(), readers()[0], "please review",
         book.directory, clock=clock_at(12))
    release.set()
    worker.join(5)
    assert box.get("error") is None and seen["n"] == 1 and end_of(book)["state"] == "completed"

    busy = reserved(owner, "busy")

    class Gate:
        def __init__(self):
            self.directory, self.name, self.done = busy.directory, busy.name, False

        def read(self):
            return busy.read()

        def record(self, kind, data, *, now):
            if kind == "start" and not self.done:
                self.done = True
                busy.record("start", dict(data, start_id="b" * 32), now=now)
                raise RunRefusal("busy")
            return busy.record(kind, data, now=now)

    seen = deploy(monkeypatch)
    deny("already_started", launch.run_review, Gate(), "one", commands(), readers()[0], "please review",
         busy.directory, clock=clock_at(12))
    assert seen["n"] == 0 and busy.read().attempt("one").end is None

    started_book = setup_run(owner, "start", "taken", doc=profile())
    before = frozen(owner / "taken")
    deny("already_started", launch.run_review, started_book, "one", commands(), readers()[0], "p" * 300000,
         started_book.directory, clock=clock_at(12))
    assert frozen(owner / "taken") == before

    race = reserved(owner, "race")

    class Race:
        def __init__(self):
            self.directory, self.name = race.directory, race.name

        def read(self):
            return race.read()

        def record(self, kind, data, *, now):
            if kind == "end" and data.get("cause") == "input_too_large":
                own = launch.process_identity(os.getpid())
                seen_scope = launch.scope()
                race.record("start", {
                    "attempt": "one", "reservation": race.read().attempt("one").reservation, "start_id": "b" * 32,
                    "launcher": {"pid": own["pid"], "start_ticks": own["start_ticks"], **seen_scope},
                    "command_sha256": "c" * 64, "prompt_sha256": "d" * 64,
                }, now=now)
            return race.record(kind, data, now=now)

    seen = deploy(monkeypatch)
    deny("already_started", launch.run_review, Race(), "one", commands(), readers()[0], "p" * 300000,
         race.directory, clock=clock_at(12))
    assert seen["n"] == 0 and race.read().attempt("one").end is None and race.read().attempt("one").start is not None


@pytest.mark.parametrize("served", [None, SAME, OTHER])
@pytest.mark.parametrize("policy", ["off", "cross", "role", "lens"])
def test_served_family(owner, monkeypatch, served, policy):
    review = {"require_cross_family": policy == "cross"}
    role = "reviewer.correctness"
    doc = profile(**review)
    if policy == "role":
        doc["model_settings"]["roles"][role]["pinned_family"] = True
    if policy == "lens":
        doc["policy"]["review"]["lenses"] = [{"name": "style", "voting": True, "host_pref": ["birch"], "pinned_family": True}]
        role = "style"
    book = setup_run(owner, "reserve", "fam-" + policy + "-" + ("none" if served is None else served["family"]),
                     doc=doc, role=role)

    def fn(output, code):
        return launch.Result(ACCEPT, served=served)

    effect = go(book, monkeypatch, fn=fn)[0]
    end = book.read().attempt("one").end
    tied = policy in ("cross", "role", "lens")
    if served is None and tied:
        assert (end["verdict"], end["cause"], end["served"]) == ("incomplete", "family_unproven", None)
    elif served == OTHER:
        assert (end["verdict"], end["cause"], end["served"]) == ("incomplete", "family_mismatch", OTHER)
    else:
        assert (end["verdict"], end["cause"]) == ("accept", "verdict")
        assert end["served"] == served
    assert effect.settlement.retry_allowed is False


@pytest.mark.parametrize("company,served,cause", [
    ("other", OTHER, "family_mismatch"),
    ("cross", None, "family_unproven"),
    ("role", None, "family_unproven"),
    ("same", SAME, None),
])
@pytest.mark.parametrize("shape,same_cause", [
    ("none", "no_verdict"),
    ("incomplete", "verdict"),
    ("window", "window_exceeded"),
    ("binary", "no_verdict"),
])
def test_family_comes_before_an_unclear_verdict(owner, monkeypatch, company, served, cause, shape, same_cause):
    role = "reviewer.correctness"
    doc = profile(require_cross_family=company == "cross")
    if company == "role":
        doc["model_settings"]["roles"][role]["pinned_family"] = True
    book = setup_run(owner, "reserve", "edge", doc=doc, role=role)
    samples = {
        "none": b"hello\n",
        "incomplete": INCOMPLETE,
        "window": lines_of(1001, b"Verdict: ACCEPT", 0),
        "binary": b"\xff",
    }

    def fn(raw, code):
        return launch.Result(raw, served=served)

    effect = go(book, monkeypatch, output=samples[shape], fn=fn)[0]
    end = end_of(book)
    expected = same_cause if company == "same" else cause
    assert (end["verdict"], end["cause"], end["served"]) == ("incomplete", expected, served)
    assert effect.settlement.retry_allowed is False


@pytest.mark.parametrize("served", [
    {"family": "f" * 65, "model": "model-1"},
    {"family": None, "model": "model-1"},
    {"family": "claude", "model": None},
    {"family": "claude", "model": "has space"},
    {"family": "claude", "model": "model-1", "extra": 1},
    "claude",
])
def test_unusable_served_frees_the_place(owner, monkeypatch, served):
    book = reserved(owner, "bad")
    seen = deploy(monkeypatch)

    def fn(output, code):
        return launch.Result(ACCEPT, served=served)

    effect = launch.run_review(book, "one", commands(), readers(fn)[0], "please review", book.directory, clock=clock_at(12))
    end = end_of(book)
    assert (end["state"], end["verdict"], end["cause"], end["served"]) == ("completed", "incomplete", "result_unreadable", None)
    assert (end["report_sha256"], end["report_bytes"]) == digest(ACCEPT)
    assert effect.settlement.retry_allowed is False
    again = launch.run_review(book, "one", commands(), readers()[0], "please review", book.directory, clock=clock_at(12))
    assert again.settlement.terminal.evidence == effect.settlement.terminal.evidence and seen["n"] == 1


def test_refusal_text_hides_prompt_output_and_path(owner, monkeypatch):
    token = "MARKER" + "9" * 24
    book = reserved(owner)
    output = b"noise " + token.encode("ascii") + b"\n" + ACCEPT
    cwd = owner / token
    cwd.mkdir(mode=0o700)
    effect = go(book, monkeypatch, prompt="please " + token, output=output, cwd=cwd)[0]
    end = end_of(book)
    journal = b"".join(frozen(owner / "book").values())
    assert token.encode("ascii") not in journal
    assert token not in str(end) and token not in str(effect)
    broken = reserved(owner, "broken")

    def start_turn(spec, log_directory, wake_id, prompt):
        raise OSError(2, "missing", str(cwd / "secret"))

    monkeypatch.setattr(launch, "start_turn", start_turn)
    launch.run_review(broken, "one", commands(), readers()[0], "please " + token, cwd / "secret", clock=clock_at(12))
    journal = b"".join(path.read_bytes() for path in (owner / "broken").iterdir() if path.is_file())
    assert token.encode("ascii") not in journal and "secret" not in str(end_of(broken))
    assert end_of(broken)["cause"] == "start_failed"
    fresh = reserved(owner, "fresh")
    before = frozen(owner / "fresh")
    deny("invalid_prompt", launch.run_review, fresh, "one", commands(), readers()[0], "bad\x00" + token,
         fresh.directory, clock=clock_at(12))
    assert frozen(owner / "fresh") == before


@pytest.mark.parametrize("mode", ["process", "scope", "absent"])
def test_unsupported_platform_writes_nothing(monkeypatch, mode):
    records = []

    class Memory:
        directory = Path("/none")
        name = "book"

        def read(self):
            row = SimpleNamespace(
                reservation="a" * 64, start=None, end=None, process=None, effect=None,
                issued={"host": "birch", "family": "claude", "role": "reviewer.correctness",
                        "issued_at": 10, "deadline": 17})
            return SimpleNamespace(current=True, clock=10, resolved={"profile": {}}, attempt=lambda name: row if name == "one" else None)

        def record(self, kind, data, *, now):
            records.append(kind)
            raise AssertionError("record")

    def reject(*args, **kwargs):
        records.append("start")
        raise AssertionError("start")

    monkeypatch.setattr(launch, "start_turn", reject)
    if mode == "process":
        monkeypatch.setattr(launch, "process_identity", lambda pid: (_ for _ in ()).throw(kernel_identity.IdentityError("unsupported")))
    elif mode == "scope":
        monkeypatch.setattr(launch, "process_identity", lambda pid: {"pid": 1, "start_ticks": 2})
        monkeypatch.setattr(launch, "scope", lambda: (_ for _ in ()).throw(kernel_identity.IdentityError("unavailable")))
    else:
        monkeypatch.setattr(launch, "process_identity", lambda pid: None)
    deny("unsupported_platform", launch.run_review, Memory(), "one", commands(), readers()[0], "please review",
         Path("/none"), clock=clock_at(12))
    deny("unsupported_platform", launch.recover_review, Memory(), "one", clock=clock_at(12))
    assert records == []


def test_reserved_host_command_and_reader(owner, monkeypatch):
    book = reserved(owner)
    effect, seen, calls = go(book, monkeypatch)
    assert seen["argv"] == ["reserved-bin"] and calls["birch"] == 1 and calls["cedar"] == 0
    assert calls["output"] == ACCEPT and effect.settlement.verdict == "accept"
    bare = reserved(owner, "bare")
    before = frozen(owner / "bare")
    deny("command_missing", launch.run_review, bare, "one", {"cedar": ["other-bin"]}, readers()[0], "please review",
         bare.directory, clock=clock_at(12))
    assert frozen(owner / "bare") == before
    seen = go(bare, monkeypatch)[1]
    assert seen["argv"] == ["reserved-bin"] and end_of(bare)["verdict"] == "accept"
    missing = reserved(owner, "reader")
    deny("reader_missing", launch.run_review, missing, "one", commands(), {"cedar": launch.plain_result},
         "please review", missing.directory, clock=clock_at(12))
    assert missing.read().attempt("one").start is None
    for bad in (["", "x"], [], "reserved-bin", [""], None):
        deny("command_missing", launch.run_review, missing, "one", {"birch": bad}, readers()[0], "please review",
             missing.directory, clock=clock_at(12))
    deny("reader_missing", launch.run_review, missing, "one", commands(), {"birch": "nope"}, "please review",
         missing.directory, clock=clock_at(12))
    deny("command_missing", launch.run_review, missing, "one", {}, readers()[0], "", missing.directory, clock=clock_at(12))
    deny("reader_missing", launch.run_review, missing, "one", commands(), {}, 0, missing.directory, clock=clock_at(True))
    deny("invalid_limit", launch.run_review, missing, "one", commands(), readers()[0], "", missing.directory,
         clock=clock_at(12), max_prompt_bytes=True)
    assert missing.read().attempt("one").start is None


def test_clock_is_not_the_only_source_of_time(owner, monkeypatch):
    book = reserved(owner)
    seen = go(book, monkeypatch, clock=4)[1]
    assert seen["child"].timeout == 7 and end_of(book)["verdict"] == "accept"
    assert end_of(book)["finished_at"] >= 10
    late = reserved(owner, "late")
    late_run = go(late, monkeypatch, expire=True, final=-15, clock=12)
    effect, calls = late_run[0], late_run[2]
    end = end_of(late)
    assert (end["state"], end["cause"]) == ("stopped", "deadline") and end["finished_at"] >= 17
    assert calls["birch"] == 0 and effect.settlement.retry_allowed is True
    slow = reserved(owner, "slow")
    times = {"now": 12}

    def clock():
        return times["now"]

    def hook(process):
        times["now"] = 50
        process.returncode = 0
        process.stopped = True

    go(slow, monkeypatch, clock=clock, hook=hook)
    end = end_of(slow)
    assert end["verdict"] == "accept" and end["finished_at"] == 12
    moved = reserved(owner, "moved")
    moved.record("finding", FINDING, now=30)
    seen = deploy(monkeypatch)
    effect = launch.run_review(moved, "one", commands(), readers()[0], "please review", moved.directory, clock=clock_at(10))
    end = end_of(moved)
    assert seen["n"] == 0
    assert (end["state"], end["cause"], end["proof"]) == ("stopped", "deadline", "never_started")
    assert end["finished_at"] >= 17 and effect.settlement.retry_allowed is True
    fraction = reserved(owner, "fraction")
    effect = go(fraction, monkeypatch, clock=11.5)[0]
    assert end_of(fraction)["verdict"] == "accept" and effect.status == "settled"
    # A prompt above the limit wins over a deadline the journal would already refuse.
    ahead = reserved(owner, "ahead")
    ahead.record("finding", FINDING, now=30)
    effect = launch.run_review(ahead, "one", commands(), readers()[0], "p" * 300000, ahead.directory, clock=clock_at(10))
    end = end_of(ahead)
    assert ahead.read().attempt("one").start is None
    assert (end["cause"], end["proof"]) == ("input_too_large", "never_started")
    assert effect.settlement.retry_allowed is False


class Gate:
    def __init__(self, book, faults, reason="journal_unavailable", after=False):
        self.book, self.directory, self.name = book, book.directory, book.name
        self.faults, self.reason, self.after = dict(faults), reason, after
        self.calls, self.starts, self.opened = [], [], False

    def read(self):
        if not self.opened:
            self.opened = True
            return self.book.read()
        return self._step("read", self.book.read)

    def record(self, kind, data, *, now):
        if kind == "start":
            self.starts.append(data["start_id"])
        return self._step(kind, lambda: self.book.record(kind, data, now=now))

    def _step(self, kind, call):
        self.calls.append(kind)
        left = self.faults.get(kind, 0)
        if left:
            self.faults[kind] = left - 1
            if self.after:
                call()
            raise RunRefusal(self.reason)
        return call()


@pytest.mark.parametrize("reason", ["busy", "journal_unavailable"])
def test_store_is_retried_then_kept(owner, monkeypatch, reason):
    book = reserved(owner, reason)
    gate = Gate(book, {"start": 3, "running": 3, "end": 3, "read": 3}, reason)
    effect = go(gate, monkeypatch)[0]
    assert effect.settlement.verdict == "accept"
    assert gate.calls.count("start") == 4 and len(set(gate.starts)) == 1
    assert gate.calls.count("running") == 4 and gate.calls.count("end") == 4 and gate.calls.count("read") == 4
    kinds = [event["kind"] for event in book.read().events]
    assert kinds.count("start") == kinds.count("running") == kinds.count("end") == 1


def test_store_fault_after_the_write_and_a_running_event_that_stays_refused(owner, monkeypatch):
    book = reserved(owner, "after")
    gate = Gate(book, {"start": 1, "running": 1, "end": 1}, after=True)
    go(gate, monkeypatch)
    kinds = [event["kind"] for event in book.read().events]
    assert kinds.count("start") == kinds.count("running") == kinds.count("end") == 1
    refused_run = reserved(owner, "refused-run")
    gate = Gate(refused_run, {"running": launch.STORE_TRIES}, "busy", after=True)
    effect, seen, calls = go(gate, monkeypatch, output=ACCEPT, final=4)
    end = end_of(refused_run)
    assert (end["cause"], end["proof"], end["returncode"]) == ("start_failed", "group_gone", 4)
    assert (end["report_sha256"], end["report_bytes"]) == digest(ACCEPT)
    assert calls["birch"] == 0 and seen["child"].calls == 0
    assert effect.settlement.retry_allowed is False
    never = reserved(owner, "never")
    gate = Gate(never, {"end": launch.STORE_TRIES})
    seen = deploy(monkeypatch)
    deny("end_not_stored", launch.run_review, gate, "one", commands(), readers()[0], "please review",
         never.directory, clock=clock_at(12))
    assert gate.calls.count("end") == launch.STORE_TRIES
    assert end_of(never) is None and seen["n"] == 1
    assert (owner / ".never-output").is_dir()
    landed = reserved(owner, "landed")
    gate = Gate(landed, {"end": launch.STORE_TRIES}, after=True)
    seen = deploy(monkeypatch)
    deny("end_not_stored", launch.run_review, gate, "one", commands(), readers()[0], "please review",
         landed.directory, clock=clock_at(12))
    assert landed.read().attempt("one").end is not None and seen["n"] == 1
    effect = launch.run_review(landed, "one", commands(), readers()[0], "please review", landed.directory, clock=clock_at(12))
    assert effect.settlement.verdict == "accept" and seen["n"] == 1


def test_limits_and_a_refused_output_file(owner, monkeypatch):
    book = reserved(owner, "fit")
    body = ACCEPT + b"x" * (262144 - len(ACCEPT))
    go(book, monkeypatch, output=body)
    assert end_of(book)["verdict"] == "accept" and end_of(book)["report_bytes"] == 262144
    over = reserved(owner, "over")
    go(over, monkeypatch, output=body + b"x")
    end = end_of(over)
    assert (end["state"], end["cause"], end["report_sha256"], end["report_bytes"]) == ("superseded", "report_too_large", None, None)
    small = reserved(owner, "small")
    deploy(monkeypatch, output=b"x" * 5)
    launch.run_review(small, "one", commands(), readers()[0], "1234", small.directory, clock=clock_at(12),
                      max_report_bytes=4, max_prompt_bytes=4)
    assert (end_of(small)["cause"], end_of(small)["state"]) == ("report_too_large", "superseded")
    prompt = reserved(owner, "prompt")
    seen = deploy(monkeypatch)
    launch.run_review(prompt, "one", commands(), readers()[0], "12345", prompt.directory, clock=clock_at(12),
                      max_prompt_bytes=4)
    assert seen["n"] == 0 and end_of(prompt)["cause"] == "input_too_large"
    edge = reserved(owner, "edge")
    seen = deploy(monkeypatch, output=ACCEPT)
    launch.run_review(edge, "one", commands(), readers()[0], "p" * 262144, edge.directory, clock=clock_at(12))
    assert seen["child"].sent == b"p" * 262144 and end_of(edge)["verdict"] == "accept"
    too = reserved(owner, "too")
    before = frozen(owner / "too")
    for key in ("max_prompt_bytes", "max_report_bytes"):
        for value in (0, 262145, True):
            deny("invalid_limit", launch.run_review, too, "one", commands(), readers()[0], "please review",
                 too.directory, clock=clock_at(12), **{key: value})
    deny("invalid_prompt", launch.run_review, too, "one", commands(), readers()[0], "", too.directory, clock=clock_at(12))
    deny("invalid_prompt", launch.run_review, too, "one", commands(), readers()[0], "a\x00b", too.directory, clock=clock_at(12))
    deny("invalid_prompt", launch.run_review, too, "one", commands(), readers()[0], "\ud800", too.directory, clock=clock_at(12))
    deny("invalid_prompt", launch.run_review, too, "one", commands(), readers()[0], 3, too.directory, clock=clock_at(12))
    assert frozen(owner / "too") == before
    changed = reserved(owner, "changed")

    def refuse(*args, **kwargs):
        raise ConfinedFileError("changed")

    monkeypatch.setattr(launch, "read_checked_file", refuse)
    deploy(monkeypatch)
    effect = launch.run_review(changed, "one", commands(), readers()[0], "please review", changed.directory, clock=clock_at(12))
    end = end_of(changed)
    assert (end["state"], end["verdict"], end["cause"]) == ("superseded", None, "result_unreadable")
    assert end["report_sha256"] is None and end["report_bytes"] is None
    assert effect.settlement.retry_allowed is False
    assert effect.status == "settled"


def test_output_folder_beside_a_journal_of_that_name(owner, monkeypatch):
    left = reserved(owner, "x")
    right = reserved(owner, "x-output")
    go(left, monkeypatch)
    assert right.read().current and right.read().attempt("one").end is None
    assert (owner / ".x-output").is_dir() and (owner / "x-output").is_dir()
    assert left.read().attempt("one").end["verdict"] == "accept"


def _aged(owner, through, name):
    book = setup_run(owner, through, name, doc=profile())
    events = book.read().events
    events[0]["effect"] = "c" * 64
    rewrite(owner / name, events, rebind=True)
    assert book.read().current is False
    return book


@pytest.mark.parametrize("through", ["reserve", "end"])
def test_outdated_journal(owner, monkeypatch, through):
    book = _aged(owner, through, "old-" + through)
    before = frozen(owner / book.name)
    seen = deploy(monkeypatch)
    deny("journal_outdated", launch.run_review, book, "one", commands(), readers()[0], "please review",
         book.directory, clock=clock_at(12))
    assert seen["n"] == 0 and frozen(owner / book.name) == before


def test_unknown_waiting_and_already_ended(owner, monkeypatch):
    book = reserved(owner)
    before = frozen(owner / "book")
    deny("reservation_mismatch", launch.run_review, book, "missing", commands(), readers()[0], "please review",
         book.directory, clock=clock_at(12))
    assert frozen(owner / "book") == before
    waiting = setup_run(owner, "queue", "waiting", doc=profile())
    before = frozen(owner / "waiting")
    deny("reservation_mismatch", launch.run_review, waiting, "one", commands(), readers()[0], "please review",
         waiting.directory, clock=clock_at(12))
    assert frozen(owner / "waiting") == before
    old = _aged(owner, "queue", "old-wait")
    deny("reservation_mismatch", launch.run_review, old, "one", commands(), readers()[0], "please review",
         old.directory, clock=clock_at(12))
    deny("reservation_mismatch", launch.run_review, old, "missing", commands(), readers()[0], "please review",
         old.directory, clock=clock_at(12))
    done = reserved(owner, "done")
    stored = {}

    class Gate:
        def __init__(self):
            self.directory, self.name = done.directory, done.name

        def read(self):
            return done.read()

        def record(self, kind, data, *, now):
            if kind == "start":
                own = launch.process_identity(os.getpid())
                scope = launch.scope()
                launcher = {"pid": own["pid"], "start_ticks": own["start_ticks"], **scope}
                done.record("start", dict(data, start_id="b" * 32, launcher=launcher), now=now)
                done.record("running", {"attempt": "one", "reservation": data["reservation"], "process": launcher}, now=now)
                stored["effect"] = _finish(done, now, proof="group_gone", process=launcher, cause="verdict",
                                           state="completed", verdict="accept", served=SAME)
                raise RunRefusal("already_ended")
            return done.record(kind, data, now=now)

    seen = deploy(monkeypatch)
    effect = launch.run_review(Gate(), "one", commands(), readers()[0], "please review", done.directory, clock=clock_at(12))
    assert seen["n"] == 0
    assert effect.settlement.terminal.evidence == stored["effect"].settlement.terminal.evidence


def lines_of(count, verdict=b"Verdict: ACCEPT", at=-1):
    body = [b"note"] * count
    body[at] = verdict
    return b"\n".join(body) + b"\n"


@pytest.mark.parametrize("count,verdict,at,cause,parsed", [
    (200, b"Verdict: ACCEPT", -1, "verdict", "accept"),
    (201, b"Verdict: ACCEPT", -1, "verdict", "accept"),
    (1000, b"Verdict: ACCEPT", -1, "verdict", "accept"),
    (1001, b"Verdict: ACCEPT", -1, "window_exceeded", "incomplete"),
    (1001, b"Verdict: ACCEPT", 0, "window_exceeded", "incomplete"),
    (1001, b"Verdict: REQUEST CHANGES", 0, "verdict", "request_changes"),
])
def test_window_lines(owner, monkeypatch, count, verdict, at, cause, parsed):
    book = reserved(owner, "lines%d" % count + str(at))
    go(book, monkeypatch, output=lines_of(count, verdict, at))
    end = book.read().attempt("one").end
    assert end["cause"] == cause and end["verdict"] == parsed
    assert end["state"] == "completed"
    assert book.read().attempt("one").effect.settlement.retry_allowed is False


def test_first_read_is_not_retried(owner, monkeypatch):
    calls = {"n": 0}

    class First:
        directory = owner
        name = "book"

        def read(self):
            calls["n"] += 1
            raise RunRefusal("busy")

        def record(self, *args, **kwargs):
            raise AssertionError("record")

    deny("busy", launch.run_review, First(), "one", commands(), readers()[0], "please review", owner, clock=clock_at(12))
    deny("not_open", launch.run_review, ReviewRuns(owner, "absent"), "one", commands(), readers()[0], "please review",
         owner, clock=clock_at(12))
    assert calls["n"] == 1 and not (owner / "absent").exists()


def test_start_failure_shapes(owner, monkeypatch):
    gone = reserved(owner, "gone")
    real = launch.process_identity
    count = {"n": 0}

    def identity(pid):
        count["n"] += 1
        if count["n"] > 1:
            return None
        return real(pid)

    monkeypatch.setattr(launch, "process_identity", identity)
    seen = deploy(monkeypatch)
    effect = launch.run_review(gone, "one", commands(), readers()[0], "please review", gone.directory, clock=clock_at(12))
    end = end_of(gone)
    assert (end["cause"], end["proof"], end["returncode"], end["report_sha256"]) == ("start_failed", "launch_failed", None, None)
    assert seen["child"].calls == 0 and effect.settlement.retry_allowed is False
    monkeypatch.setattr(launch, "process_identity", real)
    broken = reserved(owner, "os")

    def start_turn(*args, **kwargs):
        raise OSError("unreachable")

    monkeypatch.setattr(launch, "start_turn", start_turn)
    effect = launch.run_review(broken, "one", commands(), readers()[0], "please review", broken.directory, clock=clock_at(12))
    end = end_of(broken)
    assert (end["cause"], end["proof"]) == ("start_failed", "launch_failed")
    assert "unreachable" not in str(end) and effect.settlement.retry_allowed is False
    cut = reserved(owner, "cut")

    def start_turn(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(launch, "start_turn", start_turn)
    with pytest.raises(KeyboardInterrupt):
        launch.run_review(cut, "one", commands(), readers()[0], "please review", cut.directory, clock=clock_at(12))
    assert end_of(cut) is None and cut.read().attempt("one").start is not None
    deny("already_started", launch.run_review, cut, "one", commands(), readers()[0], "please review",
         cut.directory, clock=clock_at(12))


def output_path(book, attempt="one"):
    leaf = hashlib.sha256(attempt.encode("utf-8")).hexdigest()[:32] + ".stdout"
    return Path(book.directory) / ("." + book.name + "-output") / leaf


def _no_further_start(monkeypatch, book, prompt, command, cwd):
    seen = {"n": 0}

    def start_turn(*args, **kwargs):
        seen["n"] += 1
        raise AssertionError("started")

    monkeypatch.setattr(launch, "start_turn", start_turn)
    deny("already_started", launch.run_review, book, "one", command, readers()[0], prompt, cwd, clock=clock_at(12))
    assert seen["n"] == 0


@pytest.mark.parametrize("kind", ["os", "io"])
def test_refusal_after_the_program_starts(tmp_path, monkeypatch, kind):
    if sys.platform != "linux":
        pytest.skip("requires a Linux process group")
    prompt = "please-review-" + kind
    command = {"birch": [sys.executable, "-c", "import sys\nsys.stdin.buffer.read()\n"]}
    with real_programs(tmp_path, monkeypatch, "begun" + kind, 120) as (book, folder, procs):
        wrapped = launch.start_turn

        def start_turn(*args, **kwargs):
            wrapped(*args, **kwargs)
            if kind == "io":
                raise WakeRefusal("io")
            raise OSError("close-failed")

        monkeypatch.setattr(launch, "start_turn", start_turn)
        refused = deny("stop_unconfirmed", launch.run_review, book, "one", command, readers()[0], prompt, folder)
        assert procs and procs[0].poll() is None
        assert end_of(book) is None and book.read().attempt("one").start is not None
        assert output_path(book).is_file()
        assert prompt not in str(refused) and str(folder) not in str(refused)
        assert "close-failed" not in str(refused) and "wake refused" not in str(refused)
        _no_further_start(monkeypatch, book, prompt, command, folder)


def test_interrupt_after_the_program_starts(tmp_path, monkeypatch):
    if sys.platform != "linux":
        pytest.skip("requires a Linux process group")
    command = {"birch": [sys.executable, "-c", "import sys\nsys.stdin.buffer.read()\n"]}
    with real_programs(tmp_path, monkeypatch, "cutlive", 120) as (book, folder, procs):
        wrapped = launch.start_turn

        def start_turn(*args, **kwargs):
            wrapped(*args, **kwargs)
            raise KeyboardInterrupt

        monkeypatch.setattr(launch, "start_turn", start_turn)
        with pytest.raises(KeyboardInterrupt):
            launch.run_review(book, "one", command, readers()[0], "please-review-cut", folder)
        assert procs and procs[0].poll() is None and end_of(book) is None
        assert book.read().attempt("one").start is not None and output_path(book).is_file()
        _no_further_start(monkeypatch, book, "please-review-cut", command, folder)


def test_missing_program_records_start_failed(owner, monkeypatch):
    book = reserved(owner, "absent")
    calls = {"n": 0}
    real = launch.start_turn
    binary = str(owner / "no-such-review-bin")

    def start_turn(*args, **kwargs):
        calls["n"] += 1
        return real(*args, **kwargs)

    monkeypatch.setattr(launch, "start_turn", start_turn)
    effect = launch.run_review(book, "one", {"birch": [binary]}, readers()[0], "please review", book.directory,
                               clock=clock_at(12))
    end = end_of(book)
    assert (end["state"], end["cause"], end["proof"], end["returncode"]) == ("superseded", "start_failed", "launch_failed", None)
    assert effect.settlement.retry_allowed is False and binary not in str(end)
    assert not output_path(book).exists()
    again = launch.run_review(book, "one", {"birch": [binary]}, readers()[0], "please review", book.directory,
                              clock=clock_at(12))
    assert calls["n"] == 1 and again.settlement.retry_allowed is False
    assert again.settlement.terminal.evidence == effect.settlement.terminal.evidence


@pytest.mark.parametrize("kind", ["busy", "os", "cut"])
def test_output_file_already_there(owner, monkeypatch, kind):
    book = reserved(owner, "prior" + kind)
    payload = b"kept-" + kind.encode("ascii")
    target = output_path(book)
    target.parent.mkdir(mode=0o700)
    target.write_bytes(payload)
    target.chmod(0o600)
    real = launch.start_turn
    prompt = "please-review-" + kind

    def start_turn(*args, **kwargs):
        if kind == "os":
            raise OSError("hidden-os")
        if kind == "cut":
            raise KeyboardInterrupt
        return real(*args, **kwargs)

    monkeypatch.setattr(launch, "start_turn", start_turn)
    if kind == "cut":
        with pytest.raises(KeyboardInterrupt):
            launch.run_review(book, "one", commands(), readers()[0], prompt, book.directory, clock=clock_at(12))
    else:
        refused = deny("stop_unconfirmed", launch.run_review, book, "one", commands(), readers()[0], prompt,
                       book.directory, clock=clock_at(12))
        assert prompt not in str(refused) and str(target) not in str(refused) and "hidden-os" not in str(refused)
    assert end_of(book) is None and target.read_bytes() == payload
    _no_further_start(monkeypatch, book, prompt, commands(), book.directory)
    assert target.read_bytes() == payload


@pytest.mark.parametrize("shape,kind", [("link", "os"), ("open", "io"), ("open", "cut")],
                         ids=["link_os", "open_io", "open_cut"])
def test_output_look_refused(owner, monkeypatch, shape, kind):
    book = reserved(owner, shape + kind)
    folder = Path(book.directory) / ("." + book.name + "-output")
    if shape == "link":
        from conftest import symlink_or_skip
        held = Path(book.directory) / "held"
        held.mkdir(mode=0o700)
        symlink_or_skip(held, folder, target_is_directory=True)
    else:
        target = output_path(book)
        target.parent.mkdir(mode=0o707)
        target.write_bytes(b"open-bytes\n")
        target.chmod(0o666)
    prompt = "please-review-" + shape + kind

    def start_turn(*args, **kwargs):
        if kind == "cut":
            raise KeyboardInterrupt
        if kind == "io":
            raise WakeRefusal("io")
        raise OSError("hidden-look")

    monkeypatch.setattr(launch, "start_turn", start_turn)
    if kind == "cut":
        with pytest.raises(KeyboardInterrupt):
            launch.run_review(book, "one", commands(), readers()[0], prompt, book.directory, clock=clock_at(12))
    else:
        refused = deny("stop_unconfirmed", launch.run_review, book, "one", commands(), readers()[0], prompt,
                       book.directory, clock=clock_at(12))
        assert prompt not in str(refused) and str(folder) not in str(refused)
        assert "hidden-look" not in str(refused) and "wake refused" not in str(refused)
    assert end_of(book) is None
    if shape == "open":
        assert output_path(book).read_bytes() == b"open-bytes\n"
    _no_further_start(monkeypatch, book, prompt, commands(), book.directory)


def face(pid, ticks, boot=None, namespace=None):
    seen = launch.scope()
    return {"pid": pid, "start_ticks": ticks, "boot_id": seen["boot_id"] if boot is None else boot,
            "pid_namespace": seen["pid_namespace"] if namespace is None else namespace}


def plant(book, stage, boot=None, namespace=None):
    if stage == "none":
        return None, None
    row = book.read().attempt("one")
    launcher = face(2147483001, 11, boot, namespace)
    book.record("start", {"attempt": "one", "reservation": row.reservation, "start_id": "a" * 32,
                          "launcher": launcher, "command_sha256": "c" * 64, "prompt_sha256": "d" * 64}, now=10)
    process = None
    if stage == "running":
        process = dict(launcher, pid=2147483002, start_ticks=22)
        book.record("running", {"attempt": "one", "reservation": row.reservation, "process": process}, now=10)
    return launcher, process


def scripted(monkeypatch, answers, stop=True):
    real = launch.process_identity
    signals = []

    def identity(pid):
        if pid in answers:
            found = answers[pid]
            if isinstance(found, BaseException):
                raise found
            return found
        return real(pid)

    monkeypatch.setattr(launch, "process_identity", identity)
    if stop:
        def stop_group(process):
            assert process.poll() is None and process.wait(timeout=1) is None
            signals.append(process.pid)

        monkeypatch.setattr(launch, "stop_group", stop_group)
    return signals


def prepare(owner, monkeypatch, stage, program="same", boot=None, namespace=None, name="book",
            starter="dead", stop=True):
    book = reserved(owner, name)
    launcher, process = plant(book, stage, boot, namespace)
    answers = {}
    if launcher is not None:
        if starter == "live":
            answers[launcher["pid"]] = launcher
        elif starter == "unread":
            answers[launcher["pid"]] = kernel_identity.IdentityError("unavailable")
        else:
            answers[launcher["pid"]] = None
    if process is not None:
        if program == "same":
            answers[process["pid"]] = process
        elif program == "gone":
            answers[process["pid"]] = None
        elif program == "other":
            answers[process["pid"]] = dict(process, start_ticks=process["start_ticks"] + 1)
        elif program == "unread":
            answers[process["pid"]] = kernel_identity.IdentityError("unavailable")
    signals = scripted(monkeypatch, answers, stop=stop)
    deadline = book.read().attempt("one").issued["deadline"]
    return book, signals, deadline, launcher, process


def expect_written(book, effect, state, proof, process, clock):
    end = end_of(book)
    cause = "owner_stop" if state == "superseded" else "launcher_lost"
    assert (end["state"], end["cause"], end["proof"], end["process"], end["finished_at"]) == (
        state, cause, proof, process, clock)
    assert [end[key] for key in ("verdict", "served", "returncode", "report_sha256", "report_bytes", "checkpoint")] == [None] * 6
    assert type(end["finished_at"]) is int and end["boot_id"] == launch.scope()["boot_id"]
    retry = state == "stopped"
    assert effect.settlement.retry_allowed is retry and effect.settlement.verdict == "incomplete"
    assert effect.next_action == ("request_replacement_vote" if retry else "")
    assert effect.settlement.terminal.verdict is None and effect.settlement.terminal.evidence is None
    assert effect == book.read().attempt("one").effect
    return end


def retire(book):
    events = book.read().events
    events[0]["effect"] = "c" * 64
    rewrite(Path(book.directory) / book.name, events, rebind=True)
    assert book.read().current is False


def between(book, mode, deadline):
    state = {"done": False, "effect": None}

    class Between:
        directory, name = book.directory, book.name

        def read(self):
            return book.read()

        def record(self, kind, data, *, now):
            if kind == "end" and not state["done"]:
                state["done"] = True
                row = book.read().attempt("one")
                issued = row.issued["issued_at"]
                if mode == "start":
                    book.record("start", {"attempt": "one", "reservation": row.reservation, "start_id": "b" * 32,
                                          "launcher": face(2147483011, 15), "command_sha256": "c" * 64,
                                          "prompt_sha256": "d" * 64}, now=issued)
                elif mode == "running":
                    book.record("running", {"attempt": "one", "reservation": row.reservation,
                                            "process": dict(row.start["launcher"], pid=2147483012, start_ticks=16)},
                                now=issued)
                else:
                    state["effect"] = _finish(
                        book, deadline, proof="group_gone", process=row.process, cause="verdict",
                        state="completed", verdict="accept", served=SAME)
            return book.record(kind, data, now=now)

    return Between(), state


@pytest.mark.parametrize("stage,program,confirm,when,reason,state,proof", [
    ("none", "same", False, "before", "deadline_not_reached", None, None),
    ("none", "same", False, "deadline", None, "stopped", "never_started"),
    ("none", "same", False, "supersede", None, "superseded", "never_started"),
    ("start", "same", False, "before", "start_unknown", None, None),
    ("start", "same", False, "deadline", "start_unknown", None, None),
    ("start", "same", False, "supersede", "start_unknown", None, None),
    ("start", "same", True, "before", "deadline_not_reached", None, None),
    ("start", "same", True, "deadline", None, "stopped", "owner_statement"),
    ("start", "same", True, "supersede", None, "superseded", "owner_statement"),
    ("running", "same", False, "before", "deadline_not_reached", None, None),
    ("running", "same", False, "deadline", None, "stopped", "group_gone"),
    ("running", "same", False, "supersede", None, "superseded", "group_gone"),
    ("running", "gone", False, "before", "deadline_not_reached", None, None),
    ("running", "gone", False, "deadline", None, "stopped", "group_gone"),
    ("running", "gone", False, "supersede", None, "superseded", "group_gone"),
    ("running", "same", True, "deadline", None, "stopped", "group_gone"),
])
def test_dead_starter(owner, monkeypatch, stage, program, confirm, when, reason, state, proof):
    book, signals, deadline, _launcher, process = prepare(owner, monkeypatch, stage, program=program)
    clock = deadline if when == "deadline" else deadline - 1
    options = {"supersede": when == "supersede", "owner_confirms": confirm}
    before = frozen(owner / book.name)

    def call():
        return launch.recover_review(book, "one", clock=clock_at(clock), **options)

    if reason:
        deny(reason, call)
        deny(reason, call)
        assert frozen(owner / book.name) == before
        assert (set(signals) == {process["pid"]}) if stage == "running" else signals == []
        return
    effect = call()
    expected = [process["pid"]] if stage == "running" else []
    assert signals == expected
    expect_written(book, effect, state, proof, process, clock)
    assert call() == effect and signals == expected


def test_reused_pid_gets_no_signal(owner, monkeypatch):
    book, signals, deadline, _launcher, process = prepare(owner, monkeypatch, "running", program="other")
    effect = launch.recover_review(book, "one", clock=clock_at(deadline))
    expect_written(book, effect, "stopped", "group_gone", process, deadline)
    assert signals == []
    assert launch.recover_review(book, "one", clock=clock_at(deadline)) == effect and signals == []


def test_living_starter_waits_out_the_grace(owner, monkeypatch):
    book, signals, deadline, _launcher, process = prepare(owner, monkeypatch, "running", starter="live")
    for moment in (deadline - 1, deadline, deadline + 119):
        deny("still_running", launch.recover_review, book, "one", clock=clock_at(moment))
    assert signals == [] and end_of(book) is None
    effect = launch.recover_review(book, "one", clock=clock_at(deadline + 120))
    expect_written(book, effect, "stopped", "group_gone", process, deadline + 120)
    assert signals == [process["pid"]]
    body = dict(end_of(book), cause="killed")
    deny("terminal_conflict", book.record, "end", body, now=deadline + 120)
    assert [event["kind"] for event in book.read().events].count("end") == 1
    assert launch.recover_review(book, "one", clock=clock_at(deadline + 120)) == effect
    assert signals == [process["pid"]]


def test_owner_stops_a_real_run(tmp_path, monkeypatch):
    if sys.platform != "linux":
        pytest.skip("requires a Linux process group")
    code = "import sys, time\nsys.stdin.buffer.read()\ntime.sleep(30)\n"
    command = {"birch": [sys.executable, "-c", code]}
    box = {}

    def starter(book, folder):
        try:
            box["starter"] = launch.run_review(book, "one", command, readers()[0], "please review", folder)
        except BaseException as error:
            box["error"] = error

    with real_programs(tmp_path, monkeypatch, "owner-stop", 45) as (book, folder, procs):
        worker = Thread(target=starter, args=(book, folder))
        worker.start()
        found = False
        for _ in range(200):
            try:
                row = book.read().attempt("one")
            except RunRefusal:
                row = None
            if row is not None and row.process is not None:
                found = True
                break
            time.sleep(0.05)
        assert found
        try:
            box["owner"] = launch.recover_review(book, "one", supersede=True)
        finally:
            worker.join(30)
        assert procs and procs[0].poll() is not None
    assert box.get("error") is None and box["starter"] == box["owner"]
    end = end_of(book)
    assert end["state"] == "superseded" and end["cause"] in ("owner_stop", "killed")
    assert end["verdict"] is None and end["served"] is None
    assert box["owner"].settlement.retry_allowed is False
    assert [event["kind"] for event in book.read().events].count("end") == 1


def test_group_that_stays_keeps_its_place(owner, monkeypatch):
    if os.name != "posix":
        pytest.skip("POSIX process groups required")
    book, _signals, deadline, _launcher, process = prepare(owner, monkeypatch, "running", stop=False)
    monkeypatch.setattr(launch, "os", SimpleNamespace(**{**vars(os), "killpg": lambda pid, sig: None}))
    monkeypatch.setattr(wake, "STOP_GRACE_SECONDS", 0)
    deny("stop_unconfirmed", launch.recover_review, book, "one", clock=clock_at(deadline))
    row = book.read().attempt("one")
    assert row.end is None and row.reservation and row.process == process

    def gone(pid, sig):
        raise ProcessLookupError

    monkeypatch.setattr(launch, "os", SimpleNamespace(**{**vars(os), "killpg": gone}))
    effect = launch.recover_review(book, "one", clock=clock_at(deadline))
    expect_written(book, effect, "stopped", "group_gone", process, deadline)


def test_clock_set_back_and_a_fraction(owner, monkeypatch):
    book, signals, deadline, _launcher, process = prepare(owner, monkeypatch, "running", name="behind")
    early = deadline - 1
    deny("deadline_not_reached", launch.recover_review, book, "one", clock=clock_at(early))
    deny("deadline_not_reached", launch.recover_review, book, "one", clock=clock_at(early))
    assert process["pid"] in signals and end_of(book) is None
    effect = launch.recover_review(book, "one", clock=clock_at(deadline))
    expect_written(book, effect, "stopped", "group_gone", process, deadline)
    book, signals, deadline, _launcher, process = prepare(owner, monkeypatch, "running", name="free")
    early = deadline - 1
    effect = launch.recover_review(book, "one", supersede=True, clock=clock_at(early))
    expect_written(book, effect, "superseded", "group_gone", process, early)
    assert signals == [process["pid"]] and effect.settlement.retry_allowed is False
    moved = reserved(owner, "moved-r")
    moved.record("finding", FINDING, now=30)
    effect = launch.recover_review(moved, "one", clock=clock_at(10))
    end = end_of(moved)
    assert (end["state"], end["proof"], end["verdict"]) == ("stopped", "never_started", None)
    assert end["finished_at"] >= 30 and effect.settlement.retry_allowed is True
    fraction = reserved(owner, "fraction-r")
    deadline = fraction.read().attempt("one").issued["deadline"]
    effect = launch.recover_review(fraction, "one", clock=lambda: deadline + 0.5)
    end = end_of(fraction)
    assert end["finished_at"] == deadline and type(end["finished_at"]) is int and effect.status == "settled"


def test_recovery_after_a_lost_end(owner, monkeypatch):
    lost = reserved(owner, "lost-end")
    gate = Gate(lost, {"end": launch.STORE_TRIES})
    deploy(monkeypatch)
    deny("end_not_stored", launch.run_review, gate, "one", commands(), readers()[0], "please review",
         lost.directory, clock=clock_at(12))
    assert end_of(lost) is None and lost.read().attempt("one").process is not None
    kept = reserved(owner, "kept-end")
    gate = Gate(kept, {"end": launch.STORE_TRIES}, after=True)
    deploy(monkeypatch)
    deny("end_not_stored", launch.run_review, gate, "one", commands(), readers()[0], "please review",
         kept.directory, clock=clock_at(12))
    stored = kept.read().attempt("one").end
    assert stored is not None and stored["verdict"] == "accept"
    cut = reserved(owner, "cut-end")
    deploy(monkeypatch, hook=lambda process: (_ for _ in ()).throw(KeyboardInterrupt))
    with pytest.raises(KeyboardInterrupt):
        launch.run_review(cut, "one", commands(), readers()[0], "please review", cut.directory, clock=clock_at(12))
    assert end_of(cut) is None and cut.read().attempt("one").process is not None
    scope = launch.scope()
    monkeypatch.setattr(launch, "_self", lambda: ({"pid": 1, "start_ticks": 1}, scope))
    monkeypatch.setattr(launch, "process_identity", lambda pid: None)
    stopped = []
    monkeypatch.setattr(launch, "stop_group", lambda process: stopped.append(process.pid))
    deadline = lost.read().attempt("one").issued["deadline"]
    effect = launch.recover_review(lost, "one", clock=clock_at(deadline))
    end = end_of(lost)
    assert (end["state"], end["cause"], end["proof"], end["verdict"]) == ("stopped", "launcher_lost", "group_gone", None)
    assert end["report_sha256"] is None and end["returncode"] is None and end["served"] is None
    assert effect.settlement.retry_allowed is True and stopped
    effect = launch.recover_review(kept, "one", clock=clock_at(12))
    assert effect.settlement.verdict == "accept" and kept.read().attempt("one").end == stored
    assert [event["kind"] for event in kept.read().events].count("end") == 1
    stopped.clear()
    deadline = cut.read().attempt("one").issued["deadline"]
    effect = launch.recover_review(cut, "one", supersede=True, clock=clock_at(deadline))
    end = end_of(cut)
    assert (end["state"], end["cause"], end["proof"], end["verdict"]) == ("superseded", "owner_stop", "group_gone", None)
    assert effect.settlement.retry_allowed is False and stopped
    assert [event["kind"] for event in cut.read().events].count("end") == 1


def test_outdated_journal_stops_then_refuses(owner, monkeypatch):
    book, signals, deadline, _launcher, process = prepare(owner, monkeypatch, "running", name="old-run")
    retire(book)
    before = frozen(owner / book.name)
    deny("journal_outdated", launch.recover_review, book, "one", clock=clock_at(deadline - 1))
    assert signals == [process["pid"]] and frozen(owner / book.name) == before
    for through, name in (("reserve", "old-none"), ("end", "old-end")):
        aged = _aged(owner, through, name)
        signals = scripted(monkeypatch, {})
        before = frozen(owner / name)
        deny("journal_outdated", launch.recover_review, aged, "one", clock=clock_at(12))
        assert signals == [] and frozen(owner / name) == before


def test_unknown_and_waiting_do_not_change(owner, monkeypatch):
    book = reserved(owner, "known")
    before = frozen(owner / "known")
    deny("reservation_mismatch", launch.recover_review, book, "missing", clock=clock_at(12))
    assert frozen(owner / "known") == before
    waiting = setup_run(owner, "queue", "waiting-r", doc=profile())
    before = frozen(owner / "waiting-r")
    deny("reservation_mismatch", launch.recover_review, waiting, "one", clock=clock_at(12))
    assert frozen(owner / "waiting-r") == before
    old = _aged(owner, "queue", "old-queue")
    before = frozen(owner / "old-queue")
    deny("reservation_mismatch", launch.recover_review, old, "one", clock=clock_at(12))
    deny("reservation_mismatch", launch.recover_review, old, "missing", clock=clock_at(12))
    assert frozen(owner / "old-queue") == before
    aged = _aged(owner, "reserve", "old-miss")
    before = frozen(owner / "old-miss")
    deny("reservation_mismatch", launch.recover_review, aged, "missing", clock=clock_at(12))
    assert frozen(owner / "old-miss") == before


def test_other_boot_and_namespace_signal_nothing(owner, monkeypatch):
    other = "12345678-1234-1234-1234-123456789abc"
    for stage in ("start", "running"):
        book, signals, deadline, _launcher, process = prepare(
            owner, monkeypatch, stage, boot=other, name="boot-" + stage)
        effect = launch.recover_review(book, "one", clock=clock_at(deadline))
        expect_written(book, effect, "stopped", "other_boot", process, deadline)
        assert launch.recover_review(book, "one", clock=clock_at(deadline)) == effect and signals == []
    book, signals, deadline, _launcher, process = prepare(
        owner, monkeypatch, "running", namespace="pid:[99]", name="ns-run")
    before = frozen(owner / book.name)
    deny("start_unknown", launch.recover_review, book, "one", clock=clock_at(deadline))
    assert signals == [] and frozen(owner / book.name) == before
    book, signals, deadline, _launcher, process = prepare(
        owner, monkeypatch, "running", namespace="pid:[99]", name="ns-own")
    effect = launch.recover_review(book, "one", owner_confirms=True, clock=clock_at(deadline))
    expect_written(book, effect, "stopped", "owner_statement", process, deadline)
    assert signals == []
    book, signals, deadline, _launcher, _process = prepare(
        owner, monkeypatch, "start", namespace="pid:[99]", name="ns-early")
    early = deadline - 1
    effect = launch.recover_review(book, "one", supersede=True, owner_confirms=True, clock=clock_at(early))
    expect_written(book, effect, "superseded", "owner_statement", None, early)
    assert signals == []


def test_refusal_hides_the_path_and_the_output(owner, monkeypatch):
    token = "MARKER" + "9" * 24
    book, _signals, deadline, _launcher, _process = prepare(owner, monkeypatch, "running", name="hidden")

    def explode(process):
        raise OSError(2, token, str(Path(book.directory) / token))

    monkeypatch.setattr(launch, "stop_group", explode)
    refused = deny("stop_unconfirmed", launch.recover_review, book, "one", clock=clock_at(deadline))
    assert refused.__cause__ is None and token not in str(refused) and str(book.directory) not in str(refused)
    assert end_of(book) is None and token.encode("ascii") not in b"".join(frozen(owner / book.name).values())
    book, _signals, deadline, _launcher, _process = prepare(owner, monkeypatch, "none", name="quiet")
    effect = launch.recover_review(book, "one", clock=clock_at(deadline))
    end = end_of(book)
    assert token not in str(end) and token not in str(effect)
    assert str(book.directory) not in str(end) and str(book.directory) not in str(effect)


def test_another_program_acts_between_the_read_and_the_end(owner, monkeypatch):
    book, signals, deadline, _launcher, _process = prepare(owner, monkeypatch, "none", name="gap-start")
    gate, _state = between(book, "start", deadline)
    deny("still_running", launch.recover_review, gate, "one", supersede=True, clock=clock_at(deadline))
    assert end_of(book) is None and book.read().attempt("one").start is not None and signals == []
    deny("start_unknown", launch.recover_review, book, "one", supersede=True, clock=clock_at(deadline))
    book, signals, deadline, _launcher, _process = prepare(owner, monkeypatch, "start", name="gap-run")
    gate, _state = between(book, "running", deadline)
    deny("still_running", launch.recover_review, gate, "one", owner_confirms=True, clock=clock_at(deadline))
    assert end_of(book) is None and book.read().attempt("one").process is not None and signals == []
    recorded = book.read().attempt("one").process
    effect = launch.recover_review(book, "one", clock=clock_at(deadline))
    expect_written(book, effect, "stopped", "group_gone", recorded, deadline)
    book, _signals, deadline, _launcher, _process = prepare(owner, monkeypatch, "running", name="gap-end")
    gate, state = between(book, "end", deadline)
    effect = launch.recover_review(gate, "one", clock=clock_at(deadline))
    assert effect == state["effect"] and end_of(book)["verdict"] == "accept"
    assert [event["kind"] for event in book.read().events].count("end") == 1
    assert launch.recover_review(book, "one", clock=clock_at(deadline)) == effect


def test_unreadable_identity_signals_nothing(owner, monkeypatch):
    book, signals, deadline, _launcher, _process = prepare(owner, monkeypatch, "running", program="unread")
    before = frozen(owner / book.name)
    deny("stop_unconfirmed", launch.recover_review, book, "one", clock=clock_at(deadline))
    assert signals == [] and frozen(owner / book.name) == before and end_of(book) is None
    book, signals, deadline, _launcher, _process = prepare(
        owner, monkeypatch, "running", starter="unread", name="start-id")
    before = frozen(owner / book.name)
    deny("stop_unconfirmed", launch.recover_review, book, "one", clock=clock_at(deadline - 1))
    assert signals == [] and frozen(owner / book.name) == before and end_of(book) is None


def test_journal_is_retried(owner, monkeypatch):
    book = reserved(owner, "read-busy")
    gate = Gate(book, {"read": 3}, "busy")
    gate.opened = True
    deadline = book.read().attempt("one").issued["deadline"]
    effect = launch.recover_review(gate, "one", clock=clock_at(deadline))
    assert gate.calls.count("read") == 4 and effect.settlement.retry_allowed is True
    assert end_of(book)["proof"] == "never_started"
    book = reserved(owner, "end-busy")
    gate = Gate(book, {"end": 3}, "busy")
    deadline = book.read().attempt("one").issued["deadline"]
    effect = launch.recover_review(gate, "one", clock=clock_at(deadline))
    assert gate.calls.count("end") == 4 and effect.status == "settled"
    assert [event["kind"] for event in book.read().events].count("end") == 1
    book = reserved(owner, "end-after")
    gate = Gate(book, {"end": 1}, "journal_unavailable", after=True)
    deadline = book.read().attempt("one").issued["deadline"]
    effect = launch.recover_review(gate, "one", clock=clock_at(deadline))
    assert effect.settlement.retry_allowed is True
    assert [event["kind"] for event in book.read().events].count("end") == 1
    book = reserved(owner, "end-never")
    gate = Gate(book, {"end": launch.STORE_TRIES}, "journal_unavailable")
    deadline = book.read().attempt("one").issued["deadline"]
    deny("end_not_stored", launch.recover_review, gate, "one", clock=clock_at(deadline))
    assert gate.calls.count("end") == launch.STORE_TRIES and end_of(book) is None
    book = reserved(owner, "read-stuck")
    gate = Gate(book, {"read": launch.STORE_TRIES}, "busy")
    gate.opened = True
    deny("busy", launch.recover_review, gate, "one", clock=clock_at(deadline))
    assert gate.calls.count("read") == launch.STORE_TRIES and end_of(book) is None
    book = reserved(owner, "end-other")
    gate = Gate(book, {"end": 5}, "invalid_input")
    deadline = book.read().attempt("one").issued["deadline"]
    deny("end_not_stored", launch.recover_review, gate, "one", clock=clock_at(deadline))
    assert gate.calls.count("end") == 1 and end_of(book) is None


class Closed:
    """A journal whose read must not run when the flags are refused."""

    def read(self):
        raise AssertionError("read")


@pytest.mark.parametrize("flag", ["supersede", "owner_confirms"])
@pytest.mark.parametrize("value", ["false", "", 0, 1, None, []])
def test_only_an_exact_bool_speaks_for_the_owner(flag, value):
    deny("invalid_input", launch.recover_review, Closed(), "one", **{flag: value})


@pytest.mark.parametrize("flag", ["supersede", "owner_confirms"])
@pytest.mark.parametrize("value", [True, False])
def test_exact_bool_flags_still_recover(owner, flag, value):
    book = reserved(owner, "flags")
    deadline = book.read().attempt("one").issued["deadline"]
    effect = launch.recover_review(book, "one", clock=clock_at(deadline), **{flag: value})
    state = "superseded" if flag == "supersede" and value is True else "stopped"
    expect_written(book, effect, state, "never_started", None, deadline)


class Kernel:
    """One stand-in for the group handle, the group flag, and the process number."""

    HANDLE = 17

    def __init__(self, channel, situation, moment, process, launcher, gate=None, fault=None):
        self.channel = channel
        self.fault = fault
        self.situation = situation
        self.moment = moment
        self.process = process
        self.launcher = launcher
        self.gate = gate
        self.real = None
        self.closes = []
        self.by_handle = []
        self.by_number = []
        self.open = False
        self.probed = False
        self.gated = False
        self.step = 0
        self.phase = None

    def fail(self):
        """The code None stands for a Python without the function."""
        raise AttributeError("no such function") if self.fault[1] is None else OSError(self.fault[1], "handle")

    def pidfd_open(self, pid):
        if self.fault is not None and self.fault[0] == "open":
            self.fail()
        if self.channel == "absent" or self.gate == "ended":
            raise OSError(errno.ENOSYS, "pidfd") if self.channel == "absent" else ProcessLookupError
        self.open = True
        return self.HANDLE

    def close(self, fd):
        if fd != self.HANDLE:
            raise AssertionError("unexpected descriptor")
        self.closes.append(fd)
        self.open = False

    def pidfd_send_signal(self, handle, number, info, flag):
        if handle != self.HANDLE or flag != 4:
            raise OSError(errno.EINVAL, "flag")
        if not self.probed:
            self.probed = True
            if self.fault is not None:
                self.fail()
            if self.channel == "einval":
                raise OSError(errno.EINVAL, "flag")
            return None
        if self._kind(self._begin()) == "ended":
            raise ProcessLookupError
        self.by_handle.append(number)
        return None

    def killpg(self, pid, number):
        kind = self._kind(self.phase)
        self.by_number.append((kind, number))
        if kind == "ended":
            raise ProcessLookupError
        return None

    def identity(self, pid):
        if self.launcher is not None and pid == self.launcher["pid"]:
            return None
        if pid != self.process["pid"]:
            return self.real(pid)
        if not self.gated:
            self.gated = True
            if self.gate == "stranger":
                return dict(self.process, start_ticks=self.process["start_ticks"] + 1)
            if self.gate == "unread":
                raise kernel_identity.IdentityError("unavailable")
            if self.gate == "ended":
                return None
            return self.process
        kind = self._kind(self._begin())
        if kind == "unread":
            raise kernel_identity.IdentityError("unavailable")
        if kind == "ended":
            return None
        if kind == "stranger":
            return dict(self.process, start_ticks=self.process["start_ticks"] + 1)
        return self.process

    def _begin(self):
        self.phase = ("first", "question", "second", "question")[self.step]
        self.step += 1
        return self.phase

    def _kind(self, phase):
        if self.situation == "same" or phase != self.moment:
            return "recorded"
        return self.situation


def bind_kernel(monkeypatch, kernel):
    clock = {"now": 0}

    def monotonic():
        return clock["now"]

    def sleep(seconds):
        clock["now"] += 1

    kernel.real = launch.process_identity
    monkeypatch.setattr(launch, "os", SimpleNamespace(**{
        **vars(os), "pidfd_open": kernel.pidfd_open, "killpg": kernel.killpg, "close": kernel.close}))
    monkeypatch.setattr(launch, "signal", SimpleNamespace(**{
        **vars(signal), "pidfd_send_signal": kernel.pidfd_send_signal}))
    monkeypatch.setattr(launch, "process_identity", kernel.identity)
    monkeypatch.setattr(wake, "STOP_GRACE_SECONDS", 1)
    monkeypatch.setattr(wake, "time", SimpleNamespace(**{**vars(time), "monotonic": monotonic, "sleep": sleep}))


def _route(number_path, situation, moment):
    """One question sits between the two signals. A handle ignores a reused number."""
    term, kill = signal.SIGTERM, signal.SIGKILL
    order = (("first", term), ("question", 0), ("second", kill), ("question", 0))
    handle, number, outcome = [], [], None

    def kind(phase):
        return "recorded" if situation == "same" or phase != moment else situation

    for phase, value in order:
        seen = kind(phase)
        if number_path:
            if seen == "unread":
                outcome = "refuse"
                break
            if seen == "stranger":
                outcome = "gone"
                break
            number.append((seen, value))
            if seen == "ended":
                outcome = "gone"
                break
        elif seen == "ended":
            outcome = "gone"
            break
        else:
            handle.append(value)
    else:
        outcome = "refuse"
    return outcome, handle, number


@pytest.mark.parametrize("channel", ["flag", "einval", "absent"])
@pytest.mark.parametrize("situation", ["same", "ended", "stranger", "unread"])
@pytest.mark.parametrize("moment", ["first", "question", "second"])
def test_recorded_group_follows_the_handle_or_a_fresh_look(owner, monkeypatch, channel, situation, moment):
    if os.name != "posix" or not hasattr(os, "killpg"):
        pytest.skip("POSIX process groups required")
    book, _signals, deadline, launcher, process = prepare(owner, monkeypatch, "running", stop=False)
    kernel = Kernel(channel, situation, moment, process, launcher)
    bind_kernel(monkeypatch, kernel)
    before = frozen(owner / book.name)
    outcome, handle, number = _route(channel != "flag", situation, moment)
    if outcome == "refuse":
        deny("stop_unconfirmed", launch.recover_review, book, "one", clock=clock_at(deadline))
        assert end_of(book) is None and frozen(owner / book.name) == before
    else:
        effect = launch.recover_review(book, "one", clock=clock_at(deadline))
        expect_written(book, effect, "stopped", "group_gone", process, deadline)
    assert kernel.by_handle == handle and kernel.by_number == number
    assert kernel.closes == ([] if channel == "absent" else [Kernel.HANDLE])
    assert kernel.open is False


@pytest.mark.parametrize("supersede", [False, True])
@pytest.mark.parametrize("where, code", [
    ("open", errno.EMFILE), ("open", errno.ENFILE), ("open", errno.ENOMEM), ("open", errno.EPERM),
    ("probe", errno.EPERM), ("probe", errno.ENOMEM), ("probe", errno.EBADF)])
def test_a_passing_fault_of_the_handle_sends_no_signal(owner, monkeypatch, where, code, supersede):
    if os.name != "posix" or not hasattr(os, "killpg"):
        pytest.skip("POSIX process groups required")
    book, _signals, deadline, launcher, process = prepare(owner, monkeypatch, "running", stop=False)
    kernel = Kernel("flag", "same", "first", process, launcher, fault=(where, code))
    bind_kernel(monkeypatch, kernel)
    before = frozen(owner / book.name)
    deny("stop_unconfirmed", launch.recover_review, book, "one", clock=clock_at(deadline), supersede=supersede)
    assert end_of(book) is None and frozen(owner / book.name) == before
    assert kernel.by_handle == [] and kernel.by_number == []
    assert kernel.closes == ([Kernel.HANDLE] if where == "probe" else []) and kernel.open is False


@pytest.mark.parametrize("where, code", [
    ("open", None), ("open", errno.ENOSYS), ("open", errno.EINVAL), ("open", errno.ENOENT), ("open", errno.ESRCH),
    ("probe", None), ("probe", errno.ENOSYS), ("probe", errno.EINVAL)])
def test_a_missing_handle_leads_to_the_number(owner, monkeypatch, where, code):
    if os.name != "posix" or not hasattr(os, "killpg"):
        pytest.skip("POSIX process groups required")
    book, _signals, deadline, launcher, process = prepare(owner, monkeypatch, "running", stop=False)
    kernel = Kernel("flag", "ended", "question", process, launcher, fault=(where, code))
    bind_kernel(monkeypatch, kernel)
    effect = launch.recover_review(book, "one", clock=clock_at(deadline))
    expect_written(book, effect, "stopped", "group_gone", process, deadline)
    assert kernel.by_handle == [] and kernel.by_number == [("recorded", signal.SIGTERM), ("ended", 0)]
    assert kernel.closes == ([Kernel.HANDLE] if where == "probe" else []) and kernel.open is False


def test_unreadable_identity_closes_one_handle_and_signals_nothing(owner, monkeypatch):
    if os.name != "posix" or not hasattr(os, "killpg"):
        pytest.skip("POSIX process groups required")
    book, _signals, deadline, launcher, process = prepare(owner, monkeypatch, "running", stop=False)
    kernel = Kernel("flag", "same", "first", process, launcher, gate="unread")
    bind_kernel(monkeypatch, kernel)
    before = frozen(owner / book.name)
    deny("stop_unconfirmed", launch.recover_review, book, "one", clock=clock_at(deadline))
    assert end_of(book) is None and frozen(owner / book.name) == before
    assert kernel.by_handle == [] and kernel.by_number == []
    assert kernel.closes == [Kernel.HANDLE] and kernel.open is False


@pytest.mark.parametrize("channel", ["flag", "einval", "absent"])
def test_reused_pid_closes_the_handle_and_signals_nothing(owner, monkeypatch, channel):
    if os.name != "posix" or not hasattr(os, "killpg"):
        pytest.skip("POSIX process groups required")
    book, _signals, deadline, launcher, process = prepare(owner, monkeypatch, "running", stop=False)
    kernel = Kernel(channel, "same", "first", process, launcher, gate="stranger")
    bind_kernel(monkeypatch, kernel)
    effect = launch.recover_review(book, "one", clock=clock_at(deadline))
    expect_written(book, effect, "stopped", "group_gone", process, deadline)
    assert kernel.by_handle == [] and kernel.by_number == []
    assert kernel.closes == ([] if channel == "absent" else [Kernel.HANDLE])
    assert kernel.open is False


def test_leader_that_ended_before_the_call_is_signalled_by_its_number(owner, monkeypatch):
    if os.name != "posix" or not hasattr(os, "killpg"):
        pytest.skip("POSIX process groups required")
    book, _signals, deadline, launcher, process = prepare(owner, monkeypatch, "running", stop=False)
    kernel = Kernel("flag", "ended", "first", process, launcher, gate="ended")
    bind_kernel(monkeypatch, kernel)
    effect = launch.recover_review(book, "one", clock=clock_at(deadline))
    expect_written(book, effect, "stopped", "group_gone", process, deadline)
    assert kernel.by_handle == [] and kernel.by_number == [("ended", signal.SIGTERM)]
    assert kernel.closes == [] and kernel.open is False


def test_reaped_leader_group_is_named_by_its_handle():
    if sys.platform != "linux":
        pytest.skip("requires a Linux process group")
    code = (
        "import os, sys, time\n"
        "pid = os.fork()\n"
        "if pid == 0:\n"
        "    time.sleep(60)\n"
        "    os._exit(0)\n"
        "os.write(1, b'%d\\n' % pid)\n"
        "sys.stdin.buffer.read()\n"
    )
    leader = subprocess.Popen(
        [sys.executable, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, start_new_session=True)
    child = None
    try:
        line = []

        def read_child():
            line.append(leader.stdout.readline())

        reader = Thread(target=read_child)
        reader.start()
        reader.join(5)
        assert not reader.is_alive() and line and line[0]
        child = int(line[0])
        with launch._group_of(leader.pid) as send:
            if send is None:
                pytest.skip("without the group flag")
            leader.kill()
            assert leader.wait(timeout=5) is not None
            send(0)
            send(signal.SIGKILL)
            deadline = time.time() + 5
            while time.time() < deadline:
                try:
                    os.kill(child, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.05)
            else:
                raise AssertionError("child still running")
            with pytest.raises(ProcessLookupError):
                send(0)
    finally:
        if child is not None:
            try:
                os.kill(child, signal.SIGKILL)
            except OSError:
                pass
        if leader.poll() is None:
            try:
                leader.kill()
            except OSError:
                pass
        try:
            leader.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(leader.pid, signal.SIGKILL)
        except OSError:
            pass
