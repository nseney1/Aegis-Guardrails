# SPDX-License-Identifier: Apache-2.0
"""Checked run state, admission history and competing command writers."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime
from hashlib import sha256
import errno
import json
import os
import stat
from threading import Event
from types import SimpleNamespace

import pytest

from conftest import symlink_or_skip
from aegis_core import storage_confined as storage, team_run_homes as homes, team_run_state as S
from aegis_core.team_host_plan import PLAN_FILE, plan_record
from aegis_core.team_host_registry import CLAUDE, CODEX, TEAM_HOSTS
from aegis_core.team_mailbox_primitives import MAX_BYTES
from aegis_core.team_run_config import HOME_KEYS, RunTables, TeamRunRefusal

STATE, LOCK = "team-state.json", ".state.lock"
INDEX = {"schema": "aegis.team-evidence-index/v1", "files": {}}
EARLY = {"steps": {}, "done": {}, "complete_at": None}
COMPLETE = dict(EARLY, steps={"provision": {}}, complete_at="now")
UP = {"roles": ["pilot/router", "pilot/orchestrator", "pilot/decider", "pilot/lane/review", "pilot/lane/f2"]}
ACTIONS = {
    "busy": "Retry the command with fresh state.",
    "lock_unavailable": "Check the run folder and lock ownership and permissions.",
    "unsupported_platform": "Use a platform with descriptor-relative storage and flock.",
    "init_required": "Complete init first.",
    "state_invalid": "Restore a valid state from a trusted backup.",
    "state_unreadable": "Check access to the run state.",
    "teardown_started": "Use a new run folder.",
    "invalid_update": "Supply one owned state change.",
    "plan_mismatch": "Restore the plan matching the run configuration.",
    "plan_missing": "Restore the issued plan before continuing.",
    "history_unavailable": "Check the plan and evidence history.",
    "index_invalid": "Repair the evidence index from a trusted copy.",
    "state_write_failed": "Inspect the saved state before retrying.",
    "old_run_path": "Keep both folders. Use a fresh run and fresh homes.",
    "home_write_failed": "Keep the folder and inspect the owner mark.",
    "step_uncertain": "Inspect durable records before continuing.",
    "evidence_failed": "Inspect the evidence and index before retrying.",
    "turn_log_failed": "Preserve the log and inspect the retained wake before retrying.",
}


@contextmanager
def refused(reason, place=STATE, record=True):
    with pytest.raises(S.TeamStateRefusal) as caught:
        yield
    assert_refusal(caught.value, reason, place, record)


def assert_refusal(error, reason, place=STATE, record=True):
    assert isinstance(error, S.TeamStateRefusal)
    assert isinstance(error, TeamRunRefusal)
    assert error.as_dict() == dict(status="refused", code=1, reason=reason, place=place, next_action=ACTIONS[reason])
    assert error.record_command is record
    failures = {"state_write_failed", "step_uncertain", "home_write_failed", "evidence_failed", "turn_log_failed"}
    assert error.legacy_disposition == ("failed" if reason in failures else "refused")
    assert "untrusted" not in repr(error)


def encoded(value):
    return (json.dumps(value, indent=1, sort_keys=True) + "\n").encode("utf-8")


@pytest.fixture
def make(tmp_path, monkeypatch):
    if os.name != "posix" or not storage.descriptor_supported():
        pytest.skip("requires descriptor storage and flock")
    root = tmp_path.resolve()
    monkeypatch.setattr(homes, "pwd", SimpleNamespace(getpwuid=lambda uid: SimpleNamespace(pw_dir=str(root / "user"))))
    def create(team=None, ready=True):
        doc = dict(schema="aegis.team-run/v1", run=str(root / "run"), project=str(root / "project"),
                   base="a" * 40, branch="work", roles=[], lanes=[dict(id="review", kind="reviewer")],
                   initiative=dict(id="pilot", project="app", repository="app", target_branch="dev", priority="later"),
                   recipes=dict(keep=["check"], commit_identity=dict(name="tester", email="t@localhost")),
                   preflight=dict(recipes=[], expect={}), limits={}, team=dict(model="model", reasoning="high"))
        if team:
            doc.update(schema="aegis.team-run/v2", hosts=dict(root=CODEX, team=team))
            doc[HOME_KEYS[team]] = str(root / "custom")
        config = root / "run.json"
        config.write_bytes(encoded(doc))
        run = homes.open_run(config, RunTables(("high",), (), (1, 60), root / "source"))
        if ready:
            run.mailbox_root.mkdir(parents=True)
            run.evidence.mkdir()
            (run.evidence / "index.json").write_bytes(encoded(INDEX))
            run.state_path.write_bytes(encoded(dict(init=COMPLETE, custody=S.custody(run), root={"session": "old"},
                                                    logins={kind: {"id": kind} for kind in TEAM_HOSTS},
                                                    operations={"review": {"id": "other"}})))
        return run
    previous = os.environ.get("HOME")
    os.environ["HOME"] = str(root / "home")
    try:
        yield create
    finally:
        os.environ.pop("HOME", None)
        if previous is not None:
            os.environ["HOME"] = previous


def issue(run):
    plan = plan_record(run.id, **run.hosts, stand_ins={run.endpoint("front-door"): CLAUDE},
                       config_sha256=sha256(run.config_path.read_bytes()).hexdigest())
    (run.base / PLAN_FILE).write_bytes(encoded(plan))
    return dict(admission=sha256(encoded(plan)).hexdigest(), front_door_host=CLAUDE)


HISTORICAL = dict(admission=S.PROVEN_ABSENT, front_door_host=CLAUDE)


@pytest.mark.parametrize("team", [None, *TEAM_HOSTS])
def test_reader(make, team):
    run = make(team, False)
    keys = {"run", "project", "base", "branch", "initiative", "lanes", "roles", "source", HOME_KEYS[CODEX]}
    if team:
        keys.update(("hosts", HOME_KEYS[team]))
    assert S.custody(run) == {k: run.document.get(k) for k in keys}
    assert not S.init_complete(None)
    for missing in ("folder", "leaf"):
        assert S.load_state(run) is None
        with refused("init_required", record=False):
            S.current_state(run, record_command=False)
        with refused("init_required"):
            S.require_init(run)
        if missing == "folder":
            run.run.mkdir()
    with refused("state_invalid", record=False):
        S.require_init(run, state={}, record_command=False)
    path = run.state_path
    value = dict(init=COMPLETE, custody=S.custody(run), extra="é")
    value["pad"] = "a" * (MAX_BYTES - len(encoded(dict(value, pad=""))))
    path.write_bytes(S.as_json(value))
    assert path.read_bytes() == encoded(value) and path.stat().st_size == MAX_BYTES
    assert S.load_state(run) == S.require_init(run) == value
    for raw in (encoded(value) + b" ", b"\xff", b'{"init":{},"init":{}}', b"[" * 33 + b"]" * 33,
                b'{"init":{},"v":NaN}', b'{"init":[]}', b'{"init":{},"down":0}', b'{"init":{"complete_at":1}}'):
        path.write_bytes(raw)
        with refused("state_invalid"):
            S.load_state(run)
        with refused("state_invalid", record=False):
            S.current_state(run, record_command=False)
    path.unlink()
    symlink_or_skip(run.config_path, path)
    with refused("state_invalid"):
        S.load_state(run)


def test_encoding():
    cycle = []
    cycle.append(cycle)
    for value, limit in (({}, True), ({}, 0), ({}, 2), ({1: 2}, 99), (cycle, 500), ((1,), 50),
                         (float("nan"), 20), (set(), 50), ({"v": "\ud800"}, 50)):
        with refused("state_invalid", "record"):
            S.as_json(value, limit=limit, place="record")
    assert S.as_json({}, limit=3) == b"{}\n"


def test_unsupported(monkeypatch):
    monkeypatch.setattr(S, "descriptor_supported", lambda: False)
    with refused("unsupported_platform", PLAN_FILE, False):
        S.require_owner_plan(None, {}, front_door_host=CLAUDE)
    with refused("unsupported_platform", LOCK, False), S.state_lock(None):
        pytest.fail("unsupported state lock")


def test_io(make, monkeypatch):
    run = make()
    def unavailable(*args):
        raise OSError(errno.ENOSYS, "untrusted")
    with refused("state_unreadable", record=False):
        monkeypatch.setattr(storage, "os", SimpleNamespace(**{**vars(os), "read": unavailable}))
        S.current_state(run, record_command=False)
    monkeypatch.setattr(S, "flock", unavailable)
    with refused("unsupported_platform", "", False), S.writer_lock(run.run, "turn"):
        pytest.fail("unsupported flock")


@pytest.mark.parametrize("mask", [0, 2, 0o22, 0o77, 0o777])
def test_private(make, mask):
    run = make(ready=False)
    run.run.mkdir()
    lock, initial = run.run / LOCK, dict(init=EARLY)
    with S.writer_lock(run.run, "init"):
        previous = os.umask(mask)
        try:
            assert S.save_state(run, initial) is None
            assert run.state_path.read_bytes() == encoded(initial)
            assert stat.S_IMODE(run.state_path.stat().st_mode) == 0o600
            info = lock.stat()
            assert stat.S_IMODE(info.st_mode) == 0o600 and info.st_uid == os.getuid()
            with S.state_lock(run) as held:
                assert os.path.samestat(os.fstat(held.fd), run.run.stat())
            run.state_path.chmod(0o664)
            new = dict(EARLY, pending="step")
            result = S.update_state(run, slot="init", value=new, expected_init=EARLY, admission=S.PRE_PROVISION)
        finally:
            os.umask(previous)
    assert result == S.current_state(run) == dict(init=new)
    assert run.state_path.read_bytes() == encoded(result) and stat.S_IMODE(run.state_path.stat().st_mode) == 0o600
    assert os.path.samestat(info, lock.stat())


def compete(monkeypatch, first, second):
    waiting, entered, flock = Event(), Event(), S.flock
    def pause(*args, **kwargs):
        waiting.set()
        assert entered.wait(5)
        return os.write(*args, **kwargs)
    def acquire(*args, **kwargs):
        if waiting.is_set():
            entered.set()
        return flock(*args, **kwargs)

    monkeypatch.setattr(storage, "os", SimpleNamespace(**{**vars(os), "write": pause}))
    monkeypatch.setattr(S, "flock", acquire)
    with ThreadPoolExecutor(2) as pool:
        leader = pool.submit(first)
        assert waiting.wait(5)
        follower = pool.submit(second)
        leader.result(timeout=10)
        return follower.result(timeout=10)


def test_first(make, monkeypatch):
    run = make(ready=False)
    run.run.mkdir()
    with S.state_lock(run):
        pass
    winner = dict(init=EARLY, id=1)
    with refused("busy"):
        compete(monkeypatch, lambda: S.save_state(run, winner), lambda: S.save_state(run, dict(winner, id=2)))
    assert run.state_path.read_bytes() == encoded(winner)


def test_sync(make, monkeypatch):
    run = make()
    before = S.current_state(run)
    for after in (False, True):
        def interrupt(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode) == after:
                raise OSError("untrusted")
            os.fsync(fd)
        monkeypatch.setattr(storage, "os", SimpleNamespace(**{**vars(os), "fsync": interrupt}))
        with refused("state_write_failed"):
            S.update_state(run, slot="up", value=UP, **HISTORICAL)
        assert run.state_path.read_bytes() == encoded(dict(before, up=UP) if after else before)


@pytest.mark.parametrize("team", [None, *TEAM_HOSTS])
def test_plan(make, team, monkeypatch):
    run = make(team)
    plan, index = run.base / PLAN_FILE, run.evidence / "index.json"
    state, unavailable = S.current_state(run), "history_unavailable"
    mismatch = "plan_mismatch" if team else unavailable
    def check(prior=None, front=CLAUDE):
        return S.require_owner_plan(run, state, front_door_host=front, prior_sha256=prior)

    if team:
        with refused(mismatch, PLAN_FILE, False):
            check()
    else:
        assert check() == (None, None)
        sessions = run.base / "sessions"
        sessions.touch()
        with refused(unavailable, PLAN_FILE, False):
            check()
        sessions.unlink()
        for witness in ("sessions", "prior", "marker", "index", "copy"):
            if witness == "sessions":
                sessions.mkdir()
            if witness == "marker":
                state["host_plan_issued"] = True
            if witness == "index":
                index.write_bytes(encoded(dict(INDEX, files={PLAN_FILE: {}})))
            if witness == "copy":
                (run.evidence / PLAN_FILE).touch()
            with refused("plan_missing", PLAN_FILE, False):
                check("a" * 64 if witness == "prior" else None)
            if sessions.exists():
                sessions.rmdir()
            state.pop("host_plan_issued", None)
            index.write_bytes(encoded(INDEX))
            (run.evidence / PLAN_FILE).unlink(missing_ok=True)
        for data, reason in ((b"\xff", "index_invalid"), (b"{bad}", "index_invalid"),
                             (b'{"a":1,"a":2}', unavailable), (b"{}", unavailable)):
            index.write_bytes(data)
            with refused(reason, PLAN_FILE, reason == "index_invalid"):
                check()
            with refused(unavailable, PLAN_FILE, False):
                check("a" * 64)
        index.rename(run.run / "copy")
        run.evidence.rmdir()
        with refused(unavailable, PLAN_FILE, False):
            check()
    digest = issue(run)["admission"]
    assert check(digest) == check() == (json.loads(plan.read_bytes()), digest)
    for prior, front, reason in (("a" * 64, CLAUDE, mismatch), (None, CODEX, mismatch),
                                 ("", CLAUDE, unavailable), (None, [], unavailable)):
        with refused(reason, PLAN_FILE, False):
            check(prior, front)
    state["host_plan_issued"] = 1
    with refused(unavailable, PLAN_FILE, False):
        check()
    del state["host_plan_issued"]
    for fault, reason in (("changed", "busy"), ("unsupported", "unsupported_platform")):
        def fail(fd, size):
            raise storage.ConfinedFileError(fault)
        with refused(reason, PLAN_FILE, False):
            monkeypatch.setattr(storage, "os", SimpleNamespace(**{**vars(os), "read": fail}))
            check()
    monkeypatch.setattr(storage, "os", os)
    if team:
        for raw, reason in ((b"new", mismatch), (b"", unavailable)):
            run.config_path.write_bytes(raw)
            with refused(reason, PLAN_FILE, False):
                check()
    plan.write_bytes(b"{}")
    with refused(unavailable, PLAN_FILE, False):
        check()


def test_changed(make, monkeypatch):
    run = make()
    path = run.state_path
    path.unlink()
    assert S.load_state(run) is None
    path.write_bytes(encoded(dict(init=COMPLETE)))
    assert S.require_init(run) == dict(init=COMPLETE)
    for locked in (False, True):
        replacement = encoded(dict(init=COMPLETE, locked=locked))
        def swap(fd, size):
            other = run.run / "next"
            other.write_bytes(replacement)
            other.replace(path)
            return os.read(fd, size)
        with refused("busy", record=locked):
            monkeypatch.setattr(storage, "os", SimpleNamespace(**{**vars(os), "read": swap}))
            if locked:
                S.update_state(run, slot="root", value={}, **HISTORICAL)
            else:
                with S.writer_lock(run.run, "up", shared=True, admit=run):
                    pytest.fail("admitted changed state")
        assert path.read_bytes() == replacement
    monkeypatch.setattr(storage, "os", os)
    issue(run)
    with refused("busy", PLAN_FILE, False):
        S.update_state(run, slot="root", value={}, **HISTORICAL)
    assert path.read_bytes() == replacement


@pytest.mark.parametrize("phase", ["pid", "finish", "start", "final_reload", "id", "session"])
def test_peers(make, monkeypatch, phase):
    run = make(CLAUDE)
    proof = issue(run)
    before = S.require_init(run)
    root = {"session": "root-" + phase, "id": phase}
    up = dict(UP, phase=phase)
    S.update_state(run, slot="logins", kind=CLAUDE, value=None, **proof)
    result = compete(monkeypatch, lambda: S.update_state(run, slot="root", value=root, **proof),
                     lambda: S.update_state(run, slot="up", value=up, **proof))
    expected = dict(before, root=root, up=up, logins={CODEX: before["logins"][CODEX]})
    assert S.current_state(run) == result == expected
    assert run.state_path.read_bytes() == encoded(expected)


@pytest.mark.parametrize("governed", [False, True])
def test_commands(make, governed):
    run = make()
    before = S.current_state(run)
    proof = issue(run) if governed else HISTORICAL
    for command, folder in (("root", run.mailbox_root), ("up", run.base.parent)):
        with S.writer_lock(run.run, command, shared=True, admit=run) as current, S.writer_lock(folder, command):
            assert current == before
            for path, peer in ((run.run, "down"), (folder, command)):
                with refused("busy", "", False), S.writer_lock(path, peer):
                    pytest.fail("competing writer")
    if governed:
        for phase in ("intent", "pid"):
            with S.writer_lock(run.run, "approve", admit=run):
                for peer in ("turn", "up"):
                    with refused("busy", "", peer == "turn"), S.writer_lock(run.run, peer, shared=True):
                        pytest.fail(phase)
                assert S.current_state(run) == before
    else:
        with S.writer_lock(run.run, "turn", shared=True, admit=run) as first:
            with S.writer_lock(run.run, "turn", shared=True, admit=run) as second:
                for state in (first, second):
                    assert S.require_owner_plan(run, state, front_door_host=CLAUDE) == (None, None)
        with S.writer_lock(run.run, "root"):
            S.update_state(run, slot="root", value={}, **proof)
        assert S.require_init(run) == dict(before, root={})


def test_exclusion(make, monkeypatch):
    run = make(ready=False)
    run.run.mkdir()
    with S.writer_lock(run.run, "init"):
        S.save_state(run, dict(init=EARLY))
        with refused("busy", "", False), S.writer_lock(run.run, "init"):
            pytest.fail("second init")
    with pytest.raises(OSError, match="body"), S.writer_lock(run.run):
        raise OSError("body")
    lock = run.run / LOCK
    for defect in ("owner", "mode", "hard", "link"):
        if defect == "mode":
            lock.chmod(0o644)
        if defect == "hard":
            lock.chmod(0o600)
            os.link(lock, run.run / "other")
        if defect == "link":
            lock.unlink()
            symlink_or_skip(run.state_path, lock)
        before = lock.lstat()
        with refused("lock_unavailable", LOCK, False):
            if defect == "owner":
                monkeypatch.setattr(S, "os", SimpleNamespace(**{**vars(os), "getuid": lambda: os.getuid() + 1}))
            with S.state_lock(run):
                pytest.fail(defect)
        monkeypatch.setattr(S, "os", os)
        assert lock.lstat() == before


def test_progress(make):
    run = make()
    path = run.state_path
    for delta in (dict(slot="bad"), dict(slot="up", kind=CODEX), dict(slot="root", expected_init={}),
                  dict(slot="up", value=None), dict(slot="root", value={"bad": set()}), dict(slot="down"),
                  dict(slot="down", value={"other": 1}), dict(slot="down", value={"done": []}),
                  dict(slot="down", value={"started_at": ""}), dict(slot="down", value={"done": {}}),
                  dict(slot="logins"), dict(slot="logins", kind=[]), dict(slot="logins", kind=CLAUDE),
                  dict(slot="init", expected_init=COMPLETE, value=COMPLETE), dict(slot="up", admission=""),
                  dict(slot="root", front_door_host=None), dict(slot="up", admission=S.PRE_PROVISION, front_door_host=None)):
        old = path.read_bytes()
        with refused("invalid_update"):
            S.update_state(run, **{**HISTORICAL, "value": {}, **delta})
        assert old == path.read_bytes()
    with pytest.raises(TypeError):
        S.update_state(run, slot="up", value={}, extra=True, **HISTORICAL)
    for bad in (dict(logins=[]), dict(down={"done": []}), dict(init={"steps": []})):
        path.write_bytes(encoded({"init": COMPLETE, **bad}))
        with refused("state_invalid"):
            S.update_state(run, slot="logins", kind=CODEX, value={}, **HISTORICAL)
    path.write_bytes(encoded(dict(init=EARLY)))
    pending = dict(EARLY, pending="work")
    provision = dict(EARLY, steps={"provision": {}})
    early = dict(admission=S.PRE_PROVISION)
    with S.writer_lock(run.run, "init"):
        def advance(old, value, proof):
            return S.update_state(run, slot="init", value=value, expected_init=old, **proof)
        assert advance(EARLY, pending, early) == dict(init=pending)
        with refused("busy"):
            advance(EARLY, pending, early)
        with refused("invalid_update"):
            advance(pending, provision, early)
        proof = issue(run)
        assert advance(pending, provision, proof) == dict(init=provision, host_plan_issued=True)
        with refused("invalid_update"):
            advance(provision, dict(provision, pending="next"), early)
        assert path.read_bytes() == encoded(dict(init=provision, host_plan_issued=True))
        path.write_bytes(encoded(dict(init=provision)))
        with refused("invalid_update"):
            advance(provision, dict(provision, pending="next"), early)
        assert advance(provision, COMPLETE, proof) == dict(init=COMPLETE)
        path.write_bytes(encoded(dict(init=provision, host_plan_issued=True)))
        assert advance(provision, COMPLETE, proof) == dict(init=COMPLETE, host_plan_issued=True)
    assert S.update_state(run, slot="logins", kind=CODEX, value=None, **proof) == S.require_init(run)
    assert S.update_state(run, slot="logins", kind=CODEX, value={}, **proof)["logins"] == {CODEX: {}}
    for initial, admission in ((EARLY, early), (COMPLETE, proof)):
        path.write_bytes(encoded(dict(init=initial, down={"extra": 1})))
        with S.writer_lock(run.run, "down"):
            for key in ("first", "next"):
                S.update_state(run, slot="down", value=dict(started_at=key, done={key: {}}), **admission)
        assert S.current_state(run)["down"] == dict(extra=1, started_at="first", done={"first": {}, "next": {}})
    for down in (dict(started_at="now"), dict(done={"first": {}})):
        path.write_bytes(encoded(dict(init=COMPLETE, down=down)))
        with refused("teardown_started"):
            S.require_init(run)


def descriptor_count():
    for directory in ("/proc/self/fd", "/dev/fd"):
        if os.path.isdir(directory):
            return len(os.listdir(directory))
    return None


def verify_retry(run, expected, count):
    assert descriptor_count() == count
    assert run.state_path.read_bytes() == encoded(expected)
    retry = dict(session="retry")
    assert S.update_state(run, slot="root", value=retry, **HISTORICAL) == dict(expected, root=retry)
    assert run.state_path.read_bytes() == encoded(dict(expected, root=retry))
    assert descriptor_count() == count


def displace(lock, replacement):
    if replacement:
        # Keep the old inode private with one link so metadata alone cannot detect the change.
        lock.rename(lock.with_name("former"))
        lock.touch(mode=0o600)
        lock.chmod(0o600)
    else:
        lock.unlink()


@pytest.mark.parametrize("first", [False, True], ids=["update", "save"])
@pytest.mark.parametrize("replacement", [False, True], ids=["remove", "replace"])
def test_peer_takes_lock_name(make, monkeypatch, first, replacement):
    run = make()
    expected = dict(S.current_state(run), up=UP)
    if first:
        run.state_path.unlink()
    count = descriptor_count()
    completed = []

    def observe(name, *args, **kwargs):
        # Pause after initial lock observation for creation, or in history admission after the locked read.
        if name == (LOCK if first else "sessions") and not completed:
            previous = os.stat(name, *args, **kwargs) if first else None
            displace(run.run / LOCK, replacement)
            monkeypatch.setattr(S, "os", os)
            if first:
                S.save_state(run, expected)
            else:
                assert S.update_state(run, slot="up", value=UP, **HISTORICAL) == expected
            completed.append(run.state_path.read_bytes())
            if first:
                return previous
        return os.stat(name, *args, **kwargs)

    monkeypatch.setattr(S, "os", SimpleNamespace(**{**vars(os), "stat": observe}))
    with refused("lock_unavailable", LOCK, False):
        if first:
            S.save_state(run, dict(init=EARLY))
        else:
            S.update_state(run, slot="root", value={"session": "stale"}, **HISTORICAL)
    assert completed == [encoded(expected)]
    verify_retry(run, expected, count)


@pytest.mark.parametrize("action,fault", [
    (action, fault) for action in ("update", "save", "lock")
    for fault in ("move", "remove", "replace", "close", "sync_close") if (action, fault) != ("lock", "sync_close")
])
def test_transaction_exit(make, monkeypatch, action, fault):
    run = make()
    expected = S.current_state(run)
    if action == "save":
        run.state_path.unlink()
    if action != "lock":
        expected["up"] = UP
    count = descriptor_count()
    moved = run.run.with_name("moved")
    events = []

    def disturb():
        if fault == "move":
            run.run.rename(moved)
        elif fault in ("remove", "replace"):
            displace(run.run / LOCK, fault == "replace")

    def sync(fd):
        os.fsync(fd)
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            events.append("published")
            disturb()
            if fault == "sync_close":
                raise OSError("untrusted sync")

    def close(fd):
        os.close(fd)
        events.append("closed")
        if fault in ("close", "sync_close"):
            raise OSError("untrusted close")

    monkeypatch.setattr(storage, "os", SimpleNamespace(**{**vars(os), "fsync": sync}))
    monkeypatch.setattr(S, "os", SimpleNamespace(**{**vars(os), "close": close}))
    if action == "lock":
        with refused("lock_unavailable", LOCK, False), S.state_lock(run) as held:
            assert os.path.samestat(os.fstat(held.fd), run.run.stat())
            disturb()
        assert events == ["closed"]
    else:
        with refused("state_write_failed"):
            if action == "save":
                S.save_state(run, expected)
            else:
                S.update_state(run, slot="up", value=UP, **HISTORICAL)
        assert events == ["published", "closed"]
    monkeypatch.setattr(S, "os", os)
    monkeypatch.setattr(storage, "os", os)
    if fault == "move":
        assert (moved / STATE).read_bytes() == encoded(expected)
        moved.rename(run.run)
    verify_retry(run, expected, count)


@pytest.mark.parametrize("action", ["update", "save"])
@pytest.mark.parametrize("failure", [KeyboardInterrupt, MemoryError, OSError])
@pytest.mark.parametrize("name", ["intact", "remove", "replace"])
@pytest.mark.parametrize("stage,close_fails", [("read", True), ("sync", False), ("sync", True)],
                         ids=["read-close", "sync", "sync-close"])
def test_interrupted_publication(make, monkeypatch, action, failure, name, stage, close_fails):
    run = make()
    before = S.current_state(run)
    after = dict(before, up=UP)
    if action == "save" and stage == "sync":
        run.state_path.unlink()
    count = descriptor_count()
    error = failure("untrusted")
    events = []

    def interrupt(point):
        events.append(point)
        if name != "intact":
            displace(run.run / LOCK, name == "replace")
        raise error

    def read(fd, size):
        if stage == "read" and os.path.samestat(os.fstat(fd), run.state_path.stat()):
            interrupt("read")
        return os.read(fd, size)

    def observe(leaf, *args, **kwargs):
        info = os.stat(leaf, *args, **kwargs)
        # Creation has no state read. Interrupt the locked metadata read before publication.
        if stage == "read" and action == "save" and leaf == LOCK:
            interrupt("read")
        return info

    def sync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            assert run.state_path.read_bytes() == encoded(after)
            interrupt("sync")
        os.fsync(fd)

    def close(fd):
        os.close(fd)
        events.append("close")
        if close_fails:
            raise OSError("untrusted close")

    monkeypatch.setattr(storage, "os", SimpleNamespace(**{**vars(os), "read": read, "fsync": sync}))
    monkeypatch.setattr(S, "os", SimpleNamespace(**{**vars(os), "stat": observe, "close": close}))
    with pytest.raises((failure, S.TeamStateRefusal)) as caught:
        if action == "save":
            S.save_state(run, after)
        else:
            S.update_state(run, slot="up", value=UP, **HISTORICAL)
    monkeypatch.setattr(S, "os", os)
    monkeypatch.setattr(storage, "os", os)
    assert events == [stage, "close"]
    verify_retry(run, before if stage == "read" else after, count)
    if stage == "read":
        assert_refusal(caught.value, "lock_unavailable", LOCK, False)
    elif failure is OSError or close_fails or name != "intact":
        assert_refusal(caught.value, "state_write_failed")
    else:
        assert caught.value is error


@pytest.mark.parametrize("unsafe", [False, True])
def test_unwritten_close(make, monkeypatch, unsafe):
    run = make()
    expected = S.current_state(run)
    count = descriptor_count()
    if unsafe:
        run.state_path.rename(run.run / "original")
        run.state_path.mkdir()

    def close(fd):
        os.close(fd)
        raise OSError("untrusted close")

    monkeypatch.setattr(S, "os", SimpleNamespace(**{**vars(os), "close": close}))
    with refused("lock_unavailable", LOCK, False):
        S.save_state(run, dict(init=EARLY))
    monkeypatch.setattr(S, "os", os)
    if unsafe:
        run.state_path.rmdir()
        (run.run / "original").rename(run.state_path)
    verify_retry(run, expected, count)


@pytest.mark.parametrize("close_error", [False, True])
@pytest.mark.parametrize("failure", [KeyboardInterrupt, OSError])
def test_state_lock_body(make, monkeypatch, failure, close_error):
    run = make()
    expected = S.current_state(run)
    count = descriptor_count()
    error = failure("body")
    def close(fd):
        os.close(fd)
        if close_error:
            raise OSError("untrusted close")
    monkeypatch.setattr(S, "os", SimpleNamespace(**{**vars(os), "close": close}))
    with pytest.raises(failure) as caught, S.state_lock(run):
        raise error
    assert caught.value is error
    monkeypatch.setattr(S, "os", os)
    verify_retry(run, expected, count)


@pytest.mark.parametrize("base, other", ((1, True), (1, 1.0), (0, False)))
def test_init_expectation_sees_types(make, base, other):
    run = make()
    path, early = run.state_path, dict(admission=S.PRE_PROVISION)
    first = dict(EARLY, steps={"probe": {"ok": base}})
    changed = dict(EARLY, steps={"probe": {"ok": other}})
    path.write_bytes(encoded(dict(init=first)))
    with S.writer_lock(run.run, "init"):
        S.update_state(run, slot="init", value=changed, expected_init=first, **early)
        with refused("busy"):
            S.update_state(run, slot="init", value=dict(first, pending="work"), expected_init=first, **early)
        assert path.read_bytes() == encoded(dict(init=changed))
        S.update_state(run, slot="init", value=dict(changed, pending="work"), expected_init=changed, **early)
    assert path.read_bytes() == encoded(dict(init=dict(changed, pending="work")))


def check_stamp(stamp):
    assert len(stamp) == 27
    datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S.%fZ")


def test_resume_all_homes(make):
    run = make(CLAUDE)
    alias = run.run.parent / "alias"
    symlink_or_skip(run.run, alias, True)
    run.document["run"] = str(alias)
    first, last = run.checked_homes.values()
    last.mkdir()
    mark = last / homes.OWNER_MARK
    mark.write_bytes(encoded(dict(run=str(alias), initiative=run.id)))
    state = dict(init=dict(EARLY, steps={"codex-home": {}}))
    run.state_path.write_bytes(encoded(state))
    index = run.evidence / "index.json"
    original = mark.read_bytes()
    display = {str(alias): "old", str(run.run): "new"}.__getitem__
    with S.writer_lock(run.run, "init"):
        for operation in (S.check_resume, S.step_homes):
            with pytest.raises(S.TeamStateRefusal) as caught:
                operation(run, display=display)
            assert_refusal(caught.value, "old_run_path", "", False)
            assert caught.value.run_paths == ("old", "new")
            assert not first.exists() and mark.read_bytes() == original
            assert run.state_path.read_bytes() == encoded(state) and index.read_bytes() == encoded(INDEX)
        for data, reason in ((None, "home_unmarked"), (b"{", "home_foreign"),
                             (encoded(dict(run=str(alias), initiative="foreign")), "home_foreign")):
            if data is None:
                mark.unlink()
            else:
                mark.write_bytes(data)
            with pytest.raises(homes.TeamHomeRefusal) as error:
                S.step_homes(run, display=display)
            assert error.value.reason == reason and not first.exists()


def test_home_creation(make):
    run = make(CLAUDE, False)
    run.run.mkdir()
    first, last = run.checked_homes.values()
    alias = first.parent / "alias"
    symlink_or_skip(first.parent, alias, True)
    run.homes[CLAUDE] = alias / first.name
    with S.writer_lock(run.run, "init"):
        expected = {HOME_KEYS[CLAUDE]: str(first), HOME_KEYS[CODEX]: str(last)}
        assert S.step_homes(run, display=str) == expected
        for home in (first, last):
            assert stat.S_IMODE(home.stat().st_mode) == 0o700
            mark = home / homes.OWNER_MARK
            stamp = json.loads(mark.read_bytes())["created_at"]
            check_stamp(stamp)
            assert mark.read_bytes() == encoded(dict(run=str(run.run), initiative=run.id, created_at=stamp))
        before = [(p / homes.OWNER_MARK).stat() for p in (first, last)]
        assert S.check_resume(run, display=str) is None
        assert S.step_homes(run, display=str) == expected
        assert before == [(p / homes.OWNER_MARK).stat() for p in (first, last)]


def test_home_mode_without_nofollow_chmod(make, monkeypatch):
    run = make()
    home = run.checked_homes[CODEX]

    def unsupported(path, mode, *, dir_fd=None, follow_symlinks=True):
        raise NotImplementedError("chmod: follow_symlinks unavailable on this platform")

    def inherited(name, mode, *, dir_fd=None):
        os.mkdir(name, mode, dir_fd=dir_fd)
        home.chmod(0o755)

    monkeypatch.setattr(S, "os", SimpleNamespace(**{**vars(os), "chmod": unsupported, "mkdir": inherited}))
    with S.writer_lock(run.run, "init"):
        assert S.step_homes(run, display=str) == {HOME_KEYS[CODEX]: str(home)}
        assert stat.S_IMODE(home.stat().st_mode) == 0o700
        assert json.loads((home / homes.OWNER_MARK).read_bytes())["run"] == str(run.run)


@pytest.mark.parametrize("call", ["mkdir", "open", "fchmod", "mark"])
def test_failed_home_creation_can_be_repeated(make, monkeypatch, call):
    if call == "mkdir" and not os.geteuid():
        pytest.skip("root can open the folder")
    run = make(CLAUDE)
    first, last = run.checked_homes.values()
    publish = S.write_atomic

    def without_rights(name, mode, *, dir_fd=None):  # the mode that a umask of 0700 leaves
        os.mkdir(name, mode, dir_fd=dir_fd)
        first.chmod(0)

    def failing(*args, **kwargs):
        raise OSError(errno.EMFILE, "untrusted")

    with S.writer_lock(run.run, "init"):
        monkeypatch.setattr(S, "write_atomic", failing if call == "mark" else publish)
        monkeypatch.setattr(S, "os", SimpleNamespace(**{
            **vars(os), "mkdir": without_rights if call == "mkdir" else os.mkdir,
            "open": failing if call == "open" else os.open, "fchmod": failing if call == "fchmod" else os.fchmod}))
        with refused("home_write_failed", ""):
            S.step_homes(run, display=str)
        assert not first.exists() and not last.exists()
        monkeypatch.setattr(S, "os", os)
        monkeypatch.setattr(S, "write_atomic", publish)
        S.step_homes(run, display=str)
    for home in (first, last):
        assert stat.S_IMODE(home.stat().st_mode) == 0o700 and (home / homes.OWNER_MARK).is_file()


def test_home_exchanged_for_a_link(make, monkeypatch):
    run = make()
    home = run.checked_homes[CODEX]
    other = run.run.parent / "other"
    other.mkdir()
    other.chmod(0o755)

    def exchanged(name, mode, *, dir_fd=None):
        symlink_or_skip(other, home, True)

    monkeypatch.setattr(S, "os", SimpleNamespace(**{**vars(os), "mkdir": exchanged}))
    with S.writer_lock(run.run, "init"):
        with refused("home_write_failed", ""):
            S.step_homes(run, display=str)
    assert stat.S_IMODE(other.stat().st_mode) == 0o755 and not list(other.iterdir())


def test_racing_mark(make, monkeypatch):
    run = make()
    home = run.checked_homes[CODEX]
    mark = home / homes.OWNER_MARK

    def race(*args, **kwargs):
        os.fchmod(*args, **kwargs)
        mark.write_bytes(b"peer")

    monkeypatch.setattr(S, "os", SimpleNamespace(**{**vars(os), "fchmod": race}))
    with S.writer_lock(run.run, "init"):
        with refused("home_write_failed", ""):
            S.step_homes(run, display=str)
        assert mark.read_bytes() == b"peer"
        with pytest.raises(homes.TeamHomeRefusal, match="home_foreign"):
            S.step_homes(run, display=str)


def test_once_interruption(make):
    import fcntl
    run = make()
    run.state_path.write_bytes(encoded(dict(init=EARLY)))
    calls = []

    def interrupt():
        calls.append(1)
        assert S.current_state(run)["init"] == dict(EARLY, pending="work")
        with (run.run / LOCK).open("rb") as stream:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        raise RuntimeError("interrupted")

    with S.writer_lock(run.run, "init"):
        with pytest.raises(RuntimeError, match="^interrupted$"):
            S.once(run, "work", interrupt, admission=S.PRE_PROVISION)
        for key in ("work", "other"):
            with refused("step_uncertain", ""):
                S.once(run, key, interrupt, admission=S.PRE_PROVISION)
        for operation in (S.check_resume, S.step_homes):
            with refused("step_uncertain", ""):
                operation(run, display=str)
        assert not run.checked_homes[CODEX].exists()
        assert calls == [1] and run.state_path.read_bytes() == encoded(dict(init=dict(EARLY, pending="work")))


@pytest.mark.parametrize("governed", [False, True])
def test_once_completion(make, governed):
    run = make()
    path = run.state_path
    init = dict(EARLY, steps={"provision": {}}, extra=1)
    path.write_bytes(encoded(dict(init=init, peer=1)))
    proof = issue(run) if governed else HISTORICAL
    calls = []

    def action():
        calls.append(1)
        path.write_bytes(encoded(dict(S.current_state(run), peer=2)))
        return {"receipt": 5}

    with S.writer_lock(run.run, "init"):
        for _ in range(2):
            assert S.once(run, "work", action, **proof) == {"receipt": 5}
        assert calls == [1]
        stamp = S.once(run, "stamp", lambda: None, **proof)
        check_stamp(stamp["at"])
        done = dict(work={"receipt": 5}, stamp=stamp)
        assert path.read_bytes() == encoded(dict(init=dict(init, done=done), peer=2))

        def compete_for_init():
            state = S.current_state(run)
            state["init"]["extra"] = True
            path.write_bytes(encoded(state))

        with refused("busy"):
            S.once(run, "next", compete_for_init, **proof)
        assert path.read_bytes() == encoded(dict(init=dict(init, done=done, extra=True, pending="next"), peer=2))
        assert S.once(run, "work", action, **proof) == done["work"]
        for bad in ({"steps": {}}, {"done": {}}, dict(init, done={"work": None})):
            path.write_bytes(encoded(dict(init=bad)))
            with refused("state_invalid"):
                S.once(run, "work", action, **proof)
        assert calls == [1]


def test_default_python_recovery(make):
    run = make()
    suffix = ", then run init --continue; alternatively, restore team-state.json from a trusted backup"
    assert S.default_python_recovery(run) == "set recipes.python explicitly" + suffix
    run.recipes.touch()
    assert S.default_python_recovery(run) == "set recipes.python to the python recorded in recipes.json" + suffix

    def denied():
        raise PermissionError("untrusted")

    fake = SimpleNamespace(recipes=SimpleNamespace(is_file=denied))
    assert S.default_python_recovery(fake) == "cannot inspect recipes.json; repair access to recipes.json" + suffix


def test_atomic_and_hash(make, monkeypatch):
    run = make()
    path = run.run / "nested" / "dir" / "record"
    with refused("state_unreadable", ""):
        S.sha_file(path)
    assert S.write_atomic(path, b"first", replace=False) is None
    with refused("state_write_failed", ""):
        S.write_atomic(path, b"second", replace=False)
    assert S.sha_file(path) == sha256(b"first").hexdigest()
    S.write_atomic(path, b"new")
    count = descriptor_count()

    def swap(fd, size):
        path.rename(path.with_name("former"))
        path.write_bytes(b"new")
        return os.read(fd, size)

    monkeypatch.setattr(S, "os", SimpleNamespace(**{**vars(os), "read": swap}))
    with refused("busy", ""):
        S.sha_file(path)
    assert descriptor_count() == count
    monkeypatch.setattr(S, "os", os)
    assert S.sha_file(path) == sha256(b"new").hexdigest()
    linked = run.run / "linked"
    symlink_or_skip(path.parent, linked, True)
    with refused("state_write_failed", ""):
        S.write_atomic(linked / "record", b"bad")
    with refused("state_unreadable", ""):
        S.sha_file(linked / "record")
    assert path.read_bytes() == b"new"


def test_storage_unsupported(monkeypatch, tmp_path):
    monkeypatch.setattr(S, "descriptor_supported", lambda: False)
    path = tmp_path / "missing" / "file"
    with refused("unsupported_platform", "", False):
        S.write_atomic(path, b"new")
    with refused("unsupported_platform", "", False):
        S.sha_file(path)
    assert not path.parent.exists()


def test_evidence_receipts(make):
    run = make(ready=False)
    run.run.mkdir()
    index = run.evidence / "index.json"
    files = {}
    for name, value in (("raw%2Fdata", b"\xff\0"), ("large", {"key": "x" * MAX_BYTES})):
        path = run.evidence / name
        raw = value if isinstance(value, bytes) else encoded(value)
        digest = sha256(raw).hexdigest()
        assert S.save(run, name, value) == {"path": str(path), "sha256": digest}
        assert path.read_bytes() == raw
        stamp = json.loads(index.read_bytes())["files"][name]["at"]
        check_stamp(stamp)
        files[name] = dict(sha256=digest, at=stamp)
        assert index.read_bytes() == encoded(dict(INDEX, files=files))
    index.write_bytes(encoded(dict(INDEX, files=files, extra=1)))
    log = run.evidence / "log"
    total = b""
    for chunk, governed in ((b"\0one", False), (b"two\xff", True)):
        total += chunk
        assert S.publish_turn_log(run, "log", chunk, governed=governed) == log
        assert log.read_bytes() == total and stat.S_IMODE(log.stat().st_mode) == 0o600
        stamp = json.loads(index.read_bytes())["files"]["log"]["at"]
        check_stamp(stamp)
        files["log"] = dict(sha256=sha256(total).hexdigest(), at=stamp)
        assert index.read_bytes() == encoded(dict(INDEX, files=files, extra=1))


def test_evidence_overlap(make, monkeypatch):
    run = make()
    path = compete(monkeypatch, lambda: S.save(run, "first", b"a"),
                   lambda: S.publish_turn_log(run, "next", b"b", governed=False))
    assert path == run.evidence / "next"
    files = json.loads((run.evidence / "index.json").read_bytes())["files"]
    assert {k: v["sha256"] for k, v in files.items()} == {"first": sha256(b"a").hexdigest(),
                                                         "next": sha256(b"b").hexdigest()}


def test_evidence_refusals(make):
    run = make(ready=False)
    run.run.mkdir()
    for name in ("", ".", "..", "a/b", "a\\b", "\0", "index.json", "é" * 128, None):
        with refused("evidence_failed", ""):
            S.save(run, name, b"bad")
    with refused("evidence_failed", ""):
        S.save(run, "file", {"bad": set()})
    assert not run.evidence.exists()
    run.evidence.mkdir()
    index, path = run.evidence / "index.json", run.evidence / "log"
    full = dict(INDEX, pad="")
    full["pad"] = "x" * (MAX_BYTES - len(encoded(full)))
    for raw in (b"{}", b"{", b'{"a":1,"a":2}', encoded(dict(INDEX, files=[])), encoded(dict(INDEX, schema="other")),
                encoded(full), encoded(full) + b" "):
        index.write_bytes(raw)
        with refused("evidence_failed", ""):
            S.publish_turn_log(run, "log", b"bad", governed=False)
        with refused("evidence_failed", ""):
            S.save(run, "log", b"bad")
        assert not path.exists() and index.read_bytes() == raw
    index.write_bytes(encoded(INDEX))
    for name in ("../other", "index.json", "hard", "fifo", "link"):
        if name == "hard":
            os.link(index, run.evidence / name)
        if name == "fifo":
            os.mkfifo(run.evidence / name)
        if name == "link":
            symlink_or_skip(index, run.evidence / name)
        with refused("evidence_failed", ""):
            S.publish_turn_log(run, name, b"bad", governed=False)
        assert index.read_bytes() == encoded(INDEX) and not (run.run / "other").exists()


def test_short_append(make, monkeypatch):
    run = make()

    def short(fd, data):
        return os.write(fd, data[:1])

    monkeypatch.setattr(S, "os", SimpleNamespace(**{**vars(os), "write": short}))
    assert S.publish_turn_log(run, "log", b"complete", governed=False).read_bytes() == b"complete"
    for fault in ("zero", "owner"):
        if fault == "zero":
            monkeypatch.setattr(S, "os", SimpleNamespace(**{**vars(os), "write": lambda fd, data: 0}))
        else:
            monkeypatch.setattr(S, "os", SimpleNamespace(**{**vars(os), "getuid": lambda: os.getuid() + 1}))
        with refused("evidence_failed", ""):
            S.publish_turn_log(run, "log", b"bad", governed=False)
        assert (run.evidence / "log").read_bytes() == b"complete"


@pytest.mark.parametrize("governed", [False, True])
@pytest.mark.parametrize("phase", ["append", "sync", "replace", "directory"])
def test_log_failure(make, monkeypatch, governed, phase):
    run = make()
    index, path = run.evidence / "index.json", run.evidence / "log"
    path.write_bytes(b"old")
    count = descriptor_count()

    def full(*args, **kwargs):
        raise OSError(errno.ENOSPC, "untrusted")

    def directory(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            full()
        os.fsync(fd)

    if phase == "append":
        monkeypatch.setattr(S, "os", SimpleNamespace(**{**vars(os), "write": full}))
    elif phase == "sync":
        monkeypatch.setattr(S, "os", SimpleNamespace(**{**vars(os), "fsync": full}))
    elif phase == "replace":
        monkeypatch.setattr(storage, "os", SimpleNamespace(**{**vars(os), "replace": full}))
    else:
        monkeypatch.setattr(storage, "os", SimpleNamespace(**{**vars(os), "fsync": directory}))
    with refused("turn_log_failed" if governed else "evidence_failed", ""):
        S.publish_turn_log(run, "log", b"new", governed=governed)
    assert descriptor_count() == count
    assert path.read_bytes() == (b"old" if phase == "append" else b"oldnew")
    if phase == "directory":
        assert json.loads(index.read_bytes())["files"]["log"]["sha256"] == sha256(b"oldnew").hexdigest()
    else:
        assert index.read_bytes() == encoded(INDEX)
    monkeypatch.setattr(S, "os", os)
    monkeypatch.setattr(storage, "os", os)
    assert S.save(run, "peer", b"ok")["sha256"] == sha256(b"ok").hexdigest()
    assert path.read_bytes() == (b"old" if phase == "append" else b"oldnew")


def test_lost_index_is_not_fresh(make, monkeypatch):
    run = make()
    index = run.evidence / "index.json"
    moved = run.evidence / "former"
    prior = encoded(dict(INDEX, files={"peer": {"extra": 1}}))
    index.write_bytes(prior)

    def detach(fd, size):
        if not moved.exists():
            index.rename(moved)
        return os.read(fd, size)

    monkeypatch.setattr(storage, "os", SimpleNamespace(**{**vars(os), "read": detach}))
    with refused("evidence_failed", ""):
        S.save(run, "new", b"new")
    assert not index.exists() and not (run.evidence / "new").exists()
    assert moved.read_bytes() == prior
    moved.rename(index)
    monkeypatch.setattr(storage, "os", os)
    S.save(run, "new", b"new")
    assert json.loads(index.read_bytes())["files"]["peer"] == {"extra": 1}


def test_racing_folder(make, monkeypatch):
    run = make()
    home = run.checked_homes[CODEX]

    def race(*args, **kwargs):
        home.mkdir()
        home.chmod(0o750)
        os.mkdir(*args, **kwargs)

    monkeypatch.setattr(S, "os", SimpleNamespace(**{**vars(os), "mkdir": race}))
    with S.writer_lock(run.run, "init"):
        with refused("home_write_failed", ""):
            S.step_homes(run, display=str)
        assert stat.S_IMODE(home.stat().st_mode) == 0o750 and not list(home.iterdir())
        with pytest.raises(homes.TeamHomeRefusal, match="home_unmarked"):
            S.check_resume(run, display=str)
