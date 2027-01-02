# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""One open record names each started program until a same-namespace proof or a setting aside.

A valid closing file is never rewritten. Unreadable bytes stay unreadable, never absent.
"""

import json
import os
import stat
import subprocess
import sys
from contextlib import contextmanager

import pytest

from aegis_core import storage_confined
from aegis_core import team_host_registry as hosts
from aegis_core import team_session_census as census
from aegis_core import team_session_execution as execution
from aegis_core.team_mailbox import RoleTables
from aegis_core.team_session_census import ProcessObservation, ProcessSnapshot, SessionRefused
from aegis_core.team_session_custody import CustodyRuntime
from aegis_core.team_session_execution import END_PROOFS, OPERATIONS, ExecutionRecords, ExecutionRefused, OpenExecution
from conftest import symlink_or_skip

ENDPOINT = "team/lane/worker"
QUOTED = "team%2Flane%2Fworker"
BOOT = "11111111-1111-1111-1111-111111111111"
OTHER_BOOT = "22222222-2222-2222-2222-222222222222"
HOST = "host-a"
SESSION = "session-a"
OTHER = "session-b"
CHILD = 5151
SECRET = "quuxmarker"
SCHEMA = "aegis.team-session-execution/v1"
MISMATCH = "preserve the evidence and run stop"
UNREADABLE = "run stop; if this stays, preserve the evidence and have the owner reconcile it"
OPEN = (
    "wait for its end, or run stop, then try again; if it stays open, "
    "preserve the evidence and have the owner reconcile it"
)
UNPROVEN = "run stop"
UNPUBLISHED = "make the run folder writable and try again"
UNSUPPORTED = "use a host with descriptor support"


def ident(number):
    return "20261230T000000%06dZ-%032x" % (number, number)


def make_store(tmp_path):
    probe = CustodyRuntime(hosts, roles=RoleTables())
    if not probe.launch_descriptor_capable():
        pytest.skip("descriptor-relative execution records unavailable")
    kernel = Kernel()
    runtime = Facts(kernel)
    return runtime, kernel, ExecutionRecords(runtime, tmp_path, ENDPOINT)


class Kernel:
    def __init__(self):
        self.namespace = {"device": 1, "inode": 2, "boot": BOOT}
        self.processes = {}
        self.groups = {}
        self.group_calls = []
        self.raises = set()
        self.sleeps = []
        self.moves_to = None

    def sleep(self, seconds):
        self.sleeps.append(seconds)


def starter_row():
    pid = os.getpid()
    return ProcessObservation(
        "PRESENT",
        pid,
        ProcessSnapshot(pid, pid, "S", os.getuid(), "100", b"starter\0", ("starter",), os.getppid(), os.geteuid()),
    )


def child_row(pid=CHILD, start="200", uid=None, euid=None, ppid=None, pgid=None, state="S", cmdline=b"child\0"):
    uid = os.getuid() if uid is None else uid
    euid = os.geteuid() if euid is None else euid
    ppid = os.getpid() if ppid is None else ppid
    pgid = pid if pgid is None else pgid
    return ProcessObservation(
        "PRESENT", pid, ProcessSnapshot(pid, pgid, state, uid, start, cmdline, ("child",), ppid, euid)
    )


def absent(pid):
    return ProcessObservation("CONFIRMED_ABSENT", pid)


class Facts(CustodyRuntime):
    """Made-up process facts. Shared modules stay untouched."""

    def __init__(self, kernel):
        super().__init__(hosts, roles=RoleTables(), clock=kernel)
        self.kernel = kernel

    def current_pid_namespace(self):
        if "namespace" in self.kernel.raises:
            raise RuntimeError("namespace")
        return self.kernel.namespace

    def read_process(self, pid, argv_boundaries="proven"):
        if "read" in self.kernel.raises:
            raise RuntimeError("read")
        if self.kernel.moves_to is not None:
            self.kernel.namespace = self.kernel.moves_to
        if pid in self.kernel.processes:
            return self.kernel.processes[pid]
        if pid == os.getpid():
            return starter_row()
        return absent(pid if type(pid) is int else 0)

    def process_group_exited(self, group, namespace=None):
        if "group" in self.kernel.raises:
            raise RuntimeError("group")
        assert namespace == self.kernel.namespace
        self.kernel.group_calls.append(group)
        return bool(self.kernel.groups.get(group, False))


def folder(base, kind):
    return base / "launches" / QUOTED / ".executions" / kind


def record_path(base, kind, identifier):
    return folder(base, kind) / (identifier + ".json")


def plant(path, data):
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    for parent in (path.parent, path.parent.parent, path.parent.parent.parent):
        os.chmod(parent, 0o700)
    descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(descriptor, data if isinstance(data, bytes) else data.encode("ascii"))
    finally:
        os.close(descriptor)


def dumped(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def files(base):
    root = base / "launches"
    if not root.exists():
        return []
    return sorted(path.relative_to(base).as_posix() for path in root.rglob("*") if path.is_file())


@contextmanager
def lock(runtime, base):
    with runtime.stop_endpoint_lock(base, ENDPOINT, create=True) as fence:
        yield fence


def begin(store, fence, identifier=None, operation="start", **extra):
    return store.begin(fence, ident(1) if identifier is None else identifier, operation, HOST, **extra)


def note(store, fence, kernel, identifier=None, pid=CHILD):
    kernel.processes[pid] = child_row(pid)
    return store.note_process(fence, ident(1) if identifier is None else identifier, pid)


def gone(kernel, pid=CHILD):
    kernel.processes[pid] = absent(pid)
    kernel.groups[pid] = True


def closing(identifier, record, by="stop", proof="set_aside"):
    end = {"by": by, "proof": proof}
    return {"schema": SCHEMA, "id": identifier, "endpoint": ENDPOINT, "record": record, "end": end}


def read_json(path):
    return json.loads(path.read_bytes().decode("ascii"))


def assert_refusal(caught, code, command):
    assert type(caught.value) is ExecutionRefused
    assert caught.value.code == code
    assert caught.value.next_action == {"actor": "owner", "command": command}
    assert SECRET not in str(caught.value)
    assert SECRET not in caught.value.reason


def test_normal_round_and_stable_bytes(tmp_path):
    runtime, kernel, store = make_store(tmp_path)
    other_base = tmp_path / "other"
    other_base.mkdir()
    other_runtime, other_kernel, other = make_store(other_base)
    identifier = ident(1)
    with lock(runtime, tmp_path) as fence, lock(other_runtime, other_base) as other_fence:
        started = begin(store, fence)
        again = begin(other, other_fence)
    assert dumped(started) == dumped(again) == record_path(tmp_path, "open", identifier).read_bytes()
    assert started["schema"] == SCHEMA
    assert started["operation"] == "start" and started["process"] is None
    assert started["session"] is None and started["generation"] is None
    assert started["pid_namespace"]["boot"] == BOOT
    assert set(started) == {
        "schema",
        "id",
        "endpoint",
        "operation",
        "host",
        "session",
        "generation",
        "pid_namespace",
        "starter",
        "process",
    }
    for path in (folder(tmp_path, "open"), folder(tmp_path, "open").parent, folder(tmp_path, "open").parent.parent):
        assert stat.S_IMODE(path.stat().st_mode) == 0o700
    assert stat.S_IMODE(record_path(tmp_path, "open", identifier).stat().st_mode) == 0o600
    assert [(row.state, row.proof, row.record["process"]) for row in store.look()] == [("starting", None, None)]
    with lock(runtime, tmp_path) as fence:
        noted = note(store, fence, kernel)
        assert store.look()[0].state == "running"
        kernel.processes[CHILD] = child_row(cmdline=b"wrapped\0")
        seated = store.note_session(fence, identifier, SESSION)
        assert seated["session"] == SESSION
        assert seated["process"]["cmdline_sha256"] != noted["process"]["cmdline_sha256"]
        before = record_path(tmp_path, "open", identifier).read_bytes()
        kernel.raises.add("read")
        same = store.note_session(fence, identifier, SESSION)
        kernel.raises.discard("read")
        assert same["process"]["cmdline_sha256"] == seated["process"]["cmdline_sha256"]
        assert same["session"] == SESSION
        assert record_path(tmp_path, "open", identifier).read_bytes() == before
        with pytest.raises(ExecutionRefused) as caught:
            store.note_session(fence, identifier, OTHER)
        assert_refusal(caught, "execution_mismatch", MISMATCH)
        assert record_path(tmp_path, "open", identifier).read_bytes()
        kernel.processes[CHILD] = child_row(start="999")
        with pytest.raises(ExecutionRefused) as mismatch:
            store.note_process(fence, identifier, CHILD)
        assert_refusal(mismatch, "execution_mismatch", MISMATCH)
        kernel.processes[CHILD] = child_row(cmdline=b"wrapped\0")
        accepted = store.note_process(fence, identifier, CHILD)
        assert accepted["process"]["pid"] == CHILD
        with pytest.raises(ExecutionRefused) as running:
            store.finish(fence, identifier)
        assert_refusal(running, "execution_unproven", UNPROVEN)
        gone(kernel)
        closed = store.finish(fence, identifier)
        assert closed["end"] == {"by": "starter", "proof": "group_gone"}
        assert store.look() == []
        held = record_path(tmp_path, "closed", identifier).read_bytes()
        assert store.finish(fence, identifier)["end"]["proof"] == "group_gone"
        assert record_path(tmp_path, "closed", identifier).read_bytes() == held
        begin(store, fence, ident(2))
    assert "start" in OPERATIONS and "group_gone" in END_PROOFS
    assert other_kernel.sleeps == []


@pytest.mark.parametrize(
    "invoke",
    [
        lambda store, fence: store.begin(fence, "bad", "start", HOST),
        lambda store, fence: store.begin(fence, ident(1), "stop", HOST),
        lambda store, fence: store.begin(fence, ident(1), "start", "Bad"),
        lambda store, fence: store.begin(fence, ident(1), "start", ""),
        lambda store, fence: store.begin(fence, ident(1), "start", "a" * 65),
        lambda store, fence: store.begin(fence, ident(1), "start", "-a"),
        lambda store, fence: store.begin(fence, ident(1), "start", HOST, session=""),
        lambda store, fence: store.begin(fence, ident(1), "start", HOST, session="x" * 300),
        lambda store, fence: store.begin(fence, ident(1), "start", HOST, session=7),
        lambda store, fence: store.begin(fence, ident(1), "start", HOST, generation=1),
        lambda store, fence: store.begin(fence, ident(1), "turn", HOST),
        lambda store, fence: store.begin(fence, ident(1), "turn", HOST, session=SESSION),
        lambda store, fence: store.begin(fence, ident(1), "turn", HOST, session=SESSION, generation=0),
        lambda store, fence: store.begin(fence, ident(1), "turn", HOST, session=SESSION, generation=2**31),
        lambda store, fence: store.begin(fence, ident(1), "turn", HOST, session=SESSION, generation=True),
    ],
)
def test_begin_rejects_bad_values_before_writing(tmp_path, invoke):
    runtime, _kernel, store = make_store(tmp_path)
    with lock(runtime, tmp_path) as fence:
        with pytest.raises(ExecutionRefused) as caught:
            invoke(store, fence)
    assert_refusal(caught, "execution_mismatch", MISMATCH)
    assert files(tmp_path) == []


@pytest.mark.parametrize("session", ["", "y" * 300, 4])
def test_note_session_rejects_bad_values(tmp_path, session):
    runtime, _kernel, store = make_store(tmp_path)
    identifier = ident(1)
    with lock(runtime, tmp_path) as fence:
        begin(store, fence)
        before = record_path(tmp_path, "open", identifier).read_bytes()
        with pytest.raises(ExecutionRefused) as caught:
            store.note_session(fence, identifier, session)
    assert_refusal(caught, "execution_mismatch", MISMATCH)
    assert record_path(tmp_path, "open", identifier).read_bytes() == before


def _pipe_child():
    return subprocess.Popen(
        [sys.executable, "-c", "import sys; sys.stdin.buffer.read()"], stdin=subprocess.PIPE, start_new_session=True
    )


def test_real_child_is_noted_while_it_runs_and_finish_waits(tmp_path):
    runtime = CustodyRuntime(hosts, roles=RoleTables())
    if not runtime.launch_descriptor_capable() or os.name != "posix":
        pytest.skip("descriptor-relative execution records unavailable")
    store = ExecutionRecords(runtime, tmp_path, ENDPOINT)
    proc = _pipe_child()
    try:
        with lock(runtime, tmp_path) as fence:
            begin(store, fence)
            noted = store.note_process(fence, ident(1), proc.pid)
            assert noted["process"]["pid"] == proc.pid
            assert store.look()[0].state == "running"
            with pytest.raises(ExecutionRefused) as caught:
                store.finish(fence, ident(1))
            assert_refusal(caught, "execution_unproven", UNPROVEN)
    finally:
        proc.stdin.close()
        proc.wait(timeout=10)


def test_real_child_is_noted_after_exit_before_collection(tmp_path):
    runtime = CustodyRuntime(hosts, roles=RoleTables())
    if not runtime.launch_descriptor_capable() or os.name != "posix":
        pytest.skip("descriptor-relative execution records unavailable")
    store = ExecutionRecords(runtime, tmp_path, ENDPOINT)
    proc = _pipe_child()
    proc.stdin.close()
    try:
        os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOWAIT)
        with lock(runtime, tmp_path) as fence:
            begin(store, fence)
            noted = store.note_process(fence, ident(1), proc.pid)
        assert noted["process"]["pid"] == proc.pid
        assert noted["process"]["start_time"]
    finally:
        proc.wait(timeout=10)


def test_second_reader_sees_each_crash_step(tmp_path):
    runtime, kernel, store = make_store(tmp_path)
    identifier = ident(1)
    with lock(runtime, tmp_path) as fence:
        begin(store, fence)
    assert ExecutionRecords(runtime, tmp_path, ENDPOINT).look()[0].state == "starting"
    with lock(runtime, tmp_path) as fence:
        note(store, fence, kernel)
    assert ExecutionRecords(runtime, tmp_path, ENDPOINT).look()[0].state == "running"
    with lock(runtime, tmp_path) as fence:
        store.note_session(fence, identifier, SESSION)
    assert ExecutionRecords(runtime, tmp_path, ENDPOINT).look()[0].record["session"] == SESSION
    gone(kernel)
    assert ExecutionRecords(runtime, tmp_path, ENDPOINT).look()[0].proof == "group_gone"
    with lock(runtime, tmp_path) as fence:
        store.finish(fence, identifier)
    open_bytes = record_path(tmp_path, "closed", identifier).read_bytes()
    document = json.loads(open_bytes.decode("ascii"))
    plant(record_path(tmp_path, "open", identifier), dumped(document["record"]))
    assert ExecutionRecords(runtime, tmp_path, ENDPOINT).look() == []
    with lock(runtime, tmp_path) as fence:
        with pytest.raises(ExecutionRefused) as caught:
            begin(store, fence, identifier)
        assert_refusal(caught, "execution_mismatch", MISMATCH)
        plant(record_path(tmp_path, "closed", ident(3)), b"null")
        with pytest.raises(ExecutionRefused) as used:
            begin(store, fence, ident(3))
        assert_refusal(used, "execution_mismatch", MISMATCH)
        held = record_path(tmp_path, "closed", ident(3)).read_bytes()
        store.finish(fence, ident(3))
        assert record_path(tmp_path, "closed", ident(3)).read_bytes() == held
        begin(store, fence, ident(2))


@pytest.mark.parametrize("damage", ["link", "bytes", "mode", "alias"])
def test_invalid_closing_file_keeps_the_open_row(tmp_path, damage):
    runtime, kernel, store = make_store(tmp_path)
    identifier = ident(1)
    with lock(runtime, tmp_path) as fence:
        begin(store, fence)
        note(store, fence, kernel)
    gone(kernel)
    path = record_path(tmp_path, "closed", identifier)
    valid = dumped(closing(identifier, read_json(record_path(tmp_path, "open", identifier)), proof="group_gone"))
    if damage == "link":
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(path.parent, 0o700)
        symlink_or_skip(record_path(tmp_path, "open", identifier), path)
    elif damage == "bytes":
        plant(path, b"null")
    elif damage == "mode":
        plant(path, valid)
        os.chmod(path, 0o644)
    else:
        plant(path, valid)
        os.link(path, path.with_name("alias.json"))
    rows = store.look()
    assert [(row.identifier, row.state) for row in rows] == [(identifier, "gone")]
    with lock(runtime, tmp_path) as fence:
        if damage == "link":
            with pytest.raises(ExecutionRefused) as caught:
                store.finish(fence, identifier)
            assert_refusal(caught, "execution_unpublished", UNPUBLISHED)
            assert path.is_symlink()
            assert store.settle(fence, {SESSION})[0].identifier == identifier
            assert path.is_symlink()
            return
        store.settle(fence, set())
    assert store.look() == []
    with lock(runtime, tmp_path) as fence:
        begin(store, fence, ident(2))


@pytest.mark.parametrize("visible", [False, True])
def test_begin_unpublished_leaves_nothing_open(tmp_path, monkeypatch, visible):
    runtime, _kernel, store = make_store(tmp_path)
    real = storage_confined

    def confined_file(root, parts, create_parents=False):
        handle = real.confined_file(root, parts, create_parents=create_parents)

        class Wrapped:
            def __enter__(self):
                self.handle = handle.__enter__()
                return self

            def __exit__(self, *args):
                return handle.__exit__(*args)

            def publish_bytes(self, data, replace=False, mode=0o600):
                if visible:
                    self.handle.publish_bytes(data, replace=replace, mode=mode)
                raise real.ConfinedFileError("durability" if visible else "io")

            def remove(self):
                return self.handle.remove()

        return Wrapped()

    monkeypatch.setattr(execution, "storage_confined", _namespace(confined_file, real))
    with lock(runtime, tmp_path) as fence:
        with pytest.raises(ExecutionRefused) as caught:
            begin(store, fence)
    assert_refusal(caught, "execution_unpublished", UNPUBLISHED)
    assert store.look() == []
    assert not record_path(tmp_path, "open", ident(1)).exists()


def _namespace(confined_file, real):
    from types import SimpleNamespace

    return SimpleNamespace(
        confined_file=confined_file,
        ConfinedFileError=real.ConfinedFileError,
        open_directory=real.open_directory,
        read_checked_file=real.read_checked_file,
    )


def _arm(kernel, shape, record):
    process = None if record["process"] is None else record["process"]["pid"]
    if shape == "no-namespace":
        kernel.namespace = None
    elif shape == "other-boot":
        kernel.namespace = {"device": 1, "inode": 2, "boot": OTHER_BOOT}
    elif shape == "other-inode":
        kernel.namespace = {"device": 1, "inode": 9, "boot": BOOT}
    elif shape == "starter-ended":
        kernel.processes[os.getpid()] = absent(os.getpid())
    elif shape == "group-gone":
        kernel.processes[process] = absent(process)
        kernel.groups[process] = True
    elif shape == "group-lives":
        kernel.processes[process] = absent(process)
        kernel.groups[process] = False
    elif shape == "no-answer":
        kernel.processes[process] = ProcessObservation("UNAVAILABLE", process)
    elif shape == "reused":
        kernel.processes[process] = child_row(process, start="999")
    elif shape == "other-device":
        kernel.namespace = {"device": 9, "inode": 2, "boot": BOOT}
    elif shape == "other-uid":
        kernel.processes[process] = child_row(process, uid=os.getuid() + 1)
    elif shape == "other-euid":
        kernel.processes[process] = child_row(process, euid=os.geteuid() + 1)
    elif shape == "raise-namespace":
        kernel.raises.add("namespace")
    elif shape == "raise-read":
        kernel.raises.add("read")
    elif shape == "raise-group":
        kernel.processes[process] = absent(process)
        kernel.raises.add("group")


@pytest.mark.parametrize(
    "shape,state,proof,noted",
    [
        ("no-namespace", "unknown", None, False),
        ("other-boot", "gone", "other_boot", True),
        ("other-inode", "unknown", None, True),
        ("other-device", "unknown", None, True),
        ("starter-lives", "starting", None, False),
        ("starter-ended", "unknown", None, False),
        ("group-gone", "gone", "group_gone", True),
        ("group-lives", "running", None, True),
        ("no-answer", "unknown", None, True),
        ("reused", "gone", "number_reused", True),
        ("same-identity", "running", None, True),
        ("other-uid", "unknown", None, True),
        ("other-euid", "unknown", None, True),
        ("raise-namespace", "unknown", None, True),
        ("raise-read", "unknown", None, True),
        ("raise-group", "unknown", None, True),
    ],
)
def test_state_of_each_kernel_answer(tmp_path, shape, state, proof, noted):
    runtime, kernel, store = make_store(tmp_path)
    with lock(runtime, tmp_path) as fence:
        record = begin(store, fence)
        if noted:
            record = note(store, fence, kernel)
    _arm(kernel, shape, record)
    row = store.look()[0]
    assert (row.state, row.proof) == (state, proof)
    assert row.record["id"] == ident(1)
    if shape == "reused":
        assert kernel.group_calls == []
    if shape.startswith("raise-"):
        with lock(runtime, tmp_path) as fence:
            with pytest.raises(ExecutionRefused) as caught:
                store.set_aside(fence, ident(1), "stop")
        assert_refusal(caught, "execution_mismatch", MISMATCH)
        assert store.look()[0].state == "unknown"


def test_living_group_member_is_not_closed(tmp_path):
    runtime, kernel, store = make_store(tmp_path)
    with lock(runtime, tmp_path) as fence:
        record = begin(store, fence, session=SESSION)
        note(store, fence, kernel)
        kernel.processes[CHILD] = absent(CHILD)
        kernel.groups[CHILD] = False
        before = record_path(tmp_path, "open", ident(1)).read_bytes()
        with pytest.raises(ExecutionRefused) as caught:
            store.finish(fence, ident(1))
        assert_refusal(caught, "execution_unproven", UNPROVEN)
        assert store.settle(fence, {SESSION})[0].state == "running"
        assert record_path(tmp_path, "open", ident(1)).read_bytes() == before
    assert record["session"] == SESSION


def _settle_case(tmp_path, kind):
    runtime, kernel, store = make_store(tmp_path)
    with lock(runtime, tmp_path) as fence:
        if kind == "own-gone":
            begin(store, fence, session=SESSION)
            note(store, fence, kernel)
            gone(kernel)
            left = store.settle(fence, {SESSION})
            assert left == []
            held = record_path(tmp_path, "closed", ident(1)).read_bytes()
            assert store.finish(fence, ident(1))["end"] == {"by": "stop", "proof": "group_gone"}
            assert record_path(tmp_path, "closed", ident(1)).read_bytes() == held
        elif kind == "other-session":
            begin(store, fence, session=SESSION)
            note(store, fence, kernel)
            copy = json.loads(record_path(tmp_path, "open", ident(1)).read_bytes().decode("ascii"))
            copy["id"] = ident(2)
            copy["session"] = OTHER
            plant(record_path(tmp_path, "open", ident(2)), dumped(copy))
            gone(kernel)
            left = store.settle(fence, {SESSION})
            assert [row.identifier for row in left] == [ident(2)]
        elif kind == "null-gone":
            begin(store, fence)
            note(store, fence, kernel)
            gone(kernel)
            assert store.settle(fence, set()) == []
        elif kind == "null-living":
            begin(store, fence)
            note(store, fence, kernel)
            assert store.settle(fence, set())[0].state == "running"
        elif kind == "no-process-same":
            record = begin(store, fence, operation="turn", session=SESSION, generation=1)
            kernel.processes[CHILD] = child_row(pgid=CHILD + 1)
            with pytest.raises(ExecutionRefused) as caught:
                store.note_process(fence, ident(1), CHILD)
            assert_refusal(caught, "execution_mismatch", MISMATCH)
            assert store.look()[0].state == "starting"
            assert store.settle(fence, {OTHER})[0].state == "starting"
            assert store.settle(fence, {SESSION}) == []
            held = record_path(tmp_path, "closed", ident(1)).read_bytes()
            assert json.loads(held) == closing(ident(1), record, proof="session_gone")
            store.finish(fence, ident(1), started=False)
            assert record_path(tmp_path, "closed", ident(1)).read_bytes() == held
            begin(store, fence, ident(2))
        elif kind == "no-process-inode":
            begin(store, fence, operation="turn", session=SESSION, generation=1)
            kernel.namespace = {"device": 1, "inode": 9, "boot": BOOT}
            assert store.settle(fence, {SESSION})[0].state == "unknown"
        elif kind == "no-process-none":
            begin(store, fence, operation="turn", session=SESSION, generation=1)
            kernel.namespace = None
            assert store.settle(fence, {SESSION})[0].identifier == ident(1)
        elif kind == "start-without-session":
            begin(store, fence)
            before = record_path(tmp_path, "open", ident(1)).read_bytes()
            assert store.settle(fence, {SESSION})[0].state == "starting"
            with pytest.raises(ExecutionRefused) as caught:
                store.finish(fence, ident(1))
            assert_refusal(caught, "execution_unproven", UNPROVEN)
            assert record_path(tmp_path, "open", ident(1)).read_bytes() == before
    return store


@pytest.mark.parametrize(
    "kind",
    [
        "own-gone",
        "other-session",
        "null-gone",
        "null-living",
        "no-process-same",
        "no-process-inode",
        "no-process-none",
        "start-without-session",
    ],
)
def test_settle_closes_only_proved_sessions(tmp_path, kind):
    _settle_case(tmp_path, kind)


def test_settle_keeps_the_row_when_closing_cannot_be_written(tmp_path, monkeypatch):
    runtime, kernel, store = make_store(tmp_path)
    real = storage_confined

    def confined_file(root, parts, create_parents=False):
        handle = real.confined_file(root, parts, create_parents=create_parents)

        class Wrapped:
            def __enter__(self):
                self.handle = handle.__enter__()
                return self

            def __exit__(self, *args):
                return handle.__exit__(*args)

            def publish_bytes(self, data, replace=False, mode=0o600):
                if parts[-2] == "closed":
                    raise real.ConfinedFileError("io")
                return self.handle.publish_bytes(data, replace=replace, mode=mode)

            def remove(self):
                return self.handle.remove()

        return Wrapped()

    with lock(runtime, tmp_path) as fence:
        begin(store, fence, session=SESSION)
        note(store, fence, kernel)
        gone(kernel)
    monkeypatch.setattr(execution, "storage_confined", _namespace(confined_file, real))
    with lock(runtime, tmp_path) as fence:
        left = store.settle(fence, {SESSION})
    assert [row.identifier for row in left] == [ident(1)]
    assert store.look()[0].state == "gone"


def test_settle_writes_nothing_more_after_the_fence_has_changed(tmp_path):
    runtime, kernel, store = make_store(tmp_path)
    with lock(runtime, tmp_path) as fence:
        begin(store, fence, session=SESSION)
        record = note(store, fence, kernel)
        plant(record_path(tmp_path, "open", ident(2)), dumped({**record, "id": ident(2)}))
        gone(kernel)
        left = store.settle(Checks(fence, 3), {SESSION})
        assert [row.identifier for row in left] == [ident(2)]
        assert not record_path(tmp_path, "closed", ident(2)).exists()
        assert store.settle(fence, {SESSION}) == []


def test_older_open_record_blocks_a_new_begin(tmp_path):
    runtime, kernel, store = make_store(tmp_path)
    with lock(runtime, tmp_path) as fence:
        begin(store, fence)
        note(store, fence, kernel)
    document = {**read_json(record_path(tmp_path, "open", ident(1))), "id": ident(2)}
    plant(record_path(tmp_path, "closed", ident(2)), dumped(closing(ident(2), document, proof="group_gone")))
    rows = store.look()
    assert [row.identifier for row in rows] == [ident(1)]
    with lock(runtime, tmp_path) as fence:
        with pytest.raises(ExecutionRefused) as caught:
            begin(store, fence, ident(3))
    assert_refusal(caught, "execution_open", OPEN)


def _valid_body(identifier=None):
    body = {
        "schema": SCHEMA,
        "id": ident(1) if identifier is None else identifier,
        "endpoint": ENDPOINT,
        "operation": "start",
        "host": HOST,
        "session": None,
        "generation": None,
        "pid_namespace": {"boot": BOOT, "device": 1, "inode": 2},
        "starter": {"euid": 1, "pid": 2, "start_time": "100", "uid": 1},
        "process": None,
    }
    return body


def test_the_body_of_the_damage_cases_is_read_without_damage(tmp_path):
    _runtime, _kernel, store = make_store(tmp_path)
    body = {**_valid_body(), "host": SECRET}
    plant(record_path(tmp_path, "open", ident(1)), dumped(body))
    assert store.look() == [OpenExecution(ident(1), body, "unknown", None)]


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"null",
        b"[]",
        b'{"schema":"%s","schema":"x"}' % SCHEMA.encode("ascii"),
        b"x" * 16385,
        (b"[" * 2000) + (b"]" * 2000),
    ],
)
def test_damaged_bytes_are_one_unreadable_row(tmp_path, payload):
    _assert_damaged(tmp_path, payload)


def _assert_damaged(tmp_path, payload, link=False, mode=None, alias=False):
    runtime, _kernel, store = make_store(tmp_path)
    path = record_path(tmp_path, "open", ident(1))
    if link:
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(path.parent, 0o700)
        target = path.with_name("target.json")
        plant(target, payload)
        symlink_or_skip(target, path)
    else:
        plant(path, payload)
        if mode is not None:
            os.chmod(path, mode)
        if alias:
            os.link(path, path.with_name("alias.json"))
    rows = store.look()
    assert [(row.identifier, row.record, row.state, row.proof) for row in rows] == [
        (ident(1), None, "unreadable", None)
    ]
    rendered = repr(rows)
    assert SECRET not in rendered
    with pytest.raises(ExecutionRefused) as caught:
        store.require_none()
    assert_refusal(caught, "execution_unreadable", UNREADABLE)
    assert store.look() != []


@pytest.mark.parametrize(
    "kind",
    ["link", "mode", "alias", "id", "endpoint"]
    + [
        "schema",
        "operation",
        "host",
        "session",
        "generation",
        "pid_namespace",
        "starter",
        "process",
        "endpoint-type",
        "id-type",
    ],
)
def test_damaged_shape_is_one_unreadable_row(tmp_path, kind):
    body = _valid_body()
    body["host"] = SECRET
    if kind == "link":
        _assert_damaged(tmp_path, dumped(body), link=True)
        return
    if kind == "mode":
        _assert_damaged(tmp_path, dumped(body), mode=0o644)
        return
    if kind == "alias":
        _assert_damaged(tmp_path, dumped(body), alias=True)
        return
    if kind == "id":
        body["id"] = ident(9)
    elif kind == "endpoint":
        body["endpoint"] = "team/lane/other"
    elif kind == "id-type":
        body["id"] = 1
    elif kind == "endpoint-type":
        body["endpoint"] = 1
    elif kind == "process":
        body["process"] = "child"
    elif kind == "generation":
        body["generation"] = "1"
    elif kind == "session":
        body["session"] = 1
    else:
        body[kind] = []
    _assert_damaged(tmp_path, dumped(body))


def test_set_aside_keeps_damaged_bytes_and_frees_begin(tmp_path):
    runtime, kernel, store = make_store(tmp_path)
    path = record_path(tmp_path, "open", ident(1))
    plant(path, b"null" + SECRET.encode("ascii"))
    before = path.read_bytes()
    with lock(runtime, tmp_path) as fence:
        store.set_aside(fence, ident(1), "stop")
    assert path.read_bytes() == before
    assert store.look() == []
    with lock(runtime, tmp_path) as fence:
        begin(store, fence, ident(2))
        note(store, fence, kernel, ident(2))
        with pytest.raises(ExecutionRefused) as running:
            store.set_aside(fence, ident(2), "owner")
        assert_refusal(running, "execution_mismatch", MISMATCH)
    _refuse_both(tmp_path / "starting", "starting")
    _refuse_both(tmp_path / "gone", "gone")
    _refuse_owner_unknown(tmp_path / "unknown")


def _refuse_both(base, shape):
    base.mkdir()
    runtime, kernel, store = make_store(base)
    with lock(runtime, base) as fence:
        begin(store, fence)
        if shape != "starting":
            note(store, fence, kernel)
            gone(kernel)
        for actor in ("stop", "owner"):
            with pytest.raises(ExecutionRefused) as caught:
                store.set_aside(fence, ident(1), actor)
            assert_refusal(caught, "execution_mismatch", MISMATCH)


def _refuse_owner_unknown(base):
    base.mkdir()
    runtime, kernel, store = make_store(base)
    with lock(runtime, base) as fence:
        begin(store, fence)
        kernel.namespace = None
        with pytest.raises(ExecutionRefused) as caught:
            store.set_aside(fence, ident(1), "stop")
        assert_refusal(caught, "execution_mismatch", MISMATCH)
        store.set_aside(fence, ident(1), "owner")
    assert store.look() == []


@pytest.mark.parametrize("damage", ["bytes", "mode", "alias"])
def test_set_aside_repairs_a_damaged_closing_file(tmp_path, damage):
    runtime, _kernel, store = make_store(tmp_path)
    path = record_path(tmp_path, "open", ident(1))
    plant(path, b"null")
    with lock(runtime, tmp_path) as fence:
        store.set_aside(fence, ident(1), "stop")
    closed = record_path(tmp_path, "closed", ident(1))
    if damage == "bytes":
        plant(closed, b"null")
    elif damage == "mode":
        os.chmod(closed, 0o644)
    else:
        os.link(closed, closed.with_name("alias.json"))
    assert store.look()[0].state == "unreadable"
    with lock(runtime, tmp_path) as fence:
        store.set_aside(fence, ident(1), "owner")
    assert store.look() == []
    with lock(runtime, tmp_path) as fence:
        begin(store, fence, ident(2))


def test_a_writer_repairs_the_row_on_the_injected_pause(tmp_path):
    runtime, kernel, store = make_store(tmp_path)
    identifier = ident(1)
    with lock(runtime, tmp_path) as fence:
        record = begin(store, fence)
    path = record_path(tmp_path, "open", identifier)
    good = path.read_bytes()
    plant(path, b"{" + SECRET.encode("ascii"))

    def sleep(seconds):
        kernel.sleeps.append(seconds)
        plant(path, good)

    runtime.time = type("Clock", (), {"sleep": staticmethod(sleep)})()
    rows = ExecutionRecords(runtime, tmp_path, ENDPOINT).look()
    assert kernel.sleeps == [census.POLL_SECONDS]
    assert rows[0].record["id"] == record["id"]
    assert rows[0].state == "starting"
    assert SECRET not in repr(rows)


def test_a_changed_fence_writes_nothing(tmp_path):
    runtime, kernel, store = make_store(tmp_path)
    root = tmp_path / "root"
    base = root / "base"
    base.mkdir(parents=True)
    moved = ExecutionRecords(runtime, base, ENDPOINT)
    with pytest.raises(SessionRefused):
        with lock(runtime, base) as fence:
            begin(moved, fence)
            before = files(base)
            root.rename(tmp_path / "moved")
            calls = (
                lambda item: moved.begin(item, ident(2), "start", HOST),
                lambda item: moved.note_process(item, ident(1), CHILD),
                lambda item: moved.note_session(item, ident(1), SESSION),
                lambda item: moved.finish(item, ident(1)),
                lambda item: moved.finish(item, ident(1), started=False),
                lambda item: moved.set_aside(item, ident(1), "owner"),
            )
            for invoke in calls:
                with pytest.raises(SessionRefused) as caught:
                    invoke(fence)
                assert type(caught.value) is SessionRefused
            assert moved.settle(fence, {SESSION}) == moved.look()
            assert files(tmp_path / "moved" / "base") == before


class Checks:
    """A fence that is good for so many checks and has changed afterwards."""

    def __init__(self, fence, left):
        self.fence = fence
        self.left = left

    def check(self):
        if self.left <= 0:
            raise SessionRefused("endpoint namespace changed")
        self.left -= 1
        self.fence.check()


def test_begin_keeps_the_row_when_the_fence_fails_after_the_write(tmp_path):
    runtime, _kernel, store = make_store(tmp_path)
    with lock(runtime, tmp_path) as fence:
        with pytest.raises(SessionRefused) as caught:
            store.begin(Checks(fence, 2), ident(1), "start", HOST)
        assert type(caught.value) is SessionRefused
        assert store.look()[0].record["process"] is None
        store.finish(fence, ident(1), started=False)
    assert store.look() == []
    closed = json.loads(record_path(tmp_path, "closed", ident(1)).read_bytes().decode("ascii"))
    assert closed["end"] == {"by": "starter", "proof": "not_started"}


def test_damage_in_one_endpoint_leaves_the_other_and_launch_records(tmp_path):
    runtime, _kernel, store = make_store(tmp_path)
    other = ExecutionRecords(runtime, tmp_path, "team/lane/other")
    with lock(runtime, tmp_path) as fence:
        begin(store, fence)
    with runtime.stop_endpoint_lock(tmp_path, "team/lane/other", create=True) as fence:
        other.begin(fence, ident(4), "start", HOST)
    plant(record_path(tmp_path, "open", ident(1)), b"null")
    launch = tmp_path / "launches" / QUOTED / (ident(8) + ".json")
    plant(launch, b"{}")
    assert store.look()[0].state == "unreadable"
    assert other.look()[0].identifier == ident(4)
    paths = runtime.launch_record_paths(tmp_path, ENDPOINT)
    assert paths == [launch]
    assert all(".executions" not in path.as_posix() for path in paths)


def test_unsupported_platform_refuses_with_probe_monkeypatched(tmp_path, monkeypatch):
    monkeypatch.setattr(execution, "descriptor_supported", lambda: False)
    runtime = CustodyRuntime(hosts, roles=RoleTables())
    store = ExecutionRecords(runtime, tmp_path, ENDPOINT)

    class DeadFence:
        def check(self):
            raise AssertionError("fence checked")

    with pytest.raises(ExecutionRefused) as caught:
        store.begin(DeadFence(), ident(1), "start", HOST)
    assert_refusal(caught, "unsupported_platform", UNSUPPORTED)
    assert store.look() == []
    assert not (tmp_path / "launches").exists()
    # The spelling of a Windows path, and two bases that no platform takes.
    windows = ExecutionRecords(runtime, tmp_path / "C:\\team", ENDPOINT)
    assert windows.look() == []
    windows.require_none()
    for base in ("relative", str(tmp_path / ".." / "team")):
        assert ExecutionRecords(runtime, base, ENDPOINT).look() == [OpenExecution(None, None, "unreadable", None)]
    present = folder(tmp_path, "open")
    present.mkdir(parents=True)
    with pytest.raises(ExecutionRefused) as again:
        store.begin(DeadFence(), ident(1), "start", HOST)
    assert_refusal(again, "unsupported_platform", UNSUPPORTED)
    assert store.look() == [OpenExecution(None, None, "unreadable", None)]
    assert not record_path(tmp_path, "open", ident(1)).exists()


def test_limits_of_open_names(tmp_path):
    runtime, kernel, store = make_store(tmp_path)
    for number in range(65):
        identifier = ident(number + 1)
        plant(record_path(tmp_path, "open", identifier), b"{}")
        plant(record_path(tmp_path, "closed", identifier), dumped(closing(identifier, None)))
    assert store.look() == []
    with lock(runtime, tmp_path) as fence:
        begin(store, fence, ident(90))
    damaged = tmp_path / "damaged"
    damaged.mkdir()
    _runtime, kernel, damaged_store = make_store(damaged)
    for number in range(64):
        plant(record_path(damaged, "open", ident(number + 1)), b"{")
    assert len(damaged_store.look()) == 64
    assert kernel.sleeps == [census.POLL_SECONDS, census.POLL_SECONDS]
    over = tmp_path / "over"
    over.mkdir()
    over_runtime, over_kernel, over_store = make_store(over)
    for number in range(65):
        plant(record_path(over, "open", ident(number + 1)), b"{")
    assert over_store.look() == [OpenExecution(None, None, "unreadable", None)]
    assert over_kernel.sleeps == []
    before = files(over)
    with lock(over_runtime, over) as fence:
        for invoke in (
            lambda: over_store.finish(fence, ident(1)),
            lambda: over_store.set_aside(fence, ident(1), "owner"),
        ):
            with pytest.raises(ExecutionRefused) as caught:
                invoke()
            assert_refusal(caught, "execution_unreadable", UNREADABLE)
            assert caught.value.__suppress_context__
    assert files(over) == before
    junk = tmp_path / "junk"
    junk.mkdir()
    _junk_runtime, _junk_kernel, junk_store = make_store(junk)
    target = folder(junk, "open")
    target.mkdir(parents=True, mode=0o700)
    os.chmod(target, 0o700)
    for number in range(1025):
        plant(target / ("extra-%04d" % number), b"x")
    assert junk_store.look() == [OpenExecution(None, None, "unreadable", None)]


def test_closed_names_do_not_hide_an_open_row(tmp_path):
    runtime, _kernel, store = make_store(tmp_path)
    with lock(runtime, tmp_path) as fence:
        begin(store, fence)
    target = folder(tmp_path, "closed")
    target.mkdir(parents=True, mode=0o700)
    os.chmod(target, 0o700)
    for number in range(1025):
        plant(target / ("extra-%04d" % number), b"x")
    rows = store.look()
    assert [row.identifier for row in rows] == [ident(1)]
    assert rows[0].state == "starting"


OTHER_NAMESPACE = {"device": 1, "inode": 9, "boot": BOOT}


@pytest.mark.parametrize("shape", ["absent", "reused", "running", "starting"])
def test_facts_from_another_namespace_judge_nothing(tmp_path, shape):
    runtime, kernel, store = make_store(tmp_path)
    with lock(runtime, tmp_path) as fence:
        begin(store, fence)
        if shape != "starting":
            note(store, fence, kernel)
        if shape == "absent":
            gone(kernel)
        elif shape == "reused":
            kernel.processes[CHILD] = child_row(start="201")
        expected = {"absent": "gone", "reused": "gone"}.get(shape, shape)
        assert [row.state for row in store.look()] == [expected]
        kernel.group_calls.clear()
        kernel.moves_to = OTHER_NAMESPACE
        assert [(row.state, row.proof) for row in store.look()] == [("unknown", None)]
        held = files(tmp_path)
        with pytest.raises(ExecutionRefused) as caught:
            store.finish(fence, ident(1))
    assert_refusal(caught, "execution_unproven", UNPROVEN)
    assert files(tmp_path) == held


@pytest.mark.parametrize("moment", ["before", "during", "until"])
def test_a_child_is_bound_only_in_the_recorded_namespace(tmp_path, moment):
    runtime, kernel, store = make_store(tmp_path)
    with lock(runtime, tmp_path) as fence:
        begin(store, fence)
        kernel.processes[CHILD] = child_row()
        if moment == "during":
            kernel.moves_to = OTHER_NAMESPACE
        else:
            kernel.moves_to = kernel.namespace if moment == "until" else None
            kernel.namespace = OTHER_NAMESPACE
        before = record_path(tmp_path, "open", ident(1)).read_bytes()
        with pytest.raises(ExecutionRefused) as caught:
            store.note_process(fence, ident(1), CHILD)
    assert_refusal(caught, "execution_unproven", UNPROVEN)
    assert record_path(tmp_path, "open", ident(1)).read_bytes() == before


def test_a_starter_is_recorded_only_in_one_namespace(tmp_path):
    runtime, kernel, store = make_store(tmp_path)
    with lock(runtime, tmp_path) as fence:
        kernel.moves_to = OTHER_NAMESPACE
        with pytest.raises(ExecutionRefused) as caught:
            begin(store, fence)
        assert_refusal(caught, "execution_unproven", UNPROVEN)
        assert not record_path(tmp_path, "open", ident(1)).exists()
        begin(store, fence)
    assert read_json(record_path(tmp_path, "open", ident(1)))["pid_namespace"] == OTHER_NAMESPACE


@pytest.mark.parametrize("state", ["Z", "X", "x"])
def test_an_ended_child_keeps_the_digest_of_its_life(tmp_path, state):
    runtime, kernel, store = make_store(tmp_path)
    with lock(runtime, tmp_path) as fence:
        begin(store, fence)
        noted = note(store, fence, kernel)
        before = record_path(tmp_path, "open", ident(1)).read_bytes()
        kernel.processes[CHILD] = child_row(state=state, cmdline=b"")
        assert store.note_process(fence, ident(1), CHILD) == noted
        kernel.processes[CHILD] = child_row(state=state, cmdline=b"", start="201")
        with pytest.raises(ExecutionRefused) as caught:
            store.note_process(fence, ident(1), CHILD)
    assert caught.value.code == "execution_mismatch"
    assert record_path(tmp_path, "open", ident(1)).read_bytes() == before


@pytest.mark.parametrize("reason", ["Z", "X", "x", "namespace", "until"])
def test_the_digest_is_renewed_only_from_the_living_program(tmp_path, reason):
    runtime, kernel, store = make_store(tmp_path)
    with lock(runtime, tmp_path) as fence:
        begin(store, fence)
        noted = note(store, fence, kernel)["process"]
        if reason in ("namespace", "until"):
            kernel.processes[CHILD] = child_row(cmdline=b"foreign\0")
            kernel.moves_to = OTHER_NAMESPACE
            if reason == "until":
                kernel.namespace, kernel.moves_to = OTHER_NAMESPACE, kernel.namespace
        else:
            kernel.processes[CHILD] = child_row(state=reason, cmdline=b"")
        updated = store.note_session(fence, ident(1), SESSION)
    assert updated["session"] == SESSION
    assert updated["process"] == noted
    assert read_json(record_path(tmp_path, "open", ident(1))) == updated


_FITTING_ENDS = {
    (by, proof, shape)
    for by in ("starter", "stop")
    for proof, shapes in {
        "group_gone": ("process", "both"),
        "number_reused": ("process", "both"),
        "other_boot": ("bare", "session", "process", "both"),
    }.items()
    for shape in shapes
}
_FITTING_ENDS |= {("starter", "not_started", "bare"), ("starter", "not_started", "session")}
_FITTING_ENDS |= {("stop", "session_gone", "session"), ("stop", "set_aside", "none")}
_FITTING_ENDS |= {("owner", "set_aside", shape) for shape in ("none", "bare", "session", "process", "both")}


@pytest.mark.parametrize("by", ["starter", "stop", "owner"])
@pytest.mark.parametrize("proof", END_PROOFS)
def test_a_closing_file_counts_only_when_its_parts_agree(tmp_path, by, proof):
    for shape in ("none", "bare", "session", "process", "both"):
        base = tmp_path / shape
        base.mkdir()
        runtime, kernel, store = make_store(base)
        with lock(runtime, base) as fence:
            record = begin(store, fence)
            if shape in ("process", "both"):
                record = note(store, fence, kernel)
            if shape in ("session", "both"):
                record = store.note_session(fence, ident(1), SESSION)
            plant(
                record_path(base, "closed", ident(1)),
                dumped(closing(ident(1), None if shape == "none" else record, by=by, proof=proof)),
            )
            state = "running" if shape in ("process", "both") else "starting"
            fits = (by, proof, shape) in _FITTING_ENDS
            assert [row.state for row in store.look()] == ([] if fits else [state]), shape
            if not fits:
                with pytest.raises(ExecutionRefused) as caught:
                    begin(store, fence, ident(2))
                assert_refusal(caught, "execution_open", OPEN)


def test_the_limit_counts_damaged_closing_files_before_the_work(tmp_path):
    runtime, kernel, store = make_store(tmp_path)
    for number in range(65):
        identifier = ident(number + 1)
        plant(record_path(tmp_path, "open", identifier), dumped(_valid_body(identifier)))
        plant(record_path(tmp_path, "closed", identifier), b"{")
    attempts = []
    attempt = store._attempt
    store._attempt = lambda kind, identifier: attempts.append(kind) or attempt(kind, identifier)
    kernel.raises = {"read", "group", "namespace"}
    assert store.look() == [OpenExecution(None, None, "unreadable", None)]
    assert attempts == ["closed"] * 65
    assert kernel.sleeps == []
    identifier = ident(65)
    plant(record_path(tmp_path, "closed", identifier), dumped(closing(identifier, None)))
    assert [row.identifier for row in store.look()] == [ident(number + 1) for number in range(64)]
