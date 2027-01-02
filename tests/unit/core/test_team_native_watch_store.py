# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Public watch provisioning against a real mailbox and an approved journal."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager, nullcontext
from datetime import datetime, timezone
import hashlib
import json
import os
import sqlite3
import stat
from threading import Barrier
from types import SimpleNamespace

import pytest

from conftest import symlink_or_skip
from aegis_core import team_lifecycle_writers as writers
from aegis_core import team_native_watch_store as watch
from aegis_core.storage_confined import ConfinedFile, ConfinedFileError, open_directory
from aegis_core.team_run_state import TeamStateRefusal, writer_lock
from tests.unit.core.test_team_lifecycle import event, policy, raw, request as work, target
from tests.unit.core.test_team_mailbox import mailbox, make_store, owner_plane

ACTIONS = {
    "lifecycle_hold": "Review the canonical obligation.",
    "running": "Observe the existing association.",
    "effect_unknown": "Reconcile the original operation before proceeding.",
    "stopped_before_call": "Observe again before any retry.",
    "bridge_refused": "Recheck eligibility before another observation.",
    "eligibility_changed": "Read fresh canonical eligibility.",
    "bridge_hold": "Recheck fixture readiness.",
    "observation_timeout": "Observe again within a fresh budget.",
    "observation_invalid": "Check the evidence-only observation contract.",
    "observation_failed": "Repeat the read-only observation.",
    "settlement_required": "Await exact canonical settlement.",
    "observation_refused": "Inspect the original association before observing again.",
    "poll_unavailable": "Use an observation port for the existing association.",
    "association_missing": "Reconcile the original canonical intent.",
    "unqualified": "Retain the refusal. Native execution is unavailable.",
    "invalid_budget": "Use finite watch bounds and a stop event.",
    "store_uncertain": "Inspect retained evidence before any further mutation.",
    "too_large": "Reduce the record to the watch byte limit.",
    "attempt_limit": "Preserve attempts and reconcile outstanding operations.",
    "history_limit": "Preserve history and reconcile outstanding operations.",
    "io": "Check private storage and the mailbox clock.",
    "database_error": "Preserve the database and check its integrity and availability.",
    "lifecycle_unavailable": "Restore the canonical lifecycle and observe again.",
    "fenced": "Read status and use the current generation.",
    "invalid_generation": "Supply positive generations one apart for advance.",
    "busy": "Wait for the current worker to finish.",
    "invalid_record": "Reconcile the stored records with canonical evidence.",
    "invalid_config": "Restore the matching configuration and control record.",
    "unsupported_schema": "Preserve this store and initialize a new watch elsewhere.",
    "missing_store": "Locate the complete watch store.",
    "already_exists": "Inspect the existing watch or choose an unused root.",
    "unsafe_path": "Choose a stable private directory under owner control.",
    "invalid_input": "Supply a watch ID and an open mailbox.",
    "evidence_only_required": "Declare evidence-only operation.",
    "unsupported_platform": "Use a POSIX host with directory descriptors and flock.",
}
FLAGS = {"execution_enabled": False, "native_qualified": False, "evidence_only": True}
SCHEMA = "aegis.native-watch/v1"


def expected(code, state="refused"):
    return dict(FLAGS, state=state, reason=code, code=code, work_complete=False, next_action=ACTIONS[code])


def tree(path):
    entries = {}
    for child in path.iterdir():
        meta = child.lstat()
        if stat.S_ISLNK(meta.st_mode):
            content = os.readlink(child)
        elif stat.S_ISDIR(meta.st_mode):
            content = tree(child)
        else:
            content = child.read_bytes()
        entries[child.name] = meta.st_mode, meta.st_nlink, meta.st_ino, content
    return entries


@contextmanager
def refused(code, base):
    before = tree(base)
    with pytest.raises(watch.WatchRefusal) as caught:
        yield
    assert type(caught.value) is watch.WatchRefusal
    assert caught.value.as_dict() == expected(code)
    assert str(caught.value) == code
    assert tree(base) == before


def clock():
    return datetime(2026, 11, 17, 15, tzinfo=timezone.utc)


@pytest.fixture
def case(tmp_path, owner_plane):
    if os.name != "posix":
        pytest.skip("directory flock required")
    with mailbox(make_store(tmp_path), clock=clock) as box:
        journal = tmp_path / "lc"
        writers.initialize(journal, policy(), mailbox=box)
        reader = writers.Lifecycle(journal, mailbox=box)
        reader.record(event("publish", request=raw(work())))
        reader.record(event("read", "router-1", **target()))
        reader.record(event("decision", "root-1", decision="approve", reason="approved", **target()))
        parent = tmp_path / "private # %"
        parent.mkdir(mode=0o700)
        yield SimpleNamespace(base=tmp_path, box=box, journal=journal, reader=reader,
                              parent=parent, root=parent / "watch # %")


def start(case, **options):
    arguments = dict(root=case.root, lifecycle_root=case.journal, watch_id="first",
                     mailbox=case.box, evidence_only=True)
    return watch.initialize(**{**arguments, **options})


def complete(case):
    assert {p.name: stat.S_IMODE(p.stat().st_mode) for p in case.root.iterdir()} == {
        "config.json": 0o600, "watch.sqlite": 0o600}
    assert stat.S_IMODE(case.root.stat().st_mode) == 0o700
    config = dict(schema=SCHEMA, lifecycle_root=str(case.journal), watch_id="first", evidence_only=True)
    body = json.dumps(config, sort_keys=True, separators=(",", ":")).encode()
    assert (case.root / "config.json").read_bytes() == body
    uri = (case.root / "watch.sqlite").as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        definitions = db.execute("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name")
        assert [" ".join(sql.split()) for sql, in definitions] == [
            "CREATE TABLE attempts (operation_id TEXT PRIMARY KEY, request_id TEXT NOT NULL, "
            "request_sha256 TEXT NOT NULL, generation INTEGER NOT NULL, state TEXT NOT NULL, result TEXT NOT NULL)",
            "CREATE TABLE control (schema TEXT NOT NULL, config_sha256 TEXT NOT NULL, generation INTEGER NOT NULL, "
            "iterations INTEGER NOT NULL, holds TEXT NOT NULL)",
            "CREATE TABLE history (sequence INTEGER PRIMARY KEY, operation_id TEXT NOT NULL, "
            "state TEXT NOT NULL, record TEXT NOT NULL)",
        ]
        assert db.execute("SELECT * FROM control").fetchall() == [
            (SCHEMA, hashlib.sha256(body).hexdigest(), 1, 0, "{}")]
        assert db.execute("SELECT * FROM attempts").fetchall() == []
        assert db.execute("SELECT * FROM history").fetchall() == []


def test_approved(case):
    before = tree(case.base)
    status = case.reader.status()
    assert status["obligations"] == [
        dict(target(), state="pending", owner="coordinator", next_decision="review", blocker=None)]
    assert status["continuation_holds"] == {}
    assert start(case, root=str(case.root)) == dict(
        FLAGS, schema="aegis.watch-status/v1", watch_id="first", state="observed", generation=1,
        iterations=0, observation_error=None, attempts=[], history=[], holds={}, hold_actions={},
        obligations=status["obligations"], lifecycle_head=status["head"], work_complete=False)
    complete(case)
    assert list(case.parent.iterdir()) == [case.root]
    assert tree(case.journal) == before["lc"][-1]
    assert tree(case.box.root) == before["mail"][-1]
    assert watch.sample(case.journal, case.box) == status
    with refused("already_exists", case.base):
        start(case)


def test_advice():
    assert (watch.MAX_ATTEMPTS, watch.MAX_HISTORY, watch.MAX_RECORD_BYTES,
            watch.MAX_OBSERVATION_SECONDS) == (10000, 40000, 16384, 30)
    for code, action in ACTIONS.items():
        assert watch.advice(code) == {"reason": code, "next_action": action}
        assert watch.hold(code) == expected(code, "hold")
        assert watch.WatchRefusal(code).as_dict() == expected(code)
    for code in ([], "foreign"):
        with pytest.raises(watch.WatchRefusal) as error:
            watch.advice(code)
        assert error.value.as_dict() == expected("invalid_record")


def unexpected(*args, **kwargs):
    pytest.fail("unexpected boundary call")


@pytest.mark.parametrize("missing", ["posix", "descriptor", "sync", "flock", "nofollow"])
def test_capabilities_before_access(tmp_path, monkeypatch, missing):
    if missing == "descriptor":
        monkeypatch.setattr(watch, "descriptor_supported", lambda: False)
    elif missing == "flock":
        monkeypatch.setattr(watch, "flock_supported", lambda: False)
    elif missing == "sync":
        monkeypatch.setattr(watch, "os", SimpleNamespace(**{**vars(os), "fsync": None}))
    elif missing == "nofollow":
        monkeypatch.setattr(watch, "os", SimpleNamespace(**{**vars(os), "O_NOFOLLOW": None}))
    else:
        monkeypatch.setattr(watch, "os", SimpleNamespace(**{**vars(os), "name": "nt"}))
    monkeypatch.setattr(watch, "open_directory", unexpected)
    for call in (watch.initialize, watch.inputs, watch.sample):
        with refused("unsupported_platform", tmp_path):
            if call is watch.initialize:
                call(None, None, [], mailbox=None)
            else:
                call(None, None)


@pytest.mark.parametrize("flag", [None, False, 1])
def test_literal_opt_in(case, flag, monkeypatch):
    monkeypatch.setattr(watch, "open_directory", unexpected)
    with refused("evidence_only_required", case.base):
        options = {} if flag is None else {"evidence_only": flag}
        watch.initialize(case.root, case.journal, "first", mailbox=case.box, **options)


@pytest.mark.parametrize("field,value,code", [
    ("watch_id", "bad\n", "invalid_input"), ("watch_id", [], "invalid_input"),
    ("mailbox", object(), "invalid_input"), ("root", 7, "invalid_input"),
    ("lifecycle_root", None, "invalid_input"), ("root", "relative", "unsafe_path"),
    ("root", "/", "unsafe_path"), ("lifecycle_root", "/a/../b", "unsafe_path"),
    ("lifecycle_root", ("/" + "a" * 250) * 70, "too_large"),
    ("lifecycle_root", ("/" + "é" * 100) * 30, "too_large"),
], ids=["bad-slug", "list", "mailbox", "root", "journal", "relative", "filesystem-root",
        "traversal", "oversize", "escaped"])
def test_input_before_walk(case, monkeypatch, field, value, code):
    monkeypatch.setattr(watch, "open_directory", unexpected)
    with refused(code, case.base):
        start(case, **{field: value})


def test_closed_before_path(case):
    case.box.close()
    with refused("invalid_input", case.base):
        start(case, root="relative")


def test_clock_failure(case):
    def failed_clock():
        raise OSError("private")

    with mailbox(case.box.root, clock=failed_clock) as box:
        with refused("io", case.base):
            start(case, mailbox=box)
    complete_after_retry(case)


@pytest.mark.parametrize("kind,code", [
    ("missing", "unsafe_path"), ("parent", "unsafe_path"), ("higher", "unsafe_path"),
    ("link", "unsafe_path"), ("busy", "busy"), ("empty", "already_exists"),
    ("legacy", "already_exists"), ("dangling", "already_exists"), ("file", "already_exists"),
    ("clean", "lifecycle_unavailable"), ("broken", "lifecycle_unavailable"),
])
def test_precedence(case, kind, code, monkeypatch):
    root = case.root
    if kind == "parent":
        case.parent.chmod(0o720)
    if kind == "higher":
        higher = case.parent / "higher"
        higher.mkdir()
        higher.chmod(0o777)
        (higher / "private").mkdir(mode=0o700)
        root = higher / "private" / "new"
    if kind == "missing":
        root = case.parent / "absent" / "new"
    if kind == "link":
        symlink_or_skip(case.parent, case.base / "alias", target_is_directory=True)
        root = case.base / "alias" / "new"
    if kind in ("empty", "legacy"):
        root.mkdir()
        if kind == "legacy":
            (root / "watch.sqlite").touch()
    if kind == "dangling":
        symlink_or_skip(case.base / "absent", root)
    if kind == "file":
        root.touch()
    journal = case.base / "absent"
    if kind == "broken":
        journal = case.journal
        (journal / "policy.json").write_bytes(b"{")
    if code != "lifecycle_unavailable":
        monkeypatch.setattr(watch, "Lifecycle", unexpected)
    monkeypatch.setattr(watch, "os", SimpleNamespace(**{**vars(os), "mkdir": unexpected}))
    with writer_lock(case.parent, "watch") if kind == "busy" else nullcontext():
        with refused(code, case.base):
            start(case, root=root, lifecycle_root=journal)


class Interrupted(BaseException):
    """Process loss without ordinary error handling."""


def test_interruptions_and_retry(case, monkeypatch):
    orphans = {}
    for point in ("mkdir", "config"):
        def interrupt_mkdir(*args, **kwargs):
            os.mkdir(*args, **kwargs)
            raise Interrupted

        class InterruptedFile(ConfinedFile):
            def publish_bytes(self, data, **options):
                super().publish_bytes(data, **options)
                raise Interrupted

        if point == "mkdir":
            monkeypatch.setattr(watch, "os", SimpleNamespace(**{**vars(os), "mkdir": interrupt_mkdir}))
        else:
            monkeypatch.setattr(watch, "ConfinedFile", InterruptedFile)
        with pytest.raises(Interrupted):
            start(case)
        monkeypatch.setattr(watch, "os", os)
        monkeypatch.setattr(watch, "ConfinedFile", ConfinedFile)
        assert not os.path.lexists(case.root)
        current = tree(case.parent)
        added, = current.keys() - orphans.keys()
        assert set(current[added][-1]) == (set() if point == "mkdir" else {"config.json"})
        assert orphans.items() <= current.items()
        orphans = current
    assert start(case)["state"] == "observed"
    complete(case)
    after = tree(case.parent)
    del after[case.root.name]
    assert after == orphans


def test_competing_initializers(case):
    gate = Barrier(2, timeout=5)

    def attempt():
        gate.wait()
        try:
            return start(case)
        except watch.WatchRefusal as error:
            return error.as_dict()

    with ThreadPoolExecutor(max_workers=2) as pool:
        jobs = [pool.submit(attempt) for _ in range(2)]
        results = [job.result(timeout=10) for job in jobs]
    winner, = [row for row in results if row["state"] == "observed"]
    results.remove(winner)
    assert results in ([expected("busy")], [expected("already_exists")])
    assert list(case.parent.iterdir()) == [case.root]
    complete(case)


@pytest.mark.parametrize("failure", ["create", "commit", "open"])
def test_private_sql_failure(case, failure, monkeypatch):
    calls = []

    class Connection(sqlite3.Connection):
        def execute(self, sql, *args):
            if failure == "create" and sql.startswith("CREATE"):
                raise sqlite3.OperationalError("private")
            return super().execute(sql, *args)

        def commit(self):
            super().commit()
            if failure == "commit":
                raise sqlite3.OperationalError("private")

        def close(self):
            calls.append("close")
            super().close()

    def connect(database, **options):
        stage, = case.parent.iterdir()
        assert database == (stage / "watch.sqlite").as_uri() + "?mode=rw"
        assert options["uri"] is True and options["timeout"] == 1
        if failure == "open":
            raise sqlite3.OperationalError("private")
        return sqlite3.connect(database, factory=Connection, **options)

    monkeypatch.setattr(watch, "sqlite3", SimpleNamespace(**{**vars(sqlite3), "connect": connect}))
    with refused("database_error", case.base):
        start(case)
    monkeypatch.setattr(watch, "sqlite3", sqlite3)
    assert calls == ([] if failure == "open" else ["close"])
    complete_after_retry(case)


def complete_after_retry(case):
    assert start(case)["state"] == "observed"
    complete(case)


@pytest.mark.parametrize("point", ["config", "empty", "stage"])
def test_sync_unwinds(case, monkeypatch, point):
    class FailedFlush(ConfinedFile):
        def publish_bytes(self, data, **options):
            super().publish_bytes(data, **options)
            if bool(data) == (point == "config"):
                raise ConfinedFileError("durability")

    def fail(fd):
        if os.path.samestat(os.fstat(fd), case.parent.stat()):
            return os.fsync(fd)
        raise OSError("private")

    if point == "stage":
        monkeypatch.setattr(watch, "os", SimpleNamespace(**{**vars(os), "fsync": fail}))
    else:
        monkeypatch.setattr(watch, "ConfinedFile", FailedFlush)
    with refused("io", case.base):
        start(case)
    monkeypatch.setattr(watch, "os", os)
    monkeypatch.setattr(watch, "ConfinedFile", ConfinedFile)
    complete_after_retry(case)


@pytest.mark.parametrize("point", ["sync", "exit", "rename"])
def test_publication_uncertain(case, monkeypatch, point):
    def sync(fd):
        if os.path.samestat(os.fstat(fd), case.parent.stat()):
            raise OSError("private")
        os.fsync(fd)

    @contextmanager
    def lost_exit(*args):
        with writer_lock(*args):
            yield
        raise TeamStateRefusal("lock_unavailable")

    def rename(*args, **options):
        os.rename(*args, **options)
        raise OSError("private")

    before = tree(case.base)
    if point == "exit":
        monkeypatch.setattr(watch, "writer_lock", lost_exit)
    elif point == "sync":
        monkeypatch.setattr(watch, "os", SimpleNamespace(**{**vars(os), "fsync": sync}))
    else:
        monkeypatch.setattr(watch, "os", SimpleNamespace(**{**vars(os), "rename": rename}))
    assert start(case) == expected("store_uncertain", "hold")
    monkeypatch.setattr(watch, "writer_lock", writer_lock)
    monkeypatch.setattr(watch, "os", os)
    complete(case)
    assert list(case.parent.iterdir()) == [case.root]
    assert tree(case.journal) == before["lc"][-1]
    assert tree(case.box.root) == before["mail"][-1]
    with refused("already_exists", case.base):
        start(case)


def test_unwind_proof_lost(case, monkeypatch):
    def lose_identity(database, **options):
        stage, = case.parent.iterdir()
        stage.rename(case.parent / "retained")
        stage.mkdir(mode=0o700)
        (stage / "foreign").touch()
        raise sqlite3.OperationalError("private")

    before = tree(case.base)
    monkeypatch.setattr(watch, "sqlite3", SimpleNamespace(**{**vars(sqlite3), "connect": lose_identity}))
    assert start(case) == expected("store_uncertain", "hold")
    assert not case.root.exists()
    assert tree(case.journal) == before["lc"][-1]
    assert tree(case.box.root) == before["mail"][-1]
    retained = case.parent / "retained"
    assert {p.name for p in retained.iterdir()} == {"config.json", "watch.sqlite"}
    other, = [p for p in case.parent.iterdir() if p != retained]
    assert list(other.iterdir()) == [other / "foreign"]


@contextmanager
def masked(bits):
    saved = os.umask(bits)
    try:
        yield
    finally:
        os.umask(saved)


@pytest.mark.parametrize("bits", [0o200, 0o300, 0o277])
def test_umask_keeps_the_store_private(case, bits):
    with masked(bits):
        assert start(case)["state"] == "observed"
    complete(case)
    assert list(case.parent.iterdir()) == [case.root]


@pytest.mark.parametrize("point", ["open", "mode"])
def test_unopened_stage_is_removed(case, monkeypatch, point):
    def unopened(base, path, **options):
        if path.parent == case.parent and path.name.startswith(".watch-"):
            raise ConfinedFileError("io")
        return open_directory(base, path, **options)

    def unset(*args, **options):
        raise OSError("private")

    if point == "open":
        monkeypatch.setattr(watch, "open_directory", unopened)
        with refused("io", case.base):
            start(case)
    else:
        monkeypatch.setattr(watch, "os", SimpleNamespace(**{**vars(os), "chmod": unset}))
        with masked(0o200), refused("io", case.base):
            start(case)
    monkeypatch.setattr(watch, "os", os)
    monkeypatch.setattr(watch, "open_directory", open_directory)
    complete_after_retry(case)


def test_exchanged_stage_is_not_removed(case, monkeypatch):
    def exchange(base, path, **options):
        if path.parent == case.parent and path.name.startswith(".watch-"):
            path.rename(case.parent / "retained")
            path.mkdir(mode=0o700)
            raise ConfinedFileError("io")
        return open_directory(base, path, **options)

    monkeypatch.setattr(watch, "open_directory", exchange)
    assert start(case) == expected("store_uncertain", "hold")
    assert len(list(case.parent.iterdir())) == 2 and not case.root.exists()


def test_lost_mkdir_outcome(case, monkeypatch):
    def lost(*args, **options):
        os.mkdir(*args, **options)
        raise OSError("private")

    monkeypatch.setattr(watch, "os", SimpleNamespace(**{**vars(os), "mkdir": lost}))
    assert start(case) == expected("store_uncertain", "hold")
    monkeypatch.setattr(watch, "os", os)
    orphan, = case.parent.iterdir()
    assert orphan != case.root and tree(orphan) == {}
    old = orphan.stat()
    complete_after_retry(case)
    assert os.path.samestat(old, orphan.stat()) and tree(orphan) == {}


def test_one_sample_with_canonical_hold(case):
    journal = case.base / "pending"
    writers.initialize(journal, policy(), mailbox=case.box)
    reader = writers.Lifecycle(journal, mailbox=case.box)
    reader.record(event("publish", request=raw(work())))
    status = reader.status()
    calls = []

    def once():
        calls.append("sample")
        return clock()

    with mailbox(case.box.root, clock=once) as box:
        result = start(case, lifecycle_root=journal, mailbox=box)
    assert calls == ["sample"]
    assert result["holds"] == status["continuation_holds"]
    assert result["hold_actions"] == {
        "work": {"reason": "lifecycle_hold", "next_action": ACTIONS["lifecycle_hold"]}}
    assert result["lifecycle_head"] == status["head"]


@pytest.mark.parametrize("aux", ["watch.sqlite-journal", "watch.sqlite-wal", "watch.sqlite-shm", "other"])
def test_unexpected_leaf_before_connect(case, monkeypatch, aux):
    class Extra(ConfinedFile):
        def publish_bytes(self, data, **options):
            super().publish_bytes(data, **options)
            if not data:
                stage, = case.parent.iterdir()
                (stage / aux).touch(mode=0o600)

    monkeypatch.setattr(watch, "ConfinedFile", Extra)
    monkeypatch.setattr(watch, "sqlite3", SimpleNamespace(**{**vars(sqlite3), "connect": unexpected}))
    assert start(case) == expected("store_uncertain", "hold")
    monkeypatch.setattr(watch, "ConfinedFile", ConfinedFile)
    monkeypatch.setattr(watch, "sqlite3", sqlite3)
    orphan, = case.parent.iterdir()
    assert orphan != case.root
    before = tree(orphan)
    assert set(before) == {"config.json", "watch.sqlite", aux}
    complete_after_retry(case)
    assert tree(orphan) == before


@pytest.mark.parametrize("fault,code", [("control", "invalid_config"), ("ddl", "unsupported_schema")])
def test_readback_before_commit(case, monkeypatch, fault, code):
    actions = []

    class Mismatch(sqlite3.Connection):
        def execute(self, sql, *args):
            result = super().execute(sql, *args)
            if sql.startswith("INSERT"):
                if fault == "control":
                    super().execute("UPDATE control SET config_sha256 = 'wrong'")
                else:
                    super().execute("DROP TABLE history")
            return result

        def rollback(self):
            actions.append("rollback")
            super().rollback()

        def commit(self):
            pytest.fail("invalid database committed")

    def connect(*args, **options):
        return sqlite3.connect(*args, factory=Mismatch, **options)

    monkeypatch.setattr(watch, "sqlite3", SimpleNamespace(**{**vars(sqlite3), "connect": connect}))
    with refused(code, case.base):
        start(case)
    assert actions == ["rollback"]


def test_fatal_sql_error_releases_handles(case, monkeypatch):
    actions = []

    class Fatal(sqlite3.Connection):
        def execute(self, sql, *args):
            result = super().execute(sql, *args)
            if sql.startswith("INSERT"):
                raise Interrupted
            return result

        def rollback(self):
            actions.append("rollback")
            super().rollback()

        def close(self):
            actions.append("close")
            super().close()

    def connect(*args, **options):
        return sqlite3.connect(*args, factory=Fatal, **options)

    monkeypatch.setattr(watch, "sqlite3", SimpleNamespace(**{**vars(sqlite3), "connect": connect}))
    with pytest.raises(Interrupted):
        start(case)
    monkeypatch.setattr(watch, "sqlite3", sqlite3)
    assert actions == ["rollback", "close"]
    assert not case.root.exists()
    orphan, = case.parent.iterdir()
    before = tree(orphan)
    complete_after_retry(case)
    assert tree(orphan) == before
