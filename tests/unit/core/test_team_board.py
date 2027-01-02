"""Board public API: legacy wire parity, refusal atomicity and confined storage."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
import errno
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from threading import Event
from types import SimpleNamespace

import pytest

from conftest import symlink_or_skip
from aegis_core import team_board as core
from aegis_core import team_mailbox_store as storage
from aegis_core.team_mailbox_primitives import BusyError, LockReleaseWarning, MailboxRefusal, RoleTables
from aegis_core.team_mailbox_refusals import MailboxReasonError, render_mailbox_refusal
from aegis_core.workspace.layout import UserLayout
from tools import hierarchy_board as legacy


NOW = datetime(2026, 11, 16, 12, tzinfo=timezone.utc)
WAIT_ADVICE = "Wait for the rate window to pass before retrying the post or disposition."
ROLES = RoleTables(writes={"owner": {"initialize", "configure", "publish", "disposition",
                                      "move_position", "tombstone"},
                          "child": {"publish", "disposition", "move_position"}})
OPTIONS = dict(clock=lambda: NOW, roles=ROLES, hosts={"test-host": object()}, caller_role="owner")
CHANNEL = {"channel": "alpha", "orchestrator": "a/orchestrator", "source": "owner"}
GRANT = {"channel": "alpha", "endpoint": "a/lane/one", "access": "post", "source": "owner"}


@pytest.fixture(autouse=True)
def owner_plane(tmp_path, monkeypatch):
    layout = UserLayout(tmp_path / "owner")
    layout.aegis_dir.mkdir(parents=True, mode=0o700)
    monkeypatch.setattr(storage, "pwd", SimpleNamespace(
        getpwuid=lambda uid: SimpleNamespace(pw_dir=str(layout.home))))
    return layout.aegis_dir


def make_store(tmp_path, name="board"):
    if not storage.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    root = tmp_path / name
    core.initialize(root, **OPTIONS)
    with core.Board(root, **OPTIONS) as board:
        board.configure("channel", CHANNEL)
        board.configure("grant", GRANT)
    return root


def post(key="one", **changes):
    return {"channel": "alpha", "key": key, "kind": "note", "body": "hello", **changes}


def snapshot(root):
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def refused(reason):
    return pytest.raises(MailboxRefusal, match="^mailbox refused: " + reason + "$")


def plant_grant_history(root, target):
    """Append exact grant events so a cap test does not depend on the publish rate limit."""
    events = root / "events"
    names = sorted(path.name for path in events.iterdir() if core.EVENT_NAME.fullmatch(path.name))
    seq = int(names[-1][:8])
    raw = (events / names[-1]).read_bytes()
    previous = hashlib.sha256(raw).hexdigest()
    while seq < target:
        seq += 1
        event = {"schema": core.SCHEMA, "seq": seq, "at": "2026-11-16T12:00:00.000000Z", "kind": "grant",
                 "data": {"access": "read", "channel": "alpha", "endpoint": "a/lane/e%06d" % seq,
                          "source": "owner"}, "prev": previous}
        event["digest"] = core.event_digest(event)
        raw = core.encoded(event) + b"\n"
        (events / ("%08d.json" % seq)).write_bytes(raw)
        previous = hashlib.sha256(raw).hexdigest()
    return seq


class WaitClock:
    def __init__(self, after_sleep=lambda: None):
        self.elapsed = 0.0
        self.after_sleep = after_sleep

    def monotonic(self):
        return self.elapsed

    def sleep(self, seconds):
        assert seconds > 0
        self.elapsed = round(self.elapsed + seconds, 8)
        self.after_sleep()

    def inject(self, board):
        board.monotonic = self.monotonic
        board.sleep = self.sleep


@pytest.mark.parametrize("case", ["normal", "contended_writer", "pending_event"])
def test_publish_read_retry_and_legacy_wire_parity(tmp_path, monkeypatch, case):
    root = make_store(tmp_path)
    monkeypatch.setattr(legacy, "now_utc", lambda: NOW)
    monkeypatch.setattr(legacy, "timestamp", lambda: "2026-11-16T12:00:00.000000Z")
    old = legacy.Board(tmp_path / "legacy")
    old.initialize()
    with old.lock():
        state = old.load()
        old.append(state, "channel", CHANNEL)
        old.append(state, "grant", GRANT)
    with core.Board(root, **OPTIONS) as board:
        if case == "contended_writer":
            lock, old_lock = (path / ".write.lock" for path in (root, old.path))
            lock.touch()
            old_lock.touch()
            timer = WaitClock(lock.unlink)
            timer.inject(board)
            monkeypatch.setattr(legacy, "time", WaitClock(old_lock.unlink))
        elif case == "pending_event":
            for path in (root, old.path):
                (path / "events" / (".pending-" + "a0" * 16)).write_bytes(b"unfinished event")
            assert board.verify() == old.verify() == {"ok": True, "events": 3, "posts": 0}
        for request in (post(), post("two", kind="blocker"), post("reply", thread="post-00000005")):
            assert board.publish("a/lane/one", request) == old.publish("a/lane/one", request)
        before = snapshot(root)
        assert board.publish("a/lane/one", post())["replayed"] is True
        assert snapshot(root) == before
        assert board.read_channel("a/lane/one", {"channel": "alpha"}, legacy.cli_line) == old.read_channel(
            "a/lane/one", {"channel": "alpha"}, legacy.cli_line)
        assert board.verify() == old.verify()
        assert core.digest_text(board, board.load(), "alpha", NOW) == legacy.digest_text(old, old.load(), "alpha", NOW)
    core_files = snapshot(root)
    legacy_files = snapshot(old.path)
    if case == "pending_event":
        # Legacy skips an exact staging name. A core write removes it before the census.
        stale = "events/.pending-" + "a0" * 16
        assert stale not in core_files
        assert legacy_files.pop(stale) == b"unfinished event"
    assert core_files == legacy_files


@pytest.mark.parametrize("changes,reason", [
    ({"body": "x" * 4097}, "too_large"), ({"body": "\ud800"}, "invalid_record"),
    ({"body": "\x1bP" + "AKIA" + "IOSFODNN7EXAMPLE"}, "invalid_record"),
    ({"channel": []}, "invalid_record"), ({"thread": []}, "invalid_record"),
    ({"references": [{}] * 9}, "too_large"), ({"expires_at": []}, "invalid_record"),
    ({"unexpected": 1}, "invalid_record"), ({"kind": []}, "invalid_record"),
    ({"body": ""}, "invalid_record"), ({"key": []}, "invalid_record"),
])
def test_invalid_publish_has_no_effect_and_retry_works(tmp_path, changes, reason):
    root = make_store(tmp_path)
    with core.Board(root, **OPTIONS) as board:
        before = snapshot(root)
        with refused(reason) as caught:
            board.publish("a/lane/one", post(**changes))
        assert caught.value.as_dict()["next_action"]
        assert snapshot(root) == before
        assert board.publish("a/lane/one", post())["replayed"] is False


@pytest.mark.parametrize("kind,expected", [(OSError, MailboxRefusal), (AttributeError, AttributeError)])
def test_publish_clears_event_undo_on_failure_and_retry(tmp_path, monkeypatch, kind, expected):
    root = make_store(tmp_path)
    original = core.checked_endpoint
    failures = [kind("private-marker")]

    def check(endpoint, roles):
        if failures:
            raise failures.pop()
        return original(endpoint, roles)

    monkeypatch.setattr(core, "checked_endpoint", check)
    with core.Board(root, **OPTIONS) as board:
        before = snapshot(root)
        with pytest.raises(expected) as caught:
            board.publish("a/lane/one", post())
        if expected is MailboxRefusal:
            assert caught.value.reason == "io"
        assert board.calls.event_undo is None
        assert snapshot(root) == before
        assert board.publish("a/lane/one", post())["replayed"] is False
        assert board.calls.event_undo is None


def test_busy_is_typed_then_retry_succeeds(tmp_path):
    root = make_store(tmp_path)
    with core.Board(root, **OPTIONS) as board, storage.Store(root) as peer:
        timer = WaitClock()
        timer.inject(board)
        before = snapshot(root)
        with peer.lock(root):
            with pytest.raises(BusyError) as caught:
                board.publish("a/lane/one", post())
            assert caught.value.reason == "busy"
            assert timer.elapsed == 5.0
        assert snapshot(root) == before
        assert board.publish("a/lane/one", post())["replayed"] is False


@pytest.mark.parametrize("first", ["installed", "legacy"])
@pytest.mark.parametrize("malformed", [False, True], ids=["valid", "malformed"])
def test_board_contention_parity(tmp_path, monkeypatch, first, malformed):
    from hierarchy_router import BusyError as ToolBusyError, lock_contention

    root = make_store(tmp_path, "busy-board")
    event = root / "events" / "00000003.json"
    original = event.read_bytes()
    if malformed:
        record = json.loads(original)
        event.write_bytes(core.encoded({**record, "digest": "0" * 64}) + b"\n")
    before = snapshot(root)
    entered, release = Event(), Event()

    @contextmanager
    def held_writer():
        entered.set()
        assert release.wait(5)
        yield

    def integrity_refusal(action, installed):
        message = "mailbox refused: invalid_record" if installed else "board event changed: 00000003.json"
        with pytest.raises(ValueError) as caught:
            action()
        assert str(caught.value) == message
        assert not lock_contention(caught.value)

    monkeypatch.setattr(legacy, "now_utc", lambda: NOW)
    monkeypatch.setattr(legacy, "timestamp", lambda: "2026-11-16T12:00:00.000000Z")
    with core.Board(root, **OPTIONS) as installed, ThreadPoolExecutor(max_workers=1) as pool:
        old = legacy.Board(root)
        winner, contender = (installed, old) if first == "installed" else (old, installed)
        winner.writer_guard = held_writer
        timer = WaitClock()
        timer.after_sleep = lambda: setattr(timer, "elapsed", 5.0)
        timer.inject(installed)
        monkeypatch.setattr(legacy, "time", timer)
        future = pool.submit(winner.publish, "a/lane/one", post("first"))

        def publish_after_wait():
            return contender.publish("a/lane/one", post("second"))

        def release_writer():
            release.set()
            if malformed:
                integrity_refusal(lambda: future.result(timeout=5), winner is installed)
            else:
                sent = future.result(timeout=5)
                assert (sent["seq"], sent["replayed"]) == (4, False)

        try:
            assert entered.wait(5)
            held = snapshot(root)
            assert held == {**before, ".write.lock": held[".write.lock"]}
            busy_type = BusyError if contender is installed else ToolBusyError
            with pytest.raises(busy_type) as caught:
                publish_after_wait()
            assert lock_contention(caught.value)
            message = ("mailbox refused: busy" if contender is installed else
                       "board is busy; inspect an abandoned lock before retrying")
            assert str(caught.value) == message
            assert timer.elapsed == 5.0
            assert snapshot(root) == held

            timer.elapsed = 0.0
            timer.after_sleep = release_writer
            if malformed:
                integrity_refusal(publish_after_wait, contender is installed)
                assert snapshot(root) == before
                event.write_bytes(original)
                assert publish_after_wait()["seq"] == 4
            else:
                sent = publish_after_wait()
                assert (sent["seq"], sent["replayed"]) == (5, False)
            assert 0 < timer.elapsed < 5.0
        finally:
            release.set()

        count = 1 if malformed else 2
        assert installed.verify() == old.verify() == {"ok": True, "events": 3 + count, "posts": count}
        after = snapshot(root)
        assert installed.publish("a/lane/one", post("second"))["replayed"] is True
        assert old.publish("a/lane/one", post("second"))["replayed"] is True
        assert snapshot(root) == after


@pytest.mark.parametrize("operation", ["legacy-publish", "legacy-cursor", "installed-publish"])
@pytest.mark.parametrize("shape", ["directory", "fifo", "hardlink", "symlink"])
def test_unsafe_board_lock_refuses_without_waiting(tmp_path, monkeypatch, operation, shape):
    root = make_store(tmp_path)
    from hierarchy_router import lock_contention

    lock = root / ".write.lock"
    target = tmp_path / "lock-target"
    target.write_bytes(b"other record")
    if shape == "directory":
        lock.mkdir()
    elif shape == "fifo":
        if not hasattr(os, "mkfifo"):
            pytest.skip("FIFO support required")
        os.mkfifo(lock)
    elif shape == "hardlink":
        os.link(target, lock)
    else:
        symlink_or_skip(target, lock)

    before = snapshot(root)
    entry = lock.lstat()
    timer = WaitClock()
    timer.after_sleep = lambda: setattr(timer, "elapsed", 5.0)
    monkeypatch.setattr(legacy, "time", timer)
    endpoint = "a/lane/one"
    if operation == "installed-publish":
        with core.Board(root, **OPTIONS) as board, refused("unsafe_path") as caught:
            timer.inject(board)
            board.publish(endpoint, post())
        assert caught.value.reason == "unsafe_path"
    else:
        board = legacy.Board(root)
        with pytest.raises(ValueError) as caught:
            if operation == "legacy-publish":
                board.publish(endpoint, post())
            else:
                board.position(endpoint, "alpha")

    assert not lock_contention(caught.value)
    if operation != "installed-publish":
        assert type(caught.value) is ValueError
        message = ("symlink paths are not supported: " + str(lock)
                   if shape == "symlink" and operation == "legacy-publish" else "unsafe board record")
        assert str(caught.value) == message
    assert timer.elapsed == 0
    assert snapshot(root) == before
    after = lock.lstat()
    assert (after.st_dev, after.st_ino, after.st_mode, after.st_nlink) == (
        entry.st_dev, entry.st_ino, entry.st_mode, entry.st_nlink)
    assert target.read_bytes() == b"other record"


def _same_lock_path(name, lock):
    try:
        spelled = os.fspath(name)
    except TypeError:
        return False
    return os.path.normcase(spelled) == os.path.normcase(os.fspath(lock))


def _lock_probe_kind(name, lock, kwargs):
    """Anchored probes use the basename and a directory descriptor.

    Legacy publish falls back to the absolute lock path, passing dir_fd=None,
    when cursor descriptors are unavailable.
    """
    parent = kwargs.get("dir_fd")
    if name == lock.name and parent is not None:
        return "anchored"
    if parent is None and _same_lock_path(name, lock):
        return "absolute"
    return None


def _os_with_probe(open_fn, stat_fn, *, cursor_descriptors=True):
    # Cursor support requires rename(dir_fd). Installed storage does not.
    if cursor_descriptors:
        return SimpleNamespace(**{**vars(os), "open": open_fn, "stat": stat_fn})
    narrowed = {function for function in os.supports_dir_fd
                if getattr(function, "__name__", "") != "rename"}
    return SimpleNamespace(**{**vars(os), "open": open_fn, "stat": stat_fn, "supports_dir_fd": narrowed})


def _vanish_during_probe(lock, timer, budget, collisions, probes, kinds):
    def observe_open(name, flags, *args, **kwargs):
        try:
            return os.open(name, flags, *args, **kwargs)
        except FileExistsError:
            if flags & os.O_EXCL and (name == lock.name or _same_lock_path(name, lock)):
                collisions.append(name)
            raise

    def inspect(name, *args, **kwargs):
        kind = _lock_probe_kind(name, lock, kwargs)
        if kind is not None and collisions and not probes:
            assert len(collisions) == 1
            assert kwargs["follow_symlinks"] is False
            probes.append(lock.name)
            kinds.append(kind)
            if kind == "anchored":
                os.unlink(name, dir_fd=kwargs["dir_fd"])
            else:
                os.unlink(lock)
            if budget == "deadline":
                timer.elapsed = core.LOCK_WAIT_SECONDS
        return os.stat(name, *args, **kwargs)

    return observe_open, inspect


@pytest.mark.parametrize("surface,budget", [
    ("legacy-publish", "remaining"), ("legacy-publish", "deadline"),
    ("legacy-publish-absolute", "remaining"), ("legacy-publish-absolute", "deadline"),
    ("legacy-position", "remaining"), ("legacy-position", "deadline"),
    ("legacy-advance", "no-wait"),
    ("installed-publish", "remaining"), ("installed-publish", "deadline"),
])
def test_board_lock_release_during_probe(tmp_path, monkeypatch, surface, budget):
    root = make_store(tmp_path)
    forced_absolute = surface == "legacy-publish-absolute"
    active = "legacy-publish" if forced_absolute else surface
    cursor_supported = legacy.cursor_descriptors_supported()
    if active in {"legacy-position", "legacy-advance"} and not cursor_supported:
        pytest.skip("descriptor-relative legacy cursor required")
    from hierarchy_router import BusyError as ToolBusyError, lock_contention

    endpoint, channel = "a/lane/one", "alpha"
    lock = root / ".write.lock"
    with core.Board(root, **OPTIONS) as board:
        board.publish(endpoint, post())
    before = snapshot(root)
    lock.touch()
    collisions, probes, kinds, polls = [], [], [], []
    timer = WaitClock(lambda: polls.append(timer.elapsed))
    observe_open, inspect = _vanish_during_probe(lock, timer, budget, collisions, probes, kinds)
    boundary = _os_with_probe(observe_open, inspect, cursor_descriptors=not forced_absolute)
    installed = active == "installed-publish"
    # Patch the module binding the product calls. A computed target is not classifiable.
    if installed:
        monkeypatch.setattr(storage, "os", boundary)
    else:
        monkeypatch.setattr(legacy, "os", boundary)
    if forced_absolute:
        assert storage.descriptor_supported()
        assert not legacy.cursor_descriptors_supported()
    monkeypatch.setattr(legacy, "time", timer)
    with core.Board(root, **OPTIONS) as board:
        timer.inject(board)
        old = legacy.Board(root)

        def call():
            if active == "legacy-position":
                return old.position(endpoint, channel)
            if active == "legacy-advance":
                return old.move_position(endpoint, channel, 0)
            return (board if installed else old).publish(endpoint, post())

        if budget == "remaining":
            result = call()
            if active == "legacy-position":
                assert result == 0
            else:
                assert result["replayed"] is True
            assert polls == [core.LOCK_POLL_SECONDS]
        else:
            with pytest.raises(BusyError if installed else ToolBusyError) as caught:
                call()
            assert lock_contention(caught.value)
            assert not polls

    expect_kind = "absolute" if forced_absolute or (active == "legacy-publish" and not cursor_supported) else "anchored"
    assert probes == [lock.name]
    assert kinds == [expect_kind]
    assert snapshot(root) == before


@pytest.mark.parametrize("operation,budget", [
    ("position", "remaining"), ("position", "deadline"),
    ("move_position", "remaining"), ("move_position", "deadline"),
])
def test_installed_cursor_vanished_lock_parity(tmp_path, monkeypatch, operation, budget):
    """Installed cursor acquisition retries a vanished lock and stays typed at the deadline."""
    root = make_store(tmp_path)
    from hierarchy_router import lock_contention

    endpoint, channel = "a/lane/one", "alpha"
    lock = root / ".write.lock"
    with core.Board(root, **OPTIONS) as board:
        board.publish(endpoint, post())
    before = snapshot(root)
    lock.touch()
    collisions, probes, kinds, polls = [], [], [], []
    timer = WaitClock(lambda: polls.append(timer.elapsed))
    observe_open, inspect = _vanish_during_probe(lock, timer, budget, collisions, probes, kinds)
    # Patch the module binding the product calls. A computed target is not classifiable.
    monkeypatch.setattr(storage, "os", _os_with_probe(observe_open, inspect))
    with core.Board(root, **OPTIONS) as board:
        timer.inject(board)

        def call():
            if operation == "position":
                return board.position(endpoint, channel)
            return board.move_position(endpoint, channel, 0)

        if budget == "remaining":
            result = call()
            assert result == (0 if operation == "position" else None)
            assert polls == [core.LOCK_POLL_SECONDS]
        else:
            with pytest.raises(BusyError) as caught:
                call()
            assert lock_contention(caught.value)
            assert not polls

    assert probes == [lock.name]
    assert kinds == ["anchored"]
    assert snapshot(root) == before


def test_legacy_cursor_lock_probe_refusal(tmp_path, monkeypatch):
    root = make_store(tmp_path)
    if not legacy.cursor_descriptors_supported():
        pytest.skip("descriptor-relative legacy cursor required")
    from hierarchy_router import lock_contention

    lock = root / ".write.lock"
    before = snapshot(root)
    lock.touch()

    def inspect(name, *args, **kwargs):
        if name == lock.name and kwargs.get("dir_fd") is not None:
            raise PermissionError(errno.EACCES, "private lock detail")
        return os.stat(name, *args, **kwargs)

    monkeypatch.setattr(legacy, "os", SimpleNamespace(**{**vars(os), "stat": inspect}))
    board = legacy.Board(root)
    with pytest.raises(ValueError, match="^board lock storage is unavailable$") as caught:
        board.move_position("a/lane/one", "alpha", 0)
    assert not lock_contention(caught.value)
    assert snapshot(root) == {**before, lock.name: b""}


def test_release_during_final_poll_is_acquired(tmp_path):
    """A holder that releases as the last poll lands on the deadline is still inside the budget."""
    root = make_store(tmp_path)
    with core.Board(root, **OPTIONS) as board, storage.Store(root) as peer:
        held = peer.lock(root)
        held.__enter__()
        released = []

        def release_at_deadline():
            if timer.elapsed >= core.LOCK_WAIT_SECONDS and not released:
                held.__exit__(None, None, None)
                released.append(timer.elapsed)

        timer = WaitClock(release_at_deadline)
        timer.inject(board)
        try:
            result = board.publish("a/lane/one", post())
        finally:
            if not released:
                held.__exit__(None, None, None)
        assert released == [core.LOCK_WAIT_SECONDS]
        assert timer.elapsed == core.LOCK_WAIT_SECONDS
        assert result["seq"] == 4
        assert result["replayed"] is False


def test_busy_at_deadline_raises_without_another_sleep(tmp_path):
    root = make_store(tmp_path)
    samples = iter((0.0, core.LOCK_WAIT_SECONDS))

    def monotonic():
        return next(samples)

    def sleep(seconds):
        raise AssertionError("slept %r after the deadline" % (seconds,))

    with core.Board(root, **OPTIONS) as board, storage.Store(root) as peer:
        board.monotonic = monotonic
        board.sleep = sleep
        before = snapshot(root)
        with peer.lock(root):
            with pytest.raises(BusyError) as caught:
                board.publish("a/lane/one", post())
            assert caught.value.reason == "busy"
        assert snapshot(root) == before


def test_concurrent_same_key_has_one_publication(tmp_path):
    root = make_store(tmp_path)
    entered, release = Event(), Event()

    def write():
        with core.Board(root, **OPTIONS) as board:
            board.writer_guard = guard
            return board.publish("a/lane/one", post())

    @contextmanager
    def guard():
        entered.set()
        assert release.wait(5)
        yield

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(write)
        try:
            assert entered.wait(5)
            with core.Board(root, **OPTIONS) as board, pytest.raises(BusyError):
                WaitClock().inject(board)
                board.publish("a/lane/one", post())
        finally:
            release.set()
        assert future.result(timeout=5)["replayed"] is False
    with core.Board(root, **OPTIONS) as board:
        assert board.publish("a/lane/one", post())["replayed"] is True
        assert board.verify()["posts"] == 1


def test_concurrent_writers_wait_then_publish_in_order(tmp_path):
    root = make_store(tmp_path)
    entered, release = Event(), Event()

    @contextmanager
    def guard():
        entered.set()
        assert release.wait(5)
        yield

    def write():
        with core.Board(root, **OPTIONS) as board:
            board.writer_guard = guard
            return board.publish("a/lane/one", post())

    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(write)

        def let_writer_finish():
            release.set()
            first.result(timeout=5)

        timer = WaitClock(let_writer_finish)
        try:
            assert entered.wait(5)
            with core.Board(root, **OPTIONS) as board:
                timer.inject(board)
                second = board.publish("a/lane/one", post("two"))
                assert board.verify() == {"ok": True, "events": 5, "posts": 2}
        finally:
            release.set()
        assert 0 < timer.elapsed < 5.0
        assert second["seq"] == first.result(timeout=5)["seq"] + 1


def test_busy_after_acquisition_is_not_retried(tmp_path):
    root = make_store(tmp_path)

    def blocked_guard():
        raise BusyError()

    with core.Board(root, **OPTIONS) as board:
        timer = WaitClock()
        timer.inject(board)
        before = snapshot(root)
        board.writer_guard = blocked_guard
        with pytest.raises(BusyError):
            board.publish("a/lane/one", post())
        assert timer.elapsed == 0
        assert snapshot(root) == before
    with core.Board(root, **OPTIONS) as board:
        assert board.publish("a/lane/one", post())["replayed"] is False


@pytest.mark.parametrize("name", [".pending-x", ".pending-" + "A" * 32, ".pending-" + "1" * 33])
def test_malformed_pending_name_refuses_load_and_write(tmp_path, name):
    root = make_store(tmp_path)
    pending = root / "events" / name
    pending.write_bytes(b"unfinished event")
    before = snapshot(root)
    with core.Board(root, **OPTIONS) as board:
        with refused("invalid_record"):
            board.verify()
        with refused("invalid_record"):
            board.publish("a/lane/one", post())
        assert snapshot(root) == before
        pending.unlink()
        assert board.publish("a/lane/one", post())["seq"] == 4


def test_stale_staging_file_does_not_consume_event_cap(tmp_path):
    """9,999 committed events plus one nlink-1 staging name still accept event 10,000."""
    assert core.MAX_RECORDS == 10000
    root = make_store(tmp_path)
    assert plant_grant_history(root, core.MAX_RECORDS - 1) == core.MAX_RECORDS - 1
    pending = root / "events" / (".pending-" + "ab" * 16)
    pending.write_bytes(b"killed before link")
    assert pending.is_file() and pending.stat().st_nlink == 1
    with core.Board(root, **OPTIONS) as board:
        assert board.verify() == {"ok": True, "events": core.MAX_RECORDS - 1, "posts": 0}
        assert pending.is_file()
        sent = board.publish("a/lane/one", post())
        assert sent["seq"] == core.MAX_RECORDS
        assert sent["replayed"] is False
        assert not pending.exists()
        assert (root / "events" / ("%08d.json" % core.MAX_RECORDS)).is_file()
        assert not list((root / "events").glob(".pending-*"))
        with refused("too_large"):
            board.publish("a/lane/one", post("past"))
        assert board.verify() == {"ok": True, "events": core.MAX_RECORDS, "posts": 1}
        assert not (root / "events" / ("%08d.json" % (core.MAX_RECORDS + 1))).exists()


def test_every_exact_stale_staging_name_is_reaped_on_write(tmp_path):
    root = make_store(tmp_path)
    events = root / "events"
    pending = []
    for token in ("ab", "cd"):
        path = events / (".pending-" + token * 16)
        path.write_bytes(b"killed before link")
        pending.append(path)
    with core.Board(root, **OPTIONS) as board:
        assert board.verify() == {"ok": True, "events": 3, "posts": 0}
        assert all(path.is_file() for path in pending)
        assert board.publish("a/lane/one", post())["seq"] == 4
        assert all(not path.exists() for path in pending)


def test_stale_staging_unlink_failure_is_typed(tmp_path):
    if os.name != "posix":
        pytest.skip("POSIX permissions required")
    root = make_store(tmp_path)
    events = root / "events"
    pending = events / (".pending-" + "ef" * 16)
    pending.write_bytes(b"killed before link")
    events.chmod(0o500)
    try:
        with core.Board(root, **OPTIONS) as board:
            before = snapshot(root)
            with refused("io") as caught:
                board.publish("a/lane/one", post())
            assert pending.name not in str(caught.value)
            assert snapshot(root) == before
    finally:
        events.chmod(0o700)
    assert pending.is_file()


@pytest.mark.parametrize("scenario,reason,scans", [
    ("clean", None, 2),
    ("orphan", None, 3),
    ("at-cap", "too_large", 2),
    ("above-cap", "too_large", 2),
    ("above-cap-orphan", "too_large", 2),
    ("after-cleanup", "too_large", 3),
    ("malformed", "invalid_record", 2),
    ("malformed-at-cap", "too_large", 2),
    ("non-ascii-event", "invalid_record", 2),
    ("symlink", "unsafe_path", 2),
    ("staging-symlink", "unsafe_path", 2),
    ("unlink-fails", "io", 2),
])
def test_append_capacity_uses_locked_staging_scan(tmp_path, monkeypatch, scenario, reason, scans):
    root = make_store(tmp_path)
    events = root / "events"
    event_dir = events.stat()
    pending = events / (".pending-" + "ab" * 16)
    late_name = {"malformed": ".pending-" + "A" * 32, "malformed-at-cap": ".pending-" + "A" * 32,
                 "non-ascii-event": "０００００００５.json", "staging-symlink": ".pending-" + "cd" * 16}
    late = events / late_name.get(scenario, "00000005.json")
    spare = events / "00000006.json"
    if scenario in ("orphan", "above-cap-orphan", "after-cleanup", "unlink-fails"):
        pending.write_bytes(b"interrupted publication")
    before = snapshot(root)
    target = tmp_path / "untouched"
    target.write_bytes(b"outside events")
    limit = 5 if scenario in ("malformed", "non-ascii-event") else 4
    monkeypatch.setattr(core, "MAX_RECORDS", limit)
    monkeypatch.setattr(storage, "MAX_RECORDS", limit)
    visits = []

    def scan(parent):
        if type(parent) is int and os.path.samestat(os.fstat(parent), event_dir):
            visits.append(parent)
            assert (root / ".write.lock").is_file()
            assert not (root / "content" / "post-00000004.json").exists()
            if len(visits) == 2 and scenario not in ("clean", "orphan", "after-cleanup", "unlink-fails"):
                if scenario in ("above-cap", "symlink", "staging-symlink"):
                    symlink_or_skip(target, late)
                else:
                    late.write_bytes(b"late entry")
                if scenario == "above-cap":
                    spare.write_bytes(b"excess entry")
            if len(visits) == 3 and scenario == "after-cleanup":
                assert not pending.exists()
                late.write_bytes(b"after cleanup")
        return os.scandir(parent)

    def unlink(name, *args, **kwargs):
        if scenario == "unlink-fails" and name == pending.name:
            raise PermissionError(errno.EACCES, "refuse staging cleanup")
        return os.unlink(name, *args, **kwargs)

    with core.Board(root, **OPTIONS) as board:
        boundary = SimpleNamespace(**{**vars(os), "scandir": scan, "unlink": unlink})
        monkeypatch.setattr(core, "os", boundary)
        monkeypatch.setattr(storage, "os", boundary)
        try:
            if reason is None:
                assert board.publish("a/lane/one", post())["seq"] == 4
            else:
                with refused(reason):
                    board.publish("a/lane/one", post())
            assert len(visits) == scans
        finally:
            monkeypatch.setattr(core, "os", os)
            monkeypatch.setattr(storage, "os", os)

        assert target.read_bytes() == b"outside events"
        if reason is not None:
            if scenario in ("above-cap", "symlink", "staging-symlink"):
                assert late.is_symlink()
            late.unlink(missing_ok=True)
            spare.unlink(missing_ok=True)
            if scenario == "after-cleanup":
                del before[pending.relative_to(root).as_posix()]
            assert snapshot(root) == before
            assert board.publish("a/lane/one", post())["seq"] == 4
        assert not pending.exists()
        monkeypatch.setattr(core, "MAX_RECORDS", 4)
        monkeypatch.setattr(storage, "MAX_RECORDS", 4)
        full = snapshot(root)
        assert board.publish("a/lane/one", post())["replayed"] is True
        with refused("too_large"):
            board.publish("a/lane/one", post("overflow"))
        assert snapshot(root) == full


def test_disposition_cursor_tombstone_and_authority(tmp_path):
    root = make_store(tmp_path)
    with core.Board(root, **OPTIONS) as board:
        sent = board.publish("a/lane/one", post(kind="blocker"))
        identifier = sent["post_id"]
        assert board.disposition("a/orchestrator", {"post_id": identifier, "state": "resolved"})["open"] is False
        assert board.disposition("a/lane/one", {"post_id": identifier, "state": "reopened"})["open"] is True
        page, moved = board.read_channel("a/lane/one", {"channel": "alpha"}, legacy.cli_line)
        assert page["posts"][0]["post_id"] == identifier
        assert board.position("a/lane/one", "alpha") == 0
        board.move_position("a/lane/one", *moved)
        board.move_position("a/lane/one", *moved)
        assert board.read_channel("a/lane/one", {"channel": "alpha"}, legacy.cli_line)[0]["posts"] == []
        board.tombstone({"post_id": identifier, "reason": "remove", "source": "owner"})
        assert not (root / "content" / (identifier + ".json")).exists()
        assert board.verify()["posts"] == 1
    with core.Board(root, **{**OPTIONS, "caller_role": "child"}) as board:
        before = snapshot(root)
        with refused("unauthorized"):
            board.configure("revoke", {"channel": "alpha", "endpoint": "a/lane/one", "source": "child"})
        assert snapshot(root) == before


@pytest.mark.parametrize("target", ["events", "content", "positions"])
def test_symlink_component_is_refused_without_touching_target(tmp_path, target):
    root = make_store(tmp_path)
    outside = tmp_path / "outside"
    with core.Board(root, **OPTIONS) as board:
        board.publish("a/lane/one", post())
        (root / target).rename(outside)
        symlink_or_skip(outside, root / target, target_is_directory=True)
        before = snapshot(outside)
        with refused("unsafe_path"):
            if target == "positions":
                board.position("a/lane/one", "alpha")
            else:
                board.verify()
        assert snapshot(outside) == before


def test_root_rename_cannot_redirect_existing_board(tmp_path):
    root = make_store(tmp_path)
    replacement = make_store(tmp_path, "replacement")
    with core.Board(root, **OPTIONS) as board:
        moved = tmp_path / "moved"
        root.rename(moved)
        replacement.rename(root)
        before = snapshot(root)
        board.publish("a/lane/one", post())
        assert snapshot(root) == before
        assert len(list((moved / "content").iterdir())) == 1


@pytest.mark.parametrize("spelling", ["native", "windows"])
def test_unsupported_platform_is_typed_and_has_no_effect(tmp_path, monkeypatch, spelling):
    root = tmp_path / "board" if spelling == "native" else "C:\\board"
    monkeypatch.setattr(storage, "descriptor_supported", lambda: False)
    with refused("unsupported_platform"):
        core.initialize(root, **OPTIONS)
    with refused("unsupported_platform"):
        core.Board(root, **OPTIONS)
    with refused("unsupported_platform"):
        storage.initialize_store(root, b"{}\n", [])
    assert not (tmp_path / "board").exists()


@pytest.mark.parametrize("damage", ["unknown", "malformed", "oversized", "sequence", "content", "disposition"])
def test_damaged_history_is_refused_before_write(tmp_path, damage):
    root = make_store(tmp_path)
    with core.Board(root, **OPTIONS) as board:
        sent = board.publish("a/lane/one", post())
    path = sorted((root / "events").iterdir())[-1]
    event = json.loads(path.read_bytes())
    reason = "invalid_record"
    if damage == "unknown":
        event["kind"] = "unknown"
    elif damage == "sequence":
        event["seq"] = True
    elif damage == "disposition":
        event["kind"] = "disposition"
        event["data"] = {"post_id": sent["post_id"], "state": [], "from": "a/lane/one"}
    elif damage == "content":
        (root / "content" / (sent["post_id"] + ".json")).write_bytes(b'{}')
    elif damage == "oversized":
        path.write_bytes(b" " * (core.MAX_BYTES + 1))
        reason = "too_large"
    elif damage == "malformed":
        path.write_bytes(b'{"kind":')
    if damage in {"unknown", "sequence", "disposition"}:
        event["digest"] = core.event_digest(event)
        path.write_bytes(core.encoded(event) + b"\n")
    before = snapshot(root)
    with core.Board(root, **OPTIONS) as board, refused(reason):
        board.publish("a/lane/one", post("two"))
    assert snapshot(root) == before


def test_publication_failure_rolls_back_content_and_allows_retry(tmp_path, monkeypatch):
    root = make_store(tmp_path)
    with core.Board(root, **OPTIONS) as board:
        publish = storage.Store.publish

        def fail_event(store, path, raw, **kwargs):
            if path.parent.name == "events":
                raise OSError("private storage diagnostic")
            return publish(store, path, raw, **kwargs)

        before = snapshot(root)
        monkeypatch.setattr(storage.Store, "publish", fail_event)
        with refused("io"):
            board.publish("a/lane/one", post())
        monkeypatch.setattr(storage.Store, "publish", publish)
        assert snapshot(root) == before
        assert board.publish("a/lane/one", post())["replayed"] is False


def test_bounded_pages_match_legacy_and_references_are_validated(tmp_path):
    root = make_store(tmp_path)
    with core.Board(root, **OPTIONS) as board:
        for number in range(12):
            board.publish("a/lane/one", post("p%d" % number, body="x" * 4096,
                          references=[{"kind": "file", "value": "src/a.py"}]))
        page, _ = board.read_channel("a/lane/one", {"channel": "alpha", "limit": 50}, legacy.cli_line)
        assert len(legacy.cli_line(page)) <= core.MAX_PAGE_BYTES
        assert 0 < len(page["posts"]) < 12
        assert page["remaining"] == 12 - len(page["posts"])


def test_retained_legacy_initialization_needs_no_new_core_dependency(tmp_path):
    repository = Path(__file__).resolve().parents[3]
    tools = tmp_path / "tools"
    tools.mkdir()
    for name in ("hierarchy_board.py", "hierarchy_mailbox.py"):
        (tools / name).write_bytes((repository / "tools" / name).read_bytes())
    root = tmp_path / "legacy"
    result = subprocess.run([sys.executable, "-I", "-S", str(tools / "hierarchy_board.py"),
                             "--board", str(root), "init"], capture_output=True, text=True, timeout=15)
    assert result.stderr == ""
    assert result.returncode == 0
    assert json.loads(result.stdout) == {"board": str(root)}


def test_legacy_fdopen_failure_closes_descriptor(tmp_path, monkeypatch):
    board = legacy.Board(tmp_path / "legacy")
    board.initialize()
    opened = []

    def fail_wrap(fd, *args, **kwargs):
        opened.append(fd)
        raise OSError("wrapper unavailable")

    proxy = SimpleNamespace(**{**vars(os), "fdopen": fail_wrap})
    monkeypatch.setattr(legacy, "os", proxy)
    with pytest.raises(OSError, match="^wrapper unavailable$"):
        with board.lock():
            pytest.fail("failed wrapper was admitted")
    assert len(opened) == 1
    with pytest.raises(OSError) as caught:
        os.fstat(opened[0])
    assert caught.value.errno == errno.EBADF
    assert not (board.path / ".write.lock").exists()
    monkeypatch.setattr(legacy, "os", os)
    with board.lock():
        assert (board.path / ".write.lock").exists()
    assert not (board.path / ".write.lock").exists()


def test_response_failure_rolls_back_event_and_content(tmp_path, monkeypatch):
    root = make_store(tmp_path)
    with core.Board(root, **OPTIONS) as board:
        before = snapshot(root)
        view = core.Board.view

        def fail_view(*args, **kwargs):
            raise OSError("private response failure")

        monkeypatch.setattr(core.Board, "view", fail_view)
        with refused("io"):
            board.publish("a/lane/one", post())
        monkeypatch.setattr(core.Board, "view", view)
        assert snapshot(root) == before
        board.publish("a/lane/one", post())


def test_one_operation_uses_one_injected_clock_observation(tmp_path):
    root = make_store(tmp_path)
    moments = []

    def clock():
        moments.append(NOW)
        return NOW

    with core.Board(root, **{**OPTIONS, "clock": clock}) as board:
        board.publish("a/lane/one", post())
    assert moments == [NOW]


def test_tombstone_failure_is_atomic_and_retry_succeeds(tmp_path, monkeypatch):
    root = make_store(tmp_path)
    with core.Board(root, **OPTIONS) as board:
        sent = board.publish("a/lane/one", post())
        request = {"post_id": sent["post_id"], "reason": "remove", "source": "owner"}
        before = snapshot(root)

        def fail_unlink(*args, **kwargs):
            raise OSError("private deletion failure")

        proxy = SimpleNamespace(**{**vars(os), "unlink": fail_unlink})
        monkeypatch.setattr(core, "os", proxy)
        with refused("io"):
            board.tombstone(request)
        monkeypatch.setattr(core, "os", os)
        assert snapshot(root) == before
        assert board.tombstone(request) == board.tombstone(request)


@pytest.mark.parametrize("operation", ["position", "move_position", "read_thread", "call"])
def test_malformed_public_arguments_are_typed(tmp_path, operation):
    root = make_store(tmp_path)
    with core.Board(root, **OPTIONS) as board:
        before = snapshot(root)
        with refused("invalid_record"):
            if operation == "position":
                board.position([], "alpha")
            elif operation == "move_position":
                board.move_position([], "alpha", 0)
            elif operation == "read_thread":
                board.read_thread("a/lane/one", {"post_id": []}, legacy.cli_line)
            else:
                board.call("a/lane/one", [], {}, legacy.cli_line)
        assert snapshot(root) == before


def test_initialization_failure_closes_descriptors_and_retry_succeeds(tmp_path, monkeypatch):
    if not storage.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    root = tmp_path / "new-board"
    opened = set()

    def tracking_open(*args, **kwargs):
        fd = os.open(*args, **kwargs)
        opened.add(fd)
        return fd

    def tracking_dup(fd):
        copied = os.dup(fd)
        opened.add(copied)
        return copied

    def tracking_close(fd):
        os.close(fd)
        opened.discard(fd)

    def fail_write(*args, **kwargs):
        raise OSError("private write failure")

    proxy = SimpleNamespace(**{**vars(os), "open": tracking_open, "dup": tracking_dup,
                               "close": tracking_close, "write": fail_write})
    monkeypatch.setattr(storage, "os", proxy)
    with refused("io"):
        core.initialize(root, **OPTIONS)
    monkeypatch.setattr(storage, "os", os)
    assert not opened
    assert not root.exists()
    core.initialize(root, **OPTIONS)
    with core.Board(root, **OPTIONS) as board:
        assert board.verify() == {"ok": True, "events": 1, "posts": 0}
    before = snapshot(root)
    with refused("exists"):
        core.initialize(root, **OPTIONS)
    assert snapshot(root) == before


def test_component_rename_during_publication_uses_held_descriptors(tmp_path, monkeypatch):
    root = make_store(tmp_path)
    with core.Board(root, **OPTIONS) as board:
        publish = storage.Store.publish
        detached = tmp_path / "detached"

        def rename_then_publish(store, path, raw, **kwargs):
            if path.parent == board.content:
                board.content.rename(detached)
                board.content.mkdir(mode=0o700)
                (board.content / path.name).write_bytes(b"untouched")
            return publish(store, path, raw, **kwargs)

        monkeypatch.setattr(storage.Store, "publish", rename_then_publish)
        result = board.publish("a/lane/one", post())
        assert result["body"] == "hello"
        assert (board.content / (result["post_id"] + ".json")).read_bytes() == b"untouched"
        assert json.loads((detached / (result["post_id"] + ".json")).read_bytes())["body"] == "hello"


def test_thread_disposition_revoke_and_clock_rate_window(tmp_path):
    root = make_store(tmp_path)
    moment = [NOW]
    with core.Board(root, **{**OPTIONS, "clock": lambda: moment[0]}) as board:
        first = board.publish("a/lane/one", post(kind="blocker"))
        reply = board.publish("a/lane/one", post("reply", thread=first["post_id"]))
        page, moved = board.call("a/lane/one", "board_read_thread", {"post_id": reply["post_id"]}, legacy.cli_line)
        assert [p["post_id"] for p in page["posts"]] == [first["post_id"], reply["post_id"]]
        assert moved is None
        for number in range(core.RATE_LIMIT_ACTIONS - 2):
            board.publish("a/lane/one", post("rate%d" % number))
        before = snapshot(root)
        with refused("rate_limited") as caught:
            board.publish("a/lane/one", post("next"))
        assert caught.value.code == 1
        assert caught.value.as_dict()["next_action"] == WAIT_ADVICE
        assert "a/lane/one" not in str(caught.value.as_dict())
        assert snapshot(root) == before
        from datetime import timedelta
        moment[0] += timedelta(seconds=core.RATE_WINDOW_SECONDS + 1)
        board.publish("a/lane/one", post("next"))
        board.configure("revoke", {"channel": "alpha", "endpoint": "a/lane/one", "source": "owner"})
        before = snapshot(root)
        with refused("invalid_record"):
            board.read_thread("a/lane/one", {"post_id": reply["post_id"]}, legacy.cli_line)
        assert snapshot(root) == before


def rate_limited_payload(caught):
    payload = caught.value.as_dict()
    assert payload == {"status": "refused", "reason": "rate_limited", "code": 1, "next_action": WAIT_ADVICE}
    assert "\n" not in payload["next_action"]
    assert caught.value.code == 1
    return payload


def test_quota_refusal_keeps_replay_and_other_endpoints(tmp_path):
    """A valid post or disposition over the quota is rate_limited and writes nothing.

    The window is a mix of posts and dispositions. Resolve and reopen are both
    inside the cap, and reopen takes the last slot: if either disposition stopped
    counting, the next post would still be admitted. Replay of an identical key
    stays available. A different endpoint has its own window. Invalid input keeps
    its own reason and does not consume a slot.
    """
    assert core.RATE_LIMIT_ACTIONS >= 5
    root = make_store(tmp_path)
    moment = [NOW]
    from datetime import timedelta
    with core.Board(root, **{**OPTIONS, "clock": lambda: moment[0]}) as board:
        blocker = board.publish("a/lane/one", post("blocker", kind="blocker"))
        # Blocker plus these notes leaves three slots: resolve, one post, reopen.
        for number in range(core.RATE_LIMIT_ACTIONS - 4):
            board.publish("a/lane/one", post("q%d" % number))
        before = snapshot(root)
        with refused("invalid_record"):
            board.publish("a/lane/one", post("bad", body=""))
        with refused("invalid_record"):
            board.disposition("a/lane/one", {"post_id": blocker["post_id"], "state": "nope"})
        assert snapshot(root) == before
        resolved = board.disposition(
            "a/lane/one", {"post_id": blocker["post_id"], "state": "resolved"})
        assert resolved["open"] is False
        assert resolved["disposition"]["state"] == "resolved"
        between = board.publish("a/lane/one", post("between"))
        assert between["replayed"] is False
        filled = board.verify()
        assert filled == {"ok": True, "events": core.RATE_LIMIT_ACTIONS + 2,
                          "posts": core.RATE_LIMIT_ACTIONS - 2}
        before = snapshot(root)
        reopened = board.disposition(
            "a/lane/one", {"post_id": blocker["post_id"], "state": "reopened"})
        assert reopened["open"] is True
        assert reopened["disposition"]["state"] == "reopened"
        assert board.verify() == {"ok": True, "events": filled["events"] + 1, "posts": filled["posts"]}
        before = snapshot(root)

        def assert_limited(call):
            with refused("rate_limited") as caught:
                call()
            payload = rate_limited_payload(caught)
            assert "a/lane/one" not in str(payload)
            assert "hello" not in str(payload)
            assert snapshot(root) == before

        assert_limited(lambda: board.publish("a/lane/one", post("over")))
        assert_limited(lambda: board.disposition(
            "a/lane/one", {"post_id": blocker["post_id"], "state": "resolved"}))
        assert_limited(lambda: board.call("a/lane/one", "board_publish", post("via-call"), legacy.cli_line))
        assert_limited(lambda: board.call(
            "a/lane/one", "board_disposition",
            {"post_id": blocker["post_id"], "state": "resolved", "note": "later"}, legacy.cli_line))
        assert_limited(lambda: board.publish("a/lane/one", post("over-again")))
        replayed = board.publish("a/lane/one", post("q0"))
        assert replayed["replayed"] is True
        assert snapshot(root) == before
        with refused("invalid_record"):
            board.publish("a/lane/one", post("q0", body="different"))
        assert snapshot(root) == before
        board.configure("grant", {"channel": "alpha", "endpoint": "a/lane/two", "access": "post", "source": "owner"})
        other = board.publish("a/lane/two", post("other"))
        assert other["replayed"] is False
        before = snapshot(root)
        assert_limited(lambda: board.publish("a/lane/one", post("still-over")))
        moment[0] += timedelta(seconds=core.RATE_WINDOW_SECONDS + 1)
        sent = board.publish("a/lane/one", post("after"))
        assert sent["replayed"] is False
        closed = board.disposition("a/lane/one", {"post_id": blocker["post_id"], "state": "resolved", "note": "done"})
        assert closed["open"] is False
        assert closed["disposition"]["state"] == "resolved"
        assert board.publish("a/lane/one", post("after-two"))["replayed"] is False
        before = snapshot(root)
        with refused("invalid_record"):
            board.disposition("a/lane/one", {"post_id": blocker["post_id"], "state": "resolved"})
        assert snapshot(root) == before


@pytest.mark.parametrize("winner", ["publish", "disposition", "two-keys"])
def test_concurrent_publish_and_disposition_share_one_quota_slot(tmp_path, winner):
    """The second writer meets the held board lock with one slot left.

    Publish-first and disposition-first each commit that slot before the waiter
    retries. The waiter is rate_limited and the board bytes stay as the winner
    left them. A disposition that did not consume the slot would let the waiting
    publish commit.
    """
    assert core.RATE_LIMIT_ACTIONS >= 5
    root = make_store(tmp_path)
    with core.Board(root, **OPTIONS) as board:
        blocker = board.publish("a/lane/one", post("blocker", kind="blocker"))
        for number in range(core.RATE_LIMIT_ACTIONS - 2):
            board.publish("a/lane/one", post("q%d" % number))
        baseline = board.verify()
    assert baseline == {"ok": True, "events": core.RATE_LIMIT_ACTIONS + 2,
                        "posts": core.RATE_LIMIT_ACTIONS - 1}
    identifier = blocker["post_id"]
    quiet = snapshot(root)
    entered, release = Event(), Event()

    @contextmanager
    def guard():
        entered.set()
        assert release.wait(5)
        yield

    def write():
        with core.Board(root, **OPTIONS) as board:
            board.writer_guard = guard
            if winner != "disposition":
                return board.publish("a/lane/one", post("race-post"))
            return board.disposition("a/lane/one", {"post_id": identifier, "state": "resolved"})

    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(write)
        committed = []

        def let_writer_finish():
            release.set()
            committed.append((first.result(timeout=5), snapshot(root)))

        timer = WaitClock(let_writer_finish)
        try:
            assert entered.wait(5)
            with core.Board(root, **OPTIONS) as board:
                timer.inject(board)
                with refused("rate_limited") as caught:
                    if winner == "publish":
                        board.disposition("a/lane/one", {"post_id": identifier, "state": "resolved"})
                    elif winner == "two-keys":
                        board.publish("a/lane/one", post("loser"))
                    else:
                        board.publish("a/lane/one", post("race-post"))
                payload = rate_limited_payload(caught)
                assert "a/lane/one" not in str(payload)
                assert "hello" not in str(payload)
                assert len(committed) == 1
                assert committed[0][1] != quiet
                assert snapshot(root) == committed[0][1]
                checked = board.verify()
                assert snapshot(root) == committed[0][1]
        finally:
            release.set()
        assert 0 < timer.elapsed < 5.0
    outcome = committed[0][0]
    if winner != "disposition":
        assert outcome["replayed"] is False
        assert checked["posts"] == core.RATE_LIMIT_ACTIONS
    else:
        assert outcome["open"] is False
        assert outcome["disposition"]["state"] == "resolved"
        assert checked["posts"] == core.RATE_LIMIT_ACTIONS - 1
    assert checked == {"ok": True, "events": baseline["events"] + 1, "posts": checked["posts"]}
    if winner == "two-keys":
        with core.Board(root, **{**OPTIONS, "clock": lambda: NOW.replace(minute=2)}) as board:
            assert ("alpha", "a/lane/one", "loser") not in board.load().keys
            assert board.publish("a/lane/one", post("loser"))["replayed"] is False


@pytest.mark.parametrize("damage,reason", [("missing", "missing"), ("mode", "unsafe_path"),
                                          ("hardlink", "unsafe_path"), ("cursor", "invalid_record")])
def test_storage_damage_is_typed_and_has_no_effect(tmp_path, damage, reason):
    root = make_store(tmp_path)
    with core.Board(root, **OPTIONS) as board:
        sent = board.publish("a/lane/one", post())
        content = root / "content" / (sent["post_id"] + ".json")
        if damage == "missing":
            content.unlink()
        elif damage == "mode":
            if os.name != "posix":
                pytest.skip("POSIX permissions required")
            (root / "content").chmod(0o777)
        elif damage == "hardlink":
            os.link(content, tmp_path / "alias")
        else:
            board.move_position("a/lane/one", "alpha", sent["seq"])
            board.position_path("a/lane/one", "alpha").write_bytes(b'{"seq":true,"at":"2026-11-16T12:00:00Z"}')
        before = snapshot(root)
        with refused(reason):
            board.read_channel("a/lane/one", {"channel": "alpha"}, legacy.cli_line)
        assert snapshot(root) == before


def test_history_limit_refuses_before_content_publication(tmp_path, monkeypatch):
    root = make_store(tmp_path)
    monkeypatch.setattr(core, "MAX_RECORDS", 3)
    with core.Board(root, **OPTIONS) as board:
        before = snapshot(root)
        with refused("too_large"):
            board.publish("a/lane/one", post())
        assert snapshot(root) == before


def test_cursor_replacement_failure_and_success_cleanup(tmp_path, monkeypatch):
    root = make_store(tmp_path)
    with core.Board(root, **OPTIONS) as board:
        sent = board.publish("a/lane/one", post())
        before = snapshot(root)

        def fail_replace(*args, **kwargs):
            raise OSError("private replacement failure")

        proxy = SimpleNamespace(**{**vars(os), "replace": fail_replace})
        monkeypatch.setattr(core, "os", proxy)
        with refused("io"):
            board.move_position("a/lane/one", "alpha", sent["seq"])
        assert snapshot(root) == before

        def fail_unlink(*args, **kwargs):
            raise OSError("a consumed temporary must not be unlinked")

        proxy = SimpleNamespace(**{**vars(os), "unlink": fail_unlink})
        monkeypatch.setattr(core, "os", proxy)
        board.move_position("a/lane/one", "alpha", sent["seq"])
        monkeypatch.setattr(core, "os", os)
        assert board.position("a/lane/one", "alpha") == sent["seq"]


def secret_value(shape):
    token = "AKIA" + "IOSFODNN7EXAMPLE"
    if shape in ("prefix81", "prefix100"):
        return "x" * int(shape[6:]) + " " + token
    if shape == "pem_begin_newline":
        return "-----BEGIN\nPRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"
    if shape == "pem_header_run":
        return "memo -----BEGIN \t\nPRIVATE \t\nKEY-----\nabc\n-----END PRIVATE KEY-----"
    header = {"pem_begin_tab": "-----BEGIN\tPRIVATE KEY-----",
              "pem_key_tab": "-----BEGIN PRIVATE\tKEY-----"}[shape]
    return "memo " + header + "\nQUJDRA=="


def poison_record(root, site, value):
    path = sorted((root / "events").iterdir())[-1]
    event = json.loads(path.read_bytes())
    changed = {path: path.read_bytes()}
    if site in ("stored_body", "stored_reference", "stored_description"):
        content = root / "content" / (event["data"]["post_id"] + ".json")
        changed[content] = content.read_bytes()
        payload = json.loads(content.read_bytes())
        if site == "stored_body":
            payload["body"] = value
        else:
            reference = {"kind": "file", "value": value if site == "stored_reference" else "file.py"}
            if site == "stored_description":
                reference["description"] = value
            payload["references"] = [reference]
        raw = core.encoded(payload)
        content.write_bytes(raw)
        event["data"]["content_sha256"] = hashlib.sha256(raw).hexdigest()
    else:
        event["data"]["note" if site == "stored_note" else "reason"] = value
    event["digest"] = core.event_digest(event)
    path.write_bytes(core.encoded(event) + b"\n")
    return changed


@pytest.mark.parametrize("shape", ["prefix81", "prefix100", "pem_begin_tab", "pem_key_tab",
                                  "pem_begin_newline", "pem_header_run"])
@pytest.mark.parametrize("site", ["body", "reference", "description", "note", "reason",
                                  "stored_body", "stored_reference", "stored_description", "stored_note", "stored_reason"])
def test_complete_secret_scan_at_every_public_validation_site(tmp_path, site, shape):
    root = make_store(tmp_path)
    value = secret_value(shape)
    with core.Board(root, **OPTIONS) as board:
        blocker = board.publish("a/lane/one", post(kind="blocker"))
        identifier = blocker["post_id"]
        if site == "stored_note":
            board.disposition("a/lane/one", {"post_id": identifier, "state": "resolved", "note": "done"})
        elif site == "stored_reason":
            board.tombstone({"post_id": identifier, "reason": "remove", "source": "owner"})
        changed = poison_record(root, site, value) if site.startswith("stored_") else {}
        before = snapshot(root)
        for attempt in range(2):
            with refused("invalid_record") as caught:
                if changed:
                    board.verify()
                elif site == "body":
                    board.publish("a/lane/one", post("secret", body=value))
                elif site in ("reference", "description"):
                    reference = {"kind": "file", "value": value if site == "reference" else "file.py"}
                    if site == "description":
                        reference["description"] = value
                    board.publish("a/lane/one", post("secret", references=[reference]))
                elif site == "note":
                    board.disposition("a/lane/one", {"post_id": identifier, "state": "resolved", "note": value})
                else:
                    board.tombstone({"post_id": identifier, "reason": value, "source": "owner"})
            assert caught.value.code == 1
            assert value not in str(caught.value.as_dict())
            assert snapshot(root) == before
        for path, raw in changed.items():
            path.write_bytes(raw)
        assert board.verify()["ok"] is True
        board.publish("a/lane/one", post("safe-retry"))


@pytest.mark.parametrize("body", ["memo ab 12 cd 34", "memo ab\t12\ncd 34",
                                 "token budget: 1000", "secret scan: fixed",
                                 "memo " + "ab 12 " * 680])
def test_benign_prose_preserves_the_original_wire_text(tmp_path, body):
    root = make_store(tmp_path)
    with core.Board(root, **OPTIONS) as board:
        request = post(body=body, kind="blocker", references=[{"kind": "file", "value": "memo ab 12",
                                                              "description": "memo cd 34"}])
        sent = board.publish("a/lane/one", request)
        assert sent["body"] == body
        assert board.publish("a/lane/one", request)["replayed"] is True
        page, _ = board.read_channel("a/lane/one", {"channel": "alpha"}, legacy.cli_line)
        assert page["posts"][0]["body"] == body
        board.disposition("a/lane/one", {"post_id": sent["post_id"], "state": "resolved", "note": "memo ab\t12 cd\n34"})
        removal = {"post_id": sent["post_id"], "reason": "memo ab\t12 cd\n34", "source": "owner"}
        assert board.tombstone(removal) == board.tombstone(removal)
        assert board.verify()["ok"] is True


@pytest.mark.parametrize("size", [core.MAX_BODY_BYTES // 2, core.MAX_BODY_BYTES])
def test_dense_punctuation_has_bounded_secret_scans_on_publish_retry_and_replay(tmp_path, monkeypatch, size):
    root = make_store(tmp_path)
    patterns = core.SECRET_REPLACEMENTS
    work = {"scans": 0, "characters": 0}

    def observed(pattern):
        def search(value):
            work["scans"] += 1
            work["characters"] += len(value)
            return pattern.search(value)
        return SimpleNamespace(search=search)

    monkeypatch.setattr(core, "SECRET_REPLACEMENTS", [(observed(pattern), replacement)
                                                     for pattern, replacement in patterns])
    request = post(body="." * size)
    with core.Board(root, **OPTIONS) as board:
        sent = board.publish("a/lane/one", request)
        assert sent["body"] == request["body"]
        assert 0 < work["scans"] <= 4 * len(patterns)
        assert work["characters"] <= 4 * len(patterns) * size
        work.update(scans=0, characters=0)
        assert board.publish("a/lane/one", request)["replayed"] is True
        assert 0 < work["scans"] <= 6 * len(patterns)
        assert work["characters"] <= 6 * len(patterns) * size
        work.update(scans=0, characters=0)
        assert board.verify()["ok"] is True
        assert 0 < work["scans"] <= 2 * len(patterns)
        assert work["characters"] <= 2 * len(patterns) * size


def test_oversized_body_refuses_before_secret_scans(tmp_path, monkeypatch):
    root = make_store(tmp_path)

    def unexpected_scan(value):
        pytest.fail("oversized body reached secret scanning")

    monkeypatch.setattr(core, "SECRET_REPLACEMENTS", [(SimpleNamespace(search=unexpected_scan), "unused")])
    with core.Board(root, **OPTIONS) as board:
        before = snapshot(root)
        with refused("too_large") as caught:
            board.publish("a/lane/one", post(body="." * (core.MAX_BODY_BYTES + 1)))
        assert caught.value.code == 1
        assert snapshot(root) == before


def test_cursor_pairs_have_distinct_bounded_names_and_progress(tmp_path):
    root = make_store(tmp_path)
    pairs = [("a/lane/x--y", "z"), ("a/lane/x", "y--z"),
             ("a" * 80 + "/lane/" + "b" * 80, "c" * 80)]
    with core.Board(root, **OPTIONS) as board:
        paths = [board.position_path(*pair) for pair in pairs]
        assert len(set(paths)) == len(pairs)
        assert all(path.parent == root / "positions" and len(path.name.encode("ascii")) <= 255 for path in paths)
        for endpoint, channel in pairs:
            board.configure("channel", {**CHANNEL, "channel": channel, "orchestrator": endpoint})
            assert board.position(endpoint, channel) == 0
            sent = board.publish(endpoint, post(channel=channel))
            page, moved = board.call(endpoint, "board_read_channel", {"channel": channel}, legacy.cli_line)
            assert [row["post_id"] for row in page["posts"]] == [sent["post_id"]]
            board.move_position(endpoint, *moved)
            assert board.position(endpoint, channel) == sent["seq"]


@pytest.mark.parametrize("operation", ["publish", "configure"])
def test_board_write_validates_cursor_pair_and_allows_retry(tmp_path, operation):
    root = make_store(tmp_path)
    with core.Board(root, **OPTIONS) as board:
        before = snapshot(root)
        for channel in ([], "../alpha", "a" * 81):
            with refused("invalid_record"):
                if operation == "publish":
                    board.publish("a/lane/one", post(channel=channel))
                else:
                    board.configure("channel", {**CHANNEL, "channel": channel})
            assert snapshot(root) == before
        if operation == "publish":
            assert board.publish("a/lane/one", post())["replayed"] is False
        else:
            assert board.configure("channel", {**CHANNEL, "channel": "beta"})["channel"] == "beta"


@pytest.mark.parametrize("lock_name", [".write.lock", "team-mailbox-evidence.lock"])
@pytest.mark.parametrize("operation", ["publish", "configure", "disposition", "move_position", "tombstone"])
def test_committed_operations_report_release_warnings(tmp_path, monkeypatch, owner_plane, lock_name, operation):
    root = make_store(tmp_path)
    with core.Board(root, **OPTIONS) as board:
        WaitClock().inject(board)
        sent = board.publish("a/lane/one", post(kind="blocker"))

        def fail_release(name, *args, **kwargs):
            if name == lock_name:
                raise OSError("private release failure")
            return os.unlink(name, *args, **kwargs)

        proxy = SimpleNamespace(**{**vars(os), "unlink": fail_release})
        monkeypatch.setattr(storage, "os", proxy)
        if operation == "publish":
            result = board.publish("a/lane/one", post("committed"))
        elif operation == "configure":
            result = board.configure("grant", {**GRANT, "access": "read"})
        elif operation == "disposition":
            result = board.disposition("a/lane/one", {"post_id": sent["post_id"], "state": "resolved"})
        elif operation == "move_position":
            result = board.move_position("a/lane/one", "alpha", sent["seq"])
        else:
            result = board.tombstone({"post_id": sent["post_id"], "reason": "remove", "source": "owner"})
        monkeypatch.setattr(storage, "os", os)
        assert isinstance(result, dict)
        warnings = result["warnings"]
        assert len(warnings) == 1
        assert warnings[0]["reason"] == "lock_release" and warnings[0]["code"] == 0
        assert warnings[0]["lock_path"].endswith("/" + lock_name)
        assert warnings[0]["lock_path"] in warnings[0]["next_action"]
        with pytest.raises(BusyError):
            board.publish("a/orchestrator", post("after"))
        (root / lock_name if lock_name == ".write.lock" else owner_plane / lock_name).unlink()
        assert board.verify()["ok"] is True
        retry = board.publish("a/orchestrator", post("after"))
        assert "warnings" not in retry


def test_initialize_reports_owner_release_warning(tmp_path, monkeypatch, owner_plane):
    if not storage.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    root = tmp_path / "new"

    def fail_release(name, *args, **kwargs):
        if name == "team-mailbox-evidence.lock":
            raise OSError("private release failure")
        return os.unlink(name, *args, **kwargs)

    proxy = SimpleNamespace(**{**vars(os), "unlink": fail_release})
    monkeypatch.setattr(storage, "os", proxy)
    result = core.initialize(root, **OPTIONS)
    monkeypatch.setattr(storage, "os", os)
    assert len(result["warnings"]) == 1
    assert result["warnings"][0]["lock_path"].endswith("/team-mailbox-evidence.lock")
    assert result["warnings"][0]["lock_path"] in result["warnings"][0]["next_action"]
    (owner_plane / "team-mailbox-evidence.lock").unlink()
    with core.Board(root, **OPTIONS) as board:
        assert board.verify()["ok"] is True


def test_initialize_allows_foreign_grandparent(tmp_path, monkeypatch):
    make_store(tmp_path)
    parent = tmp_path / "selected-parent"
    parent.mkdir(mode=0o700)
    grandparent = tmp_path.stat()

    def foreign_grandparent(fd):
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) == (grandparent.st_dev, grandparent.st_ino):
            return os.stat_result((*info[:4], os.geteuid() + 1, *info[5:]))
        return info

    monkeypatch.setattr(storage, "os", SimpleNamespace(**{**vars(os), "fstat": foreign_grandparent}))
    root = parent / "board"
    assert set(core.initialize(root, **OPTIONS)) == {"board"}
    with core.Board(root, **OPTIONS) as board:
        assert board.verify() == {"ok": True, "events": 1, "posts": 0}


@pytest.mark.parametrize("damage", ["foreign", "group_writable", "world_writable", "replaced"])
def test_initialize_refuses_unsafe_parent_and_retries(tmp_path, monkeypatch, damage):
    make_store(tmp_path)
    parent = tmp_path / "selected-parent"
    parent.mkdir(mode=0o700)
    identity = parent.stat()
    replaced = []

    def parent_info(fd):
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) == (identity.st_dev, identity.st_ino):
            if damage == "foreign":
                return os.stat_result((*info[:4], os.geteuid() + 1, *info[5:]))
            if damage == "replaced" and not replaced:
                replaced.append(True)
                parent.rename(tmp_path / "saved-parent")
                parent.mkdir(mode=0o700)
        return info

    if damage.endswith("writable"):
        parent.chmod(0o720 if damage == "group_writable" else 0o702)
    monkeypatch.setattr(storage, "os", SimpleNamespace(**{**vars(os), "fstat": parent_info}))
    with refused("unsafe_path"):
        core.initialize(parent / "board", **OPTIONS)
    monkeypatch.setattr(storage, "os", os)
    assert list(parent.iterdir()) == []
    if replaced:
        assert list((tmp_path / "saved-parent").iterdir()) == []
    parent.chmod(0o700)
    core.initialize(parent / "board", **OPTIONS)
    with core.Board(parent / "board", **OPTIONS) as board:
        assert board.verify()["events"] == 1


@pytest.mark.parametrize("failure", ["mkdir", "open", "link"])
def test_parent_initialization_failure_closes_and_rolls_back(tmp_path, monkeypatch, failure):
    make_store(tmp_path)
    root = tmp_path / "candidate"
    opened = set()

    def tracking_open(path, *args, **kwargs):
        if failure == "open" and path == root.name:
            raise OSError(errno.EIO, "private open failure")
        fd = os.open(path, *args, **kwargs)
        opened.add(fd)
        return fd

    def tracking_dup(fd):
        result = os.dup(fd)
        opened.add(result)
        return result

    def tracking_close(fd):
        os.close(fd)
        opened.remove(fd)

    def mkdir(path, *args, **kwargs):
        if failure == "mkdir" and path == root.name:
            raise OSError(errno.EIO, "private mkdir failure")
        return os.mkdir(path, *args, **kwargs)

    def link(*args, **kwargs):
        if failure == "link":
            raise OSError(errno.EIO, "private publication failure")
        return os.link(*args, **kwargs)

    proxy = SimpleNamespace(**{**vars(os), "open": tracking_open, "dup": tracking_dup,
                               "close": tracking_close, "mkdir": mkdir, "link": link})
    monkeypatch.setattr(storage, "os", proxy)
    with refused("io"):
        core.initialize(root, **OPTIONS)
    monkeypatch.setattr(storage, "os", os)
    assert opened == set()
    assert not root.exists()
    core.initialize(root, **OPTIONS)
    with core.Board(root, **OPTIONS) as board:
        assert board.verify()["events"] == 1


@pytest.mark.parametrize("same_root", [True, False])
def test_concurrent_initialization_refuses_then_retries(tmp_path, monkeypatch, same_root):
    make_store(tmp_path)
    root = tmp_path / "candidate"
    contender = root if same_root else tmp_path / "peer"
    entered, release = Event(), Event()

    def mkdir(path, *args, **kwargs):
        if path == root.name:
            entered.set()
            assert release.wait(5)
        return os.mkdir(path, *args, **kwargs)

    monkeypatch.setattr(storage, "os", SimpleNamespace(**{**vars(os), "mkdir": mkdir}))
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(core.initialize, root, **OPTIONS)
        try:
            assert entered.wait(5)
            with pytest.raises(BusyError) as caught:
                core.initialize(contender, **OPTIONS)
            assert caught.value.reason == "busy"
        finally:
            release.set()
        assert set(future.result(timeout=5)) == {"board"}
    if same_root:
        with refused("exists"):
            core.initialize(contender, **OPTIONS)
    else:
        assert set(core.initialize(contender, **OPTIONS)) == {"board"}
    with core.Board(contender, **OPTIONS) as board:
        assert board.verify()["events"] == 1


@pytest.mark.parametrize("surface", ["mailbox", "board"])
def test_store_initialization_parent_matrix(tmp_path, monkeypatch, surface):
    make_store(tmp_path)
    parent = tmp_path / "selected"
    root = parent / "candidate"

    def initialize():
        if surface == "mailbox":
            storage.initialize_store(root, b"{}\n", [("alpha", "lane"), ("alpha", "root")])
        else:
            core.initialize(root, **OPTIONS)

    for _ in range(2):
        with refused("missing"):
            initialize()
        assert not parent.exists()

    target = tmp_path / "elsewhere"
    target.mkdir(mode=0o700)
    symlink_or_skip(target, parent, target_is_directory=True)
    for _ in range(2):
        with refused("unsafe_path"):
            initialize()
        assert list(target.iterdir()) == []

    parent.unlink()
    parent.mkdir(mode=0o700)
    original = parent.stat()
    saved = tmp_path / "saved-parent"

    def replace_parent(fd):
        info = os.fstat(fd)
        if os.path.samestat(info, original) and not saved.exists():
            parent.rename(saved)
            parent.mkdir(mode=0o700)
        return info

    monkeypatch.setattr(storage, "os", SimpleNamespace(**{**vars(os), "fstat": replace_parent}))
    with refused("unsafe_path"):
        initialize()
    monkeypatch.setattr(storage, "os", os)
    assert list(parent.iterdir()) == list(saved.iterdir()) == []

    initialize()
    before = snapshot(root)
    assert before
    with refused("exists"):
        initialize()
    assert snapshot(root) == before


@pytest.mark.parametrize("surface", ["mailbox", "board"])
def test_store_initialization_does_not_adopt_concurrent_root(tmp_path, monkeypatch, surface):
    make_store(tmp_path)
    root = tmp_path / "candidate"

    def initialize():
        if surface == "mailbox":
            storage.initialize_store(root, b"{}\n", [("alpha", "lane")])
        else:
            core.initialize(root, **OPTIONS)

    def mkdir(name, *args, **kwargs):
        if name == root.name and not root.exists():
            os.mkdir(name, *args, **kwargs)
            (root / "winner").write_bytes(b"preserved")
        return os.mkdir(name, *args, **kwargs)

    monkeypatch.setattr(storage, "os", SimpleNamespace(**{**vars(os), "mkdir": mkdir}))
    for _ in range(2):
        with refused("exists"):
            initialize()
        assert sorted(p.name for p in root.iterdir()) == ["winner"]
        assert snapshot(root) == {"winner": b"preserved"}

    with storage.Store.from_parent(tmp_path) as store, refused("exists"):
        with store.directory(root, create=True, exclusive=True):
            pytest.fail("exclusive root claim entered an existing directory")


@pytest.mark.parametrize("operation", ["read", "acknowledge", "position"])
@pytest.mark.parametrize("cursor", ["absent", "canonical", "legacy"])
def test_cursor_operations_replay_history_once(tmp_path, monkeypatch, operation, cursor):
    root = make_store(tmp_path)
    with core.Board(root, **OPTIONS) as board:
        sent = board.publish("a/lane/one", post())
        if cursor == "canonical":
            board.move_position("a/lane/one", "alpha", sent["seq"])
        elif cursor == "legacy":
            seed_legacy_cursor(root, ("a/lane/one", "alpha"), sent["seq"])
        count = []
        read = storage.Store.read

        def count_events(store, path, **kwargs):
            if path.parent == root / "events":
                count.append(path.name)
            return read(store, path, **kwargs)

        monkeypatch.setattr(storage.Store, "read", count_events)
        if operation == "read":
            board.read_channel("a/lane/one", {"channel": "alpha"}, legacy.cli_line)
        elif operation == "acknowledge":
            board.move_position("a/lane/one", "alpha", sent["seq"])
        else:
            board.position("a/lane/one", "alpha")
        assert count == sorted(path.name for path in (root / "events").iterdir())


class LegacyCursorFile:
    """Plant the old wire format independently of the current tool writer."""

    def __init__(self, root):
        self.positions = root / "positions"

    def position_path(self, endpoint, channel):
        return self.positions / (endpoint.replace("/", "%2F") + "--" + channel + ".json")

    def move_position(self, endpoint, channel, seq):
        path = self.position_path(endpoint, channel)
        path.write_bytes(legacy.encoded({"seq": seq, "at": "2026-11-16T12:00:00Z"}))
        return path


def test_cursor_format_migrates_legacy(tmp_path):
    root = make_store(tmp_path)
    with core.Board(root, **OPTIONS) as board:
        sent = board.publish("a/lane/one", post())
        old = LegacyCursorFile(root)
        old.move_position("a/lane/one", "alpha", sent["seq"])
        source = old.position_path("a/lane/one", "alpha")
        raw = source.read_bytes()
        target = board.position_path("a/lane/one", "alpha")
        second = board.publish("a/lane/one", post("second"))
        page, moved = board.read_channel("a/lane/one", {"channel": "alpha"}, legacy.cli_line)
        assert [row["seq"] for row in page["posts"]] == [second["seq"]]
        assert moved == ("alpha", second["seq"])
        assert not source.exists()
        assert target.read_bytes() == raw
        assert board.position("a/lane/one", "alpha") == sent["seq"]
        board.move_position("a/lane/one", *moved)
        assert board.position("a/lane/one", "alpha") == second["seq"]


def test_ambiguous_legacy_cursor_refuses_under_exclusion_until_owner_repair(tmp_path):
    root = make_store(tmp_path)
    first = ("a/lane/x---y", "z")
    second = ("a/lane/x-", "y--z")
    old = LegacyCursorFile(root)
    source = old.position_path(*first)
    assert source == old.position_path(*second)
    with core.Board(root, **OPTIONS) as board, storage.Store(root) as peer:
        endpoint, channel = first
        board.configure("channel", {**CHANNEL, "channel": channel, "orchestrator": endpoint})
        sent = board.publish(endpoint, post(channel=channel))
        old.move_position(*first, sent["seq"])
        WaitClock().inject(board)
        with peer.lock(root):
            before = snapshot(root)
            with refused("busy"):
                board.position(*first)
            assert snapshot(root) == before
        before = snapshot(root)
        with refused("unsafe_path"):
            board.position(*first)
        assert snapshot(root) == before

        endpoint, channel = second
        board.configure("channel", {**CHANNEL, "channel": channel, "orchestrator": endpoint})
        before = snapshot(root)
        with refused("unsafe_path"):
            board.call(endpoint, "board_read_channel", {"channel": channel}, legacy.cli_line)
        with refused("unsafe_path"):
            board.move_position(*second, 0)
        assert snapshot(root) == before

        source.rename(tmp_path / "owner-repair")
        board.move_position(*first, sent["seq"])
        assert board.position(*first) == sent["seq"]
        assert board.position(*second) == 0


@pytest.mark.parametrize("reason", ["unsafe_path", "exists"])
def test_cursor_migration_repair_advice(tmp_path, reason):
    advice = {
        "unsafe_path": (
            "Ambiguous legacy cursor. The owner must identify the pair from trusted evidence before moving it."
        ),
        "exists": (
            "Two cursor files exist for one pair. The owner must reconcile their progress and keep one canonical file."
        ),
    }
    root = make_store(tmp_path)
    with core.Board(root, **OPTIONS) as board, storage.Store(root) as peer:
        if reason == "unsafe_path":
            endpoint, channel = "a/lane/x---y", "z"
            board.configure("channel", {**CHANNEL, "channel": channel, "orchestrator": endpoint})
        else:
            endpoint, channel = "a/lane/one", "alpha"
        pair = endpoint, channel
        sent = board.publish(endpoint, post(channel=channel))
        target = board.position_path(*pair)
        if reason == "exists":
            board.move_position(*pair, sent["seq"])
        source = seed_legacy_cursor(root, pair, sent["seq"] if reason == "unsafe_path" else 0)
        before = snapshot(root)

        WaitClock().inject(board)
        with peer.lock(root), refused("busy"):
            board.position(*pair)
        assert snapshot(root) == before

        args = {"channel": channel}
        for read in (
            lambda: board.position(*pair),
            lambda: board.read_channel(endpoint, args, legacy.cli_line),
            lambda: board.call(endpoint, "board_read_channel", args, legacy.cli_line),
        ):
            with refused(reason) as caught:
                read()
            error = caught.value
            assert render_mailbox_refusal(error) == {
                "status": "refused", "reason": reason, "code": 1, "next_action": advice[reason],
            }
            other_action = advice["exists" if reason == "unsafe_path" else "unsafe_path"]
            for action in (source.name, other_action):
                error.next_action = action
                with pytest.raises(MailboxReasonError,
                                   match="^mailbox refusal advice does not match reason: " + reason + "$"):
                    render_mailbox_refusal(error)

        with pytest.raises(ValueError) as caught:
            legacy.Board(root).position(*pair)
        assert str(caught.value) == advice[reason]
        assert snapshot(root) == before

        if reason == "unsafe_path":
            source.rename(target)
        else:
            source.unlink()
        assert board.position(*pair) == sent["seq"]
        page, moved = board.call(endpoint, "board_read_channel", args, legacy.cli_line)
        assert page["posts"] == []
        assert moved is None


@pytest.mark.parametrize("damage,reason", [
    ("bad_record", "invalid_record"), ("large_record", "too_large"), ("symlink", "unsafe_path"),
    ("both_names", "exists"), ("rename", "io"), ("advance", "io"), ("invalid_page", "invalid_record"),
])
def test_cursor_migration_refusal_leaves_storage_untouched_and_retries(tmp_path, monkeypatch, damage, reason):
    root = make_store(tmp_path)
    pair = ("a/lane/one", "alpha")
    old = LegacyCursorFile(root)
    with core.Board(root, **OPTIONS) as board:
        sent = board.publish(pair[0], post())
        newer = board.publish(pair[0], post("two"))
        old.move_position(*pair, sent["seq"])
        source, target = old.position_path(*pair), board.position_path(*pair)
        raw = source.read_bytes()
        if damage == "bad_record":
            source.write_bytes(b'{"seq":true,"at":"2026-11-16T12:00:00Z"}')
        elif damage == "large_record":
            source.write_bytes(b" " * (core.MAX_BYTES + 1))
        elif damage == "symlink":
            outside = tmp_path / "untouched"
            source.rename(outside)
            symlink_or_skip(outside, source)
        elif damage == "both_names":
            target.write_bytes(raw)

        def replace(name, target_name, **kwargs):
            if damage == "rename" or (damage == "advance" and name.startswith(".pending-")):
                raise OSError("private injected cursor replacement error")
            return os.replace(name, target_name, **kwargs)

        before = snapshot(root)
        proxy = SimpleNamespace(**{**vars(os), "replace": replace})
        monkeypatch.setattr(core, "os", proxy)
        try:
            with refused(reason):
                if damage == "advance":
                    board.move_position(*pair, newer["seq"])
                elif damage == "invalid_page":
                    board.read_channel(pair[0], {"channel": pair[1], "limit": 0}, legacy.cli_line)
                else:
                    board.position(*pair)
        finally:
            monkeypatch.setattr(core, "os", os)
        assert snapshot(root) == before
        if damage == "symlink":
            assert source.is_symlink()
            assert outside.read_bytes() == raw
        source.unlink()
        target.unlink(missing_ok=True)
        source.write_bytes(raw)
        board.move_position(*pair, newer["seq"])
        assert not source.exists()
        assert board.position(*pair) == newer["seq"]


def test_concurrent_first_cursor_access_migrates_once(tmp_path, monkeypatch):
    root = make_store(tmp_path)
    pair = ("a/lane/one", "alpha")
    old = LegacyCursorFile(root)
    source = old.position_path(*pair)
    replacing, waiting, resume = Event(), Event(), Event()
    replacements = []

    def replace(name, target, **kwargs):
        replacements.append(name)
        replacing.set()
        assert resume.wait(5)
        return os.replace(name, target, **kwargs)

    def wait(_seconds):
        waiting.set()
        assert resume.wait(5)

    with core.Board(root, **OPTIONS) as board, core.Board(root, **OPTIONS, sleep=wait) as peer:
        sent = board.publish(pair[0], post())
        old.move_position(*pair, sent["seq"])
        proxy = SimpleNamespace(**{**vars(os), "replace": replace})
        monkeypatch.setattr(core, "os", proxy)
        with ThreadPoolExecutor(max_workers=2) as pool:
            one = pool.submit(board.position, *pair)
            try:
                assert replacing.wait(5)
                two = pool.submit(peer.position, *pair)
                assert waiting.wait(5)
            finally:
                resume.set()
            assert one.result(timeout=5) == two.result(timeout=5) == sent["seq"]
        assert replacements == [source.name]
        assert not source.exists()


def test_cursor_migration_uses_held_positions_descriptor(tmp_path, monkeypatch):
    root = make_store(tmp_path)
    pair = ("a--b/orchestrator", "alpha--beta")
    old = LegacyCursorFile(root)
    source = old.position_path(*pair)
    detached = tmp_path / "detached"
    with core.Board(root, **OPTIONS) as board:
        board.configure("channel", {**CHANNEL, "channel": pair[1], "orchestrator": pair[0]})
        sent = board.publish(pair[0], post(channel=pair[1]))
        old.move_position(*pair, sent["seq"])
        raw = source.read_bytes()
        target = board.position_path(*pair)

        def replace(name, target_name, **kwargs):
            source.parent.rename(detached)
            source.parent.mkdir(mode=0o700)
            source.write_bytes(b"replacement directory")
            return os.replace(name, target_name, **kwargs)

        proxy = SimpleNamespace(**{**vars(os), "replace": replace})
        monkeypatch.setattr(core, "os", proxy)
        assert board.position(*pair) == sent["seq"]
        assert source.read_bytes() == b"replacement directory"
        assert not target.exists()
        assert (detached / target.name).read_bytes() == raw
        assert not (detached / source.name).exists()


def seed_legacy_cursor(root, pair, seq):
    return LegacyCursorFile(root).move_position(*pair, seq)


@pytest.mark.parametrize("route", ["position", "read_channel", "call"])
def test_cursor_reader_waits_for_in_progress_event(tmp_path, monkeypatch, route):
    root = make_store(tmp_path)
    pair = ("a/lane/one", "alpha")
    linked, release, resumed, published = Event(), Event(), Event(), Event()
    waited = Event()

    def wait_for_publish():
        waited.set()
        resumed.set()
        assert published.wait(5)

    with core.Board(root, **OPTIONS) as writer, core.Board(root, **OPTIONS) as reader:
        first = writer.publish(pair[0], post("first"))
        source = seed_legacy_cursor(root, pair, first["seq"])
        event = root / "events" / ("%08d.json" % (first["seq"] + 1))
        WaitClock(wait_for_publish).inject(reader)

        def pause_before_unlink(name, *, dir_fd):
            if name.startswith(".pending-") and event.exists() and event.stat().st_nlink == 2:
                linked.set()
                assert release.wait(5)
            return os.unlink(name, dir_fd=dir_fd)

        def read():
            try:
                if route == "position":
                    return reader.position(*pair)
                arguments = {"channel": pair[1]}
                if route == "read_channel":
                    return reader.read_channel(pair[0], arguments, legacy.cli_line)
                return reader.call(pair[0], "board_read_channel", arguments, legacy.cli_line)
            finally:
                resumed.set()

        proxy = SimpleNamespace(**{**vars(os), "unlink": pause_before_unlink})
        monkeypatch.setattr(storage, "os", proxy)
        with ThreadPoolExecutor(max_workers=2) as pool:
            publish = pool.submit(writer.publish, pair[0], post("second"))
            publish.add_done_callback(lambda _: published.set())
            try:
                assert linked.wait(5)
                response = pool.submit(read)
                assert resumed.wait(5)
            finally:
                release.set()
            second = publish.result(timeout=5)
            result = response.result(timeout=5)

        assert waited.is_set()
        assert not source.exists()
        if route == "position":
            assert result == first["seq"]
        else:
            page, moved = result
            assert [row["post_id"] for row in page["posts"]] == [second["post_id"]]
            assert moved == (pair[1], second["seq"])


@pytest.mark.parametrize("route", ["position", "read_channel", "call"])
def test_cursor_reader_waits_for_in_progress_publication(tmp_path, monkeypatch, route):
    root = make_store(tmp_path)
    endpoint, channel = "a/lane/one", "alpha"
    linked, release, probed, published = Event(), Event(), Event(), Event()
    waited = Event()

    def wait_for_publish():
        waited.set()
        probed.set()
        assert published.wait(2)

    with core.Board(root, **OPTIONS) as writer, core.Board(root, **OPTIONS) as reader:
        first = writer.publish(endpoint, post("first"))
        second = writer.publish(endpoint, post("second"))
        path = reader.position_path(endpoint, channel)
        stage = path.with_name(".pending-" + hashlib.sha256(path.name.encode("ascii")).hexdigest())
        WaitClock(wait_for_publish).inject(reader)

        def pause_before_unlink(name, *, dir_fd):
            if name.startswith(".pending-") and len(name) == 41:
                assert stage.stat().st_nlink == 2
                linked.set()
                assert release.wait(2)
            return os.unlink(name, dir_fd=dir_fd)

        def read():
            try:
                if route == "position":
                    return reader.position(endpoint, channel)
                if route == "read_channel":
                    return reader.read_channel(endpoint, {"channel": channel}, legacy.cli_line)
                return reader.call(endpoint, "board_read_channel", {"channel": channel}, legacy.cli_line)
            finally:
                probed.set()

        proxy = SimpleNamespace(**{**vars(os), "unlink": pause_before_unlink})
        monkeypatch.setattr(storage, "os", proxy)
        with ThreadPoolExecutor(max_workers=2) as pool:
            advance = pool.submit(writer.move_position, endpoint, channel, first["seq"])
            advance.add_done_callback(lambda _: published.set())
            try:
                assert linked.wait(2)
                response = pool.submit(read)
                assert probed.wait(2)
            finally:
                release.set()
            advance.result(timeout=2)
            result = response.result(timeout=2)

        assert waited.is_set()
        if route == "position":
            assert result == first["seq"]
        else:
            page, moved = result
            assert [row["post_id"] for row in page["posts"]] == [second["post_id"]]
            assert moved == (channel, second["seq"])
        assert reader.position(endpoint, channel) == first["seq"]
        assert not stage.exists()


@pytest.mark.parametrize("kind", ["hardlink", "symlink", "directory"])
def test_cursor_reader_waits_before_refusing_unsafe_stage(tmp_path, kind):
    root = make_store(tmp_path)
    pair = ("a/lane/one", "alpha")
    target = tmp_path / "target"
    target.write_bytes(b"keep")
    with core.Board(root, **OPTIONS) as reader:
        path = reader.position_path(*pair)
        stage = path.with_name(".pending-" + hashlib.sha256(path.name.encode("ascii")).hexdigest())
        if kind == "symlink":
            symlink_or_skip(target, stage)
        elif kind == "directory":
            stage.mkdir(mode=0o700)
        else:
            os.link(target, stage)
        lock = root / ".write.lock"
        lock.touch()
        timer = WaitClock(lock.unlink)
        timer.inject(reader)

        with refused("unsafe_path"):
            reader.position(*pair)
        assert timer.elapsed > 0
        assert stage.exists() and target.read_bytes() == b"keep"
        assert not path.exists()
        if kind == "directory":
            stage.rmdir()
        else:
            stage.unlink()
        assert reader.position(*pair) == 0


@pytest.mark.parametrize("change", ["advance", "revoke", "tombstone"])
def test_waiting_cursor_reader_uses_new_history_and_access(tmp_path, change):
    root = make_store(tmp_path)
    pair = ("a/lane/one", "alpha")
    with core.Board(root, **OPTIONS) as reader, core.Board(root, **OPTIONS) as writer:
        first = writer.publish(pair[0], post("first"))
        second = writer.publish(pair[0], post("second"))
        source = seed_legacy_cursor(root, pair, first["seq"])
        lock = root / ".write.lock"
        lock.touch()
        advanced = []

        def commit_while_waiting():
            lock.unlink()
            if change == "advance":
                newer = writer.publish(pair[0], post("newer"))
                writer.move_position(*pair, newer["seq"])
                advanced.append(newer["seq"])
            elif change == "revoke":
                writer.configure("revoke", {"channel": pair[1], "endpoint": pair[0], "source": "owner"})
            else:
                writer.tombstone({"post_id": second["post_id"], "reason": "remove", "source": "owner"})

        WaitClock(commit_while_waiting).inject(reader)
        if change == "advance":
            assert reader.position(*pair) == advanced[0]
        elif change == "revoke":
            with refused("invalid_record"):
                reader.read_channel(pair[0], {"channel": pair[1]}, legacy.cli_line)
            assert source.is_file()
        else:
            page, moved = reader.read_channel(pair[0], {"channel": pair[1]}, legacy.cli_line)
            assert [(row["post_id"], row["tombstoned"]) for row in page["posts"]] == [(second["post_id"], True)]
            assert moved == (pair[1], second["seq"])


@pytest.mark.parametrize("role", ["ops.team", "lane--lead"])
def test_injected_roles_replay_and_migrate_under_their_endpoint_grammar(tmp_path, role):
    root = make_store(tmp_path)
    roles = RoleTables(writes=ROLES.writes, endpoint_roles=(*ROLES.endpoint_roles, role))
    options = {**OPTIONS, "roles": roles}
    pair = ("a/" + role, "role-channel")
    with core.Board(root, **options) as board:
        board.configure("channel", {**CHANNEL, "channel": pair[1], "orchestrator": pair[0]})
        sent = board.publish(pair[0], post(channel=pair[1]))
        source = seed_legacy_cursor(root, pair, sent["seq"])
    with core.Board(root, **options) as board:
        assert board.verify()["posts"] == 1
        assert board.position(*pair) == sent["seq"]
        assert not source.exists()
        assert len(board.position_path(*pair).name.encode("utf-8")) <= 255


def test_backslash_role_does_not_drop_legacy_position(tmp_path):
    root = make_store(tmp_path)
    role = r"lane\x"
    roles = RoleTables(writes=ROLES.writes, endpoint_roles=(*ROLES.endpoint_roles, role))
    options = {**OPTIONS, "roles": roles}
    pair = ("a/" + role, "role-channel")
    with core.Board(root, **options) as board:
        board.configure("channel", {**CHANNEL, "channel": pair[1], "orchestrator": pair[0]})
        sent = board.publish(pair[0], post(channel=pair[1]))
        source = seed_legacy_cursor(root, pair, sent["seq"])
        raw = source.read_bytes()
        with refused("unsafe_path"):
            board.position(*pair)
        with refused("unsafe_path"):
            board.move_position(*pair, sent["seq"])
        assert source.read_bytes() == raw
        assert not board.position_path(*pair).exists()
        source.rename(tmp_path / "owner-repair")
        board.move_position(*pair, sent["seq"])
        assert board.position(*pair) == sent["seq"]


@pytest.mark.parametrize("lock_name", [".write.lock", "team-mailbox-evidence.lock"])
@pytest.mark.parametrize("operation", ["position", "read_channel", "call", "refused"])
def test_cursor_read_reports_its_retained_lock_without_leaking_to_retry(
        tmp_path, monkeypatch, owner_plane, caplog, lock_name, operation):
    root = make_store(tmp_path)
    pair = ("a/lane/one", "alpha")
    with core.Board(root, **OPTIONS) as board:
        first = board.publish(pair[0], post("first"))
        source = seed_legacy_cursor(root, pair, first["seq"])

        def unlink(name, *args, **kwargs):
            if name == lock_name:
                raise OSError("private lock failure")
            return os.unlink(name, *args, **kwargs)

        proxy = SimpleNamespace(**{**vars(os), "unlink": unlink})
        monkeypatch.setattr(storage, "os", proxy)
        try:
            arguments = {"channel": pair[1]}
            if operation == "position":
                assert board.position(*pair) == first["seq"]
            elif operation == "read_channel":
                assert board.read_channel(pair[0], arguments, legacy.cli_line)[1] is None
            elif operation == "call":
                assert board.call(pair[0], "board_read_channel", arguments, legacy.cli_line)[1] is None
            else:
                with pytest.raises(MailboxRefusal):
                    board.read_channel(pair[0], {**arguments, "limit": 0}, legacy.cli_line)
        finally:
            monkeypatch.setattr(storage, "os", os)
        lock = (root if lock_name == ".write.lock" else owner_plane) / lock_name
        advice = LockReleaseWarning(lock).as_dict()["next_action"]
        assert caplog.text.count(advice) == 1
        assert source.exists() == (operation == "refused")
        lock.unlink()
        retry = board.publish(pair[0], post("retry"))
        assert "warnings" not in retry


@pytest.mark.parametrize("cleanup_fails", [False, True])
def test_failed_cursor_promotion_and_rollback_reports_committed_migration(tmp_path, monkeypatch, caplog, cleanup_fails):
    root = make_store(tmp_path)
    pair = ("a/lane/one", "alpha")
    with core.Board(root, **OPTIONS) as board:
        first = board.publish(pair[0], post("first"))
        second = board.publish(pair[0], post("second"))
        source = seed_legacy_cursor(root, pair, first["seq"])
        raw = source.read_bytes()

        def replace(name, target, **kwargs):
            if name != source.name:
                raise OSError("private promotion or rollback failure")
            return os.replace(name, target, **kwargs)

        def unlink(name, *args, **kwargs):
            if cleanup_fails and name.startswith(".pending-") and len(name) > 41:
                raise OSError("private cleanup failure")
            return os.unlink(name, *args, **kwargs)

        proxy = SimpleNamespace(**{**vars(os), "replace": replace})
        cleanup_proxy = SimpleNamespace(**{**vars(os), "unlink": unlink})
        monkeypatch.setattr(core, "os", proxy)
        monkeypatch.setattr(storage, "os", cleanup_proxy)
        try:
            with refused("io"):
                board.move_position(*pair, second["seq"])
        finally:
            monkeypatch.setattr(core, "os", os)
            monkeypatch.setattr(storage, "os", os)
        path = board.position_path(*pair)
        assert "Cursor migration committed" in caplog.text
        assert not source.exists() and path.read_bytes() == raw
        assert bool(list(path.parent.glob(".pending-*"))) == cleanup_fails
        assert board.position(*pair) == first["seq"]
        assert list(path.parent.iterdir()) == [path]
        board.move_position(*pair, second["seq"])
        assert board.position(*pair) == second["seq"]


def test_tool_cursor_refuses_missing_descriptor_capability(tmp_path, monkeypatch):
    board = legacy.Board(tmp_path / "board")
    monkeypatch.setattr(legacy, "cursor_descriptors_supported", lambda: False)
    with pytest.raises(ValueError, match="^unsupported board cursor platform$"):
        board.position("a/lane/one", "alpha")
    assert not board.path.exists()


@pytest.mark.parametrize("shape", ["prefix100", "pem_begin_tab", "pem_key_tab", "pem_begin_newline"])
def test_secret_retry_after_competing_writer_release(tmp_path, shape):
    root = make_store(tmp_path)
    with core.Board(root, **OPTIONS) as board, storage.Store(root) as peer:
        WaitClock().inject(board)
        with peer.lock(root):
            before = snapshot(root)
            with pytest.raises(BusyError):
                board.publish("a/lane/one", post(body=secret_value(shape)))
            assert snapshot(root) == before
        before = snapshot(root)
        with refused("invalid_record"):
            board.publish("a/lane/one", post(body=secret_value(shape)))
        assert snapshot(root) == before
        board.publish("a/lane/one", post())


def test_read_snapshot_replays_once_while_another_writer_appends(tmp_path, monkeypatch):
    root = make_store(tmp_path)
    with core.Board(root, **OPTIONS) as board, core.Board(root, **OPTIONS) as peer:
        sent = board.publish("a/lane/one", post())
        history = sorted(path.name for path in (root / "events").iterdir())
        read = storage.Store.read
        observed = []
        writes = []
        waiting, retry = Event(), Event()

        def wait_for_reader():
            waiting.set()
            assert retry.wait(5)

        WaitClock(wait_for_reader).inject(peer)
        with ThreadPoolExecutor(max_workers=1) as pool:
            def append_during_read(store, path, **kwargs):
                if store is board.store and path.parent == root / "events":
                    observed.append(path.name)
                    if not writes:
                        writes.append(pool.submit(peer.publish, "a/lane/one", post("concurrent")))
                        assert waiting.wait(5)
                return read(store, path, **kwargs)

            monkeypatch.setattr(storage.Store, "read", append_during_read)
            try:
                page, _ = board.read_channel("a/lane/one", {"channel": "alpha"}, legacy.cli_line)
            finally:
                retry.set()
            writes[0].result(timeout=5)
        assert observed == history
        assert [p["post_id"] for p in page["posts"]] == [sent["post_id"]]
        monkeypatch.setattr(storage.Store, "read", read)
        assert len(board.read_channel("a/lane/one", {"channel": "alpha"}, legacy.cli_line)[0]["posts"]) == 2


def body_reads(board, monkeypatch):
    read = storage.Store.read
    seen = []

    def observe(store, path, **kwargs):
        if store is board.store and path.parent == board.content:
            seen.append(path.stem)
        return read(store, path, **kwargs)

    monkeypatch.setattr(storage.Store, "read", observe)
    return seen


def test_one_body_read_per_snapshot(tmp_path, monkeypatch):
    root = make_store(tmp_path)
    with core.Board(root, **OPTIONS) as board:
        seen = body_reads(board, monkeypatch)
        live = []
        for count in (0, 1, 5):
            while len(live) < count:
                sent = board.publish("a/lane/one", post("p%d" % len(live), kind="blocker"))
                live.append(sent["post_id"])
            if count == 5:
                board.tombstone({"post_id": live.pop(1), "reason": "removed", "source": "owner"})
            seen.clear()
            state = board.load()
            assert seen == live
            for _ in range(2):
                digest = core.digest_text(board, state, "alpha", NOW)
                page = board.channel_page(state, "alpha", None, 2, legacy.cli_line)
                assert len(page["posts"]) == min(count, 2)
                assert digest.count("[removed by the owner]") == (2 if count == 5 else 0)
                assert seen == live
        for operation, request in ((board.read_channel, {"channel": "alpha", "limit": 1}),
                                   (board.read_thread, {"post_id": live[0]})):
            seen.clear()
            operation("a/lane/one", request, legacy.cli_line)
            assert seen == live
        seen.clear()
        board.disposition("a/lane/one", {"post_id": live[0], "state": "resolved"})
        assert seen == live


def test_snapshot_isolation_and_fresh_validation(tmp_path):
    root = make_store(tmp_path)
    with core.Board(root, **OPTIONS) as board, core.Board(make_store(tmp_path, "other"), **OPTIONS) as other:
        refs = [{"kind": "file", "value": "a.py"}]
        sent = board.publish("a/lane/one", post(references=refs))
        assert other.publish("a/lane/one", post(body="other"))["post_id"] == sent["post_id"]
        second = board.publish("a/lane/one", post("second"))
        board.configure("channel", {**CHANNEL, "channel": "beta"})
        third = board.publish("a/orchestrator", post("third", channel="beta"))
        state, peer = board.load(), other.load()

        def first(service, loaded):
            return service.channel_page(loaded, "alpha", None, 1, legacy.cli_line)["posts"][0]

        returned = first(board, state)["references"]
        returned[0]["value"] = "changed"
        returned.clear()
        assert first(board, state)["references"] == refs
        assert first(other, peer)["body"] == "other"
        for item in (second, third, sent):
            path = board.content / (item["post_id"] + ".json")
            saved = path.read_bytes()
            path.write_bytes(b"{}")
            assert first(board, state)["body"] == "hello"
            with refused("invalid_record"):
                board.read_channel("a/lane/one", {"channel": "alpha", "limit": 1}, legacy.cli_line)
            path.write_bytes(saved)
            assert first(board, board.load())["references"] == refs


def test_orphan_replay_and_new_content_readback(tmp_path, monkeypatch):
    root = make_store(tmp_path)
    with core.Board(root, **OPTIONS) as board:
        seen = body_reads(board, monkeypatch)
        request = post(references=[{"kind": "file", "value": "src/a.py"}])
        orphan = board.content / "post-00000004.json"
        orphan.write_bytes(b"{}")
        before = snapshot(root)
        with refused("exists"):
            board.publish("a/lane/one", request)
        assert snapshot(root) == before
        orphan.write_bytes(core.encoded({"body": "hello", "references": request["references"]}))
        for replayed in (False, True):
            seen.clear()
            result = board.publish("a/lane/one", request)
            assert result["replayed"] is replayed and result["references"] == request["references"]
            assert seen == [orphan.stem]
        new = board.content / "post-00000005.json"
        before = snapshot(root)
        read = storage.Store.read

        def damaged(store, path, **kwargs):
            raw = read(store, path, **kwargs)
            return b"{}" if store is board.store and path == new else raw

        monkeypatch.setattr(storage.Store, "read", damaged)
        with refused("invalid_record"):
            board.publish("a/lane/one", post("fresh"))
        monkeypatch.setattr(storage.Store, "read", read)
        assert snapshot(root) == before
        seen.clear()
        assert board.publish("a/lane/one", post("fresh"))["replayed"] is False
        assert seen == [orphan.stem, new.stem]


def plant_posts(root, stop, *, stride=1, body="hello"):
    """Build a linear-size replay fixture, with just the last thirty events in the window."""
    previous = (root / "events" / "00000003.json").read_bytes()
    content = core.encoded({"body": body, "references": []})
    digest = hashlib.sha256(content).hexdigest()
    blockers = []
    for seq in range(4, stop + 1):
        identifier = "post-%08d" % seq
        kind = "note" if seq % stride else "blocker"
        if kind == "blocker":
            blockers.append(identifier)
        at = "2026-11-16T12:00:00Z" if seq > stop - 30 else "2026-11-16T11:58:00Z"
        data = {"channel": "alpha", "key": identifier, "from": "a/lane/one", "kind": kind,
                "post_id": identifier, "content_sha256": digest}
        event = {"schema": core.SCHEMA, "seq": seq, "at": at, "kind": "post", "data": data,
                 "prev": hashlib.sha256(previous).hexdigest()}
        event["digest"] = core.event_digest(event)
        previous = core.encoded(event) + b"\n"
        (root / "events" / ("%08d.json" % seq)).write_bytes(previous)
        (root / "content" / (identifier + ".json")).write_bytes(content)
    return blockers


@pytest.mark.parametrize("stride", [1, 2])
def test_grouped_digest_recovers_exact_suffix(tmp_path, stride):
    root = make_store(tmp_path)
    ids = plant_posts(root, core.MAX_RECORDS, stride=stride)
    with core.Board(root, **OPTIONS) as board:
        digest = core.digest_text(board, board.load(), "alpha", NOW)
    assert len(digest.encode()) <= core.MAX_PAGE_BYTES
    lines = digest.split("\n")
    assert lines[1] == "Open blockers:" and lines[-1] == "Recent posts, newest first:"
    details = [line.split()[0] for line in lines[2:-2]]
    assert details and details == ids[:len(details)]
    omitted = ids[len(details):]
    prefix = "  Omitted %d open blockers (One ID per bracketed digit): " % len(omitted)
    assert lines[-2].startswith(prefix)
    expanded = []
    for segment in lines[-2][len(prefix):].split(" "):
        stem, digits = segment.split("[")
        assert len(stem) == 12 and digits.endswith("]") and digits[:-1].isdigit()
        expanded.extend(stem + digit for digit in digits[:-1])
    assert expanded == omitted
    assert lines[-2].endswith("post-0001000[0]")
    # The next row has the same width. Drop its digit, or its whole singleton group.
    first = lines[-2][len(prefix):].split(" ", 1)[0]
    saved = len(first) + 1 if len(first) == 15 else 1
    assert len(digest.encode()) + len(lines[2].encode()) + 1 - saved > core.MAX_PAGE_BYTES


def test_quota_stops_at_limiting_match_after_full_replay(tmp_path, monkeypatch):
    root = make_store(tmp_path)
    ids = plant_posts(root, 123, body="🪶" * 160)
    parse = core.parse_time
    parsed = []

    def observe(value):
        parsed.append(value)
        return parse(value)

    with core.Board(root, **OPTIONS) as board:
        seen = body_reads(board, monkeypatch)
        digest = core.digest_text(board, board.load(), "alpha", NOW)
        print("digest reads", len(seen), "bytes", len(digest.encode()))
        before = snapshot(root)
        monkeypatch.setattr(core, "parse_time", observe)
        for operation, request in ((board.publish, post("new")),
                                   (board.disposition, {"post_id": ids[0], "state": "resolved"})):
            parsed.clear()
            with refused("rate_limited") as caught:
                operation("a/lane/one", request)
            rate_limited_payload(caught)
            assert snapshot(root) == before
            print("total parses", len(parsed), "quota parses", len(parsed[123:]))
            assert len(parsed) == 153 and parsed[123:] == ["2026-11-16T12:00:00Z"] * 30
        assert seen[:len(ids)] == ids and len(seen) == 3 * len(ids)
        assert len(digest.encode()) <= core.MAX_PAGE_BYTES
        parsed.clear()
        replay = post(ids[0], kind="blocker", body="🪶" * 160)
        assert board.publish("a/lane/one", replay)["replayed"] is True
        assert len(parsed) == 123
        with refused("invalid_record"):
            board.publish("a/lane/one", {**replay, "body": "different"})
        assert snapshot(root) == before
        event = root / "events" / "00000004.json"
        event.write_bytes(event.read_bytes().replace(b"11:58", b"31:58"))
        with refused("invalid_record"):
            board.publish("a/lane/one", post("new"))


def test_quota_counts_reordered_mixed_activity(tmp_path):
    from datetime import timedelta

    root = make_store(tmp_path)
    endpoint = "a/lane/one"
    times = [60, -60, -90, 0, -120] + [0] * 26
    now = [NOW]
    with core.Board(root, **{**OPTIONS, "clock": lambda: now[0]}) as board:
        for index, seconds in enumerate(times):
            now[0] = NOW + timedelta(seconds=seconds)
            if index == 0:
                blocker = board.publish(endpoint, post(kind="blocker"))
            elif index in (1, 3):
                board.disposition(endpoint, {"post_id": blocker["post_id"],
                                             "state": "resolved" if index == 1 else "reopened"})
            else:
                board.publish(endpoint, post("p%d" % index))
        now[0] = NOW
        assert sum(t >= -core.RATE_WINDOW_SECONDS for t in times) == core.RATE_LIMIT_ACTIONS - 1
        board.publish("a/orchestrator", post("peer"))
        assert not board.publish(endpoint, post("last"))["replayed"]
        before = snapshot(root)
        with refused("rate_limited") as caught:
            board.publish(endpoint, post("over"))
        rate_limited_payload(caught)
        assert snapshot(root) == before
        assert not board.publish("a/orchestrator", post("peer2"))["replayed"]
        now[0] += timedelta(microseconds=1)
        assert not board.publish(endpoint, post("over"))["replayed"]
