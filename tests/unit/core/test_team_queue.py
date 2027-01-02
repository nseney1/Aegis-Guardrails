"""Queue behaviour through its service, with real storage and process races."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeoutError
from contextlib import contextmanager
import hashlib
import json
import multiprocessing
import os
import shutil
import threading
from types import SimpleNamespace
from unittest.mock import patch as queue_patch

import pytest

from conftest import symlink_or_skip
from aegis_core import atomicio, primitives, storage, storage_confined, team, team_paths, team_queue as queue
from aegis_core import team_claims as queue_claims
from aegis_core.redaction import redact_command_secrets
from tests.helpers_team_git import owned_commit, owned_git
from tests.unit.core.test_gitsafe import check_fixture_git_environment


_RACE_CONTROL = SimpleNamespace()


class _PipeReadiness:
    """A one-byte readiness message, with no lock shared with a worker."""
    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer
        self.pause = None
        self.signaled = False
        # Optional (set-event, hold-event) pairs. Unset on the normal path.
        self.after_poll = None
        self.before_assign = None
        # Parent-only. Spawn pickles this as None, so a child never sees hooks.
        self.phase = None

    def set(self):
        self.writer.send_bytes(b"r")
        if self.pause is not None:
            self.pause.wait(30)

    def _claim_ready(self):
        """First observer records signaled and publishes the helper latch."""
        with _OBSERVE_LOCK:
            first = not self.signaled
            self.signaled = True
        if not first:
            return
        phase = self.phase
        observe = None if phase is None else phase.observed
        if observe is not None:
            observe()

    def wait(self, timeout):
        if self.signaled:
            return True
        phase = self.phase
        hook = None if phase is None else phase.before_poll
        if hook is not None:
            hook[0].set()
            hook[1].wait(30)
        if self.signaled:
            return True
        polled = self.reader.poll(timeout)
        # Publish the helper latch before a test hook can run. Poll does not
        # consume the byte, so a later observer still sees it. The child
        # process has no callback installed.
        if polled:
            self._claim_ready()
        hook = self.after_poll
        if hook is None and phase is not None:
            hook = phase.after_pipe
        if polled and hook is not None:
            hook[0].set()
            hook[1].wait(30)
        return self.signaled or polled

    def is_set(self):
        if self.signaled:
            return True
        if not self.reader.poll(0):
            return False
        with _OBSERVE_LOCK:
            if self.signaled:
                return True
            if not self.reader.poll(0):
                return False
            try:
                raw = self.reader.recv_bytes(1)
            except (EOFError, OSError):
                return False
            if raw != b"r":
                return False
            try:
                self.writer.send_bytes(raw)
            except (EOFError, OSError):
                return False
            self.signaled = True
        # Latch before any hook, while the byte is back in the pipe.
        phase = self.phase
        observe = None if phase is None else phase.observed
        if observe is not None:
            observe()
        hook = self.before_assign
        if hook is not None:
            hook[0].set()
            hook[1].wait(30)
        return True


class _PipeRelease:
    """Closing the parent writer releases every polling child reader."""
    def __init__(self, *, reader=None, writer=None, waiting=None):
        self.reader, self.writer, self.waiting = reader, writer, waiting

    def set(self):
        self.writer.close()

    def wait(self, timeout):
        if self.waiting is not None:
            self.waiting.send_bytes(b"w")
        return self.reader.poll(timeout)


class _PipeControls:
    def __init__(self, context):
        self.connections = []
        try:
            reader, writer = context.Pipe(duplex=False)
            self.connections.extend((reader, writer))
            self.entered = _PipeReadiness(reader, writer)
            reader, writer = context.Pipe(duplex=False)
            self.connections.extend((reader, writer))
            self.release = _PipeRelease(writer=writer)
            # A worker receives no release writer, so parent close means EOF.
            self.worker_release = _PipeRelease(reader=reader)
        except BaseException:
            self.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *error):
        self.close()

    def close(self):
        for connection in self.connections:
            connection.close()


def _readiness_pause_worker(entered, release, action):
    if action == "terminate-ready":
        entered.pause = release
    entered.set()
    release.wait(30)


def _readiness_probe(action):
    from threading import Thread
    context = multiprocessing.get_context("spawn")
    connections = []
    process = None
    watchdog = None
    try:
        ready_reader, ready_writer = context.Pipe(duplex=False)
        connections.extend((ready_reader, ready_writer))
        release_reader, release_writer = context.Pipe(duplex=False)
        connections.extend((release_reader, release_writer))
        waiting_reader, waiting_writer = context.Pipe(duplex=False)
        connections.extend((waiting_reader, waiting_writer))
        entered = _PipeReadiness(ready_reader, ready_writer)
        release = _PipeRelease(writer=release_writer)
        worker_release = _PipeRelease(reader=release_reader, waiting=waiting_writer)
        process = context.Process(target=_readiness_pause_worker,
            args=(entered, worker_release, action))
        process.start()
        assert waiting_reader.poll(5), "worker did not enter the readiness/release wait"
        assert waiting_reader.recv_bytes(1) == b"w"
        if action == "kill-waiter":
            process.kill()
        else:
            process.terminate()
        process.join(0.5)
        if process.is_alive():
            process.kill()
        process.join(2)
        assert not process.is_alive()
        watchdog = Thread(target=release.set, daemon=True)
        watchdog.start()
        watchdog.join(1)
        assert not watchdog.is_alive()
        return entered.is_set()
    finally:
        if process is not None and process.pid is not None:
            if process.is_alive():
                process.terminate()
            process.join(0.5)
            if process.is_alive():
                process.kill()
            process.join(2)
            if not process.is_alive():
                process.close()
        for connection in connections:
            connection.close()


@pytest.mark.parametrize("action", ["terminate-ready", "kill-waiter"])
def test_pipe_controls_survive_terminated_readiness_and_killed_waiter(action):
    assert _spawn_race(_readiness_probe, [action], timeout=8) == [True]
    assert multiprocessing.active_children() == []


def _race_process(worker, argument, writer, initializer, initargs, after_send):
    try:
        try:
            if initializer is not None:
                initializer(*initargs)
            outcome = {"status": "ok", "value": worker(argument)}
            message = json.dumps(outcome, ensure_ascii=True).encode("ascii")
            if len(message) > 65536:
                raise AssertionError("spawned race result exceeds 65536 bytes")
        except BaseException as error:
            try:
                kind = redact_command_secrets(primitives.sanitize_display(
                    type(error).__name__, max_len=None))[:80]
                detail = redact_command_secrets(primitives.sanitize_display(
                    str(error), max_len=None))[:512]
            except BaseException:
                kind, detail = "AssertionError", "race worker failed while formatting its diagnostic"
            outcome = {"status": "error", "kind": kind, "message": detail}
            message = json.dumps(outcome, ensure_ascii=True).encode("ascii")
        try:
            writer.send_bytes(message)
        except OSError:
            raise SystemExit(1) from None
        if outcome["status"] != "ok":
            raise SystemExit(1)
        if after_send is not None:
            after_send()
    finally:
        writer.close()


# Process launch, including an injected delay, is outside the readiness clock.
_LAUNCH_LIMIT = 20
# Parent-local. A spawned worker reimports this module and gets its own lock.
_OBSERVE_LOCK = threading.Lock()
# Readiness allowance shared with the rescue watchdogs. It starts when the
# helper publishes, after the workers are launched, and a slow start inside
# it is not part of the fault deadline.
_READY_LIMIT = 5
# Joins after terminate, after kill, and for the result readers.
_REAP_LIMIT = 0.5 + 2 + 2
# The success-path retry spawn runs before the watchdog is told the test finished.
_RETRY_LIMIT = 3
# Pre-publication stall for rescue-grace regressions. Past the startup bound,
# and shorter than the tightest spawn fault + cleanup pair (race_list).
_SPAWN_GRACE_HOLD = _READY_LIMIT + 0.35
# In-process observation does not wait for a spawned interpreter.
_PROMPT_STARTUP = 0.5
_PROMPT_HOLD = 0.9
# A peer waiting for the blocked worker must outlast the startup allowance.
_PEER_LIMIT = _READY_LIMIT + 5


class _PhaseStart:
    """The instant a helper begins its readiness wait."""

    def __init__(self):
        from threading import Event
        self.event = Event()
        self.instant = None
        self.accepted = Event()
        self.ready = Event()
        self.t_ready = None
        # Wakes the unset wait on publication or finish. Not a readiness signal.
        self.wake = Event()
        # Per-call hooks. Unset on the normal path. Not a module global.
        self.before_ready = None
        self.after_ready = None
        self.observed = None
        self.before_poll = None
        self.after_pipe = None
        self.hold_cancel = None

    def publish(self):
        from time import monotonic
        if self.instant is None:
            self.instant = monotonic()
        self.event.set()

    def wait(self, timeout):
        return self.event.wait(timeout)


def _latch_ready(ready, phase):
    """Publish the helper latch once. t_ready is recorded in this same block.

    A helper stalled for longer than fault + cleanup between observation and
    publication is a hang by definition.
    """
    from time import monotonic
    if ready is not None and ready.is_set():
        return
    hook = None if phase is None else phase.before_ready
    if hook is not None:
        hook[0].set()
        hook[1].wait(30)
    if phase is not None and phase.t_ready is None:
        phase.t_ready = monotonic()
    if ready is not None:
        ready.set()
    if phase is not None:
        phase.wake.set()


def _publish_ready(source, ready, phase):
    """Set the helper latch once, at the moment this helper observes source.

    A helper stalled for longer than fault + cleanup between observation and
    publication is a hang by definition.
    """
    if phase is not None:
        phase.publish()

    def publish():
        _latch_ready(ready, phase)

    previous = None
    if phase is not None:
        previous = phase.observed
        phase.observed = publish
        # The child already holds a pickled pipe whose phase is None.
        source.phase = phase
    try:
        observed = source.wait(_READY_LIMIT)
    finally:
        if phase is not None:
            phase.observed = previous
    if not observed:
        return False
    _latch_ready(ready, phase)
    hook = None if phase is None else phase.after_ready
    if hook is not None:
        hook[0].set()
        hook[1].wait(30)
    return True


def _start_phased_watchdog(release, *, launch, startup, fault, cleanup, phase):
    """Rescue only after the full grace bound, never at startup expiry alone.

    While phase.ready is unset this waits startup + fault + cleanup from the
    published instant. Once the helper publishes, the deadline is phase.t_ready
    + fault + cleanup. t_ready is recorded in the same block as the publication.
    This never polls a pipe and never decides readiness itself. finish() wakes
    the wait and does not set the latch.
    """
    from threading import Event, Thread
    from time import monotonic
    done, rescued = Event(), Event()
    ready = phase.ready

    def rescue():
        phase.wait(launch)
        if done.is_set() or phase.instant is None:
            if phase.instant is None and not done.is_set():
                rescued.set()
            release.set()
            return
        total = startup + fault + cleanup
        remaining = total - (monotonic() - phase.instant)
        if remaining < 0:
            remaining = 0
        phase.wake.wait(remaining)
        if not ready.is_set():
            if not done.is_set():
                rescued.set()
            release.set()
            return
        phase.accepted.set()
        limit = phase.t_ready + fault + cleanup - monotonic()
        if limit < 0:
            limit = 0
        if not done.wait(limit):
            rescued.set()
        release.set()

    def finish():
        done.set()
        phase.event.set()
        phase.wake.set()

    watchdog = Thread(target=rescue, daemon=True)
    watchdog.start()
    return finish, rescued, ready, watchdog


def _join_started(thread, timeout):
    """Join a thread only when start() succeeded."""
    if thread is not None and thread.ident is not None:
        thread.join(timeout)


def _wait_or_cancel(event, cancel, timeout):
    """True when event is set and cancel is not. cancel ends the wait."""
    from time import monotonic
    deadline = monotonic() + timeout
    while not cancel.is_set():
        remaining = deadline - monotonic()
        if remaining <= 0:
            return event.is_set()
        if event.wait(min(0.05, remaining)):
            return not cancel.is_set()
    return False


def _poll_or_cancel(reader, cancel, timeout):
    """True when the pipe is ready and cancel is not. cancel ends the poll."""
    from time import monotonic
    deadline = monotonic() + timeout
    while not cancel.is_set():
        remaining = deadline - monotonic()
        if remaining <= 0:
            return reader.poll(0)
        if reader.poll(min(0.05, remaining)):
            return not cancel.is_set()
    return False


def _end_consumer_call(cancel, release_helper, phase, finish, consumer, watchdog,
                       watchdog_bound, paused=None):
    """Set this call's cancel, join every started thread, and assert each stopped.

    Callers close pipes only after this returns. cancel is set before any join.
    The consumer join bound is the documented 2s. A pause thread, when this call
    armed one, is released and joined here too.
    """
    cancel.set()
    release_helper.set()
    phase.after_pipe = None
    if finish is not None:
        finish()
    _join_started(consumer, 2)
    _join_started(watchdog, watchdog_bound)
    if paused is not None:
        _release_publication_hold(phase, paused)
    assert consumer is None or not consumer.is_alive()
    assert watchdog is None or not watchdog.is_alive()
    assert paused is None or not paused.is_alive()


def _release_publication_hold(phase, thread):
    """Clear this call's hook and finish its pause thread."""
    cancel = phase.hold_cancel
    phase.hold_cancel = None
    hook = phase.before_ready
    phase.before_ready = None
    if cancel is not None:
        cancel.set()
    if hook is not None:
        hook[0].set()
        hook[1].set()
    _join_started(thread, 2)


def _arm_pre_publication_hold(phase, bound):
    """Suspend the helper after observation and before it publishes the latch.

    The hook lives on this phase. Installation and thread start share one
    cleanup, so a start failure leaves no hook and no thread.
    """
    from threading import Event, Thread
    saw, hold, cancel = Event(), Event(), Event()

    def pause():
        try:
            if saw.wait(30):
                cancel.wait(bound)  # Crosses startup expiry; shorter than fault + cleanup.
        finally:
            hold.set()

    thread = Thread(target=pause, daemon=True)
    try:
        phase.hold_cancel = cancel
        phase.before_ready = (saw, hold)
        thread.start()
    except BaseException:
        phase.before_ready = None
        phase.hold_cancel = None
        cancel.set()
        saw.set()
        hold.set()
        _join_started(thread, 1)
        raise
    return hold, thread


def _spawn_race(worker, arguments, *, timeout=30, initializer=None, initargs=(), after_send=None,
                ready=None, launch_delay=0, phase=None):
    """Own each spawned worker and escalate cleanup without unbounded joins.

    timeout is measured from start unless ready is given. ready is an event the
    worker sets once it has entered the fault; the deadline then restarts so
    spawn latency is not part of that bound. The default remains 30s.
    """
    from concurrent.futures import FIRST_EXCEPTION, Future, wait
    from threading import Event, Thread
    from time import monotonic
    context = multiprocessing.get_context("spawn")
    processes, connections, readers, pending = [], [], [], []

    def receive(reader, future):
        try:
            raw = reader.recv_bytes(65536)
            text = primitives.json_preflight(raw, max_bytes=65536, max_depth=32,
                max_nodes=4096, max_items=4096, max_string=65536)
            outcome = primitives.strict_loads(text)
            assert isinstance(outcome, dict), "invalid spawned race outcome"
            if outcome.get("status") == "ok" and set(outcome) == {"status", "value"}:
                future.set_result(outcome["value"])
                return
            assert set(outcome) == {"status", "kind", "message"}, "invalid spawned race failure"
            assert outcome["status"] == "error", "invalid spawned race failure status"
            kind, message = outcome["kind"], outcome["message"]
            assert isinstance(kind, str) and len(kind) <= 80, "invalid spawned race error kind"
            assert isinstance(message, str) and len(message) <= 512, "invalid spawned race error message"
            error_type = {"ValueError": ValueError, "TimeoutError": FutureTimeoutError}.get(kind, AssertionError)
            future.set_exception(error_type(message))
        except EOFError:
            future.set_exception(FutureTimeoutError("spawned race worker exited without a result"))
        except BaseException:
            future.set_exception(AssertionError("invalid spawned race outcome"))

    try:
        if launch_delay:
            Event().wait(launch_delay)  # Injected launch time, before the readiness wait.
        deadline = monotonic() + timeout
        for argument in arguments:
            reader, writer = context.Pipe(duplex=False)
            connections.extend((reader, writer))
            process = context.Process(target=_race_process,
                args=(worker, argument, writer, initializer, initargs, after_send))
            processes.append(process)
            process.start()
            writer.close()
            future = Future()
            pending.append(future)
            thread = Thread(target=receive, args=(reader, future), daemon=True)
            readers.append(thread)
            thread.start()
        if ready is not None:
            # Poll only. The helper sets phase.ready at that observation, before
            # any later consumer of the byte. Peers still see it. The deadline
            # restarts from the latch, not from before the helper call.
            latch = None if phase is None else phase.ready
            if not _publish_ready(ready, latch, phase):
                raise AssertionError("blocked worker did not enter")
            origin = monotonic()
            if phase is not None and phase.t_ready is not None:
                origin = phase.t_ready
            deadline = origin + timeout
        completed, incomplete = wait(pending, timeout=max(0, deadline - monotonic()),
                                     return_when=FIRST_EXCEPTION)
        for future in completed:
            if future.exception() is not None:
                future.result()
        if incomplete:
            raise FutureTimeoutError()
        for process in processes:
            process.join(max(0, deadline - monotonic()))
            if process.is_alive():
                raise FutureTimeoutError()
            if process.exitcode != 0:
                raise AssertionError("race worker exited with status " + str(process.exitcode))
        return [future.result() for future in pending]
    finally:
        try:
            for process in processes:
                if process.pid is not None and process.is_alive():
                    process.terminate()
            deadline = monotonic() + 0.5
            for process in processes:
                if process.pid is not None:
                    process.join(max(0, deadline - monotonic()))
            for process in processes:
                if process.pid is not None and process.is_alive():
                    process.kill()
            deadline = monotonic() + 2
            for process in processes:
                if process.pid is not None:
                    process.join(max(0, deadline - monotonic()))
            deadline = monotonic() + 2
            for thread in readers:
                if thread.ident is not None:
                    thread.join(max(0, deadline - monotonic()))
            assert not any(process.is_alive() for process in processes), "race worker survived kill"
            assert not any(thread.is_alive() for thread in readers), "race result reader did not stop"
        finally:
            for connection in connections:
                connection.close()
            for process in processes:
                if not process.is_alive():
                    process.close()


def _hang_after_race_result():
    from threading import Event, Thread
    Thread(target=Event().wait, args=(30,), daemon=False).start()


def _exit_after_race_result():
    raise SystemExit(7)


@pytest.mark.parametrize("shutdown", ["hang", "exit"])
def test_spawn_race_requires_clean_exit_after_result(shutdown):
    callback = _hang_after_race_result if shutdown == "hang" else _exit_after_race_result
    expected = FutureTimeoutError if shutdown == "hang" else AssertionError
    message = None if shutdown == "hang" else "^race worker exited with status 7$"
    with pytest.raises(expected, match=message):
        _spawn_race(_race_control_worker, ["return"], timeout=5, after_send=callback)
    assert multiprocessing.active_children() == []
    assert _spawn_race(_race_control_worker, ["return"]) == ["spawn"]
    assert multiprocessing.active_children() == []


def test_consumed_readiness_byte_is_not_a_false_rescue():
    """Helper observes the byte; a later is_set leaves that byte in place."""
    from threading import Event, Thread
    context = multiprocessing.get_context("spawn")
    reader, writer = context.Pipe(duplex=False)
    entered = _PipeReadiness(reader, writer)
    release, polled, release_poll = Event(), Event(), Event()
    entered.after_poll = (polled, release_poll)
    phase = _PhaseStart()
    finish, rescued, seen, watchdog = _start_phased_watchdog(
        release, launch=_LAUNCH_LIMIT, startup=_READY_LIMIT,
        fault=2, cleanup=_REAP_LIMIT, phase=phase)
    worker = Thread(target=entered.set, daemon=True)

    def helper():
        assert _publish_ready(entered, phase.ready, phase), "helper did not observe readiness"

    helper_thread = Thread(target=helper, daemon=True)
    try:
        worker.start()
        helper_thread.start()
        assert polled.wait(5), "helper did not see the readiness byte"
        assert entered.is_set(), "helper observation was not visible to is_set"
        assert reader.poll(0), "is_set consumed the readiness byte"
        release_poll.set()
        assert phase.accepted.wait(5), "watchdog did not accept the helper latch"
        assert seen.is_set(), "helper did not publish the readiness latch"
        assert not rescued.is_set(), "a later is_set marked a rescue"
    finally:
        release_poll.set()
        finish()
        if worker.ident is not None:
            worker.join(2)
        if helper_thread.ident is not None:
            helper_thread.join(2)
        if watchdog.ident is not None:
            watchdog.join(_READY_LIMIT + 2)
        writer.close()
        reader.close()
    assert not watchdog.is_alive()
    assert not helper_thread.is_alive()
    assert entered.signaled
    assert not rescued.is_set()


def test_rescue_grace_on_consumed_readiness_byte():
    """Startup expiry before publication is not a rescue for the consumed-byte caller."""
    from threading import Event, Thread
    assert _PROMPT_STARTUP < _PROMPT_HOLD < 2 + _REAP_LIMIT
    context = multiprocessing.get_context("spawn")
    reader, writer = context.Pipe(duplex=False)
    entered = _PipeReadiness(reader, writer)
    release, polled, release_poll = Event(), Event(), Event()
    entered.after_poll = (polled, release_poll)
    phase = _PhaseStart()
    paused = None
    finish = None
    watchdog = None
    worker = None
    helper_thread = None
    rescued = None
    try:
        _hold, paused = _arm_pre_publication_hold(phase, _PROMPT_HOLD)
        finish, rescued, seen, watchdog = _start_phased_watchdog(
            release, launch=_LAUNCH_LIMIT, startup=_PROMPT_STARTUP,
            fault=2, cleanup=_REAP_LIMIT, phase=phase)
        worker = Thread(target=entered.set, daemon=True)

        def helper():
            assert _publish_ready(entered, phase.ready, phase), "helper did not observe readiness"

        helper_thread = Thread(target=helper, daemon=True)
        worker.start()
        helper_thread.start()
        assert polled.wait(5), "helper did not see the readiness byte"
        assert entered.is_set(), "helper observation was not visible to is_set"
        assert reader.poll(0), "is_set consumed the readiness byte"
        release_poll.set()
        assert phase.accepted.wait(2), "watchdog did not accept the helper latch"
        assert seen.is_set(), "helper did not publish the readiness latch"
        assert not rescued.is_set(), "startup expiry before publication marked a rescue"
    finally:
        _release_publication_hold(phase, paused)
        release_poll.set()
        if finish is not None:
            finish()
        _join_started(worker, 2)
        _join_started(helper_thread, 2)
        _join_started(watchdog, _PROMPT_STARTUP + 2 + _REAP_LIMIT + 1)
        writer.close()
        reader.close()
    assert not watchdog.is_alive()
    assert not helper_thread.is_alive()
    assert entered.signaled
    assert rescued is not None and not rescued.is_set()


def test_is_set_before_helper_poll_is_not_a_false_rescue():
    """is_set is the first observer and leaves the byte for a later poll."""
    from threading import Event, Thread
    context = multiprocessing.get_context("spawn")
    reader, writer = context.Pipe(duplex=False)
    entered = _PipeReadiness(reader, writer)
    release = Event()
    at_poll, release_poll = Event(), Event()
    consumed, release_assign = Event(), Event()
    phase = _PhaseStart()
    finish = None
    watchdog = None
    worker = None
    helper_thread = None
    checker = None
    try:
        phase.before_poll = (at_poll, release_poll)
        entered.before_assign = (consumed, release_assign)
        finish, rescued, seen, watchdog = _start_phased_watchdog(
            release, launch=_LAUNCH_LIMIT, startup=_PROMPT_STARTUP,
            fault=2, cleanup=_REAP_LIMIT, phase=phase)
        worker = Thread(target=entered.set, daemon=True)

        def helper():
            assert _publish_ready(entered, phase.ready, phase), "helper did not observe readiness"

        helper_thread = Thread(target=helper, daemon=True)
        checker = Thread(target=entered.is_set, daemon=True)
        worker.start()
        assert reader.poll(5), "worker did not send readiness"
        helper_thread.start()
        assert at_poll.wait(5), "helper did not reach the readiness poll"
        checker.start()
        assert consumed.wait(5), "is_set did not observe the readiness byte"
        assert reader.poll(0), "is_set consumed the readiness byte"
        assert entered.signaled, "is_set did not record readiness before its hook"
        assert seen.is_set(), "is_set did not publish the helper latch before its hook"
        release_assign.set()
        release_poll.set()
        helper_thread.join(2)
        assert phase.accepted.wait(2), "watchdog did not accept the helper latch"
        assert not rescued.is_set(), "is_set before the helper poll marked a rescue"
    finally:
        release_assign.set()
        release_poll.set()
        phase.before_poll = None
        if finish is not None:
            finish()
        _join_started(checker, 2)
        _join_started(worker, 2)
        _join_started(helper_thread, 2)
        _join_started(watchdog, _PROMPT_STARTUP + 2 + _REAP_LIMIT + 1)
        writer.close()
        reader.close()
    assert not watchdog.is_alive()
    assert not helper_thread.is_alive()
    assert not rescued.is_set()


def _init_visible_ready(entered, release, seen_writer):
    _race_control_init(entered, release, 0)
    _RACE_CONTROL.seen_writer = seen_writer


def _raise_after_peer_visible(action):
    if action == "blocked":
        _RACE_CONTROL.entered.set()
        assert _RACE_CONTROL.release.wait(60), "control was not released"
        return "released"
    assert _RACE_CONTROL.entered.wait(_PEER_LIMIT), "blocked peer did not enter"
    _RACE_CONTROL.seen_writer.send_bytes(b"s")
    raise ValueError("race control failed")


def test_byte_consumed_before_observer_poll_is_not_a_false_rescue():
    """Helper sees the byte; the parent consumes it before any later poll."""
    from threading import Event, Thread
    context = multiprocessing.get_context("spawn")
    seen_reader, seen_writer = context.Pipe(duplex=False)
    helper_polled, release_helper, cancel = Event(), Event(), Event()
    phase = _PhaseStart()
    controls = None
    finish = None
    watchdog = None
    consumer = None
    try:
        controls = _PipeControls(context)
        entered, release = controls.entered, controls.release
        phase.after_pipe = (helper_polled, release_helper)
        finish, rescued, _seen, watchdog = _start_phased_watchdog(
            release, launch=_LAUNCH_LIMIT, startup=_READY_LIMIT,
            fault=2, cleanup=_REAP_LIMIT + _RETRY_LIMIT, phase=phase)

        def consume():
            try:
                if not _wait_or_cancel(helper_polled, cancel, 15):
                    return
                if not _poll_or_cancel(seen_reader, cancel, 15):
                    return
                if seen_reader.recv_bytes(1) != b"s":
                    return
                entered.is_set()
            finally:
                release_helper.set()

        consumer = Thread(target=consume, daemon=True)
        consumer.start()
        with pytest.raises(ValueError, match="^race control failed$"):
            _spawn_race(_raise_after_peer_visible, ["raise", "blocked"], timeout=2,
                        ready=entered, initializer=_init_visible_ready,
                        initargs=(entered, controls.worker_release, seen_writer),
                        phase=phase)
        accepted = phase.accepted.wait(_READY_LIMIT + 2)
        assert accepted and not rescued.is_set(), (
            "consuming the readiness byte before a watchdog poll marked a rescue")
    finally:
        try:
            _end_consumer_call(
                cancel, release_helper, phase, finish, consumer, watchdog, 10)
        finally:
            try:
                if controls is not None:
                    controls.close()
            finally:
                seen_reader.close()
                seen_writer.close()


def test_rescue_grace_on_byte_consumed_before_observer_poll():
    """Startup expiry before publication is not a rescue for the consumed-byte spawn."""
    from threading import Event, Thread
    fault, cleanup = 2, _REAP_LIMIT + _RETRY_LIMIT
    assert _READY_LIMIT < _SPAWN_GRACE_HOLD < fault + cleanup
    context = multiprocessing.get_context("spawn")
    seen_reader, seen_writer = context.Pipe(duplex=False)
    helper_polled, release_helper, cancel = Event(), Event(), Event()
    phase = _PhaseStart()
    controls = None
    paused = None
    finish = None
    watchdog = None
    consumer = None
    try:
        _hold, paused = _arm_pre_publication_hold(phase, _SPAWN_GRACE_HOLD)
        controls = _PipeControls(context)
        entered, release = controls.entered, controls.release
        phase.after_pipe = (helper_polled, release_helper)
        finish, rescued, _seen, watchdog = _start_phased_watchdog(
            release, launch=_LAUNCH_LIMIT, startup=_READY_LIMIT,
            fault=fault, cleanup=cleanup, phase=phase)

        def consume():
            try:
                if not _wait_or_cancel(helper_polled, cancel, 15):
                    return
                if not _poll_or_cancel(seen_reader, cancel, 15):
                    return
                if seen_reader.recv_bytes(1) != b"s":
                    return
                entered.is_set()
            finally:
                release_helper.set()

        consumer = Thread(target=consume, daemon=True)
        consumer.start()
        with pytest.raises(ValueError, match="^race control failed$"):
            _spawn_race(_raise_after_peer_visible, ["raise", "blocked"], timeout=fault,
                        ready=entered, initializer=_init_visible_ready,
                        initargs=(entered, controls.worker_release, seen_writer),
                        phase=phase)
        assert phase.accepted.wait(2), "watchdog did not accept the helper latch"
        assert not rescued.is_set(), "startup expiry before publication marked a rescue"
    finally:
        try:
            _end_consumer_call(
                cancel, release_helper, phase, finish, consumer, watchdog,
                _READY_LIMIT + fault + cleanup + 1, paused)
        finally:
            try:
                if controls is not None:
                    controls.close()
            finally:
                seen_reader.close()
                seen_writer.close()


def test_preemption_between_readiness_wait_and_latch_is_not_a_false_rescue():
    """A timed stall before publication must not rescue a live fault."""
    fault, cleanup = 2, _REAP_LIMIT + _RETRY_LIMIT
    assert _READY_LIMIT < _SPAWN_GRACE_HOLD < fault + cleanup
    phase = _PhaseStart()
    paused = None
    context = multiprocessing.get_context("spawn")
    try:
        _hold, paused = _arm_pre_publication_hold(phase, _SPAWN_GRACE_HOLD)
        with _PipeControls(context) as controls:
            entered, release = controls.entered, controls.release
            finish = None
            watchdog = None
            try:
                finish, rescued, _seen, watchdog = _start_phased_watchdog(
                    release, launch=_LAUNCH_LIMIT, startup=_READY_LIMIT,
                    fault=fault, cleanup=cleanup, phase=phase)
                with pytest.raises(FutureTimeoutError):
                    _spawn_race(_race_control_worker, ["blocked", "blocked"], timeout=fault,
                                ready=entered, initializer=_race_control_init,
                                initargs=(entered, controls.worker_release, 0), phase=phase)
                assert phase.accepted.wait(2), "watchdog did not accept the helper latch"
                assert not rescued.is_set(), (
                    "preemption before publication marked a rescue")
                assert multiprocessing.active_children() == []
            finally:
                if finish is not None:
                    finish()
                _join_started(watchdog, _READY_LIMIT + fault + cleanup + 1)
                assert watchdog is None or not watchdog.is_alive()
    finally:
        _release_publication_hold(phase, paused)


def test_rescue_grace_on_blocked_spawn():
    """Startup expiry before publication is not a rescue for the blocked spawn."""
    fault, cleanup = 2, _REAP_LIMIT + _RETRY_LIMIT
    assert _READY_LIMIT < _SPAWN_GRACE_HOLD < fault + cleanup
    phase = _PhaseStart()
    paused = None
    context = multiprocessing.get_context("spawn")
    try:
        _hold, paused = _arm_pre_publication_hold(phase, _SPAWN_GRACE_HOLD)
        with _PipeControls(context) as controls:
            entered, release = controls.entered, controls.release
            finish = None
            watchdog = None
            try:
                finish, rescued, _seen, watchdog = _start_phased_watchdog(
                    release, launch=_LAUNCH_LIMIT, startup=_READY_LIMIT,
                    fault=fault, cleanup=cleanup, phase=phase)
                with pytest.raises(FutureTimeoutError):
                    _spawn_race(_race_control_worker, ["blocked", "blocked"], timeout=fault,
                                ready=entered, initializer=_race_control_init,
                                initargs=(entered, controls.worker_release, 0), phase=phase)
                assert phase.accepted.wait(2), "watchdog did not accept the helper latch"
                assert not rescued.is_set(), "startup expiry before publication marked a rescue"
                assert multiprocessing.active_children() == []
            finally:
                if finish is not None:
                    finish()
                _join_started(watchdog, _READY_LIMIT + fault + cleanup + 1)
                assert watchdog is None or not watchdog.is_alive()
    finally:
        _release_publication_hold(phase, paused)


def _race_control_init(entered, release, startup_delay=0):
    _RACE_CONTROL.entered, _RACE_CONTROL.release = entered, release
    _RACE_CONTROL.startup_delay = startup_delay


def _race_control_worker(action):
    if action == "return":
        return multiprocessing.get_start_method()
    if action == "raise":
        assert _RACE_CONTROL.entered.wait(_PEER_LIMIT), "blocked peer did not enter"
        raise ValueError("race control failed")
    if action == "exit":
        assert _RACE_CONTROL.entered.wait(_PEER_LIMIT), "blocked peer did not enter"
        os._exit(7)
    delay = getattr(_RACE_CONTROL, "startup_delay", 0)
    if delay:
        from threading import Event
        Event().wait(delay)  # Injected before readiness; the fault clock starts later.
    if action == "ignore":
        import signal
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    _RACE_CONTROL.entered.set()
    assert _RACE_CONTROL.release.wait(60), "control was not released"
    if action == "ignore":
        os._exit(0)
    return "released"


@pytest.mark.parametrize("startup_delay,launch_delay", [(0, 0), (3, 0), (3, 3)])
@pytest.mark.parametrize("action,timeout", [("blocked", 2), ("exit", 2), ("raise", 2),
                                         ("raise-later", 2), ("ignore", 2)])
def test_spawn_race_failure_reaps_workers_before_retry(action, timeout, startup_delay,
                                                       launch_delay):
    if action == "ignore" and os.name != "posix":
        pytest.skip("requires POSIX SIGTERM handlers")
    context = multiprocessing.get_context("spawn")
    with _PipeControls(context) as controls:
        entered, release = controls.entered, controls.release
        phase = _PhaseStart()
        finish, rescued, _seen, watchdog = _start_phased_watchdog(
            release, launch=_LAUNCH_LIMIT, startup=_READY_LIMIT,
            fault=timeout, cleanup=_REAP_LIMIT + _RETRY_LIMIT, phase=phase)
        try:
            expected = ValueError if action in {"raise", "raise-later"} else FutureTimeoutError
            message = "^race control failed$" if action in {"raise", "raise-later"} else None
            actions = (["ignore"] * 2 if action == "ignore" else
                       ["raise", "blocked"] if action == "raise" else
                       ["blocked", "raise"] if action == "raise-later" else ["blocked", action])
            with pytest.raises(expected, match=message):
                _spawn_race(_race_control_worker, actions, timeout=timeout, ready=entered,
                            initializer=_race_control_init,
                            initargs=(entered, controls.worker_release, startup_delay),
                            launch_delay=launch_delay, phase=phase)
            assert entered.is_set(), "failure control never reached its blocked worker"
            assert not rescued.is_set(), "pool shutdown waited for the blocked worker"
            assert multiprocessing.active_children() == []
            assert _spawn_race(_race_control_worker, ["return"] * 2) == ["spawn"] * 2
            assert multiprocessing.active_children() == []
        finally:
            finish()
            if watchdog.ident is not None:
                watchdog.join(10)
            assert not watchdog.is_alive()


@pytest.mark.parametrize("action", ["blocked", "exit", "raise", "raise-later", "ignore"])
def test_rescue_grace_before_publication_on_spawn_failure(action):
    """Startup expiry before publication still yields the spawn-race fault."""
    if action == "ignore" and os.name != "posix":
        pytest.skip("requires POSIX SIGTERM handlers")
    fault, cleanup = 2, _REAP_LIMIT + _RETRY_LIMIT
    assert _READY_LIMIT < _SPAWN_GRACE_HOLD < fault + cleanup
    phase = _PhaseStart()
    paused = None
    context = multiprocessing.get_context("spawn")
    try:
        _hold, paused = _arm_pre_publication_hold(phase, _SPAWN_GRACE_HOLD)
        with _PipeControls(context) as controls:
            entered, release = controls.entered, controls.release
            finish = None
            watchdog = None
            try:
                finish, rescued, _seen, watchdog = _start_phased_watchdog(
                    release, launch=_LAUNCH_LIMIT, startup=_READY_LIMIT,
                    fault=fault, cleanup=cleanup, phase=phase)
                expected = ValueError if action in {"raise", "raise-later"} else FutureTimeoutError
                message = "^race control failed$" if action in {"raise", "raise-later"} else None
                actions = (["ignore"] * 2 if action == "ignore" else
                           ["raise", "blocked"] if action == "raise" else
                           ["blocked", "raise"] if action == "raise-later" else ["blocked", action])
                with pytest.raises(expected, match=message):
                    _spawn_race(_race_control_worker, actions, timeout=fault, ready=entered,
                                initializer=_race_control_init,
                                initargs=(entered, controls.worker_release, 0), phase=phase)
                assert phase.accepted.wait(2), "watchdog did not accept the helper latch"
                assert entered.is_set(), "failure control never reached its blocked worker"
                assert not rescued.is_set(), "startup expiry before publication marked a rescue"
                assert multiprocessing.active_children() == []
                assert _spawn_race(_race_control_worker, ["return"] * 2) == ["spawn"] * 2
                assert multiprocessing.active_children() == []
            finally:
                if finish is not None:
                    finish()
                _join_started(watchdog, _READY_LIMIT + fault + cleanup + 1)
                assert watchdog is None or not watchdog.is_alive()
    finally:
        _release_publication_hold(phase, paused)


@pytest.mark.parametrize("limit,bound", [("bytes", 0), ("depth", 2), ("nodes", 11),
                                         ("items", 4), ("string", 13)])
@pytest.mark.parametrize("as_bytes", [False, True])
@pytest.mark.parametrize("over", [False, True])
def test_json_preflight_inline_boundaries(monkeypatch, limit, bound, as_bytes, over):
    value = item(title="Work")
    raw = json.dumps(value, separators=(",", ":"))
    if limit == "bytes":
        bound = len(raw.encode("utf-8"))
    limits = dict(bytes=1000, depth=16, nodes=100, items=100, string=100)
    limits[limit] = bound - int(over)
    monkeypatch.setattr(queue, "MAX_BYTES", limits["bytes"])
    monkeypatch.setattr(queue, "MAX_JSON_DEPTH", limits["depth"])
    monkeypatch.setattr(queue, "MAX_JSON_NODES", limits["nodes"])
    monkeypatch.setattr(queue, "MAX_JSON_ITEMS", limits["items"])
    monkeypatch.setattr(queue, "MAX_JSON_STRING", limits["string"])
    parsed = []
    def loads(text):
        parsed.append(text)
        return primitives.strict_loads(text)
    monkeypatch.setattr(queue, "primitives", SimpleNamespace(
        json_preflight=primitives.json_preflight, strict_loads=loads, sanitize_display=primitives.sanitize_display))
    if as_bytes:
        raw = raw.encode("utf-8")
    for _ in range(2):
        result = queue.parse_item(raw)
        if over:
            assert result == {"refused": True, "reason": "invalid_item",
                              "next_action": "Supply a bounded queue item with the documented fields and single-line values."}
        else:
            assert result == {"refused": False, "item": value}
    assert len(parsed) == (0 if over else 2)


@pytest.mark.parametrize("string_units", ["escaped", "source"])
@pytest.mark.parametrize("raw,limit,bound", [
    ('"é"', "bytes", 4), ('[[0]]', "depth", 2), ('[0,0]', "nodes", 3),
    ('[0,0]', "items", 2), ('{"a":0,"b":0}', "items", 2),
    ('"abcd"', "string", 4), ('"\\u0061\\u0062"', "string", 2),
    ('"\\\\\\""', "string", 2), ('1234', "atom", 4),
])
@pytest.mark.parametrize("over", [False, True])
def test_shared_json_preflight_boundaries(string_units, raw, limit, bound, over):
    if limit == "string" and string_units == "source":
        bound = len(raw) - 1  # Includes the closing quote, as the queue always has.
    limits = dict(max_bytes=100, max_depth=16, max_nodes=100, max_items=100,
                  max_string=100, max_atom=64)
    limits["max_" + limit] = bound - int(over)
    for value in (raw, raw.encode("utf-8")):
        if over:
            reason = {"bytes": "size", "depth": "nesting", "items": "container"}.get(limit, limit)
            with pytest.raises(ValueError, match="^" + reason + "$"):
                primitives.json_preflight(value, string_units=string_units, **limits)
        else:
            assert primitives.json_preflight(value, string_units=string_units, **limits) == raw


@pytest.mark.parametrize("over", [False, True])
def test_json_atom_limit_precedes_parser(monkeypatch, over):
    raw = json.dumps(item(hold=True))
    parsed = []
    def loads(text):
        parsed.append(text)
        return primitives.strict_loads(text)
    monkeypatch.setattr(queue, "MAX_JSON_ATOM", 4 - int(over))
    monkeypatch.setattr(queue, "primitives", SimpleNamespace(
        json_preflight=primitives.json_preflight, strict_loads=loads, sanitize_display=primitives.sanitize_display))
    assert queue.parse_item(raw)["reason"] == "invalid_item"
    assert parsed == ([] if over else [raw])


@pytest.mark.parametrize("raw", ['"é"', '"😀"'])
@pytest.mark.parametrize("as_bytes", [False, True])
def test_shared_json_byte_limit_is_utf8_before_parsing(raw, as_bytes):
    value = raw.encode("utf-8") if as_bytes else raw
    limits = dict(max_bytes=len(raw.encode("utf-8")), max_depth=16,
                  max_nodes=100, max_items=100, max_string=100)
    assert primitives.json_preflight(value, **limits) == raw
    limits["max_bytes"] -= 1
    with pytest.raises(ValueError, match="^size$"):
        primitives.json_preflight(value, **limits)


def _threaded_json_preflight(arguments):
    from aegis_core import team_profile
    root, expected = arguments
    def observe(index):
        raw = json.dumps(item()) if index % 2 else "["
        inline = queue.parse_item(raw)
        loaded = team_profile.load(root, user_root=root)
        assert loaded == expected
        return inline["refused"]
    with ThreadPoolExecutor(max_workers=3) as workers:
        assert list(workers.map(observe, range(24))) == [i % 2 == 0 for i in range(24)]


def test_json_preflight_callers_share_no_concurrent_state(make_store):
    from aegis_core import team_profile
    root = make_store
    target = root.joinpath(*team_profile.REPO_PATH)
    target.parent.mkdir(mode=0o700, parents=True)
    target.write_bytes(b'{"version":1}')
    expected = team_profile.load(root, user_root=root)
    _spawn_race(_threaded_json_preflight, [(root, expected)])


@pytest.mark.parametrize("verb", ["add", "list", "audit", "compact", "claim", "release", "unclaim", "done"])
@pytest.mark.parametrize("raw", [b"[", b"\xff", b'{"version":NaN}', b'{"version":1,"version":1}', b" " * 101])
def test_json_caller_refusal_golden(make_store, monkeypatch, verb, raw):
    root = make_store
    add(root)
    target = root / ".aegis/state/team-queue.json"
    target.write_bytes(raw)
    monkeypatch.setattr(queue, "MAX_BYTES", 100)
    arguments = {"now": 100}
    if verb == "add":
        arguments["item"] = item("TWO")
    elif verb in ("claim", "release", "unclaim", "done"):
        arguments.update(identifier="ONE", expect="a" * 64, lane="alpha")
        if verb == "unclaim":
            arguments["writer_stopped"] = True
    for _ in range(2):
        result = getattr(queue, verb)(root, **arguments)
        assert result == {
            "schema": "aegis.team.queue." + verb + "/v1",
            "source": "aegis team queue " + verb, "aegis_version": result["aegis_version"],
            "checked_at": "1970-01-01T00:01:40Z", "scope": {},
            "refused": True, "status": "refused", "exit_code": 1,
            "reason": "invalid_queue_state",
            "next_action": "Ask the coordinator to repair the queue state from trusted evidence.",
        }
        assert target.read_bytes() == raw


@pytest.mark.parametrize("raw", [b"[", b"\xff", b"NaN", b'{"id":1,"id":1}', "\ud800", None])
def test_json_inline_refusal_golden(raw):
    assert queue.parse_item(raw) == {
        "refused": True, "reason": "invalid_item",
        "next_action": "Supply a bounded queue item with the documented fields and single-line values.",
    }


def build_queue_checkout(root):
    root.mkdir()
    owned_git(root, "init", "-q")
    (root / ".aegis").mkdir()
    (root / ".aegis" / "team.json").write_text(json.dumps({
        "v": 1, "lanes": {"alpha": ["src/**"], "beta": ["docs/**"]}}), encoding="utf-8")


@pytest.fixture
def make_store(tmp_path):
    if not queue.descriptor_supported():
        pytest.skip("requires descriptor-relative nofollow operations")
    if shutil.which("git") is None:
        pytest.skip("requires git")
    root = tmp_path / "repo"
    build_queue_checkout(root)
    home = tmp_path / "home"
    home.mkdir()
    # Restored by the repository's autouse environment-isolation fixture.
    os.environ.update({"HOME": str(home), "USERPROFILE": str(home)})
    return root


def test_queue_fixture_git_ignores_launcher_environment(tmp_path):
    check_fixture_git_environment(tmp_path, """
from pathlib import Path
from tests.helpers_team_git import git, queue_seed_env
from tests.unit.core.test_team_queue import build_queue_checkout, seed_queue_branch

repo = Path(sys.argv[2])
build_queue_checkout(repo)
seed_queue_branch(repo)
assert not (repo / '.git/hooks/pre-commit').exists()
env = queue_seed_env(repo)
tree = git(repo, 'rev-parse', 'HEAD^{tree}', env=env)
assert git(repo, 'rev-parse', 'HEAD^{tree}', env=env) == tree
identity = git(repo, 'log', '-1', '--format=%an <%ae>', env=env)
assert identity.splitlines() == [b'Queue Test <queue@example.test>']
config = Path(env['HOME']) / '.gitconfig'
config.write_bytes(Path(sys.argv[3]).read_bytes())
env['GIT_CONFIG_GLOBAL'] = str(config)
assert git(repo, 'config', '--get', 'core.hooksPath', env=env).splitlines() == [b'launcher-hooks']
print(json.dumps([tree.decode(), identity.decode()]))
""")


def item(identifier="ONE", **fields):
    return {"id": identifier, "title": "Queue work", "paths": ["src/**"],
            "capabilities": ["core"], **fields}


def test_partial_views_preserve_full_results_and_skip_item_projection(make_store, monkeypatch):
    root = make_store
    revision = add(root, hold="Await decision", hold_until=[{"kind": "lease_free", "paths": ["src/**"]}])
    full_list = queue.list(root, now=101)
    full_audit = queue.audit(root, now=101)
    before = (root / ".aegis/state/team-queue.json").read_bytes()
    def no_item_projection(*args, **kwargs):
        pytest.fail("partial observations must not build full item views")
    monkeypatch.setattr(queue, "_view", no_item_projection)
    for _ in range(2):
        small = queue.list(root, view="fingerprint", capabilities=["unrelated"], include_done=True, now=101)
        assert small == {**{key: value for key, value in full_list.items() if key != "items"},
                         "view": "fingerprint", "omitted": ["items", "completed_ids"],
                         "next_action": "After a fingerprint change, run aegis team queue list --view full --json; the fingerprint never authorizes a claim."}
        audit = queue.audit(root, view="findings", now=101)
        assert audit["findings"] == full_audit["findings"]
        assert audit["affected_items"] == [{"id": "ONE", "revision": revision, "lane": None,
                                            "state": "queued", "lease_expired": False, "expires_at": None}]
        assert audit["counts"] == {"items": 1, "findings": 1, "affected_items": 1}
        assert audit["view"] == "findings" and audit["omitted"] == ["items"]
        assert "aegis team queue list --include-done --view full --json" in audit["next_action"]
        assert "items" not in audit
    assert (root / ".aegis/state/team-queue.json").read_bytes() == before


@pytest.mark.parametrize("verb,view", [("list", "fingerprint"), ("audit", "findings")])
def test_partial_view_empty_failure_and_retry(make_store, verb, view):
    root = make_store
    observe = getattr(queue, verb)
    empty = observe(root, view=view, now=100)
    assert empty["exit_code"] == 0 and "items" not in empty
    if verb == "audit":
        assert empty["findings"] == [] and empty["affected_items"] == []
        assert empty["counts"] == {"items": 0, "findings": 0, "affected_items": 0}
    add(root)
    state = root / ".aegis/state/team-queue.json"
    original = state.read_bytes()
    for raw in (b"{", b" " * (queue.MAX_BYTES + 1)):
        state.write_bytes(raw)
        assert observe(root, view=view, now=101) == observe(root, now=101)
        assert state.read_bytes() == raw
    state.write_bytes(original)
    retried = observe(root, view=view, now=102)
    assert retried["exit_code"] == 0
    if verb == "audit":
        assert retried["findings"] == [] and retried["affected_items"] == []
        assert retried["counts"] == {"items": 1, "findings": 0, "affected_items": 0}
    _spawn_race(_threaded_partial_view_retry, [(root, verb, view, retried)])


def _threaded_partial_view_retry(arguments):
    root, verb, view, retried = arguments
    observe = getattr(queue, verb)
    with ThreadPoolExecutor(max_workers=3) as workers:
        futures = [workers.submit(observe, root, view=view, now=102) for _ in range(3)]
        assert [future.result(timeout=30) for future in futures] == [retried] * 3


@pytest.mark.parametrize("verb,view", [("list", "findings"), ("audit", "fingerprint"),
                                      ("list", ["full"]), ("audit", "private-value" * 4096)],
                         ids=["list-wrong-view", "audit-wrong-view", "wrong-type", "oversized"])
def test_invalid_view_precedes_platform_probe(monkeypatch, verb, view):
    def unavailable():
        pytest.fail("invalid view must refuse before platform discovery")
    monkeypatch.setattr(queue, "descriptor_supported", unavailable)
    result = getattr(queue, verb)(None, view=view, now=100)
    assert result["reason"] == "invalid_arguments" and result["exit_code"] == 2
    assert "private-value" not in json.dumps(result)


@pytest.mark.parametrize("verb,view", [("list", "fingerprint"), ("audit", "findings")])
def test_partial_view_unsupported_platform(tmp_path, monkeypatch, verb, view):
    monkeypatch.setattr(queue, "descriptor_supported", lambda: False)
    result = getattr(queue, verb)(tmp_path, view=view, now=100)
    assert result["reason"] == "unsupported_platform" and result["exit_code"] == 1


def _threaded_fingerprint_views(root):
    with ThreadPoolExecutor(max_workers=3) as workers:
        futures = [workers.submit(queue.list, root, view="fingerprint", now=101) for _ in range(3)]
        results = [future.result(timeout=30) for future in futures]
    return results


def test_fingerprint_view_concurrency_expiry_and_revision_authority(make_store):
    root = make_store
    revision = add(root)
    results = _spawn_race(_threaded_fingerprint_views, [root])[0]
    assert results[0] == results[1] == results[2]
    token = results[0]["claimable_fingerprint"]
    assert queue.claim(root, "ONE", expect=token, lane="alpha", capabilities=["core"], now=101)["reason"] == "stale_revision"
    claimed = claim(root, revision)
    active = queue.list(root, view="fingerprint", now=102)
    assert active["claimable_fingerprint"] != token
    assert queue.list(root, view="fingerprint", now=112)["claimable_fingerprint"] != active["claimable_fingerprint"]
    assert not claimed["refused"]


def add(root, identifier="ONE", **fields):
    result = queue.add(root, item(identifier, **fields), now=100)
    assert not result["refused"], result
    return result["item"]["revision"]


def claim(root, revision, identifier="ONE", lane="alpha", now=101, ttl_s=10, branch="lane/alpha"):
    return queue.claim(root, identifier, expect=revision, lane=lane,
                       capabilities=["core"], ttl_s=ttl_s, now=now, branch=branch)


def route_decision(attempt="queue-17"):
    return {"attempt": attempt, "session": "writer-17", "role": "writer", "decision": "stopped",
            "reservation": None, "stop": {"type": "provider-policy", "disposition": "await-owner"},
            "proposal": None, "configured_weight": "unknown", "measurement": "unknown", "execution": "unknown"}


def test_queue_route_publication_keeps_first_typed_stop(make_store, monkeypatch):
    root = make_store
    revision = claim(root, add(root))["item"]["revision"]
    state = root / ".aegis" / "state" / "team-queue.json"
    first = route_decision()
    publish = queue.atomic_write_bytes
    writes = []

    def record(*args, **kwargs):
        writes.append(args[0])
        return publish(*args, **kwargs)

    monkeypatch.setattr(queue, "atomic_write_bytes", record)
    lookup = dict(expect=revision, attempt=first["attempt"])
    assert queue.route(root, "ONE", **lookup, now=102)["route"] is None
    assert queue.route(root, "ONE", **lookup, now=102, decision=first)["route"] == first
    committed = state.read_bytes()
    assert queue.route(root, "ONE", **lookup, now=103, decision=first)["route"] == first
    conflict = {**first, "decision": "hold", "stop": None, "reservation": "reserved"}
    refused = queue.route(root, "ONE", **lookup, now=104, decision=conflict)
    assert refused["reason"] == "route_decision_conflict"
    assert queue.route(root, "ONE", **lookup, now=112)["route"] == first
    assert queue.route(root, "ONE", **lookup, now=112, decision=first)["route"] == first
    assert state.read_bytes() == committed
    assert writes == [state]
    assert queue.list(root, now=105)["items"][0]["revision"] == revision


def test_queue_route_concurrent_publications_have_one_winner(make_store):
    root = make_store
    revision = claim(root, add(root))["item"]["revision"]
    first = route_decision()
    other = {**first, "session": "writer-42"}
    start = threading.Barrier(2)

    def publish(decision):
        start.wait(timeout=5)
        return queue.route(root, "ONE", expect=revision, attempt=first["attempt"], now=102, decision=decision)

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(publish, decision) for decision in (first, other)]
        outcomes = [future.result(timeout=10) for future in futures]
    [winner] = [result["route"] for result in outcomes if not result["refused"]]
    assert winner in (first, other)
    assert [result["reason"] for result in outcomes if result["refused"]] == ["route_decision_conflict"]
    assert queue.route(root, "ONE", expect=revision, attempt=first["attempt"], now=103)["route"] == winner


def test_queue_route_failed_publication_can_retry_and_reclaims_retire_routes(make_store, monkeypatch):
    from aegis_core import team_hosts, team_profile
    from tests.unit.core.test_team_hosts import queued_route_fixture

    root = make_store
    revision = claim(root, add(root))["item"]["revision"]
    state = root / ".aegis" / "state" / "team-queue.json"
    original = state.read_bytes()
    first = route_decision()
    lookup = dict(expect=revision, attempt=first["attempt"])
    publish = queue.atomic_write_bytes

    def fail(*args, **kwargs):
        raise OSError("private destination")

    monkeypatch.setattr(queue, "atomic_write_bytes", fail)
    result = queue.route(root, "ONE", **lookup, now=102, decision=first)
    monkeypatch.setattr(queue, "atomic_write_bytes", publish)
    assert result["reason"] == "queue_io_unavailable"
    assert "private destination" not in json.dumps(result)
    assert state.read_bytes() == original
    assert queue.route(root, "ONE", **lookup, now=103, decision=first)["route"] == first
    doc, capacity, attempt, now = queued_route_fixture()
    second = team_hosts.queued_route(team_profile.resolve(repo=doc), "writer", capacity, attempt,
                                     session="writer-17", now=now + 10)
    assert second["configured_weight"] == 0.25
    assert second["measurement"]["windows"]["5h"]["used_pct"] == 20.5
    assert second["execution"] == "unknown"
    assert queue.route(root, "ONE", expect=revision, attempt=second["attempt"], now=103, decision=second)["route"] == second
    assert queue.route(root, "ONE", expect=revision, attempt=second["attempt"], now=104)["route"] == second
    assert queue.route(root, "ONE", **lookup, now=104)["route"] == first
    current = claim(root, revision, now=112)["item"]["revision"]
    assert queue.route(root, "ONE", **lookup, now=113)["reason"] == "stale_revision"
    assert queue.route(root, "ONE", expect=current, attempt=first["attempt"], now=113)["route"] is None
    assert b"provider-policy" not in state.read_bytes()
    assert queue.route(root, "ONE", expect=current, attempt=first["attempt"], now=113, decision=first)["route"] == first
    unclaimed = queue.unclaim(root, "ONE", expect=current, lane="alpha", writer_stopped=True, now=114)
    assert not unclaimed["refused"], unclaimed
    assert b"provider-policy" not in state.read_bytes()


def test_queue_route_measurements_round_trip_and_conflicts(make_store):
    from aegis_core import team_hosts, team_profile
    from tests.unit.core.test_team_route_policy import NOW, ROLE, attempt, document, usage

    root = make_store
    revision = claim(root, add(root))["item"]["revision"]
    state = root / ".aegis" / "state" / "team-queue.json"
    resolved = team_profile.resolve(repo=document())

    def record(name, evidence):
        return team_hosts.queued_route(resolved, ROLE, evidence, dict(attempt(), id=name),
                                       session="review", now=NOW, writer_family="codex")

    def route(name, decision=None):
        return queue.route(root, "ONE", expect=revision, attempt=name, decision=decision, now=102)

    measured = record("measured", {"swift": usage("5h", 20)})
    assert measured["measurement"] == {"windows": {"5h": {"used_pct": 20, "resets_at": "2026-11-16T22:00:00Z"}}}
    assert route("measured", measured)["route"] == measured
    unknown = record("other", {"swift": usage("5h", 20), "steady": usage("7d", 100)})
    assert unknown["decision"] == "route" and unknown["proposal"]["tier"] == "spare"
    assert unknown["measurement"] == "unknown"
    assert route("other", unknown)["route"] == unknown
    before = state.read_bytes()
    assert route("measured")["route"] == measured
    assert route("other")["route"] == unknown
    assert route("other", unknown)["route"] == unknown
    for bad in (dict(unknown, measurement=None), dict(unknown, measurement="other"),
                dict(unknown, measurement={"windows": {}}), dict(unknown, extra=1),
                {k: v for k, v in unknown.items() if k != "configured_weight"}):
        result = route("other", bad)
        assert (result["reason"], result["exit_code"]) == ("invalid_arguments", 2)
        assert state.read_bytes() == before
    assert route("other", record("other", {}))["reason"] == "route_decision_conflict"
    assert state.read_bytes() == before


def test_queue_route_refuses_bad_inputs_and_unsupported_platform(tmp_path, monkeypatch):
    monkeypatch.setattr(queue, "descriptor_supported", lambda: False)
    revision = "1" * 64
    first = route_decision()
    assert queue.route(tmp_path, "ONE", expect=revision, attempt=first["attempt"], now=102,
                       decision={**first, "session": "writer\n17"})["reason"] == "invalid_arguments"
    assert queue.route(tmp_path, "ONE", expect=revision, attempt="another", now=102,
                       decision=first)["reason"] == "invalid_arguments"
    assert queue.route(tmp_path, "ONE", expect=revision, attempt=first["attempt"], now=102,
                       decision=first)["reason"] == "unsupported_platform"


def test_claim_item_preconditions_precede_unreadable_branch(make_store):
    from aegis_core import events

    root = make_store
    owned_commit(root, "seed.txt", b"seed")
    owned_git(root, "branch", "base")
    branch_ref = "refs/heads/lane/alpha"
    owned_git(root, "symbolic-ref", branch_ref, "refs/heads/base")
    revision = add(root)
    state = storage.state_dir(root) / "team-queue.json"
    receipt = events.events_path(root)
    before = state.read_bytes(), receipt.read_bytes()

    stale = claim(root, "0" * 64)
    missing = claim(root, revision, "MISSING")
    eligible = claim(root, revision)
    assert (stale["reason"], missing["reason"], eligible["reason"]) == (
        "stale_revision", "item_missing", "queue_io_unavailable")
    assert all(result["exit_code"] == 1 for result in (stale, missing, eligible))
    assert (state.read_bytes(), receipt.read_bytes()) == before

    owned_git(root, "symbolic-ref", "--delete", branch_ref)
    owned_git(root, "branch", "lane/alpha", "base")
    claimed = claim(root, revision)
    assert claimed["refused"] is False
    assert claimed["item"]["branch"] == "lane/alpha"

    done = queue.done(root, "ONE", expect=claimed["item"]["revision"], lane="alpha", now=102)
    assert done["refused"] is False
    assert queue.compact(root, now=103)["removed_ids"] == ["ONE"]
    owned_git(root, "branch", "-D", "lane/alpha")
    owned_git(root, "symbolic-ref", branch_ref, "refs/heads/base")
    before = state.read_bytes(), receipt.read_bytes()
    completed = claim(root, done["item"]["revision"], now=104)
    assert (completed["exit_code"], completed["reason"]) == (1, "item_done")
    assert (state.read_bytes(), receipt.read_bytes()) == before


@pytest.mark.parametrize("case", [
    "item_done", "already_claimed", "lane_busy", "capability_mismatch",
    "lease_overlap_wait", "lease_overlap_hold", "blocked_hold", "blocked_owner",
    "blocked_dependency", "blocked_lane", "profile_unavailable", "registry_conflict", "capacity_full",
])
def test_claim_admission_preconditions_precede_unreadable_branch(make_store, case):
    from aegis_core import events, team_profile

    root = make_store
    owned_commit(root, "seed.txt", b"seed")
    owned_git(root, "branch", "base")
    identifier, lane = "ONE", "alpha"
    item_fields = {
        "blocked_hold": {"hold": "Await decision"},
        "blocked_owner": {"hold_until": [{"kind": "owner"}]},
        "blocked_dependency": {"after": ["MISSING"]},
    }
    revision = add(root, **item_fields.get(case, {}))
    if case in ("item_done", "already_claimed", "lane_busy", "capacity_full"):
        claimed = claim(root, revision)
        assert claimed["exit_code"] == 0
        revision = claimed["item"]["revision"]
    if case == "item_done":
        done = queue.done(root, identifier, expect=revision, lane=lane, now=102)
        assert done["exit_code"] == 0
        revision = done["item"]["revision"]
    elif case == "already_claimed":
        lane = "beta"
    elif case in ("lane_busy", "capacity_full"):
        identifier = "TWO"
        revision = add(root, identifier, paths=["docs/**"])
        if case == "capacity_full":
            lane = "beta"
    elif case in ("lease_overlap_wait", "lease_overlap_hold"):
        ttl_s = 10 if case == "lease_overlap_wait" else 1
        team.claim(root, "beta", ["src/**"], owner="owner", branch="base", now=100, ttl_s=ttl_s)
    elif case == "blocked_lane":
        lane = "gamma"
    elif case in ("profile_unavailable", "registry_conflict"):
        profile = root.joinpath(*team_profile.REPO_PATH)
        profile.parent.mkdir()
        registries = [{"path": "src/index.txt", "encoding": "line_table", "key": "name", "separator": "|"}]
        config = {"version": 1, "policy": {"landing": {"registries": registries}}}
        profile.write_text("{" if case == "profile_unavailable" else json.dumps(config), encoding="utf-8")

    branch_ref = "refs/heads/unreadable"
    owned_git(root, "branch", "unreadable", "base")
    path = storage.state_dir(root) / "team-queue.json"
    receipt = events.events_path(root)
    before = path.read_bytes(), receipt.read_bytes()

    def attempt(capabilities):
        return queue.claim(root, identifier, expect=revision, lane=lane, capabilities=capabilities,
                           branch="unreadable", now=103)

    reason = "blocked" if case.startswith("blocked_") else case
    capabilities = [] if case in ("item_done", "already_claimed", "lane_busy", "capability_mismatch") else ["core"]
    readable = attempt(capabilities)
    assert (readable["exit_code"], readable["reason"]) == (1, reason)
    assert (path.read_bytes(), receipt.read_bytes()) == before

    owned_git(root, "branch", "-D", "unreadable")
    owned_git(root, "symbolic-ref", branch_ref, "refs/heads/base")
    refused = attempt(capabilities)
    assert (refused["exit_code"], refused["reason"]) == (1, reason)
    assert refused == readable
    assert (path.read_bytes(), receipt.read_bytes()) == before

    owned_git(root, "symbolic-ref", "--delete", branch_ref)
    owned_git(root, "branch", "unreadable", "base")
    retried = attempt(capabilities)
    assert (retried["exit_code"], retried["reason"]) == (1, reason)
    assert (path.read_bytes(), receipt.read_bytes()) == before
    if reason == "capability_mismatch":
        assert attempt(["core"])["exit_code"] == 0


def test_full_list_registry_blocker_uses_fingerprint_policy_snapshot(make_store):
    from aegis_core import events, team_profile

    root = make_store
    source = add(root, "SOURCE")
    docs = add(root, "DOCS", paths=["docs/**"])
    queue_path = storage.state_dir(root) / "team-queue.json"
    event_path = events.events_path(root)
    before = queue_path.read_bytes(), event_path.read_bytes()
    profile = root.joinpath(*team_profile.REPO_PATH)
    profile.parent.mkdir(exist_ok=True)

    def set_registries(*paths):
        registries = [{"path": path, "encoding": "line_table", "key": "name", "separator": "|"} for path in paths]
        profile.write_text(json.dumps({"version": 1, "policy": {"landing": {"registries": registries}}}),
                           encoding="utf-8")

    set_registries("src/first.txt", "src/second.txt")
    compact = queue.list(root, view="fingerprint", include_done=True, now=101)
    assert compact["refused"] is False and compact["view"] == "fingerprint"
    assert compact["omitted"] == ["items", "completed_ids"]
    assert "items" not in compact and "completed_ids" not in compact
    refused = claim(root, source, "SOURCE")
    advice = "Exclude shared registry files from the write scope and submit reviewed rows separately."
    assert (refused["reason"], refused["next_action"]) == ("registry_conflict", advice)
    assert (queue_path.read_bytes(), event_path.read_bytes()) == before
    expected = [{"refused": True, "reason": "registry_conflict", "next_action": advice}]

    profile_read, resume = threading.Event(), threading.Event()

    def pause_after_load(path):
        snapshot = team_profile.load(path)
        profile_read.set()
        assert resume.wait(10), "list did not resume after reading the profile"
        return snapshot

    profile_reader = SimpleNamespace(load=pause_after_load, ProfileError=team_profile.ProfileError)
    with queue_patch.object(queue, "team_profile", profile_reader), ThreadPoolExecutor(max_workers=1) as worker:
        pending = worker.submit(queue.list, root, now=101)
        try:
            assert profile_read.wait(10), "list did not read the profile"
            set_registries("docs/index.txt")
        finally:
            resume.set()
        full = pending.result(timeout=10)

    def assert_rows(result, blocked, ready):
        assert result["refused"] is False
        rows = {row["id"]: row for row in result["items"]}
        assert rows[blocked]["conditions_met"] is False
        assert rows[blocked]["blockers"] == expected
        assert rows[ready]["conditions_met"] is True
        assert rows[ready]["blockers"] == []

    assert full["claimable_fingerprint"] == compact["claimable_fingerprint"]
    assert_rows(full, "SOURCE", "DOCS")
    fresh = queue.list(root, now=101)
    assert_rows(fresh, "DOCS", "SOURCE")
    assert fresh["claimable_fingerprint"] != compact["claimable_fingerprint"]
    assert fresh["claimable_fingerprint"] == queue.list(root, view="fingerprint", now=101)["claimable_fingerprint"]
    assert claim(root, docs, "DOCS", lane="beta")["reason"] == "registry_conflict"
    assert (queue_path.read_bytes(), event_path.read_bytes()) == before
    assert claim(root, source, "SOURCE")["refused"] is False


def test_scope_comparisons_reuse_only_the_current_observation(make_store, monkeypatch):
    from aegis_core import team_profile

    root = make_store
    paths = {
        "SOURCE": ["src/**"], "SOURCE-TWO": ["src/**"],
        "POLICY": ["policy/**"], "POLICY-TWO": ["policy/**"],
        "DOCS": ["docs/**"], "NOTES": ["notes/**"],
    }
    condition = {"kind": "lease_free", "paths": paths["SOURCE"]}
    revisions = {key: add(root, key, paths=scope, hold_until=[condition] if key == "SOURCE" else [])
                 for key, scope in paths.items()}
    legacy = team.claim(root, "m-legacy", ["README.md"], owner="legacy",
                        branch="lane/legacy", now=70, ttl_s=10)
    expired = team.claim(root, "z-expired", paths["SOURCE"], owner="expired",
                         branch="lane/expired", now=90, ttl_s=10)
    team.claim(root, "a-live", paths["SOURCE"], owner="live", now=100, ttl_s=10)
    state_path = storage.state_dir(root) / "team-queue.json"
    before = state_path.read_bytes()

    profile_path = root.joinpath(*team_profile.REPO_PATH)
    profile_path.parent.mkdir(exist_ok=True)

    def set_registry(path):
        profile_path.write_text(json.dumps({"version": 1, "policy": {"landing": {"registries": [
            {"path": path, "encoding": "line_table", "key": "name", "separator": "|"}
        ]}}}), encoding="utf-8")

    prefixes, matches, claimable_sets = [], [], []
    original_prefix = getattr(team_paths, "_literal_prefix")
    original_match = team_paths.first_match
    original_fingerprint = queue_claims.fingerprint

    def observe_prefix(glob):
        prefixes.append(glob)
        return original_prefix(glob)

    def observe_match(scope, path):
        matches.append((scope.matching, path))
        return original_match(scope, path)

    def observe_fingerprint(state, found, now, claimable, lanes, policy, leases_checked):
        claimable_sets.append(claimable)
        return original_fingerprint(state, found, now, claimable, lanes, policy, leases_checked)

    monkeypatch.setattr(team_paths, "_literal_prefix", observe_prefix)
    monkeypatch.setattr(team_paths, "first_match", observe_match)
    monkeypatch.setattr(queue_claims, "fingerprint", observe_fingerprint)
    refused = claim(root, revisions["SOURCE"], "SOURCE")
    assert (refused["status"], refused["reason"]) == ("hold", "lease_overlap_hold")
    assert [(row["reason"], row.get("lane")) for row in refused["blockers"]] == [
        ("lease_free", None), ("foreign_lease", "a-live"),
        ("foreign_lease", "m-legacy"), ("foreign_lease", "z-expired"),
    ]
    assert state_path.read_bytes() == before
    assert Counter(prefixes) == {"src/**": 1, "README.md": 1}

    prefixes.clear()
    listed = queue.list(root, now=101)
    assert not listed["refused"], listed
    source = next(row for row in listed["items"] if row["id"] == "SOURCE")
    assert source["conditions_met"] is False
    assert Counter(prefixes) == dict.fromkeys(("src/**", "policy/**", "docs/**", "notes/**", "README.md"), 1)
    claimable_sets.clear()

    team.release(root, "m-legacy", legacy.oid, caller="legacy")
    team.release(root, "z-expired", expired.oid, caller="expired")
    prefixes.clear()
    retry = claim(root, revisions["SOURCE"], "SOURCE")
    assert retry["reason"] == "lease_overlap_hold"
    assert [row.get("lane") for row in retry["blockers"]] == [None, "a-live"]
    assert Counter(prefixes) == {"src/**": 1}
    assert state_path.read_bytes() == before

    def fingerprint():
        result = queue.list(root, view="fingerprint", now=111)
        assert not result["refused"], result
        return result["claimable_fingerprint"]

    set_registry("policy/index.txt")
    baseline = fingerprint()
    expected = [[key, revisions[key]] for key in ("DOCS", "NOTES", "SOURCE", "SOURCE-TWO")]
    assert claimable_sets == [expected]
    scope_keys = {tuple(scope) for scope in paths.values()}
    assert Counter(matches) == {(scope, "policy/index.txt"): 1 for scope in scope_keys}

    matches.clear()
    with ThreadPoolExecutor(max_workers=2) as workers:
        futures = [workers.submit(fingerprint) for _ in range(2)]
        assert [future.result(timeout=10) for future in futures] == [baseline, baseline]
    assert claimable_sets == [expected] * 3
    assert Counter(matches) == {(scope, "policy/index.txt"): 2 for scope in scope_keys}

    matches.clear()
    set_registry("docs/index.txt")
    assert fingerprint() != baseline
    assert claimable_sets[-1] == [[key, revisions[key]]
                                  for key in ("NOTES", "POLICY", "POLICY-TWO", "SOURCE", "SOURCE-TWO")]
    assert Counter(matches) == {(scope, "docs/index.txt"): 1 for scope in scope_keys}
    assert claim(root, revisions["DOCS"], "DOCS", now=111)["reason"] == "registry_conflict"
    assert state_path.read_bytes() == before
    assert not claim(root, revisions["SOURCE"], "SOURCE", now=111)["refused"]


def test_claim_admission_snapshot(make_store):
    from aegis_core import events, team_profile

    root = make_store
    first = owned_commit(root, "sample.txt", b"first")
    second = owned_commit(root, "sample.txt", b"second")
    branch = "work/paint"
    owned_git(root, "branch", branch, first)
    revision = add(root, "PAINT", paths=["art/**"])
    state = storage.state_dir(root) / "team-queue.json"
    receipt = events.events_path(root)
    before, events_before = state.read_bytes(), receipt.read_bytes()
    profile_path = root.joinpath(*team_profile.REPO_PATH)
    profile_path.parent.mkdir(exist_ok=True)
    config = {"version": 1, "policy": {"landing": {"registries": [
        {"path": "art/index.txt", "encoding": "line_table", "key": "name", "separator": "|"}
    ]}}}
    load = team_profile.load

    def change_after_read(change):
        def observe(path):
            snapshot = load(path)
            change()
            return snapshot
        return SimpleNamespace(load=observe, ProfileError=team_profile.ProfileError)

    with queue_patch.object(queue, "team_profile", change_after_read(lambda: owned_git(root, "branch", "-f", branch, second))):
        changed = claim(root, revision, "PAINT", branch=branch)
    assert changed["reason"] == "claim_inputs_changed"
    assert state.read_bytes() == before and receipt.read_bytes() == events_before

    def set_registry():
        profile_path.write_text(json.dumps(config), encoding="utf-8")

    with queue_patch.object(queue, "team_profile", change_after_read(set_registry)):
        changed = claim(root, revision, "PAINT", branch=branch)
    assert changed["reason"] == "claim_inputs_changed"
    conflict = claim(root, revision, "PAINT", branch=branch)
    assert conflict["reason"] == "registry_conflict"
    assert state.read_bytes() == before and receipt.read_bytes() == events_before

    profile_path.unlink()
    held = json.loads(before)
    held["items"]["PAINT"]["item"]["hold"] = "Review the scope"
    hold_bytes = json.dumps(held).encode("utf-8")
    with queue_patch.object(queue, "team_profile", change_after_read(lambda: state.write_bytes(hold_bytes))):
        changed = claim(root, revision, "PAINT", branch=branch)
    assert changed["reason"] == "claim_inputs_changed"
    queue_advice = "Queue bytes changed. List the queue and reload the item and its current revision before retrying."
    assert changed["next_action"] == queue_advice
    assert claim(root, revision, "PAINT", branch=branch)["reason"] == "blocked"
    assert state.read_bytes() == hold_bytes and receipt.read_bytes() == events_before

    lane_path = root / ".aegis" / "team.json"
    original_lanes = lane_path.read_bytes()

    def change_queue_and_lanes():
        state.write_bytes(hold_bytes)
        lane_path.write_text(json.dumps({"v": 1, "lanes": {"alpha": ["private-scope/**"]}}), encoding="utf-8")

    state.write_bytes(before)
    with queue_patch.object(queue, "team_profile", change_after_read(change_queue_and_lanes)):
        changed = claim(root, revision, "PAINT", branch=branch)
    assert changed["reason"] == "claim_inputs_changed" and changed["exit_code"] == 1
    assert changed["next_action"] == queue_advice
    assert state.read_bytes() == hold_bytes and receipt.read_bytes() == events_before
    lane_path.write_bytes(original_lanes)
    state.write_bytes(before)
    lease = team.claim(root, "alpha", ["/art/paint.txt"], owner="original", branch=branch, now=100)
    moved = []

    def transfer_once():
        if not moved:
            moved.append(team.transfer(root, "alpha", lease.oid, owner="recipient", now=101))

    with queue_patch.object(queue, "team_profile", change_after_read(transfer_once)):
        changed = claim(root, revision, "PAINT", branch=branch)
    assert changed["reason"] == "claim_inputs_changed"
    assert state.read_bytes() == before
    with pytest.raises(team.LeaseRefused) as refused:
        team.transfer(root, "alpha", lease.oid, owner="competing", now=101)
    assert refused.value.reason == "stale"
    current = team.read_leases(root).get("alpha")
    assert current.oid == moved[0].oid
    assert (current.branch, current.paths, current.expires_at) == (branch, lease.lease.paths, lease.lease.expires_at)
    _assert_transfer_exclusion(root, branch, first, current)

    stale = claim(root, "0" * 64, "PAINT", branch=branch)
    assert stale["reason"] == "stale_revision"
    assert not claim(root, revision, "PAINT", branch=branch)["refused"]
    assert claim(root, revision, "PAINT", branch=branch)["reason"] == "stale_revision"


def _assert_transfer_exclusion(root, branch, first, current):
    sampled, resume = threading.Event(), threading.Event()
    branch_tip = team.branch_tip

    def pause_branch_read(path, name):
        tip = branch_tip(path, name)
        if name == branch and not sampled.is_set():
            sampled.set()
            assert resume.wait(5)
        return tip

    with queue_patch.object(team, "branch_tip", pause_branch_read), ThreadPoolExecutor(max_workers=1) as workers:
        transfer = workers.submit(team.transfer, root, "alpha", current.oid, owner="next", now=102)
        try:
            assert sampled.wait(5)
            with queue_patch.object(team, "_TRANSFER_LOCK_TIMEOUT_S", 0.05), pytest.raises(team.LeaseRefused) as busy:
                team.transfer(root, "alpha", current.oid, owner="competing", now=102)
            assert busy.value.reason == "lease_unavailable"
            owned_git(root, "branch", "-f", branch, first)
        finally:
            resume.set()
        with pytest.raises(team.LeaseRefused) as changed:
            transfer.result(timeout=5)
        assert changed.value.reason == "branch_changed"
    assert team.read_leases(root).get("alpha") == current

    replacement = team.transfer(root, "alpha", current.oid, owner="next", now=102)
    assert replacement.lease.owner == "next" and replacement.lease.branch == branch


def race_claim(arguments):
    root, revision = arguments
    return claim(root, revision)


@pytest.mark.parametrize("phase", ["reconcile", "write"])
@pytest.mark.parametrize("change, advice", [
    ("lease", "Lease refs changed. Reconcile Git custody before retrying."),
    ("transfer", "Lease refs changed. Reconcile Git custody before retrying."),
    ("registry", "Claim policy changed. Inspect the team profile before retrying."),
    ("branch", "Branch tip changed. Reconcile Git custody before retrying."),
    ("lanes", "Lane configuration changed. Inspect the team lanes before retrying."),
    ("lanes-and-registry", "Lane configuration changed. Inspect the team lanes before retrying."),
    ("registry-and-lease", "Claim policy changed. Inspect the team profile before retrying."),
    ("lease-and-branch", "Lease refs changed. Reconcile Git custody before retrying."),
], ids=["lease", "transfer", "registry", "branch", "lanes", "lanes-and-registry", "registry-and-lease", "lease-and-branch"])
def test_claim_refuses_publication_drift(make_store, phase, change, advice):
    from aegis_core import events, gitsafe, team_claims, team_profile

    root = make_store
    first = owned_commit(root, "sample.txt", b"first")
    second = owned_commit(root, "sample.txt", b"second")
    branch = "work/paint"
    owned_git(root, "branch", branch, first)
    revision = add(root, "PAINT", paths=["art/**"])
    path = storage.state_dir(root) / "team-queue.json"
    # Deliberately use a noncanonical representation to require byte restoration.
    path.write_text(json.dumps(json.loads(path.read_bytes()), indent=2), encoding="utf-8")
    before = path.read_bytes()
    lease = (team.claim(root, "alpha", ["/art/paint.txt"], owner="original", branch=branch, now=100)
             if change == "transfer" else None)
    profile = root.joinpath(*team_profile.REPO_PATH)
    changes = change.split("-and-")
    applied = []

    def apply_change():
        if applied:
            return
        if "lease" in changes:
            team.claim(root, "beta", ["/art/paint.txt"], owner="peer", now=100)
        if change == "transfer":
            team.transfer(root, "alpha", lease.oid, owner="recipient", now=101)
        if "registry" in changes:
            profile.parent.mkdir(exist_ok=True)
            profile.write_text(json.dumps({"version": 1, "policy": {"landing": {"registries": [
                {"path": "art/index.txt", "encoding": "line_table", "key": "name", "separator": "|"}
            ]}}}), encoding="utf-8")
        if "branch" in changes:
            owned_git(root, "branch", "-f", branch, second)
        if "lanes" in changes:
            (root / ".aegis" / "team.json").write_text(
                json.dumps({"v": 1, "lanes": {"alpha": ["private-scope/**"]}}), encoding="utf-8")
        applied.append((gitsafe.list_refs(root, team.LANES_REF), events.events_path(root).read_bytes()))

    @contextmanager
    def after_reconcile(workspace, row, decode):
        with team_claims.reconcile_completed(workspace, row, decode):
            apply_change()
            yield

    write = queue.atomic_write_bytes

    def after_write(target, raw, **kwargs):
        write(target, raw, **kwargs)
        apply_change()

    if phase == "reconcile":
        proxy = SimpleNamespace(**{**vars(team_claims), "reconcile_completed": after_reconcile})
        with queue_patch.object(queue, "team_claims", proxy):
            result = claim(root, revision, "PAINT", branch=branch)
    else:
        with queue_patch.object(queue, "atomic_write_bytes", after_write):
            result = claim(root, revision, "PAINT", branch=branch)
    assert result.get("reason") == "claim_inputs_changed", result
    assert result["exit_code"] == 1 and result["next_action"]
    assert result["next_action"] == advice
    assert "private-scope" not in json.dumps(result) and "art/index.txt" not in json.dumps(result)
    assert path.read_bytes() == before
    assert (gitsafe.list_refs(root, team.LANES_REF), events.events_path(root).read_bytes()) == applied[0]

    if "lease" in changes:
        team.release(root, "beta", applied[0][0][0][1], caller="peer")
    if "registry" in changes:
        profile.unlink()
    assert claim(root, revision, "PAINT", branch=branch)["exit_code"] == 0
    assert claim(root, revision, "PAINT", branch=branch)["reason"] == "stale_revision"


def test_unclaim_uses_one_locked_queue_read_for_refusal_and_rollback(make_store):
    from aegis_core import gitsafe

    root = make_store
    expect = claim(root, add(root))["item"]["revision"]
    path = storage.state_dir(root) / "team-queue.json"
    before = (json.dumps(json.loads(path.read_bytes()), indent=2) + "\n").encode("utf-8")
    path.write_bytes(before)
    replacement = path.with_suffix(".replacement")
    reads = []

    @contextmanager
    def observed_file(workspace, parts):
        with storage.confined_file(workspace, parts) as handle:
            yield handle
        if parts == (".aegis", "state", path.name):
            reads.append(parts)
            if replacement.exists():
                replacement.replace(path)

    def fail_after_publication(workspace, **kwargs):
        if "unclaim" in json.loads(path.read_bytes()):
            raise gitsafe.GitError("injected after intent publication")
        return team.read_leases(workspace, **kwargs)

    def unclaim(identifier):
        return queue.unclaim(root, identifier, expect=expect, lane="alpha",
                             writer_stopped=True, caller="owner", now=102)

    storage_proxy = SimpleNamespace(
        confined_file=observed_file, confined_descriptor_supported=storage.confined_descriptor_supported,
        ConfinedFileError=storage.ConfinedFileError, LockTimeoutError=storage.LockTimeoutError,
        state_dir=storage.state_dir,
    )
    lease_proxy = SimpleNamespace(**{**vars(team), "read_leases": fail_after_publication})
    with queue_patch.object(queue, "storage", storage_proxy):
        missing = unclaim("MISSING")
        missing_reads = len(reads)
        assert missing["reason"] == "item_missing"
        assert path.read_bytes() == before

        reads.clear()
        replacement.write_bytes(before + b"\n")
        with queue_patch.object(queue_claims, "team", lease_proxy):
            interrupted = unclaim("ONE")
        assert interrupted["reason"] == "queue_io_unavailable"
        assert path.read_bytes() == before
        assert len(reads) == missing_reads == 1

    assert not unclaim("ONE")["refused"]
    assert queue.list(root, now=103)["items"][0]["state"] == "queued"


def test_refused_claim_preserves_completed_unclaim_receipt(make_store):
    from aegis_core import team_claims

    root = make_store
    selected = claim(root, add(root))
    expect = selected["item"]["revision"]
    publish = queue._publish

    def stop_after_unclaim(workspace, state, **kwargs):
        publish(workspace, state, **kwargs)
        if "unclaim" not in state:
            raise OSError("interrupted after final queue write")

    def unclaim():
        return queue.unclaim(root, "ONE", expect=expect, lane="alpha", reason="Paused",
                             writer_stopped=True, caller="owner", now=102)

    with queue_patch.object(queue, "_publish", stop_after_unclaim):
        assert unclaim()["reason"] == "unclaim_recovery_required"
    revision = queue.list(root, now=103)["items"][0]["revision"]
    directory = storage.state_dir(root)
    path = directory / "team-queue.json"
    receipt = directory / "unclaim-receipts" / (revision + ".json")
    before, receipt_before = path.read_bytes(), receipt.read_bytes()

    @contextmanager
    def reconcile(workspace, row, decode):
        with team_claims.reconcile_completed(workspace, row, decode):
            team.claim(root, "beta", ["/src/file.py"], owner="peer", now=102)
            yield

    proxy = SimpleNamespace(**{**vars(team_claims), "reconcile_completed": reconcile})
    with queue_patch.object(queue, "team_claims", proxy):
        result = claim(root, revision, now=103)
    assert result.get("reason") == "claim_inputs_changed", result
    assert path.read_bytes() == before and receipt.read_bytes() == receipt_before
    assert unclaim()["exit_code"] == 0
    assert not receipt.exists()


@pytest.mark.parametrize("fault,cleanup,automatic", [
    pytest.param("before", "none", False, id="before"),
    pytest.param("restored", "none", False, id="restored"),
    pytest.param("failed", "none", False, id="failed"),
    pytest.param("unconfirmed", "none", False, id="unconfirmed"),
    pytest.param("failed", "workspace", False, id="workspace"),
    pytest.param("failed", "common", False, id="common"),
    pytest.param("failed", "both", False, id="both"),
    pytest.param("failed", "workspace", True, id="next-workspace"),
    pytest.param("failed", "common", True, id="next-common"),
    pytest.param("failed", "both", True, id="next-both"),
])
def test_claim_restoration_outcome(make_store, fault, cleanup, automatic):
    from aegis_core import events

    root = make_store
    revision = add(root)
    path = storage.state_dir(root) / "team-queue.json"
    path.write_text(json.dumps(json.loads(path.read_bytes()), indent=2), encoding="utf-8")
    original = path.read_bytes()
    event_path = events.events_path(root)
    before_events = event_path.read_bytes()
    publish = queue.atomic_write_bytes
    attempted = []
    workspace_lock = queue.locked
    binding = queue.team_writer_binding
    exits = []

    @contextmanager
    def locked(*args, **kwargs):
        with workspace_lock(*args, **kwargs) as held:
            try:
                yield held
            finally:
                exits.append("workspace")
                if cleanup in ("workspace", "both"):
                    raise OSError("private-cleanup")

    @contextmanager
    def exclusion(*args, **kwargs):
        with binding.claim_exclusion(*args, **kwargs):
            try:
                yield
            finally:
                exits.append("common")
                if cleanup in ("common", "both"):
                    raise OSError("private-cleanup")

    def faulted(target, raw, **kwargs):
        attempted.append(raw)
        if raw == original:
            if fault in ("before", "failed"):
                raise OSError("private-value")
            if fault == "restored":
                publish(target, raw, **kwargs)
            return
        if fault != "before":
            publish(target, raw, **kwargs)
        raise OSError("private-value")

    binding_proxy = SimpleNamespace(claim_exclusion=exclusion, BindingLockRefused=binding.BindingLockRefused)
    with queue_patch.object(queue, "atomic_write_bytes", faulted), \
            queue_patch.object(queue, "locked", locked), \
            queue_patch.object(queue, "team_writer_binding", binding_proxy):
        refused = (queue.claim_next(root, lane="alpha", capabilities=["core"], now=101,
                                    ttl_s=10, branch="lane/alpha") if automatic else claim(root, revision))
    assert exits == ["common", "workspace"]
    clean = fault in ("before", "restored")
    assert refused["refused"] and refused["exit_code"] == 1
    assert refused["reason"] == ("queue_io_unavailable" if clean else "claim_restore_unconfirmed"), refused
    assert "private-value" not in json.dumps(refused) and "private-cleanup" not in json.dumps(refused)
    assert event_path.read_bytes() == before_events
    listed = queue.list(root, now=102)
    assert not listed["refused"], listed
    row, = listed["items"]
    if clean:
        assert path.read_bytes() == original and row["revision"] == revision
        assert row["state"] == "queued"
        assert len(attempted) == (1 if fault == "before" else 2)
    else:
        assert refused["next_action"] == "Claim restoration is unconfirmed. List the queue and reconcile the actual item state with the coordinator before retrying."
        assert path.read_bytes() == attempted[0] and row["revision"] != revision
        assert row["state"] == "claimed" and row["lane"] == "alpha"
        assert len(attempted) == 2

    # Concurrent retries against the original revision can only claim a clean refusal.
    barrier = threading.Barrier(2, timeout=5)

    def retry():
        barrier.wait()
        return claim(root, revision, now=103)

    with ThreadPoolExecutor(max_workers=2) as pool:
        pending = [pool.submit(retry) for _ in range(2)]
        results = [future.result(timeout=15) for future in pending]
    assert sum(not result["refused"] for result in results) == int(clean)
    assert all(result["reason"] == "stale_revision" for result in results if result["refused"])
    if clean:
        claims = [row["detail"] for row in events.read(root).rows if row["detail"].get("action") == "claim"]
        assert len(claims) == 1
    else:
        assert event_path.read_bytes() == before_events


def test_transfer_rechecks_expiry_after_branch_reads(make_store):
    from aegis_core import events, gitsafe

    root = make_store
    tip = owned_commit(root, "sample.txt", b"seed")
    branch = "work/paint"
    owned_git(root, "branch", branch, tip)
    lease = team.claim(root, "alpha", ["/art/paint.txt"], owner="original", branch=branch, now=100, ttl_s=10)
    ref = team.lane_ref("alpha")
    event_log = events.events_path(root)
    before = event_log.read_bytes()
    reads = []
    branch_tip = team.branch_tip

    def observe_branch(workspace, name):
        observed = branch_tip(workspace, name)
        reads.append(observed)
        return observed

    clock = SimpleNamespace(time=lambda: lease.lease.expires_at if len(reads) >= 2 else 101)
    with queue_patch.object(team, "time", clock), queue_patch.object(team, "branch_tip", observe_branch):
        with pytest.raises(team.LeaseRefused, match="claim or renew it instead") as refused:
            team.transfer(root, "alpha", lease.oid, owner="next")
        assert (refused.value.reason, refused.value.current) == ("expired", lease.oid)
        assert reads == [tip, tip]
        assert gitsafe.read_ref(root, ref) == lease.oid
        assert event_log.read_bytes() == before

        moved = team.transfer(root, "alpha", lease.oid, owner="next", now=101)
    assert moved.action == "transferred" and moved.previous == lease.oid
    assert moved.lease.expires_at == lease.lease.expires_at
    assert gitsafe.read_ref(root, ref) == moved.oid


@pytest.mark.parametrize("effect_read,effect,expiry_read,reason", [
    pytest.param(1, "error", 1, "expired", id="first-read-error-at-expiry"),
    pytest.param(2, "error", 1, "expired", id="second-read-error-after-expiry"),
    pytest.param(2, "change", 1, "expired", id="second-read-change-after-expiry"),
    pytest.param(2, "error", 2, "expired", id="second-read-error-at-expiry"),
    pytest.param(2, "change", 2, "expired", id="second-read-change-at-expiry"),
    pytest.param(2, "error", None, "git_failed", id="second-read-error-while-live"),
    pytest.param(2, "change", None, "branch_changed", id="second-read-change-while-live"),
])
def test_transfer_checks_expiry_before_using_branch_evidence(make_store, effect_read, effect, expiry_read, reason):
    from aegis_core import events, gitsafe

    root = make_store
    first = owned_commit(root, "sample.txt", b"first")
    second = owned_commit(root, "sample.txt", b"second")
    branch = "work/paint"
    owned_git(root, "branch", branch, first)
    lease = team.claim(root, "alpha", ["/art/paint.txt"], owner="original", branch=branch, now=100, ttl_s=10)
    ref = team.lane_ref("alpha")
    event_log = events.events_path(root)
    ref_before = owned_git(root, "show-ref", "--verify", ref)
    lease_before = owned_git(root, "cat-file", "blob", ref)
    events_before = event_log.read_bytes()
    branch_tip = team.branch_tip
    reads = []

    def observe_branch(workspace, name):
        reads.append(name)
        if len(reads) == effect_read:
            if effect == "error":
                raise gitsafe.GitError("branch evidence unavailable", code="git_failed")
            owned_git(root, "branch", "-f", branch, second)
        return branch_tip(workspace, name)

    def time_now():
        if expiry_read is not None and len(reads) >= expiry_read:
            return lease.lease.expires_at
        return 101

    with queue_patch.object(team, "time", SimpleNamespace(time=time_now)), (
            queue_patch.object(team, "branch_tip", observe_branch)):
        if reason == "git_failed":
            with pytest.raises(gitsafe.GitError, match=r"\Abranch evidence unavailable\Z") as refused:
                team.transfer(root, "alpha", lease.oid, owner="next")
            assert refused.value.code == reason
        else:
            match = "claim or renew it instead" if reason == "expired" else r"\Abranch_changed\Z"
            with pytest.raises(team.LeaseRefused, match=match) as refused:
                team.transfer(root, "alpha", lease.oid, owner="next")
            assert refused.value.reason == reason
            if reason == "expired":
                assert refused.value.current == lease.oid

    assert reads == [branch] * (expiry_read if expiry_read is not None else effect_read)
    assert owned_git(root, "show-ref", "--verify", ref) == ref_before
    assert owned_git(root, "cat-file", "blob", ref) == lease_before
    assert event_log.read_bytes() == events_before

    retry_now = 102
    if expiry_read is not None:
        retry_now = lease.lease.expires_at + 1
        lease = team.renew(root, "alpha", lease.oid, now=retry_now)
    moved = team.transfer(root, "alpha", lease.oid, owner="next", now=retry_now)
    assert (moved.action, moved.previous, moved.lease.expires_at) == ("transferred", lease.oid, lease.lease.expires_at)
    assert gitsafe.read_ref(root, ref) == moved.oid


@pytest.mark.parametrize("third_value", [False, True], ids=["restore", "stale"])
def test_transfer_verifies_branch_after_ref_write(make_store, third_value):
    from aegis_core import events, gitsafe

    root = make_store
    first = owned_commit(root, "sample.txt", b"first")
    second = owned_commit(root, "sample.txt", b"second")
    branch = "work/paint"
    owned_git(root, "branch", branch, first)
    lease = team.claim(root, "alpha", ["/art/paint.txt"], owner="original", branch=branch, now=100)
    ref = team.lane_ref("alpha")
    event_log = events.events_path(root)
    competing = []
    write = team._write

    def change_after_write(*args, **kwargs):
        result = write(*args, **kwargs)
        owned_git(root, "branch", "-f", branch, second)
        if third_value:
            # Advance the same ref through the ordinary renew path without
            # re-entering the test's transfer-only patch.
            with queue_patch.object(team, "_write", write):
                competing.append(team.renew(root, "alpha", result[2].oid, now=102).oid)
        return result

    with queue_patch.object(team, "_write", change_after_write):
        with pytest.raises(team.LeaseRefused) as refused:
            team.transfer(root, "alpha", lease.oid, owner="next", now=101)
    assert refused.value.reason == ("stale" if third_value else "branch_changed")
    oid = competing[0] if third_value else lease.oid
    assert gitsafe.read_ref(root, ref) == oid
    assert b'"transferred"' not in event_log.read_bytes()
    assert team.transfer(root, "alpha", oid, owner="next", now=103).lease.paths == lease.lease.paths


@pytest.mark.parametrize("spelling,accepted", [
    ("/workspace", True), ("workspace", True), ("./workspace", True),
    ("workspace/..cache", True), ("C:workspace", True), ("C:\\workspace", True),
    ("C:..\\ws", False), ("C:..", False), ("\\..\\ws", False), ("ws/../x", False),
    ("/workspace/../other", False), ("workspace\\..\\other", False),
    ("", False), ("/workspace/\x00", False), (None, False), (1, False), (b"/workspace", False),
    ("x" * 32768, True), ("x" * 32769, False),
    ("/" * 256, True), ("/" * 257, False), ("\\" * 257, False),
    ("/" * 128 + "\\" * 129, False),
], ids=["absolute", "relative", "current", "nonparent-name", "drive-relative", "drive-absolute",
        "drive-parent", "drive-parent-only", "rooted-parent", "relative-parent", "absolute-parent",
        "backslash-parent", "empty", "nul", "none", "integer", "bytes", "max-length", "over-length",
        "max-depth", "over-depth", "backslash-depth", "mixed-depth"])
def test_workspace_spelling_predicate_is_pure_and_cross_platform(spelling, accepted):
    assert queue.valid_workspace_spelling(spelling) is accepted


@pytest.mark.parametrize("spelling", ["C:..\\ws", "C:..", "\\..\\ws", "ws/../x"])
@pytest.mark.parametrize("verb", ["list", "audit", "add"])
def test_invalid_workspace_precedes_platform_and_filesystem_checks(monkeypatch, spelling, verb):
    monkeypatch.setattr(queue, "descriptor_supported", lambda: False)
    arguments = {"item": item(), "caller": "owner"} if verb == "add" else {}
    result = getattr(queue, verb)(spelling, now=100, **arguments)
    assert result["refused"] is True and result["reason"] == "invalid_arguments"
    assert result["exit_code"] == 2 and result["next_action"]
    assert all(spelling not in value for value in result.values() if isinstance(value, str))


def test_claim_cas_expiry_release_done_and_retry(make_store):
    root = make_store
    revision = add(root)
    claimed = claim(root, revision)
    assert not claimed["refused"]
    token = claimed["item"]["revision"]
    assert queue.list(root, now=102)["items"][0]["label"] == "alpha [ONE: Queue work]"
    assert claim(root, revision)["reason"] == "stale_revision"
    assert claim(root, token)["reason"] == "already_claimed"
    assert queue.done(root, "ONE", expect=token, now=111)["reason"] == "lease_expired"
    replacement = claim(root, token, lane="beta", now=111)
    assert not replacement["refused"]
    newer = replacement["item"]["revision"]
    assert queue.release(root, "ONE", expect=token, now=112)["reason"] == "stale_revision"
    released = queue.release(root, "ONE", expect=newer, lane="beta", now=112)
    assert not released["refused"]
    final = claim(root, released["item"]["revision"], now=113)
    completed = queue.done(root, "ONE", expect=final["item"]["revision"], lane="alpha", now=114)
    assert completed["item"]["state"] == "done"
    assert queue.done(root, "ONE", expect=completed["item"]["revision"], now=115)["reason"] == "not_claimed"


def test_concurrent_process_claims_have_one_winner(make_store):
    root = make_store
    revision = add(root)
    results = _spawn_race(race_claim, [(root, revision)] * 2)
    assert sorted(result["refused"] for result in results) == [False, True]
    assert next(result for result in results if result["refused"])["reason"] == "stale_revision"


def test_capabilities_dependencies_and_typed_holds(make_store):
    root = make_store
    revision = add(root, hold_until=[{"kind": "owner"}], after=["MISSING"])
    refused = claim(root, revision)
    assert refused["reason"] == "blocked"
    assert {row["reason"] for row in refused["blockers"]} == {"owner", "after"}
    assert all(row["refused"] and row["next_action"] for row in refused["blockers"])
    assert queue.list(root, capabilities=["docs"], now=101)["items"] == []
    assert queue.claim(root, "ONE", expect=revision, lane="alpha", capabilities=[], now=101)["reason"] == "capability_mismatch"


def test_missing_lane_config_is_coordinator_condition(make_store):
    root = make_store
    revision = add(root)
    (root / ".aegis" / "team.json").unlink()
    result = claim(root, revision)
    assert result["reason"] == "blocked"
    assert result["blockers"][0]["reason"] == "coordinator"
    assert queue.audit(root, now=101)["findings"][0]["code"] == "WAITING_ONLY_COORDINATOR"


def test_milestone_and_lease_free_evaluated_at_claim(make_store):
    root = make_store
    revision = add(root, hold_until=[{"kind": "milestone", "name": "landed"},
                                    {"kind": "lease_free", "paths": ["src/**"]}])
    lease = team.claim(root, "beta", ["src/**"], owner="owner", now=100, ttl_s=10)
    result = claim(root, revision)
    assert {row["reason"] for row in result["blockers"]} == {"milestone", "lease_free", "foreign_lease"}
    state = root / ".aegis" / "state" / "team-queue.json"
    document = json.loads(state.read_text(encoding="utf-8"))
    document["milestones"] = ["landed"]
    state.write_text(json.dumps(document), encoding="utf-8")
    assert claim(root, revision)["reason"] == "lease_overlap_hold"
    assert not claim(root, revision, now=110)["refused"]
    assert lease.lease.expired(110)


@pytest.mark.parametrize("held,wanted,blocked", [
    ("/pyproject.toml", "/pyproject.toml", True),
    ("/pyproject.toml", "/nested/pyproject.toml", False),
    ("pyproject.toml", "/nested/pyproject.toml", True),
    ("/docs/", "/docs/guide.md", True),
    ("/docs/", "/docs2/guide.md", False),
    ("src/*.rs", "src/readme.txt", True),
])
def test_repository_lease_free_uses_lease_path_semantics_and_expiry(make_store, held, wanted, blocked):
    root = make_store
    revision = add(root, paths=["work/**"], hold_until=[{"kind": "lease_free", "paths": [wanted]}])
    team.claim(root, "beta", [held], owner="owner", now=100, ttl_s=10)
    result = claim(root, revision)
    if blocked:
        if (held, wanted) == ("pyproject.toml", "/nested/pyproject.toml"):
            assert (result["status"], result["reason"]) == ("hold", "lease_overlap_hold")
            condition, overlap = result["blockers"]
            assert condition["reason"] == "lease_free"
            assert (overlap["reason"], overlap["lane"], overlap["holder"]) == ("foreign_lease", "beta", "owner")
        else:
            assert result["reason"] == "blocked"
        assert any(row["reason"] == "lease_free" for row in result["blockers"])
    else:
        # The external lane still occupies the default writer slot, even when
        # its anchored scope does not cover this hold's path.
        assert result["reason"] == "capacity_full"
    listed = queue.list(root, now=101)
    assert any(row["reason"] == "lease_free" for row in listed["items"][0]["blockers"]) is blocked
    assert not claim(root, revision, now=110)["refused"]


@pytest.mark.parametrize("held,wanted,blocked", [
    ("/pyproject.toml", "/nested/pyproject.toml", False),
    ("pyproject.toml", "/nested/pyproject.toml", True),
    ("/docs/", "/docs/guide.md", True),
    ("src/*.rs", "src/readme.txt", True),
])
@pytest.mark.parametrize("judgment", ("scope", "lease_free"))
def test_queue_lease_paths_gate_scope_and_holds_with_release_retry(make_store, held, wanted, blocked, judgment):
    root = make_store
    first = add(root, paths=[held])
    second = add(root, "TWO", paths=[wanted] if judgment == "scope" else ["work/**"],
                 hold_until=[] if judgment == "scope" else [{"kind": "lease_free", "paths": [wanted]}])
    active = claim(root, first)
    assert not active["refused"]
    result = claim(root, second, "TWO", lane="beta")
    if blocked:
        expected = "scope_overlap" if judgment == "scope" else "lease_free"
        if (judgment, held, wanted) == ("lease_free", "pyproject.toml", "/nested/pyproject.toml"):
            assert (result["status"], result["reason"]) == ("hold", "lease_overlap_hold")
            condition, overlap = result["blockers"]
            assert condition["reason"] == "lease_free"
            assert (overlap["reason"], overlap["item_id"], overlap["holder"]) == ("scope_overlap", "ONE", "alpha")
        else:
            assert result["reason"] == ("lease_overlap_wait" if judgment == "scope" else "blocked")
        assert any(row["reason"] == expected for row in result["blockers"])
    else:
        assert result["reason"] == "capacity_full"
    assert not queue.release(root, "ONE", expect=active["item"]["revision"], lane="alpha", now=102)["refused"]
    assert not claim(root, second, "TWO", lane="beta", now=103)["refused"]


def race_scoped_claim(arguments):
    root, revision, identifier, lane = arguments
    return claim(root, revision, identifier, lane=lane)


def test_concurrent_overlapping_lease_scopes_have_one_winner(make_store):
    root = make_store
    first = add(root, paths=["/src/one.py"])
    second = add(root, "TWO", paths=["/src/*.txt"])
    results = _spawn_race(race_scoped_claim, [(root, first, "ONE", "alpha"),
                                            (root, second, "TWO", "beta")])
    assert sorted(row["refused"] for row in results) == [False, True]
    winner = next(row["item"] for row in results if not row["refused"])
    loser = next(row for row in results if row["refused"])
    assert (loser["status"], loser["reason"]) == ("wait", "lease_overlap_wait")
    assert loser["wait_until"] == winner["expires_at"]
    blocker, = loser["blockers"]
    assert blocker["reason"] == "scope_overlap"
    assert blocker["item_id"] == winner["id"]
    assert blocker["lane"] == blocker["holder"] == winner["lane"]
    assert blocker["expires_at"] == winner["expires_at"]
    identifier, revision, lane = ("TWO", second, "beta") if winner["id"] == "ONE" else ("ONE", first, "alpha")
    before = storage.state_dir(root).joinpath("team-queue.json").read_bytes()
    assert claim(root, revision, identifier, lane=lane) == loser
    assert storage.state_dir(root).joinpath("team-queue.json").read_bytes() == before
    assert not queue.release(root, winner["id"], expect=winner["revision"], lane=winner["lane"], now=102)["refused"]
    assert loser["blockers"][0]["holder"] == winner["lane"]
    assert not claim(root, revision, identifier, lane=lane, now=103)["refused"]


def test_typed_claim_uses_earliest_expiry_and_retains_snapshot_on_release(make_store):
    from aegis_core import events, gitsafe

    root = make_store
    (root / ".aegis/rules").mkdir()
    revision = add(root, "RENDER", paths=["art/**"])
    long = team.claim(root, "paint", ["/art/sky.png"], owner="Sky keeper", now=100, ttl_s=30)
    short = team.claim(root, "shade", ["/art/pond.png"], owner="Pond keeper", now=100, ttl_s=10)
    queue_file = storage.state_dir(root) / "team-queue.json"
    event_file = events.events_path(root)
    before = queue_file.read_bytes()
    event_before = event_file.read_bytes() if event_file.exists() else None

    waiting = claim(root, revision, "RENDER")
    assert (waiting["status"], waiting["reason"], waiting["exit_code"]) == ("wait", "lease_overlap_wait", 1)
    assert waiting["wait_until"] == 110
    assert waiting["next_action"] == "Retry the claim with the current revision after the covering leases clear."
    assert [(block["lane"], block["holder"], block["expires_at"]) for block in waiting["blockers"]] == [
        ("paint", "Sky keeper", 130), ("shade", "Pond keeper", 110),
    ]
    assert claim(root, "0" * 64, "RENDER")["reason"] == "stale_revision"
    assert queue_file.read_bytes() == before
    assert (event_file.read_bytes() if event_file.exists() else None) == event_before

    missing = json.loads(gitsafe.read_object(root, short.oid, team.MAX_LEASE_BYTES))
    del missing["ttl_s"]
    broken = gitsafe.write_blob(root, json.dumps(missing).encode("utf-8"))
    gitsafe.update_ref(root, team.lane_ref("shade"), broken, short.oid)
    mixed = claim(root, revision, "RENDER")
    assert (mixed["status"], mixed["reason"]) == ("hold", "lease_overlap_hold")
    assert "wait_until" not in mixed
    by_lane = {block["lane"]: block for block in mixed["blockers"]}
    assert by_lane["paint"] == waiting["blockers"][0]
    assert by_lane["shade"]["readable"] is False
    assert "holder" not in by_lane["shade"] and "expires_at" not in by_lane["shade"]
    assert queue_file.read_bytes() == before

    team.release(root, "shade", broken, caller="owner")
    team.release(root, "paint", long.oid, caller="owner")
    assert waiting["wait_until"] == 110 and waiting["blockers"][1]["holder"] == "Pond keeper"
    response = claim(root, revision, "RENDER", now=102)
    assert response["exit_code"] == 0 and not response["refused"], response
    assert response["item"]["branch"] == "lane/alpha" and response["item"]["expires_at"] == 112


def test_wait_does_not_emit_a_retry_with_a_redacted_branch(make_store):
    root = make_store
    revision = add(root)
    team.claim(root, "beta", ["src/**"], owner="owner", now=100, ttl_s=10)
    private_branch = "lane/token=" + "private-value"
    result = claim(root, revision, branch=private_branch)
    assert (result["status"], result["reason"]) == ("wait", "lease_overlap_wait")
    assert result["next_action"] == "Retry the claim with the current revision after the covering leases clear."
    assert "private-value" not in json.dumps(result)


def test_audit_identifies_satisfied_conditions_and_judgment_hold(make_store):
    root = make_store
    add(root, hold="Await decision", hold_until=[{"kind": "lease_free", "paths": ["src/**"]}])
    result = queue.audit(root, now=101)
    assert [row["code"] for row in result["findings"]] == ["CONDITIONS_MET_STILL_HELD"]
    assert result["findings"][0]["next_action"]


def test_writer_capacity_comes_from_layered_profile_and_release_frees_slot(make_store):
    root = make_store
    first = add(root)
    second = add(root, "TWO", paths=["docs/**"])
    claimed = claim(root, first)
    assert claim(root, second, "TWO", lane="beta")["reason"] == "capacity_full"
    queue.release(root, "ONE", expect=claimed["item"]["revision"], lane="alpha", now=102)
    assert not claim(root, second, "TWO", lane="beta", now=103)["refused"]


@pytest.mark.parametrize("value", [None, {}, item(id="../escape"), item(title="one\ntwo"),
                                  item(paths=["../outside"]), item(paths=["/../outside"]),
                                  item(paths=["C:/outside"]), item(paths=["src\\outside"]),
                                  item(capabilities=["core"] * 129),
                                  item(hold_until=[{"kind": "unknown"}]), item(unknown=True)])
def test_malformed_items_refuse_without_echo_or_write(make_store, value):
    result = queue.add(make_store, value, now=100)
    assert result["refused"] and result["reason"] == "invalid_item" and result["next_action"]
    assert not (make_store / ".aegis" / "state").exists()


def test_unsupported_platform_has_stable_refusal(tmp_path, monkeypatch):
    monkeypatch.setattr(queue, "descriptor_supported", lambda: False)
    for verb, kwargs in [("list", {}), ("audit", {}), ("compact", {}), ("add", {"item": item()})]:
        result = getattr(queue, verb)(tmp_path, **kwargs)
        assert result["reason"] == "unsupported_platform" and result["refused"]


def test_reference_audit_unsupported_platform_keeps_queue_bytes(tmp_path, monkeypatch):
    path = tmp_path / ".aegis" / "state" / "team-queue.json"
    path.parent.mkdir(parents=True)
    original = b'{"version":1,"items":{},"milestones":[]}'
    path.write_bytes(original)
    monkeypatch.setattr(queue, "descriptor_supported", lambda: False)
    for view in ("full", "findings"):
        result = queue.audit(tmp_path, view=view)
        assert (result["reason"], result["exit_code"]) == ("unsupported_platform", 1)
    assert path.read_bytes() == original


def test_symlinked_state_is_refused_without_touching_target(make_store, tmp_path):
    target = tmp_path / "outside"
    target.mkdir()
    symlink_or_skip(target, make_store / ".aegis" / "state", target_is_directory=True)
    assert queue.add(make_store, item(), now=100)["reason"] == "queue_io_unavailable"
    assert list(target.iterdir()) == []


def test_size_limit_before_json_parse_and_lock_timeout(make_store, monkeypatch):
    root = make_store
    add(root)
    state = root / ".aegis" / "state" / "team-queue.json"
    state.write_bytes(b" " * (queue.MAX_BYTES + 1))
    assert queue.list(root, now=101)["reason"] == "queue_size_limit"
    assert queue.parse_item("[" * 10000)["reason"] == "invalid_item"
    def timeout(*args, **kwargs):
        raise storage.LockTimeoutError("untrusted detail")
    monkeypatch.setattr(queue, "locked", timeout)
    result = queue.add(root, item("TWO"), now=101)
    assert result["reason"] == "queue_lock_timeout"
    assert "untrusted detail" not in json.dumps(result)


def test_read_keeps_its_opened_file_during_an_ancestor_swap(make_store, tmp_path, monkeypatch):
    root = make_store
    add(root)
    outside = tmp_path / "outside"
    outside.mkdir()
    original = root / ".aegis"
    moved = root / "original-aegis"

    def opened(path, *args, **kwargs):
        fd = os.open(path, *args, **kwargs)
        if path == "team.json":
            original.rename(moved)
            symlink_or_skip(outside, original, target_is_directory=True)
        return fd

    monkeypatch.setattr(storage_confined, "os", SimpleNamespace(**{**vars(os), "open": opened}))
    result = queue.list(root, now=101)
    assert not result["refused"], result
    assert list(outside.iterdir()) == []
    assert result["items"][0]["id"] == "ONE"


@pytest.mark.parametrize("failure", ["open", "fstat", "read", "write", "fsync", "replace"])
def test_descriptor_failures_close_handles_and_refuse_without_echo(make_store, monkeypatch, failure):
    root = make_store
    add(root)
    state = root / ".aegis" / "state" / "team-queue.json"
    before = state.read_bytes()
    live = set()

    def opened(*args, **kwargs):
        fd = os.open(*args, **kwargs)
        live.add(fd)
        return fd

    def closed(fd):
        os.close(fd)
        live.remove(fd)

    def failed(*args, **kwargs):
        raise OSError("token=private-value\nuntrusted")

    proxy = SimpleNamespace(**{**vars(os),
        "open": failed if failure == "open" else opened, "close": closed,
        "fstat": failed if failure == "fstat" else os.fstat,
        "read": failed if failure == "read" else os.read,
        "write": failed if failure == "write" else os.write,
        "fsync": failed if failure == "fsync" else os.fsync,
        "replace": failed if failure == "replace" else os.replace})
    def publication(*args, **kwargs):
        # Scope the OS fault to the actual publisher. The workspace lock also
        # uses atomicio's opener but closes through storage's OS reference.
        monkeypatch.setattr(atomicio, "os", proxy)
        try:
            return atomicio.atomic_write_bytes(*args, **kwargs)
        finally:
            monkeypatch.setattr(atomicio, "os", os)

    if failure in ("write", "fsync", "replace"):
        monkeypatch.setattr(queue, "atomic_write_bytes", publication)
    else:
        monkeypatch.setattr(storage_confined, "os", proxy)
    result = queue.add(root, item("TWO"), now=101)
    assert result["reason"] == "queue_io_unavailable" and result["refused"]
    assert "private-value" not in json.dumps(result)
    assert not live
    assert state.read_bytes() == before
    if failure in ("write", "fsync", "replace"):
        monkeypatch.setattr(queue, "atomic_write_bytes", atomicio.atomic_write_bytes)
    else:
        monkeypatch.setattr(storage_confined, "os", os)
    assert not queue.add(root, item("TWO"), now=102)["refused"]


def test_large_utf8_and_serialized_items_are_refused_without_changing_state(make_store):
    root = make_store
    add(root)
    state = root / ".aegis" / "state" / "team-queue.json"
    before = state.read_bytes()
    assert queue.parse_item('"' + "😀" * (queue.MAX_BYTES // 4) + '"')["reason"] == "invalid_item"
    oversized = item("TWO", invariants=["😀" * queue.MAX_TEXT] * queue.MAX_FIELDS)
    assert queue.add(root, oversized, now=101)["reason"] == "queue_size_limit"
    assert state.read_bytes() == before


@pytest.mark.parametrize("raw", [b"{}", b'{"version":1,"version":1}', b"[", b"NaN"])
def test_corrupt_queue_state_has_a_fixed_refusal(make_store, raw):
    root = make_store
    add(root)
    (root / ".aegis" / "state" / "team-queue.json").write_bytes(raw)
    result = queue.list(root, now=101)
    assert result["reason"] == "invalid_queue_state" and result["exit_code"] == 1

@pytest.mark.parametrize("text", ["é" * 4096, "😀" * 2048, "😀" * 4096], ids=["bmp", "astral-half", "astral-full"])
@pytest.mark.parametrize("field", ["hold", "scope_rulings", "invariants"])
def test_accepted_constraint_roundtrips_without_loss(make_store, text, field):
    fields = {field: text if field == "hold" else [text]}
    result = queue.add(make_store, item(**fields), now=100)
    assert not result["refused"], result
    assert result["item"][field] == fields[field]
    listed = queue.list(make_store, now=101)
    assert not listed["refused"], listed
    assert listed["items"][0][field] == fields[field]


def test_aggregate_parser_limit_refuses_before_publication_and_retry(make_store):
    paths = ["scope/%03d" % index for index in range(128)]
    conditions = [{"kind": "lease_free", "paths": paths} for _ in range(128)]
    for index in range(4):
        before = queue.list(make_store, now=100)
        result = queue.add(make_store, item("HEAVY%d" % index, hold_until=conditions), now=100)
        listed = queue.list(make_store, now=101)
        assert not listed["refused"], (result, listed)
        if result["refused"]:
            assert result["reason"] == "queue_size_limit"
            assert listed["items"] == before["items"]
            assert not queue.add(make_store, item("SMALL"), now=102)["refused"]
            break
    else:
        pytest.fail("aggregate parser limit was not exercised")


def test_queue_transitions_have_correlated_events_and_lane_checks(make_store):
    from aegis_core import events
    root = make_store
    added = queue.add(root, item(), now=100, caller="router")
    assert not added["refused"]
    claimed = queue.claim(root, "ONE", expect=added["item"]["revision"], lane="alpha",
                          capabilities=["core"], now=101, caller="worker")
    assert not claimed["refused"]
    token = claimed["item"]["revision"]
    assert queue.done(root, "ONE", expect=token, now=102)["reason"] == "lane_required"
    assert queue.done(root, "ONE", expect=token, lane="beta", now=102)["reason"] == "lane_mismatch"
    released = queue.release(root, "ONE", expect=token, lane="alpha", now=102, caller="worker")
    assert not released["refused"]
    claimed_again = queue.claim(root, "ONE", expect=released["item"]["revision"], lane="alpha",
                                capabilities=["core"], now=103, caller="worker")
    completed = queue.done(root, "ONE", expect=claimed_again["item"]["revision"], lane="alpha",
                           now=104, caller="worker")
    assert not completed["refused"]
    rows = [row["detail"] for row in events.read(root).rows if row["detail"].get("queue") is True]
    assert [row["action"] for row in rows] == ["add", "claim", "release", "claim", "done"]
    assert rows[0]["caller"] == "router"
    assert rows[1]["label"] == "alpha [ONE: Queue work]"
    assert rows[1]["from_revision"] == added["item"]["revision"]
    assert rows[1]["to_revision"] == claimed["item"]["revision"]
    assert rows[2]["from_holder"] == "alpha" and rows[2]["to_holder"] is None
    assert rows[2]["from_expires_at"] == claimed["item"]["expires_at"]
    assert rows[-1]["to_revision"] == completed["item"]["revision"]


@pytest.mark.parametrize("identifier", ["BL-AUTH", "BL-TOKEN", "BL-SECRET", "BL-CREDENTIAL"])
def test_queue_labels_preserve_separately_validated_components(make_store, identifier):
    from aegis_core import events
    (make_store / ".aegis" / "team.json").write_text(
        json.dumps({"v": 1, "lanes": {"docs": ["src/**"]}}), encoding="utf-8")
    added = queue.add(make_store, item(identifier, title="Update guide"), now=100)
    assert not added["refused"]
    unclaimed_label = identifier + ": Update guide"
    claimed_label = "docs [" + unclaimed_label + "]"
    assert added["item"]["label"] == unclaimed_label
    claimed = claim(make_store, added["item"]["revision"], identifier, lane="docs")
    assert not claimed["refused"] and claimed["item"]["label"] == claimed_label
    assert queue.list(make_store, now=102)["items"][0]["label"] == claimed_label
    assert queue.audit(make_store, now=102)["items"][0]["label"] == claimed_label
    released = queue.release(make_store, identifier, expect=claimed["item"]["revision"], lane="docs", now=102)
    assert not released["refused"] and released["item"]["label"] == unclaimed_label
    reclaimed = claim(make_store, released["item"]["revision"], identifier, lane="docs", now=103)
    completed = queue.done(make_store, identifier, expect=reclaimed["item"]["revision"], lane="docs", now=104)
    assert not completed["refused"] and completed["item"]["label"] == claimed_label
    receipts = [row["detail"] for row in events.read(make_store).rows if row["detail"].get("queue") is True]
    assert [row["label"] for row in receipts] == [unclaimed_label] + [claimed_label] * 4


@pytest.mark.parametrize("field", ["id", "milestone", "lane"])
def test_secret_identifiers_refuse_before_acceptance(make_store, field):
    secret = "sk-" + "a" * 24
    if field == "id":
        result = queue.add(make_store, item(secret), now=100)
        assert result["reason"] == "invalid_item"
    elif field == "milestone":
        result = queue.add(make_store, item(hold_until=[{"kind": "milestone", "name": secret}]), now=100)
        assert result["reason"] == "invalid_item"
    else:
        revision = add(make_store)
        result = claim(make_store, revision, lane=secret)
        assert result["reason"] == "invalid_arguments"
    assert secret not in json.dumps(result)
    assert not queue.list(make_store, now=101)["refused"]

@pytest.mark.parametrize("size", [513, 4096])
def test_constraints_remain_complete_through_all_views_and_transitions(make_store, size):
    text = "x" * size
    value = item(hold=text, scope_rulings=[text], invariants=[text])
    added = queue.add(make_store, value, now=100)
    assert not added["refused"]
    for row in [added["item"], queue.list(make_store, now=101)["items"][0],
                queue.audit(make_store, now=101)["items"][0]]:
        assert row["hold"] == text and row["scope_rulings"] == [text] and row["invariants"] == [text]
    # Judgment holds deliberately refuse claims; the same validated constraints
    # without a hold must survive every claimed/released/completed response.
    revision = add(make_store, "TWO", paths=["docs/**"], scope_rulings=[text], invariants=[text])
    claimed = claim(make_store, revision, identifier="TWO")
    released = queue.release(make_store, "TWO", expect=claimed["item"]["revision"], lane="alpha", now=102)
    claimed = claim(make_store, released["item"]["revision"], identifier="TWO", now=103)
    completed = queue.done(make_store, "TWO", expect=claimed["item"]["revision"], lane="alpha", now=104)
    for result in [released, claimed, completed]:
        assert not result["refused"], result
        assert result["item"]["scope_rulings"] == [text] and result["item"]["invariants"] == [text]


@pytest.mark.parametrize("policy", [b"\xef\xbb\xbf{\"v\":1,\"lanes\":{\"alpha\":[\"src/**\"]}}",
    json.dumps({"v": 1, "lanes": {"lane%d" % i: ["src/**"] for i in range(300)}}).encode()], ids=["bom", "many-lanes"])
def test_team_policy_uses_its_own_parser(make_store, policy):
    (make_store / ".aegis" / "team.json").write_bytes(policy)
    revision = add(make_store)
    listed = queue.list(make_store, now=101)
    assert not listed["refused"], listed
    lane = "alpha" if policy.startswith(b"\xef") else "lane0"
    assert not claim(make_store, revision, lane=lane)["refused"]


@pytest.mark.parametrize("policy", [b"{", b"{}", b'{"v":1}', b'{"v":1,"lanes":{}}',
    b"x" * (team.MAX_CONFIG_BYTES + 1),
    json.dumps({"v": 1, "lanes": {"sk-" + "a" * 24: ["src/**"]}}).encode()],
    ids=["syntax", "missing-version", "missing-lanes", "empty-lanes", "oversized", "secret-lane"])
def test_bad_policy_is_only_a_coordinator_claim_blocker(make_store, policy):
    (make_store / ".aegis" / "team.json").write_bytes(policy)
    revision = add(make_store)
    listed = queue.list(make_store, now=101)
    assert not listed["refused"], listed
    audited = queue.audit(make_store, now=101)
    assert not audited["refused"]
    assert [finding["code"] for finding in audited["findings"]] == ["WAITING_ONLY_COORDINATOR"]
    result = claim(make_store, revision)
    assert result["reason"] == "blocked"
    assert result["blockers"][0]["reason"] == "coordinator"
    assert "team.json" in result["blockers"][0]["next_action"]
    assert "queue state" not in json.dumps(result)
    (make_store / ".aegis" / "team.json").write_text(
        json.dumps({"v": 1, "lanes": {"alpha": ["src/**"]}}), encoding="utf-8")
    assert not claim(make_store, revision)["refused"]


def test_done_rows_do_not_count_toward_live_cap(make_store):
    add(make_store)
    path = make_store / ".aegis" / "state" / "team-queue.json"
    seed = json.loads(path.read_text())
    row = seed["items"].pop("ONE")
    # Owner-managed seed document at the documented persistence boundary.
    for index in range(256):
        identifier = "ITEM%d" % index
        seed["items"][identifier] = {**row, "item": {**row["item"], "id": identifier}}
    path.write_text(json.dumps(seed), encoding="utf-8")
    result = queue.add(make_store, item("OVER"), now=100)
    assert result["reason"] == "queue_live_limit"
    claimed = claim(make_store, row["revision"], identifier="ITEM0")
    assert not claimed["refused"]
    assert not queue.done(make_store, "ITEM0", expect=claimed["item"]["revision"], lane="alpha", now=102)["refused"]
    assert not queue.add(make_store, item("OVER"), now=103)["refused"]
    assert len(queue.list(make_store, now=104)["items"]) == 256
    assert len(queue.list(make_store, include_done=True, now=104)["items"]) == 257


def test_audit_requires_judgment_hold_and_live_claim_does_not_block_itself(make_store):
    revision = add(make_store, hold_until=[{"kind": "lease_free", "paths": ["src/**"]}])
    assert queue.audit(make_store, now=101)["findings"] == []
    claimed = claim(make_store, revision)
    assert not claimed["refused"]
    listed = queue.list(make_store, now=102)
    assert listed["items"][0]["conditions_met"] is True


@pytest.mark.parametrize("existing_lease", [False, True], ids=["empty-metrics", "lease-metrics"])
def test_queue_receipts_do_not_change_lease_metrics(make_store, existing_lease):
    if existing_lease:
        team.claim(make_store, "alpha", ["src/**"], owner="owner", now=100)
        with pytest.raises(team.LeaseRefused, match="overlap"):
            team.claim(make_store, "beta", ["src/**"], owner="owner", now=100)
    before = team.event_counts(make_store)
    revision = add(make_store)
    claimed = claim(make_store, revision)
    assert not claimed["refused"]
    released = queue.release(make_store, "ONE", expect=claimed["item"]["revision"], lane="alpha", now=102)
    assert not released["refused"]
    reclaimed = claim(make_store, released["item"]["revision"], now=103)
    assert not reclaimed["refused"]
    completed = queue.done(make_store, "ONE", expect=reclaimed["item"]["revision"], lane="alpha", now=104)
    assert not completed["refused"]
    assert team.event_counts(make_store) == before


def test_live_claim_ignores_only_its_holders_repository_lease(make_store):
    root = make_store
    revision = add(root, hold_until=[{"kind": "lease_free", "paths": ["src/**"]}])
    claimed = claim(root, revision)
    assert not claimed["refused"]
    own = team.claim(root, "alpha", ["src/**"], owner="owner", now=102)
    listed = queue.list(root, now=103)["items"][0]
    assert listed["conditions_met"] is True and listed["blockers"] == []
    assert queue.audit(root, now=103)["items"][0]["conditions_met"] is True
    team.release(root, "alpha", own.oid, caller="owner")
    other = team.claim(root, "beta", ["src/**"], owner="owner", now=104)
    listed = queue.list(root, now=105)["items"][0]
    assert listed["conditions_met"] is False
    assert [block["reason"] for block in listed["blockers"]] == ["lease_free"]
    assert listed["blockers"][0]["next_action"] == "Wait for the covering live leases to expire or be released."
    team.release(root, "beta", other.oid, caller="owner")
    assert queue.list(root, now=106)["items"][0]["conditions_met"] is True
    team.claim(root, "alpha", ["src/**"], owner="owner", now=107)
    expired = queue.list(root, now=111)["items"][0]
    assert expired["lease_expired"] is True and expired["conditions_met"] is False


def test_same_lane_is_busy_and_none_capabilities_refuses(make_store):
    revision = add(make_store)
    other = add(make_store, "TWO", paths=["docs/**"])
    assert queue.claim(make_store, "ONE", expect=revision, lane="alpha",
                       capabilities=None, now=101)["reason"] == "invalid_arguments"
    assert not claim(make_store, revision)["refused"]
    assert claim(make_store, other, identifier="TWO")["reason"] == "lane_busy"


def test_mutation_without_lease_observation_and_event_failure_retry(make_store, monkeypatch):
    from aegis_core import events
    revision = add(make_store)
    claimed = claim(make_store, revision)
    def broken(*args, **kwargs):
        raise gitsafe.GitError("untrusted")
    from aegis_core import gitsafe
    monkeypatch.setattr(queue, "team", SimpleNamespace(**{**vars(team), "read_leases": broken}))
    monkeypatch.setattr(queue, "events", SimpleNamespace(try_append=lambda *a, **k: OSError("token=private-value")))
    added = queue.add(make_store, item("TWO", hold_until=[{"kind": "lease_free", "paths": ["docs/**"]}]), now=102)
    assert not added["refused"] and added["warnings"][0]["reason"] == "event_not_recorded"
    released = queue.release(make_store, "ONE", expect=claimed["item"]["revision"], lane="alpha", now=102)
    assert not released["refused"] and "private-value" not in json.dumps(released)
    assert queue.release(make_store, "ONE", expect=claimed["item"]["revision"], lane="alpha", now=102)["reason"] == "stale_revision"
    monkeypatch.setattr(queue, "team", team)
    monkeypatch.setattr(queue, "events", events)
    assert not queue.list(make_store, now=103)["refused"]

def race_finish(arguments):
    root, verb, revision = arguments
    return getattr(queue, verb)(root, "ONE", expect=revision, lane="alpha", now=102)


@pytest.mark.parametrize("verb", ["release", "done"])
def test_concurrent_finishes_emit_one_transition(make_store, verb):
    from aegis_core import events
    revision = add(make_store)
    claimed = claim(make_store, revision)
    results = _spawn_race(race_finish, [(make_store, verb, claimed["item"]["revision"])] * 2)
    assert sorted(result["refused"] for result in results) == [False, True]
    assert next(result for result in results if result["refused"])["reason"] == "stale_revision"
    receipts = [row["detail"] for row in events.read(make_store).rows
                if row["detail"].get("queue") and row["detail"]["action"] == verb]
    assert len(receipts) == 1
    assert receipts[0]["from_revision"] == claimed["item"]["revision"]
    assert receipts[0]["to_revision"] == next(result for result in results if not result["refused"])["item"]["revision"]
    assert receipts[0]["to_holder"] is None and receipts[0]["expires_at"] is None

def test_existing_repository_lanes_over_capacity_refuse_until_release(make_store):
    root = make_store
    alpha = team.claim(root, "alpha", ["/src/"], owner="owner", now=100)
    beta = team.claim(root, "beta", ["/docs/"], owner="owner", now=100)
    revision = add(root)
    result = claim(root, revision)
    assert result["reason"] == "capacity_full"
    team.release(root, "beta", beta.oid, caller="owner")
    assert not claim(root, revision, now=102)["refused"]
    assert alpha.oid


def test_added_dependencies_and_unobserved_lease_conditions_are_visible(make_store):
    result = queue.add(make_store, item(after=["MISSING"]), now=100)
    assert not result["refused"]
    assert result["item"]["conditions_met"] is False
    assert result["item"]["blockers"][0]["reason"] == "after"
    assert result["item"]["blockers"][0]["next_action"]
    prerequisite = add(make_store, "MISSING", paths=["docs/**"])
    claimed = claim(make_store, prerequisite, identifier="MISSING")
    completed = queue.done(make_store, "MISSING", expect=claimed["item"]["revision"], lane="alpha", now=102)
    assert not completed["refused"]
    assert not claim(make_store, result["item"]["revision"], now=103)["refused"]
    held = queue.add(make_store, item("HELD", paths=["misc/**"],
        hold_until=[{"kind": "lease_free", "paths": ["misc/**"]}]), now=104)
    assert held["item"]["conditions_met"] is False
    assert held["item"]["blockers"][0]["reason"] == "lease_free"
    assert "list" in held["item"]["blockers"][0]["next_action"]


def test_concurrent_disjoint_claims_enforce_writer_capacity(make_store):
    first = add(make_store, paths=["/src/one.py"])
    second = add(make_store, "TWO", paths=["/docs/one.md"])
    results = _spawn_race(race_scoped_claim, [(make_store, first, "ONE", "alpha"),
                                            (make_store, second, "TWO", "beta")])
    assert sorted(result["refused"] for result in results) == [False, True]
    assert next(result for result in results if result["refused"])["reason"] == "capacity_full"


@pytest.mark.parametrize("spelling", [r"\\?\C:..\ws", r"1:..\ws", r"\\srv\..\ws",
                                     r"\\..\ws\x", r"\\.\..\ws"])
@pytest.mark.parametrize("verb", ["list", "audit", "add", "compact", "claim", "release", "done"])
def test_prefix_parent_components_refuse_before_io(monkeypatch, spelling, verb):
    monkeypatch.setattr(queue, "descriptor_supported", lambda: False)
    assert queue.valid_workspace_spelling(spelling) is False
    kwargs = {"item": item()} if verb == "add" else {}
    if verb in ("claim", "release", "done"):
        kwargs.update(identifier="ONE", expect="0" * 64, lane="alpha")
    result = getattr(queue, verb)(spelling, **kwargs)
    assert result["reason"] == "invalid_arguments" and result["exit_code"] == 2
    assert all(spelling not in value for value in result.values() if isinstance(value, str))


@pytest.mark.parametrize("text", ["Auth: update login flow", "Fix token: refresh handling", "token=private-value"])
@pytest.mark.parametrize("field", ["title", "hold", "scope_rulings", "invariants"])
def test_credential_text_has_rephrase_guidance_and_no_echo(make_store, text, field):
    value = item(**{field: [text] if field in ("scope_rulings", "invariants") else text})
    parsed = queue.parse_item(json.dumps(value))
    result = queue.add(make_store, value, now=100)
    for response in (parsed, result):
        assert response["reason"] == "credential_like_text"
        assert "rephrase" in response["next_action"].lower()
        assert all(text not in value for value in response.values() if isinstance(value, str))
    assert result["exit_code"] == 2
    assert not (make_store / ".aegis" / "state" / "team-queue.json").exists()
    assert not queue.add(make_store, item(title="Update login flow"), now=101)["refused"]


@pytest.mark.parametrize("mode", ["foreign", "own", "expired", "disjoint", "unreadable"])
def test_claim_preflight_rechecks_repository_leases_after_list(make_store, mode):
    revision = add(make_store)
    assert queue.list(make_store, now=100)["items"][0]["conditions_met"]
    lane = "alpha" if mode == "own" else "beta"
    lease = team.claim(make_store, lane, ["docs/**" if mode == "disjoint" else "src/**"],
                       owner="owner", now=90 if mode == "expired" else 100, ttl_s=10)
    if mode == "unreadable":
        from aegis_core import gitsafe
        blob = gitsafe.write_blob(make_store, b"{}")
        gitsafe.update_ref(make_store, team.lane_ref(lane), blob, lease.oid)
    result = claim(make_store, revision)
    if mode in ("foreign", "unreadable"):
        expected = "lease_overlap_wait" if mode == "foreign" else "lease_overlap_hold"
        assert result["reason"] == expected
        assert result["blockers"][0]["reason"] == "foreign_lease"
        assert queue.list(make_store, now=102)["items"][0]["revision"] == revision
        current = team.read_leases(make_store)
        oid = current.unreadable[0].oid if mode == "unreadable" else lease.oid
        team.release(make_store, lane, oid, caller="owner")
        assert not claim(make_store, revision, now=103)["refused"]
    elif mode == "disjoint":
        assert result["reason"] == "capacity_full"
    else:
        assert not result["refused"], result


@pytest.mark.parametrize("path,allowed", [("src/a.py", True), ("docs/a.md", False)])
def test_brief_paths_must_be_admitted_at_add(make_store, path, allowed):
    value = item(brief_paths=[path])
    parsed = queue.parse_item(json.dumps(value))
    result = queue.add(make_store, value, now=100)
    if allowed:
        assert not result["refused"]
        assert not claim(make_store, result["item"]["revision"])["refused"]
    else:
        for response in (parsed, result):
            assert response["reason"] == "brief_outside_scope"
            assert response["next_action"]
        assert result["exit_code"] == 2
        assert not (make_store / ".aegis" / "state" / "team-queue.json").exists()
        assert not queue.add(make_store, item(brief_paths=["src/a.py"]), now=101)["refused"]


@pytest.mark.parametrize("paths", [["../escape"], ["src/*.py"], ["src/one\ntwo.py"], ["x"] * 129, "src/a.py"])
def test_malformed_brief_paths_refuse_before_storage(make_store, paths):
    result = queue.add(make_store, item(brief_paths=paths), now=100)
    assert result["reason"] == "invalid_item" and result["exit_code"] == 2
    assert not (make_store / ".aegis" / "state" / "team-queue.json").exists()


@pytest.mark.parametrize("mode,code", [("missing", "LANE-NO-LEASE"), ("expired", "LANE-NO-LEASE"),
                                      ("mismatch", "LEASE-BRANCH-MISMATCH"), ("matching", None)])
def test_audit_claim_lease_branch_and_retry(make_store, mode, code):
    revision = add(make_store)
    claimed = claim(make_store, revision)
    assert not claimed["refused"], claimed
    branch = "refs/heads/lane/alpha"
    if mode != "missing":
        team.claim(make_store, "alpha", ["src/**"], owner="owner",
                   branch="other" if mode == "mismatch" else branch,
                   now=90 if mode == "expired" else 100, ttl_s=10)
    audited = queue.audit(make_store, now=102)
    assert not audited["refused"], audited
    assert [row["code"] for row in audited["findings"]] == ([] if code is None else [code])
    assert all(row["refused"] and row["reason"] and row["next_action"] for row in audited["findings"])
    assert not queue.release(make_store, "ONE", expect=claimed["item"]["revision"], lane="alpha", now=103)["refused"]
    assert queue.audit(make_store, now=104)["findings"] == []


def finish_one(root, identifier="ONE"):
    revision = add(root, identifier)
    claimed = claim(root, revision, identifier)
    assert not claimed["refused"], claimed
    completed = queue.done(root, identifier, expect=claimed["item"]["revision"], lane="alpha", now=102)
    assert not completed["refused"], completed


def test_audit_reference_findings_survive_compaction(make_store):
    root = make_store
    finish_one(root, "RETIRED")
    finish_one(root, "REQUIRED")
    add(root, "SENDER", after=["REQUIRED", "UNFILED"], scope_rulings=[
        "follow_up_item:RETIRED", "follow_up_item:FUTURE", "follow_up_item:-",
        "absorbs:ABSENT", "absorbs:bad id", "Ordinary scope prose",
    ])
    path = root / ".aegis" / "state" / "team-queue.json"

    def audited():
        before = path.read_bytes()
        full = queue.audit(root, now=103)
        findings = queue.audit(root, view="findings", now=103)
        assert full["exit_code"] == findings["exit_code"] == 0
        assert "items" in full and "items" not in findings
        assert full["findings"] == findings["findings"]
        assert findings["counts"]["findings"] == len(full["findings"])
        assert queue.audit(root, view="findings", now=103) == findings
        assert path.read_bytes() == before
        return Counter(row["reason"] for row in full["findings"] if row["item_id"] == "SENDER")

    expected = Counter(dangling_after=1, destination_not_open=1, dangling_follow_up=1,
                       dangling_absorption=1, malformed_reference=1)
    assert audited() == expected
    add(root, "FUTURE")
    del expected["dangling_follow_up"]
    assert audited() == expected
    compacted = queue.compact(root, now=104)
    assert compacted["removed_ids"] == ["RETIRED"]
    assert audited() == expected


def test_audit_classifies_structured_and_legacy_references(make_store):
    root = make_store
    finish_one(root, "DONE")
    assert queue.compact(root, now=103)["removed_ids"] == ["DONE"]
    add(root, "OPEN")
    add(root, "STATION", after=["DONE", "OPEN"], scope_rulings=[
        {"follow_up_item": "OPEN"}, {"follow_up_item": "DONE"}, {"follow_up_item": "-"},
        {"follow_up_item": -1}, {"follow_up_item": "OPEN", "unexpected": "value"},
        "follow_up_item:../private-path", "Legacy prose",
    ], product_absorption=["OPEN", "NOT-FILED", {"target": "OPEN", "revision": "bad revision"}])
    add(root, "EMPTY", product_absorption=[])
    path = root / ".aegis" / "state" / "team-queue.json"
    before = path.read_bytes()
    full = queue.audit(root, now=104)
    only = queue.audit(root, now=104, view="findings")
    assert full["exit_code"] == only["exit_code"] == 0
    assert queue.audit(root, now=104) == full
    assert full["reference_schema"] == 1
    assert full["findings"] == only["findings"] and "references" not in only
    assert [(ref["encoding"], ref["target_state"]) for ref in full["references"]] == [
        ("legacy", "compacted"), ("legacy", "open"), ("v1", "open"), ("v1", "compacted"),
        ("v1", "sentinel"), ("v1", "malformed"), ("v1", "unsupported"), ("legacy", "malformed"),
        ("v1", "open"), ("v1", "missing"), ("v1", "malformed"),
    ]
    assert Counter(row["reason"] for row in only["findings"]) == Counter({
        "destination_not_open": 1, "malformed_reference": 3, "unsupported_reference": 1,
        "dangling_absorption": 1, "name_only": 1, "unresolvable_acceptance": 1,
    })
    assert any(row["raw"] == {"follow_up_item": -1} for row in only["findings"])
    assert path.read_bytes() == before


def test_audit_binds_lesson_revision_to_scoped_acceptance_and_closure(make_store):
    root = make_store
    add(root, "ORIGIN", product_absorption=[{"target": "DELIVERY", "revision": "Lesson-7"}])
    accepted = {"source": "ORIGIN", "revision": "Lesson-7", "path": "src/report.py",
                "field": "reported_skips", "expected": 3}
    target = add(root, "DELIVERY", acceptance_refs=[accepted])
    assert queue.audit(root, now=100)["references"][0]["obligation_status"] == "scoped_acceptance"
    claimed = claim(root, target, "DELIVERY")
    finished = queue.done(root, "DELIVERY", expect=claimed["item"]["revision"], lane="alpha", now=102)
    assert finished["exit_code"] == 0
    late = queue.audit(root, view="findings", now=103)
    unresolved, = [row for row in late["findings"] if row["item_id"] == "ORIGIN"
                   and row["reason"] == "unresolvable_acceptance"]
    assert unresolved["lesson_revision"] == "Lesson-7"
    assert unresolved["obligation_status"] == "acceptance_unbound_at_closure"
    path = root / ".aegis" / "state" / "team-queue.json"
    state = json.loads(path.read_text(encoding="utf-8"))
    evidence = state["items"]["DELIVERY"]["item"]
    serialized = json.dumps(accepted, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    evidence["closure_evidence"] = [{"source": "ORIGIN", "revision": "Lesson-7",
                                    "acceptance_sha256": hashlib.sha256(serialized.encode("ascii")).hexdigest(),
                                    "target_revision": finished["item"]["revision"], "receipt": "RECEIPT-7"}]
    path.write_text(json.dumps(state), encoding="utf-8")
    recorded = queue.audit(root, view="findings", now=103)
    disposition, = recorded["findings"]
    assert (disposition["reason"], disposition["obligation_status"], disposition["closure_receipt"]) == (
        "destination_not_open", "recorded_closure", "RECEIPT-7")

    accepted["expected"] = 4
    evidence["acceptance_refs"] = [accepted]
    path.write_text(json.dumps(state), encoding="utf-8")
    original = path.read_bytes()
    changed = queue.audit(root, now=103)
    assert {row["reason"] for row in changed["findings"]} == {
        "destination_not_open", "unresolvable_acceptance", "invalid_closure_evidence",
    }
    assert changed["references"][0]["obligation_status"] == "acceptance_unbound_at_closure"
    assert queue.compact(root, now=103)["removed_count"] == 0
    assert queue.audit(root, now=103) == changed and path.read_bytes() == original

    accepted["path"] = "other/report.py"
    evidence["closure_evidence"][0]["target_revision"] = target
    path.write_text(json.dumps(state), encoding="utf-8")
    rejected = queue.audit(root, view="findings", now=103)
    assert {row["reason"] for row in rejected["findings"] if row["item_id"] == "DELIVERY"} == {
        "unresolvable_acceptance", "invalid_closure_evidence",
    }


@pytest.mark.parametrize("view", ["full", "findings"])
def test_reference_audit_uses_observed_snapshot_during_claim_and_compaction(make_store, monkeypatch, view):
    root = make_store
    finish_one(root, "RETIRED")
    revision = add(root, "OPEN")
    add(root, "POINTER", scope_rulings=[{"follow_up_item": "OPEN"}, "follow_up_item:RETIRED"])
    path = root / ".aegis" / "state" / "team-queue.json"
    observed = queue.audit(root, view=view, now=103)
    sampled, resume = threading.Event(), threading.Event()
    read_lanes = queue._lanes

    def pause_lane_read(workspace):
        if threading.current_thread() is not threading.main_thread():
            sampled.set()
            assert resume.wait(10)
        return read_lanes(workspace)

    monkeypatch.setattr(queue, "_lanes", pause_lane_read)
    with ThreadPoolExecutor(max_workers=1) as worker:
        pending = worker.submit(queue.audit, root, view=view, now=103)
        try:
            assert sampled.wait(10)
            assert claim(root, revision, "OPEN", now=103)["exit_code"] == 0
            assert queue.compact(root, now=103)["removed_ids"] == ["RETIRED"]
            after = path.read_bytes()
        finally:
            resume.set()
        assert pending.result(timeout=10) == observed
    fresh = queue.audit(root, view=view, now=103)
    promise, = [row for row in fresh["findings"] if row["reason"] == "destination_not_open"]
    assert promise["target_state"] == "compacted"
    if view == "full":
        assert fresh["references"][0]["target_state"] == "open"
        assert next(row for row in fresh["items"] if row["id"] == "OPEN")["state"] == "claimed"
    assert path.read_bytes() == after


def test_compaction_retains_done_sources_with_unresolved_promises(make_store):
    root = make_store
    revision = add(root, "SOURCE", product_absorption=["UNFILED"])
    claimed = claim(root, revision, "SOURCE")
    assert queue.done(root, "SOURCE", expect=claimed["item"]["revision"], lane="alpha", now=102)["exit_code"] == 0
    path = root / ".aegis" / "state" / "team-queue.json"
    before = path.read_bytes()
    assert queue.compact(root, now=103)["removed_count"] == 0
    result = queue.audit(root, now=103, view="findings")
    finding, = result["findings"]
    assert (finding["item_id"], finding["reason"], finding["raw"]) == ("SOURCE", "dangling_absorption", "UNFILED")
    assert result["affected_items"][0]["state"] == "done"
    assert path.read_bytes() == before


def test_absorption_targets_survive_compaction_and_tombstones_report_unknown_closure(make_store):
    root = make_store
    finish_one(root, "RETAIN")
    finish_one(root, "RETAIN-V1")
    finish_one(root, "HISTORY")
    add(root, "LEGACY", scope_rulings=["absorbs:RETAIN"])
    add(root, "VERSIONED", product_absorption=[{"target": "RETAIN-V1", "revision": "Lesson-6"}])
    compacted = queue.compact(root, now=103)
    promise = {"target": "HISTORY", "revision": "Lesson-7"}
    add(root, "LATE", product_absorption=[promise])
    path = root / ".aegis" / "state" / "team-queue.json"
    before = path.read_bytes()
    full = queue.audit(root, now=104)
    findings = queue.audit(root, view="findings", now=104)
    assert full["findings"] == findings["findings"]
    unknown = [row for row in findings["findings"] if row["reason"] == "closure_evidence_unavailable"]
    assert [(row["item_id"], row["target_state"], row["lesson_revision"], row["raw"]) for row in unknown] == [
        ("LATE", "compacted", "Lesson-7", promise),
    ]
    assert compacted["removed_ids"] == ["HISTORY"]
    retained = next(row for row in full["references"] if row["item_id"] == "LEGACY")
    assert (retained["target_state"], retained["obligation_status"]) == ("closed", "name_only")
    assert queue.compact(root, now=104)["removed_count"] == 0
    assert path.read_bytes() == before and queue.audit(root, now=104) == full

    finish_one(root, "DISCARD")
    sampled, author_ready, release = threading.Event(), threading.Event(), threading.Event()
    read_queue_bytes = queue._queue_bytes

    def pause_compact_read(workspace):
        snapshot = read_queue_bytes(workspace)
        sampled.set()
        assert release.wait(10)
        return snapshot

    acceptance = {"source": "LEGACY", "revision": None, "path": "src/report.py",
                  "field": "reported_skips", "expected": 0}

    def record_acceptance():
        # Exercise a late publication at the same storage lock boundary as compaction.
        author_ready.set()
        with storage.locked(root, timeout=10):
            state = json.loads(path.read_text(encoding="utf-8"))
            state["items"]["RETAIN"]["item"]["acceptance_refs"] = [acceptance]
            atomicio.atomic_write_bytes(path, json.dumps(state).encode("utf-8"), mode=0o600, follow_links=False)

    with queue_patch.object(queue, "_queue_bytes", pause_compact_read), ThreadPoolExecutor(max_workers=2) as workers:
        compaction = workers.submit(queue.compact, root, now=105)
        try:
            assert sampled.wait(10)
            author = workers.submit(record_acceptance)
            assert author_ready.wait(10)
        finally:
            release.set()
        assert compaction.result(timeout=10)["removed_ids"] == ["DISCARD"]
        author.result(timeout=10)
    after = path.read_bytes()
    audited = queue.audit(root, view="findings", now=105)
    assert any(row["item_id"] == "RETAIN" and row["evidence_issue"] == "closure_missing"
               and row["raw"] == acceptance for row in audited["findings"])
    assert queue.compact(root, now=106)["removed_ids"] == [] and path.read_bytes() == after


def test_audit_reports_unjoined_acceptance_and_closure_records(make_store):
    root = make_store
    finish_one(root, "SOURCE")
    assert queue.compact(root, now=103)["removed_ids"] == ["SOURCE"]
    acceptance = {"source": "SOURCE", "revision": "Lesson-7", "path": "src/report.py",
                  "text": "Report each skipped entry"}
    revision = add(root, "DELIVERY", acceptance_refs=[acceptance])
    claimed = claim(root, revision, "DELIVERY")
    finished = queue.done(root, "DELIVERY", expect=claimed["item"]["revision"], lane="alpha", now=102)
    assert finished["exit_code"] == 0
    path = root / ".aegis" / "state" / "team-queue.json"
    state = json.loads(path.read_text(encoding="utf-8"))
    closure = {"source": "SOURCE", "revision": "Lesson-7", "acceptance_sha256": "a" * 64,
               "target_revision": finished["item"]["revision"], "receipt": "RECEIPT-7"}
    state["items"]["DELIVERY"]["item"]["closure_evidence"] = [closure]
    path.write_text(json.dumps(state), encoding="utf-8")
    before = path.read_bytes()
    full = queue.audit(root, now=104)
    findings = queue.audit(root, view="findings", now=104)
    assert full["findings"] == findings["findings"]
    assert [(row["reason"], row["raw"]) for row in full["findings"]] == [
        ("unresolvable_acceptance", acceptance), ("invalid_closure_evidence", closure),
    ]
    assert all(row["source_state"] == "compacted" and row["evidence_issue"] == "promise_missing"
               for row in full["findings"])
    assert queue.audit(root, now=104) == full and path.read_bytes() == before

    add(root, "ACTIVE", product_absorption=[{"target": "DELIVERY", "revision": "Lesson-8"}])
    matching = {"source": "ACTIVE", "revision": "Lesson-8", "path": "src/report.py",
                "field": "exit_code", "expected": 0}
    wrong_revision = {**matching, "revision": "Lesson-9"}
    receipt = {**closure, "source": "ACTIVE", "revision": "Lesson-8", "receipt": "RECEIPT-8"}
    state = json.loads(path.read_text(encoding="utf-8"))
    item_evidence = state["items"]["DELIVERY"]["item"]
    item_evidence["acceptance_refs"].extend([matching, wrong_revision])
    item_evidence["closure_evidence"].append(receipt)
    path.write_text(json.dumps(state), encoding="utf-8")
    unmatched = queue.audit(root, view="findings", now=104)["findings"]
    assert {row["evidence_issue"] for row in unmatched if row["item_id"] == "DELIVERY"} == {
        "promise_missing", "acceptance_mismatch", "closure_missing",
    }
    assert any(row["raw"] == wrong_revision and row["source_state"] == "open" for row in unmatched)
    serial = json.dumps(matching, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    receipt["acceptance_sha256"] = hashlib.sha256(serial.encode("ascii")).hexdigest()
    path.write_text(json.dumps(state), encoding="utf-8")
    rebound = queue.audit(root, view="findings", now=104)["findings"]
    assert {row["evidence_issue"] for row in rebound if row["item_id"] == "DELIVERY"} == {"promise_missing"}
    linked, = [row for row in rebound if row["item_id"] == "ACTIVE"]
    assert (linked["closure_receipt"], linked["obligation_status"]) == ("RECEIPT-8", "recorded_closure")


def test_audit_rejects_pointer_only_acceptance_criteria(make_store):
    root = make_store
    add(root, "ORIGIN", product_absorption=[{"target": name, "revision": "Lesson-7"}
                                            for name in ("POINTER", "WILDCARD")])
    records = {}
    for name, text in (("POINTER", "See BRIEF.md"), ("WILDCARD", "Implement *")):
        records[name] = {"source": "ORIGIN", "revision": "Lesson-7", "path": "src/report.py", "text": text}
        add(root, name, acceptance_refs=[records[name]])
    path = root / ".aegis" / "state" / "team-queue.json"
    before = path.read_bytes()
    full = queue.audit(root, now=103)
    findings = queue.audit(root, view="findings", now=103)
    assert full["findings"] == findings["findings"]
    assert {row["item_id"]: row["raw"] for row in full["findings"] if row["item_id"] in records
            and row["reason"] == "unresolvable_acceptance"} == records
    assert {row["obligation_status"] for row in full["references"]} == {"unresolvable_acceptance"}
    assert queue.audit(root, now=103) == full and path.read_bytes() == before

    state = json.loads(path.read_text(encoding="utf-8"))
    explicit = {"source": "ORIGIN", "revision": "Lesson-7", "path": "src/report.py",
                "field": "*", "expected": 0}
    state["items"]["WILDCARD"]["item"]["acceptance_refs"] = [explicit]
    path.write_text(json.dumps(state), encoding="utf-8")
    assert any(row["raw"] == explicit and row["reason"] == "unresolvable_acceptance"
               for row in queue.audit(root, now=104)["findings"] if row["item_id"] == "WILDCARD")
    explicit["field"] = "exit_code"
    path.write_text(json.dumps(state), encoding="utf-8")
    resolved = next(row for row in queue.audit(root, now=104)["references"] if row["target_id"] == "WILDCARD")
    assert resolved["obligation_status"] == "scoped_acceptance"


@pytest.mark.parametrize("fields,reason", [
    ({"scope_rulings": [{"follow_up_item": "ESTUARY\nNEXT"}]}, "invalid_item"),
    ({"product_absorption": ["ID"] * (queue.MAX_FIELDS + 1)}, "invalid_item"),
    ({"acceptance_refs": [{"text": "token=private-value"}]}, "credential_like_text"),
    ({"closure_evidence": [{"receipt": 2**64}]}, "invalid_item"),
])
def test_reference_input_limits_and_text_refusal(make_store, fields, reason):
    path = make_store / ".aegis" / "state" / "team-queue.json"
    added = queue.add(make_store, item(**fields), now=100)
    assert (added["reason"], added["exit_code"]) == (reason, 2)
    assert queue.parse_item(json.dumps(item(**fields)))["reason"] == reason
    assert "private-value" not in json.dumps(added) and not path.exists()
    assert queue.add(make_store, item(), now=101)["exit_code"] == 0


def test_completed_filter_and_compaction_preserve_live_dependencies(make_store):
    finish_one(make_store)
    finish_one(make_store, "UNUSED")
    revision = add(make_store, "TWO", after=["ONE"])
    assert [row["id"] for row in queue.list(make_store, now=103)["items"]] == ["TWO"]
    assert len(queue.list(make_store, include_done=True, now=103)["items"]) == 3
    path = make_store / ".aegis" / "state" / "team-queue.json"
    size = path.stat().st_size
    compacted = queue.compact(make_store, now=103)
    assert not compacted["refused"] and compacted["removed_count"] == 1
    assert path.stat().st_size < size
    assert compacted["retained_done_count"] == 1
    assert queue.compact(make_store, now=104)["removed_count"] == 0
    assert not claim(make_store, revision, "TWO", now=104)["refused"]


def race_compact(root):
    return queue.compact(root, now=103)


def test_compaction_concurrency_failure_and_retry(make_store, monkeypatch):
    finish_one(make_store)
    path = make_store / ".aegis" / "state" / "team-queue.json"
    before = path.read_bytes()
    def failed(*args, **kwargs):
        raise OSError("token=private-value")
    monkeypatch.setattr(queue, "atomic_write_bytes", failed)
    refused = queue.compact(make_store, now=103)
    assert refused["reason"] == "queue_io_unavailable" and refused["exit_code"] == 1
    assert "private-value" not in json.dumps(refused)
    assert path.read_bytes() == before
    monkeypatch.setattr(queue, "atomic_write_bytes", atomicio.atomic_write_bytes)
    results = _spawn_race(race_compact, [make_store] * 2)
    assert all(not row["refused"] for row in results)
    assert sorted(row["removed_count"] for row in results) == [0, 1]
    assert queue.list(make_store, include_done=True, now=104)["items"] == []


@pytest.mark.parametrize("value", [None, 0, "true", [], {}])
def test_include_done_is_strict_before_platform(monkeypatch, value):
    monkeypatch.setattr(queue, "descriptor_supported", lambda: False)
    result = queue.list("/workspace", include_done=value)
    assert result["reason"] == "invalid_arguments" and result["exit_code"] == 2


@pytest.mark.parametrize("verb", ["list", "audit", "compact"])
@pytest.mark.parametrize("data,reason", [(b"{", "invalid_queue_state"),
    (b" " * (queue.MAX_BYTES + 1), "queue_size_limit")], ids=["malformed", "oversized"])
def test_new_observation_and_compaction_failures_preserve_state(make_store, verb, data, reason):
    add(make_store)
    path = make_store / ".aegis" / "state" / "team-queue.json"
    path.write_bytes(data)
    refused = getattr(queue, verb)(make_store, now=101)
    assert refused["reason"] == reason and refused["exit_code"] == 1
    assert path.read_bytes() == data


@pytest.mark.parametrize("branch", ["private-value\ninjected", "private-value topic", "x" * 201,
    "refs/tags/private-value", "refs/heads/HEAD", "refs/heads/", "HEAD", 1, ""])
def test_branch_input_failure_is_fixed_and_retryable(make_store, branch):
    revision = add(make_store)
    result = claim(make_store, revision, branch=branch)
    assert result["reason"] == "invalid_arguments" and result["exit_code"] == 2
    assert "private-value" not in json.dumps(result)
    assert not claim(make_store, revision)["refused"]


def test_compact_empty_unsupported_lock_timeout_and_event_failure(make_store, monkeypatch):
    from aegis_core import events
    root = make_store
    assert queue.compact(root, now=100)["removed_count"] == 0
    assert not (root / ".aegis" / "state" / "team-queue.json").exists()
    supported = queue.descriptor_supported
    monkeypatch.setattr(queue, "descriptor_supported", lambda: False)
    assert queue.compact(root, now=100)["reason"] == "unsupported_platform"
    monkeypatch.setattr(queue, "descriptor_supported", supported)
    def timeout(*args, **kwargs):
        raise storage.LockTimeoutError("token=private-value")
    monkeypatch.setattr(queue, "locked", timeout)
    assert queue.compact(root, now=100)["reason"] == "queue_lock_timeout"
    monkeypatch.setattr(queue, "locked", storage.locked)
    finish_one(root)
    monkeypatch.setattr(queue, "events", SimpleNamespace(try_append=lambda *a, **k: OSError("private-value")))
    result = queue.compact(root, now=103)
    assert not result["refused"] and result["warnings"][0]["reason"] == "event_not_recorded"
    assert "private-value" not in json.dumps(result)
    monkeypatch.setattr(queue, "events", events)
    assert queue.compact(root, now=104)["removed_count"] == 0


@pytest.mark.parametrize("branch", ["lane/alpha", "refs/heads/lane/alpha"])
def test_claim_branch_comes_from_lane_and_audit_never_uses_head(make_store, branch):
    revision = add(make_store)
    claimed = claim(make_store, revision, branch=branch)
    assert not claimed["refused"], claimed
    assert claimed["item"]["branch"] == "lane/alpha"
    team.claim(make_store, "alpha", ["src/**"], owner="owner", branch="lane/alpha", now=100)
    owned_git(make_store, "symbolic-ref", "HEAD", "refs/heads/main")
    assert queue.audit(make_store, now=102)["findings"] == []


def seed_queue_branch(root):
    # This history belongs entirely to the temporary repo, not the source checkout.
    owned_git(root, "symbolic-ref", "HEAD", "refs/heads/seed")
    owned_git(root, "-c", "user.name=Queue Test", "-c", "user.email=queue@example.test",
              "commit", "--allow-empty", "-q", "-m", "seed")
    owned_git(root, "checkout", "--detach", "-q")


@pytest.mark.parametrize("mode", ["null", "absent"])
def test_unknown_claim_branch_cannot_be_replaced_by_later_checkout(make_store, mode):
    seed_queue_branch(make_store)
    revision = add(make_store)
    claimed = claim(make_store, revision, branch=None)
    assert not claimed["refused"], claimed
    assert claimed["item"].get("branch") is None
    if mode == "absent":
        path = make_store / ".aegis" / "state" / "team-queue.json"
        document = json.loads(path.read_text())
        document["items"]["ONE"].pop("branch", None)
        path.write_text(json.dumps(document), encoding="utf-8")
    owned_git(make_store, "checkout", "-q", "-b", "main")
    team.claim(make_store, "alpha", ["src/**"], owner="owner", branch="main", now=100)
    result = queue.audit(make_store, now=102)
    assert [row["code"] for row in result["findings"]] == ["CLAIM-BRANCH-UNKNOWN"]
    assert result["findings"][0]["next_action"]


def test_unrecorded_lease_branch_is_unknown_not_mismatch(make_store):
    revision = add(make_store)
    assert not claim(make_store, revision)["refused"]
    team.claim(make_store, "alpha", ["src/**"], owner="owner", now=100)
    result = queue.audit(make_store, now=102)
    assert [row["code"] for row in result["findings"]] == ["LEASE-BRANCH-UNKNOWN"]


def test_unreadable_lease_audit_has_a_working_recovery_action(make_store):
    from aegis_core import gitsafe
    revision = add(make_store)
    assert not claim(make_store, revision)["refused"]
    bad = gitsafe.write_blob(make_store, b"{}")
    gitsafe.update_ref(make_store, team.lane_ref("alpha"), bad, None)
    result = queue.audit(make_store, now=102)
    assert [row["code"] for row in result["findings"]] == ["LEASE-UNREADABLE"]
    assert "release" in result["findings"][0]["next_action"]
    team.release(make_store, "alpha", bad, caller="owner")
    team.claim(make_store, "alpha", ["src/**"], owner="owner", branch="lane/alpha", now=100)
    assert queue.audit(make_store, now=103)["findings"] == []


def test_compacted_ids_satisfy_future_dependencies_and_cannot_be_reused(make_store):
    from aegis_core import events
    finish_one(make_store)
    compacted = queue.compact(make_store, now=103)
    assert compacted["removed_count"] == 1
    listed = queue.list(make_store, include_done=True, now=104)
    assert listed["completed_ids"] == ["ONE"]
    refused = queue.add(make_store, item(), now=104)
    assert refused["reason"] == "item_exists" and "include-done" in refused["next_action"]
    assert claim(make_store, "0" * 64)["reason"] == "item_done"
    revision = add(make_store, "TWO", after=["ONE"])
    assert not claim(make_store, revision, "TWO", now=104)["refused"]
    receipts = [row["detail"] for row in events.read(make_store).rows if row["detail"].get("action") == "compact"]
    assert receipts[0]["removed_ids"] == ["ONE"]
    assert queue.compact(make_store, now=105)["removed_count"] == 0


def test_refusal_guidance_names_completed_filter_and_compact(make_store):
    finish_one(make_store)
    result = queue.add(make_store, item(), now=103)
    assert "include-done" in result["next_action"]
    path = make_store / ".aegis" / "state" / "team-queue.json"
    path.write_bytes(b" " * (queue.MAX_BYTES + 1))
    assert "aegis team queue compact" in queue.list(make_store)["next_action"]


def test_completion_history_limit_preserves_state_and_retry(make_store):
    finish_one(make_store)
    assert queue.compact(make_store, now=103)["removed_ids"] == ["ONE"]
    finish_one(make_store, "TWO")
    path = make_store / ".aegis" / "state" / "team-queue.json"
    state = json.loads(path.read_text())
    state["completed"].update({"OLD%d" % i: True for i in range(queue.MAX_COMPLETED - 1)})
    path.write_text(json.dumps(state), encoding="utf-8")
    before = path.read_bytes()
    for moment in (104, 105):
        refused = queue.compact(make_store, now=moment)
        assert refused["reason"] == "queue_history_limit" and refused["exit_code"] == 1
        assert path.read_bytes() == before
    listed = queue.list(make_store, include_done=True, now=106)
    assert len(listed["completed_ids"]) == queue.MAX_COMPLETED
    assert listed["items"][0]["id"] == "TWO" and listed["items"][0]["state"] == "done"
    revision = add(make_store, "THREE", after=["ONE"])
    assert not claim(make_store, revision, "THREE", now=106)["refused"]


@pytest.mark.parametrize("completed", [["OLD"], {"OLD": False}, {"../private-value": True},
    {"ONE": True}, {"OLD%d" % i: True for i in range(queue.MAX_COMPLETED + 1)}],
    ids=["wrong-type", "wrong-marker", "bad-id", "overlaps-body", "over-limit"])
def test_invalid_completion_history_has_fixed_refusal(make_store, completed):
    add(make_store)
    path = make_store / ".aegis" / "state" / "team-queue.json"
    state = json.loads(path.read_text())
    state["completed"] = completed
    path.write_text(json.dumps(state), encoding="utf-8")
    result = queue.list(make_store, now=101)
    assert result["reason"] == "invalid_queue_state" and result["exit_code"] == 1
    assert "private-value" not in json.dumps(result)


def race_branch_claim(arguments):
    root, revision, branch = arguments
    return claim(root, revision, branch=branch)


def test_concurrent_claims_record_only_the_winners_branch(make_store):
    revision = add(make_store)
    results = _spawn_race(race_branch_claim, [(make_store, revision, "lane/a"),
                                            (make_store, revision, "lane/b")])
    assert sorted(result["refused"] for result in results) == [False, True]
    winner = next(result for result in results if not result["refused"])
    assert next(result for result in results if result["refused"])["reason"] == "stale_revision"
    listed = queue.list(make_store, now=102)["items"][0]
    assert listed["branch"] == winner["item"]["branch"]
    team.claim(make_store, "alpha", ["src/**"], owner="owner", branch=listed["branch"], now=100)
    assert queue.audit(make_store, now=102)["findings"] == []


@pytest.mark.parametrize("branch,valid", [(None, True), ("lane/x", True),
    ("refs/heads/lane/x", True), ("x" * 200, True), ("refs/heads/" + "x" * 189, True),
    ("x" * 201, False), ("refs/heads/" + "x" * 191, False),
    ("private-value\ninjected", False), ("", False), ({}, False)],
    ids=["unknown", "short", "full", "short-limit", "full-limit", "short-over", "full-over", "multiline", "empty", "type"])
def test_branch_validation_precedes_platform_probe(tmp_path, monkeypatch, branch, valid):
    monkeypatch.setattr(queue, "descriptor_supported", lambda: False)
    result = queue.claim(tmp_path, "ONE", expect="0" * 64, lane="alpha", branch=branch, now=100)
    assert result["reason"] == ("unsupported_platform" if valid else "invalid_arguments")
    assert result["exit_code"] == (1 if valid else 2)
    assert "private-value" not in json.dumps(result)


@pytest.mark.parametrize("field", ["after", "capabilities"])
def test_identifier_fields_refuse_before_credential_heuristic(make_store, field):
    value = item(**{field: ["Auth: update login flow"]})
    for result in (queue.parse_item(json.dumps(value)), queue.add(make_store, value, now=100)):
        assert result["reason"] == "invalid_item" and result["next_action"]
        assert "Auth: update login flow" not in json.dumps(result)
    assert not (make_store / ".aegis" / "state" / "team-queue.json").exists()


@pytest.mark.parametrize("branch,accepted", [
    ("feature/c++", True), ("fix/issue#12", True), ("user@topic", True), ("feat/naïve", True),
    ("x", True), ("refs/heads/x", True), ("x" * 200, True), ("x" * 201, False),
    ("refs/heads/" + "x" * 189, True), ("refs/heads/" + "x" * 191, False),
    ("../label", True), ("label..x", True), ("label.lock", True), ("label//x", True),
    ("label/.", True), ("label?x", True), ("-label", True),
    ("private-value topic", False), ("private-value\ninjected", False),
    ("private-value\rtrailer", False), ("private-value\tfield", False),
    ("private-value\x00", False), ("private-value\x1b[31m", False),
    ("private-value\x85", False), ("private-value\u2028line", False),
    ("", False), (1, False),
], ids=["plus", "hash", "at", "unicode", "short", "full", "limit", "over-limit",
        "full-limit", "full-over-limit", "parent-label", "dots-label", "lock-label",
        "empty-component-label", "dot-component-label", "question-label", "leading-hyphen-label",
        "space", "newline", "carriage-return", "tab", "nul", "ansi", "c1", "line-separator", "empty", "type"])
def test_queue_and_lease_claim_share_branch_predicate(make_store, branch, accepted):
    revision = add(make_store)
    if accepted:
        lease = team.claim(make_store, "alpha", ["src/**"], owner="owner", branch=branch, now=100)
        assert lease.lease.branch == branch
    else:
        with pytest.raises(team.TeamUsageError, match="^branch must be 1 to 200 characters with no spaces or control characters$"):
            team.claim(make_store, "alpha", ["src/**"], owner="owner", branch=branch, now=100)
    result = claim(make_store, revision, branch=branch)
    assert result["refused"] is not accepted, result
    if accepted:
        normalized = branch.removeprefix("refs/heads/")
        assert result["item"]["branch"] == normalized
        assert queue.list(make_store, now=102)["items"][0]["branch"] == normalized
        assert queue.audit(make_store, now=102)["findings"] == []
    else:
        assert result["reason"] == "invalid_arguments" and result["exit_code"] == 2
        assert "private-value" not in json.dumps(result)
        assert not claim(make_store, revision)["refused"]


@pytest.mark.parametrize("lease_branch,queue_branch", [("refs/heads/x", "x"), ("x", "refs/heads/x")])
def test_audit_normalizes_both_lease_and_queue_local_refs(make_store, lease_branch, queue_branch):
    revision = add(make_store)
    team.claim(make_store, "alpha", ["src/**"], owner="owner", branch=lease_branch, now=100)
    assert not claim(make_store, revision, branch=queue_branch)["refused"]
    assert queue.audit(make_store, now=102)["findings"] == []


@pytest.mark.parametrize("branch", ["refs/tags/x", "refs/remotes/origin/x", "HEAD", "refs/heads/HEAD"])
def test_queue_refuses_nonlocal_or_head_labels_even_when_lease_accepts(make_store, branch):
    revision = add(make_store)
    team.claim(make_store, "alpha", ["src/**"], owner="owner", branch=branch, now=100)
    result = claim(make_store, revision, branch=branch)
    assert result["reason"] == "invalid_arguments" and result["exit_code"] == 2
    assert branch not in json.dumps(result)
    assert not claim(make_store, revision, branch="x")["refused"]
    audited = queue.audit(make_store, now=102)
    assert [row["code"] for row in audited["findings"]] == ["LEASE-BRANCH-UNKNOWN"]
    assert branch not in json.dumps(audited)


def test_legacy_prefixed_claim_branch_remains_readable(make_store):
    revision = add(make_store)
    assert not claim(make_store, revision)["refused"]
    path = make_store / ".aegis" / "state" / "team-queue.json"
    state = json.loads(path.read_text(encoding="utf-8"))
    state["items"]["ONE"]["branch"] = "refs/heads/lane/alpha"
    path.write_text(json.dumps(state), encoding="utf-8")
    team.claim(make_store, "alpha", ["src/**"], owner="owner", branch="lane/alpha", now=100)
    assert queue.list(make_store, now=102)["items"][0]["branch"] == "refs/heads/lane/alpha"
    assert queue.audit(make_store, now=102)["findings"] == []


def test_branch_display_redacts_each_returned_field(make_store):
    branch = "token=private-value"
    revision = add(make_store)
    team.claim(make_store, "alpha", ["src/**"], owner="owner", branch=branch, now=100)
    claimed = claim(make_store, revision, branch=branch)
    assert not claimed["refused"], claimed
    listed = queue.list(make_store, now=102)
    audited = queue.audit(make_store, now=102)
    for result in (claimed, listed, audited):
        assert "private-value" not in json.dumps(result)
    assert "REDACTED" in claimed["item"]["branch"]
    assert audited["findings"] == []


def stored_branch_item(root, branch, state):
    profile = root / ".aegis" / "team" / "profile.json"
    profile.parent.mkdir()
    profile.write_text(json.dumps({"version": 1, "run_config": {"limits": {"writers_max": 2}}}), encoding="utf-8")
    revision = add(root)
    second = add(root, "TWO", paths=["docs/**"])
    claimed = claim(root, revision)
    assert not claimed["refused"], claimed
    if state == "completed":
        assert not queue.done(root, "ONE", expect=claimed["item"]["revision"], lane="alpha", now=102)["refused"]
    path = root / ".aegis" / "state" / "team-queue.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    # Seed an older record at the documented persistence boundary, without
    # depending on commits or history in the source checkout.
    document["items"]["ONE"]["branch"] = branch
    path.write_text(json.dumps(document), encoding="utf-8")
    team.claim(root, "alpha", ["src/**"], owner="owner", branch="lane/alpha", now=100)
    team.claim(root, "beta", ["docs/**"], owner="owner", branch="lane/beta", now=100)
    return path, document["items"]["ONE"]["revision"], second, 112 if state == "expired" else 103


@pytest.mark.parametrize("state,effective,expired", [("active", "claimed", False),
                                                    ("expired", "queued", True),
                                                    ("completed", "done", False)])
def test_findings_state_and_expiry_match_full_views_after_retry(make_store, state, effective, expired):
    root = make_store
    path, revision, _, moment = stored_branch_item(root, "refs/heads/refs/tags/legacy", state)
    original = path.read_bytes()
    full = queue.list(root, include_done=True, view="full", now=moment)
    expected = next(row for row in full["items"] if row["id"] == "ONE")
    assert expected["state"] == effective and expected["lease_expired"] is expired
    assert expected["revision"] == revision and expected["expires_at"] == 111
    fields = ("id", "revision", "lane", "state", "lease_expired", "expires_at")
    for _ in range(2):
        findings = queue.audit(root, view="findings", now=moment)
        assert findings["exit_code"] == 0 and any(
            row["code"] == "CLAIM-BRANCH-UNSUPPORTED" for row in findings["findings"])
        assert findings["affected_items"] == [{key: expected[key] for key in fields}]
        assert findings["next_action"] == (
            "Run aegis team queue list --include-done --view full --json and read full constraints before changing holds or work.")
    if state != "completed":
        audited = queue.audit(root, view="full", now=moment)
        assert next(row for row in audited["items"] if row["id"] == "ONE") == expected
    path.write_bytes(b"{")
    failed = queue.audit(root, view="findings", now=moment)
    assert failed["reason"] == "invalid_queue_state" and failed["exit_code"] == 1
    assert failed == queue.audit(root, view="full", now=moment)
    path.write_bytes(original)
    _spawn_race(_threaded_audit_findings, [(root, moment, findings)])
    assert path.read_bytes() == original


def _threaded_audit_findings(arguments):
    root, moment, findings = arguments
    with ThreadPoolExecutor(max_workers=3) as workers:
        futures = [workers.submit(queue.audit, root, view="findings", now=moment) for _ in range(3)]
        assert [future.result(timeout=30) for future in futures] == [findings] * 3


@pytest.mark.parametrize("branch,unsupported", [
    ("refs/heads/refs/tags/x", True), ("refs/heads/refs/heads/x", True),
    ("refs/heads/refs/remotes/origin/x", True), ("lane/alpha", False),
], ids=["nested-tag", "nested-head", "nested-remote", "valid"])
@pytest.mark.parametrize("state", ["active", "expired", "completed"])
@pytest.mark.parametrize("verb", ["list", "audit", "compact", "add", "claim", "release", "done"])
def test_stored_branch_isolated_from_queue_operations(make_store, branch, unsupported, state, verb):
    root = make_store
    path, revision, second, moment = stored_branch_item(root, branch, state)
    if verb == "list":
        result = queue.list(root, include_done=True, now=moment)
    elif verb == "add":
        result = queue.add(root, item("THREE", paths=["other/**"]), now=moment)
    elif verb == "claim":
        result = claim(root, second, "TWO", lane="beta", branch="lane/beta", now=moment)
    elif verb in ("release", "done"):
        result = getattr(queue, verb)(root, "ONE", expect=revision, lane="alpha", now=moment)
    else:
        result = getattr(queue, verb)(root, now=moment)
    expected_error = ("not_claimed" if state == "completed" else "lease_expired"
                      if state == "expired" and verb == "done" else None) if verb in ("release", "done") else None
    if expected_error:
        assert result["refused"] and result["reason"] == expected_error and result["exit_code"] == 1
    else:
        assert not result["refused"], result
    cleared = ((verb == "release" and state != "completed") or
               (verb == "done" and state == "active") or (verb == "compact" and state == "completed"))
    audited = queue.audit(root, now=moment)
    assert not audited["refused"], audited
    findings = audited["findings"]
    assert [row["code"] for row in findings] == (["CLAIM-BRANCH-UNSUPPORTED"] if unsupported and not cleared else [])
    if findings:
        assert findings[0]["item_id"] == "ONE" and findings[0]["reason"] == "claim_branch_unsupported"
        assert findings[0]["next_action"] and branch not in json.dumps(findings)
    persisted = json.loads(path.read_text(encoding="utf-8"))
    if not cleared:
        assert persisted["items"]["ONE"]["branch"] == branch
    if verb == "list":
        row = next(row for row in result["items"] if row["id"] == "ONE")
        assert row["branch"] == branch
        assert row.get("branch_supported", True) is not unsupported
    if unsupported and not cleared:
        if state == "completed":
            recovery = queue.compact(root, now=moment)
        else:
            recovery = queue.release(root, "ONE", expect=revision, lane="alpha", now=moment)
        assert not recovery["refused"], recovery
        assert queue.audit(root, now=moment)["findings"] == []


@pytest.mark.parametrize("branch", ["refs/heads/refs/tags/x", "refs/heads/refs/heads/x",
    "refs/heads/refs/remotes/origin/x"])
def test_new_claim_still_refuses_unsupported_stored_spellings(make_store, branch):
    revision = add(make_store)
    refused = claim(make_store, revision, branch=branch)
    assert refused["reason"] == "invalid_arguments" and refused["exit_code"] == 2
    assert branch not in json.dumps(refused)
    assert not claim(make_store, revision)["refused"]


@pytest.mark.parametrize("branch", ["private-value\ntrailer", "x" * 201, 1, {}, ["private-value"]],
    ids=["multiline", "over-label-limit", "integer", "object", "array"])
def test_malformed_stored_branch_is_per_item_not_queue_failure(make_store, branch):
    root = make_store
    path, revision, _, moment = stored_branch_item(root, branch, "active")
    result = queue.audit(root, now=moment)
    assert not result["refused"], result
    assert [row["code"] for row in result["findings"]] == ["CLAIM-BRANCH-UNSUPPORTED"]
    assert "private-value" not in json.dumps(result["findings"])
    assert json.loads(path.read_text(encoding="utf-8"))["items"]["ONE"]["branch"] == branch
    released = queue.release(root, "ONE", expect=revision, lane="alpha", now=moment)
    assert not released["refused"], released
    assert queue.audit(root, now=moment)["findings"] == []


@pytest.mark.parametrize("lease_state,lease_code", [
    ("missing", "LANE-NO-LEASE"), ("branchless", "LEASE-BRANCH-UNKNOWN"),
    ("unreadable", "LEASE-UNREADABLE"), ("healthy", None),
])
def test_unsupported_branch_preserves_independent_lease_findings(make_store, lease_state, lease_code):
    from aegis_core import gitsafe

    root = make_store
    branch = "refs/heads/refs/tags/private-value"
    path, _, _, moment = stored_branch_item(root, branch, "active")
    current = team.read_leases(root).get("alpha")
    team.release(root, "alpha", current.oid, caller="owner")
    if lease_state == "unreadable":
        bad = gitsafe.write_blob(root, b"{}")
        gitsafe.update_ref(root, team.lane_ref("alpha"), bad, None)
    elif lease_state != "missing":
        # A different healthy branch must not produce a mismatch when the
        # claim's stored branch evidence is unsupported.
        team.claim(root, "alpha", ["src/**"], owner="owner", now=100,
                   branch=None if lease_state == "branchless" else "other/branch")
    result = queue.audit(root, now=moment)
    assert not result["refused"], result
    findings = result["findings"]
    expected = ["CLAIM-BRANCH-UNSUPPORTED"] + ([lease_code] if lease_code else [])
    assert [row["code"] for row in findings] == expected
    assert all(row["item_id"] == "ONE" and row["lane"] == "alpha" and
               row["refused"] and row["reason"] and row["next_action"] for row in findings)
    assert "private-value" not in json.dumps(findings)
    assert json.loads(path.read_text(encoding="utf-8"))["items"]["ONE"]["branch"] == branch


def _pending_state(root):
    revision = add(root)
    claimed = claim(root, revision)
    assert not claimed["refused"], claimed
    path = root / ".aegis" / "state" / "team-queue.json"
    state = json.loads(path.read_text(encoding="utf-8"))
    row = state["items"]["ONE"]
    state["unclaim"] = {
        "id": "ONE", "revision": row["revision"], "lane": row["lane"], "caller": "owner",
        "reason": "Waiting", "lease_oid": None, "to_revision": "ab" * 32}
    return path, state, row


def _write_state(path, state):
    raw = json.dumps(state, separators=(",", ":")).encode("ascii")
    path.write_bytes(raw)
    return raw


def race_list(arguments):
    root, moment = arguments
    return queue.list(root, now=moment)


def _blocked_race_list(arguments):
    original = queue._read

    def blocked(*args, **kwargs):
        delay = getattr(_RACE_CONTROL, "startup_delay", 0)
        if delay:
            from threading import Event
            Event().wait(delay)  # Injected before readiness; the fault clock starts later.
        _RACE_CONTROL.entered.set()
        assert _RACE_CONTROL.release.wait(30), "queue.list read was not released"
        return original(*args, **kwargs)

    with queue_patch.object(queue, "_read", blocked):
        return race_list(arguments)


@pytest.mark.parametrize("startup_delay,launch_delay", [(0, 0), (3, 0), (3, 3)])
def test_race_list_blocked_inside_queue_list_is_reaped(make_store, startup_delay, launch_delay):
    add(make_store)
    context = multiprocessing.get_context("spawn")
    with _PipeControls(context) as controls:
        entered, release = controls.entered, controls.release
        fault_timeout = 2
        phase = _PhaseStart()
        finish, rescued, _seen, watchdog = _start_phased_watchdog(
            release, launch=_LAUNCH_LIMIT, startup=_READY_LIMIT,
            fault=fault_timeout, cleanup=_REAP_LIMIT, phase=phase)
        try:
            with pytest.raises(FutureTimeoutError):
                _spawn_race(_blocked_race_list, [(make_store, 101), (make_store, 102)],
                            timeout=fault_timeout, ready=entered,
                            initializer=_race_control_init,
                            initargs=(entered, controls.worker_release, startup_delay),
                            launch_delay=launch_delay, phase=phase)
            assert entered.is_set(), "queue.list did not reach the read boundary"
            assert not rescued.is_set(), "queue.list cleanup waited for the blocked read"
            assert multiprocessing.active_children() == []
        finally:
            finish()
            if watchdog.ident is not None:
                watchdog.join(_READY_LIMIT + 2)
            assert not watchdog.is_alive()


def _rescue_grace_on_blocked_list(root):
    """Shared with the start-failure regression. root is used only after setup."""
    fault, cleanup = 2, _REAP_LIMIT
    assert _READY_LIMIT < _SPAWN_GRACE_HOLD < fault + cleanup
    phase = _PhaseStart()
    paused = None
    context = multiprocessing.get_context("spawn")
    try:
        _hold, paused = _arm_pre_publication_hold(phase, _SPAWN_GRACE_HOLD)
        with _PipeControls(context) as controls:
            entered, release = controls.entered, controls.release
            finish = None
            watchdog = None
            try:
                finish, rescued, _seen, watchdog = _start_phased_watchdog(
                    release, launch=_LAUNCH_LIMIT, startup=_READY_LIMIT,
                    fault=fault, cleanup=cleanup, phase=phase)
                with pytest.raises(FutureTimeoutError):
                    _spawn_race(_blocked_race_list, [(root, 101), (root, 102)],
                                timeout=fault, ready=entered, initializer=_race_control_init,
                                initargs=(entered, controls.worker_release, 0), phase=phase)
                assert phase.accepted.wait(2), "watchdog did not accept the helper latch"
                assert entered.is_set(), "queue.list did not reach the read boundary"
                assert not rescued.is_set(), "startup expiry before publication marked a rescue"
                assert multiprocessing.active_children() == []
            finally:
                if finish is not None:
                    finish()
                _join_started(watchdog, _READY_LIMIT + fault + cleanup + 1)
                assert watchdog is None or not watchdog.is_alive()
    finally:
        _release_publication_hold(phase, paused)


def test_rescue_grace_on_race_list(make_store):
    """Startup expiry before publication is not a rescue for the blocked queue.list."""
    add(make_store)
    _rescue_grace_on_blocked_list(make_store)


@pytest.mark.parametrize("caller,fail_at", [
    ("grace-consumed-byte", 1), ("grace-consumed-byte", 3),
    ("grace-byte-before-poll", 1), ("grace-byte-before-poll", 3),
    ("grace-preemption", 1), ("grace-preemption", 2),
    ("grace-blocked-spawn", 1), ("grace-blocked-spawn", 2),
    ("grace-spawn-failure", 1), ("grace-spawn-failure", 2),
    ("grace-race-list", 1), ("grace-race-list", 2),
    ("before-poll", 1), ("before-poll", 2),
    ("consumer-byte", 1), ("consumer-byte", 2), ("consumer-byte", 3),
    ("grace-byte-before-poll", 4)])
def test_setup_start_failure_leaves_no_hook_or_thread(monkeypatch, caller, fail_at):
    """Thread.start raising RuntimeError leaves no phase hook and no live thread.

    fail_at 1 is the first start (the pause thread, or the watchdog when that
    caller has no pause). A later index is a partial start: every thread that
    did start is finished. consumer-byte 3 and grace-byte-before-poll 4 are the
    result reader, after the consumer is already waiting. Cleanup cancels that
    wait and joins the consumer before either pipe closes.
    """
    from time import monotonic
    original = threading.Thread.start
    seen = {"n": 0}

    def start(self):
        seen["n"] += 1
        if seen["n"] == fail_at:
            raise RuntimeError("start failed")
        return original(self)

    monkeypatch.setattr("tests.unit.core.test_team_queue.threading.Thread.start", start)
    before = {thread.ident for thread in threading.enumerate() if thread.is_alive()}
    with pytest.raises(RuntimeError, match="^start failed$"):
        if caller == "grace-consumed-byte":
            test_rescue_grace_on_consumed_readiness_byte()
        elif caller == "grace-byte-before-poll":
            test_rescue_grace_on_byte_consumed_before_observer_poll()
        elif caller == "grace-preemption":
            test_preemption_between_readiness_wait_and_latch_is_not_a_false_rescue()
        elif caller == "grace-blocked-spawn":
            test_rescue_grace_on_blocked_spawn()
        elif caller == "grace-spawn-failure":
            test_rescue_grace_before_publication_on_spawn_failure("blocked")
        elif caller == "grace-race-list":
            _rescue_grace_on_blocked_list(None)
        elif caller == "before-poll":
            test_is_set_before_helper_poll_is_not_a_false_rescue()
        else:
            test_byte_consumed_before_observer_poll_is_not_a_false_rescue()
    living = {thread.ident for thread in threading.enumerate() if thread.is_alive()}
    assert living <= before
    ready = threading.Event()
    phase = _PhaseStart()
    started = monotonic()
    _latch_ready(ready, phase)
    assert ready.is_set() and phase.before_ready is None and phase.before_poll is None
    assert phase.after_pipe is None and monotonic() - started < 1


def test_valid_pending_intent_stays_recoverable(make_store):
    path, state, _row = _pending_state(make_store)
    before = _write_state(path, state)
    listed = queue.list(make_store, now=101)
    assert listed["reason"] == "unclaim_recovery_required" and listed["exit_code"] == 1
    assert listed["blockers"][0]["reason_text"] == "Waiting"
    assert "--workspace" in listed["blockers"][0]["next_action"]
    assert str(make_store) in listed["blockers"][0]["next_action"]
    assert path.read_bytes() == before
    state.pop("unclaim")
    _write_state(path, state)
    restored = queue.list(make_store, now=102)
    assert not restored["refused"], restored
    assert restored["items"][0]["id"] == "ONE"
    assert "aegis team queue unclaim" not in json.dumps(restored)


def test_concurrent_pending_lists_name_the_same_workspace(make_store):
    path, state, _row = _pending_state(make_store)
    before = _write_state(path, state)
    results = _spawn_race(race_list, [(make_store, 101), (make_store, 102)])
    assert path.read_bytes() == before
    commands = []
    for result in results:
        assert result["reason"] == "unclaim_recovery_required" and result["exit_code"] == 1
        blocker = result["blockers"][0]
        assert (blocker["caller"], blocker["reason_text"]) == ("owner", "Waiting")
        commands.append(blocker["next_action"])
    assert commands[0] == commands[1]
    assert "--workspace" in commands[0] and str(make_store) in commands[0]


@pytest.mark.parametrize("shape", [
    "non-dict", "missing-key", "extra-key", "bad-id", "bad-lane", "bad-revision", "bad-to-revision",
    "bad-lease-oid", "bad-lease-type", "writer-stopped", "released-other", "released-shape",
    "released-without-oid", "reason-length", "reason-multiline", "reason-credential", "caller-length",
    "caller-multiline", "stale-revision", "not-claimed", "lane-mismatch"])
def test_malformed_pending_intent_is_invalid_queue_state(make_store, shape):
    path, state, row = _pending_state(make_store)
    intent = state["unclaim"]
    hostile = "private-value"
    if shape == "non-dict":
        state["unclaim"] = hostile
    elif shape == "missing-key":
        del intent["caller"]
    elif shape == "extra-key":
        intent["note"] = hostile
    elif shape == "bad-id":
        intent["id"] = "../" + hostile
    elif shape == "bad-lane":
        intent["lane"] = "BETA"
    elif shape == "bad-revision":
        intent["revision"] = hostile
    elif shape == "bad-to-revision":
        intent["to_revision"] = hostile
    elif shape == "bad-lease-oid":
        intent["lease_oid"] = hostile
    elif shape == "bad-lease-type":
        intent["lease_oid"] = 1
    elif shape == "writer-stopped":
        intent["writer_stopped"] = hostile
    elif shape == "released-other":
        intent["lease_oid"] = "cd" * 20
        intent["released_lease_ids"] = [hostile]
    elif shape == "released-shape":
        intent["released_lease_ids"] = hostile
    elif shape == "released-without-oid":
        intent["released_lease_ids"] = ["ab" * 20]
    elif shape == "reason-length":
        intent["reason"] = hostile + ("x" * queue.MAX_TEXT)
    elif shape == "reason-multiline":
        intent["reason"] = hostile + "\ntrailer"
    elif shape == "reason-credential":
        intent["reason"] = "token=" + hostile
    elif shape == "caller-length":
        intent["caller"] = hostile + ("c" * 200)
    elif shape == "caller-multiline":
        intent["caller"] = hostile + "\ntrailer"
    elif shape == "stale-revision":
        intent["revision"] = "f" * 64
    elif shape == "not-claimed":
        row["state"] = "queued"
        row["lane"] = None
        row["expires_at"] = None
    elif shape == "lane-mismatch":
        intent["lane"] = "beta"
    else:
        raise AssertionError(shape)
    before = _write_state(path, state)
    listed = queue.list(make_store, now=101)
    again = queue.list(make_store, now=102)
    refused = queue.unclaim(make_store, "ONE", expect="0" * 64, lane="alpha", now=103,
                            caller="owner", writer_stopped=True)
    for result in (listed, again, refused):
        assert result["reason"] == "invalid_queue_state" and result["exit_code"] == 1, result
        rendered = json.dumps(result)
        assert hostile not in rendered and "trailer" not in rendered, rendered
        assert "Waiting" not in rendered and "f" * 64 not in rendered
        if shape == "bad-lane":
            assert "BETA" not in rendered
        if shape == "lane-mismatch":
            assert "beta" not in rendered
        assert "\n" not in rendered
    assert path.read_bytes() == before


def test_malformed_pending_intent_retries_after_repair(make_store):
    path, state, _row = _pending_state(make_store)
    state["unclaim"] = "private-value"
    before = _write_state(path, state)
    results = _spawn_race(race_list, [(make_store, 101), (make_store, 102)])
    assert [result["reason"] for result in results] == ["invalid_queue_state", "invalid_queue_state"]
    assert all("private-value" not in json.dumps(result) for result in results)
    assert path.read_bytes() == before
    repaired = json.loads(before)
    repaired.pop("unclaim")
    _write_state(path, repaired)
    restored = queue.list(make_store, now=103)
    assert not restored["refused"], restored


_PUBLIC_PREDICATES = ("valid_key", "valid_lane", "valid_revision", "check_capabilities", "normalize_branch")
_QUEUE_ARGUMENT_NEXT = "Use the documented queue arguments and the revision returned by list."
_ITEM_NEXT = "Supply a bounded queue item with the documented fields and single-line values."


def _predicate_result(kind, value):
    """One public predicate outcome. Refusal codes stay fixed; values are not echoed."""
    if kind == "key":
        return queue.valid_key(value)
    if kind == "lane":
        return queue.valid_lane(value)
    if kind == "revision":
        return queue.valid_revision(value)
    if kind == "capabilities":
        try:
            checked = queue.check_capabilities(value)
        except queue.QueueRefusal as error:
            assert error.reason == "invalid_item" and str(error) == "invalid_item"
            return error.reason
        assert checked == value
        return "ok"
    if kind == "branch":
        try:
            return queue.normalize_branch(value)
        except queue.QueueRefusal as error:
            assert error.reason == "invalid_arguments" and str(error) == "invalid_arguments"
            assert type(error) is queue.QueueRefusal
            return error.reason
    raise AssertionError(kind)


def _predicate_spy(order, name, real):
    def spy(*args, **kwargs):
        order.append(name)
        return real(*args, **kwargs)

    return spy


def _watch_predicates(monkeypatch):
    """Spy the public predicates through literal module attributes."""
    order = []
    key, lane = queue.valid_key, queue.valid_lane
    revision, capabilities = queue.valid_revision, queue.check_capabilities
    branch = queue.normalize_branch
    monkeypatch.setattr(queue, "valid_key", _predicate_spy(order, "valid_key", key))
    monkeypatch.setattr(queue, "valid_lane", _predicate_spy(order, "valid_lane", lane))
    monkeypatch.setattr(queue, "valid_revision", _predicate_spy(order, "valid_revision", revision))
    monkeypatch.setattr(queue, "check_capabilities", _predicate_spy(order, "check_capabilities", capabilities))
    monkeypatch.setattr(queue, "normalize_branch", _predicate_spy(order, "normalize_branch", branch))
    return order


def _refuse_workspace_io(monkeypatch):
    def unavailable(*args, **kwargs):
        pytest.fail("field validation must finish before workspace IO")

    # descriptor_supported is the public probe _root calls before any descriptor I/O.
    monkeypatch.setattr(queue, "descriptor_supported", unavailable)


def _assert_fixed_refusal(result, reason, action):
    rendered = json.dumps(result)
    assert result["reason"] == reason and result["exit_code"] == 2 and result["refused"] is True
    assert result["next_action"] == action and result["status"] == "refused"
    assert "\n" not in rendered and "\r" not in rendered
    assert "private-value" not in rendered and "injected" not in rendered
    assert "private-value injected" not in rendered and "private-valueinjected" not in rendered
    return rendered


def test_field_predicates_are_one_public_source():
    for name in _PUBLIC_PREDICATES:
        assert name in queue.__all__
    assert queue._key is queue.valid_key
    assert queue._lane is queue.valid_lane
    assert queue._branch_name is queue.normalize_branch
    assert queue.valid_key("ONE") is True and queue.valid_key("A" * 64) is True
    assert queue.valid_key("A" * 65) is False and queue.valid_key("bad id") is False
    assert queue.valid_key("ONE\ninjected") is False and queue.valid_key("") is False
    assert queue.valid_key(None) is False and queue.valid_key(1) is False
    assert queue.valid_lane("alpha") is True and queue.valid_lane("Alpha") is False
    assert queue.valid_lane("a..b") is False and queue.valid_lane("alpha.lock") is False
    assert queue.valid_lane("a" * 64) is False and queue.valid_lane("alpha\ninjected") is False
    assert queue.valid_revision("a" * 64) is True and queue.valid_revision("ab" * 32) is True
    assert queue.valid_revision("A" * 64) is False and queue.valid_revision("a" * 63) is False
    assert queue.valid_revision("a" * 63 + "\n") is False and queue.valid_revision("g" * 64) is False
    assert queue.valid_revision(None) is False and queue.valid_revision(b"a" * 64) is False
    assert queue.check_capabilities(["core", "review"]) == ["core", "review"]
    assert queue.check_capabilities(["c" + str(i) for i in range(queue.MAX_FIELDS)])
    with pytest.raises(queue.QueueRefusal, match="^invalid_item$"):
        queue.check_capabilities(["c" + str(i) for i in range(queue.MAX_FIELDS + 1)])
    with pytest.raises(queue.QueueRefusal, match="^invalid_item$"):
        queue.check_capabilities(["core", "core"])
    with pytest.raises(queue.QueueRefusal, match="^invalid_item$"):
        queue.check_capabilities(("core",))
    with pytest.raises(queue.QueueRefusal, match="^invalid_item$"):
        queue.check_capabilities(["bad id"])
    with pytest.raises(queue.QueueRefusal, match="^invalid_item$"):
        queue.check_capabilities(["core\ninjected"])
    assert queue.normalize_branch(None) is None
    assert queue.normalize_branch("lane/alpha") == "lane/alpha"
    assert queue.normalize_branch("refs/heads/lane/alpha") == "lane/alpha"
    for branch in ("refs/tags/private-value", "refs/heads/HEAD", "HEAD", "refs/heads/",
                   "private-value topic", "private-value\ninjected", "", 1):
        with pytest.raises(queue.QueueRefusal, match="^invalid_arguments$") as caught:
            queue.normalize_branch(branch)
        assert caught.value.reason == "invalid_arguments"
        assert "private-value" not in str(caught.value) and "injected" not in str(caught.value)
        assert "\n" not in str(caught.value)


def test_public_predicates_are_stable_across_threads():
    cases = (
        ("key", "ONE", True), ("key", "bad id", False), ("key", "ONE\ninjected", False),
        ("lane", "alpha", True), ("lane", "a..b", False), ("lane", "alpha.lock", False),
        ("revision", "a" * 64, True), ("revision", "A" * 64, False), ("revision", None, False),
        ("capabilities", ["core", "review"], "ok"), ("capabilities", ["core", "core"], "invalid_item"),
        ("capabilities", ["core\ninjected"], "invalid_item"),
        ("branch", None, None), ("branch", "refs/heads/lane/alpha", "lane/alpha"),
        ("branch", "refs/tags/private-value", "invalid_arguments"),
        ("branch", "private-value topic", "invalid_arguments"),
        ("branch", "private-value\ninjected", "invalid_arguments"),
    )
    expected = [_predicate_result(kind, value) == wanted for kind, value, wanted in cases]

    def batch(_index):
        return [_predicate_result(kind, value) == wanted for kind, value, wanted in cases]

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert list(pool.map(batch, range(8))) == [expected] * 8


@pytest.mark.parametrize("identifier,revision,lane", [
    ("bad id", "a" * 64, "alpha"),
    ("ONE\ninjected", "a" * 64, "alpha"),
    ("", "a" * 64, "alpha"),
    ("A" * 65, "a" * 64, "alpha"),
    ("ONE", "A" * 64, "alpha"),
    ("ONE", "a" * 63, "alpha"),
    ("ONE", "a" * 63 + "\ninjected", "alpha"),
    ("ONE", "g" * 64, "alpha"),
    ("ONE", None, "alpha"),
    ("ONE", "a" * 64, "a..b"),
    ("ONE", "a" * 64, "alpha.lock"),
    ("ONE", "a" * 64, "Alpha"),
    ("ONE", "a" * 64, "alpha\ninjected"),
    ("ONE", "a" * 64, ""),
], ids=["spaced-id", "multiline-id", "empty-id", "long-id", "upper-revision", "short-revision",
        "multiline-revision", "nonhex-revision", "revision-type", "parent-lane", "lock-lane",
        "upper-lane", "multiline-lane", "empty-lane"])
def test_malformed_claim_fields_share_predicates_before_io(monkeypatch, identifier, revision, lane):
    key_ok, revision_ok = queue.valid_key(identifier), queue.valid_revision(revision)
    order = _watch_predicates(monkeypatch)
    _refuse_workspace_io(monkeypatch)
    result = queue.claim("/workspace", identifier, expect=revision, lane=lane,
                         capabilities=["core"], branch="lane/alpha", now=100)
    _assert_fixed_refusal(result, "invalid_arguments", _QUEUE_ARGUMENT_NEXT)
    assert order and order[0] == "valid_key"
    if not key_ok:
        assert order == ["valid_key"]
    elif not revision_ok:
        assert order == ["valid_key", "valid_revision"]
    else:
        assert order[:4] == ["valid_key", "valid_revision", "check_capabilities", "valid_lane"]
        assert "normalize_branch" not in order


@pytest.mark.parametrize("branch", ["refs/tags/private-value", "refs/remotes/origin/x", "HEAD",
    "refs/heads/HEAD", "refs/heads/", "private-value topic", "private-value\ninjected", "", 1],
    ids=["tags", "remote", "head", "heads-head", "empty-name", "spaces", "multiline", "empty", "type"])
def test_invalid_branch_uses_public_normalizer_before_io(monkeypatch, branch):
    order = _watch_predicates(monkeypatch)
    _refuse_workspace_io(monkeypatch)
    result = queue.claim("/workspace", "ONE", expect="a" * 64, lane="alpha", capabilities=["core"],
                         branch=branch, now=100)
    _assert_fixed_refusal(result, "invalid_arguments", _QUEUE_ARGUMENT_NEXT)
    assert order[-1] == "normalize_branch"
    assert queue.normalize_branch("refs/heads/lane/alpha") == "lane/alpha"


def test_duplicate_capabilities_precede_lane_branch_and_io(monkeypatch):
    order = _watch_predicates(monkeypatch)
    _refuse_workspace_io(monkeypatch)
    result = queue.claim("/workspace", "ONE", expect="a" * 64, lane="a..b", capabilities=["core", "core"],
                         branch="refs/tags/private-value", now=100)
    _assert_fixed_refusal(result, "invalid_arguments", _QUEUE_ARGUMENT_NEXT)
    assert order == ["valid_key", "valid_revision", "check_capabilities"]
    listed = queue.list("/workspace", capabilities=["core", "core"], now=100)
    _assert_fixed_refusal(listed, "invalid_arguments", _QUEUE_ARGUMENT_NEXT)
    assert order[-1] == "check_capabilities"
    added = queue.add("/workspace", item(capabilities=["core", "core"]), now=100)
    _assert_fixed_refusal(added, "invalid_item", _ITEM_NEXT)


def test_invalid_ttl_precedes_branch_normalization(monkeypatch):
    order = _watch_predicates(monkeypatch)
    _refuse_workspace_io(monkeypatch)
    result = queue.claim("/workspace", "ONE", expect="a" * 64, lane="alpha", capabilities=["core"],
                         branch="refs/tags/private-value", ttl_s=0, now=100)
    _assert_fixed_refusal(result, "invalid_arguments", _QUEUE_ARGUMENT_NEXT)
    assert "normalize_branch" not in order and "valid_lane" in order


@pytest.mark.parametrize("verb", ["claim", "release", "unclaim", "done"])
def test_mutation_verbs_use_public_key_before_io(monkeypatch, verb):
    order = _watch_predicates(monkeypatch)
    _refuse_workspace_io(monkeypatch)
    arguments = {"expect": "a" * 64, "now": 100}
    if verb == "claim":
        arguments.update(lane="alpha", capabilities=["core"])
    elif verb == "unclaim":
        arguments.update(lane="alpha", writer_stopped=True, reason="private-value\ninjected")
    elif verb == "done":
        arguments.update(lane="alpha")
    result = getattr(queue, verb)("/workspace", "bad id", **arguments)
    _assert_fixed_refusal(result, "invalid_arguments", _QUEUE_ARGUMENT_NEXT)
    assert order == ["valid_key"]


def test_capability_refusal_keeps_caller_category(monkeypatch):
    _refuse_workspace_io(monkeypatch)
    secret = "sk-" + "a" * 24
    added = queue.add("/workspace", item(capabilities=[secret]), now=100)
    claimed = queue.claim("/workspace", "ONE", expect="a" * 64, lane="alpha",
                          capabilities=[secret], now=100)
    listed = queue.list("/workspace", capabilities=[secret], now=100)
    assert added["reason"] == "invalid_item" and added["exit_code"] == 2
    assert claimed["reason"] == "invalid_arguments" and claimed["exit_code"] == 2
    assert listed["reason"] == "invalid_arguments" and listed["exit_code"] == 2
    rendered = json.dumps((added, claimed, listed))
    assert secret not in rendered and "\n" not in rendered


def test_valid_predicates_hit_unsupported_platform_probe(tmp_path, monkeypatch):
    probed = []

    def unsupported():
        probed.append("platform")
        return False

    monkeypatch.setattr(queue, "descriptor_supported", unsupported)
    assert queue.valid_key("ONE") and queue.valid_lane("alpha") and queue.valid_revision("a" * 64)
    assert queue.check_capabilities(["core"]) == ["core"]
    assert queue.normalize_branch("refs/heads/lane/alpha") == "lane/alpha"
    result = queue.claim(tmp_path, "ONE", expect="a" * 64, lane="alpha", capabilities=["core"],
                         branch="refs/heads/lane/alpha", now=100)
    assert result["reason"] == "unsupported_platform" and result["exit_code"] == 1
    assert probed == ["platform"]
    assert "refs/heads/lane/alpha" not in json.dumps(result)
    assert result["next_action"]


def test_predicate_failures_leave_state_and_retry(make_store):
    revision = add(make_store)
    path = make_store / ".aegis" / "state" / "team-queue.json"
    before = path.read_bytes()
    refusals = [
        {"identifier": "bad id"},
        {"identifier": "ONE\ninjected"},
        {"expect": "A" * 64},
        {"expect": "a" * 63 + "\ninjected"},
        {"lane": "a..b"},
        {"lane": "alpha\ninjected"},
        {"capabilities": ["core", "core"]},
        {"branch": "refs/tags/private-value"},
        {"branch": "private-value topic"},
        {"branch": "private-value\ninjected"},
    ]
    for override in refusals:
        arguments = {"identifier": "ONE", "expect": revision, "lane": "alpha", "capabilities": ["core"],
                     "branch": "lane/alpha", "now": 101}
        arguments.update(override)
        identifier = arguments.pop("identifier")
        result = queue.claim(make_store, identifier, **arguments)
        _assert_fixed_refusal(result, "invalid_arguments", _QUEUE_ARGUMENT_NEXT)
        assert path.read_bytes() == before
    claimed = queue.claim(make_store, "ONE", expect=revision, lane="alpha", capabilities=["core"],
                          branch="refs/heads/lane/alpha", now=101)
    assert not claimed["refused"], claimed
    assert claimed["item"]["branch"] == "lane/alpha"
    released = queue.release(make_store, "ONE", expect=claimed["item"]["revision"], lane="alpha", now=102)
    assert not released["refused"], released
    again = queue.claim(make_store, "ONE", expect=released["item"]["revision"], lane="alpha",
                        capabilities=["core", "review"], branch="lane/alpha", now=103)
    assert not again["refused"] and again["item"]["branch"] == "lane/alpha"


def race_public_predicate_claim(arguments):
    root, revision, mode = arguments
    if mode == "accept":
        result = queue.claim(root, "ONE", expect=revision, lane="alpha", capabilities=["core"],
                             branch="refs/heads/lane/alpha", ttl_s=10, now=101)
    elif mode == "id":
        result = queue.claim(root, "bad id", expect=revision, lane="alpha", capabilities=["core"], now=101)
    elif mode == "revision":
        result = queue.claim(root, "ONE", expect="A" * 64, lane="alpha", capabilities=["core"], now=101)
    elif mode == "lane":
        result = queue.claim(root, "ONE", expect=revision, lane="alpha\ninjected", capabilities=["core"], now=101)
    elif mode == "capabilities":
        result = queue.claim(root, "ONE", expect=revision, lane="alpha", capabilities=["core", "core"], now=101)
    elif mode == "branch":
        result = queue.claim(root, "ONE", expect=revision, lane="alpha", capabilities=["core"],
                             branch="private-value\ninjected", now=101)
    else:
        raise AssertionError(mode)
    item_view = result.get("item")
    return {"refused": result["refused"], "reason": result.get("reason"), "exit_code": result.get("exit_code"),
            "branch": None if item_view is None else item_view.get("branch")}


def test_concurrent_predicate_refusals_leave_one_claim(make_store):
    revision = add(make_store)
    modes = ["accept", "id", "revision", "lane", "capabilities", "branch"]
    results = _spawn_race(race_public_predicate_claim, [(make_store, revision, mode) for mode in modes])
    rendered = json.dumps(results)
    assert "private-value" not in rendered and "injected" not in rendered and "\n" not in rendered
    refused = [row for row in results if row["refused"]]
    accepted = [row for row in results if not row["refused"]]
    assert [row["reason"] for row in refused] == ["invalid_arguments"] * 5
    assert [row["exit_code"] for row in refused] == [2] * 5
    assert accepted == [{"refused": False, "reason": None, "exit_code": 0, "branch": "lane/alpha"}]
    stored = queue.list(make_store, now=102)["items"][0]
    assert stored["branch"] == "lane/alpha" and stored["state"] == "claimed"
    retry = queue.claim(make_store, "ONE", expect=stored["revision"], lane="alpha",
                        capabilities=["core"], branch="lane/alpha", now=112)
    assert not retry["refused"] and retry["item"]["branch"] == "lane/alpha"


def release_checkout(root):
    profile = root / ".aegis" / "team" / "profile.json"
    profile.parent.mkdir()
    profile.write_text(json.dumps({"version": 1, "policy": {"landing": {"target_branch": "delivery"}},
                                   "run_config": {"limits": {"writers_max": 2}}}), encoding="utf-8")
    owned_git(root, "symbolic-ref", "HEAD", "refs/heads/delivery")
    (root / "tests").mkdir()
    (root / "src").mkdir()
    owned_commit(root, "tests/test_release.py", b"def test_release():\n    pass\n")
    owned_commit(root, "src/ready.py", b"# existing\n")


def release_item(identifier="READY", *, paths=None, new_paths=(), selectors=None, **fields):
    writes = ["src/ready.py"] if paths is None else paths
    requested = ["tests/test_release.py::test_release"] if selectors is None else selectors
    return item(identifier, **{"brief_paths": writes, "hold_until": [{"kind": "release", "paths": writes,
                        "new_paths": list(new_paths), "selectors": requested}], **fields})


def test_claim_evaluates_release_against_configured_target(make_store):
    root = make_store
    release_checkout(root)
    owned_git(root, "checkout", "-qb", "scratch")
    owned_commit(root, "src/later.py", b"# only on scratch\n")
    value = release_item(paths=["src/later.py", "src/new.py"], new_paths=["src/new.py"])
    queued = queue.add(root, value, now=100)
    assert queued["refused"] is False, queued
    revision = queued["item"]["revision"]
    state = root / ".aegis" / "state" / "team-queue.json"
    before = state.read_bytes()
    refused = claim(root, revision, "READY")
    assert refused["reason"] == "blocked"
    assert [block["reason"] for block in refused["blockers"]] == ["release_paths_missing"]
    assert refused["blockers"][0]["paths"] == ["src/later.py"]
    assert refused["blockers"][0]["next_action"] and state.read_bytes() == before
    automatic = queue.claim_next(root, lane="alpha", capabilities=["core"], now=101)
    assert automatic["reason"] == "no_matching_item"
    assert automatic["blockers"] == [{**refused["blockers"][0], "candidate_id": "READY"}]
    assert state.read_bytes() == before
    owned_git(root, "branch", "-f", "delivery", "scratch")
    result = claim(root, revision, "READY")
    assert result["refused"] is False and result["item"]["state"] == "claimed"
    assert result["item"]["revision"] != revision and state.read_bytes() != before
    renewed = queue.claim_next(root, lane="beta", capabilities=["core"], now=111)
    assert renewed["refused"] is False and renewed["item"]["lane"] == "beta"
    assert renewed["item"]["revision"] != result["item"]["revision"]


@pytest.mark.parametrize("mode,reason", [
    ("no-target", "release_target_unavailable"), ("no-brief", "release_brief_missing"),
    ("mismatch", "release_brief_mismatch"), ("no-selectors", "release_selectors_missing"),
    ("missing-selector", "release_selectors_unavailable"), ("already-exists", "release_new_paths_occupied"),
    ("file-parent", "release_new_paths_occupied"), ("after", "after"),
])
@pytest.mark.parametrize("automatic", [False, True])
def test_release_claim_refusals_leave_queue_bytes(make_store, mode, reason, automatic):
    root = make_store
    release_checkout(root)
    value = release_item()
    condition = value["hold_until"][0]
    if mode == "no-target":
        owned_git(root, "branch", "-m", "renamed")
    elif mode == "no-brief":
        del value["brief_paths"]
    elif mode == "mismatch":
        value["brief_paths"] = ["src/extra.py"]
    elif mode == "no-selectors":
        condition["selectors"] = []
    elif mode == "missing-selector":
        condition["selectors"] = ["tests/test_absent.py"]
    elif mode == "already-exists":
        condition["new_paths"] = ["src/ready.py"]
    elif mode == "file-parent":
        value = release_item(paths=["src/ready.py/child.py"], new_paths=["src/ready.py/child.py"])
    else:
        value["after"] = ["DEPENDENCY"]
    added = queue.add(root, value, now=100)
    assert added["refused"] is False, added
    state = root / ".aegis" / "state" / "team-queue.json"
    before = state.read_bytes()
    if automatic:
        result = queue.claim_next(root, lane="alpha", capabilities=["core"], now=101)
    else:
        result = claim(root, added["item"]["revision"], "READY")
    assert result["reason"] == ("no_matching_item" if automatic else "blocked")
    assert [block["reason"] for block in result["blockers"]] == [reason]
    assert result["blockers"][0]["next_action"] and state.read_bytes() == before


def test_claim_next_skips_refused_candidates_under_competing_writers(make_store):
    root = make_store
    release_checkout(root)
    candidates = [release_item("A-MISSING", paths=["src/absent.py"]), release_item("B-FIRST"),
                  release_item("C-SECOND")]
    for value in candidates:
        assert queue.add(root, value, now=100)["refused"] is False
    state = root / ".aegis" / "state" / "team-queue.json"
    before = json.loads(state.read_bytes())
    start = threading.Barrier(2, timeout=5)

    def select(lane):
        start.wait()
        return queue.claim_next(root, lane=lane, capabilities=["core"], now=101)

    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = [executor.submit(select, lane) for lane in ("alpha", "beta")]
        outcomes = [pending.result(timeout=15) for pending in outcomes]
    claimed = next(outcome for outcome in outcomes if not outcome["refused"])
    refused = next(outcome for outcome in outcomes if outcome["refused"])
    assert claimed["item"]["id"] == "B-FIRST"
    assert refused["reason"] == "no_matching_item"
    assert {block["reason"] for block in refused["blockers"]} == {"release_paths_missing", "scope_overlap"}
    after = json.loads(state.read_bytes())
    assert after["items"]["A-MISSING"] == before["items"]["A-MISSING"]
    assert after["items"]["C-SECOND"] == before["items"]["C-SECOND"]
    assert after["items"]["B-FIRST"]["state"] == "claimed"


def test_release_claim_rejects_multiline_and_repeated_hold(make_store):
    root = make_store
    malformed = release_item(selectors=["tests/test_release.py\nprivate-input"])
    doubled = release_item()
    doubled["hold_until"] *= 2
    for value in (malformed, doubled):
        result = queue.add(root, value, now=100)
        assert result["reason"] == "invalid_item" and result["next_action"]
        assert "private-input" not in json.dumps(result)
    assert not (root / ".aegis" / "state" / "team-queue.json").exists()


@pytest.mark.parametrize("holder", ["alpha", "beta"])
def test_release_claim_retries_after_covering_repository_lease(make_store, holder):
    root = make_store
    release_checkout(root)
    queued = queue.add(root, release_item(), now=100)
    assert queued["refused"] is False, queued
    revision = queued["item"]["revision"]
    lease = team.claim(root, holder, ["src/**"], owner="peer", now=100, ttl_s=10)
    state = root / ".aegis" / "state" / "team-queue.json"
    before = state.read_bytes()
    refused = claim(root, revision, "READY")
    assert refused["reason"] == "lease_overlap_wait" and refused["wait_until"] == 110
    assert refused["blockers"][0]["lane"] == holder and refused["blockers"][0]["next_action"]
    assert state.read_bytes() == before
    team.release(root, holder, lease.oid, caller="peer")
    assert claim(root, revision, "READY", now=102)["refused"] is False


def test_release_target_drift_restores_exact_queue_bytes(make_store):
    root = make_store
    release_checkout(root)
    owned_git(root, "checkout", "-qb", "scratch")
    owned_git(root, "rm", "--", "src/ready.py")
    owned_git(root, "commit", "-qm", "drop approved path")
    queued = queue.add(root, release_item(), now=100)
    assert queued["refused"] is False, queued
    revision = queued["item"]["revision"]
    state = root / ".aegis" / "state" / "team-queue.json"
    before = state.read_bytes()
    write = queue.atomic_write_bytes
    moved = []

    def move_target_after_write(target, raw, **kwargs):
        write(target, raw, **kwargs)
        if target == state and not moved:
            owned_git(root, "branch", "-f", "delivery", "scratch")
            moved.append(True)

    with queue_patch.object(queue, "atomic_write_bytes", move_target_after_write):
        refused = claim(root, revision, "READY")
    assert moved and refused["reason"] == "claim_inputs_changed"
    assert refused["next_action"] == "The landing target changed. Recheck the release evidence and retry."
    assert state.read_bytes() == before
    assert claim(root, revision, "READY")["blockers"][0]["reason"] == "release_paths_missing"


def test_release_claim_refuses_link_selectors_and_link_parents(make_store):
    root = make_store
    release_checkout(root)
    symlink_or_skip(root / "tests", root / "src" / "linked", target_is_directory=True)
    symlink_or_skip(root / "tests" / "test_release.py", root / "tests" / "test_link.py")
    owned_git(root, "add", "--", "src/linked", "tests/test_link.py")
    owned_git(root, "commit", "-qm", "record links")
    value = release_item(paths=["src/linked/new.py"], new_paths=["src/linked/new.py"],
                         selectors=["tests/test_link.py"])
    added = queue.add(root, value, now=100)
    assert added["refused"] is False, added
    state = root / ".aegis" / "state" / "team-queue.json"
    before = state.read_bytes()
    refused = claim(root, added["item"]["revision"], "READY")
    assert [block["reason"] for block in refused["blockers"]] == [
        "release_new_paths_occupied", "release_selectors_unavailable"]
    assert state.read_bytes() == before


def test_claim_next_unsupported_platform(tmp_path, monkeypatch):
    monkeypatch.setattr(queue, "descriptor_supported", lambda: False)
    result = queue.claim_next(tmp_path, lane="alpha", capabilities=["core"], now=101)
    assert result["reason"] == "unsupported_platform" and result["exit_code"] == 1
    assert result["next_action"] and not (tmp_path / ".aegis").exists()


@pytest.mark.parametrize("automatic", [False, True], ids=["claim", "claim-next"])
@pytest.mark.parametrize("case,selector,blocker", [
    ("missing-function", "tests/test_release.py::test_missing", "release_selector_node_unavailable"),
    ("missing-class", "tests/test_release.py::TestMissing", "release_selector_node_unavailable"),
    ("missing-method", "tests/test_release.py::TestRelease::test_missing", "release_selector_node_unavailable"),
    ("parameter-case", "tests/test_release.py::test_release[case]", "release_selector_node_unavailable"),
    ("oversized", "tests/test_release.py::test_release", "release_selector_node_unavailable"),
    ("unparsable", "tests/test_release.py::test_release", "release_selector_node_unavailable"),
    ("unreadable", "tests/test_release.py::test_release", "release_selector_node_unavailable"),
    ("function", "tests/test_release.py::test_release", None),
    ("class", "tests/test_release.py::TestRelease", None),
    ("method", "tests/test_release.py::TestRelease::test_method", None),
    ("file", "tests/test_release.py", None),
    ("directory", "tests", None),
    ("directory-node", "tests::test_release", "release_selectors_unavailable"),
], ids=lambda value: value)
def test_release_claim_selector_evidence(make_store, automatic, case, selector, blocker):
    root = make_store
    release_checkout(root)
    source = (b"def test_release():\n    pass\n\n"
              b"class TestRelease:\n    def test_method(self):\n        pass\n\n"
              b"raise RuntimeError('selector source must never execute')\n")
    if case == "oversized":
        source += b"#" + b"x" * (1024 * 1024) + b"\n"
    if case in ("unparsable", "file", "directory"):
        source += b"def missing_colon()\n    pass\n"
    owned_commit(root, "tests/test_release.py", source)
    if case == "unreadable":
        oid = owned_git(root, "rev-parse", "HEAD:tests/test_release.py").strip().decode("ascii")
        (root / ".git" / "objects" / oid[:2] / oid[2:]).unlink()
    added = queue.add(root, release_item(selectors=[selector]), now=100)
    assert added["refused"] is False, added
    state = root / ".aegis" / "state" / "team-queue.json"
    before = state.read_bytes()
    result = (queue.claim_next(root, lane="alpha", capabilities=["core"], now=101) if automatic else
              claim(root, added["item"]["revision"], "READY"))
    if blocker is None:
        assert result["refused"] is False and result["item"]["state"] == "claimed"
        assert state.read_bytes() != before
        return
    assert result["refused"] is True, result
    assert result["reason"] == ("no_matching_item" if automatic else "blocked")
    assert [entry["reason"] for entry in result["blockers"]] == [blocker]
    entry = result["blockers"][0]
    assert entry["selectors"] == [selector]
    if blocker == "release_selector_node_unavailable":
        assert entry["next_action"] == "Correct the test node selector or use the test file selector."
    assert state.read_bytes() == before and queue.read_assignments(root, now=102) == {}


@pytest.mark.parametrize("automatic", [False, True], ids=["claim", "claim-next"])
def test_release_claim_node_requires_landing_tip_and_can_retry(make_store, automatic):
    root = make_store
    release_checkout(root)
    owned_git(root, "checkout", "-qb", "scratch")
    owned_commit(root, "tests/test_release.py", b"def test_on_scratch():\n    pass\n")
    added = queue.add(root, release_item(selectors=["tests/test_release.py::test_on_scratch"]), now=100)
    assert added["refused"] is False, added
    state = root / ".aegis" / "state" / "team-queue.json"
    before = state.read_bytes()

    def attempt():
        if automatic:
            return queue.claim_next(root, lane="alpha", capabilities=["core"], now=101)
        return claim(root, added["item"]["revision"], "READY")

    refused = attempt()
    assert refused["refused"] is True, refused
    assert [entry["reason"] for entry in refused["blockers"]] == ["release_selector_node_unavailable"]
    assert state.read_bytes() == before and queue.read_assignments(root, now=102) == {}
    owned_git(root, "branch", "-f", "delivery", "scratch")
    result = attempt()
    assert result["refused"] is False and result["item"]["state"] == "claimed"


@pytest.mark.parametrize("automatic", [False, True], ids=["claim", "claim-next"])
def test_release_claim_node_does_not_emit_parser_warnings(make_store, automatic, recwarn):
    root = make_store
    release_checkout(root)
    source = b"def test_release():\n    pass\n" + br'pattern = "\q"' + b"\n"
    owned_commit(root, "tests/test_release.py", source)
    added = queue.add(root, release_item(), now=100)
    assert added["refused"] is False, added
    result = (queue.claim_next(root, lane="alpha", capabilities=["core"], now=101) if automatic else
              claim(root, added["item"]["revision"], "READY"))
    assert result["refused"] is False and result["item"]["state"] == "claimed", result
    assert not recwarn.list


def installed_condition(revision, identifier="X"):
    return {"kind": "installed", "item_id": identifier, "installed_revision": revision}


def install_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


class Installer:
    """Owner boundary for a real temporary deployment, separate from the checkout."""
    deployment_id = "production"
    fresh = True
    limits = (8, 4096, 8192, 10)

    def __init__(self, root, revision, claim_revision):
        self.workspace = root
        self.home = root.parent / "home"
        self.release = root.parent / "generation"
        self.pointer = root.parent / "active"
        self.plan = dict(operation_id="install-1", item_id="X", installed_revision=revision,
                         claim_revision=claim_revision, lane="alpha", branch="delivery",
                         target_ref="refs/heads/delivery", generation=1, previous_id=None,
                         deployment_id=self.deployment_id, inputs_sha256=hashlib.sha256(b"review").hexdigest(),
                         tree_oid=owned_git(root, "rev-parse", "HEAD^{tree}").strip().decode(),
                         item_sha256=hashlib.sha256(install_json(item("X"))).hexdigest(),
                         manifest=[["app", 0o600, 4, hashlib.sha256(b"live").hexdigest()]])
        self.approved = True
        self.settled = False
        self.busy = self.unreadable = False
        self.after_read = None
        self.lock = threading.Lock()

    @contextmanager
    def locked(self, operation_id):
        if self.busy or not self.lock.acquire(timeout=10):
            raise TimeoutError
        try:
            yield self.plan if self.approved and operation_id == self.plan["operation_id"] else None
        finally:
            self.lock.release()

    def activate(self):
        self.release.mkdir(exist_ok=True)
        app = self.release / "app"
        app.write_bytes(b"live")
        app.chmod(0o600)
        identity = {key: self.plan[key] for key in (
            "generation", "operation_id", "installed_revision", "tree_oid", "deployment_id", "target_ref")}
        self.pointer.write_bytes(install_json(dict(identity, activated_at=1700000000)))

    @contextmanager
    def read_active(self):
        def files():
            for path in sorted(self.release.iterdir()):
                with path.open("rb") as stream:
                    yield path.name, path.stat().st_mode & 0o777, stream
        if self.unreadable:
            raise TimeoutError("private diagnostic")
        streams = files()
        try:
            yield json.loads(self.pointer.read_bytes()), streams
        finally:
            streams.close()
        if self.after_read is not None:
            self.after_read()

    @property
    def recorder(self):
        return queue.install_recorder(self.workspace, source=self)

    @property
    def head(self):
        return self.home / ".config/aegis/team-installs" / self.plan["scope_id"] / "head.json"

    @property
    def slot(self):
        return self.head.with_name(json.loads(self.head.read_bytes())["slot"] + ".json")

    def prepare(self):
        result = self.recorder.prepare(self.plan["operation_id"], expect_current=self.plan["previous_id"])
        assert result["status"] == "prepared", result
        self.binding = result["binding_id"]
        return self.binding

    def confirm(self):
        return self.recorder.confirm(self.plan["operation_id"], expect_binding=self.binding)


def start_install(root, monkeypatch):
    release_checkout(root)
    revision = owned_git(root, "rev-parse", "HEAD").strip().decode()
    result = queue.add(root, item("READY", paths=["docs/**"], hold_until=[installed_condition(revision)]))
    assert result["refused"] is False, result
    queued = add(root, "X")
    claimed = queue.claim(root, "X", expect=queued, lane="alpha", branch="delivery", capabilities=["core"])
    assert not claimed["refused"], claimed
    source = Installer(root, revision, claimed["item"]["revision"])
    assert source.recorder.enroll()["reason"] == "install_unapproved"
    monkeypatch.setattr("aegis_core.team_install_receipts.owner_source", lambda workspace: source)
    monkeypatch.setattr("aegis_core.team_install_receipts.account_home", lambda: source.home)
    assert_install_blocked(source, "install_missing")
    enrollment = source.recorder.enroll()
    assert enrollment["status"] == "enrolled", enrollment
    source.plan["scope_id"] = enrollment["scope_id"]
    source.fresh = False
    return source


def install_state(source):
    return source.workspace / ".aegis/state/team-queue.json"


def install_rows(observation):
    return {row["id"]: row for row in observation["items"]}


def install_claim(root, automatic):
    options = dict(lane="beta", capabilities=["core"], branch="delivery")
    if automatic:
        return queue.claim_next(root, **options)
    revision = install_rows(queue.list(root))["READY"]["revision"]
    return queue.claim(root, "READY", expect=revision, **options)


def assert_install_blocked(source, cause):
    root = source.workspace
    before = install_state(source).read_bytes()
    observed = queue.list(root)
    held = install_rows(observed)["READY"]
    assert not held["conditions_met"]
    blocker, = held["blockers"]
    assert blocker["cause"] == cause and blocker["next_action"], blocker
    assert blocker["reason"] == "installed" and blocker["item_id"] == "X"
    assert blocker["installed_revision"] == held["hold_until"][0]["installed_revision"]
    assert install_rows(queue.audit(root))["READY"]["blockers"] == [blocker]
    fingerprint = observed["claimable_fingerprint"]
    assert queue.list(root, view="fingerprint")["claimable_fingerprint"] == fingerprint
    direct = install_claim(root, False)
    assert direct["reason"] == "blocked" and direct["blockers"] == [blocker], direct
    automatic = install_claim(root, True)
    assert automatic["reason"] == "no_matching_item", automatic
    assert automatic["blockers"] == [dict(blocker, candidate_id="READY")]
    assert install_state(source).read_bytes() == before
    return fingerprint


def record_install(source):
    source.prepare()
    source.activate()
    result = source.confirm()
    assert result["status"] == "recorded", result
    return result["receipt_id"]


def test_installed_only_matches_bound_item_and_revision(make_store, monkeypatch):
    root = make_store
    source = start_install(root, monkeypatch)
    before = install_state(source).read_bytes()
    missing = assert_install_blocked(source, "install_missing")
    binding = source.prepare()
    assert source.recorder.prepare("install-1", expect_current=None) == {
        "status": "replayed", "binding_id": binding}
    assert source.confirm()["reason"] == "install_unconfirmed"
    pending = assert_install_blocked(source, "install_pending")
    assert pending != missing
    source.activate()
    result = source.confirm()
    assert result["status"] == "recorded", result
    assert source.confirm() == {"status": "replayed", "receipt_id": result["receipt_id"]}
    assert queue.list(root)["claimable_fingerprint"] not in (pending, missing)
    assert install_rows(queue.audit(root))["READY"]["conditions_met"]
    assert install_state(source).read_bytes() == before
    add(root, "A", paths=["docs/**"], hold_until=[installed_condition("1" * 40)])
    add(root, "B", paths=["docs/**"], hold_until=[installed_condition(source.plan["installed_revision"], "Y")])
    chosen = install_claim(root, True)
    assert chosen["item"]["id"] == "READY" and chosen["item"]["conditions_met"], chosen
    assert [(b["candidate_id"], b["cause"]) for b in chosen["skipped_blockers"]] == [
        ("A", "install_wrong_revision"), ("B", "install_missing")]
    released = queue.release(root, "READY", lane="beta", expect=chosen["item"]["revision"])
    assert released["item"]["conditions_met"]
    assert install_claim(root, False)["item"]["state"] == "claimed"


def test_installed_schema_rejects_unpinned_or_ambiguous_input(make_store):
    root = make_store
    valid = installed_condition("a" * 40)
    for holds in [["installed:X"], [{"kind": "installed", "item_id": "X"}],
                  [dict(valid, extra=True)], [dict(valid, item_id="ONE")], [dict(valid, item_id="../X")],
                  [valid, installed_condition("b" * 40)], *[[installed_condition(value)] for value in
                  (None, 1, "0" * 40, "a" * 12, "b" * 65, "B" * 64, "c" * 40 + "\n")]]:
        assert queue.add(root, item(hold_until=holds))["reason"] == "invalid_item"
    add(root, hold_until=[valid, installed_condition("a" * 64, "Y")])
    assert {b["cause"] for b in queue.list(root)["items"][0]["blockers"]} == {"install_unavailable"}


def test_install_unsupported_platform(tmp_path, monkeypatch):
    monkeypatch.setattr(queue, "descriptor_supported", lambda: False)
    assert queue.install_recorder(tmp_path, source=None).enroll()["reason"] == "install_unavailable"
    assert queue.add(tmp_path, item(hold_until=[installed_condition("a" * 40)]))["reason"] == "unsupported_platform"


@pytest.mark.parametrize("fault", ["missing", "bytes", "extra", "mode", "revision", "tree", "timeout", "generation"])
def test_install_producer_requires_actual_activation(make_store, monkeypatch, fault):
    source = start_install(make_store, monkeypatch)
    source.prepare()
    source.activate()
    app = source.release / "app"
    if fault == "missing":
        app.unlink()
    elif fault == "bytes":
        app.write_bytes(b"fake")
    elif fault == "extra":
        (source.release / "extra").write_bytes(b"extra")
    elif fault == "mode":
        app.chmod(0o700)
    elif fault == "timeout":
        source.unreadable = True
    else:
        identity = json.loads(source.pointer.read_bytes())
        identity[{"revision": "installed_revision", "tree": "tree_oid"}.get(fault, fault)] = "b" * 40
        source.pointer.write_bytes(install_json(identity))
    head = source.head.read_bytes()
    refused = source.confirm()
    assert refused["reason"] == "install_unconfirmed" and "private diagnostic" not in str(refused)
    assert source.head.read_bytes() == head
    assert_install_blocked(source, "install_pending")


def test_install_binding_refuses_reclaimed_or_mutated_work(make_store, monkeypatch):
    source = start_install(make_store, monkeypatch)
    source.approved = False
    assert source.recorder.prepare("install-1", expect_current=None)["reason"] == "install_unapproved"
    source.approved = True
    source.prepare()
    source.activate()
    for field, replacement in (("branch", "other"), ("lane", "beta"), ("generation", 2),
                               ("claim_revision", "f" * 64), ("inputs_sha256", "0" * 64)):
        original = source.plan[field]
        source.plan[field] = replacement
        assert source.confirm()["reason"] == "install_conflict"
        source.plan[field] = original
    assert queue.release(make_store, "X", lane="alpha", expect=source.plan["claim_revision"])["status"] == "done"
    assert source.confirm()["reason"] == "install_conflict"


def test_installed_supersession_never_falls_back(make_store, monkeypatch):
    source = start_install(make_store, monkeypatch)
    first = record_install(source)
    old = source.slot.read_bytes()
    source.plan.update(previous_id=first, operation_id="replace", generation=2)
    source.prepare()
    assert_install_blocked(source, "install_pending")
    source.plan.update(previous_id=source.binding, generation=3, operation_id="withdraw")
    assert source.recorder.invalidate("withdraw", expect_current=source.binding)["reason"] == "install_unapproved"
    source.settled = True
    retired = source.recorder.invalidate("withdraw", expect_current=source.binding)
    assert retired["status"] == "withdrawn"
    assert source.recorder.invalidate("withdraw", expect_current=source.binding)["withdrawal_id"] == retired["withdrawal_id"]
    assert_install_blocked(source, "install_stale")
    source.plan.update(previous_id=retired["withdrawal_id"], operation_id="regress", generation=2)
    assert source.recorder.prepare("regress", expect_current=source.plan["previous_id"])["reason"] == "install_conflict"
    source.slot.write_bytes(old)
    assert_install_blocked(source, "install_untrusted")


@pytest.mark.parametrize("fault,cause", [
    ("head", "install_missing"), ("slot", "install_missing"), ("mode", "install_untrusted"),
    ("parent", "install_untrusted"), ("hardlink", "install_untrusted"), ("link", "install_untrusted"),
    ("forged", "install_untrusted"), ("huge", "install_invalid"), ("target", "install_stale"),
    ("duplicate", "install_invalid"), ("truncated", "install_invalid"), ("bool", "install_invalid"),
    ("wrong-item", "install_wrong_item"), ("version", "install_invalid"), ("digest", "install_invalid"),
])
def test_installed_bad_catalog_is_local_to_install_holds(make_store, monkeypatch, fault, cause):
    source = start_install(make_store, monkeypatch)
    record_install(source)
    slot = source.slot
    if fault == "target":
        profile = make_store / ".aegis/team/profile.json"
        profile.write_text(profile.read_text().replace("delivery", "another"))
    elif fault == "head":
        source.head.unlink()
    elif fault == "slot":
        slot.unlink()
    elif fault == "mode":
        slot.chmod(0o644)
    elif fault == "parent":
        slot.parent.chmod(0o755)
    elif fault == "hardlink":
        os.link(slot, slot.with_name("copy"))
    elif fault == "link":
        saved = slot.with_name("copy")
        slot.rename(saved)
        symlink_or_skip(saved, slot)
    elif fault == "huge":
        with slot.open("wb") as stream:
            stream.truncate(16 * 1024 * 1024 + 1)
    else:
        catalog = json.loads(slot.read_bytes())
        record = catalog["items"]["X"]["record"]
        if fault == "wrong-item":
            record["item_id"] = "Y"
        elif fault == "bool":
            record["generation"] = True
        elif fault == "version":
            catalog["v"] = 2
        elif fault == "digest":
            record["receipt_id"] = "a" * 64
        else:
            catalog["serial"] += 1
        data = {"truncated": b"{", "duplicate": b'{"v":1,"v":1}'}.get(fault, install_json(catalog))
        slot.write_bytes(data)
        if fault != "forged":
            head = json.loads(source.head.read_bytes())
            head["catalog_sha256"] = hashlib.sha256(data).hexdigest()
            source.head.write_bytes(install_json(head))
    assert_install_blocked(source, cause)
    add(make_store, "Z", paths=["docs/**"])
    assert install_claim(make_store, True)["item"]["id"] == "Z"


@pytest.mark.parametrize("automatic", [False, True])
@pytest.mark.parametrize("stage", ["before", "after"])
def test_installed_claim_drift_restores_queue(make_store, monkeypatch, automatic, stage):
    source = start_install(make_store, monkeypatch)
    record_install(source)
    before = install_state(source).read_bytes()
    write = queue.atomic_write_bytes
    reconcile = queue_claims.reconcile_completed

    def drift_before(*args, **kwargs):
        source.head.unlink()
        return reconcile(*args, **kwargs)

    def drift_after(*args, **kwargs):
        write(*args, **kwargs)
        if source.head.exists():
            source.head.unlink()

    if stage == "before":
        monkeypatch.setattr(queue_claims, "reconcile_completed", drift_before)
    else:
        monkeypatch.setattr(queue, "atomic_write_bytes", drift_after)
    assert install_claim(make_store, automatic)["reason"] == "claim_inputs_changed"
    assert install_state(source).read_bytes() == before


def test_install_concurrent_confirm_is_idempotent(make_store, monkeypatch):
    source = start_install(make_store, monkeypatch)
    source.prepare()
    source.activate()
    with ThreadPoolExecutor(3) as pool:
        equal = [pool.submit(source.confirm) for _ in range(2)]
        conflict = pool.submit(source.recorder.confirm, "install-1", expect_binding="a" * 64)
        results = [future.result(timeout=30) for future in equal]
        assert conflict.result(timeout=30)["reason"] == "install_conflict"
    assert sorted(r["status"] for r in results) == ["recorded", "replayed"]
    assert len({r["receipt_id"] for r in results}) == 1


def test_install_and_after_remain_independent_through_compaction(make_store, monkeypatch):
    source = start_install(make_store, monkeypatch)
    receipt = record_install(source)
    add(make_store, "SECOND", after=["X"], hold_until=[installed_condition(source.plan["installed_revision"])])
    assert [b["reason"] for b in install_rows(queue.list(make_store))["SECOND"]["blockers"]] == ["after"]
    assert not queue.done(make_store, "X", lane="alpha", expect=source.plan["claim_revision"])["refused"]
    second = install_rows(queue.list(make_store))["SECOND"]
    assert second["conditions_met"]
    claimed = queue.claim(make_store, "SECOND", expect=second["revision"], lane="alpha",
                          capabilities=["core"], branch="delivery")
    assert not queue.done(make_store, "SECOND", lane="alpha", expect=claimed["item"]["revision"])["refused"]
    assert "X" in queue.compact(make_store)["removed_ids"]
    assert source.confirm()["receipt_id"] == receipt
    assert install_rows(queue.list(make_store))["READY"]["conditions_met"]
    source.head.unlink()
    assert_install_blocked(source, "install_missing")


def restart_installer(argument):
    root, plan, binding, interrupt = argument
    source = Installer(root, plan["installed_revision"], plan["claim_revision"])
    source.plan, source.binding, source.fresh = plan, binding, False
    with queue_patch.object(queue.receipts, "owner_source", lambda workspace: source), \
            queue_patch.object(queue.receipts, "account_home", lambda: source.home):
        if interrupt:
            class LostReply(BaseException):
                pass

            def replace(old, new, **kwargs):
                os.replace(old, new, **kwargs)
                if new == "head.json":
                    os.fsync(kwargs["dst_dir_fd"])
                    raise LostReply

            proxy = SimpleNamespace(**{**vars(os), "replace": replace})
            with queue_patch.object(storage_confined, "os", proxy), pytest.raises(LostReply):
                source.confirm()
            return None
        for _ in range(2):
            assert install_rows(queue.list(root))["READY"]["conditions_met"]
        return source.confirm()


def test_installed_restart_observes_same_receipt_once(make_store, monkeypatch):
    source = start_install(make_store, monkeypatch)
    source.prepare()
    source.activate()
    before = install_state(source).read_bytes()
    args = (make_store, source.plan, source.binding)
    _spawn_race(restart_installer, [(*args, True)])
    head = source.head.read_bytes()
    entries = json.loads(source.slot.read_bytes())["items"]
    assert list(entries) == ["X"]
    receipt = entries["X"]["record"]["receipt_id"]
    assert _spawn_race(restart_installer, [(*args, False)]) == [{"status": "replayed", "receipt_id": receipt}]
    assert source.head.read_bytes() == head and install_state(source).read_bytes() == before


@pytest.mark.parametrize("stage", ["slot", "head", "flush"])
def test_installed_publication_faults_remain_recoverable(make_store, monkeypatch, stage):
    source = start_install(make_store, monkeypatch)
    source.prepare()
    source.activate()

    def replace(old, new, **kwargs):
        if (stage == "slot") == (new != "head.json"):
            if stage == "flush":
                os.replace(old, new, **kwargs)
            raise OSError("private diagnostic")
        os.replace(old, new, **kwargs)

    proxy = SimpleNamespace(**{**vars(os), "replace": replace})
    with queue_patch.object(storage_confined, "os", proxy):
        result = source.confirm()
    assert result["reason"] == "install_outcome_unknown" and "private diagnostic" not in str(result)
    if stage != "flush":
        assert_install_blocked(source, "install_pending")
    assert source.confirm()["status"] == ("replayed" if stage == "flush" else "recorded")


def test_install_capacity_preserves_last_good_head(make_store, monkeypatch):
    source = start_install(make_store, monkeypatch)
    head = source.head.read_bytes()
    source.limits = (8, 3, 8, 10)
    assert source.recorder.prepare("install-1", expect_current=None)["reason"] == "install_capacity"
    source.limits = Installer.limits
    current = json.loads(head)
    catalog = json.loads(source.slot.read_bytes())
    current["serial"] = catalog["serial"] = 2**63 - 2
    data = install_json(catalog)
    source.slot.write_bytes(data)
    current["catalog_sha256"] = hashlib.sha256(data).hexdigest()
    source.head.write_bytes(install_json(current))
    assert source.recorder.prepare("install-1", expect_current=None)["reason"] == "install_capacity"
    assert source.head.read_bytes() == install_json(current)


def test_installed_reader_transition_matrix(make_store):
    root = make_store
    add(root, "OLD", after=["DONE"], hold_until=[{"kind": "owner"}])
    state = root / ".aegis/state/team-queue.json"
    legacy = json.loads(state.read_bytes())
    legacy.pop("completed", None)
    state.write_bytes(install_json(legacy))
    before = state.read_bytes()
    assert [b["reason"] for b in install_rows(queue.list(root))["OLD"]["blockers"]] == ["after", "owner"]
    assert state.read_bytes() == before
    # Simulate a newer writer before a reader knows the condition, then a supported writer.
    row = legacy["items"]["OLD"]["item"]
    row["hold_until"] = [dict(installed_condition("b" * 40), kind="future")]
    state.write_bytes(install_json(legacy))
    assert queue.list(root)["reason"] == "invalid_queue_state"
    assert queue.add(root, item())["reason"] == "invalid_queue_state"
    assert state.read_bytes() == install_json(legacy)
    state.write_bytes(before)
    add(root, "NEW", hold_until=[installed_condition("b" * 40)])
    assert install_rows(queue.list(root))["NEW"]["blockers"][0]["cause"] == "install_unavailable"


def test_installed_does_not_clear_other_barriers(make_store, monkeypatch):
    source = start_install(make_store, monkeypatch)
    record_install(source)
    conditions = [installed_condition(source.plan["installed_revision"]), {"kind": "release"},
                  {"kind": "owner"}, {"kind": "milestone", "name": "ready"},
                  {"kind": "lease_free", "paths": ["src/**"]}]
    add(make_store, "OTHER", hold="decision", hold_until=conditions, paths=["docs/**"])
    row = install_rows(queue.list(make_store))["OTHER"]
    assert [b["reason"] for b in row["blockers"]] == [
        "judgment_hold", "release", "owner", "milestone", "lease_free"]


def test_install_busy_never_starts_an_effect(make_store, monkeypatch):
    source = start_install(make_store, monkeypatch)
    head = source.head.read_bytes()

    source.busy = True
    result = source.recorder.prepare("install-1", expect_current=None)
    assert result["reason"] == "install_busy"
    source.busy = False
    assert source.head.read_bytes() == head
    assert source.prepare()


def test_install_rechecks_claim_after_readback(make_store, monkeypatch):
    source = start_install(make_store, monkeypatch)
    source.prepare()
    source.activate()

    def interrupted():
        if queue.read_assignments(make_store, now=101):
            released = queue.release(make_store, "X", expect=source.plan["claim_revision"], lane="alpha")
            assert not released["refused"]

    source.after_read = interrupted
    assert source.confirm()["reason"] == "install_conflict"
    assert install_rows(queue.list(make_store))["READY"]["blockers"][0]["cause"] == "install_pending"


def test_install_fingerprint_ignores_unreferenced_receipts(make_store, monkeypatch):
    source = start_install(make_store, monkeypatch)
    record_install(source)
    other = item("Y", paths=["other/**"])
    added = queue.add(make_store, other)
    claimed = queue.claim(make_store, "Y", expect=added["item"]["revision"], lane="beta",
                          capabilities=["core"], branch="delivery")
    assert not claimed["refused"], claimed
    source.plan.update(item_id="Y", operation_id="other", lane="beta",
                       claim_revision=claimed["item"]["revision"], generation=2,
                       item_sha256=hashlib.sha256(install_json(other)).hexdigest())
    before = queue.list(make_store, view="fingerprint")["claimable_fingerprint"]
    record_install(source)
    assert queue.list(make_store, view="fingerprint")["claimable_fingerprint"] == before


def test_install_rejects_foreign_deployment_and_workspace_lookalike(make_store, monkeypatch):
    source = start_install(make_store, monkeypatch)
    record_install(source)
    source.deployment_id = "other"
    assert_install_blocked(source, "install_untrusted")
    source.deployment_id = Installer.deployment_id
    shutil.copytree(source.head.parent, make_store / ".aegis/state/team-installs")
    source.head.unlink()
    assert_install_blocked(source, "install_missing")
    assert source.recorder.enroll()["reason"] == "install_unapproved"


def test_installed_unavailable_observer_preserves_a_committed_mutation(make_store, monkeypatch):

    def busy(root):
        raise storage.LockTimeoutError("private diagnostic")

    monkeypatch.setattr("aegis_core.team_install_receipts.owner_source", busy)
    added = queue.add(make_store, item(hold_until=[installed_condition("a" * 40)]))
    assert not added["refused"] and added["item"]["blockers"][0]["cause"] == "install_unavailable"
    assert "private diagnostic" not in str(added)
    assert queue.list(make_store)["items"][0]["revision"] == added["item"]["revision"]


def install_candidate(root, home, monkeypatch):
    """Set up a live claim without assuming enrollment can already succeed."""
    release_checkout(root)
    revision = owned_git(root, "rev-parse", "HEAD").strip().decode()
    claim_revision = add(root, "X")
    claimed = queue.claim(root, "X", expect=claim_revision, lane="alpha",
                          branch="delivery", capabilities=["core"])
    assert not claimed["refused"], claimed
    source = Installer(root, revision, claimed["item"]["revision"])
    source.home = home
    monkeypatch.setattr("aegis_core.team_install_receipts.owner_source", lambda workspace: source)
    monkeypatch.setattr("aegis_core.team_install_receipts.account_home", lambda: source.home)
    return source


@pytest.mark.parametrize("layout", ["top-level", "linked-subdirectory", "subdirectory"])
def test_install_repository_layout(make_store, monkeypatch, layout):
    root = make_store
    if layout == "linked-subdirectory":
        owned_commit(make_store, "seed", b"initial\n")
        root = make_store.parent / "linked"
        owned_git(make_store, "worktree", "add", "-q", "--detach", str(root))
    if layout != "top-level":
        root = root / "workspace"
        root.mkdir()
        shutil.copytree(make_store / ".aegis", root / ".aegis")
    source = install_candidate(root, make_store.parent / "home", monkeypatch)
    before = install_state(source).read_bytes()
    enrollment = source.recorder.enroll()
    assert enrollment.get("reason") is None
    assert enrollment["status"] == "enrolled"
    source.plan["scope_id"] = enrollment["scope_id"]
    source.fresh = False
    receipt = record_install(source)
    assert source.confirm() == {"status": "replayed", "receipt_id": receipt}
    assert install_state(source).read_bytes() == before


def test_install_claim_expiry_after_slot_staging(make_store, monkeypatch):
    import time

    source = start_install(make_store, monkeypatch)
    source.prepare()
    source.activate()
    expiry = install_rows(queue.list(make_store))["X"]["expires_at"]
    before = install_state(source).read_bytes()
    head = source.head.read_bytes()
    published = []

    def replace(old, new, **kwargs):
        os.replace(old, new, **kwargs)
        published.append(new)

    # Advance only the recorder's clock at the real inactive-slot replacement.
    clock = SimpleNamespace(time=lambda: expiry if published else expiry - 1, monotonic=time.monotonic)
    proxy = SimpleNamespace(**{**vars(os), "replace": replace})
    with queue_patch.object(queue.receipts, "time", clock), queue_patch.object(storage_confined, "os", proxy):
        result = source.confirm()
    assert published in (["A.json"], ["B.json"])
    assert source.head.read_bytes() == head
    assert install_state(source).read_bytes() == before
    assert result["reason"] == "install_conflict"
    assert_install_blocked(source, "install_pending")


def install_workspace_alias(root):
    from pathlib import Path

    alias = Path("/" + str(root))
    if alias == root or not alias.is_dir() or not alias.samefile(root):
        pytest.skip("requires distinct / and // spellings for the same directory")
    return alias


def test_install_enrollment_refuses_store_inside_aliased_workspace(make_store, monkeypatch):
    alias = install_workspace_alias(make_store)
    source = install_candidate(make_store, alias, monkeypatch)
    before = install_state(source).read_bytes()
    result = source.recorder.enroll()
    assert install_state(source).read_bytes() == before
    assert result.get("reason", result["status"]) == "install_untrusted"
    assert not (make_store / ".config/aegis/team-installs").exists()


def test_install_observation_refuses_store_inside_aliased_workspace(make_store, monkeypatch):
    alias = install_workspace_alias(make_store)
    source = start_install(make_store, monkeypatch)
    record_install(source)
    assert install_rows(queue.list(make_store))["READY"]["conditions_met"]
    store = ".config/aegis/team-installs"
    shutil.copytree(source.home / store, make_store / store)
    source.home = alias
    before = install_state(source).read_bytes()
    row = install_rows(queue.list(make_store))["READY"]
    assert install_state(source).read_bytes() == before
    assert [block["cause"] for block in row["blockers"]] == ["install_untrusted"]
    assert_install_blocked(source, "install_untrusted")


def preview(root, revision, identifier="ONE", **options):
    arguments = dict(expect=revision, lane="alpha", capabilities=["core"], now=104)
    result = queue.preview_migration(root, identifier, **{**arguments, **options})
    assert result["schema"] == "aegis.team.queue.preview/v1"
    assert result["item_id"] == identifier and result["revision"] == revision
    keys = {"schema", "source", "scope", "aegis_version", "checked_at", "refused", "status", "exit_code",
            "item_id", "revision", "before", "after", "changed", "target_tip", "proposed_change", "release_retained"}
    if result["refused"]:
        keys.update(("reason", "next_action"))
        assert result["next_action"] and (result["status"], result["exit_code"]) == ("refused", 1)
    else:
        assert (result["status"], result["exit_code"]) == ("done", 0)
    assert set(result) == keys
    for side in (result["before"], result["after"]):
        if side is not None:
            assert set(side) == {"claimable", "reason", "blockers", "wait_until"}
            if side["claimable"]:
                assert side == dict(claimable=True, reason=None, blockers=[], wait_until=None)
    return result


def complete_prerequisite(root):
    running = claim(root, add(root, "P"), "P")
    return queue.done(root, "P", expect=running["item"]["revision"], lane="alpha", now=102)["item"]["revision"]


def preview_reasons(side):
    return [block["reason"] for block in side["blockers"]]


def test_preview_premature_eligibility(make_store):
    root = make_store
    release_checkout(root)
    complete_prerequisite(root)
    tip = owned_git(root, "rev-parse", "delivery").strip().decode()
    for value, target in [(item(hold="after:P"), None), (release_item(hold="after:P"), tip)]:
        key = value["id"]
        revision = queue.add(root, value, now=103)["item"]["revision"]
        result = preview(root, revision, key)
        assert result["refused"] and result["reason"] == "premature_eligibility"
        assert result["target_tip"] == target and result["release_retained"] is (target is not None)
        assert result["proposed_change"] == {"field": "after", "added": ["P"]}
        assert result["before"]["claimable"] is False and result["before"]["reason"] == "blocked"
        assert preview_reasons(result["before"]) == ["judgment_hold"]
        assert result["changed"] is True and result["after"]["claimable"] is True
        assert "after:P" not in json.dumps(result)
        assert claim(root, revision, key, now=104)["reason"] == "blocked"


def test_preview_release_blockers(make_store):
    root = make_store
    release_checkout(root)
    complete_prerequisite(root)
    for reason, value in [
        ("release_paths_missing", release_item(paths=[])),
        ("release_brief_missing", release_item(brief_paths=[])),
        ("release_brief_mismatch", release_item(brief_paths=["src/other.py"])),
        ("release_selectors_missing", release_item(selectors=[])),
        ("release_selectors_unavailable", release_item(selectors=["tests/absent.py"])),
        ("release_selector_node_unavailable", release_item(selectors=["tests/test_release.py::test_absent"])),
        ("release_target_unavailable", release_item()),
    ]:
        if reason == "release_target_unavailable":
            owned_git(root, "branch", "-m", "away")
        revision = queue.add(root, dict(value, id=reason, hold="after:P"), now=103)["item"]["revision"]
        result = preview(root, revision, reason)
        assert not result["refused"] and result["changed"] is False and result["release_retained"]
        assert preview_reasons(result["before"]) == ["judgment_hold", reason]
        assert result["after"]["reason"] == "blocked" and not result["after"]["claimable"]
        assert preview_reasons(result["after"]) == [reason]
        if reason not in ("release_selectors_unavailable", "release_selector_node_unavailable"):
            assert result["target_tip"] is None


def test_preview_reader_order_and_replay(make_store):
    legacy = make_store
    typed = legacy.with_name("typed")
    build_queue_checkout(typed)
    for root in (legacy, typed):
        release_checkout(root)
        complete_prerequisite(root)
    draft = release_item(hold="after:P")
    revision = queue.add(legacy, draft, now=103)["item"]["revision"]
    initial = preview(legacy, revision, "READY")
    assert initial["reason"] == "premature_eligibility" and initial["release_retained"]
    for root in (legacy, typed):
        owned_git(root, "checkout", "-qb", "other")
        owned_git(root, "branch", "-f", "delivery", "HEAD^")
    replay = preview(legacy, revision, "READY")
    assert replay["target_tip"] != initial["target_tip"] and replay["release_retained"]
    assert replay["proposed_change"] == {"field": "after", "added": ["P"]}
    assert preview_reasons(replay["after"]) == ["release_paths_missing"]
    converted = draft.copy()
    del converted["hold"]
    delta = replay["proposed_change"]
    converted[delta["field"]] = delta["added"]
    other = queue.add(typed, converted, now=103)["item"]["revision"]
    for root, expected in [(legacy, revision), (typed, other), (typed, other), (legacy, revision)]:
        result = preview(root, expected, "READY")
        assert not result["refused"] and result["release_retained"]
        assert result["after"] == replay["after"]
        held = claim(root, expected, "READY", now=104)
        assert held["reason"] == "blocked" and held["blockers"] == result["before"]["blockers"]
        assert "release_paths_missing" in preview_reasons(held)


def test_preview_qualified_once(make_store):
    root = make_store
    release_checkout(root)
    complete_prerequisite(root)
    revision = queue.add(root, release_item(after=["P"]), now=103)["item"]["revision"]
    result = preview(root, revision, "READY")
    assert not result["refused"] and result["changed"] is False
    assert result["before"]["claimable"] is True and result["before"] == result["after"]
    assert result["release_retained"] and result["proposed_change"] is None
    assert claim(root, revision, "READY", now=104)["item"]["state"] == "claimed"
    assert claim(root, revision, "READY", now=104)["reason"] == "stale_revision"


def test_preview_installed(make_store, monkeypatch):
    root = make_store
    source = start_install(root, monkeypatch)
    pin = source.plan["installed_revision"]
    revision = add(root, hold="installed:X@" + pin, paths=["docs/**"])
    wrong = add(root, "WRONG", hold="installed:X@" + "a" * 40, paths=["docs/**"])

    def check(expected, key="ONE", rev=revision):
        result = preview(root, rev, key, lane="beta")
        assert preview_reasons(result["before"]) == ["judgment_hold"]
        assert result["proposed_change"] == {"field": "hold_until", "added": [
            installed_condition(pin if key == "ONE" else "a" * 40)]}
        if expected:
            assert not result["refused"] and result["after"]["reason"] == "blocked"
            blocker, = result["after"]["blockers"]
            assert (blocker["reason"], blocker["cause"], blocker["item_id"]) == ("installed", expected, "X")
        else:
            assert result["reason"] == "premature_eligibility" and result["after"]["claimable"]

    check("install_missing")
    source.prepare()
    check("install_pending")
    source.activate()
    assert source.confirm()["status"] == "recorded"
    check(None)
    check("install_wrong_revision", "WRONG", wrong)
    assert not queue.done(root, "X", expect=source.plan["claim_revision"], lane="alpha")["refused"]
    check("install_wrong_revision", "WRONG", wrong)
    mixed = add(root, "MIXED", hold="installed:X@" + pin, after=["X", "Y"])
    assert preview_reasons(preview(root, mixed, "MIXED")["after"]) == ["after"]


def preview_claim_fixture(root, case, typed):
    build_queue_checkout(root)
    fields = {"after": ["P"]}
    legacy = "after:P"
    if case == "mixed":
        complete_prerequisite(root)
        legacy = "after:P,Q"
        fields = {"after": ["P", "Q"]}
    elif case == "milestone":
        legacy = "milestone:ship"
        fields = {"hold_until": [{"kind": "milestone", "name": "ship"}]}
    elif case == "lease":
        legacy = "lease_free:docs/**"
        fields = {"hold_until": [{"kind": "lease_free", "paths": ["docs/**"]}]}
        team.claim(root, "beta", ["docs/**"], owner="Docs", now=100, ttl_s=10)
    elif case in ("owner", "coordinator"):
        legacy = case
        fields = {"hold_until": [{"kind": case}]}
    else:
        complete_prerequisite(root)
        if case == "overlap":
            team.claim(root, "beta", ["src/**"], owner="Other writer", now=100, ttl_s=10)
        elif case in ("busy", "capacity"):
            lane = "alpha" if case == "busy" else "beta"
            assert not claim(root, add(root, "BUSY", paths=["docs/**"]), "BUSY", lane=lane)["refused"]
        elif case == "registry":
            profile = root / ".aegis/team/profile.json"
            profile.parent.mkdir()
            registry = {"path": "src/index.txt", "encoding": "line_table", "key": "name", "separator": "|"}
            profile.write_text(json.dumps({"version": 1, "policy": {"landing": {"registries": [registry]}}}))
    return add(root, **(fields if typed else {"hold": legacy})), fields


def test_preview_claim_parity(make_store):
    for case, reason in [
        ("overlap", "lease_overlap_wait"), ("mixed", "blocked"), ("milestone", "blocked"),
        ("lease", "blocked"), ("owner", "blocked"), ("coordinator", "blocked"),
        ("capabilities", "capability_mismatch"), ("busy", "lane_busy"),
        ("capacity", "capacity_full"), ("registry", "registry_conflict"),
    ]:
        arguments = dict(lane="alpha", capabilities=[] if case == "capabilities" else ["core"], now=104)
        for side in ("before", "after"):
            root = make_store.with_name(case + side)
            revision, fields = preview_claim_fixture(root, case, side == "after")
            if side == "before":
                result = preview(root, revision, **arguments)
                field, added = next(iter(fields.items()))
                assert result["proposed_change"] == {"field": field, "added": added}
                assert not result["refused"] and not result["changed"]
            actual = queue.claim(root, "ONE", expect=revision, **arguments)
            assert result[side] == dict(claimable=False, reason=actual["reason"],
                                        blockers=actual.get("blockers", []), wait_until=actual.get("wait_until"))
        assert result["after"]["reason"] == reason, case
        if case == "overlap":
            assert result["before"]["reason"] == "lease_overlap_hold"
            assert result["after"]["wait_until"] == 110
            assert result["after"]["blockers"][0]["holder"] == "Other writer"


def test_preview_grammar(make_store):
    root = make_store
    done = complete_prerequisite(root)
    completed = queue.preview_migration(root, "P", expect=done, lane="alpha", now=104)
    assert completed["reason"] == "item_done" and completed["exit_code"] == 1 and "before" not in completed
    assert queue.compact(root, now=104)["removed_ids"] == ["P"]
    assert queue.preview_migration(root, "P", expect=done, lane="alpha", now=104)["reason"] == "item_done"
    unknown = ["wait for after:P", "owner:q1", "coordinator:review", " after:P", "After:P", "release"]
    invalid = ["after:", "after:P,P", "after:P,,Q", "after:P,Q,R", "after:P ", "milestone:", "milestone:a b",
               "lease_free:", "lease_free:../escape", "lease_free:x,y", "lease_free:" + "a" * 257,
               "installed:", "installed:X@123", "installed:X@" + "0" * 40, "installed:X@" + "b" * 40 + "@extra"]
    cases = [(text, {}) for text in unknown + invalid]
    cases.extend([("installed:X@" + "b" * 40, {"hold_until": [installed_condition("a" * 40)]}),
                  ("owner", {"hold_until": [{"kind": "coordinator"}] * queue.MAX_FIELDS}),
                  ("after:P", {"after": [str(i) for i in range(queue.MAX_FIELDS)]})])
    for index, (text, fields) in enumerate(cases + [("after:SELF", {})]):
        key = "SELF" if text == "after:SELF" else f"D{index}"
        result = preview(root, add(root, key, hold=text, **fields), key)
        assert result["reason"] == ("unknown_hold" if text in unknown else "malformed_hold")
        assert result["before"]["reason"] == "blocked" and "judgment_hold" in preview_reasons(result["before"])
        assert result["after"] is result["changed"] is result["proposed_change"] is None
        assert json.dumps(text) not in json.dumps(result)
    for key, hold, fields in [
        ("EDGE", "after:P", {"after": ["P"]}),
        ("ACTOR", "owner", {"hold_until": [{"kind": "owner"}]}),
        ("PIN", "installed:X@" + "f" * 64, {"hold_until": [installed_condition("f" * 64)]}),
    ]:
        result = preview(root, add(root, key, hold=hold, **fields), key)
        assert result["proposed_change"] == {"field": next(iter(fields)), "added": []}
        assert len(result["after"]["blockers"]) == (0 if key == "EDGE" else 1)
    mixed = add(root, hold="after:P,Q", after=["Z", "P"])
    result = preview(root, mixed)
    assert result["proposed_change"] == {"field": "after", "added": ["Q"]}
    assert [b["item_id"] for b in result["after"]["blockers"]] == ["Z", "Q"]


def preview_image(parent):
    return {entry.relative_to(parent): entry.read_bytes() if entry.is_file() else None
            for entry in parent.rglob("*")}


def test_preview_single_observation(make_store, monkeypatch):
    from aegis_core import gitsafe

    root = make_store
    source = start_install(root, monkeypatch)
    record_install(source)
    pin = source.plan["installed_revision"]
    assert not queue.done(root, "X", expect=source.plan["claim_revision"], lane="alpha")["refused"]
    draft = release_item(hold="after:X")
    draft["hold_until"].append(installed_condition(pin))
    revision = queue.add(root, dict(draft, id="BOTH"), now=103)["item"]["revision"]
    image = preview_image(root.parent)
    counts = Counter()
    read_ref, list_refs = gitsafe.read_ref, gitsafe.list_refs
    run, read = gitsafe.run_checked, storage_confined.ConfinedFile.read_checked

    def branch(path, ref):
        counts[ref] += 1
        if ref == "refs/heads/delivery" and counts[ref] > 1:
            return None
        return read_ref(path, ref)

    def leases(path, prefix):
        counts["leases"] += 1
        if counts["leases"] > 1:
            raise gitsafe.GitError("listing changed")
        return list_refs(path, prefix)

    def git_read(args, *args_rest, **kwargs):
        if args[0] == "ls-tree":
            counts["tree"] += 1
        if args[:2] == ["cat-file", "blob"]:
            counts["selector"] += 1
            if counts["selector"] > 1:
                raise gitsafe.GitError("selector changed")
        return run(args, *args_rest, **kwargs)

    def receipt(handle, limit, **kwargs):
        # The catalog generation recheck belongs to the same image.
        if limit == 16 * 1024 * 1024 and kwargs.get("expected") is None:
            counts["catalog"] += 1
            if counts["catalog"] > 1:
                raise storage.ConfinedFileError("missing")
        return read(handle, limit, **kwargs)

    monkeypatch.setattr("aegis_core.gitsafe.read_ref", branch)
    monkeypatch.setattr("aegis_core.gitsafe.list_refs", leases)
    monkeypatch.setattr("aegis_core.gitsafe.run_checked", git_read)
    monkeypatch.setattr(storage_confined.ConfinedFile, "read_checked", receipt)
    options = dict(branch="lane/alpha")
    first = preview(root, revision, "BOTH", **options)
    assert first["reason"] == "premature_eligibility" and first["target_tip"] == pin
    assert counts == {"refs/heads/delivery": 1, "refs/heads/lane/alpha": 1, "tree": 1,
                      "selector": 1, "leases": 1, "catalog": 1}
    unavailable = queue.preview_migration(root, "BOTH", expect=revision, lane="alpha", now=104)
    assert unavailable["reason"] == "queue_io_unavailable"
    counts["leases"] = counts["refs/heads/delivery"] = 0
    changed = preview(root, revision, "BOTH", **options)
    assert preview_reasons(changed["after"]) == ["installed", "release_selector_node_unavailable"]
    assert changed["after"]["blockers"][0]["cause"] == "install_missing"
    assert counts["selector"] == counts["catalog"] == counts["tree"] == 2
    counts["leases"] = 0
    moved = preview(root, revision, "BOTH", **options)
    assert preview_reasons(moved["after"]) == ["installed", "release_target_unavailable"]
    assert moved["target_tip"] is None
    counts.clear()
    early = preview(root, revision, "BOTH", capabilities=[])
    assert early["before"]["reason"] == early["after"]["reason"] == "capability_mismatch"
    assert early["target_tip"] is None and counts == {"leases": 1}
    assert preview_image(root.parent) == image


def test_preview_read_only(make_store, monkeypatch):
    from aegis_core import gitsafe

    root = make_store
    complete_prerequisite(root)
    revision = add(root, "LEGACY", hold="after:P")
    held = add(root, "HELD", hold="owner")
    (root / ".aegis/state/lock").unlink()
    image = preview_image(root.parent)

    def refuse(reason, key="LEGACY", **options):
        arguments = dict(expect=revision, lane="alpha", now=104)
        result = queue.preview_migration(root, key, **{**arguments, **options})
        assert result["refused"] and result["reason"] == reason and result["next_action"]
        assert result["exit_code"] == (2 if reason == "invalid_arguments" else 1)
        assert "before" not in result and "private diagnostic" not in str(result)

    refuse("item_missing", "ABSENT")
    refuse("stale_revision", expect="0" * 64)
    for options in [dict(now=False), dict(expect="short"), dict(lane=None), dict(branch="bad\nref"),
                    dict(capabilities=None), dict(capabilities=["x", "x"])]:
        refuse("invalid_arguments", **options)
    refuse("invalid_arguments", "../bad")

    def failed_listing(*args):
        raise gitsafe.GitError("private diagnostic")

    listing = gitsafe.list_refs
    monkeypatch.setattr("aegis_core.gitsafe.list_refs", failed_listing)
    refuse("queue_io_unavailable")
    monkeypatch.setattr("aegis_core.gitsafe.list_refs", listing)
    with ThreadPoolExecutor(max_workers=2) as pool:
        for _ in range(2):
            refused = pool.submit(preview, root, revision, "LEGACY")
            success = pool.submit(preview, root, held, "HELD")
            assert refused.result(timeout=30)["reason"] == "premature_eligibility"
            assert not success.result(timeout=30)["refused"]
            assert preview_image(root.parent) == image
    path, state, _ = _pending_state(root)
    _write_state(path, state)
    pending = preview_image(root.parent)
    refuse("unclaim_recovery_required")
    assert preview_image(root.parent) == pending
    path.write_bytes(b"{")
    refuse("invalid_queue_state")
    assert path.read_bytes() == b"{"


def test_preview_unsupported(tmp_path, monkeypatch):
    monkeypatch.setattr(queue, "descriptor_supported", lambda: False)
    result = queue.preview_migration(tmp_path, "ONE", expect="a" * 64, lane="alpha", now=104)
    assert result["reason"] == "unsupported_platform" and result["exit_code"] == 1
