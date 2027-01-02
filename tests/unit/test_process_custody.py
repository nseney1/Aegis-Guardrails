"""The background fixture can clean up only its own process groups."""
from contextlib import nullcontext
from concurrent.futures import ThreadPoolExecutor
import json
import os
import signal
import subprocess
import sys
import threading
import time

import pytest

from tests.helpers_process_custody import pidfd_supported
from tests.integration.test_hierarchy_background import Background


class Interrupted(Exception):
    pass


@pytest.mark.skipif(os.name != "posix", reason="fixture custody requires POSIX process groups")
def test_fixture_teardown_keeps_process_custody(tmp_path):
    for use_pidfd in (False, True) if pidfd_supported() else (False,):
        for interrupted in (False, True):
            exercise_teardown(tmp_path, use_pidfd, interrupted)
    exercise_stop_retry(tmp_path)
    exercise_control_stop_during_teardown(tmp_path)


def exercise_teardown(tmp_path, use_pidfd, interrupted):
    root = tmp_path / ("%s-%s" % (use_pidfd, interrupted))
    root.mkdir()
    signals = []

    def deliver(pid, sig):
        signals.append((pid, sig))
        os.killpg(pid, sig)

    background = Background(root, use_pidfd=use_pidfd, signal_group=deliver)
    with subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True) as foreign:
        try:
            outcome = pytest.raises(Interrupted, match="^fixture interrupted$") if interrupted else nullcontext()
            with outcome, background:
                live = background.plant("idle", identifier="live")
                reaped = background.plant("idle", identifier="reaped")
                held = background.custody.status(live)
                assert held.has_pidfd is use_pidfd
                assert background.custody.signal_leader(live, 0)
                background.custody.stop(reaped)
                assert background.custody.status(reaped).returncode is not None
                signals.clear()
                for identifier in (live, reaped, "foreign"):
                    (background.state / (identifier + ".row")).write_text(
                        json.dumps({"id": identifier, "pid": foreign.pid}), encoding="utf-8",
                    )
                if interrupted:
                    raise Interrupted("fixture interrupted")
            assert signals == [(held.pid, signal.SIGKILL)]
            stopped = background.custody.status(live)
            assert stopped.returncode == -signal.SIGKILL and not stopped.has_pidfd
            background.cleanup()
            assert signals == [(held.pid, signal.SIGKILL)]
            assert foreign.poll() is None
        finally:
            foreign.kill()
            foreign.wait(timeout=5)


def exercise_stop_retry(tmp_path):
    root = tmp_path / "retry"
    root.mkdir()
    attempts = []

    def deliver(pid, sig):
        attempts.append((pid, sig))
        if len(attempts) == 1:
            raise PermissionError("fixture signal refused")
        os.killpg(pid, sig)

    with Background(root, signal_group=deliver) as background:
        holder = background.plant("idle")
        held = background.custody.status(holder)
        with pytest.raises(PermissionError, match="^fixture signal refused$"):
            background.cleanup()
        assert background.custody.status(holder) == held
        with pytest.raises(RuntimeError, match="^background custody is closed$"):
            background.plant("idle", identifier="late")
        background.cleanup()
        assert background.custody.status(holder).returncode == -signal.SIGKILL
    assert attempts == [(held.pid, signal.SIGKILL)] * 2


def exercise_control_stop_during_teardown(tmp_path):
    root = tmp_path / "concurrent"
    root.mkdir()
    entered = threading.Event()
    release = threading.Event()
    signals = []

    def deliver(pid, sig):
        signals.append((pid, sig))
        if sig == signal.SIGTERM:
            entered.set()
            assert release.wait(5), "fixture teardown did not release the control stop"
        os.killpg(pid, sig)

    with Background(root, signal_group=deliver) as background, ThreadPoolExecutor(max_workers=1) as executor:
        background.pilot.publish()
        profile = json.loads(background.profile().read_text(encoding="utf-8"))
        launch = subprocess.run(profile["argv"], capture_output=True, text=True, timeout=15, check=True)
        holder = background.pilot.session[:8]
        assert launch.stdout == holder + "\n" and not launch.stderr
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if background.pilot.summary(timeout=max(0.1, deadline - time.monotonic()))["unread"] == []:
                break
            time.sleep(0.05)
        else:
            pytest.fail("fixture reader did not read its mail")
        held = background.custody.status(holder)
        agents = subprocess.run([*profile["control"], "agents"], capture_output=True, text=True, timeout=5, check=True)
        [listed] = json.loads(agents.stdout)
        assert (listed["id"], listed["pid"]) == (holder, held.pid)
        with subprocess.Popen([*profile["control"], "stop", holder],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as control:
            try:
                assert entered.wait(5), "fixture control stop did not acquire custody"
                closing = executor.submit(background.cleanup)
                assert background.stopping.wait(5), "fixture teardown did not start"
            finally:
                release.set()
            closing.result(timeout=10)
            assert control.communicate(timeout=5) == (b"", b"") and control.returncode == 0
        assert background.custody.status(holder).returncode is not None
    assert signals == [(held.pid, signal.SIGTERM), (held.pid, signal.SIGKILL)]
