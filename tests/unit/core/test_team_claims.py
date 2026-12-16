"""Recoverable unclaim transitions through the public queue service."""
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeoutError
from dataclasses import replace
import hashlib
import json
import multiprocessing
import os
from pathlib import Path, PureWindowsPath
import sys
import shlex
import shutil
import signal
import subprocess
from threading import Barrier, Event, get_ident
import time
from types import SimpleNamespace

import pytest

from conftest import symlink_or_skip
from aegis_core import events, gitsafe, storage, team, team_claims, team_queue as queue
from aegis_core import team_writer_binding as binding
from aegis_core.pathlookup import git_fence
from aegis_core.pathlookup_gitcache import bound_ordinary_root
from aegis_core.workspace.binding import resolve_cli_root
from tests.helpers_unclaim_refusal_reference import (
    ExpectedState, ObservedState, Phase, RefusalObservation, RefusalReference, unclaim_regression,
)
from tests.helpers_writer_binding import install_passwd_home, prepare_passwd_home, root_binding_case
from tests.unit.core.test_team_queue import _PipeControls, _spawn_race


FIRST_CALL = ExpectedState("claimed", intent=False, receipt=False)
HELD_CLAIM = replace(FIRST_CALL, lease=True)
PENDING_WITH_LEASE = replace(HELD_CLAIM, intent=True)
COMMITTED = ExpectedState("queued", intent=False, lease=False, receipt=False)
PRESERVED = ("queue", "refs", "receipts")
RECOVERY_REQUIRED = "unclaim_recovery_required"
RETRY_AFTER_IO = "Check the trusted workspace and retry the recorded unclaim."
FIRST_LEASE_REFUSAL = RefusalReference(
    FIRST_CALL, Phase.LEASE_PREFLIGHT, "unclaim_lease_refused",
    "Inspect the named lease and its release command; reconcile ownership, then retry unclaim with the unchanged queue revision.",
    replace(FIRST_CALL, unchanged=PRESERVED),
)
FIRST_LEASE_CASES = dict.fromkeys(("foreign-owner", "foreign-lane", "unreadable"), FIRST_LEASE_REFUSAL)
FIRST_RECEIPT_REFUSAL = RefusalReference(
    HELD_CLAIM, Phase.INITIAL_RECEIPT, "unclaim_event_unavailable",
    "Ask the coordinator to reconcile unreadable or inconsistent private unclaim receipts in .aegis/state/unclaim-receipts from trusted evidence, then retry the queue operation.",
    replace(HELD_CLAIM, unchanged=PRESERVED),
)
FIRST_RECEIPT_CASES = {None: FIRST_RECEIPT_REFUSAL}
PUBLICATION_REFUSALS = {
    phase.value[0]: RefusalReference(HELD_CLAIM, phase, RECOVERY_REQUIRED, RETRY_AFTER_IO, state,
                                    cause="queue_io_unavailable")
    for phase, state in (
        (Phase.BEFORE_PUBLICATION, replace(HELD_CLAIM, unchanged=PRESERVED)),
        (Phase.AFTER_PUBLICATION, PENDING_WITH_LEASE),
    )
}
CRASH_REFUSALS = {
    phase.value[0]: RefusalReference(HELD_CLAIM, phase, RECOVERY_REQUIRED, RETRY_AFTER_IO, state,
                                    cause="queue_io_unavailable")
    for phase, state in (
        (Phase.BEFORE_RELEASE, PENDING_WITH_LEASE),
        (Phase.AFTER_RELEASE, replace(PENDING_WITH_LEASE, lease=False)),
        (Phase.AFTER_RECEIPT, replace(PENDING_WITH_LEASE, lease=False, receipt=True)),
    )
}
PENDING_LEASE_REFUSAL = RefusalReference(
    replace(FIRST_CALL, intent=True), Phase.RETRY_LEASE,
    RECOVERY_REQUIRED, "Inspect the covering lease before retrying: aegis team release",
    replace(FIRST_CALL, intent=True, unchanged=PRESERVED),
    cause="unclaim_lease_refused", action_prefix=True,
)
PENDING_RECEIPT_REFUSAL = RefusalReference(
    replace(PENDING_WITH_LEASE, receipt=True), Phase.RETRY_RECEIPT, RECOVERY_REQUIRED,
    "Ask the coordinator to reconcile the unreadable or inconsistent private unclaim receipt from trusted evidence before retrying unclaim.",
    replace(PENDING_WITH_LEASE, receipt=True, unchanged=PRESERVED),
    cause="unclaim_event_unavailable",
)
PENDING_REFUSALS = {
    **dict.fromkeys(("foreign", "unreadable"), PENDING_LEASE_REFUSAL),
    **dict.fromkeys(("missing-newline", "torn-row", "malformed", "duplicate"), PENDING_RECEIPT_REFUSAL),
}
CLEANUP_REFUSALS = {
    phase.value[0]: RefusalReference(
        HELD_CLAIM, phase, "queue_io_unavailable",
        "Check the trusted workspace and queue paths, then list before retrying a mutation.",
        replace(COMMITTED, receipt=receipt),
    )
    for phase, receipt in ((Phase.CLEANUP_UNLINK, True), (Phase.CLEANUP_FSYNC, False))
}
CONCURRENT_REFUSAL = RefusalReference(
    HELD_CLAIM, Phase.CONCURRENT_LOSER,
    "stale_revision", "List the item again and decide whether to retry with its current revision.",
    replace(COMMITTED, winners=1, events=1),
)
CONCURRENT_CASES = {None: CONCURRENT_REFUSAL}


@pytest.fixture
def make_store(tmp_path):
    if not queue.descriptor_supported():
        pytest.skip("requires descriptor-relative nofollow operations")
    if shutil.which("git") is None:
        pytest.skip("requires git")
    root = tmp_path / "repo"
    root.mkdir()
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    (root / ".aegis").mkdir()
    (root / ".aegis" / "team.json").write_text(json.dumps({
        "v": 1, "lanes": {"alpha": ["src/**"], "beta": ["docs/**"]}}), encoding="utf-8")
    home = tmp_path / "home"
    home.mkdir()
    os.environ.update(HOME=str(home), USERPROFILE=str(home))
    return root


def held(root):
    added = queue.add(root, {"id": "ONE", "title": "Work", "paths": ["src/**"], "capabilities": []}, now=100)
    claimed = queue.claim(root, "ONE", expect=added["item"]["revision"], lane="alpha", now=101, caller="owner")
    assert not claimed["refused"], claimed
    lease = team.claim(root, "alpha", ["src/**"], owner="owner", now=100)
    return claimed["item"]["revision"], lease.oid


def unclaim(root, revision, **kwargs):
    return queue.unclaim(root, "ONE", expect=revision, lane=kwargs.pop("lane", "alpha"),
                         now=kwargs.pop("now", 102), caller="owner", writer_stopped=True, **kwargs)


def unclaim_metric_rows(root):
    return [row for row in events.read(root).rows if row["detail"].get("action") == "unclaim"]


def observe_unclaim_state(root, *, winners=None):
    state_dir = root / ".aegis/state"
    raw = (state_dir / "team-queue.json").read_bytes()
    state = json.loads(raw)
    refs = tuple(sorted(gitsafe.list_refs(root, team.LANES_REF)))
    directory = state_dir / "unclaim-receipts"
    receipts = tuple((path.name, path.read_bytes()) for path in sorted(directory.iterdir())) if directory.is_dir() else ()
    return ObservedState(
        state["items"]["ONE"]["state"], "unclaim" in state,
        any(name == team.lane_ref("alpha") for name, _ in refs),
        raw, refs, receipts, winners=winners,
        events=len(unclaim_metric_rows(root)) if winners is not None else None,
    )


@pytest.fixture(autouse=True)
def passwd_home(tmp_path, monkeypatch):
    """Every in-process verdict observes this mode-0700 directory, never the host passwd home."""
    home = prepare_passwd_home(tmp_path / "passwd-home")
    monkeypatch.setattr(team_claims, "_passwd_home", lambda: str(home))
    return home


@pytest.fixture
def binding_home(passwd_home):
    (passwd_home / ".config/aegis").mkdir(parents=True)
    return str(passwd_home)


def linked_writer(root):
    """Create history only inside this disposable repository, not the checkout."""
    subprocess.run(["git", "-C", str(root), "-c", "user.name=Test", "-c", "user.email=test@example.com",
                    "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-qm", "Test root"],
                   check=True, capture_output=True, timeout=15)
    linked = root.parent / "linked-writer"
    subprocess.run(["git", "-C", str(root), "worktree", "add", "--detach", str(linked), "HEAD"],
                   check=True, capture_output=True, timeout=15)
    (linked / ".aegis").mkdir()
    return linked


@pytest.mark.parametrize("recovering", [False, True])
@pytest.mark.parametrize("shape", ["depth-129", "depth-256", "cr", "lf", "crlf"])
def test_unclaim_preserves_queue_workspace_contract(make_store, binding_home, monkeypatch, recovering, shape):
    if recovering:
        revision, _, _ = plant_pending(make_store, monkeypatch)
    else:
        revision, _ = held(make_store)
    if shape.startswith("depth-"):
        depth = int(shape.split("-")[1])
        root = make_store.parent.joinpath(*(["d"] * (depth - str(make_store.parent).count("/"))))
        root.parent.mkdir(parents=True)
        assert str(root).count("/") == depth
    else:
        root = make_store.with_name("workspace" + {"cr": "\r", "lf": "\n", "crlf": "\r\n"}[shape] + "name")
    make_store.rename(root)
    assert queue.valid_workspace_spelling(str(root))
    assert not (Path(binding_home) / ".config/aegis" / binding.NAME).exists()
    # Reuse the ordinary Git fence while the disposable repository stays at one path.
    if shape == "depth-256":
        # Exercise the binding seam at 256; depth 129 keeps the full transition.
        with bound_ordinary_root(git_fence(root, descriptors=False)), storage.locked(root):
            with binding.claim_exclusion(root, validated_workspace=True):
                state = json.loads((root / ".aegis/state/team-queue.json").read_bytes())
                team_claims.check_writer(root, state, "ONE", "alpha", True)
        # Retain the completion assertions without repeated Git work at 256.
        root.rename(make_store)
        root = make_store
    with bound_ordinary_root(git_fence(root, descriptors=False)):
        result = unclaim(root, revision)
        assert result["exit_code"] == 0 and result["item"]["state"] == "queued", result
        assert team.read_leases(root).get("alpha") is None
        assert len(unclaim_metric_rows(root)) == 1
        assert "unclaim" not in json.loads((root / ".aegis/state/team-queue.json").read_bytes())


@pytest.mark.parametrize("recovering", [False, True])
@pytest.mark.parametrize("depth", [128, 129, 256, 257, 258])
def test_unclaim_preserves_queue_common_directory_contract(make_store, binding_home, monkeypatch, recovering, depth):
    if recovering:
        revision, _, _ = plant_pending(make_store, monkeypatch)
    else:
        revision, _ = held(make_store)
    common = make_store.parent.joinpath(*(["g"] * (depth - str(make_store.parent).count("/"))))
    common.parent.mkdir(parents=True)
    (make_store / ".git").rename(common)
    (make_store / ".git").write_text("gitdir: " + str(common) + "\n", encoding="utf-8")
    assert str(common).count("/") == depth
    assert gitsafe.common_dir(make_store) == common
    assert not (Path(binding_home) / ".config/aegis" / binding.NAME).exists()
    result = unclaim(make_store, revision)
    assert result["exit_code"] == 0 and result["item"]["state"] == "queued", result
    assert team.read_leases(make_store).get("alpha") is None
    assert len(unclaim_metric_rows(make_store)) == 1
    assert "unclaim" not in json.loads((make_store / ".aegis/state/team-queue.json").read_bytes())


@pytest.mark.parametrize("shape", ["depth", "cr", "lf", "crlf"])
def test_binding_workspace_contract_remains_strict(make_store, binding_home, shape):
    if not binding.descriptor_supported():
        pytest.skip("requires Linux process identity and confined storage")
    if shape == "depth":
        root = make_store.parent.joinpath(*(["d"] * (129 - str(make_store.parent).count("/"))))
    else:
        root = make_store.with_name("workspace" + {"cr": "\r", "lf": "\n", "crlf": "\r\n"}[shape] + "name")
    result = binding.bind(binding_home, root, "alpha", os.getpid())
    assert result == {"status": "refused", "code": "state_unavailable", "reason": "unsafe or unreadable writer binding"}
    assert not root.exists() and not (Path(binding_home) / ".config/aegis" / binding.NAME).exists()


def test_binding_common_directory_contract_remains_strict(make_store, binding_home):
    if not binding.descriptor_supported():
        pytest.skip("requires Linux process identity and confined storage")
    _, oid = held(make_store)
    common = make_store.parent.joinpath(*(["g"] * (129 - str(make_store.parent).count("/"))))
    common.parent.mkdir(parents=True)
    (make_store / ".git").rename(common)
    (make_store / ".git").write_text("gitdir: " + str(common) + "\n", encoding="utf-8")
    result = binding.bind(binding_home, make_store, "alpha", os.getpid())
    assert result == {"status": "refused", "code": "lease_unavailable", "reason": "writer lease is unavailable"}
    assert team.read_leases(make_store).get("alpha").oid == oid
    assert not (Path(binding_home) / ".config/aegis" / binding.NAME).exists()


@pytest.mark.parametrize("linked", [False, True])
@pytest.mark.parametrize("recovering", [False, True])
def test_binding_publication_cannot_cross_final_unclaim_check(make_store, binding_home, monkeypatch, recovering, linked):
    if not binding.descriptor_supported():
        pytest.skip("requires Linux process identity and confined storage")
    if recovering:
        revision, oid, _ = plant_pending(make_store, monkeypatch)
    else:
        revision, oid = held(make_store)
    writer_root = linked_writer(make_store) if linked else make_store
    saved = team.read_leases(make_store).get("alpha")
    ready, permit, finished = Event(), Event(), Event()
    trace, timeouts = [], []
    publish_binding, publish_queue = binding._publish_leaf, queue.atomic_write_bytes

    def paused_binding(directory, data):
        trace.append("binding_selected_lease")
        ready.set()
        if not permit.wait(timeout=10):
            timeouts.append("binding_publication_barrier")
            raise AssertionError("binding publication barrier timed out")
        publish_binding(directory, data)
        trace.append("binding_published")

    def after_final_check(path, data, **kwargs):
        state = json.loads(data)
        if state["items"]["ONE"]["state"] == "queued":
            trace.append("unclaim_final_check_passed")
            permit.set()
            if not finished.wait(timeout=5):
                timeouts.append("binding_completion_barrier")
                raise AssertionError("binding completion barrier timed out")
            trace.append("unclaim_final_write")
        return publish_queue(path, data, **kwargs)

    def bind_writer():
        try:
            return binding.bind(binding_home, writer_root, "alpha", os.getpid())
        finally:
            finished.set()

    def bounded_workspace_lock(root, timeout):
        # A correct shared workspace exclusion may refuse while bind is paused.
        return storage.locked(root, timeout=0.5)

    monkeypatch.setattr(binding, "_publish_leaf", paused_binding)
    monkeypatch.setattr(queue, "atomic_write_bytes", after_final_check)
    monkeypatch.setattr(queue, "locked", bounded_workspace_lock)
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(bind_writer)
        try:
            assert ready.wait(timeout=5), "binding did not reach its publication boundary"
            released = unclaim(make_store, revision)
        finally:
            permit.set()
        bound = pending.result(timeout=10)
    assert timeouts == [], (timeouts, trace)
    if bound["status"] == "ok" and released["exit_code"] == 0:
        assert trace == ["binding_selected_lease", "unclaim_final_check_passed",
                         "binding_published", "unclaim_final_write"], trace
        assert team.read_leases(make_store).get("alpha") is None
        assert saved.oid == oid
        assert binding.judge(binding_home, team.LeaseSet((saved,), ()), {})["reason"] == "writer_bound"
    assert not (bound["status"] == "ok" and released["exit_code"] == 0), {
        "bind": bound, "unclaim": released, "trace": trace, "recovering": recovering}


@pytest.mark.parametrize("recovering", [False, True])
def test_binding_refuses_while_unclaim_holds_final_publication(make_store, binding_home, monkeypatch, recovering):
    if not binding.descriptor_supported():
        pytest.skip("requires Linux process identity and confined storage")
    if recovering:
        revision, _, _ = plant_pending(make_store, monkeypatch)
    else:
        revision, _ = held(make_store)
    ready, permit = Event(), Event()
    original = queue.atomic_write_bytes

    def pause_final(path, data, **kwargs):
        if json.loads(data)["items"]["ONE"]["state"] == "queued":
            ready.set()
            assert permit.wait(timeout=10), "unclaim final-publication barrier timed out"
        return original(path, data, **kwargs)

    monkeypatch.setattr(queue, "atomic_write_bytes", pause_final)
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(unclaim, make_store, revision)
        try:
            assert ready.wait(timeout=5), "unclaim did not reach final publication"
            result = binding.bind(binding_home, make_store, "alpha", os.getpid())
            assert (result["status"], result.get("code")) == ("refused", "state_locked"), result
        finally:
            permit.set()
        assert pending.result(timeout=10)["exit_code"] == 0
    retried = binding.bind(binding_home, make_store, "alpha", os.getpid())
    assert (retried["status"], retried["code"]) == ("refused", "lease_unavailable"), retried
    assert binding.load(binding_home) == {}


@pytest.mark.parametrize("linked", [False, True])
@pytest.mark.parametrize("recovering", [False, True])
def test_binding_judgements_share_the_workspace_exclusion(make_store, binding_home, monkeypatch, recovering, linked):
    if not binding.descriptor_supported():
        pytest.skip("requires Linux process identity and confined storage")
    if recovering:
        revision, _, _ = plant_pending(make_store, monkeypatch)
    else:
        revision, _ = held(make_store)
    writer_root = linked_writer(make_store) if linked else make_store
    original, attempts = binding.observe, []
    with ThreadPoolExecutor(max_workers=1) as pool:
        def checked(home, found, summary):
            attempt = pool.submit(binding.bind, binding_home, writer_root, "alpha", os.getpid())
            attempts.append(attempt.result(timeout=5))
            return original(home, found, summary)
        monkeypatch.setattr(binding, "observe", checked)
        result = unclaim(make_store, revision)
    assert attempts and all((row["status"], row.get("code")) == ("refused", "state_locked") for row in attempts), attempts
    assert result["exit_code"] == 0, result


def test_binding_workspace_lock_symlink_cannot_redirect_or_publish(make_store, binding_home, tmp_path):
    if not binding.descriptor_supported():
        pytest.skip("requires Linux process identity and confined storage")
    held(make_store)
    lock = make_store / ".aegis/state/lock"
    outside = tmp_path / "outside-lock"
    outside.write_bytes(b"KEEP")
    lock.unlink()
    symlink_or_skip(outside, lock)
    result = binding.bind(binding_home, make_store, "alpha", os.getpid())
    assert (result["status"], result.get("code")) == ("refused", "lease_unavailable"), result
    assert outside.read_bytes() == b"KEEP" and binding.load(binding_home) == {}


def test_binding_common_lock_symlink_refuses_without_redirect_and_retries(make_store, binding_home, tmp_path):
    if not binding.descriptor_supported():
        pytest.skip("requires Linux process identity and confined storage")
    revision, oid = held(make_store)
    path = make_store / ".aegis/state/team-queue.json"
    before = path.read_bytes()
    common = gitsafe.common_dir(make_store)
    lock = common / "aegis-writer.lock"
    outside = tmp_path / "outside-common-lock"
    outside.write_bytes(b"KEEP")
    assert not lock.is_symlink() and lock.is_file()
    lock.unlink()
    symlink_or_skip(outside, lock)
    refused = binding.bind(binding_home, make_store, "alpha", os.getpid())
    assert (refused["status"], refused.get("code")) == ("refused", "lease_unavailable"), refused
    result = unclaim(make_store, revision)
    assert (result["reason"], result["exit_code"]) == ("queue_io_unavailable", 1), result
    assert path.read_bytes() == before and team.read_leases(make_store).get("alpha").oid == oid
    assert outside.read_bytes() == b"KEEP" and binding.load(binding_home) == {}
    lock.unlink()
    assert unclaim(make_store, revision)["exit_code"] == 0


def test_binding_indeterminate_git_layout_cannot_skip_exclusion(make_store, binding_home, monkeypatch):
    if not binding.descriptor_supported():
        pytest.skip("requires Linux process identity and confined storage")
    revision, oid = held(make_store)
    path = make_store / ".aegis/state/team-queue.json"
    before = path.read_bytes()
    monkeypatch.setattr(binding, "gitsafe", SimpleNamespace(**{**vars(gitsafe), "common_dir": lambda root: None}))
    result = binding.bind(binding_home, make_store, "alpha", os.getpid())
    assert (result["status"], result.get("code")) == ("refused", "lease_unavailable"), result
    result = unclaim(make_store, revision)
    assert (result["reason"], result["exit_code"]) == ("queue_io_unavailable", 1), result
    assert path.read_bytes() == before and team.read_leases(make_store).get("alpha").oid == oid
    assert binding.load(binding_home) == {}
    monkeypatch.setattr(binding, "gitsafe", gitsafe)
    assert unclaim(make_store, revision)["exit_code"] == 0


@pytest.mark.parametrize("kind", ["worktree", "subdirectory", "bare"])
def test_binding_indeterminate_exclusion_refuses_all_git_layouts(make_store, monkeypatch, kind):
    root = make_store
    if kind == "subdirectory":
        root = make_store / "subdirectory"
        root.mkdir()
    elif kind == "bare":
        root = make_store.parent / "bare"
        subprocess.run(["git", "init", "--bare", "-q", str(root)], check=True, capture_output=True, timeout=15)
    monkeypatch.setattr(binding, "gitsafe", SimpleNamespace(**{**vars(gitsafe), "common_dir": lambda root: None}))
    with pytest.raises(binding.BindingLockRefused, match="^writer lease is unavailable$") as refused:
        with binding.claim_exclusion(root):
            pytest.fail("indeterminate Git layout admitted without exclusion")
    assert refused.value.code == "lease_unavailable"


def test_binding_unsupported_platform_refuses_before_creating_locks(tmp_path, monkeypatch):
    home, workspace = tmp_path / "missing-home", tmp_path / "missing-workspace"
    monkeypatch.setattr(binding, "descriptor_supported", lambda: False)
    assert binding.bind(str(home), str(workspace), "alpha", os.getpid()) == {
        "status": "refused", "code": "unsupported_platform",
        "reason": "unsupported platform: writer binding unavailable"}
    assert not home.exists() and not workspace.exists()


def test_binding_shared_lock_contention_refuses_then_retries(make_store, binding_home):
    if not binding.descriptor_supported():
        pytest.skip("requires Linux process identity and confined storage")
    held(make_store)
    with ThreadPoolExecutor(max_workers=1) as pool:
        with storage.locked(make_store):
            result = pool.submit(binding.bind, binding_home, make_store, "alpha", os.getpid()).result(timeout=5)
        assert (result["status"], result.get("code")) == ("refused", "state_locked"), result
    assert binding.load(binding_home) == {}
    assert binding.bind(binding_home, make_store, "alpha", os.getpid()) == {"status": "ok"}


def test_binding_failed_publication_releases_exclusions_and_retries(make_store, binding_home, monkeypatch):
    if not binding.descriptor_supported():
        pytest.skip("requires Linux process identity and confined storage")
    held(make_store)

    def failed(directory, data):
        raise OSError("private-value")

    original = binding._publish_leaf
    monkeypatch.setattr(binding, "_publish_leaf", failed)
    try:
        result = binding.bind(binding_home, make_store, "alpha", os.getpid())
    finally:
        monkeypatch.setattr(binding, "_publish_leaf", original)
    assert (result["status"], result.get("code")) == ("refused", "state_unavailable"), result
    assert "private-value" not in json.dumps(result) and binding.load(binding_home) == {}
    assert binding.bind(binding_home, make_store, "alpha", os.getpid()) == {"status": "ok"}


@pytest.mark.parametrize("fault", ["missing-root", "invalid-state", "bad-caller", "bad-reason"])
@pytest.mark.parametrize("ack", [False, True])
def test_binding_absence_preserves_other_refusal_priorities(make_store, binding_home, fault, ack):
    revision, oid = held(make_store)
    path = make_store / ".aegis/state/team-queue.json"
    if fault == "invalid-state":
        path.write_bytes(b"{")
    before = path.read_bytes()
    root = make_store.parent / "missing-root" if fault == "missing-root" else make_store
    result = queue.unclaim(root, "ONE", expect=revision, lane="alpha", now=102, writer_stopped=ack,
                           caller="private-value\ncaller" if fault == "bad-caller" else "owner",
                           reason="bad\nreason" if fault == "bad-reason" else "Waiting")
    expected = "writer_not_stopped" if not ack else {
        "missing-root": "queue_io_unavailable", "invalid-state": "invalid_queue_state",
        "bad-caller": "invalid_arguments", "bad-reason": "invalid_item"}[fault]
    assert result["reason"] == expected and result["exit_code"] == (2 if expected in ("invalid_arguments", "invalid_item") else 1), result
    assert path.read_bytes() == before and team.read_leases(make_store).get("alpha").oid == oid
    assert "private-value" not in json.dumps(result)


@pytest.mark.parametrize("source", ["missing-directory", "missing-binding", "live"])
@pytest.mark.parametrize("ack", [False, True])
@pytest.mark.parametrize("defect", ["bad-reason", "stale-revision"])
def test_binding_combined_failure_precedence(make_store, binding_home, source, ack, defect):
    revision, oid = held(make_store)
    if source == "live":
        if not binding.descriptor_supported():
            pytest.skip("requires Linux process identity and confined storage")
        assert binding.bind(binding_home, make_store, "alpha", os.getpid())["status"] == "ok"
    elif source == "missing-directory":
        (Path(binding_home) / ".config/aegis").rmdir()
    path = make_store / ".aegis/state/team-queue.json"
    before = path.read_bytes()
    result = queue.unclaim(make_store, "ONE", expect="0" * 64 if defect == "stale-revision" else revision,
                           lane="alpha", now=102, caller="owner", writer_stopped=ack,
                           reason="bad\nreason" if defect == "bad-reason" else "Waiting")
    assert path.read_bytes() == before and team.read_leases(make_store).get("alpha").oid == oid
    expected = ("writer_live" if source == "live" else "writer_not_stopped" if not ack else
                "invalid_item" if defect == "bad-reason" else "stale_revision")
    assert (result["reason"], result["exit_code"]) == (expected, 2 if expected == "invalid_item" else 1), result
    assert result["next_action"] == queue.refusal(expected, verb="unclaim")["next_action"]


@pytest.mark.parametrize("ack", [False, True])
@pytest.mark.parametrize("verdict", ["writer_bound", "no_bound_liveness_source", "identity_unavailable",
    "binding_scope_mismatch", "bindings_unavailable", "writer_absent", "writer_replaced"])
def test_binding_verdict_precedes_acknowledgement(make_store, binding_home, monkeypatch, ack, verdict):
    revision, oid = held(make_store)
    path = make_store / ".aegis/state/team-queue.json"
    before = path.read_bytes()
    calls = []

    def observe(home, found, summary):
        calls.append((home, found))
        return {"binding": "ready", "verdict": {
            "state": "dead" if verdict in ("writer_absent", "writer_replaced") else "unknown",
            "reason": verdict, "leases": summary}}

    monkeypatch.setattr(binding, "observe", observe)
    result = queue.unclaim(make_store, "ONE", expect=revision, lane="alpha", now=102,
                           caller="owner", writer_stopped=ack)
    expected = ("writer_live" if verdict == "writer_bound" else
                "writer_not_stopped" if verdict == "no_bound_liveness_source" else verdict)
    if ack and verdict != "writer_bound":
        assert result["exit_code"] == 0 and result["item"]["state"] == "queued", result
    else:
        assert result["reason"] == expected and result["exit_code"] == 1, result
        assert result["next_action"] == queue.refusal(expected, verb="unclaim")["next_action"]
        assert path.read_bytes() == before and team.read_leases(make_store).get("alpha").oid == oid
        assert unclaim_metric_rows(make_store) == []
    assert calls and all(found.get("alpha").oid == oid and len(found.leases) == 1 for _, found in calls)
    assert all(home == binding_home for home, _ in calls)
    assert all(str(home) != os.environ["HOME"] for home, _ in calls)


def test_binding_live_refusal_retries_and_concurrent_callers(make_store, monkeypatch):
    revision, oid = held(make_store)
    path = make_store / ".aegis/state/team-queue.json"
    before = path.read_bytes()
    monkeypatch.setattr(binding, "observe", lambda home, found, summary:
                        {"binding": "ready", "verdict": {
                            "state": "unknown", "reason": "writer_bound", "leases": summary}})
    with ThreadPoolExecutor(max_workers=2) as pool:
        pending = [pool.submit(unclaim, make_store, revision) for _ in range(2)]
        results = [future.result(timeout=15) for future in pending]
    results.append(unclaim(make_store, revision))
    assert all(row["reason"] == "writer_live" and row["exit_code"] == 1 for row in results), results
    assert path.read_bytes() == before and team.read_leases(make_store).get("alpha").oid == oid
    monkeypatch.setattr(binding, "observe", lambda home, found, summary:
                        {"binding": "ready", "verdict": {
                            "state": "dead", "reason": "writer_absent", "leases": summary}})
    assert unclaim(make_store, revision)["exit_code"] == 0
    assert len(unclaim_metric_rows(make_store)) == 1


@pytest.mark.parametrize("phase", ["before-release", "after-release", "before-final-publication"])
def test_binding_appearing_during_unclaim_blocks_completion(make_store, monkeypatch, phase):
    revision, oid = held(make_store)
    path = make_store / ".aegis/state/team-queue.json"
    original = queue._publish
    before = path.read_bytes()
    live = [False]

    def observe(home, found, summary):
        assert found.get("alpha").oid == oid
        return {"binding": "ready", "verdict": {
            "state": "unknown", "reason": "writer_bound" if live[0] else "no_bound_liveness_source",
            "leases": summary}}

    def publish(root, state, **kwargs):
        if (phase == "before-release" and "unclaim" in state) or (
                phase == "after-release" and state.get("unclaim", {}).get("released_lease_ids")) or "unclaim" not in state:
            live[0] = True
        return original(root, state, **kwargs)

    monkeypatch.setattr(binding, "observe", observe)
    monkeypatch.setattr(queue, "_publish", publish)
    result = unclaim(make_store, revision)
    assert result["reason"] == "writer_live" and result["exit_code"] == 1, result
    assert json.loads(path.read_bytes())["items"]["ONE"]["state"] == "claimed"
    if phase == "before-release":
        assert path.read_bytes() == before
        assert team.read_leases(make_store).get("alpha").oid == oid and unclaim_metric_rows(make_store) == []
    else:
        assert "unclaim" in json.loads(path.read_bytes())
        assert team.read_leases(make_store).get("alpha") is None
    monkeypatch.setattr(queue, "_publish", original)
    live[0] = False
    assert unclaim(make_store, revision)["exit_code"] == 0
    assert len(unclaim_metric_rows(make_store)) == 1


@pytest.mark.parametrize("released", [False, True])
def test_binding_live_blocks_pending_recovery(make_store, monkeypatch, released):
    revision, oid = held(make_store)
    original = queue._publish

    def crash(root, state, **kwargs):
        if (released and "unclaim" not in state) or (not released and "unclaim" in state):
            if not released:
                original(root, state, **kwargs)
            raise OSError("private-value")
        return original(root, state, **kwargs)

    monkeypatch.setattr(queue, "_publish", crash)
    assert unclaim(make_store, revision)["reason"] == "unclaim_recovery_required"
    monkeypatch.setattr(queue, "_publish", original)
    path = make_store / ".aegis/state/team-queue.json"
    before = path.read_bytes()
    monkeypatch.setattr(binding, "observe", lambda home, found, summary:
                        {"binding": "ready", "verdict": {
                            "state": "unknown", "reason": "writer_bound", "leases": summary}})
    for _ in range(2):
        result = unclaim(make_store, revision)
        assert result["reason"] == "writer_live" and result["exit_code"] == 1, result
        assert path.read_bytes() == before
    assert (team.read_leases(make_store).get("alpha") is None) is released
    monkeypatch.setattr(binding, "observe", lambda home, found, summary:
                        {"binding": "ready", "verdict": {
                            "state": "dead", "reason": "writer_absent", "leases": summary}})
    assert unclaim(make_store, revision)["exit_code"] == 0
    assert len(unclaim_metric_rows(make_store)) == 1


@pytest.mark.parametrize("verdict", [None, {}, {"reason": []}, {"reason": "private-value\ntrailer"}])
def test_binding_malformed_verdict_is_typed_and_private(make_store, binding_home, monkeypatch, verdict):
    revision, oid = held(make_store)
    monkeypatch.setattr(binding, "observe", lambda *args: {"binding": "ready", "verdict": verdict})
    result = queue.unclaim(make_store, "ONE", expect=revision, lane="alpha", now=102, caller="owner")
    assert result["reason"] == "bindings_unavailable" and result["exit_code"] == 1, result
    assert "private-value" not in json.dumps(result) and "trailer" not in json.dumps(result)
    assert team.read_leases(make_store).get("alpha").oid == oid


def test_binding_real_live_identity_cannot_be_acknowledged(make_store, binding_home):
    if not binding.descriptor_supported():
        pytest.skip("requires Linux process identity and confined storage")
    revision, oid = held(make_store)
    assert binding.bind(binding_home, make_store, "alpha", os.getpid())["status"] == "ok"
    path = make_store / ".aegis/state/team-queue.json"
    before = path.read_bytes()
    for ack in (False, True, True):
        result = queue.unclaim(make_store, "ONE", expect=revision, lane="alpha", now=102,
                               caller="owner", writer_stopped=ack)
        assert result["reason"] == "writer_live" and result["exit_code"] == 1, result
        assert path.read_bytes() == before and team.read_leases(make_store).get("alpha").oid == oid
    assert unclaim_metric_rows(make_store) == []


def test_binding_unrelated_live_writer_does_not_block_item(make_store, binding_home):
    if not binding.descriptor_supported():
        pytest.skip("requires Linux process identity and confined storage")
    revision, _ = held(make_store)
    unrelated = team.claim(make_store, "beta", ["docs/**"], owner="owner", now=100)
    assert binding.bind(binding_home, make_store, "beta", os.getpid())["status"] == "ok"
    assert unclaim(make_store, revision)["exit_code"] == 0
    assert team.read_leases(make_store).get("beta").oid == unrelated.oid


@pytest.mark.parametrize("ack", [False, True])
def test_binding_probe_unsupported_requires_explicit_ack(make_store, binding_home, monkeypatch, ack):
    revision, oid = held(make_store)
    monkeypatch.setattr(binding, "descriptor_supported", lambda: False)
    result = queue.unclaim(make_store, "ONE", expect=revision, lane="alpha", now=102,
                           caller="owner", writer_stopped=ack)
    if ack:
        assert result["exit_code"] == 0, result
    else:
        assert result["reason"] == "bindings_unavailable" and result["exit_code"] == 1, result
        assert team.read_leases(make_store).get("alpha").oid == oid


@pytest.mark.parametrize("case", ["absent", "symlink", "unreadable-home", "oversized", "malformed"])
def test_binding_storage_refusals_and_absence_are_distinct(make_store, binding_home, monkeypatch, case):
    revision, oid = held(make_store)
    home = Path(binding_home)
    config = home / ".config/aegis"
    if case in ("absent", "symlink"):
        config.rmdir()
        if case == "symlink":
            outside = make_store.parent / "outside"
            outside.mkdir()
            symlink_or_skip(outside, config, target_is_directory=True)
    elif case == "unreadable-home":
        def unavailable():
            raise OSError("private-value")
        monkeypatch.setattr(team_claims, "_passwd_home", unavailable)
    else:
        (config / binding.NAME).write_bytes(b"x" * (binding.MAX_BYTES + 1) if case == "oversized" else b"{")
    result = queue.unclaim(make_store, "ONE", expect=revision, lane="alpha", now=102, caller="owner")
    assert result["reason"] == ("writer_not_stopped" if case == "absent" else "bindings_unavailable"), result
    assert result["exit_code"] == 1 and "private-value" not in json.dumps(result)
    assert team.read_leases(make_store).get("alpha").oid == oid
    assert unclaim(make_store, revision)["exit_code"] == 0


def test_unclaim_releases_intersecting_lease_and_records_once(make_store):
    revision, oid = held(make_store)
    unrelated = team.claim(make_store, "beta", ["docs/**"], owner="owner", now=100)
    before = queue.list(make_store, now=102)["claimable_fingerprint"]
    result = unclaim(make_store, revision, reason="Waiting for review")
    assert not result["refused"], result
    assert result["item"]["state"] == "queued" and result["released_lease_ids"] == [oid]
    assert team.read_leases(make_store).get("alpha") is None
    assert team.read_leases(make_store).get("beta").oid == unrelated.oid
    rows = unclaim_metric_rows(make_store)
    assert len(rows) == 1
    assert rows[0]["detail"]["reason"] == "Waiting for review"
    assert rows[0]["detail"]["released_lease_ids"] == [oid]
    assert rows[0]["detail"]["lane"] == "alpha"
    assert rows[0]["detail"]["writer_stopped"] is True and rows[0]["detail"]["caller"] == "owner"
    assert queue.list(make_store, now=102)["claimable_fingerprint"] != before
    assert unclaim(make_store, revision)["reason"] == "stale_revision"
    assert len(unclaim_metric_rows(make_store)) == 1


@pytest.mark.parametrize("case,reason", [("stale", "stale_revision"), ("lane", "lane_mismatch"),
                                        ("expired-lane", "lane_mismatch"), ("done", "item_done")])
def test_unclaim_refusals_preserve_queue_and_leases(make_store, case, reason):
    revision, oid = held(make_store)
    if case == "done":
        revision = queue.done(make_store, "ONE", expect=revision, lane="alpha", now=102)["item"]["revision"]
    path = make_store / ".aegis" / "state" / "team-queue.json"
    before = path.read_bytes()
    result = unclaim(make_store, "0" * 64 if case == "stale" else revision,
                     lane="beta" if "lane" in case else "alpha", now=10000 if case == "expired-lane" else 103)
    assert result["reason"] == reason and result["exit_code"] == 1
    assert path.read_bytes() == before and team.read_leases(make_store).get("alpha").oid == oid
    assert unclaim_metric_rows(make_store) == []


@pytest.mark.parametrize("reason,code", [("token=private-value", "credential_like_text"),
    ("private-value\ntrailer", "invalid_item"), ("x" * (queue.MAX_TEXT + 1), "invalid_item")])
def test_unclaim_reason_is_bounded_single_line_and_private(make_store, reason, code):
    revision, oid = held(make_store)
    path = make_store / ".aegis" / "state" / "team-queue.json"
    before = path.read_bytes()
    result = unclaim(make_store, revision, reason=reason)
    assert result["reason"] == code and result["exit_code"] == 2
    assert "private-value" not in json.dumps(result)
    assert path.read_bytes() == before and team.read_leases(make_store).get("alpha").oid == oid


@unclaim_regression(FIRST_LEASE_CASES, "case")
def test_unclaim_lease_preflight_refuses_without_changes(make_store, case, record_property):
    revision, oid = held(make_store)
    if case == "foreign-owner":
        team.transfer(make_store, "alpha", oid, owner="someone-else", now=102)
    elif case == "foreign-lane":
        team.release(make_store, "alpha", oid, caller="owner")
        team.claim(make_store, "beta", ["src/**"], owner="someone-else", now=100)
    else:
        bad = gitsafe.write_blob(make_store, b"{}")
        gitsafe.update_ref(make_store, team.lane_ref("alpha"), bad, oid)
    path = make_store / ".aegis" / "state" / "team-queue.json"
    before, refs = path.read_bytes(), gitsafe.list_refs(make_store, team.LANES_REF)
    entry = observe_unclaim_state(make_store)
    for _ in range(2):
        result = unclaim(make_store, revision)
        yield RefusalObservation(result, Phase.LEASE_PREFLIGHT, entry, observe_unclaim_state(make_store))
        assert result["reason"] == "unclaim_lease_refused" and result["exit_code"] == 1
        assert result["blockers"][0]["lease_oid"] and "aegis team release" in result["blockers"][0]["next_action"]
        assert path.read_bytes() == before and gitsafe.list_refs(make_store, team.LANES_REF) == refs


def test_unclaim_without_covering_lease_preserves_unrelated_lease(make_store):
    revision, oid = held(make_store)
    team.release(make_store, "alpha", oid, caller="owner")
    unrelated = team.claim(make_store, "alpha", ["docs/**"], owner="owner", now=100)
    result = unclaim(make_store, revision)
    assert not result["refused"] and result["released_lease_ids"] == []
    assert team.read_leases(make_store).get("alpha").oid == unrelated.oid


def test_unclaim_moved_oid_is_refused_before_any_change(make_store, monkeypatch):
    revision, oid = held(make_store)
    path = make_store / ".aegis" / "state" / "team-queue.json"
    before, original = path.read_bytes(), team_claims._release_lease

    def move_then_release(root, lane, expected, **kwargs):
        team.renew(root, lane, expected, now=102)
        return original(root, lane, expected, **kwargs)

    monkeypatch.setattr(team_claims, "_release_lease", move_then_release)
    result = unclaim(make_store, revision)
    assert result["reason"] == "unclaim_lease_refused" and result["exit_code"] == 1
    assert path.read_bytes() == before and team.read_leases(make_store).get("alpha").oid != oid
    assert unclaim_metric_rows(make_store) == []


@unclaim_regression(CRASH_REFUSALS, "phase")
def test_crash_recovery_blocks_other_transitions_and_records_once(make_store, monkeypatch, phase, record_property):
    revision, oid = held(make_store)
    path = make_store / ".aegis/state/team-queue.json"
    before = json.loads(path.read_bytes())
    entry = observe_unclaim_state(make_store)
    original_release, original_publish = team_claims._release_lease, queue._publish
    reached = []

    def crash_release(*args, **kwargs):
        if phase == "after-release":
            original_release(*args, **kwargs)
            reached.append(Phase.AFTER_RELEASE)
        else:
            reached.append(Phase.BEFORE_RELEASE)
        raise OSError("private-value")

    def crash_publish(root, state, **kwargs):
        if "unclaim" not in state:
            reached.append(Phase.AFTER_RECEIPT)
            raise OSError("private-value")
        return original_publish(root, state, **kwargs)

    if phase == "after-receipt":
        monkeypatch.setattr(queue, "_publish", crash_publish)
    else:
        monkeypatch.setattr(team_claims, "_release_lease", crash_release)
    result = unclaim(make_store, revision)
    monkeypatch.setattr(queue, "_publish", original_publish)
    monkeypatch.setattr(team_claims, "_release_lease", original_release)
    assert len(reached) == 1
    yield RefusalObservation(result, reached[0], entry, observe_unclaim_state(make_store))
    saved = json.loads(path.read_bytes())
    assert saved["items"] == before["items"]
    assert saved["unclaim"]["revision"] == revision
    receipt = receipt_path(make_store, saved["unclaim"]["to_revision"])
    assert receipt.exists() is (phase == "after-receipt")
    lease = team.read_leases(make_store).get("alpha")
    if phase == "before-release":
        assert lease.oid == oid
    else:
        assert lease is None
    assert result["reason"] == "unclaim_recovery_required" and result["exit_code"] == 1
    assert "private-value" not in json.dumps(result) and "unclaim" in result["next_action"]
    for verb in ("claim", "release", "done"):
        result = getattr(queue, verb)(make_store, "ONE", expect=revision, lane="alpha", now=10000)
        assert result["reason"] == "unclaim_recovery_required"
    recovered = unclaim(make_store, revision)
    assert not recovered["refused"] and recovered["item"]["state"] == "queued"
    assert team.read_leases(make_store).get("alpha") is None and len(unclaim_metric_rows(make_store)) == 1


def race_unclaim(arguments):
    """Run one unclaim in this process after installing the caller's home."""
    root, revision, home = arguments
    restore = install_passwd_home(home)
    try:
        return unclaim(root, revision)
    finally:
        restore()


def probe_unclaim_homes(arguments):
    """Probe both homes sequentially in one spawned worker."""
    root, revision, homes = arguments
    results = []
    for home in homes:
        restore = install_passwd_home(home)
        try:
            results.append(queue.unclaim(root, "ONE", expect=revision, lane="alpha", now=102,
                                         caller="owner", writer_stopped=False))
        finally:
            restore()
    return results


def _run_claim_race_job(job):
    worker, arguments = job
    return worker(arguments)


def _spawn_claim_race(jobs, *, timeout=30, ready=None):
    return _spawn_race(_run_claim_race_job, jobs, timeout=timeout, ready=ready)


def _block_claim_race(arguments):
    entered, release, returned = arguments
    if os.name == "posix":
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    entered.set()
    release.wait(8)  # Let a regressed shutdown fail without stranding this child.
    returned.touch()


def test_blocked_unclaim_race_worker_is_reaped_before_retry(make_store, passwd_home):
    revision, _ = held(make_store)
    children_before = set(multiprocessing.active_children())
    returned = make_store.parent / "blocked-worker-returned"
    with _PipeControls(multiprocessing.get_context("spawn")) as controls:
        job = (_block_claim_race, (controls.entered, controls.worker_release, returned))
        with pytest.raises(FutureTimeoutError):
            _spawn_claim_race([job], timeout=1, ready=controls.entered)
        assert controls.entered.is_set(), "the worker did not enter the blocked operation"
        assert not returned.exists(), "shutdown waited for the blocked worker to return"
        assert set(multiprocessing.active_children()) == children_before

    jobs = [(race_unclaim, (make_store, revision, str(passwd_home)))] * 2
    results = _spawn_claim_race(jobs)
    assert sorted(row["refused"] for row in results) == [False, True]
    assert next(row for row in results if row["refused"])["reason"] == "stale_revision"
    assert len(unclaim_metric_rows(make_store)) == 1
    assert set(multiprocessing.active_children()) == children_before


@unclaim_regression(CONCURRENT_CASES)
def test_concurrent_unclaims_have_one_recorded_winner(make_store, passwd_home, record_property):
    revision, _ = held(make_store)
    entry = observe_unclaim_state(make_store)
    jobs = [(race_unclaim, (make_store, revision, str(passwd_home)))] * 2
    results = _spawn_claim_race(jobs)
    assert sorted(row["refused"] for row in results) == [False, True]
    after = observe_unclaim_state(make_store, winners=sum(not row["refused"] for row in results))
    loser = next(row for row in results if row["refused"])
    yield RefusalObservation(loser, Phase.CONCURRENT_LOSER, entry, after)
    assert next(row for row in results if row["refused"])["reason"] == "stale_revision"
    assert len(unclaim_metric_rows(make_store)) == 1


def test_unclaim_unsupported_platform_is_fixed(tmp_path, monkeypatch):
    monkeypatch.setattr(queue, "descriptor_supported", lambda: False)
    result = unclaim(tmp_path, "0" * 64)
    assert result["reason"] == "unsupported_platform" and result["exit_code"] == 1


def test_oversized_receipt_refuses_before_releasing(make_store, monkeypatch):
    revision, oid = held(make_store)
    target = receipt_path(make_store, "ab" * 32)
    target.parent.mkdir()
    target.write_bytes(b"x" * (65536 + 1))
    monkeypatch.setattr(team_claims, "secrets", SimpleNamespace(token_hex=lambda size: "ab" * 32))
    path = make_store / ".aegis/state/team-queue.json"
    before = path.read_bytes()
    result = unclaim(make_store, revision)
    assert result["reason"] == "unclaim_event_unavailable" and result["exit_code"] == 1
    assert path.read_bytes() == before and team.read_leases(make_store).get("alpha").oid == oid



def test_metrics_failure_leaves_no_private_receipt_after_unclaim(make_store, monkeypatch):
    revision, oid = held(make_store)
    monkeypatch.setattr(team_claims, "events", SimpleNamespace(**{**vars(events), "try_append": lambda *a, **kw: OSError("private-value")}))
    result = unclaim(make_store, revision)
    assert result["exit_code"] == 0 and result["released_lease_ids"] == [oid], result
    assert "private-value" not in json.dumps(result) and unclaim_metric_rows(make_store) == []
    assert not receipt_path(make_store, result["item"]["revision"]).exists()
    assert unclaim(make_store, revision)["reason"] == "stale_revision"



@unclaim_regression(PUBLICATION_REFUSALS, "phase")
def test_intent_publication_failure_returns_recovery_step(make_store, monkeypatch, phase, record_property):
    revision, oid = held(make_store)
    path = make_store / ".aegis/state/team-queue.json"
    before = path.read_bytes()
    entry = observe_unclaim_state(make_store)
    original = queue._publish
    reached = []

    def failed(root, state, **kwargs):
        if phase == "after-publication":
            original(root, state, **kwargs)
            reached.append(Phase.AFTER_PUBLICATION)
        else:
            reached.append(Phase.BEFORE_PUBLICATION)
        raise OSError("private-value")

    monkeypatch.setattr(queue, "_publish", failed)
    result = unclaim(make_store, revision)
    monkeypatch.setattr(queue, "_publish", original)
    assert len(reached) == 1
    yield RefusalObservation(result, reached[0], entry, observe_unclaim_state(make_store))
    saved = path.read_bytes()
    if phase == "after-publication":
        assert json.loads(saved)["items"] == json.loads(before)["items"]
        assert json.loads(saved)["unclaim"]["revision"] == revision
    else:
        assert saved == before
    assert result["reason"] == "unclaim_recovery_required" and result["exit_code"] == 1
    assert "private-value" not in json.dumps(result)
    assert team.read_leases(make_store).get("alpha").oid == oid
    assert not unclaim(make_store, revision)["refused"]
    assert len(unclaim_metric_rows(make_store)) == 1


def test_symlink_receipt_directory_refuses_without_echo_or_changes(make_store, tmp_path):
    revision, oid = held(make_store)
    outside = tmp_path / "private-value"
    outside.write_text("token=private-value", encoding="utf-8")
    target = make_store / ".aegis/state/unclaim-receipts"
    target.mkdir()
    # Every initial generated ID must refuse this non-directory ancestor.
    target.rmdir()
    symlink_or_skip(outside, target, target_is_directory=False)
    path = make_store / ".aegis/state/team-queue.json"
    before = path.read_bytes()
    result = unclaim(make_store, revision)
    assert result["reason"] == "queue_io_unavailable" and result["exit_code"] == 1
    assert "private-value" not in json.dumps(result)
    assert path.read_bytes() == before and team.read_leases(make_store).get("alpha").oid == oid
    assert outside.read_text(encoding="utf-8") == "token=private-value"



def test_fingerprint_changes_when_a_lease_expires(make_store):
    held(make_store)
    before = queue.list(make_store, now=102)["claimable_fingerprint"]
    after = queue.list(make_store, now=86500)["claimable_fingerprint"]
    assert before != after
    assert queue.list(make_store, now=86501)["claimable_fingerprint"] == after


def test_fingerprint_tracks_holds_leases_and_completion_without_clock_noise(make_store):
    revision, oid = held(make_store)
    fingerprint = lambda now=102: queue.list(make_store, now=now)["claimable_fingerprint"]
    initial = fingerprint()
    assert fingerprint(103) == initial
    team.release(make_store, "alpha", oid, caller="owner")
    freed = fingerprint()
    assert freed != initial
    queue.done(make_store, "ONE", expect=revision, lane="alpha", now=104)
    assert fingerprint() != freed
    added = queue.add(make_store, {"id": "TWO", "title": "Held", "paths": ["docs/**"],
        "capabilities": [], "hold_until": [{"kind": "milestone", "name": "landed"}]}, now=105)
    assert not added["refused"]
    held_fingerprint = fingerprint()
    path = make_store / ".aegis" / "state" / "team-queue.json"
    state = json.loads(path.read_text(encoding="utf-8"))
    state["milestones"] = ["landed"]
    path.write_text(json.dumps(state), encoding="utf-8")
    assert fingerprint() != held_fingerprint
    assert queue.list(make_store, capabilities=["other"], include_done=True, now=102)["claimable_fingerprint"] == fingerprint()


def test_operator_must_acknowledge_stopped_writer(make_store, passwd_home):
    assert team_claims._passwd_home() == str(passwd_home)
    revision, oid = held(make_store)
    path = make_store / ".aegis" / "state" / "team-queue.json"
    before = path.read_bytes()
    result = queue.unclaim(make_store, "ONE", expect=revision, lane="alpha", now=102, caller="owner")
    assert result["refused"] and result["reason"] == "writer_not_stopped"
    assert result["exit_code"] == 1 and "--writer-stopped" in result["next_action"]
    assert path.read_bytes() == before and team.read_leases(make_store).get("alpha").oid == oid


def test_recovery_keeps_intent_when_a_new_lane_lease_appears(make_store, monkeypatch):
    revision, oid = held(make_store)
    original = team_claims._release_lease

    def released_then_crashed(*args, **kwargs):
        original(*args, **kwargs)
        raise OSError("lost acknowledgement")

    monkeypatch.setattr(team_claims, "_release_lease", released_then_crashed)
    assert unclaim(make_store, revision)["reason"] == "unclaim_recovery_required"
    monkeypatch.setattr(team_claims, "_release_lease", original)
    newer = team.claim(make_store, "alpha", ["docs/**"], owner="owner", now=103)
    assert newer.oid != oid
    path = make_store / ".aegis" / "state" / "team-queue.json"
    before = path.read_bytes()
    result = unclaim(make_store, revision)
    assert result["reason"] == "unclaim_recovery_required"
    assert path.read_bytes() == before and "unclaim" in json.loads(before)


def test_receipt_size_refusal_can_be_retried_after_release(make_store, monkeypatch):
    revision, oid = held(make_store)
    # The size bound is for this receipt, independent of events history.
    monkeypatch.setattr(team_claims, "MAX_RECEIPT_BYTES", 32)
    result = unclaim(make_store, revision)
    assert result["reason"] == "unclaim_recovery_required", result
    assert team.read_leases(make_store).get("alpha") is None
    path = make_store / ".aegis/state/team-queue.json"
    intent = json.loads(path.read_bytes())["unclaim"]
    assert not receipt_path(make_store, intent["to_revision"]).exists()
    monkeypatch.setattr(team_claims, "MAX_RECEIPT_BYTES", 65536)
    recovered = unclaim(make_store, revision)
    assert recovered["exit_code"] == 0 and recovered["released_lease_ids"] == [oid]



def test_non_git_lease_free_hold_remains_unmet(make_store, tmp_path):
    result = queue.add(make_store, {"id": "ONE", "title": "Held", "paths": ["src/**"],
        "capabilities": [], "hold_until": [{"kind": "lease_free", "paths": ["src/**"]}]}, now=100)
    assert not result["refused"]
    (make_store / ".git").rename(tmp_path / "retained-git")
    os.environ["GIT_CEILING_DIRECTORIES"] = str(make_store.parent)
    assert gitsafe.run(["rev-parse", "--is-inside-work-tree"], make_store).returncode != 0
    listed = queue.list(make_store, now=102)
    assert not listed["refused"], listed
    assert listed["items"][0]["conditions_met"] is False
    assert listed["items"][0]["blockers"][0]["reason"] == "lease_free"


@pytest.mark.parametrize("case", ["capacity", "lane", "invalid-profile"])
def test_fingerprint_tracks_every_claim_policy_change(make_store, case):
    held(make_store)
    added = queue.add(make_store, {"id": "TWO", "title": "Work", "paths": ["docs/**"], "capabilities": []}, now=100)
    assert not added["refused"]
    profile = make_store / ".aegis" / "team" / "profile.json"
    profile.parent.mkdir(exist_ok=True)
    if case == "invalid-profile":
        profile.write_text("{}", encoding="utf-8")
    elif case == "lane":
        profile.write_text(json.dumps({"version": 1, "run_config": {"limits": {"writers_max": 2}}}), encoding="utf-8")
    lane = "gamma" if case == "lane" else "beta"
    result = queue.claim(make_store, "TWO", expect=added["item"]["revision"], lane=lane, now=102)
    assert result["reason"] == {"lane": "blocked", "capacity": "capacity_full", "invalid-profile": "profile_unavailable"}[case]
    before = queue.list(make_store, now=102)["claimable_fingerprint"]
    if case == "lane":
        config = make_store / ".aegis" / "team.json"
        value = json.loads(config.read_text())
        value["lanes"]["gamma"] = ["docs/**"]
        config.write_text(json.dumps(value), encoding="utf-8")
    else:
        profile.write_text(json.dumps({"version": 1, "run_config": {"limits": {"writers_max": 2}}}), encoding="utf-8")
    assert queue.list(make_store, now=102)["claimable_fingerprint"] != before
    assert not queue.claim(make_store, "TWO", expect=added["item"]["revision"], lane=lane, now=104)["refused"]


def mutate_lease(root, mutation):
    current = team.read_leases(root).get("alpha")
    if mutation in ("removed", "same-lane", "foreign") and current is not None:
        team.release(root, "alpha", current.oid, caller="external")
    if mutation == "same-lane":
        team.claim(root, "alpha", ["docs/**"], owner="owner", now=103)
    elif mutation == "foreign":
        team.claim(root, "beta", ["src/**"], owner="external", now=103)
    elif mutation == "unreadable":
        bad = gitsafe.write_blob(root, b"{}")
        gitsafe.update_ref(root, team.lane_ref("beta"), bad, None)


@pytest.mark.parametrize("phase", ["before-intent", "after-intent", "after-release", "after-receipt", "before-final"])
@pytest.mark.parametrize("mutation", ["unchanged", "removed", "same-lane", "foreign", "unreadable"])
def test_crash_and_lease_state_matrix(make_store, monkeypatch, record_property, phase, mutation):
    revision, _ = held(make_store)
    path = make_store / ".aegis" / "state" / "team-queue.json"
    # A rollback must preserve formatting as well as decoded scheduling facts.
    path.write_text(json.dumps(json.loads(path.read_text()), indent=2) + "\n", encoding="utf-8")
    original_bytes = path.read_bytes()
    original_publish, original_release, original_write = queue._publish, team_claims._release_lease, team_claims._write_receipt
    armed, removed_by_us = [True], []

    def publication(root, state, **kwargs):
        if armed[0] and phase == "before-intent":
            raise OSError("injected before intent")
        if armed[0] and phase == "before-final" and "unclaim" not in state:
            raise OSError("injected before final")
        result = original_publish(root, state, **kwargs)
        if armed[0] and phase == "after-intent":
            raise OSError("injected after intent")
        return result

    def releasing(root, lane, oid, **kwargs):
        result = original_release(root, lane, oid, **kwargs)
        if result:
            removed_by_us.append(oid)
        if armed[0] and phase == "after-release":
            raise OSError("injected after release")
        return result

    def writing(state_root, intent):
        original_write(state_root, intent)
        if armed[0] and phase == "after-receipt":
            raise OSError("injected after receipt")

    monkeypatch.setattr(queue, "_publish", publication)
    monkeypatch.setattr(team_claims, "_release_lease", releasing)
    monkeypatch.setattr(team_claims, "_write_receipt", writing)
    first = unclaim(make_store, revision)
    assert first["reason"] == "unclaim_recovery_required"
    # Every blocked recovery in this matrix is an injected I/O failure. The cause
    # entry is present on the first refusal, before the lease mutation on retry.
    assert [row["reason"] for row in first["blockers"]] == [
        "unclaim_recovery_required", "queue_io_unavailable"], first
    assert set(first["blockers"][1]) == {"refused", "reason", "next_action"}, first
    assert "injected" not in json.dumps(first["blockers"])
    fault_bytes = path.read_bytes()
    pending = "unclaim" in json.loads(fault_bytes)
    assert pending is (phase != "before-intent")
    if not pending:
        assert fault_bytes == original_bytes
    armed[0] = False
    mutate_lease(make_store, mutation)
    before_retry = path.read_bytes()
    result = unclaim(make_store, revision)
    after_retry = path.read_bytes()
    rows = unclaim_metric_rows(make_store)
    evidence = {"phase": phase, "mutation": mutation, "original_bytes": original_bytes.decode(),
        "fault_bytes": fault_bytes.decode(), "intent": json.loads(fault_bytes).get("unclaim"),
        "before_retry_bytes": before_retry.decode(), "after_retry_bytes": after_retry.decode(),
        "receipt": rows, "refusal": result.get("reason"), "our_releases": removed_by_us}
    record_property("transition_matrix", json.dumps(evidence, sort_keys=True))
    if pending and mutation in ("same-lane", "foreign", "unreadable"):
        assert result["reason"] == "unclaim_recovery_required", evidence
        assert result["exit_code"] == 1, evidence
        assert after_retry == before_retry and "unclaim" in json.loads(after_retry), evidence
        # The recovery command stays first. The second entry is only the sanitized cause.
        assert [row["reason"] for row in result["blockers"]] == [
            "unclaim_recovery_required", "unclaim_lease_refused"], evidence
        cause = result["blockers"][1]
        assert set(cause) == {"refused", "reason", "lane", "lease_oid", "next_action"}, evidence
        assert cause["lane"] == ("alpha" if mutation == "same-lane" else "beta"), evidence
        assert cause["lease_oid"] and len(cause["lease_oid"]) in (40, 64), evidence
        assert all(character in "0123456789abcdef" for character in cause["lease_oid"]), evidence
        assert "aegis team release " + cause["lane"] in cause["next_action"], evidence
        assert cause["lease_oid"] in cause["next_action"], evidence
    elif not pending and mutation in ("foreign", "unreadable"):
        assert result["reason"] == "unclaim_lease_refused" and result["exit_code"] == 1, evidence
        assert after_retry == original_bytes, evidence
        assert [row["reason"] for row in result["blockers"]] == ["unclaim_lease_refused"], evidence
    else:
        assert not result["refused"] and result["item"]["state"] == "queued", evidence
        assert "unclaim" not in json.loads(after_retry), evidence
        assert set(result["released_lease_ids"]) <= set(removed_by_us), evidence
    assert len(rows) <= 1, evidence
    for row in rows:
        assert row["detail"]["writer_stopped"] is True, evidence
        assert set(row["detail"]["released_lease_ids"]) <= set(removed_by_us), evidence


@pytest.mark.parametrize("mutation", ["same-lane", "foreign", "unreadable"])
def test_initial_lease_less_race_restores_exact_bytes(make_store, monkeypatch, mutation):
    revision, oid = held(make_store)
    team.release(make_store, "alpha", oid, caller="external")
    path = make_store / ".aegis" / "state" / "team-queue.json"
    path.write_text(json.dumps(json.loads(path.read_text()), indent=2) + "\n", encoding="utf-8")
    before, original, changed = path.read_bytes(), queue._publish, []

    def publication(root, state, **kwargs):
        original(root, state, **kwargs)
        if not changed:
            changed.append(True)
            if mutation == "same-lane":
                team.claim(root, "alpha", ["src/**"], owner="owner", now=103)
            else:
                mutate_lease(root, mutation)

    monkeypatch.setattr(queue, "_publish", publication)
    result = unclaim(make_store, revision)
    assert result["reason"] == "unclaim_lease_refused"
    assert path.read_bytes() == before and unclaim_metric_rows(make_store) == []


def test_externally_removed_lease_is_not_attested(make_store, monkeypatch):
    revision, oid = held(make_store)
    original, changed = queue._publish, []
    path = make_store / ".aegis" / "state" / "team-queue.json"
    before = path.read_bytes()

    def publication(root, state, **kwargs):
        original(root, state, **kwargs)
        if not changed:
            changed.append(True)
            team.release(root, "alpha", oid, caller="external")

    monkeypatch.setattr(queue, "_publish", publication)
    result = unclaim(make_store, revision)
    assert result["reason"] == "unclaim_lease_refused"
    assert path.read_bytes() == before and unclaim_metric_rows(make_store) == []


@pytest.mark.parametrize("mutation", ["same-lane", "foreign", "unreadable"])
def test_last_publication_guard_refuses_a_new_lease(make_store, monkeypatch, mutation):
    revision, _ = held(make_store)
    original = queue._publish

    def publication(root, state, **kwargs):
        if "unclaim" not in state:
            mutate_lease(root, mutation)
        return original(root, state, **kwargs)

    monkeypatch.setattr(queue, "_publish", publication)
    result = unclaim(make_store, revision)
    assert result["reason"] == "unclaim_recovery_required"
    state = json.loads((make_store / ".aegis" / "state" / "team-queue.json").read_text())
    assert "unclaim" in state and state["items"]["ONE"]["state"] == "claimed"


@pytest.mark.parametrize("offset", [-1, 0, 1])
def test_private_receipt_byte_limit_boundaries(make_store, monkeypatch, offset):
    revision, oid, path = plant_pending(make_store, monkeypatch)
    pending = json.loads(path.read_bytes())["unclaim"]
    target = receipt_path(make_store, pending["to_revision"])
    target.parent.mkdir()
    # White-space padding cannot evade the file byte cap before JSON decoding.
    body = json.dumps(receipt_detail(pending)).encode("ascii")
    target.write_bytes(body + b" " * (65536 + offset - len(body)))
    result = unclaim(make_store, revision)
    if offset > 0:
        _assert_recovery_cause(result, "unclaim_event_unavailable")
    else:
        _assert_recovery_cause(result, "unclaim_lease_refused", lane="alpha", lease_oid=oid)
    assert json.loads(path.read_bytes())["unclaim"] == pending



@pytest.mark.parametrize("failure", ["start", "timeout", "nonzero"])
def test_git_observation_failure_never_clears_holds(make_store, monkeypatch, failure):
    held(make_store)

    def failed(*args, **kwargs):
        if failure == "nonzero":
            return SimpleNamespace(returncode=128, stdout=b"", stderr=b"private-value")
        raise gitsafe.GitError("private-value " + failure)

    monkeypatch.setattr(team_claims, "gitsafe", SimpleNamespace(**{**vars(gitsafe), "run": failed}))
    result = queue.list(make_store, now=102)
    assert result["reason"] == "queue_io_unavailable" and result["exit_code"] == 1
    assert "private-value" not in json.dumps(result) and "claimable_fingerprint" not in result


def test_recovery_blockers_and_returned_hold_view(make_store, monkeypatch):
    revision, _ = held(make_store)
    path = make_store / ".aegis" / "state" / "team-queue.json"
    state = json.loads(path.read_text())
    state["items"]["ONE"]["item"]["hold_until"] = [{"kind": "lease_free", "paths": ["docs/**"]}]
    path.write_text(json.dumps(state), encoding="utf-8")
    original = team_claims._release_lease

    def failed(*args, **kwargs):
        raise OSError("private-value")

    monkeypatch.setattr(team_claims, "_release_lease", failed)
    first = unclaim(make_store, revision, reason="Waiting for review")
    monkeypatch.setattr(team_claims, "_release_lease", original)
    assert [row["reason"] for row in first["blockers"]] == [
        "unclaim_recovery_required", "queue_io_unavailable"]
    assert set(first["blockers"][1]) == {"refused", "reason", "next_action"}
    assert "private-value" not in json.dumps(first)
    for result in (first, queue.list(make_store, now=102), queue.audit(make_store, now=102)):
        blocker = result["blockers"][0]
        assert (blocker["item_id"], blocker["lane"], blocker["revision"], blocker["caller"]) == (
            "ONE", "alpha", revision, "owner")
        assert revision in blocker["next_action"] and "--writer-stopped" in blocker["next_action"]
        assert blocker["reason_text"] == "Waiting for review"
    for result in (queue.list(make_store, now=102), queue.audit(make_store, now=102)):
        assert [row["reason"] for row in result["blockers"]] == ["unclaim_recovery_required"]
    result = unclaim(make_store, revision)
    assert not result["refused"] and result["item"]["conditions_met"] is False
    assert result["item"]["blockers"][0]["reason"] == "lease_free"


def test_initial_receipt_absence_is_checked_once(make_store, monkeypatch):
    revision, _ = held(make_store)
    opened = []
    original = storage.confined_file

    def counted(*args, **kwargs):
        opened.append(args)
        return original(*args, **kwargs)

    monkeypatch.setattr(team_claims, "storage", SimpleNamespace(**{
        **vars(storage), "confined_file": counted, "ConfinedFileError": storage.ConfinedFileError}))
    assert not unclaim(make_store, revision)["refused"]
    receipt_opens = [args for args in opened if args[1][0] == "unclaim-receipts"]
    assert len(receipt_opens) == 3  # Initial absence, exclusive create, removal.
    assert all(args[1][0] == "unclaim-receipts" for args in opened), opened



def test_private_receipt_recovery_ignores_malformed_metrics(make_store, monkeypatch):
    revision, _ = held(make_store)
    original_publish = queue._publish

    def publication(root, state, **kwargs):
        if "unclaim" not in state:
            raise OSError("injected before final")
        return original_publish(root, state, **kwargs)

    monkeypatch.setattr(queue, "_publish", publication)
    assert unclaim(make_store, revision)["reason"] == "unclaim_recovery_required"
    monkeypatch.setattr(queue, "_publish", original_publish)
    # The receipt already exists; unrelated malformed history cannot defeat it.
    events.events_path(make_store).write_bytes(b"private-value")
    assert not unclaim(make_store, revision)["refused"]



def test_retry_release_cas_refusal_retains_intent(make_store, monkeypatch):
    revision, _ = held(make_store)
    original = team_claims._release_lease

    def unavailable(*args, **kwargs):
        raise OSError("injected before release")

    monkeypatch.setattr(team_claims, "_release_lease", unavailable)
    assert unclaim(make_store, revision)["reason"] == "unclaim_recovery_required"
    path = make_store / ".aegis" / "state" / "team-queue.json"
    before = path.read_bytes()

    def moved(root, lane, oid, **kwargs):
        team.renew(root, lane, oid, now=103)
        return original(root, lane, oid, **kwargs)

    monkeypatch.setattr(team_claims, "_release_lease", moved)
    result = unclaim(make_store, revision)
    assert result["reason"] == "unclaim_recovery_required"
    assert path.read_bytes() == before and "unclaim" in json.loads(before)


def test_maximum_reason_keeps_a_complete_retry_command(make_store, monkeypatch):
    revision, _ = held(make_store)
    reason = "A" * queue.MAX_TEXT
    original = team_claims._release_lease

    def failed(*args, **kwargs):
        raise OSError("injected before release")

    monkeypatch.setattr(team_claims, "_release_lease", failed)
    result = unclaim(make_store, revision, reason=reason)
    blocker = result["blockers"][0]
    action = blocker["next_action"]
    assert action.startswith("Retry as the recorded caller: ")
    assert action.index("--writer-stopped") < action.index("--workspace")
    assert str(make_store) in action and len(action) <= queue.MAX_TEXT
    assert action == queue._shown(action) and "\n" not in action
    assert blocker["reason_text"] == reason
    monkeypatch.setattr(team_claims, "_release_lease", original)
    assert not unclaim(make_store, revision)["refused"]


def test_initial_io_refusal_before_release_restores_exact_bytes(make_store, monkeypatch):
    revision, oid = held(make_store)
    path = make_store / ".aegis" / "state" / "team-queue.json"
    path.write_text(json.dumps(json.loads(path.read_text()), indent=2) + "\n", encoding="utf-8")
    before, original, reads = path.read_bytes(), team.read_leases, []

    def failed(root, **_kwargs):
        reads.append(True)
        if len(reads) > 1:
            raise gitsafe.GitError("private-value")
        return original(root)

    monkeypatch.setattr(team_claims, "team", SimpleNamespace(**{**vars(team), "read_leases": failed}))
    result = unclaim(make_store, revision)
    assert result["reason"] == "queue_io_unavailable" and "private-value" not in json.dumps(result)
    assert path.read_bytes() == before and team.read_leases(make_store).get("alpha").oid == oid


def test_external_delete_inside_cas_is_never_attested(make_store, monkeypatch):
    revision, oid = held(make_store)
    original, removed = gitsafe.update_ref, []

    def external_delete(root, ref, new, old, **kwargs):
        if new is None and ref == team.lane_ref("alpha") and not removed:
            original(root, ref, None, old, single_attempt=True)
            removed.append(old)
        return original(root, ref, new, old, **kwargs)

    proxy = SimpleNamespace(**{**vars(gitsafe), "update_ref": external_delete})
    monkeypatch.setattr(team, "gitsafe", proxy)
    monkeypatch.setattr(team_claims, "gitsafe", proxy)
    result = unclaim(make_store, revision)
    assert oid not in result.get("released_lease_ids", [])
    assert all(oid not in row["detail"]["released_lease_ids"] for row in unclaim_metric_rows(make_store))
    monkeypatch.setattr(team, "gitsafe", gitsafe)
    monkeypatch.setattr(team_claims, "gitsafe", gitsafe)
    if result["refused"]:
        assert result["reason"] == "unclaim_recovery_required"
        result = unclaim(make_store, revision)
    assert not result["refused"] and result["released_lease_ids"] == []


def pad_queue(root, target):
    path = root / ".aegis" / "state" / "team-queue.json"
    state = json.loads(path.read_bytes())
    state["items"]["PAD"] = {"item": {"id": "PAD", "title": "Retained work", "paths": ["pad/**"],
        "capabilities": [], "invariants": []}, "state": "done", "revision": "1" * 64,
        "lane": None, "expires_at": None}
    state["items"]["ONE"]["item"]["invariants"] = []
    remaining = target - len(json.dumps(state, separators=(",", ":")).encode("ascii"))
    for identifier in ("ONE", "PAD"):
        values = state["items"][identifier]["item"]["invariants"]
        while remaining and len(values) < queue.MAX_FIELDS:
            length = min(queue.MAX_TEXT, remaining - 2 - bool(values))
            assert length >= 0
            values.append("x" * length)
            remaining -= length + 2 + (len(values) > 1)
    assert remaining == 0
    raw = json.dumps(state, separators=(",", ":")).encode("ascii")
    assert len(raw) == target <= queue.MAX_BYTES
    path.write_bytes(raw)
    assert not queue.list(root, now=102)["refused"]
    return path, raw


@pytest.mark.parametrize("phase", ["intent", "released-ids"])
def test_unclaim_queue_size_failure_preserves_phase_and_compact_guidance(make_store, phase):
    revision, oid = held(make_store)
    intent = {"id": "ONE", "revision": revision, "lane": "alpha", "caller": "owner", "reason": "",
        "lease_oid": oid, "to_revision": "0" * 64, "writer_stopped": True, "released_lease_ids": []}
    overhead = len(',"unclaim":' + json.dumps(intent, separators=(",", ":")))
    target = queue.MAX_BYTES - 1 - (overhead if phase == "released-ids" else 0)
    path, before = pad_queue(make_store, target)
    result = unclaim(make_store, revision)
    assert result["refused"] and result["exit_code"] == 1
    assert result["reason"] == ("queue_size_limit" if phase == "intent" else "unclaim_recovery_required")
    assert "aegis team queue compact" in json.dumps(result)
    if phase == "released-ids":
        assert [row["reason"] for row in result["blockers"]] == [
            "unclaim_recovery_required", "queue_size_limit"]
        assert set(result["blockers"][1]) == {"refused", "reason", "next_action"}
    assert unclaim_metric_rows(make_store) == []
    if phase == "intent":
        assert path.read_bytes() == before
        assert team.read_leases(make_store).get("alpha").oid == oid
    else:
        pending = json.loads(path.read_bytes())["unclaim"]
        assert pending["released_lease_ids"] == [] and pending["lease_oid"] == oid
        assert team.read_leases(make_store).get("alpha") is None
        recovered = unclaim(make_store, revision)
        assert not recovered["refused"] and recovered["item"]["state"] == "queued"
        assert recovered["released_lease_ids"] == []
        assert len(unclaim_metric_rows(make_store)) == 1 and "unclaim" not in json.loads(path.read_bytes())


@pytest.mark.timing
@pytest.mark.parametrize("case", ["holds", "foreign-lease"])
def test_large_fingerprint_observation_has_linear_evaluation_budget(make_store, monkeypatch, record_property, case):
    count, lane_count, holds = 128, 4000, 64 if case == "holds" else 0
    config = {"v": 1, "lanes": {"l%04d" % index: [] for index in range(lane_count)}}
    config_raw = json.dumps(config, separators=(",", ":")).encode("ascii")
    assert len(config_raw) < 65536
    (make_store / ".aegis" / "team.json").write_bytes(config_raw)
    state = {"version": 1, "items": {}, "milestones": [], "completed": {}}
    for index in range(count):
        identifier = "I%03d" % index
        state["items"][identifier] = {"item": {"id": identifier, "title": "Work", "paths": ["src/**"],
            "capabilities": [], "hold_until": [{"kind": "lease_free", "paths": ["src/**"]}] * holds},
            "state": "queued", "revision": "%064x" % index, "lane": None, "expires_at": None}
    path = make_store / ".aegis" / "state" / "team-queue.json"
    path.parent.mkdir()
    raw = json.dumps(state, separators=(",", ":")).encode("ascii")
    assert len(raw) <= queue.MAX_BYTES
    path.write_bytes(raw)
    lease = team.claim(make_store, "l3999", ["src/**"], owner="owner", now=100)
    counts = {"items": 0, "holds": 0, "overlaps": 0, "live_checks": 0,
              "foreign_lease": 0, "capacity": 0}
    original_blockers, original_live, paths = queue._blockers, queue._live, queue.team_paths
    original_foreign, original_capacity = queue._foreign_lease, queue._capacity

    def blockers(item, *args, **kwargs):
        counts["items"] += 1
        counts["holds"] += len(item.get("hold_until", []))
        assert counts["items"] <= count, counts
        return original_blockers(item, *args, **kwargs)

    def overlap(*args):
        counts["overlaps"] += 1
        assert counts["overlaps"] <= count * (holds + 2), counts
        return paths.overlap(*args)

    def live(*args):
        counts["live_checks"] += 1
        assert counts["live_checks"] <= 4 * (count * holds + count * lane_count), counts
        return original_live(*args)

    def foreign(*args):
        counts["foreign_lease"] += 1
        return original_foreign(*args)

    def capacity(*args):
        counts["capacity"] += 1
        return original_capacity(*args)

    monkeypatch.setattr(queue, "_blockers", blockers)
    monkeypatch.setattr(queue, "_live", live)
    monkeypatch.setattr(queue, "_foreign_lease", foreign)
    monkeypatch.setattr(queue, "_capacity", capacity)
    monkeypatch.setattr(queue, "team_paths", SimpleNamespace(**{**vars(paths), "overlap": overlap}))
    started = time.monotonic()
    result = queue.list(make_store, now=102)
    elapsed = time.monotonic() - started
    assert not result["refused"] and len(result["items"]) == count
    assert counts["holds"] == count * holds
    assert elapsed < 30, (elapsed, counts)
    record_property("observation_budget", json.dumps({**counts, "seconds": elapsed,
        "config_bytes": len(config_raw), "queue_bytes": len(raw), "lanes": lane_count, "items": count}))
    assert counts["foreign_lease"] == 0, counts
    assert counts["capacity"] <= lane_count, counts
    monkeypatch.setattr(queue, "_blockers", original_blockers)
    monkeypatch.setattr(queue, "_live", original_live)
    monkeypatch.setattr(queue, "team_paths", paths)
    monkeypatch.setattr(queue, "_foreign_lease", original_foreign)
    monkeypatch.setattr(queue, "_capacity", original_capacity)
    revision = result["items"][0]["revision"]
    claimed = queue.claim(make_store, "I000", expect=revision, lane="l3999", now=102)
    assert claimed["refused"] is (case == "holds")
    assert team.read_leases(make_store).get("l3999").oid == lease.oid


# Captured through queue.list before the round-three eligibility refactor.
ROUND_TWO_FINGERPRINTS = {
    "capacity": "162258c7ce5dec555aadf8aaa186679e6cb9c5baac7373d50668d67d274c63c6",
    "completed": "8e7ebcd88a45c3c3ab060b099b5e9cf52f99b53bceddde0b5c1927f37b3592e3",
    "dependency": "909972b8569e17b9200e90358cec22f9daef4fc295b642380e5e22ae9d4561db",
    "expired": "79cf67effd83b5ae8597ebe36054f3c72d9bdee0b22ad2ef2d63e6d7fc27f09c",
    "foreign-lease": "162258c7ce5dec555aadf8aaa186679e6cb9c5baac7373d50668d67d274c63c6",
    "invalid-profile": "b6630774f47e0b674f8eb26fe4a5182bdad6adfbc63696c29a0a2b44c59a9d75",
    "judgment": "35d1c4885b682e0066582224aef744ed8584e34b4351f0261ab1166b10d37cb8",
    "live": "9b7b500941401d0b9fa63401d40e4b27fed98ca25c75ecc2c5e770ba7eb53487",
    "milestone": "abfe5e4310590811dece721310638e8fa43eff91ece1520165eeab16872f530c",
    "no-lanes": "598998c636df61cba70010c24d5c326496a8154f69d12203e53645cf2c91cf0d",
    "own-lease": "370934775538b01d7cfba28903c45685c0baf710e5af4997fd8c590151cbfb28",
    "queued": "512658d25aa593fd9f0dbcbdfb26a4d5e5ea9f3e7c44a6986ecc3a501bac5aa6",
    "unreadable": "1b4401d55ed4f8f8f109c3c8bfbc549765ac9d3a8f998b84cd7e2c17e43e24c4",
}


@pytest.mark.parametrize("case", ROUND_TWO_FINGERPRINTS)
def test_round_two_fingerprint_golden(make_store, monkeypatch, record_property, case):
    row = {"item": {"id": "ONE", "title": "Work", "paths": ["src/**"], "capabilities": []},
        "state": "queued", "revision": "1" * 64, "lane": None, "expires_at": None}
    state = {"version": 1, "items": {"ONE": row}, "milestones": [], "completed": {}}
    found = team.LeaseSet()
    if case == "judgment":
        row["item"]["hold"] = "Review"
    elif case == "dependency":
        row["item"]["after"] = ["PRE"]
    elif case == "milestone":
        row["item"]["hold_until"] = [{"kind": "milestone", "name": "landed"}]
    elif case in ("live", "expired"):
        row.update(state="claimed", lane="alpha", expires_at=103 if case == "live" else 102)
    elif case in ("own-lease", "foreign-lease", "capacity"):
        lane = "alpha" if case == "own-lease" else "foreign"
        paths = ("docs/**",) if case == "capacity" else ("src/**",)
        found = team.LeaseSet((team.Lease(lane, "implementer", "owner", "0" * 16, 1,
                                        None, paths, 100, 3600, "a" * 40),), ())
    elif case == "unreadable":
        found = team.LeaseSet((), (team.Unreadable("foreign", team.lane_ref("foreign"), "b" * 40, "invalid"),))
    elif case == "invalid-profile":
        profile = make_store / ".aegis" / "team" / "profile.json"
        profile.parent.mkdir()
        profile.write_text("{}", encoding="utf-8")
    elif case == "no-lanes":
        (make_store / ".aegis" / "team.json").write_text('{"v":1,"lanes":{}}', encoding="utf-8")
    elif case == "completed":
        state["completed"]["PRE"] = True
        row["item"]["after"] = ["PRE"]
    path = make_store / ".aegis" / "state" / "team-queue.json"
    path.parent.mkdir()
    path.write_text(json.dumps(state, separators=(",", ":")), encoding="utf-8")
    monkeypatch.setattr(team_claims, "observe_leases", lambda root: (found, True))
    result = queue.list(make_store, now=102)
    assert not result["refused"], result
    record_property("round_two_golden", json.dumps({case: result["claimable_fingerprint"]}))
    assert result["claimable_fingerprint"] == ROUND_TWO_FINGERPRINTS[case]


# Public full-list response hashes captured at d896c4db before product edits.
LANE_ELIGIBILITY_GOLDENS = {
    "empty": "e1395b2bd419e1e2aeb537041a844ef9266fa7de16bf874b8641f2734ec26787",
    "cover-alpha": "2f43411ae899098a532d6949ecc3d62e50589cece06a7f7a08477bc0bdefb380",
    "cover-beta": "ece667d317c79e2fd0bd18df6f0f185bf04501f96977c05e31a4c41dd495f344",
    "cover-two": "cca91a8d827952b90274355a4592a700b64e0963a11d92f395cf25e85dab14e8",
    "cover-unconfigured": "03a3a521a094a759def2001e0350d256f7689e8f7b7d80b627f1076b9d28b155",
    "busy-cover": "186c01a4b25b2d4cdd4932eda7d06d4738bfb73b58514219458d20cceab90659",
    "busy-other": "9063f30b3d7f83dc50fe90212f0f4fe37b4ae469d971557fa4ce632eb7fd7f24",
    "busy-all": "27783ed7d5fbe427bfd0b1cdd3026a534ea382b5a913f4c045bef2e54c4b724a",
    "capacity-cover": "11b4dae0dfeba1f5ced56bf649156215ad9fa690381a4ed23a0c1508a02baab9",
    "capacity-empty": "f4e907d8122600c044fdc039a762e70d637f6b178ddc1246c7124dcb3393a7dd",
    "over-capacity": "e840265df73173094d71b60c38dd2950a15d50b90567eefc7a79bc02ef967915",
    "invalid-profile": "b3797bbdb6aa1642bc30bef6685feb0f71545f4ebf742eeb6cec8c30b4af41a9",
    "unchecked": "ca32255d9472dee8c9956f9601ee77925a6897d943dfa64c7b2d92fd4fcb710a",
    "unreadable": "812da6d72e931a910078d9aa72da9be24b7156afc78fbdd0bada968f226df834",
    "done": "8107aa3525fd39fe96e9c01037ebaabe64f33c065397d9c813f56bc02294c197",
    "live": "099dd4b9c8acb5e4f2b5deea46d752f631ba4bc56c65c5875622dd518a20372e",
    "expired": "c5d8679843f9c195682bd1b3de8de843efa19b362fa41b32367157fac0fa9420",
    "no-lanes": "5c0899720345c4107f16946d81b9ef32d6895058a9b80b307e57c02d618e5790",
}


@pytest.mark.parametrize("case,claimable", [
    ("empty", True), ("cover-alpha", True), ("cover-beta", True),
    ("cover-two", False), ("cover-unconfigured", False),
    ("busy-cover", False), ("busy-other", True), ("busy-all", False),
    ("capacity-cover", True), ("capacity-empty", False), ("over-capacity", False),
    ("invalid-profile", False), ("unchecked", False), ("unreadable", False),
    ("done", False), ("live", False), ("expired", True), ("no-lanes", False),
])
def test_list_lane_eligibility_matrix(make_store, monkeypatch, record_property, case, claimable):
    row = {"item": {"id": "ONE", "title": "Work", "paths": ["src/**"], "capabilities": []},
        "state": "queued", "revision": "1" * 64, "lane": None, "expires_at": None}
    state = {"version": 1, "items": {"ONE": row}, "milestones": [], "completed": {}}
    lanes = {"alpha": ["src/**"], "beta": ["docs/**"]}
    lease_specs = {
        "cover-alpha": [("alpha", "src/**")], "cover-beta": [("beta", "src/**")],
        "cover-two": [("alpha", "src/**"), ("beta", "src/**")],
        "cover-unconfigured": [("foreign", "src/**")],
        "busy-cover": [("alpha", "src/**")], "busy-other": [("alpha", "src/**")],
        "capacity-cover": [("alpha", "src/**")], "capacity-empty": [("foreign", "docs/**")],
        "over-capacity": [("alpha", "src/**"), ("beta", "docs/**")],
    }
    leases = tuple(team.Lease(lane, "implementer", "owner", "0" * 16, 1, None,
                             (scope,), 100, 3600, str(index + 1) * 40)
                   for index, (lane, scope) in enumerate(lease_specs.get(case, [])))
    unreadable = ((team.Unreadable("foreign", team.lane_ref("foreign"), "b" * 40, "invalid"),)
                  if case == "unreadable" else ())
    found, checked = team.LeaseSet(leases, unreadable), case != "unchecked"
    if case in ("busy-cover", "busy-other", "busy-all"):
        busy_lanes = ("alpha", "beta") if case == "busy-all" else (
            "beta" if case == "busy-other" else "alpha",)
        for lane in busy_lanes:
            state["items"][lane] = {"item": {"id": lane, "title": "Busy", "paths": ["busy/**"],
                "capabilities": []}, "state": "claimed", "revision": "2" * 64,
                "lane": lane, "expires_at": 200}
    if case == "done":
        row["state"] = "done"
    elif case in ("live", "expired"):
        row.update(state="claimed", lane="alpha", expires_at=103 if case == "live" else 102)
    elif case == "no-lanes":
        lanes = {}
        (make_store / ".aegis" / "team.json").write_text('{"v":1,"lanes":{}}', encoding="utf-8")
    limit = 1 if case.startswith("capacity-") or case == "over-capacity" else 2
    policy = {"valid": True, "writers_max": limit} if case != "invalid-profile" else {"valid": False}
    profile = make_store / ".aegis" / "team" / "profile.json"
    profile.parent.mkdir()
    profile.write_text(json.dumps({"version": 1, "run_config": {"limits": {"writers_max": limit}}})
                       if policy["valid"] else "{}", encoding="utf-8")
    path = make_store / ".aegis" / "state" / "team-queue.json"
    path.parent.mkdir()
    path.write_text(json.dumps(state, separators=(",", ":")), encoding="utf-8")
    before = path.read_bytes()
    monkeypatch.setattr(team_claims, "observe_leases", lambda root: (found, checked))
    expected = team_claims.fingerprint(state, found, 102,
        [["ONE", row["revision"]]] if claimable else [], lanes or None, policy, checked)
    for _ in range(2):
        result = queue.list(make_store, now=102, include_done=True)
        assert not result["refused"], result
        assert result["claimable_fingerprint"] == expected
        assert queue.list(make_store, now=102, view="fingerprint")["claimable_fingerprint"] == expected
        assert path.read_bytes() == before
    # Exclude the release version so a version bump does not invalidate the fixture.
    payload = {key: value for key, value in result.items() if key != "aegis_version"}
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()
    record_property("lane_eligibility_golden", json.dumps({case: digest}))
    assert digest == LANE_ELIGIBILITY_GOLDENS[case]


@pytest.mark.parametrize("view", ["full", "fingerprint"])
def test_list_lane_eligibility_unsupported_platform(tmp_path, monkeypatch, view):
    monkeypatch.setattr(queue, "descriptor_supported", lambda: False)
    result = queue.list(tmp_path, now=102, view=view)
    assert result["refused"] and result["reason"] == "unsupported_platform"
    assert result["exit_code"] == 1


def test_list_lane_eligibility_uses_one_lease_snapshot_and_refreshes(make_store, monkeypatch):
    added = queue.add(make_store, {"id": "ONE", "title": "Work", "paths": ["src/**"],
                                 "capabilities": []}, now=100)
    assert not added["refused"], added
    before = queue.list(make_store, now=102)
    original, published = queue._capacity, []

    def publish_during_observation(*args):
        if not published:
            published.append(team.claim(make_store, "foreign", ["src/**"], owner="owner", now=100))
        return original(*args)

    monkeypatch.setattr(queue, "_capacity", publish_during_observation)
    assert queue.list(make_store, now=102) == before
    assert len(published) == 1
    after = queue.list(make_store, now=102)
    assert not after["refused"], after
    assert after["claimable_fingerprint"] != before["claimable_fingerprint"]
    assert queue.list(make_store, now=102) == after
    team.release(make_store, "foreign", published[0].oid, caller="owner")
    assert queue.list(make_store, now=102) == before


def plant_pending(root, monkeypatch):
    """Publish one pending unclaim, then fail before the lease release."""
    revision, oid = held(root)
    original = queue._publish

    def fail_after(store, state, **kwargs):
        original(store, state, **kwargs)
        if "unclaim" in state:
            raise OSError("injected")

    monkeypatch.setattr(queue, "_publish", fail_after)
    failed = unclaim(root, revision)
    monkeypatch.setattr(queue, "_publish", original)
    assert failed["reason"] == "unclaim_recovery_required", failed
    path = root / ".aegis" / "state" / "team-queue.json"
    assert "unclaim" in json.loads(path.read_bytes())
    return revision, oid, path


def plant_released(root, monkeypatch):
    """Stop after the lease ref is gone and before the receipt is published."""
    revision, oid = held(root)
    original = queue._publish

    def fail_after(store, state, **kwargs):
        original(store, state, **kwargs)
        intent = state.get("unclaim")
        if intent is not None and intent.get("released_lease_ids"):
            raise OSError("injected")

    monkeypatch.setattr(queue, "_publish", fail_after)
    failed = unclaim(root, revision)
    monkeypatch.setattr(queue, "_publish", original)
    assert failed["reason"] == "unclaim_recovery_required", failed
    path = root / ".aegis" / "state" / "team-queue.json"
    saved = json.loads(path.read_bytes())
    assert saved["unclaim"]["released_lease_ids"] == [oid]
    assert team.read_leases(root).get("alpha") is None
    return revision, oid, path


def cause_of(result):
    assert result["reason"] == "unclaim_recovery_required" and result["exit_code"] == 1, result
    assert result["blockers"][0]["reason"] == "unclaim_recovery_required"
    return result["blockers"][1]


@unclaim_regression(FIRST_RECEIPT_CASES)
def test_initial_receipt_refusal_restores_queue_bytes(make_store, record_property):
    revision, oid = held(make_store)
    target = make_store / ".aegis/state/unclaim-receipts"
    target.write_bytes(b"not a directory")
    path = make_store / ".aegis/state/team-queue.json"
    before = path.read_bytes()
    entry = observe_unclaim_state(make_store)
    result = unclaim(make_store, revision)
    yield RefusalObservation(result, Phase.INITIAL_RECEIPT, entry, observe_unclaim_state(make_store))
    assert target.read_bytes() == b"not a directory"
    assert result["reason"] == "unclaim_event_unavailable" and result["exit_code"] == 1
    assert "private-value" not in json.dumps(result)
    assert path.read_bytes() == before and "unclaim" not in json.loads(before)
    assert team.read_leases(make_store).get("alpha").oid == oid
    target.unlink()
    assert not unclaim(make_store, revision)["refused"]



def _covering_double(tmp_path, monkeypatch, raw):
    """One covering object at the shared Git boundary. No repository and no getuid."""
    oid = "d" * 40
    reads = []

    def read_object(root, object_id, limit):
        reads.append(object_id)
        return raw

    def list_refs(root, prefix):
        return [(team.lane_ref("alpha"), oid)]

    monkeypatch.setattr(gitsafe, "read_object", read_object)
    monkeypatch.setattr(gitsafe, "list_refs", list_refs)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(team_claims, "_passwd_home", lambda: str(home))
    state = {"items": {"ONE": {"state": "claimed", "lane": "alpha",
                               "item": {"id": "ONE", "paths": ["src/**"]}}}}
    return tmp_path / "repo", state, oid, reads


def test_later_verdicts_reuse_the_parsed_covering_lease(tmp_path, monkeypatch):
    """check_writer and a later verdict share one object read. A new check reads again."""
    root, state, oid, reads = _covering_double(tmp_path, monkeypatch, _lease_raw())
    seen = []

    def observe(user_root, found, summary):
        seen.append(found.leases[0])
        return {"binding": "no_binding_config", "verdict": {
            "state": "unknown", "reason": "bindings_unavailable", "leases": summary}}

    monkeypatch.setattr(binding, "observe", observe)
    covering = team_claims.check_writer(root, state, "ONE", "alpha", True)
    team_claims._check_writer(root, "alpha", oid, True, covering=covering)
    assert reads == [oid]
    assert len(seen) == 2 and seen[0] is seen[1] and seen[0].oid == oid
    team_claims.check_writer(root, state, "ONE", "alpha", True)
    assert reads == [oid, oid]
    assert seen[2] is not seen[0]


def test_failed_covering_read_retries_only_on_the_next_unclaim(tmp_path, monkeypatch):
    """A failed verdict read is reused until the next transaction resets it."""
    root, state, oid, reads = _covering_double(tmp_path, monkeypatch, _lease_raw())

    def read_object(root, object_id, limit):
        reads.append(object_id)
        raise gitsafe.GitError("private-value")

    monkeypatch.setattr(gitsafe, "read_object", read_object)
    covering = team_claims.check_writer(root, state, "ONE", "alpha", True)
    for _ in range(2):
        assert _refusal_reason(lambda: team_claims._check_writer(
            root, "alpha", oid, False, covering=covering)) == "bindings_unavailable"
    assert reads == [oid]
    assert _refusal_reason(lambda: team_claims._check_writer(root, "alpha", oid, False)) == "bindings_unavailable"
    assert reads == [oid, oid]
    assert _refusal_reason(lambda: team_claims.check_writer(root, state, "ONE", "alpha", False)) == "writer_not_stopped"


def _lease_raw():
    return json.dumps({
        "v": 1, "lane": "alpha", "role": "implementer", "owner": "owner", "claim_id": "a" * 16,
        "gen": 1, "branch": "lane/writer", "paths": ["src/**"], "ts": 50, "ttl_s": 100,
    }).encode()


def _refusal_reason(call):
    with pytest.raises(team_claims.ClaimRefusal) as caught:
        call()
    assert "private-value" not in str(caught.value)
    return caught.value.reason


@pytest.mark.parametrize("kind,verdict_reason,stopped,expected", [
    ("no_binding_config", "bindings_unavailable", False, "writer_not_stopped"),
    ("no_binding_config", "bindings_unavailable", True, None),
    ("storage_unsafe", "bindings_unavailable", False, "bindings_unavailable"),
    ("storage_unsafe", "bindings_unavailable", True, None),
    ("ready", "no_bound_liveness_source", False, "writer_not_stopped"),
    ("ready", "writer_bound", True, "writer_live"),
    ("ready", "writer_bound", False, "writer_live"),
])
def test_verdict_uses_the_paired_observation_once(tmp_path, monkeypatch, kind, verdict_reason,
                                                  stopped, expected):
    """Absence is remapped only from this call's observation. The lease is reused."""
    root, state, oid, reads = _covering_double(tmp_path, monkeypatch, _lease_raw())
    seen = []

    def observe(user_root, found, summary):
        seen.append(found.leases[0])
        return {"binding": kind, "verdict": {
            "state": "unknown", "reason": verdict_reason, "leases": summary}}

    monkeypatch.setattr(binding, "observe", observe)

    def once():
        return team_claims.check_writer(root, state, "ONE", "alpha", stopped)

    if expected is None:
        covering = once()
        team_claims._check_writer(root, "alpha", oid, stopped, covering=covering)
        assert reads == [oid]
        assert seen[0] is seen[1]
    else:
        assert _refusal_reason(once) == expected
        assert _refusal_reason(lambda: team_claims._check_writer(root, "alpha", oid, stopped)) == expected
        assert reads == [oid, oid]
        assert seen[0] is not seen[1]
    assert len(seen) == 2


def test_bare_observation_is_not_remapped_from_a_previous_observation(tmp_path, monkeypatch):
    """A replacement returning a bare verdict supplies no evidence of config absence."""
    root, state, oid, reads = _covering_double(tmp_path, monkeypatch, _lease_raw())

    def observe(user_root, found, summary):
        return {"binding": "no_binding_config", "verdict": {
            "state": "unknown", "reason": "bindings_unavailable", "leases": summary}}

    monkeypatch.setattr(binding, "observe", observe)
    assert _refusal_reason(lambda: team_claims.check_writer(root, state, "ONE", "alpha", False)) == "writer_not_stopped"
    monkeypatch.setattr(binding, "observe", lambda home, found, summary: {
        "state": "unknown", "reason": "bindings_unavailable", "leases": summary})
    assert _refusal_reason(lambda: team_claims.check_writer(root, state, "ONE", "alpha", False)) == "bindings_unavailable"
    monkeypatch.setattr(binding, "observe", lambda *args: {"reason": ("private-value", "trailer")})
    assert _refusal_reason(lambda: team_claims.check_writer(root, state, "ONE", "alpha", False)) == "bindings_unavailable"
    monkeypatch.setattr(binding, "observe", lambda *args: None)
    assert _refusal_reason(lambda: team_claims.check_writer(root, state, "ONE", "alpha", False)) == "bindings_unavailable"
    assert reads == [oid, oid, oid, oid]


def test_non_string_verdict_is_not_joined_or_treated_as_absence(tmp_path, monkeypatch):
    root, state, oid, reads = _covering_double(tmp_path, monkeypatch, _lease_raw())

    def observe(user_root, found, summary):
        return {"binding": "no_binding_config", "verdict": {"reason": ("private-value", "trailer")}}

    monkeypatch.setattr(binding, "observe", observe)
    assert _refusal_reason(lambda: team_claims.check_writer(root, state, "ONE", "alpha", False)) == "bindings_unavailable"
    assert _refusal_reason(lambda: team_claims._check_writer(root, "alpha", oid, False)) == "bindings_unavailable"
    monkeypatch.setattr(binding, "observe", lambda *args: {
        "binding": "no_binding_config", "verdict": {"reason": "private-value\ntrailer"}})
    assert _refusal_reason(lambda: team_claims._check_writer(root, "alpha", oid, False)) == "bindings_unavailable"
    assert reads == [oid, oid, oid]


def test_unclaim_pairs_each_verdict_with_only_its_own_binding_evidence(tmp_path, monkeypatch):
    root, state, oid, reads = _covering_double(tmp_path, monkeypatch, _lease_raw())
    absence = {"binding": "no_binding_config", "verdict": {"reason": "bindings_unavailable"}}
    outer_results = iter((
        {"reason": "writer_bound"},
        {"reason": "bindings_unavailable"},
        {"binding": "no_binding_config", "verdict": None, "reason": "writer_bound"},
        absence,
    ))
    seen = []

    def observe(home, found, summary):
        if not found.leases:
            return absence
        seen.append(found.leases[0].oid)
        assert binding.judge(home, team.LeaseSet((), ()), {}) == absence["verdict"]
        return next(outer_results)

    monkeypatch.setattr(binding, "observe", observe)
    for stopped, expected in ((True, "writer_live"), (False, "bindings_unavailable"),
                              (False, "bindings_unavailable"), (False, "writer_not_stopped")):
        assert _refusal_reason(lambda: team_claims.check_writer(root, state, "ONE", "alpha", stopped)) == expected
    assert seen == reads == [oid] * 4


def test_unsupported_binding_probe_stays_unavailable(tmp_path, monkeypatch):
    """A platform that cannot open the binding store is not a missing config."""
    root, state, oid, reads = _covering_double(tmp_path, monkeypatch, _lease_raw())
    opened = []
    probes = {"storage": 0}

    def confined(*args, **kwargs):
        opened.append(args)
        raise AssertionError("unsupported probe must not open")

    def storage_probe():
        probes["storage"] += 1
        return False

    monkeypatch.setattr(binding.storage_confined, "descriptor_supported", storage_probe)
    monkeypatch.setattr(binding, "open_directory", confined)
    monkeypatch.setattr(binding, "_confined_file", confined)
    assert _refusal_reason(lambda: team_claims.check_writer(root, state, "ONE", "alpha", False)) == "bindings_unavailable"
    assert probes["storage"] >= 1
    assert opened == []
    assert reads == [oid]
    team_claims.check_writer(root, state, "ONE", "alpha", True)
    assert reads == [oid, oid]
    assert opened == []


def test_root_passwd_home_preserves_no_ack_reason(tmp_path, monkeypatch, root_binding_case):
    home, allows_absence, assert_walk_closed = root_binding_case
    root, state, oid, reads = _covering_double(tmp_path, monkeypatch, _lease_raw())
    monkeypatch.setattr(team_claims, "_passwd_home", lambda: home)
    expected = "writer_not_stopped" if allows_absence else "bindings_unavailable"
    assert _refusal_reason(lambda: team_claims.check_writer(root, state, "ONE", "alpha", False)) == expected
    assert reads == [oid]
    assert_walk_closed()


def test_absence_without_kernel_identity_is_writer_not_stopped(tmp_path, monkeypatch):
    if not binding.storage_confined.descriptor_supported():
        pytest.skip("requires descriptor-relative no-follow storage")
    home = tmp_path / "zzmarker-home"
    home.mkdir()
    os.chmod(home, 0o700)
    root, state, oid, reads = _covering_double(tmp_path, monkeypatch, _lease_raw())
    monkeypatch.setattr(team_claims, "_passwd_home", lambda: str(home))
    monkeypatch.setattr(binding, "descriptor_supported", lambda: False)
    assert _refusal_reason(lambda: team_claims.check_writer(root, state, "ONE", "alpha", False)) == "writer_not_stopped"
    assert reads == [oid]
    assert not (home / ".config").exists()


def test_concurrent_unclaims_do_not_share_a_covering_lease(tmp_path, monkeypatch):
    """Each unclaim context parses its own object and reuses that object only."""
    root, state, oid, reads = _covering_double(tmp_path, monkeypatch, _lease_raw())
    bodies = {}
    seen = []
    lock_reads = []

    def read_object(store, object_id, limit):
        ident = get_ident()
        body = bodies[ident]
        lock_reads.append(ident)
        return body

    monkeypatch.setattr(gitsafe, "read_object", read_object)

    def observe(user_root, found, summary):
        seen.append((get_ident(), found.leases[0]))
        return {"binding": "no_binding_config", "verdict": {
            "state": "unknown", "reason": "bindings_unavailable", "leases": summary}}

    monkeypatch.setattr(binding, "observe", observe)
    barrier = Barrier(2)

    def worker(marker):
        raw = _lease_raw().replace(b'"gen": 1', b'"gen": ' + str(marker).encode("ascii"))
        bodies[get_ident()] = raw
        barrier.wait(timeout=5)
        covering = team_claims.check_writer(root, state, "ONE", "alpha", True)
        barrier.wait(timeout=5)
        team_claims._check_writer(root, "alpha", oid, True, covering=covering)
        return get_ident()

    with ThreadPoolExecutor(max_workers=2) as pool:
        idents = [future.result(timeout=15) for future in (pool.submit(worker, 3), pool.submit(worker, 4))]
    assert len(set(idents)) == 2
    assert sorted(lock_reads) == sorted(idents)
    by_ident = {}
    for ident, lease in seen:
        by_ident.setdefault(ident, []).append(lease)
    assert set(by_ident) == set(idents)
    for leases in by_ident.values():
        assert len(leases) == 2 and leases[0] is leases[1]
    assert by_ident[idents[0]][0] is not by_ident[idents[1]][0]
    assert {by_ident[idents[0]][0].gen, by_ident[idents[1]][0].gen} == {3, 4}


def _spy_covering_reads(monkeypatch):
    """Count blob reads where both team and team_claims resolve gitsafe."""
    reads = []
    original = gitsafe.read_object

    def spy(root, object_id, limit):
        reads.append(object_id)
        return original(root, object_id, limit)

    monkeypatch.setattr(gitsafe, "read_object", spy)
    return reads


def _spy_ref_checks(monkeypatch):
    lists, refs = [], []
    original_list, original_ref = gitsafe.list_refs, gitsafe.read_ref

    def list_refs(root, prefix):
        lists.append(prefix)
        return original_list(root, prefix)

    def read_ref(root, ref):
        refs.append(ref)
        return original_ref(root, ref)

    monkeypatch.setattr(gitsafe, "list_refs", list_refs)
    monkeypatch.setattr(gitsafe, "read_ref", read_ref)
    return lists, refs


@pytest.mark.parametrize("exit_at, reason", [
    ("ack", "writer_not_stopped"),
    ("input", "invalid_item"),
    ("snapshot", "queue_io_unavailable"),
])
def test_unclaim_early_exit_preserves_state_and_retry_reads_again(make_store, monkeypatch, exit_at, reason):
    revision, oid = held(make_store)
    path = make_store / ".aegis/state/team-queue.json"
    before = path.read_bytes()
    ref = team.lane_ref("alpha")
    reads = _spy_covering_reads(monkeypatch)
    read_file = queue._read
    queue_reads = []

    def read(root, parts, limit=queue.MAX_BYTES):
        if parts[-1] == "team-queue.json":
            queue_reads.append(parts)
            if len(queue_reads) == 1 and exit_at == "snapshot":
                raise OSError("private-value")
        return read_file(root, parts, limit)

    monkeypatch.setattr(queue, "_read", read)
    first = queue.unclaim(make_store, "ONE", expect=revision, lane="alpha", caller="owner", now=102,
                          writer_stopped=exit_at != "ack", reason="private-value\ntrailer" if exit_at == "input" else "")
    if exit_at != "snapshot":
        monkeypatch.setattr(queue, "_read", read_file)
    assert first["reason"] == reason and first["refused"], first
    assert "private-value" not in json.dumps(first)
    if exit_at == "snapshot":
        assert reads == []
        assert len(queue_reads) == 1
    else:
        assert reads == [oid]
    assert path.read_bytes() == before and unclaim_metric_rows(make_store) == []
    assert gitsafe.read_ref(make_store, ref) == oid
    retried = unclaim(make_store, revision)
    assert retried["exit_code"] == 0 and retried["released_lease_ids"] == [oid], retried
    if exit_at == "snapshot":
        assert reads == [oid]
        assert len(queue_reads) == 2
    else:
        assert reads == [oid, oid]
    assert gitsafe.read_ref(make_store, ref) is None and len(unclaim_metric_rows(make_store)) == 1


def test_overlapping_unclaims_in_one_context_keep_their_own_covering_lease(make_store, monkeypatch):
    revision, oid = held(make_store)
    second = make_store.with_name("second-repo")
    shutil.copytree(make_store, second)
    read_object, real_observe = gitsafe.read_object, binding.observe
    reads, results, judged = [], [], []

    def read(root, object_id, limit):
        reads.append((Path(root), object_id))
        return read_object(root, object_id, limit)

    def observe(home, found, summary):
        judged.append(found.leases[0])
        if len(judged) == 1:
            results.append(unclaim(second, revision))
        return real_observe(home, found, summary)

    monkeypatch.setattr(gitsafe, "read_object", read)
    monkeypatch.setattr(binding, "observe", observe)
    results.append(unclaim(make_store, revision))
    assert reads == [(make_store, oid), (second, oid)]
    assert len(judged) == 12
    first, nested = judged[0], judged[1]
    assert first is not nested
    assert all(value is nested for value in judged[1:7])
    assert all(value is first for value in judged[7:])
    for root, result in zip((second, make_store), results):
        assert result["exit_code"] == 0 and result["released_lease_ids"] == [oid], result
        assert gitsafe.read_ref(root, team.lane_ref("alpha")) is None
        assert len(unclaim_metric_rows(root)) == 1


@pytest.mark.parametrize("returning, unreadable", [(False, False), (True, False), (True, True)])
def test_unclaim_observes_renewed_and_returning_oids_once(make_store, monkeypatch, returning, unreadable):
    revision, first = held(make_store)
    renewed = team.renew(make_store, "alpha", first, now=101).oid
    other = team.claim(make_store, "beta", ["docs/**"], owner="other", now=101).oid
    ref = team.lane_ref("alpha")
    gitsafe.update_ref(make_store, ref, first, renewed, single_attempt=True)
    queue_path = make_store / ".aegis/state/team-queue.json"
    before = queue_path.read_bytes()
    real_list, real_read, real_observe = gitsafe.list_refs, gitsafe.read_object, binding.observe
    snapshots, reads, judged = [], [], []

    def list_refs(root, prefix):
        if len(snapshots) == 1:
            gitsafe.update_ref(root, ref, renewed, first, single_attempt=True)
        if len(snapshots) == 2 and returning:
            gitsafe.update_ref(root, ref, first, renewed, single_attempt=True)
        found = real_list(root, prefix)
        snapshots.append(dict(found).get(ref))
        return found

    def read_object(root, oid, limit):
        reads.append(oid)
        if unreadable and oid == first and reads.count(first) == 1:
            raise gitsafe.GitError("private-value")
        return real_read(root, oid, limit)

    def observe(home, found, summary):
        judged.append(found.leases[0])
        return real_observe(home, found, summary)

    monkeypatch.setattr(gitsafe, "list_refs", list_refs)
    monkeypatch.setattr(gitsafe, "read_object", read_object)
    monkeypatch.setattr(binding, "observe", observe)
    result = unclaim(make_store, revision)

    assert [oid for oid in reads if oid != other] == [first, renewed]
    assert reads.count(other) == len(snapshots)
    checkpoints = ([] if unreadable else [first]) + [renewed] * (2 if returning else 5)
    assert [lease.oid for lease in judged] == checkpoints
    assert all(lease is judged[-1] for lease in judged if lease.oid == renewed)
    assert "private-value" not in json.dumps(result)
    if returning:
        assert snapshots == [first, renewed, first]
        assert result["reason"] == "unclaim_lease_refused" and result["exit_code"] == 1, result
        assert result["blockers"][0]["lease_oid"] == first
        assert gitsafe.read_ref(make_store, ref) == first
        assert queue_path.read_bytes() == before and unclaim_metric_rows(make_store) == []
    else:
        assert snapshots == [first, renewed, renewed, None, None, None]
        assert result["exit_code"] == 0 and result["released_lease_ids"] == [renewed], result
        assert gitsafe.read_ref(make_store, ref) is None
        assert json.loads(queue_path.read_bytes())["items"]["ONE"]["state"] == "queued"
        assert len(unclaim_metric_rows(make_store)) == 1


@pytest.mark.parametrize("phase, unreadable", [
    ("initial", True), ("before-release", False), ("before-release", True),
    ("after-release", False), ("after-release", True),
])
def test_unclaim_preflight_observes_replacement_ref(make_store, monkeypatch, phase, unreadable):
    revision, first = _phase_claim(make_store, monkeypatch, phase)
    ref = team.lane_ref("alpha")
    real_list, real_read, real_observe = gitsafe.list_refs, gitsafe.read_object, binding.observe
    current = gitsafe.read_ref(make_store, ref)
    if current is None:
        gitsafe.update_ref(make_store, ref, first, None, single_attempt=True)
    renewed = team.renew(make_store, "alpha", first, now=101).oid
    gitsafe.update_ref(make_store, ref, current, renewed, single_attempt=True)
    path = make_store / ".aegis/state/team-queue.json"
    before = path.read_bytes()
    old_metrics = unclaim_metric_rows(make_store)
    snapshots, reads, judged = [], [], []

    def list_refs(root, prefix):
        if len(snapshots) == (1 if phase == "initial" else 0):
            gitsafe.update_ref(root, ref, renewed, current, single_attempt=True)
        found = real_list(root, prefix)
        snapshots.append(dict(found).get(ref))
        return found

    def read_object(root, oid, limit):
        reads.append(oid)
        if unreadable and oid == renewed:
            raise gitsafe.GitError("private-value")
        return real_read(root, oid, limit)

    def observe(home, found, summary):
        judged.append(found.leases[0])
        return real_observe(home, found, summary)

    monkeypatch.setattr(gitsafe, "list_refs", list_refs)
    monkeypatch.setattr(gitsafe, "read_object", read_object)
    monkeypatch.setattr(binding, "observe", observe)
    result = unclaim(make_store, revision)
    assert reads == [first, renewed]
    assert snapshots == ([first, renewed] if phase == "initial" else [renewed])
    assert len(judged) == (1 if phase == "initial" else 3)
    assert all(lease is judged[0] and lease.oid == first for lease in judged)
    if phase == "initial":
        assert result["reason"] == "unclaim_lease_refused" and result["exit_code"] == 1, result
        blocker = result["blockers"][0]
    else:
        assert result["reason"] == "unclaim_recovery_required" and result["exit_code"] == 1, result
        blocker = cause_of(result)
    assert blocker["reason"] == "unclaim_lease_refused" and blocker["lease_oid"] == renewed
    assert "private-value" not in json.dumps(result)
    assert path.read_bytes() == before and unclaim_metric_rows(make_store) == old_metrics
    assert gitsafe.read_ref(make_store, ref) == renewed


@pytest.mark.parametrize("recovering", [False, True])
def test_unclaim_reads_covering_lease_once(make_store, binding_home, monkeypatch, recovering):
    """One unclaim parses the covering object once and still lists and reads refs."""
    if recovering:
        revision, oid, _ = plant_pending(make_store, monkeypatch)
    else:
        revision, oid = held(make_store)
    reads = _spy_covering_reads(monkeypatch)
    lists, refs = _spy_ref_checks(monkeypatch)
    seen = []
    original = binding.observe

    def observe(home, found, summary):
        seen.append(found.leases[0])
        return original(home, found, summary)

    monkeypatch.setattr(binding, "observe", observe)
    result = unclaim(make_store, revision)
    assert result["exit_code"] == 0, result
    assert [item for item in reads if item == oid] == [oid]
    assert len(lists) >= 2 and len(refs) >= 1
    assert len(seen) > 1
    assert all(lease is seen[0] and lease.oid == oid for lease in seen)


def _arm_covering_failure(monkeypatch, oid, *, malformed=False):
    reads = []
    original = gitsafe.read_object
    armed = {"on": True}

    def spy(root, object_id, limit):
        if not armed["on"] or object_id != oid:
            return original(root, object_id, limit)
        reads.append(object_id)
        if malformed:
            return b'{"token":"private-value"}'
        raise gitsafe.GitError("private-value")

    monkeypatch.setattr(gitsafe, "read_object", spy)
    return reads, armed


def test_unreadable_covering_lease_is_once_per_transaction(make_store, binding_home, monkeypatch):
    """A shared-boundary read failure is not a second copy of team_claims.gitsafe."""
    revision, oid = held(make_store)
    path = make_store / ".aegis/state/team-queue.json"
    before = path.read_bytes()
    reads, armed = _arm_covering_failure(monkeypatch, oid)
    refused = queue.unclaim(make_store, "ONE", expect=revision, lane="alpha", now=102,
                            caller="owner", writer_stopped=False)
    assert refused["reason"] == "writer_not_stopped" and refused["exit_code"] == 1, refused
    assert "private-value" not in json.dumps(refused)
    assert path.read_bytes() == before
    assert reads == [oid]
    again = queue.unclaim(make_store, "ONE", expect=revision, lane="alpha", now=102,
                          caller="owner", writer_stopped=False)
    assert again["reason"] == "writer_not_stopped"
    assert reads == [oid, oid]
    armed["on"] = False
    assert team.read_leases(make_store).get("alpha").oid == oid


@pytest.mark.parametrize("phase", ["initial", "before-release", "after-release"])
def test_failed_reread_cannot_release_a_parsed_live_writer(make_store, binding_home, monkeypatch, phase):
    """writer_stopped must not release a writer whose lease was already parsed."""
    if phase == "initial":
        revision, oid = held(make_store)
    elif phase == "before-release":
        revision, oid, _ = plant_pending(make_store, monkeypatch)
    else:
        revision, oid, _ = plant_released(make_store, monkeypatch)
    path = make_store / ".aegis/state/team-queue.json"
    before = path.read_bytes()
    reads = []
    original = gitsafe.read_object
    armed = {"on": True}

    def spy(root, object_id, limit):
        if armed["on"] and object_id == oid:
            reads.append(object_id)
            if len(reads) > 1:
                raise gitsafe.GitError("private-value")
        return original(root, object_id, limit)

    monkeypatch.setattr(gitsafe, "read_object", spy)
    seen = []

    def observe(home, found, summary):
        seen.append(found.leases[0])
        return {"binding": "ready", "verdict": {
            "state": "unknown", "reason": "writer_bound", "leases": summary}}

    monkeypatch.setattr(binding, "observe", observe)
    result = unclaim(make_store, revision)
    assert result["reason"] == "writer_live" and result["exit_code"] == 1, result
    assert "private-value" not in json.dumps(result)
    assert path.read_bytes() == before
    assert reads == [oid]
    assert seen and all(lease is seen[0] for lease in seen)
    armed["on"] = False
    if phase == "after-release":
        assert team.read_leases(make_store).get("alpha") is None
    else:
        assert team.read_leases(make_store).get("alpha").oid == oid


def _phase_claim(make_store, monkeypatch, phase):
    if phase == "initial":
        return held(make_store)
    if phase == "before-release":
        revision, oid, _ = plant_pending(make_store, monkeypatch)
        return revision, oid
    revision, oid, _ = plant_released(make_store, monkeypatch)
    return revision, oid


@pytest.mark.parametrize("phase", ["initial", "before-release", "after-release"])
@pytest.mark.parametrize("defect", ["non-string", "malformed"])
def test_repeated_malformed_verdicts_share_one_parsed_lease(make_store, binding_home, monkeypatch,
                                                            phase, defect):
    """A non-dict or non-string verdict is refused at every real transition site."""
    revision, oid = _phase_claim(make_store, monkeypatch, phase)
    reads = _spy_covering_reads(monkeypatch)
    seen = []

    def observe(home, found, summary):
        seen.append(found.leases[0])
        if defect == "malformed":
            return {"binding": "ready", "verdict": ["private-value", "trailer"]}
        return {"binding": "ready", "verdict": {"reason": ("private-value", "trailer")}}

    monkeypatch.setattr(binding, "observe", observe)
    result = unclaim(make_store, revision)
    assert result["exit_code"] == 0, result
    assert "private-value" not in json.dumps(result) and "trailer" not in json.dumps(result)
    assert [item for item in reads if item == oid] == [oid]
    assert len(seen) >= 2 and all(lease is seen[0] and lease.oid == oid for lease in seen)


@pytest.mark.parametrize("phase", ["initial", "before-release", "after-release"])
def test_repeated_unreadable_verdicts_do_not_echo_the_object(make_store, binding_home, monkeypatch, phase):
    """Unreadable covering bytes stay a fixed refusal on both sides of release."""
    revision, oid = _phase_claim(make_store, monkeypatch, phase)
    path = make_store / ".aegis/state/team-queue.json"
    before = path.read_bytes()
    reads, _armed = _arm_covering_failure(monkeypatch, oid)
    first = unclaim(make_store, revision)
    assert "private-value" not in json.dumps(first)
    if phase == "after-release":
        assert first["exit_code"] == 0, first
        assert [item for item in reads if item == oid] == [oid]
        return
    assert first["refused"], first
    assert path.read_bytes() == before
    second = unclaim(make_store, revision)
    assert second["refused"] and "private-value" not in json.dumps(second)
    assert path.read_bytes() == before
    assert len([item for item in reads if item == oid]) <= 4


def _arm_fail_then_read(monkeypatch, oid):
    """The first covering read fails. A later read would return the real object."""
    reads = []
    original = gitsafe.read_object

    def spy(root, object_id, limit):
        if object_id != oid:
            return original(root, object_id, limit)
        reads.append(object_id)
        if len(reads) == 1:
            raise gitsafe.GitError("private-value")
        return original(root, object_id, limit)

    monkeypatch.setattr(gitsafe, "read_object", spy)
    return reads, original


@pytest.mark.parametrize("phase", ["initial", "pending"])
def test_failed_then_readable_covering_ref_is_refused_before_release(make_store, monkeypatch, phase):
    """One failed covering read stays unreadable through every preflight, including acknowledgement."""
    if phase == "pending":
        revision, oid, path = plant_pending(make_store, monkeypatch)
    else:
        revision, oid = held(make_store)
        path = make_store / ".aegis/state/team-queue.json"
    before = path.read_bytes()
    reads, original = _arm_fail_then_read(monkeypatch, oid)
    real_observe = binding.observe

    def observe(home, found, summary):
        return {"binding": "ready", "verdict": {
            "state": "unknown", "reason": "writer_bound", "leases": summary}}

    monkeypatch.setattr(binding, "observe", observe)
    result = unclaim(make_store, revision)
    rendered = json.dumps(result)
    assert "private-value" not in rendered and "\n" not in result["reason"]
    assert path.read_bytes() == before
    assert reads == [oid]
    assert team.read_leases(make_store).get("alpha").oid == oid
    if phase == "pending":
        cause = cause_of(result)
        assert cause["reason"] == "unclaim_lease_refused" and cause["lease_oid"] == oid
    else:
        assert result["reason"] == "unclaim_lease_refused" and result["exit_code"] == 1, result
        assert result["blockers"][0]["reason"] == "unclaim_lease_refused"
    monkeypatch.setattr(gitsafe, "read_object", original)
    monkeypatch.setattr(binding, "observe", real_observe)
    retried = unclaim(make_store, revision)
    assert retried["exit_code"] == 0, retried
    assert team.read_leases(make_store).get("alpha") is None


@pytest.mark.parametrize("phase", ["initial", "pending"])
def test_unreadable_no_ack_keeps_the_first_wire_reason(make_store, monkeypatch, phase):
    """Acknowledgement is what changes the refusal. The first no-ack reason stays fixed."""
    if phase == "pending":
        revision, oid, path = plant_pending(make_store, monkeypatch)
        expected = "bindings_unavailable"
    else:
        revision, oid = held(make_store)
        path = make_store / ".aegis/state/team-queue.json"
        expected = "writer_not_stopped"
    before = path.read_bytes()
    reads, _original = _arm_fail_then_read(monkeypatch, oid)
    result = queue.unclaim(make_store, "ONE", expect=revision, lane="alpha", now=102,
                           caller="owner", writer_stopped=False)
    assert result["reason"] == expected and result["exit_code"] == 1, result
    assert result["reason"] != "unclaim_recovery_required"
    assert "private-value" not in json.dumps(result)
    assert path.read_bytes() == before
    assert reads == [oid]
    assert team.read_leases(make_store).get("alpha").oid == oid


def test_admitted_unreadable_matches_only_its_oid(tmp_path, monkeypatch):
    """A returned unreadable ref keeps its first outcome only within its root and lane."""
    first, second = "a" * 40, "b" * 40
    seen = []

    def read_object(root, object_id, limit):
        seen.append(object_id)
        if seen == [first]:
            raise gitsafe.GitError("private-value\nsecret")
        return _lease_raw()

    monkeypatch.setattr(gitsafe, "read_object", read_object)
    current = [first]
    monkeypatch.setattr(gitsafe, "list_refs", lambda root, prefix: [(team.lane_ref("alpha"), current[0])])
    covering = team_claims._CoveringLeases(tmp_path, "alpha")
    original = team.read_leases(tmp_path, observe=covering.read)
    current[0] = second
    moved = team.read_leases(tmp_path, observe=covering.read)
    assert seen == [first, second]
    assert moved.get("alpha").oid == second
    current[0] = first
    found = team.read_leases(tmp_path, observe=covering.read)
    assert seen == [first, second]
    assert found.leases == ()
    assert found.unreadable[0] is original.unreadable[0]
    assert found.unreadable[0].oid == first
    assert found.unreadable[0].error == "unreadable"
    assert "\n" not in found.unreadable[0].error and "private-value" not in found.unreadable[0].error
    assert team.read_leases(tmp_path / "different-root", observe=covering.read).get("alpha").oid == first
    assert seen == [first, second, first]


def test_spawned_unclaim_observes_the_initialized_home(make_store, passwd_home, tmp_path):
    """A worker installs and restores its home. A missing home is not the host passwd home."""
    revision, oid = held(make_store)
    missing = tmp_path / "no-such-passwd-home"
    job = (probe_unclaim_homes, (make_store, revision, (str(missing), str(passwd_home))))
    [(absent, ordinary)] = _spawn_claim_race([job])
    assert absent["reason"] == "bindings_unavailable" and absent["exit_code"] == 1, absent
    assert ordinary["reason"] == "writer_not_stopped" and ordinary["exit_code"] == 1, ordinary
    assert team.read_leases(make_store).get("alpha").oid == oid
    assert team_claims._passwd_home() == str(passwd_home)


def test_initial_duplicate_rows_are_not_a_receipt_conflict(make_store):
    revision, _ = held(make_store)
    log = events.events_path(make_store)
    row = (b'{"event":"lease_claimed","result":"queue_unclaim","detail":{"unclaim_id":"'
           + b"ab" * 32 + b'"}}\n')
    log.write_bytes(log.read_bytes() + row + row)
    assert not unclaim(make_store, revision)["refused"]


@unclaim_regression(PENDING_REFUSALS, "blocker")
def test_recovery_cause_names_the_blocker_and_retries(make_store, monkeypatch, blocker, record_property):
    revision, oid, path = plant_pending(make_store, monkeypatch)
    before = path.read_bytes()
    pending = json.loads(before)["unclaim"]
    log = receipt_path(make_store, pending["to_revision"])
    log.parent.mkdir()
    original_log = b""
    if blocker == "foreign":
        # A second src/** lease cannot be claimed while alpha's live lease overlaps it.
        team.release(make_store, "alpha", oid, caller="external")
        team.claim(make_store, "beta", ["src/**"], owner="someone-else", now=100)
    elif blocker == "unreadable":
        bad = gitsafe.write_blob(make_store, b'{"token":"private-value"}')
        gitsafe.update_ref(make_store, team.lane_ref("beta"), bad, None)
    elif blocker == "missing-newline":
        log.write_bytes(original_log + b'{"token":"private-value"')
    elif blocker == "torn-row":
        log.write_bytes(original_log + b'{"token":"private-value"\n')
    elif blocker == "malformed":
        log.write_bytes(original_log + b'"private-value"\n')
    else:
        receipt = (json.dumps({"event": "lease_claimed", "result": "queue_unclaim", "detail": {
            "unclaim_id": pending["to_revision"], "note": "private-value"}},
            separators=(",", ":")).encode("ascii") + b"\n")
        log.write_bytes(original_log + receipt + receipt)
    refs = gitsafe.list_refs(make_store, team.LANES_REF)
    receipt_bytes = log.read_bytes() if log.exists() else None
    entry = observe_unclaim_state(make_store)
    for _ in range(2):
        result = unclaim(make_store, revision)
        cause = cause_of(result)
        assert path.read_bytes() == before
        assert gitsafe.list_refs(make_store, team.LANES_REF) == refs
        assert "private-value" not in json.dumps(result)
        assert "\n" not in json.dumps(cause)
        if blocker in ("foreign", "unreadable"):
            step = Phase.RETRY_LEASE
            assert cause["reason"] == "unclaim_lease_refused"
            assert cause["lane"] == "beta" and cause["lease_oid"]
            release = cause["next_action"].split(": ", 1)[1]
            assert release.startswith("aegis team release beta --expect " + cause["lease_oid"] + " --workspace ")
            assert str(make_store) in release
        else:
            step = Phase.RETRY_RECEIPT
            assert log.read_bytes() == receipt_bytes
            assert cause["reason"] == "unclaim_event_unavailable"
            assert set(cause) == {"refused", "reason", "next_action"}
        yield RefusalObservation(result, step, entry, observe_unclaim_state(make_store))
    if blocker == "foreign":
        foreign = team.read_leases(make_store).get("beta")
        team.release(make_store, "beta", foreign.oid, caller="someone-else")
    elif blocker == "unreadable":
        team.release(make_store, "beta", bad, caller="owner")
    else:
        log.unlink()
    recovered = unclaim(make_store, revision)
    assert not recovered["refused"], recovered
    assert recovered["item"]["state"] == "queued"
    assert team.read_leases(make_store).get("alpha") is None
    if blocker == "foreign":
        assert recovered["released_lease_ids"] == []
    else:
        assert oid in recovered["released_lease_ids"]


def test_recovery_cause_omits_unsanitized_lease_facts(make_store, monkeypatch):
    revision, _, path = plant_pending(make_store, monkeypatch)
    before = path.read_bytes()

    def hostile(root, **_kwargs):
        return SimpleNamespace(leases=(), unreadable=(SimpleNamespace(
            lane="beta\nprivate-value", oid="not-an-oid/private-value"),))

    monkeypatch.setattr(team_claims, "team", SimpleNamespace(**{**vars(team), "read_leases": hostile}))
    result = unclaim(make_store, revision)
    cause = cause_of(result)
    assert cause["reason"] == "unclaim_lease_refused"
    assert "lane" not in cause and "lease_oid" not in cause
    listed = cause["next_action"]
    assert listed.startswith("aegis team list --json --workspace ")
    assert listed.endswith("; ask the coordinator to repair the unreadable ref")
    assert str(make_store) in listed and "private-value" not in listed
    assert "private-value" not in json.dumps(result)
    assert "beta private-value" not in json.dumps(result)
    assert path.read_bytes() == before


def test_recovery_lease_refusal_omits_exception_text(make_store, monkeypatch):
    revision, _, path = plant_pending(make_store, monkeypatch)
    before = path.read_bytes()
    current = "ab" * 20

    def leaked(*args, **kwargs):
        raise team.LeaseRefused("leak private-value /tmp/secret", "stale", "alpha", current=current)

    monkeypatch.setattr(team_claims, "_release_lease", leaked)
    result = unclaim(make_store, revision)
    cause = cause_of(result)
    assert cause["reason"] == "unclaim_lease_refused"
    assert cause["lane"] == "alpha" and cause["lease_oid"] == current
    assert "private-value" not in json.dumps(result) and "/tmp/secret" not in json.dumps(result)
    assert path.read_bytes() == before


def test_concurrent_recovery_retries_keep_one_lease_cause(make_store, passwd_home, monkeypatch):
    revision, oid, path = plant_pending(make_store, monkeypatch)
    before = path.read_bytes()
    team.release(make_store, "alpha", oid, caller="external")
    team.claim(make_store, "beta", ["src/**"], owner="someone-else", now=100)
    jobs = [(race_unclaim, (make_store, revision, str(passwd_home)))] * 2
    results = _spawn_claim_race(jobs)
    assert path.read_bytes() == before
    assert [result["reason"] for result in results] == ["unclaim_recovery_required"] * 2
    for result in results:
        cause = cause_of(result)
        assert cause["reason"] == "unclaim_lease_refused" and cause["lane"] == "beta"
        assert "private-value" not in json.dumps(result)
    foreign = team.read_leases(make_store).get("beta")
    team.release(make_store, "beta", foreign.oid, caller="someone-else")
    recovered = unclaim(make_store, revision)
    assert not recovered["refused"], recovered
    assert recovered["released_lease_ids"] == []


def _assert_recovery_cause(result, category, *, lane=None, lease_oid=None):
    assert result["reason"] == "unclaim_recovery_required" and result["exit_code"] == 1, result
    assert [row["reason"] for row in result["blockers"]] == [
        "unclaim_recovery_required", category], result
    cause = result["blockers"][1]
    rendered = json.dumps(result)
    assert "private-value" not in rendered and "/tmp/secret" not in rendered
    assert "\n" not in json.dumps(cause)
    retry = result["blockers"][0]["next_action"]
    assert retry.startswith("Retry as the recorded caller: ")
    assert "--writer-stopped" in retry and "--workspace" in retry
    if category == "unclaim_lease_refused":
        assert cause["lane"] == lane and cause["lease_oid"] == lease_oid
        assert set(cause) == {"refused", "reason", "lane", "lease_oid", "next_action"}
        command = "aegis team release " + lane + " --expect " + lease_oid
        assert cause["next_action"].split(": ", 1)[1].startswith(command + " --workspace ")
        assert "unreadable" not in cause["next_action"]
    else:
        assert set(cause) == {"refused", "reason", "next_action"}
    return cause


def _write_correlated_receipt(root, pending, **overrides):
    body = receipt_detail(pending)
    body.update(overrides)
    target = receipt_path(root, pending["to_revision"])
    target.parent.mkdir(exist_ok=True)
    original = target.read_bytes() if target.exists() else None
    target.write_text(json.dumps(body), encoding="utf-8")
    return target, original


def _restore_receipt(target, original):
    if original is None:
        target.unlink()
    else:
        target.write_bytes(original)


def _patch_gitsafe(monkeypatch, **methods):
    monkeypatch.setattr(team_claims, "gitsafe", SimpleNamespace(**{**vars(gitsafe), **methods}))


def _finish_without_attestation(root, path, revision, recovered):
    assert not recovered["refused"], recovered
    assert recovered["item"]["state"] == "queued"
    assert recovered["released_lease_ids"] == []
    assert "unclaim" not in json.loads(path.read_bytes())
    assert "private-value" not in json.dumps(recovered) and "/tmp/" not in json.dumps(recovered)
    rows = unclaim_metric_rows(root)
    assert len(rows) == 1 and rows[0]["detail"]["released_lease_ids"] == []
    after = path.read_bytes()
    again = unclaim(root, recovered["item"]["revision"])
    assert again["reason"] == "not_claimed" and again["exit_code"] == 1
    assert path.read_bytes() == after
    assert team.read_leases(root).get("alpha") is None


@pytest.mark.parametrize("defect", ["writer-stopped", "released-ids"])
def test_inconsistent_receipt_reports_its_recovery_cause(make_store, monkeypatch, defect):
    revision, oid, path = plant_pending(make_store, monkeypatch)
    before = path.read_bytes()
    pending = json.loads(before)["unclaim"]
    if defect == "writer-stopped":
        log, original = _write_correlated_receipt(make_store, pending, writer_stopped=False)
    else:
        log, original = _write_correlated_receipt(make_store, pending, released_lease_ids=["ab" * 20])
    for _ in range(2):
        result = unclaim(make_store, revision)
        _assert_recovery_cause(result, "unclaim_event_unavailable")
        assert path.read_bytes() == before
        assert "ab" * 20 not in json.dumps(result["blockers"])
    _restore_receipt(log, original)
    recovered = unclaim(make_store, revision)
    assert not recovered["refused"], recovered
    assert oid in recovered["released_lease_ids"]
    assert team.read_leases(make_store).get("alpha") is None


def test_concurrent_receipt_conflicts_keep_the_recovery_cause(make_store, passwd_home, monkeypatch):
    revision, _oid, path = plant_pending(make_store, monkeypatch)
    before = path.read_bytes()
    pending = json.loads(before)["unclaim"]
    log, original = _write_correlated_receipt(make_store, pending, writer_stopped=False)
    jobs = [(race_unclaim, (make_store, revision, str(passwd_home)))] * 2
    results = _spawn_claim_race(jobs)
    assert path.read_bytes() == before
    assert [result["reason"] for result in results] == ["unclaim_recovery_required"] * 2
    for result in results:
        _assert_recovery_cause(result, "unclaim_event_unavailable")
    _restore_receipt(log, original)
    recovered = unclaim(make_store, revision)
    assert not recovered["refused"], recovered


def test_receipt_while_lease_held_names_observed_oid(make_store, monkeypatch):
    revision, oid, path = plant_pending(make_store, monkeypatch)
    before = path.read_bytes()
    pending = json.loads(before)["unclaim"]
    log, original = _write_correlated_receipt(make_store, pending)
    for _ in range(2):
        result = unclaim(make_store, revision)
        _assert_recovery_cause(result, "unclaim_lease_refused", lane="alpha", lease_oid=oid)
        assert path.read_bytes() == before
    _restore_receipt(log, original)
    recovered = unclaim(make_store, revision)
    assert not recovered["refused"], recovered
    assert recovered["released_lease_ids"] == [oid]


def test_unconfirmed_release_names_lease_cause(make_store, monkeypatch):
    revision, oid, path = plant_pending(make_store, monkeypatch)
    before = path.read_bytes()

    def already(root, ref, new, old, single_attempt=False):
        return "already"

    _patch_gitsafe(monkeypatch, update_ref=already)
    for _ in range(2):
        result = unclaim(make_store, revision)
        _assert_recovery_cause(result, "unclaim_lease_refused", lane="alpha", lease_oid=oid)
        assert path.read_bytes() == before
        assert "already" not in json.dumps(result["blockers"])
    monkeypatch.setattr(team_claims, "gitsafe", gitsafe)
    recovered = unclaim(make_store, revision)
    assert not recovered["refused"], recovered
    assert recovered["released_lease_ids"] == [oid]


def test_absent_ref_between_release_reads_attests_nothing(make_store, monkeypatch):
    revision, oid, path = plant_pending(make_store, monkeypatch)
    real_read, real_update = gitsafe.read_ref, gitsafe.update_ref
    calls = {"n": 0}

    def read_ref(root, ref):
        if ref != team.lane_ref("alpha"):
            return real_read(root, ref)
        calls["n"] += 1
        if calls["n"] < 3:
            return real_read(root, ref)
        if calls["n"] == 3:
            real_update(root, ref, None, oid, single_attempt=True)
        return None

    _patch_gitsafe(monkeypatch, read_ref=read_ref)
    recovered = unclaim(make_store, revision)
    assert calls["n"] >= 3
    _finish_without_attestation(make_store, path, revision, recovered)


def test_refconflict_absent_ref_attests_nothing(make_store, monkeypatch):
    revision, oid, path = plant_pending(make_store, monkeypatch)
    real_update = gitsafe.update_ref

    def update_ref(root, ref, new, old, single_attempt=False):
        if ref == team.lane_ref("alpha") and new is None:
            real_update(root, ref, None, old, single_attempt=True)
            raise gitsafe.RefConflict("private-value /tmp/secret", ref=ref, expected=old, current=None)
        return real_update(root, ref, new, old, single_attempt=single_attempt)

    _patch_gitsafe(monkeypatch, update_ref=update_ref)
    recovered = unclaim(make_store, revision)
    _finish_without_attestation(make_store, path, revision, recovered)


def test_owner_release_between_reads_attests_nothing(make_store, monkeypatch):
    revision, oid, path = plant_pending(make_store, monkeypatch)
    real_read = gitsafe.read_ref
    calls = {"n": 0, "released": 0}

    def read_ref(root, ref):
        if ref != team.lane_ref("alpha"):
            return real_read(root, ref)
        calls["n"] += 1
        if calls["n"] < 3:
            return real_read(root, ref)
        if calls["n"] == 3:
            team.release(root, "alpha", oid, caller="owner")
            calls["released"] += 1
        return None

    _patch_gitsafe(monkeypatch, read_ref=read_ref)
    recovered = unclaim(make_store, revision)
    assert calls["released"] == 1 and calls["n"] >= 3
    _finish_without_attestation(make_store, path, revision, recovered)


def test_absent_lease_refusal_keeps_intent_oid(make_store, monkeypatch):
    revision, oid, path = plant_pending(make_store, monkeypatch)
    before = path.read_bytes()

    original = team_claims._release_lease

    def missing(*args, **kwargs):
        raise team.LeaseRefused("leak private-value /tmp/secret", "absent", "alpha", current=None)

    monkeypatch.setattr(team_claims, "_release_lease", missing)
    for _ in range(2):
        result = unclaim(make_store, revision)
        _assert_recovery_cause(result, "unclaim_lease_refused", lane="alpha", lease_oid=oid)
        assert path.read_bytes() == before
    monkeypatch.setattr(team_claims, "_release_lease", original)
    recovered = unclaim(make_store, revision)
    assert not recovered["refused"], recovered
    assert recovered["released_lease_ids"] == [oid]


_RETURN_TO_WORKSPACE = (
    "return to the workspace that issued this command; its path cannot be shown safely")


def _intent():
    return {"id": "ONE", "revision": "ab" * 32, "lane": "alpha", "caller": "owner",
            "reason": "Waiting", "lease_oid": None, "to_revision": "cd" * 32}


def _shell_command(text):
    """The shell command before an unquoted semicolon. Quoted semicolons stay put."""
    quote = None
    for index, char in enumerate(text):
        if quote:
            if char == quote:
                quote = None
            continue
        if char in "'\"":
            quote = char
            continue
        if char == ";":
            return text[:index]
    return text


def _workspace_token(text):
    argv = shlex.split(_shell_command(text))
    assert "--workspace" in argv, text
    return argv[argv.index("--workspace") + 1]


def _assert_identical_blocker_fields(blocker, intent):
    assert (blocker["caller"], blocker["revision"], blocker["reason_text"]) == (
        intent["caller"], intent["revision"], intent["reason"])
    assert blocker["item_id"] == intent["id"] and blocker["lane"] == intent["lane"]
    assert blocker["reason"] == "unclaim_recovery_required" and blocker["refused"] is True


def _assert_quoted_workspace(text, spelling):
    """The command carries one faithfully quoted ``--workspace`` and no joined line."""
    assert _RETURN_TO_WORKSPACE not in text, text
    token = _workspace_token(text)
    assert token == spelling
    assert shlex.split(shlex.quote(token)) == [token]
    shown = queue._shown(text)
    assert shown == text and len(shown) <= queue.MAX_TEXT and "\n" not in text


def _assert_shown_command(text, root):
    """A real root is quoted faithfully and resolves back to the workspace that issued it."""
    _assert_quoted_workspace(text, os.fspath(root))
    other = root.parent if root.parent != root else root
    assert resolve_cli_root(_workspace_token(text), other) == root.resolve()


def _assert_hidden_command(text, marker):
    """An unshowable path is omitted whole. Screening must not echo or join it."""
    assert "--workspace" not in text, text
    assert _RETURN_TO_WORKSPACE in text, text
    assert marker not in text
    assert "\n" not in text and "REDACTED" not in text
    shown = queue._shown(text)
    assert shown == text and marker not in shown


def test_windows_drive_less_recovery_path_requires_return(monkeypatch):
    monkeypatch.setattr(team_claims, "Path", PureWindowsPath)
    marker = "MARKERVALUE"
    refusal = team_claims.recovery_refusal(_intent(), root="/workspace/" + marker)
    _assert_hidden_command(refusal.blockers[0]["next_action"], marker)

    absolute = team_claims.recovery_refusal(_intent(), root="C:/workspace/plain")
    _assert_quoted_workspace(absolute.blockers[0]["next_action"], "C:/workspace/plain")


@pytest.mark.parametrize("shape", ["plain", "spaces", "quotes", "long", "credential", "overlong",
                                    "newline", "surrogate", "relative", "empty", "quoted-overflow",
                                    "display-overflow", "line-separator", "ansi", "components"])
def test_recovery_command_shape_matrix(shape):
    """Every recovery command names its workspace, or refuses to show the path."""
    intent = _intent()
    marker = "MARKERVALUE"
    anchor = "C:/" if os.name == "nt" else "/"
    if shape == "plain":
        root = anchor + "workspace/plain"
    elif shape == "spaces":
        root = anchor + "workspace/my work"
    elif shape == "quotes":
        root = anchor + "workspace/qu'ote"
    elif shape == "long":
        root = anchor + ("p" * 3000)
    elif shape == "credential":
        root = anchor + "tmp/token=" + marker
    elif shape == "overlong":
        root = anchor + (marker * 800)
    elif shape == "newline":
        root = anchor + "tmp/ab\n" + marker
    elif shape == "surrogate":
        root = anchor + "tmp/\udcff" + marker
    elif shape == "relative":
        root = "workspace/" + marker
    elif shape == "quoted-overflow":
        root = anchor + "workspace/" + ("'" * 1000) + marker
    elif shape == "display-overflow":
        root = anchor + "workspace/" + ("p" * queue.MAX_TEXT) + marker
    elif shape == "line-separator":
        root = anchor + "workspace/\u2028" + marker
    elif shape == "ansi":
        root = anchor + "workspace/\x1b[31m" + marker
    elif shape == "components":
        root = anchor + "workspace/" + ("part/" * 257) + marker
    else:
        root = ""
    show = shape in ("plain", "spaces", "quotes", "long")
    refusal = team_claims.recovery_refusal(intent, root=root)
    assert refusal.reason == "unclaim_recovery_required" and str(refusal) == refusal.reason
    blocker = refusal.blockers[0]
    _assert_identical_blocker_fields(blocker, intent)
    lease = team_claims._lease_refusal(root, "alpha", "ab" * 20)
    assert lease.reason == "unclaim_lease_refused"
    compact = team_claims.recovery_refusal(intent, root=root, cause="queue_size_limit")
    listed = team_claims.recovery_refusal(
        intent, root=root, cause="unclaim_lease_refused", lane="not a lane", lease_oid="nope")
    commands = (
        blocker["next_action"],
        lease.blockers[0]["next_action"],
        compact.blockers[1]["next_action"],
        listed.blockers[1]["next_action"],
    )
    for text in commands:
        if show:
            _assert_quoted_workspace(text, root)
        else:
            _assert_hidden_command(text, marker)
    if show:
        assert "aegis team queue unclaim" in blocker["next_action"]
        assert "aegis team release alpha --expect " + ("ab" * 20) in lease.blockers[0]["next_action"]
        assert "aegis team queue compact" in compact.blockers[1]["next_action"]
        assert "aegis team list --json" in listed.blockers[1]["next_action"]
        assert "not a lane" not in listed.blockers[1]["next_action"]
        assert "nope" not in json.dumps(listed.blockers[1])
    else:
        rendered = json.dumps(refusal.blockers)
        assert marker not in rendered and "REDACTED" not in rendered


def test_recovery_commands_from_a_real_workspace_resolve_back(make_store, tmp_path):
    """Public refusals carry the issuing root, including spaces and quotes."""
    quoted = tmp_path / "my work" / "qu'ote"
    quoted.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(quoted)], check=True)
    (quoted / ".aegis").mkdir()
    (quoted / ".aegis" / "team.json").write_text(json.dumps({
        "v": 1, "lanes": {"alpha": ["src/**"]}}), encoding="utf-8")
    for root in (make_store, quoted):
        added = queue.add(root, {"id": "ONE", "title": "Work", "paths": ["src/**"], "capabilities": []}, now=100)
        claimed = queue.claim(root, "ONE", expect=added["item"]["revision"], lane="alpha", now=101, caller="owner")
        assert not claimed["refused"], claimed
        team.claim(root, "alpha", ["src/**"], owner="owner", now=100)
        original = team_claims._release_lease

        def failed(*args, **kwargs):
            raise OSError("injected")

        # The module attribute is the one transition calls. Patch that, not os.open.
        team_claims._release_lease = failed
        try:
            first = unclaim(root, claimed["item"]["revision"], reason="Waiting")
            again = queue.list(root, now=102)
        finally:
            team_claims._release_lease = original
        assert first["reason"] == "unclaim_recovery_required"
        for result in (first, again):
            blocker = result["blockers"][0]
            assert (blocker["caller"], blocker["revision"], blocker["reason_text"]) == (
                "owner", claimed["item"]["revision"], "Waiting")
            _assert_shown_command(blocker["next_action"], root)
        assert queue.list(root, now=103)["reason"] == "unclaim_recovery_required"
        recovered = unclaim(root, claimed["item"]["revision"])
        assert not recovered["refused"], recovered


def test_pending_verbs_from_another_directory_name_the_issuing_workspace(make_store, tmp_path):
    """list, audit and another verb refuse with a command that resolves to this root."""
    added = queue.add(make_store, {"id": "ONE", "title": "Work", "paths": ["src/**"], "capabilities": []}, now=100)
    claimed = queue.claim(make_store, "ONE", expect=added["item"]["revision"], lane="alpha",
                          now=101, caller="owner", branch="lane/alpha")
    path = make_store / ".aegis" / "state" / "team-queue.json"
    state = json.loads(path.read_text(encoding="utf-8"))
    state["unclaim"] = {"id": "ONE", "revision": claimed["item"]["revision"], "lane": "alpha",
                        "caller": "owner", "reason": "Waiting", "lease_oid": None, "to_revision": "ab" * 32}
    path.write_text(json.dumps(state), encoding="utf-8")
    other = tmp_path / "elsewhere"
    other.mkdir()
    previous = os.getcwd()
    os.chdir(other)
    try:
        listed = queue.list(make_store, now=102)
        audited = queue.audit(make_store, now=102)
        released = queue.release(make_store, "ONE", expect=claimed["item"]["revision"], lane="alpha", now=102)
    finally:
        os.chdir(previous)
    for result in (listed, audited, released):
        assert result["reason"] == "unclaim_recovery_required" and result["exit_code"] == 1
        blocker = result["blockers"][0]
        assert blocker["reason_text"] == "Waiting" and blocker["caller"] == "owner"
        _assert_shown_command(blocker["next_action"], make_store)
        assert os.fspath(other) not in blocker["next_action"]
    assert "unclaim" in json.loads(path.read_text(encoding="utf-8"))


def test_read_only_list_without_pending_unclaim_emits_no_recovery_command(make_store):
    added = queue.add(make_store, {"id": "ONE", "title": "Work", "paths": ["src/**"], "capabilities": []}, now=100)
    assert not added["refused"], added
    listed = queue.list(make_store, now=101)
    rendered = json.dumps(listed)
    assert listed["refused"] is False
    assert "aegis team queue unclaim" not in rendered
    assert "--workspace" not in rendered
    from aegis_mcp.tools import execute_tool
    mcp = execute_tool("aegis_team_queue", {"workspace": make_store})
    mcp_text = json.dumps(mcp)
    assert mcp["refused"] is False
    assert "aegis team queue unclaim" not in mcp_text
    assert "--workspace" not in mcp_text


def receipt_path(root, token):
    return root / ".aegis/state/unclaim-receipts" / (token + ".json")


def receipt_detail(intent):
    return {"queue": True, "action": "unclaim", "unclaim_id": intent["to_revision"],
            "item_id": intent["id"], "lane": intent["lane"], "caller": intent["caller"],
            "reason": intent["reason"], "writer_stopped": True,
            "from_revision": intent["revision"], "to_revision": intent["to_revision"],
            "from_state": "claimed", "to_state": "queued",
            "released_lease_ids": intent.get("released_lease_ids", [])}


@pytest.mark.parametrize("recovering", [False, True])
@pytest.mark.parametrize("fault", ["malformed", "oversized", "forged", "symlink"])
def test_shared_events_never_decide_unclaim(make_store, monkeypatch, recovering, fault):
    if recovering:
        revision, oid, path = plant_pending(make_store, monkeypatch)
        intent = json.loads(path.read_bytes())["unclaim"]
    else:
        revision, oid = held(make_store)
        intent = None
    log = events.events_path(make_store)
    if fault == "oversized":
        with log.open("wb") as output:
            output.truncate(18 * 1024 * 1024)
    elif fault == "forged" and intent is not None:
        # A hostile producer copies all fields, but owns no private receipt.
        row = {"event": "lease_claimed", "result": "queue_unclaim", "detail": receipt_detail(intent)}
        log.write_text(json.dumps(row) + "\n", encoding="utf-8")
    elif fault == "symlink":
        log.unlink()
        outside = make_store.parent / "private-value"
        outside.write_bytes(b"keep")
        symlink_or_skip(outside, log)
    else:
        log.write_bytes(b'{"private-value"\n')
    result = unclaim(make_store, revision)
    assert result["exit_code"] == 0 and result["released_lease_ids"] == [oid], result
    assert not receipt_path(make_store, result["item"]["revision"]).exists()
    assert team.read_leases(make_store).get("alpha") is None
    if fault == "symlink":
        assert outside.read_bytes() == b"keep"


@pytest.mark.parametrize("fault", ["torn", "scalar", "null", "oversized", "writer_stopped", "released_lease_ids",
                                  "item_id", "caller", "lane", "from_revision", "to_revision", "unclaim_id",
                                  "action", "from_state", "to_state", "queue", "extra", "symlink", "directory", "fifo"])
def test_private_receipt_refusals_preserve_intent_and_retry(make_store, monkeypatch, fault):
    revision, oid, path = plant_pending(make_store, monkeypatch)
    before = path.read_bytes()
    intent = json.loads(before)["unclaim"]
    target = receipt_path(make_store, intent["to_revision"])
    target.parent.mkdir(exist_ok=True)
    body = receipt_detail(intent)
    if fault == "symlink":
        outside = make_store.parent / "private-value"
        outside.write_bytes(b"keep")
        symlink_or_skip(outside, target)
    elif fault == "directory":
        target.mkdir()
    elif fault == "fifo":
        os.mkfifo(target)
    elif fault == "oversized":
        target.write_bytes(b"x" * (65536 + 1))
    elif fault == "torn":
        target.write_bytes(b'{"token":"private-value"')
    elif fault == "scalar":
        target.write_bytes(b'"private-value"')
    elif fault == "null":
        target.write_bytes(b"null")
    else:
        body[fault] = False if fault == "writer_stopped" else ["ab" * 20] if fault == "released_lease_ids" else "private-value"
        target.write_text(json.dumps(body), encoding="utf-8")
    for _ in range(2):
        result = unclaim(make_store, revision)
        _assert_recovery_cause(result, "unclaim_event_unavailable")
        assert path.read_bytes() == before
        assert team.read_leases(make_store).get("alpha").oid == oid
    if fault == "directory":
        target.rmdir()
    else:
        target.unlink()
    assert unclaim(make_store, revision)["exit_code"] == 0
    assert not target.exists()


@pytest.mark.parametrize("intervening_claim", [False, True])
def test_finalized_receipt_recovery_consumes_only_its_transaction(make_store, passwd_home, monkeypatch, intervening_claim):
    revision, oid = held(make_store)
    publish, token = queue._publish, []

    def interrupted(root, state, **kwargs):
        if "unclaim" not in state:
            target = receipt_path(root, state["items"]["ONE"]["revision"])
            body = json.loads(target.read_bytes())
            assert body["released_lease_ids"] == [oid]
            assert target.stat().st_mode & 0o777 == 0o600
            token.append(body["to_revision"])
            publish(root, state, **kwargs)
            raise OSError("private-value")
        return publish(root, state, **kwargs)

    monkeypatch.setattr(queue, "_publish", interrupted)
    first = unclaim(make_store, revision, reason="Paused")
    assert first["reason"] == "unclaim_recovery_required", first
    monkeypatch.setattr(queue, "_publish", publish)
    target = receipt_path(make_store, token[0])
    original = target.read_bytes()
    wrong = queue.unclaim(make_store, "ONE", expect=revision, lane="alpha", caller="other",
                          writer_stopped=True, now=103)
    assert wrong["refused"] and target.read_bytes() == original
    if intervening_claim:
        claimed = queue.claim(make_store, "ONE", expect=token[0], lane="alpha", now=103, caller="scheduler")
        assert claimed["exit_code"] == 0, claimed
        assert not target.exists(), "the old receipt must not lose its revision reference"
        assert unclaim(make_store, revision)["reason"] == "stale_revision"
        assert len(unclaim_metric_rows(make_store)) == 1
        return
    jobs = [(race_unclaim, (make_store, revision, str(passwd_home)))] * 2
    results = _spawn_claim_race(jobs)
    assert sorted(row["refused"] for row in results) == [False, True]
    recovered = next(row for row in results if not row["refused"])
    assert recovered["released_lease_ids"] == [oid]
    assert not target.exists() and len(unclaim_metric_rows(make_store)) == 1


@unclaim_regression(CLEANUP_REFUSALS, "failure")
def test_cleanup_failure_is_typed_after_commit_and_can_be_retried(make_store, monkeypatch, failure, record_property):
    revision, oid = held(make_store)
    entry = observe_unclaim_state(make_store)
    removed = []
    reached = []

    def unlink(path, **kwargs):
        selected = path.endswith(".json")
        if selected and failure == "unlink":
            reached.append(Phase.CLEANUP_UNLINK)
            raise OSError("token=private-value\nunlink failed")
        result = os.unlink(path, **kwargs)
        if selected:
            removed.append(path)
        return result

    def fsync(fd):
        if removed and failure == "fsync":
            reached.append(Phase.CLEANUP_FSYNC)
            raise OSError("token=private-value\nfsync failed")
        return os.fsync(fd)

    monkeypatch.setattr("aegis_core.storage_confined.os", SimpleNamespace(**{**vars(os), "unlink": unlink, "fsync": fsync}))
    result = unclaim(make_store, revision)
    assert len(reached) == 1
    yield RefusalObservation(result, reached[0], entry, observe_unclaim_state(make_store))
    assert result["reason"] == "queue_io_unavailable" and result["exit_code"] == 1, result
    assert "private-value" not in json.dumps(result)
    state = json.loads((make_store / ".aegis/state/team-queue.json").read_bytes())
    assert "unclaim" not in state and state["items"]["ONE"]["state"] == "queued"
    assert team.read_leases(make_store).get("alpha") is None
    monkeypatch.setattr("aegis_core.storage_confined.os", os)
    retry = unclaim(make_store, revision)
    if failure == "unlink":
        assert retry["exit_code"] == 0 and retry["released_lease_ids"] == [oid], retry
    else:
        assert retry["reason"] == "stale_revision", retry
    assert not receipt_path(make_store, state["items"]["ONE"]["revision"]).exists()


@pytest.mark.parametrize("metric", ["released", "queue_unclaim"])
@pytest.mark.parametrize("phase", ["publication", "transaction", "cleanup"])
def test_unclaim_refusal_keeps_observed_metrics_failure(make_store, monkeypatch, metric, phase):
    revision, oid = held(make_store)
    attempts = []
    fail = [True]
    write, read_ref = queue.atomic_write_bytes, gitsafe.read_ref

    def append(root, kind, result, detail):
        attempts.append(result)
        if result == metric:
            return OSError("token=private-value\nmetrics failed")
        return events.try_append(root, kind, result, detail)

    def publish(path, raw, **kwargs):
        if fail[0] and metric in attempts and "unclaim" not in json.loads(raw):
            raise OSError("token=private-value\npublication failed")
        return write(path, raw, **kwargs)

    def observe_ref(root, name, **kwargs):
        if fail[0] and metric in attempts and name == team.lane_ref("alpha"):
            return oid
        return read_ref(root, name, **kwargs)

    def unlink(name, **kwargs):
        if fail[0] and metric in attempts and name.endswith(".json"):
            raise OSError("token=private-value\ncleanup failed")
        return os.unlink(name, **kwargs)

    monkeypatch.setattr(team_claims, "events", SimpleNamespace(try_append=append))
    if phase == "publication":
        monkeypatch.setattr(queue, "atomic_write_bytes", publish)
    elif phase == "transaction":
        monkeypatch.setattr(team_claims, "gitsafe", SimpleNamespace(**{**vars(gitsafe), "read_ref": observe_ref}))
    else:
        monkeypatch.setattr("aegis_core.storage_confined.os", SimpleNamespace(**{**vars(os), "unlink": unlink}))

    result = unclaim(make_store, revision)
    assert metric in attempts and result["refused"] and result["status"] == "refused", result
    if phase == "cleanup":
        assert (result["reason"], result["exit_code"]) == ("queue_io_unavailable", 1), result
    elif phase == "publication":
        _assert_recovery_cause(result, "queue_io_unavailable")
    else:
        _assert_recovery_cause(result, "unclaim_lease_refused", lane="alpha", lease_oid=oid)
    assert "private-value" not in json.dumps(result)
    assert result.get("warnings") == [{
        "refused": True, "reason": "event_not_recorded",
        "next_action": "Ask the coordinator to check the events log; list before retrying this completed mutation."}]

    fail[0] = False
    retry = unclaim(make_store, revision)
    assert retry["exit_code"] == 0 and retry["item"]["state"] == "queued", retry
    assert "warnings" not in retry and attempts.count(metric) == 1


def test_racing_exclusive_receipt_create_never_overwrites(make_store, monkeypatch):
    revision, oid = held(make_store)
    write = team_claims._write_receipt
    retained = []

    def another_creator(state_root, intent):
        write(state_root, intent)
        target = receipt_path(make_store, intent["to_revision"])
        retained.append((target, target.read_bytes()))
        write(state_root, intent)

    monkeypatch.setattr(team_claims, "_write_receipt", another_creator)
    result = unclaim(make_store, revision)
    _assert_recovery_cause(result, "queue_io_unavailable")
    target, original = retained[0]
    assert target.read_bytes() == original
    monkeypatch.setattr(team_claims, "_write_receipt", write)
    recovered = unclaim(make_store, revision)
    assert recovered["exit_code"] == 0 and recovered["released_lease_ids"] == [oid], recovered
    assert not target.exists()


def interrupt_final_publication(root, revision, monkeypatch):
    """Leave a real completed transaction's receipt after a lost final ack."""
    publish = queue._publish

    def interrupted(directory, state, **kwargs):
        result = publish(directory, state, **kwargs)
        if "unclaim" not in state:
            raise OSError("private-value")
        return result

    monkeypatch.setattr(queue, "_publish", interrupted)
    try:
        first = unclaim(root, revision)
    finally:
        monkeypatch.setattr(queue, "_publish", publish)
    assert first["reason"] == "unclaim_recovery_required", first
    state = json.loads((root / ".aegis/state/team-queue.json").read_bytes())
    token = state["items"]["ONE"]["revision"]
    target = receipt_path(root, token)
    assert target.is_file()
    return token, target


@pytest.mark.parametrize("present", [True, False], ids=["completed", "missing"])
def test_claim_reads_preceding_receipt_once(make_store, monkeypatch, present):
    revision, _ = held(make_store)
    token, target = interrupt_final_publication(make_store, revision, monkeypatch)
    if not present:
        target.unlink()
    reads, removals = [], []

    def observe_open(name, flags, *args, **kwargs):
        if name == target.name:
            reads.append(name)
        return os.open(name, flags, *args, **kwargs)

    def observe_unlink(name, **kwargs):
        if name == target.name:
            removals.append(name)
        return os.unlink(name, **kwargs)

    monkeypatch.setattr("aegis_core.storage_confined.os", SimpleNamespace(**{
        **vars(os), "open": observe_open, "unlink": observe_unlink}))
    claimed = queue.claim(make_store, "ONE", expect=token, lane="alpha", now=103, caller="owner")
    assert claimed["exit_code"] == 0, claimed
    assert claimed["item"]["state"] == "claimed" and claimed["item"]["lane"] == "alpha"
    assert claimed["item"]["revision"] != token
    assert reads == [target.name]
    assert removals == ([target.name] if present else []) and not target.exists()
    retry = queue.claim(make_store, "ONE", expect=token, lane="alpha", now=104, caller="owner")
    assert retry["reason"] == "stale_revision"
    assert reads == [target.name]


@pytest.mark.parametrize("conflict", [False, True], ids=["restore", "conflict"])
def test_claim_publication_failure_after_receipt_retirement(make_store, monkeypatch, conflict):
    revision, _ = held(make_store)
    token, target = interrupt_final_publication(make_store, revision, monkeypatch)
    path = make_store / ".aegis/state/team-queue.json"
    queue_before = json.dumps(json.loads(path.read_bytes()), indent=2).encode("utf-8") + b"\n"
    receipt_before = json.dumps(json.loads(target.read_bytes()), indent=2).encode("utf-8") + b"\n"
    path.write_bytes(queue_before)
    target.write_bytes(receipt_before)
    competing = b"competing receipt bytes"
    write = queue.atomic_write_bytes

    def fail_after_write(destination, data, **kwargs):
        write(destination, data, **kwargs)
        if destination == path and data != queue_before:
            # Publication fails while the receipt is still the original file.
            assert target.is_file() and target.read_bytes() == receipt_before
            if conflict:
                target.write_bytes(competing)
            raise OSError("private diagnostic")

    monkeypatch.setattr(queue, "atomic_write_bytes", fail_after_write)
    result = queue.claim(make_store, "ONE", expect=token, lane="alpha", now=103, caller="owner")
    monkeypatch.setattr(queue, "atomic_write_bytes", write)
    assert result["exit_code"] == 1
    assert result["reason"] == "queue_io_unavailable", result
    assert path.read_bytes() == queue_before
    assert "private diagnostic" not in json.dumps(result)
    if conflict:
        assert target.read_bytes() == competing
        target.write_bytes(receipt_before)
    else:
        assert target.read_bytes() == receipt_before
        assert target.stat().st_mode & 0o777 == 0o600
    retried = queue.claim(make_store, "ONE", expect=token, lane="alpha", now=104, caller="owner")
    assert retried["exit_code"] == 0 and not target.exists(), retried


def test_claim_restores_receipt_before_interrupted_queue_rollback(make_store, monkeypatch):
    revision, _ = held(make_store)
    token, target = interrupt_final_publication(make_store, revision, monkeypatch)
    receipt_before = target.read_bytes()
    path = make_store / ".aegis/state/team-queue.json"
    queue_before = path.read_bytes()
    write = queue.atomic_write_bytes

    def interrupt_rollback(destination, data, **kwargs):
        assert destination == path
        assert target.is_file() and target.read_bytes() == receipt_before
        if data == queue_before:
            raise KeyboardInterrupt("injected interruption during queue rollback")
        write(destination, data, **kwargs)
        raise OSError("injected claim publication failure")

    monkeypatch.setattr(queue, "atomic_write_bytes", interrupt_rollback)
    with pytest.raises(KeyboardInterrupt, match="injected interruption during queue rollback"):
        queue.claim(make_store, "ONE", expect=token, lane="alpha", now=103, caller="owner")
    assert target.is_file(), "receipt must be restored before queue rollback starts"
    assert target.read_bytes() == receipt_before


@pytest.mark.parametrize("invalid", ["oversized", "malformed"])
def test_claim_rejects_invalid_receipt_before_unlink(make_store, monkeypatch, invalid):
    revision, _ = held(make_store)
    token, target = interrupt_final_publication(make_store, revision, monkeypatch)
    original = target.read_bytes()
    damaged = b"x" * (team_claims.MAX_RECEIPT_BYTES + 1) if invalid == "oversized" else b"{malformed"
    target.write_bytes(damaged)
    path = make_store / ".aegis/state/team-queue.json"
    before = path.read_bytes()
    removals = []

    def observe_unlink(name, **kwargs):
        if name == target.name:
            removals.append(name)
        return os.unlink(name, **kwargs)

    monkeypatch.setattr("aegis_core.storage_confined.os", SimpleNamespace(**{
        **vars(os), "unlink": observe_unlink}))
    result = queue.claim(make_store, "ONE", expect=token, lane="alpha", now=103, caller="owner")
    assert result["exit_code"] == 1 and result["reason"] == "unclaim_event_unavailable", result
    assert not removals and target.read_bytes() == damaged and path.read_bytes() == before
    target.write_bytes(original)
    retried = queue.claim(make_store, "ONE", expect=token, lane="alpha", now=104, caller="owner")
    assert retried["exit_code"] == 0 and removals == [target.name], retried


def test_claim_restores_receipt_when_unlink_flush_fails_once(make_store, monkeypatch):
    revision, _ = held(make_store)
    token, target = interrupt_final_publication(make_store, revision, monkeypatch)
    before = target.read_bytes()
    path = make_store / ".aegis/state/team-queue.json"
    queue_before = path.read_bytes()
    directory = target.parent.stat()
    failed = []

    def fail_once(fd):
        info = os.fstat(fd)
        if not failed and (info.st_dev, info.st_ino) == (directory.st_dev, directory.st_ino):
            assert not target.exists()
            failed.append(True)
            raise OSError("private diagnostic")
        return os.fsync(fd)

    monkeypatch.setattr("aegis_core.storage_confined.os", SimpleNamespace(**{**vars(os), "fsync": fail_once}))
    result = queue.claim(make_store, "ONE", expect=token, lane="alpha", now=103, caller="owner")
    assert result["exit_code"] == 0, result
    assert result["warnings"][0]["reason"] == "queue_io_unavailable"
    assert failed and target.read_bytes() == before
    claimed = json.loads(path.read_bytes())["items"]["ONE"]
    assert claimed["state"] == "claimed" and claimed["revision"] != token
    assert "private diagnostic" not in json.dumps(result)
    retried = queue.claim(make_store, "ONE", expect=token, lane="alpha", now=104, caller="owner")
    assert retried["reason"] == "stale_revision", retried
    assert target.read_bytes() == before
    listed = queue.list(make_store, now=105)
    assert listed["exit_code"] == 0 and listed["items"][0]["revision"] == claimed["revision"]


def test_claim_reports_commit_when_receipt_descriptor_close_fails(make_store, monkeypatch):
    revision, _ = held(make_store)
    token, target = interrupt_final_publication(make_store, revision, monkeypatch)
    directory = target.parent.stat()
    path = make_store / ".aegis/state/team-queue.json"
    closed = []

    def fail_committed_close(fd):
        info = os.fstat(fd)
        os.close(fd)
        if (info.st_dev, info.st_ino) == (directory.st_dev, directory.st_ino):
            claimed = json.loads(path.read_bytes())["items"]["ONE"]["state"] == "claimed"
            # Removal now follows publication, so its parent re-checks close this
            # directory while the leaf still exists. The injected failure is the
            # held descriptor close after that leaf is gone.
            if claimed and not target.exists():
                closed.append(True)
                raise OSError("private diagnostic")

    monkeypatch.setattr("aegis_core.storage_confined.os", SimpleNamespace(**{**vars(os), "close": fail_committed_close}))
    result = queue.claim(make_store, "ONE", expect=token, lane="alpha", now=103, caller="owner")
    assert closed == [True] and result["exit_code"] == 0, result
    assert result["warnings"][0]["reason"] == "queue_io_unavailable"
    assert "private diagnostic" not in json.dumps(result) and not target.exists()
    retried = queue.claim(make_store, "ONE", expect=token, lane="alpha", now=104, caller="owner")
    assert retried["reason"] == "stale_revision", retried


def test_repeated_final_interruptions_and_claims_leave_no_orphan_receipts(make_store, monkeypatch):
    revision, _ = held(make_store)
    for cycle in range(3):
        token, target = interrupt_final_publication(make_store, revision, monkeypatch)
        claimed = queue.claim(make_store, "ONE", expect=token, lane="alpha", now=103 + cycle, caller="owner")
        assert claimed["exit_code"] == 0, claimed
        assert sorted(target.parent.iterdir()) == []
        revision = claimed["item"]["revision"]


# Four traced deaths. Removal is after verify, so the slot that used to follow
# removal and precede the queue write still has the receipt.
_CRASH_DEATHS = (
    "before_removal",
    "after_removal_before_write",
    "after_write_before_verify",
    "after_verify",
)
_CRASH_CLAIM = r"""
import os, signal, sys
from contextlib import contextmanager
from pathlib import Path
sys.path.insert(0, sys.argv[1])
phase, root, token = sys.argv[2], Path(sys.argv[3]), sys.argv[4]
from aegis_core import team, team_claims, team_queue as queue
original_reconcile = team_claims.reconcile_completed
original_write = queue.atomic_write_bytes
original_tip = team.branch_tip
tips, writes = {"n": 0}, {"n": 0}

@contextmanager
def reconcile(directory, row, decode):
    if phase == "before_removal":
        os.kill(os.getpid(), signal.SIGKILL)
    with original_reconcile(directory, row, decode):
        yield

def write(destination, data, **kwargs):
    if phase == "after_removal_before_write" and writes["n"] == 0:
        os.kill(os.getpid(), signal.SIGKILL)
    result = original_write(destination, data, **kwargs)
    writes["n"] += 1
    if phase == "after_write_before_verify" and writes["n"] == 1:
        os.kill(os.getpid(), signal.SIGKILL)
    return result

def tip(*args, **kwargs):
    result = original_tip(*args, **kwargs)
    tips["n"] += 1
    if phase == "after_verify" and tips["n"] == 4:
        os.kill(os.getpid(), signal.SIGKILL)
    return result

team_claims.reconcile_completed = reconcile
queue.atomic_write_bytes = write
team.branch_tip = tip
queue.claim(root, "ONE", expect=token, lane="alpha", now=103, caller="owner")
"""


def _crash_pair(root, token):
    state = json.loads((root / ".aegis/state/team-queue.json").read_bytes())
    row = state["items"]["ONE"]
    return row["revision"], row["state"], receipt_path(root, token).is_file()


def _queued_crash_prior(root, prior, monkeypatch):
    if prior == "without_receipt":
        added = queue.add(root, {"id": "ONE", "title": "Work", "paths": ["src/**"], "capabilities": []}, now=100)
        token = added["item"]["revision"]
        assert not receipt_path(root, token).exists()
        return token
    revision, _lease = held(root)
    token, _target = interrupt_final_publication(root, revision, monkeypatch)
    assert receipt_path(root, token).is_file()
    return token


def _assert_crash_pair(token, had_receipt, revision, present):
    """The old revision is never observed without the receipt it had."""
    assert not (had_receipt and revision == token and not present), (token, revision, present)


def _run_crash_child(root, phase, token):
    if os.name != "posix":
        pytest.skip("claim crash SIGKILL requires POSIX signals")
    repo = str(Path(__file__).resolve().parents[3])
    child = subprocess.run(
        [sys.executable, "-I", "-c", _CRASH_CLAIM, repo, phase, str(root), token],
        cwd=root, capture_output=True, timeout=30, check=False,
    )
    assert child.returncode == -signal.SIGKILL, child.stderr


def _next_after_crash(root, token, operation, now):
    revision, state, _present = _crash_pair(root, token)
    if operation == "status":
        result = queue.list(root, now=now)
        assert result["exit_code"] == 0, result
        assert result["items"][0]["revision"] == revision
        return result
    if operation == "claim":
        return queue.claim(root, "ONE", expect=token, lane="alpha", now=now, caller="owner")
    expect = revision if state == "claimed" else token
    return queue.unclaim(root, "ONE", expect=expect, lane="alpha", writer_stopped=True,
                         now=now, caller="owner")


@pytest.mark.parametrize("operation", ["claim", "unclaim", "status"])
@pytest.mark.parametrize("prior", ["with_receipt", "without_receipt"])
@pytest.mark.parametrize("death", _CRASH_DEATHS)
def test_claim_crash_window_keeps_receipt_with_old_revision(make_store, monkeypatch, death, prior, operation):
    """SIGKILL at each traced claim point leaves a legal revision and receipt pair."""
    if os.name != "posix":
        pytest.skip("claim crash SIGKILL requires POSIX signals")
    token = _queued_crash_prior(make_store, prior, monkeypatch)
    had_receipt = prior == "with_receipt"
    _run_crash_child(make_store, death, token)
    revision, state, present = _crash_pair(make_store, token)
    _assert_crash_pair(token, had_receipt, revision, present)
    early = death in ("before_removal", "after_removal_before_write")
    if early:
        assert (revision, state, present) == (token, "queued", had_receipt)
    else:
        assert revision != token and state == "claimed" and present is had_receipt
    result = _next_after_crash(make_store, token, operation, 104)
    if operation == "claim" and early:
        assert result["exit_code"] == 0 and result["item"]["state"] == "claimed", result
        assert not receipt_path(make_store, token).exists()
    elif operation == "claim":
        assert result["reason"] == "stale_revision", result
        assert receipt_path(make_store, token).is_file() is had_receipt
    elif operation == "unclaim" and early:
        assert result["reason"] == "not_claimed" and result["exit_code"] == 1, result
        assert _crash_pair(make_store, token) == (token, "queued", had_receipt)
    elif operation == "unclaim":
        assert result["exit_code"] == 0 and result["item"]["state"] == "queued", result
        assert receipt_path(make_store, token).is_file() is had_receipt
    revision, state, present = _crash_pair(make_store, token)
    _assert_crash_pair(token, had_receipt, revision, present)
    listed = queue.list(make_store, now=105)
    assert listed["exit_code"] == 0 and listed["items"][0]["revision"] == revision


def test_concurrent_claim_retirement_keeps_a_legal_pair(make_store, passwd_home, monkeypatch):
    """Two claims of one queued receipt leave the new revision and no receipt."""
    revision, _lease = held(make_store)
    token, target = interrupt_final_publication(make_store, revision, monkeypatch)
    jobs = [(race_completed_claim, (make_store, token, str(passwd_home)))] * 2
    results = _spawn_claim_race(jobs)
    assert sorted(row["refused"] for row in results) == [False, True], results
    assert next(row for row in results if row["refused"])["reason"] == "stale_revision"
    winner = next(row for row in results if not row["refused"])
    assert winner["item"]["state"] == "claimed" and winner["item"]["revision"] != token
    revision, state, present = _crash_pair(make_store, token)
    assert state == "claimed" and revision == winner["item"]["revision"] and not present
    listed = queue.list(make_store, now=104)
    assert listed["exit_code"] == 0 and listed["items"][0]["revision"] == revision
    assert not target.exists()


def test_release_of_claimed_row_ignores_unreadable_receipt_store(make_store):
    revision, _ = held(make_store)
    store = receipt_path(make_store, revision).parent
    store.write_bytes(b"unreadable as a directory")
    released = queue.release(make_store, "ONE", expect=revision, lane="alpha", now=103, caller="owner")
    assert released["exit_code"] == 0 and released["item"]["state"] == "queued", released
    assert store.read_bytes() == b"unreadable as a directory"


def test_claim_flushes_receipt_directory_even_when_queued_receipt_is_missing(make_store, monkeypatch):
    revision, _ = held(make_store)
    completed = unclaim(make_store, revision)
    assert completed["exit_code"] == 0, completed
    token = completed["item"]["revision"]
    target = receipt_path(make_store, token)
    assert not target.exists()
    directory = target.parent.stat()
    path = make_store / ".aegis/state/team-queue.json"
    before = path.read_bytes()

    def fail_receipt_flush(fd):
        candidate = os.fstat(fd)
        if (candidate.st_dev, candidate.st_ino) == (directory.st_dev, directory.st_ino):
            raise OSError("token=private-value")
        return os.fsync(fd)

    monkeypatch.setattr("aegis_core.storage_confined.os", SimpleNamespace(**{**vars(os), "fsync": fail_receipt_flush}))
    refused = queue.claim(make_store, "ONE", expect=token, lane="alpha", now=103, caller="owner")
    assert refused["exit_code"] == 1 and refused["reason"] == "queue_io_unavailable", refused
    assert path.read_bytes() == before and "private-value" not in json.dumps(refused)
    monkeypatch.setattr("aegis_core.storage_confined.os", os)
    assert queue.claim(make_store, "ONE", expect=token, lane="alpha", now=103, caller="owner")["exit_code"] == 0
    assert not target.exists()


@pytest.mark.parametrize("fault", ["unlink", "fsync"])
def test_revision_reconciliation_cleanup_failure_and_missing_retry(make_store, monkeypatch, fault):
    revision, _ = held(make_store)
    token, target = interrupt_final_publication(make_store, revision, monkeypatch)
    path = make_store / ".aegis/state/team-queue.json"
    before = path.read_bytes()
    calls = []

    def unlink(name, **kwargs):
        if name == target.name:
            calls.append("unlink")
            if fault == "unlink":
                raise OSError("token=private-value")
        return os.unlink(name, **kwargs)

    def fsync(fd):
        calls.append("fsync")
        if fault == "fsync":
            raise OSError("token=private-value")
        return os.fsync(fd)

    monkeypatch.setattr("aegis_core.storage_confined.os", SimpleNamespace(**{
        **vars(os), "unlink": unlink, "fsync": fsync}))
    failed = queue.claim(make_store, "ONE", expect=token, lane="alpha", now=103, caller="owner")
    assert failed["exit_code"] == 0, failed
    assert failed["warnings"][0]["reason"] == "queue_io_unavailable"
    assert "private-value" not in json.dumps(failed)
    claimed = json.loads(path.read_bytes())["items"]["ONE"]
    assert claimed["state"] == "claimed" and claimed["revision"] != token
    # Unlink never landed, so the original receipt outlives the queued revision.
    # A flush failure after unlink leaves the receipt absent and the claim committed.
    assert target.exists() is (fault == "unlink")
    monkeypatch.setattr("aegis_core.storage_confined.os", os)
    retried = queue.claim(make_store, "ONE", expect=token, lane="alpha", now=104, caller="owner")
    assert retried["reason"] == "stale_revision", retried
    listed = queue.list(make_store, now=105)
    assert listed["exit_code"] == 0 and listed["items"][0]["revision"] == claimed["revision"]
    assert target.exists() is (fault == "unlink")


@pytest.mark.parametrize("fault", ["caller", "lane", "reason", "from_revision", "released_lease_ids", "item_id", "extra", "scalar", "oversized", "symlink", "caller-surrogate", "reason-surrogate"])
def test_revision_reconciliation_refuses_bad_receipt_without_changing_queue(make_store, monkeypatch, fault):
    revision, _ = held(make_store)
    token, target = interrupt_final_publication(make_store, revision, monkeypatch)
    original = target.read_bytes()
    body = json.loads(original)
    if fault == "scalar":
        target.write_bytes(b"null")
    elif fault == "oversized":
        target.write_bytes(b"x" * (65536 + 1))
    elif fault == "symlink":
        target.unlink()
        outside = make_store.parent / "private-value"
        outside.write_bytes(b"keep")
        symlink_or_skip(outside, target)
    elif fault in ("caller-surrogate", "reason-surrogate"):
        body[fault.partition("-")[0]] = chr(0xD800)
        target.write_text(json.dumps(body), encoding="utf-8")
    else:
        body[fault] = {"caller": "token=private-value", "lane": "bad/lane", "reason": "private-value\nnext",
                       "from_revision": "private-value", "released_lease_ids": ["private-value"]}.get(fault, "private-value")
        target.write_text(json.dumps(body), encoding="utf-8")
    path = make_store / ".aegis/state/team-queue.json"
    before = path.read_bytes()
    for _ in range(2):
        result = queue.claim(make_store, "ONE", expect=token, lane="alpha", now=103, caller="owner")
        assert result["reason"] == "unclaim_event_unavailable" and result["exit_code"] == 1, result
        assert path.read_bytes() == before and "private-value" not in json.dumps(result)
    if fault == "symlink":
        target.unlink()
        assert outside.read_bytes() == b"keep"
    target.write_bytes(original)
    assert queue.claim(make_store, "ONE", expect=token, lane="alpha", now=104, caller="owner")["exit_code"] == 0
    assert not target.exists()


def race_completed_claim(arguments):
    root, token, home = arguments
    restore = install_passwd_home(home)
    try:
        return queue.claim(root, "ONE", expect=token, lane="alpha", now=103, caller="owner")
    finally:
        restore()


@pytest.mark.parametrize("competitor", ["claim", "unclaim"])
def test_revision_reconciliation_serializes_concurrent_mutations(make_store, passwd_home, monkeypatch, competitor):
    revision, _ = held(make_store)
    token, target = interrupt_final_publication(make_store, revision, monkeypatch)
    claim_job = (race_completed_claim, (make_store, token, str(passwd_home)))
    competitor_job = claim_job if competitor == "claim" else (race_unclaim, (make_store, revision, str(passwd_home)))
    results = _spawn_claim_race([claim_job, competitor_job])
    if competitor == "claim":
        assert sorted(row["refused"] for row in results) == [False, True]
        assert next(row for row in results if row["refused"])["reason"] == "stale_revision"
    else:
        assert results[0]["exit_code"] == 0, results
        assert results[1].get("reason") in (None, "stale_revision"), results
    state = json.loads((make_store / ".aegis/state/team-queue.json").read_bytes())
    assert state["items"]["ONE"]["state"] == "claimed"
    assert sorted(target.parent.iterdir()) == []


@pytest.mark.parametrize("refusal", ["stale", "blocked", "invalid-result"])
def test_refused_mutation_does_not_remove_completed_receipt(make_store, monkeypatch, refusal):
    revision, _ = held(make_store)
    token, target = interrupt_final_publication(make_store, revision, monkeypatch)
    path = make_store / ".aegis/state/team-queue.json"
    before, original = path.read_bytes(), target.read_bytes()
    if refusal == "invalid-result":
        # Reject the resulting queue before the before_publish cleanup hook.
        monkeypatch.setattr(queue, "MAX_BYTES", len(before))
    result = queue.claim(make_store, "ONE", expect="0" * 64 if refusal == "stale" else token,
                         lane="absent" if refusal == "blocked" else "alpha", now=103, caller="owner",
                         branch="x" * 180 if refusal == "invalid-result" else None)
    assert result["reason"] == {"stale": "stale_revision", "blocked": "blocked", "invalid-result": "queue_size_limit"}[refusal], result
    assert path.read_bytes() == before and target.read_bytes() == original


@pytest.mark.parametrize("reason", ["unclaim_event_unavailable", "unclaim_recovery_required"])
def test_unclaim_guidance_names_private_receipt_store(reason):
    result = queue.refusal(reason, verb="unclaim")
    assert result["reason"] == reason and result["exit_code"] == 1
    assert ".aegis/state/unclaim-receipts" in result["next_action"]
    assert "events" not in result["next_action"] and "16 MiB" not in result["next_action"]


UNCLAIM_REFUSAL_REGRESSIONS = (
    test_unclaim_lease_preflight_refuses_without_changes,
    test_initial_receipt_refusal_restores_queue_bytes,
    test_intent_publication_failure_returns_recovery_step,
    test_crash_recovery_blocks_other_transitions_and_records_once,
    test_recovery_cause_names_the_blocker_and_retries,
    test_cleanup_failure_is_typed_after_commit_and_can_be_retried,
    test_concurrent_unclaims_have_one_recorded_winner,
)
