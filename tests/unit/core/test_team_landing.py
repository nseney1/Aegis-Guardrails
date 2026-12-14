"""Landing receipts through the public service in independent repositories."""

from concurrent.futures import ThreadPoolExecutor
import json
import multiprocessing
import os
import shutil
from contextlib import contextmanager
from stat import S_ISDIR
from threading import Event
from types import SimpleNamespace

import pytest

from conftest import symlink_or_skip
from aegis_core import storage, storage_confined, team_landing as landing, team_profile, team_queue
from aegis_core.workspace.layout import WorkspaceLayout
from tests.helpers_team_git import git, queue_seed_env


@pytest.fixture
def make_store(tmp_path):
    if not landing.descriptor_supported():
        pytest.skip("requires descriptor-relative no-follow operations")
    if shutil.which("git") is None:
        pytest.skip("requires git")
    root = tmp_path.resolve() / "repo"
    root.mkdir()
    env = queue_seed_env(root)
    git(root, "init", "-q", env=env)
    profile = team_profile.resolve(repo={"policy": {"landing": {"target_branch": "integration"}}})
    target = "refs/heads/" + profile["profile"]["policy"]["landing"]["target_branch"]
    tree = git(root, "mktree", data=b"", env=env).decode().strip()
    before = git(root, "commit-tree", tree, "-m", "before", env=env).decode().strip()
    after = git(root, "commit-tree", tree, "-p", before, "-m", "after", env=env).decode().strip()
    git(root, "update-ref", target, before, env=env)
    with team_queue.locked(root):
        state = WorkspaceLayout(root).state_dir
        (state / "team-queue.json").write_bytes(b'{"version":1,"items":{},"milestones":[]}')
    return root, state, target, before, after, env


def request(store, operation="first", subject=None):
    _, _, target, before, after, _ = store
    return {"operation_id": operation, "subject": target if subject is None else subject,
            "expected_old": before, "expected_new": after}


def observation(store, outcome="done"):
    _, _, _, before, after, _ = store
    effect_ids = {"before_oid": before, "after_oid": after} if outcome == "done" else {}
    return {"outcome": outcome, "effect_ids": effect_ids,
            "resume_argv": ["aegis", "team", "land", "status"]}


def assert_refusal(result, reason, exit_code=1):
    assert result["refused"] is True
    assert (result["reason"], result["exit_code"]) == (reason, exit_code)
    assert result["committed"] == {"kind": "landing", "ids": [], "unchanged": True}


def state_bytes(state):
    return {path.relative_to(state).as_posix(): path.read_bytes()
            for path in state.rglob("*") if path.is_file()}


def effect(store):
    root, state, target, before, after, env = store
    # The target move uses Git's exact old-oid check.
    git(root, "update-ref", target, after, before, env=env)
    with (state / "host-calls").open("ab") as calls:
        calls.write(b"called\n")
    (state / "marker").write_bytes(after.encode())


def test_landing_receipt_protocol(make_store):
    root, state, target, before, after, env = make_store
    initial = state_bytes(state)
    revision = landing.status(root)["revision"]
    assert state_bytes(state) == initial
    assert_refusal(landing.reserve(root, expect="f" * 64, request=request(make_store)), "stale_revision")
    assert state_bytes(state) == initial

    reserved = landing.reserve(root, expect=revision, request=request(make_store))
    assert reserved["status"] == "reserved"
    reservation = reserved["intent"]
    assert landing.status(root)["intent"] == reservation
    before_effect = state_bytes(state)
    assert git(root, "rev-parse", target, env=env).decode().strip() == before
    assert_refusal(landing.reserve(root, expect=revision, request=request(make_store)), "request_conflict")
    assert state_bytes(state) == before_effect

    effect(make_store)
    observed = observation(make_store)
    finalized = landing.finalize(root, reservation=reservation, observation=observed)
    assert finalized["exit_code"] == 0
    assert finalized["receipt"]["before_revision"] == revision
    assert finalized["receipt"]["after_revision"] == landing.status(root)["revision"]
    after_effect = state_bytes(state)
    replay = landing.reserve(root, expect=revision, request=request(make_store))
    assert replay["exit_code"] == 0 and replay["status"] == "replayed"
    assert replay["receipt"] == finalized["receipt"]
    assert landing.finalize(root, reservation=reservation, observation=observed)["receipt"] == replay["receipt"]
    assert state_bytes(state) == after_effect
    assert after_effect["team-queue.json"] == initial["team-queue.json"]
    assert after_effect["host-calls"] == b"called\n"
    assert after_effect["marker"] == after.encode()
    assert git(root, "rev-parse", target, env=env).decode().strip() == after


def _race_writer(store, operation, subject, start, released, reporter):
    root = store[0]
    revision = landing.status(root)["revision"]
    reporter.send(revision)
    assert start.wait(15)
    result = landing.reserve(root, expect=revision, request=request(store, operation, subject))
    reporter.send(result)
    if result["status"] == "reserved":
        assert released.wait(15)
        effect(store)
        reporter.send(landing.finalize(root, reservation=result["intent"], observation=observation(store)))


def _receive(reader):
    assert reader.poll(15), "landing writer did not report its boundary"
    return reader.recv()


@pytest.mark.parametrize("same_subject", [True, False])
def test_processes_share_one_reservation_and_release_lock_before_effect(make_store, same_subject):
    root, state, target, _, after, env = make_store
    initial = state_bytes(state)
    context = multiprocessing.get_context("spawn")
    start, released = context.Event(), context.Event()
    writers, readers = [], []
    try:
        for operation, subject in (("first", target), ("second", target if same_subject else "other")):
            reader, writer = context.Pipe(duplex=False)
            readers.append(reader)
            try:
                process = context.Process(target=_race_writer,
                                          args=(make_store, operation, subject, start, released, writer))
                process.start()
                writers.append(process)
            finally:
                writer.close()
        assert _receive(readers[0]) == _receive(readers[1])
        start.set()
        results = [_receive(reader) for reader in readers]
        winner, = [index for index, result in enumerate(results) if result["status"] == "reserved"]
        assert_refusal(results[1 - winner], "request_conflict" if same_subject else "stale_revision")
        with team_queue.locked(root, timeout=1):
            assert landing.status(root)["intent"] == results[winner]["intent"]
            assert not (state / "host-calls").exists()
        released.set()
        assert _receive(readers[winner])["status"] == "done"
        for process in writers:
            process.join(15)
            assert process.exitcode == 0
    finally:
        for process in writers:
            if process.is_alive():
                process.kill()
                process.join(5)
            process.close()
        for reader in readers:
            reader.close()
    assert (state / "host-calls").read_bytes() == b"called\n"
    assert (state / "marker").read_bytes() == after.encode()
    assert (state / "team-queue.json").read_bytes() == initial["team-queue.json"]
    assert git(root, "rev-parse", target, env=env).decode().strip() == after
    assert len(landing.status(root)["receipts"]) == 1


def _interrupt_at_boundary(store, stage):
    root = store[0]
    revision = landing.status(root)["revision"]
    reserved = landing.reserve(root, expect=revision, request=request(store))
    assert reserved["status"] == "reserved"
    if stage in ("effect", "finalize", "unknown"):
        effect(store)
    if stage == "finalize":
        finalized = landing.finalize(root, reservation=reserved["intent"], observation=observation(store))
        assert finalized["status"] == "done"
    os._exit(71)


@pytest.mark.parametrize("stage", ["reservation", "effect", "finalize", "unknown"])
def test_restart_observes_without_repeating_effect(make_store, stage):
    root, state, target, before, after, env = make_store
    initial = state_bytes(state)
    revision = landing.status(root)["revision"]
    operands = request(make_store)
    context = multiprocessing.get_context("spawn")
    process = context.Process(target=_interrupt_at_boundary, args=(make_store, stage))
    process.start()
    try:
        process.join(15)
        assert process.exitcode == 71
    finally:
        if process.is_alive():
            process.kill()
            process.join(5)
        process.close()

    restarted = landing.status(root)
    if restarted["intent"] is not None:
        actual = git(root, "rev-parse", target, env=env).decode().strip()
        outcome = "unknown" if stage == "unknown" else "done" if actual == after else "not_applied"
        observed = observation(make_store, outcome)
        finalized = landing.finalize(root, reservation=restarted["intent"], observation=observed)
        assert finalized["status"] == outcome
        assert finalized["committed"]["unchanged"] is False
    frozen = state_bytes(state)
    replay = landing.reserve(root, expect=revision, request=operands)
    if stage == "unknown":
        assert_refusal(replay, "effect_unconfirmed")
        assert_refusal(landing.reserve(root, expect=landing.status(root)["revision"],
                                      request=request(make_store, "new")), "effect_unconfirmed")
    else:
        assert replay["receipt"]["outcome"] == ("not_applied" if stage == "reservation" else "done")
    assert state_bytes(state) == frozen
    assert frozen["team-queue.json"] == initial["team-queue.json"]
    if stage == "reservation":
        assert "host-calls" not in frozen and "marker" not in frozen
        assert git(root, "rev-parse", target, env=env).decode().strip() == before
        assert landing.reserve(root, expect=landing.status(root)["revision"],
                               request=request(make_store, "new"))["status"] == "reserved"
    else:
        assert frozen["host-calls"] == b"called\n" and frozen["marker"] == after.encode()


@pytest.mark.parametrize("case", ["syntax", "duplicate", "depth", "count", "bytes"])
def test_unreadable_landing_state_is_unchanged(make_store, case):
    root, state, *_ = make_store
    if case == "bytes":
        contents = b" " * (1048576 + 1)
    else:
        contents = {"syntax": b"{", "duplicate": b'{"version":1,"version":1}',
                    "depth": b"[" * 100, "count": b"[" + b"0," * 257 + b"0]"}[case]
    (state / "landing.json").write_bytes(contents)
    initial = state_bytes(state)
    assert_refusal(landing.status(root), "state_unavailable")
    assert_refusal(landing.reserve(root, expect="0" * 64, request=request(make_store)), "state_unavailable")
    assert state_bytes(state) == initial


def test_refused_observation_keeps_the_reserved_slot_and_hides_input(make_store):
    root, state, *_ = make_store
    operands = request(make_store)
    pending = landing.reserve(root, expect=landing.status(root)["revision"], request=operands)["intent"]
    data = observation(make_store)
    data["resume_argv"].append("internal detail\nsecond line")
    initial = state_bytes(state)
    refused = landing.finalize(root, reservation=pending, observation=data)
    assert refused["refused"] is True
    assert (refused["reason"], refused["exit_code"]) == ("multiline_value", 2)
    assert refused["committed"] == {"kind": "landing", "ids": [pending["reservation_revision"]], "unchanged": False}
    assert "internal detail" not in repr(refused)
    assert state_bytes(state) == initial
    assert landing.finalize(root, reservation=pending, observation=observation(make_store))["status"] == "done"
    finalized = state_bytes(state)
    changed = dict(operands, expected_new="other")
    assert_refusal(landing.reserve(root, expect=landing.status(root)["revision"], request=changed), "request_conflict")
    assert state_bytes(state) == finalized


def test_fresh_workspace_refusals_create_no_state(make_store):
    root, state, *_ = make_store
    (state / "team-queue.json").unlink()
    (state / ".gitignore").unlink()
    (state / "lock").unlink()
    state.rmdir()
    assert landing.status(root)["revision"] == "0" * 64
    invalid = dict(request(make_store), expected_new="first\nsecond")
    assert_refusal(landing.reserve(root, expect="0" * 64, request=invalid), "multiline_value", 2)
    assert_refusal(landing.reserve(root, expect="f" * 64, request=request(make_store)), "stale_revision")
    assert not state.exists()
    assert landing.reserve(root, expect="0" * 64, request=request(make_store))["status"] == "reserved"
    assert (state / "landing.json").is_file()


def test_reservation_refuses_swapped_state_parent(make_store, monkeypatch):
    root, state, *_ = make_store
    initial = state_bytes(state)
    outside = root.parent / "outside"
    outside.mkdir()
    other = outside / "landing.json"
    other.write_bytes(b"outside sentinel")
    moved = state.with_name("moved-state")

    @contextmanager
    def swap_after_lock(workspace):
        with team_queue.locked(workspace):
            state.rename(moved)
            symlink_or_skip(outside, state, target_is_directory=True)
            yield

    monkeypatch.setattr(landing, "team_queue", SimpleNamespace(locked=swap_after_lock,
                                                               valid_workspace_spelling=team_queue.valid_workspace_spelling))
    assert_refusal(landing.reserve(root, expect="0" * 64, request=request(make_store)), "state_unavailable")
    assert other.read_bytes() == b"outside sentinel"
    assert state_bytes(moved) == initial


def test_lock_timeout_leaves_documents_unchanged(make_store, monkeypatch):
    root, state, *_ = make_store
    initial = state_bytes(state)
    held, release = Event(), Event()

    def hold_workspace_lock():
        with team_queue.locked(root):
            held.set()
            assert release.wait(10)

    def immediate_lock(workspace):
        return team_queue.locked(workspace, timeout=0)

    monkeypatch.setattr(landing, "team_queue", SimpleNamespace(locked=immediate_lock,
                                                               valid_workspace_spelling=team_queue.valid_workspace_spelling))
    with ThreadPoolExecutor(max_workers=1) as worker:
        future = worker.submit(hold_workspace_lock)
        try:
            assert held.wait(10)
            assert_refusal(landing.reserve(root, expect="0" * 64, request=request(make_store)), "landing_lock_timeout")
        finally:
            release.set()
        future.result(timeout=10)
    assert state_bytes(state) == initial


def _revision(value):
    return format(value, "064x")


def _seed_group(store, size, *, unresolved=False):
    _, state, *_ = store
    rows = [dict(request(store, f"seed-{index}", f"subject-{index}"),
                 before_revision=_revision(2 * index), after_revision=_revision(2 * index + 2),
                 **observation(store, "unknown" if unresolved and index == 0 else "done"))
            for index in range(size)]
    live = {"version": 1, "revision": _revision(2 * size), "checkpoint": None,
            "base_revision": _revision(0), "receipts": rows, "intent": None}
    (state / "landing.json").write_text(json.dumps(live), encoding="utf-8")
    return live


def test_last_slot_and_append_only_checkpoint_replay(make_store):
    root, state, *_ = make_store
    live = _seed_group(make_store, 255)
    pending = landing.reserve(root, expect=live["revision"], request=request(make_store))["intent"]
    full = state_bytes(state)
    limited = landing.reserve(root, expect=landing.status(root)["revision"],
                              request=request(make_store, "second", "different"))
    assert_refusal(limited, "landing_history_limit")
    assert limited["next_action"].startswith("aegis team land status --checkpoint ")
    assert state_bytes(state) == full
    finalized = landing.finalize(root, reservation=pending, observation=observation(make_store))
    assert finalized["status"] == "done"
    reserved = landing.reserve(root, expect=landing.status(root)["revision"],
                               request=request(make_store, "second", "different"))
    assert reserved["status"] == "reserved"
    checkpoint = landing.status(root)["checkpoint"]
    archive_path = state / "landing-archive" / (checkpoint + ".json")
    archive = archive_path.read_bytes()
    assert len(landing.status(root, checkpoint=checkpoint)["receipts"]) == 256
    if os.name == "posix":
        assert archive_path.stat().st_mode & 0o777 == 0o600
        assert (state / "landing.json").stat().st_mode & 0o777 == 0o600
    old_replay = landing.reserve(root, expect=live["revision"], request=request(make_store))
    assert old_replay["receipt"] == finalized["receipt"]
    assert archive_path.read_bytes() == archive


def test_unresolved_full_group_refuses_without_an_archive(make_store):
    root, state, *_ = make_store
    live = _seed_group(make_store, 256, unresolved=True)
    initial = state_bytes(state)
    limited = landing.reserve(root, expect=live["revision"], request=request(make_store))
    assert_refusal(limited, "landing_history_limit")
    checkpoint = limited["next_action"].rsplit(" ", 1)[-1]
    assert len(landing.status(root, checkpoint=checkpoint)["receipts"]) == 256
    assert state_bytes(state) == initial
    assert not (state / "landing-archive").exists()


def test_retry_reuses_checkpoint_after_live_replace_fails(make_store, monkeypatch):
    root, state, *_ = make_store
    live = _seed_group(make_store, 256)
    initial = state_bytes(state)
    confined_file = landing.confined_file

    def unavailable(*args, **kwargs):
        raise storage.ConfinedFileError("io")

    @contextmanager
    def fail_live_publish(workspace, parts):
        with confined_file(workspace, parts) as handle:
            if parts[-1] == "landing.json":
                yield SimpleNamespace(parent_stat=handle.parent_stat, parent_fd=handle.parent_fd,
                                      read_checked=handle.read_checked, publish_bytes=unavailable)
            else:
                yield handle

    operands = request(make_store)
    monkeypatch.setattr(landing, "confined_file", fail_live_publish)
    result = landing.reserve(root, expect=live["revision"], request=operands)
    monkeypatch.setattr(landing, "confined_file", confined_file)
    assert result["reason"] == "state_unavailable" and result["exit_code"] == 1
    assert result["committed"]["unchanged"] is False
    checkpoint, = result["committed"]["ids"]
    archive_path = state / "landing-archive" / (checkpoint + ".json")
    inode = archive_path.stat().st_ino
    archived = archive_path.read_bytes()
    assert (state / "landing.json").read_bytes() == initial["landing.json"]

    result = landing.reserve(root, expect=live["revision"], request=operands)
    assert result["status"] == "reserved"
    assert landing.status(root)["checkpoint"] == checkpoint
    assert archive_path.read_bytes() == archived and archive_path.stat().st_ino == inode
    assert (state / "team-queue.json").read_bytes() == initial["team-queue.json"]
    assert not (state / "host-calls").exists()


def test_unsupported_platform_never_opens_documents(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    state = WorkspaceLayout(root).state_dir
    state.mkdir(parents=True)
    (state / "landing.json").write_bytes(b"unreadable")
    initial = state_bytes(state)
    monkeypatch.setattr(landing, "descriptor_supported", lambda: False)
    request_value = {"operation_id": "first", "subject": "subject", "expected_old": "a", "expected_new": "b"}
    for result in (landing.status(root), landing.reserve(root, expect="0" * 64, request=request_value),
                   landing.finalize(root, reservation={}, observation={})):
        assert_refusal(result, "unsupported_platform")
    assert state_bytes(state) == initial


@pytest.mark.parametrize("field", ["operation_id", "subject", "expected_old", "expected_new"])
def test_reserve_refuses_credentials_in_every_operand(make_store, field):
    root, state, *_ = make_store
    before = state_bytes(state)
    shaped = "gh" + "p_" + "a" * 36
    operands = dict(request(make_store), **{field: shaped})
    result = landing.reserve(root, expect=landing.status(root)["revision"], request=operands)
    assert_refusal(result, "credential_like_text", 2)
    assert shaped not in repr(result)
    assert state_bytes(state) == before
    assert not (state / "landing-archive").exists()


@pytest.mark.parametrize("field", ["before_oid", "after_oid", "journal_request_id", "marker_attempt_id", "resume_argv"])
def test_finalize_refuses_credentials_in_observation(make_store, field):
    root, state, *_ = make_store
    pending = landing.reserve(root, expect=landing.status(root)["revision"], request=request(make_store))["intent"]
    before = state_bytes(state)
    observed = observation(make_store)
    if field == "resume_argv":
        observed["resume_argv"] = ["aegis", "Bear" + "er", "a" * 20]
        shaped = " ".join(observed["resume_argv"])
    else:
        shaped = "gh" + "p_" + "a" * 36
        observed["effect_ids"][field] = shaped
    result = landing.finalize(root, reservation=pending, observation=observed)
    assert result["refused"] is True
    assert (result["reason"], result["exit_code"]) == ("credential_like_text", 2)
    assert shaped not in repr(result)
    assert state_bytes(state) == before
    assert not (state / "landing-archive").exists()
    assert landing.finalize(root, reservation=pending, observation=observation(make_store))["status"] == "done"


@pytest.mark.parametrize("field", ["missing", "outcome", "effect_ids", "resume_argv"])
def test_settled_finalize_requires_the_same_valid_observation(make_store, field):
    root, state, *_ = make_store
    pending = landing.reserve(root, expect=landing.status(root)["revision"], request=request(make_store))["intent"]
    recorded = observation(make_store)
    settled = landing.finalize(root, reservation=pending, observation=recorded)
    before = state_bytes(state)
    if field == "missing":
        result = landing.finalize(root, reservation=pending, observation=None)
        assert_refusal(result, "invalid_arguments", 2)
    else:
        changes = {"outcome": "not_applied", "effect_ids": {"marker_attempt_id": "other"},
                   "resume_argv": ["aegis", "team", "land", "recover"]}
        result = landing.finalize(root, reservation=pending, observation=dict(recorded, **{field: changes[field]}))
        assert_refusal(result, "request_conflict")
    replay = landing.finalize(root, reservation=pending, observation=recorded)
    assert (replay["status"], replay["exit_code"], replay["receipt"]) == ("replayed", 0, settled["receipt"])
    assert state_bytes(state) == before


@pytest.mark.parametrize("operation", ["reserve", "finalize"])
def test_flush_refusal_counts_only_revisions_visible_at_destination(make_store, monkeypatch, operation):
    root, state, *_ = make_store
    expect = landing.status(root)["revision"]
    operands, observed = request(make_store), observation(make_store)
    reservation = None
    prior = []
    if operation == "finalize":
        reservation = landing.reserve(root, expect=expect, request=operands)["intent"]
        prior.append(reservation["reservation_revision"])
    before = state_bytes(state)
    published_revision = _revision(1 if operation == "reserve" else 2)
    archive = state / "landing-archive"

    def apply():
        if operation == "reserve":
            return landing.reserve(root, expect=expect, request=operands)
        return landing.finalize(root, reservation=reservation, observation=observed)

    def refuse_flush(fd):
        if S_ISDIR(os.fstat(fd).st_mode) == fail_directory:
            raise OSError("injected flush failure")
        os.fsync(fd)

    fail_directory = False
    monkeypatch.setattr(storage_confined, "os", SimpleNamespace(**{**vars(os), "fsync": refuse_flush}))
    failed = apply()
    assert failed["refused"] is True
    assert (failed["reason"], failed["exit_code"]) == ("state_unavailable", 1)
    assert failed["committed"] == {"kind": "landing", "ids": prior, "unchanged": not prior}
    assert state_bytes(state) == before
    assert not archive.exists()

    fail_directory = True
    uncertain = apply()
    assert uncertain["refused"] is True
    assert (uncertain["reason"], uncertain["exit_code"]) == ("state_unavailable", 1)
    assert uncertain["committed"] == {"kind": "landing", "ids": [*prior, published_revision], "unchanged": False}
    assert landing.status(root)["revision"] == published_revision
    assert (state / "team-queue.json").read_bytes() == before["team-queue.json"]
    assert not archive.exists()

    monkeypatch.setattr(storage_confined, "os", os)
    after = state_bytes(state)
    if operation == "reserve":
        assert_refusal(apply(), "request_conflict")
    else:
        assert apply()["status"] == "replayed"
    assert state_bytes(state) == after


@pytest.mark.parametrize("operation", ["reserve", "finalize", "fresh_finalize"])
def test_missing_lock_is_provisioned_only_for_live_landing_state(make_store, operation):
    root, state, *_ = make_store
    expect = landing.status(root)["revision"]
    operands, observed = request(make_store), observation(make_store)
    if operation == "reserve":
        expect = _seed_group(make_store, 1)["revision"]
    elif operation == "finalize":
        reservation = landing.reserve(root, expect=expect, request=operands)["intent"]
    else:
        reservation = dict(operands, before_revision=expect, reservation_revision=_revision(1))
        (state / "team-queue.json").unlink()
        (state / ".gitignore").unlink()
    lock = state / "lock"
    lock.unlink()
    if operation == "fresh_finalize":
        state.rmdir()
        assert_refusal(landing.finalize(root, reservation=reservation, observation=observed), "request_conflict")
        assert not state.exists()
    else:
        queue_before = (state / "team-queue.json").read_bytes()
        if operation == "reserve":
            assert landing.reserve(root, expect=expect, request=operands)["status"] == "reserved"
        else:
            assert landing.finalize(root, reservation=reservation, observation=observed)["status"] == "done"
        assert lock.is_file()
        assert (state / "team-queue.json").read_bytes() == queue_before
