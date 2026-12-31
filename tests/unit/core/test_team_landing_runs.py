"""Run recovery through the public landing service and a test-owned Git repo."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from itertools import product
import json
import shutil
from threading import Event
from types import SimpleNamespace

import pytest

from conftest import symlink_or_skip
from aegis_core import merge_queue, merge_queue_model, team_landing, team_profile, team_queue
from aegis_core import team_landing_runs as runs
from aegis_core.workspace.layout import WorkspaceLayout
from tests.helpers_team_git import git, make_store as git_store, queue_seed_env


@pytest.fixture
def make_store(tmp_path):
    if not team_landing.descriptor_supported():
        pytest.skip("requires descriptor-relative no-follow operations")
    if shutil.which("git") is None:
        pytest.skip("requires git")
    def make(name):
        root = tmp_path.resolve() / name
        root.mkdir()
        return _seed(root)

    return make


def _seed(root):
    env = queue_seed_env(root)
    git(root, "init", "-q", env=env)
    jobs = {
        "compile": {"marker_dir": "work/compile", "slot": "workbench", "encoding": "json_line"},
        "report": {"marker_dir": "work/report", "slot": "printer", "encoding": "json_line"},
    }
    resolved = team_profile.resolve(repo={"policy": {"landing": {
        "target_branch": "staging", "jobs": jobs, "reliable_slot": "reserve",
        "speculative_wait_s": 5, "required_legs": ["unit"],
    }}})["profile"]["policy"]["landing"]
    target = "refs/heads/" + resolved["target_branch"]
    tree = git(root, "mktree", data=b"", env=env).decode().strip()
    tip = git(root, "commit-tree", tree, "-m", "base", env=env).decode().strip()
    head = git(root, "commit-tree", tree, "-p", tip, "-m", "candidate", env=env).decode().strip()
    git(root, "update-ref", target, tip, env=env)
    with team_queue.locked(root):
        state = WorkspaceLayout(root).state_dir

    def read_target(ref):
        return git(root, "rev-parse", ref, env=env).decode().strip()

    return root, state, resolved, tree, head, tip, read_target


def test_recovery_preserves_exact_attempt_evidence(make_store):
    fixture = make_store("recovery")
    root, state, policy, tree, head, tip, read_target = fixture
    for kind, job in policy["jobs"].items():
        run = runs.RunAttempt(attempt_id=kind + "-queued", kind=kind, job_id=kind + "-job",
                              owner="worker-one", tree=tree, head=head, target_oid=tip, state="queued",
                              run_class="landing", position=4, slot=job["slot"])
        records = {(run.job_id, run.attempt_id): run}

        def recover(observe, revision):
            return runs.recover(root, landing=policy, job_id=run.job_id, attempt_id=run.attempt_id,
                                expect=revision, read_attempt=lambda *key: records.get(key),
                                observe_slot=observe, read_target=read_target)

        def observe(status, previous=None, owner=None):
            return lambda row, _: runs.SlotObservation(status, row.slot, row.attempt_id, previous, owner)

        revision = team_landing.status(root)["revision"]
        queued = recover(observe("never_assigned"), revision)
        assert (queued["status"], queued["release"], queued["exit_code"]) == ("withdrawn", "never_assigned", 0)
        assert not (state / job["marker_dir"] / run.attempt_id).exists()

        run = replace(run, attempt_id=kind + "-running", state="running", requeue=True)
        records[run.job_id, run.attempt_id] = run
        path = state / job["marker_dir"] / run.attempt_id
        revision = team_landing.status(root)["revision"]
        sampled = []

        def timeout(row, wait_s):
            sampled.append((wait_s, team_landing.status(root)["intent"], json.loads(path.read_bytes())))
            raise TimeoutError()

        unknown = recover(timeout, revision)
        assert (unknown["reason"], unknown["exit_code"]) == ("release_unknown", 1)
        assert unknown["resume_argv"][-1] == revision
        [(wait_s, intent, marker)] = sampled
        assert wait_s == policy["speculative_wait_s"]
        assert intent["before_revision"] == revision
        assert marker == {
            "attempt_id": run.attempt_id, "kind": kind, "job_id": run.job_id,
            "owner": run.owner, "tree": tree, "state": "withdraw_requested",
        }
        marker_identity = path.stat()
        assert marker_identity.st_mode & 0o777 == 0o600
        run = replace(run, state="stopped")
        records[run.job_id, run.attempt_id] = run
        for observation, reason in [
            (observe("held", run.attempt_id, run.attempt_id), "slot_held"),
            (observe("held", run.attempt_id, "another-attempt"), "slot_reassigned"),
            (observe("released", "another-attempt"), "release_unknown"),
            (observe("released", run.attempt_id, "another-attempt"), "slot_reassigned"),
        ]:
            result = recover(observation, revision)
            assert (result["reason"], result["exit_code"]) == (reason, 1)
            assert path.stat().st_ino == marker_identity.st_ino
        secret = "test-value-that-must-not-be-visible"
        redacted = recover(observe("held", run.attempt_id, "x" * 58 + " to" + "ken=" + secret), revision)
        assert redacted["reason"] == "slot_reassigned"
        assert redacted["slot_owner"] == "x" * 58 + " token=REDACTED"
        released = observe("released", run.attempt_id)
        requeued = recover(released, revision)
        assert (requeued["status"], requeued["release"], requeued["exit_code"]) == ("requeued", "released", 0)
        assert requeued["replacement"].position == run.position
        assert requeued["replacement"].state == "queued"
        assert path.stat().st_ino == marker_identity.st_ino

        def unexpected(*args):
            pytest.fail("terminal replay read capacity again")

        repeated = recover(unexpected, revision)
        assert repeated["receipt"] == requeued["receipt"]
        assert repeated["replacement"] == requeued["replacement"]
        replacement = replace(requeued["replacement"], state="merged")
        records[replacement.job_id, replacement.attempt_id] = replacement
        merged = recover(unexpected, revision)
        assert merged["status"] == "merged" and merged["receipt"] == requeued["receipt"]

        first_path = path
        run = replace(run, attempt_id=kind + "-next", requeue=False)
        records[run.job_id, run.attempt_id] = run
        revision = team_landing.status(root)["revision"]
        second_path = state / job["marker_dir"] / run.attempt_id
        row = dict(marker, attempt_id=run.attempt_id)
        second_path.write_bytes((json.dumps(row, separators=(",", ":"), sort_keys=True) + "\n").encode("ascii"))
        second_path.chmod(0o600)
        second_inode = second_path.stat().st_ino
        assert recover(observe("released", run.attempt_id), revision)["status"] == "withdrawn"
        assert second_path.stat().st_ino == second_inode
        assert first_path.stat().st_ino == marker_identity.st_ino

        for run_class in ("landing", "post_review", "lane"):
            original = replace(run, run_class=run_class)
            first = runs.observe_run(policy, original, loss_id="worker-preempted")["run"]
            assert first.position == original.position
            assert len(first.losses) == 1
            assert first.slot == (job["slot"] if run_class == "lane" else policy["reliable_slot"])
            assert runs.observe_run(policy, first, loss_id="worker-preempted")["run"] == first
            second = runs.observe_run(policy, replace(first, state="running"), loss_id="worker-stopped")["run"]
            assert (second.position, second.slot, len(second.losses)) == (first.position, first.slot, 2)
            assert runs.run_order(first) < runs.run_order(replace(first, position=first.position + 1))

    _concurrent_recovery(make_store("concurrency"))
    _pre_effect_refusals(make_store("refusals"))
    _target_moves_before_authorization(make_store("target-move"))
    _parent_change_cannot_redirect_marker_or_allow_requeue(make_store("rename"))
    _issued_withdraw_requires_all_evidence_and_exact_nonapplication(make_store("issued"))


def _setup(fixture, attempt):
    root, state, policy, tree, head, tip, read_target = fixture
    kind, job = next(iter(policy["jobs"].items()))
    run = runs.RunAttempt(attempt, kind, kind + "-job", "worker-one", tree, head, tip,
                          "running", "post_review", 7, job["slot"], requeue=True)
    records = {(run.job_id, run.attempt_id): run}
    operands = {"landing": policy, "job_id": run.job_id, "attempt_id": run.attempt_id,
                "expect": team_landing.status(root)["revision"], "read_attempt": lambda *key: records.get(key),
                "read_target": read_target}
    marker = state / job["marker_dir"] / run.attempt_id
    return run, marker, operands


def _concurrent_recovery(fixture):
    root = fixture[0]
    run, marker, operands = _setup(fixture, "concurrent-attempt")
    entered, resume = Event(), Event()

    def original(row, _):
        entered.set()
        assert resume.wait(5)
        return runs.SlotObservation("released", row.slot, row.attempt_id, row.attempt_id)

    def exact(row, _):
        return runs.SlotObservation("released", row.slot, row.attempt_id, row.attempt_id)

    with ThreadPoolExecutor(max_workers=1) as executor:
        active = executor.submit(runs.recover, root, observe_slot=original, **operands)
        try:
            assert entered.wait(5)
            marker_id = marker.stat().st_ino
            result = runs.recover(root, observe_slot=exact, **operands)
            assert result["status"] == "requeued"
        finally:
            resume.set()
        repeated = active.result(timeout=5)
    assert repeated["receipt"] == result["receipt"]
    assert repeated["replacement"] == result["replacement"]
    assert repeated["replayed"] is True
    assert len([row for row in team_landing.status(root)["receipts"]
                if row["effect_ids"].get("marker_attempt_id") == run.attempt_id]) == 1
    assert marker.stat().st_ino == marker_id


def _state_bytes(state):
    return {path.relative_to(state): path.read_bytes() for path in state.rglob("*") if path.is_file()}


def _pre_effect_refusals(fixture):
    root, state, policy, *_ = fixture
    run, marker, operands = _setup(fixture, "refused-attempt")
    marker.parent.mkdir(parents=True)
    marker.write_bytes(b"x" * 1025)
    before = _state_bytes(state)

    def unexpected(*args):
        pytest.fail("refused recovery tried to observe a slot")

    invalid_policy = dict(policy, jobs={run.kind: dict(policy["jobs"][run.kind], marker_dir="../other")})
    for changes, reason, code in [
        ({"attempt_id": "line\nbreak"}, "multiline_value", 2),
        ({"attempt_id": "x" * 4097}, "invalid_arguments", 2),
        ({"read_target": lambda _: run.head}, "stale_target", 1),
        ({"landing": invalid_policy}, "state_unavailable", 1),
        ({}, "state_unavailable", 1),
    ]:
        result = runs.recover(root, observe_slot=unexpected, **dict(operands, **changes))
        assert (result["reason"], result["exit_code"]) == (reason, code)
        assert result["committed"]["unchanged"]
        assert _state_bytes(state) == before


def _target_moves_before_authorization(fixture):
    root, _, policy, _, head, tip, _ = fixture
    run, marker, operands = _setup(fixture, "stale-target-attempt")
    target = "refs/heads/" + policy["target_branch"]
    env = queue_seed_env(root)

    def released(row, _):
        return runs.SlotObservation("released", row.slot, row.attempt_id, row.attempt_id)

    def moved(row, wait):
        git(root, "update-ref", target, head, tip, env=env)
        return released(row, wait)

    blocked = runs.recover(root, observe_slot=moved, **operands)
    assert (blocked["reason"], blocked["exit_code"]) == ("stale_target", 1)
    assert team_landing.status(root)["receipts"] == []
    marker_id = marker.stat().st_ino
    git(root, "update-ref", target, tip, head, env=env)
    settled = runs.recover(root, observe_slot=released, **operands)
    assert settled["status"] == "requeued" and settled["replacement"].position == run.position
    assert marker.stat().st_ino == marker_id


def test_unsupported_platform_refuses_before_reading_or_writing(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    state = WorkspaceLayout(root).state_dir
    state.mkdir(parents=True)
    for filename in ("landing.json", "team-queue.json", "journal.jsonl", "old-marker"):
        (state / filename).write_bytes(b"preserved")

    def unexpected(*args):
        pytest.fail("unsupported storage called an evidence port")

    monkeypatch.setattr(runs, "descriptor_supported", lambda: False)
    before = _state_bytes(state)
    result = runs.recover(root, landing={}, job_id="job", attempt_id="attempt", expect="0" * 64,
                          read_attempt=unexpected, observe_slot=unexpected, read_target=unexpected)
    assert (result["reason"], result["exit_code"]) == ("unsupported_platform", 1)
    assert result["committed"]["unchanged"]
    assert _state_bytes(state) == before


def _parent_change_cannot_redirect_marker_or_allow_requeue(fixture):
    root, state, *_ = fixture
    _, marker, operands = _setup(fixture, "rename-attempt")
    original, old = marker.parent.parent, state / "previous-markers"
    alternate = root / "alternate"
    (alternate / marker.parent.name).mkdir(parents=True)

    def moved(row, _):
        original.rename(old)
        symlink_or_skip(alternate, original, target_is_directory=True)
        return runs.SlotObservation("released", row.slot, row.attempt_id, row.attempt_id)

    result = runs.recover(root, observe_slot=moved, **operands)
    assert (result["reason"], result["exit_code"]) == ("state_unavailable", 1)
    assert result["resume_argv"][-1] == operands["expect"]
    assert list(alternate.rglob(marker.name)) == []
    assert (old / marker.parent.name / marker.name).is_file()
    assert team_landing.status(root)["intent"] is not None


def _issued_withdraw_requires_all_evidence_and_exact_nonapplication(fixture):
    root, state, policy, *_ = fixture
    run, marker, operands = _setup(fixture, "issued-attempt")
    branch = policy["target_branch"]
    required = tuple(policy["required_legs"])
    published = merge_queue.Landing("ready", "candidate", run.target_oid, run.head, run.tree, issuance=1)
    reviews = tuple(merge_queue.Review(name, run.head, run.tree, "ACCEPT", True)
                    for name in ("reviewer-one", "reviewer-two"))
    entry = merge_queue.QueueEntry(published.lane, "writer", run.head, reviews)
    record = merge_queue.IssuedRecord(entry, published, ref=merge_queue_model.pin_ref(branch, published),
                                     expected=published.commit)
    checkpoints = [merge_queue.QueueState(branch, required, required[:1],
                                          entries=(entry,), issued=record, serial=1)]

    def save(target, generation, candidate, completion):
        assert (target, generation, completion) == (branch, checkpoints[-1].generation, None)
        checkpoints.append(candidate)
        return True

    def read_empty(*args):
        return None

    queue = merge_queue.MergeQueue(branch, landing=policy, storage=merge_queue.QueueStorage(
        lambda _: checkpoints[-1], save, read_empty, read_empty, lambda *_: True, read_empty))

    def observe(row, _):
        return runs.SlotObservation("released", row.slot, row.attempt_id, row.attempt_id)

    def unknown(landing):
        assert landing == published
        return "unknown"

    with git_store(root) as store:
        issued = dict(operands, queue=queue, issued_landing=published, store=store, read_outcome=unknown)
        before = _state_bytes(state)
        for operand in ("store", "read_target", "read_outcome"):
            result = runs.recover(root, observe_slot=observe, **dict(issued, **{operand: None}))
            assert (result["reason"], result["exit_code"]) == ("issued_unresolved", 1)
            assert _state_bytes(state) == before

        result = runs.recover(root, observe_slot=observe, **issued)
        assert (result["reason"], result["exit_code"]) == ("landing_unconfirmed", 1)
        assert queue.issued == published and marker.exists()
        assert len(checkpoints) == 1

        def settled(landing):
            assert landing == published
            return "not_applied"

        result = runs.recover(root, observe_slot=observe, **dict(issued, read_outcome=settled))
        assert (result["status"], result["release"], result["exit_code"]) == ("requeued", "released", 0)
        assert queue.issued is None and marker.exists()


def _landing_port(*, reserve=team_landing.reserve, finalize=team_landing.finalize):
    return SimpleNamespace(descriptor_supported=team_landing.descriptor_supported,
                           status=team_landing.status, reserve=reserve, finalize=finalize)


def _reserve_then_stop(root, **kwargs):
    assert team_landing.reserve(root, **kwargs)["status"] == "reserved"
    raise OSError("injected interruption after reservation")


def _exact_release(row, wait_s):
    return runs.SlotObservation("released", row.slot, row.attempt_id, row.attempt_id)


def _never_assigned(row, wait_s):
    return runs.SlotObservation("never_assigned", row.slot, row.attempt_id)


def _unknown_release(row, wait_s):
    return runs.SlotObservation("unknown", row.slot, row.attempt_id)


def _issued_queue(fixture, run, *, save_checkpoint=None):
    policy = fixture[2]
    branch = policy["target_branch"]
    required = tuple(policy["required_legs"])
    landing = merge_queue.Landing("ready", "candidate", run.target_oid, run.head, run.tree, issuance=1)
    reviews = tuple(merge_queue.Review(reviewer, run.head, run.tree, "ACCEPT", True)
                    for reviewer in ("reviewer-west", "reviewer-east"))
    entry = merge_queue.QueueEntry(landing.lane, "writer", run.head, reviews)
    record = merge_queue.IssuedRecord(entry, landing, ref=merge_queue_model.pin_ref(branch, landing),
                                     expected=landing.commit)
    states = [merge_queue.QueueState(branch, required, required[:1],
                                    entries=(entry,), issued=record, serial=1)]

    def save(target, generation, candidate, completion):
        assert (target, generation, completion) == (branch, states[-1].generation, None)
        if save_checkpoint is not None:
            return save_checkpoint(states, candidate)
        states.append(candidate)
        return True

    def absent(*args):
        return None

    storage = merge_queue.QueueStorage(lambda _: states[-1], save, absent, absent, lambda *_: True, absent)

    def reopen():
        return merge_queue.MergeQueue(branch, landing=policy, storage=storage)

    return landing, states, reopen


@pytest.mark.parametrize("case", ("plain", "issued", "open-successor"))
def test_never_assigned_cannot_authorize_requeue(make_store, monkeypatch, case):
    fixture = make_store(case)
    root, state, *_ = fixture
    running, marker, operands = _setup(fixture, "unassigned")
    run = replace(running, state="queued")
    operands["read_attempt"] = lambda *_: run
    if case == "plain":
        result = runs.recover(root, observe_slot=_never_assigned, **operands)
    else:
        landing, states, reopen = _issued_queue(fixture, run)
        queue = reopen()
        observations = []

        def not_applied(observed):
            observations.append(observed)
            return "not_applied"

        with git_store(root) as store:
            issued = dict(operands, queue=queue, issued_landing=landing, store=store, read_outcome=not_applied)
            if case == "open-successor":
                monkeypatch.setattr(runs, "team_landing", _landing_port(reserve=_reserve_then_stop))
                runs.recover(root, observe_slot=_exact_release, **issued)
                monkeypatch.setattr(runs, "team_landing", team_landing)
                pending = team_landing.status(root)["intent"]
                assert pending["expected_new"] != "withdrawn"
                before = _state_bytes(state)
                result = runs.recover(root, observe_slot=_never_assigned, **issued)
                assert (result["status"], result["exit_code"]) == ("hold", 1)
                assert result["resume_argv"][-1] == operands["expect"]
                assert _state_bytes(state) == before
            else:
                result = runs.recover(root, observe_slot=_never_assigned, **issued)
        assert queue.issued == landing and len(states) == 1
        assert observations == []
        if case == "open-successor":
            return
    assert (result["status"], result["release"], result["exit_code"]) == ("withdrawn", "never_assigned", 0)
    assert result["replacement"] is None
    assert result["receipt"]["expected_new"] == "withdrawn"
    assert not marker.exists()


@pytest.mark.parametrize("phase", ("before-publication", "after-removal", "retained"))
def test_reserved_recovery_observes_a_missing_marker(make_store, monkeypatch, phase):
    fixture = make_store(phase)
    root = fixture[0]
    _, marker, operands = _setup(fixture, "stopped")
    if phase == "before-publication":
        monkeypatch.setattr(runs, "team_landing", _landing_port(reserve=_reserve_then_stop))
        runs.recover(root, observe_slot=_unknown_release, **operands)
        monkeypatch.setattr(runs, "team_landing", team_landing)
        assert not marker.parent.exists()
    else:
        assert runs.recover(root, observe_slot=_unknown_release, **operands)["reason"] == "release_unknown"
        if phase == "after-removal":
            marker.unlink()
    prior = marker.stat().st_ino if phase == "retained" else None
    sampled = []

    def unknown(run, wait):
        sampled.append(run.attempt_id)
        return _unknown_release(run, wait)

    held = runs.recover(root, observe_slot=unknown, **operands)
    assert (held["status"], held["reason"], held["exit_code"]) == ("hold", "release_unknown", 1)
    assert held["resume_argv"][-1] == operands["expect"]
    assert sampled == [operands["attempt_id"]]
    result = runs.recover(root, observe_slot=_exact_release, **operands)
    assert (result["status"], result["release"]) == ("requeued", "released")
    assert (marker.stat().st_ino if marker.exists() else None) == prior


@pytest.mark.parametrize("authorized", (True, False), ids=("withdrawn", "absent"))
def test_issued_withdrawal_recovers_after_finalize_failure(make_store, monkeypatch, authorized):
    fixture = make_store("issued-restart")
    root, state, *_ = fixture
    run, marker, operands = _setup(fixture, "issued-restart")
    landing, states, reopen = _issued_queue(fixture, run)

    def not_applied(observed):
        assert observed == landing
        return "not_applied"

    def interrupted(root, *, reservation, observation):
        raise OSError("injected interruption before finalization")

    with git_store(root) as store:
        issued = dict(operands, queue=reopen(), issued_landing=landing, store=store, read_outcome=not_applied)
        if authorized:
            monkeypatch.setattr(runs, "team_landing", _landing_port(finalize=interrupted))
            blocked = runs.recover(root, observe_slot=_exact_release, **issued)
            monkeypatch.setattr(runs, "team_landing", team_landing)
            assert blocked["reason"] == "state_unavailable"
            assert issued["queue"].issued is None and len(states) > 1
        else:
            assert runs.recover(root, observe_slot=_unknown_release, **issued)["reason"] == "release_unknown"
            states.append(replace(states[-1], issued=None, entries=()))
        pending = team_landing.status(root)["intent"]
        assert pending is not None
        proof = state / "landing-withdrawals" / pending["reservation_revision"]
        if authorized:
            assert proof.stat().st_mode & 0o777 == 0o600
            assert json.loads(proof.read_bytes()) == dict(pending, disposition="not_applied", release="released")
        else:
            assert not proof.exists()
        before = len(states)

        def unexpected(*args):
            pytest.fail("restart tried to fetch publication evidence again")

        resumed = runs.recover(root, observe_slot=_exact_release,
                               **dict(issued, queue=reopen(), read_outcome=unexpected))
        assert len(states) == before and marker.exists()
        if authorized:
            assert (resumed["status"], resumed["release"], resumed["exit_code"]) == ("requeued", "released", 0)
            assert team_landing.status(root)["intent"] is None
        else:
            assert (resumed["status"], resumed["reason"]) == ("hold", "landing_unconfirmed")
            assert team_landing.status(root)["intent"] is not None


def test_reserved_owner_state_paths_refuse_before_reservation(make_store):
    fixture = make_store("owner-state")
    root, state, policy, *_ = fixture
    run, _, operands = _setup(fixture, "owner-state")
    before = _state_bytes(state)
    entries = sorted(state.rglob("*"))
    for path in ("team-queue.json", "team-queue.json/jobs", "landing.json/jobs",
                 "landing-archive/jobs", "ledger.jsonl", "derived.json/jobs", "messages/jobs",
                 "events.lock", "events.jsonl/jobs", "LANDING-WITHDRAWALS/jobs"):
        jobs = {run.kind: dict(policy["jobs"][run.kind], marker_dir=path)}
        refused = runs.recover(root, observe_slot=_exact_release, **dict(operands, landing=dict(policy, jobs=jobs)))
        assert (refused["status"], refused["reason"], refused["exit_code"]) == ("refused", "state_unavailable", 1)
        assert refused["committed"]["unchanged"]
        assert sorted(state.rglob("*")) == entries and _state_bytes(state) == before
        assert team_landing.status(root)["intent"] is None


def _not_applied(landing):
    return "not_applied"


def _unexpected_publication_read(*args):
    pytest.fail("recorded recovery tried to read the publication result")


def _interrupted_finalize(root, *, reservation, observation):
    raise OSError("injected interruption before landing finalization")


def _queue_checkpoint_fault(phase):
    def save(states, candidate):
        if phase == "reserve" and states[-1].issued is not None and candidate.cleanup is not None:
            return False
        cleanup = states[-1].cleanup
        if cleanup is not None and candidate.cleanup is None:
            if phase == "cleanup":
                return False
            if phase == "withdraw":
                states.append(candidate)
                raise OSError("lost acknowledgement of the cleanup checkpoint")
        states.append(candidate)
        return True
    return save


def _withdraw_and_interrupt(fixture, run, operands, monkeypatch, phase):
    root, state, policy, *_ = fixture
    target = "refs/heads/" + policy["target_branch"]
    env = queue_seed_env(root)
    checkpoint = _queue_checkpoint_fault(phase)
    armed = True

    def save(states, candidate):
        if armed:
            return checkpoint(states, candidate)
        states.append(candidate)
        return True

    landing, states, reopen = _issued_queue(fixture, run, save_checkpoint=save)
    pin = merge_queue_model.pin_ref(policy["target_branch"], landing)
    git(root, "update-ref", pin, landing.commit, env=env)
    queue = reopen()
    if phase == "finalize":
        monkeypatch.setattr(runs, "team_landing", _landing_port(finalize=_interrupted_finalize))
    with git_store(root) as store:
        request = dict(operands, queue=queue, issued_landing=landing, store=store, read_outcome=_not_applied)
        interrupted = runs.recover(root, observe_slot=_exact_release, **request)
    armed = False
    if phase == "finalize":
        monkeypatch.setattr(runs, "team_landing", team_landing)
    assert (interrupted["status"], interrupted["reason"]) == ("hold", "state_unavailable")
    pending = team_landing.status(root)["intent"]
    assert (state / "landing-withdrawals" / pending["reservation_revision"]).is_file()
    visible_pin = git(root, "for-each-ref", "--format=%(refname)", pin, env=env)
    assert visible_pin == ((pin + "\n").encode() if phase == "reserve" else b"")
    assert reopen().issued == (landing if phase in ("reserve", "cleanup") else None)
    return landing, states, reopen, target, env


def _resume_recorded_withdrawal(fixture, operands, landing, reopen):
    root = fixture[0]
    queue = reopen()
    with git_store(root) as store:
        resumed = runs.recover(root, observe_slot=_exact_release, **dict(
            operands, queue=queue, issued_landing=landing, store=store, read_outcome=_unexpected_publication_read))
    assert (resumed["exit_code"], resumed["status"], resumed.get("release")) == (0, "requeued", "released")
    assert resumed["replacement"].position == 7
    assert queue.issued is None
    assert team_landing.status(root)["intent"] is None


def test_recorded_withdrawal_finishes_after_target_moves(make_store, monkeypatch):
    fixture = make_store("changed-target")
    root = fixture[0]
    run, _, operands = _setup(fixture, "changed-target")
    landing, states, reopen, target, env = _withdraw_and_interrupt(fixture, run, operands, monkeypatch, "finalize")
    descendant = git(root, "commit-tree", run.tree, "-p", landing.commit, "-m", "later target", env=env).decode().strip()
    git(root, "update-ref", target, descendant, run.target_oid, env=env)
    before = len(states)
    _resume_recorded_withdrawal(fixture, operands, landing, reopen)
    assert len(states) == before


def _check_recorded_withdrawal_survives_gc(make_store, monkeypatch, phase):
    fixture = make_store(phase)
    root = fixture[0]
    run, _, operands = _setup(fixture, "pruned-candidate")
    landing, states, reopen, _, env = _withdraw_and_interrupt(fixture, run, operands, monkeypatch, phase)
    git(root, "gc", "--prune=now", env=env)
    assert git(root, "cat-file", "--batch-check", data=(landing.commit + "\n").encode(), env=env) == (
        landing.commit + " missing\n").encode()
    before = len(states)
    _resume_recorded_withdrawal(fixture, operands, landing, reopen)
    assert len(states) == before + (phase == "cleanup")


def test_recorded_withdrawal_finishes_after_candidate_gc_at_finalize(make_store, monkeypatch):
    _check_recorded_withdrawal_survives_gc(make_store, monkeypatch, "finalize")


def test_recorded_withdrawal_finishes_after_candidate_gc_at_cleanup(make_store, monkeypatch):
    _check_recorded_withdrawal_survives_gc(make_store, monkeypatch, "cleanup")


def test_recorded_withdrawal_retry_accepts_already(make_store, monkeypatch):
    fixture = make_store("lost-withdrawal-reply")
    run, _, operands = _setup(fixture, "lost-withdrawal-reply")
    landing, states, reopen, _, _ = _withdraw_and_interrupt(fixture, run, operands, monkeypatch, "withdraw")
    before = len(states)
    _resume_recorded_withdrawal(fixture, operands, landing, reopen)
    assert len(states) == before


def test_never_assigned_reservation_holds_on_later_exact_release(make_store, monkeypatch):
    fixture = make_store("changed-slot-history")
    root, state, *_ = fixture
    run, _, operands = _setup(fixture, "changed-slot-history")
    run = replace(run, state="queued")
    operands["read_attempt"] = lambda *_: run
    landing, states, reopen = _issued_queue(fixture, run)
    observed = []

    def changed(row, wait):
        observed.append(row.attempt_id)
        return _exact_release(row, wait)

    with git_store(root) as store:
        queue = reopen()
        request = dict(operands, queue=queue, issued_landing=landing, store=store, read_outcome=_not_applied)
        monkeypatch.setattr(runs, "team_landing", _landing_port(reserve=_reserve_then_stop))
        runs.recover(root, observe_slot=_never_assigned, **request)
        monkeypatch.setattr(runs, "team_landing", team_landing)
        assert team_landing.status(root)["intent"]["expected_new"] == "withdrawn"
        before = _state_bytes(state)
        resumed = runs.recover(root, observe_slot=changed, **request)
    assert (resumed["exit_code"], resumed["status"], resumed["reason"]) == (1, "hold", "release_unknown")
    assert resumed["resume_argv"][-1] == operands["expect"]
    assert observed == [run.attempt_id]
    assert _state_bytes(state) == before
    assert queue.issued == landing and len(states) == 1


@pytest.mark.parametrize("requeue", (False, True), ids=("withdraw", "requeue"))
def test_queued_release_requires_issuance_before_reservation(make_store, requeue):
    fixture = make_store("missing-issuance")
    root, state, *_ = fixture
    run, _, operands = _setup(fixture, "missing-issuance")
    run = replace(run, state="queued", requeue=requeue)
    operands["read_attempt"] = lambda *_: run
    landing, states, reopen = _issued_queue(fixture, run)
    states.append(replace(states[-1], issued=None, entries=()))
    before = _state_bytes(state)
    with git_store(root) as store:
        request = dict(operands, queue=reopen(), issued_landing=landing, store=store,
                       read_outcome=_unexpected_publication_read)
        refused = runs.recover(root, observe_slot=_exact_release, **request)
        assert (refused["exit_code"], refused["status"], refused["reason"]) == (1, "refused", "landing_unconfirmed")
        assert refused["committed"]["unchanged"]
        assert _state_bytes(state) == before
        assert team_landing.status(root)["intent"] is None
        settled = runs.recover(root, observe_slot=_never_assigned, **request)
    assert (settled["exit_code"], settled["status"], settled["release"]) == (0, "withdrawn", "never_assigned")
    assert settled["replacement"] is None


def _other_release(row, wait_s):
    return runs.SlotObservation("released", row.slot, row.attempt_id, "another-attempt")


def _restart_target(fixture, landing, target, env, *, candidate_present, moved):
    root, _, policy, tree, *_ = fixture
    if moved:
        descendant = git(root, "commit-tree", tree, "-p", landing.commit, "-m", "later target",
                         env=env).decode().strip()
        if candidate_present:
            git(root, "update-ref", target, descendant, landing.tip, env=env)
    if not candidate_present:
        pin = merge_queue_model.pin_ref(policy["target_branch"], landing)
        git(root, "update-ref", "-d", pin, env=env)
        git(root, "gc", "--prune=now", env=env)
        assert git(root, "cat-file", "--batch-check", data=(landing.commit + "\n").encode(), env=env) == (
            landing.commit + " missing\n").encode()
        if moved:
            # The target observer can see a newer upstream tip before the
            # recovery store contains that upstream object's ancestry.
            def upstream(ref):
                assert ref == target
                return descendant

            return upstream
    return fixture[-1]


@pytest.mark.parametrize(
    "state_name,requeue,recorded,candidate_present,moved,slot,phase",
    tuple(product(("queued", "running"), (False, True), (False, True), (False, True), (False, True),
                  ("never", "exact", "other"), ("reserve", "withdraw", "finalize", "cleanup"))),
)
def test_issued_recovery_interruption_matrix(make_store, monkeypatch, state_name, requeue, recorded,
                                             candidate_present, moved, slot, phase):
    fixture = make_store("interruption")
    root, state, *_ = fixture
    run, _, operands = _setup(fixture, "interruption")
    run = replace(run, state=state_name, requeue=requeue)
    operands["read_attempt"] = lambda job, attempt: run if (job, attempt) == (run.job_id, run.attempt_id) else None
    landing, _, reopen, target, env = _withdraw_and_interrupt(fixture, run, operands, monkeypatch, phase)
    intent = team_landing.status(root)["intent"]
    if not recorded:
        # Model restart with the owner evidence missing independently of the
        # queue checkpoint, including effects that already retired the queue.
        (state / "landing-withdrawals" / intent["reservation_revision"]).unlink()
    operands["read_target"] = _restart_target(fixture, landing, target, env,
                                              candidate_present=candidate_present, moved=moved)
    observers = {"never": _never_assigned, "exact": _exact_release, "other": _other_release}
    queue = reopen()
    prior = queue.issued
    with git_store(root) as store:
        result = runs.recover(root, observe_slot=observers[slot], **dict(
            operands, queue=queue, issued_landing=landing, store=store,
            read_outcome=_unexpected_publication_read if recorded else _not_applied))

    retired_with_evidence = recorded and phase != "reserve"
    live_with_objects = candidate_present and not moved and phase in ("reserve", "cleanup")
    if slot == "exact" and (retired_with_evidence or live_with_objects):
        assert (result["exit_code"], result["status"], result.get("release")) == (
            0, "requeued" if requeue else "withdrawn", "released")
        replacement = result["replacement"]
        assert (replacement is not None) == requeue
        if requeue:
            assert replacement.position == run.position
        assert queue.issued is None
        assert team_landing.status(root)["intent"] is None
    elif slot == "never" and state_name == "queued" and not (requeue or recorded or moved):
        assert (result["exit_code"], result["status"], result.get("release")) == (0, "withdrawn", "never_assigned")
        assert result["replacement"] is None and queue.issued == prior
        assert team_landing.status(root)["intent"] is None
    else:
        assert (result["exit_code"], result["status"], result.get("release")) == (1, "hold", None)
        assert result.get("replacement") is None and queue.issued == prior
        assert result["resume_argv"][-1] == operands["expect"]
        assert team_landing.status(root)["intent"] == intent
