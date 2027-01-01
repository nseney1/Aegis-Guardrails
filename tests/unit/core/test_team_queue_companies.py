# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Exercise the queue owner protocol on real stores, including interrupted writes."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import stat
from threading import Event
from unittest.mock import patch

import pytest

from conftest import symlink_or_skip
from aegis_core import storage, storage_confined, team_item_companies as policy, team_queue as queue
from aegis_core import team_landing_runs as runs
from tests.unit.core.test_team_queue import build_queue_checkout, item, make_store


EMPTY = {"version": 1, "events": []}
OLD = "a" * 64


def history(root, key):
    name = hashlib.sha256(key.encode("ascii")).hexdigest() + ".json"
    return root / ".aegis/state/.confined-team-companies" / name


def queue_file(root):
    return root / ".aegis/state/team-queue.json"


def refusal(result, reason, code=1):
    assert (result["status"], result["reason"], result["exit_code"]) == ("refused", reason, code)
    assert result["refused"] and result["next_action"] and "private detail" not in str(result)
    if reason in policy.ACTIONS:
        assert result["next_action"] == policy.ACTIONS[reason]


def revision(result):
    assert result["exit_code"] == 0, result
    return result["item"]["revision"]


def add(root, key, tracked=True):
    return revision(queue.add(root, item(key), now=100, track_companies=tracked))


def claim(root, key, expect, now=101):
    return revision(queue.claim(root, key, expect=expect, lane="alpha", capabilities=["core"],
                                ttl_s=10, branch="lane/alpha", now=now))


def read(root, key, expect):
    return queue.read_companies(root, key, expect=expect, now=102)


def record(root, key, expect, event, **options):
    return queue.record_companies(root, key, expect=expect, event=event, now=102, **options)


def start(family, claim=OLD):
    return dict(id="start-" + family, kind="start", family=family, claim=claim)


def ruling(kind, key, claim, **fields):
    return dict(id=key, kind=kind, claim=claim, by="owner", reason="verified", **fields)


def route(root, key, expect, attempt, family="A", role="writer", now=102, **options):
    decision = dict(attempt=attempt, session="one", role=role, decision="route", reservation=None,
                    stop=None, proposal=dict(tier="one", host="test", model="model", family=family),
                    configured_weight=1, measurement={"credits_left": 7}, execution="unknown")
    return queue.route(root, key, expect=expect, attempt=attempt, decision=decision, now=now, **options)


def test_company_protocol(make_store):
    root = make_store
    refusal(queue.add(root, item(record=EMPTY), now=100), "invalid_item", 2)
    assert not queue_file(root).exists()
    refusal(queue.add(root, item(paths=["../unsafe"]), now=100), "invalid_item", 2)
    refusal(queue.add(root, item(capabilities=["one", "one"]), now=100), "invalid_item", 2)
    with patch.object(queue, "MAX_BYTES", 10):
        refusal(queue.add(root, item(), now=100), "queue_size_limit")
    assert not queue_file(root).exists()
    before = set(queue_file(root).parent.iterdir())
    refusal(read(root, "one", None), "item_missing")
    assert set(queue_file(root).parent.iterdir()) == before
    with patch.object(queue, "MAX_BYTES", 10):
        refusal(queue.add(root, item(), now=100, track_companies=True), "queue_size_limit")
    assert not history(root, "ONE").parent.exists()
    enrollment(root)
    for scenario in (claims_and_reviews, exclusions, capacity, serialization, custody, publication):
        store = root.parent / scenario.__name__
        build_queue_checkout(store)
        scenario(store)


def test_unsupported_before_effects(tmp_path, monkeypatch):
    monkeypatch.setattr(queue, "descriptor_supported", lambda: False)
    refusal(queue.add(tmp_path, item(), track_companies=1), "invalid_arguments", 2)
    refusal(queue.route(tmp_path, "one", expect=OLD, attempt="a", track_companies=None), "invalid_arguments", 2)
    refusal(read(tmp_path, "one", False), "invalid_arguments", 2)
    refusal(record(tmp_path, "../one", None, None), "invalid_arguments", 2)
    refusal(record(tmp_path, "one", None, start("A")), "unsupported_platform")
    refusal(read(tmp_path, "one", None), "unsupported_platform")
    refusal(queue.add(tmp_path, item(), track_companies=True), "unsupported_platform")
    assert not (tmp_path / ".aegis").exists()


def enrollment(root):
    rev = claim(root, "old", add(root, "old", False))
    path = history(root, "old")
    assert not path.parent.exists()
    refusal(read(root, "old", None), "stale_revision")
    refusal(read(root, "old", rev), "company_history_required")
    assert route(root, "old", rev, "legacy", role="other")["exit_code"] == 0
    hold = dict(attempt="paused", session="one", role="other", decision="hold", reservation=None,
                stop=None, proposal=None, configured_weight="unknown", measurement="unknown", execution="unknown")
    assert queue.route(root, "old", expect=rev, attempt="paused", now=102, decision=hold,
                       track_companies=True)["route"] == hold
    refusal(route(root, "old", rev, "first", track_companies=True), "company_history_required")
    refusal(record(root, "old", rev, start("A")), "company_history_required")
    refusal(record(root, "old", rev, start("A"), seed=EMPTY), "invalid_arguments", 2)
    refusal(record(root, "old", rev, None, seed=EMPTY), "person_required")
    refusal(record(root, "old", rev, None, seed=EMPTY, person=1), "person_required")
    unsafe = dict(ruling("policy", "switch", OLD, enabled=False), reason="bad\nvalue")
    refusal(record(root, "old", rev, None, seed=dict(EMPTY, events=[unsafe]), person=True), "invalid_company_record")
    seed = dict(EMPTY, events=[start("B")])
    assert record(root, "old", rev, None, seed=seed, person=True)["record"] == seed
    refusal(record(root, "old", rev, None, seed=seed, person=True), "already_enrolled")
    refusal(record(root, "old", rev, unsafe, person=True), "invalid_company_event")
    for raw in ("null", '{"id":"old","id":"old","record":{"version":1,"events":[]}}',
                json.dumps(dict(id="OLD", record=EMPTY)),
                *(json.dumps(dict(id="old", record=dict(EMPTY, events=events))) for events in
                  ([start("B")] * 2, [ruling("lift", "lift", OLD, target="none")], [unsafe]))):
        path.write_text(raw, encoding="ascii")
        refusal(read(root, "old", rev), "invalid_company_record")
        refusal(route(root, "old", rev, "fresh"), "invalid_company_record")
    other = add(root, "OLD")
    assert history(root, "OLD").read_bytes() == b'{"id":"OLD","record":{"version":1,"events":[]}}'
    assert record(root, "OLD", other, start("C"))["company_status"]["writers"] == ["C"]
    revision(queue.release(root, "old", expect=rev, lane="alpha", now=103))
    current = claim(root, "OLD", other)
    assert route(root, "OLD", current, "ok")["exit_code"] == 0


def held(result, reason):
    refusal(result, "company_hold")
    assert result["blockers"] == [dict(refused=True, reason=reason, next_action=policy.ACTIONS[reason])]
    assert result["next_action"] == policy.ACTIONS[reason]


def claims_and_reviews(root):
    first = claim(root, "one", add(root, "one"))
    won = route(root, "one", first, "winner")
    assert won["exit_code"] == 0 and read(root, "one", first)["record"] == EMPTY
    before = queue.list(root, now=102), queue_file(root).read_bytes()
    a = start("A", first)
    assert record(root, "one", first, a)["revision"] == first
    assert before == (queue.list(root, now=102), queue_file(root).read_bytes())
    for role in ("reviewer.correctness", "reviewer.security", "lens.extra"):
        held(route(root, "one", first, role, "A", role), "own work")
        assert route(root, "one", first, role, "B", role)["exit_code"] == 0
    refusal(route(root, "one", first, "bad", role="other"), "invalid_company_query")
    refusal(route(root, "one", first, "bad", family="unknown"), "invalid_company_query")
    ban = ruling("exclude", "ban", first, family="A", scope="both")
    assert record(root, "one", first, ban, person=True)["exit_code"] == 0
    assert route(root, "one", first, "winner") == won
    refusal(route(root, "one", first, "winner", "B"), "route_decision_conflict")
    released = revision(queue.release(root, "one", expect=first, lane="alpha", now=103))
    second = claim(root, "one", released, 104)
    b = start("B", second)
    assert record(root, "one", second, b)["company_status"]["writers"] == ["A", "B"]
    assert route(root, "one", second, "winner", "B", now=105)["exit_code"] == 0
    refusal(route(root, "one", second, "expired", now=114), "lease_expired")
    third = revision(queue.claim_next(root, lane="alpha", capabilities=["core"], now=115))
    assert route(root, "one", third, "winner", "C", now=116)["exit_code"] == 0
    free = revision(queue.unclaim(root, "one", expect=third, lane="alpha", writer_stopped=True, now=117))
    last = claim(root, "one", free, 118)
    assert route(root, "one", last, "winner", "D", now=119)["exit_code"] == 0
    done = revision(queue.done(root, "one", expect=last, lane="alpha", now=120))
    stop = ruling("safety", "stop", third, family="C")
    assert record(root, "one", done, stop)["company_status"]["active"] == ["ban", "stop"]
    refusal(record(root, "one", done, dict(ban, id="new"), person=True), "item_done")
    refusal(read(root, "one", last), "stale_revision")
    assert queue.compact(root, now=121)["removed_ids"] == ["one"]
    refusal(read(root, "one", done), "stale_revision")
    refusal(record(root, "one", None, dict(ban, id="new"), person=True), "item_done")
    assert record(root, "one", None, ban, person=True)["revision"] is None
    c = start("C", third)
    assert record(root, "one", None, c)["item_id"] == "one"
    final = read(root, "one", None)
    assert final["record"] == dict(EMPTY, events=[a, ban, b, stop, c])
    assert final["company_status"] == dict(writers=["A", "B", "C"], active=["ban", "stop"], enabled=True)
    assert json.loads(queue_file(root).read_bytes())["completed"]["one"] is True


def exclusions(root):
    rev = claim(root, "one", add(root, "one"))
    off = ruling("policy", "off", rev, enabled=False)
    assert route(root, "one", rev, "winner", "C")["exit_code"] == 0
    for event in [start("A"), ruling("safety", "stop", OLD, family="C"), start("C")]:
        assert record(root, "one", rev, event)["exit_code"] == 0
    for event in [off, ruling("exclude", "other", rev, family="C", scope="both"),
                  ruling("lift", "lift", rev, target="other")]:
        assert record(root, "one", rev, event, person=True)["exit_code"] == 0
    assert route(root, "one", rev, "review", "A", "reviewer.security")["exit_code"] == 0
    path, state = history(root, "one"), queue_file(root)
    assert read(root, "one", rev)["company_status"] == dict(writers=["A", "C"], active=["stop"], enabled=False)
    before = path.read_bytes(), state.read_bytes()
    for role in ("writer", "reviewer.security"):
        held(route(root, "one", rev, role, "C", role), "excluded for this item")
    refusal(record(root, "one", rev, off), "person_required")
    refusal(record(root, "one", rev, dict(off, enabled=True), person=True), "company_event_conflict")
    refusal(record(root, "one", rev, dict(off, id="new", claim=OLD), person=True), "stale_revision")
    assert before == (path.read_bytes(), state.read_bytes())
    assert record(root, "one", rev, dict(off, id="on", enabled=True), person=True)["exit_code"] == 0
    assert record(root, "one", rev, off, person=True)["company_status"]["enabled"] is True
    pending = dict(id="one", lane="alpha", revision=rev, caller="owner", reason="", lease_oid=None, to_revision=OLD)
    state.write_text(json.dumps(dict(json.loads(state.read_bytes()), unclaim=pending)), encoding="ascii")
    refusal(read(root, "one", rev), "unclaim_recovery_required")
    refusal(record(root, "one", rev, start("D")), "unclaim_recovery_required")


def capacity(root):
    rev = claim(root, "one", add(root, "one", False))
    sibling = add(root, "two")
    events = [start("A" + str(i)) for i in range(policy.Limits().events)]
    seed = dict(EMPTY, events=events)
    assert record(root, "one", rev, None, seed=seed, person=True)["record"] == seed
    path = history(root, "one")
    size, inode = path.stat().st_size, path.stat().st_ino
    assert queue_file(root).stat().st_size < size
    with patch.object(queue, "MAX_BYTES", size):
        assert record(root, "one", rev, events[-1])["record"] == seed
        assert path.stat().st_ino == inode
        refusal(record(root, "one", rev, start("B")), "company_limit")
        refusal(route(root, "one", rev, "next"), "company_limit")
        held(route(root, "one", rev, "review", "A0", "lens.extra"), "own work")
        refusal(record(root, "one", rev, events[0], limits=policy.Limits(events=1)), "company_limit")
        assert read(root, "one", rev)["record"] == seed
    with patch.object(queue, "MAX_BYTES", size - 1):
        refusal(read(root, "one", rev), "company_limit")
        assert record(root, "two", sibling, start("B"))["exit_code"] == 0
        smaller = dict(EMPTY, events=events[:-1])
        path.write_text(json.dumps(dict(id="one", record=smaller), separators=(",", ":")), encoding="ascii")
        refusal(record(root, "one", rev, events[-1]), "company_limit")
        assert read(root, "one", rev)["record"] == smaller
    with patch.object(queue, "MAX_BYTES", size):
        assert record(root, "one", rev, events[-1])["record"] == seed
        assert path.stat().st_size == size


def serialization(root):
    rev = claim(root, "one", add(root, "one"))
    waiting = Event()

    def lock(*args, **kwargs):
        waiting.set()
        return storage.locked(*args, **kwargs)

    with patch.object(queue, "locked", lock), ThreadPoolExecutor(max_workers=2) as pool:
        with storage.locked(root):
            pending = pool.submit(record, root, "one", rev, start("B"))
            assert waiting.wait(5)
            assert record(root, "one", rev, start("A"))["exit_code"] == 0
        assert pending.result(10)["company_status"]["writers"] == ["A", "B"]
        with storage.locked(root):
            waiting.clear()
            proposal = pool.submit(route, root, "one", rev, "race")
            assert waiting.wait(5)
            stop = ruling("safety", "stop", rev, family="A")
            assert record(root, "one", rev, stop)["exit_code"] == 0
        held(proposal.result(10), "excluded for this item")
    assert queue.route(root, "one", expect=rev, attempt="race", now=103)["route"] is None

    def busy(*args, **kwargs):
        raise storage.LockTimeoutError("private detail")

    with patch.object(queue, "locked", busy):
        refusal(record(root, "one", rev, start("C")), "queue_lock_timeout")
        assert read(root, "one", rev)["company_status"]["writers"] == ["A", "B"]


def publication(root):
    publish = storage_confined.ConfinedFile.publish_bytes
    for after in (False, True):
        store = root / str(after)
        build_queue_checkout(store)
        rev = add(store, "one")

        def fail(handle, *args, **kwargs):
            if after:
                publish(handle, *args, **kwargs)
            raise OSError("private detail")

        with patch.object(storage_confined.ConfinedFile, "publish_bytes", fail):
            refusal(record(store, "one", rev, start("A")), "queue_io_unavailable")
        assert read(store, "one", rev)["record"]["events"] == ([start("A")] if after else [])
        assert record(store, "one", rev, start("A"))["record"]["events"] == [start("A")]

    def broken(*args, **kwargs):
        raise OSError("private detail")

    with patch.object(queue, "atomic_write_bytes", broken):
        refusal(queue.add(root, item(), now=100, track_companies=True), "queue_io_unavailable")
    assert not queue_file(root).exists()
    assert json.loads(history(root, "ONE").read_bytes()) == dict(id="ONE", record=EMPTY)
    for tracked in (False, True):
        refusal(queue.add(root, item(), now=100, track_companies=tracked), "already_enrolled")


def custody(root):
    rev = add(root, "one")
    path = history(root, "one")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    for target, mode in ((path, 0o400), (path.parent, 0o750)):
        old = stat.S_IMODE(target.stat().st_mode)
        target.chmod(mode)
        refusal(read(root, "one", rev), "queue_io_unavailable")
        target.chmod(old)
    link = root / "extra"
    os.link(path, link)
    refusal(record(root, "one", rev, start("A")), "queue_io_unavailable")
    path.unlink()
    symlink_or_skip(link, path)
    refusal(read(root, "one", rev), "queue_io_unavailable")
    assert read(root, "two", add(root, "two"))["record"] == EMPTY
    directory = path.parent
    moved = root / "moved"
    directory.rename(moved)
    symlink_or_skip(moved, directory, target_is_directory=True)
    refusal(read(root, "one", rev), "queue_io_unavailable")
    refusal(record(root, "one", rev, start("A")), "queue_io_unavailable")
    directory.unlink()
    moved.rename(directory)
    run = runs.RunAttempt("try", "build", "job", "owner", OLD, OLD, OLD, "queued", "landing", 1, "slot")
    job = dict(marker_dir=path.parent.name, slot="slot", encoding="json_line")
    result = runs.recover(root, landing=dict(target_branch="target", jobs=dict(build=job)), job_id="job",
                          attempt_id="try", expect=OLD, read_attempt=lambda *args: run,
                          observe_slot=pytest.fail, read_target=pytest.fail)
    assert result["reason"] == "state_unavailable"
