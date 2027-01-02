# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Review run recovery through the same interface as the writer."""
from dataclasses import asdict, replace
import hashlib
import itertools
import json
import os
import shutil
from threading import Barrier, Thread

import pytest

from aegis_core import storage, storage_confined, team_profile, team_review_schedule as schedule
from aegis_core.team_review_runs import ReviewRuns, RunRefusal, profile_digest
from tests.unit.core.test_storage_confined import make_store
from tests.unit.core.test_team_review_schedule import document, routed_document, swift_usage, vote

SHA = "c" * 64
BOOT = "12345678-1234-1234-1234-123456789abc"
PROCESS = dict(pid=42, start_ticks=3, boot_id=BOOT, pid_namespace="pid:[12]")
START = dict(attempt="one", launcher=dict(PROCESS, pid=41), start_id="a" * 32, command_sha256=SHA, prompt_sha256=SHA)
RUNNING = dict(attempt="one", process=PROCESS)
SERVED = dict(family="claude", model="model-1")
END = dict(attempt="one", state="completed", verdict="accept", cause="verdict", proof="group_gone",
           process=PROCESS, boot_id=BOOT, finished_at=10, report_sha256=SHA, report_bytes=11, returncode=0,
           served=SERVED, checkpoint=None)
VOTE = vote(schedule, "one")
LIVE = schedule.HostCapacity("birch", "reader", "claude", 2)
RESERVE = dict(event="issue", capacity=[asdict(LIVE)], tier_capacity=None, profile_sha256=None)
FINDING = dict(finding=asdict(schedule.FindingPass("line", "logic", "first", SHA)),
               expected_consumers=[], comparison=None)
STATES = ("completed", "stopped", "superseded")


@pytest.fixture
def owner(tmp_path):
    path = make_store(tmp_path) / "owner"
    path.mkdir(mode=0o700)
    return path


def stream(doc=None, role=VOTE.role, request=VOTE):
    resolved = team_profile.resolve(repo=doc or document(vote_deadline_s=7))
    return dict(open=dict(resolved=resolved), queue=asdict(replace(request, role=role)), reserve=RESERVE,
                start=START, running=RUNNING, end=END, finding=FINDING)


def bound(book, data, **changes):
    if "attempt" not in data or "target" in data:
        return data
    row = book.read().attempt(changes.get("attempt", data["attempt"]))
    return dict(data, reservation=row.reservation if row else SHA, **changes)


def setup_run(owner, through="running", name="book", **options):
    book = ReviewRuns(owner, name)
    for kind, data in stream(**options).items():
        book.record(kind, bound(book, data), now=10)
        if kind == through:
            return book
    pytest.fail(through)


def refused(reason, call, *args, **kwargs):
    with pytest.raises(RunRefusal) as caught:
        call(*args, **kwargs)
    assert caught.value.reason == str(caught.value) == reason


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii")


def snapshot(path):
    return {f.name: (f.lstat().st_mode, None if f.is_symlink() else f.read_bytes()) for f in path.iterdir()}


def test_restart_clock_and_direct_replay(owner):
    inputs = stream()
    for index, (kind, data) in enumerate(inputs.items(), 1):
        book = ReviewRuns(owner, "book")
        data = bound(book, data)
        if kind == "end":
            for finish in (9, 11):
                refused("invalid_terminal_time", book.record, kind, dict(data, finished_at=finish), now=1)
        effect = book.record(kind, data, now=10 if index == 1 else 1)
        runs = book.read()
        assert runs.current and runs.count == index and runs.clock == 10
        assert runs.events[-1]["at"] == 10 and runs.events[-1]["data"] == data
        assert book.record(kind, data, now=100) == effect
        assert ReviewRuns(owner, "book").read() == runs
    initial = schedule.create_schedule(runs.resolved).state
    original = schedule.create_schedule(inputs["open"]["resolved"]).state
    assert original != initial
    assert replace(original, policy=replace(original.policy, families=initial.policy.families)) == initial
    queued = schedule.queue_vote(initial, VOTE, now=10)
    reserved = schedule.reserve_vote(queued.state, "issue", (LIVE,), now=10)
    settled = schedule.settle_vote(reserved.state, schedule.TerminalVote(
        VOTE, LIVE.host, LIVE.reviewer, LIVE.family, 10, "completed", "accept", SHA), now=10)
    assert runs.attempt("one").effect == settled.effect
    assert runs.state == schedule.record_finding(settled.state, schedule.FindingPass(**FINDING["finding"])).state
    assert runs.last == hashlib.sha256(canonical(runs.events[-1])).hexdigest()


def test_publication_faults(owner, monkeypatch):
    publish = storage_confined.ConfinedFile.publish_bytes
    for linked in (False, True):
        def fault(handle, raw):
            if linked:
                publish(handle, raw)
            raise storage_confined.ConfinedFileError("durability")
        book = ReviewRuns(owner, "linked" if linked else "absent")
        for i, (kind, data) in enumerate(stream().items()):
            data = bound(book, data)
            monkeypatch.setattr(storage_confined.ConfinedFile, "publish_bytes", fault)
            refused("journal_unavailable", book.record, kind, data, now=10)
            monkeypatch.setattr(storage_confined.ConfinedFile, "publish_bytes", publish)
            if i or linked:
                runs = book.read()
                assert runs.count == i + int(linked)
                if kind in ("start", "running", "end"):
                    row = runs.attempt("one")
                    value = {"start": row.start, "running": row.process, "end": row.end}[kind]
                    expected = data["process"] if kind == "running" else data
                    assert value == (expected if linked else None)
            else:
                refused("not_open", book.read)
            result = book.record(kind, data, now=10)
            assert book.read().count == i + 1
            if kind == "end":
                assert result == book.read().attempt("one").effect


def test_terminal_conflicts(owner):
    book = setup_run(owner, "end")
    first = book.read()
    assert book.record("end", bound(book, END), now=90) == first.attempt("one").effect
    for field, value in dict(state="stopped", verdict="request_changes", cause="unavailable", proof="owner_statement",
                             process=dict(PROCESS, pid=43), boot_id="0" + BOOT[1:], finished_at=11,
                             report_sha256="a" * 64, report_bytes=12, returncode=False, served=None,
                             checkpoint=dict(routing_owner="owner", handoff=None)).items():
        refused("terminal_conflict", book.record, "end", bound(book, END, **{field: value}), now=90)
    assert book.read() == first


@pytest.mark.parametrize("kind,prior,other,reason", [
    ("start", "reserve", dict(START, start_id="b" * 32), "already_started"),
    ("running", "start", dict(RUNNING, process=dict(PROCESS, pid=45)), "already_running"),
    ("end", "running", dict(END, verdict="request_changes"), "terminal_conflict")])


def test_concurrent_winners(owner, kind, prior, other, reason):
    book = setup_run(owner, prior)
    count = book.read().count
    barrier, results = Barrier(2), []
    def compete(data):
        barrier.wait(timeout=2)
        try:
            ReviewRuns(owner, "book").record(kind, data, now=10)
            results.append("won")
        except RunRefusal as error:
            results.append(error.reason)
    threads = [Thread(target=compete, args=(bound(book, data),)) for data in (stream()[kind], other)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=2)
        assert not thread.is_alive()
    assert sorted(results) == [reason, "won"]
    assert book.read().count == count + 1


def test_proof_and_reports(owner):
    proofs = dict(group_gone=["running"], launch_failed=["start"], never_started=["reserve"],
                  other_boot=["start", "running"], owner_statement=["start", "running"])
    for i, (proof, state, prior) in enumerate(itertools.product(proofs, STATES, ("reserve", "start", "running"))):
        book = setup_run(owner, prior, "proof" + str(i))
        data = bound(book, END, proof=proof, state=state, verdict="accept" if state == "completed" else None,
                    finished_at=17, process=PROCESS if prior == "running" else None)
        if proof == "other_boot":
            refused("end_unproven", book.record, "end", data, now=17)
            data["boot_id"] = "0" + BOOT[1:]
        if prior in proofs[proof] and (state != "completed" or proof == "group_gone"):
            assert book.record("end", data, now=17).status == "settled"
        else:
            refused("end_unproven", book.record, "end", data, now=17)
            assert book.read().attempt("one").end is None
    for i, (state, digest, size) in enumerate(itertools.product(STATES, (None, SHA), (None, 262144))):
        book = setup_run(owner, name="report" + str(i))
        data = bound(book, END, state=state, verdict="accept" if state == "completed" else None,
                    finished_at=17, report_sha256=digest, report_bytes=size)
        if (digest is None) != (size is None) or (state == "completed" and digest is None):
            refused("invalid_input", book.record, "end", data, now=17)
        else:
            effect = book.record("end", data, now=17)
            assert effect.settlement.terminal.evidence == (digest if state == "completed" else None)


def test_replacement_and_unrouted_generation(owner):
    for i, (state, finish) in enumerate([("stopped", 17), ("superseded", 11), ("completed", 17), ("completed", 18)]):
        book = setup_run(owner, name="round" + str(i))
        data = bound(book, END, state=state, finished_at=finish, verdict="accept" if state == "completed" else None)
        if state == "stopped":
            refused("deadline_not_reached", book.record, "end", dict(data, finished_at=16), now=17)
        effect = book.record("end", data, now=finish)
        assert effect.settlement.verdict == "incomplete"
        retry = asdict(replace(VOTE, attempt="retry", retry_of="one"))
        if state == "superseded":
            assert not effect.settlement.retry_allowed
            refused("retry_not_authorized", book.record, "queue", retry, now=20)
            retry = asdict(vote(schedule, "another"))
        else:
            assert effect.settlement.retry_allowed
        book.record("queue", retry, now=20)
        if state != "superseded":
            refused("retry_not_authorized", book.record, "queue", dict(retry, attempt="extra"), now=20)
        request = dict(RESERVE, event="next", profile_sha256=SHA)
        count = book.read().count
        assert book.record("reserve", dict(request, capacity=[]), now=21).status == "waiting"
        assert book.read().count == count
        assert book.record("reserve", request, now=21).reservation.vote.attempt == retry["attempt"]


def test_served_family(owner):
    for i, (policy, served, verdict) in enumerate(itertools.product(
            ("off", "cross", "role", "lens"), (None, SERVED, dict(SERVED, family="other")),
            ("accept", "request_changes", "incomplete"))):
        doc = document(require_cross_family=policy == "cross")
        if policy == "role":
            doc["model_settings"]["roles"][VOTE.role]["pinned_family"] = True
        if policy == "lens":
            doc["policy"]["review"]["lenses"] = [dict(name="style", voting=True, host_pref=["birch"], pinned_family=True)]
        book = setup_run(owner, name="case" + str(i), doc=doc, role="style" if policy == "lens" else VOTE.role)
        data = bound(book, END, served=served, verdict=verdict)
        if verdict != "incomplete" and (served != SERVED if served else policy != "off"):
            refused("family_mismatch" if served else "family_unproven", book.record, "end", data, now=10)
        else:
            assert book.record("end", data, now=10).settlement.verdict == verdict


def test_routed_generation(owner):
    now = 1794862800
    book = setup_run(owner, "queue", doc=routed_document())
    digest = profile_digest(book.read().resolved)
    assert digest == hashlib.sha256(canonical(book.read().resolved)).hexdigest()
    request = dict(RESERVE, tier_capacity=swift_usage(20))
    for value, reason in [(None, "profile_generation_required"), (SHA, "profile_generation_mismatch")]:
        refused(reason, book.record, "reserve", dict(request, profile_sha256=value), now=now)
    issued = book.record("reserve", dict(request, profile_sha256=digest), now=now)
    assert issued.status == "reserved"
    assert book.record("reserve", request, now=now).reservation == issued.reservation
    assert book.read().count == 3


def test_old_route_replay_checks_every_window(owner):
    now = 1794862800
    book = setup_run(owner, "queue", doc=routed_document())
    request = dict(RESERVE, tier_capacity=swift_usage(20), profile_sha256=profile_digest(book.read().resolved))
    issued = book.record("reserve", request, now=now)
    assert issued.reservation.host == "birch"
    other = owner / "other"
    other.mkdir(mode=0o700)
    shutil.copytree(owner / "book", other / "book")
    # On the old reader this additional window left the issued fields and effect identical.
    events = book.read().events
    data = events[-1]["data"]
    data["tier_capacity"]["swift"]["windows"]["7d"] = {"used_pct": 100, "resets_at": "2026-11-16T22:00:00Z"}
    rewrite(other / "book", events, 2)
    older = ReviewRuns(other, "book")
    before = snapshot(owner / "book"), snapshot(other / "book")
    assert book.read().current and not older.read().current
    replay = book.record("reserve", request, now=now)
    assert replay.status == "replayed" and replay.reservation == issued.reservation
    refused("journal_outdated", older.record, "reserve", data, now=now)
    assert book.read().count == older.read().count == 3
    assert (snapshot(owner / "book"), snapshot(other / "book")) == before


def test_start_and_running_priority(owner):
    book = setup_run(owner, "queue")
    for step in ("queue", "reserve", "start", "running", "end"):
        if step != "queue":
            book.record(step, bound(book, stream()[step]), now=10)
        for kind, value in (("start", START), ("running", RUNNING), ("end", END)):
            value = bound(book, value)
            refused("reservation_mismatch", book.record, kind, dict(value, attempt="unknown"), now=20)
            if step == "queue":
                refused("reservation_mismatch", book.record, kind, value, now=20)
        if step == "queue":
            continue
        if step == "reserve":
            refused("deadline_reached", book.record, "start", bound(book, START), now=17)
            refused("not_started", book.record, "running", bound(book, RUNNING), now=17)
            continue
        assert book.record("start", bound(book, START), now=20) is None
        refused("already_ended" if step == "end" else "already_started", book.record, "start",
                bound(book, START, start_id="f" * 32), now=20)
        for change in (dict(boot_id="0" + BOOT[1:]), dict(pid_namespace="pid:[13]")):
            reason = {"start": "process_mismatch", "running": "already_running", "end": "already_ended"}[step]
            refused(reason, book.record, "running", bound(book, RUNNING, process=dict(PROCESS, **change)), now=20)
        if step != "start":
            assert book.record("running", bound(book, RUNNING), now=20) is None
    assert RunRefusal("future_reason").reason == "future_reason"


def test_checkpoint_and_comparison(owner):
    book = setup_run(owner)
    other = setup_run(owner, "reserve", "other", request=vote(schedule, "two", round_id="round-two"))
    before = other.read()
    assert book.read().attempt("two") is None
    refused("reservation_mismatch", book.record, "end", bound(other, END, attempt="two"), now=10)
    assert other.read() == before
    for process in (None, dict(PROCESS, pid=99)):
        refused("process_mismatch", book.record, "end", bound(book, END, process=process), now=10)
    checkpoint = dict(routing_owner="owner", handoff=None)
    assert book.record("end", bound(book, END, checkpoint=checkpoint), now=10).next_action == "route_writer_checkpoint"
    book.record("finding", FINDING, now=10)
    site = schedule.ConsumerSite("reader", "src/file.py", "validator")
    comparison = schedule.Comparison(2, 4, (schedule.ConsumerAdmission(site, "lease"),))
    second = dict(FINDING, finding=dict(FINDING["finding"], pass_id="second"))
    refused("comparison_required", book.record, "finding", second, now=10)
    second.update(expected_consumers=[asdict(site)], comparison=json.loads(canonical(asdict(comparison))))
    effect = book.record("finding", second, now=10)
    assert effect.comparison == comparison
    assert ReviewRuns(owner, "book").record("finding", second, now=12) == effect
    assert book.read().count == 8


def test_leftover_and_damage(owner):
    from conftest import symlink_or_skip

    for fault in ("leftover", "foreign", "gap", "byte", "mode", "symlink", "folder", "oversize", "encoding"):
        book = setup_run(owner, "end", fault)
        path = owner / fault
        first = path / "00000001.json"
        if fault == "leftover":
            temp = path / (".confined-" + "b" * 32)
            os.link(first, temp)
            assert book.read().current and not temp.exists()
            continue
        if fault == "symlink":
            first.rename(owner / "saved")
            symlink_or_skip(owner / "saved", first)
        elif fault == "foreign":
            (path / ".confined-bad").touch()
        elif fault == "gap":
            first.unlink()
        elif fault == "mode":
            first.chmod(0o644)
        elif fault == "folder":
            path.chmod(0o755)
        elif fault == "oversize":
            first.write_bytes(b" " * 1048577)
        elif fault == "byte":
            first.write_bytes(first.read_bytes().replace(b"workbench", b"workbencx", 1))
        else:
            first.write_bytes(first.read_bytes() + b" ")
        before = snapshot(path)
        refused("journal_unavailable" if fault == "folder" else "journal_invalid", book.read)
        assert snapshot(path) == before


def rewrite(path, events, start=0, *, rebind=False):
    for index in range(start, len(events)):
        if rebind and events[index]["kind"] in ("start", "running", "end"):
            events[index]["data"]["reservation"] = events[3]["previous"]
        raw = canonical(events[index])
        (path / ("%08d.json" % (index + 1))).write_bytes(raw)
        if index + 1 < len(events):
            events[index + 1]["previous"] = hashlib.sha256(raw).hexdigest()


def fields(obj):
    if type(obj) in (list, dict):
        for key in range(len(obj)) if type(obj) is list else obj:
            yield obj, key, obj[key]
            yield from fields(obj[key])


@pytest.mark.parametrize("replacement", (None, [], {}, "x", -1, True, 1.5), ids=repr)
def test_mutated_values(owner, replacement):
    book = setup_run(owner, "finding")
    events = book.read().events
    for index, event in enumerate(events):
        for parent, key, old in fields(event):
            parent[key] = replacement
            rewrite(owner / "book", events, index)
            try:
                runs = book.read()
            except RunRefusal as error:
                assert error.reason in ("journal_invalid", "format_unknown")
            else:
                assert runs.current == (runs.state is not None)
            parent[key] = old
        rewrite(owner / "book", events, index)
    assert book.read().current


def test_damage_precedes_replay(owner):
    book = setup_run(owner, "end")
    events = book.read().events
    events[0]["effect"] = SHA
    events[-1]["data"]["served"]["unexpected"] = True
    rewrite(owner / "book", events, rebind=True)
    refused("journal_invalid", book.read)


def test_older_journal(owner, monkeypatch):
    for fault in ("effect", "issued", "setting", "schema", "rules"):
        book = setup_run(owner, "finding", fault)
        events = book.read().events
        if fault == "rules":
            def reject(*args, **kwargs):
                return schedule.Transition(None, schedule.Effect("refused", "invalid_profile"))
            monkeypatch.setattr(schedule, "create_schedule", reject)
        elif fault == "issued":
            events[2]["issued"]["host"] = "old"
        elif fault == "setting":
            del events[0]["data"]["resolved"]["profile"]["policy"]["review"]["cap"]
        else:
            events[0][fault] = SHA
        rewrite(owner / fault, events, rebind=True)
        before = snapshot(owner / fault)
        if fault == "schema":
            refused("format_unknown", book.read)
            continue
        runs = book.read()
        assert not runs.current and runs.state is runs.resolved is None and runs.events == events
        row = runs.attempt("one")
        assert row.issued == events[2]["issued"] and row.issued["deadline"] == 17
        assert row.reservation == events[3]["previous"] and row.start == bound(book, START)
        assert row.process == PROCESS and row.end == bound(book, END) and row.effect is None
        for kind, data in stream().items():
            refused("journal_outdated", book.record, kind, data, now=15)
        assert snapshot(owner / fault) == before


def test_bounds_and_lock(owner, monkeypatch):
    book = ReviewRuns(owner, "book")
    refused("not_open", book.read)
    assert not list(owner.iterdir())
    owner.chmod(0o755)
    refused("journal_unavailable", book.record, "open", stream()["open"], now=10)
    owner.chmod(0o700)
    setup_run(owner)
    before = book.read()
    end = bound(book, END)
    for bad in (dict(returncode=False), dict(report_bytes=262145), dict(cause="other"), dict(extra=True)):
        refused("invalid_input", book.record, "end", dict(end, **bad), now=10)
    refused("journal_full", book.record, "end", dict(end, cause="x" * 1048576), now=10)
    def busy(path, timeout, *, dir_fd):
        assert path.name == ".lock" and timeout == 5.0 and dir_fd >= 0
        raise storage.LockTimeoutError("hidden")
    original = storage.file_lock
    monkeypatch.setattr(storage, "file_lock", busy)
    refused("busy", book.read)
    refused("busy", book.record, "end", end, now=10)
    monkeypatch.setattr(storage, "file_lock", original)
    assert before == book.read()
    assert book.record("end", end, now=10).status == "settled"


def test_unsupported_platform(tmp_path, monkeypatch):
    monkeypatch.setattr(storage_confined, "descriptor_supported", lambda: False)
    book = ReviewRuns(tmp_path, "book")
    refused("unsupported_platform", book.read)
    refused("unsupported_platform", book.record, "open", {}, now=10)


@pytest.mark.parametrize("kind,prior,data", [
    ("end", "reserve", dict(END, state="superseded", proof="never_started", verdict=None, process=None)),
    ("start", "reserve", START), ("running", "start", RUNNING)])


def test_reservation_isolation(owner, kind, prior, data):
    a = setup_run(owner, prior, "a")
    stale = bound(a, data)
    answer = a.record(kind, stale, now=10)
    b = setup_run(owner, prior, "b", request=vote(schedule, "one", round_id="second"))
    before = snapshot(owner / "b")
    refused("reservation_mismatch", b.record, kind, stale, now=10)
    assert snapshot(owner / "b") == before
    own = b.record(kind, bound(b, data), now=10)
    assert own.status == "settled" if kind == "end" else own is None
    before = snapshot(owner / "a")
    assert ReviewRuns(owner, "a").record(kind, stale, now=20) == answer
    assert snapshot(owner / "a") == before


def test_journal_identity(owner):
    a, b = (setup_run(owner, "finding", name).read() for name in ("a", "b"))
    assert a.attempt("one").reservation != b.attempt("one").reservation
    for name, runs in (("a", a), ("b", b)):
        assert all(event["journal"] == name for event in runs.events)
        assert runs.attempt("one").reservation == hashlib.sha256((owner / name / "00000003.json").read_bytes()).hexdigest()


def test_copied_journal(owner):
    source = setup_run(owner, "finding")
    shutil.copytree(owner / "book", owner / "copy")
    copy = ReviewRuns(owner, "copy")
    before = snapshot(owner / "copy")
    refused("journal_invalid", copy.read)
    refused("journal_invalid", copy.record, "finding", FINDING, now=11)
    assert snapshot(owner / "copy") == before and source.read().current


@pytest.mark.parametrize("index", [3, 4, 5])
@pytest.mark.parametrize("outdated", [False, True])
def test_stored_reservation(owner, index, outdated):
    book = setup_run(owner, "finding")
    events = book.read().events
    if outdated:
        events[-1]["effect"] = SHA
        rewrite(owner / "book", events)
        assert not book.read().current
    events[index]["data"] = setup_run(owner, "end", "other").read().events[index]["data"]
    rewrite(owner / "book", events, index)
    before = snapshot(owner / "book")
    refused("journal_invalid", book.read)
    refused("journal_invalid", book.record, "finding", FINDING, now=11)
    assert snapshot(owner / "book") == before


def test_reservation_priority(owner):
    for prior, kind, data in (("reserve", "start", START), ("running", "end", dict(END, process=None)),
                              ("running", "running", RUNNING), ("end", "end", dict(END, served={}))):
        book = setup_run(owner, prior, prior)
        before = snapshot(owner / prior)
        refused("reservation_mismatch", book.record, kind, dict(data, reservation=SHA), now=20)
        for bad in (SHA.upper(), SHA[:-1], 1, None):
            refused("invalid_input", book.record, kind, dict(data, reservation=bad), now=20)
        assert snapshot(owner / prior) == before
