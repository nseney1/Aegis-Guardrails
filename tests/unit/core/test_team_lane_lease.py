# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""One receipt authorizes one transition, even when Git loses the reply."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
import json
import os
import shutil
from threading import Barrier
from types import SimpleNamespace

import pytest

from aegis_core import gitops_fds, gitsafe, gitsafe_run, team, team_gitops, team_lease_cas
from tests.helpers_team_git import owned_git

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs Git")
REF = team.lane_ref("docs")
ACTION = "Look at the current lease of this lane, then ask again with its oid."


@pytest.fixture
def repo(tmp_path):
    root = (tmp_path / "repo").resolve()
    root.mkdir()
    owned_git(root, "init", "-q")
    return root


@pytest.fixture
def attempt(repo):
    if not team_gitops.descriptor_supported() or not gitops_fds.descriptor_supported():
        pytest.skip("needs descriptor journal and effect holder")
    return request_for(repo)


def request_for(repo):
    return team_lease_cas.LeaseAttempt(team_gitops.GitOpsJournal(repo / ".git"),
                                       "actor-1", "start", None, "lease_claim", repo)


def claim(attempt, now=10, **changes):
    options = dict(owner="writer@local", branch="refs/heads/lane/docs", ttl_s=10, paths=["docs/**"])
    return team.claim(attempt.root, "docs", now=now, attempt=attempt, **{**options, **changes})


def renew(attempt, now=11):
    return team.renew(attempt.root, "docs", attempt.expected_old, now=now, attempt=attempt)


@contextmanager
def refused(reason, current, request=None):
    with pytest.raises(team.LeaseRefused) as caught:
        yield
    error = caught.value
    assert (error.code, error.reason, error.current) == ("LEASE_REFUSED", reason, current)
    if reason == "unresolved":
        assert request in str(error)
        assert error.next_action == "Reconcile this request before you ask again."
    else:
        assert error.next_action == ACTION


def trace_effects(monkeypatch, attempt, fault=None):
    calls = []

    def execute(args, cwd, **kwargs):
        if args[0] != "update-ref" and not (args[0] == "hash-object" and "-w" in args):
            return gitsafe_run.execute(args, cwd, **kwargs)
        assert gitsafe.custody_active() and not gitsafe_run.strict_active()
        assert kwargs["worktree_root"] == attempt.root
        fd, = kwargs["effect_fds"]
        info = os.fstat(fd)
        row, = attempt.journal.in_flight("docs")
        calls.append((args[0], row["request_id"], info.st_dev, info.st_ino))
        if fault:
            return fault(args, cwd, kwargs)
        return gitsafe_run.execute(args, cwd, **kwargs)

    monkeypatch.setattr(gitsafe, "gitsafe_run", SimpleNamespace(**{**vars(gitsafe_run), "execute": execute}))
    return calls


def test_one_receipt_per_transition(attempt, monkeypatch):
    def lose_fourth_reply(args, cwd, kwargs):
        result = gitsafe_run.execute(args, cwd, **kwargs)
        if args[0] == "update-ref" and calls[-1][1] == "lost":
            raise gitsafe.GitError("untrusted", code="git_timeout")
        return result

    calls = trace_effects(monkeypatch, attempt, lose_fourth_reply)
    with pytest.raises(team.TeamUsageError, match="^invalid lane name$"):
        team.claim(attempt.root, "private..lane", ["docs/**"], attempt=attempt)
    first = claim(attempt)
    second = replace(attempt, op="lease_renew", request_id="extend", expected_old=first.oid)
    live = renew(second)
    third = replace(attempt, request_id="take", expected_old=live.oid)
    with refused("taken", live.oid):
        claim(replace(attempt, request_id="absent"), now=21)
    with refused("stale", live.oid):
        claim(replace(third, expected_old=first.oid), now=21)
    with refused("expired", live.oid):
        renew(replace(second, request_id="late", expected_old=live.oid), now=21)
    taken = claim(third, now=21)
    assert first.lease.claim_id == live.lease.claim_id != taken.lease.claim_id
    assert [item.action for item in (first, live, taken)] == ["claimed", "renewed", "taken_over"]
    rows = attempt.journal.read().rows
    assert len(rows) == len(calls) == 6
    for index, (req, change) in enumerate(zip((attempt, second, third), (first, live, taken))):
        start = index * 2
        blob, cas = calls[start:start + 2]
        assert (blob[0], cas[0], blob[1]) == ("hash-object", "update-ref", req.request_id)
        assert blob[1:] == cas[1:]
        intent, result = rows[start:start + 2]
        assert (intent["actor"], intent["op"], intent["request_id"]) == (req.actor, req.op, req.request_id)
        assert intent["expected_old"] == change.previous == req.expected_old
        assert intent["expected_new"] == change.oid == result["observed"]
        assert result["status"] == "done"
        data = gitsafe.read_object(req.root, change.oid, team.MAX_LEASE_BYTES)
        assert team.parse_lease(data, "docs", change.oid) == change.lease
        assert (change.lease.branch, change.lease.gen) == ("lane/docs", index + 1)
        with refused("unresolved", taken.oid, req.request_id):
            (renew if index == 1 else claim)(req)
    assert len(calls) == 6
    assert gitsafe.read_ref(attempt.root, REF) == taken.oid
    lost = replace(second, request_id="lost", expected_old=taken.oid)
    with pytest.raises(team.LeaseRefused) as caught:
        renew(lost, now=22)
    actual = gitsafe.read_ref(attempt.root, REF)
    assert caught.value.reason == "unresolved" and caught.value.current == actual
    last = attempt.journal.read().rows[-1]
    assert last["status"] == "unknown" and last["observed"] == actual == last["expected_new"]
    with refused("unresolved", actual, "lost"):
        renew(lost, now=22)
    assert len(calls) == 8
    assert team.event_counts(attempt.root)["by_result"] == {"claimed": 1, "renewed": 1, "taken_over": 1}


@pytest.mark.parametrize("point", ["before", "blob", "timeout", "reject", "already", "observe",
                                   "bytes", "result", "ack", "foreign"])
def test_interrupted_request(attempt, monkeypatch, point):
    journal = attempt.journal
    foreign = gitsafe.write_blob(attempt.root, b"other")
    progress = SimpleNamespace(applied=False)

    def interrupt(args, cwd, kwargs):
        if point == "before" or (point == "timeout" and args[0] == "update-ref"):
            raise gitsafe.GitError("untrusted", code="git_timeout")
        if args[0] == "update-ref":
            if point == "reject":
                return SimpleNamespace(returncode=1, stderr=b"untrusted")
            if point == "foreign":
                owned_git(cwd, "update-ref", REF, foreign)
            progress.applied = True
        answer = gitsafe_run.execute(args, cwd, **kwargs)
        if point == ("already" if progress.applied else "blob"):
            raise gitsafe.GitError("untrusted", code="git_timeout")
        return answer

    def observe(*args, **kwargs):
        if progress.applied and point == "observe":
            raise gitsafe.GitError("untrusted")
        return gitsafe.read_ref(*args, **kwargs)

    def read(*args, **kwargs):
        if progress.applied and point == "bytes":
            return b"different"
        return gitsafe.read_object(*args, **kwargs)

    class InterruptedJournal(team_gitops.GitOpsJournal):
        def record_result(self, *args, **kwargs):
            if point == "ack":
                super().record_result(*args, **kwargs)
            raise team_gitops.GitOpsError("journal_io")

    if point in ("result", "ack"):
        monkeypatch.setattr(team_lease_cas, "GitOpsJournal", InterruptedJournal)
        attempt = replace(attempt, journal=InterruptedJournal(journal.common_dir))
    calls = trace_effects(monkeypatch, attempt, interrupt)
    monkeypatch.setattr(team_lease_cas, "gitsafe", SimpleNamespace(
        **{**vars(gitsafe), "read_ref": observe, "read_object": read}))
    with pytest.raises(team.LeaseRefused) as caught:
        claim(attempt)
    assert "untrusted" not in str(caught.value)
    assert caught.value.reason == ("stale" if point in ("foreign", "reject") else "unresolved")
    rows = journal.read().rows
    oid = gitsafe.read_ref(attempt.root, REF)
    assert oid == (foreign if point == "foreign" else rows[0]["expected_new"] if progress.applied else None)
    if point in ("foreign", "already", "reject", "ack"):
        assert rows[1]["status"] == {"reject": "not_applied", "ack": "done"}.get(point, "unknown")
        assert rows[1]["observed"] == oid
        assert not journal.open_intents()
    else:
        assert journal.open_intents() == rows and len(rows) == 1
    assert not journal.in_flight()
    monkeypatch.setattr(team_lease_cas, "gitsafe", gitsafe)
    with refused("unresolved", oid, attempt.request_id):
        claim(attempt)
    assert len(calls) == (1 if point in ("before", "blob") else 2)
    assert journal.read().rows == rows


@pytest.mark.parametrize("operation", ["claim", "renew", "reclaim"])
def test_single_winner(attempt, operation):
    if operation != "claim":
        old = claim(attempt)
        attempt = replace(attempt, expected_old=old.oid,
                          op="lease_renew" if operation == "renew" else "lease_claim")
    ready = Barrier(2, timeout=20)

    def compete(request):
        ready.wait()
        try:
            contender = replace(attempt, request_id=request)
            return renew(contender) if operation == "renew" else claim(contender, now=20)
        except team.LeaseRefused as error:
            assert error.reason in ("unresolved", "taken", "stale")
            return None

    with ThreadPoolExecutor(2) as pool:
        winner, = filter(None, pool.map(compete, ["one", "two"]))
    assert gitsafe.read_ref(attempt.root, REF) == winner.oid
    assert [r["request_id"] for r in attempt.journal.read().rows
            if r["kind"] == "result" and r["request_id"] != "start"] in (["one"], ["two"])


@pytest.mark.parametrize("operation", ["renew", "reclaim"])
@pytest.mark.parametrize("change", ["disappeared", "lost"])
def test_replacement_never_retries(attempt, monkeypatch, operation, change):
    first = claim(attempt)
    request = replace(attempt, expected_old=first.oid, request_id="next",
                      op="lease_renew" if operation == "renew" else "lease_claim")

    def interrupt(args, cwd, kwargs):
        if args[0] != "update-ref":
            return gitsafe_run.execute(args, cwd, **kwargs)
        if change == "disappeared":
            owned_git(cwd, "update-ref", "-d", REF, first.oid)
            return gitsafe_run.execute(args, cwd, **kwargs)
        gitsafe_run.execute(args, cwd, **kwargs)
        raise gitsafe.GitError("untrusted", code="git_timeout")

    calls = trace_effects(monkeypatch, request, interrupt)
    with pytest.raises(team.LeaseRefused) as caught:
        renew(request) if operation == "renew" else claim(request, now=20)
    terminal = request.journal.read().rows[-1]
    assert terminal["status"] == "unknown"
    expected = terminal["expected_new"] if change == "lost" else None
    assert terminal["observed"] == caught.value.current == expected
    assert caught.value.reason == ("unresolved" if change == "lost" else "stale")
    assert not request.journal.reconcile("docs", lambda _: pytest.fail("terminal request reobserved"))
    with refused("unresolved", expected, "next"):
        claim(replace(attempt, request_id="again"), now=40)
    assert len(calls) == 2


def test_expires_during_admission(attempt, monkeypatch):
    first = claim(attempt)
    clock = SimpleNamespace(time=lambda: 11)

    class DelayedJournal(team_gitops.GitOpsJournal):
        @contextmanager
        def admission(self):
            with super().admission() as held:
                clock.time = lambda: 20
                yield held

    monkeypatch.setattr(team_lease_cas, "GitOpsJournal", DelayedJournal)
    attempt = replace(attempt, journal=DelayedJournal(attempt.journal.common_dir))
    monkeypatch.setattr(team, "time", clock)
    request = replace(attempt, expected_old=first.oid, op="lease_renew", request_id="renew")
    with refused("expired", first.oid):
        renew(request, now=None)
    assert len(attempt.journal.read().rows) == 2


def test_warning_after_commit(attempt, monkeypatch):
    def fail(*args):
        return OSError("event unavailable")

    monkeypatch.setattr(team, "events", SimpleNamespace(try_append=fail))
    result = claim(attempt)
    assert result.warnings == ("event not recorded: event unavailable",)
    assert attempt.journal.read().rows[-1]["status"] == "done"
    assert gitsafe.read_ref(attempt.root, REF) == result.oid


def test_receipt_alone_selects_one_attempt(attempt, monkeypatch):
    journal = attempt.journal
    oid = gitsafe.write_blob(attempt.root, b"object")
    calls = []

    def reject(args, cwd, **kwargs):
        if args[0] != "update-ref":
            return gitsafe_run.execute(args, cwd, **kwargs)
        calls.append(args)
        return SimpleNamespace(returncode=1, stderr=b"untrusted")

    monkeypatch.setattr(gitsafe, "gitsafe_run", SimpleNamespace(**{**vars(gitsafe_run), "execute": reject}))
    with journal.record_intent(op=attempt.op, lane="docs", actor=attempt.actor, request_id="probe",
                               expected_old=None, expected_new=oid) as receipt:
        effects = dict(effect_fds=receipt.inheritable_fds(), worktree_root=attempt.root)
        with pytest.raises(gitsafe.RefNameError):
            gitsafe.update_ref(attempt.root, "refs/heads/lane/docs", oid, None, **effects)
        with pytest.raises(gitsafe.GitError) as error:
            gitsafe.update_ref(attempt.root, REF, oid, None, **effects)
        assert error.value.code == "ref_update_failed"
    assert calls == [["update-ref", "--no-deref", "-z", "--stdin"]]


def test_binding_and_census(attempt):
    old = claim(attempt)
    new = replace(attempt, expected_old=old.oid, request_id="next")
    for change in (dict(owner="another"), dict(branch="lane/elsewhere")):
        with refused("foreign", old.oid):
            claim(new, now=21, **change)
    with refused("taken", old.oid):
        claim(new)
    team.claim(new.root, "other", ["docs/**"], now=21)
    with refused("expired", old.oid):
        renew(replace(new, op="lease_renew"), now=21)
    with refused("overlap", old.oid):
        claim(new, now=21)
    gitsafe.update_ref(new.root, team.lane_ref("broken"), gitsafe.write_blob(new.root, b"invalid"), None)
    with refused("unreadable", old.oid):
        claim(new, now=21)
    assert len(new.journal.read().rows) == 2
    assert team.event_counts(new.root)["denials"] == 0


@pytest.mark.parametrize("operation", ["renew", "reclaim"])
@pytest.mark.parametrize("stored,asked", [
    ("refs/heads/lane/docs", "lane/docs"), ("refs/heads/lane/docs", "refs/heads/lane/docs"),
    ("lane/docs", "refs/heads/lane/docs"), (None, None)])
def test_ordinary_lease_keeps_its_branch(attempt, operation, stored, asked):
    old = team.claim(attempt.root, "docs", ["docs/**"], owner="writer@local", branch=stored, ttl_s=10, now=10)
    assert old.lease.branch == stored
    attempt = replace(attempt, expected_old=old.oid, op="lease_renew" if operation == "renew" else "lease_claim")
    new = renew(attempt) if operation == "renew" else claim(attempt, now=21, branch=asked)
    assert (new.previous, new.lease.gen, gitsafe.read_ref(attempt.root, REF)) == (old.oid, 2, new.oid)
    assert new.lease.branch == (stored if operation == "renew" else asked and "lane/docs")
    assert [row["kind"] for row in attempt.journal.read().rows] == ["intent", "result"]


@pytest.mark.parametrize("operation", ["renew", "reclaim"])
@pytest.mark.parametrize("stored", ["refs/tags/v1", "refs/remotes/origin/main", "HEAD", "refs/heads/HEAD",
                                    "refs/heads/refs/heads/lane/docs", "refs/heads/two", None])
def test_ordinary_lease_of_another_branch(attempt, operation, stored):
    old = team.claim(attempt.root, "docs", ["docs/**"], owner="writer@local", branch=stored, ttl_s=10, now=10)
    attempt = replace(attempt, expected_old=old.oid, op="lease_renew" if operation == "renew" else "lease_claim")
    if operation == "renew" and stored in ("refs/heads/two", None):
        assert renew(attempt).lease.branch == stored
        return
    with refused("foreign", old.oid):
        renew(attempt) if operation == "renew" else claim(attempt, now=21)
    assert gitsafe.read_ref(attempt.root, REF) == old.oid and not attempt.journal.read().rows


@pytest.mark.parametrize("owner,branch", [
    ("writer@local", "1234567890abcdef1234567890abcdef12345678"),
    ("writer@local", "refs/heads/1234567890abcdef1234567890abcdef12345678"),
    ("writer@local", "refs/tags/1234567890abcdef1234567890abcdef12345678"),
    ("writer@local", "refs/remotes/1234567890abcdef1234567890abcdef12345678"),
    ("1234567890abcdef1234567890abcdef12345678", "refs/tags/v1")])
def test_label_screen_answers_first(attempt, owner, branch):
    old = team.claim(attempt.root, "docs", ["docs/**"], owner="writer@local", ttl_s=10, now=10)
    row = json.loads(gitsafe.read_object(attempt.root, old.oid, team.MAX_LEASE_BYTES))
    oid = gitsafe.write_blob(attempt.root, json.dumps({**row, "owner": owner, "branch": branch}).encode())
    gitsafe.update_ref(attempt.root, REF, oid, old.oid)
    attempt = replace(attempt, expected_old=oid, op="lease_renew")
    for request in (attempt, None):
        with pytest.raises(team.TeamUsageError, match=r"\Aopaque_label\Z") as caught:
            team.renew(attempt.root, "docs", oid, now=11, attempt=request)
        assert caught.value.code == "opaque_label"
    assert gitsafe.read_ref(attempt.root, REF) == oid and not attempt.journal.read().rows


def test_malformed_inputs(attempt):
    for fields in (dict(actor="owner@host"), dict(actor=42), dict(request_id="bad\n"),
                   dict(op="lease_renew"), dict(op=[]), dict(expected_old="a" * 39),
                   dict(expected_old=False), dict(journal=None), dict(root=str(attempt.root)),
                   dict(journal=team_gitops.GitOpsJournal(attempt.root.parent))):
        with pytest.raises(team.TeamUsageError):
            claim(replace(attempt, **fields))
    with pytest.raises(team.TeamUsageError):
        team.renew(attempt.root, "docs", "a" * 40, attempt=replace(attempt, op="lease_renew"))
    for change in (dict(now=-1), dict(ttl_s=False), dict(paths=["../x"]), dict(branch="refs/tags/x")):
        with pytest.raises(team.TeamUsageError):
            claim(attempt, **change)
    with pytest.raises(team.TeamUsageError):
        team.claim(attempt.root, "docs", ["docs/**"], attempt=object())
    assert not (attempt.journal.common_dir / "aegis").exists()
    assert gitsafe.read_ref(attempt.root, REF) is None


def test_pending_and_unknown_block_other_ids(attempt):
    journal = attempt.journal
    with journal.record_intent(op=attempt.op, lane="docs", actor=attempt.actor, request_id="previous",
                               expected_old=None, expected_new="f" * 40) as receipt:
        with refused("unresolved", None, "previous"):
            claim(attempt)
        journal.record_result("previous", "unknown", observed="a" * 40, receipt=receipt)
    with refused("unresolved", None, "previous"):
        claim(attempt)
    assert len(journal.read().rows) == 2


def test_unsupported_effect_platform(repo, monkeypatch):
    monkeypatch.setattr(gitops_fds, "descriptor_supported", lambda: False)
    with refused("unresolved", None, "start"):
        claim(request_for(repo))
    assert gitsafe.read_ref(repo, REF) is None


@pytest.mark.parametrize("strict", [True, False])
def test_custody_pair_before_process(repo, monkeypatch, strict):
    def unexpected(*args, **kwargs):
        pytest.fail("unexpected Git process")

    monkeypatch.setattr(gitsafe, "run", unexpected)
    with gitsafe.custody(scratch=repo.parent, strict_lane=strict):
        for fds, root in [((), None), (None, repo)] + ([((), repo)] if strict else []):
            for writer, args in [(gitsafe.write_blob, (b"data",)), (gitsafe.update_ref, (REF, "a" * 40, None))]:
                with pytest.raises(gitsafe.GitError) as caught:
                    writer(repo, *args, effect_fds=fds, worktree_root=root)
                assert caught.value.code == "invalid_custody"


def test_ordinary_lease_semantics(repo):
    first = team.claim(repo, "docs", ["docs/**"], ttl_s=1, now=1)
    late = team.renew(repo, "docs", first.oid, now=2)
    assert late.lease.claim_id != first.lease.claim_id
    with pytest.raises(team.LeaseRefused, match="overlap"):
        team.claim(repo, "other", ["docs/**"], now=2)
    with pytest.raises(team.TeamUsageError, match="whitespace"):
        team.claim(repo, "other", ["a b"])
    legacy = json.loads(gitsafe.read_object(repo, late.oid, team.MAX_LEASE_BYTES))
    legacy["paths"] = ["a b"]
    oid = gitsafe.write_blob(repo, json.dumps(legacy).encode())
    gitsafe.update_ref(repo, REF, oid, late.oid)
    with pytest.raises(team.LeaseRefused, match="legacy_paths"):
        team.renew(repo, "docs", oid)
    assert team.event_counts(repo)["denials"] == 1
