"""Ordered custody refusals through the public precondition boundary."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import tempfile
from threading import Event
from types import SimpleNamespace

import pytest

from aegis_core import gitsafe, gitsafe_run, team, team_git, team_gitops, team_qualify, team_queue
from aegis_core import team_custody_checks as checks
from aegis_core import storage_confined, team_lease_custody
from aegis_core.errors import AegisValidationError
from tests.conftest import symlink_or_skip
from tests.helpers_team_git import IDENTITY, copied_rig, make_store, rig_template, state
from tests.helpers_team_git import owned_git as git


@pytest.fixture
def rig(tmp_path, rig_template):
    with copied_rig(rig_template, tmp_path) as candidate:
        yield candidate


def run(rig, **changes):
    return checks.check_preconditions(rig.store, **{**rig.options, **changes})


def refusal(rig, code, **changes):
    before = state(rig)
    with pytest.raises(checks.CustodyRefused) as caught:
        run(rig, **changes)
    assert caught.value.code == code
    assert str(caught.value) == checks.REFUSALS[code]
    assert set(caught.value.next_action) == {"actor", "command"}
    assert state(rig) == before
    return caught.value


def test_success_and_retry_preserve_shared_bytes(rig, rig_template, tmp_path):
    # A test borrows repository bytes, never the builder's populated private index.
    assert git(rig.repo, "ls-files", "--stage", env=rig.store.env) == b""
    before = state(rig)
    assert run(rig) == rig.options["tested_tree"]
    assert run(rig) == rig.options["tested_tree"]
    assert state(rig) == before
    with copied_rig(rig_template, tmp_path / "sibling") as sibling:
        assert state(sibling) == before
        assert sibling.store is not rig.store and sibling.store.scratch != rig.store.scratch
        assert git(sibling.repo, "ls-files", "--stage", env=sibling.store.env) == b""
        with ThreadPoolExecutor(max_workers=2) as pool:
            assert list(pool.map(run, (rig, sibling))) == [rig_template.tree, rig_template.tree]
        team.transfer(sibling.repo, "work", expect=sibling.lease.oid, owner="team-2", now=102)
        refusal(sibling, "lease_not_live")
        refusal(sibling, "lease_not_live")
        assert run(rig) == rig.options["tested_tree"]
        assert state(rig) == before
        assert state(rig_template) == rig_template.baseline
    with pytest.raises(team_git.GitRefusal) as caught:
        team_git.ref_oid(sibling.store, "refs/aegis/lanes/work")
    assert caught.value.code == "store_closed"


@pytest.mark.parametrize("changes", [{"now": 160}, {"owner": "another-team"}, {"lane": "missing"},
                                      {"lane": "../invalid"}, {"owner": None}])
def test_lease_is_first_and_retry_is_effect_free(rig, changes):
    refusal(rig, "lease_not_live", message="bad\0", read_branch=lambda: None, **changes)
    assert run(rig) == rig.options["tested_tree"]


def test_branch_mismatch_precedes_head_and_has_resume_action(rig):
    error = refusal(rig, "branch_mismatch", read_branch=lambda: "other", expected_head=None)
    assert error.next_action == {"actor": "implementer", "command": "lane resume work"}


def replace_lease_branch(rig, branch):
    team.release(rig.repo, "work", expect=rig.lease.oid)
    rig.lease = team.claim(rig.repo, "work", ["/src/**", "/shared.txt"], owner="team-1",
                          branch=branch, now=100, ttl_s=60).lease


def test_full_branch_lease_success_retry_and_concurrent_reads(rig, rig_template, tmp_path):
    replace_lease_branch(rig, "refs/heads/lane/work")
    before = state(rig)
    assert run(rig) == rig.options["tested_tree"]
    assert run(rig) == rig.options["tested_tree"]
    with copied_rig(rig_template, tmp_path / "sibling") as sibling:
        with ThreadPoolExecutor(max_workers=2) as pool:
            assert list(pool.map(run, (rig, sibling))) == [rig_template.tree, rig_template.tree]
        assert state(sibling) == rig_template.baseline
    assert state(rig) == before


@pytest.mark.parametrize("branch", ["refs/remotes/origin/lane/work", "refs/tags/lane/work",
                                   "HEAD", "refs/heads/HEAD", None, "lane/other"],
                         ids=["remote", "tag", "head", "heads-head", "missing", "other"])
def test_nonlocal_or_different_lease_branch_refuses_before_head(rig, branch):
    replace_lease_branch(rig, branch)
    for _ in range(2):
        error = refusal(rig, "branch_mismatch", expected_head=None)
        assert error.next_action == {"actor": "implementer", "command": "lane resume work"}
    replace_lease_branch(rig, "refs/heads/lane/work")
    assert run(rig) == rig.options["tested_tree"]


@pytest.mark.parametrize("branch", ["refs/remotes/origin/lane/work", "refs/tags/lane/work", "HEAD"],
                         ids=["remote", "tag", "head"])
def test_matching_nonlocal_branch_labels_still_refuse(rig, branch):
    replace_lease_branch(rig, branch)
    refusal(rig, "branch_mismatch", read_branch=lambda: branch, expected_head=None)


def test_custody_uses_public_git_input_validators(rig, monkeypatch):
    calls = []
    def oid(value):
        calls.append("oid")
        return team_git.validate_oid(value)
    def message(value):
        calls.append("message")
        return team_git.validate_message(value)
    assert {"validate_oid", "validate_message"} <= set(team_git.__all__)
    monkeypatch.setattr(checks, "team_git", SimpleNamespace(
        **{**vars(team_git), "validate_oid": oid, "validate_message": message}))
    assert run(rig) == rig.options["tested_tree"]
    assert calls == ["oid", "oid", "message"]


def test_queue_and_custody_use_public_local_branch_grammar(rig, monkeypatch):
    calls = []
    def branch(value):
        calls.append(value)
        return team.normalize_branch(value)
    assert "normalize_branch" in team.__all__
    adapter = SimpleNamespace(**{**vars(team), "normalize_branch": branch})
    monkeypatch.setattr(checks, "team", adapter)
    monkeypatch.setattr(team_queue, "team", adapter)
    assert team_queue.normalize_branch("refs/heads/lane/work") == "lane/work"
    assert run(rig) == rig.options["tested_tree"]
    assert calls == ["refs/heads/lane/work", "lane/work", "lane/work"]


@pytest.mark.parametrize("value", ["a" * 40, "0" * 64, "A" * 40, "a" * 39 + "\n",
                                  "g" * 64, "a" * 65, None, b"a" * 40],
                         ids=["sha1", "sha256", "uppercase", "newline", "nonhex", "size", "none", "bytes"])
def test_public_object_id_grammar(value):
    if type(value) is str and value in ("a" * 40, "0" * 64):
        assert team_git.validate_oid(value) == value
    else:
        with pytest.raises(team_git.GitRefusal) as caught:
            team_git.validate_oid(value)
        assert caught.value.code == "invalid_oid"


@pytest.mark.parametrize("value", [None, "b" * 40, "x" * 100000, ["a"]],
                         ids=["missing", "stale", "oversized", "wrong-type"])
def test_expected_head_mismatch_precedes_tree(rig, value):
    refusal(rig, "head_mismatch", expected_head=value, tested_tree=None)


def test_worktree_change_refuses_before_qualification_and_retry_recovers(rig):
    (rig.repo / "src/a.py").write_bytes(b"untested\n")
    refusal(rig, "tree_mismatch", required_legs=())
    (rig.repo / "src/a.py").write_bytes(b"tested\n")
    assert run(rig) == rig.options["tested_tree"]


def qualify_current(rig):
    tree = team_git.snapshot_tree(rig.store)
    item = team_qualify.QualificationResult(tree, "unit", rig.options["expected_head"], "run-2", True)
    team_qualify.record_pass(rig.store, item, expected=None, identity=IDENTITY,
                            journal=team_gitops.GitOpsJournal(rig.repo / ".git"),
                            lane="work", request_id="pass-2", actor="custodian")
    rig.options["tested_tree"] = tree


@pytest.mark.parametrize("change", ["addition", "rename", "deletion"])
def test_actual_snapshot_diff_covers_new_renamed_and_deleted_paths(rig, change):
    if change == "addition":
        (rig.repo / "outside.py").write_bytes(b"untracked\n")
    elif change == "rename":
        (rig.repo / "src/a.py").rename(rig.repo / "outside.py")
    else:
        (rig.repo / "src/a.py").unlink()
    qualify_current(rig)
    if change == "deletion":
        before = state(rig)
        assert run(rig) == rig.options["tested_tree"]
        assert state(rig) == before
    else:
        assert refusal(rig, "path_outside_lease").path == "outside.py"


def test_corrupt_pass_is_not_qualification(rig):
    ref = team_qualify.qualification_ref(rig.options["tested_tree"], "unit")
    old = git(rig.repo, "rev-parse", ref).decode().strip()
    git(rig.repo, "update-ref", ref, rig.options["expected_head"])
    refusal(rig, "not_qualified")
    git(rig.repo, "update-ref", ref, old)
    assert run(rig) == rig.options["tested_tree"]


def test_snapshot_path_failure_is_typed_and_retryable(rig):
    held = rig.repo.parent / "held"
    (rig.repo / "src").rename(held)
    symlink_or_skip(held, rig.repo / "src", target_is_directory=True)
    refusal(rig, "tree_mismatch")
    (rig.repo / "src").unlink()
    held.rename(rig.repo / "src")
    assert run(rig) == rig.options["tested_tree"]


@pytest.mark.parametrize("legs", [(), ("missing",), ("unit", "unit"), ("unit", "missing"), None])
def test_exact_tree_pass_required_before_scope(rig, legs):
    refusal(rig, "not_qualified", required_legs=legs, read_paths=lambda old, new: ("outside",))


@pytest.mark.parametrize("path,code", [("outside.py", "path_outside_lease"),
                                      ("src/private.py", "path_outside_team")])
def test_scope_is_intersection_and_reports_safe_path(rig, path, code):
    policy = team.TeamPolicy(shared=("shared.txt",), lanes={"work": ("src/a.py",)})
    error = refusal(rig, code, read_paths=lambda old, new: (path,), read_policy=lambda: policy,
                    message="bad\0")
    assert error.path == path
    assert run(rig) == rig.options["tested_tree"]


def test_shared_policy_path_still_needs_lease(rig):
    assert run(rig, read_paths=lambda old, new: ("shared.txt",)) == rig.options["tested_tree"]
    refusal(rig, "path_outside_lease", read_paths=lambda old, new: ("other-shared.txt",),
            read_policy=lambda: team.TeamPolicy(shared=("other-shared.txt",)))


@pytest.mark.parametrize("path", ["../src/a.py", "/src/a.py", "src/../a.py", "src//a.py",
                                 "src/./a.py", "src\\a.py", "src/a\0.py", "x" * 4097, None],
                         ids=["climb", "absolute", "inner-climb", "empty-component", "dot-component",
                              "backslash", "nul", "oversized", "wrong-type"])
def test_malformed_changed_paths_refuse_without_echo(rig, path):
    error = refusal(rig, "invalid_paths", read_paths=lambda old, new: (path,))
    assert error.path is None


def test_path_list_bound_precedes_iteration(rig):
    class LargeList(list):
        def __iter__(self):
            pytest.fail("oversized list was iterated")
    refusal(rig, "invalid_paths", read_paths=lambda old, new: LargeList(["src/a.py"] * 10001))


@pytest.mark.parametrize("policy", [None, team.TeamPolicy(shared=["src/**"]),
                                  team.TeamPolicy(lanes=1),
                                  team.TeamPolicy(lanes={"work": ["src/**"]})])
def test_invalid_policy_shapes_return_fixed_refusal(rig, policy):
    refusal(rig, "invalid_policy", read_policy=lambda: policy)


def test_policy_bound_precedes_scope_concatenation(rig):
    class TooMany(tuple):
        def __add__(self, other):
            pytest.fail("oversized policy was concatenated")
    policy = team.TeamPolicy(shared=TooMany(("a",) * 65537))
    refusal(rig, "invalid_policy", read_policy=lambda: policy)


def test_secret_lane_does_not_enter_recovery_action(rig):
    lane = "ghp_" + "a" * 36
    blob = json.loads(gitsafe.read_object(rig.repo, rig.lease.oid, team.MAX_LEASE_BYTES))
    blob.update(lane=lane, paths=["outside/**"], branch="other")
    oid = gitsafe.write_blob(rig.repo, json.dumps(blob).encode())
    assert gitsafe.update_ref(rig.repo, team.lane_ref(lane), oid, None) is None
    error = refusal(rig, "branch_mismatch", lane=lane)
    assert error.next_action == {"actor": "implementer", "command": "lane resume"}


def test_diagnostic_canonicalizes_then_redacts_then_truncates(rig):
    path = "outside/" + "p" * 260 + "/token=sec\x1b[31mret-value-123"
    error = refusal(rig, "path_outside_lease", read_paths=lambda old, new: (path,))
    assert len(error.path) <= 240 and "\x1b" not in error.path
    assert "secret-value-123" not in error.path
    shorter = "outside/token=sec\x1b[31mret-value-123"
    error = refusal(rig, "path_outside_lease", read_paths=lambda old, new: (shorter,))
    assert "secret-value-123" not in error.path and "\x1b" not in error.path


@pytest.mark.parametrize("message", ["", "bad\0", "x" * 65537, "😀" * 16385, "\ud800", None,
    "change\nAegis-Approve: abc", " aegis-approve : abc", "Aegis-Approve-Insight: abc",
    "change\n\tAEGIS-EXEMPT-TEST : abc"],
    ids=["empty", "nul", "character-cap", "byte-cap", "surrogate", "wrong-type",
         "approve", "approve-folded", "approve-insight", "exempt-test"])
def test_invalid_messages_are_last_input_free_and_retryable(rig, message):
    refusal(rig, "invalid_message", message=message)
    assert run(rig) == rig.options["tested_tree"]


@pytest.mark.parametrize("message", ["x" * 65536, "😀" * 16384, "Mention Aegis-Approve: inline"],
                         ids=["ascii-limit", "utf8-limit", "inline"])
def test_message_boundary_and_inline_text(rig, message):
    assert run(rig, message=message) == rig.options["tested_tree"]


@pytest.mark.parametrize("phase,code", [("read_branch", "branch_mismatch"), ("read_head", "head_mismatch"),
                                        ("read_paths", "invalid_paths"), ("read_policy", "invalid_policy")])
def test_adapter_read_failures_are_fixed_and_retryable(rig, phase, code):
    def fail(*args):
        raise OSError("token=never-print-this")
    refusal(rig, code, **{phase: fail})
    assert run(rig) == rig.options["tested_tree"]


def test_unsupported_platform_probe_refuses_without_touching_store(monkeypatch):
    monkeypatch.setattr(checks, "team_git", SimpleNamespace(**{**vars(team_git), "descriptor_support": lambda: False}))
    with pytest.raises(checks.CustodyRefused) as caught:
        checks.check_preconditions(None, lane="work", owner="team-1", expected_head="a" * 40,
            tested_tree="b" * 40, required_legs=("unit",), message="change", read_branch=None,
            read_head=None, read_paths=None, read_policy=None)
    assert caught.value.code == "unsupported_platform"
    assert str(caught.value) == checks.REFUSALS["unsupported_platform"]


def test_concurrent_lease_transfer_is_seen_on_next_check(rig):
    entered, transferred = Event(), Event()
    def transfer():
        assert entered.wait(10)
        team.transfer(rig.repo, "work", expect=rig.lease.oid, owner="team-2", now=102)
        transferred.set()
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(transfer)
        assert run(rig) == rig.options["tested_tree"]
        entered.set()
        assert transferred.wait(10)
        future.result(timeout=10)
    refusal(rig, "lease_not_live")


def test_concurrent_worktree_edit_is_not_qualified(rig):
    edited = Event()
    def edit():
        (rig.repo / "src/a.py").write_bytes(b"concurrent change\n")
        edited.set()
    def head():
        with ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(edit).result(timeout=10)
        assert edited.wait(10)
        return rig.options["expected_head"]
    # The edit is external to the precondition call; capture zero-effects after it.
    head()
    refusal(rig, "tree_mismatch", read_head=head)


@pytest.mark.parametrize("case", ["live", "other-owner", "expired", "missing"])
def test_lease_lookup_never_executes_worktree_git_with_cold_cache(rig, case):
    # rig's make_store guard precedes the POSIX executable and mode operations.
    marker = rig.repo.parent / "planted-git-ran"
    programs = rig.repo / "bin"
    programs.mkdir()
    planted = programs / "git"
    planted.write_text("#!/bin/sh\nprintf ran > " + shlex.quote(str(marker)) + "\n", encoding="utf-8")
    planted.chmod(0o755)
    exclude = rig.repo / ".git" / "info" / "exclude"
    exclude.write_text(exclude.read_text(encoding="utf-8") + "\n/bin/\n", encoding="utf-8")
    environment = dict(os.environ, PATH=str(programs) + os.pathsep + os.environ["PATH"])
    # A fresh isolated process starts with a cold ordinary lookup cache. Only
    # its environment contains the hostile PATH; no parent globals are patched.
    script = """
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from aegis_core import team, team_git, team_custody_checks as checks
repo, scratch, head, tree, case = sys.argv[2:]
outcomes = []
with team_git.GitStore(Path(repo), Path(scratch)) as store:
    for _ in range(2):
        try:
            result = checks.check_preconditions(
                store, lane="absent" if case == "missing" else "work",
                owner="other-team" if case == "other-owner" else "team-1",
                expected_head=head, tested_tree=tree, required_legs=("unit",),
                message="Implement work", now=160 if case == "expired" else 101,
                read_branch=lambda: "lane/work", read_head=lambda: head,
                read_paths=lambda old, new: ("src/a.py",),
                read_policy=lambda: team.TeamPolicy(lanes={"work": ("src/**",)}))
        except checks.CustodyRefused as exc:
            outcomes.append(exc.code)
        else:
            outcomes.append(result)
print(json.dumps(outcomes))
"""
    before = state(rig)
    with tempfile.TemporaryDirectory(dir=rig.repo.parent) as scratch:
        (Path(scratch) / "objects").mkdir(mode=0o700)
        child = subprocess.run(
            [sys.executable, "-I", "-c", script, str(Path(__file__).resolve().parents[3]),
             str(rig.repo), scratch, rig.options["expected_head"], rig.options["tested_tree"], case],
            env=environment, capture_output=True, text=True, timeout=30)
    assert not marker.exists(), "the lease check executed the worktree's planted git"
    assert state(rig) == before
    assert child.returncode == 0, child.stderr
    expected = rig.options["tested_tree"] if case == "live" else "lease_not_live"
    assert json.loads(child.stdout) == [expected, expected]


def test_ref_oid_observes_only_the_requested_ref_and_retains_lease_record(rig, monkeypatch):
    foreign = git(rig.repo, "hash-object", "-w", "--stdin", data=b"not a lease").decode().strip()
    git(rig.repo, "update-ref", "refs/aegis/lanes/work-other", foreign)
    calls = []
    original = gitsafe_run.LaneRunner.run
    def observed(runner, args, *rest, **kwargs):
        calls.append(tuple(args))
        return original(runner, args, *rest, **kwargs)
    monkeypatch.setattr(gitsafe_run.LaneRunner, "run", observed)
    before = state(rig)
    oid = team_git.ref_oid(rig.store, "refs/aegis/lanes/work")
    assert oid == rig.lease.oid
    lease = team.parse_lease(rig.store.object(oid, "blob", max_bytes=team.MAX_LEASE_BYTES), "work", oid)
    assert lease.oid == rig.lease.oid and lease.lane == "work" and lease.owner == "team-1"
    assert lease.expired(160) and not lease.expired(101)
    assert [args[-1] for args in calls if args[0] == "for-each-ref"] == ["refs/aegis/lanes/work"]
    assert state(rig) == before


@pytest.mark.parametrize("ref", [None, "../untrusted", "refs/aegis/" + "x" * 241, 1,
                                "HEAD", "refs/aegis/has\nnewline"],
                         ids=["missing", "traversal", "oversized", "wrong-type", "head", "multiline"])
def test_ref_oid_refuses_invalid_name_before_git(rig, monkeypatch, ref):
    def forbidden(*args, **kwargs):
        pytest.fail("invalid ref reached the Git process boundary")
    monkeypatch.setattr(gitsafe_run.LaneRunner, "run", forbidden)
    before = state(rig)
    with pytest.raises(team_git.GitRefusal) as caught:
        team_git.ref_oid(rig.store, ref)
    assert caught.value.code == "ref_unreadable"
    assert str(caught.value) == "Lane Git operation refused: ref_unreadable"
    assert state(rig) == before


@pytest.mark.parametrize("kind", ["malformed", "wrong-lane", "oversized", "missing-object"])
def test_unreadable_selected_lease_refuses_and_retry_reads_restored_record(rig, kind):
    data = b"not-json"
    if kind == "wrong-lane":
        row = json.loads(git(rig.repo, "cat-file", "blob", rig.lease.oid))
        row["lane"] = "other"
        data = json.dumps(row).encode()
    elif kind == "oversized":
        data = b"x" * (team.MAX_LEASE_BYTES + 1)
    bad = git(rig.repo, "hash-object", "-w", "--stdin", data=data).decode().strip()
    git(rig.repo, "update-ref", "refs/aegis/lanes/work", bad)
    if kind == "missing-object":
        (rig.repo / ".git" / "objects" / bad[:2] / bad[2:]).unlink()
    refusal(rig, "lease_not_live", read_branch=lambda: None, message="bad\0")
    git(rig.repo, "update-ref", "refs/aegis/lanes/work", rig.lease.oid)
    assert run(rig) == rig.options["tested_tree"]


def test_lease_transport_failure_is_fixed_and_retryable(rig, monkeypatch):
    original = gitsafe_run.LaneRunner.run
    def fail_ref(runner, args, *rest, **kwargs):
        if args[0] == "for-each-ref":
            raise gitsafe.GitError("token=never-echo-this", code="ref_unreadable")
        return original(runner, args, *rest, **kwargs)
    monkeypatch.setattr(gitsafe_run.LaneRunner, "run", fail_ref)
    refusal(rig, "lease_not_live", read_branch=lambda: None, message="bad\0")
    monkeypatch.setattr(gitsafe_run.LaneRunner, "run", original)
    assert run(rig) == rig.options["tested_tree"]


@pytest.mark.parametrize("moment", [101, 160])
def test_default_clock_and_injected_time_use_the_same_expiry_boundary(rig, monkeypatch, moment):
    monkeypatch.setattr(checks, "time", SimpleNamespace(time=lambda: moment))
    if moment == 101:
        before = state(rig)
        assert run(rig, now=None) == run(rig, now=moment) == rig.options["tested_tree"]
        assert state(rig) == before
    else:
        refusal(rig, "lease_not_live", now=None)
        refusal(rig, "lease_not_live", now=moment)


def test_ref_oid_requires_an_active_store(rig):
    before = state(rig)
    inactive = team_git.GitStore(rig.repo, rig.store.scratch)
    with pytest.raises(team_git.GitRefusal) as caught:
        team_git.ref_oid(inactive, "refs/aegis/lanes/work")
    assert caught.value.code == "store_closed"
    assert state(rig) == before


@pytest.mark.parametrize("ref", ["refs/heads/topic", "refs/tags/release", "refs/remotes/origin/topic"])
def test_ref_oid_reads_generic_namespaces_without_shared_effects(rig, ref):
    git(rig.repo, "update-ref", ref, rig.options["expected_head"])
    before = state(rig)
    assert team_git.ref_oid(rig.store, ref) == rig.options["expected_head"]
    assert team_git.ref_oid(rig.store, ref) == rig.options["expected_head"]
    assert state(rig) == before


def test_ref_oid_missing_ref_and_later_creation_are_fresh_observations(rig):
    ref = "refs/aegis/new-observation"
    before = state(rig)
    assert team_git.ref_oid(rig.store, ref) is None
    assert state(rig) == before
    git(rig.repo, "update-ref", ref, rig.options["expected_head"])
    before = state(rig)
    assert team_git.ref_oid(rig.store, ref) == rig.options["expected_head"]
    assert state(rig) == before


@pytest.mark.parametrize("length", [240, 241])
def test_ref_oid_enforces_ref_length_boundary(rig, length):
    prefix = "refs/aegis/"
    ref = prefix + "x" * (length - len(prefix))
    before = state(rig)
    if length == 240:
        assert team_git.ref_oid(rig.store, ref) is None
    else:
        with pytest.raises(team_git.GitRefusal) as caught:
            team_git.ref_oid(rig.store, ref)
        assert caught.value.code == "ref_unreadable"
    assert state(rig) == before


def test_ref_oid_os_failure_has_fixed_code_and_retry(rig, monkeypatch):
    original = gitsafe_run.LaneRunner.run
    def fail_ref(runner, args, *rest, **kwargs):
        if args[0] == "for-each-ref":
            raise OSError("token=never-echo-this")
        return original(runner, args, *rest, **kwargs)
    monkeypatch.setattr(gitsafe_run.LaneRunner, "run", fail_ref)
    before = state(rig)
    with pytest.raises(team_git.GitRefusal) as caught:
        team_git.ref_oid(rig.store, "refs/aegis/lanes/work")
    assert caught.value.code == "ref_unreadable"
    assert str(caught.value) == "Lane Git operation refused: ref_unreadable"
    assert state(rig) == before
    monkeypatch.setattr(gitsafe_run.LaneRunner, "run", original)
    assert team_git.ref_oid(rig.store, "refs/aegis/lanes/work") == rig.lease.oid
    assert state(rig) == before


@pytest.mark.parametrize("kind", ["never-entered", "closed"])
def test_inactive_store_refuses_before_any_reader_or_git(rig, monkeypatch, kind):
    if kind == "closed":
        with make_store(rig.repo) as inactive:
            pass
    else:
        inactive = team_git.GitStore(rig.repo, rig.store.scratch)
    def forbidden(*args, **kwargs):
        pytest.fail("an inactive store reached a callback or Git read")
    original = gitsafe_run.LaneRunner.run
    monkeypatch.setattr(gitsafe_run.LaneRunner, "run", forbidden)
    before = state(rig)
    with pytest.raises(checks.CustodyRefused) as caught:
        checks.check_preconditions(inactive, **{**rig.options, "read_branch": forbidden,
            "read_head": forbidden, "read_paths": forbidden, "read_policy": forbidden})
    assert caught.value.code == "lease_not_live"
    assert str(caught.value) == checks.REFUSALS["lease_not_live"]
    assert state(rig) == before
    monkeypatch.setattr(gitsafe_run.LaneRunner, "run", original)
    assert run(rig) == rig.options["tested_tree"]


@pytest.mark.parametrize("source", ["shared", "lane"])
def test_team_policy_glob_cannot_widen_through_lease_normalization(rig, source):
    team.release(rig.repo, "work", rig.lease.oid, caller="team-1")
    rig.lease = team.claim(rig.repo, "work", ["/**"], owner="team-1",
                           branch="lane/work", now=100, ttl_s=60)
    (rig.repo / "outside").mkdir()
    (rig.repo / "outside/secret.py").write_bytes(b"new\n")
    qualify_current(rig)
    row = {"v": 1, "shared": ["/.//."]} if source == "shared" else {
        "v": 1, "lanes": {"work": ["/.//."]}}
    policy = team.parse_team(json.dumps(row).encode())
    assert (policy.shared if source == "shared" else policy.lanes["work"]) == (".//.",)
    error = refusal(rig, "path_outside_team", read_policy=lambda: policy)
    assert error.path == "outside/secret.py"
    before = state(rig)
    assert run(rig, read_policy=lambda: team.TeamPolicy(shared=("**",))) == rig.options["tested_tree"]
    assert state(rig) == before


@pytest.mark.parametrize("kind", ["second-iteration", "concurrent-clear"])
def test_path_capture_cannot_lose_outside_changes_after_validation(rig, kind):
    (rig.repo / "outside.py").write_bytes(b"new\n")
    qualify_current(rig)
    expected = ("src/a.py", "outside.py")
    class Once(list):
        iterations = 0
        def __iter__(self):
            self.iterations += 1
            return super().__iter__() if self.iterations == 1 else iter(())
    paths = Once(expected) if kind == "second-iteration" else list(expected)
    def policy():
        if kind == "concurrent-clear":
            with ThreadPoolExecutor(max_workers=1) as pool:
                pool.submit(paths.clear).result(timeout=10)
        return rig.policy
    error = refusal(rig, "path_outside_lease", read_paths=lambda old, new: paths, read_policy=policy)
    assert error.path == "outside.py"
    if kind == "second-iteration":
        assert paths.iterations == 1
    refusal(rig, "path_outside_lease", read_paths=lambda old, new: expected)


def test_path_capture_is_bounded_even_when_iteration_exceeds_declared_length(rig):
    count = []
    class Longer(list):
        def __iter__(self):
            for ordinal in range(team_git.MAX_PATHS + 2):
                if ordinal > team_git.MAX_PATHS:
                    pytest.fail("capture iterated past the bounded refusal slot")
                count.append(ordinal)
                yield "src/a.py"
    refusal(rig, "invalid_paths", read_paths=lambda old, new: Longer(["src/a.py"]), message="bad\0")
    assert len(count) == team_git.MAX_PATHS + 1
    assert run(rig) == rig.options["tested_tree"]


@pytest.mark.parametrize("phase", ["length", "iteration"])
def test_collection_protocol_errors_have_fixed_input_free_refusal(rig, phase):
    class Broken(list):
        def __len__(self):
            if phase == "length":
                raise ValueError("token=never-echo-this")
            return super().__len__()
        def __iter__(self):
            raise OSError("token=never-echo-this")
    refusal(rig, "invalid_paths", read_paths=lambda old, new: Broken(["src/a.py"]))
    assert run(rig) == rig.options["tested_tree"]


_DIRECTORY_ACTIONS = {
    "directory_invalid": "Supply a physical directory and a trusted owner identity.",
    "directory_owner": "Choose an executable directory owned by the run owner.",
    "directory_other_write": "Remove other write access from the executable directory.",
    "group_not_private": "Remove group write access or use the owner's private group.",
    "group_unknown": "Restore readable, consistent account records or remove group write access.",
}


def directory_refusal(info, reason, owner=141):
    with pytest.raises(AegisValidationError) as caught:
        team_lease_custody.check_executable_directory_write(info, owner_uid=owner)
    error = caught.value
    assert type(error) is AegisValidationError
    assert error.args == (reason,)
    assert str(error) == error.message == error.code == error.reason == reason
    assert error.next_action == _DIRECTORY_ACTIONS[reason]
    assert error.__cause__ is None and error.__suppress_context__ is True
    fields = (error.message, error.code, error.reason, error.next_action, str(error), repr(error))
    assert all("lookup-marker" not in field for field in fields)


def status_for(mode, uid=141, gid=273):
    return os.stat_result((mode, 0, 0, 1, uid, gid, 0, 0, 0, 0))


def user_row(name="birch", uid=141, gid=273):
    return SimpleNamespace(pw_name=name, pw_uid=uid, pw_gid=gid)


def group_row(name="birch", gid=273, members=()):
    return SimpleNamespace(gr_name=name, gr_gid=gid, gr_mem=list(members))


def account_records(name="birch", uid=141, gid=273):
    records = SimpleNamespace(user=user_row(name, uid, gid), group=group_row(name, gid),
                              users=[user_row(name, uid, gid)], groups=[group_row(name, gid)],
                              calls=[], failure=None)

    def observe(call, result):
        records.calls.append(call)
        if records.failure and call == records.failure[0]:
            raise records.failure[1]("lookup-marker")
        return result

    def reader():
        users = SimpleNamespace(getpwuid=lambda key: observe(("getpwuid", key), records.user),
                                getpwall=lambda: observe("getpwall", records.users))
        groups = SimpleNamespace(getgrgid=lambda key: observe(("getgrgid", key), records.group),
                                 getgrall=lambda: observe("getgrall", records.groups))
        return observe("modules", (users, groups))

    records.modules = reader
    return records


def accounts(monkeypatch, *args, **kwargs):
    records = account_records(*args, **kwargs)
    monkeypatch.setattr(team_lease_custody, "_account_modules", records.modules)
    return records


@pytest.mark.parametrize("name,uid,gid,mode", [
    ("birch", 141, 273, 0o775), ("elm", 582, 749, 0o775), ("birch", 141, 273, 0o2775),
    ("elm", 0, 749, 0o4775), ("birch", 141, 0, 0o1775),
], ids=["private", "different", "setgid", "setuid", "sticky"])
def test_private_program_directory(monkeypatch, name, uid, gid, mode):
    check = team_lease_custody.check_executable_directory_write
    assert "check_executable_directory_write" in team_lease_custody.__all__
    records = accounts(monkeypatch, name, uid, gid)
    records.users.insert(0, user_row("oak", 97, 85))
    records.groups.append(group_row("oak", 85, ["pine"]))
    assert check(status_for(stat.S_IFDIR | mode, uid, gid), owner_uid=uid) is None
    assert records.calls == ["modules", ("getpwuid", uid), ("getgrgid", gid), "getpwall", "getgrall"]


@pytest.mark.parametrize("info,owner", [
    (None, 141), (SimpleNamespace(st_mode=0o40755, st_uid=141, st_gid=273), 141),
    (status_for(stat.S_IFREG | 0o755), 141), (status_for(stat.S_IFLNK | 0o777), 141),
    (status_for(stat.S_IFIFO | 0o700), 141), (status_for(0o775), 141),
    (status_for(-1), 141), (status_for(0o40755 | (1 << 20)), 141),
    (status_for(1 << 32), 141), (status_for(True), 141), (status_for(None), 141),
    (status_for(0o40755, True), 141), (status_for(0o40755, -1), 141),
    (status_for(0o40755, None), 141), (status_for(0o40755, gid=True), 141),
    (status_for(0o40755, gid=-1), 141), (status_for(0o40755, gid=None), 141),
    (status_for(0o40755), True), (status_for(0o40755), -1),
    (status_for(0o40755), "141"), (status_for(0o40755), None),
], ids=["missing", "lookalike", "file", "link", "fifo", "no-kind", "negative", "extra-bit",
        "overflow", "bool-mode", "missing-mode", "bool-uid", "negative-uid", "missing-uid",
        "bool-gid", "negative-gid", "missing-gid", "bool-owner", "negative-owner",
        "string-owner", "missing-owner"])
def test_invalid_program_directory(monkeypatch, info, owner):
    records = accounts(monkeypatch)
    directory_refusal(info, "directory_invalid", owner)
    assert records.calls == []


@pytest.mark.parametrize("mode", [0o700, 0o755, 0o775, 0o777], ids=oct)
def test_program_directory_owner_first(monkeypatch, mode):
    records = accounts(monkeypatch)
    directory_refusal(status_for(stat.S_IFDIR | mode, 142), "directory_owner")
    assert records.calls == []


@pytest.mark.parametrize("mode", [0o702, 0o757, 0o777, 0o1777], ids=oct)
def test_other_write_before_accounts(monkeypatch, mode):
    records = accounts(monkeypatch)
    directory_refusal(status_for(stat.S_IFDIR | mode), "directory_other_write")
    assert records.calls == []


@pytest.mark.parametrize("mode", [0o700, 0o755, 0o1755], ids=oct)
def test_no_group_write_needs_no_accounts(monkeypatch, mode):
    records = accounts(monkeypatch)
    records.failure = ("modules", ImportError)
    info = status_for(stat.S_IFDIR | mode, gid=981)
    assert team_lease_custody.check_executable_directory_write(info, owner_uid=141) is None
    assert records.calls == []


@pytest.mark.parametrize("primary,folder,name,members", [
    (284, 273, "birch", []), (273, 284, "birch", []), (273, 273, "elm", []),
    (273, 273, "Birch", []), (273, 273, "birch", ["birch"]), (273, 273, "birch", ["elm"]),
], ids=["primary", "folder", "name", "case", "owner-member", "other-member"])
def test_group_must_be_private(monkeypatch, primary, folder, name, members):
    records = accounts(monkeypatch)
    records.user.pw_gid = primary
    records.group = group_row(name, folder, members)
    directory_refusal(status_for(0o40775, gid=folder), "group_not_private")
    expected = ["modules", ("getpwuid", 141)]
    if primary == folder:
        expected.append(("getgrgid", folder))
    assert records.calls == expected


@pytest.mark.parametrize("position", [0, 4999], ids=["first", "last"])
def test_shared_primary_group(monkeypatch, position):
    records = accounts(monkeypatch)
    records.users.extend(user_row(f"user{i}", i, 98) for i in range(1000, 5998))
    records.users.insert(position, user_row("elm", 142))
    directory_refusal(status_for(0o40775), "group_not_private")
    assert records.calls[-1] == "getgrall"


def test_successful_listing_cannot_reveal_omitted_directory_service_user(monkeypatch):
    accounts(monkeypatch)
    assert team_lease_custody.check_executable_directory_write(status_for(0o40775), owner_uid=141) is None


@pytest.mark.parametrize("user,group", [
    (user_row(uid=142), group_row()), (user_row(), group_row(gid=274)),
    (user_row(""), group_row()), (user_row("a:b"), group_row()),
    (user_row("a\0b"), group_row()), (user_row("a\rb"), group_row()),
    (user_row("a\nb"), group_row()), (user_row(None), group_row()),
    (user_row(uid=True), group_row()), (user_row(gid=-1), group_row()),
    (user_row(), group_row("")), (user_row(), group_row("a:b")),
    (user_row(), group_row(gid=True)), (user_row(), group_row(members=[None])),
    (user_row(), group_row(members=["a\nb"])), (SimpleNamespace(), group_row()),
    (user_row(), SimpleNamespace()),
    (user_row(), SimpleNamespace(gr_name="birch", gr_gid=273, gr_mem=None)),
    (user_row(), SimpleNamespace(gr_name="birch", gr_gid=273, gr_mem=())),
], ids=["wrong-uid", "wrong-gid", "empty", "colon", "nul", "cr", "lf", "non-string",
        "bool-uid", "negative-primary", "empty-group", "group-colon", "bool-gid", "member-type",
        "member-lf", "missing-user-fields", "missing-group-fields", "null-members", "tuple-members"])
def test_broken_account_lookup(monkeypatch, user, group):
    records = accounts(monkeypatch)
    records.user, records.group = user, group
    directory_refusal(status_for(0o40775), "group_unknown")
    assert "getpwall" not in records.calls


@pytest.mark.parametrize("users", [
    [], (user_row(),), [user_row("elm", 142, 274)], [user_row(), user_row()],
    [user_row(), user_row(uid=142)], [user_row(), user_row("elm")],
    [user_row(gid=274)], [user_row(), user_row("elm", 142, False)],
    [user_row(), user_row("elm", -1, 274)], [user_row(), SimpleNamespace()],
], ids=["empty", "tuple", "missing", "duplicate", "same-name", "same-id", "primary-changed",
        "bad-primary", "bad-uid", "broken-stranger"])
def test_inconsistent_user_listing(monkeypatch, users):
    records = accounts(monkeypatch)
    records.users = users
    directory_refusal(status_for(0o40775), "group_unknown")
    assert records.calls[-1] == "getpwall"


@pytest.mark.parametrize("groups", [
    [], (group_row(),), [group_row("elm", 274)], [group_row(), group_row()],
    [group_row(), group_row(gid=274)], [group_row(), group_row("elm")],
    [group_row(members=["elm"])], [group_row(), group_row("elm", 274, [""])],
    [group_row(), group_row("elm", -1)], [group_row(), SimpleNamespace()],
], ids=["empty", "tuple", "missing", "duplicate", "same-name", "same-id", "members-changed",
        "bad-member", "bad-gid", "broken-stranger"])
def test_inconsistent_group_listing(monkeypatch, groups):
    records = accounts(monkeypatch)
    records.groups = groups
    directory_refusal(status_for(0o40775), "group_unknown")


def test_broken_group_list_precedes_shared_primary(monkeypatch):
    records = accounts(monkeypatch)
    records.users.append(user_row("elm", 142))
    records.groups = []
    directory_refusal(status_for(0o40775), "group_unknown")


_ACCOUNT_CALLS = ["modules", ("getpwuid", 141), ("getgrgid", 273), "getpwall", "getgrall"]


@pytest.mark.parametrize("call", _ACCOUNT_CALLS, ids=["modules", "user", "group", "users", "groups"])
@pytest.mark.parametrize("failure", [ImportError, OSError, TimeoutError, KeyError, AttributeError,
                                     ValueError, OverflowError], ids=lambda error: error.__name__)
def test_account_error_is_fixed_and_retryable(monkeypatch, call, failure):
    records = accounts(monkeypatch)
    records.failure = (call, failure)
    info = status_for(0o40775)
    directory_refusal(info, "group_unknown")
    assert records.calls == _ACCOUNT_CALLS[:_ACCOUNT_CALLS.index(call) + 1]
    records.failure = None
    records.calls.clear()
    assert team_lease_custody.check_executable_directory_write(info, owner_uid=141) is None
    assert records.calls == _ACCOUNT_CALLS


def test_real_account_modules():
    pwd = pytest.importorskip("pwd")
    grp = pytest.importorskip("grp")
    assert team_lease_custody._account_modules() == (pwd, grp)


def test_program_directory_documents_limits():
    description = " ".join(team_lease_custody.check_executable_directory_write.__doc__.split())
    assert "access control list" in description
    assert "directory-service account" in description


def test_held_program_directory_rechecks_membership(tmp_path, monkeypatch):
    if os.name != "posix" or not storage_confined.descriptor_supported():
        pytest.skip("requires POSIX modes and held directories")
    folder = tmp_path / "programs"
    folder.mkdir()
    folder.chmod(0o775)
    owner = os.geteuid()
    with storage_confined.open_directory(None, folder, retain_ancestors=True) as held:
        before = os.fstat(held.fd)
        assert stat.S_IMODE(before.st_mode) == 0o775
        records = accounts(monkeypatch, uid=owner, gid=before.st_gid)
        check = team_lease_custody.check_executable_directory_write
        assert check(os.fstat(held.fd), owner_uid=owner) is None
        records.group.gr_mem.append("elm")
        directory_refusal(os.fstat(held.fd), "group_not_private", owner)
        records.group.gr_mem.clear()
        assert check(os.fstat(held.fd), owner_uid=owner) is None
        assert held.check() is None
        after = os.fstat(held.fd)
        assert (after.st_ino, after.st_mode) == (before.st_ino, before.st_mode)
        assert list(folder.iterdir()) == []


def test_parallel_program_checks_keep_distinct_account_observations(monkeypatch):
    private = account_records()
    shared = account_records()
    shared.users.append(user_row("elm", 142))
    started = Event()
    release = Event()

    def reader():
        if not started.is_set():
            started.set()
            assert release.wait(10)
            return private.modules()
        return shared.modules()

    monkeypatch.setattr(team_lease_custody, "_account_modules", reader)
    info = status_for(0o40775)
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(team_lease_custody.check_executable_directory_write, info, owner_uid=141)
        try:
            assert started.wait(10)
            directory_refusal(info, "group_not_private")
        finally:
            release.set()
        assert pending.result(timeout=10) is None
    assert private.calls == shared.calls == _ACCOUNT_CALLS
