"""Landing proofs exercised against independent Git history and resolved policy."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import asdict, replace
from functools import partial
import os
from pathlib import PurePosixPath
import shutil
import subprocess
from types import MappingProxyType

import pytest

from aegis_core import gitsafe, gitsafe_run, team_git, team_landing_registry as landing, team_profile
from aegis_core.merge_queue_types import Review
from tests.helpers_team_git import IDENTITY, commit as fixture_commit, make_store, queue_seed_env


def git(repo, *args, data=None, env):
    return subprocess.run(
        ["git", "-c", "commit.gpgsign=false", *args], cwd=repo, input=data, env=env,
        capture_output=True, check=True, timeout=30,
    ).stdout


commit = partial(fixture_commit, run_git=git)


def _landing(target, path, encoding, key, separator):
    document = {"policy": {"landing": {
        "target_branch": target,
        "registries": [{"path": path, "encoding": encoding, "key": key, "separator": separator}],
        "jobs": {"audit": {"marker_dir": "observations/audit", "slot": "bench", "encoding": "json_line"}},
        "required_legs": ["local-audit"], "reliable_slot": "bench", "requalify_repeats": 3,
    }}}
    return team_profile.resolve(repo=document)["profile"]["policy"]["landing"]


def _seed(tmp_path, *, encoding, separator, path, key, target):
    repo = tmp_path / encoding
    repo.mkdir()
    env = queue_seed_env(repo)
    git(repo, "init", "-q", "-b", target, env=env)
    (repo / path).parent.mkdir(exist_ok=True, parents=True)
    ref = "refs/heads/" + target
    sep = separator.encode()
    prefix = (b"comment\r\n\xff\n# BEGIN " + key.encode() + b"\n") if encoding == "line_table" else b""
    suffix = (b"# END " + key.encode() + b"\nfooter without newline") if encoding == "line_table" else b""
    def registry(*pairs):
        return prefix + b"".join(k + sep + v + b"\n" for k, v in pairs) + suffix
    seed = (b"m", b"base")
    base = commit(repo, path, registry(seed), env=env)
    tip = commit(repo, path, registry((b"b", b"tip"), seed, (b"z", b"tip")), env=env)
    git(repo, "checkout", "-qb", "reviewed", base, env=env)
    head = commit(repo, path, registry((b"a", b"reviewed"), seed, (b"n", b"second")), env=env)
    tree = git(repo, "rev-parse", "HEAD^{tree}", env=env).decode().strip()
    policy = _landing(target, path, encoding, key, separator)
    reviews = (Review("review-one", head, tree, "ACCEPT", True),)
    return repo, env, policy, ref, base, tip, head, reviews, registry


def _refuses(code, operation, *args, **kwargs):
    with pytest.raises(team_git.GitRefusal) as refused:
        operation(*args, **kwargs)
    assert refused.value.code == code
    assert refused.value.exit_code == 1
    assert str(refused.value) == "Lane Git operation refused: " + code
    return refused.value


def _install_head(repo, env, store, oid):
    _share_commit(repo, env, store, oid)
    git(repo, "update-ref", "HEAD", oid, env=env)


def _share_commit(repo, env, store, oid):
    pack = git(repo, "pack-objects", "--stdout", "--revs", env={**env, **store.env},
               data=(oid + "\n").encode())
    git(repo, "unpack-objects", "-q", env=env, data=pack)


def _commit_tree(repo, env, oid):
    return git(repo, "rev-parse", oid + "^{tree}", env=env).decode().strip()


def _preview_refuses(code, policy, path, raw, rows=()):
    with pytest.raises(team_git.GitRefusal) as refused:
        landing.preview_registry(policy, path, raw, rows)
    assert type(refused.value) is team_git.GitRefusal
    assert refused.value.code == code
    assert refused.value.next_action is None
    assert str(refused.value) == "Lane Git operation refused: " + code


def test_preview_whole_file_presence():
    path = "data/table"
    policy = _landing("release", path, "whole_file", "row", "|")
    preview = partial(landing.preview_registry, policy, path)
    add = landing.RegistryRow(path, "one", "rev", "set", "a", "x")
    remove = replace(add, operation="remove", value=None)
    assert preview(None, ()) is None
    assert preview(None, (remove,)) is None
    assert preview(None, (add, remove)) is None
    assert preview(None, (add,)) == b"a|x\n"
    assert preview(b"", ()) == b""
    assert preview(b"", (add, remove)) == b""
    assert preview(b"a|x\n", (remove,)) == b""


def test_preview_marked_bytes_and_retry():
    path = "data/table"
    prefix, suffix = b"\xff\r\n# BEGIN tag\n", b"# END tag\n\xfe tail "
    rows = (landing.RegistryRow(path, "one", "rev", "set", "z", "last"),
            landing.RegistryRow(path, "one", "rev", "set", "a", "é"))
    removals = tuple(replace(row, operation="remove", value=None) for row in rows)
    for sep, body in (("|", b"a|\xc3\xa9\nz|last\n"), ("\t", b"a\t\xc3\xa9\nz\tlast\n")):
        preview = partial(landing.preview_registry, _landing("release", path, "line_table", "tag", sep), path)
        assert preview(prefix + suffix, ()) == prefix + suffix
        result = preview(prefix + suffix, rows)
        assert type(result) is bytes
        assert result == prefix + body + suffix
        assert preview(result, rows) == result
        assert preview(result, removals) == prefix + suffix


def test_preview_ordered_owner_claims():
    path, base = "data/table", b"a|base\n"
    policy = _landing("release", path, "whole_file", "row", "|")
    preview = partial(landing.preview_registry, policy, path, base)
    first = landing.RegistryRow(path, "one", "rev", "set", "a", "x")
    remove = replace(first, operation="remove", value=None)
    second = replace(first, owner="two")
    conflict = replace(second, value="y")
    assert preview((first, remove)) == base
    assert preview((remove, first)) == b"a|x\n"
    assert preview((first, remove, first)) == b"a|x\n"
    assert preview((first, second)) == b"a|x\n"
    _preview_refuses("disputed_registry_key", policy, path, base, (first, conflict))
    assert preview((first, conflict, replace(remove, owner="two"))) == b"a|x\n"


def test_preview_checks_policy_and_request_before_blob():
    class Blob(bytes):
        pass

    class Row(landing.RegistryRow):
        pass

    path = "data/table"
    policy = _landing("release", path, "whole_file", "row", "|")
    spec, = policy["registries"]
    other = dict(spec, path="data/other")
    for invalid in (MappingProxyType(policy), dict(policy, target_branch="bad branch"),
                    dict(policy, registries=[spec, spec]),
                    dict(policy, registries=[spec, dict(spec, path="data")]),
                    dict(policy, registries=[spec, dict(other, encoding="line_table", key="bad tag")])):
        _preview_refuses("invalid_registry_profile", invalid, path, b"")
    _preview_refuses("invalid_registry_profile", dict(policy, target_branch=""), "../bad", None)
    refuse = partial(_preview_refuses, "invalid_registry_row")
    refuse(dict(policy, registries=[]), path, None)
    for bad_path in (path.encode(), PurePosixPath(path), "../table", "other"):
        refuse(policy, bad_path, b"")
    row = landing.RegistryRow(path, "one", "rev", "set", "a", "x")
    both = dict(policy, registries=[spec, other])
    crossed = (replace(row, path=other["path"]),)
    refuse(both, path, b"", crossed)
    refuse(both, path, b"broken", crossed)
    refuse(dict(policy, registries=[dict(spec, encoding="line_table"), other]), path, b"", crossed)
    for raw in ("", bytearray(b"a|x\n"), memoryview(b""), Blob(b"")):
        refuse(policy, path, raw)
    refuse(policy, path, None, [])
    for bad in (asdict(row), Row(**asdict(row)), replace(row, owner=""), replace(row, source_revision=""),
                replace(row, source_revision="a\nb"), replace(row, source_revision="é" * 65),
                replace(row, value="x|y"), replace(row, operation="remove"), replace(row, value=None)):
        refuse(policy, path, None, (bad,))


def test_preview_validates_unchanged_source():
    path = "data/table"
    marked = _landing("release", path, "line_table", "tag", "|")
    begin, end = b"# BEGIN tag\n", b"# END tag\n"
    for raw in (None, b"", begin, end, begin + begin + end, begin + end + end, end + begin, begin + end[:-1]):
        _preview_refuses("invalid_registry_encoding", marked, path, raw)
    policy = _landing("release", path, "whole_file", "row", "|")
    for raw in (b"a|x", b"a|x\na|x\n", b"b|x\na|x\n", b"a\n", b"a|x|y\n", b"|x\n", b"a|\xff\n"):
        _preview_refuses("invalid_registry_encoding", policy, path, raw)
    for raw in (b"a|\n", b"a|x\r\n", b"a|" + b"x" * 4097 + b"\n", b"x" * 8194 + b"\n"):
        _preview_refuses("invalid_registry_row", policy, path, raw)


def test_preview_row_and_field_limits():
    path = "data/table"
    policy = _landing("release", path, "whole_file", "row", "|")
    preview = partial(landing.preview_registry, policy, path)
    refuse = partial(_preview_refuses, "invalid_registry_row", policy, path)
    row = landing.RegistryRow(path, "one", "rev", "set", "a", "x")
    assert preview(None, (row,) * 4096) == b"a|x\n"
    refuse(None, (row,) * 4097)
    full = b"".join(b"%04d|x\n" % i for i in range(4096))
    assert preview(full, ()) == full
    refuse(full + b"4096|x\n")
    refuse(full, (row,))
    value = "é" * 2048
    expected = b"a|" + b"\xc3\xa9" * 2048 + b"\n"
    assert preview(None, (replace(row, value=value),)) == expected
    assert preview(expected, ()) == expected
    refuse(None, (replace(row, value=value + "x"),))
    refuse(expected[:-1] + b"x\n")


def test_preview_complete_blob_limits():
    path = "data/table"
    policy = _landing("release", path, "line_table", "tag", "|")
    row = landing.RegistryRow(path, "one", "rev", "set", "a", "x")
    prefix, suffix = b"header\n# BEGIN tag\n", b"# END tag\n"
    body = b"a|x\n"
    suffix += b"." * (1048576 - len(prefix + body + suffix))
    full = prefix + body + suffix
    assert landing.preview_registry(policy, path, full, ()) == full
    assert landing.preview_registry(policy, path, prefix + suffix, (row,)) == full
    refuse = partial(_preview_refuses, "invalid_registry_row", policy, path)
    refuse(full + b".", (replace(row, operation="remove", value=None),))
    refuse(prefix + suffix + b".", (row,))
    refuse(b"." * 1048577)


@pytest.fixture
def empty_project(tmp_path):
    previous = os.getcwd()
    os.chdir(tmp_path)
    try:
        yield tmp_path
    finally:
        os.chdir(previous)


def test_preview_isolated_requests(empty_project, monkeypatch):
    monkeypatch.setattr(landing, "descriptor_supported", lambda: False)
    assert list(empty_project.iterdir()) == []
    first = _landing("release", "one", "whole_file", "row", "|")
    second = _landing("next", "two", "whole_file", "row", "\t")
    rows = (landing.RegistryRow("one", "owner", "rev", "set", "a", "x"),)
    other = (replace(rows[0], path="two", value="y"),)
    original = deepcopy((first, second, rows, other))
    with ThreadPoolExecutor(max_workers=2) as workers:
        for _ in range(2):
            a = workers.submit(landing.preview_registry, first, "one", None, rows)
            b = workers.submit(landing.preview_registry, second, "two", b"b\tz\n", other)
            assert a.result(timeout=10) == b"a|x\n"
            assert b.result(timeout=10) == b"a\ty\nb\tz\n"
            _preview_refuses("invalid_registry_row", first, "one", None, other)
            _preview_refuses("invalid_registry_row", second, "two", None, rows)
            assert (first, second, rows, other) == original
            assert list(empty_project.iterdir()) == []


def test_unsupported_platform_refuses_before_observation(monkeypatch, tmp_path):
    document = tmp_path / "receipt.json"
    document.write_bytes(b"{}\n")
    monkeypatch.setattr(landing, "descriptor_supported", lambda: False)
    _refuses("unsupported_platform", landing.recompute_proof, None, None, landing={}, rows=(), reviews=())
    assert document.read_bytes() == b"{}\n" and list(tmp_path.iterdir()) == [document]


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
@pytest.mark.parametrize("code", ["git_failed", "git_custody_refused"])
def test_replay_preserves_object_lookup_failure(tmp_path, monkeypatch, code):
    repo, _, policy, ref, base, tip, head, reviews, _ = _seed(
        tmp_path, encoding="whole_file", separator="|", path="data/registry",
        key="row", target="release",
    )
    rows = (landing.RegistryRow("data/registry", "owner-one", "rev-one", "set", "a", "reviewed"),
            landing.RegistryRow("data/registry", "owner-two", "rev-two", "set", "n", "second"))
    with make_store(repo) as store:
        proof = landing.build_candidate(store, landing=policy, target_oid=tip, reviewed_base=base,
                                        reviewed_head=head, rows=rows, reviews=reviews,
                                        attempt_id="lookup", identity=IDENTITY)
        absent = "0" * len(head)
        objects = store.landing_git()
        assert objects.missing(proof.commit) is False
        assert objects.missing(absent) is True
        _refuses("invalid_object", landing.recompute_proof, store, replace(proof, commit=proof.tree),
                 landing=policy, rows=rows, reviews=reviews)

        original = gitsafe_run.LaneRunner.run_checked
        request = absent.encode("ascii") + b"\n"
        lookups = []

        def run_checked(runner, args, *positional, **kwargs):
            if kwargs.get("stdin") == request:
                lookups.append(args)
                if len(lookups) == 2:
                    if code == "git_failed":
                        raise gitsafe.GitError("lookup failed", code=code, returncode=128)
                    raise gitsafe.GitError("lookup refused", code=code)
            return original(runner, args, *positional, **kwargs)

        monkeypatch.setattr(gitsafe_run.LaneRunner, "run_checked", run_checked)
        refusal = _refuses(code, landing.recompute_proof, store, replace(proof, commit=absent),
                           landing=policy, rows=rows, reviews=reviews)
        assert refusal.exit_status == (128 if code == "git_failed" else None)
        assert len(lookups) == 2
        assert team_git.ref_oid(store, ref) == tip


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_public_registry_landing_proofs(tmp_path, monkeypatch):
    for encoding, separator, path, key, target in (
        ("whole_file", "\t", "data/lookup.tsv", "product", "integration"),
        ("line_table", "|", "settings/mapping", "region", "testing"),
    ):
        repo, env, policy, ref, base, tip, head, reviews, registry = _seed(
            tmp_path, encoding=encoding, separator=separator, path=path, key=key, target=target)
        rows = (landing.RegistryRow(path, "work-one", "revision-one", "set", "a", "reviewed"),
                landing.RegistryRow(path, "work-one", "revision-one", "set", "n", "second"))
        args = dict(landing=policy, target_oid=tip, reviewed_base=base, reviewed_head=head,
                    rows=rows, reviews=reviews, attempt_id="attempt-one")
        baseline = git(repo, "show-ref", env=env)
        with make_store(repo) as store:
            proof = landing.build_candidate(store, identity=IDENTITY, **args)
            assert proof.parents == (tip, head)
            assert proof.reviews == reviews and proof.rows == rows
            assert store.read_blob(proof.tree, path) == registry(
                (b"a", b"reviewed"), (b"b", b"tip"), (b"m", b"base"), (b"n", b"second"), (b"z", b"tip"))
            preview = partial(landing.preview_registry, policy, path)
            assert preview(store.read_blob(base, path), rows) == store.read_blob(head, path)
            assert preview(store.read_blob(tip, path), rows) == store.read_blob(proof.tree, path)
            assert landing.recompute_proof(store, proof, landing=policy, rows=rows, reviews=reviews) == proof
            stacked = (rows[0], replace(rows[1], owner="work-two", source_revision="revision-two"))
            batch = landing.build_candidate(store, identity=IDENTITY, **dict(args, rows=stacked))
            assert (batch.commit, batch.tree, batch.renderer) == (proof.commit, proof.tree, proof.renderer)
            assert batch.rows == stacked
            _refuses("proof_mismatch", landing.recompute_proof, store, proof,
                     landing=policy, rows=stacked, reviews=reviews)
            _refuses("unrecorded_diff", landing.build_candidate, store, identity=IDENTITY,
                     **dict(args, rows=(replace(rows[0], value="different"), rows[1])))
            _refuses("invalid_registry_row", landing.build_candidate, store, identity=IDENTITY,
                     **dict(args, rows=(replace(rows[0], value="two\u2028lines"),)))
            _refuses("wrong_parent", landing.build_candidate, store, identity=IDENTITY,
                     **dict(args, reviewed_head=tip))
            _refuses("disputed_registry_key", landing.build_candidate, store, identity=IDENTITY,
                     **dict(args, rows=(*rows, replace(rows[0], owner="work-two", value="different"))))
            removed = (*rows, replace(rows[0], owner="work-two", value="different"),
                       replace(rows[0], owner="work-two", operation="remove", value=None))
            assert landing.build_candidate(store, identity=IDENTITY, **dict(args, rows=removed)).tree == proof.tree
            assert git(repo, "show-ref", env=env) == baseline

            delivered = team_git.commit_tested(store, proof.tree, (head, tip), "Delivery\n", IDENTITY)
            delivery = dict(args, delivery_id="delivery-one")
            _refuses("wrong_parent", landing.authenticate_delivery, store, **delivery)
            for wrong in (proof.commit, team_git.commit_tested(store, proof.tree, (head, tip, base),
                                                              "Extra parent\n", IDENTITY)):
                _install_head(repo, env, store, wrong)
                _refuses("wrong_parent", landing.authenticate_delivery, store, **delivery)
            _install_head(repo, env, store, delivered)
            receipt = landing.authenticate_delivery(store, **delivery)
            assert receipt.commit == delivered and receipt.parents == (head, tip)
            assert receipt.tree == proof.tree and receipt.reviews == reviews and receipt.rows == rows
            assert landing.recompute_proof(store, receipt, landing=policy, rows=rows, reviews=reviews) == receipt
            extra = team_git.commit_tested(store, proof.tree, delivered, "Extra commit\n", IDENTITY)
            _install_head(repo, env, store, extra)
            _refuses("extra_commit", landing.authenticate_delivery, store, **delivery)
            with team_git.GitStore(repo, store.scratch) as reopened:
                assert landing.recompute_proof(reopened, proof, landing=policy, rows=rows, reviews=reviews) == proof
            missing = _refuses("object_missing", landing.recompute_proof, store, replace(proof, commit="0" * len(head)),
                               landing=policy, rows=rows, reviews=reviews)
            assert (missing.oid, missing.attempt_id, missing.next_action) == (
                "0" * len(head), args["attempt_id"], "aegis team land plan")
            assert team_git.ref_oid(store, ref) == tip
            _target_move(monkeypatch, store, repo, env, ref, tip, args, proof, stacked, path, registry)
    _clean_delivery(tmp_path)
    _mixed_conflict(tmp_path)


def _target_move(monkeypatch, store, repo, env, ref, tip, args, proof, rows, path, registry):
    target_rows = ((b"b", b"tip"), (b"k", b"moved"), (b"m", b"base"), (b"z", b"tip"))
    (repo / path).write_bytes(registry(*target_rows))
    git(repo, "add", "--", path, env=env)
    target_tree = git(repo, "write-tree", env=env).decode().strip()
    moved = team_git.commit_tested(store, target_tree, tip, "Target advancement\n", IDENTITY)
    _share_commit(repo, env, store, moved)
    merge = landing.merge_tree_result

    def advance(*positional, **keywords):
        plan = merge(*positional, **keywords)
        git(repo, "update-ref", ref, moved, tip, env=env)
        return plan

    monkeypatch.setattr(landing, "merge_tree_result", advance)
    try:
        _refuses("tip_moved", landing.build_candidate, store, identity=IDENTITY, **dict(args, rows=rows))
    finally:
        monkeypatch.setattr(landing, "merge_tree_result", merge)
    _refuses("tip_moved", landing.recompute_proof, store, proof, landing=args["landing"],
             rows=args["rows"], reviews=args["reviews"])
    retry = landing.build_candidate(store, identity=IDENTITY,
                                    **dict(args, target_oid=moved, attempt_id="attempt-two", rows=rows))
    assert retry.parents == (moved, args["reviewed_head"]) and retry.commit != proof.commit
    assert retry.tree != proof.tree
    assert store.read_blob(retry.tree, path) == registry(*sorted(
        (*target_rows, (b"a", b"reviewed"), (b"n", b"second"))))
    assert team_git.ref_oid(store, ref) == moved


def _clean_delivery(tmp_path):
    repo = tmp_path / "clean"
    repo.mkdir()
    env = queue_seed_env(repo)
    target = "release-track"
    policy = team_profile.resolve(repo={"policy": {"landing": {"target_branch": target}}})["profile"]["policy"]["landing"]
    git(repo, "init", "-q", "-b", target, env=env)
    base = commit(repo, "seed.txt", b"base\n", env=env)
    tip = commit(repo, "target.txt", b"target\n", env=env)
    git(repo, "checkout", "-qb", "delivery-side", base, env=env)
    head = commit(repo, "reviewed.txt", b"name|reviewed\n", env=env)
    reviews = (Review("clean-review", head, _commit_tree(repo, env, head), "ACCEPT", True),)
    args = dict(landing=policy, target_oid=tip, reviewed_base=base, reviewed_head=head,
                rows=(), reviews=reviews, attempt_id="clean-attempt", delivery_id="clean-delivery")
    with make_store(repo) as store:
        signed_shape = "chore: approve governance state\n\nAegis-Approve: "
        split_value = signed_shape + "a" * 32 + "\n " + "b" * 32 + "\n"
        continued = git(repo, "commit-tree", reviews[0].tree, "-p", head,
                        data=split_value.encode(), env=env).decode().strip()
        candidate = {key: value for key, value in args.items() if key != "delivery_id"}
        _refuses("not_reviewed", landing.build_candidate, store, identity=IDENTITY,
                 **dict(candidate, reviewed_head=continued))
        plan = team_git.plan_merge(store, head, tip)
        assert plan.status == "clean"
        delivered = team_git.commit_tested(store, plan.tree, (head, tip), "Clean\n", IDENTITY)
        _install_head(repo, env, store, delivered)
        assert landing.authenticate_delivery(store, **args).tree == plan.tree
        declared = _landing(target, "reviewed.txt", "whole_file", "name", "|")
        _refuses("unrecorded_diff", landing.authenticate_delivery, store, **dict(args, landing=declared))
        rows = (landing.RegistryRow("reviewed.txt", "row-owner", "row-revision", "set", "name", "reviewed"),)
        assert landing.authenticate_delivery(store, **dict(args, landing=declared, rows=rows)).tree == plan.tree
        rogue = commit(repo, "reviewed.txt", b"different blob\n", env=env)
        forged = team_git.commit_tested(store, _commit_tree(repo, env, rogue), (head, tip), "Diverged\n", IDENTITY)
        _install_head(repo, env, store, forged)
        _refuses("unrecorded_diff", landing.authenticate_delivery, store, **args)
        assert team_git.ref_oid(store, "refs/heads/" + target) == tip


def _mixed_conflict(tmp_path):
    repo = tmp_path / "mixed"
    repo.mkdir()
    env = queue_seed_env(repo)
    target = "ship-track"
    path, ordinary = "d/" + "p" * 238 + "x", "d/" + "p" * 238 + "y"
    policy = _landing(target, path, "whole_file", "row", "|")
    git(repo, "init", "-q", "-b", target, env=env)
    (repo / "d").mkdir()
    commit(repo, path, b"m|base\n", env=env)
    base = commit(repo, ordinary, b"base\n", env=env)
    commit(repo, path, b"b|target\nm|base\n", env=env)
    tip = commit(repo, ordinary, b"target\n", env=env)
    git(repo, "checkout", "-qb", "reviewed", base, env=env)
    commit(repo, path, b"a|reviewed\nm|base\n", env=env)
    head = commit(repo, ordinary, b"reviewed\n", env=env)
    reviews = (Review("mixed-review", head, _commit_tree(repo, env, head), "ACCEPT", True),)
    rows = (landing.RegistryRow(path, "mixed-owner", "mixed-revision", "set", "a", "reviewed"),)
    args = dict(landing=policy, target_oid=tip, reviewed_base=base, rows=rows,
                identity=IDENTITY, attempt_id="mixed-attempt")
    with make_store(repo) as store:
        plan = team_git.plan_merge(store, tip, head)
        assert set(plan.paths) == {path.encode(), ordinary.encode()} and len(set(plan.conflicts)) == 1
        refusal = _refuses("unresolved_conflict", landing.build_candidate, store,
                           reviewed_head=head, reviews=reviews, **args)
        assert refusal.conflicts_when_stacked == (plan.conflicts[0],)
        foreign = commit(repo, path, b"\xff|reviewed\n", env=env)
        foreign_reviews = (replace(reviews[0], commit=foreign, tree=_commit_tree(repo, env, foreign)),)
        _refuses("invalid_registry_encoding", landing.build_candidate, store,
                 reviewed_head=foreign, reviews=foreign_reviews, **args)
        oversized = commit(repo, path, b"a|" + b"v" * (1024 * 1024) + b"\n", env=env)
        oversized_reviews = (replace(reviews[0], commit=oversized, tree=_commit_tree(repo, env, oversized)),)
        _refuses("invalid_registry_row", landing.build_candidate, store,
                 reviewed_head=oversized, reviews=oversized_reviews, **args)
        assert team_git.ref_oid(store, "refs/heads/" + target) == tip


def _late_parent(repo, env, store, oid, first, late):
    private_env = {**env, **store.env}
    raw = git(repo, "cat-file", "commit", oid, env=private_env)
    header, sep, message = raw.partition(b"\n\n")
    tree, first_line, second_line, rest = header.split(b"\n", 3)
    assert first_line == b"parent " + first.encode()
    assert second_line == b"parent " + late.encode()
    body = b"\n".join((tree, first_line, rest, second_line)) + sep + message
    malformed = git(repo, "hash-object", "-t", "commit", "-w", "--literally", "--stdin",
                    data=body, env=private_env).decode().strip()
    assert git(repo, "rev-list", "--parents", "-n", "1", malformed,
               env=private_env).decode().split() == [malformed, first]
    return malformed


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
@pytest.mark.parametrize("check", ["authenticate", "delivery-replay", "candidate-replay"])
def test_late_parent_header_refused(tmp_path, check):
    path = "data/registry"
    repo, env, policy, _, base, tip, head, reviews, _ = _seed(
        tmp_path, encoding="whole_file", separator="|", path=path, key="row", target="release")
    rows = (landing.RegistryRow(path, "owner-one", "rev-one", "set", "a", "reviewed"),
            landing.RegistryRow(path, "owner-one", "rev-one", "set", "n", "second"))
    args = dict(landing=policy, target_oid=tip, reviewed_base=base, reviewed_head=head,
                rows=rows, reviews=reviews, attempt_id="late-parent")
    with make_store(repo) as store:
        candidate = landing.build_candidate(store, identity=IDENTITY, **args)
        delivered = team_git.commit_tested(store, candidate.tree, (head, tip), "Delivery\n", IDENTITY)
        _install_head(repo, env, store, delivered)
        proof = landing.authenticate_delivery(store, delivery_id="delivery", **args)
        assert (proof.parents, proof.commit) == ((head, tip), delivered)
        if check == "candidate-replay":
            proof = candidate
        malformed = _late_parent(repo, env, store, proof.commit, *proof.parents)
        if check != "candidate-replay":
            _install_head(repo, env, store, malformed)
        before = (git(repo, "rev-parse", "HEAD", env=env), git(repo, "show-ref", env=env))
        if check == "authenticate":
            _refuses("invalid_object", landing.authenticate_delivery, store, delivery_id="delivery", **args)
        else:
            _refuses("invalid_object", landing.recompute_proof, store, replace(proof, commit=malformed),
                     landing=policy, rows=rows, reviews=reviews)
        assert (git(repo, "rev-parse", "HEAD", env=env), git(repo, "show-ref", env=env)) == before


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_pick_and_revert_use_well_formed_parents(tmp_path):
    repo, env, _, ref, base, tip, head, _, _ = _seed(
        tmp_path, encoding="whole_file", separator="|", path="data/registry",
        key="row", target="release",
    )
    before = git(repo, "show-ref", env=env)
    head_tree = _commit_tree(repo, env, head)
    tip_tree = _commit_tree(repo, env, tip)
    with make_store(repo) as store:
        with pytest.raises(team_git.GitRefusal) as refused:
            team_git.plan_revert(store, head, head)
        assert (refused.value.code, refused.value.next_action) == ("not_merge", None)
        merge = team_git.commit_tested(store, head_tree, (tip, head), "merge", IDENTITY)
        picked = team_git.plan_pick(store, base, (head,), IDENTITY)
        assert (picked.status, picked.tree) == ("clean", head_tree)
        fresh, = picked.commits
        assert fresh != head
        header, message = store.object(fresh, "commit").split(b"\n\n", 1)
        assert header.split(b"\n")[1] == b"parent " + base.encode("ascii")
        assert message.endswith(b"\n\n(cherry picked from commit " + head.encode("ascii") + b")\n")

        with ThreadPoolExecutor(max_workers=2) as workers:
            pick_retry = workers.submit(team_git.plan_pick, store, base, (head,), IDENTITY)
            revert = workers.submit(team_git.plan_revert, store, merge, merge)
            assert pick_retry.result(timeout=20) == picked
            assert revert.result(timeout=20) == team_git.Plan("clean", tip_tree)
        assert team_git.ref_oid(store, ref) == tip
    assert git(repo, "show-ref", env=env) == before


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
@pytest.mark.parametrize("planner", ["revert", "pick"])
def test_plan_revert_and_plan_pick_refuse_late_parent(tmp_path, planner):
    repo, env, _, _, base, tip, head, _, _ = _seed(
        tmp_path, encoding="whole_file", separator="|", path="data/registry",
        key="row", target="release",
    )
    head_tree = _commit_tree(repo, env, head)
    with make_store(repo) as store:
        merge = team_git.commit_tested(store, head_tree, (tip, head), "merge", IDENTITY)
        malformed = _late_parent(repo, env, store, merge, tip, head)
        before = (git(repo, "rev-parse", "HEAD", env=env), git(repo, "show-ref", env=env))
        with pytest.raises(team_git.GitRefusal) as refused:
            if planner == "revert":
                team_git.plan_revert(store, tip, malformed)
            else:
                team_git.plan_pick(store, base, (malformed,), IDENTITY)
        assert (refused.value.code, refused.value.next_action) == ("invalid_object", None)
        assert (git(repo, "rev-parse", "HEAD", env=env), git(repo, "show-ref", env=env)) == before


def _stack_fixture(tmp_path, encoding):
    path = "data/registry"
    repo, env, policy, ref, base, tip, head, reviews, registry = _seed(
        tmp_path, encoding=encoding, separator="|", path=path, key="row", target="release")
    first_rows = (landing.RegistryRow(path, "owner-one", "rev-one", "set", "a", "reviewed"),
                  landing.RegistryRow(path, "owner-one", "rev-one", "set", "n", "second"))
    second_rows = (landing.RegistryRow(path, "owner-two", "rev-two", "set", "c", "other"),)
    git(repo, "checkout", "-qb", "independent", base, env=env)
    other = commit(repo, path, registry((b"c", b"other"), (b"m", b"base")), env=env)
    other_reviews = (Review("independent", other, _commit_tree(repo, env, other), "ACCEPT", True),)
    steps = ((base, head, first_rows, reviews), (base, other, second_rows, other_reviews))
    args = dict(landing=policy, target_oid=tip, attempt_id="stack")
    return repo, env, ref, args, steps, registry


def _single_args(entry):
    return dict(reviewed_base=entry.reviewed_base, reviewed_head=entry.reviewed_head,
                rows=entry.rows, reviews=entry.reviews)


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
@pytest.mark.parametrize("encoding", ["whole_file", "line_table"])
def test_stacked_reviewed_heads(tmp_path, encoding):
    repo, env, ref, args, steps, registry = _stack_fixture(tmp_path, encoding)
    base = steps[0][0]
    rows = steps[0][2] + steps[1][2]
    git(repo, "checkout", "-qb", "combined", base, env=env)
    combined = commit(repo, rows[0].path, registry(
        (b"a", b"reviewed"), (b"c", b"other"), (b"m", b"base"), (b"n", b"second")), env=env)
    combined_review = (Review("combined", combined, _commit_tree(repo, env, combined), "ACCEPT", True),)
    before = git(repo, "show-ref", env=env)
    with make_store(repo) as store:
        entries = tuple(landing.StackEntry(*step) for step in steps)
        single = landing.build_candidate(store, identity=IDENTITY, **args, **_single_args(entries[0]))
        one = landing.build_stacked_candidate(store, entries=entries[:1], identity=IDENTITY, **args)
        assert (one.commit, one.tree, one.renderer) == (single.commit, single.tree, single.renderer)
        assert git(repo, "show-ref", env=env) == before
        proof = landing.build_stacked_candidate(store, entries=entries, identity=IDENTITY, **args)
        assert proof.parents == (single.commit, entries[1].reviewed_head) and proof.stack == entries
        aggregate = landing.build_candidate(store, reviewed_base=base, reviewed_head=combined,
                                            rows=rows, reviews=combined_review, identity=IDENTITY, **args)
        assert proof.renderer == aggregate.renderer
        assert store.read_blob(proof.tree, rows[0].path) == store.read_blob(aggregate.tree, rows[0].path)
        path = rows[0].path
        preview = partial(landing.preview_registry, args["landing"], path)
        original = store.read_blob(base, path)
        for entry in entries:
            assert preview(original, entry.rows) == store.read_blob(entry.reviewed_head, path)
        assert preview(original, rows) == store.read_blob(combined, path)
        assert store.read_blob(proof.tree, path) == registry(
            (b"a", b"reviewed"), (b"b", b"tip"), (b"c", b"other"), (b"m", b"base"), (b"n", b"second"), (b"z", b"tip"))
        assert preview(store.read_blob(args["target_oid"], path), rows) == store.read_blob(proof.tree, path)
        assert git(repo, "show-ref", env=env) == before
        with team_git.GitStore(repo, store.scratch) as restarted:
            assert landing.recompute_proof(restarted, proof, landing=args["landing"], entries=entries) == proof
        _refuses("proof_mismatch", landing.recompute_proof, store, proof,
                 landing=args["landing"], entries=entries[::-1])
        wrong = team_git.commit_tested(store, proof.tree, (args["target_oid"], entries[1].reviewed_head),
                                       "Wrong predecessor\n", IDENTITY)
        _refuses("wrong_parent", landing.recompute_proof, store, replace(proof, commit=wrong),
                 landing=args["landing"], entries=entries)
        wrong_tree = _commit_tree(repo, env, args["target_oid"])
        altered = team_git.commit_tested(store, wrong_tree, single.parents, "Altered predecessor\n", IDENTITY)
        substituted = team_git.commit_tested(store, proof.tree, (altered, entries[1].reviewed_head),
                                             "Altered stack\n", IDENTITY)
        _refuses("unrecorded_diff", landing.recompute_proof, store, replace(proof, commit=substituted),
                 landing=args["landing"], entries=entries)
        assert git(repo, "show-ref", env=env) == before
        _share_commit(repo, env, store, single.commit)
        git(repo, "update-ref", ref, single.commit, args["target_oid"], env=env)
        moved = git(repo, "show-ref", env=env)
        _refuses("tip_moved", landing.recompute_proof, store, proof, landing=args["landing"], entries=entries)
        assert git(repo, "show-ref", env=env) == moved


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_stack_refusals_before_writing_and_non_registry_conflict(tmp_path):
    repo, env, _, args, steps, registry = _stack_fixture(tmp_path, "whole_file")
    base, _, rows, _ = steps[0]
    path = rows[0].path
    git(repo, "checkout", "-qb", "disputed", base, env=env)
    disputed = commit(repo, path, registry((b"a", b"other"), (b"m", b"base")), env=env)
    disputed_review = (Review("disputed", disputed, _commit_tree(repo, env, disputed), "ACCEPT", True),)
    conflicting = []
    for branch, (_, head, reviewed_rows, _) in zip(("left", "right"), steps):
        git(repo, "checkout", "-qb", branch, head, env=env)
        changed = commit(repo, "ordinary.txt", branch.encode() + b"\n", env=env)
        changed_review = (Review(branch, changed, _commit_tree(repo, env, changed), "ACCEPT", True),)
        conflicting.append((base, changed, reviewed_rows, changed_review))
    before = git(repo, "show-ref", env=env)
    with make_store(repo) as store:
        first, second = (landing.StackEntry(*step) for step in steps)
        build = landing.build_stacked_candidate
        for entries in ([], (), (first,) * 9, (None,)):
            _refuses("invalid_stack", build, None, entries=entries, identity=IDENTITY, **args)
        objects_before = set((store.scratch / "objects").rglob("*"))
        _refuses("not_reviewed", build, store, entries=(first, replace(second, reviews=first.reviews)),
                 identity=IDENTITY, **args)
        assert git(repo, "show-ref", env=env) == before
        _refuses("invalid_review_base", build, store, entries=(first, replace(second, reviewed_base=first.reviewed_head)),
                 identity=IDENTITY, **args)
        assert git(repo, "show-ref", env=env) == before
        malformed = replace(second, rows=(replace(second.rows[0], value="two\nlines"),))
        _refuses("invalid_registry_row", build, store, entries=(first, malformed), identity=IDENTITY, **args)
        assert git(repo, "show-ref", env=env) == before
        conflicting_row = replace(second.rows[0], key="a")
        entry = landing.StackEntry(base, disputed, (conflicting_row,), disputed_review)
        _refuses("disputed_registry_key", build, store, entries=(first, entry), identity=IDENTITY, **args)
        assert set((store.scratch / "objects").rglob("*")) == objects_before
        assert git(repo, "show-ref", env=env) == before
        refusal = _refuses("unresolved_conflict", build, store,
                           entries=tuple(landing.StackEntry(*step) for step in conflicting),
                           identity=IDENTITY, **args)
        assert refusal.conflicts_when_stacked == ("ordinary.txt",)
        assert git(repo, "show-ref", env=env) == before


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
@pytest.mark.parametrize("encoding", ["whole_file", "line_table"])
@pytest.mark.parametrize("dispute", [False, True], ids=["withdrawal", "resolved-dispute"])
def test_stack_claim_resolution_matches_single(tmp_path, encoding, dispute):
    repo, env, _, args, steps, registry = _stack_fixture(tmp_path, encoding)
    base, _, rows, _ = steps[0]
    path = rows[0].path
    git(repo, "checkout", "-qb", "combined", base, env=env)
    expected_rows = [(b"m", b"base"), (b"n", b"second")]
    if dispute:
        expected_rows.insert(0, (b"a", b"reviewed"))
    combined = commit(repo, path, registry(*expected_rows), env=env)
    combined_review = (Review("combined", combined, _commit_tree(repo, env, combined), "ACCEPT", True),)

    entries = [landing.StackEntry(*steps[0])]
    owner = rows[0].owner
    if dispute:
        git(repo, "checkout", "-qb", "other-claim", base, env=env)
        other = commit(repo, path, registry((b"a", b"other"), (b"m", b"base")), env=env)
        review = (Review("other-claim", other, _commit_tree(repo, env, other), "ACCEPT", True),)
        owner = "owner-two"
        competing = (landing.RegistryRow(path, owner, "rev-two", "set", "a", "other"),)
        entries.append(landing.StackEntry(base, other, competing, review))
    pending = tuple(entries)

    git(repo, "checkout", "-qb", "remover", base, env=env)
    remover = commit(repo, "ordinary.txt", b"unrelated\n", env=env)
    remove_review = (Review("remover", remover, _commit_tree(repo, env, remover), "ACCEPT", True),)
    withdrawn = (landing.RegistryRow(path, owner, "rev-remove", "remove", "a"),)
    entries = (*pending, landing.StackEntry(base, remover, withdrawn, remove_review))
    aggregate = dict(reviewed_base=base, reviewed_head=combined, reviews=combined_review,
                     identity=IDENTITY, **args)
    before = git(repo, "show-ref", env=env)
    with make_store(repo) as store:
        if dispute:
            objects = set((store.scratch / "objects").rglob("*"))
            _refuses("disputed_registry_key", landing.build_stacked_candidate, store,
                     entries=pending, identity=IDENTITY, **args)
            _refuses("disputed_registry_key", landing.build_candidate, store,
                     rows=tuple(row for entry in pending for row in entry.rows), **aggregate)
            assert set((store.scratch / "objects").rglob("*")) == objects
            assert git(repo, "show-ref", env=env) == before
        single = landing.build_candidate(store, rows=tuple(row for entry in entries for row in entry.rows), **aggregate)
        stacked = landing.build_stacked_candidate(store, entries=entries, identity=IDENTITY, **args)
        assert stacked.renderer == single.renderer
        assert store.read_blob(stacked.tree, path) == store.read_blob(single.tree, path)
        if dispute:
            tree = _commit_tree(repo, {**env, **store.env}, stacked.parents[0])
            assert store.read_blob(tree, path) == registry(
                (b"b", b"tip"), (b"m", b"base"), (b"n", b"second"), (b"z", b"tip"))
        assert store.read_blob(stacked.tree, "ordinary.txt") == b"unrelated\n"
        with team_git.GitStore(repo, store.scratch) as restarted:
            assert landing.recompute_proof(restarted, stacked, landing=args["landing"], entries=entries) == stacked
        assert git(repo, "show-ref", env=env) == before


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_stack_withdrawal_restores_absent_registry(tmp_path):
    repo = tmp_path / "absent"
    repo.mkdir()
    env = queue_seed_env(repo)
    git(repo, "init", "-q", "-b", "release", env=env)
    base = commit(repo, "seed.txt", b"base\n", env=env)
    tip = commit(repo, "target.txt", b"target\n", env=env)
    git(repo, "checkout", "-qb", "add", base, env=env)
    (repo / "nested").mkdir()
    path = "nested/registry"
    added = commit(repo, path, b"k|value\n", env=env)
    add_review = (Review("add", added, _commit_tree(repo, env, added), "ACCEPT", True),)
    git(repo, "checkout", "-qb", "remove", base, env=env)
    removed = commit(repo, "ordinary.txt", b"unrelated\n", env=env)
    remove_review = (Review("remove", removed, _commit_tree(repo, env, removed), "ACCEPT", True),)
    additions = (landing.RegistryRow(path, "owner-one", "rev-add", "set", "k", "value"),)
    withdrawals = (landing.RegistryRow(path, "owner-one", "rev-remove", "remove", "k"),)
    entries = (landing.StackEntry(base, added, additions, add_review),
               landing.StackEntry(base, removed, withdrawals, remove_review))
    policy = _landing("release", path, "whole_file", "row", "|")
    args = dict(landing=policy, target_oid=tip, attempt_id="stack", identity=IDENTITY)
    before = git(repo, "show-ref", env=env)
    with make_store(repo) as store:
        single = landing.build_candidate(store, reviewed_base=base, reviewed_head=removed,
                                         rows=additions + withdrawals, reviews=remove_review, **args)
        stacked = landing.build_stacked_candidate(store, entries=entries, **args)
        assert (stacked.tree, stacked.renderer) == (single.tree, single.renderer)
        assert landing.recompute_proof(store, stacked, landing=policy, entries=entries) == stacked
        assert git(repo, "show-ref", env=env) == before


def _table_bytes(encoding, *pairs):
    body = b"".join(key + b"|" + value + b"\n" for key, value in pairs)
    if encoding == "whole_file":
        return body
    return b"comment\r\n\xff\n# BEGIN row\n" + body + b"# END row\nfooter without newline"


def _listed_mode(repo, env, tree, path):
    listed = git(repo, "ls-tree", tree, "--", path, env=env)
    if not listed:
        return None
    return listed.split()[0].decode("ascii")


def _configure_index_modes(repo, env):
    git(repo, "config", "core.filemode", "false", env=env)
    git(repo, "config", "core.autocrlf", "false", env=env)


def _stage(repo, env, branch, start, path, content, mode):
    git(repo, "checkout", "-qb", branch, start, env=env)
    if content is None:
        git(repo, "rm", "-q", "--", path, env=env)
    else:
        destination = repo / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(content)
        flag = "+x" if mode == "100755" else "-x"
        git(repo, "add", "--chmod=" + flag, "--", path, env=env)
    git(repo, "commit", "-qm", branch, env=env)
    oid = git(repo, "rev-parse", "HEAD", env=env).decode().strip()
    assert _listed_mode(repo, env, oid, path) == (None if content is None else mode)
    return oid


def _add_file(repo, env, branch, start, name, content):
    git(repo, "checkout", "-qb", branch, start, env=env)
    (repo / name).write_bytes(content)
    git(repo, "add", "--", name, env=env)
    git(repo, "commit", "-qm", branch, env=env)
    return git(repo, "rev-parse", "HEAD", env=env).decode().strip()


def _mode_entry(repo, env, path, base, head, owner, revision, key, value, operation="set"):
    if operation == "set":
        rows = (landing.RegistryRow(path, owner, revision, "set", key, value),)
    else:
        rows = (landing.RegistryRow(path, owner, revision, "remove", key),)
    reviews = (Review(revision, head, _commit_tree(repo, env, head), "ACCEPT", True),)
    return landing.StackEntry(base, head, rows, reviews)


def _empty_entry(repo, env, base, head, revision):
    reviews = (Review(revision, head, _commit_tree(repo, env, head), "ACCEPT", True),)
    return landing.StackEntry(base, head, (), reviews)


# Reviewed mode, target state, and stack shape. A 100755 head whose base lacks
# the path is refused by the existing table check; two-entry forms of that
# history cannot be rendered and are named in the handoff rather than skipped.
_MODE_SHAPES = (
    ("100644", "same", "one"),
    ("100644", "other", "one"),
    ("100644", "deleted", "one"),
    ("100644", "absent", "one"),
    ("100755", "same", "one"),
    ("100755", "other", "one"),
    ("100755", "deleted", "one"),
    ("100755", "absent", "one"),
    ("100644", "same", "pair"),
    ("100644", "other", "pair"),
    ("100644", "deleted", "pair"),
    ("100644", "absent", "pair"),
    ("100755", "same", "pair"),
    ("100755", "other", "pair"),
    ("100755", "deleted", "pair"),
    ("100755", "same", "differ"),
    ("100755", "other", "differ"),
    ("100755", "deleted", "differ"),
)


def _shape_mode(mode, target, stack):
    if target == "same":
        return mode
    if target == "other":
        return "100644" if mode == "100755" else "100755"
    if stack == "differ":
        return "100755"
    return mode


@pytest.fixture(scope="module")
def registry_modes(tmp_path_factory):
    if shutil.which("git") is None:
        pytest.skip("needs git")
    repo = tmp_path_factory.mktemp("registry-modes") / "repo"
    repo.mkdir()
    env = queue_seed_env(repo)
    path = "records/table"
    git(repo, "init", "-q", "-b", "root", env=env)
    _configure_index_modes(repo, env)
    root = commit(repo, "seed.txt", b"seed\n", env=env)
    base644 = _stage(repo, env, "base644", root, path, b"m|base\n", "100644")
    head644_a = _stage(repo, env, "head644a", base644, path, b"a|one\nm|base\n", "100644")
    head644_c = _stage(repo, env, "head644c", base644, path, b"c|two\nm|base\n", "100644")
    tip644_same = _stage(repo, env, "tip644same", base644, path, b"b|tip\nm|base\n", "100644")
    tip644_other = _stage(repo, env, "tip644other", base644, path, b"b|tip\nm|base\n", "100755")
    tip644_deleted = _stage(repo, env, "tip644gone", base644, path, None, None)
    base755 = _stage(repo, env, "base755", base644, path, b"m|base\n", "100755")
    head755_a = _stage(repo, env, "head755a", base755, path, b"a|one\nm|base\n", "100755")
    head755_c = _stage(repo, env, "head755c", base755, path, b"c|two\nm|base\n", "100755")
    tip755_same = _stage(repo, env, "tip755same", base755, path, b"b|tip\nm|base\n", "100755")
    tip755_other = _stage(repo, env, "tip755other", base755, path, b"b|tip\nm|base\n", "100644")
    tip755_deleted = _stage(repo, env, "tip755gone", base755, path, None, None)
    head_abs_a = _stage(repo, env, "headabsa", root, path, b"a|one\n", "100644")
    head_abs_c = _stage(repo, env, "headabsc", root, path, b"c|two\n", "100644")
    head_abs_bad = _stage(repo, env, "headabsbad", root, path, b"a|one\n", "100755")
    tip_absent = _add_file(repo, env, "tipabsent", root, "other.txt", b"note\n")
    plain = _add_file(repo, env, "plainroot", root, "plain.txt", b"plain\n")
    noted = _add_file(repo, env, "noted644", base644, "note.txt", b"note\n")
    assert _listed_mode(repo, env, noted, path) == "100644"
    policy = _landing("release", path, "whole_file", "row", "|")

    def entry(base, head, owner, revision, key, value):
        return _mode_entry(repo, env, path, base, head, owner, revision, key, value)

    entries = {
        "100644": (entry(base644, head644_a, "owner-one", "rev-a", "a", "one"),
                   entry(base644, head644_c, "owner-two", "rev-c", "c", "two")),
        "100755": (entry(base755, head755_a, "owner-one", "rev-a", "a", "one"),
                   entry(base755, head755_c, "owner-two", "rev-c", "c", "two")),
    }
    tips = {}
    for mode, same, other, deleted in (
        ("100644", tip644_same, tip644_other, tip644_deleted),
        ("100755", tip755_same, tip755_other, tip755_deleted),
    ):
        tips[(mode, "same")] = same
        tips[(mode, "other")] = other
        tips[(mode, "deleted")] = deleted
        tips[(mode, "absent")] = tip_absent
    return {
        "repo": repo, "env": env, "path": path, "policy": policy, "root": root,
        "base644": base644, "plain": plain, "noted": noted, "tips": tips, "entries": entries,
        "absent": (entry(root, head_abs_a, "owner-one", "rev-a", "a", "one"),
                   entry(root, head_abs_c, "owner-two", "rev-c", "c", "two")),
        "bad": (entry(root, head_abs_bad, "owner-one", "rev-bad", "a", "one"),),
        "differ": (entries["100755"][0], entries["100644"][1]),
    }


def _bind_target(repo, env, oid):
    git(repo, "update-ref", "refs/heads/release", oid, env=env)


def _replay(repo, store, proof, policy, entries):
    with team_git.GitStore(repo, store.scratch) as restarted:
        assert landing.recompute_proof(restarted, proof, landing=policy, entries=entries) == proof


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
@pytest.mark.parametrize("encoding", ["whole_file", "line_table"])
def test_one_entry_stack_preserves_reviewed_mode(tmp_path, encoding):
    path, target = "data/registry", "release"
    repo = tmp_path / encoding
    repo.mkdir()
    env = queue_seed_env(repo)
    git(repo, "init", "-q", "-b", target, env=env)
    _configure_index_modes(repo, env)
    (repo / "data").mkdir()
    file = repo / path
    file.write_bytes(_table_bytes(encoding, (b"m", b"base")))
    git(repo, "add", "--chmod=+x", "--", path, env=env)
    git(repo, "commit", "-qm", "base", env=env)
    base = git(repo, "rev-parse", "HEAD", env=env).decode().strip()
    git(repo, "rm", "-q", "--", path, env=env)
    git(repo, "commit", "-qm", "delete", env=env)
    tip = git(repo, "rev-parse", "HEAD", env=env).decode().strip()
    git(repo, "checkout", "-qb", "reviewed", base, env=env)
    file.write_bytes(_table_bytes(encoding, (b"a", b"new"), (b"m", b"base")))
    git(repo, "add", "--chmod=+x", "--", path, env=env)
    git(repo, "commit", "-qm", "reviewed", env=env)
    head = git(repo, "rev-parse", "HEAD", env=env).decode().strip()
    assert _listed_mode(repo, env, head, path) == "100755"
    assert _listed_mode(repo, env, tip, path) is None
    rows = (landing.RegistryRow(path, "owner-one", "rev-one", "set", "a", "new"),)
    reviews = (Review("review-one", head, _commit_tree(repo, env, head), "ACCEPT", True),)
    policy = _landing(target, path, encoding, "row", "|")
    args = dict(landing=policy, target_oid=tip, attempt_id="stack", identity=IDENTITY)
    entry = landing.StackEntry(base, head, rows, reviews)
    with make_store(repo) as store:
        # A missing line_table has no marker framing, so both builders refuse
        # before mode selection. whole_file renders the reviewed mode.
        if encoding == "line_table":
            _refuses("invalid_registry_encoding", landing.build_candidate, store,
                     reviewed_base=base, reviewed_head=head, rows=rows, reviews=reviews, **args)
            objects = set((store.scratch / "objects").rglob("*"))
            _refuses("invalid_registry_encoding", landing.build_stacked_candidate, store,
                     entries=(entry,), **args)
            assert set((store.scratch / "objects").rglob("*")) == objects
            return
        single = landing.build_candidate(store, reviewed_base=base, reviewed_head=head,
                                         rows=rows, reviews=reviews, **args)
        one = landing.build_stacked_candidate(store, entries=(entry,), **args)
        assert (one.commit, one.tree) == (single.commit, single.tree)
        private = {**env, **store.env}
        assert _listed_mode(repo, private, one.tree, path) == "100755"
        assert store.read_blob(one.tree, path) == b"a|new\n"
        _replay(repo, store, one, policy, (entry,))


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
@pytest.mark.parametrize(("mode", "target", "stack"), _MODE_SHAPES)
def test_stack_file_mode_follows_reviewed_head(registry_modes, mode, target, stack):
    repo, env = registry_modes["repo"], registry_modes["env"]
    path, policy = registry_modes["path"], registry_modes["policy"]
    tip = registry_modes["tips"][(mode, target)]
    if target == "absent" and mode == "100755":
        entries = registry_modes["bad"]
    elif stack == "differ":
        entries = registry_modes["differ"]
    elif target == "absent":
        entries = registry_modes["absent"]
    else:
        entries = registry_modes["entries"][mode]
    if stack == "one":
        entries = entries[:1]
    _bind_target(repo, env, tip)
    args = dict(landing=policy, target_oid=tip, attempt_id="stack-mode", identity=IDENTITY)
    with make_store(repo) as store:
        if mode == "100755" and target == "absent":
            entry = entries[0]
            _refuses("unrecorded_diff", landing.build_candidate, store, **args, **_single_args(entry))
            objects = set((store.scratch / "objects").rglob("*"))
            _refuses("unrecorded_diff", landing.build_stacked_candidate, store, entries=entries, **args)
            assert set((store.scratch / "objects").rglob("*")) == objects
            return
        proof = landing.build_stacked_candidate(store, entries=entries, **args)
        expected = _shape_mode(mode, target, stack)
        private = {**env, **store.env}
        commits = (proof.commit,) if len(entries) == 1 else (proof.parents[0], proof.commit)
        for oid in commits:
            assert _listed_mode(repo, private, _commit_tree(repo, private, oid), path) == expected
        if len(entries) == 1:
            single = landing.build_candidate(store, **args, **_single_args(entries[0]))
            assert (proof.commit, proof.tree) == (single.commit, single.tree)
        _replay(repo, store, proof, policy, entries)


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
@pytest.mark.parametrize("carrier", ["later", "earlier"])
def test_stack_file_mode_uses_first_carrying_head(registry_modes, carrier):
    repo, env = registry_modes["repo"], registry_modes["env"]
    path, policy = registry_modes["path"], registry_modes["policy"]
    tip = registry_modes["tips"][("100755", "deleted")]
    second = registry_modes["entries"]["100755"][0]
    if carrier == "later":
        first = _empty_entry(repo, env, registry_modes["root"], registry_modes["plain"], "rev-plain")
        expected = "100755"
    else:
        first = _empty_entry(repo, env, registry_modes["base644"], registry_modes["noted"], "rev-noted")
        expected = "100644"
    entries = (first, second)
    _bind_target(repo, env, tip)
    args = dict(landing=policy, target_oid=tip, attempt_id="stack-carrier", identity=IDENTITY)
    with make_store(repo) as store:
        proof = landing.build_stacked_candidate(store, entries=entries, **args)
        private = {**env, **store.env}
        assert _listed_mode(repo, private, _commit_tree(repo, private, proof.parents[0]), path) is None
        assert _listed_mode(repo, private, proof.tree, path) == expected
        assert store.read_blob(proof.tree, path) == b"a|one\n"
        _replay(repo, store, proof, policy, entries)


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_recreated_registry_withdrawal_omits_tree_entry(registry_modes):
    repo, env = registry_modes["repo"], registry_modes["env"]
    path, policy = registry_modes["path"], registry_modes["policy"]
    tip = registry_modes["tips"][("100755", "deleted")]
    added = registry_modes["entries"]["100755"][0]
    remover = _mode_entry(repo, env, path, registry_modes["root"], registry_modes["plain"],
                          "owner-one", "rev-remove", "a", None, operation="remove")
    entries = (added, remover)
    _bind_target(repo, env, tip)
    args = dict(landing=policy, target_oid=tip, attempt_id="stack-withdraw", identity=IDENTITY)
    with make_store(repo) as store:
        proof = landing.build_stacked_candidate(store, entries=entries, **args)
        private = {**env, **store.env}
        step = _commit_tree(repo, private, proof.parents[0])
        assert _listed_mode(repo, private, step, path) == "100755"
        assert store.read_blob(step, path) == b"a|one\n"
        assert _listed_mode(repo, private, proof.tree, path) is None
        assert store.read_blob(proof.tree, "plain.txt") == b"plain\n"
        _replay(repo, store, proof, policy, entries)
