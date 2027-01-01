# SPDX-License-Identifier: Apache-2.0
"""Link proofs and the failure contracts of the Teams path readers."""
import ast
import errno
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from aegis_core import team_path_proof as proof
from tests.conftest import symlink_or_skip
from tools import hierarchy_fresh_brief as legacy
import hierarchy_router as legacy_router


SEAMS = ("scope", "scope-check", "readiness", "trial", "consume", "check", "exists", "operation",
         "lock", "link", "parent", "parent-check", "ancestors", "ancestor-check", "read", "members")
ANCESTORS = ("prefix ancestor", "hop target", "traversal prefix", "post-traversal", "suffix ancestor")


class Guard:
    global_failure = identity_error = _global_failure = _identity_error = None

    def __init__(self, private=None, refusal=proof.PrivatePathError):
        self.private, self.refusal = private, refusal

    def current(self):
        if self.global_failure is not None:
            raise self.global_failure

    def identities(self):
        return set()

    def refuse(self, path):
        if path == self.private:
            raise self.refusal(path)

    __call__ = refuse

    def check_identity(self, path, info):
        self.refuse(path)

    def latch_global(self, error):
        if self.global_failure is None:
            self.global_failure = self._global_failure = error
        return self.global_failure

    _latch_global = latch_global


@pytest.fixture
def tree(tmp_path, monkeypatch):
    if not proof.descriptor_capabilities() or proof._symlink_reader() is None:
        pytest.skip("bounded directory-relative link proof unavailable")
    root = tmp_path.resolve()
    folder, private, step = root / "folder", root / "private", root / "step"
    for directory in (folder, private, step):
        directory.mkdir()
    live, touched = {}, set()

    def opening(name, flags, *, dir_fd=None):
        path = Path(name) if dir_fd is None else live[dir_fd] / name
        touched.add(path)
        fd = os.open(name, flags, dir_fd=dir_fd)
        live[fd] = path
        return fd

    def stated(name, *, dir_fd=None, follow_symlinks):
        touched.add(Path(name) if dir_fd is None else live[dir_fd] / name)
        return os.stat(name, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

    def closing(fd):
        live.pop(fd)
        os.close(fd)

    local = SimpleNamespace(**{**vars(os), "open": opening, "stat": stated, "close": closing})
    monkeypatch.setattr(proof, "os", local)
    yield SimpleNamespace(root=root, folder=folder, private=private, step=step, link=root / "link",
                          leaf=folder / "note", os=local, live=live, touched=touched)
    assert not live
    assert private not in touched


def failed(error, stage, kind, code=None):
    result = error.link_proof[2]
    assert type(result) is proof._ProofFailure and result.stage == stage
    assert type(result.error) is kind
    if code is not None:
        assert result.error.code == code
    return result.error


def compare(tree, link, path, answer, *, stage=None, failure=None, no_leaf=False, seam="check"):
    previous = Guard(tree.private, legacy_router.PrivatePathError)
    guard = Guard(tree.private)
    old, error = legacy_router.SymlinkPathError(link), proof.SymlinkPathError(link)
    assert legacy._disposition(old, guard=previous, path=path, seam=seam) == answer
    assert proof.disposition(error, guard=guard, path=path, seam=seam) == answer
    assert error.path_failure and not tree.live
    prior = old._private_alias_for[2]
    result = error.link_proof[2]
    assert error.link_proof == (guard, path, result)
    if stage:
        assert type(prior) is legacy._ProofFailure and prior.stage == stage
        assert type(prior.error) is (legacy_router.PrivatePathError if failure is proof.PrivatePathError else failure)
        failed(error, stage, failure)
    else:
        assert type(prior) is legacy._ProvedChain and type(result) is proof._ProvedChain
        assert prior.leaf == result.leaf and (result.leaf is None) == no_leaf
        assert prior.leaf_outcome == result.leaf_outcome and result.valid
    return error


def test_public_chain(tree):
    tree.leaf.touch()
    symlink_or_skip("folder", tree.link)
    path = tree.link / "note"
    error = compare(tree, tree.link, path, "global")
    guard, _, chain = error.link_proof
    assert chain.leaf == tree.leaf and chain.directory is None
    assert proof.MAX_SYMLINK_HOPS == legacy.MAX_SYMLINK_HOPS == 40
    for seam in SEAMS:
        assert proof.disposition(error, guard=guard, seam=seam, planned=lambda: False) == (
            proof.ROW_UNKNOWN if seam == "trial" else proof.GLOBAL)
        assert error.link_proof[2] is chain
    assert proof.disposition(error, guard=guard, seam="scope", inert=True, planned=pytest.fail) == proof.ABSENT
    assert proof.disposition(error, guard=guard, seam="readiness", planned=lambda: True) == (
        proof.PUBLIC_LINK_HOLD) == legacy.PUBLIC_LINK_HOLD
    tree.leaf.rename(tree.folder / "old")
    tree.leaf.touch()
    assert proof.disposition(error, guard=guard, seam="exists") == proof.QUARANTINE
    assert not chain.valid


@pytest.mark.parametrize("target,rest", [
    ("folder/note", ""), ("folder", ""), ("folder", "note"), ("second", ""), ("second", "note"),
    ("step/../folder", "note"), ("//", "note"), ("///", "note"), ("dangling", ""),
    ("folder", "dangling"), ("folder", "missing"), ("folder/missing", ""),
    ("step/..", ""), ("/", ""), ("folder", ".."),
])
def test_public_shapes(tree, target, rest):
    tree.leaf.touch()
    symlink_or_skip("folder" if rest else "folder/note", tree.root / "second")
    symlink_or_skip("missing", tree.root / "dangling")
    symlink_or_skip("missing", tree.folder / "dangling")
    if target in ("//", "///"):
        target += str(tree.folder).lstrip("/")
    symlink_or_skip(target, tree.link)
    compare(tree, tree.link, tree.link / rest, "row_unknown", seam="trial",
            no_leaf=target in ("step/..", "/") or rest == "..")


@pytest.mark.parametrize("target,rest,stage,kind", [
    ("missing", "note", "hop target", FileNotFoundError),
    ("missing/note", "", "suffix ancestor", FileNotFoundError),
    ("folder", "missing/note", "suffix ancestor", FileNotFoundError),
    ("missing/../folder", "note", "traversal prefix", FileNotFoundError),
    ("folder/note", "child", "chain", NotADirectoryError),
    ("private", "note", "hop target", proof.PrivatePathError),
    ("private/note", "", "suffix ancestor", proof.PrivatePathError),
    ("private/../folder", "note", "traversal prefix", proof.PrivatePathError),
    ("private", "", "final leaf", proof.PrivatePathError),
])
def test_unproved(tree, target, rest, stage, kind):
    tree.leaf.touch()
    symlink_or_skip(target, tree.link)
    error = compare(tree, tree.link, tree.link / rest, "quarantine", stage=stage, failure=kind)
    for seam in SEAMS:
        assert proof.disposition(error, guard=error.link_proof[0], seam=seam, inert=True,
                                 planned=pytest.fail) == proof.QUARANTINE


@pytest.mark.parametrize("direct,deep", [(True, False), (False, False), (True, True), (False, True)])
def test_denied(tree, direct, deep):
    if os.name != "posix" or not hasattr(os, "O_PATH") or os.geteuid() == 0:
        pytest.skip("real target denial requires unprivileged O_PATH")
    (tree.folder / "inner").mkdir()
    rest = "inner/note" if deep else "note"
    symlink_or_skip(tree.folder / rest if direct else tree.folder, tree.link)
    path = tree.link if direct else tree.link / rest
    tree.folder.chmod(0)
    try:
        if deep:
            compare(tree, tree.link, path, "quarantine", stage="suffix ancestor", failure=PermissionError)
            return
        for old in (True, False):
            guard = Guard()
            error = (legacy_router if old else proof).SymlinkPathError(tree.link)
            sort = legacy._disposition if old else proof.disposition
            assert sort(error, guard=guard, path=path, seam="scope", inert=True) == "absent"
            lookup = (error._private_alias_for if old else error.link_proof)[2]
            assert type(lookup) is (legacy if old else proof)._LinkLookupFailure
            assert lookup.error.errno == errno.EACCES and lookup.error.filename == str(path)
            if direct:
                assert sort(error, guard=guard, seam="check") == "global"
            else:
                with pytest.raises(PermissionError) as caught:
                    sort(error, guard=guard, seam="check")
                assert caught.value is lookup.error and caught.value.__cause__ is error
    finally:
        tree.folder.chmod(0o700)


@pytest.mark.parametrize("count", [2, 40, 41])
def test_hops(tree, count, monkeypatch):
    tree.leaf.touch()
    links = [tree.link] + [tree.root / str(index) for index in range(1, count)]
    for source, target in zip(links, links[1:] + [tree.link if count == 2 else tree.folder]):
        symlink_or_skip(target.name, source)
    reader, reads = proof._symlink_reader(), []

    def read(fd, name, size):
        reads.append(name)
        return reader(fd, name, size)

    monkeypatch.setattr(proof, "_symlink_reader", lambda: read)
    path = tree.link / "note"
    if count == 40:
        compare(tree, tree.link, path, "global")
    else:
        error = proof.SymlinkPathError(tree.link)
        assert proof.disposition(error, guard=Guard(), path=path, seam="exists") == proof.QUARANTINE
        failed(error, "chain", proof.PathRefusal, "chain_limit")
    assert len(reads) == 40


def test_unsupported(tmp_path, monkeypatch):
    monkeypatch.setattr(proof, "descriptor_capabilities", lambda: False)
    monkeypatch.setattr(proof, "os", SimpleNamespace(open=pytest.fail, stat=pytest.fail, close=os.close))
    error = proof.SymlinkPathError(tmp_path)
    assert proof.disposition(error, guard=Guard(), seam="check") == proof.QUARANTINE
    failed(error, "chain", proof.PathRefusal, "descriptors_unsupported")


def test_budget(tree, monkeypatch):
    symlink_or_skip("folder", tree.link)
    guard, error = Guard(), proof.SymlinkPathError(tree.link)
    assert proof.disposition(error, path=tree.link / "note", guard=guard, seam="check") == proof.GLOBAL
    chain = error.link_proof[2]
    monkeypatch.setattr(proof, "MAX_INPUT_NODES", 1)
    assert proof.disposition(error, guard=guard, seam="check") == proof.QUARANTINE
    assert not chain.valid
    other = proof.SymlinkPathError(tree.link)
    assert proof.disposition(other, guard=guard, seam="scope", inert=True) == proof.QUARANTINE
    failed(other, "chain", proof.PathRefusal, "chain_limit")


@pytest.mark.parametrize("seam", SEAMS)
@pytest.mark.parametrize("anchored", [True, False])
def test_raw_errors(tmp_path, seam, anchored):
    path, original = tmp_path / "stored", str(tmp_path / "other")
    guard = Guard()
    cases = [OSError(code, "detail", original) for code in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP,
                                                            errno.EACCES, errno.EIO)]
    cases += [OSError(), OSError(errno.EIO, "detail"), OSError(errno.EIO, None, original),
              OSError(errno.ENOTDIR, None, path.anchor), ValueError(), TypeError(), KeyError()]
    for error in cases:
        before = legacy._disposition(error, guard=guard, seam=seam, path=path)
        assert proof.disposition(error, guard=guard, seam=seam, path=path, planned=pytest.fail) == before
        with pytest.raises(Exception) as old:
            legacy._walk_error(error, path, seam=seam, anchored=anchored)
        with pytest.raises(Exception) as new:
            proof.walk_error(error, path, guard=guard, seam=seam, anchored=anchored)
        a, b = old.value, new.value
        assert (a is error) == (b is error) and error.path_failure
        if type(a) is legacy_router.SymlinkPathError:
            assert type(b) is proof.SymlinkPathError and a.path == b.path == path
        elif type(a) is ValueError and a is not error:
            assert type(b) is proof.PathRefusal
            assert b.code == ("lock_unavailable" if seam == "lock" else "parent_not_directory")
        else:
            assert type(a) is type(b)
            if isinstance(a, OSError):
                assert (a.errno, a.filename, a.strerror) == (b.errno, b.filename, b.strerror)


def test_request_failures(tmp_path):
    guard, outer = Guard(tmp_path), ValueError()
    for seam in ("scope", "readiness", "trial", "consume"):
        assert proof.disposition(outer, guard=guard, path=tmp_path, seam=seam, inert=True) == proof.QUARANTINE
    assert proof.disposition(outer, guard=guard, seam="unknown") == proof.GLOBAL
    for error in (proof.PrivatePathError(tmp_path), proof.ProofPathError("link_proof_failed")):
        assert proof.disposition(error, guard=guard, seam="trial") == proof.QUARANTINE
    outer.__cause__ = guard.identity_error = PermissionError()
    assert proof.disposition(outer, guard=guard, seam="trial") == proof.GLOBAL
    assert outer.path_failure and guard.identity_error.path_failure
    with pytest.raises(PermissionError) as caught:
        proof.walk_error(outer, tmp_path, guard=guard, seam="check")
    assert caught.value is guard.identity_error is guard.global_failure
    assert proof.disposition(outer, guard=Guard(), seam="trial") == proof.ROW_UNKNOWN


@pytest.mark.parametrize("code", [errno.ENOTDIR, errno.EIO])
@pytest.mark.parametrize("direct", [True, False])
def test_lookup_error(tree, code, direct):
    symlink_or_skip(tree.leaf if direct else tree.folder, tree.link)
    path = tree.link if direct else tree.link / "note"
    guard, error = Guard(), proof.SymlinkPathError(tree.link)
    stated = tree.os.stat

    def lookup(name, **kwargs):
        if name == "note":
            raise OSError(code, "lookup", name)
        return stated(name, **kwargs)

    tree.os.stat = lookup
    assert proof.disposition(error, guard=guard, path=path, seam="scope", inert=True) == proof.ABSENT
    result = error.link_proof[2]
    if code == errno.ENOTDIR:
        assert type(result) is proof._ProvedChain and result.leaf_outcome == ("errno", code)
    else:
        assert type(result) is proof._LinkLookupFailure and result.proof.valid
    if direct or code == errno.ENOTDIR:
        assert proof.disposition(error, guard=guard, seam="check") == proof.GLOBAL
        return
    for seam in SEAMS:
        with pytest.raises(OSError) as caught:
            proof.disposition(error, guard=guard, seam=seam)
        target = caught.value
        assert target is result.error and target.__cause__ is error
        assert target.errno == code and target.filename == str(path)
        assert proof.disposition(target, guard=guard, seam=seam) == proof.GLOBAL
    assert proof.disposition(target, guard=Guard(), seam="check") == proof.QUARANTINE
    assert proof.disposition(target, guard=guard, seam="check", path=tree.root) == proof.QUARANTINE
    tree.os.stat = stated
    assert proof.disposition(error, guard=guard, seam="scope", inert=True) == proof.QUARANTINE
    assert not result.proof.valid


def test_new_object(tree):
    symlink_or_skip(tree.folder, tree.link)
    guard, error = Guard(), proof.SymlinkPathError(tree.link)
    stated = tree.os.stat

    def denied(name, **kwargs):
        if name == "note":
            raise PermissionError(errno.EACCES, "denied", name)
        return stated(name, **kwargs)

    tree.os.stat = denied
    with pytest.raises(PermissionError) as target:
        proof.disposition(error, guard=guard, seam="parent", path=tree.link / "note")
    with pytest.raises(PermissionError) as mapped:
        proof.walk_error(target.value, tree.link, guard=guard, seam="parent")
    assert proof.disposition(mapped.value, guard=guard, seam="consume", path=tree.root) == proof.GLOBAL
    assert mapped.value is not target.value and mapped.value.filename == "note"


@pytest.mark.parametrize("stage", ANCESTORS + ("direct-leaf destination", "link", "final identity",
                                              "cleanup", "recheck", "chain"))
@pytest.mark.parametrize("code", [errno.EACCES, errno.EIO, errno.ENOENT, errno.ELOOP, errno.EBADF,
                                  errno.ENOTDIR, None, MemoryError])
def test_step_failure(tree, monkeypatch, stage, code):
    tree.leaf.touch()
    direct = stage == "direct-leaf destination"
    symlink_or_skip("step/../folder/note" if direct else "step/../folder", tree.link)
    path = tree.link if direct else tree.link / "note"
    guard, error = Guard(), proof.SymlinkPathError(tree.link)
    operation = proof._proof_operation
    fault = MemoryError() if code is MemoryError else OSError(code, "fault")

    def inject(owner, layer, action, *args, **kwargs):
        if layer != stage:
            return operation(owner, layer, action, *args, **kwargs)

        def fail():
            if layer == "cleanup":
                action(*args, **kwargs)
            raise fault

        return operation(owner, layer, fail)

    monkeypatch.setattr(proof, "_proof_operation", inject)
    assert proof.disposition(error, guard=guard, seam="check", path=path) == proof.QUARANTINE
    if stage == "recheck":
        chain = error.link_proof[2]
        assert type(chain) is proof._ProvedChain and not chain.valid
    else:
        assert failed(error, stage, type(fault)) is fault
    monkeypatch.setattr(proof, "_proof_operation", operation)
    assert proof.disposition(error, guard=guard, seam="scope", inert=True) == proof.QUARANTINE
    diagnostic = stage in ANCESTORS and code in (errno.EIO, errno.EACCES)
    for seam in ("check", "ancestors"):
        with pytest.raises(proof.PathRefusal) as caught:
            proof.walk_error(error, path, guard=guard, seam=seam)
        if diagnostic:
            assert type(caught.value) is proof.ProofPathError and caught.value.__cause__ is error
            assert caught.value.code == "link_proof_failed" and caught.value.path_failure
        elif seam == "ancestors":
            assert caught.value.code == "parent_not_directory"
        else:
            assert caught.value is error


@pytest.mark.parametrize("direct", [True, False])
@pytest.mark.parametrize("fault", ["descriptor", "no memory", "leaf memory", "A-B-A-B"])
def test_capture(tree, monkeypatch, direct, fault):
    symlink_or_skip(tree.leaf if direct else tree.folder, tree.link)
    path = tree.link if direct else tree.link / "note"
    guard, error = Guard(), proof.SymlinkPathError(tree.link)
    stage = "prefix ancestor" if direct else "suffix ancestor"
    kind, code = proof.PathRefusal, "chain_changed"
    if fault == "descriptor":
        def changed(fd):
            info = os.fstat(fd)
            if fd == next(iter(tree.live)) and list(tree.live.values()).count(tree.live[fd]) == 2:
                return tree.step.stat()
            return info

        tree.os.fstat = changed
    elif fault == "no memory":
        class Allocation(proof._ProofValue):
            def __init__(self, value):
                if isinstance(value, proof._ProvedChain) and value.directory is not None:
                    raise MemoryError()
                super().__init__(value)

        monkeypatch.setattr(proof, "_ProofValue", Allocation)
        kind, code = MemoryError, None
    elif fault == "leaf memory":
        class Allocation(proof._LeafLookup):
            def __init__(self, label, value, token):
                if label == "present":
                    raise MemoryError()
                super().__init__(label, value, token)

        tree.leaf.touch()
        monkeypatch.setattr(proof, "_LeafLookup", Allocation)
        stage, kind, code = "final leaf", MemoryError, None
    else:
        stage = "direct-leaf destination" if direct else stage
        alternate, saved = tree.root / "alternate", tree.root / "saved"
        alternate.mkdir()
        token, recheck, witness = proof._proof_token, proof._proof_recheck, proof._recheck_final_witness

        def swapped(action, *args):
            tree.folder.rename(saved)
            alternate.rename(tree.folder)
            try:
                return action(*args)
            finally:
                tree.folder.rename(alternate)
                saved.rename(tree.folder)

        def opening(*args):
            return swapped(token, *args) if args[2] == tree.leaf else token(*args)

        def checking(chain):
            if chain.leaf != tree.leaf or chain.directory is None:
                return recheck(chain)
            tree.folder.rename(alternate)
            saved.rename(tree.folder)
            try:
                return recheck(chain)
            finally:
                tree.folder.rename(saved)
                alternate.rename(tree.folder)

        def verifying(chain):
            return swapped(witness, chain) if chain.leaf == tree.leaf else witness(chain)

        monkeypatch.setattr(proof, "_proof_token", opening)
        monkeypatch.setattr(proof, "_proof_recheck", checking)
        monkeypatch.setattr(proof, "_recheck_final_witness", verifying)
    assert proof.disposition(error, guard=guard, seam="exists", path=path) == proof.QUARANTINE
    failed(error, stage, kind, code)
    assert not tree.live


@pytest.mark.parametrize("change", ["step", "late link", "witness", "link", "file", "denied"])
def test_recheck(tree, monkeypatch, change):
    symlink_or_skip("step/../folder", tree.link)
    guard, error = Guard(), proof.SymlinkPathError(tree.link)
    assert proof.disposition(error, guard=guard, path=tree.link / "note", seam="check") == proof.GLOBAL
    chain = error.link_proof[2]
    assert chain.valid and chain.leaf_outcome == ("errno", errno.ENOENT)
    if change == "step":
        tree.step.rename(tree.root / "old")
        tree.step.mkdir()
    elif change == "late link":
        stable = proof._stable_link

        def changed(*args):
            tree.link.rename(tree.root / "old")
            symlink_or_skip(tree.private, tree.link)
            return stable(*args)

        monkeypatch.setattr(proof, "_stable_link", changed)
    elif change == "witness":
        witness = proof._recheck_final_witness

        def exchanged(token):
            tree.folder.rename(tree.root / "old")
            tree.folder.mkdir()
            return witness(token)

        monkeypatch.setattr(proof, "_recheck_final_witness", exchanged)
    elif change == "link":
        symlink_or_skip(tree.private, tree.leaf)
    elif change == "file":
        tree.leaf.touch()
    else:
        stated = tree.os.stat

        def denied(name, **kwargs):
            if name == "note":
                raise PermissionError(errno.EACCES, "denied", name)
            return stated(name, **kwargs)

        tree.os.stat = denied
    for seam in SEAMS:
        assert proof.disposition(error, guard=guard, seam=seam, inert=True) == proof.QUARANTINE
        assert error.link_proof[2] is chain and not chain.valid


@pytest.mark.parametrize("change", ["guard", "path", "proved"])
def test_binding(tree, change):
    symlink_or_skip(tree.folder, tree.link)
    symlink_or_skip(tree.private, tree.root / "other")
    guard, error = Guard(tree.private), proof.SymlinkPathError(tree.link)
    path = tree.link / "note"
    assert proof.disposition(error, guard=guard, path=path, seam="check") == proof.GLOBAL
    token = error.link_proof[2]
    if change == "proved":
        assert not token.proved(Guard()) and token.proved(guard)
        return
    other = Guard(tree.folder) if change == "guard" else guard
    candidate = path if change == "guard" else tree.root / "other" / "note"
    assert proof.disposition(error, guard=other, path=candidate, seam="check") == proof.QUARANTINE
    failed(error, "hop target", proof.PrivatePathError)
    assert proof.disposition(error, guard=guard, path=path, seam="check") == proof.GLOBAL
    assert error.link_proof[2] is not token and token.valid


@pytest.mark.parametrize("stage", ["link", "hop target", "cleanup", "recheck", "close", "both"])
def test_policy(tree, monkeypatch, stage):
    symlink_or_skip(tree.folder, tree.link)
    guard, error = Guard(), proof.SymlinkPathError(tree.link)
    path = tree.link / "note"
    policy = proof.CapturedPolicyError("failure_chain_limit")
    operation, close = proof._proof_operation, tree.os.close
    selected = []

    def closing(fd):
        close(fd)
        if selected and stage in ("close", "both"):
            raise OSError(errno.EIO, "close")

    def inject(owner, layer, action, *args, **kwargs):
        if owner is guard and layer == ("cleanup" if stage in ("close", "both") else stage):
            selected.append(layer)
            if stage != "close":
                owner.latch_global(policy)
        return operation(owner, layer, action, *args, **kwargs)

    tree.os.close = closing
    monkeypatch.setattr(proof, "_proof_operation", inject)
    if stage == "close":
        assert proof.disposition(error, guard=guard, seam="scope", path=path, inert=True) == proof.QUARANTINE
        assert failed(error, "cleanup", OSError).errno == errno.EIO
    else:
        with pytest.raises(proof.CapturedPolicyError) as caught:
            proof.disposition(error, guard=guard, seam="check", path=path)
        assert caught.value is guard.global_failure is policy and policy.path_failure
        with pytest.raises(proof.CapturedPolicyError) as again:
            proof.disposition(error, guard=guard, seam="check")
        assert again.value is policy
    assert selected and not tree.live
    tree.os.close = close
    assert proof.disposition(error, guard=Guard(), path=path, seam="check") == proof.GLOBAL


def test_live_token(tree):
    symlink_or_skip(tree.folder, tree.link)
    guard, error = Guard(), proof.SymlinkPathError(tree.link)
    assert proof.disposition(error, guard=guard, path=tree.link / "note", seam="check") == proof.GLOBAL
    for token in (object(), error.link_proof[2]):
        with pytest.raises(proof.PathRefusal) as caught:
            proof._final_leaf_lookup(token)
        assert caught.value.code == "chain_unproved"
    with pytest.raises(proof.PathRefusal) as caught:
        proof._LinkLookupFailure(OSError(), object())
    assert caught.value.code == "chain_unproved"


def test_only_final_lookup_sets_leaf_refusal():
    tree = ast.parse(Path(proof.__file__).read_bytes())
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    assignments = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr == "leaf_refusal" and isinstance(node.ctx, ast.Store):
            while not isinstance(node, ast.FunctionDef):
                node = parents[node]
            assignments.append(node.name)
    assert assignments == ["_final_leaf_lookup"]
