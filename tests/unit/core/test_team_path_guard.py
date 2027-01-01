# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Reader contracts and release precedence at the public path boundaries."""
import ast
from concurrent.futures import Future, ThreadPoolExecutor
import errno
import os
from pathlib import Path, PureWindowsPath
import stat
import sys
import threading
import traceback
from types import SimpleNamespace

import pytest

from aegis_core import team_path_guard as reader, team_path_proof as proof
from aegis_core.team_host_registry import HostRefusal
from tests.conftest import symlink_or_skip
from tools import hierarchy_fresh_brief as legacy
import hierarchy_router as router


def identity(info):
    return info.st_dev, info.st_ino


class Policy:
    identity_error = global_failure = _identity_error = _global_failure = None

    def __init__(self, private=None, refusal=proof.PrivatePathError):
        self.private, self.refusal = private, refusal
        self.hidden = {identity(private.stat())} if private else set()
        self.calls, self.checked = [], []

    def current(self):
        if self.global_failure is not None:
            raise self.global_failure

    def identities(self):
        return self.hidden

    def refuse(self, path):
        self.current()
        if self.private == path or self.private in path.parents:
            raise self.refusal(path)

    def __call__(self, path):
        self.calls.append(path)
        self.refuse(path)

    def check_identity(self, path, info):
        self.checked.append((path, identity(info)))
        if identity(info) in self.hidden:
            raise self.refusal(path)

    def latch_global(self, error):
        if self.global_failure is None:
            self.global_failure = self._global_failure = error
        return self.global_failure

    _latch_global = latch_global


class Handles:
    """Record each acquisition separately even if the OS recycles its number."""

    def __init__(self, root):
        self.root = root
        self.live, self.opened, self.closed = {}, [], []
        self.os = SimpleNamespace(**{**vars(os), "open": self.open, "close": self.close})

    def open(self, name, flags, *, dir_fd=None):
        path = self.live[dir_fd][1] / name if dir_fd is not None else Path(name)
        fd = os.open(name, flags, dir_fd=dir_fd)
        assert fd not in self.live
        record = len(self.opened), path, identity(os.fstat(fd))
        self.opened.append(record)
        self.live[fd] = record
        return fd

    def close(self, fd):
        record = self.live.pop(fd)
        try:
            assert identity(os.fstat(fd)) == record[2]
        finally:
            os.close(fd)
        self.closed.append(record)

    def released(self):
        assert not self.live and sorted(self.closed) == self.opened


@pytest.fixture
def handles(tmp_path, monkeypatch):
    tracked = Handles(tmp_path.resolve())
    monkeypatch.setattr(reader, "os", tracked.os)
    monkeypatch.setattr(proof, "os", tracked.os)
    monkeypatch.setattr(legacy, "os", tracked.os)
    yield tracked
    tracked.released()


@pytest.fixture
def native(handles):
    if not proof.descriptor_capabilities():
        pytest.skip("needs directory descriptors")
    return handles


def link_proof():
    if legacy._symlink_reader() is None:
        pytest.skip("needs bounded readlinkat")


def test_previous_and_held_close(native):
    link = native.root / "link"
    symlink_or_skip(".", link, target_is_directory=True)
    for second, fatal in ((False, False), (True, False), (True, True)):
        faults = [OSError(errno.EIO, "previous"), OSError(errno.EIO, "held")]
        guard, error = Policy(), proof.SymlinkPathError(link)
        policy = proof.CapturedPolicyError("failure_chain_limit")
        start = len(native.closed)

        def close(fd):
            native.close(fd)
            attempt = len(native.closed) - start
            if attempt == 2 or second and attempt == 3:
                if fatal and attempt == 2:
                    faults[0].__cause__ = policy
                raise faults[attempt - 2]

        native.os.close = close
        if fatal:
            with pytest.raises(proof.CapturedPolicyError) as caught:
                proof.disposition(error, guard=guard, seam="check")
            assert caught.value is guard.global_failure is policy
        else:
            assert proof.disposition(error, guard=guard, seam="check") == proof.QUARANTINE
            assert error.link_proof[2].error is faults[0]
        assert len(native.closed) - start == 3
        native.released()


def test_snapshot_close(native):
    link_proof()
    link = native.root / "link"
    symlink_or_skip(".", link, target_is_directory=True)
    faults = [OSError(errno.EIO, "inner"), OSError(errno.EIO, "outer")]
    failed = []

    def close(fd):
        native.close(fd)
        if native.closed[-1][1] == native.root and (failed or any(
                record[1] == native.root for record in native.live.values())):
            failed.append(native.closed[-1])
            raise faults[len(failed) - 1]

    native.os.close = close
    error = proof.SymlinkPathError(link)
    path = link / "missing"
    assert proof.disposition(error, guard=Policy(), seam="check", path=path) == proof.QUARANTINE
    failure = error.link_proof[2]
    assert failure.stage == "link" and failure.error is faults[0]
    assert len(failed) == 2 and failed[0][0] > failed[1][0]
    native.released()
    native.os.close = native.close
    assert proof.disposition(error, guard=Policy(), seam="check", path=path) == proof.GLOBAL


@pytest.mark.parametrize("scope", [False, True])
def test_no_descriptors(handles, monkeypatch, scope):
    present = handles.root / "file"
    present.touch()
    private = handles.root / "private"
    private.mkdir()
    guard = Policy(private)

    def unexpected_lookup(*args, **kwargs):
        pytest.fail("filesystem lookup without directory handles")

    monkeypatch.setattr(reader, "reference_descriptors", lambda: False)
    monkeypatch.setattr(reader, "os", SimpleNamespace(stat=unexpected_lookup, lstat=unexpected_lookup,
                                                      open=unexpected_lookup, fstat=unexpected_lookup))
    with pytest.raises(proof.PrivatePathError) as caught:
        reader.reference_check(private / "child", guard=guard, scope=scope)
    assert caught.value.code == "private_path"
    for path in (present, handles.root / "missing", Path(present.anchor)):
        with pytest.raises(proof.PathRefusal) as caught:
            reader.reference_check(path, guard=guard, scope=scope)
        assert type(caught.value) is proof.PathRefusal and caught.value.code == "descriptors_unsupported"


@pytest.mark.parametrize("scope", [False, True])
def test_parent_swapped_before_leaf(native, scope):
    public, private, saved = (native.root / name for name in ("public", "private", "saved"))
    public.mkdir()
    private.mkdir()
    leaf = public / "leaf"
    leaf.touch()
    other = private / leaf.name
    other.touch()
    guard = Policy(private)

    def swap(name, **kwargs):
        if Path(name).name == leaf.name:
            public.rename(saved)
            symlink_or_skip(private, public, target_is_directory=True)
        return os.stat(name, **kwargs)

    native.os.stat = swap
    info, marks = reader.reference_check(leaf, guard=guard, scope=scope)
    assert public.is_symlink() and os.path.samestat(info, (saved / leaf.name).stat())
    assert not os.path.samestat(info, other.stat())
    assert marks[-1] == (public.name, proof.directory_mark(saved.stat()))
    native.released()


@pytest.mark.parametrize("replacement", ["link", "missing", "file"])
@pytest.mark.parametrize("consume", [False, True])
def test_parent_swapped_before_open(native, replacement, consume):
    folder, private, saved = (native.root / name for name in ("sub", "private", "saved"))
    folder.mkdir()
    private.mkdir()
    guard = Policy(private)

    def swap(name, flags, *, dir_fd=None):
        if name == folder.name:
            folder.rename(saved)
            if replacement == "link":
                symlink_or_skip(private, folder, target_is_directory=True)
            elif replacement == "file":
                folder.touch()
        return native.open(name, flags, dir_fd=dir_fd)

    native.os.open = swap
    with pytest.raises(proof.PathRefusal) as caught:
        if consume:
            reader.reference_parent(folder, guard=guard)
        else:
            reader.reference_check(folder / "leaf", guard=guard)
    assert type(caught.value) is proof.PathRefusal and caught.value.code == "ancestor_changed"
    assert caught.value.__cause__.errno == (errno.ENOENT if replacement == "missing" else errno.ENOTDIR)
    native.released()
    if replacement != "missing":
        folder.unlink()
    saved.rename(folder)
    native.os.open = native.open
    assert reader.reference_check(folder / "leaf", guard=guard) is None


def test_checked_paths(native):
    assert reader.reference_descriptors() == legacy._reference_descriptors()
    folder = native.root / "folder"
    folder.mkdir()
    leaf = folder / "file"
    leaf.touch()
    for path in (Path(folder.anchor), leaf, folder / "missing", leaf / "child"):
        for scope in (False, True):
            old, guard = Policy(), Policy()
            expected = legacy._reference_check(path, _guard=old, _scope=scope)
            native.released()
            result = reader.reference_check(path, guard=guard, scope=scope)
            assert guard.calls.count(path) == 1
            assert guard.checked == old.checked
            if path in (leaf, Path(folder.anchor)):
                assert proof.reference_mark(result[0]) == proof.reference_mark(expected[0])
                assert result[1] == expected[1]
                if result[1]:
                    assert result[1][0][0] == path.anchor
            else:
                assert result is expected is None
            native.released()
    guard = Policy()
    old_fd, expected = legacy._reference_parent(folder, _guard=Policy())
    native.os.close(old_fd)
    fd, marks = reader.reference_parent(folder, guard=guard)
    try:
        assert list(native.live) == [fd] and marks == expected
        assert os.path.samestat(os.fstat(fd), folder.stat())
        assert [name for name, _ in marks] == list(folder.parts)
    finally:
        reader.close_reference_directory(fd, guard=guard)
    assert guard.calls == [folder] and {path for path, _ in guard.checked} == {folder}


def test_entry_refusals(handles, monkeypatch):
    private = handles.root / "private"
    private.mkdir()
    guard = Policy(private)
    monkeypatch.setattr(reader, "os", SimpleNamespace(open=pytest.fail, stat=pytest.fail, lstat=pytest.fail))
    monkeypatch.setattr(reader, "reference_descriptors", lambda: False)
    for call in (reader.reference_parent, reader.reference_check):
        for path in (private, private / "nested" / "child"):
            with pytest.raises(proof.PrivatePathError) as caught:
                call(path, guard=guard)
            assert caught.value.path == path and caught.value.code == "private_path"
            assert proof.disposition(caught.value, guard=guard, seam="check") == proof.QUARANTINE
        for path in (Path("sensitive"), private / ".."):
            with pytest.raises(proof.PathRefusal) as caught:
                call(path, guard=guard)
            assert caught.value.code == "path_not_absolute"
        with pytest.raises(proof.PrivatePathError) as caught:
            call(PureWindowsPath("//server/share/sensitive"), guard=guard)
        assert caught.value.code == "unsupported_anchor"
    with pytest.raises(proof.PathRefusal) as caught:
        reader.reference_parent(handles.root, guard=guard)
    assert caught.value.code == "descriptors_unsupported"


def test_private_identity(native):
    private, alias = native.root / "private", native.root / "alias"
    private.mkdir()
    guard, old = Policy(private), Policy(private, router.PrivatePathError)
    private.rename(alias)
    path = alias / "nested" / "leaf"

    def no_child(name, **kwargs):
        assert name != "nested"
        return os.stat(name, **kwargs)

    native.os.stat = no_child
    with pytest.raises(router.PrivatePathError) as expected:
        legacy._reference_check(path, _guard=old)
    with pytest.raises(proof.PrivatePathError) as caught:
        reader.reference_check(path, guard=guard)
    assert caught.value.path == expected.value.path and caught.value.code == "private_path"
    assert guard.checked == old.checked and guard.checked[-1][1] == identity(alias.stat())
    assert all(record[1] != alias for record in native.opened)
    native.os.stat = os.stat
    file = alias / "file"
    file.touch()
    leaf_guard = Policy()
    leaf_guard.hidden.add(identity(file.stat()))
    with pytest.raises(proof.PrivatePathError) as caught:
        reader.reference_check(file, guard=leaf_guard)
    assert caught.value.path == file and caught.value.code == "private_path"
    assert reader.reference_check(file, guard=Policy())[1]


def test_reparse(native, monkeypatch):
    leaf = native.root / "reparse"
    leaf.touch()
    bit = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 1024)
    local = SimpleNamespace(**{**vars(stat), "FILE_ATTRIBUTE_REPARSE_POINT": bit})
    monkeypatch.setattr(proof, "stat", local)
    monkeypatch.setattr(legacy, "stat", local)

    def stated(name, **kwargs):
        info = os.stat(name, **kwargs)
        if name == leaf.name:
            return SimpleNamespace(st_file_attributes=bit, st_mode=info.st_mode, st_dev=info.st_dev,
                                   st_ino=info.st_ino, st_size=info.st_size, st_mtime_ns=info.st_mtime_ns,
                                   st_ctime_ns=info.st_ctime_ns)
        return info

    native.os.stat = stated
    for path in (leaf, leaf / "suffix"):
        with pytest.raises(router.SymlinkPathError) as old:
            legacy._reference_check(path, _guard=Policy())
        with pytest.raises(proof.SymlinkPathError) as caught:
            reader.reference_check(path, guard=Policy())
        assert caught.value.path == old.value.path == leaf and caught.value.code == "symlink_path"


def test_exchange(native):
    folder, private, saved = (native.root / name for name in ("folder", "private", "saved"))
    folder.mkdir()
    private.mkdir()
    path = folder / "child"

    def swap(name, flags, *, dir_fd=None):
        if name != folder.name:
            assert name != path.name
            return native.open(name, flags, dir_fd=dir_fd)
        folder.rename(saved)
        private.rename(folder)
        try:
            return native.open(name, flags, dir_fd=dir_fd)
        finally:
            folder.rename(private)
            saved.rename(folder)

    native.os.open = swap
    for hidden, kind, code in ((private, proof.PrivatePathError, "private_path"),
                               (None, proof.PathRefusal, "ancestor_changed")):
        with pytest.raises(router.PrivatePathError if hidden else ValueError) as old:
            legacy._reference_parent(path, _guard=Policy(hidden, router.PrivatePathError))
        with pytest.raises(kind) as caught:
            reader.reference_parent(path, guard=Policy(hidden))
        assert type(caught.value) is kind and caught.value.code == code
        if hidden:
            assert caught.value.path == old.value.path == path
        native.released()
    native.os.open = native.open
    assert reader.reference_check(path, guard=Policy()) is None


def test_reader_tolerates_missing_identity(native):
    def missing(fd):
        info = os.fstat(fd)
        return SimpleNamespace(st_dev=info.st_dev, st_ino=0, st_mode=info.st_mode,
                               st_size=info.st_size, st_mtime_ns=info.st_mtime_ns,
                               st_ctime_ns=info.st_ctime_ns)

    native.os.fstat = missing
    previous, expected = legacy._reference_parent(native.root, _guard=Policy())
    native.os.close(previous)
    fd, actual = reader.reference_parent(native.root, guard=Policy())
    try:
        assert actual == expected and all(mark[1] == 0 for _, mark in actual)
    finally:
        reader.close_reference_directory(fd, guard=Policy())


def test_links(native):
    root = native.root
    private, alias = root / "private", root / "alias"
    private.mkdir()
    symlink_or_skip(private, alias, target_is_directory=True)
    missing, directory = root / "broken", root / "directory"
    symlink_or_skip("missing", missing)
    symlink_or_skip(".", directory, target_is_directory=True)
    for path, link in ((alias / "child", alias), (missing, missing), (directory / "missing", directory)):
        guard, previous = Policy(private), Policy(private, router.PrivatePathError)
        for scope in (False, True):
            with pytest.raises(router.SymlinkPathError) as old:
                legacy._reference_check(path, _guard=previous, _scope=scope)
            with pytest.raises(proof.SymlinkPathError) as caught:
                reader.reference_check(path, guard=guard, scope=scope)
            assert caught.value.path == old.value.path == link and caught.value.code == "symlink_path"
            result = proof.disposition(caught.value, guard=guard, path=path, seam="check")
            assert result == legacy._disposition(old.value, guard=previous, path=path, seam="check")
            if link == alias:
                assert result == proof.QUARANTINE
            native.released()
        if legacy._symlink_reader() is not None:
            if link == alias:
                with pytest.raises(proof.SymlinkPathError) as caught:
                    reader.reference_parent(path, guard=guard)
                assert caught.value.path == alias
            else:
                with pytest.raises(OSError) as old:
                    legacy._reference_parent(path, _guard=previous)
                with pytest.raises(type(old.value)) as caught:
                    reader.reference_parent(path, guard=guard)
                assert caught.value.errno == old.value.errno and caught.value.filename == old.value.filename
                if sys.platform == "linux":
                    assert type(caught.value) is NotADirectoryError and caught.value.errno == errno.ENOTDIR
    assert all(record[1] != private for record in native.opened)


def test_through_link_lookup(native):
    link_proof()
    link = native.root / "alias"
    symlink_or_skip(".", link, target_is_directory=True)
    path = link / "note"

    def lookup(name, **kwargs):
        if name == path.name:
            raise PermissionError(errno.EACCES, "lookup", name)
        return os.stat(name, **kwargs)

    native.os.stat = lookup
    for scope in (False, True):
        with pytest.raises(PermissionError) as old:
            legacy._reference_check(path, _guard=Policy(), _scope=scope)
        with pytest.raises(PermissionError) as caught:
            reader.reference_check(path, guard=Policy(), scope=scope)
        assert caught.value.errno == old.value.errno == errno.EACCES
        assert caught.value.filename == old.value.filename == str(path)
        assert caught.value.link_proof[2].error is caught.value


def test_parent_diagnostics(native):
    folder = native.root / "folder"
    folder.mkdir()
    path = folder / "leaf"

    def stated(name, **kwargs):
        if name == folder.name:
            raise OSError(code, "failure", str(folder))
        return os.stat(name, **kwargs)

    native.os.stat = stated
    for code in (errno.ELOOP, errno.ENOTDIR, errno.EACCES):
        for checking in (False, True):
            link = checking and code == errno.ELOOP
            with pytest.raises(router.SymlinkPathError if link else OSError) as old:
                legacy._reference_parent(folder, _guard=Policy(), _checking=checking)
            with pytest.raises(proof.SymlinkPathError if link else OSError) as caught:
                reader.reference_parent(folder, guard=Policy(), checking=checking)
            if link:
                assert caught.value.path == old.value.path == folder
            else:
                assert caught.value.errno == old.value.errno == code
                assert caught.value.filename == old.value.filename == folder.name
            native.released()
        for scope in (False, True):
            if code == errno.ENOTDIR:
                assert reader.reference_check(path, guard=Policy(), scope=scope) is None
            elif code == errno.ELOOP:
                with pytest.raises(proof.SymlinkPathError) as caught:
                    reader.reference_check(path, guard=Policy(), scope=scope)
                assert caught.value.path == folder and caught.value.code == "symlink_path"
            else:
                with pytest.raises(PermissionError) as denied:
                    reader.reference_check(path, guard=Policy(), scope=scope)
                assert denied.value.errno == code and denied.value.filename == str(path)


def test_reader_release(native):
    folder = native.root
    file = folder / "file"
    file.touch()
    failures = []

    def closing(fd):
        native.close(fd)
        if native.closed[-1][1] == folder:
            failures.append(OSError(errno.EIO, "close"))
            raise failures[-1]

    native.os.close = closing
    for path in (file, folder / "missing"):
        with pytest.raises(proof.ProofPathError) as caught:
            reader.reference_check(path, guard=Policy())
        assert caught.value.code == "link_proof_failed" and caught.value.__cause__ is failures[-1]
        native.released()
    for latched in (False, True):
        guard = Policy()
        fatal = proof.CapturedPolicyError("failure_chain_limit")
        fd, _ = reader.reference_parent(folder, guard=guard)
        if latched:
            guard.latch_global(fatal)
        with pytest.raises(proof.CapturedPolicyError) as caught:
            reader.close_reference_directory(fd, guard=guard, error=None if latched else fatal)
        assert caught.value is guard.global_failure is fatal
        native.released()
    native.os.close = native.close
    assert reader.reference_check(file, guard=Policy())[1]


def test_nested_reader_release(native):
    faults = [OSError(errno.EIO, "first"), OSError(errno.EIO, "second")]
    guard = Policy()

    def close(fd):
        native.close(fd)
        raise faults[len(native.closed) - 1]

    native.os.close = close
    with pytest.raises(proof.ProofPathError) as caught:
        reader.reference_parent(native.root, guard=guard)
    assert caught.value.__cause__ is faults[0] and len(native.closed) == 2
    native.released()
    native.os.close = native.close
    fd, _ = reader.reference_parent(native.root, guard=guard)

    def another(fd):
        native.close(fd)
        raise OSError(errno.EIO, "outer")

    native.os.close = another
    with pytest.raises(proof.ProofPathError) as again:
        reader.close_reference_directory(fd, guard=guard, error=caught.value)
    assert again.value is caught.value and again.value.__cause__ is faults[0]


def test_latched_during_unwind(native):
    guard = Policy()
    fatal = PermissionError(errno.EACCES, "policy")
    guard.identity_error = fatal

    def close(fd):
        native.close(fd)
        if len(native.closed) == 2:
            guard.latch_global(fatal)
        raise OSError(errno.EIO, "close")

    native.os.close = close
    with pytest.raises(PermissionError) as caught:
        reader.reference_parent(native.root, guard=guard)
    assert caught.value is fatal and len(native.closed) == 2
    native.released()
    native.os.close = native.close
    with pytest.raises(PermissionError) as repeated:
        reader.reference_check(native.root, guard=guard)
    assert repeated.value is fatal
    assert reader.reference_check(native.root, guard=Policy())[1]


def test_guard_boundary(handles):
    source = Path(reader.__file__).read_bytes()
    tree = ast.parse(source)
    imports = {
        "pathlib": {"Path"}, "contextlib": {"contextmanager"}, "functools": {"wraps"},
        "aegis_core.team_host_registry": {"describe"},
        "aegis_core.team_path_proof": {
            "ABSENT", "QUARANTINE", "PathRefusal", "PrivatePathError", "ProofPathError", "SymlinkPathError", "close_owned",
            "descriptor_capabilities", "directory_mark", "disposition", "lexical_path", "raise_global",
            "reference_directory", "reparse", "same_mark", "walk_error", "CapturedPolicyError", "path_guard_context",
        },
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all(name.name in {"errno", "os", "stat", "threading", "unicodedata", "pwd", "ctypes"} for name in node.names)
        if isinstance(node, ast.ImportFrom):
            assert not node.level and node.module in imports
            allowed = imports[node.module]
            assert all(name.name in allowed for name in node.names)
        if isinstance(node, ast.Name):
            assert node.id not in {"__import__", "__builtins__", "exec", "eval", "importlib"}
        if isinstance(node, ast.Attribute):
            assert node.attr not in {"__import__", "import_module", "__globals__", "__dict__"}
    assert reader.CapturedPolicyError is proof.CapturedPolicyError
    assert set(reader.__all__) == {"CapturedPathGuard", "operation_guard", "CapturedPolicyError",
                                  "reference_parent", "reference_check", "PrivatePathError", "lexical_path",
                                  "close_reference_directory", "reference_descriptors"}
    with pytest.raises(proof.PrivatePathError) as caught:
        reader.reference_check(handles.root / "sensitive-name", guard=Policy(handles.root))
    error = caught.value
    assert str(error) == "path refused: private path"
    assert repr(error) == "PrivatePathError('path refused: private path')"
    assert error.as_dict() == {"reason": str(error), "code": "private_path", "status": "refused",
                               "next_action": "Choose an input outside the private host folders of the owner."}


def host(variable="SELECTED", folder="hidden"):
    return {"home": {"variable": variable, "owner_folder": folder}}


@pytest.fixture
def policy(tmp_path, monkeypatch):
    def lookup(value):
        if isinstance(value, Exception):
            raise value
        return value

    def account(uid):
        state.lookups.append(uid)
        return SimpleNamespace(pw_dir=lookup(state.home))

    local = SimpleNamespace(name="posix", getuid=lambda: lookup(state.uid), stat=pytest.fail,
                            environ={"HOME": "spoof", "USERPROFILE": "spoof"})
    state = SimpleNamespace(os=local, uid=47, home=tmp_path, hosts={"one": host()}, lookups=[])
    monkeypatch.setattr(reader, "os", local)
    monkeypatch.setattr(reader, "_account", account)
    monkeypatch.setattr(reader, "describe", lambda: {"hosts": lookup(state.hosts)})
    return state


def refused(call, code, kind=proof.PathRefusal):
    with pytest.raises(kind) as caught:
        call()
    error = caught.value
    reason = "path refused: " + code.replace("_", " ")
    assert type(error) is kind and error.args == (reason,) and str(error) == reason
    assert repr(error) == f"{kind.__name__}({reason!r})"
    assert error.as_dict() == proof.PathRefusal(code).as_dict()
    assert error.__cause__ is None
    return error


def test_active_binding(policy):
    binding = []
    token = proof.path_guard_context.set(binding)
    try:
        assert reader.operation_guard() is binding
    finally:
        proof.path_guard_context.reset(token)


def test_owner_lookup(policy, tmp_path):
    if os.name == "posix":
        policy.home = "/" + str(tmp_path)
    guard = reader.operation_guard()
    assert guard.roots == frozenset({tmp_path / "hidden"}) and policy.lookups == [47]
    assert guard.verify() is None and policy.lookups == [47, 47]
    for policy.home in ("relative", tmp_path / "..", ""):
        refused(reader.operation_guard, "owner_home_invalid")
    for policy.home in (KeyError("missing"), OSError("sensitive")):
        refused(reader.operation_guard, "owner_home_unavailable")
    policy.home = tmp_path
    policy.os.getuid = iter((47, 48)).__next__
    refused(reader.operation_guard, "host_home_changed", proof.CapturedPolicyError)
    assert policy.lookups[-1] == 47
    del policy.os.getuid
    refused(reader.operation_guard, "owner_home_unavailable")
    policy.os.name = "unsupported"
    refused(reader.operation_guard, "owner_home_unavailable")


def test_profile_api(policy, monkeypatch, tmp_path):
    policy.os.name = "nt"
    del policy.os.getuid
    api, calls = SimpleNamespace(), []
    monkeypatch.setattr(reader, "_profile_api", lambda: api)
    refused(reader.operation_guard, "owner_home_unavailable")

    def lookup(window, profile_id, token, flags, buffer):
        calls.append((window, profile_id, token, flags, len(buffer)))
        if isinstance(value, Exception):
            raise value
        buffer.value = value
        return status

    api.SHGetFolderPathW = lookup
    value, status = str(tmp_path / "ü"), 0
    guard = reader.operation_guard()
    assert guard.uid is None and guard.roots == {Path(value) / "hidden"}
    assert calls == [(None, 0x28, None, 0, 32768)] and not policy.lookups
    for value, status in ((value, 1), ("", 0), (OSError("sensitive"), 0)):
        refused(reader.operation_guard, "owner_home_unavailable")
    for prefix in (r"\\?\C:", r"\\.\C:", r"\\server\share", r"\\?\UNC\server\share", ""):
        value = prefix + r"\folder\input"
        path = PureWindowsPath(value)
        assert refused(lambda: proof.lexical_path(path), "unsupported_anchor", proof.PrivatePathError).path == Path(path)
        if os.name == "nt":
            assert refused(reader.operation_guard, "unsupported_anchor", proof.PrivatePathError).path == path
            refused(guard.verify, "owner_policy_changed", proof.CapturedPolicyError)
    assert proof.lexical_path(PureWindowsPath("C:/input")) == PureWindowsPath("C:/input")


def test_declarations(policy, tmp_path):
    policy.hosts.update(two=host(), three=host("OTHER"), four=host(folder="hidden/sub"),
                        five=host("UNSET", "extra"), six={}, seven={"home": None})
    moved = str(tmp_path / "elsewhere")
    policy.os.environ.update(SELECTED=moved, OTHER=moved)
    guard = reader.operation_guard()
    assert guard.declarations == (("OTHER", "hidden"), ("SELECTED", "hidden"),
                                  ("SELECTED", "hidden/sub"), ("UNSET", "extra"))
    assert guard.environment == (("OTHER", moved), ("SELECTED", moved), ("UNSET", None))
    assert isinstance(guard.roots, frozenset)
    assert guard.roots == {tmp_path / s for s in ("hidden", "hidden/sub", "extra", "elsewhere")}
    policy.os.environ["unrelated"] = ""
    policy.hosts = dict(reversed(list(policy.hosts.items())))
    assert guard.verify() is None
    for value in ("", "relative", str(tmp_path / "..")):
        policy.os.environ["SELECTED"] = value
        refused(reader.operation_guard, "invalid_configured_home")
    for bad in (None, [], {"home": 0}, {"home": {}}, {"home": {"variable": "X"}}, host(3), host(folder=[])):
        policy.hosts = {"invalid": bad}
        refused(reader.operation_guard, "invalid_home_declaration")
    policy.hosts = HostRefusal("invalid_record")
    refused(reader.operation_guard, "invalid_home_declaration")


def persistent(guard, error):
    assert guard.global_failure is error and error.path_failure
    for method in (guard.current, guard.identities, guard.verify):
        depths = set()
        for _ in range(10):
            with pytest.raises(type(error)) as caught:
                method()
            assert caught.value is error
            depths.add(len(traceback.extract_tb(error.__traceback__)))
        assert len(depths) == 1


def test_policy_drift(policy, tmp_path):
    for change in (dict(uid=48), dict(uid=AttributeError()), dict(uid=OSError()), dict(unset=True), dict(set=True),
                   dict(home=tmp_path / "changed"), dict(home=OSError("sensitive")),
                   dict(hosts={"one": host(folder="changed")}), dict(hosts=HostRefusal("invalid_record"))):
        original = {"SELECTED": str(tmp_path)} if "set" in change else {}
        policy.os.environ = original
        guard, called = reader.operation_guard(), []
        guard.callbacks.append(called.append)
        policy.uid, policy.home = change.get("uid", 47), change.get("home", tmp_path)
        policy.hosts = change.get("hosts", policy.hosts)
        if "set" in change or "unset" in change:
            policy.os.environ = {"SELECTED": ""}
        shared = "home" in change or "hosts" in change
        error = refused(guard.verify if shared else guard.current,
                        "owner_policy_changed" if shared else "host_home_changed", proof.CapturedPolicyError)
        policy.uid, policy.home, policy.hosts, policy.os.environ = 47, tmp_path, {"one": host()}, original
        persistent(guard, error)
        assert not called
    other = reader.operation_guard()
    other.identity_error = proof.PathRefusal("private_identity_failed")
    with pytest.raises(proof.PathRefusal) as caught:
        other.current()
    assert caught.value is other.identity_error
    persistent(other, caught.value)


def test_linked_roots(policy, tmp_path):
    real, linked, moved, alias = (tmp_path / n for n in ("real", "linked", "moved", "alias"))
    (real / "hidden").mkdir(parents=True)
    moved.mkdir()
    symlink_or_skip(real, linked, target_is_directory=True)
    symlink_or_skip(moved, alias, target_is_directory=True)
    policy.home, policy.os.environ["SELECTED"] = linked, str(alias)
    guard = reader.operation_guard()
    assert guard.roots == {linked / "hidden", alias}
    policy.os.stat = os.stat
    assert guard.identities() == {identity((real / "hidden").stat()), identity(moved.stat())}


def test_metadata(policy, tmp_path):
    policy.os.environ["SELECTED"] = str(tmp_path / "second")
    info = SimpleNamespace(st_dev=1, st_ino=2)
    for fault in ("missing", "denied", "zero", "absent", "change", "earlier"):
        calls, guard = [], reader.operation_guard()
        winner = proof.CapturedPolicyError("failure_chain_limit")

        def probe(path):
            calls.append(path)
            if fault == "missing":
                raise FileNotFoundError if len(calls) == 1 else NotADirectoryError
            if len(calls) == 1:
                return info
            if fault == "change":
                policy.os.environ.clear()
                return info
            if fault == "earlier":
                guard.latch_global(winner)
            if fault in ("denied", "earlier"):
                raise PermissionError(errno.EACCES, "sensitive", str(path))
            return SimpleNamespace(st_ino=0) if fault == "zero" else SimpleNamespace()

        policy.os.stat = probe
        if fault in ("missing", "change"):
            if fault == "missing":
                result = guard.identities()
                assert isinstance(result, frozenset) and not result and guard.identities() is result
                policy.os.environ.clear()
            refused(guard.identities, "host_home_changed", proof.CapturedPolicyError)
        else:
            if fault == "earlier":
                assert refused(guard.identities, "failure_chain_limit", proof.CapturedPolicyError) is winner
                assert guard.identity_error.code == "private_identity_failed"
            else:
                code = "private_identity_failed" if fault == "denied" else "private_identity_unavailable"
                assert refused(guard.identities, code) is guard.identity_error
            policy.os.stat = pytest.fail
            persistent(guard, guard.global_failure)
        assert len(calls) == 2 and set(calls) == guard.roots
        policy.os.environ["SELECTED"] = str(tmp_path / "second")


def test_overlapping_captures(policy):
    for denied in (False, True):
        for ambient in (False, True):
            overlap(policy, denied, ambient)


def overlap(policy, denied, ambient):
    shared = reader.operation_guard()
    shared.host_plan_witnesses["bound"] = True
    with shared.active():
        captures = [reader.operation_guard(), reader.operation_guard()]
    assert captures[0] is captures[1] is shared
    barrier, entered, second = threading.Barrier(2), threading.Event(), threading.Event()
    calls, workers, mutex = [], set(), threading.Lock()

    def probe(path):
        guard = reader.operation_guard()
        with mutex:
            calls.append((guard, path))
            first = len(calls) == 1
        if guard is shared:
            if first:
                entered.set()
                second.wait(1)
            else:
                second.set()
            if denied:
                raise PermissionError("sensitive")
        return SimpleNamespace(st_dev=1, st_ino=2)

    def worker(capture=None):
        with mutex:
            workers.add(threading.get_ident())
        guard = reader.operation_guard() if capture is None else capture
        with guard.active():
            assert reader.operation_guard() is guard
            if capture is not None:
                barrier.wait(timeout=5)
            try:
                if ambient:
                    try:
                        raise proof.CapturedPolicyError("failure_chain_limit")
                    except proof.CapturedPolicyError:
                        return guard, guard.identities()
                return guard, guard.identities()
            except proof.PathRefusal as error:
                return guard, error

    policy.os.stat = probe
    with ThreadPoolExecutor(max_workers=3) as pool:
        pair = [pool.submit(worker, capture) for capture in captures]
        try:
            assert entered.wait(5)
            fresh, result = pool.submit(worker).result(timeout=5)
            assert result == {(1, 2)} and fresh is not shared and not fresh.host_plan_witnesses
            assert not any(task.done() for task in pair)
            left, right = (task.result(timeout=5)[1] for task in pair)
        finally:
            second.set()
    assert len(workers) == 3 and left is right
    assert calls == [(guard, path) for guard in (shared, fresh) for path in guard.roots]
    if denied:
        assert left is shared.identity_error and left.code == "private_identity_failed"
        persistent(shared, left)
    else:
        assert isinstance(left, frozenset) and left == result and left is shared.identities()
    assert fresh.identities() is result


def test_active_scope(policy):
    outer, inner = reader.operation_guard(), reader.operation_guard()
    assert outer is not inner and proof.path_guard_context.get() is None
    assert outer.snapshot_lock is not inner.snapshot_lock and outer.row_planned is None
    outer.host_plan_witnesses["a"] = 1
    outer.callbacks.append(pytest.fail)
    assert inner.host_plan_witnesses == {} and inner.callbacks == []
    with outer.active():
        with inner.active():
            assert reader.operation_guard() is inner
        assert reader.operation_guard() is outer
        with pytest.raises(proof.PrivatePathError), inner.active():
            raise proof.PrivatePathError("sensitive")
        assert reader.operation_guard() is outer and inner.current() is None
        fatal = proof.CapturedPolicyError("failure_chain_limit")
        fatal.__cause__ = ValueError()
        wrapped = ValueError()
        wrapped.__cause__ = fatal
        with pytest.raises(proof.CapturedPolicyError) as caught:
            proof.raise_global(wrapped)
        assert caught.value is fatal is outer.latch_global(proof.CapturedPolicyError("host_home_changed"))
    assert proof.path_guard_context.get() is None
    persistent(outer, fatal)
    assert type(fatal.__cause__) is ValueError and inner.verify() is None


def test_callback_order(policy):
    guard, log, done = reader.operation_guard(), [], Future()
    policy.os.stat = lambda path: SimpleNamespace(st_dev=1, st_ino=2)

    def first(active):
        assert active is guard and active.current() is None and active.identities() == {(1, 2)}
        log.append("A")
        active.callbacks.append(lambda g: log.append("B"))
        if len(log) == 1:
            entered.set()
            assert release.wait(5)

    def run():
        try:
            done.set_result(guard.verify())
        except BaseException as error:
            done.set_exception(error)

    entered, release = threading.Event(), threading.Event()
    guard.callbacks.append(first)
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    try:
        assert entered.wait(5)
        assert not guard.snapshot_lock.acquire(blocking=False)
    finally:
        release.set()
        thread.join(timeout=5)
    assert done.result(timeout=1) is None and log == ["A"]
    assert guard.verify() is None and log == ["A", "A", "B"]


def test_callback_failures(policy):
    for fault in ("plain", "cause", "latched", "drift", "control", "recursion"):
        guard, stopped = reader.operation_guard(), []
        fatal = proof.CapturedPolicyError("failure_chain_limit")

        def fail(active):
            if fault == "cause":
                raise ValueError("sensitive") from fatal
            if fault == "latched":
                active.latch_global(fatal)
            if fault == "control":
                raise KeyboardInterrupt
            if fault == "drift":
                policy.os.environ["SELECTED"] = ""
                return
            if fault == "recursion":
                active.verify()
            raise ValueError("sensitive")

        guard.callbacks.extend([fail, stopped.append])
        if fault == "control":
            with pytest.raises(KeyboardInterrupt):
                guard.verify()
            assert guard.global_failure is None
            continue
        code = {"cause": "failure_chain_limit", "latched": "failure_chain_limit",
                "drift": "host_home_changed"}.get(fault, "owner_policy_changed")
        error = refused(guard.verify, code, proof.CapturedPolicyError)
        assert not stopped
        assert (error is fatal) == (code == "failure_chain_limit")
        guard.callbacks.clear()
        policy.os.environ.clear()
        persistent(guard, error)
