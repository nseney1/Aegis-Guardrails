# SPDX-License-Identifier: Apache-2.0
"""Path facts shared by the Teams readers, compared with the tools they replace."""
import ast
import errno
import os
from pathlib import Path, PureWindowsPath
import stat
import time
from types import FunctionType, SimpleNamespace

import pytest

from aegis_core import team_lifecycle_schema, team_path_proof as proof
from tests.conftest import symlink_or_skip
from tools import hierarchy_fresh_brief as legacy
import hierarchy_router as legacy_router


class Guard:
    global_failure = identity_error = None

    def __init__(self, private=None, refusal=proof.PrivatePathError):
        self.private, self.refusal = private, refusal
        self.checked = []

    def refuse(self, *paths):
        for path in paths:
            if path == self.private:
                raise self.refusal(path)

    __call__ = refuse

    def check_identity(self, path, info):
        self.checked.append(path)

    def latch_global(self, error):
        if self.global_failure is None:
            self.global_failure = error
        return self.global_failure


@pytest.fixture
def walk(tmp_path, monkeypatch):
    if not legacy._descriptor_capabilities():
        pytest.skip("directory descriptors unavailable")
    live, opened = {}, []

    def opening(name, flags, *, dir_fd=None):
        path = Path(name) if dir_fd is None else live[dir_fd] / name
        opened.append(path)
        directory = os.open(name, flags, dir_fd=dir_fd)
        live[directory] = path
        return directory

    def closing(directory):
        live.pop(directory)
        os.close(directory)

    seam = SimpleNamespace(**{**vars(os), "open": opening, "close": closing})
    monkeypatch.setattr(proof, "os", seam)
    monkeypatch.setattr(legacy, "os", seam)
    yield SimpleNamespace(root=tmp_path.resolve(), live=live, opened=opened, os=seam)
    assert not live


def test_parent_parity(walk):
    assert proof.descriptor_capabilities() == legacy._descriptor_capabilities()
    root = walk.root
    private, link, file = root / "private", root / "link", root / "file"
    private.mkdir()
    file.touch()
    symlink_or_skip(private, link, target_is_directory=True)
    previous, current = Guard(private, legacy_router.PrivatePathError), Guard(private)
    old, marks = legacy._proof_parent(root, _guard=previous)
    walk.os.close(old)
    new, actual = proof._proof_parent(root, guard=current)
    walk.os.close(new)
    assert marks == actual and previous.checked == current.checked
    cases = [
        (link, legacy_router.SymlinkPathError, proof.SymlinkPathError, "symlink_path"),
        (private, legacy_router.PrivatePathError, proof.PrivatePathError, "private_path"),
        (private / "child", legacy_router.PrivatePathError, proof.PrivatePathError, "private_path"),
        (file, NotADirectoryError, NotADirectoryError, errno.ENOTDIR),
        (root / "absent", FileNotFoundError, FileNotFoundError, errno.ENOENT),
        (Path("relative"), ValueError, proof.PathRefusal, "path_not_absolute"),
        (root / "..", ValueError, proof.PathRefusal, "path_not_absolute"),
    ]
    for path, before, after, result in cases:
        with pytest.raises(before) as old_error:
            legacy._proof_parent(path, _guard=previous)
        with pytest.raises(after) as error:
            proof._proof_parent(path, guard=current)
        assert type(old_error.value) is before and type(error.value) is after
        if isinstance(result, int):
            assert old_error.value.errno == result == error.value.errno
            assert old_error.value.filename == error.value.filename
        else:
            assert error.value.code == result
            if before is not ValueError:
                assert old_error.value.path == error.value.path
        assert not walk.live
    assert private not in walk.opened and link not in walk.opened


def leaf_calls(guard, path):
    return (lambda: proof._proof_check(path, guard=guard), lambda: proof._link_snapshot(guard, path),
            lambda: proof._stable_link(guard, (path, (), [])))


def test_final_parent_step_refuses(walk):
    """The old check answered with the facts of another folder. No old caller hands such a path over."""
    folder = walk.root / "folder"
    folder.mkdir()
    old, _ = legacy._proof_check(folder / "..", _guard=Guard())
    assert old.st_ino == walk.root.stat().st_ino
    walk.opened.clear()
    for path in (folder / "..", folder / ".." / "folder"):
        for call in leaf_calls(Guard(), path):
            with pytest.raises(proof.PathRefusal) as error:
                call()
            assert error.value.code == "path_not_absolute"
    assert not walk.opened and not walk.live


def test_private_link_is_never_read(walk, monkeypatch):
    """By its name nothing is opened; by its identity under another name its text is not read."""
    link = walk.root / "link"
    symlink_or_skip("target", link)
    identity = os.lstat(link)

    class Known(Guard):
        def check_identity(self, path, info):
            if (info.st_dev, info.st_ino) == (identity.st_dev, identity.st_ino):
                raise proof.PrivatePathError(path)

    monkeypatch.setattr(proof, "_symlink_reader", lambda: pytest.fail)
    for guard in (Guard(link), Known()):
        walk.opened.clear()
        for call in leaf_calls(guard, link):
            with pytest.raises(proof.PrivatePathError):
                call()
            assert not walk.live
        assert bool(walk.opened) == isinstance(guard, Known)


def calls(guard, folder):
    path = folder / "child"
    return (lambda: proof._proof_parent(folder, guard=guard),
            lambda: proof._proof_check(path, guard=guard),
            lambda: proof._link_snapshot(guard, path),
            lambda: proof._stable_link(guard, (path, (), [])))


def test_unsupported_before_open(tmp_path, monkeypatch):
    monkeypatch.setattr(proof, "descriptor_capabilities", lambda: False)
    monkeypatch.setattr(proof, "os", SimpleNamespace(open=pytest.fail, stat=pytest.fail))
    for call in calls(Guard(), tmp_path):
        with pytest.raises(proof.PathRefusal) as error:
            call()
        assert error.value.code == "descriptors_unsupported"


def test_denied_parent(walk):
    if os.name != "posix" or os.geteuid() == 0:
        pytest.skip("mode 000 requires unprivileged POSIX")
    denied = walk.root / "denied"
    denied.mkdir()
    folder = denied / "inner"
    folder.mkdir()
    denied.chmod(0)
    try:
        with pytest.raises(PermissionError) as old:
            legacy._proof_parent(folder, _guard=Guard())
        for call in calls(Guard(), folder):
            with pytest.raises(PermissionError) as caught:
                call()
            assert caught.value.errno == old.value.errno == errno.EACCES
            assert caught.value.filename == old.value.filename
            assert not walk.live
    finally:
        denied.chmod(0o700)


@pytest.mark.parametrize("fault", ["link", "file", "absent", "private", "before", "after", "exchange"])
def test_each_walk_checks_every_component(walk, fault):
    folder = walk.root / "folder"
    if fault == "link":
        symlink_or_skip(walk.root, folder, target_is_directory=True)
    elif fault == "file":
        folder.touch()
    elif fault != "absent":
        folder.mkdir()

    class Checking(Guard):
        def check_identity(self, path, info):
            super().check_identity(path, info)
            if path != folder:
                return
            if fault == "exchange" and folder not in walk.opened:
                folder.rename(walk.root / "previous")
                folder.mkdir()
            if fault == "before" or fault == "after" and folder in walk.opened:
                raise proof.PrivatePathError(path)

    kind, expected = {
        "link": (proof.SymlinkPathError, "symlink_path"),
        "file": (NotADirectoryError, errno.ENOTDIR),
        "absent": (FileNotFoundError, errno.ENOENT),
        "exchange": (proof.PathRefusal, "ancestor_changed"),
    }.get(fault, (proof.PrivatePathError, "private_path"))
    guard = Checking(folder if fault == "private" else None)
    for call in calls(guard, folder):
        walk.opened.clear()
        with pytest.raises(kind) as caught:
            call()
        error = caught.value
        assert (error.errno if isinstance(error, OSError) else error.code) == expected
        assert (folder in walk.opened) == (fault in {"after", "exchange"})
        assert not walk.live
        if fault == "exchange":
            descriptor, marks = proof._proof_parent(folder, guard=Guard())
            walk.os.close(descriptor)
            assert marks[-1][1] == proof.directory_mark(folder.stat())
            folder.rmdir()
            (walk.root / "previous").rename(folder)


def info_with(info, *, st_ino=None, st_size=None):
    return SimpleNamespace(st_dev=info.st_dev, st_mode=info.st_mode,
                           st_ino=info.st_ino if st_ino is None else st_ino,
                           st_size=info.st_size if st_size is None else st_size,
                           st_mtime_ns=info.st_mtime_ns, st_ctime_ns=info.st_ctime_ns)


@pytest.mark.parametrize("fault,code", [
    ("oversize", "link_unprovable"), ("zero-size", "link_unprovable"),
    ("zero-inode", "link_unprovable"), ("lost-inode", "link_changed"),
    ("unavailable", "link_reader_unavailable"), ("denied", errno.EACCES),
    ("short", "link_changed"), ("lost", "link_changed"), ("nul", "link_changed"),
])
def test_bounded_read_faults(walk, monkeypatch, fault, code):
    link, reads = walk.root / "link", []
    symlink_or_skip("data", link)

    def stated(name, **kwargs):
        info = os.stat(name, **kwargs)
        if name == link.name:
            if fault in {"oversize", "zero-size"}:
                return info_with(info, st_size=4097 if fault == "oversize" else 0)
            if fault == "zero-inode" or fault == "lost-inode" and reads:
                return info_with(info, st_ino=0)
        return info

    def read(directory, name, size):
        reads.append(size)
        if fault == "denied":
            raise PermissionError(errno.EACCES, None, name)
        return {"lost": None, "short": b"dat", "nul": b"da\0a"}.get(fault, b"data")

    def reader():
        assert code != "link_unprovable"
        return None if fault == "unavailable" else read

    walk.os.stat = stated
    monkeypatch.setattr(proof, "_symlink_reader", reader)
    with pytest.raises(PermissionError if fault == "denied" else proof.PathRefusal) as caught:
        proof._link_snapshot(Guard(), link)
    assert (caught.value.errno if fault == "denied" else caught.value.code) == code
    assert reads == ([] if code in {"link_unprovable", "link_reader_unavailable"} else [4])
    if fault == "zero-inode":
        with pytest.raises(proof.PathRefusal) as error:
            proof._proof_check(link, guard=Guard())
        assert error.value.code == "identity_unavailable"


def test_missing_ancestor_identity(walk):
    parent, link = walk.root, walk.root / "link"
    symlink_or_skip("data", link)
    guard = Guard()
    info, ancestors = proof._proof_check(link, guard=guard)
    snapshot = link, proof.reference_mark(info), ancestors
    target = parent.stat()

    def unknown(info):
        return info_with(info, st_ino=0) if os.path.samestat(target, info) else info

    walk.os.stat = lambda *a, **kw: unknown(os.stat(*a, **kw))
    walk.os.fstat = lambda fd: unknown(os.fstat(fd))
    directory, marks = proof._proof_parent(parent, guard=guard)
    walk.os.close(directory)
    assert marks[-1][1][1] == 0 and not proof._stable_link(guard, snapshot)
    with pytest.raises(proof.PathRefusal) as error:
        proof._proof_check(link, guard=guard)
    assert error.value.code == "identity_unavailable"
    with pytest.raises(proof.PathRefusal) as error:
        proof._link_snapshot(guard, link)
    assert error.value.code == "link_unprovable"


@pytest.mark.parametrize("change", ["link", "return-link", "folder", "restore-real", "return-folder"])
def test_exchange_during_read(walk, monkeypatch, change):
    read = proof._symlink_reader()
    if read is None:
        pytest.skip("bounded readlinkat unavailable")
    parent, other, saved = (walk.root / name for name in ("folder", "other", "saved"))
    parent.mkdir()
    other.mkdir()
    link = parent / "link"
    symlink_or_skip("real", link)
    symlink_or_skip("fake", other / "link")
    if change == "restore-real":
        parent.rename(saved)
        other.rename(parent)

    def exchange(directory, name, size):
        if change == "link":
            (other / "link").replace(link)
        elif change == "return-link":
            start = link.lstat().st_ctime_ns
            deadline = time.monotonic() + 2
            while link.lstat().st_ctime_ns == start:
                assert time.monotonic() < deadline
                link.rename(saved)
                saved.rename(link)
        elif change == "restore-real":
            parent.rename(other)
            saved.rename(parent)
        else:
            parent.rename(saved)
            (saved if change == "return-folder" else other).rename(parent)
        return read(directory, name, size)

    monkeypatch.setattr(proof, "_symlink_reader", lambda: exchange)
    if change == "return-folder":
        assert proof._link_snapshot(Guard(), link)[0] == b"real"
    else:
        with pytest.raises(proof.PathRefusal) as caught:
            proof._link_snapshot(Guard(), link)
        assert caught.value.code == ("link_changed" if "link" in change else "link_ancestry_changed")


@pytest.mark.parametrize("length", [5, 3001])
def test_native_link_facts_and_reader_bounds(walk, length):
    reader = proof._symlink_reader()
    if reader is None:
        pytest.skip("bounded readlinkat unavailable")
    path, guard = walk.root / "link", Guard()
    text = "d/" * (length // 2) + "x"
    try:
        symlink_or_skip(text, path)
    except OSError as error:
        if length == 3001 and error.errno == errno.ENAMETOOLONG:
            pytest.skip("filesystem refuses a 3001-byte symlink target")
        raise
    info, ancestors = proof._proof_check(path, guard=guard)
    assert stat.S_ISLNK(info.st_mode)
    raw, snapshot = proof._link_snapshot(guard, path)
    assert (raw, snapshot) == (text.encode(), (path, proof.reference_mark(info), ancestors))
    assert (raw, snapshot) == legacy._link_snapshot(guard, path)
    directory, _ = proof._proof_parent(path.parent, guard=guard)
    try:
        for size in (0, True, length - 1, length + 1, 4097):
            assert reader(directory, path.name, size) is None
        assert reader(directory, "absent", 4) is None
    finally:
        walk.os.close(directory)
    path.rename(walk.root / "previous")
    symlink_or_skip("new", path)
    assert not proof._stable_link(guard, snapshot)


def test_non_links_refuse_before_read(walk):
    file = walk.root / "file"
    file.touch()
    paths = [file]
    if os.name == "posix" and hasattr(os, "mkfifo"):
        paths.append(walk.root / "fifo")
        os.mkfifo(paths[-1])
    for path in paths:
        with pytest.raises(proof.PathRefusal) as caught:
            proof._link_snapshot(Guard(), path)
        assert caught.value.code == "link_unprovable"


def test_stable_close_fails_on_returned_descriptor(walk):
    returned, closed = [], []
    link = walk.root / "link"
    symlink_or_skip("data", link)
    info, chain = proof._proof_check(link, guard=Guard())

    def parent(*args, **kwargs):
        directory, marks = proof._proof_parent(*args, **kwargs)
        returned.append(directory)
        return directory, marks

    def close(directory):
        closed.append(directory)
        walk.os.close(directory)
        raise OSError(errno.EIO, "close")

    stable = proof._stable_link
    local = SimpleNamespace(**{**vars(os), "close": close})
    release = proof.close_owned
    copied = FunctionType(release.__code__, {**release.__globals__, "os": local})
    copied.__kwdefaults__ = release.__kwdefaults__
    failing = FunctionType(stable.__code__, {**stable.__globals__, "_proof_parent": parent,
                                             "os": local, "close_owned": copied})
    with pytest.raises(OSError) as caught:
        failing(Guard(), (link, proof.reference_mark(info), chain))
    assert caught.value.errno == errno.EIO and closed == returned and len(closed) == 1


@pytest.mark.parametrize("fatal", [False, True])
def test_close_precedence(walk, fatal):
    folder = walk.root / "folder"
    folder.mkdir()
    symlink_or_skip("data", folder / "child")
    guard, failure = Guard(), proof.CapturedPolicyError("failure_chain_limit")
    closing = walk.os.close

    def close(directory):
        path = walk.live[directory]
        closing(directory)
        if path == folder:
            raise OSError(errno.EIO, "close")

    walk.os.close = close
    if fatal:
        guard.global_failure = failure
    for index, call in enumerate(calls(guard, folder)):
        with pytest.raises(proof.CapturedPolicyError if fatal else OSError) as caught:
            # A successful parent transfers ownership. Force cleanup during its walk.
            if index == 0:
                guard.private = folder / "child"
                proof._proof_parent(guard.private / "below", guard=guard)
            else:
                guard.private = None
                call()
        assert (caught.value is failure if fatal else caught.value.errno == errno.EIO)
        assert not walk.live


def test_pending_policy_failure_wins_even_before_latching(walk):
    failure = proof.CapturedPolicyError("failure_chain_limit")
    closing = walk.os.close

    def close(directory):
        path = walk.live[directory]
        closing(directory)
        if path == walk.root:
            raise OSError(errno.EIO, "close")

    class Changed(Guard):
        def check_identity(self, path, info):
            if path == walk.root and path in walk.opened:
                raise ValueError("interrupted check") from failure

    guard = Changed()
    walk.os.close = close
    with pytest.raises(proof.CapturedPolicyError) as caught:
        proof._proof_parent(walk.root, guard=guard)
    assert caught.value is guard.global_failure is failure


def test_global_failures_are_request_local():
    guard, seen = Guard(), []
    other = proof.CapturedPolicyError("failure_chain_limit")
    outer = ValueError()
    outer.__context__ = other
    assert proof.raise_global(outer, guard=guard) is None
    outer.__cause__ = outer
    assert proof.raise_global(outer, guard=guard) is None
    outer.__cause__ = other
    operation = SimpleNamespace(path_guard=guard, fail=seen.append)
    with pytest.raises(proof.CapturedPolicyError) as caught:
        proof.raise_global(outer, operation=operation)
    assert caught.value is guard.global_failure is other and other.path_failure
    with pytest.raises(proof.CapturedPolicyError) as caught:
        proof.raise_global(proof.CapturedPolicyError("failure_chain_limit"), operation=operation)
    assert seen == [other, other] and caught.value is other
    fresh = Guard()
    fresh.identity_error = PermissionError()
    token = proof.path_guard_context.set(fresh)
    try:
        outer.__cause__ = fresh.identity_error
        with pytest.raises(PermissionError) as caught:
            proof.raise_global(outer)
        assert caught.value is fresh.identity_error is fresh.global_failure
    finally:
        proof.path_guard_context.reset(token)


def test_cause_chain_limit():
    error = ValueError()
    for _ in range(62):
        outer = ValueError()
        outer.__cause__ = error
        error = outer
    assert proof.raise_global(error) is legacy._fatal_path_error(error) is None
    outer = ValueError()
    outer.__cause__ = error
    assert isinstance(legacy._fatal_path_error(outer), legacy_router.CapturedPolicyError)
    with pytest.raises(proof.CapturedPolicyError) as caught:
        proof.raise_global(outer, guard=object())
    assert caught.value.code == "failure_chain_limit"


def test_windows_anchors_before_stat(monkeypatch):
    monkeypatch.setattr(proof, "os", SimpleNamespace(stat=pytest.fail, lstat=pytest.fail))
    for anchor in (r"\\?\C:", r"\\.\C:", r"\\server\share", r"\\?\UNC\server\share", ""):
        path = PureWindowsPath(anchor + r"\folder\input")
        with pytest.raises(legacy_router.PrivatePathError):
            legacy_router._lexical_path(path)
        with pytest.raises(proof.PrivatePathError) as caught:
            proof.lexical_path(path)
        assert caught.value.code == "unsupported_anchor"
    assert proof.lexical_path(PureWindowsPath("C:/input")) == PureWindowsPath("C:/input")


def test_fixed_refusals():
    actions = {
        "owner_home_unavailable": "Restore owner profile lookup.",
        "owner_home_invalid": "Correct the owner home path.",
        "invalid_home_declaration": "Correct the host home declaration.",
        "invalid_configured_home": "Set an absolute host home path without traversal.",
        "private_identity_failed": "Restore access to private folder metadata.",
        "private_identity_unavailable": "Use a file system with stable identities.",
        "host_home_changed": "Restart the request with stable host home settings.",
        "host_plan_changed": "Restart the request with a stable host plan.",
        "owner_policy_changed": "Restart the request with a stable owner policy.",
        "private_path": "Choose an input outside the private host folders of the owner.",
        "unsupported_anchor": "Use a path that starts with a drive letter.",
        "symlink_path": "Give the real path; links are not followed.",
        "failure_chain_limit": "Start the request again.",
        "path_not_absolute": "Give an absolute path without \"..\".",
        "descriptors_unsupported": "Use a system that opens files relative to a folder without following links.",
        "ancestor_changed": "Try again when no other program changes the folders of this path.",
        "identity_unavailable": "Use a file system that reports inode numbers.",
        "link_unprovable": "Give the real path instead of the link.",
        "link_reader_unavailable": "Give the real path instead of the link.",
        "link_changed": "Try again when no other program changes this link.",
        "link_ancestry_changed": "Try again when no other program changes the folders of this link.",
        "chain_unproved": "Start the request again.",
        "chain_limit": "Give a path with fewer links and folders.",
        "chain_changed": "Try again when no other program changes this path or its target.",
        "link_proof_failed": "Give the real path instead of the link.",
        "parent_not_directory": "Give a path whose parent is a folder.",
        "lock_unavailable": "Check the folder of the lock file and try again.",
    }
    assert actions == proof._NEXT
    path = Path("sensitive-name")
    errors = {"private_path": proof.PrivatePathError(path),
              "host_home_changed": proof.CapturedPolicyError("host_home_changed"),
              "host_plan_changed": proof.CapturedPolicyError("host_plan_changed"),
              "owner_policy_changed": proof.CapturedPolicyError("owner_policy_changed"),
              "link_proof_failed": proof.ProofPathError("link_proof_failed"),
              "unsupported_anchor": proof.PrivatePathError(path, "unsupported_anchor"),
              "symlink_path": proof.SymlinkPathError(path),
              "failure_chain_limit": proof.CapturedPolicyError("failure_chain_limit")}
    for code, action in actions.items():
        error = errors.get(code, proof.PathRefusal(code))
        reason = "path refused: " + code.replace("_", " ")
        assert error.args == (reason,)
        assert isinstance(error, ValueError) and str(error) == error.reason == reason
        assert repr(error) == f"{type(error).__name__}({reason!r})"
        assert error.as_dict() == dict(status="refused", reason=reason, code=code, next_action=action)
        if isinstance(error, (proof.PrivatePathError, proof.SymlinkPathError)):
            assert error.path == path


def test_limits_and_marks(tmp_path):
    assert proof.MAX_INPUT_NODES == legacy.MAX_INPUT_NODES == team_lifecycle_schema.MAX_BYTES
    assert proof.MAX_INPUT_DEPTH == legacy.MAX_INPUT_DEPTH
    assert proof.MAX_SYMLINK_BYTES == legacy.MAX_SYMLINK_BYTES
    assert proof.MAX_EVIDENCE_BYTES == legacy.MAX_EVIDENCE_BYTES
    assert proof.descriptor_capabilities() == legacy._descriptor_capabilities()
    info = tmp_path.stat()
    assert proof.reference_mark(info) == legacy._reference_mark(info)
    mark = proof.directory_mark(info)
    assert mark == legacy._directory_mark(info)
    for changed in [(0, 0, *mark[2:]), (mark[0], mark[1] + 1, *mark[2:]), (*mark[:3], True)]:
        assert proof.same_mark(mark, changed) == legacy._same_mark(mark, changed)
        left, right = [("a", mark)], [("a", changed)]
        assert proof.same_ancestors(left, right) == legacy._same_ancestors(left, right)


# Everything that team_path_proof takes from outside. A new name needs a line here.
IMPORTS = {
    "from contextvars import ContextVar", "import errno", "from functools import lru_cache", "import os",
    "from pathlib import Path, PurePath, PureWindowsPath", "import stat", "import ctypes",
}
BUILTINS = {
    "AttributeError", "BaseException", "ImportError", "NotADirectoryError", "ValueError", "all", "bool", "getattr",
    "hasattr", "id", "int", "isinstance", "len", "range", "set", "str", "super", "type", "zip",
    "Exception", "FileNotFoundError", "KeyError", "OSError", "TypeError", "any", "list", "sum", "tuple",
}
ATTRIBUTES = {
    "CDLL", "ENOTDIR", "FILE_ATTRIBUTE_REPARSE_POINT", "O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK", "O_PATH", "S_IFMT",
    "S_ISDIR", "S_ISLNK", "__cause__", "__init__", "__name__", "add", "anchor", "append", "argtypes", "c_char_p",
    "c_int", "c_size_t", "c_ssize_t", "c_void_p", "check_identity", "close", "code", "create_string_buffer", "drive",
    "fail", "fsencode", "fstat", "get", "global_failure", "identity_error", "is_absolute", "isalpha", "isascii",
    "latch_global", "name", "next_action", "open", "parent", "parts", "path", "path_failure", "path_guard", "raw",
    "readlinkat", "reason", "refuse", "replace", "restype", "root", "st_ctime_ns", "st_dev", "st_file_attributes",
    "st_ino", "st_mode", "st_mtime_ns", "st_size", "stat", "supports_dir_fd",
    "EBADF", "ELOOP", "ENOENT", "ancestors", "current", "directory", "errno", "error", "filename", "fsdecode",
    "fspath", "guard", "identities", "kind", "leaf", "leaf_outcome", "leaf_refusal", "link_proof", "links",
    "observations", "original", "pop", "proof", "proved", "stage", "strerror", "through", "valid", "value",
    "close_fault",
}
# The syntax that the module uses. Another form can read a name without the nodes that unlisted_names looks at.
SYNTAX = {
    "Add", "And", "Assign", "Attribute", "BinOp", "BitAnd", "BitOr", "BoolOp", "Call", "ClassDef", "Compare",
    "Constant", "Dict", "Div", "Eq", "ExceptHandler", "Expr", "For", "FunctionDef", "GeneratorExp", "If", "IfExp",
    "Import", "ImportFrom", "In", "Is", "IsNot", "List", "Load", "Lt", "LtE", "Module", "Mult", "Name", "Not",
    "NotEq", "NotIn", "Or", "Raise", "Return", "Set", "SetComp", "Slice", "Starred", "Store", "Subscript", "Try",
    "Tuple", "UnaryOp", "alias", "arg", "arguments", "comprehension", "keyword",
    "AugAssign", "Continue", "Gt", "Sub", "USub", "While",
}
C_LIBRARY = "ctypes.CDLL(None, use_errno=True).readlinkat"
PYTHON_NAMES = frozenset(vars(proof)["__builtins__"])


def unlisted_names(source):
    """What the module takes from outside and no list names. A list of forbidden forms would never be complete."""
    nodes = list(ast.walk(ast.parse(source)))
    lines = [ast.unparse(node) for node in nodes if isinstance(node, (ast.Import, ast.ImportFrom))]
    attributes = [node.attr for node in nodes if isinstance(node, ast.Attribute)]
    found = [line for line in lines if line not in IMPORTS]
    found += {type(node).__name__ for node in nodes} - SYNTAX
    # Also when the module binds the name itself: after "if False: exec = None" a call still finds the one of Python.
    names = {node.id for node in nodes if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)} - BUILTINS
    found += [name for name in names if name in PYTHON_NAMES or name.startswith("__")]
    readers = [node for node in nodes if isinstance(node, ast.Name) and node.id in ("getattr", "hasattr")]
    calls = [node for node in nodes if isinstance(node, ast.Call) and node.func in readers]
    for call in calls:
        plain = len(call.args) > 1 and not isinstance(call.args[0], ast.Starred)
        if plain and isinstance(call.args[1], ast.Constant):
            attributes.append(call.args[1].value)
        else:
            found.append(ast.unparse(call))
    found += ["getattr"] * (len(readers) - len(calls))
    found += [name for name in attributes if name not in ATTRIBUTES]
    # A C library also hands out functions by index, so the one use of it is fixed as a whole.
    used = sum(isinstance(node, ast.Attribute) and ast.unparse(node) == C_LIBRARY for node in nodes)
    return found + ["CDLL"] * (attributes.count("CDLL") - used)


@pytest.mark.parametrize("line, seen", [
    ("import aegis_core.team_paths", "import aegis_core.team_paths"),
    ("from . import team_paths", "from . import team_paths"),
    ("from aegis_core import team_paths", "from aegis_core import team_paths"),
    ("import sys", "import sys"), ("import os as path", "import os as path"),
    ("from os import __builtins__ as b", "from os import __builtins__ as b"),
    ("ctypes.pythonapi.PyImport_ImportModule(name)", "pythonapi"),
    ("ctypes.CDLL(None)[name]", "CDLL"), ("getattr(ctypes, 'CDLL')(None)[name]", "CDLL"),
    ("ctypes.CDLL(None, use_errno=True)[name]", "CDLL"),
    ("__import__('aegis_core.' + 'team_paths')", "__import__"), ("load = __import__", "__import__"),
    ("load = lambda __import__=__import__: __import__(name)", "__import__"),
    ("load = lambda __builtins__=__builtins__: __builtins__", "__builtins__"),
    ("load = lambda exec=exec: exec(name)", "exec"), ("exec('import aegis_core')", "exec"),
    ("pass\nexec = exec\nexec('import aegis_core')", "exec"), ("global exec; exec = exec", "exec"),
    ("class Load:\n        exec = exec\n        exec('import aegis_core')", "exec"),
    ("pass\nif False:\n    exec = None\n\n\ndef load():\n    exec('import aegis_core')", "exec"),
    ("pass\nif False:\n    eval = None\n\n\ndef load(name):\n    eval(name)", "eval"),
    ("pass\nif False:\n    __import__ = None\n\n\ndef load(name):\n    __import__(name)", "__import__"),
    ("if False:\n        __import__ = None\n\n    class Load:\n        found = __import__(name)", "__import__"),
    ("pass\nexec('import aegis_core')\nexec = None", "exec"),
    ("pass\nexec = None\ndel exec\nexec('import aegis_core')", "exec"),
    ("__loader__.load_module(name)", "__loader__"),
    ("os.sys.modules['aegis_core.team_paths']", "sys"), ("os.__dict__[name]", "__dict__"),
    ("raise_global.__globals__[name]", "__globals__"), ("'{0.sys}'.format(os)", "format"),
    ("getattr(os, 's' + 'ys')", "getattr(os, 's' + 'ys')"), ("getattr(os, 'sys')", "sys"),
    ("getattr(*name, 'stat')", "getattr(*name, 'stat')"), ("look = getattr", "getattr"),
])
def test_each_way_to_another_module_is_seen(line, seen):
    text = Path(proof.__file__).read_text(encoding="utf-8")
    assert seen in unlisted_names(text + "\n\ndef added(name):\n    " + line + "\n")


@pytest.mark.skipif(not hasattr(ast, "Match"), reason="Python 3.9 has no match statement")
def test_a_match_statement_is_seen():
    text = Path(proof.__file__).read_text(encoding="utf-8")
    line = "match os:\n        case Probe(sys=found):\n            return found"
    assert "MatchClass" in unlisted_names(text + "\n\ndef added():\n    " + line + "\n")


def test_layer_and_exception_boundaries():
    # Read as bytes, as Python does: a coding line can turn a comment into code.
    assert unlisted_names(b"# coding: raw_unicode_escape\n# \\u000aimport sys\n") == ["import sys"]
    source = Path(proof.__file__).read_bytes()
    assert unlisted_names(source) == []
    tree = ast.parse(source)
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    allowed = [
        ("close_owned", "OSError"),
        ("_symlink_reader", "(ImportError, AttributeError)"), ("disposition", "PrivatePathError"),
        ("_proof_operation", "Exception"), ("_proof_operation", "Exception"),
        ("_final_leaf_lookup", "Exception"), ("_final_leaf_lookup", "OSError"),
    ]
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            assert node.type is not None
            kind = ast.unparse(node.type)
            if kind != "BaseException":
                owner = parents[node]
                while not isinstance(owner, ast.FunctionDef):
                    owner = parents[owner]
                allowed.remove((owner.name, kind))
                continue
            assert isinstance(node.body[-1], ast.Raise) and node.body[-1].exc is None
    assert not allowed
