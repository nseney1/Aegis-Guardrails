# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Reference reads keep the checked chain, and one plan decision is shared."""
import ast
from contextlib import contextmanager
import errno
import hashlib
import json
import os
from pathlib import Path
import stat
import threading
from types import SimpleNamespace

import pytest

from aegis_core import team_brief_refs as refs
from aegis_core import team_host_plan as host_plan
from aegis_core import team_path_guard as guard_api
from aegis_core import team_path_proof as proof
from tests.conftest import symlink_or_skip
from tests.unit.core.test_team_path_guard import Handles, Policy
from tools import hierarchy_fresh_brief as legacy
from tools import hierarchy_hosts as hosts

EMPTY_SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
AB_SHA = "fb8e20fc2e4c3f248c60c39bd652f3c1347298bb977b8b4d5903b85055620603"
STREAM_SHA = "008ffc88d3c96a9f307524eb361e47c5222a887fc45fa0c1fb8d429c5c23b430"
SURFACE = [
    "safe_path", "directory_names", "bounded_json", "private_paths", "read_reference",
    "file_ref", "recheck_reference", "planned_base", "remember_plan", "ReferenceRefused",
    "UnverifiedAttachment", "MAX_LIST_ENTRIES", "MAX_LIST_BYTES", "MAX_LIFECYCLE_EVIDENCE_BYTES",
]
IMPORTS = {
    "contextlib", "hashlib", "json", "os", "pathlib", "re", "stat",
    "aegis_core.team_host_plan", "aegis_core.team_mailbox_primitives",
    "aegis_core.team_path_guard", "aegis_core.team_path_proof",
}
ACTIONS = (
    ("list_entries", "Reduce the directory listing."), ("list_bytes", "Reduce the directory listing."),
    ("invalid_json", "Correct the input record."), ("invalid_raw", "Correct the input record."),
    ("input_depth", "Simplify the input structure."), ("input_nodes", "Simplify the input structure."),
    ("not_regular", "Supply a regular file within the byte limit."),
    ("input_too_large", "Supply a regular file within the byte limit."),
    ("reference_open_changed", "Capture the reference again."), ("cache_changed", "Capture the reference again."),
    ("hash_changed", "Capture the reference again."), ("reference_growth", "Capture the reference again."),
    ("promotion_changed", "Capture the reference again."),
    ("unverified_attachment", "Verify the attachment and message."),
    ("invalid_message_id", "Verify the attachment and message."),
)

class Request(Policy):
    """Synthetic request. check walks through the public guard."""

    def __init__(self, root, private=None):
        super().__init__(private=private)
        self.snapshot_lock = threading.RLock()
        self.host_plan_witnesses = {}
        self.callbacks = []
        self.row_planned = None
        self.root = root

    def check(self, path, *, scope=False):
        self.current()
        return guard_api.reference_check(path, guard=self, scope=scope)

    def latch_global(self, error):
        if self.global_failure is None:
            self.global_failure = error
        self.global_failure.path_failure = True
        return self.global_failure

    def verify(self):
        with self.snapshot_lock:
            self.current()
            try:
                for check in tuple(self.callbacks):
                    check(self)
                    self.current()
            except Exception as error:
                proof.raise_global(error, guard=self)
                raise self.latch_global(proof.CapturedPolicyError("owner_policy_changed")) from None

class Gate:
    """Reentrant lock that records a second thread waiting on the holder."""

    def __init__(self):
        self._inner = threading.RLock()
        self.second = threading.Event()

    def __enter__(self):
        if not self._inner.acquire(blocking=False):
            self.second.set()
            self._inner.acquire()
        return self

    def __exit__(self, *_args):
        self._inner.release()
        return False

def plan_body(hierarchy="alpha"):
    return hosts.plan_record(hierarchy, hosts.CODEX, hosts.CLAUDE,
                             {hierarchy + "/front-door": hosts.NATIVE}, "a" * 64)

def leaf_mark(path):
    info = os.stat(path)
    return (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode), False, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)

def tagged(info, **changes):
    return SimpleNamespace(
        st_mode=changes["st_mode"] if "st_mode" in changes else info.st_mode,
        st_ino=changes["st_ino"] if "st_ino" in changes else info.st_ino,
        st_dev=changes["st_dev"] if "st_dev" in changes else info.st_dev,
        st_nlink=changes["st_nlink"] if "st_nlink" in changes else info.st_nlink,
        st_uid=changes["st_uid"] if "st_uid" in changes else info.st_uid,
        st_gid=changes["st_gid"] if "st_gid" in changes else info.st_gid,
        st_size=changes["st_size"] if "st_size" in changes else info.st_size,
        st_atime_ns=changes["st_atime_ns"] if "st_atime_ns" in changes else info.st_atime_ns,
        st_mtime_ns=changes["st_mtime_ns"] if "st_mtime_ns" in changes else info.st_mtime_ns,
        st_ctime_ns=changes["st_ctime_ns"] if "st_ctime_ns" in changes else info.st_ctime_ns,
    )

def refused(call, code, kind=refs.ReferenceRefused):
    with pytest.raises(kind) as caught:
        call()
    assert caught.value.code == code
    return caught.value

def quiet(guard, path, code, kind=refs.ReferenceRefused):
    witness, cache = {"keep": 1}, {}
    error = refused(lambda: refs.read_reference(path, guard=guard, witness=witness, cache=cache), code, kind)
    assert witness == {"keep": 1} and cache == {}
    return error

@contextmanager
def bound(guard):
    token = proof.path_guard_context.set(guard)
    try:
        yield
    finally:
        proof.path_guard_context.reset(token)

def listing(directory):
    flags = os.O_RDONLY | (os.O_DIRECTORY if hasattr(os, "O_DIRECTORY") else 0)
    return os.open(directory, flags)

def arm(request, action):
    original = request.check

    def wrapped(path, scope=False):
        found = original(path, scope=scope)
        action()
        return found
    request.check = wrapped

def linked(root, name, body):
    left, right = root / (name + "-a"), root / (name + "-b")
    left.mkdir()
    right.mkdir()
    leaf = left / "leaf"
    leaf.write_bytes(body)
    os.link(leaf, right / "leaf")
    return left, right, leaf

@contextmanager
def exchanged(parent, other):
    aside = parent.with_name(parent.name + "-aside")
    parent.rename(aside)
    try:
        other.rename(parent)
        yield
    finally:
        if parent.exists():
            parent.rename(other)
        if aside.exists():
            aside.rename(parent)

@pytest.fixture
def tracked(tmp_path, monkeypatch):
    if not proof.descriptor_capabilities():
        pytest.skip("needs directory descriptors")
    root = tmp_path.resolve()
    handles = Handles(root)
    monkeypatch.setattr(guard_api, "os", handles.os)
    monkeypatch.setattr(proof, "os", handles.os)
    monkeypatch.setattr(refs, "os", SimpleNamespace(**{**vars(handles.os)}))
    yield handles
    handles.released()

def test_row1_shape_refuses_before_the_guard(monkeypatch):
    def profile():
        raise AssertionError("profile")
    monkeypatch.setattr(guard_api, "operation_guard", profile)
    samples = ("relative", Path("/tmp") / ".." / "x", "C:relative" if os.name == "nt" else "a/b")
    for value in samples:
        error = refused(lambda value=value: refs.safe_path(value), "path_not_absolute", proof.PathRefusal)
        assert error.next_action == "Give an absolute path without \"..\"."

def test_row1_unsupported_reads_nothing(tmp_path, monkeypatch):
    def boom(*_args, **_kwargs):
        raise AssertionError("lookup")
    fake = SimpleNamespace(**{**vars(os), "open": boom, "stat": boom, "lstat": boom, "read": boom})
    monkeypatch.setattr(guard_api, "reference_descriptors", lambda: False)
    monkeypatch.setattr(guard_api, "os", fake)
    monkeypatch.setattr(proof, "os", fake)
    monkeypatch.setattr(refs, "os", fake)
    with bound(Request(tmp_path)):
        error = refused(lambda: refs.safe_path(tmp_path / "missing"), "descriptors_unsupported", proof.PathRefusal)
    assert error.next_action.startswith("Use a system")

def test_row1_absence_and_private_read_nothing(tracked):
    root, opens, real_open = tracked.root, [], refs.os.open

    def opening(name, flags, *, dir_fd=None):
        opens.append(name)
        return real_open(name, flags, dir_fd=dir_fd)
    refs.os.open = opening
    missing = root / "missing-file"
    with bound(Request(root)):
        found = refs.safe_path(missing)
    assert found == missing and isinstance(found, Path) and opens == []
    secret = root / "secret"
    secret.write_bytes(b"hidden")
    with bound(Request(root, private=secret)):
        refused(lambda: refs.safe_path(secret), "private_path", proof.PrivatePathError)
    assert opens == []

def test_row1_link_reads_nothing(tracked):
    root, opens, real_open = tracked.root, [], refs.os.open
    target = root / "target"
    target.write_bytes(b"t")
    link = root / "link"
    symlink_or_skip(target, link)

    def opening(name, flags, *, dir_fd=None):
        opens.append(name)
        return real_open(name, flags, dir_fd=dir_fd)
    refs.os.open = opening
    with bound(Request(root)):
        error = refused(lambda: refs.safe_path(link), "symlink_path", proof.SymlinkPathError)
    assert error.next_action == "Give the real path; links are not followed." and opens == []

def test_row2_path_argument_lists_nothing(monkeypatch):
    calls = []

    def scandir(*args, **_kwargs):
        calls.append(args)
        raise AssertionError("listed")
    monkeypatch.setattr(refs, "os", SimpleNamespace(**{**vars(os), "scandir": scandir}))
    with pytest.raises(TypeError, match="^directory must be an open descriptor$"):
        refs.directory_names("a-path")
    assert calls == []

def use(folder, body):
    fd = listing(folder)
    try:
        return body(fd)
    finally:
        assert os.fstat(fd).st_ino == folder.stat().st_ino
        os.close(fd)

def test_row2_limits_separator_and_live_fd(tmp_path, monkeypatch):
    if not proof.descriptor_capabilities():
        pytest.skip("needs directory descriptors")
    folder = tmp_path / "listed"
    folder.mkdir()
    for name in (".pending", "b", "a"):
        (folder / name).write_bytes(b"x")
    monkeypatch.setattr(refs, "MAX_LIST_ENTRIES", 3)
    monkeypatch.setattr(refs, "MAX_LIST_BYTES", 64)
    assert use(folder, refs.directory_names) == (".pending", "a", "b")
    monkeypatch.setattr(refs, "MAX_LIST_ENTRIES", 2)
    use(folder, lambda fd: refused(lambda: refs.directory_names(fd), "list_entries"))
    exact = tmp_path / "exact"
    exact.mkdir()
    (exact / "a").write_bytes(b"x")
    monkeypatch.setattr(refs, "MAX_LIST_ENTRIES", 8)
    monkeypatch.setattr(refs, "MAX_LIST_BYTES", len(os.fsencode("a")) + 1)
    assert use(exact, refs.directory_names) == ("a",)
    monkeypatch.setattr(refs, "MAX_LIST_BYTES", len(os.fsencode("a")))
    error = use(exact, lambda fd: refused(lambda: refs.directory_names(fd), "list_bytes"))
    assert error.next_action == "Reduce the directory listing."
    wide = tmp_path / "wide"
    wide.mkdir()
    (wide / "abcd").write_bytes(b"x")
    encoded = []
    monkeypatch.setattr(refs, "os", SimpleNamespace(**{**vars(refs.os), "fsencode": lambda name: encoded.append(name)}))
    monkeypatch.setattr(refs, "MAX_LIST_BYTES", 3)
    use(wide, lambda fd: refused(lambda: refs.directory_names(fd), "list_bytes"))
    assert encoded == []
    mark = tmp_path / "mark"
    mark.mkdir()
    (mark / "é").write_bytes(b"x")
    monkeypatch.setattr(refs, "os", SimpleNamespace(**{**vars(os)}))
    monkeypatch.setattr(refs, "MAX_LIST_BYTES", len(os.fsencode("é")))
    use(mark, lambda fd: refused(lambda: refs.directory_names(fd), "list_bytes"))

def test_row3_json_and_private_bounds(monkeypatch):
    marker = "UNTRUSTEDMARKER"
    error = refused(lambda: refs.bounded_json('{"%s": 1, "%s": 2}' % (marker, marker)), "invalid_json")
    assert marker not in str(error) and marker not in repr(error)
    error = refused(lambda: refs.bounded_json('{"a": NaN}'), "invalid_json")
    assert "NaN" not in str(error)
    refused(lambda: refs.bounded_json("[-1e999]"), "invalid_json")
    refused(lambda: refs.bounded_json(1), "invalid_json")
    assert refs.bounded_json("[" * 64 + "0" + "]" * 64) == json.loads("[" * 64 + "0" + "]" * 64)
    refused(lambda: refs.bounded_json("[" * 65 + "0" + "]" * 65), "input_depth")
    assert refs.bounded_json(json.dumps("x" * 65)) == "x" * 65
    monkeypatch.setattr(proof, "MAX_INPUT_NODES", 3)
    assert refs.bounded_json("[1, 2e3]") == [1, 2000.0]
    refused(lambda: refs.bounded_json("[1, 2, 3]"), "input_nodes")
    monkeypatch.setattr(proof, "MAX_INPUT_NODES", 1048576)
    seen = []
    refs.private_paths({"secret": "value"}, paths=seen.append)
    assert seen == ["value", "secret"]
    nested = "leaf"
    for _ in range(64):
        nested = [nested]
    seen = []
    assert refs.private_paths(nested, paths=seen.append) is None and seen == ["leaf"]
    deeper = ["leaf"]
    for _ in range(65):
        deeper = [deeper]
    seen = []
    refused(lambda: refs.private_paths(deeper, paths=seen.append), "input_depth")
    assert seen == []
    inner = '{"p": "inside"}'
    digest = hashlib.sha256(inner.encode("utf-8")).hexdigest()
    seen = []
    refs.private_paths({"raw": inner, "sha256": digest}, paths=seen.append)
    assert seen == [inner, digest, "raw", "sha256", "inside", "p"]
    bad = {"raw": '{"p": "%s"}' % marker, "sha256": "0" * 64}
    seen = []
    error = refused(lambda: refs.private_paths(bad, paths=seen.append), "invalid_raw")
    assert seen == [] and marker not in str(error)
    item = {"path": "/tmp/x", "sha256": "ab"}
    calls = []
    assert refs.private_paths(item, inert=calls.append, paths=seen.append) is None
    assert calls == [item] and seen == []
    extra = {"path": "/tmp/x", "sha256": "ab", "n": 1}
    calls = []
    refs.private_paths(extra, inert=calls.append, paths=seen.append)
    assert calls == [] and "/tmp/x" in seen and "ab" in seen
    sentinel = RuntimeError("callback-secret")

    def explode(_value):
        raise sentinel
    with pytest.raises(RuntimeError) as caught:
        refs.private_paths("x", paths=explode)
    assert caught.value is sentinel
    padded = (" " * (1048576 - 3)) + "[0]"
    digest = hashlib.sha256(padded.encode("utf-8")).hexdigest()
    assert refs.private_paths({"raw": padded, "sha256": digest}, paths=lambda _value: None) is None
    longer = padded + " "
    digest = hashlib.sha256(longer.encode("utf-8")).hexdigest()
    refused(lambda: refs.private_paths({"raw": longer, "sha256": digest}, paths=explode), "invalid_raw")
    for raw in ("", "a\x00b", "1e999", "\ud800"):
        digest = hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()
        refused(lambda: refs.private_paths({"raw": raw, "sha256": digest}, paths=explode), "invalid_raw")
    monkeypatch.setattr(proof, "MAX_INPUT_NODES", 2)
    seen = []
    refused(lambda: refs.private_paths(["a", "b"], paths=seen.append), "input_nodes")
    assert seen == []
    monkeypatch.setattr(refs, "json", SimpleNamespace(
        loads=lambda *_args, **_kwargs: (_ for _ in ()).throw(RecursionError())))
    refused(lambda: refs.bounded_json("[0]"), "input_depth")

def test_row4_digest_requests_limit_and_legacy(tracked):
    root, guard, sizes = tracked.root, Request(tracked.root), []
    real_read = refs.os.read
    refs.os.read = lambda fd, count: sizes.append(count) or real_read(fd, count)
    empty = root / "empty"
    empty.write_bytes(b"")
    witness, cache = {}, {}
    found, payload = refs.read_reference(empty, guard=guard, witness=witness, cache=cache)
    assert found == {"path": str(empty), "sha256": EMPTY_SHA} and payload is None and sizes == [1]
    assert witness["path"] == empty and witness["anchored"] is True and witness["mark"] == leaf_mark(empty)
    assert [name for name, _mark in witness["ancestors"]] == list(empty.parent.parts)
    sizes.clear()
    again, payload = refs.read_reference(empty, guard=guard, cache=cache)
    assert again["sha256"] == EMPTY_SHA and payload is None and sizes == []
    text = root / "ab"
    text.write_bytes(b"ab")
    sizes.clear()
    found, payload = refs.read_reference(text, guard=guard, capture=True, limit=2)
    assert found["sha256"] == AB_SHA and payload == b"ab" and sizes == [2, 1]
    assert legacy._read_reference(text, _guard=guard)[0]["sha256"] == AB_SHA
    with bound(guard):
        assert refs.file_ref(text)["sha256"] == AB_SHA
    opens, real_open = [], refs.os.open
    refs.os.open = lambda name, flags, *, dir_fd=None: opens.append(name) or real_open(name, flags, dir_fd=dir_fd)
    held = {}
    refs.read_reference(text, guard=guard, limit=2, cache=held)
    assert opens == ["ab"]
    refused(lambda: refs.read_reference(text, guard=guard, limit=1, cache=held), "input_too_large")
    assert opens == ["ab"]
    stream = root / "stream"
    stream.write_bytes(b"a" * 65537)
    sizes.clear()
    found, payload = refs.read_reference(stream, guard=guard, limit=None, capture=True)
    assert found["sha256"] == STREAM_SHA and payload == b"a" * 65537 and sizes == [65536, 1, 1]
    refused(lambda: refs.read_reference(stream, guard=guard, limit=65536, cache={"hit": 1}), "input_too_large")

def test_row5_exchange_before_read(tracked):
    root, guard = tracked.root, Request(tracked.root)
    reads, real_read = [], refs.os.read
    refs.os.read = lambda fd, count: reads.append(count) or real_read(fd, count)
    left, right = root / "A", root / "B"
    left.mkdir(); right.mkdir()
    source = left / "leaf"
    source.write_bytes(b"same"); os.link(source, right / "leaf")

    def swap():
        aside = root / "A-aside"; left.rename(aside); right.rename(left)
    try:
        arm(guard, swap)
        error = quiet(guard, source, "reference_open_changed")
        assert error.next_action == "Capture the reference again." and reads == []
    finally:
        if (root / "A-aside").exists():
            left.rename(right); (root / "A-aside").rename(left)
        guard.check = Request.check.__get__(guard, Request)
    parent, other = root / "P", root / "Q"
    parent.mkdir(); other.mkdir()
    leaf = parent / "leaf"
    leaf.write_bytes(b"p"); (other / "leaf").write_bytes(b"q")
    armed, real_open = {"on": False}, guard_api.os.open

    def opening(name, flags, *, dir_fd=None):
        if armed["on"] and name == "P":
            aside = root / "P-aside"
            parent.rename(aside)
            other.rename(parent)
            try:
                return real_open(name, flags, dir_fd=dir_fd)
            finally:
                parent.rename(other); aside.rename(parent)
        return real_open(name, flags, dir_fd=dir_fd)
    guard_api.os.open = opening
    try:
        arm(guard, lambda: armed.__setitem__("on", True))
        quiet(guard, leaf, "ancestor_changed", proof.PathRefusal)
        assert reads == []
    finally:
        guard_api.os.open = real_open
        guard.check = Request.check.__get__(guard, Request)
    changed = root / "changed"
    changed.write_bytes(b"v1")

    def replace():
        changed.unlink(); changed.write_bytes(b"v2-longer")
    try:
        arm(guard, replace)
        quiet(guard, changed, "reference_open_changed")
    finally:
        guard.check = Request.check.__get__(guard, Request)
    folder = root / "folder"
    folder.mkdir(); quiet(guard, folder, "not_regular")
    if os.name == "posix" and hasattr(os, "mkfifo"):
        pipe = root / "pipe"; os.mkfifo(pipe); quiet(guard, pipe, "not_regular")
    quiet(guard, Path("/"), "not_regular")
    regular = root / "regular"
    regular.write_bytes(b"reg")
    real_fstat = refs.os.fstat

    def fstat(fd):
        info = real_fstat(fd)
        return tagged(info, st_size=info.st_size + 5)
    refs.os.fstat = fstat
    try:
        quiet(guard, regular, "reference_open_changed")
        assert reads == []
    finally:
        refs.os.fstat = real_fstat
    link = root / "alias"
    symlink_or_skip(regular, link)
    quiet(guard, link, "symlink_path", proof.SymlinkPathError)
    assert reads == []

def test_row6_second_look_cache_and_recheck(tracked):
    root, guard = tracked.root, Request(tracked.root)
    path = root / "body"
    path.write_bytes(b"body")
    real_read, sizes = refs.os.read, []
    def reading(fd, count):
        sizes.append(count)
        chunk = real_read(fd, count)
        return chunk[:-1] if count > 1 else chunk
    refs.os.read = reading
    quiet(guard, path, "hash_changed")
    grown = root / "grown"
    grown.write_bytes(b"grow")

    def probing(fd, count):
        sizes.append(count)
        return b"x" if count == 1 else real_read(fd, count)
    sizes.clear()
    refs.os.read = probing
    error = quiet(guard, grown, "reference_growth")
    assert error.next_action == "Capture the reference again." and 1 in sizes
    refs.os.read = lambda fd, count: sizes.append(count) or real_read(fd, count)
    early = root / "early"
    early.write_bytes(b"early")
    calls, real_fstat = {"n": 0}, refs.os.fstat

    def fstat(fd):
        calls["n"] += 1
        info = real_fstat(fd)
        return tagged(info, st_size=info.st_size + 1) if calls["n"] == 2 else info
    refs.os.fstat = fstat
    sizes.clear()
    try:
        quiet(guard, early, "reference_growth")
        assert sizes == [len(b"early")]
    finally:
        refs.os.fstat = real_fstat
    named = root / "named"
    named.write_bytes(b"named")
    real_stat, seen = refs.os.stat, {"n": 0}

    def stating(name, *, dir_fd=None, follow_symlinks=True):
        seen["n"] += 1
        info = real_stat(name, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
        return tagged(info, st_size=info.st_size + 3) if seen["n"] == 3 else info
    refs.os.stat = stating
    try:
        quiet(guard, named, "hash_changed")
    finally:
        refs.os.stat = real_stat
    left, right = root / "L", root / "R"
    left.mkdir(); right.mkdir()
    shared = left / "leaf"
    shared.write_bytes(b"shared"); os.link(shared, right / "leaf")
    seen, aside = {"n": 0}, {}

    def stating(name, *, dir_fd=None, follow_symlinks=True):
        seen["n"] += 1
        info = real_stat(name, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
        if seen["n"] == 3:
            hold = root / "L-aside"
            left.rename(hold); right.rename(left); aside["hold"] = hold
        return info
    refs.os.stat = stating
    try:
        quiet(guard, shared, "hash_changed")
    finally:
        refs.os.stat = real_stat
        if "hold" in aside:
            left.rename(right); aside["hold"].rename(left)
    stable = root / "stable"
    stable.write_bytes(b"stable"); sizes.clear()
    opens, real_open = [], refs.os.open
    refs.os.open = lambda name, flags, *, dir_fd=None: opens.append(name) or real_open(name, flags, dir_fd=dir_fd)
    cache = {}
    found, payload = refs.read_reference(stable, guard=guard, cache=cache)
    assert payload is None and opens == ["stable"]
    opens.clear(); sizes.clear()
    hit, payload = refs.read_reference(stable, guard=guard, cache=cache)
    assert hit == found and payload is None and opens == [] and sizes == []
    captured, payload = refs.read_reference(stable, guard=guard, cache=cache, capture=True)
    assert captured["sha256"] == found["sha256"] and payload == b"stable" and opens == ["stable"]
    witness = {}
    refs.read_reference(stable, guard=guard, witness=witness); sizes.clear()
    assert refs.recheck_reference(witness, guard=guard) is None and sizes == []
    stable.write_bytes(b"changed-stable")
    refused(lambda: refs.recheck_reference(witness, guard=guard), "promotion_changed")
    assert sizes == []
    refused(lambda: refs.recheck_reference({"anchored": False, "path": stable}, guard=guard), "promotion_changed")
    assert sizes == []

def test_row7_errno_and_cleanup(tracked):
    root, guard = tracked.root, Request(tracked.root)
    witness, cache = {"keep": 1}, {}
    with pytest.raises(FileNotFoundError) as missing:
        refs.read_reference(root / "missing", guard=guard, witness=witness, cache=cache)
    assert missing.value.errno == errno.ENOENT and witness == {"keep": 1} and cache == {}
    denied, real_stat = PermissionError(errno.EACCES, "Permission denied"), refs.os.stat
    refs.os.stat = lambda *_args, **_kwargs: (_ for _ in ()).throw(denied)
    witness, cache = {"keep": 1}, {}
    try:
        with pytest.raises(PermissionError) as caught:
            refs.read_reference(root / "unused", guard=guard, witness=witness, cache=cache)
        assert caught.value is denied and caught.value.errno == errno.EACCES
        assert witness == {"keep": 1} and cache == {}
    finally:
        refs.os.stat = real_stat
    path = root / "close-me"
    path.write_bytes(b"close")
    errors, real_close = [], proof.os.close

    def closing(fd):
        real_close(fd)
        error = OSError(errno.EIO, "io")
        errors.append(error)
        raise error
    proof.os.close = closing
    try:
        with pytest.raises(proof.ProofPathError) as caught:
            refs.read_reference(path, guard=guard, witness=witness, cache=cache)
        assert caught.value.code == "link_proof_failed" and caught.value.__cause__ is errors[0]
        assert witness == {"keep": 1} and cache == {}
    finally:
        proof.os.close = real_close
    fatal_path = root / "fatal"
    fatal_path.write_bytes(b"fatal")

    def fatal_close(fd):
        real_close(fd)
        raise OSError(errno.EIO, "io") from proof.CapturedPolicyError("host_home_changed")
    proof.os.close = fatal_close
    witness, cache = {"keep": 1}, {}
    try:
        with pytest.raises(proof.CapturedPolicyError) as caught:
            refs.read_reference(fatal_path, guard=guard, witness=witness, cache=cache)
        assert caught.value is guard.global_failure and caught.value.code == "host_home_changed"
        assert witness == {"keep": 1} and cache == {}
    finally:
        proof.os.close = real_close

def _plant(root, name, body=None):
    folder = root / name
    folder.mkdir()
    if body is not None:
        (folder / host_plan.PLAN_FILE).write_bytes(body)
    return folder

def test_row8_one_shared_read(tracked):
    root = tracked.root
    base = _plant(root, "base", json.dumps(plan_body()).encode("utf-8"))
    guard, gate = Request(root), Gate()
    guard.snapshot_lock = gate
    inside, holder, real_read = threading.Event(), {}, refs.os.read

    def reading(fd, count):
        if threading.get_ident() == holder.get("id") and not holder.get("waited"):
            holder["waited"] = True
            inside.set()
            assert gate.second.wait(5), "second caller did not wait on the lock"
        return real_read(fd, count)
    refs.os.read = reading
    opens, real_open, results = [], refs.os.open, {}

    def opening(name, flags, *, dir_fd=None):
        opens.append(name)
        return real_open(name, flags, dir_fd=dir_fd)
    refs.os.open = opening

    def first():
        holder["id"] = threading.get_ident()
        results["a"] = refs.planned_base(guard, base, "alpha")

    def second():
        assert inside.wait(5), "first read did not start"
        results["b"] = refs.planned_base(guard, base, "alpha")
    left, right = threading.Thread(target=first), threading.Thread(target=second)
    left.start()
    right.start()
    left.join(10)
    right.join(10)
    assert not left.is_alive() and not right.is_alive() and results == {"a": True, "b": True}
    assert opens.count(host_plan.PLAN_FILE) == 1
    assert refs.planned_base(guard, base, "beta") is False and opens.count(host_plan.PLAN_FILE) == 2
    assert refs.planned_base(guard, base, "beta") is False and opens.count(host_plan.PLAN_FILE) == 2
    absent = _plant(root, "absent")
    assert refs.planned_base(guard, absent, "alpha") is False
    assert guard.host_plan_witnesses[(absent / host_plan.PLAN_FILE, "alpha")] is None
    malformed = _plant(root, "malformed", b"{")
    assert refs.planned_base(guard, malformed, "alpha") is False
    assert guard.host_plan_witnesses[(malformed / host_plan.PLAN_FILE, "alpha")] is None
    before = len(opens)
    oversized = _plant(root, "oversized", b"x" * (host_plan.MAX_BYTES + 1))
    assert refs.planned_base(guard, oversized, "alpha") is False and len(opens) == before
    assert guard.host_plan_witnesses[(oversized / host_plan.PLAN_FILE, "alpha")] is None
    mismatch = _plant(root, "mismatch", json.dumps(plan_body("alpha")).encode("utf-8"))
    assert refs.planned_base(guard, mismatch, "beta") is False
    assert guard.host_plan_witnesses[(mismatch / host_plan.PLAN_FILE, "beta")] is None

def test_row8_unsupported_does_no_io(tmp_path, monkeypatch):
    def boom(*_args, **_kwargs):
        raise AssertionError("io")
    fake = SimpleNamespace(**{**vars(os), "open": boom, "stat": boom, "read": boom, "scandir": boom})
    monkeypatch.setattr(guard_api, "reference_descriptors", lambda: False)
    monkeypatch.setattr(guard_api, "os", fake)
    monkeypatch.setattr(proof, "os", fake)
    monkeypatch.setattr(refs, "os", fake)
    guard = Request(tmp_path)
    assert refs.planned_base(guard, "relative-base", "alpha") is False and guard.host_plan_witnesses == {}
    assert refs.remember_plan(guard, tmp_path, "alpha", None) is False
    assert guard.host_plan_witnesses[(tmp_path / host_plan.PLAN_FILE, "alpha")] is None

def test_row9_seed_verify_and_fresh_request(tracked):
    root, guard = tracked.root, Request(tracked.root)
    with pytest.raises(proof.PathRefusal) as caught:
        refs.planned_base(guard, "relative", "alpha")
    assert caught.value.code == "path_not_absolute" and guard.host_plan_witnesses == {}
    base = _plant(root, "plans", json.dumps(plan_body()).encode("utf-8"))
    plan_path = base / host_plan.PLAN_FILE
    other = root / "other" / host_plan.PLAN_FILE
    bad = {"path": other, "mark": (1, 2, 3), "ancestors": [], "anchored": True}
    refused(lambda: refs.remember_plan(guard, base, "alpha", bad), "promotion_changed")
    bare = {"path": plan_path, "mark": (1,), "ancestors": [], "anchored": False}
    refused(lambda: refs.remember_plan(guard, base, "alpha", bare), "promotion_changed")
    assert (plan_path, "alpha") not in guard.host_plan_witnesses
    seeded = {}
    refs.read_reference(plan_path, guard=guard, capture=True, witness=seeded)
    assert refs.remember_plan(guard, base, "alpha", seeded) is True
    assert guard.callbacks == [refs._verify_host_plans]
    assert refs.remember_plan(guard, base, "alpha", seeded) is True
    assert guard.callbacks == [refs._verify_host_plans]
    other_base = _plant(root, "other-base", json.dumps(plan_body()).encode("utf-8"))
    assert refs.planned_base(guard, other_base, "alpha") is True
    assert guard.callbacks == [refs._verify_host_plans]
    sizes, real_read = [], refs.os.read
    refs.os.read = lambda fd, count: sizes.append(count) or real_read(fd, count)
    guard.verify()
    assert sizes == []
    plan_path.unlink()
    with pytest.raises(proof.CapturedPolicyError) as first:
        guard.verify()
    assert first.value is guard.global_failure and first.value.code == "host_plan_changed"
    assert first.value.next_action == "Restart the request with a stable host plan."
    with pytest.raises(proof.CapturedPolicyError) as second:
        guard.verify()
    assert second.value is first.value and sizes == []
    fresh_guard, prior = Request(root), proof.CapturedPolicyError("host_home_changed")
    plan_path.write_bytes(json.dumps(plan_body()).encode("utf-8"))
    seeded = {}
    refs.read_reference(plan_path, guard=fresh_guard, witness=seeded)
    assert refs.remember_plan(fresh_guard, base, "alpha", seeded) is True
    fresh_guard.global_failure = prior
    with pytest.raises(proof.CapturedPolicyError) as earlier:
        fresh_guard.verify()
    assert earlier.value is prior and prior.code == "host_home_changed"
    restored = Request(root)
    assert refs.planned_base(restored, base, "alpha") is True
    sizes.clear()
    restored.verify()
    assert sizes == [] and restored.global_failure is None

def test_row6_cache_hit_rejects_another_parent(tracked):
    root, guard = tracked.root, Request(tracked.root)
    left, right, leaf = linked(root, "cache", b"same")
    cache = {}
    refs.read_reference(leaf, guard=guard, cache=cache)
    mark = leaf_mark(leaf)
    held = cache[leaf][mark]
    opens, reads = [], []
    real_open, real_read = refs.os.open, refs.os.read
    refs.os.open = lambda name, flags, *, dir_fd=None: opens.append(name) or real_open(name, flags, dir_fd=dir_fd)
    refs.os.read = lambda fd, count: reads.append(count) or real_read(fd, count)
    witness = {"keep": 1}
    try:
        with exchanged(left, right):
            assert leaf_mark(leaf) == mark
            refused(lambda: refs.read_reference(leaf, guard=guard, witness=witness, cache=cache), "cache_changed")
        assert opens == [] and reads == []
        assert witness == {"keep": 1} and cache[leaf][mark] is held
    finally:
        refs.os.open, refs.os.read = real_open, real_read

def test_row6_mark_changes_after_the_end_probe(tracked):
    root, guard = tracked.root, Request(tracked.root)
    path = root / "probed"
    body = b"probe"
    path.write_bytes(body)
    probe, calls = {"done": False}, []
    real_read, real_fstat = refs.os.read, refs.os.fstat

    def reading(fd, count):
        calls.append(count)
        chunk = real_read(fd, count)
        if count == 1:
            probe["done"] = True
        return chunk

    def fstat(fd):
        info = real_fstat(fd)
        if probe["done"]:
            return tagged(info, st_mtime_ns=info.st_mtime_ns + 1)
        return info

    refs.os.read, refs.os.fstat = reading, fstat
    try:
        quiet(guard, path, "hash_changed")
        assert calls == [len(body), 1]
    finally:
        refs.os.read, refs.os.fstat = real_read, real_fstat

def test_row6_failed_guard_before_publish(tracked):
    root, guard = tracked.root, Request(tracked.root)
    path = root / "publish"
    path.write_bytes(b"publish")
    failure = proof.CapturedPolicyError("host_home_changed")
    armed, real_confirm, real_current = {"on": False}, refs._confirm, guard.current

    def confirm(path, ancestors, mark, active, *, after):
        found = real_confirm(path, ancestors, mark, active, after=after)
        if after:
            armed["on"] = True
        return found

    def current():
        if armed["on"]:
            raise failure
        return real_current()

    refs._confirm, guard.current = confirm, current
    witness, cache = {"keep": 1}, {}
    try:
        with pytest.raises(proof.CapturedPolicyError) as caught:
            refs.read_reference(path, guard=guard, witness=witness, cache=cache)
        assert caught.value is failure is guard.global_failure
        assert caught.value.code == "host_home_changed"
        assert witness == {"keep": 1} and cache == {}
    finally:
        refs._confirm, guard.current = real_confirm, real_current

def test_row6_short_chunk_stops(tracked):
    root, guard = tracked.root, Request(tracked.root)
    path = root / "short"
    body = b"short-chunk"
    path.write_bytes(body)
    pending, calls, returned = {"rest": b"", "short": False}, [], []
    real_read = refs.os.read

    def reading(fd, count):
        calls.append(count)
        if pending["rest"]:
            take, pending["rest"] = pending["rest"][:count], pending["rest"][count:]
            returned.append(len(take))
            return take
        data = real_read(fd, count)
        if len(data) > 1 and not pending["short"]:
            pending["short"] = True
            pending["rest"] = data[1:]
            returned.append(1)
            return data[:1]
        returned.append(len(data))
        return data

    refs.os.read = reading
    try:
        quiet(guard, path, "hash_changed")
        assert calls == [len(body)] and returned == [1]
    finally:
        refs.os.read = real_read

def test_row8_close_failure_stores_nothing(tracked):
    root, guard = tracked.root, Request(tracked.root)
    base = _plant(root, "close-plan", json.dumps(plan_body()).encode("utf-8"))
    real_close = proof.os.close

    def closing(fd):
        leaf = fd in tracked.live and tracked.live[fd][1].name == host_plan.PLAN_FILE
        real_close(fd)
        if leaf:
            raise OSError(errno.EIO, "io")

    proof.os.close = closing
    try:
        with pytest.raises(proof.ProofPathError) as caught:
            refs.planned_base(guard, base, "alpha")
        assert caught.value.code == "link_proof_failed"
        assert guard.host_plan_witnesses == {}
    finally:
        proof.os.close = real_close

def test_row8_policy_failure_stores_nothing(tracked):
    root, guard = tracked.root, Request(tracked.root)
    base = _plant(root, "policy-plan", json.dumps(plan_body()).encode("utf-8"))
    policy, real_check = proof.CapturedPolicyError("host_home_changed"), guard.check

    def check(path, *, scope=False):
        raise policy

    guard.check = check
    try:
        with pytest.raises(proof.CapturedPolicyError) as caught:
            refs.planned_base(guard, base, "alpha")
        assert caught.value is policy is guard.global_failure
        assert caught.value.code == "host_home_changed"
        assert guard.host_plan_witnesses == {}
    finally:
        guard.check = real_check

def test_row9_callback_latches_changed_plan(tracked):
    root, guard = tracked.root, Request(tracked.root)
    base = _plant(root, "latch", json.dumps(plan_body()).encode("utf-8"))
    assert refs.planned_base(guard, base, "alpha") is True
    (base / host_plan.PLAN_FILE).write_bytes(b"{}")
    returned, original = [], guard.latch_global

    def latch(error):
        result = original(error)
        returned.append(result)
        return result

    guard.latch_global = latch
    try:
        with pytest.raises(proof.CapturedPolicyError) as caught:
            guard.callbacks[0](guard)
        assert returned == [caught.value] and guard.global_failure is caught.value
        assert caught.value.code == "host_plan_changed"
    finally:
        guard.latch_global = original

def test_row9_callback_returns_captured_failure(tracked):
    root, guard = tracked.root, Request(tracked.root)
    base = _plant(root, "prior", json.dumps(plan_body()).encode("utf-8"))
    assert refs.planned_base(guard, base, "alpha") is True
    policy, real_current = proof.CapturedPolicyError("host_home_changed"), guard.current

    def current():
        raise policy

    guard.current = current
    try:
        with pytest.raises(proof.CapturedPolicyError) as caught:
            guard.callbacks[0](guard)
        assert caught.value is policy is guard.global_failure
        assert caught.value.code == "host_home_changed"
    finally:
        guard.current = real_current

def test_row6_missing_leaf_recheck(tracked):
    root, guard = tracked.root, Request(tracked.root)
    path = root / "gone"
    path.write_bytes(b"gone")
    witness = {}
    refs.read_reference(path, guard=guard, witness=witness)
    path.unlink()
    refused(lambda: refs.recheck_reference(witness, guard=guard), "promotion_changed")

def test_row6_recheck_rejects_another_parent(tracked):
    root, guard = tracked.root, Request(tracked.root)
    left, right, leaf = linked(root, "recheck", b"same")
    witness, look = {}, guard.check
    refs.read_reference(leaf, guard=guard, witness=witness)
    with exchanged(left, right):
        assert leaf.exists()
        refused(lambda: refs.recheck_reference(witness, guard=guard), "promotion_changed")

    def elsewhere(path):
        with exchanged(left, right):
            return look(path)

    def resized(path):
        info, ancestors = look(path)
        return tagged(info, st_size=info.st_size + 1), ancestors
    # Here the second look sees the recorded state again. Only the first one saw another.
    for wrong in (elsewhere, resized):
        guard.check = wrong
        refused(lambda: refs.recheck_reference(witness, guard=guard), "promotion_changed")
    guard.check = look
    assert refs.recheck_reference(witness, guard=guard) is None

def test_row10_public_surface():
    tree = ast.parse(Path(refs.__file__).read_text(encoding="utf-8"))
    modules = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.module in IMPORTS
            modules.append(node.module)
            assert all(not alias.name.startswith("_") for alias in node.names)
        elif isinstance(node, ast.Attribute) and node.attr.startswith("_") and not node.attr.startswith("__"):
            raise AssertionError(node.attr)
    assert set(modules) <= IMPORTS
    public = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and not node.name.startswith("_"):
            public.append(node.name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and not target.id.startswith("_"):
                    public.append(target.id)
    assert list(refs.__all__) == SURFACE and set(public) == set(SURFACE)
    for name in SURFACE:
        assert hasattr(refs, name)
    for code, action in ACTIONS:
        error = refs.ReferenceRefused(code)
        reason = "reference refused: " + code.replace("_", " ")
        assert error.args == (reason,) and str(error) == reason and repr(error) == "ReferenceRefused(%r)" % reason
        assert error.as_dict() == {"status": "refused", "reason": reason, "code": code, "next_action": action}
    with pytest.raises(ValueError, match="^unknown reference refusal code$") as unknown:
        refs.ReferenceRefused("not-a-code")
    assert "not-a-code" not in str(unknown.value)
    attachment = refs.UnverifiedAttachment(message_id="a" * 80)
    assert attachment.message_id == "a" * 80 and attachment.code == "unverified_attachment"
    assert refs.UnverifiedAttachment().message_id is None
    assert refs.UnverifiedAttachment(message_id="a_b-c").message_id == "a_b-c"
    for value in ("ABC", "", "-a", "_a", "a" * 81, "a/b", 7, "NOT-A-SLUG"):
        error = refused(lambda value=value: refs.UnverifiedAttachment(message_id=value), "invalid_message_id")
        if value != "":
            assert str(value) not in str(error) and str(value) not in repr(error)
    with pytest.raises(TypeError):
        refs.UnverifiedAttachment("echo this detail")
