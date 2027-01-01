# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Request privacy at the reader boundary, including release and precedence."""
import ast
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import os
from pathlib import Path, PureWindowsPath
from threading import Event
from types import SimpleNamespace

import pytest

from aegis_core import team_path_guard as reader, team_path_proof as proof
from tests.conftest import symlink_or_skip
from tests.unit.core.test_team_path_guard import Handles, policy
import hierarchy_fresh_brief as fresh
import hierarchy_router as router


@pytest.fixture
def native(policy, monkeypatch):
    if not proof.descriptor_capabilities() or os.name != "posix":
        pytest.skip("needs directory descriptors")
    policy.home, policy.uid = policy.home.resolve(), os.getuid()
    policy.home.chmod(0o755)
    tracked = Handles(policy.home)
    tracked.os.getuid, tracked.os.environ = policy.os.getuid, policy.os.environ
    monkeypatch.setattr(reader, "os", tracked.os)
    monkeypatch.setattr(proof, "os", tracked.os)
    monkeypatch.setattr(router, "os", tracked.os)
    monkeypatch.setattr(fresh, "os", tracked.os)
    monkeypatch.setattr(router, "_owner_home", lambda: policy.home)
    monkeypatch.setattr(router, "_home_declarations", lambda: (("SELECTED", "hidden"),))
    try:
        yield tracked
    finally:
        tracked.released()


def private(call, path, code="private_path"):
    with pytest.raises(proof.PrivatePathError) as caught:
        call()
    error = caught.value
    assert type(error) is proof.PrivatePathError and error.path == Path(path)
    reason = "path refused: " + code.replace("_", " ")
    action = ("Choose an input outside the private host folders of the owner." if code == "private_path"
              else "Use a path that starts with a drive letter.")
    assert error.args == (reason,) and error.reason == str(error) == reason
    assert repr(error) == f"PrivatePathError({reason!r})" and error.next_action == action
    assert error.as_dict() == dict(status="refused", code=code, reason=reason, next_action=action)
    return error


def no_lookup(*args, **kwargs):
    pytest.fail("unexpected filesystem access")


def test_literal_priority(native):
    guard, root = reader.operation_guard(), native.root
    old = router._CapturedPathGuard()
    secret = root / "hidden" / "record"
    native.os.open = native.os.stat = native.os.scandir = no_lookup
    for first in (root / "HIDDEN", root / "denied"):
        for call in (guard, guard.refuse):
            error = private(lambda: call(first, secret, secret.parent), secret)
            assert proof.disposition(error, guard=guard, seam="check") == proof.QUARANTINE
        private(lambda: reader._preflight_private_paths(first, secret, guard=guard), secret)
    with pytest.raises(router.PrivatePathError, match="^owner-private host directory is not an input$"):
        fresh._private_paths([str(secret)], paths=old)
    private(lambda: fresh._private_paths([str(secret)], paths=guard), secret)
    for check in (guard, guard.refuse, old.refuse):
        assert check(root / "hidden-other") is None
    assert guard.global_failure is None


def test_linked_home(native, policy):
    linked, hidden, alias = (native.root / name for name in ("home", "hidden", "alias"))
    hidden.mkdir()
    symlink_or_skip(native.root, linked, target_is_directory=True)
    policy.home = linked
    policy.os.environ["SELECTED"] = str(native.root / "missing")
    guard, old = reader.operation_guard(), router._CapturedPathGuard()
    info = hidden.stat()
    assert guard.identities() == old.identities() == {(info.st_dev, info.st_ino)}
    hidden.rename(alias)
    leaf = alias / "child" / "record"

    def observe(name, **kwargs):
        assert name not in ("child", "record")
        return os.stat(name, **kwargs)

    native.os.stat = observe
    with pytest.raises(router.PrivatePathError) as expected:
        fresh._reference_check(leaf, _guard=old)
    assert expected.value.path == leaf.parent
    for _ in range(2):
        private(lambda: guard.check(leaf), leaf.parent)
        private(lambda: guard.check(alias), alias)
        private(lambda: reader._preflight_private_paths(leaf, guard=guard), leaf.parent)
        assert guard.check(native.root)[0].st_ino == native.root.stat().st_ino
    assert all(record[1] != alias for record in native.opened)


def listing(native, names, outcome):
    """Simulate directory entries and their metadata only on the held listing."""
    directories, calls, fetched = [], [], []

    def acquire(name, flags, *, dir_fd=None):
        if name == ".":
            assert flags == os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK
            directories.append(native.live[dir_fd][1])
        return native.open(name, flags, dir_fd=dir_fd)

    def rows():
        for name in names:
            fetched.append(name)
            yield SimpleNamespace(name=name)

    @contextmanager
    def scan(fd):
        assert native.live[fd] == native.opened[-1]
        assert native.live[fd][1] == directories[-1]
        yield rows()

    def stated(name, **kwargs):
        if directories and len(native.live) == 2 and native.opened[-1][1] == directories[-1]:
            fd = kwargs["dir_fd"]
            if native.live[fd] == native.opened[-1]:
                assert kwargs == {"dir_fd": fd, "follow_symlinks": False}
                calls.append(name)
                result = outcome(directories[-1], name)
                if isinstance(result, BaseException):
                    raise result
                return SimpleNamespace(st_dev=result[0], st_ino=result[1])
        return os.stat(name, **kwargs)

    native.os.open, native.os.scandir, native.os.stat = acquire, scan, stated
    return directories, calls, fetched


def test_probe_evidence(native):
    guard, old = reader.operation_guard(), router._CapturedPathGuard()
    path = native.root / "HIDDEN" / "child"
    for first, second, refused in (
        ((1, 2), FileNotFoundError(), False), ((1, 2), (1, 2), True),
        ((1, 2), (2, 2), False), ((1, 2), (1, 3), False),
        ((1, 0), (1, 2), True), ((1, 2), (1, 0), True),
        ((1, 2), PermissionError(), True), ((1, 2), NotImplementedError(), True),
        ((1, 2), ValueError(), True), (FileNotFoundError(), None, True),
    ):
        def result(directory, name):
            return first if name == "Public" else second

        dirs, calls, fetched = listing(native, ["123", "hiDDen", "Public", "later"], result)
        if refused:
            private(lambda: guard(path), path)
        else:
            assert guard(path) is None
        assert dirs == [native.root] and fetched == ["123", "hiDDen", "Public"]
        assert calls == (["Public"] if second is None else ["Public", "pUBLIC"] + ["Public"] * (not refused))
        if isinstance(second, tuple) or isinstance(second, FileNotFoundError):
            if refused:
                with pytest.raises(router.PrivatePathError):
                    old(path)
            else:
                assert old(path) is None
        native.released()
    for names in ([], ["123"], ["hidden"]):
        dirs, calls, fetched = listing(native, names, no_lookup)
        private(lambda: guard(path), path)
        assert dirs == [native.root] and not calls and fetched == names


@pytest.mark.parametrize("second", [FileNotFoundError(), (1, 3)], ids=["missing", "other"])
@pytest.mark.parametrize("third", [FileNotFoundError(), PermissionError(), (1, 4), (2, 2), (1, 0)], ids=repr)
def test_probe_refuses_an_exchanged_sibling(native, second, third):
    """A sibling that is deleted or replaced during the probe proves nothing about spelling."""
    guard, path, seen = reader.operation_guard(), native.root / "HIDDEN", []

    def result(directory, name):
        seen.append(name)
        return second if name == "pUBLIC" else (1, 2) if seen.count("Public") == 1 else third

    _, calls, _ = listing(native, ["Public"], result)
    private(lambda: guard(path), path)
    assert calls == ["Public", "pUBLIC", "Public"]
    third, seen[:] = (1, 2), []
    assert guard(path) is None


def test_probe_refuses_a_sibling_that_comes_back(native):
    """The same entry, taken away and put back, still changes the held directory."""
    sibling, away = native.root / "Public", native.root.parent / "away"
    sibling.touch()
    if (native.root / "pUBLIC").exists():
        pytest.skip("the fixture volume ignores letter case")
    guard, path, stat, moves = reader.operation_guard(), native.root / "HIDDEN", native.os.stat, [1]

    def exchange(name, **kwargs):
        if name != "pUBLIC" or not moves:
            return stat(name, **kwargs)
        moves.pop()
        mark = native.root.stat().st_ctime_ns
        sibling.rename(away)
        try:
            return stat(name, **kwargs)
        finally:
            away.rename(sibling)
            while native.root.stat().st_ctime_ns == mark:  # a coarse clock can show the old time
                sibling.rename(away)
                away.rename(sibling)

    native.os.stat = exchange
    private(lambda: guard(path), path)
    assert not moves and guard(path) is None


@pytest.mark.parametrize("mode", [0o775, 0o757, 0o777, 0o1777], ids=oct)
def test_probe_needs_the_owners_directory(native, mode):
    """Others can exchange a sibling within one tick of the clock, so nothing seen there is evidence."""
    guard, path = reader.operation_guard(), native.root / "HIDDEN"
    native.root.chmod(mode)
    for second in (FileNotFoundError(), (1, 3)):
        _, calls, fetched = listing(native, ["Public"], lambda d, n: (1, 2) if n == "Public" else second)
        private(lambda: guard(path), path)
        assert not calls and not fetched
    native.root.chmod(0o755)
    assert guard(path) is None and calls == ["Public", "pUBLIC", "Public"]


@pytest.mark.parametrize("owner", ["self", "system", "other"])
def test_probe_trusts_the_owner_and_the_system(native, owner):
    uid = {"self": os.getuid(), "system": 0, "other": os.getuid() + 1}[owner]

    def owned(fd):
        info = os.fstat(fd)
        return SimpleNamespace(st_uid=uid, st_mode=info.st_mode, st_dev=info.st_dev, st_ino=info.st_ino,
                               st_size=info.st_size, st_mtime_ns=info.st_mtime_ns, st_ctime_ns=info.st_ctime_ns)

    guard, path = reader.operation_guard(), native.root / "HIDDEN"
    _, calls, _ = listing(native, ["Public"], lambda d, n: (1, 2) if n == "Public" else FileNotFoundError())
    native.os.fstat = owned
    if owner == "other":
        private(lambda: guard(path), path)
        assert not calls
    else:
        assert guard(path) is None


@pytest.mark.parametrize("name", ["\u0131", "stra\u00dfe", "\ufb01le", "\u00c9t\u00e9", "\u017f", "\u212a"])
def test_probe_skips_names_outside_ascii(native, name):
    """swapcase can make a name that no volume folds together, and its absence proves nothing."""
    guard, path = reader.operation_guard(), native.root / "HIDDEN"
    _, calls, fetched = listing(native, [name], lambda d, n: (1, 2) if n == name else FileNotFoundError())
    private(lambda: guard(path), path)
    assert not calls and fetched == [name]
    _, calls, _ = listing(native, [name, "Public"], lambda d, n: (1, 2) if n == "Public" else FileNotFoundError())
    assert guard(path) is None and calls == ["Public", "pUBLIC", "Public"]


def test_unicode_forms(native, policy):
    """Canonical forms of one name are refused without a probe, in both directions and in a batch."""
    composed, parted = "Jos\u00e9", "Jose\u0301"
    for own, other in ((composed, parted), (parted, composed)):
        policy.home = native.root / own
        guard, alias = reader.operation_guard(), native.root / other / "hidden" / "child"
        directories, calls, _ = listing(native, ["Public"], no_lookup)
        private(lambda: guard(alias), alias)
        private(lambda: reader._preflight_private_paths("relative", alias, guard=guard), alias)
        assert not directories and not calls
        # Another letter case still needs the probe, and a different letter is another name.
        louder = native.root / other.upper() / "hidden"
        directories, calls, _ = listing(native, ["Public"],
                                        lambda d, n: (1, 2) if n == "Public" else FileNotFoundError())
        assert guard(louder) is None and directories == [native.root]
        assert guard(native.root / "Jose" / "hidden") is None


def test_probe_parents(native, policy):
    root = native.root
    policy.home = root / "Owner"
    policy.home.mkdir(0o700)
    guard = reader.operation_guard()
    candidate = root / "OWNER" / "Hidden"
    dirs, calls, _ = listing(native, ["x"], lambda d, n: (1, 1) if d == root or n == "x" else (1, 2))
    assert guard(candidate) is None
    assert dirs == [root, policy.home] and calls == ["x", "X", "x", "X", "x"]
    policy.home = root
    policy.os.environ["SELECTED"] = str(root / "i")
    dirs, calls, _ = listing(native, ["ı", "x"], lambda d, n: (1, 1))
    private(lambda: reader.operation_guard()(root / "Hidden"), root / "Hidden")
    assert calls == ["x", "X"]
    policy.os.environ["SELECTED"] = str(root / "HIDDEN" / "inner")
    dirs, calls, _ = listing(native, [], no_lookup)
    nested = root / "HIDDEN" / "INNER"
    private(lambda: reader.operation_guard()(nested), nested)
    assert not dirs and not calls


def test_probe_bound(native):
    guard, candidate = reader.operation_guard(), native.root / "Hidden"
    for skips in (63, 64):
        dirs, calls, fetched = listing(native, ["0"] * skips + ["X"],
                                       lambda d, n: (1, 1) if n == "X" else FileNotFoundError())
        if skips == 63:
            assert guard(candidate) is None and calls == ["X", "x", "X"]
        else:
            private(lambda: guard(candidate), candidate)
            assert not calls
        assert dirs == [native.root] and len(fetched) == 64


def test_probe_held_parent(native, policy):
    parent, moved = native.root / "public", native.root / "moved"
    policy.home = parent
    parent.mkdir(0o700)
    (parent / "Public").touch()
    insensitive = (parent / "pUBLIC").exists()
    guard = reader.operation_guard()
    candidate = parent / "Hidden"

    def exchange(name, flags, *, dir_fd=None):
        if name == ".":
            parent.rename(moved)
            parent.mkdir()
        return native.open(name, flags, dir_fd=dir_fd)

    native.os.open = exchange
    if insensitive:
        private(lambda: guard(candidate), candidate)
    else:
        assert guard(candidate) is None
    assert os.path.samestat((moved / "Public").stat(), guard.check(moved / "Public")[0])
    native.os.open = native.open
    private(lambda: guard(candidate), candidate)


def test_unsupported(policy, monkeypatch):
    guard = reader.operation_guard()
    policy.os.stat = policy.os.open = policy.os.scandir = policy.os.lstat = no_lookup
    monkeypatch.setattr(reader, "reference_descriptors", lambda: False)
    for scope in (False, True):
        for path in (policy.home / "hidden", policy.home / "HIDDEN"):
            private(lambda: guard.check(path, scope=scope), path)
        for path, code in ((policy.home, "descriptors_unsupported"), (Path("relative"), "path_not_absolute"),
                           (policy.home / "hidden" / "..", "path_not_absolute")):
            with pytest.raises(proof.PathRefusal) as caught:
                guard.check(path, scope=scope)
            assert type(caught.value) is proof.PathRefusal and caught.value.code == code


def test_windows(policy, monkeypatch):
    assert reader.PrivatePathError is proof.PrivatePathError and reader.lexical_path is proof.lexical_path
    home = PureWindowsPath("C:/Owner")
    policy.os.name = "nt"

    def profile(window, folder, token, flags, buffer):
        buffer.value = str(home if os.name == "nt" else policy.home)
        return 0

    monkeypatch.setattr(reader, "_profile_api", lambda: SimpleNamespace(SHGetFolderPathW=profile))
    guard = reader.operation_guard()
    if os.name == "nt":
        assert guard.roots == {home / "hidden"}
    else:
        guard.roots = frozenset({home / "hidden"})
    policy.os.stat = policy.os.open = policy.os.scandir = no_lookup
    monkeypatch.setattr(reader, "reference_descriptors", lambda: os.name != "nt")
    monkeypatch.setattr(router, "_owner_home", no_lookup)
    for prefix in (r"\\?\C:", r"\\.\C:", r"\\server\share", r"\\?\UNC\server\share", ""):
        path = PureWindowsPath(prefix + r"\sensitive")
        with pytest.raises(ValueError, match="^unsupported Windows path anchor$"):
            router.preflight_paths(path)
        private(lambda: guard(home / "hidden", path), path, "unsupported_anchor")
        private(lambda: reader._preflight_private_paths(path), path, "unsupported_anchor")
    for path in (home / "hidden", PureWindowsPath("c:/Owner/hidden"), home / "HIDDEN"):
        private(lambda: guard(path), path)
    assert policy.lookups == []
    assert guard(home / "public") is None
    if os.name != "nt":
        guard.roots = {policy.home / ".." / "hidden"}
        path = policy.home / ".." / "Hidden"
        private(lambda: guard(path), path)


def test_reader_scope(native):
    leaf, link = native.root / "file", native.root / "link"
    leaf.touch()
    symlink_or_skip(leaf, link)
    guard = reader.operation_guard()
    for scope in (False, True):
        for path in (leaf, native.root, native.root / "missing", leaf / "child"):
            actual = guard.check(path, scope=scope)
            expected = reader.reference_check(path, guard=guard, scope=scope)
            previous = fresh._reference_check(path, _guard=router._CapturedPathGuard(), _scope=scope)
            if path in (leaf, native.root):
                assert actual == expected and actual[1] == previous[1]
                assert proof.reference_mark(actual[0]) == proof.reference_mark(previous[0])
            else:
                assert actual is expected is previous is None
        with pytest.raises(proof.SymlinkPathError) as caught:
            guard.check(link, scope=scope)
        assert caught.value.path == link and caught.value.code == "symlink_path"


def test_scope_forwarding():
    # Honest source only. Both seams currently classify absence alike.
    tree = ast.parse(Path(reader.__file__).read_bytes())
    cls, = [node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "CapturedPathGuard"]
    method, = [node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == "check"]
    result = method.body[-1]
    assert isinstance(result, ast.Return) and isinstance(result.value, ast.Call)
    call = result.value
    assert isinstance(call.func, ast.Name) and call.func.id == "reference_check"
    assert {kw.arg: kw.value.id for kw in call.keywords} == {"guard": "self", "scope": "scope"}


def test_probe_release(native):
    guard, candidate = reader.operation_guard(), native.root / "Hidden"
    for fault in ("success", "scan", "acquire", "open", "listing", "both", "parent", "pending"):
        failures = [OSError("first"), OSError("second")]
        fatal = proof.CapturedPolicyError("owner_policy_changed")
        start = len(native.opened)
        listing(native, ["x"], lambda d, n: (1, 1) if n == "x" else FileNotFoundError())

        def close(fd):
            native.close(fd)
            record = native.closed[-1]
            if fault == "acquire" and record[0] == start:
                raise failures[0]
            if record[1] == native.root:
                inner = record == native.opened[-1]
                if inner and fault in ("listing", "both", "pending"):
                    raise failures[0]
                if not inner and fault in ("parent", "both", "pending"):
                    raise failures[1]

        def scan(fd):
            if fault == "pending":
                raise ValueError() from fatal
            raise PermissionError()

        def acquire(name, flags, *, dir_fd=None):
            if name == ".":
                raise NotImplementedError()
            return native.open(name, flags, dir_fd=dir_fd)

        native.os.close = close
        if fault in ("scan", "pending"):
            native.os.scandir = scan
        if fault == "open":
            native.os.open = acquire
        try:
            raise proof.CapturedPolicyError("host_home_changed")
        except proof.CapturedPolicyError:
            if fault == "success":
                assert guard(candidate) is None
            elif fault in ("scan", "open"):
                private(lambda: guard(candidate), candidate)
            elif fault == "pending":
                with pytest.raises(proof.CapturedPolicyError) as caught:
                    guard(candidate)
                assert caught.value is fatal is guard.global_failure
            else:
                with pytest.raises(proof.ProofPathError) as caught:
                    guard(candidate)
                assert caught.value.code == "link_proof_failed"
                assert caught.value.__cause__ is failures[int(fault == "parent")]
                assert caught.value.__cause__.close_fault
        native.released()
        if fault not in ("acquire", "open"):
            assert native.closed[-2:] == native.opened[-2:][::-1]


def test_overlapping_release(native):
    shared, other = reader.operation_guard(), reader.operation_guard()
    entered, resume = Event(), Event()
    fatal = proof.CapturedPolicyError("failure_chain_limit")
    listing(native, [], no_lookup)

    def close(fd):
        native.close(fd)
        if native.closed[-1] == native.opened[-1] and native.closed[-1][1] == native.root:
            entered.set()
            assert resume.wait(5)
            raise OSError("close") from fatal

    native.os.close = close
    with shared.active():
        captures = reader.operation_guard(), reader.operation_guard()
    with ThreadPoolExecutor(max_workers=1) as pool:
        task = pool.submit(captures[0], native.root / "Hidden")
        try:
            assert entered.wait(5)
            with other.active():
                assert reader.operation_guard()(native.root / "public") is None
        finally:
            resume.set()
        with pytest.raises(proof.CapturedPolicyError) as caught:
            task.result(timeout=5)
        assert caught.value is fatal
    for capture in captures:
        with pytest.raises(proof.CapturedPolicyError) as caught:
            capture.check("relative")
        assert caught.value is fatal
    native.os.close = native.close
    assert other.check(native.root)[1]


def test_batch(policy):
    home = policy.home
    folded, literal = home / "HIDDEN", home / "hidden"
    policy.os.stat = policy.os.open = policy.os.scandir = no_lookup
    guard = reader.operation_guard()
    for invalid in (Path("relative"), home / "..", folded / ".."):
        for call in (reader._preflight_private_paths, reader._preflight_paths):
            paths = (folded, invalid, folded / "child")
            expected = invalid if invalid == folded / ".." else paths[-1]
            if call is reader._preflight_private_paths:
                private(lambda: call(*paths, guard=guard), expected)
                private(lambda: call(*paths, literal, guard=guard), literal)
            else:
                with pytest.raises(ValueError) as caught:
                    call(*paths, guard=guard)
                assert type(caught.value) is ValueError and str(caught.value) == "path refused: private path"
                assert type(caught.value.__cause__) is proof.PrivatePathError
                assert caught.value.__cause__.path == expected
    assert guard.global_failure is None
    fatal = guard.latch_global(proof.CapturedPolicyError("host_home_changed"))
    bad = PureWindowsPath("//server/share/record")
    with guard.active():
        for call in (guard, reader._preflight_private_paths, reader._preflight_paths):
            with pytest.raises(proof.CapturedPolicyError) as caught:
                call(bad)
            assert caught.value is fatal
    assert policy.lookups == [47]


def test_anchor_before_profile(policy):
    policy.home = OSError()
    bad = PureWindowsPath("//server/share/record")
    private(lambda: reader._preflight_private_paths("relative", bad), bad, "unsupported_anchor")
    assert not policy.lookups
    with pytest.raises(proof.PathRefusal) as caught:
        reader._preflight_paths("relative")
    assert caught.value.code == "owner_home_unavailable" and policy.lookups == [47]


def test_prefix_order(policy, monkeypatch):
    log = []

    class Selected(reader.CapturedPathGuard):
        def __bool__(self):
            return False

        def current(self):
            log.append("current")

        def refuse(self, path):
            log.append(("name", path))

        def check(self, path):
            log.append(("check", path))
            if error is not None:
                raise error

    guard, other = Selected(), reader.operation_guard()
    first, second = policy.home, policy.home / "second"
    monkeypatch.setattr(router, "_owner_home", lambda: policy.home)
    monkeypatch.setattr(router, "_home_declarations", lambda: ())
    for bad in (Path("relative"), first / "parent" / ".."):
        error = None
        for active, supplied in ((other, guard), (guard, None)):
            log.clear()
            with active.active():
                assert reader._preflight_paths(first, second, bad, first, guard=supplied) is None
            assert log == ["current", ("name", first), ("name", second), ("check", first), ("check", second)]
        assert router.preflight_paths(bad) is None
    for error in (ValueError("ordinary"), proof.PathRefusal("ancestor_changed"), PermissionError()):
        with pytest.raises(type(error)) as caught:
            reader._preflight_paths(first, guard=guard)
        assert caught.value is error


def test_request_selection(policy):
    class FalseGuard(reader.CapturedPathGuard):
        def __bool__(self):
            return False

    left, right = FalseGuard(), reader.operation_guard()
    failures, unrelated = [], []
    op = SimpleNamespace(path_guard=left, fail=failures.append)
    holder = SimpleNamespace(operation=SimpleNamespace(path_guard=right, fail=unrelated.append))

    @reader._request_context
    def nested(_operation=None):
        return reader.operation_guard()

    @reader._request_context
    def run(owner=None, _operation=None, error=None):
        """Request fixture."""
        if error is not None:
            raise error
        return nested(_operation=holder.operation)

    assert run.__name__ == "run" and run.__doc__ == "Request fixture."
    assert run.__wrapped__.__name__ == "run"
    assert run(holder) is right and run(holder, _operation=op) is left
    assert run() is not run()
    assert run(_operation=SimpleNamespace(path_guard=None)) is not None
    with left.active():
        assert run(holder) is left
        for error in (ValueError(), PermissionError(), UnicodeError(), RecursionError()):
            with pytest.raises(type(error)) as caught:
                run(holder, error=error)
            assert caught.value is error and reader.operation_guard() is left
        fatal = proof.CapturedPolicyError("failure_chain_limit")
        error = RecursionError()
        error.__cause__ = fatal
        with pytest.raises(proof.CapturedPolicyError) as caught:
            run(holder, error=error)
        assert unrelated == []
        assert caught.value is fatal is left.global_failure and right.global_failure is None
    assert proof.path_guard_context.get() is None
    with pytest.raises(proof.CapturedPolicyError) as caught:
        run(_operation=op)
    assert failures == [fatal] and caught.value is fatal
    assert proof.path_guard_context.get() is None


def test_request_drift(policy):
    for when in ("entry", "body", "return"):
        guard, seen, failures = reader.operation_guard(), [], []
        op = SimpleNamespace(path_guard=guard, fail=failures.append)

        @reader._request_context
        def run(_operation):
            seen.append(reader.operation_guard())
            if when == "body":
                raise OSError() from proof.CapturedPolicyError("host_home_changed")
            policy.uid += 1
            return "stale"

        if when == "entry":
            policy.uid += 1
        with pytest.raises(proof.CapturedPolicyError) as caught:
            run(_operation=op)
        assert seen == ([] if when == "entry" else [guard])
        assert caught.value is guard.global_failure and caught.value.code == "host_home_changed"
        assert failures == [caught.value] and proof.path_guard_context.get() is None
