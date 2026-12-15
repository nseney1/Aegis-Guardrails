"""Public tree and insight identity APIs retain Git record path spellings."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
from contextvars import ContextVar
import hashlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
from threading import Barrier
from types import SimpleNamespace

import pytest

from aegis_core import git_path_codec, gitops_fds, gitsafe, gitsafe_run, pathlookup_fence, storage_confined, treeid
from aegis_core.insights import keys
from aegis_core.workspace import hooks, target
from aegis_core.workspace.binding import WorkspaceBinding
from tests.conftest import symlink_or_skip
from tests.helpers_reviewed_sources import git as census_git

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")


def _git(root, *args, help_output=False):
    result = subprocess.run(["git", "-c", "user.name=Writer", "-c", "user.email=writer@example.invalid",
        "-c", "commit.gpgsign=false", "-c", "core.hooksPath=" + os.devnull,
        "-c", "core.fsmonitor=false", *args], cwd=root, check=False,
        capture_output=True, timeout=15)
    if not help_output or result.returncode != 129:
        result.check_returncode()
    return result.stdout + result.stderr if help_output else result.stdout


def _layout(tmp_path, record, *, absolute=False, spaces=False, sibling=False, external=False):
    root = tmp_path / "root"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    (root / ".gitignore").write_bytes(b"/ admin*/\n/admin/\n/alternate/\n")
    (root / "tracked.txt").write_bytes(b"owner content\n")
    _git(root, "add", ".gitignore", "tracked.txt")
    _git(root, "commit", "-qm", "owner")
    expected_tree = _git(root, "rev-parse", "HEAD^{tree}").decode("ascii").removesuffix("\n")
    admin_parent = tmp_path if external else root
    admin = admin_parent / (" admin " if spaces and record == "gitdir" else "admin")
    _git(root, "init", "-q", "--separate-git-dir", str(admin))
    (root / ".aegis").mkdir()
    if record == "gitdir":
        common, selected, base, prefix = admin, root / ".git", root, b"gitdir: "
        target = admin
    else:
        common_parent = tmp_path if external else admin
        common = common_parent / (" common " if spaces else "common")
        common.mkdir()
        for name in ("objects", "refs", "config"):
            (admin / name).rename(common / name)
        selected, base, prefix, target = admin / "commondir", admin, b"", common
    spelling = str(target) if absolute else os.path.relpath(target, base)
    good = prefix + os.fsencode(spelling) + b"\n"
    selected.write_bytes(good)
    if sibling:
        # Construct the exact spelling the old strip-based parser would select.
        neighbor = Path(spelling.strip()) if absolute else base / spelling.strip()
        assert neighbor != target
        _git(root, "init", "-q", "--bare", str(neighbor))
    assert _git(root, "rev-parse", "HEAD^{tree}").decode("ascii").removesuffix("\n") == expected_tree
    return root, admin, common, selected, good, expected_tree


def _effect_layout(root):
    return gitops_fds.effect_environment({}, root, error=gitsafe.GitError,
        worktree_root=root, transport=gitsafe_run.transport_services())


def _require_descriptor_api(api):
    if api == "effect" and not (gitops_fds.descriptor_supported() and storage_confined.descriptor_supported()):
        pytest.skip("effect discovery requires descriptor custody")
    if api == "review" and not storage_confined.descriptor_supported():
        pytest.skip("review preparation requires descriptor custody")


def _review_preflight(root, preparation):
    def walk(inspect):
        with ExitStack() as ancestors:
            parent = None
            for part in root.parts:
                parent = pathlookup_fence.open_directory(parent, part)
                ancestors.callback(os.close, parent)
            # The fixture is the repository boundary for this walk port.
            inspect(parent, len(root.parts))
            return os.dup(parent)

    with ExitStack() as stack:
        gitsafe_run.validate_review_preparation(root, preparation, stack, walk=walk,
            read_open=lambda name, parent: pathlookup_fence.open_leaf(parent, name))


def _reject_review_preflight(root, preparation):
    with pytest.raises(gitsafe.GitError) as caught:
        _review_preflight(root, preparation)
    assert (caught.value.code, str(caught.value)) == (
        "record_required", "invalid review preparation boundary")
    assert caught.value.process_started is False


def _output_directory(root, stdout):
    return (root / os.fsdecode(stdout.removesuffix(b"\n"))).resolve()


def _observe(api, root, admin, common, expected_tree):
    if api == "treeid":
        with treeid.bind(root) as bound:
            assert bound.gitdir == admin.resolve()
            assert bound.env["GIT_ALTERNATE_OBJECT_DIRECTORIES"] == str(common.resolve() / "objects")
            assert bound.binding.status == "ok", bound.binding.reason
            assert bound.binding.tree == expected_tree
    elif api == "insights":
        canonical = common.resolve().as_posix() + "\x00."
        expected = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
        assert keys.insight_workspace_id(root) == expected
    elif api == "hooks":
        assert hooks._find_git_dirs(root) == (admin.resolve(), common.resolve())
    else:
        assert _effect_layout(root).repository["dirs"] == (str(admin.resolve()), str(common.resolve()))


@pytest.mark.skipif(os.name == "nt", reason="Windows normalizes trailing whitespace in directory names")
@pytest.mark.parametrize("record", ["gitdir", "commondir"])
@pytest.mark.parametrize("absolute", [False, True])
@pytest.mark.parametrize("sibling", [False, True])
def test_record_paths_preserve_spaces_without_selecting_siblings(tmp_path, record, absolute, sibling):
    root, admin, common, _, _, expected = _layout(tmp_path, record,
        absolute=absolute, spaces=True, sibling=sibling)
    gate = Barrier(2, timeout=15)
    def observe(_):
        gate.wait()
        for api in ("treeid", "insights", "hooks"):
            _observe(api, root, admin, common, expected)
        return True
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(observe, range(2), timeout=30)) == [True, True]


@pytest.mark.parametrize("api", ["treeid", "insights"])
@pytest.mark.parametrize("record", ["gitdir", "commondir"])
@pytest.mark.parametrize("bad, code, message", [
    ("undecodable", "git_path_encoding", "Git path is not decodable."),
    ("nul", "git_path_record_invalid", "Git path record must contain one nonempty line."),
    ("oversize", "git_path_limit", "Git path output exceeds its byte limit."),
])
def test_bad_record_refuses_with_fixed_error_and_recovers(tmp_path, monkeypatch, api, record, bad, code, message):
    root, admin, common, selected, good, expected = _layout(tmp_path, record)
    if api == "treeid":
        # Git setup can refuse first; hold its external discovery answer fixed to
        # exercise the record parser and its public TreeError conversion.
        monkeypatch.setattr(treeid, "gitsafe", SimpleNamespace(**{**vars(gitsafe), "toplevel": lambda *_: root}))
    prefix = b"gitdir: " if record == "gitdir" else b""
    if bad == "undecodable":
        encoding = sys.getfilesystemencoding()
        for value in range(255, 127, -1):
            payload = b"private-" + bytes([value])
            try:
                payload.decode(encoding, "strict")
            except UnicodeDecodeError:
                break
        else:
            pytest.skip(f"filesystem encoding {encoding} decodes every high-byte record candidate")
    else:
        payload = {"nul": b"private\0record", "oversize": b"x" * 65537}[bad]
    selected.write_bytes(prefix + payload + b"\n")
    error_type = treeid.TreeError if api == "treeid" else gitsafe.GitError
    for _ in range(2):
        with pytest.raises(error_type) as caught:
            _observe(api, root, admin, common, expected)
        assert (caught.value.code, str(caught.value)) == (code, message)
    selected.write_bytes(good)
    for _ in range(2):
        _observe(api, root, admin, common, expected)


def _marker_read_requests(*sizes):
    sentinel = git_path_codec.MAX_PATH_BYTES + 1
    requests = []
    for size in sizes:
        requests.append(sentinel)
        if 0 < size < sentinel:
            requests.append(sentinel - size)
    return requests


def _record_marker_reads(monkeypatch):
    requests = []

    def read(fd, amount):
        requests.append(amount)
        return os.read(fd, amount)

    monkeypatch.setattr(git_path_codec, "os", SimpleNamespace(**{**vars(os), "read": read}))
    return requests


@pytest.fixture(scope="module")
def marker_open_guard():
    protected = ContextVar("protected_git_marker_paths", default=None)
    fence_calls = {pathlookup_fence.open_leaf.__code__, pathlookup_fence.open_directory.__code__}

    def spellings(path):
        return {os.path.normcase(os.path.normpath(path)), os.path.normcase(os.path.realpath(path))}

    def audit(event, args):
        watching = protected.get()
        if watching is None or event != "open" or not isinstance(args[0], (str, bytes, os.PathLike)):
            return
        paths, names = watching
        name = os.fsdecode(os.fspath(args[0]))
        if os.path.isabs(name):
            matches = bool(spellings(name) & paths)
        else:
            # The audit event does not identify the directory descriptor.
            matches = os.path.normcase(os.path.basename(name)) in names
        if not matches:
            return
        caller = sys._getframe(1)
        if caller.f_code in fence_calls and caller.f_back.f_globals is vars(git_path_codec):
            return
        raise AssertionError("direct Git marker open bypassed the bounded reader")

    sys.addaudithook(audit)

    @contextmanager
    def guard(*paths):
        full_paths = set().union(*(spellings(os.fspath(path)) for path in paths))
        names = {os.path.normcase(os.path.basename(path)) for path in full_paths}
        token = protected.set((full_paths, names))
        try:
            yield
        finally:
            protected.reset(token)

    return guard


@pytest.mark.parametrize("api", ["treeid", "insights"])
@pytest.mark.parametrize("kind", ["gitfile", "commondir", "aliased-commondir", "backlink"])
@pytest.mark.parametrize("form", ["pathlib", "os-open", "file-io", "str", "bytes"])
def test_marker_reread_outside_bounded_reader_fails_guard(tmp_path, monkeypatch, marker_open_guard, api, kind, form):
    if kind == "backlink":
        root, admin, common, expected = _linked_worktree(tmp_path.resolve())
        selected = admin / "gitdir"
    else:
        record = "gitdir" if kind == "gitfile" else "commondir"
        root, admin, common, selected, _, expected = _layout(tmp_path.resolve(), record)
    monkeypatch.setattr(treeid, "gitsafe", SimpleNamespace(**{**vars(gitsafe), "toplevel": lambda *_: root}))
    target = selected
    if kind == "aliased-commondir":
        target = selected.with_name("record")
        selected.rename(target)
        symlink_or_skip(target.name, selected)
    decode = git_path_codec.path_text
    protected = (root / ".git", selected, target, admin / "commondir")
    with marker_open_guard(*protected):
        _observe(api, root, admin, common, expected)

    def reread(raw, *, gitfile=False, record=False):
        if gitfile == (kind == "gitfile"):
            if form == "pathlib":
                target.read_bytes()
            elif form == "os-open":
                os.close(os.open(target, os.O_RDONLY))
            elif form == "file-io":
                with io.FileIO(target):
                    pass
            else:
                name = os.fsencode(target) if form == "bytes" else str(target)
                with open(name, "rb"):
                    pass
        return decode(raw, gitfile=gitfile, record=record)

    monkeypatch.setattr(git_path_codec, "path_text", reread)
    with marker_open_guard(*protected), pytest.raises(AssertionError, match="direct Git marker open"):
        _observe(api, root, admin, common, expected)


@pytest.mark.parametrize("api", ["treeid", "insights"])
@pytest.mark.parametrize("shape", ["regular", "one-hop", "two-hops", "linked-target-directory",
                                    "linked-admin-directory", "linked-gitfile"])
def test_chained_commondir_alias_matches_tip_at_limit_over_limit_and_after_repair(
        tmp_path, monkeypatch, marker_open_guard, api, shape):
    record = "gitdir" if shape == "linked-gitfile" else "commondir"
    root, admin, common, selected, good, expected = _layout(tmp_path.resolve(), record)
    monkeypatch.setattr(treeid, "gitsafe", SimpleNamespace(**{**vars(gitsafe), "toplevel": lambda *_: root}))
    target = selected
    if shape in {"one-hop", "two-hops", "linked-target-directory", "linked-gitfile"}:
        target = tmp_path / "record" if record == "gitdir" else admin / "record"
        selected.rename(target)
        if shape == "two-hops":
            middle = admin / "middle"
            symlink_or_skip(target.name, middle)
            symlink_or_skip(middle.name, selected)
        elif shape == "linked-target-directory":
            symlink_or_skip(admin, admin / "redirect", target_is_directory=True)
            symlink_or_skip(Path("redirect") / target.name, selected)
        else:
            symlink_or_skip(target, selected)
    elif shape == "linked-admin-directory":
        symlink_or_skip(admin, admin / "redirect", target_is_directory=True)
        (root / ".git").write_bytes(b"gitdir: admin/redirect\n")

    limit = git_path_codec.MAX_PATH_BYTES
    exact = good.ljust(limit, b"\n")
    gitfile = root / ".git"
    prefix = [gitfile.stat().st_size] if record == "commondir" else []
    requests = _record_marker_reads(monkeypatch)
    target.write_bytes(exact)
    with marker_open_guard(gitfile, selected, target, admin / "middle"):
        _observe(api, root, admin, common, expected)
    assert requests == _marker_read_requests(*prefix, limit)
    requests.clear()
    target.write_bytes(exact + b"\n")
    error = treeid.TreeError if api == "treeid" else gitsafe.GitError
    with marker_open_guard(gitfile, selected, target, admin / "middle"), pytest.raises(error) as caught:
        _observe(api, root, admin, common, expected)
    assert (caught.value.code, str(caught.value)) == (
        "git_path_limit", "Git path output exceeds its byte limit.")
    assert requests == _marker_read_requests(*prefix, limit + 1)
    requests.clear()
    target.write_bytes(good)
    with marker_open_guard(gitfile, selected, target, admin / "middle"):
        _observe(api, root, admin, common, expected)
    assert requests == _marker_read_requests(*prefix, len(good))


@pytest.mark.parametrize("api", ["treeid", "insights"])
@pytest.mark.parametrize("bad", ["hop-bound", "loop"])
def test_alias_chain_over_hop_bound_or_loop_refuses(tmp_path, monkeypatch, api, bad):
    root, admin, common, selected, good, expected = _layout(tmp_path.resolve(), "commondir")
    monkeypatch.setattr(treeid, "gitsafe", SimpleNamespace(**{**vars(gitsafe), "toplevel": lambda *_: root}))
    target = selected.with_name("record")
    selected.rename(target)
    if bad == "loop":
        middle = admin / "middle"
        symlink_or_skip(selected.name, middle)
        symlink_or_skip(middle.name, selected)
    else:
        next_name = target.name
        for number in range(1, git_path_codec.MAX_MARKER_LINK_HOPS + 1):
            link = admin / f"hop-{number}"
            symlink_or_skip(next_name, link)
            next_name = link.name
            if number == git_path_codec.MAX_MARKER_LINK_HOPS - 1:
                symlink_or_skip(next_name, selected)
                _observe(api, root, admin, common, expected)
                selected.unlink()
        symlink_or_skip(next_name, selected)
    error = treeid.TreeError if api == "treeid" else gitsafe.GitError
    with pytest.raises(error) as caught:
        _observe(api, root, admin, common, expected)
    assert (caught.value.code, str(caught.value)) == (
        "git_path_unavailable", "Git metadata path is unavailable.")
    selected.unlink()
    target.rename(selected)
    assert selected.read_bytes() == good
    _observe(api, root, admin, common, expected)


@pytest.mark.parametrize("api", ["treeid", "insights"])
@pytest.mark.parametrize("absolute", [False, True], ids=["relative", "absolute"])
def test_aliased_commondir_obeys_the_limit_and_recovers(tmp_path, monkeypatch, marker_open_guard, api, absolute):
    root, admin, common, selected, good, expected = _layout(tmp_path.resolve(), "commondir")
    monkeypatch.setattr(treeid, "gitsafe", SimpleNamespace(**{**vars(gitsafe), "toplevel": lambda *_: root}))
    target = selected.with_name("shared-marker")
    selected.rename(target)
    symlink_or_skip(target if absolute else target.name, selected)
    limit = git_path_codec.MAX_PATH_BYTES
    exact = good.ljust(limit, b"\n")
    gitfile_size = (root / ".git").stat().st_size
    requests = _record_marker_reads(monkeypatch)
    target.write_bytes(exact + b"\n")
    error = treeid.TreeError if api == "treeid" else gitsafe.GitError
    with marker_open_guard(root / ".git", selected, target), pytest.raises(error) as caught:
        _observe(api, root, admin, common, expected)
    assert (caught.value.code, str(caught.value)) == (
        "git_path_limit", "Git path output exceeds its byte limit.")
    assert requests == _marker_read_requests(gitfile_size, limit + 1)
    requests.clear()
    target.write_bytes(exact)
    with marker_open_guard(root / ".git", selected, target):
        _observe(api, root, admin, common, expected)
    assert requests == _marker_read_requests(gitfile_size, limit)
    requests.clear()
    target.write_bytes(good)
    with marker_open_guard(root / ".git", selected, target):
        _observe(api, root, admin, common, expected)
    assert requests == _marker_read_requests(gitfile_size, len(good))


def test_tree_follows_stable_commondir_redirect_and_recovers(tmp_path, monkeypatch):
    root, admin, common, selected, good, expected = _layout(tmp_path.resolve(), "commondir")
    monkeypatch.setattr(treeid, "gitsafe", SimpleNamespace(**{**vars(gitsafe), "toplevel": lambda *_: root}))
    saved = selected.with_name("saved-marker")
    selected.rename(saved)
    redirect = admin / "redirect"
    symlink_or_skip(admin, redirect, target_is_directory=True)
    symlink_or_skip(redirect / saved.name, selected)
    _observe("treeid", root, admin, common, expected)
    selected.unlink()
    saved.rename(selected)
    assert selected.read_bytes() == good
    _observe("treeid", root, admin, common, expected)


@pytest.mark.skipif(os.name != "posix" or not git_path_codec.descriptor_supported(),
                    reason="injects a link replacement during a POSIX descriptor read")
@pytest.mark.parametrize("api", ["treeid", "insights"])
def test_commondir_alias_replacement_during_read(tmp_path, monkeypatch, api):
    root, admin, common, selected, _, expected = _layout(tmp_path.resolve(), "commondir")
    monkeypatch.setattr(treeid, "gitsafe", SimpleNamespace(**{**vars(gitsafe), "toplevel": lambda *_: root}))
    target = selected.with_name("shared-marker")
    selected.rename(target)
    middle = admin / "middle"
    symlink_or_skip(target.name, middle)
    symlink_or_skip(middle.name, selected)
    alternate = selected.with_name("alternate-marker")
    alternate.write_bytes(b"alternate\0record\n")
    target_inode = target.stat().st_ino
    replacements = []

    def read(fd, amount):
        if not replacements and os.fstat(fd).st_ino == target_inode:
            middle.unlink()
            symlink_or_skip(alternate.name, middle)
            replacements.append(fd)
        return os.read(fd, amount)

    monkeypatch.setattr(git_path_codec, "os", SimpleNamespace(**{**vars(os), "read": read}))
    error = treeid.TreeError if api == "treeid" else gitsafe.GitError
    with pytest.raises(error) as caught:
        _observe(api, root, admin, common, expected)
    assert (caught.value.code, str(caught.value)) == (
        "git_path_unavailable", "Git metadata path is unavailable.")
    assert len(replacements) == 1
    with pytest.raises(OSError):
        os.fstat(replacements[0])
    middle.unlink()
    symlink_or_skip(target.name, middle)
    _observe(api, root, admin, common, expected)


def test_tree_checks_marker_ancestors_before_processing_parent_components(tmp_path, monkeypatch):
    root, admin, common, _, _, expected = _layout(tmp_path.resolve(), "commondir")
    monkeypatch.setattr(treeid, "gitsafe", SimpleNamespace(**{**vars(gitsafe), "toplevel": lambda *_: root}))
    (root / "alternate").mkdir()
    symlink_or_skip("redirect", root / "redirect", target_is_directory=True)
    marker = root / ".git"
    good = marker.read_bytes()
    marker.write_bytes(b"gitdir: redirect/../admin\n")
    with pytest.raises(treeid.TreeError) as caught:
        with treeid.bind(root):
            pytest.fail("accepted a symlink component before the parent step")
    assert (caught.value.code, str(caught.value)) == (
        "git_path_unavailable", "Git metadata path is unavailable.")
    marker.write_bytes(good)
    (root / "redirect").unlink()
    _observe("treeid", root, admin, common, expected)


@pytest.mark.parametrize("api", ["treeid", "insights"])
@pytest.mark.parametrize("size", ["exact", "over", "valid"])
def test_missing_gitdir_component_before_parent_step_refuses(tmp_path, monkeypatch, api, size):
    root, admin, common, selected, good, expected = _layout(tmp_path.resolve(), "commondir")
    monkeypatch.setattr(treeid, "gitsafe", SimpleNamespace(**{**vars(gitsafe), "toplevel": lambda *_: root}))
    gitfile = root / ".git"
    original = gitfile.read_bytes()
    invalid = b"gitdir: missing/../admin\n"
    limit = git_path_codec.MAX_PATH_BYTES
    payload = good if size == "valid" else good.ljust(limit + (size == "over"), b"\n")
    selected.write_bytes(payload)
    gitfile.write_bytes(invalid)
    requests = _record_marker_reads(monkeypatch)
    error = treeid.TreeError if api == "treeid" else gitsafe.GitError
    with pytest.raises(error) as caught:
        _observe(api, root, admin, common, expected)
    assert (caught.value.code, str(caught.value)) == (
        "git_path_unavailable", "Git metadata path is unavailable.")
    assert requests == _marker_read_requests(len(invalid))

    gitfile.write_bytes(original)
    requests.clear()
    if size == "over":
        with pytest.raises(error) as caught:
            _observe(api, root, admin, common, expected)
        assert (caught.value.code, str(caught.value)) == (
            "git_path_limit", "Git path output exceeds its byte limit.")
    else:
        _observe(api, root, admin, common, expected)
    assert requests == _marker_read_requests(len(original), len(payload))


@pytest.mark.parametrize("api", ["treeid", "insights"])
@pytest.mark.parametrize("marker", ["gitdir", "commondir", "missing-commondir"])
def test_marker_walk_and_resolved_path_agree_or_refuse(tmp_path, monkeypatch, api, marker):
    record = "commondir" if marker == "commondir" else "gitdir"
    root, admin, common, selected, good, expected = _layout(tmp_path.resolve(), record)
    monkeypatch.setattr(treeid, "gitsafe", SimpleNamespace(**{**vars(gitsafe), "toplevel": lambda *_: root}))
    decoy = tmp_path / "decoy"
    decoy.mkdir()
    parent = root if marker == "gitdir" else admin
    name = ".git" if marker == "gitdir" else "commondir"
    (decoy / name).write_bytes(good)

    def realpath(path, *args, **kwargs):
        if Path(path) == parent:
            return str(decoy)
        return os.path.realpath(path, *args, **kwargs)

    error = treeid.TreeError if api == "treeid" else gitsafe.GitError
    monkeypatch.setattr(git_path_codec, "os", SimpleNamespace(**{**vars(os), "path": SimpleNamespace(
        **{**vars(os.path), "realpath": realpath})}))
    with pytest.raises(error) as caught:
        _observe(api, root, admin, common, expected)
    assert (caught.value.code, str(caught.value)) == (
        "git_path_unavailable", "Git metadata path is unavailable.")
    monkeypatch.setattr(git_path_codec, "os", os)
    assert selected.read_bytes() == good
    _observe(api, root, admin, common, expected)


@pytest.mark.skipif(os.name != "posix" or not git_path_codec.descriptor_supported(),
                    reason="replaces a marker while its POSIX descriptor is held")
@pytest.mark.parametrize("api", ["treeid", "insights"])
def test_marker_replaced_between_measurement_and_resolution(tmp_path, monkeypatch, api):
    root, admin, common, selected, good, expected = _layout(tmp_path.resolve(), "commondir")
    monkeypatch.setattr(treeid, "gitsafe", SimpleNamespace(**{**vars(gitsafe), "toplevel": lambda *_: root}))
    saved = selected.with_name("original-marker")
    reads = []

    def read(fd, amount):
        reads.append((fd, amount))
        return os.read(fd, amount)

    def realpath(path, *args, **kwargs):
        if Path(path) == admin:
            selected.rename(saved)
            selected.write_bytes(good)
        return os.path.realpath(path, *args, **kwargs)

    error = treeid.TreeError if api == "treeid" else gitsafe.GitError
    monkeypatch.setattr(git_path_codec, "os", SimpleNamespace(**{**vars(os), "read": read, "path": SimpleNamespace(
        **{**vars(os.path), "realpath": realpath})}))
    with pytest.raises(error) as caught:
        _observe(api, root, admin, common, expected)
    assert (caught.value.code, str(caught.value)) == (
        "git_path_unavailable", "Git metadata path is unavailable.")
    monkeypatch.setattr(git_path_codec, "os", os)
    assert [amount for _, amount in reads] == _marker_read_requests((root / ".git").stat().st_size, len(good))
    with pytest.raises(OSError):
        os.fstat(reads[-1][0])
    assert selected.stat().st_ino != saved.stat().st_ino
    saved.replace(selected)
    _observe(api, root, admin, common, expected)


@pytest.mark.parametrize("target", [".", "..", "anchor"])
def test_marker_directory_alias_classifies_as_missing(tmp_path, target):
    parent = tmp_path.resolve()
    marker = parent / "commondir"
    symlink_or_skip(parent.anchor if target == "anchor" else target, marker, target_is_directory=True)
    assert git_path_codec.read_marker(marker, checkout=parent, missing_ok=True) == (None, parent)


def test_marker_directory_required_link_refuses_regular_file(tmp_path):
    parent = tmp_path.resolve()
    marker = parent / "commondir"
    target = parent / "record"
    good = b"common\n"
    target.write_bytes(good)
    spelling = target.name if os.name == "nt" else target.name + "/"
    symlink_or_skip(spelling, marker, target_is_directory=True)
    with pytest.raises(gitsafe.GitError) as caught:
        git_path_codec.read_marker(marker, checkout=parent, missing_ok=True)
    assert caught.value.git_path_source == "commondir"
    assert (caught.value.code, str(caught.value)) == (
        "git_path_unavailable", "Git metadata path is unavailable.")
    marker.unlink()
    symlink_or_skip(target.name, marker)
    assert git_path_codec.read_marker(marker, checkout=parent, missing_ok=True) == (good, parent)


@pytest.mark.skipif(os.name != "posix", reason="uses the fixture filesystem's POSIX name bound")
@pytest.mark.parametrize("api", ["treeid", "insights"])
def test_identity_refuses_an_unusable_gitdir_component(tmp_path, monkeypatch, api):
    root, admin, common, selected, good, expected = _layout(tmp_path.resolve(), "gitdir")
    monkeypatch.setattr(treeid, "gitsafe", SimpleNamespace(**{**vars(gitsafe), "toplevel": lambda *_: root}))
    component_limit = os.pathconf(root, "PC_NAME_MAX")
    assert 0 < component_limit < git_path_codec.MAX_PATH_BYTES - len(b"gitdir: \n")
    selected.write_bytes(b"gitdir: " + b"x" * (component_limit + 1) + b"\n")
    error = treeid.TreeError if api == "treeid" else gitsafe.GitError
    with pytest.raises(error) as caught:
        _observe(api, root, admin, common, expected)
    assert (caught.value.code, str(caught.value)) == (
        "git_path_unavailable", "Git metadata path is unavailable.")
    selected.write_bytes(good)
    _observe(api, root, admin, common, expected)


@pytest.mark.parametrize("api", ["treeid", "insights"])
@pytest.mark.parametrize("record", ["gitdir", "commondir"])
def test_identity_marker_read_bound_failure_and_repair(tmp_path, monkeypatch, marker_open_guard, api, record):
    root, admin, common, selected, good, expected = _layout(tmp_path.resolve(), record)
    if api == "treeid":
        monkeypatch.setattr(treeid, "gitsafe", SimpleNamespace(**{**vars(gitsafe), "toplevel": lambda *_: root}))
    else:
        monkeypatch.setattr(keys, "gitsafe", SimpleNamespace(**{**vars(gitsafe), "toplevel": lambda *_: None}))
    limit = git_path_codec.MAX_PATH_BYTES
    prefix_reads = _marker_read_requests((root / ".git").stat().st_size) if record == "commondir" else []
    reads = []
    closed = set()
    unreadable = False

    def read(fd, amount):
        reads.append((fd, amount))
        if unreadable and os.fstat(fd).st_size >= limit:
            raise OSError("private marker diagnostic")
        return os.read(fd, amount)

    def close(fd):
        os.close(fd)
        closed.add(fd)

    monkeypatch.setattr(git_path_codec, "os", SimpleNamespace(**{**vars(os), "read": read, "close": close}))
    markers = (root / ".git", selected)
    exact = good.ljust(limit, b"\n")
    selected.write_bytes(exact)
    with marker_open_guard(*markers):
        _observe(api, root, admin, common, expected)
    assert max(amount for _, amount in reads) == limit + 1
    assert [amount for _, amount in reads] == prefix_reads + _marker_read_requests(limit)
    for _ in range(2):
        reads.clear()
        selected.write_bytes(exact + b"\n")
        error = treeid.TreeError if api == "treeid" else gitsafe.GitError
        with marker_open_guard(*markers), pytest.raises(error) as caught:
            _observe(api, root, admin, common, expected)
        assert (caught.value.code, str(caught.value)) == (
            "git_path_limit", "Git path output exceeds its byte limit.")
        assert [amount for _, amount in reads] == prefix_reads + [limit + 1]

    selected.write_bytes(exact)
    unreadable = True
    for _ in range(2):
        reads.clear()
        closed.clear()
        if api == "treeid":
            with marker_open_guard(*markers), pytest.raises(treeid.TreeError) as caught:
                _observe(api, root, admin, common, expected)
            assert (caught.value.code, str(caught.value)) == (
                "git_path_unavailable", "Git metadata path is unavailable.")
        else:
            canon = root.as_posix() if record == "gitdir" else admin.as_posix() + "\x00."
            with marker_open_guard(*markers):
                assert keys.insight_workspace_id(root) == hashlib.sha256(canon.encode("utf-8")).hexdigest()[:16]
        assert [amount for _, amount in reads] == prefix_reads + [limit + 1]
        assert reads[-1][0] in closed

    unreadable = False
    for _ in range(2):
        reads.clear()
        with marker_open_guard(*markers):
            _observe(api, root, admin, common, expected)
        assert [amount for _, amount in reads] == prefix_reads + _marker_read_requests(limit)
    selected.write_bytes(good)
    for _ in range(2):
        reads.clear()
        with marker_open_guard(*markers):
            _observe(api, root, admin, common, expected)
        assert [amount for _, amount in reads] == prefix_reads + _marker_read_requests(len(good))


@pytest.mark.parametrize("failure", ["nonregular", pytest.param("open", marks=pytest.mark.skipif(
    os.name != "posix" or not git_path_codec.descriptor_supported(), reason="injects a POSIX leaf-open failure"))])
def test_insight_ordinary_commondir_failure_keeps_fallback(tmp_path, monkeypatch, failure):
    root, admin, common, selected, good, expected = _layout(tmp_path.resolve(), "commondir")
    if failure == "nonregular":
        selected.unlink()
        selected.mkdir()
    else:
        def open_leaf(parent, name):
            if name == "commondir":
                raise PermissionError("unreadable marker")
            return pathlookup_fence.open_leaf(parent, name)

        monkeypatch.setattr(git_path_codec, "pathlookup_fence", SimpleNamespace(
            open_directory=pathlookup_fence.open_directory, open_leaf=open_leaf))
    canon = admin.as_posix() + "\x00."
    assert keys.insight_workspace_id(root) == hashlib.sha256(canon.encode("utf-8")).hexdigest()[:16]
    if failure == "nonregular":
        selected.rmdir()
        selected.write_bytes(good)
    else:
        monkeypatch.setattr(git_path_codec, "pathlookup_fence", pathlookup_fence)
    _observe("insights", root, admin, common, expected)


def test_insight_commondir_failure_under_linked_admin_keeps_fallback(tmp_path, monkeypatch):
    root, admin, common, selected, _, expected = _layout(tmp_path.resolve(), "commondir")
    symlink_or_skip(admin, admin / "redirect", target_is_directory=True)
    (root / ".git").write_bytes(b"gitdir: admin/redirect\n")

    def read(fd, amount):
        if os.fstat(fd).st_size == selected.stat().st_size:
            raise PermissionError("unreadable marker")
        return os.read(fd, amount)

    monkeypatch.setattr(git_path_codec, "os", SimpleNamespace(**{**vars(os), "read": read}))
    canon = admin.as_posix() + "\x00."
    assert keys.insight_workspace_id(root) == hashlib.sha256(canon.encode("utf-8")).hexdigest()[:16]
    monkeypatch.setattr(git_path_codec, "os", os)
    _observe("insights", root, admin, common, expected)


def test_insight_linked_git_directory_keeps_discovery_fallback(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    _git(root, "init", "-q")
    (root / ".aegis").mkdir()
    expected = keys.insight_workspace_id(root)
    marker = root / ".git"
    target = tmp_path / "admin"
    marker.rename(target)
    symlink_or_skip(target, marker, target_is_directory=True)
    canon = target.resolve().as_posix() + "\x00."
    assert keys.insight_workspace_id(root) == hashlib.sha256(canon.encode("utf-8")).hexdigest()[:16]
    marker.unlink()
    target.rename(marker)
    assert keys.insight_workspace_id(root) == expected


@pytest.mark.skipif(os.name != "posix" or not git_path_codec.descriptor_supported(),
                    reason="injects a directory rename into the POSIX descriptor walk")
@pytest.mark.parametrize("api", ["treeid", "insights"])
def test_commondir_parent_replacement_during_read(tmp_path, monkeypatch, api):
    root, admin, common, selected, _, expected = _layout(tmp_path.resolve(), "commondir")
    monkeypatch.setattr(treeid, "gitsafe", SimpleNamespace(**{**vars(gitsafe), "toplevel": lambda *_: root}))
    kept = admin.with_name("saved-parent")
    alternate = tmp_path / "alternate"
    alternate.mkdir()
    (alternate / "commondir").write_bytes(b"alternate\0secret\n")
    opened = []

    def replace_before_open(parent, name):
        if name == "commondir":
            admin.rename(kept)
            symlink_or_skip(alternate, admin, target_is_directory=True)
            opened.append(os.fstat(parent).st_ino)
            assert opened[-1] == kept.stat().st_ino
        return pathlookup_fence.open_leaf(parent, name)

    monkeypatch.setattr(git_path_codec, "pathlookup_fence", SimpleNamespace(
        open_directory=pathlookup_fence.open_directory, open_leaf=replace_before_open))
    if api == "treeid":
        with pytest.raises(treeid.TreeError) as caught:
            _observe(api, root, admin, common, expected)
        assert (caught.value.code, str(caught.value)) == (
            "git_path_unavailable", "Git metadata path is unavailable.")
    else:
        canon = admin.as_posix() + "\x00."
        assert keys.insight_workspace_id(root) == hashlib.sha256(canon.encode("utf-8")).hexdigest()[:16]
    monkeypatch.setattr(git_path_codec, "pathlookup_fence", pathlookup_fence)
    assert len(opened) == 1
    admin.unlink()
    kept.rename(admin)
    assert selected.is_file()
    _observe(api, root, admin, common, expected)


def test_identity_marker_read_refuses_when_descriptor_probe_is_false(tmp_path, monkeypatch):
    root, admin, common, _, _, expected = _layout(tmp_path.resolve(), "gitdir")
    monkeypatch.setattr(treeid, "gitsafe", SimpleNamespace(**{**vars(gitsafe), "toplevel": lambda *_: root}))
    monkeypatch.setattr(keys, "gitsafe", SimpleNamespace(**{**vars(gitsafe), "toplevel": lambda *_: None}))
    probe = git_path_codec.descriptor_supported
    monkeypatch.setattr(git_path_codec, "descriptor_supported", lambda: False)
    with pytest.raises(treeid.TreeError) as caught:
        _observe("treeid", root, admin, common, expected)
    assert (caught.value.code, str(caught.value)) == (
        "git_path_unavailable", "Git metadata path is unavailable.")
    fallback = hashlib.sha256(root.as_posix().encode("utf-8")).hexdigest()[:16]
    assert keys.insight_workspace_id(root) == fallback
    monkeypatch.setattr(git_path_codec, "descriptor_supported", probe)
    _observe("treeid", root, admin, common, expected)
    _observe("insights", root, admin, common, expected)


@pytest.mark.parametrize(("api", "record"), [
    ("treeid", "gitdir"),
    ("treeid", "commondir"),
    ("insights", "gitdir"),
    ("insights", "commondir"),
    ("hooks", "gitdir"),
    ("effect", "gitdir"),
    ("effect", "commondir"),
])
@pytest.mark.parametrize("bad", ["multiline", "cr", "nul", "empty"])
def test_record_value_refuses_before_path_selection(tmp_path, monkeypatch, api, record, bad):
    if api == "effect" and not (gitops_fds.descriptor_supported() and storage_confined.descriptor_supported()):
        pytest.skip("effect discovery requires descriptor custody")
    root, admin, common, selected, good, expected = _layout(tmp_path, record)
    if api == "treeid":
        monkeypatch.setattr(treeid, "gitsafe", SimpleNamespace(**{**vars(gitsafe), "toplevel": lambda *_: root}))
    base = root if record == "gitdir" else admin
    _git(base, "init", "-q", "--bare", str(base / "alternate"))
    value = {"multiline": b"fixture\n/../alternate", "cr": b"fixture\r/../alternate",
             "nul": b"alternate\0", "empty": b""}[bad]
    prefix = b"gitdir: " if record == "gitdir" else b""
    selected.write_bytes(prefix + value + b"\n")
    error = treeid.TreeError if api == "treeid" else gitsafe.GitError
    refusal = ("git_path_record_invalid", "Git path record must contain one nonempty line.")
    if api == "effect":
        refusal = ("effect_environment_unavailable", "Git operation effect roots unavailable.")
    def reject(_):
        with pytest.raises(error) as caught:
            _observe(api, root, admin, common, expected)
        assert (caught.value.code, str(caught.value)) == refusal
        if api in ("hooks", "insights"):
            assert caught.value.git_path_source == ("gitfile" if record == "gitdir" else "commondir")
        if api == "effect":
            assert caught.value.process_started is False
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(reject, range(2), timeout=30))
    selected.write_bytes(good)
    for _ in range(2):
        _observe(api, root, admin, common, expected)


@pytest.mark.parametrize("api", ["treeid", "insights", "hooks", "effect", "review", "census"])
@pytest.mark.parametrize("record", ["gitdir", "commondir"])
@pytest.mark.parametrize("ending", [b"\r\n", b"\n\r\r\n"], ids=["crlf", "trailing-run"])
@pytest.mark.parametrize("sibling", [
    False, pytest.param(True, marks=pytest.mark.skipif(os.name == "nt",
        reason="Windows does not support CR in directory names")),
], ids=["plain", "with-cr-sibling"])
def test_record_framing_selects_the_same_directory_as_git(tmp_path, api, record, ending, sibling):
    _require_descriptor_api(api)
    root, admin, common, selected, good, expected_tree = _layout(tmp_path.resolve(), record, external=True)
    target = admin if record == "gitdir" else common
    decoy = target.with_name(target.name + "\r") if sibling else tmp_path / "other"
    _git(root, "init", "-q", "--bare", str(decoy))
    selected.write_bytes(good[:-1] + ending)
    git_admin = _output_directory(root, _git(root, "rev-parse", "--git-dir"))
    git_common = _output_directory(root, _git(root, "rev-parse", "--git-common-dir"))
    assert (git_admin, git_common) == (admin, common)

    if api == "review":
        expected_target = git_admin if record == "gitdir" else git_common
        inside, outside = expected_target / "private", decoy / "private"
        inside.mkdir(mode=0o700)
        outside.mkdir(mode=0o700)
        _reject_review_preflight(root, inside)
        _review_preflight(root, outside)
    elif api == "census":
        for flag, expected in (("--git-dir", git_admin), ("--git-common-dir", git_common)):
            actual = census_git(root, "rev-parse", flag).stdout
            assert _output_directory(root, actual) == expected
    else:
        _observe(api, root, git_admin, git_common, expected_tree)


@pytest.mark.parametrize(("api", "record"), [
    ("review", "gitdir"), ("review", "commondir"), ("census", "gitdir"),
])
@pytest.mark.parametrize("embedded", [b"\r", b"\n"], ids=["cr", "lf"])
def test_review_and_census_refuse_embedded_record_breaks(tmp_path, api, record, embedded):
    _require_descriptor_api(api)
    root, admin, _, selected, good, _ = _layout(tmp_path.resolve(), record)
    preparation = tmp_path.resolve() / "private"
    if api == "review":
        preparation.mkdir(mode=0o700)
    prefix = b"gitdir: " if record == "gitdir" else b""
    value = b"private" + embedded + b"-git"
    if os.name != "nt":
        parent = root if record == "gitdir" else admin
        _git(root, "init", "-q", "--bare", str(parent / os.fsdecode(value)))
    selected.write_bytes(prefix + value + b"\r\n")
    if api == "review":
        _reject_review_preflight(root, preparation)
    else:
        with pytest.raises(subprocess.CalledProcessError) as caught:
            census_git(root, "rev-parse", "--git-dir")
        assert (caught.value.returncode, caught.value.stdout, caught.value.stderr) == (128, b"", b"invalid Git marker\n")
    selected.write_bytes(good)
    if api == "review":
        _review_preflight(root, preparation)
    else:
        assert _output_directory(root, census_git(root, "rev-parse", "--git-dir").stdout) == admin


def test_review_preflight_refuses_when_descriptor_probe_is_false(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    root.mkdir()
    preparation = tmp_path / "private"
    preparation.mkdir()
    monkeypatch.setattr(storage_confined, "descriptor_supported", lambda: False)
    _reject_review_preflight(root, preparation)


@pytest.mark.skipif(os.name == "nt", reason="Windows does not support CR in directory names")
def test_git_command_output_keeps_a_trailing_cr_in_the_name(tmp_path):
    admin = tmp_path / "admin\r"
    _git(tmp_path, "init", "-q", "--bare", str(admin))
    stdout = _git(tmp_path, "--git-dir=" + str(admin), "rev-parse", "--git-dir")
    assert stdout.endswith(b"\r\n")
    assert gitsafe_run.path_text(stdout) == str(admin)


@pytest.mark.parametrize("api", ["treeid", "insights", "hooks", "effect"])
def test_linked_worktree_accepts_one_line_parent_commondir(tmp_path, api):
    if api == "effect" and not (gitops_fds.descriptor_supported() and storage_confined.descriptor_supported()):
        pytest.skip("effect discovery requires descriptor custody")
    _observe(api, *_linked_worktree(tmp_path))


def _linked_worktree(tmp_path):
    repo = tmp_path / "shared repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "commit", "--allow-empty", "-qm", "owner")
    expected_tree = _git(repo, "rev-parse", "HEAD^{tree}").decode("ascii").removesuffix("\n")
    root = tmp_path / "linked"
    _git(repo, "worktree", "add", "--detach", str(root))
    (root / ".aegis").mkdir()
    common = repo / ".git"
    admin = common / "worktrees" / "linked"
    assert (admin / "commondir").read_bytes() == b"../..\n"
    return root, admin, common, expected_tree


@pytest.mark.skipif(os.name == "nt" or not storage_confined.descriptor_supported(),
                    reason="requires CR/LF directory names and descriptor-confined target reads")
@pytest.mark.parametrize("record", ["gitfile", "commondir", "gitdir"])
@pytest.mark.parametrize("embedded", [b"\r", b"\n"], ids=["cr", "lf"])
def test_target_refuses_each_embedded_record_break_and_recovers(tmp_path, record, embedded):
    root, admin, common, _ = _linked_worktree(tmp_path.resolve())
    expected_head = _git(root, "rev-parse", "HEAD").decode("ascii").removesuffix("\n")
    marker, prefix, directory, suffix = {
        "gitfile": (root / ".git", b"gitdir: ", admin, b""),
        "commondir": (admin / "commondir", b"", common, b""),
        "gitdir": (admin / "gitdir", b"", root, b"/.git"),
    }[record]
    original = marker.read_bytes()
    sibling = os.fsencode(directory) + embedded
    Path(os.fsdecode(sibling)).mkdir()
    spelling = sibling + b"/../" + os.fsencode(directory.name)
    marker.write_bytes(prefix + spelling + suffix + b"\r\n")
    if record == "gitdir":
        help_text = _git(common.parent, "worktree", "list", "-h", help_output=True)
        options = {line.split()[0] for line in help_text.splitlines() if line.strip()}
        assert options & {b"--porcelain", b"--[no-]porcelain"}
        if b"-z" in options:
            listed = _git(common.parent, "worktree", "list", "--porcelain", "-z").split(b"\0")
            assert any(line.startswith(b"worktree ") and
                       Path(os.fsdecode(line.removeprefix(b"worktree "))).resolve() == root for line in listed)
    else:
        flag = "--git-common-dir" if record == "commondir" else "--absolute-git-dir"
        assert _git(root, "rev-parse", flag) == os.fsencode(directory) + b"\n"

    binding = WorkspaceBinding("bound", root, "cli_workspace", "operator")
    with ThreadPoolExecutor(max_workers=2) as pool:
        observations = [pool.submit(target.observe_target, binding) for _ in range(2)]
        for observation in observations:
            doc = observation.result(timeout=15)
            assert (doc["status"], doc["reason"]) == ("unknown", "unverified_git_link")
            assert doc["repository"] == {"status": "unknown", "reason": "unverified_git_link",
                                         "common_dir": None, "worktree_root": None}
            assert doc["head"] == {"status": "unknown", "reason": "unverified_git_link", "oid": None}

    marker.write_bytes(original)
    doc = target.observe_target(binding)
    assert doc["status"] == "observed"
    assert doc["repository"]["common_dir"] == str(common)
    assert doc["repository"]["worktree_root"] == str(root)
    assert doc["head"]["oid"] == expected_head


@pytest.mark.parametrize("api", ["treeid", "insights"])
def test_linked_admin_directory_anchors_parent_commondir(tmp_path, monkeypatch, api):
    root, admin, common, expected = _linked_worktree(tmp_path.resolve())
    alias = tmp_path / "admin-link"
    symlink_or_skip(admin, alias, target_is_directory=True)
    (root / ".git").write_bytes(b"gitdir: " + os.fsencode(alias) + b"\n")
    monkeypatch.setattr(treeid, "gitsafe", SimpleNamespace(**{**vars(gitsafe), "toplevel": lambda *_: root}))

    # Emulate the platform that lexically removes parent steps before following a link.
    def realpath(path):
        return os.path.realpath(os.path.normpath(path))

    monkeypatch.setattr(treeid, "os", SimpleNamespace(**{**vars(os), "path": SimpleNamespace(
        **{**vars(os.path), "realpath": realpath})}))
    _observe(api, root, admin, common, expected)


@pytest.mark.parametrize("content", [b"not a gitfile\n", b"", b"\xff", b"bad\0marker",
    b"x" * git_path_codec.MAX_PATH_BYTES, b"x" * (git_path_codec.MAX_PATH_BYTES + 1),
    b"gitdir:missing-space\n"], ids=["text", "empty", "encoding", "nul", "limit", "over-limit", "missing-space"])
def test_insight_non_gitfile_keeps_the_standalone_fallthrough(tmp_path, monkeypatch, marker_open_guard, content):
    requests = _record_marker_reads(monkeypatch)
    (tmp_path / ".aegis").mkdir()
    (tmp_path / ".git").write_bytes(content)
    expected = hashlib.sha256(tmp_path.resolve().as_posix().encode("utf-8")).hexdigest()[:16]
    with marker_open_guard(tmp_path / ".git"):
        assert keys.insight_workspace_id(tmp_path) == expected
    assert requests == _marker_read_requests(len(content))

    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    odd = repo / "odd"
    nested = odd / "nested"
    nested.mkdir(parents=True)
    (odd / ".git").write_bytes(content)
    assert hooks._find_git_dirs(nested) == (repo.resolve() / ".git",) * 2
    requests.clear()
    expected = hashlib.sha256(nested.resolve().as_posix().encode("utf-8")).hexdigest()[:16]
    with marker_open_guard(odd / ".git"):
        assert keys.insight_workspace_id(nested) == expected
    assert requests == _marker_read_requests(len(content))


@pytest.mark.parametrize("record", [
    "directory",
    pytest.param("gitdir", marks=pytest.mark.skipif(os.name == "nt",
        reason="Windows normalizes trailing whitespace in directory names")),
    pytest.param("commondir", marks=pytest.mark.skipif(os.name == "nt",
        reason="Windows normalizes trailing whitespace in directory names")),
])
def test_hooks_load_codec_only_when_decoding_records(tmp_path, record):
    base = tmp_path.resolve()
    ordinary = base / "ordinary"
    (ordinary / ".git").mkdir(parents=True)
    (ordinary / ".aegis").mkdir()
    home = base / "home"
    home.mkdir()
    linked = base / "linked"
    linked.mkdir()
    admin = linked / " admin "
    common = admin / " common "
    if record != "directory":
        _git(linked, "init", "-q", "-b", "main", "--separate-git-dir", str(admin))
        (linked / ".git").write_bytes(b"gitdir:  admin \n")
        if record == "commondir":
            common.mkdir()
            for name in ("objects", "refs", "config"):
                (admin / name).rename(common / name)
            (admin / "commondir").write_bytes(b" common \n")
    script = """
import sys
from pathlib import Path
from aegis_core.workspace.hooks import _git_dirs_at
from aegis_core import treeid

root = Path(sys.argv[1])
assert "aegis_core.git_path_codec" not in sys.modules
import aegis_core.insights as insights
assert "aegis_core.git_path_codec" not in sys.modules
for prompt, excerpts in (("Please run the tests.", False),
                         ("No, stop breaking the build again.", True)):
    row = insights.record_hook_prompt("claude-code", {
        "prompt": prompt, "session_id": "s1", "cwd": str(root / "ordinary")},
        workspace=root / "ordinary", home=root / "home", excerpts=excerpts)
    if excerpts:
        assert row.get("event") == "insight", row
    assert "aegis_core.git_path_codec" not in sys.modules
for _ in range(2):
    dotgit = root / "ordinary" / ".git"
    assert _git_dirs_at(dotgit.parent) == (dotgit, dotgit)
    assert "aegis_core.git_path_codec" not in sys.modules
if sys.argv[2] != "directory":
    admin = root / "linked" / " admin "
    common = admin / " common " if sys.argv[2] == "commondir" else admin
    for _ in range(2):
        assert _git_dirs_at(root / "linked") == (admin, common)
        assert "aegis_core.git_path_codec" in sys.modules
"""
    child_env = {"HOME": str(home), "USERPROFILE": str(home),
        "PATH": os.environ.get("PATH", ""), "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
        "GIT_CEILING_DIRECTORIES": str(base),
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": str(home / ".gitconfig")}
    proc = subprocess.run([sys.executable, "-c", script, str(base), record],
        capture_output=True, env=child_env, timeout=30, check=False)
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
