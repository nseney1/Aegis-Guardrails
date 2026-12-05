"""Public refusals for the protected replay host, scratch and corpus boundaries."""
import errno
import hashlib
import json
import os
from types import SimpleNamespace

import pytest

from tests.conftest import symlink_or_skip
from tests.integration.test_hierarchy_native_foundation_cycle import (
    CORPUS,
    REPLAY_STDOUT_SHA256,
    TOOL_RELATIVE,
    assert_error,
    copied_corpus,
    copied_source,
    invoke,
    requires_replay,
    snapshot,
)
from tests.support import hierarchy_foundation_acceptance as replay


@requires_replay
@pytest.mark.parametrize("aliased_corpus", [False, True])
def test_cli_replay_owns_canonical_scratch_under_aliased_temp_directory(
        tmp_path, monkeypatch, aliased_corpus):
    root = tmp_path.resolve()
    scratch = root / "scratch"
    scratch.mkdir(mode=0o700)
    alias = root / "temp-alias"
    symlink_or_skip(scratch, alias, target_is_directory=True)
    corpus = copied_corpus(root)
    before = snapshot(corpus)
    supplied = corpus
    if aliased_corpus:
        supplied = root / "corpus-alias"
        symlink_or_skip(corpus, supplied, target_is_directory=True)
    for name in ("TMPDIR", "TEMP", "TMP"):
        monkeypatch.setenv(name, str(alias))
    if not aliased_corpus:
        assert_error(invoke(root, corpus, temp_env={"TMPDIR": os.environ["TMPDIR"]}),
                     "FOUNDATION_LEGACY_MISMATCH")
    result = invoke(root, supplied, temp_parent=scratch)
    if aliased_corpus:
        assert_error(result, "FOUNDATION_CORPUS_PATH_INVALID")
    else:
        assert result.returncode == 0, result.stdout + result.stderr
        assert result.stderr == ""
        value = json.loads(result.stdout)
        assert value["qualification"] == "reconstructed_fixture_only"
        assert value["workflow_restart"] == "held"
        assert all(case["bytes_unchanged"] for case in value["legacy_cases"])
    assert snapshot(corpus) == before
    assert list(scratch.iterdir()) == []


@requires_replay
@pytest.mark.parametrize("spelling", ["unset", "empty", "relative", "dot", "parent", "separator",
                                       "trailing", "too-long", "missing", "file", "fifo", "shared",
                                       "search"])
def test_job_tmpdir(tmp_path, spelling):
    scratch = tmp_path / "scratch"
    scratch.mkdir(mode=0o700)
    available = tmp_path / "available"
    available.mkdir(mode=0o700)
    leaf = tmp_path / "invalid"
    options = {"unset": None, "empty": "", "relative": "scratch",
               "dot": str(tmp_path) + "/./scratch", "parent": str(scratch) + "/../scratch",
               "separator": str(tmp_path) + "//scratch", "trailing": str(scratch) + "/",
               "too-long": "/" + "a" * 4096,
               "shared": str(scratch), "search": str(scratch)}
    if spelling == "file":
        leaf.write_bytes(b"existing file")
    elif spelling == "fifo":
        os.mkfifo(leaf)
    elif spelling == "shared":
        scratch.chmod(0o750)
    elif spelling == "search":
        scratch.chmod(0o600)
    env = {"TMPDIR": options.get(spelling, str(leaf)), "TEMP": str(available), "TMP": str(available)}
    try:
        assert_error(invoke(tmp_path, temp_env=env), "FOUNDATION_LEGACY_MISMATCH")
    finally:
        scratch.chmod(0o700)
    assert not list(available.iterdir())
    if spelling == "file":
        assert leaf.read_bytes() == b"existing file"
    elif spelling == "missing":
        assert not leaf.exists()
    result = invoke(tmp_path, temp_parent=scratch)
    assert result.returncode == 0 and result.stderr == "", result.stdout + result.stderr
    assert hashlib.sha256(result.stdout.encode()).hexdigest() == REPLAY_STDOUT_SHA256
    assert not list(scratch.iterdir())


@requires_replay
def test_job_tmpdir_allocation_failure(tmp_path):
    scratch = tmp_path / "scratch"
    scratch.mkdir(mode=0o700)
    available = tmp_path / "available"
    available.mkdir(mode=0o700)
    script = r'''
import errno, os, runpy, sys
from pathlib import Path
from types import SimpleNamespace

tool, corpus = sys.argv[1:]
replay = runpy.run_path(tool)["inspect_legacy"].__globals__
attempts = []

def mkdir(path, mode=0o777, *, dir_fd=None):
    info = os.fstat(dir_fd)
    assert os.path.samestat(info, Path(os.environ["TMPDIR"]).stat())
    attempts.append(dir_fd)
    raise OSError(errno.ENOSPC, "scratch allocation refused")

replay["os"] = SimpleNamespace(**{**vars(os), "mkdir": mkdir,
                                  "supports_dir_fd": os.supports_dir_fd | {mkdir}})
assert replay["main"](["--fixtures", corpus, "legacy"]) == 2
assert len(attempts) == 1
try:
    os.fstat(attempts[0])
except OSError as error:
    assert error.errno == errno.EBADF
else:
    raise AssertionError("scratch parent descriptor remained open")
sys.exit(2)
'''
    result = invoke(tmp_path, surface="api", temp_parent=scratch, temp_env={"TEMP": str(available)},
                    api_driver=script)
    assert_error(result, "FOUNDATION_LEGACY_MISMATCH")
    assert not list(available.iterdir()) and not list(scratch.iterdir())
    retry = invoke(tmp_path, temp_parent=scratch)
    assert retry.returncode == 0 and retry.stderr == "", retry.stdout + retry.stderr
    assert not list(scratch.iterdir())


@requires_replay
@pytest.mark.parametrize("target_kind", ["absolute", "relative", "parent", "loop"])
@pytest.mark.parametrize("intermediate", [False, True])
def test_scratch_alias(tmp_path, target_kind, intermediate):
    target = tmp_path / "target"
    target.mkdir(mode=0o700)
    scratch = target
    if intermediate:
        scratch = target / "scratch"
        scratch.mkdir(mode=0o700)
    links = tmp_path / "links"
    links.mkdir(mode=0o700)
    alias = links / "alias"
    if target_kind == "relative":
        alias = tmp_path / "alias"
    link_target = {"absolute": target, "relative": "target", "parent": "../target", "loop": "alias"}
    symlink_or_skip(link_target[target_kind], alias, target_is_directory=True)
    supplied = alias / "scratch" if intermediate else alias
    assert_error(invoke(tmp_path, temp_parent=supplied, temp_env={"TEMP": str(scratch)}),
                 "FOUNDATION_LEGACY_MISMATCH")
    result = invoke(tmp_path, temp_parent=scratch)
    assert result.returncode == 0 and result.stderr == "", result.stdout + result.stderr
    assert not list(scratch.iterdir())


@requires_replay
@pytest.mark.parametrize("component", ["parent", "scratch"])
def test_scratch_alias_refuses_component_swap_then_retries(tmp_path, component):
    scratch = tmp_path / "parent" / "scratch"
    scratch.mkdir(mode=0o700, parents=True)
    substitute = tmp_path / "substitute"
    substitute.mkdir(mode=0o700)
    symlink_or_skip(substitute, tmp_path / "replacement", target_is_directory=True)
    script = r'''
import os, runpy, sys
from pathlib import Path
from types import SimpleNamespace

tool, corpus = sys.argv[1:]
scratch = Path(os.environ["TMPDIR"])
root = scratch.parent.parent
victim = scratch.parent if os.environ["FOUNDATION_TEST_COMPONENT"] == "parent" else scratch
moved, replacement = root / "moved", root / "replacement"
state = runpy.run_path(tool)["inspect_legacy"].__globals__
swapped = False

def opens(path, flags, mode=0o777, *, dir_fd=None):
    global swapped
    if not swapped and path == victim.name and os.path.samestat(os.fstat(dir_fd), victim.parent.stat()):
        victim.rename(moved)
        replacement.rename(victim)
        swapped = True
    return os.open(path, flags, mode, dir_fd=dir_fd)

state["os"] = SimpleNamespace(**{**vars(os), "open": opens, "supports_dir_fd": os.supports_dir_fd | {opens}})
try:
    status = state["main"](["--fixtures", corpus, "legacy"])
    assert swapped and victim.is_symlink() and status == 2
finally:
    if swapped:
        victim.rename(replacement)
        moved.rename(victim)
sys.exit(status)
'''
    result = invoke(tmp_path, surface="api", temp_parent=scratch,
                    temp_env={"FOUNDATION_TEST_COMPONENT": component}, api_driver=script)
    assert_error(result, "FOUNDATION_LEGACY_MISMATCH")
    assert not list(substitute.iterdir()) and not list(scratch.iterdir())
    retry = invoke(tmp_path, temp_parent=scratch)
    assert retry.returncode == 0 and retry.stderr == "", retry.stdout + retry.stderr
    assert not list(scratch.iterdir())


@requires_replay
@pytest.mark.parametrize("tampered", [False, True])
def test_cli_pins_reviewed_watch_fixture_successor_without_changing_corpus(tmp_path, tampered):
    corpus = copied_corpus(tmp_path)
    before = snapshot(corpus)
    source = copied_source(tmp_path)
    watch = source / "tests/integration/test_hierarchy_watch_bridge.py"
    if tampered:
        watch.write_bytes(watch.read_bytes() + b"\n")
    before_source = snapshot(source)
    result = invoke(tmp_path, corpus, source / TOOL_RELATIVE)
    if tampered:
        assert_error(result, "FOUNDATION_SOURCE_MISMATCH")
    else:
        assert result.returncode == 0, result.stdout + result.stderr
        assert result.stderr == ""
        assert json.loads(result.stdout)["workflow_restart"] == "held"
    assert snapshot(source) == before_source
    assert snapshot(corpus) == before


def test_unsupported_host_refuses_before_inspecting_path(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(replay, "descriptor_supported", lambda: False)
    missing = tmp_path / "untrusted-path"
    with pytest.raises(replay.AcceptanceError, match="^FOUNDATION_UNSUPPORTED_HOST$") as error:
        replay.inspect_legacy(missing)
    assert error.value.code == "FOUNDATION_UNSUPPORTED_HOST"
    assert replay.main(["--fixtures", str(missing), "legacy"]) == 2
    output = capsys.readouterr()
    assert output.err == ""
    assert json.loads(output.out) == {
        "schema": "aegis.foundation-acceptance-error/v1", "code": "FOUNDATION_UNSUPPORTED_HOST",
    }
    assert list(tmp_path.iterdir()) == []


def test_missing_search_descriptor_refuses_before_path_conversion(monkeypatch):
    class UnreadPath:
        def __fspath__(self):
            pytest.fail("host qualification must precede path conversion")

    monkeypatch.setattr(replay, "search_descriptor_flag", lambda: 0)
    assert not replay.descriptor_supported()
    with pytest.raises(replay.AcceptanceError, match="^FOUNDATION_UNSUPPORTED_HOST$"):
        replay.inspect_legacy(UnreadPath())


def test_invalid_cli_does_not_echo_input(capsys):
    assert replay.main(["--fixtures", "untrusted-path", "untrusted\ncommand"]) == 2
    output = capsys.readouterr()
    assert output.err == ""
    assert json.loads(output.out) == {
        "schema": "aegis.foundation-acceptance-error/v1", "code": "FOUNDATION_CORPUS_INVALID",
    }


class ReplayOS:
    """Use an owned OS namespace with explicit descriptor fault hooks."""

    def __init__(self, before_open=None, fail_fdopen=False):
        self.before_open = before_open
        self.fail_fdopen = fail_fdopen
        self.descriptors = set()
        self.rejected_fd = None
        self.namespace = SimpleNamespace(**{
            **vars(os),
            "open": self.open,
            "close": self.close,
            "fdopen": self.fdopen,
            "supports_dir_fd": os.supports_dir_fd | {self.open},
        })

    def open(self, path, flags, *, dir_fd=None):
        if self.before_open is not None:
            self.before_open(path)
        fd = os.open(path, flags, dir_fd=dir_fd)
        self.descriptors.add(fd)
        return fd

    def close(self, fd):
        os.close(fd)
        self.descriptors.remove(fd)

    def fdopen(self, fd, *args, **kwargs):
        if self.fail_fdopen:
            self.rejected_fd = fd
            raise OSError(errno.EIO, "untrusted I/O diagnostic")
        return os.fdopen(fd, *args, **kwargs)


@requires_replay
@pytest.mark.parametrize("fault", ["missing", "unusable", "wrong-inode", "xattrs"])
def test_proc_fd_qualification(tmp_path, monkeypatch, capsys, fault):
    class UnreadPath:
        def __fspath__(self):
            pytest.fail("host qualification must precede path conversion")

    opened = []
    system = ReplayOS(before_open=opened.append)

    def proc_stat(path, *args, **kwargs):
        if isinstance(path, str) and path.startswith("/proc/self/fd/"):
            if fault == "missing":
                raise FileNotFoundError(errno.ENOENT, "missing procfs")
            if fault == "unusable":
                raise PermissionError(errno.EACCES, "unavailable procfs")
            if fault == "wrong-inode":
                return os.stat(tmp_path)
        return os.stat(path, *args, **kwargs)

    def proc_xattrs(path):
        if fault == "xattrs":
            raise OSError(errno.EOPNOTSUPP, "unavailable xattrs")
        return os.listxattr(path)

    system.namespace.stat = proc_stat
    system.namespace.listxattr = proc_xattrs
    system.namespace.supports_dir_fd = system.namespace.supports_dir_fd | {proc_stat}
    system.namespace.supports_follow_symlinks = os.supports_follow_symlinks | {proc_stat}
    monkeypatch.setattr(replay, "os", system.namespace)
    with pytest.raises(replay.AcceptanceError, match="^FOUNDATION_UNSUPPORTED_HOST$"):
        replay.inspect_legacy(UnreadPath())
    assert replay.main(["--fixtures", str(tmp_path / "unused"), "legacy"]) == 2
    output = capsys.readouterr()
    assert json.loads(output.out) == {
        "schema": "aegis.foundation-acceptance-error/v1", "code": "FOUNDATION_UNSUPPORTED_HOST",
    }
    assert output.err == ""
    assert opened == ["/", "/"] and not system.descriptors
    result = invoke(tmp_path, CORPUS)
    assert result.returncode == 0 and result.stderr == "", result.stdout + result.stderr


@requires_replay
@pytest.mark.parametrize("fault", ["missing", "wrong-inode"])
@pytest.mark.parametrize("surface", ["api", "cli"])
def test_proc_fd_qualification_two_inodes(tmp_path, monkeypatch, capsys, fault, surface):
    class UnreadPath:
        def __fspath__(self):
            pytest.fail("both proc aliases must qualify before path conversion")

    root = os.stat("/")
    opened, aliases = [], []
    system = ReplayOS(before_open=opened.append)

    def proc_stat(path, *args, **kwargs):
        if not isinstance(path, str) or not path.startswith("/proc/self/fd/"):
            return os.stat(path, *args, **kwargs)
        fd = int(path.rsplit("/", 1)[1])
        assert fd in system.descriptors
        is_root = os.path.samestat(root, os.fstat(fd))
        aliases.append(is_root)
        if not is_root:
            assert len(system.descriptors) == 2
            if fault == "missing":
                raise FileNotFoundError(errno.ENOENT, "second proc alias is missing")
        return root

    system.namespace.stat = proc_stat
    system.namespace.supports_dir_fd = os.supports_dir_fd | {system.open, proc_stat}
    system.namespace.supports_follow_symlinks = os.supports_follow_symlinks | {proc_stat}
    monkeypatch.setattr(replay, "os", system.namespace)
    if surface == "api":
        with pytest.raises(replay.AcceptanceError, match="^FOUNDATION_UNSUPPORTED_HOST$"):
            replay.inspect_legacy(UnreadPath())
    else:
        assert replay.main(["--fixtures", str(tmp_path / "unused"), "legacy"]) == 2
        output = capsys.readouterr()
        assert output.err == ""
        assert json.loads(output.out) == {
            "schema": "aegis.foundation-acceptance-error/v1", "code": "FOUNDATION_UNSUPPORTED_HOST",
        }
    assert aliases == [True, False]
    assert opened == ["/", "proc"] and not system.descriptors
    retry = invoke(tmp_path)
    assert retry.returncode == 0 and retry.stderr == "", retry.stdout + retry.stderr
    assert hashlib.sha256(retry.stdout.encode()).hexdigest() == REPLAY_STDOUT_SHA256


@requires_replay
@pytest.mark.parametrize("component", ["ancestor", "root", "directory", "file"])
def test_concurrent_component_swap_is_refused_and_can_be_retried(tmp_path, monkeypatch, component):
    parent = tmp_path / "parent"
    parent.mkdir()
    corpus = copied_corpus(parent)
    paths = {"ancestor": parent, "root": corpus, "directory": corpus / "legacy-expired",
             "file": corpus / "manifest.json"}
    original = paths[component]
    moved = tmp_path / "moved"
    before = snapshot(corpus)

    def substitute(path):
        if path == original.name and not moved.exists():
            original.rename(moved)
            symlink_or_skip(moved, original, target_is_directory=component != "file")

    system = ReplayOS(before_open=substitute)
    monkeypatch.setattr(replay, "os", system.namespace)
    with pytest.raises(replay.AcceptanceError, match="^FOUNDATION_CORPUS_PATH_INVALID$"):
        replay.inspect_legacy(corpus)
    assert original.is_symlink()
    assert not system.descriptors
    original.unlink()
    moved.rename(original)
    result = invoke(tmp_path, corpus)
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stderr == ""
    assert snapshot(corpus) == before


@requires_replay
def test_fdopen_failure_closes_all_descriptors(tmp_path, monkeypatch, capsys):
    corpus = copied_corpus(tmp_path)
    before = snapshot(corpus)
    system = ReplayOS(fail_fdopen=True)
    monkeypatch.setattr(replay, "os", system.namespace)
    assert replay.main(["--fixtures", str(corpus), "legacy"]) == 2
    output = capsys.readouterr()
    assert output.err == ""
    assert json.loads(output.out) == {
        "schema": "aegis.foundation-acceptance-error/v1", "code": "FOUNDATION_CORPUS_INVALID",
    }
    assert system.rejected_fd is not None
    assert not system.descriptors
    assert snapshot(corpus) == before
