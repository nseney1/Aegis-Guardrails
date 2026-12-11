"""Reviewed mailbox host-observation port.

Every observation the mailbox acts on comes from this module, with one bounded
wait. A timeout, non-zero exit, missing worktree, unreadable result, or a
directory that changes between the observation and its use is a typed refusal.
Nothing is fabricated. This module does not import tools or subprocess; git
runs only through gitsafe custody.
"""
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import stat
import tempfile

from aegis_core import gitsafe, gitsafe_policy, pathlookup, pathlookup_fence, team_git
from aegis_core.team_mailbox_primitives import (
    GIT_ID, MAX_BYTES, MAX_STATUS_EVIDENCE_BYTES, MailboxRefusal, require, safe_path, status_entries,
)

__all__ = ["HostPorts", "descriptor_supported", "OBSERVATION_TIMEOUT_SECONDS", "run_observation"]

OBSERVATION_TIMEOUT_SECONDS = 60
# gitsafe custody rejects a capture cap above this maximum. Stderr uses it so a
# diagnostic cannot be reported as an oversized observation. Stdout uses it too,
# and the observation limit is applied to the returned bytes before they are parsed.
_CUSTODY_CAPTURE_MAX = 128 * 1024 * 1024
_ENV_NAMES = ("HOME", "USER", "LOGNAME", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM")
_WINDOWS_ENV_NAMES = ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "PATHEXT")
_HEAD = ("rev-parse", "HEAD")
_TOPLEVEL = ("rev-parse", "--show-toplevel")
_BRANCH = ("branch", "--show-current")
_FD_CWD = "/proc/self/fd/"


def descriptor_supported():
    """POSIX directory descriptors, no-follow opens, and a procfs cwd bind."""
    names = {function.__name__ for function in os.supports_dir_fd}
    return (os.name == "posix" and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY")
            and {"open", "stat"} <= names and os.path.isdir("/proc/self/fd"))


def _close(fd):
    try:
        os.close(fd)
    except OSError:
        pass


def _open_directory(path):
    """Bind path from its filesystem anchor. Return (fd, dev, ino) or None.

    Every descriptor is closed on failure, including a child opened before the
    parent can be released. A symlink component fails the no-follow open.
    The opens are the reviewed pathlookup fence, so this module does not call os.open.
    """
    fd = None
    try:
        fd = pathlookup_fence.open_directory(None, path.anchor)
        for component in path.parts[1:]:
            child = pathlookup_fence.open_directory(fd, component)
            parent = fd
            fd = child
            _close(parent)
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode):
            _close(fd)
            fd = None
            return None
        return fd, info.st_dev, info.st_ino
    except OSError:
        if fd is not None:
            _close(fd)
        return None


def _same(path, dev, ino):
    opened = _open_directory(path)
    if opened is None:
        return False
    fd, found_dev, found_ino = opened
    try:
        return (found_dev, found_ino) == (dev, ino)
    finally:
        _close(fd)


@contextmanager
def _held(path):
    if not descriptor_supported():
        raise MailboxRefusal("unsupported_platform")
    opened = _open_directory(path)
    if opened is None:
        raise MailboxRefusal("host_unavailable")
    fd, dev, ino = opened
    try:
        yield fd, dev, ino
    finally:
        _close(fd)


def _checked_worktree(value):
    if not descriptor_supported():
        raise MailboxRefusal("unsupported_platform")
    return safe_path(value)


def _revision(value):
    return value == "HEAD" or (type(value) is str and GIT_ID.fullmatch(value) is not None)


def _text_command(arguments):
    if type(arguments) is not tuple or len(arguments) > 8:
        raise MailboxRefusal("host_unavailable")
    for item in arguments:
        if type(item) is not str or not item or len(item) > 256 or "\x00" in item or "\n" in item or "\r" in item:
            raise MailboxRefusal("host_unavailable")
    if arguments in (
            _TOPLEVEL, _HEAD, _BRANCH,
            ("rev-parse", "HEAD^{tree}"),
            ("status", "--porcelain=v1", "--untracked-files=all"),
            ("status", "--porcelain=v1", "-z", "--untracked-files=all")):
        return arguments
    if (len(arguments) == 4 and arguments[0] == "merge-base" and arguments[1] == "--is-ancestor"
            and _revision(arguments[2]) and _revision(arguments[3])):
        return arguments
    if (len(arguments) == 2 and arguments[0] == "rev-parse" and arguments[1].endswith("^{tree}")
            and _revision(arguments[1][:-len("^{tree}")])):
        return arguments
    raise MailboxRefusal("host_unavailable")


def _pair(result, limit):
    if type(result) is not tuple or len(result) != 2:
        raise MailboxRefusal("host_unavailable")
    code, raw = result
    if type(code) is not int or type(raw) is not bytes:
        raise MailboxRefusal("host_unavailable")
    if len(raw) > limit:
        raise MailboxRefusal("too_large")
    return code, raw


def _one_line(raw):
    """Accept one optional trailing newline. Any other break is a refusal."""
    if raw.endswith(b"\n"):
        raw = raw[:-1]
    if raw.endswith(b"\r"):
        raw = raw[:-1]
    if b"\n" in raw or b"\r" in raw or b"\x00" in raw:
        raise MailboxRefusal("host_unavailable")
    return _decode(raw)


def _status_text(raw):
    if b"\x00" in raw:
        raise MailboxRefusal("host_unavailable")
    return _decode(raw.rstrip(b"\r\n"))


def _decode(raw):
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise MailboxRefusal("host_unavailable") from None


def _git_id(value):
    if GIT_ID.fullmatch(value) is None:
        raise MailboxRefusal("host_unavailable")
    return value


def _publisher(evidence):
    if evidence is None:
        return None
    store = getattr(evidence, "store", None)
    publish = getattr(store, "publish_status_evidence", None) if store is not None else None
    if not callable(publish):
        raise MailboxRefusal("host_unavailable")
    return publish


def _dirty_count(raw):
    if len(raw) > MAX_STATUS_EVIDENCE_BYTES:
        raise MailboxRefusal("too_large")
    return status_entries(raw)


def _invocation_roots(explicit):
    """Use the CLI root or the ordinary binding, requiring agreement when both exist."""
    roots = []
    for root in (explicit, pathlookup.ordinary_root.get()):
        if root is None:
            continue
        spelling = str(root) if isinstance(root, Path) else root
        if (type(spelling) is not str or len(spelling) > 16384 or "\x00" in spelling
                or not os.path.isabs(spelling) or ".." in Path(spelling).parts):
            raise MailboxRefusal("host_unavailable")
        roots.append(os.path.normcase(str(Path(spelling))))
    if len(set(roots)) > 1:
        raise MailboxRefusal("host_unavailable")
    return tuple(roots[:1])


def _fenced_environment(cwd, invocation_root):
    """PATH with both roots removed by gitsafe_policy. This module does not search it."""
    if type(cwd) is not str or not os.path.isabs(cwd) or len(cwd) > 16384 or "\x00" in cwd:
        raise MailboxRefusal("host_unavailable")
    path = os.environ.get("PATH", os.defpath)
    if type(path) is not str or not path or len(path) > 65536 or "\x00" in path:
        raise MailboxRefusal("host_unavailable")
    source = {"PATH": path}
    if os.name == "nt":
        for name in ("PATHEXT", "SYSTEMROOT", "WINDIR"):
            value = os.environ.get(name)
            if type(value) is str and value and len(value) <= 65536 and "\x00" not in value:
                source[name] = value
    roots = _invocation_roots(invocation_root)
    observed = os.readlink(cwd) if cwd.startswith(_FD_CWD) else os.path.realpath(cwd)
    # A closed fence from discovery carries the volume spelling.
    fence = str(pathlookup.git_fence(observed))
    return gitsafe_policy.request_environment(
        source, profile="strict/effect", root=fence, roots=roots, error=gitsafe.GitError)


def _git_program(cwd, invocation_root):
    """The one Git program gitsafe resolves outside the invocation workspace and the worktree."""
    program = gitsafe.custody_program(cwd, environ=_fenced_environment(cwd, invocation_root))
    if (type(program) is not str or not os.path.isabs(program) or not 1 <= len(program) <= 16384
            or "\x00" in program):
        raise MailboxRefusal("host_unavailable")
    return program


def _observation_env(program):
    directory = os.path.dirname(program)
    if not directory or len(directory) > 65536 or "\x00" in directory:
        raise MailboxRefusal("host_unavailable")
    env = {"PATH": directory}
    names = _ENV_NAMES + (_WINDOWS_ENV_NAMES if os.name == "nt" else ())
    for name in names:
        value = os.environ.get(name)
        if type(value) is str and value and len(value) <= 65536 and "\x00" not in value:
            env[name] = value
    return env


def _status_arguments(cwd, arguments):
    """Apply gitsafe's filter refusal before either status form, including submodules."""
    try:
        overrides = gitsafe.filter_overrides(cwd)
    except gitsafe.GitError:
        raise MailboxRefusal("host_unavailable") from None
    if overrides is None or type(overrides) is not tuple or len(overrides) > 512:
        raise MailboxRefusal("host_unavailable")
    for item in overrides:
        if type(item) is not str or not item or len(item) > 256 or "\x00" in item or "\n" in item or "\r" in item:
            raise MailboxRefusal("host_unavailable")
    return (*overrides, "status", "--porcelain=v1", "--ignore-submodules=dirty", *arguments[2:])


def run_observation(arguments, cwd, timeout, limit, *, invocation_root=None):
    """Run one allowlisted git observation under custody. Tests replace this."""
    arguments = _text_command(arguments)
    if type(cwd) is not str or type(timeout) is not int or not 0 < timeout <= 300:
        raise MailboxRefusal("host_unavailable")
    if type(limit) is not int or not 0 <= limit <= MAX_STATUS_EVIDENCE_BYTES:
        raise MailboxRefusal("host_unavailable")
    try:
        program = _git_program(cwd, invocation_root)
        env = _observation_env(program)
        scratch = Path(tempfile.gettempdir())
        with gitsafe.custody(scratch=scratch, stdout_limit=_CUSTODY_CAPTURE_MAX, stderr_limit=_CUSTODY_CAPTURE_MAX,
                             replace_env=True, program=program, env=env):
            if arguments[0] == "status":
                arguments = _status_arguments(cwd, arguments)
            completed = gitsafe.run(team_git.object_read_argv(*arguments), cwd, timeout=timeout)
    except (gitsafe.GitError, OSError, RuntimeError, UnicodeError):
        # A capture error has no stream identity. Only returned stdout can prove oversize.
        raise MailboxRefusal("host_unavailable") from None
    return _pair((getattr(completed, "returncode", None), getattr(completed, "stdout", None)), limit)


class HostPorts:
    """Injected git, ancestor, source-witness and readiness observations."""

    def __init__(self, invocation_root=None):
        self._workspace = invocation_root

    def _run(self, held, path, arguments, limit=MAX_BYTES, *, ancestor=False):
        fd, dev, ino = held
        try:
            result = run_observation(arguments, _FD_CWD + str(fd), OBSERVATION_TIMEOUT_SECONDS, limit,
                                     invocation_root=self._workspace)
        except (gitsafe.GitError, OSError, RuntimeError):
            raise MailboxRefusal("host_unavailable") from None
        code, raw = _pair(result, limit)
        if code not in ((0, 1) if ancestor else (0,)) or not _same(path, dev, ino):
            raise MailboxRefusal("host_unavailable")
        return code == 0 if ancestor else raw

    def git(self, worktree, *arguments):
        path = _checked_worktree(worktree)
        command = _text_command(arguments)
        with _held(path) as held:
            raw = self._run(held, path, command)
        if arguments[0] == "status":
            return _status_text(raw)
        return _one_line(raw)

    def git_is_ancestor(self, worktree, ancestor, descendant):
        path = _checked_worktree(worktree)
        if not _revision(ancestor) or not _revision(descendant):
            raise MailboxRefusal("host_unavailable")
        command = ("merge-base", "--is-ancestor", ancestor, descendant)
        with _held(path) as held:
            return self._run(held, path, command, ancestor=True)

    def source_witness(self, worktree, evidence_dir=None):
        path = _checked_worktree(worktree)
        publish = _publisher(evidence_dir)
        with _held(path) as held:
            revision = _git_id(_one_line(self._run(held, path, _HEAD)))
            tree = _git_id(_one_line(self._run(held, path, ("rev-parse", revision + "^{tree}"))))
            status_command = _text_command(("status", "--porcelain=v1", "-z", "--untracked-files=all"))
            raw = self._run(held, path, status_command, MAX_STATUS_EVIDENCE_BYTES)
            if _git_id(_one_line(self._run(held, path, _HEAD))) != revision:
                raise MailboxRefusal("host_unavailable")
        record = {"worktree": str(path), "source_revision": revision, "source_tree": tree,
                  "dirty_state_sha256": hashlib.sha256(raw).hexdigest(), "dirty_entries": _dirty_count(raw)}
        if raw and publish is not None:
            record["dirty_evidence"] = _published(publish, evidence_dir, raw, record["dirty_state_sha256"])
        return record

    def observe_readiness(self, readiness):
        if not descriptor_supported():
            raise MailboxRefusal("unsupported_platform")
        if type(readiness) is not dict:
            raise MailboxRefusal("host_unavailable")
        worktree = readiness.get("worktree")
        branch = readiness.get("branch")
        base = readiness.get("base_revision")
        if (type(worktree) is not str or type(branch) is not str or not 1 <= len(branch) <= 256
                or type(base) is not str or not _revision(base) or base == "HEAD"):
            raise MailboxRefusal("host_unavailable")
        path = safe_path(worktree)
        with _held(path) as held:
            revision = _git_id(_one_line(self._run(held, path, _HEAD)))
            require(Path(_one_line(self._run(held, path, _TOPLEVEL))) == path,
                    "readiness must name the exact worktree root")
            require(_one_line(self._run(held, path, _BRANCH)) == branch,
                    "readiness branch does not match worktree")
            self._run(held, path, ("merge-base", "--is-ancestor", base, revision))
            if (_one_line(self._run(held, path, _BRANCH)) != branch
                    or _git_id(_one_line(self._run(held, path, _HEAD))) != revision):
                raise MailboxRefusal("host_unavailable")
        return True


def _published(publish, evidence, raw, digest):
    try:
        found = publish(evidence, raw, digest)
    except (OSError, RuntimeError):
        raise MailboxRefusal("host_unavailable") from None
    if type(found) is not str or not found or "\x00" in found or "\n" in found or "\r" in found:
        raise MailboxRefusal("host_unavailable")
    return found
