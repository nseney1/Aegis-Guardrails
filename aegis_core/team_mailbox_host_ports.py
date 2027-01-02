"""Reviewed mailbox host-observation port.

Every observation the mailbox acts on comes from this module, with one bounded
wait. A timeout, non-zero exit, missing worktree, unreadable result, or a
directory that changes between the observation and its use is a typed refusal.
Nothing is fabricated. This module does not import tools or subprocess; git
runs only through gitsafe custody.
"""
from contextlib import ExitStack, contextmanager, nullcontext
import contextvars
import hashlib
import os
from pathlib import Path
import re
import stat
import tempfile
import time

from aegis_core import gitsafe, gitsafe_policy, gitsafe_run, pathlookup, pathlookup_fence, team_git
from aegis_core.git_path_codec import path_text
from aegis_core.primitives import real_key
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
_STATUS_CONFIG_BYTES = 65536
_STATUS_CONFIG_NAME = re.compile(rb"[a-z][a-z0-9-]*\Z", re.IGNORECASE)
# The captured identity chain for one held observation. Reset with the observation.
_ENCLOSING_ROOT = contextvars.ContextVar("aegis_mailbox_enclosing_root", default=None)
_CAPTURED = contextvars.ContextVar("aegis_mailbox_captured_chain", default=None)
_HELD_CWD = contextvars.ContextVar("aegis_mailbox_held_cwd", default=None)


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


def _location_keys(path):
    """One absolute spelling, bounded before any prefix comparison.

    A path resolved after the observation is not a second spelling. Callers compare
    that resolution to the held directory and refuse when it names somewhere else.
    """
    if type(path) is not str or not path or len(path) > 16384 or "\x00" in path or not os.path.isabs(path):
        return ()
    spelling = os.path.normcase(os.path.abspath(path))
    if not spelling or len(spelling) > 16384 or "\x00" in spelling:
        return ()
    return (spelling,)


def _shared_gap(observed, writers):
    """Enclosing directory between the writer and the child, '' when the child is that directory.

    The deepest common ancestor wins. Sharing only the filesystem root proves nothing, so
    that pair cannot choose a gap. An immediate child of the ancestor needs no extra directory.
    """
    observed_keys = _location_keys(observed)
    writer_keys = []
    for writer in writers:
        writer_keys.extend(_location_keys(writer))
    if not observed_keys or not writer_keys or len(writer_keys) > 8:
        return None
    best = 1
    gap = None
    for observed_key in observed_keys:
        observed_parts = Path(observed_key).parts
        if len(observed_parts) > 128:
            continue
        for writer_key in writer_keys:
            writer_parts = Path(writer_key).parts
            if len(writer_parts) > 128:
                continue
            shared = 0
            for left, right in zip(observed_parts, writer_parts):
                if left != right:
                    break
                shared += 1
            if shared <= best:
                continue
            if len(observed_parts) <= shared + 1:
                best = shared
                gap = ""
                continue
            candidate = observed_parts[:shared + 1]
            if len(candidate) <= 1:
                continue
            text = str(Path(*candidate))
            if len(text) > 16384 or text in ("", os.sep):
                continue
            best = shared
            gap = text
    return gap


def _descriptor_cwd(cwd):
    """The held descriptor when cwd is ``/proc/self/fd/N``, else None."""
    if type(cwd) is not str or not cwd.startswith(_FD_CWD):
        return None
    number = cwd[len(_FD_CWD):]
    if not number.isdecimal():
        return None
    return int(number)


def _observe_held(cwd):
    """One spelling and the directory identity already held for this observation."""
    fd = _descriptor_cwd(cwd)
    try:
        if fd is None:
            observed = os.path.realpath(cwd)
            info = os.stat(observed)
        else:
            observed = os.readlink(cwd)
            info = os.fstat(fd)
    except OSError:
        raise MailboxRefusal("host_unavailable") from None
    if (type(observed) is not str or not observed or len(observed) > 16384 or "\x00" in observed
            or not stat.S_ISDIR(info.st_mode)):
        raise MailboxRefusal("host_unavailable")
    return observed, info.st_dev, info.st_ino, fd


def _names_held(path, dev, ino):
    if type(path) is not str or not path or len(path) > 16384 or "\x00" in path or not os.path.isabs(path):
        return False
    return _same(Path(path), dev, ino)


def _reject_foreign_spelling(observed, dev, ino):
    """Refuse before any prefix comparison when a spelling leaves the held directory."""
    if not _names_held(observed, dev, ino):
        raise MailboxRefusal("host_unavailable")
    if not _names_held(real_key(observed), dev, ino):
        raise MailboxRefusal("host_unavailable")


def _ancestor_text(root, child):
    root_key = os.path.normcase(os.path.abspath(root))
    child_key = os.path.normcase(os.path.abspath(child))
    if (not root_key or not child_key or len(root_key) > 16384 or len(child_key) > 16384
            or "\x00" in root_key or "\x00" in child_key):
        return False
    prefix = root_key.rstrip(os.sep) + os.sep
    return child_key == root_key or child_key.startswith(prefix)


def _proof_parts(proof):
    """(root spelling, identity tuples from root to held, component names) or None."""
    if type(proof) is not tuple or len(proof) != 3:
        return None
    root, identities, components = proof
    if (type(root) is not str or not root or len(root) > 16384 or "\x00" in root
            or not os.path.isabs(root) or ".." in Path(root).parts):
        return None
    if type(identities) is not tuple or type(components) is not tuple:
        return None
    if not 0 < len(identities) <= 128 or len(components) != len(identities) - 1:
        return None
    for identity in identities:
        if (type(identity) is not tuple or len(identity) != 2 or type(identity[0]) is not int
                or type(identity[1]) is not int):
            return None
    for component in components:
        if (type(component) is not str or not component or component in (".", "..")
                or len(component) > 255 or "/" in component or "\x00" in component
                or os.sep in component or (os.altsep is not None and os.altsep in component)):
            return None
    return root, identities, components


def _relative_components(root, child):
    """Component names of child strictly below root, bounded before any open."""
    root_key = os.path.normcase(os.path.abspath(root)).rstrip(os.sep)
    child_key = os.path.normcase(os.path.abspath(child))
    prefix = root_key + os.sep
    if not root_key or len(child_key) > 16384 or not child_key.startswith(prefix):
        return None
    relative = child_key[len(prefix):]
    if not relative or len(relative) > 16384 or "\x00" in relative:
        return None
    parts = relative.split(os.sep)
    if len(parts) > 128:
        return None
    for part in parts:
        if not part or part in (".", "..") or len(part) > 255 or "\x00" in part:
            return None
    return tuple(parts)


def _upward_matches(fd, identities):
    """True when walking .. from fd yields identities from the leaf back to the root."""
    if type(identities) is not tuple or not identities or len(identities) > 128:
        return False
    try:
        info = os.fstat(fd)
    except OSError:
        return False
    if not stat.S_ISDIR(info.st_mode) or (info.st_dev, info.st_ino) != identities[-1]:
        return False
    if len(identities) == 1:
        return True
    opened = None
    index = len(identities) - 1
    try:
        while index > 0:
            try:
                parent = pathlookup_fence.open_directory(fd if opened is None else opened, "..")
            except OSError:
                return False
            if opened is not None:
                _close(opened)
            opened = parent
            try:
                parent_info = os.fstat(parent)
            except OSError:
                return False
            if (parent_info.st_dev, parent_info.st_ino) == (info.st_dev, info.st_ino):
                return False
            index -= 1
            if (not stat.S_ISDIR(parent_info.st_mode)
                    or (parent_info.st_dev, parent_info.st_ino) != identities[index]):
                return False
            info = parent_info
        return True
    finally:
        if opened is not None:
            _close(opened)


def _walk_record(root, components):
    """Open root and each component from its parent. Return (leaf fd, identities) or None.

    The leaf descriptor stays open. Every other descriptor is closed, including when a later open fails.
    """
    if type(components) is not tuple or len(components) > 128:
        return None
    opened = _open_directory(Path(root))
    if opened is None:
        return None
    fd, dev, ino = opened
    identities = [(dev, ino)]
    try:
        for component in components:
            try:
                child = pathlookup_fence.open_directory(fd, component)
            except OSError:
                return None
            parent = fd
            fd = child
            _close(parent)
            try:
                info = os.fstat(fd)
            except OSError:
                return None
            if not stat.S_ISDIR(info.st_mode):
                return None
            identities.append((info.st_dev, info.st_ino))
        found = tuple(identities)
        if not _upward_matches(fd, found):
            return None
        leaf = fd
        fd = None
        return leaf, found
    finally:
        if fd is not None:
            _close(fd)


def _capture_bound(path, roots):
    """Walk from the enclosing root to path once. The leaf descriptor is the held worktree."""
    spelling = os.path.normcase(os.path.abspath(os.fspath(path)))
    if type(spelling) is not str or not spelling or len(spelling) > 16384 or "\x00" in spelling:
        return None
    gap = _shared_gap(spelling, roots)
    if gap is None or type(gap) is not str:
        return None
    if gap == "":
        opened = _open_directory(Path(spelling))
        if opened is None:
            return None
        fd, dev, ino = opened
        identities = ((dev, ino),)
        if not _upward_matches(fd, identities):
            _close(fd)
            return None
        return fd, dev, ino, (spelling, identities, ())
    if not _ancestor_text(gap, spelling):
        return None
    components = _relative_components(gap, spelling)
    if components is None:
        return None
    walked = _walk_record(gap, components)
    if walked is None:
        return None
    fd, identities = walked
    return fd, identities[-1][0], identities[-1][1], (gap, identities, components)


def _chain_matches(proof, cwd=None):
    """Re-walk the captured chain and compare every (dev, ino). Never decides coverage from a new path."""
    parsed = _proof_parts(proof)
    if parsed is None:
        return False
    root, identities, components = parsed
    walked = _walk_record(root, components)
    if walked is None:
        return False
    fd, found = walked
    try:
        if found != identities or not _upward_matches(fd, identities):
            return False
        held = _descriptor_cwd(cwd) if type(cwd) is str else None
        if held is None:
            return True
        return _upward_matches(held, identities)
    finally:
        _close(fd)


def _reestablish(proof, cwd=None):
    """Compare every captured link. A changed, missing, or extra link refuses."""
    if not _chain_matches(proof, cwd):
        raise MailboxRefusal("host_unavailable")


@contextmanager
def _bound(path, workspace):
    """Hold the worktree reached by one chain walk, or the directory alone when no writer root is bound."""
    if not descriptor_supported():
        raise MailboxRefusal("unsupported_platform")
    roots = _invocation_roots(workspace)
    if not roots:
        with _held(path) as held:
            token = _CAPTURED.set(None)
            try:
                yield held
            finally:
                _CAPTURED.reset(token)
        return
    bound = _capture_bound(path, roots)
    if bound is None:
        raise MailboxRefusal("host_unavailable")
    fd, dev, ino, proof = bound
    token = _CAPTURED.set(proof)
    try:
        yield fd, dev, ino
    finally:
        _CAPTURED.reset(token)
        _close(fd)


def _environment_source():
    path = os.environ.get("PATH", os.defpath)
    if type(path) is not str or not path or len(path) > 65536 or "\x00" in path:
        raise MailboxRefusal("host_unavailable")
    source = {"PATH": path}
    if os.name != "nt":
        return source
    for name in ("PATHEXT", "SYSTEMROOT", "WINDIR"):
        value = os.environ.get(name)
        if type(value) is str and value and len(value) <= 65536 and "\x00" not in value:
            source[name] = value
    return source


def _discovery_environment(cwd, invocation_root, source):
    """Hosts without directory descriptors keep today's discovery fence."""
    roots = _invocation_roots(invocation_root)
    observed = os.readlink(cwd) if type(cwd) is str and cwd.startswith(_FD_CWD) else os.path.realpath(cwd)
    fence = str(pathlookup.git_fence(observed))
    return gitsafe_policy.request_environment(
        source, profile="strict/effect", root=fence, roots=roots, error=gitsafe.GitError)


def _launch_chain(program, root):
    """Identity check at launch. False refuses before exec. The chain is the proof, not the pathname."""
    proof = _CAPTURED.get()
    if proof is None or type(root) is not str or type(program) is not str:
        return False
    if os.path.normcase(root) != os.path.normcase(proof[0]):
        return False
    cwd = _HELD_CWD.get()
    return _chain_matches(proof, cwd if type(cwd) is str else None)


def _fenced_environment(cwd, invocation_root):
    """PATH with the captured chain's directory removed. Discovery never supplies that proof."""
    if type(cwd) is not str or not os.path.isabs(cwd) or len(cwd) > 16384 or "\x00" in cwd:
        raise MailboxRefusal("host_unavailable")
    source = _environment_source()
    if not descriptor_supported():
        return _discovery_environment(cwd, invocation_root, source)
    roots = _invocation_roots(invocation_root)
    proof = _CAPTURED.get()
    if not roots or proof is None:
        raise MailboxRefusal("host_unavailable")
    _reestablish(proof, cwd)
    observed, dev, ino, _held_fd = _observe_held(cwd)
    _reject_foreign_spelling(observed, dev, ino)
    if (dev, ino) != proof[1][-1]:
        raise MailboxRefusal("host_unavailable")
    _reestablish(proof, cwd)
    # A closed fence from discovery carries the volume spelling and stays in the fence set.
    fence = str(pathlookup.git_fence(observed))
    _reestablish(proof, cwd)
    _ENCLOSING_ROOT.set((proof, (proof[0], *roots)))
    _reestablish(proof, cwd)
    return gitsafe_policy.request_environment(
        source, profile="strict/effect", root=proof[0], roots=(fence, *roots), error=gitsafe.GitError)


def _git_program(cwd, invocation_root):
    """The one Git program gitsafe resolves outside the invocation workspace and the worktree."""
    environ = _fenced_environment(cwd, invocation_root)
    proof, _ = _ENCLOSING_ROOT.get() or (None, ())
    if proof is None:
        raise MailboxRefusal("host_unavailable")
    _reestablish(proof, cwd)
    program = gitsafe.custody_program(cwd, environ=environ)
    if (type(program) is not str or not os.path.isabs(program) or not 1 <= len(program) <= 16384
            or "\x00" in program):
        raise MailboxRefusal("host_unavailable")
    _reestablish(proof, cwd)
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


def _status_fd_path(fd):
    return Path("/proc", str(os.getpid()), "fd", str(fd))


def _own_status_fd(stack, fd):
    try:
        stack.callback(_close, fd)
    except BaseException:
        _close(fd)
        raise
    return fd


def _status_leaf(stack, parent, name):
    try:
        fd = _own_status_fd(stack, pathlookup_fence.open_leaf(parent, name))
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        raise MailboxRefusal("host_unavailable")
    return fd


def _status_record(parent, name, limit):
    with ExitStack() as stack:
        fd = _status_leaf(stack, parent, name)
        if fd is None:
            return None
        before = os.fstat(fd)
        if before.st_size > limit:
            raise MailboxRefusal("host_unavailable")
        raw = os.pread(fd, before.st_size + 1, 0)
        after = os.fstat(fd)
        if len(raw) != before.st_size or (before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_mtime_ns, after.st_ctime_ns):
            raise MailboxRefusal("host_unavailable")
        return raw


def _status_directory(stack, parent, name):
    return _own_status_fd(stack, pathlookup_fence.open_directory(parent, name))


def _status_pointer(stack, parent, raw, *, gitfile=False):
    pointer = Path(path_text(raw, gitfile=gitfile, record=True))
    parts = pointer.parts
    if len(parts) > 128 or pointer.anchor not in ("", "/"):
        raise MailboxRefusal("host_unavailable")
    fd = parent
    if pointer.is_absolute():
        fd = _status_directory(stack, None, "/")
        parts = parts[1:]
    for part in parts:
        fd = _status_directory(stack, fd, part)
    return fd


def _status_git_dirs(stack, checkout):
    marker = os.stat(".git", dir_fd=checkout, follow_symlinks=False)
    if stat.S_ISDIR(marker.st_mode):
        admin = _status_directory(stack, checkout, ".git")
    else:
        pointer = _status_record(checkout, ".git", 4096)
        if pointer is None:
            raise MailboxRefusal("host_unavailable")
        admin = _status_pointer(stack, checkout, pointer, gitfile=True)
    pointer = _status_record(admin, "commondir", 4096)
    common = admin if pointer is None else _status_pointer(stack, admin, pointer)
    return admin, common


def _status_common_links(stack, common, snapshot):
    """Give Git its existing data stores through held descriptors."""
    for name in ("objects", "refs", "info", "logs", "reftable"):
        try:
            fd = _status_directory(stack, common, name)
        except FileNotFoundError:
            continue
        os.symlink(_status_fd_path(fd), name, target_is_directory=True, dir_fd=snapshot)
    for name in ("packed-refs", "shallow"):
        fd = _status_leaf(stack, common, name)
        if fd is not None:
            os.symlink(_status_fd_path(fd), name, dir_fd=snapshot)


def _status_config_rows(raw, *, scoped):
    if type(raw) is not bytes or len(raw) > _STATUS_CONFIG_BYTES or (raw and not raw.endswith(b"\0")):
        raise MailboxRefusal("host_unavailable")
    fields = raw[:-1].split(b"\0") if raw else []
    if scoped and len(fields) % 2:
        raise MailboxRefusal("host_unavailable")
    records = zip(fields[::2], fields[1::2]) if scoped else ((b"local", field) for field in fields)
    for scope, record in records:
        key, separator, value = record.partition(b"\n")
        if scope in (b"system", b"global") and key.startswith((b"include.", b"includeif.")):
            continue  # Git has already expanded these owner directives.
        if (not key or len(key) > 256 or key.startswith((b"include.", b"includeif."))
                or scope not in (b"system", b"global", b"local", b"worktree", b"command")):
            raise MailboxRefusal("host_unavailable")
        yield scope, key, value if separator else None


def _status_config_file(rows):
    """Render the bounded Git records without interpolating executable syntax."""
    def quoted(value, *, subsection=False):
        escaped = value.replace(b"\\", b"\\\\").replace(b'"', b'\\"')
        if not subsection:
            escaped = escaped.replace(b"\n", b"\\n").replace(b"\t", b"\\t").replace(b"\b", b"\\b")
        return b'"' + escaped + b'"'

    raw = bytearray()
    for key, value in rows:
        section, _, name = key.partition(b".")
        subsection, dot, option = name.rpartition(b".")
        if not _STATUS_CONFIG_NAME.fullmatch(section) or not _STATUS_CONFIG_NAME.fullmatch(option):
            raise MailboxRefusal("host_unavailable")
        if b"\r" in subsection:
            raise MailboxRefusal("host_unavailable")
        header = section + (b" " + quoted(subsection, subsection=True) if dot else b"")
        line = b"[" + header + b"]\n\t" + option
        if value is not None:
            line += b" = " + quoted(value)
        if len(raw) + len(line) + 1 > _STATUS_CONFIG_BYTES:
            raise MailboxRefusal("host_unavailable")
        raw.extend(line + b"\n")
    return bytes(raw)


def _status_config_query(options, cwd, deadline, arguments, *, stdin=None):
    timeout = deadline - time.monotonic()
    if timeout <= 0:
        raise MailboxRefusal("host_unavailable")
    with gitsafe.custody(**dict(options, stdout_limit=_STATUS_CONFIG_BYTES, stderr_limit=_STATUS_CONFIG_BYTES)):
        result = gitsafe.run(arguments, cwd, timeout=timeout, stdin=stdin)
    if result.returncode != 0:
        raise MailboxRefusal("host_unavailable")
    return result.stdout


def _status_local_config(options, cwd, deadline, admin, common):
    def config(parent, name):
        raw = _status_record(parent, name, _STATUS_CONFIG_BYTES)
        if raw is None:
            return ()
        if b"\0" in raw:
            raise MailboxRefusal("host_unavailable")
        result = _status_config_query(options, cwd, deadline,
            ("config", "--no-includes", "--file", "-", "--null", "--list"), stdin=raw)
        return tuple((key, value) for _, key, value in _status_config_rows(result, scoped=False))

    local = config(common, "config")
    modes = {b"true": True, b"yes": True, b"on": True, b"1": True, None: True,
             b"false": False, b"no": False, b"off": False, b"0": False, b"": False}
    mode = dict(local).get(b"extensions.worktreeconfig", b"false")
    mode = mode.lower() if mode is not None else None
    if mode not in modes:
        raise MailboxRefusal("host_unavailable")
    if modes[mode]:
        local += (*config(admin, "config.worktree"), (b"extensions.worktreeconfig", b"false"))
    return _status_config_file(local)


def _status_snapshot_supported():
    return (descriptor_supported() and hasattr(os, "pread") and hasattr(os, "memfd_create")
            and hasattr(os, "MFD_CLOEXEC") and hasattr(os, "MFD_ALLOW_SEALING"))


def _sealed_status_config(stack, raw):
    try:
        import fcntl

        add_seals = fcntl.F_ADD_SEALS
        seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
    except (ImportError, AttributeError):
        raise MailboxRefusal("host_unavailable") from None

    fd = _own_status_fd(stack, os.memfd_create("aegis-mailbox-config", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING))
    if os.write(fd, raw) != len(raw):
        raise MailboxRefusal("host_unavailable")
    fcntl.fcntl(fd, add_seals, seals)
    return _status_fd_path(fd)


@contextmanager
def _status_snapshot(options, cwd, deadline, roots):
    """Bind configuration inputs before status can read working-tree content."""
    checkout = _descriptor_cwd(cwd)
    if checkout is None or not _status_snapshot_supported():
        raise MailboxRefusal("host_unavailable")
    with ExitStack() as stack:
        admin, common = _status_git_dirs(stack, checkout)
        candidate = options["scratch"]
        protected = [stack.enter_context(_held(Path(root)))[1:] for root in roots]
        opened = _walk_record(candidate.anchor, candidate.parts[1:])
        if opened is None:
            raise MailboxRefusal("host_unavailable")
        scratch, ancestry = opened
        _own_status_fd(stack, scratch)
        if any(identity in ancestry for identity in protected):
            raise MailboxRefusal("host_unavailable")
        info = os.fstat(scratch)
        if info.st_uid not in (0, os.geteuid()) or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX):
            raise MailboxRefusal("host_unavailable")
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=_status_fd_path(scratch))))
        snapshot = _status_directory(stack, scratch, directory.name)
        view = _status_fd_path(snapshot)
        _status_common_links(stack, common, snapshot)
        env = dict(options["env"], GIT_DIR=str(_status_fd_path(admin)), GIT_COMMON_DIR=str(view),
                   GIT_WORK_TREE=str(_status_fd_path(checkout)))
        projected = dict(options, env=env, scratch=view)
        private_home = dict(HOME=str(view), XDG_CONFIG_HOME=str(view))
        no_owner = dict(projected, env=dict(env, **private_home, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull))
        local = _status_local_config(no_owner, cwd, deadline, admin, common)
        os.symlink(_sealed_status_config(stack, local), "config", dir_fd=snapshot)
        raw = _status_config_query(projected, cwd, deadline,
            ("config", "--includes", "--show-scope", "--null", "--list"))
        owner = [(key, value) for scope, key, value in _status_config_rows(raw, scoped=True)
                 if scope in (b"system", b"global")]
        owner.append((b"aegis.mailboxsnapshot", b"true"))
        os.symlink(_sealed_status_config(stack, _status_config_file(owner)), ".gitconfig", dir_fd=snapshot)
        owner_file = view / ".gitconfig"
        env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=str(owner_file))
        for home in ({}, private_home):
            effective = dict(projected, env=dict(env, **home))
            fields = _status_config_query(effective, cwd, deadline,
                ("config", "--no-includes", "--show-origin", "--show-scope", "--null", "--list")).split(b"\0")
            origins = {origin for scope, origin in zip(fields[::3], fields[1::3]) if scope in (b"global", b"system")}
            if origins == {b"file:" + os.fsencode(owner_file)}:
                yield effective
                return
        raise MailboxRefusal("host_unavailable")


def _status_arguments(cwd, arguments, deadline):
    """Apply gitsafe's filter refusal before either status form, including submodules."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise MailboxRefusal("host_unavailable")
    try:
        overrides = gitsafe.filter_overrides(cwd, timeout=min(remaining, gitsafe.GIT_TIMEOUT_SECONDS))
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
    token = _ENCLOSING_ROOT.set(None)
    held_cwd = _HELD_CWD.set(cwd if type(cwd) is str else None)
    mailbox = gitsafe_run.mailbox_program_root.set(_launch_chain) if descriptor_supported() else None
    try:
        try:
            program = _git_program(cwd, invocation_root)
            env = _observation_env(program)
            proof, roots = _ENCLOSING_ROOT.get() or (None, ())
            options = {
                "scratch": Path(tempfile.gettempdir()), "stdout_limit": _CUSTODY_CAPTURE_MAX,
                "stderr_limit": _CUSTODY_CAPTURE_MAX, "replace_env": True, "program": program, "env": env,
            }
            if proof is not None:
                options["worktree_root"] = proof[0]
            status = arguments[0] == "status"
            deadline = time.monotonic() + timeout
            scope = _status_snapshot(options, cwd, deadline, roots) if status else nullcontext(options)
            with scope as effective, gitsafe.custody(**effective):
                if proof is not None:
                    _reestablish(proof, cwd)
                if status:
                    arguments = _status_arguments(cwd, arguments, deadline)
                    timeout = deadline - time.monotonic()
                    if timeout <= 0:
                        raise MailboxRefusal("host_unavailable")
                if proof is not None:
                    _reestablish(proof, cwd)
                completed = gitsafe.run(team_git.object_read_argv(*arguments), cwd, timeout=timeout)
        except (gitsafe.GitError, OSError, RuntimeError, UnicodeError):
            # A capture error has no stream identity. Only returned stdout can prove oversize.
            raise MailboxRefusal("host_unavailable") from None
        return _pair((getattr(completed, "returncode", None), getattr(completed, "stdout", None)), limit)
    finally:
        if mailbox is not None:
            gitsafe_run.mailbox_program_root.reset(mailbox)
        _HELD_CWD.reset(held_cwd)
        _ENCLOSING_ROOT.reset(token)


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
        with _bound(path, self._workspace) as held:
            raw = self._run(held, path, command)
        if arguments[0] == "status":
            return _status_text(raw)
        return _one_line(raw)

    def git_is_ancestor(self, worktree, ancestor, descendant):
        path = _checked_worktree(worktree)
        if not _revision(ancestor) or not _revision(descendant):
            raise MailboxRefusal("host_unavailable")
        command = ("merge-base", "--is-ancestor", ancestor, descendant)
        with _bound(path, self._workspace) as held:
            return self._run(held, path, command, ancestor=True)

    def source_witness(self, worktree, evidence_dir=None):
        path = _checked_worktree(worktree)
        publish = _publisher(evidence_dir)
        with _bound(path, self._workspace) as held:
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
        with _bound(path, self._workspace) as held:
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
