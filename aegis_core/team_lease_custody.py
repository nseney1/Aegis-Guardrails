"""CLI lease observations and writes share repository identity and private scratch.

The descriptor backend is selected only when storage_confined.descriptor_supported()
is true and /proc/self/fd is a directory: Linux with the required nofollow and
descriptor-relative primitives and procfs available. It holds directory descriptors
through observation and mutation; Git addresses the parent's fds via /proc/<pid>/fd.
The pathname backend is selected otherwise, including Windows, macOS (where
/dev/fd alone cannot address the parent's held fds), and Linux without procfs or
the required primitives. It uses the same private metadata scratch and checks
repository identity before mutation, but pathname opens retain a rename race residual
on every platform using this backend. The existing Windows residual authorization
does not qualify this fallback on other platforms; changing backend selection
requires an owner ruling and native macOS qualification.

This module is lazy: ordinary team service users and hooks do not enter or import
this CLI boundary.
"""
from __future__ import annotations

from contextlib import contextmanager, ExitStack
from contextvars import ContextVar
from heapq import nsmallest
from itertools import islice
import os
from pathlib import Path
import re
import stat

from aegis_core import gitsafe, gitsafe_policy, gitsafe_run, storage_confined
from aegis_core.errors import AegisValidationError

__all__ = ["custody", "claim_repository", "verify", "next_action", "descriptor_supported",
           "check_executable_directory_write"]

_ACTIVE = ContextVar("aegis_lease_repository", default=None)
_SCRATCH = "aegis-lease-scratch"
_LIMIT = 65536
_SELECTORS = (gitsafe_run.LOCAL_ENV - {"GIT_NO_REPLACE_OBJECTS"}) | {"GIT_NAMESPACE"}
_DISPLAY_NAMES = (_SELECTORS | gitsafe_policy.LOCAL_ENV | gitsafe_policy.LOCATION_ENV
                  | {"PATH", "HOME", "USERPROFILE", "XDG_CONFIG_HOME"})
_NUMBERED_NAME = re.compile(r"GIT_CONFIG_(?:KEY|VALUE)_[0-9]{1,6}\Z")


def next_action(reason):
    """Closed recovery text, except bounded and allowlisted environment names."""
    if reason == "ambient_git_environment":
        return _ambient_advice(_ambient_label())
    return {"lease_branch_missing": "Restore the recorded branch, then retry.",
            "liveness_unknown": "Restore private Git metadata, then retry."}.get(reason, "")


def _display_name(key):
    # Bound work before hashing or parsing, and never send attacker-controlled
    # suffixes to display: arbitrary identifiers can defeat redaction rules.
    if len(key) <= 128 and (key in _DISPLAY_NAMES or _NUMBERED_NAME.fullmatch(key) is not None):
        return key
    return "<non-standard Git variable name>"


def _ambient_label():
    # Count failures inspect keys only; other failures retain at most 513 key
    # references. Oversized values are measured, never copied or formatted.
    environment = os.environ
    try:
        if len(environment) > 512:
            names, count = nsmallest(16, environment), len(environment)
        else:
            offending, retained = set(), set()
            for key, value in islice(environment.items(), 513):
                if len(key) > 128 or len(value) > 65536:
                    offending.add(key)
                if len(key) > 128:
                    continue
                upper = key.upper()
                if upper in _SELECTORS or upper.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_")):
                    offending.add(key)
                if upper.startswith("GIT_") or upper in ("PATH", "HOME", "USERPROFILE", "XDG_CONFIG_HOME"):
                    retained.add(key)
            # Explicit selectors and size violations must remain visible even
            # when many otherwise allowed Git variables overflow retention.
            overflow = retained - offending if len(retained) > 56 else set()
            names = nsmallest(16, offending)
            names.extend(nsmallest(16 - len(names), overflow))
            count = len(offending) + len(overflow)
    except (KeyError, RuntimeError):
        return None
    if not names:
        return None
    # Only exact reviewed names and the fixed placeholder reach the display.
    # These literals need no heuristic redaction, which masks valid six-digit
    # numbered names. The reference Git classifier keeps its shared formatter.
    # Repeated placeholders consume one display slot, but every hidden variable
    # still contributes to the remaining count.
    bounded = list(dict.fromkeys(_display_name(key) for key in names))
    label = ", ".join(bounded)
    remaining = count - len(bounded)
    return label + (" (+%d more)" % remaining if remaining > 0 else "")


def _ambient_advice(label):
    return ("Stabilize the Git environment, then retry." if label is None else
            "Unset " + label + " in the environment, then retry.")


def _refuse(reason="liveness_unknown"):
    if reason == "ambient_git_environment":
        label = _ambient_label()
        detail = label if label is not None else "variable names unavailable during inspection"
        raise gitsafe.GitError("Ambient Git environment refused: " + detail + ".", code=reason,
                              next_action=_ambient_advice(label)) from None
    raise gitsafe.GitError(reason, code="git_failed", next_action=next_action(reason)) from None


def _ambient():
    # Check counts and individual bounds before copying. Repository selectors are
    # refused, rather than silently changing which repository the caller selected.
    if len(os.environ) > 512:
        _refuse("ambient_git_environment")
    frozen = {}
    for key, value in os.environ.items():
        if len(key) > 128 or len(value) > 65536:
            _refuse("ambient_git_environment")
        upper = key.upper()
        if upper in _SELECTORS or upper.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_")):
            _refuse("ambient_git_environment")
        if upper.startswith("GIT_") or upper in ("PATH", "HOME", "USERPROFILE", "XDG_CONFIG_HOME"):
            if len(frozen) >= 56:
                _refuse("ambient_git_environment")
            frozen[key] = value
    # A ceiling cannot redirect an explicitly bound repository. Never inherit it.
    frozen.update(GIT_NAMESPACE="", GIT_CEILING_DIRECTORIES="")
    return frozen


def _absolute(root):
    if not isinstance(root, (str, Path)):
        _refuse()
    raw = os.fspath(root)
    if (not isinstance(raw, str) or not 0 < len(raw) <= 16384 or any(c in raw for c in "\0\r\n")
            or len(Path(raw).parts) > 128 or ".." in Path(raw).parts):
        _refuse()
    result = os.path.abspath(raw)
    if len(result) > 16384:
        _refuse()
    return result


def _fd_prefix():
    return "/proc/{}/fd".format(os.getpid())


def descriptor_supported():
    """Git must address held parent fds; child-only /dev/fd cannot carry them."""
    return storage_confined.descriptor_supported() and os.path.isdir("/proc/self/fd")


def _identity(info):
    return info.st_dev, info.st_ino


def _owned_directory(info, *, private=False, owner=True):
    if (not stat.S_ISDIR(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)):
        _refuse()
    if owner and hasattr(os, "geteuid") and info.st_uid != os.geteuid():
        _refuse()
    if os.name == "posix" and private and stat.S_IMODE(info.st_mode) != 0o700:
        _refuse()


@contextmanager
def _directory(path):
    # Storage owns the descriptor and closes it when the confined context exits.
    with storage_confined.confined_file(path, (".git",)) as handle:
        yield handle


def _child(directory, name, stack):
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
    stack.callback(os.close, fd)
    return fd


def _descriptor_record(directory, name, limit):
    try:
        return storage_confined.ConfinedFile(directory, name).read_bytes(limit)
    except storage_confined.ConfinedFileError as exc:
        if exc.reason == "missing":
            raise FileNotFoundError() from None
        _refuse()


def _discover(root, cwd, environment):
    # No stdin means bounded discovery never opens scratch. Before the common
    # directory is known, use the volume anchor rather than a checkout path.
    with gitsafe.custody(scratch=Path(root).anchor, env=environment,
                         stdout_limit=_LIMIT, stderr_limit=_LIMIT):
        result = gitsafe.run(["rev-parse", "--absolute-git-dir", "--git-common-dir",
                              "--is-bare-repository", "--show-toplevel"], cwd, stdin=None)
    data = result.stdout
    if len(data) > _LIMIT or not data.endswith(b"\n"):
        _refuse()
    fields = [field.removesuffix(b"\r") for field in data[:-1].split(b"\n")]
    # Git emits the first three answers before --show-toplevel refuses a bare
    # repository or a cwd inside Git metadata. Neither needs a worktree binding.
    if ((result.returncode == 0 and len(fields) != 4)
            or (result.returncode != 0 and (result.returncode != 128 or len(fields) != 3))):
        _refuse()
    if fields[2] not in (b"true", b"false"):
        _refuse()
    git = _discovery_path(fields[0], root)
    common = _discovery_path(fields[1], root, relative=True)
    tree = _discovery_path(fields[3], root) if len(fields) == 4 else None
    return (git, common), tree


def _descriptor_workspace(root, workspace_fd, stack):
    current = stack.enter_context(_directory(root)).parent_fd
    identity = _identity(os.fstat(workspace_fd))
    if _identity(os.fstat(current)) != identity:
        _refuse()
    return identity


def _descriptor_facts(directories, tree, stack):
    git, common = directories
    git_handle = stack.enter_context(_directory(git))
    git_parent = storage_confined.ConfinedParent(git, (), lambda: git_handle.parent_fd)
    common_fd = stack.enter_context(_directory(common)).parent_fd
    root_fd = stack.enter_context(_directory(tree)).parent_fd if tree is not None else None
    if not _descriptor_record(git_parent, "HEAD", 4096):
        _refuse()
    git_fd = git_parent.lend()
    _owned_directory(os.fstat(common_fd))
    for name in ("objects", "refs"):
        _child(common_fd, name, stack)
    return {"dirs": (git, common), "fds": (git_fd, common_fd, root_fd),
            "identity": tuple(_identity(os.fstat(fd)) if fd is not None else None
                              for fd in (git_fd, common_fd, root_fd))}


def _admission_blob(root, oid, limit):
    """Read one exact blob without the stdin spool used by batch queries."""
    kind = gitsafe.run(["cat-file", "-t", oid], root)
    if kind.returncode not in (0, 128):
        _refuse()
    if kind.returncode or kind.stdout not in (b"blob\n", b"blob\r\n"):
        raise gitsafe.GitError("unreadable", code="lease_object_unreadable")
    size = gitsafe.run(["cat-file", "-s", oid], root)
    if len(size.stdout) > 12 or not size.stdout.endswith(b"\n"):
        _refuse()
    count = size.stdout.removesuffix(b"\n").removesuffix(b"\r")
    if size.returncode or not 1 <= len(count) <= 10 or not count.isdigit():
        _refuse()
    length = int(count)
    if length > limit:
        raise gitsafe.GitError("unreadable", code="lease_object_unreadable")
    blob = gitsafe.run(["cat-file", "blob", oid], root)
    if blob.returncode or len(blob.stdout) != length or gitsafe.blob_id(blob.stdout, len(oid)) != oid:
        _refuse()
    return blob.stdout


def _before_scratch(binding, environment, check, *, descriptors):
    if check is None:
        return
    root = Path(binding["root"])
    # This scope permits only the internal no-stdin read above. Its anchor
    # supplies the configuration placeholder before scratch has been created.
    with gitsafe.custody(scratch=root.anchor, env={**environment, **binding["env"]},
                         stdout_limit=_LIMIT, stderr_limit=_LIMIT):
        check(root, _admission_blob)
    _ambient()
    _verify_binding(binding, descriptors)


def _descriptor_binding(root, stack, environment, before_scratch, *, read_only=False):
    workspace_fd = stack.enter_context(_directory(root)).parent_fd
    if read_only:
        _checkout_marker(workspace_fd)
    directories, tree = _discover(root, str(Path(_fd_prefix()) / str(workspace_fd)), environment)
    facts = _descriptor_facts(directories, tree, stack)
    git_fd, common_fd, root_fd = facts["fds"]
    workspace_identity = _descriptor_workspace(root, workspace_fd, stack)
    _owned_directory(os.fstat(common_fd))
    prefix = _fd_prefix()
    paths = [str(Path(prefix) / str(fd)) if fd is not None else None for fd in (git_fd, common_fd, root_fd)]
    bound_env = dict(GIT_DIR=paths[0], GIT_COMMON_DIR=paths[1])
    if tree is not None:
        bound_env["GIT_WORK_TREE"] = paths[2]
    binding = {"root": root, "tree": tree, "workspace_identity": workspace_identity,
               "facts": facts, "env": bound_env}
    if read_only:
        return binding
    _before_scratch(binding, environment, before_scratch, descriptors=True)
    try:
        os.mkdir(_SCRATCH, 0o700, dir_fd=common_fd)
    except FileExistsError:
        pass  # Reuse only after opening and validating the actual directory.
    scratch_fd = _child(common_fd, _SCRATCH, stack)
    _owned_directory(os.fstat(scratch_fd), private=True)
    binding["scratch"] = Path(prefix) / str(scratch_fd)
    return binding


def _record(path, limit):
    """Bounded pathname-backend read; no fdopen ownership handoff can leak an fd."""
    info = os.stat(path, follow_symlinks=False)
    if (not stat.S_ISREG(info.st_mode) or info.st_size > limit
            or getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)):
        _refuse()
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_NONBLOCK", 0))
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or opened.st_size > limit or _identity(opened) != _identity(info):
            _refuse()
        data = os.read(fd, limit + 1)
        if len(data) > limit:
            _refuse()
        return data
    finally:
        os.close(fd)


def _discovery_path(data, root, *, relative=False):
    if not 0 < len(data) <= 16384 or any(c in data for c in (b"\0", b"\n", b"\r")):
        _refuse()
    value = os.fsdecode(data)
    if not os.path.isabs(value):
        if not relative or len(root) + 1 + len(value) > 16384:
            _refuse()
        value = os.path.join(root, value)
    return _absolute(os.path.normpath(value))


def _pathname_facts(directories, tree):
    git, common = directories
    _owned_directory(os.stat(git, follow_symlinks=False))
    if not _record(os.path.join(git, "HEAD"), 4096):
        _refuse()
    _owned_directory(os.stat(common, follow_symlinks=False))
    if tree is not None:
        _owned_directory(os.stat(tree, follow_symlinks=False), owner=False)
    return {"dirs": (git, common), "identity": tuple(_identity(os.stat(p, follow_symlinks=False))
            if p is not None else None for p in (git, common, tree))}


def _pathname_workspace(root):
    info = os.stat(root, follow_symlinks=False)
    _owned_directory(info)
    return _identity(info)


def _pathname_binding(root, environment, before_scratch):
    workspace_identity = _pathname_workspace(root)
    directories, tree = _discover(root, root, environment)
    facts = _pathname_facts(directories, tree)
    if workspace_identity != _pathname_workspace(root):
        _refuse()
    git, common = facts["dirs"]
    scratch = os.path.join(common, _SCRATCH)
    bound_env = dict(GIT_DIR=git, GIT_COMMON_DIR=common)
    if tree is not None:
        bound_env["GIT_WORK_TREE"] = tree
    binding = {"root": root, "tree": tree, "workspace_identity": workspace_identity,
               "facts": facts, "scratch": Path(scratch), "env": bound_env}
    _before_scratch(binding, environment, before_scratch, descriptors=False)
    try:
        os.mkdir(scratch, 0o700)
    except FileExistsError:
        pass
    _owned_directory(os.stat(scratch, follow_symlinks=False), private=True)
    return binding


@contextmanager
def _resources():
    try:
        with ExitStack() as stack:
            yield stack
    except (OSError, storage_confined.ConfinedFileError):
        _refuse()


@contextmanager
def custody(root, limit=2 * _LIMIT, *, before_scratch=None):
    """Bind once; nested observations only narrow capture limits, never rebind."""
    with _resources() as stack:
        try:
            if type(limit) is not int or not 0 <= limit <= 2 * _LIMIT:
                _refuse()
            root = _absolute(root)
            binding = _ACTIVE.get()
            if binding is None:
                environment = _ambient()
                descriptors = descriptor_supported()
                binding = (_descriptor_binding(root, stack, environment, before_scratch) if descriptors
                           else _pathname_binding(root, environment, before_scratch))
                binding["env"] = {**environment, **binding["env"]}
                binding["descriptors"] = descriptors
                token = _ACTIVE.set(binding)
                stack.callback(_ACTIVE.reset, token)
            elif root != binding["root"]:
                _refuse()
        except gitsafe.GitError as exc:
            if exc.code == "ambient_git_environment":
                raise
            _refuse()
        except AegisValidationError:
            raise
        except (OSError, ValueError, RuntimeError):
            _refuse()
        try:
            with gitsafe.custody(scratch=binding["scratch"], env=binding["env"],
                                 stdout_limit=limit, stderr_limit=_LIMIT):
                yield
        except OSError:
            _refuse()


def _verify_binding(binding, descriptors):
    if descriptors:
        with ExitStack() as stack:
            workspace_fd = stack.enter_context(_directory(binding["root"])).parent_fd
            facts = _descriptor_facts(binding["facts"]["dirs"], binding["tree"], stack)
            workspace_identity = _identity(os.fstat(workspace_fd))
            identity = facts["identity"]
    else:
        workspace_identity = _pathname_workspace(binding["root"])
        identity = _pathname_facts(binding["facts"]["dirs"], binding["tree"])["identity"]
    if identity != binding["facts"]["identity"] or workspace_identity != binding["workspace_identity"]:
        _refuse()


def _checkout_marker(fd):
    mode = os.stat(".git", dir_fd=fd, follow_symlinks=False).st_mode
    if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
        _refuse()


def _claim_environment():
    if _ACTIVE.get() is not None or gitsafe.custody_active() or not descriptor_supported():
        _refuse()
    return _ambient(), os.environ.get("GIT_CEILING_DIRECTORIES")


@contextmanager
def _claim_errors():
    try:
        yield
    except (gitsafe.GitError, storage_confined.ConfinedFileError, OSError, ValueError, RuntimeError, KeyError):
        _refuse()


@contextmanager
def claim_repository(root):
    """Lend a checked physical projection and an exact, scratch-free ref reader."""
    with _resources() as stack:
        with _claim_errors():
            root = _absolute(root)
            environment = _claim_environment()
            anchor = stack.enter_context(storage_confined.open_directory(None, root, retain_ancestors=True))
            binding = _descriptor_binding(root, stack, environment[0], None, read_only=True)
            facts = binding["facts"]
            private, common, top = facts["identity"]
            if binding["tree"] != root or top != anchor.identity or top != binding["workspace_identity"]:
                _refuse()
            walk = tuple(item[:2] for item in anchor.observations)
            repository = (("root", root), ("workspace_id", top), ("git_dir_id", private),
                          ("common_dir_id", common))

        def project():
            with _claim_errors():
                anchor.check()
                if _claim_environment() != environment:
                    _refuse()
                with storage_confined.open_directory(None, root, retain_ancestors=True) as fresh:
                    _checkout_marker(fresh.fd)
                    cwd = str(Path(_fd_prefix()) / str(fresh.fd))
                    directories, tree = _discover(root, cwd, environment[0])
                    if directories != facts["dirs"] or tree != root or fresh.identity != top:
                        _refuse()
                    _verify_binding(binding, True)
                    fresh.check()
                anchor.check()
                if _claim_environment() != environment:
                    _refuse()
                return repository, top, walk, Path(facts["dirs"][1])

        def read(ref, limit):
            with _claim_errors():
                if (type(ref) is not str or not 1 <= len(ref) <= _LIMIT
                        or type(limit) is not int or not 0 <= limit <= _LIMIT):
                    _refuse()
                before = project()
                path = Path(root)
                with gitsafe.custody(scratch=path.anchor, env={**environment[0], **binding["env"]},
                                     stdout_limit=_LIMIT, stderr_limit=_LIMIT):
                    oid = gitsafe.read_ref(path, ref)
                    if type(oid) is not str:
                        _refuse()
                    blob = _admission_blob(path, oid, limit)
                    if gitsafe.read_ref(path, ref) != oid:
                        _refuse()
                if project() != before:
                    _refuse()
                return (("repository", repository), ("top_id", top), ("walk", walk),
                        ("ref", ref), ("oid", oid), ("blob", blob))

        project()
        yield project, read


def verify(root):
    """Recheck the original namespace immediately before the CLI's mutation."""
    try:
        _ambient()
        binding = _ACTIVE.get()
        if binding is None or _absolute(root) != binding["root"]:
            _refuse()
        _verify_binding(binding, binding["descriptors"])
    except gitsafe.GitError as exc:
        if exc.code == "ambient_git_environment":
            raise
        _refuse()
    except (OSError, ValueError, RuntimeError):
        _refuse()


def _account_modules():
    import pwd
    import grp
    return pwd, grp


def _directory_error(reason):
    actions = {
        "directory_invalid": "Supply a physical directory and a trusted owner identity.",
        "directory_owner": "Choose an executable directory owned by the run owner.",
        "directory_other_write": "Remove other write access from the executable directory.",
        "group_not_private": "Remove group write access or use the owner's private group.",
        "group_unknown": "Restore readable, consistent account records or remove group write access.",
    }
    raise AegisValidationError(reason, code=reason, reason=reason, next_action=actions[reason]) from None


def _valid_number(value):
    return type(value) is int and value >= 0


def _account_name(value):
    return type(value) is str and bool(value) and not any(c in value for c in "\0\n\r:")


def _user_record(row):
    name, uid, gid = row.pw_name, row.pw_uid, row.pw_gid
    if not (_account_name(name) and _valid_number(uid) and _valid_number(gid)):
        _directory_error("group_unknown")
    return name, uid, gid


def _group_record(row):
    name, gid, members = row.gr_name, row.gr_gid, row.gr_mem
    if not (_account_name(name) and _valid_number(gid) and type(members) is list
            and all(_account_name(member) for member in members)):
        _directory_error("group_unknown")
    return name, gid, members


def _check_listing(rows, read_record, expected, *, primary_gid=None):
    """Require one exact match without name or ID aliases, even after a match."""
    if type(rows) is not list or not rows:
        _directory_error("group_unknown")
    found = shared = False
    for row in rows:
        record = read_record(row)
        if record[0] == expected[0] or record[1] == expected[1]:
            if found or record != expected:
                _directory_error("group_unknown")
            found = True
        elif primary_gid is not None and record[2] == primary_gid:
            shared = True
    if not found:
        _directory_error("group_unknown")
    return shared


def _check_private_group(owner_uid, gid):
    pwd, grp = _account_modules()
    owner = _user_record(pwd.getpwuid(owner_uid))
    if owner[1] != owner_uid:
        _directory_error("group_unknown")
    if owner[2] != gid:
        _directory_error("group_not_private")
    group = _group_record(grp.getgrgid(gid))
    if group[1] != gid:
        _directory_error("group_unknown")
    if group[0] != owner[0] or group[2]:
        _directory_error("group_not_private")

    shared = _check_listing(pwd.getpwall(), _user_record, owner, primary_gid=gid)
    _check_listing(grp.getgrall(), _group_record, group)
    if shared:
        _directory_error("group_not_private")


def check_executable_directory_write(info: os.stat_result, *, owner_uid: int) -> None:
    """Check write access to one POSIX program directory.

    Pass a fresh status of the directory held open by the caller. Supply the
    owner's user ID from a trusted source, never from the directory itself.
    None grants no permission for a file, script, scratch directory, state
    directory or chain of directories.

    The mode does not show an access control list. The caller must check it.
    A directory-service account sharing the primary group cannot be detected
    if a successful listing omits it.
    """
    if type(info) is not os.stat_result or not all(
            _valid_number(n) for n in (owner_uid, info.st_mode, info.st_uid, info.st_gid)):
        _directory_error("directory_invalid")
    mode = info.st_mode
    try:
        if mode != (stat.S_IFDIR | stat.S_IMODE(mode)):
            _directory_error("directory_invalid")
    except OverflowError:
        _directory_error("directory_invalid")
    if info.st_uid != owner_uid:
        _directory_error("directory_owner")
    if mode & stat.S_IWOTH:
        _directory_error("directory_other_write")
    if not mode & stat.S_IWGRP:
        return None
    try:
        _check_private_group(owner_uid, info.st_gid)
    except AegisValidationError:
        raise
    except (ImportError, OSError, LookupError, AttributeError, ValueError, OverflowError):
        _directory_error("group_unknown")
