# SPDX-License-Identifier: Apache-2.0
"""Descriptor-relative path facts. Callers supply the request's privacy policy."""
from contextvars import ContextVar
import errno
from functools import lru_cache
import os
from pathlib import Path, PurePath, PureWindowsPath
import stat

__all__ = [
    "PathRefusal", "PrivatePathError", "CapturedPolicyError", "SymlinkPathError", "ProofPathError",
    "MAX_INPUT_DEPTH", "MAX_INPUT_NODES", "MAX_SYMLINK_BYTES", "MAX_EVIDENCE_BYTES",
    "path_guard_context", "raise_global", "lexical_path", "reparse", "reference_mark",
    "directory_mark", "same_mark", "same_ancestors", "descriptor_capabilities", "reference_directory",
    "MAX_SYMLINK_HOPS", "GLOBAL", "ROW_UNKNOWN", "ABSENT", "QUARANTINE", "PUBLIC_LINK_HOLD",
    "disposition", "walk_error", "close_owned",
]

MAX_INPUT_DEPTH = 64
MAX_INPUT_NODES = 1048576
MAX_SYMLINK_BYTES = 4096
MAX_SYMLINK_HOPS = 40
GLOBAL, ROW_UNKNOWN, ABSENT, QUARANTINE = "global", "row_unknown", "absent", "quarantine"
PUBLIC_LINK_HOLD = "public symlink in stored path"
MAX_EVIDENCE_BYTES = 64 * 1024 * 1024
path_guard_context = ContextVar("hierarchy_path_guard", default=None)

_NEXT = {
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


class PathRefusal(ValueError):
    """Only fixed refusal text goes into messages and serialized results."""

    def __init__(self, code):
        if type(code) is not str or code not in _NEXT:
            raise ValueError("unknown path refusal code")
        self.code = code
        self.reason = "path refused: " + code.replace("_", " ")
        self.next_action = _NEXT[code]
        super().__init__(self.reason)

    def as_dict(self):
        return {"status": "refused", "reason": self.reason, "code": self.code,
                "next_action": self.next_action}


class PrivatePathError(PathRefusal):
    def __init__(self, path, code="private_path"):
        super().__init__(code)
        self.path = Path(path)


class CapturedPolicyError(PathRefusal):
    """The request can no longer rely on the captured policy."""


class SymlinkPathError(PathRefusal):
    def __init__(self, path):
        super().__init__("symlink_path")
        self.path = Path(path)


class ProofPathError(PathRefusal):
    """Proof failed without establishing a public path."""


def _fatal_path_error(error, guard=None):
    """Only explicit causes belong to this request. Ignore ambient exception context."""
    identity_error = getattr(guard, "identity_error", None)
    seen = set()
    for _ in range(MAX_INPUT_DEPTH):
        if error is None or id(error) in seen:
            return None
        seen.add(id(error))
        if isinstance(error, CapturedPolicyError) or error is identity_error:
            return error
        error = error.__cause__
    return CapturedPolicyError("failure_chain_limit")


def raise_global(error, *, operation=None, guard=None):
    """Preserve the first fatal failure across all work on the same request."""
    if operation is not None:
        guard = operation.path_guard
    elif guard is None:
        guard = path_guard_context.get()
    fatal = getattr(guard, "global_failure", None) or _fatal_path_error(error, guard)
    if fatal is not None:
        latch = getattr(guard, "latch_global", None)
        if latch is not None:
            fatal = latch(fatal)
        fatal.path_failure = True
        if operation is not None:
            operation.fail(fatal)
        raise fatal


def close_owned(descriptor, *, guard, pending=None):
    """Attempt release once, preserving fatal policy errors and the first close fault."""
    try:
        os.close(descriptor)
    except OSError as closing:
        raise_global(pending, guard=guard)
        raise_global(closing, guard=guard)
        closing.close_fault = True
        if isinstance(pending, OSError) and getattr(pending, "close_fault", False):
            raise pending
        raise
    raise_global(pending, guard=guard)


def lexical_path(value):
    path = value if isinstance(value, PurePath) else Path(value)
    if isinstance(path, PureWindowsPath) and path.anchor:
        drive = path.drive
        if not (len(drive) == 2 and drive[0].isascii() and drive[0].isalpha()
                and drive[1] == ":" and path.root == "\\"):
            raise PrivatePathError(path, "unsupported_anchor")
    return Path("/", *path.parts[1:]) if path.anchor == "//" else path


def reparse(info):
    return bool(getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


def reference_mark(info):
    # Windows may synthesize executable permissions from the pathname alone.
    return (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode), reparse(info), info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def directory_mark(info):
    return reference_mark(info)[:4]


def same_mark(left, right):
    """Readers tolerate missing identity fields. Proofs compare marks exactly."""
    return left[2:] == right[2:] and all(not a or not b or a == b for a, b in zip(left[:2], right[:2]))


def same_ancestors(left, right):
    return len(left) == len(right) and all(a[0] == b[0] and same_mark(a[1], b[1]) for a, b in zip(left, right))


def descriptor_capabilities():
    names = {function.__name__ for function in os.supports_dir_fd}
    return (hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_NONBLOCK")
            and {"open", "stat"} <= names)


def reference_directory(info, path):
    if stat.S_ISLNK(info.st_mode) or reparse(info):
        raise SymlinkPathError(path)
    if not stat.S_ISDIR(info.st_mode):
        raise NotADirectoryError(errno.ENOTDIR, None, str(path))


@lru_cache(maxsize=1)
def _symlink_reader():
    """Read one extra byte to detect growth without accepting a truncated target."""
    if os.name != "posix":
        return None
    try:
        import ctypes
        function = ctypes.CDLL(None, use_errno=True).readlinkat
    except (ImportError, AttributeError):
        return None
    function.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t)
    function.restype = ctypes.c_ssize_t

    def read(directory, name, size):
        if type(size) is not int or not 0 < size <= MAX_SYMLINK_BYTES:
            return None
        buffer = ctypes.create_string_buffer(size + 1)
        count = function(directory, os.fsencode(name), buffer, size + 1)
        return buffer.raw[:count] if count == size else None

    return read


def _open_directory(parent, name):
    return os.open(name, getattr(os, "O_PATH", 0) | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK,
                   dir_fd=parent)


def _proof_parent(path, *, guard):
    """Walk from the anchor, transferring only the last verified descriptor."""
    path = lexical_path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise PathRefusal("path_not_absolute")
    if not descriptor_capabilities():
        raise PathRefusal("descriptors_unsupported")
    guard.refuse(path)
    directory, pending = None, None
    marks = []
    current = Path(path.anchor)
    try:
        for component in path.parts:
            if directory is not None:
                current = current / component
                guard.refuse(current)
            before = os.stat(component, dir_fd=directory, follow_symlinks=False)
            guard.check_identity(current, before)
            reference_directory(before, current)
            previous = directory
            directory = _open_directory(previous, component)
            if previous is not None:
                close_owned(previous, guard=guard)
            info = os.fstat(directory)
            guard.check_identity(current, info)
            mark = directory_mark(info)
            if directory_mark(before) != mark:
                raise PathRefusal("ancestor_changed")
            marks.append((component, mark))
        result = directory, marks
        directory = None
        return result
    except BaseException as exc:
        pending = exc
        raise
    finally:
        if directory is not None:
            close_owned(directory, guard=guard, pending=pending)


def _admitted(path, guard):
    """Refuse a private name, and a final ".." that the walk to the parent would not see."""
    path = lexical_path(path)
    if ".." in path.parts:
        raise PathRefusal("path_not_absolute")
    guard.refuse(path)
    return path


def _proof_check(path, *, guard):
    """Inspect the final component without following it, even when it is a link."""
    path = _admitted(path, guard)
    directory, pending = None, None
    try:
        directory, ancestors = _proof_parent(path.parent, guard=guard)
        info = (os.stat(path.name, dir_fd=directory, follow_symlinks=False) if path.name
                else os.fstat(directory))
        guard.check_identity(path, info)
        if not info.st_ino or not all(mark[1] for _, mark in ancestors):
            raise PathRefusal("identity_unavailable")
        return info, ancestors
    except BaseException as exc:
        pending = exc
        raise
    finally:
        if directory is not None:
            close_owned(directory, guard=guard, pending=pending)


def _stable_link(guard, snapshot):
    """Compare a snapshot of _link_snapshot with a fresh walk from the root."""
    path, mark, ancestors = snapshot
    path = _admitted(path, guard)
    directory, pending = None, None
    try:
        directory, current = _proof_parent(path.parent, guard=guard)
        info = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        guard.check_identity(path, info)
        return ancestors == current and mark == reference_mark(info)
    except BaseException as exc:
        pending = exc
        raise
    finally:
        if directory is not None:
            close_owned(directory, guard=guard, pending=pending)


def _link_snapshot(guard, path):
    """Bind bounded link text to both the held parent and a fresh walk from the root."""
    path = _admitted(path, guard)
    directory, pending = None, None
    try:
        directory, ancestors = _proof_parent(path.parent, guard=guard)
        before = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        guard.check_identity(path, before)
        if not (stat.S_ISLNK(before.st_mode) and not reparse(before) and before.st_ino
                and all(mark[1] for _, mark in ancestors) and 0 < before.st_size <= MAX_SYMLINK_BYTES):
            raise PathRefusal("link_unprovable")
        read = _symlink_reader()
        if read is None:
            raise PathRefusal("link_reader_unavailable")
        raw = read(directory, path.name, before.st_size)
        if raw is None or len(raw) != before.st_size or b"\0" in raw:
            raise PathRefusal("link_changed")
        after = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        mark = reference_mark(before)
        if mark != reference_mark(after):
            raise PathRefusal("link_changed")
        snapshot = path, mark, ancestors
        if not _stable_link(guard, snapshot):
            raise PathRefusal("link_ancestry_changed")
        return raw, snapshot
    except BaseException as exc:
        pending = exc
        raise
    finally:
        if directory is not None:
            close_owned(directory, guard=guard, pending=pending)


class _ProofValue:
    def __init__(self, value):
        self.value = value


class _ProofFailure:
    def __init__(self, stage, error):
        self.stage, self.error = stage, error


class _ProvedChain:
    def __init__(self, guard, original, observations, links, directory=None, leaf=None, ancestors=()):
        self.guard, self.original = guard, original
        self.observations, self.links = tuple(observations), tuple(links)
        self.directory, self.leaf, self.valid = directory, leaf, True
        self.ancestors = ancestors
        self.leaf_outcome = None

    def proved(self, guard):
        if not self.valid or guard is not self.guard:
            return False
        result = _proof_operation(guard, "recheck", _proof_recheck, self)
        self.valid = isinstance(result, _ProofValue)
        return self.valid


class _LinkLookupFailure:
    """Only a final-leaf failure can carry an ordinary target error."""
    def __init__(self, error, proof, *, through=True):
        if not isinstance(proof, _ProvedChain):
            raise PathRefusal("chain_unproved")
        self.error, self.proof = error, proof
        self.through = through

    def proved(self, guard):
        return self.proof.proved(guard)


class _LeafLookup:
    leaf_refusal = False

    def __init__(self, kind, value, proof):
        self.kind, self.value, self.proof = kind, value, proof
        # Retain the raw lookup result, independently of consumer diagnostics.
        proof.leaf_outcome = (("present", value.st_dev, value.st_ino, value.st_mode,
                               stat.S_ISLNK(value.st_mode), reparse(value),
                               (value.st_dev, value.st_ino) in proof.guard.identities())
                              if kind == "present" else ("errno", value.errno))


class _HopBoundary:
    def __init__(self, stage):
        self.stage = stage


def disposition(error, *, guard, seam, path=None, inert=False, planned=None):
    """Sort a failure at its caller's seam. Even inert scope needs a public proof."""
    fatal = _fatal_path_error(error, guard)
    if fatal is not None:
        fatal.path_failure = error.path_failure = True
        return GLOBAL
    if isinstance(error, SymlinkPathError):
        error.path_failure = True
    if isinstance(error, (PrivatePathError, ProofPathError)):
        return QUARANTINE
    classified = getattr(error, "link_proof", None)
    if isinstance(error, SymlinkPathError) or classified is not None:
        guard.current()
        candidate = lexical_path(path if path is not None else
                                  classified[1] if classified is not None else error.path)
        if classified is None or classified[0] is not guard or classified[1] != candidate:
            if not isinstance(error, SymlinkPathError):
                return QUARANTINE
            classified = guard, candidate, _link_target(guard, error.path, candidate)
            error.link_proof = classified
        proof = classified[2]
        if not isinstance(proof, (_ProvedChain, _LinkLookupFailure)) or not proof.proved(guard):
            return QUARANTINE
        if isinstance(proof, _LinkLookupFailure) and proof.through and not (seam == "scope" and inert):
            # The caller owns this target errno, including on a second sorting.
            proof.error.link_proof = classified
            if error is proof.error:
                return GLOBAL
            raise proof.error from error
    if path is not None and seam in {"scope", "readiness", "trial", "consume"}:
        try:
            guard.refuse(path)
        except PrivatePathError:
            return QUARANTINE
    if seam in {"check", "scope-check"} and isinstance(error, OSError) and error.errno in {errno.ENOENT, errno.ENOTDIR}:
        return ABSENT
    if seam == "exists" and isinstance(error, FileNotFoundError):
        return ABSENT
    if seam == "scope" and inert:
        return ABSENT
    if planned is not None and isinstance(error, SymlinkPathError) and planned():
        return PUBLIC_LINK_HOLD
    if seam == "trial" and isinstance(error, (ValueError, TypeError, KeyError)):
        return ROW_UNKNOWN
    return GLOBAL


def walk_error(error, path, *, guard, seam, anchored=True):
    """Raise the diagnostic for this seam, preserving the original failure as its cause."""
    raise_global(error, guard=guard)
    error.path_failure = True
    classified = getattr(error, "link_proof", None)
    if classified is not None and isinstance(classified[2], _ProofFailure):
        failure = classified[2].error
        if (classified[2].stage in {"prefix ancestor", "hop target", "traversal prefix",
                                    "post-traversal", "suffix ancestor"}
                and not (isinstance(error, SymlinkPathError) and error.path == classified[1])
                and isinstance(failure, OSError) and failure.errno is not None
                and failure.errno not in {errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP}):
            refused = ProofPathError("link_proof_failed")
            refused.path_failure = True
            raise refused from error
    mapped = _seam_error(error, path, seam=seam, anchored=anchored)
    if mapped is error:
        raise error
    raise mapped from error


def _seam_error(error, path, *, seam, anchored):
    """A changed diagnostic must not carry the previous object's cached proof."""
    if seam == "ancestors" and isinstance(error, SymlinkPathError):
        return PathRefusal("parent_not_directory")
    if (not isinstance(error, OSError) or seam != "lock" and error.errno is None
            or seam not in {"lock", "link"} and error.filename is None):
        return error
    if seam == "parent-check" and error.errno == errno.ELOOP:
        return SymlinkPathError(path)
    if seam == "lock" and error.errno is None:
        return PathRefusal("lock_unavailable")
    filename = error.filename
    if seam in {"check", "exists", "lock", "link"}:
        filename = str(path)
    elif seam in {"parent", "parent-check"}:
        component = Path(filename) if filename is not None else Path(path)
        filename = component.name or component.anchor
    elif seam in {"read", "members", "ancestors"} and not anchored and error.errno == errno.ENOTDIR:
        return PathRefusal("parent_not_directory")
    message = (os.strerror(error.errno) if error.errno is not None and (seam == "lock" or error.strerror is None)
               else error.strerror)
    if filename == error.filename and message == error.strerror and seam != "lock":
        return error
    mapped = type(error)(error.errno, message, filename)
    mapped.path_failure = True
    return mapped


def _proof_operation(guard, stage, action, /, *args, **kwargs):
    """The sole proof exception boundary: no errno can turn a proof into absence."""
    value = None
    try:
        if action is close_owned:
            # A latched policy refusal cannot prevent release of an owned handle.
            value = action(*args, **kwargs)
            guard.current()
            return _ProofValue(value)
        guard.current()
        value = action(*args, **kwargs)
        return _ProofValue(value)
    except Exception as exc:
        if isinstance(value, _ProvedChain) and value.directory is not None:
            descriptor, value.directory = value.directory, None
            try:
                close_owned(descriptor, guard=guard, pending=exc)
            except Exception as closing:
                raise_global(exc, guard=guard)
                exc = closing
        raise_global(exc, guard=guard)
        return _ProofFailure(stage, exc)


def _final_leaf_lookup(proof):
    """The sole target boundary, accessible only with a complete parent-chain proof."""
    if not isinstance(proof, _ProvedChain) or not proof.valid or proof.directory is None:
        raise PathRefusal("chain_unproved")
    proof.guard.current()
    try:
        proof.guard.refuse(proof.leaf)
        info = os.stat(proof.leaf.name, dir_fd=proof.directory, follow_symlinks=False)
        return _LeafLookup("present", info, proof)
    except Exception as exc:
        raise_global(exc, guard=proof.guard)
        if isinstance(exc, (FileNotFoundError, NotADirectoryError)):
            return _LeafLookup("absent", exc, proof)
        if not isinstance(exc, OSError):
            return _ProofFailure("final leaf", exc)
        try:
            walk_error(exc, proof.original, guard=proof.guard, seam="link")
        except OSError as mapped:
            result = _LeafLookup("error", mapped, proof)
            result.leaf_refusal = True
            return result


def _proof_link(guard, path, observed):
    raw, snapshot = _link_snapshot(guard, path)
    if snapshot[1] != reference_mark(observed):
        raise PathRefusal("link_changed")
    return raw, snapshot


def _proof_token(guard, original, leaf, observations, links):
    directory, pending = None, None
    try:
        directory, ancestors = _proof_parent(leaf.parent, guard=guard)
        proof = _ProvedChain(guard, original, observations, links, directory, leaf, ancestors)
        _proof_recheck(proof)
        directory = None
        return proof
    except BaseException as exc:
        pending = exc
        raise
    finally:
        if directory is not None:
            close_owned(directory, guard=guard, pending=pending)


def _charge(remaining, path):
    remaining -= len(path.parent.parts) + 1
    if remaining < 0:
        raise PathRefusal("chain_limit")
    return remaining


def _proof_recheck(proof):
    remaining = MAX_INPUT_NODES - len(proof.ancestors)
    if remaining < 0:
        raise PathRefusal("chain_limit")
    opened, cursor = {}, None
    for component, mark in proof.ancestors:
        cursor = Path(component) if cursor is None else cursor / component
        opened[cursor] = mark
    for path, mark, ancestors, directory in proof.observations:
        remaining = _charge(remaining, path)
        # Compare with the opened chain too. A swapped parent may already have
        # been put back by the time the next walk sees it.
        ancestor_path = None
        for component, ancestor_mark in ancestors:
            ancestor_path = Path(component) if ancestor_path is None else ancestor_path / component
            if ancestor_path in opened and opened[ancestor_path] != ancestor_mark:
                raise PathRefusal("chain_changed")
        if directory and path in opened and opened[path] != mark:
            raise PathRefusal("chain_changed")
        info, current = _proof_check(path, guard=proof.guard)
        if mark != (directory_mark(info) if directory else reference_mark(info)) or ancestors != current:
            raise PathRefusal("chain_changed")
    for snapshot in proof.links:
        remaining = _charge(remaining, snapshot[0])
        if not _stable_link(proof.guard, snapshot):
            raise PathRefusal("link_changed")
    if proof.leaf is not None:
        _recheck_final_witness(proof)
    return True


def _recheck_final_witness(proof):
    """Re-open the captured parent chain and repeat its no-follow leaf lookup."""
    directory, pending = None, None
    try:
        directory, current = _proof_parent(proof.leaf.parent, guard=proof.guard)
        if current != proof.ancestors:
            raise PathRefusal("chain_changed")
        if proof.directory is not None:
            info = os.fstat(proof.directory)
            proof.guard.check_identity(proof.leaf.parent, info)
            if directory_mark(info) != current[-1][1]:
                raise PathRefusal("chain_changed")
        if proof.leaf_outcome is not None:
            fresh = _ProvedChain(proof.guard, proof.original, (), (), directory, proof.leaf, current)
            result = _final_leaf_lookup(fresh)
            if not isinstance(result, _LeafLookup) or fresh.leaf_outcome != proof.leaf_outcome:
                raise PathRefusal("chain_changed")
    except BaseException as exc:
        pending = exc
        raise
    finally:
        if directory is not None:
            close_owned(directory, guard=proof.guard, pending=pending)


def _lookup_chain_leaf(guard, candidate, value, observations, links, stage):
    """Capture, use and release the complete parent proof for one final lookup."""
    token = _proof_operation(guard, stage, _proof_token, guard, candidate, value, observations, links)
    if isinstance(token, _ProofFailure):
        return token
    proof = token.value
    try:
        result = _final_leaf_lookup(proof)
    finally:
        cleanup = _proof_operation(guard, "cleanup", close_owned, proof.directory, guard=guard)
        proof.directory = None
    return cleanup if isinstance(cleanup, _ProofFailure) else result


def _resolve_public_chain(guard, path, candidate):
    if not descriptor_capabilities():
        raise PathRefusal("descriptors_unsupported")
    path, candidate = lexical_path(path), lexical_path(candidate)
    through = path != candidate
    pending, cursor = list(candidate.parts[1:]), Path(candidate.anchor)
    observations, links = [], []
    remaining, hops, seen_link = MAX_INPUT_NODES, 0, False

    def checked(stage, action, *args, **kwargs):
        return _proof_operation(guard, stage, action, *args, **kwargs)

    def observe(value, info, ancestors):
        is_directory = stat.S_ISDIR(info.st_mode)
        mark = directory_mark(info) if is_directory else reference_mark(info)
        observations.append((value, mark, ancestors, is_directory))

    while pending:
        component = pending.pop(0)
        if isinstance(component, _HopBoundary):
            remaining = _charge(remaining, cursor)
            result = checked(component.stage, _proof_check, cursor, guard=guard)
            if isinstance(result, _ProofFailure):
                return result
            info, ancestors = result.value
            if any(isinstance(item, str) for item in pending):
                reference_directory(info, cursor)
            observe(cursor, info, ancestors)
            continue
        if component == "..":
            for stage, value in (("traversal prefix", cursor), ("post-traversal", cursor.parent)):
                remaining = _charge(remaining, value)
                result = checked(stage, _proof_check, value, guard=guard)
                if isinstance(result, _ProofFailure):
                    return result
                info, ancestors = result.value
                reference_directory(info, value)
                observe(value, info, ancestors)
            cursor = cursor.parent
            continue
        value = cursor / component
        boundary = pending[0] if pending and isinstance(pending[0], _HopBoundary) else None
        # Boundaries recheck proof components; only remaining pathname parts
        # determine whether this is the leaf under the last proved parent.
        final = not any(isinstance(item, str) for item in pending)
        stage = (boundary.stage if boundary else
                 "traversal prefix" if pending and pending[0] == ".." else
                 "suffix ancestor" if seen_link else "prefix ancestor")
        remaining = _charge(remaining, value)
        if final:
            result = _lookup_chain_leaf(guard, candidate, value, observations, links, stage)
            if isinstance(result, _ProofFailure):
                return result
            proof = result.proof
            if result.kind != "present":
                return _LinkLookupFailure(result.value, proof, through=through) if result.leaf_refusal else proof
            info = result.value
            identity = checked("final identity", guard.check_identity, value, info)
            if isinstance(identity, _ProofFailure):
                return identity
            # The parent is closed. Keep its proved ancestry instead of looking it up again.
            ancestors = proof.ancestors
        else:
            result = checked(stage, _proof_check, value, guard=guard)
            if isinstance(result, _ProofFailure):
                return result
            info, ancestors = result.value
        observe(value, info, ancestors)
        if stat.S_ISLNK(info.st_mode) or reparse(info):
            hops += 1
            if hops > MAX_SYMLINK_HOPS:
                raise PathRefusal("chain_limit")
            captured = checked("link", _proof_link, guard, value, info)
            if isinstance(captured, _ProofFailure):
                return captured
            raw, snapshot = captured.value
            suffix = sum(len(item) + 1 for item in pending if isinstance(item, str))
            if len(os.fspath(value.parent)) + len(raw) + suffix + 2 > MAX_INPUT_NODES:
                raise PathRefusal("chain_limit")
            links.append(snapshot)
            target = lexical_path(value.parent / os.fsdecode(raw))
            destination = "direct-leaf destination" if not through and value == path else "hop target"
            pending = list(target.parts[1:]) + [_HopBoundary(destination)] + pending
            cursor, seen_link = Path(target.anchor), True
            continue
        if not final:
            reference_directory(info, value)
        cursor = value
        if final:
            return proof
    return _ProvedChain(guard, candidate, observations, links)


def _link_target(guard, path, candidate):
    result = _proof_operation(guard, "chain", _resolve_public_chain, guard, path, candidate)
    if isinstance(result, _ProofFailure):
        return result
    return result.value
