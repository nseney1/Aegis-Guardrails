"""Startup-pinned manager configuration and explicit owner SSH-commit approval.

Only public signer material is read. No key, agent, signing or shell execution is
used. Writable same-user configuration is not a native host security boundary.
"""
from __future__ import annotations

import errno
import hashlib
import os
import re
import stat
import sys
import tempfile
from pathlib import Path

from aegis_core import approval_shape as _approval_shape, gitsafe, pathlookup
from aegis_core.atomicio import create_private_file
from aegis_core.config import manager_registration_env
from aegis_core.manager_policy import ManagerError, canonical, digest
from aegis_core.manager_store import ManagerStore, in_git_worktree, resolve_placement_path
from aegis_core.primitives import strict_loads
from aegis_core.storage_confined import ConfinedFileError, open_directory

__all__ = ["initialize", "load_config", "public_file", "verify_owner"]
_KEYS = {"schema", "workspace_id", "control_root", "store_root", "trusted_signers", "trusted_signers_digest"}
_TOKEN = re.compile(r"[a-z][a-z0-9_.-]{0,63}\Z")
_OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_OWNER_LINE = re.compile(r"^Aegis-Manager-Approve: ([0-9a-f]{64})$", re.MULTILINE)
_PUBLIC_FILE_CAP = 65536


class _Binding:
    """One spelling, its physical leaf, and the ancestor identity selected with it."""

    __slots__ = ("spelling", "physical", "ancestors", "unsafe_code", "repository_code")

    def __init__(self, spelling, physical, ancestors, unsafe_code, repository_code):
        self.spelling = spelling
        self.physical = physical
        self.ancestors = ancestors
        self.unsafe_code = unsafe_code
        self.repository_code = repository_code


def _checked_spelling(value, unsafe_code):
    if not isinstance(value, (str, os.PathLike)):
        raise ManagerError(unsafe_code)
    raw = os.fspath(value)
    if not isinstance(raw, str) or "\x00" in raw or not os.path.isabs(raw) or os.path.normpath(raw) != raw:
        raise ManagerError(unsafe_code)
    spelling = Path(raw)
    if spelling.parent == spelling:
        raise ManagerError(unsafe_code)
    return spelling


def _reserved_git(path):
    return any(part.split(":")[0].rstrip(". ").casefold() == ".git" for part in path.parts)


def _store_lstat(path):
    """Same spelling the placement helper stats, so its metadata seam stays live."""
    return sys.modules["aegis_core.manager_store"].os.lstat(path)


def _one_lstat(path, unsafe_code):
    try:
        return os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except (OSError, ValueError) as exc:
        raise ManagerError(unsafe_code) from exc


def _path_identity(path, unsafe_code):
    info = _one_lstat(path, unsafe_code)
    if info is None:
        return None
    if stat.S_ISLNK(info.st_mode):
        try:
            link = os.fsdecode(os.readlink(path))
        except (OSError, ValueError) as exc:
            raise ManagerError(unsafe_code) from exc
        return ("link", info.st_dev, info.st_ino, link)
    if not stat.S_ISDIR(info.st_mode):
        raise ManagerError(unsafe_code)
    return ("dir", info.st_dev, info.st_ino)


def _leaf_info(path, unsafe_code):
    info = _one_lstat(path, unsafe_code)
    try:
        _store_lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        pass
    except (OSError, ValueError) as exc:
        raise ManagerError(unsafe_code) from exc
    if info is None:
        info = _one_lstat(path, unsafe_code)
    return info


def _refuse_leaf_link(path, unsafe_code):
    parent = None if path.parent == path else path.parent
    before = _path_identity(parent, unsafe_code) if parent is not None else None
    info = _leaf_info(path, unsafe_code)
    if info is not None and stat.S_ISLNK(info.st_mode):
        raise ManagerError(unsafe_code)
    if parent is not None and _path_identity(parent, unsafe_code) != before:
        raise ManagerError(unsafe_code)


def _physical_leaf(path, unsafe_code):
    """Resolve the parent once and keep the caller's leaf name unfollowed."""
    parent = path.parent
    if parent == path:
        return resolve_placement_path(path, unsafe_code=unsafe_code)
    before = _path_identity(parent, unsafe_code)
    resolved = resolve_placement_path(parent, unsafe_code=unsafe_code)
    if _path_identity(parent, unsafe_code) != before:
        raise ManagerError(unsafe_code)
    return resolved / path.name


def _split_existing(path, unsafe_code):
    missing = []
    current = path
    while True:
        info = _one_lstat(current, unsafe_code)
        if info is None:
            if current.parent == current:
                raise ManagerError(unsafe_code)
            missing.append(current.name)
            current = current.parent
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise ManagerError(unsafe_code)
        return current, tuple(reversed(missing))


def _ancestor_identity(parent, unsafe_code):
    chain = []
    current = parent
    while True:
        info = os.lstat(current)
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
            raise ManagerError(unsafe_code)
        chain.append((info.st_dev, info.st_ino))
        if current.parent == current:
            break
        current = current.parent
    chain.reverse()
    return tuple(chain)


def _in_repository(prefix, unsafe_code):
    before = _path_identity(prefix, unsafe_code)
    found = in_git_worktree(prefix, unsafe_code=unsafe_code)
    if _path_identity(prefix, unsafe_code) != before:
        raise ManagerError(unsafe_code)
    return found


def _bind(value, *, unsafe_code="unsafe_config", repository_code=None, creating=False):
    """Select one physical leaf and its ancestor identity. Later reads reuse it."""
    spelling = _checked_spelling(value, unsafe_code)
    if repository_code is not None and _reserved_git(spelling):
        raise ManagerError(repository_code)
    _refuse_leaf_link(spelling, unsafe_code)
    physical = _physical_leaf(spelling, unsafe_code)
    prefix, missing = _split_existing(physical.parent, unsafe_code)
    if repository_code is not None and _in_repository(prefix, unsafe_code):
        raise ManagerError(repository_code)
    if missing and not creating:
        raise ManagerError("config_unavailable")
    try:
        approved = _ancestor_identity(prefix, unsafe_code)
    except OSError as exc:
        disappeared = exc.errno == errno.ENOENT or isinstance(exc, FileNotFoundError)
        code = "config_unavailable" if disappeared and not creating else unsafe_code
        raise ManagerError(code) from exc
    return _Binding(spelling, physical, approved, unsafe_code, repository_code)


def _path(value, *, unsafe_code="unsafe_config", repository_code=None):
    return _bind(value, unsafe_code=unsafe_code, repository_code=repository_code, creating=True).physical


def _still(bound):
    if _physical_leaf(bound.spelling, bound.unsafe_code) != bound.physical:
        raise ManagerError(bound.unsafe_code)
    prefix, _missing = _split_existing(bound.physical.parent, bound.unsafe_code)
    if bound.repository_code is not None and _in_repository(prefix, bound.unsafe_code):
        raise ManagerError(bound.repository_code)


def _read_leaf(fd, private):
    try:
        with os.fdopen(fd, "rb", closefd=False) as stream:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > _PUBLIC_FILE_CAP:
                raise ManagerError("unsafe_config")
            if private and os.name == "posix" and info.st_mode & 0o077:
                raise ManagerError("unsafe_config")
            raw = stream.read(_PUBLIC_FILE_CAP + 1)
            if len(raw) > _PUBLIC_FILE_CAP:
                raise ManagerError("unsafe_config")
            return raw, (info.st_dev, info.st_ino)
    finally:
        os.close(fd)


def _refusal(exc):
    if isinstance(exc, ConfinedFileError):
        unsafe = exc.reason in {"unsafe", "changed", "too_large", "invalid_path"}
    else:
        unsafe = exc.errno in {errno.ELOOP, errno.ENOTDIR}
    raise ManagerError("unsafe_config" if unsafe else "config_unavailable") from exc


def _confirm_held(parent, physical, spelling, identity, repository_code):
    parent.check()
    if _physical_leaf(spelling, "unsafe_config") != physical:
        raise ManagerError("unsafe_config")
    try:
        info = os.lstat(spelling)
    except (OSError, ValueError) as exc:
        raise ManagerError("unsafe_config") from exc
    linked = stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
    if linked or (info.st_dev, info.st_ino) != identity:
        raise ManagerError("unsafe_config")
    held = os.stat(physical.name, dir_fd=parent.fd, follow_symlinks=False)
    if not stat.S_ISREG(held.st_mode) or held.st_nlink != 1 or (held.st_dev, held.st_ino) != identity:
        raise ManagerError("unsafe_config")
    if repository_code is not None and _in_repository(physical.parent, "unsafe_config"):
        raise ManagerError(repository_code)


def public_file(value, *, private=False, repository_code=None, bound=None):
    """Bounded regular-file read, refusing links and nonprivate config bytes."""
    if bound is None:
        bound = _bind(value, repository_code=repository_code, creating=False)
    spelling, physical, approved = bound.spelling, bound.physical, bound.ancestors
    parent = None
    completed = False
    try:
        if os.name == "nt":
            # Windows keeps the bounded portable read and does not hold the parent.
            leaf_name, leaf_dir = str(physical), None
        else:
            parent = open_directory(os.open, physical.parent, retain_ancestors=True)
            if tuple(item[:2] for item in parent.observations) != approved:
                raise ManagerError("unsafe_config")
            leaf_name, leaf_dir = physical.name, parent.fd
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        if leaf_dir is not None:
            flags |= getattr(os, "O_CLOEXEC", 0)
        extra = {} if leaf_dir is None else {"dir_fd": leaf_dir}
        raw, identity = _read_leaf(os.open(leaf_name, flags, **extra), private)
        if parent is not None:
            _confirm_held(parent, physical, spelling, identity, repository_code)
        completed = True
        return raw
    except (ConfinedFileError, OSError) as exc:
        _refusal(exc)
    finally:
        if parent is not None:
            try:
                parent.close()
            except ConfinedFileError as exc:
                if completed:
                    _refusal(exc)


@gitsafe.scrubbed()
def load_config(path, expected_digest=None):
    config_bound = _bind(path, repository_code="config_in_repository")
    raw = public_file(config_bound.spelling, private=True, repository_code="config_in_repository",
                      bound=config_bound)
    fingerprint = hashlib.sha256(raw).hexdigest()
    if expected_digest is not None and fingerprint != expected_digest:
        raise ManagerError("config_mismatch")
    try:
        config = strict_loads(raw)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ManagerError("invalid_config") from exc
    if type(config) is not dict or set(config) != _KEYS or config["schema"] != "aegis.manager-config/v1":
        raise ManagerError("invalid_config")
    if type(config["workspace_id"]) is not str or not _TOKEN.fullmatch(config["workspace_id"]):
        raise ManagerError("invalid_config")
    config["control_root"] = str(_path(config["control_root"]))
    config["store_root"] = str(_path(config["store_root"], unsafe_code="unsafe_store",
                                     repository_code="store_in_worktree"))
    signer_bound = _bind(config["trusted_signers"], repository_code="trust_root_in_repository")
    signers = public_file(signer_bound.spelling, repository_code="trust_root_in_repository", bound=signer_bound)
    if hashlib.sha256(signers).hexdigest() != config["trusted_signers_digest"]:
        raise ManagerError("trust_root_changed")
    config["trusted_signers"] = str(signer_bound.physical)
    return config, fingerprint


@gitsafe.scrubbed()
def initialize(config_path, *, workspace_id, control_root, store_root, trusted_signers):
    """Prepare one draft manager registration; this neither approves nor activates it."""
    config_bound = _bind(config_path, repository_code="config_in_repository", creating=True)
    signer_bound = _bind(trusted_signers, repository_code="trust_root_in_repository")
    config_spelling = config_bound.spelling
    control = _path(control_root)
    store = _path(store_root, unsafe_code="unsafe_store", repository_code="store_in_worktree")
    if type(workspace_id) is not str or not _TOKEN.fullmatch(workspace_id):
        raise ManagerError("invalid_workspace_id")
    if gitsafe.toplevel(control) != control or gitsafe.common_dir(control) is None:
        raise ManagerError("invalid_control_repository")
    raw_signers = public_file(signer_bound.spelling, repository_code="trust_root_in_repository",
                              bound=signer_bound)
    if not raw_signers.strip():
        raise ManagerError("invalid_trust_root")
    config = {"schema": "aegis.manager-config/v1", "workspace_id": workspace_id,
              "control_root": str(control), "store_root": str(store),
              "trusted_signers": str(signer_bound.physical),
              "trusted_signers_digest": hashlib.sha256(raw_signers).hexdigest()}
    raw = canonical(config)
    fingerprint = hashlib.sha256(raw).hexdigest()
    audit = ManagerStore(store, forbidden_roots=(control,))

    def create(rows):
        if config_spelling.exists() and public_file(
                config_spelling, private=True, repository_code="config_in_repository",
                bound=config_bound) != raw:
            raise ManagerError("already_initialized")
        if rows:
            matched = len(rows) == 1 and rows[0].get("kind") == "init" and rows[0].get("config_digest") == fingerprint
            if not matched:
                raise ManagerError("already_initialized")
            if not config_spelling.exists():
                _still(config_bound)
                config_bound.physical.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                _still(config_bound)
                if not create_private_file(config_bound.physical, raw):
                    raise ManagerError("already_initialized")
            return None, None
        _still(config_bound)
        config_bound.physical.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        _still(config_bound)
        if not config_spelling.exists() and not create_private_file(config_bound.physical, raw):
            raise ManagerError("already_initialized")
        return ({"kind": "init", "workspace_id": workspace_id, "config_digest": fingerprint}, None)

    audit.transaction(create)
    if _physical_leaf(config_spelling, "unsafe_config") != config_bound.physical:
        raise ManagerError("unsafe_config")
    return {"status": "prepared", "policy_approval": "draft", "fitness_credit": 0,
            "config_digest": fingerprint, "registration": {"aegis-manager": {
                "command": sys.executable, "args": ["-I", "-m", "aegis_mcp"],
                "env": manager_registration_env(config_bound.physical, fingerprint)}}}


@gitsafe.scrubbed()
def verify_owner(config, statement, approval):
    """Verify an owner commit trailer binding the entire domain-separated statement."""
    if type(approval) is not dict or set(approval) != {"statement", "commit"} \
            or approval["statement"] != statement:
        raise ManagerError("approval_mismatch")
    oid = approval["commit"]
    if type(oid) is not str or not _OID.fullmatch(oid):
        raise ManagerError("invalid_owner_signature")
    control = Path(config["control_root"])
    program = pathlookup.which("ssh-keygen", outside=control)
    if program is None:
        raise ManagerError("signature_verifier_unavailable")
    raw_signers = public_file(config["trusted_signers"], repository_code="trust_root_in_repository")
    if hashlib.sha256(raw_signers).hexdigest() != config["trusted_signers_digest"]:
        raise ManagerError("trust_root_changed")
    with tempfile.TemporaryDirectory(prefix="aegis-manager-signers-") as directory:
        signers = Path(directory) / "allowed_signers"
        if not create_private_file(signers, raw_signers):
            raise ManagerError("invalid_owner_signature")
        result = gitsafe.run(["-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile=" + str(signers),
                              "-c", "gpg.ssh.program=" + program, "log", "-1", "--format=%G?%n%GS%n%B", oid],
                             control, timeout=5)
    lines = result.stdout.decode("utf-8", "replace").split("\n", 2)
    message = lines[2] if len(lines) == 3 else ""
    trailers = [] if _approval_shape.bounds_refusal(message) else _OWNER_LINE.findall(message)
    if result.returncode or len(lines) < 3 or lines[:2] != ["G", "owner"] or trailers != [digest(statement)] \
            or _approval_shape.refusal(message, _OWNER_LINE, "Aegis-Manager-Approve"):
        raise ManagerError("invalid_owner_signature")
    return {"state": "owner_signature_verified", "approval_commit": oid,
            "statement_digest": digest(statement), "signers_digest": config["trusted_signers_digest"]}
