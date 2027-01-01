# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Select an approved environment for a start or inspect a historical check.

The owner supplies a trusted approval independently of the files seen at start.
Resolve once per run and keep the result for all children. The exclusive lock
never waits. The result describes this moment only. TA-4g and TA-4g-python-start
bind the actual start, including interpreter and bytecode handling.

Measurement does not report folder modes inside the four packages. We check
folders down to the site folder, not below it. The private install folder keeps
other users out.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import re
import stat
from typing import NamedTuple, Optional, Tuple

from aegis_core.gitops_rows import encoded
from aegis_core.kernel_identity import IdentityError, descriptor_supported, owner_directory_lock
from aegis_core.primitives import json_preflight, strict_loads
from aegis_core.storage_confined import ConfinedFile, ConfinedFileError, open_directory
from aegis_core.team_install_files import (
    MAX_DEPTH, MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_BYTES, PACKAGES,
    InstallRefusal, PackageFile, compare, measure,
)

__all__ = (
    "CheckRefusal", "Target", "resolve_current", "Request", "Lease", "Census",
    "Facts", "Decision", "read_check",
)

MAX_CHECK_BYTES = 16 * 1024 * 1024
MAX_ABSENT = 128
MAX_LEASES = 1024
MAX_CHECK_ITEMS = 8192
MAX_CHECK_DEPTH = 12
MAX_CHECK_NODES = 200000
MAX_CHECK_STRING = 4096
MAX_CHECK_ATOM = 20

_RESERVED = ("check.json", "switch.json", "current", ".next")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_PART = re.compile(r"[A-Za-z0-9._-]{1,255}")
_SHA = re.compile(r"[0-9a-f]{64}")
_NONCE = re.compile(r"[0-9a-f]{32}")


class CheckRefusal(InstallRefusal):
    """A fixed reason and action, with at most an approved relative place."""

    actions = dict(InstallRefusal.actions, **{
        "capability_missing": "Use Linux storage with descriptor operations, directory locking and sync.",
        "unsafe_root": "Use physical folders of the owner, the install folder with mode 700 and the environments made with umask 022, then retry.",
        "busy": "Wait for the holder to finish and retry.",
        "lock_unavailable": "Restore directory locking before retrying.",
        "record_io": "Inspect the saved state, restore storage and run a fresh check.",
        "record_missing": "Run check for the intended pair.",
        "record_invalid": "Preserve the evidence and restore the trusted control record before checking again.",
        "stage_present": "Inspect the unexpected entry and have its owner clear the conflict before checking.",
        "target_present": "Resolve the named target conflict and check again.",
        "target_unreadable": "Restore access to the target and check again.",
        "facts_unavailable": "Restore local mount and resolver observations and check again.",
        "facts_changed": "Review the changed host settings and run a fresh check.",
        "lease_unavailable": "Restore the lease reader and run a fresh check.",
        "lease_invalid": "Obtain a complete typed lease census and check again.",
        "lease_blocked": "Wait for the named operation to finish and check again.",
        "lease_stale": "Refresh the named lease evidence and check again.",
        "stale_pass": "Run a new check for this exact request.",
        "newer_state": "Use the journal-aware version to inspect and recover the installation.",
        "request_invalid": "Supply approved installed targets in the documented form.",
        "wrong_link": "Inspect the physical environments and select the installation with the approved current link.",
        "unexpected_write": "Prepare a new environment with the approved file permissions, for example with umask 022.",
        "mode_changed": "Prepare a new environment with the approved modes.",
        "bytes_changed": "Check the approved package and prepare a matching environment.",
        "binding_changed": "Verify the physical environments and run a new check.",
        "evidence_limit": "Use a smaller approved installation and bounded evidence.",
    })


class Target(NamedTuple):
    """An environment and the approved installed package at its relative site."""

    env: str
    site: str
    digest: str
    files: Tuple[PackageFile, ...]


class Request(NamedTuple):
    old: Target
    new: Target
    absent: Tuple[str, ...]
    back_of: Optional[str]


class Lease(NamedTuple):
    record: str
    kind: str
    state: str
    revision: int
    env: str
    binding: str


class Census(NamedTuple):
    complete: bool
    rows: Tuple[Lease, ...]


class Facts(NamedTuple):
    device: int
    mount_id: int
    mount_hash: str
    resolver_hash: str


class Decision(NamedTuple):
    status: str
    token: Optional[str]
    reason: str
    place: str
    next_action: str


def _refuse(reason, place=""):
    raise CheckRefusal(reason, place) from None


def _valid_name(name):
    return (type(name) is str and len(name) <= 64 and _NAME.fullmatch(name)
            and name not in _RESERVED)


def _valid_sha(value):
    return type(value) is str and len(value) == 64 and _SHA.fullmatch(value)


def _valid_file(row):
    if (type(row) is not PackageFile or len(row) != 4 or type(row.name) is not str
            or len(row.name) > MAX_DEPTH * 256 - 1 or not _valid_sha(row.sha256)
            or type(row.mode) is not int or not 0 <= row.mode <= 0o7777
            or type(row.size) is not int or not 0 <= row.size <= MAX_FILE_BYTES):
        return False
    parts = row.name.split("/", MAX_DEPTH)
    return (2 <= len(parts) <= MAX_DEPTH and parts[0] in PACKAGES
            and all(part not in (".", "..", "__pycache__") and _PART.fullmatch(part)
                    for part in parts))


def _validate(expected):
    if (type(expected) is not Target or len(expected) != 4 or not _valid_name(expected.env)
            or type(expected.site) is not str or len(expected.site) > 512
            or not _valid_sha(expected.digest) or type(expected.files) is not tuple
            or not expected.files):
        _refuse("request_invalid")
    if len(expected.files) > MAX_FILES:
        _refuse("evidence_limit")
    site = expected.site.split("/", 8)
    if len(site) > 8 or not all(_valid_name(part) for part in site):
        _refuse("request_invalid")
    previous, total = "", 0
    for row in expected.files:
        if not _valid_file(row) or row.name <= previous:
            _refuse("request_invalid")
        previous = row.name
        total += row.size
        if total > MAX_TOTAL_BYTES:
            _refuse("evidence_limit")


def _ready(root) -> None:
    if not descriptor_supported() or os.readlink not in os.supports_dir_fd:
        _refuse("capability_missing")
    if (not isinstance(root, Path) or root.anchor != "/" or len(root.parts) > 128
            or ".." in root.parts or sum(map(len, root.parts)) > 4096 or "\x00" in str(root)):
        _refuse("unsafe_root")
    try:
        if len(os.fsencode(root)) > 4096:
            _refuse("unsafe_root")
    except UnicodeError:
        _refuse("unsafe_root")


def _check_path(root, target):
    try:
        full = root / target.env / target.site
        if len(full.parts) > 128 or len(os.fsencode(full)) > 4096:
            _refuse("evidence_limit")
    except UnicodeError:
        _refuse("unsafe_root")


@contextmanager
def _opened(root, components=()):
    folder = open_directory(None, root, components=components, retain_ancestors=True)
    success = False
    try:
        yield folder
        success = True
    finally:
        try:
            folder.close()
        except (ConfinedFileError, OSError):
            if success:
                _refuse("record_io")


def _check_switch(held):
    try:
        os.stat("switch.json", dir_fd=held.fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    except OSError:
        _refuse("record_io")
    _refuse("newer_state")


@contextmanager
def _locked(root):
    try:
        with _opened(root) as held:
            _, _, owner, mode = held.observations[-1]
            if owner != os.geteuid() or mode & 0o7077:
                _refuse("unsafe_root")
            with owner_directory_lock(held.fd):
                held.check()
                _check_switch(held)
                yield held
                held.check()
    except IdentityError as error:
        reasons = {"unsupported": "capability_missing", "locked": "busy"}
        _refuse(reasons.get(error.reason, "lock_unavailable"))
    except (ConfinedFileError, OSError):
        _refuse("unsafe_root")


def _check_link(held, target):
    try:
        text = os.readlink("current", dir_fd=held.fd)
    except OSError:
        _refuse("wrong_link", "current")
    if text != target.env:
        _refuse("wrong_link", "current")


def _walk(root, held, target, side, previous=None):
    components = (target.env, *target.site.split("/"))
    try:
        with _opened(root, components) as folder:
            seen = folder.observations[len(root.parts) - 1:]
            if seen[0][:2] != held.identity:
                _refuse("unsafe_root")
            if previous is not None and previous != seen:
                _refuse("binding_changed", side)
            if seen[0] != held.observations[-1]:
                _refuse("unsafe_root")
            if any(owner != seen[0][2] or mode & 0o7022 for _, _, owner, mode in seen[1:]):
                _refuse("unsafe_root", side)
            folder.check()
            return seen
    except (ConfinedFileError, OSError) as error:
        held.check()
        if previous is not None:
            _refuse("binding_changed", side)
        if isinstance(error, FileNotFoundError) or (
                isinstance(error, ConfinedFileError) and error.reason == "missing"):
            try:
                os.stat(target.env, dir_fd=held.fd, follow_symlinks=False)
            except FileNotFoundError:
                _refuse("wrong_link", "current")
            except OSError:
                _refuse("unsafe_root", side)
            _refuse("root_missing", side)
        _refuse("unsafe_root", side)


def _place(side, name, approved):
    if name and any(row.name == name or row.name.startswith(name + "/") for row in approved):
        return side + "/" + name
    return side


def _check_measured(site, target, side):
    try:
        observed = measure(site, checkout=False)
    except InstallRefusal as error:
        _refuse(error.reason, _place(side, error.place, target.files))
    except OSError:
        _refuse("unreadable", side)
    for row in observed.files:
        if row.mode & 0o7022:
            _refuse("unexpected_write", _place(side, row.name, target.files))
    try:
        changes = compare(target.files, observed.files)
    except InstallRefusal as error:
        _refuse(error.reason, _place(side, error.place, target.files))
    if changes:
        name, kind = changes[0]
        reason = "bytes_changed"
        if kind == "mode":
            mode = next(row.mode for row in observed.files if row.name == name)
            allowed = next(row.mode for row in target.files if row.name == name)
            reason = "unexpected_write" if mode & ~allowed & 0o222 else "mode_changed"
        _refuse(reason, _place(side, name, target.files))
    if observed.digest != target.digest:
        _refuse("bytes_changed", side)


def _held_folder(root, held, target, side):
    before = _walk(root, held, target, side)
    _check_measured(root / target.env / target.site, target, side)
    _walk(root, held, target, side, before)


def resolve_current(root: Path, expected: Target) -> Path:
    """Return the verified physical folder or raise CheckRefusal without writing."""
    _validate(expected)
    _ready(root)
    _check_path(root, expected)
    with _locked(root) as held:
        _check_link(held, expected)
        _held_folder(root, held, expected, "current")
    return root / expected.env


def _unsigned(value):
    return type(value) is int and 0 <= value < 2**64


def _metadata(version, manifest, side) -> None:
    if (type(version) is not str or not 1 <= len(version) <= 64 or version.strip() != version
            or any(char in version for char in "\n\r\x00")
            or type(manifest) is not str or not 1 <= len(manifest) <= 255
            or not manifest[0].isascii() or not manifest[0].isalnum()
            or not manifest.endswith(".dist-info")
            or any(not "!" <= char <= "~" or char in "/\\" for char in manifest)):
        _refuse("manifest_invalid", side)


def _request(request) -> None:
    if type(request) is not Request or len(request) != 4:
        _refuse("request_invalid")
    _validate(request.old)
    _validate(request.new)
    if (request.old.env == request.new.env or request.back_of is not None
            or type(request.absent) is not tuple):
        _refuse("request_invalid")
    if len(request.absent) > MAX_ABSENT:
        _refuse("evidence_limit")
    previous = ""
    for name in request.absent:
        if (not _valid_name(name) or name <= previous
                or name in (request.old.env, request.new.env)):
            _refuse("request_invalid")
        previous = name


def _facts(value, device) -> Facts:
    if (type(value) is not Facts or len(value) != 4 or not _unsigned(device)
            or not _unsigned(value.device) or value.device != device
            or not _unsigned(value.mount_id) or not _valid_sha(value.mount_hash)
            or not _valid_sha(value.resolver_hash)):
        _refuse("facts_unavailable")
    return value


def _leases(value) -> Census:
    if (type(value) is not Census or len(value) != 2 or value.complete is not True
            or type(value.rows) is not tuple):
        _refuse("lease_invalid")
    if len(value.rows) > MAX_LEASES:
        _refuse("evidence_limit")
    seen = set()
    for index, row in enumerate(value.rows):
        if (type(row) is not Lease or len(row) != 6 or type(row.record) is not str
                or not _NAME.fullmatch(row.record) or row.record in seen
                or type(row.kind) is not str or row.kind not in ("run", "change")
                or type(row.state) is not str or row.state not in ("active", "done", "stale")
                or not _unsigned(row.revision) or not _valid_name(row.env)
                or not _valid_sha(row.binding)):
            _refuse("lease_invalid", f"leases/{index}")
        seen.add(row.record)
    rows = tuple(sorted(value.rows, key=lambda row: row.record))
    for row in rows:
        if row.state == "stale":
            _refuse("lease_stale", "leases/" + row.record)
        if row.kind == "change" and row.state == "active":
            _refuse("lease_blocked", "leases/" + row.record)
    return Census(True, rows)


def _hash(value):
    return hashlib.sha256(encoded(value)).hexdigest()


def _array(value, size):
    if type(value) is not list or len(value) != size:
        _refuse("record_invalid")
    return value


def _items(value, limit):
    if type(value) is not list or len(value) > limit:
        _refuse("record_invalid")
    return value


def _identity(value):
    device, inode = _array(value, 2)
    if not _unsigned(device) or not _unsigned(inode):
        _refuse("record_invalid")
    return device


def _target(value, side):
    env, site, env_id, site_id, version, manifest, digest, files = _array(value, 8)
    _identity(env_id)
    _identity(site_id)
    _metadata(version, manifest, side)
    rows = tuple(PackageFile(*_array(row, 4)) for row in _items(files, MAX_FILES))
    return Target(env, site, digest, rows)


def _pass_request(body):
    tag, status, nonce, prior, root, old, new, absent, leases, facts, back_of = _array(body, 11)
    if (tag != "check/1" or status != "PASS" or type(nonce) is not str
            or not _NONCE.fullmatch(nonce) or prior != _hash(None)):
        _refuse("record_invalid")
    device = _identity(root)
    request = Request(_target(old, "old"), _target(new, "new"),
                      tuple(_items(absent, MAX_ABSENT)), back_of)
    _request(request)
    complete, rows = _array(leases, 2)
    entries = tuple(Lease(*_array(row, 6)) for row in _items(rows, MAX_LEASES))
    census = _leases(Census(complete, entries))
    if entries != census.rows:
        _refuse("record_invalid")
    _facts(Facts(*_array(facts, 4)), device)
    return request


def _hold_decision(body):
    tag, status, reason, place = _array(body, 4)
    error = CheckRefusal(reason, place)
    if (tag != "check/1" or status != "HOLD"
            or reason != error.reason or place != error.place):
        _refuse("record_invalid")
    return Decision("HOLD", None, reason, place, error.next_action)


def _decode(raw):
    try:
        text = json_preflight(raw, max_bytes=MAX_CHECK_BYTES, max_depth=MAX_CHECK_DEPTH,
                              max_nodes=MAX_CHECK_NODES, max_items=MAX_CHECK_ITEMS,
                              max_string=MAX_CHECK_STRING, max_atom=MAX_CHECK_ATOM)
        body, stored = _array(strict_loads(text), 2)
        if type(body) is not list or not _valid_sha(stored):
            _refuse("record_invalid")
        if len(body) == 4:
            decision = _hold_decision(body)
            request = None
        else:
            request = _pass_request(body)
            decision = Decision("PASS", stored, "", "", "")
        token = _hash(body)
        if stored != token or raw != encoded([body, token]):
            _refuse("record_invalid")
        return decision, request, body
    except (ValueError, RecursionError):
        # Includes CheckRefusal from the shared validators. No record field
        # is trusted enough to supply the location of a decoding failure.
        _refuse("record_invalid")


def _read(held, optional=False):
    try:
        raw, info = ConfinedFile(held.fd, "check.json").read_checked(
            MAX_CHECK_BYTES, owner_uid=os.geteuid())
    except ConfinedFileError as error:
        if error.reason == "missing":
            if optional:
                return None
            _refuse("record_missing")
        if error.reason in ("unsafe", "too_large"):
            _refuse("record_invalid")
        _refuse("record_io")
    except OSError:
        _refuse("record_io")
    if stat.S_IMODE(info.st_mode) != 0o600:
        _refuse("record_invalid")
    return _decode(raw)


def read_check(root: Path) -> Decision:
    """Read history without measuring live state or granting authority to switch.

    The owner is trusted. The hash detects damage without authenticating the author.
    """
    _ready(root)
    with _locked(root) as held:
        return _read(held)[0]
