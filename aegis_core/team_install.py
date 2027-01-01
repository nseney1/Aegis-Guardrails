# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Select one approved physical environment for a start.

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
import os
from pathlib import Path
import re
from typing import NamedTuple, Tuple

from aegis_core.kernel_identity import IdentityError, descriptor_supported, owner_directory_lock
from aegis_core.storage_confined import ConfinedFileError, open_directory
from aegis_core.team_install_files import (
    MAX_DEPTH, MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_BYTES, PACKAGES,
    InstallRefusal, PackageFile, compare, measure,
)

__all__ = ("CheckRefusal", "Target", "resolve_current")

_RESERVED = ("check.json", "switch.json", "current", ".next")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_PART = re.compile(r"[A-Za-z0-9._-]{1,255}")
_SHA = re.compile(r"[0-9a-f]{64}")


class CheckRefusal(InstallRefusal):
    """A fixed reason and action, with at most an approved relative place."""

    actions = dict(InstallRefusal.actions, **{
        "capability_missing": "Use Linux storage with descriptor operations, directory locking and sync.",
        "unsafe_root": "Use physical folders of the owner, the install folder with mode 700 and the environments made with umask 022, then retry.",
        "busy": "Wait for the holder to finish and retry.",
        "lock_unavailable": "Restore directory locking before retrying.",
        "record_io": "Inspect the saved state, restore storage and run a fresh check.",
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


def _check_path(root, target):
    if (not isinstance(root, Path) or root.anchor != "/" or len(root.parts) > 128
            or ".." in root.parts or sum(map(len, root.parts)) > 4096 or "\x00" in str(root)):
        _refuse("unsafe_root")
    try:
        if len(os.fsencode(root)) > 4096:
            _refuse("unsafe_root")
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
    if not descriptor_supported() or os.readlink not in os.supports_dir_fd:
        _refuse("capability_missing")
    _check_path(root, expected)
    with _locked(root) as held:
        _check_link(held, expected)
        _held_folder(root, held, expected, "current")
    return root / expected.env
