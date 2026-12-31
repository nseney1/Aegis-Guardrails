# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""List, hash and compare the files of one installed package.

``measure`` reads below one held root. It returns an identity only when every
package file was read once and a second look, begun after the last file was
read, finds every visited folder and every read file as they were. The second
look compares each visited folder's device and inode, the names in that folder
other than a ``__pycache__`` directory, and each read file's device, inode,
size, mtime, ctime and type. It does not read or hash again, and it does not
compare the times of a folder. With a manifest, each of those files is listed
and has the listed bytes. Every other state raises :class:`InstallRefusal`.
Measuring writes nothing and starts nothing.

Comparing a file with the manifest finds damage and files the manifest does not
list. It does not find a change that rewrites a file and the manifest together.
The caller compares ``identity`` with the value recorded at the start of the run.

Cached bytecode is not part of the identity. A changed ``.pyc`` file is still
run by an ordinary start, so a protected child needs an empty bytecode cache,
as ``tools/hierarchy_runtime_source.py`` does. Startup files (``.pth``) and the
interpreter are out of scope; TA-4g-python-start owns that start.

The file mode is stored on each row and is not part of the digest: one wheel
can be installed with different modes. ``compare`` reports a mode change for a
later decision. ``checkout=True`` measures a source folder, whose digest differs
from a built package because rules and skills sit outside the four packages.
A hard link is an ordinary file. A symbolic link is refused.

Three changes stay open. A change after the second look at an entry, also
after ``measure`` has returned, is not seen: the start of a child has to bind
that (TA-4g-python-start). An exchange of a folder that was undone before the
second look is the folder the answer describes. A rewrite in place with the
same size and the old mtime, within the same clock tick of the file system as
the last change of the file, does not show in the compared times.
"""
from __future__ import annotations

import ast
import base64
import csv
import hashlib
import json
import os
import stat
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple, Optional, Tuple

from aegis_core.primitives import aegis_import_root
from aegis_core.storage_confined import ConfinedFile, ConfinedFileError, open_directory

PACKAGES = ("aegis_cli", "aegis_core", "aegis_mcp", "aegis_sdk")
MAX_FILES = 8192
MAX_DEPTH = 16
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_RECORD_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_DISTRIBUTIONS = 4096
MAX_ROOT_ENTRIES = 65536
_VERSION_NAME = "aegis_core/_version.py"
_PACKAGE_MARK = "aegis_core/__init__.py"
_B64 = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
_PLAIN = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")

__all__ = (
    "PACKAGES", "InstallRefusal", "PackageFile", "Change", "InstalledPackage",
    "measure", "compare",
)


class InstallRefusal(ValueError):
    """One typed refusal. ``place`` is empty or a name relative to the root."""

    actions = {
        "root_missing": "Name the folder that holds the installed packages, then retry.",
        "root_unsafe": "Name the physical absolute folder of the installed packages, without links, then retry.",
        "unsupported_platform": "Use a platform with descriptor-relative no-follow storage.",
        "manifest_missing": "Install the built package into an environment instead of using a source folder, then retry.",
        "manifest_invalid": "Install the package into a new environment, then retry.",
        "manifest_ambiguous": "Create a new environment with one installation of this package, then retry.",
        "package_incomplete": "Install the package into a new environment, then retry.",
        "file_missing": "Install the package into a new environment, then retry.",
        "file_changed": "Install the package into a new environment, then retry.",
        "file_unlisted": "Install the package into a new environment, then retry.",
        "file_unsafe": "Install the package as real files, without links, into a new environment, then retry.",
        "changed_while_reading": "Wait until the running install or upgrade has ended, then retry.",
        "too_large": "Use an environment that holds only this package, then retry.",
        "unreadable": "Check the folder and its permissions, then retry.",
    }

    def __init__(self, reason, place=""):
        known = type(self).actions
        if type(reason) is not str or reason not in known:
            reason = "unreadable"
        if not _place_ok(place):
            place = ""
        self.reason = reason
        self.place = place
        self.code = 1
        self.status = "refused"
        self.next_action = known[reason]
        super().__init__(reason)

    def as_dict(self):
        return {"status": self.status, "code": self.code, "reason": self.reason,
                "place": self.place, "next_action": self.next_action}


class PackageFile(NamedTuple):
    name: str
    mode: int
    size: int
    sha256: str


class Change(NamedTuple):
    name: str
    kind: str


@dataclass(frozen=True)
class InstalledPackage:
    root: Path
    version: str
    digest: str
    files: Tuple[PackageFile, ...]
    manifest: Optional[str]

    @property
    def identity(self):
        return {"version": self.version, "digest": self.digest}


def _refuse(reason, place=""):
    raise InstallRefusal(reason, place) from None


def _plain(name):
    return (type(name) is str and 1 <= len(name) <= 255 and name not in (".", "..")
            and all(char in _PLAIN for char in name))


def _rel_plain(rel):
    parts = rel.split("/") if type(rel) is str else ()
    return bool(parts) and all(_plain(part) for part in parts)


def _parent(rel):
    if type(rel) is not str or "/" not in rel:
        return ""
    return rel.rsplit("/", 1)[0]


def _place_ok(place):
    if type(place) is not str or len(place) > 4096 or "\n" in place or "\r" in place or "\x00" in place:
        return False
    if not place:
        return True
    if place.startswith("/") or place.startswith("\\"):
        return False
    return _rel_plain(place)


def _root_pair(root):
    if root is None:
        text, shown = aegis_import_root(), None
    elif isinstance(root, Path):
        text, shown = os.fspath(root), root
    elif type(root) is str:
        text, shown = root, None
    else:
        _refuse("root_unsafe")
    if type(text) is not str or not text or "\x00" in text or len(text) > 32768:
        _refuse("root_unsafe")
    try:
        given = Path(text)
    except ValueError:
        _refuse("root_unsafe")
    if not given.is_absolute() or ".." in given.parts:
        _refuse("root_unsafe")
    return (given if shown is None else shown), text


def _root_refusal(error):
    reason = error.reason
    if reason == "missing":
        return InstallRefusal("root_missing")
    if reason in ("unsafe", "invalid_path"):
        return InstallRefusal("root_unsafe")
    if reason == "unsupported":
        return InstallRefusal("unsupported_platform")
    if reason == "too_large":
        return InstallRefusal("too_large")
    return InstallRefusal("unreadable")


def _child_refusal(error, parts):
    rel = "/".join(parts)
    reason = error.reason
    if reason == "missing" and rel in PACKAGES:
        return InstallRefusal("package_incomplete", rel)
    # Every other folder was seen just before it was opened.
    if reason == "missing" or (reason == "unsafe" and parts[0] not in PACKAGES):
        return InstallRefusal("changed_while_reading")
    if reason == "unsafe":
        return InstallRefusal("file_unsafe", rel if _rel_plain(rel) else "")
    if reason == "unsupported":
        return InstallRefusal("unsupported_platform")
    if reason == "too_large":
        return InstallRefusal("too_large")
    if reason == "changed":
        return InstallRefusal("changed_while_reading")
    return InstallRefusal("unreadable")


def _same_root(folder, held, root):
    index = len(Path(root).parts) - 1
    observed = folder.observations
    if type(observed) is not tuple or not 0 <= index < len(observed):
        return False
    identity = observed[index]
    return type(identity) is tuple and len(identity) >= 2 and identity[:2] == held.identity


@contextmanager
def _opened(root, held, parts):
    folder = None
    try:
        try:
            folder = open_directory(None, root, components=parts, retain_ancestors=True)
        except ConfinedFileError as error:
            raise _child_refusal(error, parts) from None
        except OSError:
            _refuse("unreadable")
        if not _same_root(folder, held, root):
            _refuse("changed_while_reading")
        yield folder
    finally:
        if folder is not None:
            try:
                folder.close()
            except ConfinedFileError:
                pass


def _lstat(folder, name):
    try:
        return os.stat(name, dir_fd=folder.fd, follow_symlinks=False)
    except FileNotFoundError:
        _refuse("changed_while_reading")
    except OSError:
        _refuse("unreadable")


def _dist_dirs(held):
    found = []
    for name in _names(held):
        if not (type(name) is str and name.endswith(".dist-info") and name[:1].isalnum()):
            continue
        if not stat.S_ISDIR(_lstat(held, name).st_mode):
            continue
        if len(found) >= MAX_DISTRIBUTIONS:
            _refuse("too_large")
        found.append(name)
    return found


def _sha256_field(field):
    if type(field) is not str or not field.startswith("sha256="):
        return None
    token = field[7:]
    if not token or len(token) > 64 or any(char not in _B64 for char in token):
        return None
    try:
        raw = base64.urlsafe_b64decode(token + ("=" * ((-len(token)) % 4)))
    except ValueError:
        return None
    if len(raw) != 32:
        return None
    return raw.hex()


def _size_field(field):
    if type(field) is not str or (field and (len(field) > 10 or not (field.isascii() and field.isdigit()))):
        _refuse("manifest_invalid")
    if not field:
        return None
    value = int(field)
    if value > MAX_FILE_BYTES:
        _refuse("too_large")
    return value


def _take_row(rows, raw_name, raw_hash, raw_size):
    # RECORD holds plain paths. A percent sign is a character of the name.
    name = raw_name
    parts = name.split("/")
    if parts[0] not in PACKAGES:
        return
    if any(not _plain(part) for part in parts):
        _refuse("manifest_invalid")
    if "__pycache__" in parts:
        return
    if name in rows or len(rows) >= MAX_FILES:
        _refuse("manifest_invalid" if name in rows else "too_large")
    digest = _sha256_field(raw_hash)
    if digest is None:
        _refuse("manifest_invalid")
    rows[name] = (digest, _size_field(raw_size))


def _parse_record(payload):
    try:
        text = payload.decode("utf-8")
    except UnicodeError:
        _refuse("manifest_invalid")
    if "\x00" in text:
        _refuse("manifest_invalid")
    rows = {}
    count = 0
    try:
        for row in csv.reader(text.splitlines()):
            count += 1
            if count > MAX_ROOT_ENTRIES:
                _refuse("too_large")
            if not row:
                continue
            if len(row) != 3:
                _refuse("manifest_invalid")
            _take_row(rows, row[0], row[1], row[2])
    except csv.Error:
        _refuse("manifest_invalid")
    return rows


def _read_named(folder, name, limit, place):
    try:
        return ConfinedFile(folder.fd, name).read_checked(limit)
    except ConfinedFileError as error:
        if error.reason in ("changed", "missing"):
            _refuse("changed_while_reading")
        if error.reason == "too_large":
            _refuse("too_large")
        if error.reason == "unsupported":
            _refuse("unsupported_platform")
        if error.reason == "unsafe":
            _refuse("file_unsafe", place)
        _refuse("unreadable")


def _read_record(root, held, name, total):
    with _opened(root, held, (name,)) as folder:
        try:
            info = _lstat(folder, "RECORD")
        except InstallRefusal as error:
            if error.reason == "changed_while_reading":
                return None
            raise
        if not stat.S_ISREG(info.st_mode):
            _refuse("manifest_invalid")
        if info.st_size > MAX_RECORD_BYTES or total[0] + info.st_size > MAX_TOTAL_BYTES:
            _refuse("too_large")
        data, opened = _read_named(folder, "RECORD", MAX_RECORD_BYTES, "")
        if len(data) != info.st_size or opened.st_size != len(data):
            _refuse("changed_while_reading")
        total[0] += len(data)
        return data


def _select_manifest(root, held, seen, total):
    chosen = None
    for name in _dist_dirs(held):
        payload = _read_record(root, held, name, total)
        if payload is None:
            continue
        rows = _parse_record(payload)
        if _PACKAGE_MARK not in rows:
            continue
        if chosen is not None:
            _refuse("manifest_ambiguous")
        chosen = (name, payload, rows)
    if chosen is None:
        return None
    name, payload, rows = chosen
    seen["manifest"] = name
    seen["record"] = payload
    implied = set(PACKAGES)
    for item in rows:
        parent = _parent(item)
        while parent:
            implied.add(parent)
            parent = _parent(parent)
    return rows, implied


def _unsafe_place(rel, listed):
    if listed is None or rel in listed:
        return rel if _rel_plain(rel) else _parent(rel)
    return _parent(rel)


def _names(folder):
    found = []
    try:
        with os.scandir(folder.fd) as scan:
            for entry in scan:
                if len(found) >= MAX_ROOT_ENTRIES:
                    _refuse("too_large")
                found.append(entry.name)
    except OSError:
        _refuse("unreadable")
    found.sort()
    return found


def _names_kept(folder, names):
    kept = []
    for name in names:
        if name == "__pycache__" and stat.S_ISDIR(_lstat(folder, name).st_mode):
            continue
        kept.append(name)
    return tuple(kept)


def _file_stamp(name, info):
    return (name, info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns, stat.S_IFMT(info.st_mode))


def _consider(folder, parts, name, listed, implied, files, version, total, root, held, seen, recorded):
    rel_parts = parts + (name,)
    if len(rel_parts) > MAX_DEPTH:
        _refuse("too_large")
    rel = "/".join(rel_parts)
    info = _lstat(folder, name)
    kind = info.st_mode
    if stat.S_ISLNK(kind) or not (stat.S_ISREG(kind) or stat.S_ISDIR(kind)):
        _refuse("file_unsafe", _unsafe_place(rel, listed))
    if stat.S_ISDIR(kind):
        if name == "__pycache__":
            return
        if not _plain(name) or (implied is not None and rel not in implied):
            _refuse("file_unlisted", "/".join(parts))
        _visit(root, held, rel_parts, listed, implied, files, version, total, seen)
        return
    if not _plain(name) or (listed is not None and rel not in listed):
        _refuse("file_unlisted", "/".join(parts))
    if len(files) >= MAX_FILES or info.st_size > MAX_FILE_BYTES or total[0] + info.st_size > MAX_TOTAL_BYTES:
        _refuse("too_large")
    data, opened = _read_named(folder, name, MAX_FILE_BYTES, rel)
    recorded.append(_file_stamp(name, opened))
    if len(data) != info.st_size or opened.st_size != len(data):
        _refuse("changed_while_reading")
    digest = hashlib.sha256(data).hexdigest()
    if listed is not None:
        expect_digest, expect_size = listed[rel]
        if digest != expect_digest or (expect_size is not None and expect_size != len(data)):
            _refuse("file_changed", rel)
    total[0] += len(data)
    files.append(PackageFile(rel, stat.S_IMODE(opened.st_mode), len(data), digest))
    if rel == _VERSION_NAME:
        version.append(data)


def _visit(root, held, parts, listed, implied, files, version, total, seen):
    if len(parts) > MAX_DEPTH:
        _refuse("too_large")
    rel = "/".join(parts)
    if implied is not None and rel not in implied:
        _refuse("file_unlisted", _parent(rel))
    with _opened(root, held, parts) as folder:
        names = _names(folder)
        recorded = []
        seen["look"].append((parts, folder.identity, _names_kept(folder, names), recorded))
        for name in names:
            _consider(folder, parts, name, listed, implied, files, version, total, root, held, seen, recorded)


def _version_of(data):
    place = _VERSION_NAME
    if type(data) is not bytes:
        _refuse("package_incomplete", place)
    try:
        tree = ast.parse(data.decode("utf-8"))
    except (UnicodeError, SyntaxError, ValueError, RecursionError, MemoryError):
        _refuse("package_incomplete", place)
    found = []
    for node in tree.body:
        if type(node) is not ast.Assign or len(node.targets) != 1:
            continue
        target = node.targets[0]
        if type(target) is not ast.Name or target.id != "__version__":
            continue
        value = node.value
        if type(value) is not ast.Constant or type(value.value) is not str:
            _refuse("package_incomplete", place)
        found.append(value.value)
    if len(found) != 1:
        _refuse("package_incomplete", place)
    version = found[0]
    if (not version or len(version) > 64 or version.strip() != version
            or any(char in version for char in "\n\r\x00")):
        _refuse("package_incomplete", place)
    return version


def _digest(files):
    body = [[item.name, item.size, item.sha256] for item in files]
    try:
        text = json.dumps(["aegis.installed-package/v1", body], separators=(",", ":"))
        return hashlib.sha256(text.encode("ascii")).hexdigest()
    except UnicodeError:
        _refuse("unreadable")


def _look_again(root, held, seen):
    try:
        for parts, identity, names, recorded in seen["look"]:
            with _opened(root, held, parts) as folder:
                if folder.identity != identity:
                    _refuse("changed_while_reading")
                if _names_kept(folder, _names(folder)) != names:
                    _refuse("changed_while_reading")
                for stamp in recorded:
                    if _file_stamp(stamp[0], _lstat(folder, stamp[0])) != stamp:
                        _refuse("changed_while_reading")
    except InstallRefusal:
        _refuse("changed_while_reading")


def _confirm(root, held, seen):
    record = seen["record"]
    if record is not None:
        try:
            again = _read_record(root, held, seen["manifest"], [0])
        except InstallRefusal:
            _refuse("changed_while_reading")
        if again != record:
            _refuse("changed_while_reading")
    _look_again(root, held, seen)
    try:
        held.check()
    except ConfinedFileError:
        _refuse("changed_while_reading")


def _measure_held(shown, root, held, checkout, seen):
    total = [0]
    selected = _select_manifest(root, held, seen, total)
    if selected is None and not checkout:
        _refuse("manifest_missing")
    listed, implied = (None, None) if selected is None else selected
    files, version = [], []
    for package in PACKAGES:
        _visit(root, held, (package,), listed, implied, files, version, total, seen)
    files.sort()
    if listed is not None:
        missing = sorted(set(listed) - {item.name for item in files})
        if missing:
            _refuse("file_missing", missing[0])
    return InstalledPackage(shown, _version_of(version[0] if version else None), _digest(files),
                            tuple(files), seen["manifest"])


def measure(root=None, *, checkout=False):
    """Return the installed package, or raise :class:`InstallRefusal`."""
    if type(checkout) is not bool:
        _refuse("unreadable")
    shown, text = _root_pair(root)
    try:
        held = open_directory(None, text, retain_ancestors=True)
    except ConfinedFileError as error:
        raise _root_refusal(error) from None
    except FileNotFoundError:
        _refuse("root_missing")
    except OSError:
        _refuse("unreadable")
    seen = {"manifest": None, "record": None, "look": []}
    try:
        try:
            result = _measure_held(shown, text, held, checkout, seen)
        except InstallRefusal:
            _confirm(text, held, seen)
            raise
        _confirm(text, held, seen)
        return result
    finally:
        try:
            held.close()
        except ConfinedFileError:
            pass


def _rows(items):
    if type(items) not in (tuple, list):
        _refuse("unreadable")
    rows = {}
    for item in items:
        if type(item) is not PackageFile or item.name in rows or not _rel_plain(item.name):
            _refuse("unreadable")
        rows[item.name] = item
    return rows


def compare(recorded, observed):
    """Name every missing, added, changed and mode-only difference, in name order."""
    left, right = _rows(recorded), _rows(observed)
    changes = []
    for name in sorted(set(left) | set(right)):
        before, after = left.get(name), right.get(name)
        if before is None:
            changes.append(Change(name, "added"))
        elif after is None:
            changes.append(Change(name, "missing"))
        else:
            if before.size != after.size or before.sha256 != after.sha256:
                changes.append(Change(name, "bytes"))
            if before.mode != after.mode:
                changes.append(Change(name, "mode"))
    return tuple(changes)
