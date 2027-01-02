# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Check one writer's settings and describe one start without launching it."""
from __future__ import annotations

from dataclasses import asdict, dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from string import Template
from typing import Optional, Tuple

from aegis_core import pathlookup
from aegis_core.diagnostic_messages import receipt_value
from aegis_core.gitsafe import GitError, common_dir, toplevel
from aegis_core.hosts import all_hosts
from aegis_core.primitives import strict_loads
from aegis_core.storage_confined import ConfinedFileError, read_checked_file
from aegis_core.team_escape_proof import Binding, expected
from aegis_core.team_host_qualify import default_state_root
from aegis_core.team_host_registry import HostRefusal, entry
from aegis_core.team_isolation_mounts import ENV_NAME
from aegis_core.team_write_lock import RESERVED, SEARCH_PATH, LockRefusal, LockRules, descriptor_supported, login_places

__all__ = ["OWN", "AEGIS", "WriterRow", "WriterRules", "RulesRefusal", "ROWS", "row_for", "writer_rules",
           "ProofFacts", "proof_facts"]

OWN = "own"
AEGIS = "aegis"


@dataclass(frozen=True)
class WriterRow:
    kind: str
    way: str
    version: str
    logins: Tuple[str, ...]
    arguments: Tuple[str, ...]
    items: Tuple[Tuple[str, str], ...] = ()
    probe: Tuple[str, ...] = ()
    old_switches: Tuple[str, ...] = ()
    first_event: str = ""
    addresses: Tuple[str, ...] = ()
    own_reads: Tuple[str, ...] = ()
    variables: Tuple[str, ...] = ()
    needs: Tuple[str, ...] = ()
    leaves: Tuple[str, ...] = ()
    on: bool = False


@dataclass(frozen=True)
class WriterRules:
    lock: LockRules
    arguments: Tuple[str, ...]
    probe: Tuple[str, ...]
    variables: Tuple[str, ...]


@dataclass(frozen=True)
class ProofFacts:
    binding: Binding
    available: bool
    folder: Path


_ADVICE = {
    "row_invalid": "Correct the named field in the settings row of this company.",
    "worktree_invalid": "Name the top folder of a linked Git worktree.",
    "places_overlap": "Keep the worktree, the temporary folder and the named folders apart.",
    "path_unusable": "Use a path of letters, digits, spaces and / . _ - + : = @ % ~ only.",
    "login_not_covered": "Choose a login covered by this settings row.",
    "mode_unknown": "Choose new or resume.",
    "program_missing": "Supply the absolute path of the installed program.",
    "computer_unknown": "Check the computer identity and system settings, then retry.",
}


class RulesRefusal(LockRefusal):
    def __init__(self, reason, place=None):
        ValueError.__init__(self, reason)
        self.reason = reason
        self.next_action = _ADVICE[reason]
        self.place = receipt_value(place, limit=256) if type(place) is str else None


ROWS: Tuple[WriterRow, ...] = ()
_FOLDERS = dict(worktree="<worktree>", common="<common>", temp="<temp>", own_home="<own home>")
_LABEL = re.compile(r"[A-Za-z0-9_+.:-]+")
_NAME = re.compile(r"[A-Za-z0-9_+.-]+")
_DNS = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def row_for(kind) -> Optional[WriterRow]:
    """Look up settings independently of the local platform and installed programs."""
    if type(kind) is str:
        return next((row for row in ROWS if row.kind == kind), None)
    return None


def _supported():
    if not descriptor_supported():
        raise LockRefusal("unsupported_platform")


def _relative(name):
    if len(name) > 16 * 129 - 1:
        return False
    parts = name.split("/")
    return len(parts) <= 16 and all(
        len(part) <= 128 and part not in (".", "..") and _NAME.fullmatch(part) for part in parts)


def _address(name):
    if not 1 <= len(name) <= 253:
        return False
    parts = name.split(".")
    return (len(parts) >= 2 and all(_DNS.fullmatch(part) for part in parts)
            and parts[-1][0].isalpha())


def _text(value):
    return type(value) is str and 0 < len(value) <= 65536 and "\0" not in value


def _sequence(field, values, valid, *, required=False, repeats=False):
    if type(values) is not tuple or len(values) > 64 or (required and not values):
        raise RulesRefusal("row_invalid", field)
    if not all(type(value) is str and valid(value) for value in values):
        raise RulesRefusal("row_invalid", field)
    if not repeats and len(set(values)) != len(values):
        raise RulesRefusal("row_invalid", field)


def _items(pairs):
    if type(pairs) is not tuple or len(pairs) > 4:
        raise RulesRefusal("row_invalid", "items")
    seen = set()
    for pair in pairs:
        if type(pair) is not tuple or len(pair) != 2:
            raise RulesRefusal("row_invalid", "items")
        name, text = pair
        if (type(name) is not str or name not in ("variables", "places", "reads", "addresses")
                or name in seen or not _text(text)):
            raise RulesRefusal("row_invalid", "items")
        seen.add(name)
        template = Template(text)
        try:
            used = template.substitute(item="a") != template.substitute(item="b")
        except (ValueError, KeyError):
            used = False
        if not used:
            raise RulesRefusal("row_invalid", "items")


def _event(text):
    if type(text) is not str or len(text) > 65536:
        return False
    try:
        return not text or type(strict_loads(text)) is dict
    except (ValueError, RecursionError):
        return False


def _check_row(row):
    if type(row) is not WriterRow:
        raise RulesRefusal("row_invalid")
    if type(row.kind) is not str or len(row.kind) > 64 or not _LABEL.fullmatch(row.kind):
        raise RulesRefusal("row_invalid", "kind")
    if type(row.way) is not str or row.way not in (OWN, AEGIS):
        raise RulesRefusal("row_invalid", "way")
    if type(row.version) is not str or len(row.version) > 128 or not _LABEL.fullmatch(row.version):
        raise RulesRefusal("row_invalid", "version")
    _sequence("logins", row.logins, lambda s: len(s) <= 64 and _LABEL.fullmatch(s), required=True)
    _sequence("arguments", row.arguments, _text, required=True, repeats=True)
    _items(row.items)
    _sequence("probe", row.probe, _text, repeats=True)
    _sequence("old_switches", row.old_switches, _text)
    if not _event(row.first_event):
        raise RulesRefusal("row_invalid", "first_event")
    _sequence("addresses", row.addresses, _address)
    _sequence("own_reads", row.own_reads, _relative)
    if row.own_reads:
        if row.way != OWN:
            raise RulesRefusal("row_invalid", "own_reads")
        try:
            entry(row.kind)
        except HostRefusal:
            raise RulesRefusal("row_invalid", "own_reads") from None
    _sequence("variables", row.variables, lambda s: len(s) <= 128 and ENV_NAME.fullmatch(s))
    _sequence("needs", row.needs, lambda s: len(s) <= 64 and _NAME.fullmatch(s))
    _sequence("leaves", row.leaves, _relative)
    if type(row.on) is not bool:
        raise RulesRefusal("row_invalid", "on")
    # The pairs already passed their own check. Keep the placeholder trial
    # small even for a long entry format referenced many times.
    trial = replace(row, items=tuple((name, "$item") for name, _ in row.items), addresses=())
    _render(trial, _FOLDERS, (), ("<read>",), ("<place>",), ("<variable>",))


def _home():
    return str(Path.home())


def _plain(place):
    if not all(c.isalnum() or c in " /._-+:=@%~" for c in place):
        raise RulesRefusal("path_unusable", place)


def _login_places():
    places = login_places()
    for place in places:
        _plain(place)
    return places


def _touch(left, right):
    return left.is_relative_to(right) or right.is_relative_to(left)


def _place(place, closed=None, *, regular=False):
    if (type(place) is not str or len(place) > 4096 or "\0" in place
            or not place.startswith("/") or place.startswith("//")):
        raise LockRefusal("place_invalid", place)
    try:
        mode = os.stat(place).st_mode
        valid = (stat.S_ISDIR(mode) or (regular and stat.S_ISREG(mode))) and os.path.realpath(place) == place
    except (OSError, ValueError, RecursionError):
        valid = False
    if not valid:
        raise LockRefusal("place_invalid", place)
    _plain(place)
    if closed is None:
        return
    path = Path(place)
    if any(_touch(path, Path(login)) for login in closed):
        raise LockRefusal("login_place_open", place)
    if path.is_relative_to("/proc") or any(Path(root).is_relative_to(path) for root in RESERVED):
        raise LockRefusal("place_reserved", place)


def _own_reads(row, *, own_home=None):
    if not row.own_reads:
        return ()
    owner = entry(row.kind)["home"]["owner_folder"]
    result = []
    place = os.path.join(_home(), owner)
    try:
        top = os.path.realpath(place)
        for name in row.own_reads:
            place = os.path.realpath(os.path.join(top, name))
            if place == top or not Path(place).is_relative_to(top) or not os.path.exists(place):
                raise LockRefusal("place_invalid", place)
            _plain(place)
            if own_home is not None and Path(own_home).is_relative_to(place):
                raise LockRefusal("login_place_open", place)
            result.append(place)
    except (OSError, RecursionError):
        raise LockRefusal("place_invalid", place) from None
    return tuple(result)


def _common(worktree):
    pointer = Path(worktree) / ".git"
    try:
        if toplevel(worktree) == Path(worktree) and stat.S_ISREG(pointer.lstat().st_mode):
            folder = common_dir(worktree)
            if folder is not None and folder.is_dir():
                return os.path.realpath(folder)
    except (GitError, OSError, ValueError, RecursionError):
        raise RulesRefusal("worktree_invalid", worktree) from None
    raise RulesRefusal("worktree_invalid", worktree)


def _reads(reads, closed):
    if type(reads) is not tuple or len(reads) > 64:
        raise LockRefusal("place_invalid")
    for place in reads:
        _place(place, closed, regular=True)
    return tuple(sorted(set(reads)))


def _apart(first, others):
    path = Path(first)
    for other in others:
        if _touch(path, Path(other)):
            raise RulesRefusal("places_overlap", other)


def _variables(row):
    names = {name for host in all_hosts() for name in host.billing_variables}
    return tuple(sorted(names.union(row.variables)))


def _expand(field, texts, values):
    try:
        return tuple(Template(text).substitute(values) for text in texts)
    except (ValueError, KeyError):
        raise RulesRefusal("row_invalid", field) from None


def _render(row, folders, parts, reads, places, variables):
    worktree, common = folders["worktree"], folders["common"]
    closed = (*places, folders["own_home"])
    opened = tuple(dict.fromkeys((common, worktree + "/.git", *reads)))
    lock = LockRules(opened, (worktree,), folders["temp"], worktree, closed)
    lists = dict(reads=tuple(dict.fromkeys((common, *parts, *reads))), places=closed,
                 variables=variables, addresses=row.addresses)
    values = dict(folders)
    for name, text in row.items:
        template = Template(text)
        values[name] = ",".join(template.substitute(item=item) for item in lists[name])
    arguments = _expand("arguments", row.arguments, values)
    probe = _expand("probe", row.probe, values)
    return WriterRules(lock, arguments, probe, variables)


def writer_rules(row, *, worktree, temp, own_home, reads=()) -> WriterRules:
    """Describe a start or resume for caller-owned, stable mount roots.

    Real paths do not detect a second mount of a login folder or a hard link
    to a login file in an allowed folder. Both are outside the 5.0 checks.
    """
    _supported()
    _check_row(row)
    places = _login_places()
    _place(own_home)
    closed = (*places, own_home)
    parts = _own_reads(row, own_home=own_home)
    _place(worktree, closed)
    common = _common(worktree)
    _place(common, closed)
    _place(temp, closed)
    reads = _reads(reads, closed)
    _apart(worktree, (common, temp, *reads))
    _apart(temp, (common, *reads))
    folders = dict(worktree=worktree, common=common, temp=temp, own_home=own_home)
    return _render(row, folders, parts, reads, places, _variables(row))


def _digest(value):
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def _file_record(path):
    """One stat of the resolved regular file. Links count as their target."""
    if (type(path) is not str or len(path) > 4096 or "\0" in path
            or not path.startswith("/") or path.startswith("//")):
        return None
    try:
        resolved = os.path.realpath(path)
        info = os.stat(resolved)
    except (OSError, ValueError, RecursionError):
        return None
    if not stat.S_ISREG(info.st_mode):
        return None
    return [resolved, info.st_size, info.st_mtime_ns]


def _machine_digest():
    try:
        found = read_checked_file(Path("/etc"), ("machine-id",), 64)
    except ConfinedFileError:
        raise RulesRefusal("computer_unknown") from None
    if type(found) is not tuple or len(found) != 2 or type(found[0]) is not bytes:
        raise RulesRefusal("computer_unknown")
    raw = found[0]
    if len(raw) == 33 and raw.endswith(b"\n"):
        body = raw[:32]
    elif len(raw) == 32:
        body = raw
    else:
        raise RulesRefusal("computer_unknown")
    if any(byte not in b"0123456789abcdef" for byte in body):
        raise RulesRefusal("computer_unknown")
    return hashlib.sha256(b"aegis writer lock\0" + body).hexdigest()


def _computer():
    try:
        info = os.uname()
        sysname, release, name = info.sysname, info.release, info.machine
    except (AttributeError, OSError):
        raise RulesRefusal("computer_unknown") from None
    if not all(type(part) is str for part in (sysname, release, name)):
        raise RulesRefusal("computer_unknown")
    return sysname + "-" + release + "-" + name


def _proof_folder(row, login, mode, reads):
    root = default_state_root()
    if type(root) is not str or not root or "\0" in root:
        raise LockRefusal("login_places_missing")
    try:
        resolved = Path(root).resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        raise LockRefusal("login_places_missing") from None
    name = ",".join((row.kind, login, mode, _digest(reads)[:16]))
    return resolved / "write-proof" / name


def proof_facts(row, *, program, login, mode, reads=()) -> ProofFacts:
    """Build the proof question for one checked row without creating its folder.

    Placeholders stand in for the worktree, common folder, temporary folder and
    own home. Only a real start compares those with its own paths.
    """
    _supported()
    _check_row(row)
    if type(login) is not str or login not in row.logins:
        raise RulesRefusal("login_not_covered")
    if type(mode) is not str or mode not in ("new", "resume"):
        raise RulesRefusal("mode_unknown")
    places = _login_places()
    parts = _own_reads(row)
    reads = _reads(reads, places)
    rendered = _render(row, _FOLDERS, parts, reads, places, _variables(row))
    measured = _file_record(program)
    if measured is None:
        raise RulesRefusal("program_missing")
    files = [measured]
    available = True
    for name in row.needs:
        found = pathlookup.which(name, path=SEARCH_PATH if row.way == AEGIS else None)
        record = _file_record(found)
        files.append(record)
        if record is None:
            available = False
    settings = asdict(row)
    del settings["on"]
    del settings["logins"]
    policy = _digest([settings, asdict(rendered), files])
    folder = _proof_folder(row, login, mode, reads)
    machine = _machine_digest()
    system = _computer()
    binding = Binding(
        row.kind, row.version, system, machine, login, mode, policy,
        len(rendered.lock.login_places), len(rendered.variables))
    try:
        expected(binding)
    except ValueError:
        raise RulesRefusal("computer_unknown") from None
    return ProofFacts(binding, available, folder)
