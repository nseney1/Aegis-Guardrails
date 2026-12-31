# SPDX-License-Identifier: Apache-2.0
"""Admit a team run and recheck its folders and command prerequisites."""
from dataclasses import dataclass
from functools import cached_property
from itertools import combinations
import os
from pathlib import Path
import re
import shutil
import sys
from typing import Dict, Optional

try:
    import pwd
except ImportError:
    pwd = None

from aegis_core.hosts import get
from aegis_core.pathlookup import which
from aegis_core.primitives import key_within, real_key
from aegis_core.team_host_registry import CODEX, HOST_KINDS, TEAM_HOSTS, billing_set, entry
from aegis_core.team_run_config import HOME_KEYS, TeamRun, TeamRunRefusal, load_run, parse_object, read_file
from aegis_core.team_run_recipes import current_recipes, recipe_needs, recipe_path

__all__ = ["OWNER_MARK", "MANAGED", "TeamHomeRefusal", "CheckedRun", "admit_folder", "check_home", "open_run",
           "revalidate_run", "revalidate_homes", "home_variables", "guard", "ownership"]

OWNER_MARK = ".aegis-team-run"
MANAGED = ("store", "lifecycle", "initiatives", "evidence", "preflight", "recipes.json", "policy.json", "worktrees",
           "loop", "loop.pid", "loop.log", "requests", "events", "inputs", "starts")
# Only Linux has this table. Other systems compare folders by path and identity.
_MOUNT_TABLE = Path("/proc/self/mountinfo") if sys.platform == "linux" else None
_MOUNT_BYTES = 4 * 2**20
_ESCAPE = re.compile(r"\\([0-7]{3})")


class TeamHomeRefusal(TeamRunRefusal):
    actions = {
        "account_unknown": "Set HOME to an absolute path and give this account an entry in the password database.",
        "login_folder_unreadable": "Repair the named login folder in your home folder, then retry.",
        "path_unreadable": "Repair the links and permissions of the named path, then retry.",
        "folder_in_login": "Use a run folder outside the login folders of this account.",
        "folder_too_wide": "Use a run folder that contains neither your home folder nor a part of a login folder, "
                           "also not through a mount.",
        "home_in_login": "Use a home of its own for this run, outside the login folders of this account.",
        "home_too_wide": "Use a home that contains neither your home folder nor the run folder nor a part of a login "
                         "folder, also not through a mount.",
        "home_overlap": "Use a home apart from the project, the source and the folders that the run manages.",
        "homes_overlap": "Give each host a home of its own.",
        "mounts_unreadable": "Let this program read /proc/self/mountinfo, at most 4 MiB. The folder of a chroot must "
                             "itself be a mount. Then retry.",
        "home_link": "Name the folder itself, not a link to it.",
        "folder_changed": "Restore the run folder, then start the command again.",
        "home_changed": "Restore the named home, then start the command again.",
        "other_home_set": "Unset the named variable, or set it to the home of this run.",
        "disk_low": "Free disk space at the run folder, or lower min_free_gb, then retry.",
        "disk_unknown": "Make the file system of the run folder readable, then retry.",
        "program_missing": "Install the named program in an absolute PATH folder outside the project, then retry.",
        "recipe_program_missing": "Name the folder of the program in path of the recipes, or keep no recipe that runs it.",
        "billing_set": "Unset the named variables: they could bill this run to something else than its login.",
        "home_unmarked": "Keep the folder. It has no mark of this run, so this run did not make it.",
        "home_foreign": "Keep the folder. Its mark does not belong to this run.",
    }


@dataclass(frozen=True)
class CheckedRun(TeamRun):
    checked_homes: Dict[str, Path]


def _account_homes():
    try:
        home = Path.home()
        account = pwd.getpwuid(os.getuid()).pw_dir
    except (AttributeError, KeyError, OSError, RuntimeError, ValueError, OverflowError):
        raise TeamHomeRefusal("account_unknown", "HOME") from None
    # POSIX expanduser turns an explicitly empty HOME into the root directory.
    if (os.environ.get("HOME") == "" or not home.is_absolute()
            or not isinstance(account, str) or not Path(account).is_absolute()):
        raise TeamHomeRefusal("account_unknown", "HOME") from None
    return tuple(dict.fromkeys((home, Path(account))))


def _identity(path, place, reason="path_unreadable"):
    # A real key alone can look valid below a symlink loop. Probe the original spelling too.
    try:
        info = os.stat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except PermissionError:
        if place in ("project", "source"):
            return None
        raise TeamHomeRefusal(reason, place) from None
    except (OSError, ValueError, RuntimeError):
        raise TeamHomeRefusal(reason, place) from None
    return info.st_dev, info.st_ino


@dataclass(frozen=True)
class _Mount:
    id: str
    parent: str
    device: str
    root: str
    point: str


def _plain(text):
    return _ESCAPE.sub(lambda code: chr(int(code[1], 8)), text)


def _mount(line):
    fields = line.split(" ")
    # A varying number of optional fields ends at the dash.
    end = fields.index("-", 6)
    kind, source = fields[end + 1:end + 3]
    root = _plain(fields[3])
    if kind in ("nfs", "nfs4"):
        # NFS gives / as the root of every mount and names the folder in the source, host:/folder.
        root = "/" + _plain(source).partition(":/")[2].strip("/")
    return _Mount(fields[0], fields[1], fields[2], root, _plain(fields[4]))


def _mount_lines():
    raw = None
    for _ in range(5):
        with _MOUNT_TABLE.open("rb") as stream:
            last, raw = raw, stream.read(_MOUNT_BYTES + 1)
        if len(raw) > _MOUNT_BYTES:
            break
        # The kernel gives the table in pieces, and it can change between them. Two equal readings count as one state.
        if raw == last:
            return raw.decode(sys.getfilesystemencoding(), "surrogateescape").rstrip("\n").split("\n")
    raise ValueError


class _Mounts:
    """Where the files of a folder are, by the mount table as it is at the first question of a check.

    A mounted folder does not show the parents that it has in its own file system, and a folder does not show the
    mounts below it. Two places share files when one of their spots lies in a spot of the other.
    """

    @cached_property
    def _table(self):
        """All mounts, the one at /, and what is mounted on which folder of which mount."""
        try:
            rows = [_mount(line) for line in _mount_lines()]
            ids = {mount.id for mount in rows}
            if len(ids) != len(rows):
                raise ValueError
            # Only the first mount at / hangs outside of the table. In a plain chroot others do too, and a mount that
            # was put over its / looks like the first one. One with a parent in the table is not entered by any path.
            base, = (m for m in rows if m.parent == m.id or m.parent not in ids)
            over = {(m.parent, m.point): m for m in rows if m.point != "/"}
            if base.point != "/" or len(over) != sum(m.point != "/" for m in rows):
                raise ValueError
        except (OSError, ValueError):
            raise TeamHomeRefusal("mounts_unreadable", "mountinfo") from None
        return rows, base, over

    def _entered(self, key):
        # Go from mount to mount as a path does: the order of the table does not tell which one lies on top.
        _, mount, over = self._table
        for folder in map(str, (*reversed(Path(key).parents), key)):
            while (mount.id, folder) in over:
                mount = over[mount.id, folder]
        return mount

    def _own(self, key):
        mount = self._entered(key)
        return mount.device, mount.root.rstrip("/") + key[len(mount.point.rstrip("/")):] or "/"

    def spots(self, key):
        """The folder itself, then the root of each visible mount below it, as (device, path in its file system)."""
        if _MOUNT_TABLE is None:
            return ()
        # A sandbox hides files behind /dev/null. Two folders that both hold it share no file.
        null = self._own("/dev/null")
        below = ((m.device, m.root) for m in self._table[0]
                 if m.point != key and key_within(m.point, key) and self._entered(m.point) is m)
        return (self._own(key), *(spot for spot in below if spot != null))


@dataclass(frozen=True)
class _Place:
    """A folder by its real key, its identity, and the identities of itself and its existing parents."""
    key: str
    own: Optional[tuple]
    chain: frozenset
    mounts: _Mounts

    @cached_property
    def spots(self):
        return self.mounts.spots(self.key)


def _place(path, place, mounts, reason="path_unreadable"):
    own = _identity(path, place, reason)
    key = real_key(path)
    if key is None:
        raise TeamHomeRefusal(reason, place) from None
    parents = (_identity(parent, place, reason) for parent in Path(key).parents)
    return _Place(key, own, frozenset((own, *parents)) - {None}, mounts)


def _reached(inner, outer):
    return any(device == other and key_within(path, base) for device, path in inner for other, base in outer)


def _lies_in(inner, outer):
    # A bind mount and a disk that ignores case give one folder two keys, so its identity counts as well.
    # Identities end at a mount. What it hides on both of its sides is in the mount table.
    return (key_within(inner.key, outer.key) or outer.own in inner.chain
            or _reached(inner.spots[:1], outer.spots))


def _overlap(first, second):
    return (_lies_in(first, second) or _lies_in(second, first)
            or _reached(first.spots, second.spots) or _reached(second.spots, first.spots))


def _outside_logins(path, field):
    bases, mounts = _account_homes(), _Mounts()
    names = dict.fromkeys(entry(kind)["home"]["owner_folder"] for kind in HOST_KINDS)
    logins = [_place(base / name, name, mounts, "login_folder_unreadable") for base in bases for name in names]
    candidate = _place(path, field, mounts)
    if any(_lies_in(candidate, login) for login in logins):
        raise TeamHomeRefusal("folder_in_login" if field == "run" else "home_in_login", field) from None
    return candidate, [_place(base, "HOME", mounts) for base in bases], logins


def _too_wide(candidate, whole, logins):
    # A run and its homes may lie in the home folder. With a login folder they share nothing.
    return any(_lies_in(place, candidate) for place in whole) or any(_overlap(login, candidate) for login in logins)


def admit_folder(folder):
    run, bases, logins = _outside_logins(folder, "run")
    if _too_wide(run, bases, logins):
        raise TeamHomeRefusal("folder_too_wide", "run") from None
    return Path(run.key)


def _checked_home(run, kind, path=None):
    field = HOME_KEYS[kind]
    home = run.homes[kind] if path is None else Path(path)
    candidate, bases, logins = _outside_logins(home, field)
    if _too_wide(candidate, (*bases, _place(run.run, "run", candidate.mounts)), logins):
        raise TeamHomeRefusal("home_too_wide", field) from None
    paths = [(run.project, "project"), (run.source, "source")]
    paths.extend((run.run / name, "run") for name in MANAGED)
    if any(_overlap(candidate, _place(other, place, candidate.mounts)) for other, place in paths):
        raise TeamHomeRefusal("home_overlap", field) from None
    try:
        link = home.is_symlink()
    except (OSError, ValueError):
        raise TeamHomeRefusal("path_unreadable", field) from None
    if link:
        raise TeamHomeRefusal("home_link", field) from None
    return candidate


def check_home(run, kind, path=None):
    return Path(_checked_home(run, kind, path).key)


def _checked_homes(run):
    homes = {kind: _checked_home(run, kind) for kind in TEAM_HOSTS}
    for first, second in combinations(homes, 2):
        if _overlap(homes[first], homes[second]):
            raise TeamHomeRefusal("homes_overlap", HOME_KEYS[first] + "," + HOME_KEYS[second]) from None
    return {kind: Path(home.key) for kind, home in homes.items()}


def open_run(path, tables, *, interpreter=None, getcwd=os.getcwd):
    run = load_run(path, tables, admit_folder=admit_folder, interpreter=interpreter, getcwd=getcwd)
    return CheckedRun(**vars(run), checked_homes=_checked_homes(run))


def revalidate_run(run):
    for path in dict.fromkeys((run.run, Path(run.document["run"]))):
        if admit_folder(path) != run.run:
            raise TeamHomeRefusal("folder_changed", "run") from None


def revalidate_homes(run):
    for kind, current in _checked_homes(run).items():
        if current != run.checked_homes[kind]:
            raise TeamHomeRefusal("home_changed", HOME_KEYS[kind]) from None


def home_variables(run):
    return {entry(kind)["home"]["variable"]: run.checked_homes[kind]
            for kind in TEAM_HOSTS if kind == CODEX or run.uses(kind)}


def _space(run):
    probe = run.run
    try:
        while not probe.exists() and probe.parent != probe:
            probe = probe.parent
        free = shutil.disk_usage(str(probe)).free
    except (OSError, ValueError):
        raise TeamHomeRefusal("disk_unknown", "min_free_gb") from None
    if free / 2**30 < run.min_free_gb:
        raise TeamHomeRefusal("disk_low", "min_free_gb") from None


def _program(run, name, path, reason):
    found = which(name, path=path, outside=run.project, fence_program=True)
    if found is None:
        raise TeamHomeRefusal(reason, name) from None
    return found


def guard(run, command, environ=None):
    revalidate_run(run)
    revalidate_homes(run)
    if command == "down":
        return {}
    env = os.environ if environ is None else environ
    for variable, home in home_variables(run).items():
        ambient = env.get(variable)
        if ambient and real_key(ambient) != str(home):
            raise TeamHomeRefusal("other_home_set", variable) from None
    if command == "status":
        return {}
    _space(run)
    used = [kind for kind in TEAM_HOSTS if run.uses(kind)]
    programs = ["bwrap", "git"] + [get(kind).binaries[0] for kind in used]
    tools = {name: _program(run, name, env.get("PATH", os.defpath), "program_missing") for name in programs}
    recipes = current_recipes(run)
    path = recipe_path(recipes)
    for name, recipe in zip(("cargo", "cargo-nextest"), recipe_needs(recipes)):
        if recipe is not None:
            tools[name] = _program(run, name, path, "recipe_program_missing")
    if command in ("login", "up", "approve", "turn"):
        names = sorted({name for kind in used for name in billing_set(kind, env)})
        if names:
            raise TeamHomeRefusal("billing_set", ",".join(names)) from None
    return tools


def ownership(run, kind):
    place = HOME_KEYS[kind]
    try:
        record = parse_object(read_file(run.checked_homes[kind] / OWNER_MARK, place), place)
    except TeamRunRefusal as error:
        if error.reason in ("file_unreadable", "unsupported_platform"):
            raise
        if error.reason in ("file_missing", "file_unsafe"):
            raise TeamHomeRefusal("home_unmarked", place) from None
        raise TeamHomeRefusal("home_foreign", place) from None
    if record.get("run") != str(run.run) or record.get("initiative") != run.id:
        raise TeamHomeRefusal("home_foreign", place) from None
