# SPDX-License-Identifier: Apache-2.0
"""Run admission and pre-command parity with the original team command."""
import ast
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import io
from itertools import cycle, product
import json
import os
from pathlib import Path
import shutil
import sys
from types import SimpleNamespace

import pytest

from conftest import symlink_or_skip
from aegis_core import hosts, storage, team_run_config as config, team_run_homes as core, team_run_recipes as recipes
from aegis_core.team_host_registry import CLAUDE, CODEX, HOST_KINDS, TEAM_HOSTS, entry
from tools import hierarchy_team as legacy

MARK = "untrusted-marker"
LOGINS = sorted({entry(k)["home"]["owner_folder"] for k in HOST_KINDS})
FIELDS = ("run", "codex_home", "claude_home")
SPEND = ("login", "up", "approve", "turn")


def snapshot(root):
    return {p: os.readlink(p) if p.is_symlink() else p.read_bytes() if p.is_file() else p.lstat().st_mode
            for p in root.rglob("*")}


@contextmanager
def unchanged(root):
    before = snapshot(root)
    try:
        yield
    finally:
        assert snapshot(root) == before


@contextmanager
def refused(reason, place):
    with pytest.raises(config.TeamRunRefusal) as caught:
        yield
    error = caught.value
    assert error.__suppress_context__ and error.next_action
    assert MARK not in repr((error, error.args, str(error), error.reason, error.place, error.code,
                             error.status, error.next_action, error.as_dict()))
    assert error.as_dict() == dict(status="refused", code=1, reason=reason, place=place, next_action=error.next_action)


@pytest.fixture(params=["v1", "codex", "both", "claude"])
def case(request, tmp_path, monkeypatch):
    if os.name != "posix" or not storage.confined_descriptor_supported():
        pytest.skip("requires POSIX descriptor-relative reads")
    from tools import hierarchy_loop

    root = tmp_path.resolve()
    home, account, programs = root / 'home"\\', root / "account", root / "bin"
    for folder in (home, account, programs):
        folder.mkdir()
    for name in ("git", "bwrap", "codex", "claude", "cargo", "cargo-nextest"):
        (programs / name).touch(mode=0o755)
    (home / ".cargo").mkdir()
    symlink_or_skip(programs, home / ".cargo/bin", True)
    monkeypatch.setattr(core, "pwd", SimpleNamespace(getpwuid=lambda uid: SimpleNamespace(pw_dir=str(account))))
    disk = SimpleNamespace(free=10 * 2**30)
    monkeypatch.setattr(core, "shutil", SimpleNamespace(disk_usage=lambda path: disk))
    monkeypatch.setattr(legacy, "shutil", SimpleNamespace(disk_usage=lambda path: disk, which=shutil.which))
    tables = config.RunTables(legacy.hierarchy_provision.TEAM_LEVELS, legacy.OPTIONAL_ROLES, hierarchy_loop.INTERVAL_RANGE)
    doc = dict(schema=legacy.SCHEMA, run=str(root / "run"), project=str(root / "project"), source=str(root / "source"),
               base="a" * 40, branch="work", roles=[],
               initiative=dict(id="alpha", project="app", repository="app", target_branch="dev", priority="later"),
               lanes=[dict(id="build", kind="implementer", paths=["src"])],
               recipes=dict(keep=["rust-targeted-tests"], commit_identity=dict(name="tester", email="t@localhost")),
               preflight=dict(recipes=[], expect={}), limits={}, team=dict(model="model", reasoning=tables.levels[0]))
    if request.param != "v1":
        doc.update(schema=legacy.SCHEMA_V2, hosts=dict(root=CLAUDE if request.param == "claude" else CODEX,
                                                     team=CODEX if request.param == "codex" else CLAUDE))
    path = root / "run.json"
    path.write_text(json.dumps(doc))
    keys = {name for spec in hosts.HOSTS for name in spec.billing_variables}
    keys.update(("HOME", "PATH", "CODEX_HOME", "CLAUDE_CONFIG_DIR"))
    saved = {key: os.environ.pop(key, None) for key in keys}
    try:
        os.environ.update(HOME=str(home), PATH=str(programs))
        yield SimpleNamespace(root=root, home=home, account=account, programs=programs, disk=disk, doc=doc, path=path,
                              tables=tables, single=request.param in ("v1", "codex"))
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def opened(case, **changes):
    case.path.write_text(json.dumps(dict(case.doc, **changes)))
    with unchanged(case.root):
        return core.open_run(case.path, case.tables)


def reject_path(case, field, destination, reason, old=None, place=None, **extra):
    with refused(reason, place or field):
        opened(case, **{field: str(destination)}, **extra)
    if old is not None:
        with unchanged(case.root):
            if old:
                with pytest.raises(legacy.Stop):
                    legacy.guard(legacy.Run(str(case.path)), "down")
            else:
                assert legacy.guard(legacy.Run(str(case.path)), "down") == {}


def test_values(case):
    run = opened(case)
    with unchanged(case.root):
        old = legacy.Run(str(case.path))
        assert isinstance(run, core.CheckedRun)
        assert core.MANAGED == legacy.MANAGED and core.OWNER_MARK == legacy.OWNER_MARK
        assert recipes.recipe_file(run) == legacy.recipe_file(old)
        assert recipes.current_recipes(run) == legacy.current_recipes(old)
        if not case.single:
            assert {k: str(p) for k, p in run.checked_homes.items()} == old.validated_homes
        for command in ("init", "status", "down", *SPEND):
            assert core.guard(run, command) == legacy.guard(old, command)
        expected = {"CODEX_HOME": run.run / "codex-home"}
        if not case.single:
            expected["CLAUDE_CONFIG_DIR"] = run.run / "claude-home"
        assert core.home_variables(run) == expected
        for key in ("CODEX_HOME", "CLAUDE_CONFIG_DIR"):
            os.environ[key] = str(case.root / MARK)
            assert core.guard(run, "down") == {}
            if key in expected:
                with pytest.raises(legacy.Stop):
                    legacy.guard(old, "status")
                for command in ("status", "init", *SPEND):
                    with refused("other_home_set", key):
                        core.guard(run, command)
                os.environ[key] = str(expected[key])
            assert core.guard(run, "status") == legacy.guard(old, "status") == {}


def test_run_link_to_login(case):
    login = case.home / ".claude"
    login.mkdir()
    alias = case.root / MARK
    symlink_or_skip(login, alias, True)
    reject_path(case, "run", alias, "folder_in_login", not case.single, codex_home=str(case.root / "isolated"))
    assert not list(login.iterdir())


def test_default_home_and_old_mark(case):
    alias = case.root / "alias"
    symlink_or_skip(case.root / "real", alias, True)
    run = opened(case, run=str(alias / "run"))
    old = legacy.Run(str(case.path))
    assert run.run == case.root / "real/run"
    assert old.run == (alias / "run" if case.single else run.run)
    home = run.checked_homes[CLAUDE]
    home.mkdir(parents=True)
    mark = home / core.OWNER_MARK
    mark.write_text(json.dumps(dict(run=str(old.run), initiative=old.id)))
    with unchanged(case.root):
        if case.single:
            with refused("home_foreign", "claude_home"):
                core.ownership(run, CLAUDE)
        else:
            core.ownership(run, CLAUDE)
    alias.unlink()
    symlink_or_skip(case.root / "other", alias, True)
    with unchanged(case.root):
        assert legacy.guard(old, "down") == {}
        with refused("folder_changed", "run"):
            core.guard(run, "down")
    alias.unlink()
    symlink_or_skip(case.root / "real", alias, True)
    assert core.guard(run, "down") == {}
    symlink_or_skip(home, case.home / ".claude", True)
    # The login folder now lies in the run folder, so the run folder is refused before its homes are looked at.
    reject_path(case, "run", alias / "run", "folder_too_wide", not case.single)
    with unchanged(case.root), refused("folder_too_wide", "run"):
        core.guard(run, "down")


def test_login_matrix(case, monkeypatch):
    valid = opened(case)
    alias = case.root / "same-directory"
    alias.mkdir()
    for base, name in product((case.home, case.account), LOGINS):
        login = base / name
        login.mkdir()
        link = base / (name + "-alias")
        symlink_or_skip(login, link, True)

        def stat(path):
            return os.stat(login if Path(path) == alias else path)

        monkeypatch.setattr(core, "os", SimpleNamespace(stat=stat, getuid=os.getuid, environ=os.environ))
        backing = base / (name + "-backing")
        for target in (login, login / MARK, link / "new" / MARK, link, alias / "missing" / MARK, backing / MARK):
            if target.parent == backing:
                login.rename(backing)
                symlink_or_skip(backing, login, True)
            for field in FIELDS:
                if field == "claude_home" and case.doc["schema"] == legacy.SCHEMA:
                    with unchanged(case.root), refused("home_in_login", field):
                        core.check_home(valid, CLAUDE, target)
                    continue
                old = None
                if base == case.home and alias not in target.parents:
                    old = not case.single or field == "codex_home" and (name == ".codex" or target == link)
                extra = {"codex_home": str(case.root / "isolated")} if field == "run" else {}
                reason = "folder_in_login" if field == "run" else "home_in_login"
                reject_path(case, field, target, reason, old, **extra)


@pytest.fixture
def same_folder(monkeypatch):
    """One folder under two real paths, as a bind mount gives it."""
    now = {}

    def stat(path):
        return os.stat(now.get(Path(path), path))

    monkeypatch.setattr(core, "os", SimpleNamespace(stat=stat, getuid=os.getuid, environ=os.environ, defpath=os.defpath))

    @contextmanager
    def mounted(alias, target):
        now[alias] = target
        try:
            yield
        finally:
            del now[alias]

    return mounted


def test_run_folder_around_a_login(case, same_folder):
    isolated = {"codex_home": str(case.root / "isolated"), "claude_home": str(case.root / "isolated-too")}
    if case.doc["schema"] == legacy.SCHEMA:
        del isolated["claude_home"]
    around, link, alias = case.root / "around", case.root / "link", case.root / "alias"
    symlink_or_skip(case.home, link, True)
    # A login folder counts also before it exists, and where it really is when it is a link.
    symlink_or_skip(around / "login", case.account / LOGINS[0], True)
    for target in (case.home, link, case.account, around, case.root):
        reject_path(case, "run", target, "folder_too_wide", False if target == case.home else None, **isolated)
    alias.mkdir()
    valid = opened(case, run=str(alias), **isolated)
    for target in (case.home, case.account):
        with same_folder(alias, target):
            reject_path(case, "run", alias, "folder_too_wide", **isolated)
            with unchanged(case.root), refused("folder_too_wide", "run"):
                core.guard(valid, "down")
    assert core.guard(valid, "down") == {}
    for target in (case.home / "runs", case.home / ".codex-runs"):
        assert opened(case, run=str(target), **isolated).run == target
    for name in LOGINS:
        symlink_or_skip(case.root / "elsewhere" / name, case.home / name, True)
    reject_path(case, "run", case.home, "folder_too_wide", **isolated)


def test_same_folder_under_two_paths(case, same_folder):
    project, alias, other = case.root / "outer/project", case.root / "alias", case.root / "other"
    run_folder = Path(case.doc["run"])
    for folder in (project, case.root / "source", other, alias, *(run_folder / name for name in core.MANAGED)):
        folder.mkdir(parents=True)
    valid = opened(case, project=str(project), codex_home=str(alias))
    managed = [run_folder / name for name in core.MANAGED]
    rows = [(target, sub, "home_overlap") for target in (project, case.root / "source", *managed) for sub in ("", "sub")]
    rows += [(project.parent, "", "home_overlap")]
    rows += [(target, "", "home_too_wide") for target in (case.home, case.account, run_folder, case.root)]
    for target, sub, reason in rows:
        with same_folder(alias, target):
            reject_path(case, "codex_home", alias / sub, reason, project=str(project))
            if not sub:
                with unchanged(case.root), refused(reason, "codex_home"):
                    core.guard(valid, "down")
                with unchanged(case.root), refused(reason, "claude_home"):
                    core.check_home(valid, CLAUDE, alias)
    assert core.guard(valid, "down") == {}
    # Below the home folder, and beside the project in one folder, a home stays allowed.
    for target in (case.home, project.parent):
        with same_folder(alias, target):
            assert opened(case, codex_home=str(alias / "own"), project=str(project)).checked_homes[CODEX] == alias / "own"
    if case.doc["schema"] != legacy.SCHEMA:
        for first, second in ((alias, other), (alias / "sub", other), (alias, other / "sub")):
            with same_folder(alias, other):
                reject_path(case, "codex_home", first, "homes_overlap", place="claude_home,codex_home",
                            claude_home=str(second))


def row(number, parent, root, point, device="8:2", kind="ext4", source="/dev/disk", tags=""):
    """One line of a made-up mount table, with the escapes of the kernel."""
    root, point, source = ("".join("\\%03o" % ord(char) if char in " \t\n\\" else char for char in str(text))
                           for text in (root, point, source))
    return f"{number} {parent} {device} {root} {point} rw,relatime{tags} - {kind} {source} rw\n"


ROOT = row(20, 1, "/", "/")


@pytest.fixture
def readings(monkeypatch):
    """Answer the readings of the mount table in turn with these texts and errors."""
    def use(*answers):
        turn = cycle(answers)

        def read(mode):
            answer = next(turn)
            if isinstance(answer, OSError):
                raise answer
            return io.BytesIO(os.fsencode(answer))

        monkeypatch.setattr(core, "_MOUNT_TABLE", SimpleNamespace(open=read))

    return use


@pytest.fixture
def table(readings):
    """A made-up mount table: one disk at / and the given rows."""
    return lambda *rows: readings("".join((ROOT, *rows)))


def check(run, field, path):
    if field == "run":
        return core.admit_folder(path)
    return core.check_home(run, CODEX if field == "codex_home" else CLAUDE, path)


def test_login_folder_behind_a_mount(case, table):
    table()
    run = opened(case)
    # The name holds every character that the table escapes, and a text that looks like an escape.
    place = case.root / (MARK + " \t\n\\040")
    reasons = {field: ("folder_in_login", "folder_too_wide") if field == "run" else ("home_in_login", "home_too_wide")
               for field in FIELDS}
    for base, name, tags in product((case.home, case.account), LOGINS, ("", " shared:7 master:3 propagate_from:2")):
        login = base / name
        other = dict(device="0:44", kind="tmpfs", tags=tags)
        inside = [([row(30, 20, login, place, tags=tags)], place),
                  ([row(30, 20, login / "sessions", place, tags=tags)], place),
                  ([row(30, 20, login / "sessions", place, tags=tags)], place / "new/run"),
                  ([row(30, 20, place, login / "box", tags=tags)], place / "run"),
                  ([row(30, 20, "/", login / "box", **other), row(31, 20, "/", place, **other)], place)]
        around = [([row(30, 20, root, place / "a/b", tags=tags)], place)
                  for root in (login, login / "sessions", login / "auth.json", base, base.parent, "/")]
        around += [([row(30, 20, base.parent, place, tags=tags)], place),
                   ([row(30, 20, place / "run", login / "box", tags=tags)], place),
                   ([row(30, 20, "/", login / "box", **other), row(31, 20, "/x", place / "x", **other)], place)]
        for number, rows in enumerate((inside, around)):
            for lines, target in rows:
                table(*lines)
                for field in FIELDS:
                    with refused(reasons[field][number], field):
                        check(run, field, target)
        # Beside a login folder, a part of the home folder, another disk, and a login folder that a mount hides.
        for lines in ([row(30, 20, str(login) + "-old", place, tags=tags)],
                      [row(30, 20, base / "runs", place, tags=tags)],
                      [row(30, 20, base / "x", place / "x", tags=tags)], [row(30, 20, login, place, **other)],
                      [row(30, 20, "/", login, **other), row(31, 20, login, place, tags=tags)],
                      [row(30, 20, "/", "/dev", **other), row(31, 20, "/null", login / "auth.json", **other),
                       row(32, 20, "/null", place / ".env", **other)]):
            table(*lines)
            for field in FIELDS:
                assert check(run, field, place) == place


def test_mounts_on_mounts(case, table):
    table()
    login, place, free = case.home / LOGINS[0], case.root / "place", case.root / "free"
    run, inner = opened(case, run=str(place)), place / "auth"
    over = dict(device="0:9", kind="tmpfs")
    rows = [
        # The older mount was moved on top of the younger one: the parent tells it, the number and the order do not.
        (True, row(30, 31, login, inner), row(31, 20, free, inner)),
        (False, row(30, 31, free, inner), row(31, 20, login, inner)),
        # A mount on the folder above hides the older one below it, until something is mounted in the new one.
        (False, row(30, 20, login, inner), row(31, 20, free, place)),
        (True, row(30, 31, login, inner), row(31, 20, free, place)),
        # No path enters what was mounted over / later.
        (True, row(30, 20, "/", "/", **over), row(31, 20, login, inner)),
        (False, row(30, 20, "/", "/", **over), row(31, 30, login, inner)),
    ]
    for shared, *lines in rows:
        for order in (lines, lines[::-1]):
            table(*order)
            with unchanged(case.root):
                if shared:
                    for command in ("down", "status", "init", *SPEND):
                        with refused("folder_too_wide", "run"):
                            core.guard(run, command)
                    reject_path(case, "run", place, "folder_too_wide")
                else:
                    assert core.guard(run, "down") == {} and opened(case, run=str(place)).run == place


def test_homes_behind_a_mount(case, table):
    table()
    run = opened(case)
    place, shared = case.root / "place", case.root / "shared"
    managed = [run.run / name for name in core.MANAGED]
    for target in (run.project, run.source, *managed, run.run):
        reason = "home_too_wide" if target == run.run else "home_overlap"
        parts = [[row(30, 20, target, place / "in")]]
        if target != run.run:
            parts += [[row(30, 20, target / "sub", place)], [row(30, 20, target / "sub", place / "in")],
                      [row(30, 20, place / "sub", target / "in")],
                      [row(30, 20, shared / "a", target / "in"), row(31, 20, shared, place / "in")]]
        for lines in parts:
            table(*lines)
            for field in FIELDS[1:]:
                with refused(reason, field):
                    check(run, field, place)
    # A home in the run folder, with a mount of its own, and a run folder that is itself a mount.
    for lines in ([row(30, 20, shared / "a", run.project / "in"), row(31, 20, shared / "b", place)],
                  [row(30, 20, shared, run.run)], [row(30, 20, run.run / "own", place)]):
        table(*lines)
        assert check(run, "codex_home", place) == place and opened(case) == run
    if case.doc["schema"] == legacy.SCHEMA:
        return
    other = case.root / "other"
    for lines in ([row(30, 20, other / "sub", place)], [row(30, 20, place / "sub", other / "in")],
                  [row(30, 20, shared, place / "in"), row(31, 20, shared / "a", other / "in")],
                  [row(30, 20, shared / "a", place / "in"), row(31, 20, shared, other / "in")]):
        table(*lines)
        reject_path(case, "codex_home", place, "homes_overlap", place="claude_home,codex_home", claude_home=str(other))
    table(row(30, 20, shared / "a", place), row(31, 20, shared / "b", other))
    assert opened(case, codex_home=str(place), claude_home=str(other)).checked_homes == {CODEX: place, CLAUDE: other}


def test_network_mounts_name_their_folder_in_the_source(case, table):
    table()
    run, place = opened(case), case.root / "place"
    name = LOGINS[0]
    for kind in ("nfs", "nfs4"):
        def mounted(source, point, number=30):
            return row(number, 20, "/", point, device="0:50", kind=kind, source=source)

        homes = mounted("files:/vol/people/", case.home, 31)
        for folder, reason in ((name, "folder_in_login"), (name + "/sessions", "folder_in_login"),
                               ("", "folder_too_wide")):
            table(homes, mounted("[fe80::1]:/vol/people/" + folder, place))
            with refused(reason, "run"):
                core.admit_folder(place)
        table(homes, mounted("files:/", place))
        with refused("folder_too_wide", "run"):
            core.admit_folder(place)
        # The name of the home folder holds a backslash, which the kernel writes as an octal code in the source as well.
        table(mounted("files:/vol", case.root, 31), row(30, 31, "/", place, device="0:50", kind=kind,
                                                        source=f"files:/vol/{case.home.name}/{name}"))
        with refused("folder_in_login", "run"):
            core.admit_folder(place)
        # Every one of these rows has / as its root, but they are apart.
        for folder in ("/vol/work", "/vol/people/" + name + "-old", "/vol/people/run"):
            table(homes, mounted("files:" + folder, place))
            assert core.admit_folder(place) == place
            assert core.check_home(run, CODEX, place) == place


def test_mount_table_that_cannot_be_used(case, readings):
    readings(ROOT)
    run = opened(case)
    first, second = (row(number, 20, "/", case.root / name, device="0:44") for number, name in ((30, "x"), (31, "y")))
    whole = ROOT + first
    limit = 4 * 2**20
    longest = whole.replace("ext4", "x" * (limit - len(os.fsencode(whole)) + 4), 1)
    assert len(os.fsencode(longest)) == limit
    unusable = [[FileNotFoundError(MARK)], [PermissionError(MARK)], [ROOT, PermissionError(MARK)], [""], ["\n"],
                [first], [row(20, 1, "/", "/srv")], [ROOT + row(21, 2, "/", "/")],
                [ROOT + row(30, 1, case.home / LOGINS[0], run.run / "auth")],
                [whole + row(31, 20, "/other", case.root / "x")],
                [whole + second.replace("31 ", "30 ")], [whole + second[:40]], [whole + second.replace(" - ", " ")],
                [ROOT + "\n" + first], [longest + "\n"], [ROOT, whole]]
    for answers in unusable:
        for call in (lambda: core.admit_folder(run.run), lambda: core.check_home(run, CODEX),
                     lambda: core.guard(run, "down"), lambda: core.revalidate_homes(run), lambda: opened(case)):
            readings(*answers)
            with refused("mounts_unreadable", "mountinfo"):
                call()
    readings(longest)
    assert core.guard(run, "down") == {}
    # A first mount that names itself as its parent, and a mount point that is no UTF-8.
    for usable in (row(20, 20, "/", "/"), ROOT + row(30, 20, "/", os.fsdecode(b"/srv/\xff"), device="0:44")):
        readings(usable)
        assert core.guard(run, "down") == {}
    # The table changes during a reading: the state counts that two readings in a row show.
    login = ROOT + row(30, 20, case.home / LOGINS[0], run.run / "auth")
    readings(login, ROOT, ROOT)
    assert core.admit_folder(run.run) == run.run
    readings(ROOT, login, login)
    with refused("folder_too_wide", "run"):
        core.admit_folder(run.run)


def test_mount_table_of_this_system(case, monkeypatch):
    if sys.platform == "linux":
        assert core._MOUNT_TABLE == Path("/proc/self/mountinfo")
        assert core.guard(opened(case), "down") == {}
    else:
        assert core._MOUNT_TABLE is None
    # Without such a table the path and the identity decide, as before.
    monkeypatch.setattr(core, "_MOUNT_TABLE", None)
    assert core.guard(opened(case), "down") == {}
    reject_path(case, "run", case.home / LOGINS[0] / "x", "folder_in_login")


def test_separation(case):
    run = opened(case)
    link = case.root / "alias"
    symlink_or_skip(case.root / "real", link, True)
    login = case.account / ".codex"
    symlink_or_skip(case.root / "around" / "login", login, True)
    for field in FIELDS[1:]:
        old = field == "codex_home" or not case.single
        for target in (run.run, case.home, case.root / "around"):
            reject = None if target.name == "around" else old
            if case.doc["schema"] == legacy.SCHEMA and field == "claude_home":
                with unchanged(case.root), refused("home_too_wide", field):
                    core.check_home(run, CLAUDE, target)
            else:
                reject_path(case, field, target, "home_too_wide", reject)
        for target in (run.project, run.source, *(run.run / name for name in legacy.MANAGED), link):
            reason = "home_link" if target == link else "home_overlap"
            if case.doc["schema"] == legacy.SCHEMA and field == "claude_home":
                with unchanged(case.root), refused(reason, field):
                    core.check_home(run, CLAUDE, target)
            else:
                reject_path(case, field, target, reason, old)
    other = run.homes[CLAUDE]
    for first, second in ((other, other), (other / "sub", other), (link.parent / "wide", link.parent / "wide/sub")):
        if case.doc["schema"] == legacy.SCHEMA and second != other:
            continue
        extra = {} if second == other else {"claude_home": str(second)}
        reject_path(case, "codex_home", first, "homes_overlap", not case.single, "claude_home,codex_home", **extra)
    checked = opened(case, run=str(link / "new"), codex_home=str(link / "private"))
    assert checked.run == case.root / "real/new"
    assert checked.checked_homes[CODEX] == case.root / "real/private"
    assert core.check_home(checked, CODEX, link / "private") == checked.checked_homes[CODEX]


def test_lookup_failures(case, monkeypatch):
    loop = case.root / MARK
    symlink_or_skip(loop, loop, True)
    for field in ("run", "codex_home", "project", "source"):
        for bad in (loop, loop / "child"):
            reject_path(case, field, bad, "path_unreadable")
    closed = case.root / "closed"
    closed.mkdir()
    if os.getuid():
        closed.chmod(0)
        try:
            for field in ("run", "codex_home"):
                reject_path(case, field, closed / MARK, "path_unreadable")
            opened(case, source=str(closed / "source"), project=str(closed / "project"))
        finally:
            closed.chmod(0o700)
    login = case.account / LOGINS[0]
    symlink_or_skip(loop, login, True)
    with refused("login_folder_unreadable", login.name):
        opened(case)
    login.unlink()
    run = opened(case)
    run.run.mkdir()
    symlink_or_skip(loop, run.run / core.MANAGED[0])
    with unchanged(case.root), refused("path_unreadable", "run"):
        core.revalidate_homes(run)
    (run.run / core.MANAGED[0]).unlink()
    for bad in (MARK, ""):
        os.environ["HOME"] = bad
        with refused("account_unknown", "HOME"):
            opened(case)
    os.environ["HOME"] = str(case.home)
    opened(case)

    def missing(uid):
        raise KeyError(MARK)

    for database in (None, SimpleNamespace(getpwuid=missing), SimpleNamespace(getpwuid=lambda uid: SimpleNamespace(pw_dir=MARK))):
        monkeypatch.setattr(core, "pwd", database)
        with refused("account_unknown", "HOME"):
            opened(case)


def test_command_order(case, monkeypatch):
    run = opened(case)
    old = legacy.Run(str(case.path))
    seen = []

    def usage(folder):
        seen.append(Path(folder))
        return case.disk

    monkeypatch.setattr(core, "shutil", SimpleNamespace(disk_usage=usage))
    names = {k: hosts.get(k).billing_variables for k in TEAM_HOSTS}
    for group in names.values():
        os.environ.update({name: MARK if i else "" for i, name in enumerate(group)})
    expected = sorted(n for kind in names if run.uses(kind) for n in names[kind])
    case.disk.free = 0
    os.environ["PATH"] = ""
    with unchanged(case.root):
        assert core.guard(run, "down") == core.guard(run, "status") == {}
        assert not seen
        for command in ("init", *SPEND):
            with refused("disk_low", "min_free_gb"):
                core.guard(run, command)
            with pytest.raises(legacy.Stop):
                legacy.guard(old, command)
        assert set(seen) == {case.root}
        case.disk.free = 8 * 2**30
        with refused("program_missing", "bwrap"):
            core.guard(run, "init")
        os.environ["PATH"] = str(case.programs)
        assert core.guard(run, "init") == legacy.guard(old, "init")
        for command in SPEND:
            with refused("billing_set", ",".join(expected)):
                core.guard(run, command)
            with pytest.raises(legacy.Stop):
                legacy.guard(old, command)
        for kind, group in names.items():
            env = {"PATH": str(case.programs), group[0]: ""}
            if run.uses(kind):
                with refused("billing_set", group[0]):
                    core.guard(run, "turn", env)
            else:
                assert core.guard(run, "turn", env)

    def unavailable(folder):
        raise OSError(MARK)

    monkeypatch.setattr(core, "shutil", SimpleNamespace(disk_usage=unavailable))
    with unchanged(case.root), refused("disk_unknown", "min_free_gb"):
        core.guard(run, "init")


def test_programs(case):
    run = opened(case)
    old = legacy.Run(str(case.path))
    run.run.mkdir()
    value = recipes.recipe_file(run)
    value["path"] = [str(case.programs)]
    run.recipes.write_text(json.dumps(value))
    host_programs = {hosts.get(k).binaries[0]: k for k in TEAM_HOSTS}
    for name in ("git", "bwrap", *host_programs, "cargo", "cargo-nextest"):
        program = case.programs / name
        program.chmod(0o600)
        with unchanged(case.root):
            if name in host_programs and not run.uses(host_programs[name]):
                assert core.guard(run, "init") == legacy.guard(old, "init")
            else:
                assert core.guard(run, "down") == core.guard(run, "status") == {}
                for command in ("init", *SPEND):
                    with refused("recipe_program_missing" if name.startswith("cargo") else "program_missing", name):
                        core.guard(run, command)
                    with pytest.raises(legacy.Stop):
                        legacy.guard(old, command)
        program.chmod(0o755)


@pytest.mark.parametrize("location", ["project", "relative", "link"])
def test_git_path(case, location):
    run = opened(case)
    # Leave bwrap and every host program on the allowed path. Only git moves.
    folder = case.root / "relative" if location == "relative" else run.project
    folder.mkdir()
    git = case.programs / "git"
    git.rename(folder / "git")
    path = str(case.programs)
    if location == "link":
        symlink_or_skip(folder / "git", git)
    else:
        prefix = os.path.relpath(folder) if location == "relative" else str(folder)
        path = prefix + os.pathsep + path
    with unchanged(case.root), refused("program_missing", "git"):
        core.guard(run, "init", {"PATH": path})


def test_revalidation(case, monkeypatch):
    parent = case.root / "parent"
    run = opened(case, codex_home=str(parent / "private"))
    login = case.home / LOGINS[0]
    login.mkdir()
    other = case.root / "other"
    other.mkdir()
    for path, target, reason, field in (
        (run.run, login, "folder_in_login", "run"), (run.run, other, "folder_changed", "run"),
        (parent, login, "home_in_login", "codex_home"), (parent, other, "home_changed", "codex_home"),
    ):
        symlink_or_skip(target, path, True)
        with unchanged(case.root):
            for command in ("down", "status", "init", *SPEND):
                with refused(reason, field):
                    core.guard(run, command)
        path.unlink()
        assert core.guard(run, "status") == {}

    def move_home(folder):
        symlink_or_skip(other, parent, True)
        return case.disk

    monkeypatch.setattr(core, "shutil", SimpleNamespace(disk_usage=move_home))
    core.guard(run, "init")
    with unchanged(case.root), refused("home_changed", "codex_home"):
        core.revalidate_homes(run)


def test_recipes(case):
    template = case.root / "template"
    run = opened(case, recipes=dict(case.doc["recipes"], template=str(template)))
    old = legacy.Run(str(case.path))
    with unchanged(case.root), refused("file_missing", "recipes.template"):
        recipes.current_recipes(run)
    symlink_or_skip(legacy.DEFAULT_RECIPES, template)
    with unchanged(case.root):
        assert recipes.current_recipes(run) == legacy.recipe_file(old)
    template.unlink()
    run.run.mkdir()
    cargo = dict(recipes={"only": dict(steps=[["cargo", "+stable", "fmt"]])}, path=[])
    run.recipes.write_text(json.dumps(cargo))
    with unchanged(case.root):
        assert recipes.current_recipes(run) == cargo
        assert recipes.recipe_needs(cargo) == ("only", None)
        assert recipes.recipe_path(cargo) == ""
        with refused("recipe_program_missing", "cargo"):
            core.guard(run, "init")
    run.recipes.unlink()
    for path, place in ((template, "recipes.template"), (run.recipes, "recipes.json")):
        for bad in (None, {}, MARK, 1):
            for value in (dict(recipes={"x": dict(steps=bad)}), dict(recipes={}, path=bad)):
                path.write_text(json.dumps(value))
                with unchanged(case.root), refused("recipes_invalid", place):
                    recipes.current_recipes(run)
        for data, reason in ((b"{}", "recipes_invalid"), (b'{"recipes":[]}', "recipes_invalid"),
                             (b'{"recipes":{"x":1}}', "recipes_invalid"), (MARK.encode(), "invalid_json"),
                             (b"[]", "invalid_json"), (b"\xff", "invalid_json"), (b" " * 262145, "file_too_large")):
            path.write_bytes(data)
            with unchanged(case.root), refused(reason, place):
                recipes.current_recipes(run)
        path.unlink()
        path.mkdir()
        with unchanged(case.root), refused("file_unsafe", place):
            recipes.current_recipes(run)
        path.rmdir()
    for target in (template, legacy.DEFAULT_RECIPES):
        symlink_or_skip(target, run.recipes)
        with unchanged(case.root), refused("file_unsafe", "recipes.json"):
            recipes.current_recipes(run)
        run.recipes.unlink()
    os.mkfifo(run.recipes)
    with unchanged(case.root), refused("file_unsafe", "recipes.json"):
        recipes.current_recipes(run)
    run.recipes.unlink()
    for body, reason, place in (({}, "recipe_missing", "recipes.keep[0]"),
                                ({run.keep[0]: {"REPLACE": MARK}}, "recipe_placeholder", "recipes.template")):
        template.write_text(json.dumps(dict(recipes=body)))
        message = "no recipe" if not body else "still hold a placeholder"
        with unchanged(case.root), pytest.raises(ValueError, match=message):
            legacy.recipe_file(old)
        with unchanged(case.root), refused(reason, place):
            recipes.recipe_file(run)
    os.environ["HOME"] = "/" + "a" * 2048
    template.write_text(json.dumps(dict(recipes={run.keep[0]: {}}, hide=[recipes.HOME_PLACEHOLDER] * 150)))
    with unchanged(case.root), refused("invalid_json", "recipes.template"):
        recipes.recipe_file(run)
    template.write_bytes(legacy.DEFAULT_RECIPES.read_bytes())
    os.environ["HOME"] = str(case.root / "\udcff")
    with unchanged(case.root), refused("invalid_json", "recipes.template"):
        recipes.recipe_file(run)


def test_concurrent_commands(case):
    run = opened(case)
    run.run.mkdir()
    run.recipes.write_text(MARK)
    key = hosts.get(run.hosts["team"]).billing_variables[0]
    env = {"PATH": str(case.programs), key: ""}
    with ThreadPoolExecutor(max_workers=3) as pool:
        for reason, place in (("invalid_json", "recipes.json"), ("billing_set", key)):
            with unchanged(case.root):
                spend = pool.submit(core.guard, run, "turn", env)
                read = pool.submit(core.open_run, case.path, case.tables)
                status = pool.submit(core.guard, run, "status")
                with refused(reason, place):
                    spend.result()
                assert read.result() == run and status.result() == {}
            run.recipes.write_text(json.dumps({"recipes": {}}))
    with unchanged(case.root):
        assert core.guard(run, "turn")


def test_ownership(case):
    run = opened(case)
    for kind, home in run.checked_homes.items():
        home.mkdir(parents=True)
        mark = home / core.OWNER_MARK
        field = config.HOME_KEYS[kind]
        for shape in ("missing", "link", "folder"):
            if shape == "link":
                symlink_or_skip(case.path, mark)
            if shape == "folder":
                mark.unlink()
                mark.mkdir()
            with unchanged(case.root), refused("home_unmarked", field):
                core.ownership(run, kind)
        mark.rmdir()
        correct = dict(run=str(run.run), initiative=run.id)
        for raw in (MARK, "[]", " " * 262145, json.dumps(dict(correct, run=MARK)),
                    json.dumps(dict(correct, initiative=MARK))):
            mark.write_text(raw)
            with unchanged(case.root), refused("home_foreign", field):
                core.ownership(run, kind)
        mark.write_text(json.dumps(correct))
        if os.getuid():
            mark.chmod(0)
            try:
                with refused("file_unreadable", field):
                    core.ownership(run, kind)
            finally:
                mark.chmod(0o600)
        with unchanged(case.root), ThreadPoolExecutor(max_workers=2) as pool:
            checks = [pool.submit(core.ownership, run, kind), pool.submit(core.guard, run, "init")]
            assert checks[0].result() is None and checks[1].result()


def test_unsupported(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "descriptor_supported", lambda: False)
    run = SimpleNamespace(checked_homes={CODEX: tmp_path}, recipes=tmp_path / "recipes.json")
    with refused("unsupported_platform", "codex_home"):
        core.ownership(run, CODEX)
    with refused("unsupported_platform", "recipes.json"):
        recipes.current_recipes(run)


def test_billing_literals():
    names = {name for spec in hosts.HOSTS for name in spec.billing_variables}
    root = Path(core.__file__).parent
    actual = set()
    for path in root.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and any(n in node.value for n in names):
                actual.add(path.relative_to(root).as_posix())
    assert actual == {"hosts.py", "team_host_registry.py", "team_host_agy.py"}
