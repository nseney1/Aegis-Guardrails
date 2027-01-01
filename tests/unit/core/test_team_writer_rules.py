# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""One settings row and a real linked checkout, with planted homes only."""
import io
import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import pytest

from aegis_core import team_write_lock as lock
from aegis_core import team_writer_rules as rules
from aegis_core.diagnostic_messages import receipt_value
from aegis_core.gitsafe import GitError
from aegis_core.hosts import all_hosts
from aegis_core.team_host_registry import TEAM_HOSTS, entry
from tests.conftest import symlink_or_skip
from tests.helpers_team_git import owned_git
from tests.unit.core.test_team_write_lock import PYTHON, RUNTIME, bubblewrap

SUPPORTED = pytest.mark.skipif(not lock.descriptor_supported(), reason="needs Linux descriptors")
ORCHID = rules.WriterRow(
    "orchid", rules.AEGIS, "1.0", ("local",),
    ('{"root":"${worktree}","main":"$common","tmp":"$temp","home":"$own_home","cost":"$$",'
     '"names":[$variables],"closed":[$places],"files":[$reads],"hosts":[$addresses]}',),
    items=(("variables", '{"name":"$item","mode":"deny"}'), ("places", '"$item"'),
           ("reads", '"${item}"'), ("addresses", '"$item"')),
)
WALNUT = rules.WriterRow(
    "walnut", rules.OWN, "2", ("interactive",),
    ('files={"$temp"="write",$reads}', "allow=$addresses", "deny=$variables"),
    items=(("reads", '"$item"="read"'), ("addresses", "$item"), ("variables", "$item")),
    probe=("$worktree", "$reads", "$$item"), addresses=("z.example", "a.example"),
    variables=("EXTRA_NAME",),
)
ADVICE = {
    "row_invalid": "Correct the named field in the settings row of this company.",
    "worktree_invalid": "Name the top folder of a linked Git worktree.",
    "places_overlap": "Keep the worktree, the temporary folder and the named folders apart.",
    "path_unusable": "Use a path of letters, digits, spaces and / . _ - + : = @ % ~ only.",
    "unsupported_platform": "Aegis runs tests only on Linux in this version. Run them on a Linux computer.",
    "login_places_missing": "Supply the list of login places; it must not be empty.",
    "place_invalid": "Name an existing folder or file by its absolute path without links.",
    "login_place_open": "Take this place out of the settings, or name a smaller folder beside the login.",
    "place_reserved": "Name another place or a folder below /tmp; the lock has its own /proc, /dev, /tmp and /var/tmp.",
}


def refused(reason, place, row, folders, **changes):
    with pytest.raises(lock.LockRefusal) as error:
        rules.writer_rules(row, **{**folders, **changes})
    custom = reason in ("row_invalid", "worktree_invalid", "places_overlap", "path_unusable")
    assert type(error.value) is (rules.RulesRefusal if custom else lock.LockRefusal)
    expected = receipt_value(place, limit=256) if type(place) is str else None
    assert error.value.as_dict() == dict(status="refused", reason=reason, next_action=ADVICE[reason], place=expected)


def linked(main, tree):
    main.mkdir(parents=True)
    owned_git(main, "init", "-q")
    owned_git(main, "commit", "--allow-empty", "-qm", "start")
    owned_git(main, "worktree", "add", "--detach", str(tree))


@pytest.fixture
def folders(tmp_path, monkeypatch):
    home = tmp_path / "person"
    for path in (home / ".config" / "inside", tmp_path / "temp", tmp_path / "run"):
        path.mkdir(parents=True)
    linked(tmp_path / "main", tmp_path / "tree")
    monkeypatch.setattr(rules, "login_places", lambda: lock.login_places([home]))
    monkeypatch.setattr(rules, "_home", lambda: str(home))
    return dict(worktree=str(tmp_path / "tree"), temp=str(tmp_path / "temp"), own_home=str(tmp_path / "run"))


def snapshot(root):
    result = {}
    for path in root.rglob("*"):
        info = path.lstat()
        result[path] = (info.st_mode, info.st_size, info.st_ctime_ns)
    return result


@SUPPORTED
def test_rules(tmp_path, folders):
    tree, temp, home = folders["worktree"], folders["temp"], folders["own_home"]
    common = str(tmp_path / "main/.git")
    first = tmp_path / "folder é+_-=@%~:"
    last = tmp_path / "treehouse"
    first.mkdir()
    last.touch()
    reads = (str(last), common, str(first), str(last))
    places = (*lock.login_places([tmp_path / "person"]), home)
    names = tuple(sorted({name for host in all_hosts() for name in host.billing_variables}))
    extra = tuple(sorted((*names, "EXTRA_NAME")))
    files = [common, str(first), str(last)]
    expected = lock.LockRules((common, tree + "/.git", *files[1:]), (tree,), temp, tree, places)
    obj = dict(root=tree, main=common, tmp=temp, home=home, cost="$",
               names=[dict(name=name, mode="deny") for name in names],
               closed=list(places), files=files, hosts=[])
    table = ",".join(f'"{name}"="read"' for name in files)
    args = ('files={"' + temp + '"="write",' + table + '}', "allow=z.example,a.example", "deny=" + ",".join(extra))
    before = snapshot(tmp_path)
    for way in (rules.OWN, rules.AEGIS):
        for on in (False, True):
            one = rules.writer_rules(replace(ORCHID, way=way, on=on), **folders, reads=reads)
            assert json.loads(one.arguments[0]) == obj
            value = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
            assert one == rules.WriterRules(expected, (value,), (), names)
            two = rules.writer_rules(replace(WALNUT, way=way, on=on), **folders, reads=reads)
            assert two == rules.WriterRules(expected, args, (tree, table, "$item"), extra)
    assert snapshot(tmp_path) == before


def invalid_fields():
    long = "x" * 65537
    many = tuple(map(str, range(65)))
    yield "kind", (None, "", "x" * 65, "a/b")
    yield "way", (None, "both", "")
    yield "version", (1, "", "v" * 129, "1 2")
    yield "logins", ((), ("",), ("a" * 65,), ("a/b",))
    for name in ("arguments", "probe", "old_switches"):
        yield name, (("",), (long,), ("\0",))
    yield "arguments", ((),)
    for name in ("logins", "arguments", "probe", "old_switches", "addresses",
                 "own_reads", "variables", "needs", "leaves"):
        yield name, ([], None, ([],), many)
        if name not in ("arguments", "probe"):
            yield name, (("a.io", "a.io"),)
    pair = ("places", "$item")
    yield "items", (None, [], ("a",), (("places",),), (list(pair),), (([], "$item"),),
                    (("places", []),), (("other", "$item"),), (pair, ("places", "x$item")),
                    (*ORCHID.items, pair))
    for text in ("", "plain", "$$item", "$item$other", "$item$", "$item\0", "$item" + long):
        yield "items", ((("places", text),),)
    yield "first_event", (None, "[]", "{", '{"a":0,"a":1}', '{"a":NaN}', "{}" + " " * 65535,
                          '{"a":' + "[" * 30000 + "]" * 30000 + "}")
    for address in ("*.test", "A.test", "https://a.test", "a.test:1", "one", "a" * 64 + ".test",
                    "-a.test", "a-.test", "a..test", "10.0.0.1", "a.1b", "a." * 126 + "ab"):
        yield "addresses", ((address,),)
    yield "variables", (("",), ("a" * 129,), ("1a",), ("A-B",), ("A", "A"))
    yield "needs", (("",), ("x" * 65,), ("x:y",))
    for path in ("", "/a", "a/", "a//b", ".", "a/../b", "a/" * 16 + "a", "a" * 129, "a:b"):
        yield "leaves", ((path,),)
        yield "own_reads", ((path,),)
    yield "on", (1, None, "yes")


@SUPPORTED
def test_invalid_row(tmp_path, monkeypatch):
    monkeypatch.setattr(rules, "login_places", lambda: pytest.fail("read login places"))
    missing = dict(worktree=str(tmp_path / "w"), temp=str(tmp_path / "t"), own_home=str(tmp_path / "h"))
    refused("row_invalid", None, None, missing)
    base = replace(WALNUT, kind=TEAM_HOSTS[0])
    for name, values in invalid_fields():
        for value in values:
            refused("row_invalid", name, replace(base, **{name: value}), missing)
    for name in ("arguments", "probe"):
        for bad in ("$unknown", "$", "$places"):
            refused("row_invalid", name, replace(WALNUT, **{name: (bad,)}), missing)
    for row in (replace(base, way=rules.AEGIS), WALNUT):
        refused("row_invalid", "own_reads", replace(row, own_reads=("bin",)), missing)
    refused("row_invalid", "kind", replace(base, kind="", way=None), missing)
    refused("row_invalid", "on", replace(base, arguments=("$",), on=1), missing)
    refused("row_invalid", "arguments", replace(base, arguments=("$",), probe=("$",)), missing)


@SUPPORTED
def test_bounds(folders):
    row = replace(ORCHID, kind="x" * 64, version="v" * 128, logins=tuple(map(str, range(64))),
                  arguments=("a" * 65536,) * 2, probe=("run", "run"), old_switches=("$",),
                  addresses=(("a" * 63 + ".") * 3 + "b" * 61,),
                  variables=("X" * 128,), needs=("p" * 64,), leaves=("/".join(["l" * 128] * 16),))
    for event in ("", "{}" + " " * 65534):
        result = rules.writer_rules(replace(row, first_event=event), **folders)
        assert result.arguments == row.arguments
        assert result.probe == ("run", "run")


@SUPPORTED
def test_forms(tmp_path, folders):
    link = tmp_path / "link"
    symlink_or_skip(folders["temp"], link, True)
    file = tmp_path / "file"
    file.touch()
    before = snapshot(tmp_path)
    for place in ("relative", str(tmp_path / "absent"), str(link), folders["temp"] + "/",
                  "/" + folders["temp"], "/\0", "/" + "a" * 4096, "/\ud800", str(file), None):
        for name in folders:
            refused("place_invalid", place, ORCHID, folders, **{name: place})
    refused("place_invalid", str(link), ORCHID, folders, reads=(str(link),))
    for reads in ([], None, (str(file),) * 65, (None,)):
        refused("place_invalid", None, ORCHID, folders, reads=reads)
    assert snapshot(tmp_path) == before
    for name in ("bad[", "bad,"):
        bad = tmp_path / name
        bad.mkdir()
        for key in folders:
            refused("path_unusable", str(bad), ORCHID, folders, **{key: str(bad)})
        refused("path_unusable", str(bad), ORCHID, folders, reads=(str(bad),))


@SUPPORTED
def test_places(tmp_path, folders):
    person = tmp_path / "person"
    tree, temp = Path(folders["worktree"]), Path(folders["temp"])
    common = tmp_path / "main/.git"
    for place in (person, person / ".config", person / ".config/inside", folders["own_home"],
                  "/proc", "/proc/sys", "/dev"):
        reason = "place_reserved" if place in ("/proc", "/proc/sys", "/dev") else "login_place_open"
        for name in ("worktree", "temp", "reads"):
            value = (str(place),) if name == "reads" else str(place)
            refused(reason, str(place), WALNUT, folders, **{name: value})
    for place in (tree / "sub", temp / "sub"):
        place.mkdir()
    refused("places_overlap", str(tree / "sub"), WALNUT, folders, temp=str(tree / "sub"))
    for place in (tree / "sub", temp / "sub", temp, tree):
        refused("places_overlap", str(place), WALNUT, folders, reads=(str(place),))
    for path in (common / "objects", common.parent, common):
        refused("places_overlap", str(common), WALNUT, folders, temp=str(path))
    refused("places_overlap", str(tree), WALNUT, folders, temp=str(tree), reads=(str(temp),))


@SUPPORTED
def test_worktree(tmp_path, folders, monkeypatch):
    tree = Path(folders["worktree"])
    main = tmp_path / "main"
    plain = tmp_path / "plain"
    plain.mkdir()
    sub = tree / "sub"
    sub.mkdir()
    for bad in (sub, main, plain):
        refused("worktree_invalid", str(bad), ORCHID, folders, worktree=str(bad))
    pointer = tree / ".git"
    saved = pointer.read_bytes()
    pointer.unlink()
    refused("worktree_invalid", str(tree), ORCHID, folders)
    pointer.write_text("gitdir: absent\n")
    refused("worktree_invalid", str(tree), ORCHID, folders)
    pointer.write_bytes(saved)
    other = tmp_path / "other"
    other.mkdir()
    owned_git(main, "config", "core.worktree", str(other))
    (plain / ".git").write_text(f"gitdir: {main}/.git\n")
    refused("worktree_invalid", str(plain), ORCHID, folders, worktree=str(plain))
    for index, (parent, reason) in enumerate((
        ("person/.config/dots", "login_place_open"), ("run/dots", "login_place_open"), ("bad[", "path_unusable")
    )):
        repo = tmp_path / parent
        work = tmp_path / f"outside{index}"
        linked(repo, work)
        for row in (ORCHID, WALNUT):
            refused(reason, str(repo / ".git"), row, folders, worktree=str(work))
    monkeypatch.setattr(rules, "login_places", lambda: ("/bad[",))
    refused("path_unusable", "/bad[", ORCHID, folders, own_home=None)


@SUPPORTED
def test_own_folder(tmp_path, folders):
    kind = TEAM_HOSTS[0]
    top = tmp_path / "person" / entry(kind)["home"]["owner_folder"]
    part = top / "bin"
    part.mkdir(parents=True)
    extra = tmp_path / "data"
    extra.mkdir()
    common = str(tmp_path / "main/.git")
    row = replace(ORCHID, kind=kind, way=rules.OWN, own_reads=("bin",))
    result = rules.writer_rules(row, **folders, reads=(str(extra),))
    assert json.loads(result.arguments[0])["files"] == [common, str(part), str(extra)]
    assert result.lock.read == (common, folders["worktree"] + "/.git", str(extra))
    symlink_or_skip(extra, top / "out", True)
    symlink_or_skip(top, top / "self", True)
    for name, target in (("absent", top / "absent"), ("out", extra), ("self", top)):
        refused("place_invalid", str(target), replace(row, own_reads=(name,)), folders)
    child = part / "run"
    child.mkdir()
    for path in (part, child):
        refused("login_place_open", str(part), row, folders, own_home=str(path))
    refused("login_place_open", str(part), replace(row, own_reads=("bin", "absent")),
            folders, own_home=str(child))
    inside = rules.writer_rules(row, **{**folders, "own_home": str(top)})
    assert inside.lock.login_places == (*lock.login_places([tmp_path / "person"]), str(top))
    assert json.loads(inside.arguments[0])["closed"] == list(inside.lock.login_places)


@SUPPORTED
def test_git_errors_and_links(folders, tmp_path, monkeypatch):
    tree = folders["worktree"]
    pointer = Path(tree) / ".git"
    moved = pointer.rename(tmp_path / "pointer")
    symlink_or_skip(moved, pointer)
    refused("worktree_invalid", tree, WALNUT, folders)
    pointer.unlink()
    moved.rename(pointer)

    def broken(_):
        raise GitError("failed query")

    def unavailable(_):
        raise OSError("unavailable")

    alias = tmp_path / "alias"
    symlink_or_skip(tmp_path / "person/.config", alias, True)
    monkeypatch.setattr(rules, "common_dir", lambda _: alias)
    refused("login_place_open", str(tmp_path / "person/.config"), ORCHID, folders)
    monkeypatch.setattr(rules, "common_dir", lambda _: pointer)
    refused("worktree_invalid", tree, ORCHID, folders)
    monkeypatch.setattr(rules, "common_dir", broken)
    refused("worktree_invalid", tree, ORCHID, folders)
    monkeypatch.setattr(rules, "toplevel", unavailable)
    refused("worktree_invalid", tree, ORCHID, folders)


def test_public_surface(monkeypatch):
    assert rules.__all__ == ["OWN", "AEGIS", "WriterRow", "WriterRules", "RulesRefusal", "ROWS",
                             "row_for", "writer_rules"]
    assert (rules.OWN, rules.AEGIS) == ("own", "aegis")
    assert rules.ROWS == ()
    assert rules.row_for("orchid") is None
    monkeypatch.setattr(rules, "ROWS", (ORCHID, WALNUT))
    assert rules.row_for("orchid") is ORCHID
    assert rules.row_for("walnut") is WALNUT
    assert rules.row_for("missing") is None
    assert rules.row_for([]) is None
    monkeypatch.setattr(rules, "descriptor_supported", lambda: False)
    refused("unsupported_platform", None, None, dict(worktree=None, temp=None, own_home=None))
    assert rules.row_for("walnut") is WALNUT


@SUPPORTED
def test_retry_and_concurrent_calls(tmp_path, folders, monkeypatch):
    def missing():
        raise lock.LockRefusal("login_places_missing")

    monkeypatch.setattr(rules, "login_places", missing)
    refused("login_places_missing", None, ORCHID, folders)
    monkeypatch.setattr(rules, "login_places", lambda: lock.login_places([tmp_path / "person"]))
    alternate = tmp_path / "alternate"
    alternate.mkdir()

    def build(home):
        return rules.writer_rules(ORCHID, **{**folders, "own_home": home})

    homes = (str(alternate), folders["own_home"])
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(build, homes, timeout=30))
    for home, result in zip(homes, results):
        assert result.lock.login_places == (*lock.login_places([tmp_path / "person"]), home)
        assert json.loads(result.arguments[0])["home"] == home


@SUPPORTED
def test_lock_holds(tmp_path, folders, monkeypatch, bubblewrap):
    monkeypatch.setattr(lock, "SYSTEM_PLACES", RUNTIME)
    hidden = tmp_path / "run/hidden"
    hidden.touch()
    common = tmp_path / "main/.git"
    policy = rules.writer_rules(ORCHID, **folders)
    script = """
from pathlib import Path
import sys

common, hidden = map(Path, sys.argv[1:])
Path("output").touch()
Path("/tmp/output").touch()
assert Path(".git").read_bytes()
assert (common / "HEAD").read_bytes()
for path, mode, expected in ((Path(".git"), "ab", 30), (common / "new", "xb", 30), (hidden, "rb", 2)):
    try:
        with path.open(mode):
            raise AssertionError("unexpected access")
    except OSError as error:
        assert error.errno == expected, error
"""
    output = io.BytesIO()
    result = lock.run_locked(policy.lock, [PYTHON, "-I", "-c", script, str(common), str(hidden)], {},
                             timeout=10, output=output, output_limit=4096)
    assert result.exit == 0, output.getvalue()
    assert result.proved
    assert (tmp_path / "tree/output").is_file()
    assert (tmp_path / "temp/output").is_file()
