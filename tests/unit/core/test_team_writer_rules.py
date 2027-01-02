# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""One settings row and a real linked checkout, with planted homes only."""
import hashlib
import io
import json
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, asdict, fields, replace
from pathlib import Path
from string import Template

import pytest

from aegis_core import pathlookup
from aegis_core import team_write_lock as lock
from aegis_core import team_writer_rules as rules
from aegis_core.diagnostic_messages import receipt_value
from aegis_core.gitsafe import GitError
from aegis_core.hosts import all_hosts
from aegis_core.storage_confined import ConfinedFileError
from aegis_core.team_escape_proof import Binding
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
    "login_not_covered": "Choose a login covered by this settings row.",
    "mode_unknown": "Choose new or resume.",
    "program_missing": "Supply the absolute path of the installed program.",
    "computer_unknown": "Check the computer identity and system settings, then retry.",
}
RULE_REASONS = {
    "row_invalid", "worktree_invalid", "places_overlap", "path_unusable",
    "login_not_covered", "mode_unknown", "program_missing", "computer_unknown",
}
BARE = rules.WriterRow("bare", rules.AEGIS, "1", ("local",), ("start=$worktree",))
IDENT = b"0123456789abcdef0123456789abcdef"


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
                             "row_for", "writer_rules", "ProofFacts", "proof_facts"]
    assert (rules.OWN, rules.AEGIS) == ("own", "aegis")
    assert rules.ROWS == ()
    assert rules.row_for("orchid") is None
    monkeypatch.setattr(rules, "ROWS", (ORCHID, WALNUT))
    assert rules.row_for("orchid") is ORCHID
    assert rules.row_for("walnut") is WALNUT
    assert rules.row_for("missing") is None
    assert rules.row_for([]) is None
    assert [field.name for field in fields(rules.ProofFacts)] == ["binding", "available", "folder"]
    sample = rules.ProofFacts(
        Binding("kind", "1", "Linux-1-x", "a" * 64, "local", "new", "b" * 64, 1, 1),
        False, Path("write-proof"))
    with pytest.raises(FrozenInstanceError):
        sample.available = True
    monkeypatch.setattr(rules, "descriptor_supported", lambda: False)
    refused("unsupported_platform", None, None, dict(worktree=None, temp=None, own_home=None))
    facts_refused("unsupported_platform", None, None, program=None, login=None, mode=None)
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


def facts_refused(reason, place, row, **kwargs):
    with pytest.raises(lock.LockRefusal) as error:
        rules.proof_facts(row, **kwargs)
    assert type(error.value) is (rules.RulesRefusal if reason in RULE_REASONS else lock.LockRefusal)
    expected = receipt_value(place, limit=256) if type(place) is str else None
    assert error.value.as_dict() == dict(status="refused", reason=reason, next_action=ADVICE[reason], place=expected)
    return error.value


def both_refused(reason, place, row, folders, reads=()):
    refused(reason, place, row, folders, reads=reads)
    facts_refused(reason, place, row, program=None, login="local", mode="new", reads=reads)


def digest(value):
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def machine_digest(ident):
    return hashlib.sha256(b"aegis writer lock\0" + ident).hexdigest()


def measured(path):
    resolved = os.path.realpath(path)
    info = os.stat(resolved)
    return [resolved, info.st_size, info.st_mtime_ns]


def independent_rules(row, parts, reads, places):
    """Placeholder render from the order, not from the function under test."""
    folders = dict(worktree="<worktree>", common="<common>", temp="<temp>", own_home="<own home>")
    closed = (*places, "<own home>")
    opened = tuple(dict.fromkeys(("<common>", "<worktree>/.git", *reads)))
    names = tuple(sorted({name for host in all_hosts() for name in host.billing_variables}.union(row.variables)))
    lists = dict(reads=tuple(dict.fromkeys(("<common>", *parts, *reads))), places=closed,
                 variables=names, addresses=row.addresses)
    values = dict(folders)
    for name, text in row.items:
        values[name] = ",".join(Template(text).substitute(item=item) for item in lists[name])
    arguments = tuple(Template(text).substitute(values) for text in row.arguments)
    probe = tuple(Template(text).substitute(values) for text in row.probe)
    rules_lock = lock.LockRules(opened, ("<worktree>",), "<temp>", "<worktree>", closed)
    return rules.WriterRules(rules_lock, arguments, probe, names)


def expect_facts(row, program, login, mode, reads, places, ident, state, need_files, available, parts=()):
    canonical = tuple(sorted(set(reads)))
    rendered = independent_rules(row, parts, canonical, places)
    files = [measured(program), *need_files]
    settings = asdict(row)
    del settings["on"]
    del settings["logins"]
    info = os.uname()
    binding = Binding(
        row.kind, row.version, info.sysname + "-" + info.release + "-" + info.machine,
        machine_digest(ident), login, mode, digest([settings, asdict(rendered), files]),
        len(rendered.lock.login_places), len(rendered.variables))
    folder = Path(state).resolve() / "write-proof" / ",".join((row.kind, login, mode, digest(canonical)[:16]))
    return rules.ProofFacts(binding, available, folder)


def arm(monkeypatch, tmp_path, ident=IDENT):
    home = tmp_path / "person"
    home.mkdir(exist_ok=True)
    program = tmp_path / "program"
    program.write_bytes(b"v1")
    program.chmod(0o644)
    state = tmp_path / "state-root"
    monkeypatch.setattr(rules, "login_places", lambda: lock.login_places([home]))
    monkeypatch.setattr(rules, "_home", lambda: str(home))
    monkeypatch.setattr(rules, "default_state_root", lambda: str(state))
    monkeypatch.setattr(rules, "read_checked_file", lambda root, parts, limit: (ident, None))
    return home, program, state


def hidden(text, marker):
    if marker:
        assert marker not in text


@SUPPORTED
def test_facts_share_row_and_read_refusals(tmp_path, folders):
    missing = dict(worktree=str(tmp_path / "w"), temp=str(tmp_path / "t"), own_home=str(tmp_path / "h"))
    both_refused("row_invalid", None, None, missing)
    base = replace(WALNUT, kind=TEAM_HOSTS[0])
    for name, values in invalid_fields():
        for value in values:
            both_refused("row_invalid", name, replace(base, **{name: value}), missing)
    for name in ("arguments", "probe"):
        for bad in ("$unknown", "$", "$places"):
            both_refused("row_invalid", name, replace(WALNUT, **{name: (bad,)}), missing)
    for way in (rules.OWN, rules.AEGIS):
        both_refused("place_invalid", "/nope", replace(ORCHID, way=way), folders, reads=("/nope",))
    both_refused("place_invalid", None, ORCHID, folders, reads=[])
    both_refused("place_reserved", "/proc", ORCHID, folders, reads=("/proc",))
    both_refused("login_place_open", str(tmp_path / "person/.config"), ORCHID, folders,
                 reads=(str(tmp_path / "person/.config"),))
    kind = TEAM_HOSTS[0]
    top = tmp_path / "person" / entry(kind)["home"]["owner_folder"]
    absent = os.path.realpath(str(top / "missing-part"))
    own = replace(ORCHID, kind=kind, way=rules.OWN, own_reads=("missing-part",))
    both_refused("place_invalid", absent, own, folders)
    bad = tmp_path / "bad["
    bad.mkdir()
    both_refused("path_unusable", str(bad), ORCHID, folders, reads=(str(bad),))
    link = tmp_path / "read-link"
    symlink_or_skip(folders["temp"], link, True)
    both_refused("place_invalid", str(link), ORCHID, folders, reads=(str(link),))


@SUPPORTED
def test_facts_refusal_order(tmp_path, monkeypatch):
    home, program, state = arm(monkeypatch, tmp_path)

    def places_closed():
        raise AssertionError("login places")

    monkeypatch.setattr(rules, "login_places", places_closed)
    facts_refused("login_not_covered", None, ORCHID, program=None, login="other", mode="later")
    facts_refused("mode_unknown", None, ORCHID, program=None, login="local", mode="later")
    monkeypatch.setattr(rules, "login_places", lambda: lock.login_places([home]))
    origin = os.getcwd()
    try:
        os.chdir(program.parent)
        facts_refused("program_missing", None, BARE, program=program.name, login="local", mode="new")
    finally:
        os.chdir(origin)
    folder = tmp_path / "program-dir"
    folder.mkdir()
    for program_value in (str(tmp_path / "missing-program"), str(folder), None, "/tmp/\0program"):
        facts_refused("program_missing", None, BARE, program=program_value, login="local", mode="new")

    def unread(*args, **kwargs):
        raise AssertionError("machine")

    loop = tmp_path / "loop"
    symlink_or_skip("loop", loop)
    monkeypatch.setattr(rules, "read_checked_file", unread)
    before = snapshot(tmp_path)
    monkeypatch.setattr(rules, "default_state_root", lambda: None)
    facts_refused("login_places_missing", None, BARE, program=str(program), login="local", mode="new")
    monkeypatch.setattr(rules, "default_state_root", lambda: str(loop))
    facts_refused("login_places_missing", None, BARE, program=str(program), login="local", mode="new")
    assert snapshot(tmp_path) == before
    assert not state.exists()


@SUPPORTED
def test_computer_unknown_hides_input(tmp_path, monkeypatch, capsys):
    home, program, _state = arm(monkeypatch, tmp_path)
    marker = IDENT.decode("ascii")
    samples = (
        b"", b"ABCDEFabcdef0123456789abcdef0123", b"0123456789abcdef0123456789abcdefg",
        IDENT[:31], IDENT + b"0", IDENT + b"\n\n", IDENT + b"\r\n", b" \n" + IDENT + b"\n",
        b"\t" + IDENT, IDENT + b" ",
    )

    def show(raw):
        monkeypatch.setattr(rules, "read_checked_file", lambda root, parts, limit: (raw, None))
        error = facts_refused("computer_unknown", None, BARE, program=str(program), login="local", mode="new")
        leaked = raw.decode("ascii", "replace")
        text = str(error) + repr(error) + repr(error.as_dict())
        hidden(text, marker if marker in leaked else leaked.strip())
        assert error.__cause__ is None

    for raw in samples:
        show(raw)

    def broken(*args, **kwargs):
        raise ConfinedFileError("io")

    monkeypatch.setattr(rules, "read_checked_file", broken)
    error = facts_refused("computer_unknown", None, BARE, program=str(program), login="local", mode="new")
    assert error.__cause__ is None
    hidden(repr(error), "confined file")

    class BrokenName:
        path = os.path
        stat = staticmethod(os.stat)

        def uname(self):
            raise OSError("secret-uname-marker")

    monkeypatch.setattr(rules, "read_checked_file", lambda root, parts, limit: (IDENT, None))
    monkeypatch.setattr(rules, "os", BrokenName())
    error = facts_refused("computer_unknown", None, BARE, program=str(program), login="local", mode="new")
    assert error.__cause__ is None
    hidden(repr(error), "secret-uname-marker")

    class SystemInfo:
        sysname = "bad system"
        release = "1"
        machine = "x"

    class BadSystem:
        path = os.path
        stat = staticmethod(os.stat)

        def uname(self):
            return SystemInfo()

    monkeypatch.setattr(rules, "os", BadSystem())
    error = facts_refused("computer_unknown", None, BARE, program=str(program), login="local", mode="new")
    assert error.__cause__ is None
    hidden(repr(error), "bad system")
    hidden(str(error.as_dict()), "context_invalid")
    captured = capsys.readouterr()
    hidden(captured.out, marker)
    hidden(captured.err, marker)
    assert home.is_dir()


@SUPPORTED
def test_machine_digest_ignores_one_line_feed(tmp_path, monkeypatch, capsys):
    _home, program, state = arm(monkeypatch, tmp_path)
    places = lock.login_places([tmp_path / "person"])

    def ask(ident, feed):
        raw = ident + (b"\n" if feed else b"")
        monkeypatch.setattr(rules, "read_checked_file", lambda root, parts, limit: (raw, None))
        return rules.proof_facts(BARE, program=str(program), login="local", mode="new")

    plain = ask(IDENT, False)
    fed = ask(IDENT, True)
    assert plain == fed
    assert plain == expect_facts(BARE, str(program), "local", "new", (), places, IDENT, str(state), (), True)
    assert plain.binding.machine == machine_digest(IDENT)
    other = IDENT[:31] + b"0"
    changed = ask(other, False)
    assert changed.binding.machine == machine_digest(other)
    assert replace(changed.binding, machine=plain.binding.machine) == plain.binding
    assert changed.available is plain.available
    assert changed.folder == plain.folder
    leaked = IDENT.decode("ascii")
    hidden(repr(plain), leaked)
    hidden(repr(changed), other.decode("ascii"))
    captured = capsys.readouterr()
    hidden(captured.out + captured.err, leaked)


@SUPPORTED
def test_facts_ignore_worktree_alias_on_and_login(tmp_path, folders, monkeypatch):
    _home, program, state = arm(monkeypatch, tmp_path)
    alias = tmp_path / "program-alias"
    symlink_or_skip(program, alias)
    places = lock.login_places([tmp_path / "person"])
    extra = tmp_path / "caller-read"
    extra.write_bytes(b"read")
    reads = (str(extra),)
    left = tmp_path / "tree-a"
    right = tmp_path / "tree-b"
    left.mkdir()
    right.mkdir()
    origin = os.getcwd()
    try:
        os.chdir(left)
        first = rules.proof_facts(ORCHID, program=str(program), login="local", mode="new", reads=reads)
        os.chdir(right)
        second = rules.proof_facts(ORCHID, program=str(alias), login="local", mode="new", reads=reads)
    finally:
        os.chdir(origin)
    assert first == second
    assert first == expect_facts(ORCHID, str(program), "local", "new", reads, places, IDENT, str(state), (), True)
    assert not state.exists()
    covered = replace(ORCHID, on=True, logins=("local", "other"))
    assert rules.proof_facts(covered, program=str(program), login="local", mode="new", reads=reads) == first
    resumed = rules.proof_facts(ORCHID, program=str(program), login="local", mode="resume", reads=reads)
    assert resumed.binding == replace(first.binding, mode="resume")
    assert resumed.available is first.available
    assert resumed.folder == Path(str(state)).resolve() / "write-proof" / ",".join(
        ("orchid", "local", "resume", first.folder.name.split(",")[-1]))
    for way in (rules.OWN, rules.AEGIS):
        row = replace(ORCHID, way=way)
        for mode in ("new", "resume"):
            got = rules.proof_facts(row, program=str(program), login="local", mode=mode, reads=reads)
            assert got == expect_facts(row, str(program), "local", mode, reads, places, IDENT, str(state), (), True)
            started = rules.writer_rules(row, **folders, reads=reads)
            assert got.binding.places == len(started.lock.login_places)
            assert got.binding.variables == len(started.variables)
    before = snapshot(tmp_path)
    assert rules.proof_facts(ORCHID, program=str(program), login="local", mode="new", reads=reads) == first
    assert snapshot(tmp_path) == before


@SUPPORTED
def test_policy_tracks_each_setting_and_restores(tmp_path, monkeypatch):
    home, program, state = arm(monkeypatch, tmp_path)
    places = lock.login_places([home])
    base_row = BARE
    base = rules.proof_facts(base_row, program=str(program), login="local", mode="new")
    assert base == expect_facts(base_row, str(program), "local", "new", (), places, IDENT, str(state), (), True)
    changes = dict(
        kind="bare2", way=rules.OWN, version="9", arguments=("start=$temp",),
        items=(("variables", "$item"),), probe=("$worktree",), old_switches=("--old",),
        first_event="{}", addresses=("a.example",), variables=("EXTRA_NAME",),
        needs=("one", "two"), leaves=("leaf",))
    for name, value in changes.items():
        changed = rules.proof_facts(replace(base_row, **{name: value}), program=str(program), login="local", mode="new")
        assert changed.binding.policy != base.binding.policy
        restored = rules.proof_facts(base_row, program=str(program), login="local", mode="new")
        assert restored == base
    ordered = rules.proof_facts(replace(base_row, needs=("two", "one")), program=str(program), login="local", mode="new")
    forward = rules.proof_facts(replace(base_row, needs=("one", "two")), program=str(program), login="local", mode="new")
    assert ordered.binding.policy != forward.binding.policy
    monkeypatch.setattr(rules, "login_places", lambda: ("/tmp/place-a",))
    protected = rules.proof_facts(base_row, program=str(program), login="local", mode="new")
    monkeypatch.setattr(rules, "login_places", lambda: ("/tmp/place-b",))
    moved = rules.proof_facts(base_row, program=str(program), login="local", mode="new")
    assert moved.binding.policy != protected.binding.policy
    assert moved.binding.places == protected.binding.places == 2
    monkeypatch.setattr(rules, "login_places", lambda: ("/tmp/place-a",))
    assert rules.proof_facts(base_row, program=str(program), login="local", mode="new").binding.policy == protected.binding.policy
    kind = TEAM_HOSTS[0]
    top = home / entry(kind)["home"]["owner_folder"]
    part = top / "bin"
    part.mkdir(parents=True)
    own = replace(base_row, kind=kind, way=rules.OWN)
    monkeypatch.setattr(rules, "login_places", lambda: lock.login_places([home]))
    plain = rules.proof_facts(own, program=str(program), login="local", mode="new")
    planted = rules.proof_facts(replace(own, own_reads=("bin",)), program=str(program), login="local", mode="new")
    assert planted.binding.policy != plain.binding.policy
    assert planted.folder == plain.folder
    assert rules.proof_facts(own, program=str(program), login="local", mode="new") == plain


@SUPPORTED
def test_canonical_reads_bind_policy_and_folder(tmp_path, monkeypatch):
    home, program, state = arm(monkeypatch, tmp_path)
    places = lock.login_places([home])
    first = tmp_path / "read-a"
    second = tmp_path / "read-b"
    first.write_bytes(b"a")
    second.write_bytes(b"b")
    row = BARE

    def ask(reads):
        return rules.proof_facts(row, program=str(program), login="local", mode="new", reads=reads)

    same = ask((str(second), str(first), str(second)))
    assert same == ask((str(first), str(second)))
    assert same == expect_facts(row, str(program), "local", "new", (str(first), str(second)), places, IDENT,
                                str(state), (), True)
    other = ask((str(first),))
    assert other.binding.policy != same.binding.policy
    assert other.folder != same.folder
    assert other.folder.name.split(",")[-1] != same.folder.name.split(",")[-1]
    assert other.folder.parent == same.folder.parent
    assert "reads" not in row.arguments[0]


@SUPPORTED
def test_measured_metadata_changes_policy(tmp_path, monkeypatch):
    home, program, state = arm(monkeypatch, tmp_path)
    places = lock.login_places([home])
    info = program.stat()
    other = tmp_path / "other-program"
    other.write_bytes(b"v1")
    os.utime(other, ns=(info.st_atime_ns, info.st_mtime_ns))
    link = tmp_path / "program-link"
    symlink_or_skip(program, link)
    need = tmp_path / "need-file"
    need.write_bytes(b"need")
    need.chmod(0o755)
    need_info = need.stat()
    other_need = tmp_path / "other-need"
    other_need.write_bytes(b"need")
    other_need.chmod(0o755)
    os.utime(other_need, ns=(need_info.st_atime_ns, need_info.st_mtime_ns))
    bindir = tmp_path / "needs"
    bindir.mkdir()
    tool = bindir / "tool"
    symlink_or_skip(need, tool)
    monkeypatch.setattr(rules, "SEARCH_PATH", str(bindir))
    row = replace(BARE, needs=("tool",))

    def current():
        return rules.proof_facts(row, program=str(link), login="local", mode="new")

    def retarget(link_path, target):
        link_path.unlink()
        symlink_or_skip(target, link_path)

    base = current()
    assert base.available is True
    assert base.binding.policy == expect_facts(
        row, str(link), "local", "new", (), places, IDENT, str(state),
        (measured(str(tool)),), True).binding.policy
    retarget(link, other)
    assert current().binding.policy != base.binding.policy
    retarget(link, program)
    assert current().binding.policy == base.binding.policy
    stamp = program.stat()
    program.write_bytes(b"v1!")
    os.utime(program, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    assert current().binding.policy != base.binding.policy
    program.write_bytes(b"v1")
    os.utime(program, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    assert current().binding.policy == base.binding.policy
    os.utime(program, ns=(stamp.st_atime_ns, stamp.st_mtime_ns + 1000))
    assert current().binding.policy != base.binding.policy
    os.utime(program, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    assert current().binding.policy == base.binding.policy
    retarget(tool, other_need)
    assert current().binding.policy != base.binding.policy
    retarget(tool, need)
    assert current().binding.policy == base.binding.policy
    need.write_bytes(b"need!")
    os.utime(need, ns=(need_info.st_atime_ns, need_info.st_mtime_ns))
    assert current().binding.policy != base.binding.policy
    need.write_bytes(b"need")
    need.chmod(0o755)
    os.utime(need, ns=(need_info.st_atime_ns, need_info.st_mtime_ns))
    assert current().binding.policy == base.binding.policy
    os.utime(need, ns=(need_info.st_atime_ns, need_info.st_mtime_ns + 1000))
    assert current().binding.policy != base.binding.policy
    os.utime(need, ns=(need_info.st_atime_ns, need_info.st_mtime_ns))
    assert current().binding.policy == base.binding.policy


@SUPPORTED
def test_need_lookup_uses_way_and_continues(tmp_path, monkeypatch):
    home, program, state = arm(monkeypatch, tmp_path)
    places = lock.login_places([home])
    own_bin = tmp_path / "own-bin"
    aegis_bin = tmp_path / "aegis-bin"
    own_bin.mkdir()
    aegis_bin.mkdir()
    planted = own_bin / "sh"
    planted.write_bytes(b"#!/bin/sh\n")
    planted.chmod(0o755)
    seen = []

    class Lookup:
        def which(self, name, path=None, **kwargs):
            seen.append((name, path))
            if path is None:
                return pathlookup.which(name, path=str(own_bin))
            return pathlookup.which(name, path=path)

    monkeypatch.setattr(rules, "pathlookup", Lookup())
    monkeypatch.setattr(rules, "SEARCH_PATH", str(aegis_bin))

    def ask(way, needs):
        seen.clear()
        row = replace(BARE, way=way, needs=needs)
        return rules.proof_facts(row, program=str(program), login="local", mode="new"), row

    found, own_row = ask(rules.OWN, ("sh",))
    assert seen == [("sh", None)]
    assert found.available is True
    assert found == expect_facts(own_row, str(program), "local", "new", (), places, IDENT, str(state),
                                 (measured(str(planted)),), True)
    missed, aegis_row = ask(rules.AEGIS, ("sh",))
    assert seen == [("sh", str(aegis_bin))]
    assert missed.available is False
    assert missed == expect_facts(aegis_row, str(program), "local", "new", (), places, IDENT, str(state),
                                  (None,), False)
    mixed, mixed_row = ask(rules.OWN, ("missing", "sh"))
    assert seen == [("missing", None), ("sh", None)]
    assert mixed.available is False
    assert mixed == expect_facts(mixed_row, str(program), "local", "new", (), places, IDENT, str(state),
                                 (None, measured(str(planted))), False)
    restored = aegis_bin / "sh"
    restored.write_bytes(planted.read_bytes())
    restored.chmod(0o755)
    back, _row = ask(rules.AEGIS, ("sh",))
    assert back.available is True
    assert back.binding.policy == expect_facts(
        aegis_row, str(program), "local", "new", (), places, IDENT, str(state),
        (measured(str(restored)),), True).binding.policy
    assert back.binding.policy != missed.binding.policy


@SUPPORTED
def test_facts_retry_and_concurrent(tmp_path, monkeypatch):
    home, program, state = arm(monkeypatch, tmp_path)
    calls = {"n": 0}

    def places():
        calls["n"] += 1
        if calls["n"] == 1:
            raise lock.LockRefusal("login_places_missing")
        return lock.login_places([home])

    monkeypatch.setattr(rules, "login_places", places)
    facts_refused("login_places_missing", None, BARE, program=str(program), login="local", mode="new")
    done = rules.proof_facts(BARE, program=str(program), login="local", mode="new")
    assert done.available is True
    assert not state.exists()

    def build(mode):
        return rules.proof_facts(BARE, program=str(program), login="local", mode=mode)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(build, ("new", "resume"), timeout=30))
    assert results[0].binding.mode == "new"
    assert results[1].binding.mode == "resume"
    assert results[0].binding.policy == results[1].binding.policy
    assert results[0].folder != results[1].folder
