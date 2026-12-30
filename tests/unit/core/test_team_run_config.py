# SPDX-License-Identifier: Apache-2.0
"""Public team-run reader compared with the original command's document contract."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
from itertools import product
import json
import os
from pathlib import Path
import sys
from threading import Barrier
import types

import pytest

from conftest import symlink_or_skip
from aegis_core import storage, team_run_config as core
from aegis_core.team_host_registry import CODEX, TEAM_HOSTS, entry
from tools import hierarchy_team as legacy

MARK = "untrusted-marker"
TEMPLATES = Path(core.__file__).resolve().parent / "team_templates"


@pytest.fixture
def config(tmp_path, fake_home):
    if not storage.confined_descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    from tools import hierarchy_loop

    root = tmp_path.resolve()
    tables = core.RunTables(legacy.hierarchy_provision.TEAM_LEVELS, legacy.OPTIONAL_ROLES,
                            hierarchy_loop.INTERVAL_RANGE, legacy.REPO)
    doc = dict(schema=legacy.SCHEMA, run=str(root / "run"), project=str(root / "project"),
               base="a" * 40, branch="work", roles=list(tables.optional_roles),
               initiative=dict(id="alpha", project="app", repository="app", target_branch="dev", priority="later"),
               lanes=[dict(id="build", kind="implementer", paths=["src"]), dict(id="read", kind="reviewer")],
               recipes=dict(keep=["test"], commit_identity=dict(name="tester", email="t@localhost")),
               preflight=dict(recipes=["test"], expect={"test": {"state": "completed"}}),
               limits={"later": [None]}, team=dict(model="model", reasoning=tables.levels[0]))
    previous = os.environ.get("HOME")
    try:
        os.environ["HOME"] = str(fake_home)
        yield root / "run.json", tables, doc
    finally:
        if previous is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = previous


def save(path, doc):
    path.write_bytes(doc if isinstance(doc, bytes) else json.dumps(doc).encode())


def snapshot(root):
    return {p: p.lstat() if p.is_symlink() else p.read_bytes() if p.is_file() else None
            for p in root.rglob("*")}


def load(path, tables, admit_folder=Path, **kwargs):
    before = snapshot(path.parent)
    try:
        return core.load_run(path, tables, admit_folder=admit_folder, **kwargs)
    finally:
        assert snapshot(path.parent) == before


@contextmanager
def refused(reason, place):
    with pytest.raises(core.TeamRunRefusal) as caught:
        yield
    error = caught.value
    assert MARK not in repr((error, str(error), error.args, error.as_dict(), error.reason, error.place,
                             error.code, error.status, error.next_action))
    assert error.__suppress_context__ and error.next_action
    assert error.as_dict() == dict(reason=reason, place=place, code=1, status="refused", next_action=error.next_action)


def attributes(run):
    return (run.config_path, run.hosts, run.run, run.source, run.project, run.base_commit, run.base_tree,
            run.branch, run.id, run.min_free_gb, run.interval, run.lease_ttl, run.python_defaulted, run.base,
            run.mailbox_root, run.delivery, run.store, run.lifecycle, run.evidence, run.loop_state, run.recipes,
            run.state_path, run.pid_path, run.log_path, run.commands_log, run.inputs, run.python,
            run.orchestration_python, tuple(run.roles), tuple(run.live), tuple(run.keep))


def lane_values(lanes):
    return [(lane.id, lane.kind, lane.endpoint, lane.worktree, tuple(lane.paths) if lane.paths else None,
             lane.branch, lane.tmpdir, lane.lease) for lane in lanes]


def compare(path, tables, doc):
    save(path, doc)
    old = legacy.Run(str(path))
    run = load(path, tables)
    assert run.document == old.raw
    assert all(isinstance(items, tuple) for items in (run.live, run.roles, run.keep, run.lanes[0].paths))
    assert attributes(run) == attributes(old)
    assert lane_values(run.lanes) == lane_values(old.lanes)
    assert lane_values(run.implementers) == lane_values(old.implementers)
    assert lane_values(run.reviewers) == lane_values(old.reviewers)
    old_homes = {legacy.CODEX: old.codex_home, legacy.CLAUDE: old.claude_home}
    for kind in TEAM_HOSTS:
        folder = entry(kind)["home"]["run_folder"]
        key = folder.replace("-", "_")
        assert core.HOME_KEYS[kind] == key
        assert run.homes[kind] == old_homes[kind] == Path(doc.get(key, run.run / folder))
        assert run.uses(kind) == old.uses(kind)
    assert run.endpoint("root") == old.endpoint("root")
    if "template" in doc["recipes"]:
        assert run.template == old.template
    else:
        assert run.template == TEMPLATES / "job-recipes.json"
        assert old.template == legacy.DEFAULT_RECIPES
        assert run.template.read_bytes() == old.template.read_bytes()


def test_values(config):
    path, tables, doc = config
    compare(path, tables, doc)
    compare(path, tables, dict(doc, codex_home=str(path.parent / "custom"), roles=[]))
    for root, team in product(TEAM_HOSTS, repeat=2):
        compare(path, tables, dict(doc, schema=legacy.SCHEMA_V2, hosts=dict(root=root, team=team)))
    doc.update(schema=legacy.SCHEMA_V2, hosts=dict(root=TEAM_HOSTS[0], team=CODEX),
               source=str(path.parent / "source"), live_checkouts=[str(path.parent)], base_tree="0" * 40,
               min_free_gb=0.5, **{key: str(path.parent / key) for key in core.HOME_KEYS.values()})
    doc["lanes"][0].update(branch="other", worktree=str(path.parent / "work"), tmpdir="tmp/build")
    doc["preflight"].update(paths={"test": [""]}, expect={"test": dict(state="failed", failed=1, min_passed=0)})
    doc["team"].update(reasoning_by_kind={"reviewer": tables.levels[-1]})
    doc["recipes"].update(template=str(legacy.DEFAULT_RECIPES), python=sys.executable)
    for interval, ttl in zip(tables.interval_range, (60, 86400)):
        compare(path, replace(tables, source=None), dict(doc, loop=dict(interval=interval), lease_ttl_seconds=ttl))


def reject(config, doc, reason, place, old_error=(ValueError, legacy.Stop)):
    path, tables, valid = config
    save(path, doc)
    if old_error:
        with pytest.raises(old_error):
            legacy.Run(str(path))
    else:
        legacy.Run(str(path))
    with refused(reason, place):
        load(path, tables)
    save(path, valid)
    assert load(path, tables).document == valid


def changed(doc, field, *values):
    result = deepcopy(doc)
    prefix, _, key = field.rpartition(".")
    obj = result
    for part in prefix.split(".") if prefix else ():
        obj = obj[int(part)] if part.isdigit() else obj[part]
    if values:
        obj[key] = values[0]
    else:
        del obj[key]
    return result


def test_fields(config):
    path, tables, doc = config
    for prefix, fields in [("", doc), ("initiative.", doc["initiative"]), ("recipes.", doc["recipes"]),
                           ("recipes.commit_identity.", ("name", "email")), ("team.", doc["team"]),
                           ("preflight.", doc["preflight"]), ("lanes.0.", ("id", "kind"))]:
        for key in fields:
            field = prefix + key
            reject(config, changed(doc, field), "missing_field", field.replace(".0", "[0]"))
    for key in (MARK, "isolation", "python_prefix"):
        reject(config, dict(doc, **{key: 1}), "unknown_field", "")
    reject(config, changed(doc, "recipes." + MARK, {MARK: 1}), "unknown_field", "recipes")
    reject(config, dict(doc, **{MARK: {MARK: ["<hidden>"]}}), "placeholder", "")
    reject(config, dict(doc, schema=MARK), "unsupported_schema", "schema")
    reject(config, changed(doc, "lanes.0.paths", ["<the paths>"]), "placeholder", "lanes[0].paths[0]")
    with refused("missing_field", "source"):
        load(path, replace(tables, source=None))
    assert load(path, tables).source == legacy.REPO


def test_hosts(config):
    _, _, doc = config
    both = dict(root=CODEX, team=CODEX)
    v2 = dict(doc, schema=legacy.SCHEMA_V2)
    reject(config, dict(doc, hosts=both), "needs_schema_v2", "hosts")
    reject(config, dict(doc, claude_home="/other"), "needs_schema_v2", "claude_home")
    reject(config, v2, "missing_field", "hosts")
    reject(config, dict(v2, hosts=[CODEX, CODEX]), "invalid_value", "hosts")
    reject(config, dict(v2, hosts=dict(both, lanes=CODEX)), "unknown_field", "hosts")
    for key in both:
        reject(config, changed(dict(v2, hosts=both), "hosts." + key), "missing_field", "hosts." + key)
        for value in ("codex", "gemini", 7, {}):
            reject(config, dict(v2, hosts=dict(both, **{key: value})), "unsupported_host", "hosts." + key)


def test_rules(config):
    _, tables, doc = config
    low, high = tables.interval_range
    for field, values in [
        ("run", ["relative", "/a/../b"]), ("base", ["a"]), ("base_tree", [True]), ("project", [None]),
        ("branch", ["", "b" * 256]), ("initiative.id", ["!"]), ("roles", [None]), ("lanes", [[], {}]),
        ("lanes.0.kind", ["integrator", {}]), ("lanes.0.id", ["!", "b" * 63]),
        ("lanes.0.paths", [None, []]), ("lanes.0.worktree", ["work"]), ("lanes.0.branch", [""]),
        ("lanes.0.tmpdir", ["/tmp", "../tmp", "", "t" * 256]), ("recipes.keep", [[]]),
        ("recipes.python", [None, "", "bin/python"]), ("recipes.template", ["relative"]),
        ("recipes.commit_identity.name", ["n" * 257]), ("recipes.commit_identity.email", [""]),
        ("limits", [None]), ("preflight.recipes", [None]), ("preflight.expect", [[]]),
        ("preflight.expect.test.state", ["other"]), ("preflight.expect.test.failed", [-1, False]),
        ("preflight.expect.test.min_passed", [-1, 1.2]), ("preflight.paths", [[]]),
        ("team.model", ["", "m" * 129]), ("team.reasoning", [MARK, {}]), ("team.reasoning_by_kind", [1]),
        ("min_free_gb", [True, 0, -1]), ("loop", [None]), ("loop.interval", [low-1, high+1, True]),
        ("lease_ttl_seconds", [59, 86401, 90.0]),
    ]:
        for value in values:
            base = dict(doc, loop={}) if field.startswith("loop.") else doc
            place = field.replace(".0", "[0]").replace(".test.", ".")
            reject(config, changed(base, field, value), "invalid_value", place)
    for key in ("paths", "worktree", "branch", "tmpdir"):
        reject(config, changed(doc, "lanes.1." + key, None), "invalid_value", "lanes[1]." + key)
    for field, value, reason, place in [
        ("roles", [MARK], "invalid_value", "roles[0]"), ("roles", ["router"]*2, "repeated_name", "roles[1]"),
        ("lanes.0.paths", [""], "invalid_value", "lanes[0].paths[0]"),
        ("lanes.1.id", "build", "repeated_name", "lanes[1].id"),
        ("recipes.keep", ["test"]*2, "repeated_name", "recipes.keep[1]"),
        ("recipes.keep", [""], "invalid_value", "recipes.keep[0]"),
        ("preflight.recipes", ["test"]*2, "repeated_name", "preflight.recipes[1]"),
        ("preflight.recipes", ["other"], "unknown_recipe", "preflight.recipes[0]"),
        ("preflight.expect", {MARK: {}}, "unknown_recipe", "preflight.expect"),
        ("preflight.expect.test.extra", 1, "unknown_field", "preflight.expect"),
        ("preflight.paths", {MARK: []}, "unknown_recipe", "preflight.paths"),
        ("preflight.paths", {"test": []}, "invalid_value", "preflight.paths"),
        ("preflight.paths", {"test": [1]}, "invalid_value", "preflight.paths[0]"),
        ("team.reasoning_by_kind", {"router": "low"}, "unknown_field", "team.reasoning_by_kind"),
        ("team.reasoning_by_kind", {"reviewer": MARK}, "invalid_value", "team.reasoning_by_kind.reviewer"),
        ("live_checkouts", ["relative"], "invalid_value", "live_checkouts[0]"),
    ]:
        reject(config, changed(doc, field, value), reason, place)
    writers = doc["lanes"] + [dict(doc["lanes"][0], id="other")]
    reject(config, dict(doc, lanes=writers), "shared_branch", "lanes[2].branch")
    reject(config, changed(doc, "lanes.0.paths"), "invalid_value", "lanes[0].paths")


def test_recorded_changes(config):
    _, _, doc = config
    for field in ("roles", "recipes.keep", "preflight.recipes"):
        reject(config, changed(doc, field, [{}]), "invalid_value", field + "[0]", TypeError)
    for value in (None, 7, False, "", "/", "//", {"/path": 1}):
        reject(config, dict(doc, live_checkouts=value), "invalid_value", "live_checkouts",
               None if isinstance(value, (str, dict)) else TypeError)
    raw = json.dumps(dict(doc, min_free_gb="overflow")).replace('"overflow"', "1e999").encode()
    atom = json.dumps(dict(doc, min_free_gb="long")).replace('"long"', "1." + "2" * 63).encode()
    nodes = dict(doc, limits={"x": [[0] * 8500 for _ in range(4)]})
    for value in (raw, atom, nodes, dict(doc, branch="\ud800"), dict(doc, limits={"x": json.loads("["*33 + "]"*33)}),
                  dict(doc, limits={"x": 2**64}), dict(doc, limits={"x": [0]*10001})):
        reject(config, value, "invalid_json", "", None)


def test_files(config):
    path, tables, doc = config
    for raw, reason in [(b"\xff", "invalid_json"), (b"{", "invalid_json"), (b"[]", "invalid_json"),
                        (b'{"a":1,"a":1}', "invalid_json"), (b" " * 262145, "file_too_large")]:
        reject(config, raw, reason, "")
    save(path, path.read_bytes().ljust(262144))
    assert load(path, tables).document == doc
    pipe = path.parent / "pipe"
    os.mkfifo(pipe)
    symlink_or_skip(path, path.parent / "link")
    symlink_or_skip(path.parent, path.parent / "alias", True)
    for bad in (pipe, path.parent / "link", path.parent / "alias" / path.name, path.parent, path.parent / "absent"):
        before = snapshot(path.parent)
        with refused("file_missing" if bad.name == "absent" else "file_unsafe", "config"):
            core.read_file(bad, "config")
        assert snapshot(path.parent) == before
        assert load(path, tables).document == doc


def test_unsupported(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "descriptor_supported", lambda: False)
    with refused("unsupported_platform", "config"):
        core.read_file(tmp_path / "run.json", "config")
    assert not list(tmp_path.iterdir())


def test_unreadable(config, monkeypatch):
    path, tables, doc = config
    save(path, doc)

    def unavailable(root, parts):
        raise storage.ConfinedFileError("io")

    monkeypatch.setattr(core, "confined_file", unavailable)
    with refused("file_unreadable", ""):
        load(path, tables)
    monkeypatch.setattr(core, "confined_file", storage.confined_file)
    assert load(path, tables).document == doc


def test_template():
    raw = (TEMPLATES / "team-run.json").read_bytes()
    assert raw == (legacy.HERE / "hierarchy_templates" / "team-run.json").read_bytes()
    assert core.parse_object(raw, "config")["schema"] == legacy.SCHEMA


def test_admission(config):
    path, tables, doc = config
    reject(config, (TEMPLATES / "team-run.json").read_bytes(), "placeholder", "run")
    moved = path.parent / "moved"
    calls = []

    def admit(folder):
        calls.append(folder)
        return moved

    run = load(path, tables, admit)
    assert calls == [Path(doc["run"])] and run.run == moved
    assert run.lanes[0].worktree == moved / "worktrees" / "build"
    assert run.homes == {k: moved / entry(k)["home"]["run_folder"] for k in TEAM_HOSTS}
    save(path, dict(doc, run=str(moved)))
    assert replace(run, document=dict(doc, run=str(moved))) == load(path, tables)
    failure = core.TeamRunRefusal("invalid_value", "run")

    def deny(folder):
        raise failure from None

    with pytest.raises(core.TeamRunRefusal) as caught:
        load(path, tables, deny)
    assert caught.value is failure
    assert load(path, tables).run == moved


def test_interpreters(config, monkeypatch):
    path, tables, doc = config
    save(path, doc)
    malformed = [None, "", "\x00", "x" * 4097]
    for value in malformed + [".", "..", "/", "/tmp/.", "/tmp/..", "/tmp/python/", "python", "bin/python",
                              "/tmp/./python", "/tmp/../python", "/tmp//python", "//tmp/python"]:
        monkeypatch.setattr(legacy, "sys", types.SimpleNamespace(executable=value))
        old = legacy.Run(str(path))
        run = load(path, tables, interpreter=7 if value is None else value)
        with pytest.raises(legacy.Stop):
            _ = old.python
        with refused("interpreter_default", "recipes.python"):
            _ = run.python
        if value in malformed:
            with pytest.raises(legacy.Stop):
                _ = old.orchestration_python
            with refused("interpreter_start", ""):
                _ = run.orchestration_python
        else:
            assert run.orchestration_python == old.orchestration_python
    folder = path.parent

    def getcwd():
        return str(folder)

    monkeypatch.setattr(legacy, "os", types.SimpleNamespace(getcwd=getcwd, path=os.path))
    monkeypatch.setattr(legacy, "sys", types.SimpleNamespace(executable="bin/python"))
    save(path, changed(doc, "recipes.python", sys.executable))
    old = legacy.Run(str(path))
    run = load(path, tables, interpreter="bin/python", getcwd=getcwd)
    folder = path.parent / "home"
    assert run.orchestration_python == old.orchestration_python == str(path.parent / "bin/python")
    assert run.python == old.python == sys.executable
    assert sys.executable not in repr(run) and "bin/python" not in repr(run) and "commit_identity" not in repr(run)

    for error in (OSError, ValueError):
        def unavailable():
            raise error(MARK)

        monkeypatch.setattr(legacy, "os", types.SimpleNamespace(getcwd=unavailable, path=os.path))
        with pytest.raises(legacy.Stop):
            legacy.Run(str(path))
        with refused("interpreter_folder", ""):
            load(path, tables, interpreter="bin/python", getcwd=unavailable)
    assert load(path, tables).python == sys.executable


def test_concurrent(config):
    path, tables, doc = config
    other = path.with_name("other.json")
    save(path, doc)
    save(other, dict(doc, branch=None))
    barrier = Barrier(2, timeout=2)

    def admit(folder):
        barrier.wait()
        return folder

    with ThreadPoolExecutor(2) as pool:
        good, bad = [pool.submit(load, p, tables, admit) for p in (path, other)]
        assert good.result(timeout=2).document == doc
        with refused("invalid_value", "branch"):
            bad.result(timeout=2)
    save(other, doc)
    assert load(other, tables).document == doc
