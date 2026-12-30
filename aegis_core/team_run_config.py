# SPDX-License-Identifier: Apache-2.0
"""Read one team-run document. The caller owns run-folder admission and home safety."""
from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import sys
from typing import Optional, Tuple

from aegis_core.storage import ConfinedFileError, confined_file, confined_descriptor_supported as descriptor_supported
from aegis_core.team_host_plan import absolute_path
from aegis_core.team_host_registry import CODEX, TEAM_HOSTS, entry
from aegis_core.team_mailbox_primitives import GIT_ID, MAX_BYTES, SLUG, matching, strict_json, text
from aegis_core.team_roles import team_kinds

__all__ = ["TeamRunRefusal", "RunTables", "Lane", "TeamRun", "HOME_KEYS", "load_run", "read_file", "parse_object"]

_HOME_FOLDERS = {kind: entry(kind)["home"]["run_folder"] for kind in TEAM_HOSTS}
HOME_KEYS = {kind: folder.replace("-", "_") for kind, folder in _HOME_FOLDERS.items()}
_PLACEHOLDER = re.compile(r"REPLACE|<[^<>]*>")
_LEASE = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}")
_V1, _V2 = "aegis.team-run/v1", "aegis.team-run/v2"


class TeamRunRefusal(ValueError):
    """A fixed recovery and a schema location, never a document value."""
    actions = {
        "file_missing": "Create the named file, then retry.",
        "file_unsafe": "Name a regular file by an absolute path without links or .. components, then retry.",
        "file_too_large": "Reduce the file to 262144 bytes, then retry.",
        "file_unreadable": "Check the file and its permissions, then retry.",
        "unsupported_platform": "Use a platform with descriptor-relative no-follow storage.",
        "invalid_json": "Supply one JSON object with unique keys and finite numbers in UTF-8, then retry.",
        "placeholder": "Replace the placeholder at the named place, then retry.",
        "missing_field": "Add the named field, then retry.",
        "unknown_field": "Remove the fields that the schema does not know at the named place.",
        "unsupported_schema": "Use schema aegis.team-run/v1 or aegis.team-run/v2.",
        "needs_schema_v2": "Use schema aegis.team-run/v2 for this field, or remove the field.",
        "unsupported_host": "Choose a host kind that the host registry lists for team roles.",
        "invalid_value": "Correct the value at the named place, then retry.",
        "repeated_name": "List each name once at the named place.",
        "shared_branch": "Give each implementer lane its own branch.",
        "unknown_recipe": "Name only recipes that recipes.keep holds.",
        "interpreter_folder": "Start the program with an absolute interpreter path.",
        "interpreter_default": "Use an absolute interpreter path without . or .. components, or set recipes.python.",
        "interpreter_start": "Start the program with a valid absolute interpreter path.",
    }

    def __init__(self, reason, place=""):
        self.reason, self.place = reason, place
        self.code, self.status = 1, "refused"
        self.next_action = self.actions[reason]
        super().__init__(reason + (" at " + place if place else ""))

    def as_dict(self):
        return {"status": self.status, "reason": self.reason, "place": self.place,
                "code": self.code, "next_action": self.next_action}


@dataclass(frozen=True)
class RunTables:
    levels: Tuple[str, ...]
    optional_roles: Tuple[str, ...]
    interval_range: Tuple[int, int]
    source: Optional[Path] = None


@dataclass(frozen=True)
class Lane:
    id: str
    kind: str
    endpoint: str
    worktree: Optional[Path] = None
    paths: Optional[Tuple[str, ...]] = None
    branch: Optional[str] = None
    tmpdir: Optional[Path] = None
    lease: Optional[str] = None


@dataclass(frozen=True)
class TeamRun:
    document: dict = field(repr=False)
    config_path: Path
    hosts: dict
    homes: dict
    run: Path
    source: Path
    project: Path
    live: Tuple[Path, ...]
    base_commit: str
    base_tree: Optional[str]
    branch: str
    id: str
    roles: Tuple[str, ...]
    lanes: Tuple[Lane, ...]
    keep: Tuple[str, ...]
    template: Path
    min_free_gb: float
    interval: int
    lease_ttl: int
    python_defaulted: bool
    _python: object = field(repr=False)
    _orchestration_python: object = field(repr=False)
    base: Path
    mailbox_root: Path
    delivery: Path
    store: Path
    lifecycle: Path
    evidence: Path
    loop_state: Path
    recipes: Path
    state_path: Path
    pid_path: Path
    log_path: Path
    commands_log: Path
    inputs: Path

    @property
    def python(self):
        if not self.python_defaulted:
            return self._python
        value = _checked("recipes.python", text, self._python, "python", reason="interpreter_default")
        parts = re.split("[" + re.escape(os.sep + (os.altsep or "")) + "]", value)
        leading = 2 if os.name == "nt" and parts[:2] == ["", ""] else int(parts[0] == "")
        if not Path(value).is_absolute() or any(p in ("", ".", "..") for p in parts[leading:]):
            raise TeamRunRefusal("interpreter_default", "recipes.python") from None
        return value

    @property
    def orchestration_python(self):
        value = _checked("", text, self._orchestration_python, "python", reason="interpreter_start")
        if not Path(value).is_absolute():
            raise TeamRunRefusal("interpreter_start") from None
        return value

    @property
    def implementers(self):
        return tuple(lane for lane in self.lanes if lane.kind == "implementer")

    @property
    def reviewers(self):
        return tuple(lane for lane in self.lanes if lane.kind == "reviewer")

    def uses(self, kind):
        return kind in self.hosts.values()

    def endpoint(self, role):
        return f"{self.id}/{role}"


def _checked(place, check, *args, reason="invalid_value"):
    try:
        return check(*args)
    except ValueError:
        raise TeamRunRefusal(reason, place) from None


def _absolute(value, place, reason="invalid_value"):
    spelling = str(value) if isinstance(value, Path) else value
    _checked(place, text, spelling, place, reason=reason)
    return _checked(place, absolute_path, spelling, reason=reason)


def read_file(path, place):
    path = _absolute(path, place, "file_unsafe")
    if not descriptor_supported():
        raise TeamRunRefusal("unsupported_platform", place) from None
    try:
        with confined_file(path.parent, (path.name,)) as handle:
            raw, _ = handle.read_checked(MAX_BYTES)
            return raw
    except ConfinedFileError as error:
        reason = {"missing": "file_missing", "unsafe": "file_unsafe", "invalid_path": "file_unsafe",
                  "too_large": "file_too_large", "unsupported": "unsupported_platform"}.get(error.reason)
        raise TeamRunRefusal(reason or "file_unreadable", place) from None
    except OSError:
        raise TeamRunRefusal("file_unreadable", place) from None


def parse_object(raw, place):
    value = _checked(place, strict_json, raw, reason="invalid_json")
    if not isinstance(value, dict):
        raise TeamRunRefusal("invalid_json", place) from None
    return value


def _require(valid, place, reason="invalid_value"):
    if not valid:
        raise TeamRunRefusal(reason, place) from None


# Required and optional names also bound the paths printed by the placeholder walk.
_FIELDS = {
    "": (("schema", "run", "project", "base", "branch", "initiative", "roles", "lanes", "recipes",
          "limits", "preflight", "team"),
         ("source", "live_checkouts", "base_tree", "min_free_gb", "loop", "lease_ttl_seconds",
          "hosts", *HOME_KEYS.values())),
    "hosts": (("root", "team"), ()),
    "initiative": (("id", "project", "repository", "priority", "target_branch"), ()),
    "lanes": (("id", "kind"), ("worktree", "paths", "branch", "tmpdir")),
    "recipes": (("keep", "commit_identity"), ("template", "python")),
    "recipes.commit_identity": (("name", "email"), ()),
    "loop": ((), ("interval",)),
    "preflight": (("recipes", "expect"), ("paths",)),
    "preflight.expect": ((), ("state", "failed", "min_passed")),
    "team": (("model", "reasoning"), ("reasoning_by_kind",)),
}


def _child(place, key):
    return place + "." + key if place else key


def _placeholders(value, place="", schema=""):
    if isinstance(value, str):
        _require(not _PLACEHOLDER.search(value), place, "placeholder")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            child = f"{place}[{index}]" if schema is not None else place
            _placeholders(item, child, schema)
    elif isinstance(value, dict):
        required, optional = _FIELDS.get(schema, ((), ()))
        for key, item in value.items():
            if key in required or key in optional:
                _placeholders(item, _child(place, key), _child(schema, key))
            else:
                _placeholders(item, place, None)


def _fields(value, place, schema=None):
    _require(isinstance(value, dict), place)
    required, optional = _FIELDS[place if schema is None else schema]
    for key in required:
        _require(key in value, _child(place, key), "missing_field")
    _require(value.keys() <= set(required + optional), place, "unknown_field")
    return value


def _hosts(doc):
    _require(doc["schema"] in (_V1, _V2), "schema", "unsupported_schema")
    if doc["schema"] == _V1:
        _require("hosts" not in doc, "hosts", "needs_schema_v2")
        for kind, key in HOME_KEYS.items():
            _require(kind == CODEX or key not in doc, key, "needs_schema_v2")
        return {"root": CODEX, "team": CODEX}
    _require("hosts" in doc, "hosts", "missing_field")
    hosts = _fields(doc["hosts"], "hosts")
    for key, kind in hosts.items():
        _require(isinstance(kind, str) and kind in TEAM_HOSTS, "hosts." + key, "unsupported_host")
    return dict(hosts)


def _names(values, place, *, allowed=None, nonempty=False):
    _require(isinstance(values, list) and (values or not nonempty), place)
    seen = set()
    for index, name in enumerate(values):
        item = f"{place}[{index}]"
        _require(isinstance(name, str) and name, item)
        _require(name not in seen, item, "repeated_name")
        if allowed is not None:
            _require(name in allowed, item, "unknown_recipe" if place == "preflight.recipes" else "invalid_value")
        seen.add(name)
    return tuple(values)


def _paths(values, place, *, allow_empty_text=False):
    _require(isinstance(values, list) and values, place)
    for index, path in enumerate(values):
        _require(isinstance(path, str) and (allow_empty_text or path), f"{place}[{index}]")
    return tuple(values)


def _lane(value, place, run, initiative, branch):
    _fields(value, place, "lanes")
    kind = value["kind"]
    _require(kind in ("implementer", "reviewer"), place + ".kind")
    name = _checked(place + ".id", matching, value["id"], SLUG, "id")
    endpoint = f"{initiative}/lane/{name}"
    if kind == "reviewer":
        for key in _FIELDS["lanes"][1]:
            _require(key not in value, _child(place, key))
        return Lane(name, kind, endpoint)
    paths = _paths(value.get("paths"), place + ".paths")
    tree = _absolute(value.get("worktree", run / "worktrees" / name), place + ".worktree")
    selected = _checked(place + ".branch", text, value.get("branch", branch), "branch", 255)
    tmpdir = None
    if "tmpdir" in value:
        relative = Path(_checked(place + ".tmpdir", text, value["tmpdir"], "tmpdir", 255))
        _require(not relative.is_absolute() and ".." not in relative.parts, place + ".tmpdir")
        tmpdir = tree / relative
    lease = f"{initiative}-{name}"
    _require(_LEASE.fullmatch(lease), place + ".id")
    return Lane(name, kind, endpoint, tree, paths, selected, tmpdir, lease)


def _lanes(values, run, initiative, branch):
    _require(isinstance(values, list) and values, "lanes")
    lanes, names, branches = [], set(), set()
    for index, value in enumerate(values):
        place = f"lanes[{index}]"
        lane = _lane(value, place, run, initiative, branch)
        _require(lane.id not in names, place + ".id", "repeated_name")
        names.add(lane.id)
        if lane.kind == "implementer":
            _require(lane.branch not in branches, place + ".branch", "shared_branch")
            branches.add(lane.branch)
        lanes.append(lane)
    return tuple(lanes)


def _interpreters(recipes, interpreter, getcwd):
    selected = interpreter
    if "python" in recipes:
        selected = str(_absolute(recipes["python"], "recipes.python"))
    # Only anchor the orchestration spelling. Validate either default on first use.
    if (isinstance(interpreter, str) and 0 < len(interpreter) <= 4096
            and "\x00" not in interpreter and not os.path.isabs(interpreter)):
        try:
            invoking = getcwd()
        except (OSError, ValueError):
            raise TeamRunRefusal("interpreter_folder") from None
        folder = _checked("", text, invoking, "invoking directory", reason="interpreter_folder")
        interpreter = os.path.join(folder, interpreter)
    return selected, interpreter


def _preflight(value, keep):
    _fields(value, "preflight")
    recipes = set(_names(value["recipes"], "preflight.recipes", allowed=set(keep)))
    expect = value["expect"]
    _require(isinstance(expect, dict), "preflight.expect")
    for name, rules in expect.items():
        _require(name in recipes, "preflight.expect", "unknown_recipe")
        _fields(rules, "preflight.expect")
        _require(rules.get("state", "completed") in ("completed", "failed"), "preflight.expect.state")
        for key in ("failed", "min_passed"):
            if key in rules:
                _require(type(rules[key]) is int and rules[key] >= 0, "preflight.expect." + key)
    paths = value.get("paths", {})
    _require(isinstance(paths, dict), "preflight.paths")
    for name, listed in paths.items():
        _require(name in recipes, "preflight.paths", "unknown_recipe")
        _paths(listed, "preflight.paths", allow_empty_text=True)


def _team(value, levels):
    _fields(value, "team")
    _checked("team.model", text, value["model"], "model", 128)
    _require(value["reasoning"] in levels, "team.reasoning")
    by_kind = value.get("reasoning_by_kind", {})
    place = "team.reasoning_by_kind"
    _require(isinstance(by_kind, dict), place)
    if by_kind:
        kinds = _checked(place, team_kinds)
        for key, level in by_kind.items():
            _require(key in kinds, place, "unknown_field")
            _require(level in levels, _child(place, key))


def load_run(path, tables, *, admit_folder, interpreter=None, getcwd=os.getcwd) -> TeamRun:
    """Check a document without starting a run or inspecting any of its destinations."""
    config_path = _absolute(path, "", "file_unsafe")
    doc = parse_object(read_file(config_path, ""), "")
    _placeholders(doc)
    _fields(doc, "")
    hosts = _hosts(doc)
    run = admit_folder(_absolute(doc["run"], "run"))
    homes = {kind: _absolute(doc.get(key, run / _HOME_FOLDERS[kind]), key)
             for kind, key in HOME_KEYS.items()}
    _require("source" in doc or tables.source is not None, "source", "missing_field")
    source = _absolute(doc.get("source", tables.source), "source")
    project = _absolute(doc["project"], "project")
    live = doc.get("live_checkouts", [])
    _require(isinstance(live, list), "live_checkouts")
    checkouts = tuple(_absolute(item, f"live_checkouts[{i}]") for i, item in enumerate(live))
    commit = _checked("base", matching, doc["base"], GIT_ID, "base")
    tree = _checked("base_tree", matching, doc["base_tree"], GIT_ID, "base_tree") if "base_tree" in doc else None
    branch = _checked("branch", text, doc["branch"], "branch", 255)
    initiative = _fields(doc["initiative"], "initiative")
    name = _checked("initiative.id", matching, initiative["id"], SLUG, "id")
    roles = _names(doc["roles"], "roles", allowed=tables.optional_roles)
    lanes = _lanes(doc["lanes"], run, name, branch)
    recipes = _fields(doc["recipes"], "recipes")
    keep = _names(recipes["keep"], "recipes.keep", nonempty=True)
    selected, start = _interpreters(recipes, sys.executable if interpreter is None else interpreter, getcwd)
    identity = _fields(recipes["commit_identity"], "recipes.commit_identity")
    for key in ("name", "email"):
        _checked("recipes.commit_identity." + key, text, identity[key], key, 256)
    if "template" in recipes:
        template = _absolute(recipes["template"], "recipes.template")
    else:
        template = Path(__file__).resolve().parent / "team_templates" / "job-recipes.json"
    _require(isinstance(doc["limits"], dict), "limits")
    _preflight(doc["preflight"], keep)
    space = doc.get("min_free_gb", 8)
    _require(type(space) in (int, float) and space > 0, "min_free_gb")
    interval = _fields(doc.get("loop", {}), "loop").get("interval", 30)
    low, high = tables.interval_range
    _require(type(interval) is int and low <= interval <= high, "loop.interval")
    ttl = doc.get("lease_ttl_seconds", 21600)
    _require(type(ttl) is int and 60 <= ttl <= 86400, "lease_ttl_seconds")
    _team(doc["team"], tables.levels)
    base = run / "initiatives" / name
    return TeamRun(
        document=doc, config_path=config_path, hosts=hosts, homes=homes, run=run, source=source,
        project=project, live=checkouts, base_commit=commit, base_tree=tree, branch=branch, id=name,
        roles=roles, lanes=lanes, keep=keep, template=template, min_free_gb=space, interval=interval,
        lease_ttl=ttl, python_defaulted="python" not in recipes, _python=selected, _orchestration_python=start,
        base=base, mailbox_root=base / "mailbox", delivery=base / "delivery", store=run / "store",
        lifecycle=run / "lifecycle", evidence=run / "evidence", loop_state=run / "loop",
        recipes=run / "recipes.json", state_path=run / "team-state.json", pid_path=run / "loop.pid",
        log_path=run / "loop.log", commands_log=run / "team-commands.jsonl", inputs=run / "inputs",
    )
