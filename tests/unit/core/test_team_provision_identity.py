# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Read-only seat discovery, proposal and full live history checks."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from conftest import symlink_or_skip
from aegis_core import storage_confined, team_host_plan, team_host_registry, team_mailbox
from aegis_core import team_mailbox_store, team_profile
from aegis_core.team_mailbox_primitives import RoleTables
from aegis_core.team_provision_identity import Seat, SeatRefusal, resolve_seat
from tests.helpers_owner_plane import owner_plane
from tools import hierarchy_provision as legacy

ACTIONS = {
    "invalid_request": "correct the seat request",
    "invalid_workspace": "supply an existing absolute workspace",
    "invalid_profile": "repair the team profile",
    "unknown_host": "register the label in the team profile, move to a new base or start a new run if planned",
    "invalid_native": "omit native or supply a boolean",
    "native_unsupported": "omit native or choose a capable host",
    "invalid_mailbox": "verify the endpoint and repair the mailbox",
}
ROOT = "alpha/root"
VACANT = "alpha/orchestrator"
PEER = "beta/front-door"
PROPOSAL = {"host": "custom"}
ROLES = RoleTables(writes={"owner": frozenset({"initialize", "bind", "publish"})})


def snapshot(*roots):
    return {path: path.readlink() if path.is_symlink() else path.read_bytes() if path.is_file() else None
            for root in roots for path in root.rglob("*")}


@pytest.fixture
def check(tmp_path, owner_plane):
    def observed():
        return snapshot(tmp_path, owner_plane)

    def call(workspace, selection=None, *, refusal=None, **options):
        options.setdefault("native_capable", None)
        options.setdefault("user_root", tmp_path / "home")
        before = observed()
        if refusal is None:
            result = resolve_seat(workspace, selection, **options)
        else:
            with pytest.raises(SeatRefusal) as caught:
                resolve_seat(workspace, selection, **options)
            error = caught.value
            assert isinstance(error, ValueError)
            assert error.reason == error.code == str(error) == refusal
            assert error.args == (refusal,) and error.next_action == ACTIONS[refusal]
            assert error.__cause__ is error.__context__ is None
            result = None
        assert observed() == before
        return result
    return call


def make_store(tmp_path):
    if not team_profile.descriptor_supported():
        pytest.skip("requires descriptor-relative no-follow storage")
    workspace = tmp_path.resolve() / "workspace"
    workspace.mkdir()
    return workspace


def configure(workspace, **hosts):
    path = workspace.joinpath(*team_profile.REPO_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    settings = {"hosts": {name: {"kind": kind} for name, kind in hosts.items()}}
    path.write_text(json.dumps({"version": 1, "model_settings": settings}), encoding="utf-8")
    return path


def test_workspace_and_layers(tmp_path, check):
    workspace = make_store(tmp_path)
    home = tmp_path / "home"

    def discover():
        hosts = team_profile.load(workspace, user_root=home)["profile"]["model_settings"]["hosts"]
        assert check(workspace) == Seat(None, None, False, tuple(hosts), None)
        return tuple(hosts)

    defaults = discover()
    file = tmp_path / "file"
    file.touch()
    for bad in (None, tmp_path / "missing", file, "relative", str(workspace) + "/..", "/" * 32769):
        check(bad, refusal="invalid_workspace")
        assert discover() == defaults
    source = tmp_path / "source"
    configure(source, elsewhere=legacy.CLAUDE)
    repo = configure(workspace, custom=legacy.CODEX)
    user = home.joinpath(*team_profile.USER_PATH)
    user.parent.mkdir(mode=0o700, parents=True)
    user.write_bytes(b'{"version":1,"run_config":{"runners":{"local":{"cpus":3}}}}')
    user.chmod(0o600)
    labels = discover()
    assert "custom" in labels and "elsewhere" not in labels
    assert "elsewhere" in check(source).labels
    for path, bad, code in ((user, b"{", "invalid_profile"), (repo, b"{", "invalid_profile"),
                            (repo, b'{"version":1,"preset":"ci-only"}', "unknown_host")):
        valid = path.read_bytes()
        path.write_bytes(bad)
        check(workspace, refusal=code)
        path.write_bytes(valid)
        assert discover() == labels


def test_unsupported_walk(tmp_path, monkeypatch, check):
    monkeypatch.setattr(storage_confined, "os", SimpleNamespace(**{**vars(os), "supports_dir_fd": set()}))
    try:
        check(tmp_path, refusal="invalid_workspace")
    finally:
        monkeypatch.setattr(storage_confined, "os", os)
    if team_profile.descriptor_supported():
        assert check(tmp_path).labels


def test_workspace_ancestor_replaced(tmp_path, monkeypatch, check):
    workspace = make_store(tmp_path)
    link = tmp_path / "link"
    symlink_or_skip(workspace, link, target_is_directory=True)
    check(link, refusal="invalid_workspace")
    assert check(workspace).labels
    child = workspace / "child"
    child.mkdir()
    load = team_profile.load

    def changed(*args, **kwargs):
        result = load(*args, **kwargs)
        saved = tmp_path / "saved"
        workspace.rename(saved)
        workspace.mkdir()
        (saved / "child").rename(child)
        saved.rmdir()
        return result

    monkeypatch.setattr(team_profile, "load", changed)
    try:
        check(child, refusal="invalid_workspace")
    finally:
        monkeypatch.setattr(team_profile, "load", load)
    assert check(child).labels


def test_alias_and_plan(tmp_path, check):
    workspace = make_store(tmp_path)
    configure(workspace, custom=legacy.CODEX, second=legacy.CLAUDE)
    labels = check(workspace).labels
    plan = team_host_plan.plan_record("alpha", legacy.CODEX, legacy.CLAUDE, {}, "a" * 64)

    def capable(row):
        assert row == team_host_registry.entry(legacy.CODEX)
        row.clear()
        return True

    for old, label, kind, native in ((legacy.CLAUDE, "second", legacy.CLAUDE, False),
                                     (legacy.CODEX, "custom", legacy.CODEX, False),
                                     (legacy.NATIVE, "custom", legacy.CODEX, True)):
        selection = {"host": label}
        if old == legacy.NATIVE:
            selection["native"] = True
        seat = check(workspace, selection, native_capable=capable)
        assert seat == Seat(label, kind, native, labels, None)
    with pytest.raises(AttributeError):
        seat.label = "other"
    assert team_host_plan.require_binding(plan, ROOT, seat.kind, False)
    with pytest.raises(team_host_registry.HostRefusal) as caught:
        team_host_plan.require_binding(plan, ROOT, seat.label, False)
    assert caught.value.reason == "host_mismatch"
    assert check(workspace, PROPOSAL).label == seat.label


def test_native_policy(tmp_path, check):
    workspace = make_store(tmp_path)
    configure(workspace, custom=legacy.CODEX)
    for choice in (True, False):
        proposal = dict(PROPOSAL, native=choice)
        for port in (None, 1, lambda row: 1, lambda row: False):
            check(workspace, proposal, native_capable=port, refusal="native_unsupported")
            assert check(workspace, proposal, native_capable=lambda row: True).native is choice
    for bad in (None, 0, 1, "true"):
        check(workspace, dict(PROPOSAL, native=bad), refusal="invalid_native")
        assert check(workspace, PROPOSAL).native is False


def test_closed_request_and_refusal_order(tmp_path, check):
    workspace = make_store(tmp_path)
    configure(workspace, custom=legacy.CODEX)
    request = {"base": str(workspace), "host": legacy.CODEX, "endpoint": ROOT}
    for fields, message in (({"native": True}, "unexpected fields: native"),
                            ({"host": "marker"}, "unsupported host: marker")):
        with pytest.raises(ValueError) as caught:
            legacy.check_role_request({**request, **fields}, {})
        assert type(caught.value) is ValueError and str(caught.value) == message
    class Subclass(dict):
        pass

    for bad in ({}, [], dict(PROPOSAL, extra=True), SimpleNamespace(host="custom"), Subclass(PROPOSAL)):
        check("relative", bad, refusal="invalid_request")
        assert check(workspace, PROPOSAL).label == "custom"
    for pair in ({"mailbox": object()}, {"endpoint": ROOT}, {"endpoint": 1, "mailbox": object()}):
        check("relative", PROPOSAL, refusal="invalid_request", **pair)
        assert check(workspace, PROPOSAL).label == "custom"
    check(workspace, endpoint=ROOT, mailbox=object(), refusal="invalid_request")
    assert check(workspace).labels
    for bad in ("marker", "custom\n", [], legacy.CODEX):
        check(workspace, {"host": bad, "native": 0}, refusal="unknown_host")
        assert check(workspace, PROPOSAL).kind == legacy.CODEX


class ObservedMailbox(team_mailbox.Mailbox):
    observations = 0

    def status(self):
        self.observations += 1
        return super().status()


def mailbox(root, labels):
    return ObservedMailbox(root, clock=lambda: datetime(2026, 11, 16, tzinfo=timezone.utc),
                           roles=ROLES, hosts={name: object() for name in labels}, caller_role="owner")


@pytest.fixture
def live(tmp_path, check):
    workspace = make_store(tmp_path)
    if not team_mailbox_store.descriptor_supported():
        pytest.skip("requires descriptor-relative mailbox storage")
    configure(workspace, custom=legacy.CODEX)
    root = tmp_path.resolve() / "mail"
    endpoints = {hierarchy + "/" + role: {} for hierarchy in ("alpha", "beta")
                 for role in ("root", "front-door", "orchestrator")}
    manifest = {"schema": "aegis.hierarchy-pilot/v1", "endpoints": endpoints,
                "counterparts": [], "writer_limit": 2}
    team_mailbox.initialize(root, manifest, roles=ROLES, caller_role="owner")
    brief = tmp_path.resolve() / "brief.md"
    brief.write_bytes(b"handoff")
    checkpoint = {"outgoing_stopped": True, "sources": [], "lease_refs": [], "completed_checks": [],
                  "pending_message_ids": [], "last_acknowledgment_ids": [],
                  "briefs": [{"path": str(brief), "sha256": hashlib.sha256(brief.read_bytes()).hexdigest()}]}
    with mailbox(root, check(workspace).labels) as box:
        for endpoint in (ROOT, PEER, "beta/orchestrator"):
            box.bind({"endpoint": endpoint, "host": "custom", "session": endpoint, "expected_generation": 0})
        sent = box.publish({"message_id": "note", "from": PEER, "to": "beta/orchestrator",
                            "host": "custom", "session": PEER, "binding_generation": 1,
                            "type": "info", "body": "hello"})
        for endpoint in (ROOT, PEER):
            box.bind({"endpoint": endpoint, "host": "primary", "session": "next-" + endpoint,
                      "expected_generation": 1, "checkpoint": checkpoint})
        yield workspace, box, Path(sent["path"])


def test_live_observation(live, check):
    workspace, box, _ = live
    for choice, refusal in ((0, "invalid_native"), (False, "native_unsupported")):
        check(workspace, dict(PROPOSAL, native=choice), endpoint=ROOT, mailbox=box, refusal=refusal)
        assert box.observations == 0
        assert check(workspace, PROPOSAL).binding is None
    assert check(workspace, PROPOSAL, endpoint=VACANT, mailbox=box).binding is None
    assert box.observations == 1
    latest = ("primary", "next-" + ROOT, 2)
    for native in (False, True):
        seat = check(workspace, dict(PROPOSAL, native=native), native_capable=lambda row: True,
                     endpoint=ROOT, mailbox=box)
        assert (seat.label, seat.kind, seat.native, seat.binding) == ("custom", legacy.CODEX, native, latest)
    assert box.observations == 3
    check(workspace, PROPOSAL, endpoint="absent/root", mailbox=box, refusal="invalid_mailbox")
    assert check(workspace, PROPOSAL, endpoint=ROOT, mailbox=box).binding == latest
    check(workspace, PROPOSAL, endpoint=ROOT, mailbox=object(), refusal="invalid_mailbox")
    assert check(workspace, PROPOSAL, endpoint=ROOT, mailbox=box).binding == latest
    before = box.observations
    warning = {"pending": True}
    box.store.warnings.append(warning)
    check(workspace, PROPOSAL, endpoint=ROOT, mailbox=box, refusal="invalid_mailbox")
    assert box.store.warnings == [warning] and box.observations == before
    box.store.warnings.clear()
    assert check(workspace, PROPOSAL, endpoint=ROOT, mailbox=box).binding == latest
    with mailbox(box.root, box.hosts) as closed:
        pass
    check(workspace, PROPOSAL, endpoint=ROOT, mailbox=closed, refusal="invalid_mailbox")
    assert check(workspace, PROPOSAL, endpoint=ROOT, mailbox=box).binding == latest


def test_all_histories_and_table(live, check):
    workspace, box, message = live
    earlier = box.root / "bindings" / PEER / "000001.json"
    for endpoint in (VACANT, ROOT):
        for path in (earlier, message):
            valid = path.read_bytes()
            assert b'"custom"' in valid
            path.write_bytes(valid.replace(b'"custom"', b'"retired"'))
            check(workspace, PROPOSAL, endpoint=endpoint, mailbox=box, refusal="unknown_host")
            path.write_bytes(valid)
            assert check(workspace, PROPOSAL, endpoint=endpoint, mailbox=box).label == "custom"
        with mailbox(box.root, (*box.hosts, "retired")) as wider:
            check(workspace, PROPOSAL, endpoint=endpoint, mailbox=wider, refusal="unknown_host")
            assert wider.observations == 0
        assert check(workspace, PROPOSAL, endpoint=endpoint, mailbox=box).label == "custom"


def test_peer_label_removed_after_preview(live, check):
    workspace, box, _ = live
    proposal = {"host": "primary"}
    assert check(workspace, proposal, endpoint=VACANT, mailbox=box).binding is None
    configure(workspace)
    labels = check(workspace).labels
    assert "custom" not in labels
    with mailbox(box.root, labels) as current:
        check(workspace, proposal, endpoint=VACANT, mailbox=current, refusal="unknown_host")
        assert current.observations == 1
    configure(workspace, custom=legacy.CODEX)
    assert check(workspace, proposal, endpoint=VACANT, mailbox=box).binding is None


def test_recheck_under_lock_and_during_read(live, check, monkeypatch):
    workspace, box, _ = live
    target = {"endpoint": VACANT, "mailbox": box}
    path = box.root / "bindings" / PEER / "000001.json"
    valid = path.read_bytes()
    assert check(workspace, PROPOSAL, **target).binding is None
    for bad, code in ((valid.replace(b'"custom"', b'"retired"'), "unknown_host"), (b"{", "invalid_mailbox")):
        path.write_bytes(bad)
        with box.store.lock(box.root):
            check(workspace, PROPOSAL, refusal=code, **target)
        path.write_bytes(valid)
        assert check(workspace, PROPOSAL, **target).binding is None

    original = path.stat()
    swapped = []

    def read(fd, size):
        chunk = os.read(fd, size)
        if not swapped and os.path.samestat(os.fstat(fd), original):
            other = path.with_suffix(".swap")
            other.write_bytes(valid)
            other.replace(path)
            swapped.append(True)
        return chunk

    monkeypatch.setattr(team_mailbox_store, "os", SimpleNamespace(**{**vars(os), "read": read}))
    try:
        check(workspace, PROPOSAL, refusal="invalid_mailbox", **target)
    finally:
        monkeypatch.setattr(team_mailbox_store, "os", os)
    assert swapped == [True]
    assert check(workspace, PROPOSAL, **target).binding is None
