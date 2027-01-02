"""Landing receipts through the public service in independent repositories."""

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import replace
import hashlib
import json
import multiprocessing
import os
import shutil
from contextlib import contextmanager
from stat import S_ISDIR
from threading import Barrier, Event
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from conftest import symlink_or_skip
from aegis_core import storage, storage_confined, team_landing as landing, team_profile, team_queue, team_review
from aegis_core.merge_queue_types import Review
from aegis_core.team_landing_registry import LandingProof, StackEntry, authenticate_delivery
from aegis_core.workspace.layout import WorkspaceLayout
from tests.helpers_team_git import git, make_store as make_git_store, queue_seed_env


def _generation(root):
    root.mkdir()
    (root / "records").mkdir()
    ledger = root / "records" / "ledger"
    ledger.write_bytes(b"approved coordination metadata")
    ledger.chmod(0o664)
    (root / "records").chmod(0o555)
    index = root / "index"
    index.write_bytes(b"approved index")
    index.chmod(0o444)
    return ledger, {"records/ledger": (hashlib.sha256(ledger.read_bytes()).hexdigest(), 0o664),
                    "index": (hashlib.sha256(index.read_bytes()).hexdigest(), 0o444)}


def _metadata_hold(result, reason, path, *, exit_code=1):
    assert (result["status"], result["reason"], result["exit_code"], result["path"]) == (
        "hold", reason, exit_code, path)
    assert result["refused"] is True
    assert "receipt" not in result
    assert result["committed"] == {"kind": "landing", "ids": [], "unchanged": True}


def _metadata_drift(check, ledger, manifest):
    original = ledger.read_bytes()
    ledger.write_bytes(b"different contents")
    _metadata_hold(check(), "byte_drift", "records/ledger")
    ledger.write_bytes(original)
    ledger.chmod(0o644)
    _metadata_hold(check(), "mode_mismatch", "records/ledger")
    ledger.chmod(0o664)
    ledger.chmod(0o000)
    no_access = {**manifest, "records/ledger": (manifest["records/ledger"][0], 0o000)}
    _metadata_hold(check(no_access), "unreadable_resource", "records/ledger")
    ledger.chmod(0o664)

    def denied(*_args):
        raise storage.ConfinedFileError("io")

    with patch.object(landing, "ConfinedFile", denied):
        _metadata_hold(check(), "unreadable_resource", "index")


def _metadata_unreadable(check, version, ledger, manifest):
    extra = version / "unscheduled"
    extra.touch()
    for mode in (0o000, 0o040, 0o044):
        extra.chmod(mode)
        _metadata_hold(check(), "unreadable_resource", "unscheduled")
    # A caller with special rights may read everything and still gets the same answer.
    privileged = SimpleNamespace(**{**vars(landing.os), "access": lambda *_args, **_kwargs: True})
    with patch.object(landing, "os", privileged):
        _metadata_hold(check(), "unreadable_resource", "unscheduled")
    extra.chmod(0o400)
    assert check()["status"] == "pass"
    denied = SimpleNamespace(**{**vars(landing.os), "access": lambda *_args, **_kwargs: False})
    with patch.object(landing, "os", denied):
        _metadata_hold(check(), "unreadable_resource", "index")
    extra.unlink()

    path = "records/ledger"
    ledger.chmod(0o044)
    _metadata_hold(check({**manifest, path: (manifest[path][0], 0o044)}), "unreadable_resource", path)
    ledger.chmod(0o664)

    folder = version / "unscheduled-folder"
    folder.mkdir()
    try:
        for mode in (0o000, 0o055, 0o111, 0o444):
            folder.chmod(mode)
            _metadata_hold(check(), "unreadable_resource", "unscheduled-folder")
        folder.chmod(0o555)
        assert check()["status"] == "pass"
    finally:
        folder.chmod(0o755)
        folder.rmdir()
    usual = version.stat().st_mode & 0o7777
    try:
        version.chmod(0o444)
        _metadata_hold(check(), "unreadable_resource", str(version))
    finally:
        version.chmod(usual)


def _metadata_credentials(check, version):
    """The rights that count are those of the credentials that open the files."""
    extra, folder = version / "unscheduled", version / "unscheduled-folder"
    extra.touch()
    extra.chmod(0o400)
    folder.mkdir()
    folder.chmod(0o555)
    real = os.stat
    try:
        assert check()["status"] == "pass"
        for refused in ("unscheduled", "unscheduled-folder"):
            # The real user may read it. The effective user, who opens it, may not.
            def access(name, mode, *, dir_fd, effective_ids=False, refused=refused):
                return not (effective_ids and name == refused)

            with patch.object(landing, "os", SimpleNamespace(**{**vars(os), "access": access})):
                _metadata_hold(check(), "unreadable_resource", refused)
        for foreign, modes in ((extra, {0o400: "hold", 0o440: "hold", 0o044: "pass", 0o444: "pass"}),
                               (folder, {0o500: "hold", 0o550: "hold", 0o554: "hold", 0o555: "pass"})):
            extra.chmod(0o444)
            folder.chmod(0o555)

            def stat(name, *, dir_fd, follow_symlinks, foreign=foreign):
                info = real(name, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
                if name != foreign.name:
                    return info
                times = {"st_mtime_ns": info.st_mtime_ns, "st_ctime_ns": info.st_ctime_ns}
                return os.stat_result((*info[:4], info.st_uid + 1, *info[5:]), times)

            # A caller with special rights may read everything and still gets the same answer.
            privileged = SimpleNamespace(**{**vars(os), "stat": stat, "access": lambda *_args, **_kwargs: True})
            for mode, status in modes.items():
                foreign.chmod(mode)
                with patch.object(landing, "os", privileged):
                    result = check()
                assert result["status"] == status, (foreign.name, oct(mode))
                if status == "hold":
                    _metadata_hold(result, "unreadable_resource", foreign.name)
    finally:
        extra.unlink()
        folder.chmod(0o755)
        folder.rmdir()


def _metadata_limits(check, version, manifest):
    path = "oversized"
    large = version / path
    with large.open("wb") as stream:
        stream.truncate(2 * 1024 * 1024)
    large.chmod(0o444)
    _metadata_hold(check({**manifest, path: ("0" * 64, 0o444)}), "preflight_limit", path)
    large.unlink()
    _metadata_hold(check({"../escape": manifest["index"]}), "invalid_arguments", "../escape", exit_code=2)
    _metadata_hold(check({"multi\nline": manifest["index"]}), "invalid_arguments", None, exit_code=2)
    _metadata_hold(check({**manifest, "vanished": manifest["index"]}), "missing_entry", "vanished")

    shaped = "gh" + "p_" + "a" * 36
    extra = version / ("\x1b[31m" + shaped)
    extra.touch()
    result = check()
    assert result["reason"] == "undeclared_writable"
    assert shaped not in repr(result) and "\x1b" not in result["path"]
    extra.unlink()


def _metadata_rename(check, version):
    directory = version / "records"
    parked = version / "parked"
    alternative = version.parent / "alternative"
    alternative.mkdir()
    (alternative / "ledger").write_bytes(b"outside the generation")
    probe = version.parent / "symlink-probe"
    symlink_or_skip(alternative, probe, target_is_directory=True)
    opener = storage_confined.ConfinedFile

    def swapped(parent, name):
        if name == "ledger":
            directory.rename(parked)
            probe.rename(directory)
        return opener(parent, name)

    try:
        with patch.object(landing, "ConfinedFile", swapped):
            _metadata_hold(check(), "generation_drift", "records")
    finally:
        if parked.exists():
            directory.unlink()
            parked.rename(directory)
        elif probe.is_symlink():
            probe.unlink()


def _metadata_link_race(check, public, other, version):
    opener = storage_confined.ConfinedFile
    replacement = public.with_name("replacement-pointer")
    symlink_or_skip(other.name, replacement, target_is_directory=True)

    def swapped(parent, name):
        if replacement.is_symlink():
            replacement.replace(public)
        return opener(parent, name)

    with patch.object(landing, "ConfinedFile", swapped):
        _metadata_hold(check(), "generation_drift", str(public))
    public.unlink()
    symlink_or_skip(version, public, target_is_directory=True)


def test_metadata_preflight_binds_generation(make_store):
    root, state, *_ = make_store
    version = root / "edition-ten"
    ledger, manifest = _generation(version)
    original_state = state_bytes(state)
    path = "records/ledger"
    public = root / "current-edition"

    try:
        symlink_or_skip(version.name, public, target_is_directory=True)
        for link in (None, public):
            def check(approved=manifest, **kwargs):
                return landing.metadata_preflight(version, manifest=approved, public_link=link, **kwargs)

            good = check()
            assert good["status"] == "pass" and good["exit_code"] == 0
            receipt = good["receipt"]
            assert (receipt["device"], receipt["inode"]) == (version.stat().st_dev, version.stat().st_ino)
            assert (receipt["link_sha256"] is None) == (link is None)
            assert receipt["manifest_sha256"] == receipt["observed_sha256"]
            assert check(dict(reversed(tuple(manifest.items()))), receipt=receipt)["receipt"] == receipt
            _metadata_drift(check, ledger, manifest)
            _metadata_unreadable(check, version, ledger, manifest)
            _metadata_credentials(check, version)
            assert check(receipt=receipt)["receipt"] == receipt

            extra = version / "unscheduled"
            extra.touch()
            _metadata_hold(check(), "undeclared_writable", "unscheduled")
            extra.chmod(0o444)
            assert check(receipt=receipt)["receipt"] == receipt
            extra.unlink()
            assert check(receipt=receipt)["receipt"] == receipt

            revised = {**manifest, path: (manifest[path][0], 0o644)}
            ledger.chmod(0o644)
            _metadata_hold(check(revised, receipt=receipt), "receipt_conflict", str(version))
            ledger.chmod(0o664)

        direct_receipt = landing.metadata_preflight(version, manifest=manifest)["receipt"]
        other = root / "edition-eleven"
        other_ledger, _ = _generation(other)
        try:
            _metadata_hold(landing.metadata_preflight(other, manifest=manifest, receipt=direct_receipt),
                           "receipt_conflict", str(other))
            public.unlink()
            symlink_or_skip(other.name, public, target_is_directory=True)
            _metadata_hold(check(), "generation_drift", str(public))
            public.unlink()
            symlink_or_skip(version, public, target_is_directory=True)
            assert check(receipt=receipt)["receipt"] == receipt
            _metadata_link_race(check, public, other, version)
            assert check(receipt=receipt)["receipt"] == receipt
        finally:
            other_ledger.parent.chmod(0o755)

        _metadata_rename(check, version)
        assert check(receipt=receipt)["receipt"] == receipt
        _metadata_limits(check, version, manifest)
        assert state_bytes(state) == original_state
    finally:
        ledger.parent.chmod(0o755)


@pytest.mark.parametrize("lacking", ["descriptors", "effective_ids"])
def test_metadata_preflight_refuses_unsupported_platform(tmp_path, monkeypatch, lacking):
    if lacking == "descriptors":
        monkeypatch.setattr(landing, "descriptor_supported", lambda: False)
    else:
        monkeypatch.setattr(landing, "os", SimpleNamespace(**{**vars(os), "supports_effective_ids": set()}))
    result = landing.metadata_preflight(tmp_path / "unopened", manifest={})
    _metadata_hold(result, "unsupported_platform", None)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("backwards", [False, True])
def test_metadata_preflight_order_independent(tmp_path, monkeypatch, backwards):
    if not landing.descriptor_supported() or "scandir" not in {func.__name__ for func in os.supports_fd}:
        pytest.skip("requires descriptor-relative no-follow operations")
    root = tmp_path.resolve()
    version = root / "edition-ten"
    ledger, manifest = _generation(version)
    public = root / "current-edition"
    handed = []

    @contextmanager
    def listing(path):
        with os.scandir(path) as entries:
            ordered = sorted(entries, key=lambda item: os.fsencode(item.name), reverse=backwards)

            def stream():
                for item in ordered:
                    handed.append(item.name)
                    yield item

            yield stream()

    def denied(*_args):
        raise storage.ConfinedFileError("io")

    try:
        symlink_or_skip(version.name, public, target_is_directory=True)
        expected = landing.metadata_preflight(version, manifest=manifest)["receipt"]
        expected_link = landing.metadata_preflight(version, manifest=manifest, public_link=public)["receipt"]
        monkeypatch.setattr(landing, "os", SimpleNamespace(**{**vars(os), "scandir": listing}))

        assert landing.metadata_preflight(version, manifest=manifest)["receipt"] == expected
        assert landing.metadata_preflight(version, manifest=manifest, public_link=public)["receipt"] == expected_link
        with patch.object(landing, "ConfinedFile", denied):
            _metadata_hold(landing.metadata_preflight(version, manifest=manifest), "unreadable_resource", "index")

        ledger.write_bytes(b"different contents")
        (version / "index").chmod(0o644)
        _metadata_hold(landing.metadata_preflight(version, manifest=manifest), "mode_mismatch", "index")

        crowded = root / "crowded"
        crowded.mkdir()
        for number in range(4098):
            entry = crowded / f"entry-{number:04d}"
            entry.touch()
            entry.chmod(0o444)
        handed.clear()
        _metadata_hold(landing.metadata_preflight(crowded, manifest=manifest),
                       "preflight_limit", str(crowded)[:256])
        assert len(handed) == 4097
    finally:
        ledger.parent.chmod(0o755)


@pytest.fixture
def make_store(tmp_path):
    if not landing.descriptor_supported():
        pytest.skip("requires descriptor-relative no-follow operations")
    if shutil.which("git") is None:
        pytest.skip("requires git")
    root = tmp_path.resolve() / "repo"
    root.mkdir()
    env = queue_seed_env(root)
    git(root, "init", "-q", env=env)
    profile = team_profile.resolve(repo={"policy": {"landing": {"target_branch": "integration"}}})
    target = "refs/heads/" + profile["profile"]["policy"]["landing"]["target_branch"]
    tree = git(root, "mktree", data=b"", env=env).decode().strip()
    before = git(root, "commit-tree", tree, "-m", "before", env=env).decode().strip()
    after = git(root, "commit-tree", tree, "-p", before, "-m", "after", env=env).decode().strip()
    git(root, "update-ref", target, before, env=env)
    with team_queue.locked(root):
        state = WorkspaceLayout(root).state_dir
        (state / "team-queue.json").write_bytes(b'{"version":1,"items":{},"milestones":[]}')
    return root, state, target, before, after, env


def request(store, operation="first", subject=None):
    _, _, target, before, after, _ = store
    return {"operation_id": operation, "subject": target if subject is None else subject,
            "expected_old": before, "expected_new": after}


def observation(store, outcome="done"):
    _, _, _, before, after, _ = store
    effect_ids = {"before_oid": before, "after_oid": after} if outcome == "done" else {}
    return {"outcome": outcome, "effect_ids": effect_ids,
            "resume_argv": ["aegis", "team", "land", "status"]}


def assert_refusal(result, reason, exit_code=1):
    assert result["refused"] is True
    assert (result["reason"], result["exit_code"]) == (reason, exit_code)
    assert result["committed"] == {"kind": "landing", "ids": [], "unchanged": True}


def state_bytes(state):
    return {path.relative_to(state).as_posix(): path.read_bytes()
            for path in state.rglob("*") if path.is_file()}


def effect(store):
    root, state, target, before, after, env = store
    # The target move uses Git's exact old-oid check.
    git(root, "update-ref", target, after, before, env=env)
    with (state / "host-calls").open("ab") as calls:
        calls.write(b"called\n")
    (state / "marker").write_bytes(after.encode())


def test_landing_receipt_protocol(make_store):
    root, state, target, before, after, env = make_store
    initial = state_bytes(state)
    revision = landing.status(root)["revision"]
    assert state_bytes(state) == initial
    assert_refusal(landing.reserve(root, expect="f" * 64, request=request(make_store)), "stale_revision")
    assert state_bytes(state) == initial

    reserved = landing.reserve(root, expect=revision, request=request(make_store))
    assert reserved["status"] == "reserved"
    reservation = reserved["intent"]
    assert landing.status(root)["intent"] == reservation
    before_effect = state_bytes(state)
    assert git(root, "rev-parse", target, env=env).decode().strip() == before
    assert_refusal(landing.reserve(root, expect=revision, request=request(make_store)), "request_conflict")
    assert state_bytes(state) == before_effect

    effect(make_store)
    observed = observation(make_store)
    finalized = landing.finalize(root, reservation=reservation, observation=observed)
    assert finalized["exit_code"] == 0
    assert finalized["receipt"]["before_revision"] == revision
    assert finalized["receipt"]["after_revision"] == landing.status(root)["revision"]
    after_effect = state_bytes(state)
    replay = landing.reserve(root, expect=revision, request=request(make_store))
    assert replay["exit_code"] == 0 and replay["status"] == "replayed"
    assert replay["receipt"] == finalized["receipt"]
    assert landing.finalize(root, reservation=reservation, observation=observed)["receipt"] == replay["receipt"]
    assert state_bytes(state) == after_effect
    assert after_effect["team-queue.json"] == initial["team-queue.json"]
    assert after_effect["host-calls"] == b"called\n"
    assert after_effect["marker"] == after.encode()
    assert git(root, "rev-parse", target, env=env).decode().strip() == after


def _race_writer(store, operation, subject, start, released, reporter):
    root = store[0]
    revision = landing.status(root)["revision"]
    reporter.send(revision)
    assert start.wait(15)
    result = landing.reserve(root, expect=revision, request=request(store, operation, subject))
    reporter.send(result)
    if result["status"] == "reserved":
        assert released.wait(15)
        effect(store)
        reporter.send(landing.finalize(root, reservation=result["intent"], observation=observation(store)))


def _receive(reader):
    assert reader.poll(15), "landing writer did not report its boundary"
    return reader.recv()


@pytest.mark.parametrize("same_subject", [True, False])
def test_processes_share_one_reservation_and_release_lock_before_effect(make_store, same_subject):
    root, state, target, _, after, env = make_store
    initial = state_bytes(state)
    context = multiprocessing.get_context("spawn")
    start, released = context.Event(), context.Event()
    writers, readers = [], []
    try:
        for operation, subject in (("first", target), ("second", target if same_subject else "other")):
            reader, writer = context.Pipe(duplex=False)
            readers.append(reader)
            try:
                process = context.Process(target=_race_writer,
                                          args=(make_store, operation, subject, start, released, writer))
                process.start()
                writers.append(process)
            finally:
                writer.close()
        assert _receive(readers[0]) == _receive(readers[1])
        start.set()
        results = [_receive(reader) for reader in readers]
        winner, = [index for index, result in enumerate(results) if result["status"] == "reserved"]
        assert_refusal(results[1 - winner], "request_conflict" if same_subject else "stale_revision")
        with team_queue.locked(root, timeout=1):
            assert landing.status(root)["intent"] == results[winner]["intent"]
            assert not (state / "host-calls").exists()
        released.set()
        assert _receive(readers[winner])["status"] == "done"
        for process in writers:
            process.join(15)
            assert process.exitcode == 0
    finally:
        for process in writers:
            if process.is_alive():
                process.kill()
                process.join(5)
            process.close()
        for reader in readers:
            reader.close()
    assert (state / "host-calls").read_bytes() == b"called\n"
    assert (state / "marker").read_bytes() == after.encode()
    assert (state / "team-queue.json").read_bytes() == initial["team-queue.json"]
    assert git(root, "rev-parse", target, env=env).decode().strip() == after
    assert len(landing.status(root)["receipts"]) == 1


def _interrupt_at_boundary(store, stage):
    root = store[0]
    revision = landing.status(root)["revision"]
    reserved = landing.reserve(root, expect=revision, request=request(store))
    assert reserved["status"] == "reserved"
    if stage in ("effect", "finalize", "unknown"):
        effect(store)
    if stage == "finalize":
        finalized = landing.finalize(root, reservation=reserved["intent"], observation=observation(store))
        assert finalized["status"] == "done"
    os._exit(71)


@pytest.mark.parametrize("stage", ["reservation", "effect", "finalize", "unknown"])
def test_restart_observes_without_repeating_effect(make_store, stage):
    root, state, target, before, after, env = make_store
    initial = state_bytes(state)
    revision = landing.status(root)["revision"]
    operands = request(make_store)
    context = multiprocessing.get_context("spawn")
    process = context.Process(target=_interrupt_at_boundary, args=(make_store, stage))
    process.start()
    try:
        process.join(15)
        assert process.exitcode == 71
    finally:
        if process.is_alive():
            process.kill()
            process.join(5)
        process.close()

    restarted = landing.status(root)
    if restarted["intent"] is not None:
        actual = git(root, "rev-parse", target, env=env).decode().strip()
        outcome = "unknown" if stage == "unknown" else "done" if actual == after else "not_applied"
        observed = observation(make_store, outcome)
        finalized = landing.finalize(root, reservation=restarted["intent"], observation=observed)
        assert finalized["status"] == outcome
        assert finalized["committed"]["unchanged"] is False
    frozen = state_bytes(state)
    replay = landing.reserve(root, expect=revision, request=operands)
    if stage == "unknown":
        assert_refusal(replay, "effect_unconfirmed")
        assert_refusal(landing.reserve(root, expect=landing.status(root)["revision"],
                                      request=request(make_store, "new")), "effect_unconfirmed")
    else:
        assert replay["receipt"]["outcome"] == ("not_applied" if stage == "reservation" else "done")
    assert state_bytes(state) == frozen
    assert frozen["team-queue.json"] == initial["team-queue.json"]
    if stage == "reservation":
        assert "host-calls" not in frozen and "marker" not in frozen
        assert git(root, "rev-parse", target, env=env).decode().strip() == before
        assert landing.reserve(root, expect=landing.status(root)["revision"],
                               request=request(make_store, "new"))["status"] == "reserved"
    else:
        assert frozen["host-calls"] == b"called\n" and frozen["marker"] == after.encode()


@pytest.mark.parametrize("case", ["syntax", "duplicate", "depth", "count", "bytes"])
def test_unreadable_landing_state_is_unchanged(make_store, case):
    root, state, *_ = make_store
    if case == "bytes":
        contents = b" " * (1048576 + 1)
    else:
        contents = {"syntax": b"{", "duplicate": b'{"version":1,"version":1}',
                    "depth": b"[" * 100, "count": b"[" + b"0," * 257 + b"0]"}[case]
    (state / "landing.json").write_bytes(contents)
    initial = state_bytes(state)
    assert_refusal(landing.status(root), "state_unavailable")
    assert_refusal(landing.reserve(root, expect="0" * 64, request=request(make_store)), "state_unavailable")
    assert state_bytes(state) == initial


def test_refused_observation_keeps_the_reserved_slot_and_hides_input(make_store):
    root, state, *_ = make_store
    operands = request(make_store)
    pending = landing.reserve(root, expect=landing.status(root)["revision"], request=operands)["intent"]
    data = observation(make_store)
    data["resume_argv"].append("internal detail\nsecond line")
    initial = state_bytes(state)
    refused = landing.finalize(root, reservation=pending, observation=data)
    assert refused["refused"] is True
    assert (refused["reason"], refused["exit_code"]) == ("multiline_value", 2)
    assert refused["committed"] == {"kind": "landing", "ids": [pending["reservation_revision"]], "unchanged": False}
    assert "internal detail" not in repr(refused)
    assert state_bytes(state) == initial
    assert landing.finalize(root, reservation=pending, observation=observation(make_store))["status"] == "done"
    finalized = state_bytes(state)
    changed = dict(operands, expected_new="other")
    assert_refusal(landing.reserve(root, expect=landing.status(root)["revision"], request=changed), "request_conflict")
    assert state_bytes(state) == finalized


def test_fresh_workspace_refusals_create_no_state(make_store):
    root, state, *_ = make_store
    (state / "team-queue.json").unlink()
    (state / ".gitignore").unlink()
    (state / "lock").unlink()
    state.rmdir()
    assert landing.status(root)["revision"] == "0" * 64
    invalid = dict(request(make_store), expected_new="first\nsecond")
    assert_refusal(landing.reserve(root, expect="0" * 64, request=invalid), "multiline_value", 2)
    assert_refusal(landing.reserve(root, expect="f" * 64, request=request(make_store)), "stale_revision")
    assert not state.exists()
    assert landing.reserve(root, expect="0" * 64, request=request(make_store))["status"] == "reserved"
    assert (state / "landing.json").is_file()


def test_reservation_refuses_swapped_state_parent(make_store, monkeypatch):
    root, state, *_ = make_store
    initial = state_bytes(state)
    outside = root.parent / "outside"
    outside.mkdir()
    other = outside / "landing.json"
    other.write_bytes(b"outside sentinel")
    moved = state.with_name("moved-state")

    @contextmanager
    def swap_after_lock(workspace):
        with team_queue.locked(workspace):
            state.rename(moved)
            symlink_or_skip(outside, state, target_is_directory=True)
            yield

    monkeypatch.setattr(landing, "team_queue", SimpleNamespace(locked=swap_after_lock,
                                                               valid_workspace_spelling=team_queue.valid_workspace_spelling))
    assert_refusal(landing.reserve(root, expect="0" * 64, request=request(make_store)), "state_unavailable")
    assert other.read_bytes() == b"outside sentinel"
    assert state_bytes(moved) == initial


def test_lock_timeout_leaves_documents_unchanged(make_store, monkeypatch):
    root, state, *_ = make_store
    initial = state_bytes(state)
    held, release = Event(), Event()

    def hold_workspace_lock():
        with team_queue.locked(root):
            held.set()
            assert release.wait(10)

    def immediate_lock(workspace):
        return team_queue.locked(workspace, timeout=0)

    monkeypatch.setattr(landing, "team_queue", SimpleNamespace(locked=immediate_lock,
                                                               valid_workspace_spelling=team_queue.valid_workspace_spelling))
    with ThreadPoolExecutor(max_workers=1) as worker:
        future = worker.submit(hold_workspace_lock)
        try:
            assert held.wait(10)
            assert_refusal(landing.reserve(root, expect="0" * 64, request=request(make_store)), "landing_lock_timeout")
        finally:
            release.set()
        future.result(timeout=10)
    assert state_bytes(state) == initial


def _revision(value):
    return format(value, "064x")


def _seed_group(store, size, *, unresolved=False):
    _, state, *_ = store
    rows = [dict(request(store, f"seed-{index}", f"subject-{index}"),
                 before_revision=_revision(2 * index), after_revision=_revision(2 * index + 2),
                 **observation(store, "unknown" if unresolved and index == 0 else "done"))
            for index in range(size)]
    live = {"version": 1, "revision": _revision(2 * size), "checkpoint": None,
            "base_revision": _revision(0), "receipts": rows, "intent": None}
    (state / "landing.json").write_text(json.dumps(live), encoding="utf-8")
    return live


def test_last_slot_and_append_only_checkpoint_replay(make_store):
    root, state, *_ = make_store
    live = _seed_group(make_store, 255)
    pending = landing.reserve(root, expect=live["revision"], request=request(make_store))["intent"]
    full = state_bytes(state)
    limited = landing.reserve(root, expect=landing.status(root)["revision"],
                              request=request(make_store, "second", "different"))
    assert_refusal(limited, "landing_history_limit")
    assert limited["next_action"].startswith("aegis team land status --checkpoint ")
    assert state_bytes(state) == full
    finalized = landing.finalize(root, reservation=pending, observation=observation(make_store))
    assert finalized["status"] == "done"
    reserved = landing.reserve(root, expect=landing.status(root)["revision"],
                               request=request(make_store, "second", "different"))
    assert reserved["status"] == "reserved"
    checkpoint = landing.status(root)["checkpoint"]
    archive_path = state / "landing-archive" / (checkpoint + ".json")
    archive = archive_path.read_bytes()
    assert len(landing.status(root, checkpoint=checkpoint)["receipts"]) == 256
    if os.name == "posix":
        assert archive_path.stat().st_mode & 0o777 == 0o600
        assert (state / "landing.json").stat().st_mode & 0o777 == 0o600
    old_replay = landing.reserve(root, expect=live["revision"], request=request(make_store))
    assert old_replay["receipt"] == finalized["receipt"]
    assert archive_path.read_bytes() == archive


def test_unresolved_full_group_refuses_without_an_archive(make_store):
    root, state, *_ = make_store
    live = _seed_group(make_store, 256, unresolved=True)
    initial = state_bytes(state)
    limited = landing.reserve(root, expect=live["revision"], request=request(make_store))
    assert_refusal(limited, "landing_history_limit")
    checkpoint = limited["next_action"].rsplit(" ", 1)[-1]
    assert len(landing.status(root, checkpoint=checkpoint)["receipts"]) == 256
    assert state_bytes(state) == initial
    assert not (state / "landing-archive").exists()


def test_retry_reuses_checkpoint_after_live_replace_fails(make_store, monkeypatch):
    root, state, *_ = make_store
    live = _seed_group(make_store, 256)
    initial = state_bytes(state)
    confined_file = landing.confined_file

    def unavailable(*args, **kwargs):
        raise storage.ConfinedFileError("io")

    @contextmanager
    def fail_live_publish(workspace, parts):
        with confined_file(workspace, parts) as handle:
            if parts[-1] == "landing.json":
                yield SimpleNamespace(parent_stat=handle.parent_stat, parent_fd=handle.parent_fd,
                                      read_checked=handle.read_checked, publish_bytes=unavailable)
            else:
                yield handle

    operands = request(make_store)
    monkeypatch.setattr(landing, "confined_file", fail_live_publish)
    result = landing.reserve(root, expect=live["revision"], request=operands)
    monkeypatch.setattr(landing, "confined_file", confined_file)
    assert result["reason"] == "state_unavailable" and result["exit_code"] == 1
    assert result["committed"]["unchanged"] is False
    checkpoint, = result["committed"]["ids"]
    archive_path = state / "landing-archive" / (checkpoint + ".json")
    inode = archive_path.stat().st_ino
    archived = archive_path.read_bytes()
    assert (state / "landing.json").read_bytes() == initial["landing.json"]

    result = landing.reserve(root, expect=live["revision"], request=operands)
    assert result["status"] == "reserved"
    assert landing.status(root)["checkpoint"] == checkpoint
    assert archive_path.read_bytes() == archived and archive_path.stat().st_ino == inode
    assert (state / "team-queue.json").read_bytes() == initial["team-queue.json"]
    assert not (state / "host-calls").exists()


def test_unsupported_platform_never_opens_documents(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    state = WorkspaceLayout(root).state_dir
    state.mkdir(parents=True)
    (state / "landing.json").write_bytes(b"unreadable")
    initial = state_bytes(state)
    monkeypatch.setattr(landing, "descriptor_supported", lambda: False)
    request_value = {"operation_id": "first", "subject": "subject", "expected_old": "a", "expected_new": "b"}
    for result in (landing.status(root), landing.reserve(root, expect="0" * 64, request=request_value),
                   landing.finalize(root, reservation={}, observation={})):
        assert_refusal(result, "unsupported_platform")
    assert state_bytes(state) == initial


@pytest.mark.parametrize("field", ["operation_id", "subject", "expected_old", "expected_new"])
def test_reserve_refuses_credentials_in_every_operand(make_store, field):
    root, state, *_ = make_store
    before = state_bytes(state)
    shaped = "gh" + "p_" + "a" * 36
    operands = dict(request(make_store), **{field: shaped})
    result = landing.reserve(root, expect=landing.status(root)["revision"], request=operands)
    assert_refusal(result, "credential_like_text", 2)
    assert shaped not in repr(result)
    assert state_bytes(state) == before
    assert not (state / "landing-archive").exists()


@pytest.mark.parametrize("field", ["before_oid", "after_oid", "journal_request_id", "marker_attempt_id", "resume_argv"])
def test_finalize_refuses_credentials_in_observation(make_store, field):
    root, state, *_ = make_store
    pending = landing.reserve(root, expect=landing.status(root)["revision"], request=request(make_store))["intent"]
    before = state_bytes(state)
    observed = observation(make_store)
    if field == "resume_argv":
        observed["resume_argv"] = ["aegis", "Bear" + "er", "a" * 20]
        shaped = " ".join(observed["resume_argv"])
    else:
        shaped = "gh" + "p_" + "a" * 36
        observed["effect_ids"][field] = shaped
    result = landing.finalize(root, reservation=pending, observation=observed)
    assert result["refused"] is True
    assert (result["reason"], result["exit_code"]) == ("credential_like_text", 2)
    assert shaped not in repr(result)
    assert state_bytes(state) == before
    assert not (state / "landing-archive").exists()
    assert landing.finalize(root, reservation=pending, observation=observation(make_store))["status"] == "done"


@pytest.mark.parametrize("field", ["missing", "outcome", "effect_ids", "resume_argv"])
def test_settled_finalize_requires_the_same_valid_observation(make_store, field):
    root, state, *_ = make_store
    pending = landing.reserve(root, expect=landing.status(root)["revision"], request=request(make_store))["intent"]
    recorded = observation(make_store)
    settled = landing.finalize(root, reservation=pending, observation=recorded)
    before = state_bytes(state)
    if field == "missing":
        result = landing.finalize(root, reservation=pending, observation=None)
        assert_refusal(result, "invalid_arguments", 2)
    else:
        changes = {"outcome": "not_applied", "effect_ids": {"marker_attempt_id": "other"},
                   "resume_argv": ["aegis", "team", "land", "recover"]}
        result = landing.finalize(root, reservation=pending, observation=dict(recorded, **{field: changes[field]}))
        assert_refusal(result, "request_conflict")
    replay = landing.finalize(root, reservation=pending, observation=recorded)
    assert (replay["status"], replay["exit_code"], replay["receipt"]) == ("replayed", 0, settled["receipt"])
    assert state_bytes(state) == before


@pytest.mark.parametrize("operation", ["reserve", "finalize"])
def test_flush_refusal_counts_only_revisions_visible_at_destination(make_store, monkeypatch, operation):
    root, state, *_ = make_store
    expect = landing.status(root)["revision"]
    operands, observed = request(make_store), observation(make_store)
    reservation = None
    prior = []
    if operation == "finalize":
        reservation = landing.reserve(root, expect=expect, request=operands)["intent"]
        prior.append(reservation["reservation_revision"])
    before = state_bytes(state)
    published_revision = _revision(1 if operation == "reserve" else 2)
    archive = state / "landing-archive"

    def apply():
        if operation == "reserve":
            return landing.reserve(root, expect=expect, request=operands)
        return landing.finalize(root, reservation=reservation, observation=observed)

    def refuse_flush(fd):
        if S_ISDIR(os.fstat(fd).st_mode) == fail_directory:
            raise OSError("injected flush failure")
        os.fsync(fd)

    fail_directory = False
    monkeypatch.setattr(storage_confined, "os", SimpleNamespace(**{**vars(os), "fsync": refuse_flush}))
    failed = apply()
    assert failed["refused"] is True
    assert (failed["reason"], failed["exit_code"]) == ("state_unavailable", 1)
    assert failed["committed"] == {"kind": "landing", "ids": prior, "unchanged": not prior}
    assert state_bytes(state) == before
    assert not archive.exists()

    fail_directory = True
    uncertain = apply()
    assert uncertain["refused"] is True
    assert (uncertain["reason"], uncertain["exit_code"]) == ("state_unavailable", 1)
    assert uncertain["committed"] == {"kind": "landing", "ids": [*prior, published_revision], "unchanged": False}
    assert landing.status(root)["revision"] == published_revision
    assert (state / "team-queue.json").read_bytes() == before["team-queue.json"]
    assert not archive.exists()

    monkeypatch.setattr(storage_confined, "os", os)
    after = state_bytes(state)
    if operation == "reserve":
        assert_refusal(apply(), "request_conflict")
    else:
        assert apply()["status"] == "replayed"
    assert state_bytes(state) == after


@pytest.mark.parametrize("operation", ["reserve", "finalize", "fresh_finalize"])
def test_missing_lock_is_provisioned_only_for_live_landing_state(make_store, operation):
    root, state, *_ = make_store
    expect = landing.status(root)["revision"]
    operands, observed = request(make_store), observation(make_store)
    if operation == "reserve":
        expect = _seed_group(make_store, 1)["revision"]
    elif operation == "finalize":
        reservation = landing.reserve(root, expect=expect, request=operands)["intent"]
    else:
        reservation = dict(operands, before_revision=expect, reservation_revision=_revision(1))
        (state / "team-queue.json").unlink()
        (state / ".gitignore").unlink()
    lock = state / "lock"
    lock.unlink()
    if operation == "fresh_finalize":
        state.rmdir()
        assert_refusal(landing.finalize(root, reservation=reservation, observation=observed), "request_conflict")
        assert not state.exists()
    else:
        queue_before = (state / "team-queue.json").read_bytes()
        if operation == "reserve":
            assert landing.reserve(root, expect=expect, request=operands)["status"] == "reserved"
        else:
            assert landing.finalize(root, reservation=reservation, observation=observed)["status"] == "done"
        assert lock.is_file()
        assert (state / "team-queue.json").read_bytes() == queue_before


_REVIEWED_TREE, _REVIEWED_HEAD, _LANDED_TREE = "a" * 40, "c" * 40, "b" * 40
_BOTH_LENSES = ("reviewer.correctness", "reviewer.security")


def _delivery(store, **changes):
    """A delivery onto a target that moved after the review: the landed tree is not the reviewed one."""
    _, _, target, before, after, _ = store
    reviews = (Review("session-1", _REVIEWED_HEAD, _REVIEWED_TREE, "ACCEPT", True),)
    proof = LandingProof("authenticate_delivery", "attempt-1", target, before, "d" * 40, _REVIEWED_HEAD, after,
                         (_REVIEWED_HEAD, before), _LANDED_TREE, (), reviews, "delivery-1")
    return replace(proof, **changes)


def _reviewed(families, *, enabled=False, lenses=(), tree=_REVIEWED_TREE):
    """One formal round through the real ledger, with a checked ACCEPT for every voting role."""
    formal = team_review.FormalReviewRound("review-1", "formal-1", tree, "owner-a", "writer-family", enabled,
                                           lenses=lenses)
    ledger, report, generation = team_review.ReviewLedger(formal_round=formal), b"VERDICT: ACCEPT\n", 0
    for role, family in families.items():
        launch = {"family": family, "model": "model-a", "host": "host-a", "fallback": None, "state": "completed",
                  "lens": "gating" if role == _BOTH_LENSES[0] else "second_family", "brief_seen": True}
        result = team_review.bind_report(
            ledger, launch, tree, report, verified={"tree": tree, "verified": True}, expected_sites=("site",),
            role=role, review_round={"review_object": "review-1", "round_id": role + ".1", "owner": "owner-a",
                                     "number": 1, "expected_generation": generation})
        assert result["effect"] == "bound"
        if role in formal.voting_roles:
            settlement = dict(review_object="review-1", round_id="formal-1", tree=tree, attempt=role + ".1", role=role,
                              report_sha256=hashlib.sha256(report).hexdigest(),
                              **{key: launch[key] for key in ("family", "host", "model", "lens")})
            result = team_review.authorize_vote(
                ledger, "review-1", role + ".1", "owner-a", result["round"]["evidence_version"],
                result["record"]["generation"], ("site",), settlement=settlement)
            assert result["effect"] == "authorized"
        generation = result["record"]["generation"]
    return formal, team_review.review_record(ledger, "review-1")


def _evidence(store, second="beta", *, enabled=False):
    families = dict(zip(_BOTH_LENSES, ("alpha", second)))
    return ((_delivery(store), *_reviewed(families, enabled=enabled)),
            {"families": families, "require_cross_family": enabled})


def _stored(document):
    return json.dumps(document, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()


@pytest.mark.parametrize("enabled", [False, True])
@pytest.mark.parametrize("same_family", [True, False])
def test_landing_and_status_keep_policy_and_served_families(make_store, enabled, same_family):
    root, state, *_ = make_store
    live = _seed_group(make_store, 1)
    initial = state_bytes(state)
    # No supported-company list applies: an unknown family is kept word for word.
    review, expected = _evidence(make_store, "alpha" if same_family else "Not-Listed_Company.9", enabled=enabled)
    operands = request(make_store)
    reserved = landing.reserve(root, expect=live["revision"], request=operands, review=review)
    if enabled and same_family:
        assert {row["gate_reason"] for row in review[2]["record"]["rounds"]} == {"cross_family"}
        assert_refusal(reserved, "invalid_arguments", 2)
        assert state_bytes(state) == initial
        return
    assert reserved["status"] == "reserved" and reserved["intent"]["review"] == expected
    # A restarted owner has only the stored intent.
    pending = landing.status(root)["intent"]
    assert pending == reserved["intent"]
    finalized = landing.finalize(root, reservation=pending, observation=observation(make_store))
    assert finalized["status"] == "done" and finalized["receipt"]["review"] == expected
    assert landing.status(root)["receipts"] == [*live["receipts"], finalized["receipt"]]
    settled = state_bytes(state)
    assert _stored(live["receipts"][0]) in settled["landing.json"]
    for replay in (landing.reserve(root, expect=live["revision"], request=operands, review=review),
                   landing.finalize(root, reservation=pending, observation=observation(make_store))):
        assert replay["status"] == "replayed" and replay["receipt"] == finalized["receipt"]
    old = landing.reserve(root, expect="f" * 64, request=request(make_store, "seed-0", "subject-0"))
    assert old["status"] == "replayed" and old["receipt"] == live["receipts"][0]
    assert state_bytes(state) == settled


def test_landing_without_review_writes_the_same_bytes(make_store):
    root, state, *_ = make_store
    operands, observed = request(make_store), observation(make_store)
    intent = dict(operands, before_revision=_revision(0), reservation_revision=_revision(1))
    document = {"version": 1, "revision": _revision(1), "base_revision": _revision(0), "checkpoint": None,
                "receipts": [], "intent": intent}
    assert landing.reserve(root, expect=_revision(0), request=operands)["intent"] == intent
    assert (state / "landing.json").read_bytes() == _stored(document)
    receipt = dict(operands, **observed, before_revision=_revision(0), after_revision=_revision(2))
    assert landing.finalize(root, reservation=intent, observation=observed)["receipt"] == receipt
    assert (state / "landing.json").read_bytes() == _stored(
        dict(document, revision=_revision(2), receipts=[receipt], intent=None))


def test_authenticated_delivery_onto_a_moved_target_keeps_the_reviewed_round(make_store):
    root, _, target, base, _, env = make_store

    def oid(*args, data=None):
        return git(root, *args, data=data, env=env).decode().strip()

    blob = oid("hash-object", "-w", "--stdin", data=b"content\n")
    trees = {names: oid("mktree", data="".join(f"100644 blob {blob}\t{name}\n" for name in names).encode())
             for names in (("reviewed",), ("target",), ("reviewed", "target"))}
    head = oid("commit-tree", trees[("reviewed",)], "-p", base, "-m", "reviewed")
    tip = oid("commit-tree", trees[("target",)], "-p", base, "-m", "target moved")
    delivered = oid("commit-tree", trees[("reviewed", "target")], "-p", head, "-p", tip, "-m", "delivery")
    git(root, "update-ref", target, tip, env=env)
    git(root, "update-ref", "HEAD", delivered, env=env)
    policy = team_profile.resolve(repo={"policy": {"landing": {"target_branch": "integration"}}})["profile"]["policy"]
    with make_git_store(root) as store:
        proof = authenticate_delivery(
            store, landing=policy["landing"], target_oid=tip, reviewed_base=base, reviewed_head=head, rows=(),
            reviews=(Review("session-1", head, trees[("reviewed",)], "ACCEPT", True),), attempt_id="attempt-1",
            delivery_id="delivery-1")
    assert proof.tree != trees[("reviewed",)]
    # An advisory lens that reports last holds the record's latest round, not the gate.
    voting = dict(zip(_BOTH_LENSES, ("alpha", "beta")))
    formal, record = _reviewed({**voting, "reviewer.advice": "gamma"}, enabled=True,
                               lenses=(("reviewer.advice", False),), tree=trees[("reviewed",)])
    assert record["round"]["gate_reason"] == "evidence_only"
    operands = {"operation_id": "first", "subject": target, "expected_old": tip, "expected_new": delivered}
    reserved = landing.reserve(root, expect=_revision(0), request=operands, review=(proof, formal, record))
    assert reserved["status"] == "reserved"
    assert reserved["intent"]["review"] == {"families": voting, "require_cross_family": True}


def _other_round(review, **changes):
    proof, formal, record = review
    return proof, replace(formal, **changes), record


def _other_vote(review, **changes):
    proof, formal, record = deepcopy(review)
    record["record"]["votes"][1].update(changes)
    return proof, formal, record


def _other_gate(review, reason):
    proof, formal, record = deepcopy(review)
    record["record"]["rounds"][1]["gate_reason"] = reason
    return proof, formal, record


_UNBOUND_REVIEWS = {
    "target ref": lambda proof, *rest: (replace(proof, target_ref="refs/heads/other"), *rest),
    "old commit": lambda proof, *rest: (replace(proof, target_oid="e" * 40), *rest),
    "new commit": lambda proof, *rest: (replace(proof, commit="e" * 40), *rest),
    "stack": lambda proof, *rest: (replace(proof, stack=(StackEntry("d" * 40, "c" * 40, (), proof.reviews),)), *rest),
    "reviewed tree": lambda proof, *rest: (
        replace(proof, reviews=(*proof.reviews, replace(proof.reviews[0], tree=_LANDED_TREE))), *rest),
    "no reviewer": lambda proof, *rest: (replace(proof, reviews=()), *rest),
    "tree of the round": lambda *review: _other_round(review, tree=_LANDED_TREE),
    "tree of a vote": lambda *review: _other_vote(review, tree=_LANDED_TREE),
    "round of a vote": lambda *review: _other_vote(review, formal_round_id="formal-2"),
    "object of a vote": lambda *review: _other_vote(review, review_object="review-2"),
    "gate": lambda *review: _other_gate(review, "check_incomplete"),
    "policy with one family": lambda *review: _other_round(
        _other_vote(review, family="alpha"), require_cross_family=True),
    "missing role": lambda *review: _other_round(review, lenses=(("lens.third", True),)),
    "role voted twice": lambda *review: (
        *review[:2], dict(review[2], record=dict(review[2]["record"], votes=review[2]["record"]["votes"] * 2))),
    "refused record": lambda proof, formal, _: (
        proof, formal, team_review.review_record(team_review.ReviewLedger(formal_round=formal), "review-1")),
    "proof type": lambda proof, *rest: (SimpleNamespace(
        target_ref=proof.target_ref, target_oid=proof.target_oid, commit=proof.commit, stack=proof.stack,
        reviews=proof.reviews), *rest),
    "round type": lambda proof, formal, record: (proof, SimpleNamespace(
        review_object=formal.review_object, round_id=formal.round_id, tree=formal.tree,
        voting_roles=formal.voting_roles, require_cross_family=formal.require_cross_family), record),
    "no record": lambda *review: (*review[:2], None),
    "partial": lambda *review: review[:2],
}


@pytest.mark.parametrize("case", list(_UNBOUND_REVIEWS))
def test_review_of_another_landing_is_refused_before_any_write(make_store, case):
    root, state, *_ = make_store
    review, _ = _evidence(make_store)
    shutil.rmtree(state)
    refused = landing.reserve(root, expect=_revision(0), request=request(make_store),
                              review=_UNBOUND_REVIEWS[case](*review))
    assert_refusal(refused, "invalid_arguments", 2)
    assert not state.exists()
    accepted = landing.reserve(root, expect=_revision(0), request=request(make_store), review=review)
    assert accepted["status"] == "reserved"


_GONE = object()


def _broken_record(*path, change):
    """Put one fault at ``path`` of a complete valid record."""
    def build(proof, formal, result):
        result = deepcopy(result)
        *above, last = path
        place = result
        for key in above:
            place = place[key]
        if change is _GONE:
            del place[last]
        else:
            place[last] = change(place[last]) if callable(change) else change
        return proof, formal, result
    return build


def _broken_reviews(change):
    return lambda proof, *rest: (replace(proof, reviews=change(proof.reviews)), *rest)


_MALFORMED_REVIEWS = {
    "record is None": _broken_record("record", change=None),
    "record is missing": _broken_record("record", change=_GONE),
    "record is a list": _broken_record("record", change=lambda record: [record]),
    "votes are missing": _broken_record("record", "votes", change=_GONE),
    "votes are a number": _broken_record("record", "votes", change=3),
    "votes are a text": _broken_record("record", "votes", change="votes"),
    "votes are a tuple": _broken_record("record", "votes", change=tuple),
    "rounds are missing": _broken_record("record", "rounds", change=_GONE),
    "rounds are a dict": _broken_record(
        "record", "rounds", change=lambda rows: {row["round_id"]: row for row in rows}),
    "a vote is a text": _broken_record("record", "votes", 1, change="reviewer.security"),
    "a round is a text": _broken_record("record", "rounds", 1, change="reviewer.security.1"),
    "the round of a vote is not there": _broken_record("record", "votes", 1, "round_id", change="reviewer.security.2"),
    **{f"{field} of {rows} is {form}": _broken_record("record", rows, 1, field, change=value)
       for rows, fields in (
           ("votes", ("role", "family", "round_id", "review_object", "formal_round_id", "tree")),
           ("rounds", ("round_id", "gate_reason")))
       for field in fields
       for form, value in (("missing", _GONE), ("a number", 7), ("a list", ["text"]))},
    "reviews are a list": _broken_reviews(list),
    "a review has no tree": _broken_reviews(lambda reviews: (object.__new__(Review),)),
    "the tree of a review is a list": _broken_reviews(lambda reviews: (replace(reviews[0], tree=[_REVIEWED_TREE]),)),
    "a review is another type": _broken_reviews(lambda reviews: (SimpleNamespace(tree=_REVIEWED_TREE),)),
}


def _paths(state):
    return {path.relative_to(state).as_posix(): path.read_bytes() if path.is_file() else None
            for path in state.rglob("*")}


@pytest.mark.parametrize("case", ["complete", *_MALFORMED_REVIEWS])
def test_malformed_review_is_refused_and_writes_nothing(make_store, case):
    root, state, *_ = make_store
    # After a full group a reservation writes the archive and the live file.
    revision = _seed_group(make_store, 256)["revision"]
    review, expected = _evidence(make_store)
    initial = _paths(state)
    if case != "complete":
        refused = landing.reserve(root, expect=revision, request=request(make_store),
                                  review=_MALFORMED_REVIEWS[case](*review))
        assert_refusal(refused, "invalid_arguments", 2)
        assert _paths(state) == initial
    # The complete review that carried the fault is accepted in the same state.
    accepted = landing.reserve(root, expect=revision, request=request(make_store), review=review)
    assert accepted["status"] == "reserved" and accepted["intent"]["review"] == expected
    changed = {path for path, content in _paths(state).items() if initial.get(path, b"") != content}
    checkpoint = landing.status(root)["checkpoint"]
    assert changed == {"landing.json", "landing-archive", f"landing-archive/{checkpoint}.json"}


def test_record_may_hold_every_round_of_a_ledger_and_no_more(make_store):
    root, state, *_ = make_store
    voting = dict(zip(_BOTH_LENSES, ("alpha", "beta")))
    advice = {f"advice.{index:02d}": "gamma" for index in range(30)}
    review = (_delivery(make_store), *_reviewed({**voting, **advice}, lenses=tuple((role, False) for role in advice)))
    assert len(review[2]["record"]["rounds"]) == 32
    initial = state_bytes(state)
    longer = _broken_record("record", "rounds", change=lambda rows: [*rows, dict(rows[0], round_id="advice.30.1")])
    refused = landing.reserve(root, expect=_revision(0), request=request(make_store), review=longer(*review))
    assert_refusal(refused, "invalid_arguments", 2)
    assert state_bytes(state) == initial
    accepted = landing.reserve(root, expect=_revision(0), request=request(make_store), review=review)
    assert accepted["intent"]["review"] == {"families": voting, "require_cross_family": False}


@pytest.mark.parametrize("family, reason", [
    ("alpha\nsecond line", "multiline_value"), ("gh" + "p_" + "a" * 36, "credential_like_text"),
    ("alpha beta", "invalid_arguments"), (None, "invalid_arguments"), (["alpha"], "invalid_arguments"),
])
def test_review_family_text_is_screened_like_every_operand(make_store, family, reason):
    root, state, *_ = make_store
    initial = state_bytes(state)
    review, _ = _evidence(make_store)
    refused = landing.reserve(root, expect=_revision(0), request=request(make_store),
                              review=_other_vote(review, family=family))
    assert_refusal(refused, reason, 2)
    assert family is None or str(family) not in repr(refused)
    assert state_bytes(state) == initial


def test_other_review_evidence_for_the_same_operation_conflicts(make_store):
    root, state, *_ = make_store
    operands, observed = request(make_store), observation(make_store)
    review, expected = _evidence(make_store)
    others = [None, _evidence(make_store, "gamma")[0], _evidence(make_store, enabled=True)[0]]
    pending = landing.reserve(root, expect=_revision(0), request=operands, review=review)["intent"]

    def assert_conflicts():
        before = state_bytes(state)
        for other in others:
            assert_refusal(landing.reserve(root, expect=landing.status(root)["revision"], request=operands,
                                           review=other), "request_conflict")
        bare = {key: value for key, value in pending.items() if key != "review"}
        for changed in (bare, dict(pending, review=dict(expected, require_cross_family=True))):
            assert_refusal(landing.finalize(root, reservation=changed, observation=observed), "request_conflict")
        assert state_bytes(state) == before

    assert_conflicts()
    smuggled = landing.finalize(root, reservation=pending, observation=dict(observed, review=expected))
    assert (smuggled["reason"], smuggled["exit_code"]) == ("invalid_arguments", 2)
    assert landing.status(root)["intent"] == pending
    assert landing.finalize(root, reservation=pending, observation=observed)["receipt"]["review"] == expected
    assert_conflicts()


def test_concurrent_reservations_keep_the_evidence_of_the_winner(make_store):
    root, *_ = make_store
    candidates = [_evidence(make_store, family) for family in ("beta", "gamma")]
    barrier = Barrier(2, timeout=10)

    def attempt(review):
        barrier.wait()
        return landing.reserve(root, expect=_revision(0), request=request(make_store), review=review)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(attempt, [review for review, _ in candidates], timeout=30))
    winner, = [index for index, result in enumerate(results) if result["status"] == "reserved"]
    assert_refusal(results[1 - winner], "request_conflict")
    assert landing.status(root)["intent"]["review"] == candidates[winner][1]


def test_failed_finalize_keeps_the_evidence_for_its_retry(make_store, monkeypatch):
    root, state, *_ = make_store
    review, expected = _evidence(make_store)
    pending = landing.reserve(root, expect=_revision(0), request=request(make_store), review=review)["intent"]
    before = state_bytes(state)

    def refuse_flush(fd):
        raise OSError("injected flush failure")

    monkeypatch.setattr(storage_confined, "os", SimpleNamespace(**{**vars(os), "fsync": refuse_flush}))
    failed = landing.finalize(root, reservation=pending, observation=observation(make_store))
    monkeypatch.setattr(storage_confined, "os", os)
    assert failed["reason"] == "state_unavailable" and state_bytes(state) == before
    retried = landing.finalize(root, reservation=pending, observation=observation(make_store))
    assert retried["status"] == "done" and retried["receipt"]["review"] == expected


def _largest(lenses=11, text=600):
    """Distinct families that bring the role and family text of one receipt to exactly ``text``."""
    roles = [*_BOTH_LENSES, *(f"lens.{index:02d}" for index in range(lenses - 2))]
    each, rest = divmod(text - sum(map(len, roles)), lenses)
    return {role: chr(ord("A") + index) * (each + (index < rest)) for index, role in enumerate(roles)}


def _extra_lenses(families):
    return tuple((role, True) for role in families if role not in _BOTH_LENSES)


@pytest.mark.parametrize("size", [{"lenses": 12}, {"text": 601}])
def test_review_evidence_over_the_receipt_budget_is_refused_in_reserve(make_store, size):
    root, state, *_ = make_store
    initial = state_bytes(state)
    families = _largest(**size)
    review = (_delivery(make_store), *_reviewed(families, enabled=True, lenses=_extra_lenses(families)))
    assert {row["gate_reason"] for row in review[2]["record"]["rounds"]} == {"pass"}
    assert_refusal(landing.reserve(root, expect=_revision(0), request=request(make_store), review=review),
                   "invalid_arguments", 2)
    assert state_bytes(state) == initial


def test_full_group_of_the_largest_receipts_settles_and_replays(make_store):
    root, state, *_ = make_store
    families = _largest()
    expected = {"families": families, "require_cross_family": False}

    def operands(index):
        return {"operation_id": f"{index:03d}".ljust(128, "o"), "subject": f"{index:03d}".ljust(128, "s"),
                "expected_old": "e" * 128, "expected_new": "f" * 128}

    observed = {"outcome": "not_applied", "resume_argv": ["\\" * 128] * 8,
                "effect_ids": {"before_oid": "a" * 64, "after_oid": "b" * 64,
                               "journal_request_id": "j" * 128, "marker_attempt_id": "m" * 128}}
    rows = [dict(operands(index), **observed, before_revision=_revision(2 * index),
                 after_revision=_revision(2 * index + 2), review=expected) for index in range(255)]
    (state / "landing.json").write_bytes(_stored({
        "version": 1, "revision": _revision(510), "base_revision": _revision(0), "checkpoint": None,
        "receipts": rows, "intent": None}))
    last = operands(255)
    review = (_delivery(make_store, target_ref=last["subject"], target_oid=last["expected_old"],
                        commit=last["expected_new"]), *_reviewed(families, lenses=_extra_lenses(families)))
    pending = landing.reserve(root, expect=_revision(510), request=last, review=review)["intent"]
    blocked = landing.reserve(root, expect=_revision(511), request=request(make_store))
    assert_refusal(blocked, "landing_history_limit")
    held = landing.status(root, checkpoint=blocked["next_action"].rsplit(" ", 1)[-1])
    assert held["status"] == "blocked_checkpoint" and held["intent"] == pending and held["receipts"] == rows
    finalized = landing.finalize(root, reservation=pending, observation=observed)
    assert finalized["status"] == "not_applied"
    assert 1024 * 1024 - 256 * 40 < (state / "landing.json").stat().st_size <= 1024 * 1024
    assert landing.reserve(root, expect=_revision(512), request=request(make_store))["status"] == "reserved"
    archived = landing.status(root, checkpoint=landing.status(root)["checkpoint"])
    assert archived["receipts"] == [*rows, finalized["receipt"]]
    assert archived["receipts"][-1]["review"] == expected
    replay = landing.reserve(root, expect=_revision(512), request=last, review=review)
    assert replay["status"] == "replayed" and replay["receipt"] == finalized["receipt"]


@pytest.mark.parametrize("change", [
    {"require_cross_family": 1}, {"require_cross_family": True}, {"families": {}}, {"families": ["alpha"]},
    {"families": {"reviewer.security": None}}, {"families": {"reviewer.security": "two words"}},
    {"waiver": "none"}, None,
])
@pytest.mark.parametrize("place", ["intent", "receipt"])
def test_unreadable_review_evidence_in_the_state_is_refused(make_store, place, change):
    root, state, *_ = make_store
    review, expected = _evidence(make_store, "alpha")
    pending = landing.reserve(root, expect=_revision(0), request=request(make_store), review=review)["intent"]
    if place == "receipt":
        landing.finalize(root, reservation=pending, observation=observation(make_store))
    document = json.loads((state / "landing.json").read_bytes())
    row = document["intent"] if place == "intent" else document["receipts"][0]
    row["review"] = None if change is None else dict(expected, **change)
    (state / "landing.json").write_bytes(_stored(document))
    initial = state_bytes(state)
    refused = landing.finalize(root, reservation=pending, observation=observation(make_store))
    for result in (landing.status(root), refused):
        assert_refusal(result, "state_unavailable")
    assert state_bytes(state) == initial
