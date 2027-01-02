"""Wake port: measured legacy parity, fixed refusals and descriptor confinement."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timezone
import errno
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
from threading import Barrier, Event
import time
from types import SimpleNamespace

import pytest

from conftest import symlink_or_skip
from aegis_core import team_wake_adapters as adapters
from aegis_core import team_mailbox_delivery as delivery
from aegis_core import team_session_wake as core
from aegis_core import team_mailbox as mail
from aegis_core import team_mailbox_store as storage
from aegis_core import team_host_registry as registry
from aegis_core.team_mailbox_primitives import MailboxRefusal, RoleTables
from aegis_core.storage_confined import ConfinedFileError
from aegis_core.workspace.layout import UserLayout
from tools import hierarchy_wake as legacy


NOW = datetime(2026, 11, 17, 12, tzinfo=timezone.utc)
TARGET = "a/orchestrator"
MANIFEST = {"schema": "aegis.hierarchy-pilot/v1", "endpoints": {
    "a/front-door": {}, TARGET: {}}, "counterparts": [], "writer_limit": 2}
ROLES = RoleTables(writes={"owner": {"initialize", "bind", "publish", "write_delivery_receipt", "record_read"}})
OPTIONS = dict(clock=lambda: NOW, roles=ROLES, hosts={"host-one": object()}, caller_role="owner")


@pytest.fixture(autouse=True)
def owner_plane(tmp_path, monkeypatch):
    layout = UserLayout(tmp_path / "owner")
    layout.aegis_dir.mkdir(parents=True, mode=0o700)
    monkeypatch.setattr(storage, "pwd", SimpleNamespace(
        getpwuid=lambda uid: SimpleNamespace(pw_dir=str(layout.home))))


def make_store(tmp_path):
    if not storage.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    root = tmp_path / "mailbox"
    mail.initialize(root, MANIFEST, roles=ROLES, caller_role="owner")
    with mail.Mailbox(root, **OPTIONS) as box:
        for endpoint in MANIFEST["endpoints"]:
            box.bind({"endpoint": endpoint, "host": "host-one", "session": endpoint,
                      "expected_generation": 0})
    return root


def profile(tmp_path, **changes):
    value = {"schema": legacy.PROFILE_SCHEMA, "endpoint": TARGET, "host": "host-one", "session": TARGET,
             "generation": 1, "argv": ["host", TARGET], "cwd": str(tmp_path), "timeout_seconds": 10,
             "prompt_via": "argv", **changes}
    path = tmp_path / "profile.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    return path, value


def snapshot(root):
    return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def publish(root):
    with mail.Mailbox(root, **OPTIONS) as box:
        box.publish({"message_id": "note", "from": "a/front-door", "to": TARGET, "host": "host-one",
                     "session": "a/front-door", "binding_generation": 1, "type": "info", "body": "untrusted"})


PRINT = adapters.WakeAdapter("host-one", ("print",), lambda entry, process, validate, table: process)


def passed(row, mode="print"):
    return adapters.WakePass(row, mode, "a" * 64, True)


def bound(entry):
    return adapters.select(registry.CLAUDE).bind(entry, core.process_names_session,
                                                lambda value: value["home"]["owner_folder"], core.claude_table_lists_session)


def invoke(root, path, **ports):
    return core.wake(root, root.parent / "delivery", TARGET, path, mailbox_options=OPTIONS, **ports,
                     wake_adapters={PRINT.host: PRINT}, wake_pass=passed(PRINT))


def claude_context(tmp_path, background=True, host=registry.CLAUDE, unread=True):
    if not storage.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    entry = registry.entry(host) if host == registry.CLAUDE else {}
    options = {**OPTIONS, "hosts": {host: entry}}
    root = tmp_path / "mailbox"
    mail.initialize(root, MANIFEST, roles=ROLES, caller_role="owner")
    with mail.Mailbox(root, **options) as box:
        for endpoint in MANIFEST["endpoints"]:
            box.bind({"endpoint": endpoint, "host": host, "session": endpoint,
                      "expected_generation": 0})
        if unread:
            box.publish({"message_id": "note", "from": "a/front-door", "to": TARGET, "host": host,
                         "session": "a/front-door", "binding_generation": 1, "type": "info", "body": "untrusted"})
    changes = {"host": host}
    if background:
        changes.update(mode="background", control=["host"])
    path, request = profile(tmp_path, **changes)
    return root, options, entry, path, request


@pytest.fixture
def local_owner(tmp_path, monkeypatch):
    if not storage.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    class OwnerPath(type(Path())):
        @classmethod
        def home(cls):
            return tmp_path
    monkeypatch.setattr(core, "Path", OwnerPath)
    monkeypatch.setattr(core, "os", SimpleNamespace(**{**vars(os), "kill": lambda pid, sig: None}))
    monkeypatch.setattr(core, "time", SimpleNamespace(**{**vars(time), "sleep": lambda pause: None}))
    monkeypatch.setattr(core, "process_names_session", lambda session: False)


def failed_receipt(box, directory, request, wake_id):
    base = {key: request[key] for key in ("endpoint", "host", "session", "generation")}
    def fail(reason, record=True):
        if record:
            box.write_delivery_receipt(directory, "wakes", {
                **base, "message_ids": ["note"], "wake_id": wake_id, "state": "failed_to_start",
                "exit_code": None, "timed_out": False})
        return 3, {"state": "failed_to_start", "error": reason}
    return fail


@pytest.mark.parametrize("changes", [{"schema": "bad"}, {"endpoint": "a/root"}, {"generation": 2},
    {"argv": []}, {"cwd": "/missing-wake-cwd"}, {"timeout_seconds": 0}, {"prompt_via": "bad"},
    {"mode": "bad"}, {"control": ["host"]}])
def test_measured_profile_refusals_are_atomic_and_retryable(tmp_path, changes):
    if not storage.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    path, good = profile(tmp_path)
    binding = {key: good[key] for key in ("host", "session", "generation")}
    path.write_text(json.dumps({**good, **changes}), encoding="utf-8")
    with pytest.raises(ValueError):
        legacy.load_profile(path, TARGET, binding)
    before = snapshot(tmp_path)
    with pytest.raises(core.WakeRefusal) as caught:
        core.load_profile(path, TARGET, binding, wake_adapters={PRINT.host: PRINT})
    assert caught.value.code == 2
    assert caught.value.next_action
    assert snapshot(tmp_path) == before
    path.write_text(json.dumps(good), encoding="utf-8")
    assert core.load_profile(path, TARGET, binding, wake_adapters={PRINT.host: PRINT}) == legacy.load_profile(path, TARGET, binding)


@pytest.mark.parametrize("raw", ["{", "[]", '{"schema":NaN}'])
def test_malformed_profiles_have_fixed_diagnostics(tmp_path, raw):
    if not storage.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    path, good = profile(tmp_path)
    path.write_text(raw, encoding="utf-8")
    with pytest.raises(ValueError):
        legacy.load_profile(path, TARGET, good)
    with pytest.raises(core.WakeRefusal, match="^wake refused: invalid_record$"):
        core.load_profile(path, TARGET, good)


def test_unsupported_platform_is_typed(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "descriptor_supported", lambda: False)
    path, good = profile(tmp_path)
    assert legacy.load_profile(path, TARGET, good) == good
    with pytest.raises(core.WakeRefusal, match="^wake refused: unsupported_platform$"):
        core.load_profile(path, TARGET, good)
    with pytest.raises(core.WakeRefusal, match="^wake refused: unsupported_platform$"):
        core.claude_table_lists_session("session-one", home=tmp_path,
                                       host_entry=registry.entry(registry.CLAUDE))


def test_session_table_checks_platform_before_home_discovery(monkeypatch):
    def unexpected_home():
        raise AssertionError("unsupported session census must not discover a home path")
    monkeypatch.setattr(core, "descriptor_supported", lambda: False)
    monkeypatch.setattr(core, "Path", SimpleNamespace(home=unexpected_home))
    with pytest.raises(core.WakeRefusal, match="^wake refused: unsupported_platform$"):
        core.claude_table_lists_session("session-one", host_entry=registry.entry(registry.CLAUDE))


def test_dry_and_empty_wakes_match_pinned_source(tmp_path):
    root = make_store(tmp_path)
    path, _ = profile(tmp_path)
    before = snapshot(tmp_path)
    assert invoke(root, path) == legacy.wake(root, tmp_path / "delivery", TARGET, path)
    assert snapshot(tmp_path) == before
    publish(root)
    before = snapshot(tmp_path)
    assert invoke(root, path, dry_run=True) == legacy.wake(root, tmp_path / "delivery", TARGET, path, dry_run=True)
    assert snapshot(tmp_path) == before


def test_duplicate_claim_concurrent_and_retry(tmp_path):
    root = make_store(tmp_path)
    with mail.Mailbox(root, **OPTIONS) as box:
        def claim():
            try:
                return core.claim_wake(box, TARGET)
            except core.WakeRefusal as error:
                return error
        with ThreadPoolExecutor(max_workers=2) as workers:
            results = list(workers.map(lambda _: claim(), range(2)))
        refused = [item for item in results if isinstance(item, core.WakeRefusal)]
        assert len(refused) == 1 and refused[0].reason == "busy"
        with pytest.raises(ValueError, match="a wake is already in progress"):
            legacy.claim_wake(legacy.Mailbox(root), TARGET)
        marker = next(item for item in results if not isinstance(item, core.WakeRefusal))
        marker.unlink()
        core.claim_wake(box, TARGET).unlink()


def test_existing_marker_and_binding_mismatch_launch_nothing(tmp_path, monkeypatch):
    root = make_store(tmp_path)
    publish(root)
    path, good = profile(tmp_path)
    calls = []
    monkeypatch.setattr(core, "process_names_session", lambda session: calls.append(session) or False)
    with mail.Mailbox(root, **OPTIONS) as box:
        marker = core.claim_wake(box, TARGET)
        before = snapshot(tmp_path)
        code, result = invoke(root, path)
        assert code == 2 and result["reason"] == "busy" and calls == []
        assert snapshot(tmp_path) == before
        marker.unlink()
    path.write_text(json.dumps({**good, "generation": 2}), encoding="utf-8")
    before = snapshot(tmp_path)
    code, result = invoke(root, path)
    assert code == 2 and result["reason"] == "binding_mismatch"
    assert result["endpoint"] == TARGET and calls == []
    assert snapshot(tmp_path) == before


def test_missing_transcript_port_refuses_before_claim(tmp_path):
    if not storage.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    root = tmp_path / "mailbox"
    options = {**OPTIONS, "hosts": {"claude-code": object()}}
    mail.initialize(root, MANIFEST, roles=ROLES, caller_role="owner")
    with mail.Mailbox(root, **options) as box:
        for endpoint in MANIFEST["endpoints"]:
            box.bind({"endpoint": endpoint, "host": "claude-code", "session": endpoint,
                      "expected_generation": 0})
        box.publish({"message_id": "note", "from": "a/front-door", "to": TARGET, "host": "claude-code",
                     "session": "a/front-door", "binding_generation": 1, "type": "info", "body": "untrusted"})
    path, _ = profile(tmp_path, host="claude-code", mode="background", control=["host"])
    before = snapshot(tmp_path)
    code, result = core.wake(root, tmp_path / "delivery", TARGET, path, mailbox_options=options,
                             wake_pass=passed(adapters.select(registry.CLAUDE), "background"))
    assert code == 2 and result["reason"] == "transcript_unavailable"
    assert snapshot(tmp_path) == before
    with mail.Mailbox(root, **options) as box:
        binding = {"host": "claude-code", "session": TARGET, "generation": 1}
        parsed = core.load_profile(path, TARGET, binding)
        with pytest.raises(core.WakeRefusal, match="^wake refused: transcript_unavailable$"):
            core.transcript_mark(parsed)
        assert core.transcript_mark(parsed, find_transcript=lambda host, session: None) is None
        assert not box.store.exists(box.wake_marker(TARGET))


def test_transcript_port_parity_and_anchored_stat(tmp_path, monkeypatch):
    if not storage.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    path = tmp_path / "transcript.jsonl"
    path.write_text("record", encoding="utf-8")
    value = {"host": "host-one", "session": TARGET}
    monkeypatch.setattr(legacy, "find_transcript", lambda host, session: path)
    assert core.transcript_mark(value, find_transcript=lambda host, session: path) == legacy.transcript_mark(value)
    assert core.transcript_mark(value, find_transcript=lambda host, session: None) is None


def test_profile_symlink_and_oversize_refusal_parity(tmp_path):
    if not storage.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    path, good = profile(tmp_path)
    link = tmp_path / "linked.json"
    symlink_or_skip(path, link)
    with pytest.raises(core.WakeRefusal, match="^wake refused: unsafe_path$"):
        core.load_profile(link, TARGET, good)
    with pytest.raises(ValueError, match="symlink paths are not supported"):
        legacy.load_profile(link, TARGET, good)
    path.write_text(json.dumps({**good, "argv": ["x" * 270000, TARGET]}), encoding="utf-8")
    with pytest.raises(core.WakeRefusal, match="^wake refused: too_large$"):
        core.load_profile(path, TARGET, good)
    with pytest.raises(ValueError, match="input exceeds 262144 bytes"):
        legacy.load_profile(path, TARGET, good)


def test_claim_uses_held_root_after_rename(tmp_path):
    root = make_store(tmp_path)
    with mail.Mailbox(root, **OPTIONS) as box:
        moved = tmp_path / "moved"
        root.rename(moved)
        root.mkdir(mode=0o700)
        marker = core.claim_wake(box, TARGET)
        assert not list(root.iterdir())
        assert (moved / marker.name).is_file()
        marker.unlink()
        assert not (moved / marker.name).exists()


def test_launch_failure_is_fixed_recorded_and_retry_works(tmp_path, monkeypatch):
    root = make_store(tmp_path)
    publish(root)
    path, _ = profile(tmp_path)
    monkeypatch.setattr(core, "process_names_session", lambda session: False)
    def fail(*args, **kwargs):
        raise OSError(errno.ENOENT, "token=super-secret-input")
    monkeypatch.setattr(core, "start_turn", fail)
    code, result = invoke(root, path)
    assert code == 3 and result["state"] == "failed_to_start"
    assert result["error"] == "launch_failed" and "super-secret" not in json.dumps(result)
    with mail.Mailbox(root, **OPTIONS) as box:
        assert not box.store.exists(box.wake_marker(TARGET))
    assert list((tmp_path / "delivery" / "wakes").rglob("*.json"))
    assert invoke(root, path)[1]["state"] == "failed_to_start"


def test_log_open_failure_closes_first_descriptor(tmp_path, monkeypatch):
    if not storage.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    _, good = profile(tmp_path)
    opened = []
    real_open = os.open
    def fail_second(path, flags, *args, **kwargs):
        if str(path).endswith(".stderr"):
            raise OSError(errno.EACCES, "private")
        fd = real_open(path, flags, *args, **kwargs)
        if str(path).endswith(".stdout"):
            opened.append(fd)
        return fd
    monkeypatch.setattr(core, "os", SimpleNamespace(**{**vars(os), "open": fail_second}))
    with pytest.raises(core.WakeRefusal):
        core.start_turn(good, tmp_path / "logs", "wake-one", "prompt")
    assert len(opened) == 1
    with pytest.raises(OSError, match="Bad file descriptor"):
        os.fstat(opened[0])
    assert not (tmp_path / "logs" / "wake-one.stdout").exists()


def test_json_container_bound_is_explicit_compatibility_delta(tmp_path):
    if not storage.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    path, good = profile(tmp_path, argv=[TARGET] * 10001)
    assert legacy.load_profile(path, TARGET, good) == good
    with pytest.raises(core.WakeRefusal) as caught:
        core.load_profile(path, TARGET, good)
    assert caught.value.reason in {"too_large", "invalid_record"}


def test_process_capture_bound_is_measured_success_to_refusal(tmp_path, monkeypatch):
    payload = "1 unrelated\n" * 100000
    def run(argv, **options):
        if options.get("capture_output"):
            return subprocess.CompletedProcess(argv, 0, payload, "")
        options["stdout"].write(payload.encode("utf-8"))
        return subprocess.CompletedProcess(argv, 0)
    monkeypatch.setattr(core, "subprocess", SimpleNamespace(**{**vars(subprocess), "run": run}))
    monkeypatch.setattr(legacy, "subprocess", SimpleNamespace(**{**vars(subprocess), "run": run}))
    assert legacy.process_names_session("absent-session") is False
    with pytest.raises(core.WakeRefusal, match="^wake refused: too_large$"):
        core.process_names_session("absent-session")


@pytest.mark.parametrize("error,reason", [
    (OSError(errno.ENOENT, "private-command"), "missing"),
    (PermissionError(errno.EPERM, "private-command"), "io"),
    (subprocess.TimeoutExpired("private-command", 1), "control_failed"),
], ids=["missing", "io", "timeout"])
def test_process_census_failure_is_fixed_and_retryable(tmp_path, monkeypatch, error, reason):
    attempts = []
    def run(argv, **options):
        attempts.append(argv)
        if len(attempts) == 1:
            raise error
        options["stdout"].write(b"1 unrelated\n")
        return subprocess.CompletedProcess(argv, 0)
    monkeypatch.setattr(core, "subprocess", SimpleNamespace(**{**vars(subprocess), "run": run}))
    with pytest.raises(core.WakeRefusal, match="^wake refused: " + reason + "$") as caught:
        core.process_names_session("absent-session")
    assert caught.value.code == 2 and caught.value.next_action
    assert "private-command" not in json.dumps(caught.value.as_dict())
    assert core.process_names_session("absent-session") is False
    assert len(attempts) == 2


@pytest.mark.parametrize("custom_folder", [False, True])
def test_session_table_uses_injected_folder_and_retry(tmp_path, monkeypatch, custom_folder):
    if not storage.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    entry = registry.entry(registry.CLAUDE)
    if custom_folder:
        entry["home"]["owner_folder"] = "owner-runtime"
    folder = tmp_path / entry["home"]["owner_folder"] / "sessions"
    folder.mkdir(parents=True, mode=0o700)
    (folder / "one.json").write_text(json.dumps({"sessionId": "session-one", "pid": 42}), encoding="utf-8")
    live, calls = [False], []
    def kill(pid, sig):
        calls.append((pid, sig))
        if not live[0]:
            raise ProcessLookupError(errno.ESRCH, "private-process")
    monkeypatch.setattr(core, "os", SimpleNamespace(**{**vars(os), "kill": kill}))
    before = snapshot(tmp_path)
    assert core.claude_table_lists_session("session-one", home=tmp_path, host_entry=entry) is False
    live[0] = True
    assert core.claude_table_lists_session("session-one", home=tmp_path, host_entry=entry) is True
    assert calls == [(42, 0), (42, 0)] and snapshot(tmp_path) == before
    if not custom_folder:
        monkeypatch.setattr(legacy, "Path", SimpleNamespace(home=lambda: tmp_path))
        monkeypatch.setattr(legacy, "os", SimpleNamespace(**{**vars(os), "kill": kill}))
        assert legacy.claude_table_lists_session("session-one") is True


@pytest.mark.parametrize("entry,reason", [
    (None, "invalid_record"), ({}, "invalid_record"), ({"home": None}, "invalid_record"),
    ({"home": {}}, "invalid_record"), ({"home": {"owner_folder": []}}, "invalid_record"),
    ({"home": {"owner_folder": "../escape"}}, "unsafe_path"),
    ({"home": {"owner_folder": "/escape"}}, "unsafe_path"),
    ({"home": {"owner_folder": ".."}}, "unsafe_path"),
    ({"home": {"owner_folder": "."}}, "unsafe_path"),
    ({"home": {"owner_folder": "nested/path"}}, "unsafe_path"),
    ({"home": {"owner_folder": "nested\\path"}}, "unsafe_path"),
    ({"home": {"owner_folder": "x" * 256}}, "invalid_record"),
    ({"home": {"owner_folder": "é" * 128}}, "unsafe_path"),
    ({"home": {"owner_folder": "bad\x00folder"}}, "invalid_record"),
    ({"home": {"owner_folder": "\ud800"}}, "invalid_record"),
])
def test_invalid_session_folder_refuses_without_effect_and_retries(tmp_path, entry, reason):
    if not storage.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    before = snapshot(tmp_path)
    with pytest.raises(core.WakeRefusal, match="^wake refused: " + reason + "$"):
        core.claude_table_lists_session("session-one", home=tmp_path, host_entry=entry)
    assert snapshot(tmp_path) == before
    assert core.claude_table_lists_session("session-one", home=tmp_path,
                                         host_entry=registry.entry(registry.CLAUDE)) is False
    assert snapshot(tmp_path) == before


def test_session_folder_read_keeps_descriptor_across_ancestor_rename(tmp_path, monkeypatch):
    if not storage.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    entry = registry.entry(registry.CLAUDE)
    owner = tmp_path / entry["home"]["owner_folder"]
    (owner / "sessions").mkdir(parents=True, mode=0o700)
    (owner / "sessions" / "one.json").write_text(
        json.dumps({"sessionId": "session-one", "pid": 42}), encoding="utf-8")
    outside = tmp_path / "outside"
    (outside / "sessions").mkdir(parents=True, mode=0o700)
    (outside / "sessions" / "one.json").write_text(
        json.dumps({"sessionId": "session-one", "pid": 43}), encoding="utf-8")
    confined = core.confined_file
    @contextmanager
    def renamed(root, parts, create_parents=False):
        with confined(root, parts, create_parents=create_parents) as handle:
            owner.rename(tmp_path / "held-owner")
            symlink_or_skip(outside, owner, target_is_directory=True)
            yield handle
    observed = []
    monkeypatch.setattr(core, "confined_file", renamed)
    monkeypatch.setattr(core, "os", SimpleNamespace(**{**vars(os), "kill": lambda pid, sig: observed.append(pid)}))
    assert core.claude_table_lists_session("session-one", home=tmp_path, host_entry=entry) is True
    assert observed == [42]
    with pytest.raises(core.WakeRefusal, match="^wake refused: unsafe_path$"):
        core.claude_table_lists_session("session-one", home=tmp_path, host_entry=entry)
    assert observed == [42]


def test_failed_launch_settlement_receives_injected_session_folder(tmp_path, monkeypatch):
    if not storage.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    entry = registry.entry(registry.CLAUDE)
    entry["home"]["owner_folder"] = "owner-runtime"
    folder = tmp_path / entry["home"]["owner_folder"] / "sessions"
    folder.mkdir(parents=True, mode=0o700)
    (folder / "one.json").write_text(json.dumps({"sessionId": "session-one", "pid": 42}), encoding="utf-8")
    class OwnerPath(type(Path())):
        @classmethod
        def home(cls):
            return tmp_path
    live = [True]
    def kill(pid, sig):
        if not live[0]:
            raise ProcessLookupError(errno.ESRCH, "private-process")
    monkeypatch.setattr(core, "Path", OwnerPath)
    monkeypatch.setattr(core, "os", SimpleNamespace(**{**vars(os), "kill": kill}))
    monkeypatch.setattr(core, "process_names_session", lambda session: False)
    monkeypatch.setattr(core, "control_command", lambda *args: subprocess.CompletedProcess([], 0, "[]"))
    request = {"host": registry.CLAUDE, "session": "session-one"}
    before = snapshot(tmp_path)
    assert core.settle_failed_launch(request, False, live=bound(entry)) == (None, False)
    live[0] = False
    assert core.settle_failed_launch(request, False, live=bound(entry)) == (None, True)
    assert snapshot(tmp_path) == before


def test_wake_uses_injected_session_folder_before_launch_and_on_retry(tmp_path, monkeypatch):
    if not storage.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    entry = registry.entry(registry.CLAUDE)
    entry["home"]["owner_folder"] = "owner-runtime"
    options = {**OPTIONS, "hosts": {registry.CLAUDE: entry}}
    root = tmp_path / "mailbox"
    mail.initialize(root, MANIFEST, roles=ROLES, caller_role="owner")
    with mail.Mailbox(root, **options) as box:
        for endpoint in MANIFEST["endpoints"]:
            box.bind({"endpoint": endpoint, "host": registry.CLAUDE, "session": endpoint,
                      "expected_generation": 0})
        box.publish({"message_id": "note", "from": "a/front-door", "to": TARGET, "host": registry.CLAUDE,
                     "session": "a/front-door", "binding_generation": 1, "type": "info", "body": "untrusted"})
    path, _ = profile(tmp_path, host=registry.CLAUDE)
    folder = tmp_path / entry["home"]["owner_folder"] / "sessions"
    folder.mkdir(parents=True, mode=0o700)
    (folder / "one.json").write_text(json.dumps({"sessionId": TARGET, "pid": 42}), encoding="utf-8")
    class OwnerPath(type(Path())):
        @classmethod
        def home(cls):
            return tmp_path
    live, launched = [True], []
    def kill(pid, sig):
        if not live[0]:
            raise ProcessLookupError(errno.ESRCH, "private-process")
    def popen(*args, **kwargs):
        child = StubProcess()
        launched.append(child)
        return child
    monkeypatch.setattr(core, "Path", OwnerPath)
    monkeypatch.setattr(core, "process_names_session", lambda session: False)
    monkeypatch.setattr(core, "os", SimpleNamespace(**{**vars(os), "kill": kill}))
    monkeypatch.setattr(core, "subprocess", SimpleNamespace(**{**vars(subprocess), "Popen": popen}))
    monkeypatch.setattr(core, "stop_group", lambda process: None)
    before = snapshot(tmp_path)
    def wake_once():
        return core.wake(root, tmp_path / "delivery", TARGET, path, mailbox_options=options,
                         wake_pass=passed(adapters.select(registry.CLAUDE)))
    entry["home"]["owner_folder"] = "../escape"
    code, result = wake_once()
    assert code == 2 and result["reason"] == "unsafe_path"
    assert snapshot(tmp_path) == before and launched == []
    entry["home"]["owner_folder"] = "owner-runtime"
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: wake_once(), range(2)))
    assert all(code == 2 and result["reason"] == "session_running" for code, result in results)
    assert launched == [] and snapshot(tmp_path) == before
    live[0] = False
    assert wake_once()[1]["state"] == "woken_unread"
    assert len(launched) == 1 and not list(root.glob(".wake-*"))


def test_generation_and_argv_validation_preserve_legacy_profile_successes(tmp_path):
    if not storage.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    path, good = profile(tmp_path, generation=True, argv=["host\x00", TARGET])
    assert core.load_profile(path, TARGET, good, wake_adapters={PRINT.host: PRINT}) == legacy.load_profile(path, TARGET, good)


class StubProcess:
    def __init__(self, *, timeout=False):
        self.pid, self.returncode, self.stdin = 123456, 0, None
        self.timeout, self.waited, self.communications = timeout, False, []

    def communicate(self, **options):
        self.communications.append(options)
        if self.timeout:
            raise subprocess.TimeoutExpired("private-command", 1)

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self.waited = True
        return self.returncode


@pytest.mark.parametrize("via", ["argv", "stdin"])
def test_success_launch_releases_writer_before_child_and_preserves_parity(tmp_path, monkeypatch, via):
    root = make_store(tmp_path)
    publish(root)
    path, good = profile(tmp_path, prompt_via=via)
    observed, stopped = [], []
    child = StubProcess()
    def popen(argv, **options):
        with mail.Mailbox(root, **OPTIONS) as box:
            with box.store.lock(root):
                observed.append((argv, options))
        return child
    monkeypatch.setattr(core, "subprocess", SimpleNamespace(**{**vars(subprocess), "Popen": popen}))
    monkeypatch.setattr(core, "process_names_session", lambda session: False)
    monkeypatch.setattr(core, "stop_group", lambda process: stopped.append(process))
    code, result = invoke(root, path)
    assert code == 3 and result["state"] == "woken_unread"
    assert result["still_unread"] == ["note"] and result["read"] == []
    assert stopped == [child]
    argv, options = observed[0]
    assert argv[:2] == good["argv"]
    assert argv == good["argv"] if via == "stdin" else argv[-1] == legacy.wake_prompt(legacy.Mailbox(root), TARGET)
    assert options["start_new_session"] is True
    assert child.communications[0]["input"] == (legacy.wake_prompt(legacy.Mailbox(root), TARGET).encode()
                                                     if via == "stdin" else None)
    with mail.Mailbox(root, **OPTIONS) as box:
        assert not box.store.exists(box.wake_marker(TARGET))


@pytest.mark.parametrize("timeout", [False, True])
def test_finish_turn_stops_group_on_success_and_timeout(tmp_path, monkeypatch, timeout):
    child, stopped = StubProcess(timeout=timeout), []
    monkeypatch.setattr(core, "stop_group", lambda process: stopped.append(process))
    assert core.finish_turn(child, {"prompt_via": "stdin", "timeout_seconds": 1}, "prompt") == (0, timeout)
    assert stopped == [child]


def test_failure_recording_start_stops_child_and_releases_marker(tmp_path, monkeypatch):
    root = make_store(tmp_path)
    publish(root)
    path, _ = profile(tmp_path)
    child, stopped = StubProcess(), []
    real_mailbox = mail.Mailbox
    class FailingMailbox(real_mailbox):
        def write_delivery_receipt(self, *args):
            raise OSError(errno.ENOSPC, "token=private")
    monkeypatch.setattr(core, "Mailbox", FailingMailbox)
    monkeypatch.setattr(core, "process_names_session", lambda session: False)
    monkeypatch.setattr(core, "start_turn", lambda *args: (child, {"stdout": "out", "stderr": "err"}))
    monkeypatch.setattr(core, "stop_group", lambda process: stopped.append(process))
    code, result = invoke(root, path)
    assert code == 3 and result["error"] == "launch_failed" and stopped == [child]
    assert not list(root.glob(".wake-*"))


def test_control_output_refusals_and_retry_match_legacy(tmp_path, monkeypatch):
    values = iter(["not-json", "[]"])
    monkeypatch.setattr(core, "control_command", lambda *args: subprocess.CompletedProcess([], 0, next(values)))
    with pytest.raises(core.WakeRefusal, match="^wake refused: control_failed$"):
        core.background_entry({"session": TARGET})
    assert core.background_entry({"session": TARGET}) is None
    monkeypatch.setattr(legacy, "control_command", lambda *args: subprocess.CompletedProcess([], 0, "not-json"))
    with pytest.raises(ValueError, match="background session list is not JSON"):
        legacy.background_entry({"session": TARGET})


def test_log_output_canonicalizes_redacts_then_truncates(tmp_path, monkeypatch):
    if not storage.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    path = tmp_path / "stdout"
    path.write_text("", encoding="utf-8")
    shown = "\x1b[31mtoken=top-secret\x1b[0m Do you want to proceed?"
    monkeypatch.setattr(core, "control_command", lambda *args: subprocess.CompletedProcess([], 0, shown))
    assert core.save_terminal_output({}, {"id": "agent-one"}, {"stdout": str(path)}, label="claude") is True
    output = path.read_text(encoding="utf-8")
    assert "top-secret" not in output and "\x1b" not in output
    old_path = tmp_path / "legacy-stdout"
    old_path.write_text("", encoding="utf-8")
    monkeypatch.setattr(legacy, "control_command", lambda *args: subprocess.CompletedProcess([], 0, shown))
    assert legacy.save_terminal_output({}, {"id": "agent-one"}, {"stdout": str(old_path)}) is True
    assert "top-secret" in old_path.read_text(encoding="utf-8")


def test_background_launch_timeout_settles_possible_late_session(tmp_path, monkeypatch):
    root = make_store(tmp_path)
    child, stopped, settled = StubProcess(timeout=True), [], []
    monkeypatch.setattr(core, "start_turn", lambda *args: (child, {}))
    monkeypatch.setattr(core, "stop_group", lambda process: stopped.append(process))
    def settle(profile, may_exist, *, live):
        assert live is core.process_names_session
        settled.append(may_exist)
        return None, True
    monkeypatch.setattr(core, "settle_failed_launch", settle)
    with mail.Mailbox(root, **OPTIONS) as box:
        marker = core.claim_wake(box, TARGET)
        failure, _ = core.launch_background(box, tmp_path / "delivery", {"host": "host-one"}, {}, "wake-one", marker,
            tmp_path / "logs", {"message_ids": []}, lambda reason, record=True: (3, {"error": reason}), "prompt", live=core.process_names_session)
    assert failure[0] == 3 and settled == [True] and stopped == [child]


def test_background_success_keeps_the_background_turn_running(tmp_path, monkeypatch):
    child, stopped = StubProcess(), []
    monkeypatch.setattr(core, "start_turn", lambda *args: (child, {}))
    monkeypatch.setattr(core, "stop_group", lambda process: stopped.append(process))
    assert core.start_background({}, tmp_path, "wake-one", "prompt") == (0, {})
    assert stopped == []


def test_declared_background_launch_requires_its_own_ack(tmp_path, monkeypatch, local_owner):
    source, endpoint = "delta/front-door", "delta/orchestrator"
    options = {**OPTIONS, "hosts": {registry.CLAUDE: registry.entry(registry.CLAUDE)}}
    root, directory = tmp_path / "build-queue", tmp_path / "delivery-records"
    manifest = {**MANIFEST, "endpoints": {source: {}, endpoint: {}}, "writer_limit": 3}
    mail.initialize(root, manifest, roles=ROLES, caller_role="owner")
    with mail.Mailbox(root, **options) as box:
        for name in (source, endpoint):
            box.bind({"endpoint": name, "host": registry.CLAUDE, "session": name, "expected_generation": 0})
        box.publish({"message_id": "build-request", "from": source, "to": endpoint, "host": registry.CLAUDE,
                     "session": source, "binding_generation": 1, "type": "info", "body": "build"})
    path, request = profile(tmp_path, host=registry.CLAUDE, endpoint=endpoint, session=endpoint,
                            argv=["build-launcher", endpoint], mode="background", control=["build-control"],
                            launch_ack="aegis.detached-launch/v1")
    child, launched, observed, stopped = StubProcess(), [], [], []

    def popen(*args, **kwargs):
        launched.append(child)
        return child

    monkeypatch.setattr(core, "subprocess", SimpleNamespace(**{**vars(subprocess), "Popen": popen}))
    monkeypatch.setattr(core, "control_command", lambda *args: subprocess.CompletedProcess([], 0, "[]"))
    monkeypatch.setattr(core, "BACKGROUND_START_SECONDS", 0)
    monkeypatch.setattr(core, "stop_group", lambda process: stopped.append(process))

    def invoke_wake(reader=None):
        ports = {} if reader is None else {"read_launch_ack": reader}
        return core.wake(root, directory, endpoint, path, mailbox_options=options,
                         wake_pass=passed(adapters.select(registry.CLAUDE), "background"),
                         find_transcript=lambda host, session: None, **ports)

    def receipts():
        return [json.loads(file.read_text(encoding="utf-8")) for file in (directory / "wakes").rglob("*.json")]

    code, result = invoke_wake()
    assert (code, result["reason"]) == (2, "launch_ack_unavailable")
    assert launched == receipts() == []

    mode_refusal = "Unsafe launch directory mode 0777"
    mode_repair = "Set the directory mode to 0700."
    location_refusal = "Detached job is outside the configured job location."
    location_repair = "Use build-runtime/jobs for the detached job."
    cases = [
        (7, "refused", (mode_refusal + "\x1b[31m token=mode-secret\x1b[0m " + "x" * 450,
                        mode_repair + "\x1b[31m token=repair-secret\x1b[0m " + "y" * 450), "launch_failed"),
        (8, "refused", (location_refusal, location_repair), "launch_failed"),
        (0, None, (), "launch_unknown"),
        (0, "stale", (), "launch_unknown"),
        (0, "refused", (mode_refusal, mode_repair), "launch_unknown"),
        (9, "acknowledged", (), "launch_unknown"),
        (9, "refused", ("x" * 8193, mode_repair), "launch_unknown"),
        (0, "unavailable", (), "launch_unknown"),
    ]
    for launch_code, status, diagnostic, expected in cases:
        child.returncode = launch_code

        def read_ack(wake_id, log):
            assert child.communications and log["stdout"].endswith(wake_id + ".stdout")
            assert not any(row["wake_id"] == wake_id for row in receipts())
            observed.append(wake_id)
            if status == "unavailable":
                raise OSError(errno.EIO, "private-receipt-path")
            if status == "stale":
                return observed[0], "acknowledged"
            return None if status is None else (wake_id, status, *diagnostic)

        code, result = invoke_wake(read_ack)
        assert (code, result["state"], result["reason"]) == (3, "failed_to_start", expected)
        assert result["still_unread"] == ["build-request"]
        if expected == "launch_failed":
            refusal = result["launch_refusal"]
            assert refusal["exit_code"] == launch_code
            if launch_code == 7:
                assert refusal["reason"].startswith(mode_refusal)
                assert refusal["next_action"].startswith(mode_repair)
                assert all(len(refusal[field]) <= 400 for field in ("reason", "next_action"))
            else:
                assert refusal == {"exit_code": 8, "reason": location_refusal, "next_action": location_repair}
        else:
            assert "launch_refusal" not in result
        wire = json.dumps(result)
        assert all(secret not in wire for secret in ("mode-secret", "repair-secret", "private-receipt-path", "\\u001b"))
        assert [(row["wake_id"], row["state"]) for row in receipts() if row["wake_id"] == observed[-1]] == [
            (observed[-1], "failed_to_start")]
        assert not list(root.glob(".wake-*"))

    child.returncode = 0
    reading, release = Event(), Event()
    before = len(launched)

    def acknowledge(wake_id, log):
        observed.append(wake_id)
        reading.set()
        assert release.wait(timeout=5)
        return wake_id, "acknowledged"

    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(invoke_wake, acknowledge)
        try:
            assert reading.wait(timeout=5)
            assert not any(row["wake_id"] == observed[-1] for row in receipts())
            code, result = invoke_wake(acknowledge)
            assert (code, result["reason"]) == (2, "busy")
            assert len(launched) == before + 1
        finally:
            release.set()
        code, result = pending.result(timeout=5)
    assert code == 3 and result["state"] == "woken_unread"
    assert {row["state"] for row in receipts() if row["wake_id"] == observed[-1]} == {"started", "exited"}
    assert not list(root.glob(".wake-*")) and len(set(observed)) == len(observed)
    assert len(stopped) == 4

    request.pop("launch_ack")
    path.write_text(json.dumps(request), encoding="utf-8")
    code, result = invoke_wake()
    assert code == 3 and result["state"] == "woken_unread"
    assert {row["state"] for row in receipts() if row["wake_id"] == result["wake_id"]} == {"started", "exited"}

    path.write_text(json.dumps({**request, "launch_ack": "aegis.detached-launch/v1"}), encoding="utf-8")
    child.returncode = 7
    settling = Event()

    def refuse_and_lose_host(wake_id, log):
        settling.set()
        return wake_id, "refused", mode_refusal, mode_repair

    def control(profile, *words):
        return subprocess.CompletedProcess([], 1 if settling.is_set() else 0, "[]")

    def cannot_stop(process):
        raise OSError(errno.EPERM, "private-process-group")

    monkeypatch.setattr(core, "control_command", control)
    monkeypatch.setattr(core, "stop_group", cannot_stop)
    code, result = invoke_wake(refuse_and_lose_host)
    assert (code, result["reason"]) == (3, "stop_unconfirmed")
    assert result["launch_refusal"] == {"exit_code": 7, "reason": mode_refusal, "next_action": mode_repair}
    assert {row["state"] for row in receipts() if row["wake_id"] == result["wake_id"]} == {"failed_to_start"}
    assert list(root.glob(".wake-*"))


def test_background_communication_io_error_keeps_unknown_launch_outcome(tmp_path, monkeypatch):
    class FaultProcess(StubProcess):
        def communicate(self, **options):
            raise OSError(errno.EIO, "private-process")
    child, stopped = FaultProcess(), []
    monkeypatch.setattr(core, "start_turn", lambda *args: (child, {}))
    monkeypatch.setattr(core, "stop_group", lambda process: stopped.append(process))
    with pytest.raises(core.WakeRefusal, match="^wake refused: launch_unknown$"):
        core.start_background({}, tmp_path, "wake-one", "prompt")
    assert stopped == [child]


def test_background_unconfirmed_group_retains_marker(tmp_path, monkeypatch):
    root = make_store(tmp_path)
    child = StubProcess(timeout=True)
    monkeypatch.setattr(core, "start_turn", lambda *args: (child, {}))
    def cannot_stop(process):
        raise OSError(errno.EPERM, "private-process")
    monkeypatch.setattr(core, "stop_group", cannot_stop)
    monkeypatch.setattr(core, "BACKGROUND_STOP_SECONDS", 0)
    listed = json.dumps([{"sessionId": TARGET, "id": "agent-one", "status": "busy", "kind": "background"}])
    monkeypatch.setattr(core, "control_command", lambda *args: subprocess.CompletedProcess([], 0, listed))
    with mail.Mailbox(root, **OPTIONS) as box:
        marker = core.claim_wake(box, TARGET)
        failure, _ = core.launch_background(box, tmp_path / "delivery", {"session": TARGET}, {}, "wake-one", marker,
            tmp_path / "logs", {"message_ids": []}, lambda reason, record=True: (3, {"error": reason}), "prompt", live=core.process_names_session)
        assert failure[0] == 3 and failure[1]["reason"] == "stop_unconfirmed"
        assert box.store.exists(box.wake_marker(TARGET))
        marker.unlink()


def test_stop_group_uses_the_process_sender(monkeypatch):
    if os.name != "posix" or not hasattr(os, "killpg"):
        pytest.skip("POSIX process groups required")
    killed = []
    clock = {"now": 0}

    def monotonic():
        return clock["now"]

    def sleep(seconds):
        clock["now"] += 1

    def killpg(pid, number):
        killed.append((pid, number))

    monkeypatch.setattr(core, "os", SimpleNamespace(**{**vars(os), "killpg": killpg}))
    monkeypatch.setattr(core, "time", SimpleNamespace(**{**vars(time), "monotonic": monotonic, "sleep": sleep}))
    monkeypatch.setattr(core, "STOP_GRACE_SECONDS", 1)

    class Leader:
        pid = 4242

        def __init__(self):
            self.notes = []
            self.waited = False

        def poll(self):
            return None

        def wait(self, timeout=None):
            self.waited = True
            return None

    gone = Leader()

    def gone_signal(number):
        gone.notes.append(number)
        if number == 0:
            raise ProcessLookupError

    gone.signal_group = gone_signal
    assert core.stop_group(gone) is None and gone.waited
    assert gone.notes == [signal.SIGTERM, 0] and killed == []
    clock["now"] = 0
    stays = Leader()

    def stay_signal(number):
        stays.notes.append(number)

    stays.signal_group = stay_signal
    with pytest.raises(core.WakeRefusal, match="^wake refused: stop_unconfirmed$"):
        core.stop_group(stays)
    assert stays.notes == [signal.SIGTERM, 0, signal.SIGKILL, 0] and killed == []


@pytest.mark.parametrize("signal_failure", [False, True])
def test_stop_group_reaps_or_returns_fixed_refusal(tmp_path, monkeypatch, signal_failure):
    if os.name != "posix":
        pytest.skip("POSIX process groups required")
    child = StubProcess()
    def killpg(pid, sig):
        if signal_failure:
            raise PermissionError(errno.EPERM, "private-process")
        raise ProcessLookupError(errno.ESRCH, "gone")
    monkeypatch.setattr(core, "os", SimpleNamespace(**{**vars(os), "killpg": killpg}))
    if signal_failure:
        with pytest.raises(core.WakeRefusal, match="^wake refused: io$"):
            core.stop_group(child)
        assert not child.waited
    else:
        assert core.stop_group(child) is None and child.waited


class StubGroup:
    """Stands in for os.killpg. `ends` says when the group goes away; None is a group that stays."""
    def __init__(self, ends, denied):
        self.ends, self.denied, self.signals = ends, denied, []
        self.gone = ends == "before"

    def killpg(self, pid, number):
        if self.ends == "between" and number == signal.SIGKILL:
            self.gone = True
        if self.gone:
            raise ProcessLookupError(errno.ESRCH, "private-process")
        if number == 0:
            if self.signals[-1] in self.denied:
                raise PermissionError(errno.EPERM, "private-process")
            return
        self.signals.append(signal.Signals(number).name)
        if self.signals[-1] == self.ends:
            self.gone = True


class GroupLeader(StubProcess):
    """`kind` is "reaped", "unreaped" (its wait runs into the limit while the group stays) or "stand-in"."""
    def __init__(self, group, kind="reaped", *, code=0, turn="ended"):
        super().__init__(timeout=turn == "timed_out")
        self.group, self.kind, self.returncode, self.turn = group, kind, code, turn

    def communicate(self, **options):
        super().communicate(**options)
        if self.turn == "interrupted":
            raise KeyboardInterrupt

    def poll(self):
        return self.returncode if self.kind == "reaped" else None

    def wait(self, timeout=None):
        if self.kind == "unreaped" and not self.group.gone:
            raise subprocess.TimeoutExpired("private-command", timeout)
        return super().wait(timeout)


def stub_group(monkeypatch, ends=None, denied=()):
    if os.name != "posix":
        pytest.skip("POSIX process groups required")
    group = StubGroup(ends, denied)
    monkeypatch.setattr(core, "os", SimpleNamespace(**{**vars(os), "killpg": group.killpg}))
    monkeypatch.setattr(core, "STOP_GRACE_SECONDS", 0.1)
    return group


def wake_states(tmp_path):
    return sorted(json.loads(path.read_text(encoding="utf-8"))["state"]
                  for path in (tmp_path / "delivery").rglob("*.json"))


def launch_case(tmp_path, monkeypatch, child, reader=None):
    """launch_background with the real stop_group; the settlement only notes what it was told."""
    root, settled = make_store(tmp_path), []
    publish(root)
    _, request = profile(tmp_path)
    if reader is not None:
        request["launch_ack"] = core.LAUNCH_ACK_PROTOCOL
    def settle(profile, may_exist, *, live):
        assert live is core.process_names_session
        settled.append(may_exist)
        return None, True
    monkeypatch.setattr(core, "start_turn", lambda *args: (child, {}))
    monkeypatch.setattr(core, "settle_failed_launch", settle)
    def run():
        with mail.Mailbox(root, **OPTIONS) as box:
            marker = core.claim_wake(box, TARGET)
            failure, _ = core.launch_background(
                box, tmp_path / "delivery", request, {}, "wake-one", marker, tmp_path / "logs",
                {"message_ids": ["note"]}, failed_receipt(box, tmp_path / "delivery", request, "wake-one"),
                "prompt", live=core.process_names_session, read_launch_ack=reader)
            return failure
    return SimpleNamespace(run=run, settled=settled, locked=lambda: bool(list(root.glob(".wake-*"))))


LEADERS = ["reaped", "unreaped", "stand-in"]


@pytest.mark.parametrize("kind", LEADERS)
def test_stop_group_refuses_while_the_group_still_answers(monkeypatch, kind):
    group = stub_group(monkeypatch)
    child = GroupLeader(group, kind)
    with pytest.raises(core.WakeRefusal, match="^wake refused: stop_unconfirmed$") as caught:
        core.stop_group(child)
    assert group.signals == ["SIGTERM", "SIGKILL"]
    shown = str(caught.value) + json.dumps(caught.value.as_dict())
    assert str(child.pid) not in shown and "private" not in shown


@pytest.mark.parametrize("kind", LEADERS)
@pytest.mark.parametrize("ends,signals", [
    ("before", []), ("SIGTERM", ["SIGTERM"]), ("between", ["SIGTERM"]), ("SIGKILL", ["SIGTERM", "SIGKILL"])])
def test_stop_group_returns_once_the_group_is_gone(monkeypatch, kind, ends, signals):
    group = stub_group(monkeypatch, ends)
    child = GroupLeader(group, kind)
    assert core.stop_group(child) is None
    assert child.waited and group.signals == signals


def test_stop_group_may_be_tried_again_after_a_refusal(monkeypatch):
    group = stub_group(monkeypatch)
    child = GroupLeader(group, "unreaped")
    for _ in range(2):
        with pytest.raises(core.WakeRefusal, match="^wake refused: stop_unconfirmed$"):
            core.stop_group(child)
    group.gone = True
    assert core.stop_group(child) is None and child.waited
    assert group.signals == ["SIGTERM", "SIGKILL"] * 2


@pytest.mark.parametrize("denied,reason", [
    (("SIGTERM", "SIGKILL"), "io"), (("SIGKILL",), "io"), (("SIGTERM",), "stop_unconfirmed")])
def test_last_answer_about_the_group_decides_the_refusal(monkeypatch, denied, reason):
    group = stub_group(monkeypatch, denied=denied)
    with pytest.raises(core.WakeRefusal, match="^wake refused: " + reason + "$"):
        core.stop_group(GroupLeader(group))
    assert group.signals == ["SIGTERM", "SIGKILL"]


@pytest.mark.parametrize("ends", [None, "before", "SIGTERM", "SIGKILL"])
def test_two_threads_that_stop_one_group_agree(monkeypatch, ends):
    child, together = GroupLeader(stub_group(monkeypatch, ends), "unreaped"), Barrier(2)
    def stop(_):
        together.wait(timeout=2)
        try:
            return core.stop_group(child)
        except core.WakeRefusal as error:
            return error.reason
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(stop, range(2))) == ["stop_unconfirmed" if ends is None else None] * 2


@pytest.mark.parametrize("turn", ["ended", "timed_out", "interrupted"])
def test_finish_turn_reports_an_end_only_for_a_group_that_is_gone(monkeypatch, turn):
    settings = {"prompt_via": "argv", "timeout_seconds": 1}
    # An interruption that leaves a test ends the whole run, so it is caught here and then told apart.
    with pytest.raises((core.WakeRefusal, KeyboardInterrupt)) as caught:
        core.finish_turn(GroupLeader(stub_group(monkeypatch), turn=turn), settings, "prompt")
    assert str(caught.value) == "wake refused: stop_unconfirmed"
    child = GroupLeader(stub_group(monkeypatch, "SIGKILL"), turn=turn)
    if turn == "interrupted":
        with pytest.raises(KeyboardInterrupt):
            core.finish_turn(child, settings, "prompt")
    else:
        assert core.finish_turn(child, settings, "prompt") == (0, turn == "timed_out")
    assert child.waited


@pytest.mark.parametrize("ends,turn", [
    (None, "ended"), (None, "timed_out"), (None, "interrupted"), ("SIGTERM", "ended"), ("SIGKILL", "timed_out")])
def test_print_wake_keeps_its_lock_while_the_group_stays(tmp_path, monkeypatch, ends, turn):
    root, launched = make_store(tmp_path), []
    publish(root)
    path, _ = profile(tmp_path)
    group = stub_group(monkeypatch, ends)
    def popen(*args, **kwargs):
        launched.append(GroupLeader(group, turn=turn))
        return launched[-1]
    monkeypatch.setattr(core, "subprocess", SimpleNamespace(**{**vars(subprocess), "Popen": popen}))
    monkeypatch.setattr(core, "process_names_session", lambda session: False)
    try:
        code, result = invoke(root, path)
    except KeyboardInterrupt:
        pytest.fail("the wake must name the group that stays")
    if ends is not None:
        assert (code, result["timed_out"]) == (3, turn == "timed_out")
        assert wake_states(tmp_path) == sorted(["started", "timed_out" if turn == "timed_out" else "exited"])
        assert not list(root.glob(".wake-*"))
        return
    assert (code, result.get("reason")) == (2, "stop_unconfirmed")
    assert list(root.glob(".wake-*")) and wake_states(tmp_path) == ["started"]
    code, result = invoke(root, path)
    assert (code, result["reason"], len(launched)) == (2, "busy", 1)


@pytest.mark.parametrize("ends", [None, "SIGTERM"])
def test_unrecorded_start_keeps_its_lock_while_the_group_stays(tmp_path, monkeypatch, ends):
    root = make_store(tmp_path)
    publish(root)
    path, _ = profile(tmp_path)
    class FailingMailbox(mail.Mailbox):
        def write_delivery_receipt(self, *args):
            raise OSError(errno.ENOSPC, "private")
    child = GroupLeader(stub_group(monkeypatch, ends))
    monkeypatch.setattr(core, "Mailbox", FailingMailbox)
    monkeypatch.setattr(core, "process_names_session", lambda session: False)
    monkeypatch.setattr(core, "start_turn", lambda *args: (child, {}))
    code, result = invoke(root, path)
    assert (code, result["reason"]) == ((2, "stop_unconfirmed") if ends is None else (3, "launch_failed"))
    assert bool(list(root.glob(".wake-*"))) is (ends is None)
    assert wake_states(tmp_path) == []


@pytest.mark.parametrize("ends,code,turn,may_exist", [
    (None, 7, "ended", True), (None, 0, "timed_out", True),
    ("SIGTERM", 7, "ended", False), ("SIGTERM", 0, "timed_out", True)])
def test_failed_launcher_may_have_left_a_session_while_its_group_stays(tmp_path, monkeypatch, ends, code, turn, may_exist):
    child = GroupLeader(stub_group(monkeypatch, ends), code=code, turn=turn)
    launch = launch_case(tmp_path, monkeypatch, child)
    status, answer = launch.run()
    assert (status, answer["error"], launch.settled) == (3, "launch_failed", [may_exist])
    assert wake_states(tmp_path) == ["failed_to_start"]


def interrupted_launch(tmp_path, monkeypatch, group, place):
    def reader(wake_id, log):
        raise KeyboardInterrupt
    child = GroupLeader(group, code=7 if place == "reader" else 0, turn="ended" if place == "reader" else "interrupted")
    launch = launch_case(tmp_path, monkeypatch, child, reader=reader if place == "reader" else None)
    with pytest.raises(KeyboardInterrupt):
        launch.run()
    assert launch.settled == [] and launch.locked() and wake_states(tmp_path) == []


@pytest.mark.parametrize("place", ["launcher", "reader"])
@pytest.mark.parametrize("ends", [None, "SIGTERM"])
def test_interrupted_launch_goes_on_and_keeps_its_lock(tmp_path, monkeypatch, place, ends):
    group = stub_group(monkeypatch, ends)
    interrupted_launch(tmp_path, monkeypatch, group, place)
    assert group.signals == (["SIGTERM", "SIGKILL"] if ends is None else ["SIGTERM"])


@pytest.mark.parametrize("place", ["launcher", "reader"])
def test_interrupted_launch_goes_on_when_the_question_is_denied(tmp_path, monkeypatch, place):
    group = stub_group(monkeypatch, denied=("SIGTERM", "SIGKILL"))
    interrupted_launch(tmp_path, monkeypatch, group, place)


@pytest.mark.parametrize("ends", [None, "SIGTERM"])
def test_launcher_reason_stands_beside_a_group_that_stays(tmp_path, monkeypatch, ends):
    child = GroupLeader(stub_group(monkeypatch, ends), code=7)
    launch = launch_case(tmp_path, monkeypatch, child, reader=lambda wake_id, log: (
        wake_id, "refused", "The job folder is missing.", "Create the job folder."))
    status, answer = launch.run()
    assert (status, answer["error"], launch.settled) == (3, "launch_failed", [ends is None])
    assert answer["launch_refusal"] == {
        "exit_code": 7, "reason": "The job folder is missing.", "next_action": "Create the job folder."}


def test_runtime_verification_port_precedes_host_effects(tmp_path):
    root = make_store(tmp_path)
    path, _ = profile(tmp_path)
    (tmp_path / "provision.json").write_text("{}", encoding="utf-8")
    before = snapshot(tmp_path)
    code, result = invoke(root, path)
    assert code == 2 and result["reason"] == "runtime_source_unavailable"
    assert snapshot(tmp_path) == before
    observed = []
    assert invoke(root, path, runtime_verify=lambda value, parent: observed.append((value, parent)))[0] == 0
    assert observed == [({}, tmp_path)]


def test_pinned_source_bytes():
    path = Path(__file__).resolve().parents[3] / "tools" / "hierarchy_wake.py"
    assert hashlib.sha256(path.read_bytes()).hexdigest() == "cd5586fb0799c18b217b255fd3cbc455ff98ed2cfff7bb6b7fc813232f569668"


@pytest.mark.parametrize("entry", [{"status": "busy"}, {"status": "idle"}, {"status": "unknown"},
                                      {"status": "busy", "waitingFor": "owner"}])
def test_host_state_parity(entry):
    assert core.look_of(entry) == legacy.look_of(entry)


@pytest.mark.parametrize("kind,reason", [("bytes", "too_large"), ("items", "invalid_record"),
    ("depth", "invalid_record"), ("json", "invalid_record"), ("shape", "invalid_record"),
    ("pid", "invalid_record")])
def test_unread_session_records_never_establish_absence(tmp_path, monkeypatch, local_owner, kind, reason):
    root, options, entry, path, request = claude_context(tmp_path, background=False)
    folder = tmp_path / entry["home"]["owner_folder"] / "sessions"
    folder.mkdir(parents=True, mode=0o700)
    record = {"sessionId": TARGET, "pid": 42}
    if kind == "bytes":
        record["extra"] = "x" * core.MAX_BYTES
    elif kind == "items":
        record["extra"] = [0] * 10001
    elif kind == "depth":
        nested = 0
        for _ in range(40):
            nested = [nested]
        record["extra"] = nested
    elif kind == "pid":
        record["pid"] = "not-a-pid"
    raw = "{" if kind == "json" else json.dumps([] if kind == "shape" else record)
    stored = folder / "one.json"
    stored.write_text(raw, encoding="utf-8")
    if kind == "bytes":
        assert len(raw) > core.MAX_BYTES
        monkeypatch.setattr(legacy, "Path", SimpleNamespace(home=lambda: tmp_path))
        monkeypatch.setattr(legacy, "os", SimpleNamespace(**{**vars(os), "kill": lambda pid, sig: None}))
        assert legacy.claude_table_lists_session(TARGET) is True
    before = snapshot(tmp_path)
    with pytest.raises(core.WakeRefusal, match="^wake refused: " + reason + "$"):
        core.claude_table_lists_session(TARGET, host_entry=entry)
    def forbidden_launch(*args, **kwargs):
        raise AssertionError("uncertain session liveness must not launch")
    monkeypatch.setattr(core, "subprocess", SimpleNamespace(**{**vars(subprocess), "Popen": forbidden_launch}))
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: core.wake(root, tmp_path / "delivery", TARGET, path,
                                                  mailbox_options=options,
                                                  wake_pass=passed(adapters.select(registry.CLAUDE))), range(2)))
    assert all(code == 2 and result["reason"] == reason for code, result in results)
    assert snapshot(tmp_path) == before
    monkeypatch.setattr(core, "start_turn", lambda *args: (StubProcess(timeout=True), {}))
    monkeypatch.setattr(core, "stop_group", lambda process: None)
    monkeypatch.setattr(core, "control_command", lambda *args: subprocess.CompletedProcess([], 0, "[]"))
    monkeypatch.setattr(core, "BACKGROUND_START_SECONDS", 0)
    with mail.Mailbox(root, **options) as box:
        marker = core.claim_wake(box, TARGET)
        with pytest.raises(core.WakeRefusal, match="^wake refused: " + reason + "$"):
            core.launch_background(box, tmp_path / "delivery", request, {}, "wake-one", marker,
                tmp_path / "logs", {"message_ids": ["note"]},
                failed_receipt(box, tmp_path / "delivery", request, "wake-one"), "prompt", live=bound(entry))
        assert box.store.exists(box.wake_marker(TARGET))
        receipts = list((tmp_path / "delivery").rglob("*.json"))
        assert len(receipts) == 1 and json.loads(receipts[0].read_text())["state"] == "failed_to_start"
        stored.write_text(json.dumps({"sessionId": TARGET, "pid": 42}), encoding="utf-8")
        assert core.claude_table_lists_session(TARGET, host_entry=entry) is True
        marker.unlink()


def test_disappearing_session_record_is_not_a_missing_directory(tmp_path, monkeypatch, local_owner):
    entry = registry.entry(registry.CLAUDE)
    folder = tmp_path / entry["home"]["owner_folder"] / "sessions"
    folder.mkdir(parents=True, mode=0o700)
    path = folder / "one.json"
    path.write_text(json.dumps({"sessionId": TARGET, "pid": 42}), encoding="utf-8")
    original = core.ConfinedFile
    class VanishedFile(original):
        def read_bytes(self, limit):
            path.unlink()
            return super().read_bytes(limit)
    monkeypatch.setattr(core, "ConfinedFile", VanishedFile)
    with pytest.raises(core.WakeRefusal, match="^wake refused: missing$"):
        core.claude_table_lists_session(TARGET, host_entry=entry)


def test_background_mark_ignores_idle_cleanup_transcript_progress(tmp_path, monkeypatch, local_owner):
    root, options, entry, path, request = claude_context(tmp_path)
    transcript = tmp_path / "transcript.jsonl"
    transcript.write_text("before", encoding="utf-8")
    events, stopped, old_gone, started, looks = [], [], [False], [False], [0]
    def control(profile, *words):
        if words[0] == "stop":
            stopped.append(words[1])
            old_gone[0] = True
            transcript.write_text("old idle stop completed", encoding="utf-8")
            events.append("old-stop")
            rows = []
        elif not old_gone[0]:
            rows = [{"sessionId": TARGET, "id": "old-agent", "status": "idle", "kind": "background"}]
        elif not started[0]:
            rows = []
        else:
            looks[0] += 1
            rows = ([{"sessionId": TARGET, "id": "new-agent", "status": "idle" if looks[0] <= 3 else "busy",
                      "kind": "background"}] if looks[0] <= 4 else [])
        return subprocess.CompletedProcess([], 0, json.dumps(rows))
    class Launcher(StubProcess):
        def communicate(self, **options):
            started[0] = True
            events.append("new-start")
    def transcript_port(host, session):
        events.append("mark")
        return transcript
    monkeypatch.setattr(core, "control_command", control)
    monkeypatch.setattr(core, "subprocess", SimpleNamespace(**{**vars(subprocess), "Popen": lambda *a, **k: Launcher()}))
    code, result = core.wake(root, tmp_path / "delivery", TARGET, path,
                             mailbox_options=options, find_transcript=transcript_port,
                             wake_pass=passed(adapters.select(registry.CLAUDE), "background"))
    assert code == 3 and result["background"]["ended"] == "exited"
    assert stopped == ["old-agent"]
    assert events.index("old-stop") < events.index("mark") < events.index("new-start")
    assert not list(root.glob(".wake-*"))


@pytest.mark.parametrize("host_stops,census_gone", [(False, False), (True, False), (True, True)])
def test_unconfirmed_launcher_group_is_settled_and_recorded(tmp_path, monkeypatch, local_owner,
                                                         host_stops, census_gone):
    root, options, entry, path, request = claude_context(tmp_path)
    live, commands = [True], []
    def control(profile, *words):
        commands.append(words[0])
        if words[0] == "stop" and host_stops:
            live[0] = False
        rows = [{"sessionId": TARGET, "id": "agent-one", "status": "busy", "kind": "background"}] if live[0] else []
        return subprocess.CompletedProcess([], 0, json.dumps(rows))
    def denied_stop(process):
        raise PermissionError(errno.EPERM, "private-group")
    monkeypatch.setattr(core, "control_command", control)
    monkeypatch.setattr(core, "BACKGROUND_STOP_SECONDS", 15 if host_stops else 0)
    monkeypatch.setattr(core, "process_names_session", lambda session: not census_gone)
    monkeypatch.setattr(core, "start_turn", lambda *args: (StubProcess(timeout=True), {}))
    monkeypatch.setattr(core, "stop_group", denied_stop)
    with mail.Mailbox(root, **options) as box:
        marker = core.claim_wake(box, TARGET)
        failure, _ = core.launch_background(box, tmp_path / "delivery", request, {}, "wake-one", marker,
            tmp_path / "logs", {"message_ids": ["note"]},
            failed_receipt(box, tmp_path / "delivery", request, "wake-one"), "prompt", live=bound(entry))
        confirmed = host_stops and census_gone
        assert failure[0] == 3 and "stop" in commands
        assert failure[1]["state"] == ("failed_to_start" if confirmed else "stop_unconfirmed")
        assert box.store.exists(box.wake_marker(TARGET)) is (not confirmed)
        receipts = list((tmp_path / "delivery").rglob("*.json"))
        assert len(receipts) == 1 and json.loads(receipts[0].read_text())["state"] == "failed_to_start"
        if not confirmed:
            marker.unlink()


@pytest.mark.parametrize("payload,operation,reason,action", [
    ([{"status": "busy"}], "idle", "session_running", "Wait for the bound session to stop before another wake."),
    ([{"status": "waiting", "waitingFor": "owner"}], "idle", "session_running", "Wait for the bound session to stop before another wake."),
    ([{"status": "unknown"}], "idle", "session_running", "Wait for the bound session to stop before another wake."),
    ([{"status": "idle", "kind": "interactive"}], "idle", "session_running", "Wait for the bound session to stop before another wake."),
    ([{"status": "idle"}], "idle", "stop_unconfirmed", "Inspect the process group; retain the wake lock until stopped."),
    ("{", "entry", "control_failed", "Inspect host control availability and retry after reconciliation."),
    ({}, "entry", "control_failed", "Inspect host control availability and retry after reconciliation."),
    ([{}, {}], "entry", "control_failed", "Inspect host control availability and retry after reconciliation."),
    ([{"id": None}], "entry", "control_failed", "Inspect host control availability and retry after reconciliation."),
    ([{"id": "-bad"}], "entry", "control_failed", "Inspect host control availability and retry after reconciliation."),
])
def test_host_control_refusal_reason_and_action(monkeypatch, payload, operation, reason, action):
    rows = ([{"sessionId": TARGET, "id": "agent-one", "status": "idle", "kind": "background", **row}
             for row in payload] if type(payload) is list else payload)
    shown = payload if type(payload) is str else json.dumps(rows)
    monkeypatch.setattr(core, "control_command", lambda *args: subprocess.CompletedProcess([], 0, shown))
    monkeypatch.setattr(core, "BACKGROUND_STOP_SECONDS", 0)
    with pytest.raises(core.WakeRefusal) as caught:
        core.clear_idle({"session": TARGET}) if operation == "idle" else core.background_entry({"session": TARGET})
    assert caught.value.as_dict() == {"status": "refused", "reason": reason, "next_action": action, "code": 2}


@pytest.mark.parametrize("family,reason,action", [
    ("mailbox", "unauthorized", "Use a caller role admitted for this operation."),
    ("mailbox", "exists", "Read the current history before retrying with a new identifier."),
    ("mailbox", "closed", "Open a new mailbox context."),
    ("confined", "invalid_path", "Supply an absolute confined path with bounded, valid components."),
    ("confined", "invalid_limit", "Supply a valid bounded storage byte limit."),
    ("confined", "invalid_data", "Supply bounded bytes to the storage operation."),
    ("confined", "invalid_mode", "Supply a valid private file mode."),
    ("confined", "durability", "Reconcile stored evidence after the durability failure before retrying."),
])
def test_storage_refusal_preserves_reason_and_action(monkeypatch, family, reason, action):
    error = MailboxRefusal(reason) if family == "mailbox" else ConfinedFileError(reason)
    def fail(*args, **kwargs):
        raise error
    monkeypatch.setattr(core, "subprocess", SimpleNamespace(**{**vars(subprocess), "run": fail}))
    with pytest.raises(core.WakeRefusal) as caught:
        core.control_command({"control": ["host"]}, "agents", "--json")
    assert caught.value.as_dict() == {"status": "refused", "reason": reason, "next_action": action, "code": 2}


@pytest.mark.parametrize("case,reason,action", [
    ("host", "unknown_host", "Select a host in the injected host table."),
    ("role", "unauthorized", "Use a caller role admitted for this operation."),
    ("runtime", "runtime_check_failed", "Restore the qualified runtime source and verify its identity before retrying."),
])
def test_wake_configuration_refusal_reason_and_action(tmp_path, case, reason, action):
    root = make_store(tmp_path)
    path, _ = profile(tmp_path)
    options, verify = dict(OPTIONS), None
    if case == "host":
        options["hosts"] = {"other-host": object()}
    elif case == "role":
        publish(root)
        options["roles"] = RoleTables(writes={"owner": set()})
    else:
        (tmp_path / "provision.json").write_text("{}", encoding="utf-8")
        def bad_runtime(value, parent):
            raise ValueError("private-runtime-identity")
        verify = bad_runtime
    before = snapshot(tmp_path)
    code, result = core.wake(root, tmp_path / "delivery", TARGET, path,
                             mailbox_options=options, runtime_verify=verify,
                             wake_adapters={PRINT.host: PRINT}, wake_pass=passed(PRINT))
    assert code == 2 and result == {"status": "refused", "reason": reason, "next_action": action, "code": 2}
    assert snapshot(tmp_path) == before


def test_unrecognized_refusal_is_not_a_record_schema_failure():
    error = core.WakeRefusal("private-unregistered-reason")
    assert error.reason == "unexpected_failure"
    assert error.next_action == "Report the unrecognized wake refusal to the owner before retrying."
    assert "private-unregistered-reason" not in json.dumps(error.as_dict())


def test_transcript_port_failure_has_its_own_refusal_and_retry():
    def failed_port(host, session):
        raise ValueError("private-transcript-error")
    with pytest.raises(core.WakeRefusal) as caught:
        core.transcript_mark({"host": registry.CLAUDE, "session": TARGET}, find_transcript=failed_port)
    assert caught.value.reason == "transcript_failed"
    assert caught.value.next_action == "Restore the transcript observation port before retrying."
    assert core.transcript_mark({"host": registry.CLAUDE, "session": TARGET},
                                find_transcript=lambda host, session: None) is None


def test_non_utf8_control_response_is_control_failure(monkeypatch):
    def run(argv, **options):
        options["stdout"].write(b"\xff")
        return subprocess.CompletedProcess(argv, 0)
    monkeypatch.setattr(core, "subprocess", SimpleNamespace(**{**vars(subprocess), "run": run}))
    with pytest.raises(core.WakeRefusal) as caught:
        core.background_entry({"control": ["host"], "session": TARGET})
    assert caught.value.reason == "control_failed"
    assert caught.value.next_action == "Inspect host control availability and retry after reconciliation."


def test_admitted_default_replay(tmp_path, monkeypatch, local_owner):
    """Freeze ordered results, calls, log and receipt bytes and exclusion at the pre-admission baseline."""
    cases = "empty dry stdin argv timeout running table recheck no_transcript blocked idle disappeared absent leftover".split()
    traces = {}
    for case in cases:
        work = tmp_path / case
        work.mkdir()
        background = cases.index(case) >= cases.index("no_transcript")
        host = registry.CLAUDE if background or case in ("table", "running", "argv") else registry.CODEX
        root, options, entry, path, request = claude_context(work, background, host, case != "empty")
        calls, child, ids = [], StubProcess(timeout=case == "timeout"), iter("123")
        if case == "stdin":
            request.update(prompt_via="stdin", mode="print")
            path.write_text(json.dumps(request), encoding="utf-8")
        child.returncode = 7 if case == "leftover" else 0
        states = iter({"blocked": ["waiting"] * 3, "idle": ["busy"] + ["idle"] * 3,
                       "disappeared": ["busy"], "leftover": ["busy"]}.get(case, []))

        def control(profile, *words):
            calls.append(words)
            if words[0] == "logs":
                return subprocess.CompletedProcess([], 0, "Do you want to proceed?")
            status = next(states, None) if child.communications else None
            rows = [{"id": "new", "sessionId": TARGET, "status": status}] if status else []
            return subprocess.CompletedProcess([], 0, json.dumps(rows))

        class Observed(mail.Mailbox):
            def current_binding(self, endpoint):
                value = super().current_binding(endpoint)
                return {**value, "session": "changed"} if case == "recheck" else value

        monkeypatch.setattr(core, "Mailbox", Observed)
        popen = lambda argv, **kwargs: calls.append(argv) or child
        monkeypatch.setattr(core, "time", SimpleNamespace(monotonic=iter(range(100)).__next__, sleep=lambda pause: None))
        monkeypatch.setattr(core, "uuid", SimpleNamespace(uuid4=lambda: SimpleNamespace(hex="a" * 32)))
        monkeypatch.setattr(delivery, "uuid", SimpleNamespace(uuid4=lambda: SimpleNamespace(hex=next(ids) * 32)))
        monkeypatch.setattr(core, "process_names_session", lambda s: calls.append(("ps", s)) or case == "running")
        monkeypatch.setattr(core, "claude_table_lists_session",
                            lambda s, *, host_entry: calls.append(("table", s, host_entry["home"]["owner_folder"])) or case == "table")
        monkeypatch.setattr(core, "control_command", control)
        monkeypatch.setattr(core, "BACKGROUND_START_SECONDS", 0)
        monkeypatch.setattr(core, "subprocess", SimpleNamespace(**{**vars(subprocess), "Popen": popen}))
        monkeypatch.setattr(core, "stop_group", lambda p: calls.append("stop"))
        mark = None if case == "no_transcript" else lambda h, s: calls.append(("mark", h, s))
        result = core.wake(root, work / "delivery", TARGET, path, dry_run=case == "dry", mailbox_options=options,
                           wake_pass=passed(adapters.select(host), request.get("mode", "print")),
                           find_transcript=mark)
        files = sorted(snapshot(work / "delivery").items())
        traces[case] = (result, calls, child.communications, files, bool(list(root.glob(".wake-*"))))
    wire = json.dumps(traces, default=bytes.hex).replace(str(tmp_path), "<tmp>")
    assert hashlib.sha256(wire.encode()).hexdigest() == "9b2910141e1d6e5633cee292f9091a8db4a0b8d5462cfe169c9a6604e79632c8"


@pytest.mark.parametrize("host", list(adapters.defaults()))
@pytest.mark.parametrize("mode", ["print", "background"])
@pytest.mark.parametrize("stage", ["empty", "dry", "real"])
def test_attempt_requires_own_pass(tmp_path, monkeypatch, host, mode, stage, local_owner):
    root, options, entry, path, _ = claude_context(tmp_path, mode == "background", host, stage != "empty")
    row, before = adapters.select(host), snapshot(tmp_path)
    def refuse(reason, **ports):
        result = core.wake(root, tmp_path / "delivery", TARGET, path, dry_run=stage == "dry",
                           mailbox_options=options, find_transcript=unexpected, **ports)
        assert result == (2, {"status": "refused", "reason": reason, "code": 2, "next_action": adapters.ACTIONS[reason]})
        assert snapshot(tmp_path) == before

    def unexpected(*args, **kw):
        pytest.fail("host effect before admission")
    monkeypatch.setattr(core, "control_command", unexpected)
    monkeypatch.setattr(core, "start_turn", unexpected)
    monkeypatch.setattr(core, "process_names_session", unexpected)
    monkeypatch.setattr(core, "claude_table_lists_session", unexpected)
    if row.modes and mode not in row.modes:
        return refuse("invalid_record")
    refuse("wake_test_missing")
    refuse("wake_test_missing", wake_pass=passed(replace(row), mode))
    refuse("wake_test_missing", wake_pass=passed(row, "print" if mode == "background" else "background"))
    def check(candidate, reason):
        refuse(reason, wake_adapters={host: candidate}, wake_pass=passed(candidate, mode))
    check(replace(row, bind=None), "wake_liveness_missing")
    if not row.modes:
        check(replace(row, bind=unexpected), "invalid_record")
    elif stage == "real":
        def broken(*args):
            raise RuntimeError("private")
        check(replace(row, bind=broken), "wake_liveness_failed")
        check(replace(row, bind=lambda *args: None), "wake_liveness_missing")
        if host == registry.CLAUDE:
            for folder in ([], "x" * 256):
                entry["home"]["owner_folder"] = folder
                check(row, "invalid_record")
    else:
        assert core.wake(root, tmp_path / "delivery", TARGET, path, dry_run=True, mailbox_options=options,
                         wake_pass=passed(row, mode))[0] == 0


def test_alias_retry(tmp_path, monkeypatch, local_owner):
    root, options, _, path, _ = claude_context(tmp_path, False, "primary")
    company = adapters.select(registry.CLAUDE)
    def live(session):
        if isinstance(answer, Exception):
            raise answer
        return answer
    row = adapters.WakeAdapter("primary", ("print",), lambda *args: live)
    def run(candidate=row, evidence=passed(row)):
        return core.wake(root, tmp_path / "delivery", TARGET, path, mailbox_options=options, wake_pass=evidence,
                         wake_adapters={"primary": candidate} if candidate else None)
    monkeypatch.setattr(core, "process_names_session", pytest.fail)
    monkeypatch.setattr(core, "claude_table_lists_session", pytest.fail)
    monkeypatch.setattr(core, "start_turn", lambda *args: (StubProcess(), {}))
    monkeypatch.setattr(core, "stop_group", lambda process: None)
    for bad in (None, company, replace(company, host="primary")):
        assert run(bad)[1]["reason"] == "wake_adapter_missing"
    assert run(row, passed(company))[1]["reason"] == "wake_test_missing"
    for field in ("wake_pass", "label", "bind"):
        profile(tmp_path, host="primary", **{field: "fake"})
        assert run()[1]["reason"] == "invalid_record"
    profile(tmp_path, host="primary")
    for answer in (None, 0, RuntimeError("private"), True):
        assert run()[1]["reason"] == ("session_running" if answer is True else "wake_liveness_failed")
    answer = False
    assert run()[1]["state"] == "woken_unread"


@pytest.mark.parametrize("pathway", ["leftover", "failed", "exited", "never_listed", "rejected", "blocked"])
@pytest.mark.parametrize("last", [True, False, None])
def test_same_observer_until_release(tmp_path, monkeypatch, local_owner, pathway, last):
    root, options, _, path, request = claude_context(tmp_path, True, "primary")
    events, child = [], StubProcess()
    child.returncode = 7 if pathway in ("leftover", "failed", "rejected") else 0
    if pathway == "rejected":
        path.write_text(json.dumps(dict(request, launch_ack=core.LAUNCH_ACK_PROTOCOL)), encoding="utf-8")
    def live(session):
        events.append(session)
        table.clear()
        if last is None and events.count(session) > 1:
            raise RuntimeError("private")
        return events.count(session) > 1 and last
    row = adapters.WakeAdapter("primary", ("background",), lambda *args: events.append("bind") or live)
    table = {row.host: row}
    states = iter(["waiting"] * 3 if pathway == "blocked" else ["busy"] if pathway in ("leftover", "exited") else [])
    def control(profile, *args):
        if args[0] == "stop":
            events.append("stop")
        status = next(states, None) if child.communications else None
        rows = [{"id": "new", "sessionId": TARGET, "status": status}] if status else []
        return subprocess.CompletedProcess([], 0, json.dumps(rows))
    monkeypatch.setattr(core, "control_command", control)
    monkeypatch.setattr(core, "BACKGROUND_START_SECONDS", 0)
    monkeypatch.setattr(core, "subprocess", SimpleNamespace(**{**vars(subprocess), "Popen": lambda *a, **k: child}))
    monkeypatch.setattr(core, "stop_group", lambda process: None)
    def run():
        return core.wake(root, tmp_path / "delivery", TARGET, path, mailbox_options=options, wake_adapters=table,
                         wake_pass=passed(row, "background"), find_transcript=lambda *a: None,
                         read_launch_ack=lambda key, log: (key, "refused", "Rejected", "Retry"))
    table[row.host] = replace(row, modes=("print",))
    assert run()[1]["reason"] == "invalid_record"
    table[row.host] = row
    code, result = run()
    if pathway == "blocked":
        assert result["state"] == "needs_owner" and events == ["bind", TARGET] and wake_states(tmp_path) == ["started"]
        assert Path(result["log"]["stdout"]).read_bytes() == b"\n--- host logs new (exit 0) ---\n\\x5b\\x5d"
    else:
        assert events == ["bind", TARGET] + (["stop"] if pathway == "leftover" else []) + [TARGET]
        if last is None and pathway != "rejected":
            assert (code, result["reason"]) == (2, "wake_liveness_failed")
        else:
            expected = "failed_to_start" if child.returncode else "woken_unread"
            assert (code, result["state"]) == (3, expected if last is False else "stop_unconfirmed")
            assert ("reason" in result) == bool(child.returncode)
            assert ("launch_refusal" in result) == (pathway == "rejected")
    retained = last is not False or pathway == "blocked"
    assert bool(list(root.glob(".wake-*"))) == retained
    if retained:
        table[row.host] = row
        assert run()[1]["reason"] == "busy" and len(child.communications) == 1
