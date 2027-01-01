# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Owner actions on an independently provisioned, private wake store."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import asdict, replace
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from aegis_core import storage, storage_confined, team_wake_proof as proof, team_wake_store as store
from tests.conftest import symlink_or_skip

F = proof.Facts("primary", "local", "print", "none", *(c * 64 for c in "abcdef0"))
RUN = "a" * 32
IDS = ("wake-" + "1" * 32, "wake-" + "2" * 32)
ACTIONS = {
    "unsupported_platform": "Use owner-checked descriptor storage.",
    "busy": "Wait for the active operation.",
    "pending": "Ask the owner to settle the recorded test.",
    "unsafe": "Check private storage and attempt identity.",
    "io": "Check space and reconcile visible files.",
    "unproven": "Check observations and repeat the inspection.",
}


@contextmanager
def refusal(reason):
    with pytest.raises(store.WakeStoreRefusal) as caught:
        yield
    error = caught.value
    assert isinstance(error, ValueError)
    assert (error.reason, error.next_action, str(error)) == (reason, ACTIONS[reason], reason)


def checksum(data):
    return hashlib.sha256(data).hexdigest()


def key(obj):
    return checksum(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode())


def wire(body):
    return json.dumps(dict(body, digest=key(body)), indent=1).encode()


def put(path, raw):
    path.write_bytes(raw)
    path.chmod(0o600)


def provision(root, facts):
    group = root / key([facts.workspace, facts.alias])
    group.mkdir(mode=0o700, exist_ok=True)
    lock = group / "admit.lock"
    if not lock.exists():
        put(lock, b"")
    slot = group / key([facts.kind, facts.mode])
    slot.mkdir(mode=0o700)
    return group / "pending.json", slot / "wake.json"


def candidate(facts=F):
    cases = dict.fromkeys(("start", "prompt", "live", "end"), "pass")
    samples = [dict(cases=cases, wake_id=i, evidence=str(n) * 64) for n, i in enumerate(IDS)]
    return dict(schema="wake-test/1", test="wake/1", at=42, run=RUN, facts=asdict(facts), samples=samples)


def intent(attempt, old=None):
    facts = attempt.facts
    return dict(asdict(attempt), schema="wake-pending/1", slot=key([facts.kind, facts.mode]), old=old)


def snapshot(root):
    return sorted((str(p), s.st_mode, s.st_ctime_ns, s.st_mtime_ns, p.read_bytes() if p.is_file() else None)
                  for p in (root, *root.rglob("*")) for s in (p.stat(),))


def test_unsupported_platform(tmp_path):
    unsupported(tmp_path)


def unsupported(tmp_path):
    def unexpected(*args, **kwargs):
        pytest.fail("opened storage without capabilities")

    with patch.object(store, "open_directory", unexpected):
        with patch.object(store, "read_supported", lambda: False):
            with refusal("unsupported_platform"):
                store.inspect_current(tmp_path, F, now=42)
            with refusal("unsupported_platform"), store.guard(tmp_path, F):
                pytest.fail("entered")
        with patch.object(store, "read_supported", lambda: True), patch.object(
                store, "descriptor_supported", lambda: False):
            with refusal("unsupported_platform"), store.guard(tmp_path, F):
                pytest.fail("entered")


def exclusion(root, group):
    def contend():
        with refusal("busy"), store.guard(root, F):
            pytest.fail("second admission")

    other = replace(F, alias="other")
    provision(root, other)
    with store.guard(root, F) as held, ThreadPoolExecutor(max_workers=1) as pool:
        contend()
        pool.submit(contend).result(timeout=10)
        with refusal("unsafe"):
            pool.submit(held.inspect, F, now=42).result(timeout=10)
        with store.guard(root, other) as independent:
            assert independent.inspect(other, now=42).reason == "missing"
        assert store.inspect_current(root, F, now=42).reason == "missing"
        source = """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from aegis_core.team_wake_store import guard, WakeStoreRefusal
from aegis_core.team_wake_proof import Facts
try:
    with guard(Path(sys.argv[2]), Facts(*sys.argv[3:])):
        sys.exit(2)
except WakeStoreRefusal as error:
    print(error.reason)
"""
        result = subprocess.run([sys.executable, "-IB", "-c", source, str(Path(__file__).resolve().parents[3]),
                                 str(root), *asdict(F).values()], capture_output=True, timeout=20, check=True)
        assert result.stdout.strip() == b"busy"
        with refusal("unproven"):
            held.inspect(other, now=42)
    with store.guard(root, F) as fresh:
        assert fresh.inspect(F, now=42).reason == "missing"
        with refusal("unsafe"):
            held.inspect(F, now=42)
        with refusal("unsafe"):
            held.recover(None)
    assert (group / "admit.lock").read_bytes() == b""


def veto(root):
    with refusal("pending"), store.guard(root, F) as held:
        held.inspect(F, now=42)
    with refusal("pending"):
        store.inspect_current(root, F, now=42)


def visible_states(root, pending, wake, attempt):
    for raw, now, reason in ((None, 42, "missing"), (b"bad", 42, "damaged"),
                             (wire(candidate()), 42, ""), (wire(candidate()), 43, "stale")):
        if raw is not None:
            put(wake, raw)
        expected = proof.assess(wake.parent, F, now=now, max_age=1)
        assert expected.reason == reason
        before = snapshot(root)
        assert store.inspect_current(root, F, now=now, max_age=1) == expected
        assert snapshot(root) == before
        with store.guard(root, F) as held:
            assert held.inspect(F, now=now, max_age=1) == expected
            for _ in range(2):
                assert held.recover(None) == "idle"
    for facts in (replace(F, mode="background"), replace(F, kind="another")):
        same, recorded = provision(root, facts)
        assert same == pending
        original = wake.read_bytes()
        other = replace(attempt, facts=facts)
        put(recorded, wire(candidate(facts)))
        put(pending, wire(intent(other)))
        veto(root)
        with store.guard(root, F) as held:
            assert held.recover(absent(other)) == "cleared"
        assert wake.read_bytes() == original and not recorded.exists() and not pending.exists()


def sample_changes(root, pending, wake):
    read = proof.read_checked_file

    def observe(*args, **kwargs):
        result = read(*args, **kwargs)
        calls.append(result)
        if len(calls) == after:
            put(path, replacement)
        return result

    with patch.object(proof, "read_checked_file", observe):
        for after, path in ((1, pending), (2, pending), (1, wake)):
            calls = []
            replacement = b"bad" if path == pending else wire(dict(candidate(), at=41))
            with refusal("pending" if path == pending else "unproven"):
                store.inspect_current(root, F, now=42)
            assert len(calls) == (after if path == pending else 2)
            if path == pending:
                pending.unlink()
        calls = []
        path, replacement = pending, b"bad"
        with refusal("pending"), store.guard(root, F) as held:
            held.inspect(F, now=42)
        calls.clear()
        veto(root)
        assert not calls
        pending.unlink()


def absent(attempt):
    return SimpleNamespace(lookup=lambda run: store.Finding(attempt, "absent"))


def recovery(root, pending, wake, attempt):
    body = candidate()
    old = wire(dict(body, run="f" * 32))
    for raw, prior in ((old, checksum(old)), (wire(body), checksum(old)), (None, None), (None, checksum(old))):
        if raw is not None:
            put(wake, raw)
        put(pending, wire(intent(attempt, prior)))
        veto(root)
        with store.guard(root, F) as held:
            before = snapshot(root)
            for response in (None, "absent", store.Finding(attempt, "live"), store.Finding(attempt, "unknown"),
                             store.Finding(attempt, "ABSENT"), store.Finding(replace(attempt, ids=list(IDS)), "absent"),
                             store.Finding(replace(attempt, ids=IDS[::-1]), "absent"),
                             store.Finding(replace(attempt, facts=replace(F, kind="other")), "absent"),
                             store.Finding(replace(attempt, run="f" * 32), "absent"),
                             store.Finding(replace(attempt, locator="f" * 32), "absent"),
                             store.Finding(replace(attempt, target="f" * 32), "absent"), TimeoutError("private")):
                calls = []

                def lookup(run):
                    calls.append(run)
                    if isinstance(response, Exception):
                        raise response
                    return response

                with refusal("pending"):
                    held.recover(SimpleNamespace(lookup=lookup))
                assert calls == [RUN] and snapshot(root) == before
            assert held.recover(absent(attempt)) == "cleared"
            assert held.inspect(F, now=42).reason == "missing"
        assert not pending.exists() and not wake.exists()
        assert store.inspect_current(root, F, now=42).reason == "missing"


def invalid_records(root, pending, wake, attempt):
    record = intent(attempt)
    body = candidate()
    put(wake, wire(body))
    malformed = [b"bad", b"{}", wire(record).replace(b'"digest"', b'"extra":1,"digest"'),
                 wire(record).replace(RUN.encode(), b"b" * 32)]
    for field, bad in (("slot", "f" * 64), ("old", True), ("run", "A" * 32), ("locator", None),
                       ("target", RUN + "\n"), ("ids", [IDS[0]] * 2), ("ids", [1, 2]), ("schema", "wrong"),
                       ("facts", dict(asdict(F), alias="foreign")), ("facts", dict(asdict(F), machine=False))):
        malformed.append(wire(dict(record, **{field: bad})))
    for bad in malformed:
        put(pending, bad)
        veto(root)
        with store.guard(root, F) as held, refusal("unsafe"):
            held.recover(SimpleNamespace(lookup=lambda run: pytest.fail("trusted invalid record")))
        assert pending.read_bytes() == bad and wake.read_bytes() == wire(body)
    put(pending, wire(record))
    for bad in (b"bad", wire(dict(body, run="c" * 32)), wire(dict(body, facts=dict(asdict(F), alias="other"))),
                wire(dict(body, schema="wrong")), wire(dict(body, samples=body["samples"][:1])),
                wire(dict(body, samples=body["samples"][::-1])), wire(dict(body, test="other")),
                wire(body).replace(b'"at": 42', b'"at": 41')):
        put(wake, bad)
        veto(root)
        with store.guard(root, F) as held, refusal("unsafe"):
            held.recover(absent(attempt))
        assert wake.read_bytes() == bad and pending.read_bytes() == wire(record)


def custody(root, pending, wake, attempt):
    lock = pending.parent / "admit.lock"
    put(wake, wire(candidate()))
    lock.unlink()
    for raw in (None, b"x", b""):
        if raw is not None:
            put(lock, raw)
            lock.chmod(0o644 if not raw else 0o600)
        before = snapshot(root)
        with refusal("unsafe"), store.guard(root, F):
            pytest.fail("lock was provisioned or repaired")
        with refusal("unsafe"):
            store.inspect_current(root, F, now=42)
        assert snapshot(root) == before
    put(lock, b"")
    for path in (root, pending.parent, wake.parent, pending, wake):
        mode = path.stat().st_mode
        path.chmod(0o755)
        with refusal("unsafe"), store.guard(root, F) as held:
            held.recover(absent(attempt))
        assert pending.exists() and wake.exists()
        path.chmod(mode)
    for path in (lock, pending, wake):
        link = root / "second"
        os.link(path, link)
        with refusal("unsafe"), store.guard(root, F) as held:
            held.recover(absent(attempt))
        link.unlink()
    for path in (pending, wake):
        original = path.read_bytes()
        put(path, b"x" * 262145)
        with refusal("unsafe"), store.guard(root, F) as held:
            held.recover(absent(attempt))
        put(path, original)


def exchanges(root, pending, wake, attempt):
    for path in (pending, wake, root.parent):
        moved = path.with_name("moved")

        def lookup(run):
            path.rename(moved)
            if path != root.parent:
                put(path, moved.read_bytes())
            return store.Finding(attempt, "absent")

        with refusal("unsafe"), store.guard(root, F) as held:
            held.recover(SimpleNamespace(lookup=lookup))
        moved.replace(path)
        assert wake.exists() and pending.exists()


def admission(root, pending, wake):
    lock = pending.parent / "admit.lock"
    for bad in (None, str(root), Path("relative"), root / "..", root / ("z" * 32768)):
        with refusal("unsafe"), store.guard(bad, F):
            pytest.fail("accepted invalid root")
    for bad in (asdict(F), replace(F, alias=None), replace(F, mode="unknown"), replace(F, ack="wrong"),
                replace(F, kernel="A" * 64)):
        with refusal("unsafe"):
            store.inspect_current(root, bad, now=42)
        with store.guard(root, F) as held, refusal("unproven"):
            held.inspect(bad, now=42)
    moved = wake.parent.rename(root / "away")
    assert store.inspect_current(root, F, now=42).reason == "missing"
    with store.guard(root, F) as held:
        assert held.inspect(F, now=42).reason == "missing"
        assert held.recover(None) == "idle"
    moved.rename(wake.parent)
    put(wake, wire(candidate()))
    wake.chmod(0o644)
    with store.guard(root, F) as held:
        assert held.inspect(F, now=42).reason == "unsafe"
        assert store.inspect_current(root, F, now=42).reason == "unsafe"
        with refusal("unsafe"):
            held.recover(None)
    wake.unlink()
    for path in (root, pending.parent, wake.parent):
        path.chmod(0o755)
        with refusal("unsafe"), store.guard(root, F):
            pytest.fail("entered without directory custody")
        path.chmod(0o700)
        with refusal("unsafe"), store.guard(root, F):
            path.chmod(0o755)
        path.chmod(0o700)
    with refusal("unsafe"), store.guard(root, F):
        lock.rename(root / "previous")
        put(lock, b"")
    assert lock.exists()


def close_failure(root):
    def close(fd):
        os.close(fd)
        closed.append(fd)
        raise OSError("private")

    def directory(*args, **kwargs):
        return storage_confined.open_directory(*args, close_fd=close, **kwargs)

    closed = []
    with patch.object(store, "open_directory", directory):
        with refusal("io"), store.guard(root, F):
            pass
        assert closed
        closed.clear()
        with refusal("io"):
            store.inspect_current(root, F, now=42)
        assert closed
    with store.guard(root, F) as held:
        assert held.inspect(F, now=42).reason == "missing"


def retry_barriers(root, pending, wake, attempt):
    class Boundary(storage_confined.ConfinedFile):
        def __init__(self, parent, name):
            super().__init__(parent, name)
            self.name = name

        def remove(self):
            assert self.name == wake.name
            if fault == "missing_flush":
                raise OSError("private")
            result = super().remove()
            if fault == "replaced":
                put(root / "new", pending.read_bytes())
                (root / "new").replace(pending)
                return result
            return "removed" if result == "missing" else "missing"

    for fault in ("replaced", "wrong_present", "wrong_absent", "missing_flush"):
        if fault in ("replaced", "wrong_present"):
            put(wake, wire(candidate()))
        put(pending, wire(intent(attempt, checksum(b"old"))))
        with store.guard(root, F) as held:
            with patch.object(store, "ConfinedFile", Boundary), refusal("io" if fault == "missing_flush" else "unsafe"):
                held.recover(absent(attempt))
            assert pending.exists() and not wake.exists()
            assert held.recover(absent(attempt)) == "cleared"


def removal_failures(root, pending, wake, attempt):
    class Interrupted(storage_confined.ConfinedFile):
        def __init__(self, parent, name):
            super().__init__(parent, name)
            self.name = name

        def remove(self):
            calls.append(self.name)
            if self.name == target.name:
                if flush:
                    os.unlink(self.name, dir_fd=self.parent_fd)
                raise storage_confined.ConfinedFileError("io")
            return super().remove()

    for target, flush, survivors in ((wake, False, (True, True)), (wake, True, (False, True)),
                                     (pending, False, (False, True)), (pending, True, (False, False))):
        calls = []
        put(wake, wire(candidate()))
        put(pending, wire(intent(attempt, checksum(wake.read_bytes()))))
        with store.guard(root, F) as held:
            with patch.object(store, "ConfinedFile", Interrupted), refusal("io"):
                held.recover(absent(attempt))
            assert calls == ([wake.name] if target == wake else [wake.name, pending.name])
            assert (wake.exists(), pending.exists()) == survivors
            assert held.recover(absent(attempt)) == ("cleared" if survivors[1] else "idle")
        assert not pending.exists() and not wake.exists()


def test_guarded_recovery(tmp_path):
    unsupported(tmp_path)
    if (os.name != "posix" or not proof.read_supported() or not storage_confined.descriptor_supported()
            or not callable(getattr(storage.fcntl, "flock", None)) or os.link not in os.supports_follow_symlinks):
        pytest.skip("requires confined owner storage and flock")
    root = tmp_path.resolve() / "owner" / "private"
    root.parent.mkdir()
    root.mkdir(mode=0o700)
    pending, wake = provision(root, F)
    attempt = store.Attempt(RUN, "b" * 32, "c" * 32, IDS, F)
    exclusion(root, pending.parent)
    admission(root, pending, wake)
    visible_states(root, pending, wake, attempt)
    sample_changes(root, pending, wake)
    recovery(root, pending, wake, attempt)
    invalid_records(root, pending, wake, attempt)
    custody(root, pending, wake, attempt)
    exchanges(root, pending, wake, attempt)
    removal_failures(root, pending, wake, attempt)
    retry_barriers(root, pending, wake, attempt)
    close_failure(root)
    link = root.parent / "link"
    symlink_or_skip(root, link, target_is_directory=True)
    with refusal("unsafe"):
        store.inspect_current(link, F, now=42)
