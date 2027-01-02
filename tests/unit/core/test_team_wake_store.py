# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Owner actions on an independently provisioned, private wake store."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import FrozenInstanceError, asdict, replace
import errno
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


def observations(attempt):
    facts = attempt.facts
    pair = []
    for n, wake_id in enumerate(attempt.ids, 1):
        cases = ["start", "prompt", "live", "end"]
        if facts.mode == "background":
            cases.append("control")
            if facts.ack != "none":
                cases.append("ack")
            if n == 2:
                cases.append("late")
        events = tuple((name, key([n, name])) for name in sorted(cases))
        pair.append(store.Sample(attempt.run, n, wake_id, attempt.target, str(n) * 32, key(n),
                                 "argv" if facts.mode == "background" else "stdin", events))
    return tuple(pair)


def canonical(body):
    return json.dumps(dict(body, digest=key(body)), sort_keys=True, separators=(",", ":")).encode()


def measured(attempt, pair):
    body = candidate(attempt.facts)
    body["samples"] = [dict(wake_id=s.wake_id, cases=dict.fromkeys(dict(s.events), "pass"),
                            evidence=key([s.run, s.ordinal, s.wake_id, s.target, s.challenge,
                                          s.prompt_hash, s.route, s.events])) for s in pair]
    return body


def ended(held, attempt):
    never = SimpleNamespace(lookup=lambda run: pytest.fail("looked up after termination"))
    with refusal("unsafe"):
        held.begin(attempt)
    with refusal("unsafe"):
        held.complete(attempt, observations(attempt), attempt.facts, never, at=42)
    with refusal("unsafe"):
        held.abort(attempt, never)
    with refusal("unsafe"):
        held.recover(never)


def round_trip(root, attempt):
    facts = attempt.facts
    pending, wake = provision(root, facts)
    pair = observations(attempt)
    with pytest.raises(FrozenInstanceError):
        pair[0].ordinal = 2
    body = measured(attempt, pair)
    old = wire(dict(candidate(facts), run="f" * 32))
    put(wake, old)
    with store.guard(root, facts) as held:
        assert held.begin(attempt) == "ok"
        assert pending.read_bytes() == canonical(intent(attempt, checksum(old))) and not wake.exists()
        if facts.mode == "print":
            for routes in (("argv", "stdin"), ("other", "other")):
                mixed = tuple(replace(s, route=r) for s, r in zip(pair, routes))
                with refusal("unproven"):
                    held.complete(attempt, mixed, facts, absent(attempt), at=42)
        with refusal("pending"):
            held.begin(attempt)
        with refusal("pending"):
            held.inspect(facts, now=42)
        with refusal("pending"):
            store.inspect_current(root, facts, now=42)
        assert held.complete(attempt, pair, replace(facts), absent(replace(attempt)), at=42) is None
        assert held.result == "" and not pending.exists() and wake.read_bytes() == canonical(body)
        ended(held, attempt)
        assert held.result == ""
    assert held.result == key(body) == proof.assess(wake.parent, facts, now=42).digest
    with store.guard(root, facts) as fresh:
        assert fresh.inspect(facts, now=42).digest == held.result
        with refusal("unsafe"):
            held.complete(attempt, pair, facts, absent(attempt), at=42)
        with refusal("unsafe"):
            held.abort(attempt, absent(attempt))
    assert fresh.result == ""


def preflight(root, attempt):
    pending, wake = provision(root, F)
    reader = absent(attempt)
    for raw in (None, wire(candidate()), wire(dict(candidate(), at=0)), b"bad"):
        if raw:
            put(wake, raw)
        for pn in (None, canonical(intent(attempt)), b"bad"):
            if pn:
                put(pending, pn)
            with store.guard(root, F) as held:
                before = snapshot(root)
                with refusal("unsafe"):
                    held.complete(attempt, observations(attempt), F, reader, at=42)
                with refusal("unsafe"):
                    held.abort(attempt, reader)
                if pn or raw and raw != b"bad":
                    with refusal("pending" if pn else "unsafe"):
                        held.begin(attempt)
                assert snapshot(root) == before
            if pn:
                pending.unlink()
    with store.guard(root, F) as held:
        before = snapshot(root)
        for bad in (replace(attempt, facts=replace(F, kernel="e" * 64)), replace(attempt, ids=IDS[:1]), None):
            with refusal("unsafe"):
                held.begin(bad)
        assert before == snapshot(root)
        assert held.begin(attempt) == "ok"
        assert pending.read_bytes() == canonical(intent(attempt, checksum(b"bad")))
        assert held.abort(attempt, reader) == "cleared"
        ended(held, attempt)
        assert held.inspect(F, now=42).reason == "missing"
    assert held.result == "" and store.inspect_current(root, F, now=42).reason == "missing"
    wake.parent.rmdir()
    with store.guard(root, F) as held:
        before = snapshot(root)
        with refusal("unsafe"):
            held.begin(attempt)
        with refusal("unsafe"):
            held.abort(attempt, reader)
        with refusal("unsafe"):
            held.complete(attempt, observations(attempt), F, reader, at=42)
    assert snapshot(root) == before
    (pending.parent / "admit.lock").unlink()
    with refusal("unsafe"), store.guard(root, F):
        pytest.fail("launched without lock")


def invalid_samples(root, attempt):
    facts = attempt.facts
    pending, wake = provision(root, facts)
    first, second = pair = observations(attempt)
    events = first.events
    never = SimpleNamespace(lookup=lambda run: pytest.fail("consulted before validation"))
    with store.guard(root, facts) as held:
        assert held.begin(attempt) == "ok"
        before = snapshot(root)
        for data in ((), (first,), list(pair), (asdict(first), second), pair[::-1], pair * 2):
            with refusal("unproven"):
                held.complete(attempt, data, facts, never, at=42)
        for field, bad in (("run", "e" * 32), ("ordinal", True), ("ordinal", 2), ("wake_id", IDS[1]),
                           ("target", RUN), ("challenge", second.challenge), ("challenge", "A" * 32),
                           ("prompt_hash", "A" * 64), ("route", "stdin"), ("events", list(events)),
                           ("events", events[::-1]), ("events", events + events[-1:]), ("events", (("x",),)),
                           ("events", (("x", "A" * 64),)), ("events", (("x" * 262145, RUN),))):
            with refusal("unproven"):
                held.complete(attempt, (replace(first, **{field: bad}), second), facts, never, at=42)
        with refusal("unproven"):
            held.complete(attempt, tuple(replace(s, route="stdin") for s in pair), facts, never, at=42)
        for at in (True, -1, 2**63, None):
            with refusal("unproven"):
                held.complete(attempt, pair, facts, never, at=at)
        for fresh in (replace(facts, machine="f" * 64), asdict(facts)):
            with refusal("unproven"):
                held.complete(attempt, pair, fresh, never, at=42)
        assert snapshot(root) == before
        last = replace(second, events=tuple(e for e in second.events if e[0] != "late"))
        with refusal("unproven"):
            held.complete(attempt, (first, last), facts, absent(attempt), at=42)
        assert pending.exists() and proof.assess(wake.parent, facts, now=42).reason == "incomplete"
        ended(held, attempt)
    assert held.result == ""
    with store.guard(root, facts) as fresh:
        assert fresh.recover(absent(attempt)) == "cleared"


def live_checks(root, attempt):
    pending, wake = provision(root, F)
    pair = observations(attempt)
    never = SimpleNamespace(lookup=lambda run: pytest.fail("unexpected lookup"))
    for action in ("abort", "complete", "recover", "foreign", "beside", "abort_beside", "retry", "clear"):
        with store.guard(root, F) as held:
            assert held.begin(attempt) == "ok"
            if action in ("beside", "abort_beside"):
                put(wake, wire(candidate()))
            before = snapshot(root)
            if action in ("retry", "clear"):
                def lookup(run):
                    assert run == RUN
                    with refusal("busy"):
                        held.abort(attempt, never)
                    return store.Finding(attempt, "unknown")

                with refusal("pending"):
                    held.complete(attempt, pair, F, SimpleNamespace(lookup=lookup), at=42)
                with refusal("pending"):
                    held.abort(attempt, SimpleNamespace(lookup=lookup))
                assert snapshot(root) == before
                if action == "clear":
                    assert held.abort(attempt, absent(attempt)) == "cleared"
                else:
                    held.complete(attempt, pair, F, absent(attempt), at=42)
                assert wake.exists() == (action == "retry") and not pending.exists()
            else:
                with refusal("unsafe"):
                    if action == "recover":
                        held.recover(never)
                    elif action == "foreign":
                        with ThreadPoolExecutor(max_workers=1) as pool:
                            pool.submit(held.abort, attempt, never).result(timeout=10)
                    elif action in ("abort", "abort_beside"):
                        held.abort(replace(attempt) if action == "abort" else attempt, never)
                    else:
                        held.complete(attempt if action == "beside" else replace(attempt), pair, F, never, at=42)
                ended(held, attempt)
                assert before == snapshot(root)
        if pending.exists():
            with store.guard(root, F) as fresh:
                assert fresh.recover(absent(attempt)) == "cleared"
        if wake.exists():
            wake.unlink()


def exchanges_during_commit(root, attempt):
    pending, wake = provision(root, F)
    pair = observations(attempt)
    for when in ("before", "lookup", "abort", "proof", "bytes", "intent", "after_assess", "verdict", "io"):
        fail_read = False

        def swap(path):
            put(root / "new", path.read_bytes())
            (root / "new").replace(path)

        def lookup(run):
            if when in ("before", "io"):
                pytest.fail("lookup before verifying intent")
            if when in ("lookup", "abort"):
                swap(pending)
            return store.Finding(attempt, "absent")

        class Boundary(storage_confined.ConfinedFile):
            def read_checked(self, *args, **kwargs):
                if fail_read:
                    raise OSError("private")
                raw, info = super().read_checked(*args, **kwargs)
                if when == "intent" or (when == "bytes" and raw == canonical(measured(attempt, pair))):
                    return raw + b" ", info
                if when == "proof" and raw == canonical(measured(attempt, pair)):
                    swap(pending)
                return raw, info

        def observe(*args, **kwargs):
            raw, info = storage_confined.read_checked_file(*args, **kwargs)
            if when == "after_assess":
                swap(wake)
            if when == "verdict":
                return wire(dict(measured(attempt, pair), at=41)), info
            return raw, info

        with store.guard(root, F) as held:
            reason = "unproven" if when in ("bytes", "intent", "verdict") else "unsafe"
            with patch.object(store, "ConfinedFile", Boundary), patch.object(proof, "read_checked_file", observe), \
                    refusal("io" if when == "io" else reason):
                held.begin(attempt)
                if when == "before":
                    swap(pending)
                fail_read = when == "io"
                if when == "abort":
                    held.abort(attempt, SimpleNamespace(lookup=lookup))
                else:
                    held.complete(attempt, pair, F, SimpleNamespace(lookup=lookup), at=42)
            ended(held, attempt)
            with refusal("pending"):
                held.inspect(F, now=42)
        assert held.result == "" and pending.exists()
        assert wake.exists() == (when in ("proof", "bytes", "after_assess", "verdict"))
        with store.guard(root, F) as fresh:
            assert fresh.recover(absent(attempt)) == "cleared"


class DiskFault:
    def __init__(self, fault):
        self.fault = fault
        self.flushes = 0
        self.name = os.name
        self.supports_dir_fd = os.supports_dir_fd
        self.supports_follow_symlinks = os.supports_follow_symlinks
        self.O_RDONLY, self.O_WRONLY = os.O_RDONLY, os.O_WRONLY
        self.O_CREAT, self.O_EXCL = os.O_CREAT, os.O_EXCL
        self.O_DIRECTORY, self.O_NOFOLLOW = os.O_DIRECTORY, os.O_NOFOLLOW
        self.O_NONBLOCK, self.O_CLOEXEC = os.O_NONBLOCK, getattr(os, "O_CLOEXEC", 0)
        self.stat, self.fstat = os.stat, os.fstat
        self.read, self.close = os.read, os.close
        self.fchmod, self.fsencode = os.fchmod, os.fsencode

    def check(self, step):
        if self.fault == step:
            raise OSError(errno.EDQUOT, "private")

    def open(self, name, flags, *args, **kwargs):
        if flags & os.O_CREAT:
            self.check("create")
        return os.open(name, flags, *args, **kwargs)

    def write(self, *args):
        self.check("write")
        return os.write(*args)

    def link(self, *args, **kwargs):
        self.check("link")
        return os.link(*args, **kwargs)

    def unlink(self, name, **kwargs):
        self.check("temporary" if name.startswith(".confined-") else "unlink")
        return os.unlink(name, **kwargs)

    def fsync(self, fd):
        self.flushes += 1
        self.check(self.flushes)
        os.fsync(fd)


def interruption(root, attempt, step, fault):
    root.mkdir(mode=0o700)
    pending, wake = provision(root, F)
    old = wire(dict(candidate(), run="e" * 32))
    put(wake, old)
    starts = []
    with store.guard(root, F) as held:
        with refusal("io"):
            if step != "begin":
                assert held.begin(attempt) == "ok"
                starts.append(True)
            with patch.object(storage_confined, "os", DiskFault(fault)):
                if step == "begin":
                    held.begin(attempt)
                    starts.append(True)
                elif step == "complete":
                    held.complete(attempt, observations(attempt), F, absent(attempt), at=42)
                else:
                    held.abort(attempt, absent(attempt))
        assert bool(starts) == (step != "begin") and held.result == ""
        ended(held, attempt)
    assert held.result == ""
    linked = fault in ("temporary", 2, "unlink", 3)
    if step == "begin":
        pn, w = linked, fault != 3
    elif step == "complete":
        pn, w = fault != 3, linked
    else:
        pn, w = fault != 2, False
    assert (pending.exists(), wake.exists()) == (pn, w), (step, fault)
    if pn:
        assert pending.read_bytes() == canonical(intent(attempt, checksum(old)))
    if w:
        assert wake.read_bytes() == (old if step == "begin" else canonical(measured(attempt, observations(attempt))))
    temps = list(root.rglob(".confined-*"))
    if fault == "temporary":
        leaf = pending if step == "begin" else wake
        assert len(temps) == 1 and temps[0].samefile(leaf) and leaf.stat().st_nlink == 2
        with refusal("unsafe"), store.guard(root, F) as fresh:
            fresh.recover(absent(attempt))
    else:
        assert not temps
        with store.guard(root, F) as fresh:
            if pn:
                assert fresh.recover(absent(attempt)) == "cleared"
            elif w:
                assert fresh.inspect(F, now=42).digest == json.loads(wake.read_bytes())["digest"]


def exit_failures(root, attempt):
    pending, wake = provision(root, F)

    def close(fd):
        os.close(fd)
        raise OSError("private")

    def directory(*args, **kwargs):
        return storage_confined.open_directory(*args, close_fd=close, **kwargs)

    @contextmanager
    def release(*args, **kwargs):
        with storage.file_lock(*args, **kwargs):
            yield
        raise OSError("private")

    for boundary in ("body", "close", "release"):
        api = SimpleNamespace(file_lock=release, fcntl=storage.fcntl) if boundary == "release" else storage
        with patch.object(store, "storage", api), patch.object(
                store, "open_directory", directory if boundary == "close" else storage_confined.open_directory):
            with pytest.raises(RuntimeError, match="exit") if boundary == "body" else refusal("io"):
                with store.guard(root, F) as held:
                    assert held.begin(attempt) == "ok"
                    held.complete(attempt, observations(attempt), F, absent(attempt), at=42)
                    if boundary == "body":
                        raise RuntimeError("exit")
        assert held.result == "" and not pending.exists()
        wake.unlink()


def test_measured_transaction(tmp_path):
    if (os.name != "posix" or not proof.read_supported() or not storage_confined.descriptor_supported()
            or not callable(getattr(storage.fcntl, "flock", None)) or os.link not in os.supports_follow_symlinks):
        pytest.skip("requires confined owner storage and flock")
    attempt = store.Attempt(RUN, "b" * 32, "c" * 32, IDS, F)
    background = replace(F, mode="background")
    for index, facts in enumerate((F, background, replace(background, ack="aegis.detached-launch/v1"))):
        root = tmp_path.resolve() / str(index)
        root.mkdir(mode=0o700)
        round_trip(root, replace(attempt, facts=facts))
    for scenario in (preflight, live_checks, invalid_samples, exchanges_during_commit, exit_failures):
        root = tmp_path.resolve() / scenario.__name__
        root.mkdir(mode=0o700)
        scenario(root, replace(attempt, facts=background) if scenario is invalid_samples else attempt)
    for step in ("begin", "complete", "abort"):
        for fault in ((1, "unlink", 2) if step == "abort" else ("create", "write", 1, "link", "temporary", 2, "unlink", 3)):
            interruption(tmp_path.resolve() / (step + str(fault)), attempt, step, fault)
