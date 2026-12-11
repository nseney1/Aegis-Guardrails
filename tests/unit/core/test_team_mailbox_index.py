"""Core index public parity, retry and descriptor confinement."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
from threading import Event
from types import SimpleNamespace

import pytest

from conftest import symlink_or_skip
from aegis_core import team_mailbox_index as core
from aegis_core import team_mailbox_index_scan as scan
from aegis_core import team_mailbox_store as store_module
from aegis_core.team_mailbox import Mailbox
from tests.unit.core.test_team_mailbox import (  # noqa: F401
    populated, request, snapshot, refusal, mailbox, owner_plane,
)
from tools import hierarchy_mailbox as legacy
from tools.hierarchy_mailbox_index import MailboxIndex


def seed(tmp_path):
    root, box = populated(tmp_path)
    for identifier in ("one", "two", "three"):
        box.publish(request(identifier))
    return root, box


def test_index_parity_retry_and_copy_isolation(tmp_path):
    root, box = seed(tmp_path)
    with box:
        index = core.Index(box)
        oracle = MailboxIndex(legacy.Mailbox(root), mode="shadow")
        assert index.messages() == oracle.messages() == box.messages()
        assert index.get("one") == oracle.get("one")
        assert index.inbox("alpha/orchestrator", limit=1) == oracle.inbox("alpha/orchestrator", limit=1)
        changed = index.messages()
        changed["one"]["message"]["body"] = "tampered"
        assert index.messages()["one"]["message"]["body"] == "hello"
        assert index.verify() == []
        with refusal("invalid_record"):
            index.get("missing")
        assert index.get("one")["message"]["body"] == "hello"


def test_hash_memo_still_validates_live_records(tmp_path, monkeypatch):
    _, box = seed(tmp_path)
    with box:
        index = core.Index(box, mode="indexed")
        expected = index.messages()
        calls = []
        parse = scan.parse_message
        monkeypatch.setattr(scan, "parse_message", lambda raw: calls.append(raw) or parse(raw))
        assert index.messages() == expected
        assert calls == []
        box.publish(request("four"))
        assert len(index.messages()) == 4
        assert len(calls) == 1


@pytest.mark.parametrize("raw,reason", [(b"{", "invalid_record"), (b"\xff", "invalid_record"),
    (b"x" * 262145, "too_large"), (b'---\n[]\n---\n\nbody', "invalid_record")],
    ids=["malformed", "non-utf8", "oversized", "wrong-shape"])
def test_bad_history_refuses_without_effect_and_recovers(tmp_path, raw, reason):
    root, box = seed(tmp_path)
    with box:
        index = core.Index(box, mode="indexed")
        record = index.get("one")
        path = Path(record["path"])
        original = path.read_bytes()
        path.write_bytes(raw)
        before = snapshot(root)
        with refusal(reason) as caught:
            index.messages()
        assert caught.value.as_dict()["code"] == 1
        assert caught.value.next_action
        assert snapshot(root) == before
        path.write_bytes(original)
        assert index.get("one") == record


def test_history_budget_precedes_parse(tmp_path, monkeypatch):
    _, box = seed(tmp_path)
    with box:
        monkeypatch.setattr(scan, "MAX_HISTORY_BYTES", 1)
        monkeypatch.setattr(scan, "parse_message", lambda raw: pytest.fail("parsed over budget"))
        with refusal("too_large"):
            core.Index(box, mode="indexed").messages()


def test_unsupported_platform_is_typed(tmp_path, monkeypatch):
    monkeypatch.setattr(store_module, "descriptor_supported", lambda: False)
    with refusal("unsupported_platform"):
        mailbox(tmp_path / "mail")


def test_symlink_component_and_root_rename_stay_confined(tmp_path):
    root, box = seed(tmp_path)
    with box:
        index = core.Index(box, mode="indexed")
        expected = index.messages()
        held = root.with_name("held")
        root.rename(held)
        root.mkdir()
        assert index.messages() == expected
        folder = held / "alpha" / "orchestrator"
        folder.rename(held / "alpha" / "original")
        symlink_or_skip(held / "alpha" / "original", folder, target_is_directory=True)
        with refusal("unsafe_path"):
            index.messages()
        folder.unlink()
        (held / "alpha" / "original").rename(folder)
        assert index.messages() == expected


def test_concurrent_readers_and_typed_io_retry(tmp_path, monkeypatch):
    _, box = seed(tmp_path)
    with box:
        index = core.Index(box, mode="indexed")
        with ThreadPoolExecutor(max_workers=3) as pool:
            values = list(pool.map(lambda _: index.messages(), range(9)))
        assert all(value == values[0] for value in values)
        read = store_module.Store.read
        def timeout(*args, **kwargs):
            raise TimeoutError("secret untrusted detail")
        monkeypatch.setattr(store_module.Store, "read", timeout)
        with refusal("io"):
            index.messages()
        monkeypatch.setattr(store_module.Store, "read", read)
        assert index.messages() == values[0]


def test_content_change_verification_and_bounded_retention(tmp_path, monkeypatch):
    root, box = seed(tmp_path)
    with box:
        monkeypatch.setattr(scan, "MAX_EVIDENCE_ENTRIES", 1)
        index = core.Index(box, mode="indexed")
        index.messages()
        path = Path(index.get("one")["path"])
        path.write_bytes(path.read_bytes().replace(b"hello", b"other"))
        changes = index.verify()
        assert any(row["kind"] == "content_changed" for row in changes)
        stats = index.evidence_stats()
        assert stats["entries"] <= 1
        assert stats["summary_paths"] <= stats["max_summary_paths"]
        assert index.get("one")["message"]["body"] == "other"


def test_mode_is_explicit_and_read_only(tmp_path):
    _, box = seed(tmp_path)
    with box:
        index = core.Index(box)
        assert index.mode == "shadow"
        with pytest.raises(AttributeError):
            index.mode = "indexed"
        with refusal("invalid_record"):
            core.Index(box, mode=[])


def test_component_swap_during_read_uses_held_directory(tmp_path, monkeypatch):
    root, box = populated(tmp_path)
    with box:
        box.publish(request("one"))
        index = core.Index(box, mode="indexed")
        record = index.get("one")
        folder = Path(record["path"]).parent
        outside = tmp_path / "outside"
        outside.mkdir()
        # Capability check happens before starting a cooperating thread.
        probe = tmp_path / "link-probe"
        symlink_or_skip(outside, probe, target_is_directory=True)
        probe.unlink()
        opened, swapped = Event(), Event()
        def opening(path, flags, *args, **kwargs):
            if path == Path(record["path"]).name:
                opened.set()
                assert swapped.wait(5), "swap did not complete"
            return os.open(path, flags, *args, **kwargs)
        monkeypatch.setattr(store_module, "os", SimpleNamespace(**{**vars(os), "open": opening}))
        def swap():
            assert opened.wait(5), "reader did not reach held parent"
            folder.rename(folder.with_name("original"))
            folder.symlink_to(outside, target_is_directory=True)
            swapped.set()
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(swap)
            assert index.get("one") == record
            future.result(timeout=5)
        folder.unlink()
        folder.with_name("original").rename(folder)
        assert core.compare(box, index) == []


def test_evidence_canonicalizes_then_redacts_before_truncating():
    evidence = scan.Evidence()
    example = "AKIAIOSFODNN7EXAMPLE"
    path = "/trusted/\x1bP" + example + "/" + "tail" * 400
    evidence.admit(path, "a" * 64)
    evidence.observe(path, "b" * 64)
    shown = evidence.changes()[0]
    assert example not in shown["path"]
    assert "\x1b" not in shown["path"]
    assert len(shown["path"]) <= 1024
    assert shown["path_sha256"]


def test_compare_preserves_shadow_race_diagnostics(tmp_path, monkeypatch):
    _, box = seed(tmp_path)
    with box:
        index = core.Index(box)
        target = Path(index.get("one")["path"])
        read, changed = store_module.Store.read, []
        def changing(self, path, **kwargs):
            raw = read(self, path, **kwargs)
            if path == target and not changed:
                target.write_bytes(raw.replace(b"hello", b"other"))
                changed.append(True)
            return raw
        monkeypatch.setattr(store_module.Store, "read", changing)
        differences = core.compare(box, index)
        assert any(row["kind"] == "mailbox_index_divergence" for row in differences)
        assert index.get("one")["message"]["body"] == "other"


def assert_coverage_gap(result):
    markers = [row for row in result if row["kind"] == "verification_unavailable"]
    assert len(markers) == 1
    assert markers[0]["reason"] == "baseline_unavailable"


@pytest.mark.parametrize("surface", ["messages", "inbox"])
@pytest.mark.parametrize("followup", ["direct", "matching", "failed_verify"])
def test_publication_gap_survives_until_verification(tmp_path, monkeypatch, surface, followup):
    root, box = seed(tmp_path)
    with box:
        index = core.Index(box)
        target = Path(index.get("one")["path"])
        read, published, failing = store_module.Store.read, [], [False]
        def writer():
            with mailbox(root) as publisher:
                publisher.publish(request("four"))
        def changing(self, path, **kwargs):
            if failing[0]:
                raise TimeoutError("untrusted storage detail")
            raw = read(self, path, **kwargs)
            if path == target and not published:
                published.append(True)
                with ThreadPoolExecutor(max_workers=1) as pool:
                    pool.submit(writer).result(timeout=5)
            return raw
        monkeypatch.setattr(store_module.Store, "read", changing)
        result = index.messages() if surface == "messages" else index.inbox("alpha/orchestrator")
        assert len(result if surface == "messages" else result["messages"]) == 4
        if followup == "matching":
            assert len(index.messages()) == 4
        if followup == "failed_verify":
            failing[0] = True
            with refusal("io"):
                index.verify()
            failing[0] = False
        assert_coverage_gap(index.verify())
        assert index.verify() == []


@pytest.mark.parametrize("matching_read", [False, True], ids=["direct", "matching"])
def test_restore_a_cannot_erase_returned_b_coverage_gap(tmp_path, monkeypatch, matching_read):
    _, box = seed(tmp_path)
    with box:
        index = core.Index(box)
        record = index.get("one")
        target = Path(record["path"])
        original = target.read_bytes()
        read, changed = store_module.Store.read, []
        def changing(self, path, **kwargs):
            raw = read(self, path, **kwargs)
            if path == target and not changed:
                changed.append(True)
                target.write_bytes(raw.replace(b"hello", b"other"))
            return raw
        monkeypatch.setattr(store_module.Store, "read", changing)
        assert index.get("one")["message"]["body"] == "other"
        target.write_bytes(original)
        if matching_read:
            assert index.get("one") == record
        assert_coverage_gap(index.verify())
        assert index.verify() == []


SHADOW_ERROR = [{"kind": "mailbox_index_error", "text": "shadow index read failed"}]


@pytest.mark.parametrize("surface,key", [
    ("messages", None), ("get", "one"), ("get", "missing"), ("get", "missing/id"), ("get", None),
], ids=["messages", "present", "missing", "literal-key", "none"])
@pytest.mark.parametrize("change", ["bytes", "manifest"])
def test_router_shadow_authority_only(tmp_path, monkeypatch, surface, key, change):
    root, box = seed(tmp_path)
    with box:
        histories, refreshes, attempts = [], [], []
        pinned_read, store_read = box.messages, box.store.read
        manifest = root / "manifest.json"
        original_manifest = manifest.read_bytes()

        def read_store(path, **kwargs):
            if path == manifest:
                refreshes.append(path)
            return store_read(path, **kwargs)

        def capture():
            assert reader.last_divergence == []
            assert reader.content_changed == []
            history = pinned_read()
            histories.append(history)
            if change == "manifest" and len(histories) == 2:
                manifest.write_bytes(b"invalid manifest")
            return history

        def observe(*args, **kwargs):
            attempts.append(True)
            raise RuntimeError("secondary observer ran")

        monkeypatch.setattr(core, "Index", observe)
        monkeypatch.setattr(core, "scan_history", observe)
        reader = core.ShadowReader(box)
        assert reader.mode == "shadow"
        with pytest.raises(AttributeError):
            reader.mode = "indexed"
        box.messages = capture
        box.store.read = read_store
        read = reader.messages if surface == "messages" else lambda: reader.get(key)

        try:
            for count in (1, 2):
                before = snapshot(root)
                actual = read()
                assert len(histories) == len(refreshes) == count
                history = histories[-1]
                assert actual is (history if surface == "messages" else history.get(key))
                assert attempts == []
                assert reader.last_divergence == SHADOW_ERROR
                returned = reader.last_divergence
                returned[0].clear()
                assert reader.last_divergence == SHADOW_ERROR
                changes = reader.content_changed
                changes.append({"kind": "fixture"})
                assert reader.content_changed == []
                if change == "manifest" and count == 2:
                    before["manifest.json"] = b"invalid manifest"
                assert snapshot(root) == before
                if change == "bytes" and count == 1:
                    record = Path(history["one"]["path"])
                    original = record.read_bytes()
                    edited = original.replace(b"---\n{", b"---\n{ ", 1)
                    assert edited != original
                    record.write_bytes(edited)
        finally:
            manifest.write_bytes(original_manifest)


@pytest.mark.parametrize("surface", ["messages", "get", "unhashable"])
def test_router_shadow_authority_refusal(tmp_path, monkeypatch, surface):
    root, box = seed(tmp_path)
    with box:
        reader = core.ShadowReader(box)
        pinned = box.messages
        history = reader.messages()
        assert reader.last_divergence == SHADOW_ERROR
        path = Path(history["one"]["path"])
        original = path.read_bytes()
        path.write_bytes(b"malformed mailbox record")
        with refusal("invalid_record") as expected:
            pinned()
        calls, attempts = [], []

        def capture():
            calls.append(True)
            assert reader.last_divergence == []
            assert reader.content_changed == []
            return pinned()

        def observe(*args, **kwargs):
            attempts.append(True)
            raise RuntimeError("secondary observer ran")

        box.messages = capture
        monkeypatch.setattr(core, "Index", observe)
        monkeypatch.setattr(core, "scan_history", observe)
        key = [] if surface == "unhashable" else "one"
        read = reader.messages if surface == "messages" else lambda: reader.get(key)
        before = snapshot(root)
        with refusal("invalid_record") as actual:
            read()
        assert actual.value.as_dict() == expected.value.as_dict()
        assert calls == [True]
        assert attempts == []
        assert reader.last_divergence == reader.content_changed == []
        assert snapshot(root) == before

        path.write_bytes(original)
        key = "one"
        assert read() == (history if surface == "messages" else history["one"])
        assert calls == [True, True]
        assert attempts == []
        assert reader.last_divergence == SHADOW_ERROR
        assert reader.content_changed == []


class CapturedMailbox(Mailbox):
    def __init__(self, read):
        self.read = read

    def messages(self):
        return self.read()


def test_router_shadow_lookup_order_without_descriptors(monkeypatch):
    history = {"known": {"message": {"body": "pinned fixture"}}}
    events = []

    def capture():
        events.append("pinned")
        return history

    def observe(*args, **kwargs):
        events.append("observer")
        raise RuntimeError("secondary observer ran")

    monkeypatch.setattr(store_module, "descriptor_supported", lambda: False)
    monkeypatch.setattr(core, "Index", observe)
    monkeypatch.setattr(core, "scan_history", observe)
    reader = core.ShadowReader(CapturedMailbox(capture))

    assert reader.messages() is history
    assert reader.last_divergence == SHADOW_ERROR
    with pytest.raises(TypeError, match="^unhashable type: 'list'$"):
        reader.get([])
    assert reader.last_divergence == reader.content_changed == []
    assert reader.get("known") is history["known"]
    assert reader.last_divergence == SHADOW_ERROR
    assert events == ["pinned", "pinned", "pinned"]


def test_router_shadow_serializes_shared_reader():
    history = {"one": {"message": {"body": "pinned fixture"}}}
    entered, release, second_started = Event(), Event(), Event()
    events = []

    def capture():
        events.append("enter")
        if len(events) == 1:
            entered.set()
            assert release.wait(timeout=5), "first authoritative read timed out"
        events.append("return")
        return history

    def lookup():
        second_started.set()
        return reader.get("one")

    reader = core.ShadowReader(CapturedMailbox(capture))
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(reader.messages)
        try:
            assert entered.wait(timeout=5)
            second = pool.submit(lookup)
            assert second_started.wait(timeout=5)
        finally:
            release.set()
        assert first.result(timeout=5) is history
        assert second.result(timeout=5) is history["one"]
    assert events == ["enter", "return", "enter", "return"]
    assert reader.last_divergence == SHADOW_ERROR
    assert reader.content_changed == []
