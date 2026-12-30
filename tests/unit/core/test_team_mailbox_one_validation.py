# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Operation-local binding history, receipt publication and reader ownership."""
from collections import Counter
from datetime import timedelta
from itertools import count
import json

import pytest

from conftest import symlink_or_skip
from aegis_core.team_mailbox import Mailbox
from aegis_core.team_mailbox_primitives import RoleTables
from aegis_core.team_mailbox_store import Store
from tests.unit.core.test_team_mailbox import (
    HOSTS, NOW, ROLES, bind, handoff_ack, mailbox, make_store, owner_plane,
    refusal, replacement_request, request, snapshot,
)


TARGET = "alpha/orchestrator"
SENDER = {"from": TARGET, "host": "test-host", "session": "replacement-1", "binding_generation": 2}


def receipt(kind, generation=2):
    row = {"endpoint": TARGET, "host": "test-host", "session": "replacement-" + str(generation - 1),
           "generation": generation, "message_ids": ["message"]}
    if kind == "wakes":
        row.update(wake_id="wake-" + str(generation), state="started")
    return row


@pytest.fixture
def delivery_box(tmp_path):
    ticks = count()
    with mailbox(make_store(tmp_path), clock=lambda: NOW + timedelta(seconds=next(ticks))) as box:
        bind(box, "alpha/front-door")
        bind(box, TARGET)
        binding = box.bind({**replacement_request(tmp_path, 1), "endpoint": TARGET})
        box.acknowledge_handoff(handoff_ack(binding))
        box.publish(request())
        box.publish(request("pending"))
        yield box


def seed(box, directory):
    for kind in ("reads", "wakes"):
        box.write_delivery_receipt(directory, kind, receipt(kind))


def operations(box, directory):
    current = box.current_binding(TARGET)
    draft = {"endpoint": TARGET, "host": "test-host", "session": "next",
             "outgoing_stopped": True, "delivery_dir": str(directory)}
    return {
        "endpoint": lambda: box.delivery(directory, endpoint=TARGET),
        "message": lambda: box.delivery(directory, message_id="message"),
        "all": lambda: box.delivery(directory),
        "draft": lambda: box.draft_handoff(draft),
        "status": box.status,
        "ready": lambda: box.ready(current),
        "inbox": lambda: box.inbox(TARGET),
        "view": lambda: box.binding_view(TARGET),
        "receipts": lambda: box.delivery_receipts(directory, "reads", TARGET, box.messages()),
        "seen": lambda: box.record_read(directory, SENDER, ["message"]),
        "new": lambda: box.record_read(directory, SENDER, ["pending"]),
        "reads": lambda: box.write_delivery_receipt(directory, "reads", receipt("reads")),
        "wakes": lambda: box.write_delivery_receipt(directory, "wakes", receipt("wakes")),
    }


def count_reads(box, monkeypatch):
    counts = Counter()
    original = Store.read

    def read(self, path, **kwargs):
        if box.root / "bindings" in path.parents and path.suffix == ".json":
            counts[str(path.relative_to(box.root / "bindings"))] += 1
        return original(self, path, **kwargs)

    monkeypatch.setattr(Store, "read", read)
    return counts


def test_each_view_reads_each_binding_once_per_call(delivery_box, tmp_path, monkeypatch):
    box, directory = delivery_box, tmp_path / "delivery"
    calls = operations(box, directory)
    counts = count_reads(box, monkeypatch)
    observed, expected = {}, {}
    for ledgers in (False, True):
        if ledgers:
            seed(box, directory)
        for name in ("endpoint", "message", "all", "draft", "status", "ready", "inbox", "view", "receipts"):
            for attempt in range(2):
                counts.clear()
                result = calls[name]()
                key = (ledgers, name, attempt)
                observed[key] = dict(counts)
                expected[key] = {TARGET + "/000001.json": 1, TARGET + "/000002.json": 1}
                if name in ("all", "status"):
                    expected[key]["alpha/front-door/000001.json"] = 1
                if name == "receipts" and not ledgers:
                    expected[key] = {}
                if name == "draft":
                    assert result["checkpoint"]["pending_message_ids"] == (["pending"] if ledgers else ["message", "pending"])
                if name == "all":
                    assert result["endpoints"]["alpha/root"]["binding"] is None
                    assert result["endpoints"][TARGET]["binding"]["ready"] is True
                if name == "message":
                    assert result["message"]["state"] == ("read" if ledgers else "published")
    print(observed)
    assert observed == expected


@pytest.mark.parametrize("first", ["record", "write"])
def test_writes_and_duplicate_reads_validate_once(delivery_box, tmp_path, monkeypatch, first):
    box, directory = delivery_box, tmp_path / "delivery"
    calls = operations(box, directory)
    counts = count_reads(box, monkeypatch)
    observed = {}
    for index, name in enumerate(["seen" if first == "record" else "reads", "wakes", "new", "seen", "reads", "wakes"]):
        folder = directory / ("wakes" if name == "wakes" else "reads") / TARGET
        before = set(folder.glob("*.json"))
        counts.clear()
        calls[name]()
        observed[index, name] = dict(counts)
        after = set(folder.glob("*.json"))
        assert before <= after and len(after - before) == (0 if index and name == "seen" else 1)
    print(observed)
    assert all(row == {TARGET + "/000001.json": 1, TARGET + "/000002.json": 1} for row in observed.values())


@pytest.mark.parametrize("window", ["binding", "receipt"])
def test_delivery_during_rebind(delivery_box, tmp_path, monkeypatch, window):
    box, directory = delivery_box, tmp_path / "delivery"
    seed(box, directory)
    trigger = (box.root / "bindings" / TARGET / "000002.json" if window == "binding"
               else next((directory / "reads" / TARGET).glob("*.json")))
    original, changed = Store.read, []

    def read(self, path, **kwargs):
        raw = original(self, path, **kwargs)
        if path == trigger and not changed:
            changed.append(True)
            with mailbox(box.root, clock=box.clock) as writer:
                writer.bind({**replacement_request(tmp_path, 2), "endpoint": TARGET})
                for kind in ("reads", "wakes"):
                    writer.write_delivery_receipt(directory, kind, receipt(kind, 3))
        return raw

    monkeypatch.setattr(Store, "read", read)
    box.delivery(directory, endpoint=TARGET)
    assert changed == [True]
    summary = box.delivery(directory, endpoint=TARGET)["endpoints"][TARGET]
    assert summary["binding"]["generation"] == 3
    assert summary["last_wake"]["wake_id"] == "wake-3"


def test_empty_history_never_authorizes_receipts(delivery_box, tmp_path):
    box, directory = delivery_box, tmp_path / "delivery"
    calls = operations(box, directory)
    folder, held = box.root / "bindings" / TARGET, tmp_path / "held"
    folder.rename(held)
    before = snapshot(tmp_path)
    for _ in range(2):
        for name in ("endpoint", "all"):
            assert calls[name]()["endpoints"][TARGET]["binding"] is None
        assert calls["status"]()["bindings"][TARGET] is None
        assert calls["message"]()["message"]["state"] == "published"
        for name in ("draft", "ready", "new", "seen", "reads", "wakes"):
            with refusal("binding" if name in ("new", "seen") else "invalid_record"):
                calls[name]()
    assert snapshot(tmp_path) == before
    held.rename(folder)
    for call in calls.values():
        call()


def test_read_permission_does_not_grant_publication(delivery_box, tmp_path):
    directory = tmp_path / "delivery"
    seed(delivery_box, directory)
    roles = RoleTables(writes={"reader": {"record_read"}})
    with mailbox(delivery_box.root, roles=roles, caller_role="reader") as reader:
        before = snapshot(directory)
        with refusal("unauthorized"):
            reader.record_read(directory, SENDER, ["pending"])
        reader.record_read(directory, SENDER, ["message"])
        assert snapshot(directory) == before
        delivery_box.record_read(directory, SENDER, ["pending"])
        reader.record_read(directory, SENDER, ["pending"])


@pytest.mark.parametrize("damage,reason", [
    ("binding", "unknown_host"), ("receipt", "invalid_record"), ("foreign", "invalid_record"),
    ("mode", "unsafe_path"), ("link", "unsafe_path"),
])
def test_single_fault_refuses_only_consumers_then_recovers(delivery_box, tmp_path, damage, reason):
    box, directory = delivery_box, tmp_path / "delivery"
    seed(box, directory)
    calls = operations(box, directory)
    folder = directory / "reads" / TARGET
    path = (box.root / "bindings" / TARGET / "000002.json" if damage == "binding"
            else next(folder.glob("*.json")))
    raw, mode = path.read_bytes(), folder.stat().st_mode
    if damage == "binding":
        path.write_text(json.dumps({**json.loads(raw), "host": "unknown"}))
    elif damage == "receipt":
        path.write_bytes(b"{}")
    elif damage == "foreign":
        (folder / "foreign").touch()
    elif damage == "mode":
        folder.chmod(0o777)
    else:
        symlink_or_skip(path, folder / "link.json")
    for name, call in calls.items():
        if damage != "binding" and name in ("status", "ready", "inbox", "view", "wakes"):
            call()
        else:
            before = snapshot(tmp_path)
            with refusal(reason):
                call()
            assert snapshot(tmp_path) == before
    if damage in ("foreign", "link"):
        (folder / ("foreign" if damage == "foreign" else "link.json")).unlink()
    elif damage == "mode":
        folder.chmod(mode)
    else:
        path.write_bytes(raw)
    for call in calls.values():
        call()


@pytest.mark.parametrize("damage,reason", [("missing", "missing"), ("malformed", "invalid_record")])
def test_failed_constructor_closes_owned_store_once(tmp_path, monkeypatch, damage, reason):
    root = make_store(tmp_path)
    path = root / "manifest.json"
    raw = path.read_bytes()
    original, closed = Store.close, []

    def close(self):
        closed.append(self)
        original(self)

    monkeypatch.setattr(Store, "close", close)
    if damage == "missing":
        path.unlink()
    else:
        path.write_bytes(b"{")
    with refusal(reason):
        mailbox(root)
    assert len(closed) == 1
    path.write_bytes(raw)
    with mailbox(root) as box:
        assert box.status()["messages"] == 0
    assert len(closed) == 2 and closed[-1] is box.store
    box.close()
    with refusal("closed"):
        box.status()


def test_constructor_does_not_refresh_before_subclass_pin(tmp_path):
    class PinnedMailbox(Mailbox):
        def __init__(self, root):
            super().__init__(root, roles=ROLES, hosts=HOSTS, caller_role="owner", clock=lambda: NOW)
            self.pin = self.manifest

        def refresh(self):
            super().refresh()
            assert self.manifest == self.pin

    with PinnedMailbox(make_store(tmp_path)) as box:
        bind(box, "alpha/front-door")
        assert box.fence(request())["generation"] == 1
