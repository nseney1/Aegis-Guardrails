# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Transition evidence through the public comparison and producer surfaces."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json

from aegis_core import events, team_landing, team_queue
from aegis_core.team_transition_observer import observe
from tests.unit.core.test_team_queue import add, claim, make_store


def test_real_queue_and_landing(make_store):
    root = make_store
    prior = add(root)
    add(root, "TWO", paths=["other/**"])
    assert claim(root, prior)["status"] == "done"
    request = dict(operation_id="land", subject="ONE", expected_old="old", expected_new="new")
    reservation = team_landing.reserve(root, expect=team_landing.status(root)["revision"], request=request)
    observed = dict(outcome="done", effect_ids={"after_oid": "a" * 40}, resume_argv=["status"])
    assert team_landing.finalize(root, reservation=reservation["intent"], observation=observed)["status"] == "done"
    audit = team_queue.audit(root, now=102)
    source = events.read(root, "lease_claimed")
    assert [r["result"] for r in source.rows] == ["queue_add", "queue_add", "queue_claim"]

    report = observe(dict(audit=audit, source=source, landing=team_landing.status(root)))
    one, two, receipt = report["rows"]
    assert [(r["subject"], r["comparison"], r["event_indices"]) for r in (one, two)] == [
        ("ONE", "match", [2]), ("TWO", "match", [1])]
    assert (one["action"], one["from_revision"], one["ts"]) == ("claim", prior, source.rows[2]["ts"])
    assert receipt == dict(kind="landing", source="landing", index=0, operation_id="land",
                           subject="ONE", before_revision="0" * 64, after_revision=f"{2:064x}",
                           outcome="done", effect_ids=observed["effect_ids"], unresolved=False)


def rev(number):
    return f"{number:064x}"


def item(name="one", state="claimed", **fields):
    retained = state != "queued"
    return {**dict(id=name, revision=rev(2), state=state, lane="alpha" if retained else None,
                   expires_at=120 if retained else None, lease_expired=False), **fields}


def metric(name="one", action="claim", **fields):
    target = {"claim": "claimed", "done": "done"}.get(action, "queued")
    prior = {"claim": "queued", "add": None}.get(action, "claimed")
    detail = dict(item_id=name, queue=True, action=action, from_state=prior, to_state=target,
                  from_revision=rev(1) if prior else None, to_revision=rev(2), lane="alpha")
    if action != "unclaim":
        detail.update(to_holder="alpha" if target == "claimed" else None,
                      expires_at=120 if target == "claimed" else None)
    return dict(v=1, ts="2026-01-01T00:00:00Z", event="lease_claimed", result="queue_" + action,
                detail={**detail, **fields})


def receipt(start=0, **fields):
    return {**dict(operation_id="op", subject="one", before_revision=rev(start),
                   after_revision=rev(start + 2), outcome="done", effect_ids={"journal_request_id": "req"}), **fields}


def snapshot():
    audit = dict(schema="aegis.team.queue.audit/v1", status="done", refused=False, items=[item()], findings=[])
    landing = dict(status="status", refused=False, revision=rev(2), checkpoint=None, intent=None, receipts=[receipt()])
    return dict(audit=audit, landing=landing, source=events.EventsRead([metric()]))


def test_missing_duplicate_mismatch():
    old = metric(action="add", to_revision=rev(1))
    for extra, expected, indices in [
        ([], "missing", []), ([metric(), metric()], "duplicate", [1, 2]),
        ([metric(to_holder="beta")], "mismatch", [1]), ([metric(expires_at=121)], "mismatch", [1]),
        ([metric(action="release")], "mismatch", [1]),
    ]:
        report = observe(dict(snapshot(), source=events.EventsRead([old] + extra)))
        row = report["rows"][0]
        assert (row["comparison"], row["event_indices"]) == (expected, indices)
        assert [row[k] for k in ("action", "from_revision", "ts")] == (
            [extra[0]["detail"]["action"], rev(1), extra[0]["ts"]] if len(indices) == 1 else [None] * 3)
        gap = report["gaps"][0]
        assert (gap["source"], gap["index"], gap["reason"]) == ("audit", 0, "event_" + expected)


def test_stored_state_and_history():
    data = snapshot()
    data["audit"]["items"] += [item("two", "queued"), item("three", "queued"), item("four", "done")]
    data["audit"]["items"][0].update(state="queued", lease_expired=True)
    data["source"] = events.EventsRead([
        metric(from_state="claimed"), metric("two", "release"), metric("three", "unclaim"),
        metric("four", "done"), metric("gone", "done"), dict(metric(), result="queue_compact"),
        dict(metric(), result="claimed", detail={})])
    report = observe(data)
    assert [r["comparison"] for r in report["rows"] if r["kind"] == "queue"] == ["match"] * 4
    assert report["rows"][0]["lease_expired"] and report["rows"][0]["state"] == "queued"
    assert [(g["index"], g["reason"]) for g in report["gaps"] if g["source"] in ("source", "audit")] == [
        (2, "unclaim_fields_unavailable")]


def test_isolated_records():
    data = snapshot()
    deep = []
    for _ in range(3000):
        deep = [deep]
    data["audit"]["items"].append(item("two"))
    good = dict(item_id="two", code="LANE-NO-LEASE", reason="lane_no_lease")
    data["audit"]["findings"] = [good, dict(good, reason="raw diagnostic"), good,
                                 dict(good, item_id="gone"), dict(good, code="OTHER")]
    damaged = [dict(metric(), detail=None), metric(item_id=[]), metric(queue=1), metric(from_state=None),
               metric(from_revision=[]), metric(to_revision="a" * 65), metric(to_holder="bad\n"),
               metric(expires_at=True), dict(metric(), v=True), dict(metric(), ts="X" * 5000),
               dict(metric(), event="scan_gate"), dict(metric(), result="queue_add"), None]
    data["source"] = events.EventsRead([metric(ignored=deep), *damaged, metric("two")])
    report = observe(data)
    first, second = report["rows"][:2]
    assert [first["comparison"], second["comparison"]] == ["match", "match"]
    assert second["event_indices"] == [len(damaged) + 1]
    assert second["findings"] == [dict(index=i, code=code, reason=good["reason"])
                                  for i, code in [(0, good["code"]), (4, "OTHER")]]
    assert [(g["source"], g["index"], g["reason"]) for g in report["gaps"]
            if g["source"] in ("source", "findings")] == [
        *(("source", i, "malformed_record") for i in range(1, len(damaged) + 1)),
        ("findings", 1, "malformed_record"), ("findings", 3, "finding_unpaired")]
    assert all(g["next_action"] for g in report["gaps"])
    assert "diagnostic" not in json.dumps(report)
    assert observe(data) == report


def refusal(report, reason="shared_evidence"):
    assert report == dict(refused=True, reason=reason, next_action=report["next_action"], rows=[], gaps=[],
                          source_cursor=None, capacity=dict(state="unknown", free_bytes=None, floor_mib=None))
    assert report["next_action"] and "diagnostic" not in report["next_action"]


def test_loss_and_error():
    data = snapshot()
    counts = dict(skipped=1, malformed=2, unknown_version=3, torn_tail=True)
    data["source"] = replace(data["source"], **counts)
    report = observe(data)
    gap = report["gaps"][0]
    assert gap == dict(source="source", index=None, reason="incomplete_source",
                       next_action=gap["next_action"], counts=counts)
    for change in [dict(error="raw diagnostic"), dict(skipped=True), dict(torn_tail=0),
                   dict(malformed=-1), dict(unknown_version=1.0), dict(skipped=1 << 100000)]:
        refusal(observe(dict(data, source=replace(data["source"], **change))))


def test_shared_integrity():
    data = snapshot()
    for change in [dict(refused=True), dict(view="findings"), dict(schema="list"), dict(status="wait"),
                   dict(items=[item(), item()]), dict(items=[item(id=[])]), dict(items=[item(revision=True)]),
                   dict(items=[item(lease_expired=1)]), dict(items=[item(lane=None)]),
                   dict(items=[item(expires_at=True)]), dict(items=[item(state="queued", lane="alpha")])]:
        refusal(observe(dict(data, audit=dict(data["audit"], **change))))
    for change in [dict(refused=True), dict(status="checkpoint"), dict(revision=rev(4)),
                   dict(revision=rev(1)), dict(checkpoint=rev(1)), dict(revision=rev(2**63)),
                   dict(revision=rev(4), receipts=[receipt(), receipt(2)]),
                   dict(revision=rev(4), receipts=[receipt(outcome="unknown"), receipt(2, operation_id="x")])]:
        refusal(observe(dict(data, landing=dict(data["landing"], **change))))
    for change in [dict(before_revision=rev(2)), dict(after_revision=rev(4)), dict(subject="bad\nname"),
                   dict(subject="a" * 129), dict(operation_id=[]), dict(outcome="complete"),
                   dict(effect_ids={"before_oid": "Z" * 40}), dict(effect_ids={"raw": "diagnostic"}),
                   dict(effect_ids={"marker_attempt_id": "id\rnext"})]:
        refusal(observe(dict(data, landing=dict(data["landing"], receipts=[receipt(**change)]))))
    intent = dict(operation_id="next", subject="one", before_revision=rev(2), reservation_revision=rev(3))
    for change in [dict(operation_id="op"), dict(before_revision=rev(0)), dict(reservation_revision=rev(5))]:
        refusal(observe(dict(data, landing=dict(data["landing"], revision=rev(3), intent=dict(intent, **change)))))


def test_cursor_window():
    data = snapshot()
    live = observe(data)["source_cursor"]
    assert live == dict(revision=rev(2), checkpoint=None)
    assert observe(data, dict(live, revision=rev(0)))["source_cursor"] == live
    data["audit"]["items"][0]["revision"] = rev(3)
    assert observe(data, live)["rows"][0]["comparison"] == "missing"
    for bad in [False, {}, dict(live, extra=0), dict(live, revision=rev(3)), dict(live, checkpoint=rev(1)),
                dict(live, checkpoint=True), dict(live, revision=rev(2**63)), dict(live, revision="2")]:
        refusal(observe(data, bad), "cursor_conflict")
    data["landing"].update(revision=rev(514), checkpoint=rev(9), receipts=[receipt(512)])
    cursor = dict(checkpoint=rev(9), revision=rev(512))
    assert observe(data, cursor)["source_cursor"] == dict(cursor, revision=rev(514))
    refusal(observe(data, dict(cursor, revision=rev(511))), "cursor_conflict")
    data["landing"]["receipts"] = [receipt()]
    refusal(observe(data, cursor))


def test_unresolved_and_missing_evidence():
    data = snapshot()
    intent = dict(operation_id="next", subject="next", before_revision=rev(4), reservation_revision=rev(5))
    data["landing"].update(revision=rev(5), intent=intent, receipts=[
        receipt(effect_ids={}), receipt(2, operation_id="second", outcome="unknown")])
    report = observe(data)
    assert set(report) == {"refused", "reason", "next_action", "rows", "gaps", "source_cursor", "capacity"}
    assert report["reason"] == "evidence_gaps" and report["refused"] is False
    queue, done, unknown, pending = report["rows"]
    assert set(queue) == set("kind source index subject revision state lane lease_expired expires_at "
                             "comparison event_indices action from_revision ts findings".split())
    assert not done["unresolved"] and not done["effect_ids"] and unknown["unresolved"]
    assert pending == dict(intent, kind="intent", source="landing", index=None, unresolved=True)
    assert [(g["index"], g["reason"]) for g in report["gaps"] if g["source"] == "landing"] == [
        (0, "effect_ids_missing"), (1, "effect_unresolved"), (None, "intent_pending")]
    assert [g["reason"] for g in report["gaps"] if g["source"] == "observer"] == [
        "event_offset", "workspace_binding", "grant", "original_attempt", "generation", "independent_effect",
        "duty_owner", "due_clear", "verifier_output", "window_forecast", "source_page"]
    intent["subject"] = "one"
    refusal(observe(data))


def test_capacity_and_page():
    data = snapshot()
    full = dict(commit="a" * 40, blob="b" * 40, start_line=1, cut_lines=[], path="hidden", lines=["hidden"])
    for change in [{}, dict(start_line=2), dict(cut_lines=[1]), dict(next_start_line=2)]:
        report = observe(dict(data, page=dict(full, **change)))
        assert report["rows"][-1] == dict(kind="page", source="page", index=None, commit=full["commit"],
                                          blob=full["blob"], partial=bool(change))
        assert "hidden" not in json.dumps(report)
        assert report["gaps"][-1]["reason"] == "window_forecast"
    for page in [False, {}, dict(full, commit="A" * 40), dict(full, blob=rev(1)), dict(full, start_line=True),
                 dict(full, cut_lines=[False]), dict(full, next_start_line="bad")]:
        report = observe(dict(data, page=page))
        assert [(g["source"], g["reason"]) for g in report["gaps"][:2]] == [
            ("disk", "disk_unknown"), ("page", "malformed_record")]
        assert report["gaps"][-1]["reason"] == "window_forecast"
    for state, free in [("healthy", 2**20), ("below_floor", 2**20 - 1)]:
        disk = dict(state=state, free_bytes=free, floor_mib=1)
        report = observe(dict(data, disk=disk))
        assert report["capacity"] == disk
        assert [g["reason"] for g in report["gaps"] if g["source"] == "disk"] == (
            [] if state == "healthy" else ["below_floor"])
        assert report["gaps"][-2]["reason"] == "window_forecast"
    for bad in [None, dict(state="unknown", reason="diagnostic"), dict(disk, free_bytes=True),
                dict(disk, floor_mib=True), dict(disk, state="healthy"), dict(disk, free_bytes=-1)]:
        report = observe(dict(data, disk=bad))
        assert report["capacity"] == dict(state="unknown", free_bytes=None, floor_mib=None)
        assert report["gaps"][0]["reason"] == "disk_unknown"


def test_preflight_and_independent_results():
    data = snapshot()
    data["audit"]["findings"] = [dict(item_id="one", code="A", reason="a")]
    lists = dict(items=data["audit"]["items"], findings=data["audit"]["findings"],
                 receipts=data["landing"]["receipts"], events=data["source"].rows)
    for key, records in lists.items():
        bounded = dict(data, limits={key: 1})
        assert observe(bounded)["refused"] is False
        records.append(None)
        refusal(observe(bounded), "observation_limit")
        refusal(observe(bounded, {}), "cursor_conflict")
        records.pop()
        for limit in [True, 0, -1, 1.0, 257 if key in ("items", "receipts") else 2049]:
            refusal(observe(dict(data, limits={key: limit})), "invalid_limits")
    for bad in [None, [], dict(other=1)]:
        refusal(observe(dict(data, limits=bad), {}), "invalid_limits")
    for bad in [None, {}, dict(data, source={}), dict(data, audit=None), dict(data, landing=False),
                dict(data, source=events.EventsRead(())), dict(data, audit=dict(data["audit"], findings={})),
                dict(data, landing=dict(data["landing"], receipts=()))]:
        refusal(observe(bad))
    refusal(observe(dict(data, source=events.EventsRead([], error="diagnostic")),
                    dict(revision=rev(9), checkpoint=None)))
    data.update(disk=dict(state="healthy", free_bytes=1, floor_mib=0), ignored=object())
    expected = observe(data)
    assert json.loads(json.dumps(expected)) == expected
    with ThreadPoolExecutor(max_workers=2) as pool:
        left, right = [job.result(timeout=10) for job in [pool.submit(observe, data) for _ in range(2)]]
    left["rows"][1]["effect_ids"].clear()
    left["rows"][0]["findings"].clear()
    left["capacity"].clear()
    left["source_cursor"].clear()
    left["gaps"][0].clear()
    assert right == expected == observe(data)
    assert data["landing"]["receipts"][0]["effect_ids"] == {"journal_request_id": "req"}


def test_fixed_fields_do_not_call_input_methods():
    class Invalid:
        def __eq__(self, other):
            raise AssertionError("unexpected comparison")

    bad = Invalid()
    data = snapshot()
    for field in ("schema", "status", "view"):
        refusal(observe(dict(data, audit={**data["audit"], field: bad})))
    refusal(observe(dict(data, landing=dict(data["landing"], status=bad))))
    data["source"] = events.EventsRead([dict(metric(), result=bad), dict(metric(), event=bad),
                                        metric(from_state=bad), metric(to_state=bad), metric(ignored=bad)])
    report = observe(data)
    assert report["rows"][0]["event_indices"] == [4]
    assert [g["index"] for g in report["gaps"] if g["reason"] == "malformed_record"] == list(range(4))
