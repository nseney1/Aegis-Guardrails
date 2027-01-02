# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Capacity decisions keep reliable limits separate from measurement gaps."""
from copy import deepcopy
from datetime import datetime, timezone

import pytest

from aegis_core.primitives import utc_stamp
from aegis_core.team_profile_schema import MAX_ROUTE_TIMESTAMP


NOW = int(datetime(2026, 1, 31, 21, tzinfo=timezone.utc).timestamp())
PLAN = {"usage_source": "subscription-window"}
PAID = {"usage_source": "credits"}
WRITER, VOTE, FLEX = "hold_pct", "route_pct", "flex_route_pct"


def row(share, offset=60):
    return {"used_pct": share, "resets_at": utc_stamp(NOW + offset)}


def check(value, threshold=WRITER, *, now=NOW, policy=PLAN):
    from aegis_core.team_availability import assess

    return assess(policy, (value,), threshold, now)


def test_role_limits_and_latest_blocker():
    for share in (79, 80, 94, 95, 98, 99):
        for key, limit in ((WRITER, 99), (VOTE, 95), (FLEX, 80)):
            answer = check({"window": row(share)}, key)
            assert answer["held"] is (share >= limit)
            assert answer["reason"] == ("limit" if share >= limit else "available")
            assert answer["headroom"]["window"]["remaining_pct"] == max(0, limit - share)
    policy = {**PLAN, "window_thresholds": {"1w": {WRITER: 75}}}
    for short in (1, 100):
        windows = {"5h": row(short), "7d": row(75, 120)}
        for order in (windows, dict(reversed(list(windows.items())))):
            answer = check({"windows": order}, policy=policy)
            assert answer["until"] == NOW + 120 and answer["reason"] == "limit"
            assert answer["headroom"]["windows"]["7d"]["remaining_pct"] == 0
            assert answer["gaps"] == []


def test_absent_and_invalid_requests():
    from aegis_core.team_availability import assess

    single = {"window": row(100)}
    for value in (None, [], {}, {**single, "windows": {}}, {"credits_left": 1}, {**single, 1: 2},
                  {**single, **dict.fromkeys(map(str, range(16)))}, {"windows": {}},
                  {"windows": {f"{i}h": row(1) for i in range(1, 10)}}, {"window": {"used_pct": False}}):
        answer = check(value)
        assert answer["gaps"] == ["absent"] and answer["since"] == NOW
        assert answer["last"] == {} and answer["observed_at"] is answer["current"] is None
    assert assess({}, (), FLEX, NOW)["reason"] == "unknown"
    assert check(single, policy=PAID)["reason"] == "policy"
    for readings, key in (([], FLEX), ((single,) * 33, FLEX), ((), "bad"), ((), [])):
        with pytest.raises(ValueError, match="^invalid capacity request$"):
            assess(PLAN, readings, key, NOW)
    for clock in (-1, False, 1.0, MAX_ROUTE_TIMESTAMP + 1):
        with pytest.raises(ValueError, match="^invalid capacity clock$"):
            assess(PLAN, (), FLEX, clock)


def test_damaged_neighbors_do_not_clear_limits():
    good = {"7d": row(100)}
    bad = [{"5h": row(v)} for v in (-1, 101, True, float("nan"), float("inf"), "private", 10**400)]
    for extra in [*bad, {"private": row(100)}, {"5h": None}]:
        answer = check({"windows": {**good, **extra}})
        assert answer["reason"] == "limit" and answer["gaps"] == ["damaged"]
        assert answer["last"] == answer["current"] == {"windows": good}
        assert "private" not in repr(answer)
    for share in (1, 100):
        reading = {"windows": {"7d": row(share)}}
        bad_times = [{"observed_at": t} for t in (NOW + 61, -1, True, 1.0, "private")]
        for bad_field in [*bad_times, {"private": 1}, {"tokens": 10**15 + 1}, {"runs": False}]:
            answer = check({**reading, **bad_field})
            assert answer["reason"] == ("limit" if share == 100 else "unknown")
            assert answer["last"] == reading and answer["gaps"] == ["damaged"]
            assert answer["since"] == answer["observed_at"] == NOW
        for skew in (1, 60):
            answer = check({**reading, "observed_at": NOW + skew})
            assert answer["observed_at"] == NOW and not answer["gaps"]


def test_uncertain_resets_still_hold():
    valid = {"observed_at": NOW, "windows": {"5h": row(99, 18060)}}
    assert check(valid)["until"] == NOW + 18060
    for reset in (utc_stamp(NOW + 18061), utc_stamp(NOW - 1), None, False, utc_stamp(NOW).lower(),
                  utc_stamp(NOW) + "\n", "x" * 5000, "private", ""):
        for share, role, reason in ((99, WRITER, "uncertain"), (98, WRITER, "unknown"), (98, VOTE, "uncertain")):
            reading = {"used_pct": share}
            if reset != "":
                reading["resets_at"] = reset
            answer = check({"windows": {"5h": reading}, "observed_at": NOW}, role,
                           policy={**PLAN, "window_thresholds": {"300m": {}}})
            assert answer["reason"] == reason and answer["held"] is (reason == "uncertain")
            assert answer["current"] is answer["headroom"] is answer["until"] is None
            assert answer["gaps"] == ["uncertain"] and answer["missing"] == []
            assert answer["last"]["windows"]["5h"]["resets_at"] is None
            assert "private" not in repr(answer)


def test_reset_boundary():
    for value in ({"window": row(100)}, {"windows": {"5h": row(100)}}):
        for offset, reason in ((59, "limit"), (60, "unknown"), (61, "unknown")):
            answer = check(value, now=NOW + offset)
            assert answer["reason"] == reason and answer["last"] == value
            if offset >= 60:
                assert answer["since"] == NOW + 60 and answer["gaps"] == ["ended"]
                assert answer["current"] is None
    policy = {**PLAN, "window_thresholds": {"300m": {}, "7d": {}}}
    answer = check({"windows": {"5h": row(100, -5), "1d": row(1)}}, policy=policy)
    assert answer["ended"] == ["5h"] and answer["missing"] == ["7d"]
    assert answer["since"] == NOW - 5 and answer["gaps"] == ["missing"]
    assert answer["current"] == {"windows": {"1d": row(1)}}


def test_calendar_reset_bounds():
    for second, reason in (("00", "limit"), ("01", "uncertain")):
        monthly = {"used_pct": 100, "resets_at": "2026-02-28T21:01:" + second + "Z"}
        assert check({"windows": {"1mo": monthly}})["reason"] == reason
    far = {"used_pct": 100, "resets_at": "9999-12-31T23:59:59Z"}
    for label in ("99999999mo", "1mo"):
        answer = check({"windows": {label: far}}, now=MAX_ROUTE_TIMESTAMP - 1)
        assert answer["until"] == MAX_ROUTE_TIMESTAMP


def test_age_boundary():
    for age in (9, 10, 11):
        for used in (1, 100):
            reading = {"window": row(used), "observed_at": NOW}
            answer = check(reading, policy={**PLAN, "fresh_s": 10}, now=NOW + age)
            assert answer["reason"] == ("limit" if used == 100 else "unknown" if age == 11 else "available")
            assert answer["since"] == (NOW + 11 if age == 11 else None)
            assert answer["gaps"] == (["old"] if age == 11 else [])
            assert (answer["current"] is None) == (age == 11)


def test_paid_balances():
    for balance in (0, 0.0, 1, -1, True, float("nan"), 10**400):
        answer = check({"credits_left": balance}, policy=PAID)
        positive = type(balance) is int and balance == 1
        assert answer["reason"] == ("available" if positive else "credits" if balance == 0 else "policy")
        assert answer["held"] is not positive
    for reading in ({}, {"credits_left": 1, "observed_at": NOW - 1801},
                    {"credits_left": 5, "observed_at": NOW + 61}):
        answer = check(reading, policy=PAID)
        assert answer["reason"] == "policy" and answer["held"] and answer["current"] is None
    for strict in (False, True):
        for balance in (0, 5):
            answer = check({"credits_left": balance, "tokens": -1}, policy={**PAID, "hold_unknown": strict})
            assert answer["reason"] == ("credits" if not balance else "policy" if strict else "unknown")
            assert answer["held"] is (strict or not balance)
            assert answer["gaps"] == ["damaged"] and answer["current"] is None


def test_answers_are_independent_and_clean():
    value = {"windows": {"5h": {**row(13), "note": "private"}}, "tokens": 0, "runs": 10**15}
    before = deepcopy(value)
    answer = check(value)
    assert "private" not in repr(answer)
    expected = deepcopy(answer)
    for key in ("current", "last", "headroom"):
        answer[key]["windows"]["5h"].clear()
    assert value == before and check(value) == expected


def pair(first, second, threshold=WRITER, *, policy=PLAN, now=NOW):
    from aegis_core.team_availability import assess

    answer = assess(policy, (first, second), threshold, now)
    assert answer == assess(policy, (second, first), threshold, now)
    return answer


def report(name, share, observed=NOW, offset=60):
    return {"windows": {name: row(share, offset)}, "observed_at": observed}


def test_report_bounds_and_retry():
    from aegis_core.team_availability import assess

    for policy, value in ((PLAN, report("5h", 100)), (PAID, {"credits_left": 0}), ({}, {})):
        for role in (WRITER, VOTE, FLEX):
            with pytest.raises(ValueError, match="^invalid capacity request$"):
                assess(policy, (value,) * 33, role, False)
            assert assess(policy, (), role, NOW) == check(None, role, policy=policy)
            for size in (2, 32):
                assert assess(policy, (value,) * size, role, NOW) == check(value, role, policy=policy)


def test_independent_labels_and_replacement():
    short = report("5h", 100, NOW - 1)
    week = report("7d", 10, offset=120)
    answer = pair(short, week, VOTE)
    assert answer["reason"] == "limit" and answer["until"] == NOW + 60
    assert answer["observed_at"] == NOW and answer["current"] == answer["last"] == {
        "windows": {"5h": row(100), "7d": row(10, 120)}}
    low = report("5h", 10)
    assert pair(short, low, VOTE) == check(low, VOTE)
    policy = {**PLAN, "window_thresholds": {"5h": {VOTE: 75}}}
    answer = pair(report("5h", 75, NOW - 1), report("300m", 10), VOTE, policy=policy)
    assert answer["reason"] == "limit" and set(answer["last"]["windows"]) == {"5h", "300m"}
    assert answer["headroom"]["windows"]["300m"]["remaining_pct"] == 65


def test_whole_row_ties():
    ended, active, full = row(100, 0), row(99, 90), row(100, 30)
    uncertain = {"used_pct": 99}
    for winner, loser in ((active, ended), (full, active), (active, row(99, 30)),
                          (uncertain, active), (uncertain, ended), (full, uncertain)):
        value = {"window": winner}
        answer = pair(value, {"window": loser})
        assert answer == check(value)
        if winner is uncertain:
            assert answer["until"] is answer["current"] is None and answer["reason"] == "uncertain"
        if winner is full:
            assert answer["until"] == NOW + 30


def test_independent_ages_and_damaged_clocks():
    policy = {**PLAN, "fresh_s": 10}
    week = report("7d", 10, NOW + 11)
    for share in (1, 100):
        for strict in (False, True):
            answer = pair(report("5h", share), week, now=NOW + 11, policy={**policy, "hold_unknown": strict})
            assert answer["reason"] == ("limit" if share == 100 else "policy" if strict else "unknown")
            assert answer["until"] == (NOW + 60 if share == 100 else None)
            assert answer["since"] == NOW + 11 and answer["gaps"] == ["old"]
            assert answer["current"] == {"windows": week["windows"]}
            assert set(answer["headroom"]["windows"]) == {"7d"}
    low = report("5h", 1)
    for old in (report("5h", 100, NOW - 11), {"windows": {"5h": {"used_pct": 100}}, "observed_at": NOW - 1}):
        assert pair(old, low, policy=policy) == check(low, policy=policy)
    for bad, good in ((1, 100), (100, 1)):
        answer = pair(report("5h", bad, NOW + 61), report("5h", good, NOW - 1))
        assert answer["reason"] == "limit" and answer["gaps"] == ["damaged"]
        assert answer["observed_at"] == (NOW if bad == 100 else NOW - 1)
    answer = pair(report("5h", 1, NOW - 2, 18059), report("7d", 10))
    assert answer["gaps"] == ["uncertain"] and answer["since"] == NOW - 2


def test_combined_evidence_and_isolation():
    eight = {"windows": {f"{i}h": row(1) for i in range(1, 9)}}
    week = report("7d", 100)
    before = deepcopy((eight, week))
    answer = pair(eight, week)
    assert len(answer["last"]["windows"]) == 9 and answer["reason"] == "limit"
    expected = deepcopy(answer)
    for key in ("last", "current", "headroom"):
        answer[key]["windows"]["7d"].clear()
    assert (eight, week) == before and pair(eight, week) == expected
    legacy = {"window": row(100)}
    named = {"windows": {"5h": row(10)}}
    mixed = pair(legacy, named)
    assert mixed["last"] == mixed["current"] == {**legacy, **named}
    assert set(mixed["headroom"]) == {"window", "windows"} and mixed["reason"] == "limit"
    ended = pair({"window": row(100, -2)}, {"windows": {"5h": row(100, -1)}})
    assert ended["ended"] == ["5h"] and ended["gaps"] == ["ended"] and not ended["held"]
    policy = {**PLAN, "window_thresholds": {"300m": {}, "7d": {}}}
    assert pair(named, week, policy=policy)["gaps"] == []
    answer = pair(legacy, report("5h", 1, NOW - 5), policy=policy)
    assert answer["missing"] == ["7d"] and answer["since"] == NOW - 5
    for missing in (None, {"windows": {"private": row(100)}}, {"windows": {**eight["windows"], "7d": row(1)}}):
        answer = pair(week, missing)
        assert answer["gaps"] == ["absent"] and answer["since"] == NOW and answer["reason"] == "limit"
        assert "private" not in repr(answer)
    damaged = {"windows": {"private": row(0), "5h": row(10)}, "observed_at": NOW - 5}
    answer = pair(damaged, week)
    assert answer["gaps"] == ["damaged"] and answer["since"] == NOW - 5
    assert "private" not in repr(answer) and answer["current"]["windows"]["5h"] == row(10)


def test_consensus_counters_and_paid_winner():
    positive, zero = {"credits_left": 2}, {"credits_left": 0}
    for policy, value in ((PLAN, report("5h", 10)), (PAID, positive)):
        first = {**value, "runs": 1, "tokens": 3}
        for fields in ({"tokens": 4}, {}, {"tokens": True}):
            answer = pair(first, {**value, "runs": 1, **fields}, policy=policy)
            assert answer["last"]["runs"] == 1 and "tokens" not in answer["last"]
            assert answer["gaps"] == (["damaged"] if fields.get("tokens") is True else [])
    assert pair(positive, {**zero, "observed_at": NOW - 1}, policy=PAID) == check(positive, policy=PAID)
    assert pair(positive, zero, policy=PAID) == check(zero, policy=PAID)
    assert pair(positive, {}, policy=PAID) == check(positive, policy=PAID)
    assert pair(None, {"credits_left": False}, policy=PAID) == check(None, policy=PAID)
    invalid = {"credits_left": 1, "observed_at": -1}
    assert pair(invalid, {**positive, "observed_at": NOW - 1}, policy=PAID) == check(invalid, policy=PAID)
    assert pair(invalid, {"credits_left": 1}, policy=PAID)["reason"] == "policy"
    for strict in (False, True):
        policy = {**PAID, "fresh_s": 10, "hold_unknown": strict}
        old = pair({**positive, "observed_at": NOW}, {**zero, "observed_at": NOW - 1}, policy=policy, now=NOW + 11)
        assert old["reason"] == "policy" and old["current"] is None and old["last"] == positive
        value = {"credits_left": 4}
        answer = pair(value, {**value, "tokens": -1}, policy=policy)
        assert answer["reason"] == ("policy" if strict else "unknown") and answer["held"] is strict
        assert answer["gaps"] == ["damaged"] and answer["current"] is None
        bad = {**zero, "observed_at": NOW - 5, "private": 1}
        answer = pair(bad, positive, policy=policy)
        assert answer["since"] == NOW - 5 and answer["current"] is None and "private" not in repr(answer)


def test_concurrent_assessments_share_one_sample():
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from aegis_core import team_hosts, team_profile
    from tests.unit.core.test_team_route_policy import document

    usage = {"windows": {"5h": row(20), "7d": row(100)}}
    adapter = team_hosts.FakeUsageAdapter({"birch": usage})
    service = team_hosts.HostCapacity(team_profile.resolve(repo=document()), adapter=adapter,
                                      now=datetime.fromtimestamp(NOW, timezone.utc))
    barrier = Barrier(2, timeout=10)

    def read():
        barrier.wait()
        return service.assessment("birch", VOTE)

    with ThreadPoolExecutor(max_workers=2) as pool:
        calls = [pool.submit(read) for _ in range(2)]
        first, second = [call.result(timeout=15) for call in calls]
    assert first == second and first["reason"] == "limit"
    first["last"].clear()
    assert second["last"] == usage and service.assessment("birch", VOTE) == second
    assert adapter.calls == [("birch", "subscription-window")]



@pytest.mark.parametrize("threshold", [WRITER, VOTE, FLEX])
def test_scoped_meters(threshold):
    from aegis_core.team_host_state import evaluate_state
    from tests.unit.core.test_team_host_state import bindings

    rules = [{"window": "300m", "model": "A", "thresholds": {"hold_pct": 60}},
             {"window": "5h", "group": "scout", "thresholds": {"hold_pct": 70}},
             {"window": "7d", "group": "coding", "thresholds": {}}]
    plan = dict(PLAN, scoped_thresholds=rules, hold_unknown=True, thresholds={"hold_pct": 20})

    def evaluate(rows, policy=plan, readings=(), **kwargs):
        state = {"source": "reader", "observed_at": NOW, "windows": rows}
        return evaluate_state(state, policy, model="A.alt", group=None, now=NOW, readings=readings,
                              threshold=threshold, bindings=bindings("local"), **kwargs)

    model = dict(row(59), model="A", window="5h", observed_at=NOW)
    group = dict(row(69), group="scout", window="5h", observed_at=NOW - 1)
    other = dict(row(100), model="B", window="5h", observed_at=NOW)
    full = dict(model, model="A.alt", used_pct=60)
    for rows in ([group, model, other], [other, model, group]):
        result = evaluate(rows)
        assert not result["held"] and result["reason"] == "available" and result["usage"]["held"]
        assert result["scoped"] == [
            {"group": "scout", "answer": check(report("5h", 69, NOW - 1), threshold,
                policy=dict(PLAN, window_thresholds={"5h": rules[1]["thresholds"]}))},
            {"model": "A", "answer": check(report("5h", 59), threshold,
                policy=dict(PLAN, window_thresholds={"300m": rules[0]["thresholds"]}))}]
        for tied in ([full, *rows], [*rows, full]):
            answer = evaluate(tied)
            assert answer["reason"] == "limit" and answer["until"] == NOW + 60
            assert answer["scoped"][1]["answer"]["last"] == {"windows": {"5h": row(60)}}
            week = (report("7d", 100, offset=120),)
            assert evaluate(tied, readings=week)["until"] == NOW + 120
            assert evaluate([*tied, dict(group, used_pct=100, resets_at="bad")],
                            readings=week)["reason"] == "uncertain"
    assert evaluate([model])["reason"] == "policy"
    assert evaluate([model, group], dict(plan, window_thresholds={"5h": {}}))["reason"] == "policy"
    assert evaluate([model, group], dict(plan, window_thresholds={"5h": {}}),
                    readings=({"window": row(1)},))["reason"] == "available"
    unknown = evaluate([model, group, dict(model, model="unknown", used_pct=20)])
    assert unknown["reason"] == "limit" and unknown["scoped"][-1]["model"] == "unknown"
    assert evaluate([model, group], dict(plan, fresh_s=1, hold_unknown=False),
                    readings=(None,))["reason"] == "unknown"
    for policy, readings, reason in ((PAID, (), "policy"), (PAID, ({"credits_left": 0},), "credits"),
                                     (PAID, ({"credits_left": 1},), "available"), ({}, (), "unknown")):
        result = evaluate([full], dict(policy, scoped_thresholds=rules), readings)
        assert result["reason"] == reason and result["scoped"] == []


@pytest.mark.parametrize("key", [WRITER, VOTE, FLEX])
def test_global_parity(key):
    from aegis_core.team_availability import assess
    from aegis_core.team_host_state import evaluate_state

    for policy in ({}, PLAN, PAID, dict(PLAN, hold_unknown=True)):
        for readings in ((), (None,), (report("5h", 96),), ({"credits_left": 0},), ({"window": row(70)},)):
            expected = assess(policy, readings, key, NOW)
            result = evaluate_state(None, policy, model=None, group=None, now=NOW, readings=readings, threshold=key)
            assert result["usage"] == expected and result["scoped"] == []
            for field in ("held", "reason", "since", "until"):
                assert result[field] == expected[field]


def test_meter_sorting_and_missing_rules():
    from aegis_core.team_host_state import evaluate_state

    rules = [{"window": "5h", "group": "group" + str(i), "thresholds": {}} for i in reversed(range(8))]
    bindings = tuple({"class": r["group"], "model": "base" + str(i), "levels": {"light": "low"},
                      "admission": {"light": "admitted"}} for i, r in enumerate(rules))
    policy = dict(PLAN, scoped_thresholds=rules, hold_unknown=True)
    rows = [dict(row(30), model="m" + str(i), observed_at=NOW, window="1h") for i in reversed(range(8))]
    state = {"source": "reader", "observed_at": NOW, "windows": rows}
    result = evaluate_state(state, policy, model=None, group=None, now=NOW, bindings=bindings)
    assert result["reason"] == "policy" and result["since"] == NOW
    assert [r["group"] for r in result["scoped"][:8]] == sorted(r["group"] for r in rules)
    assert [r["model"] for r in result["scoped"][8:]] == sorted(r["model"] for r in rows)
    assert all(r["answer"]["gaps"] == ["absent"] for r in result["scoped"][:8])
    assert all(r["answer"]["reason"] == "available" for r in result["scoped"][8:])
