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
    for readings, key in (([], FLEX), ((single, single), FLEX), ((), "bad"), ((), [])):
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
