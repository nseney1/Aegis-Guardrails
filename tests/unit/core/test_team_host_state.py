# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""One snapshot must retain independent host blockers and bounded evidence."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy

import pytest

from aegis_core import hosts
from aegis_core.team_availability import assess
from aegis_core.team_profile_schema import MAX_ROUTE_TIMESTAMP

NOW = 2000
STATE = {"source": "reader", "observed_at": NOW}
COST = {"amount": 5, "unit": "point", "period_s": 100, "observed_at": NOW - 10, "resets_at": NOW + 90}
CAP = {"unit": "point", "period_s": 100, "amount": 5}
WINDOW = {"window": "1h", "model": "A", "used_pct": 100, "observed_at": NOW}
HOLD = {"cause": "rate_limit", "start": 1, "check": "probe"}
REASONS = ("host_unauthenticated", "rate_limit", "admission_cap", "provider_quota",
           "credits_exhausted", "model_unavailable")
POLICY = {"causes": {cause: {"id": "id." + cause, "match": ["[a].*"], "check": "probe"}
                     for cause in reversed(REASONS)}, "login_action": "open settings"}


def bindings(alias):
    return tuple({"host": alias, "class": group, "model": model, "served_aliases": [model + ".alt"],
                  "levels": {"light": "low"}, "admission": {"light": "admitted"}}
                 for model, group in (("A", "scout"), ("B", "coding")))


def decide(state, policy=None, **kwargs):
    from aegis_core.team_host_state import evaluate_state

    request = {"model": "A", "group": None, "now": NOW, "bindings": bindings("example")}
    return evaluate_state(state, policy or {}, **{**request, **kwargs})


def test_missing_reader():
    from aegis_core.team_host_state import checked_state

    empty = {"source": "unknown", "observed_at": None, "login": "unknown", "paid_fallback": None,
             "offered": None, "holds": [], "windows": [], "cost": None}
    assert checked_state(None, NOW) == checked_state(empty, NOW) == empty
    assert decide(None) == {"held": False, "reason": "unknown", "until": None, "since": NOW,
                            "source": "unknown", "observed_at": None, "age_s": None, "login": "unknown",
                            "warning": None, "cause_id": None, "check": None, "action": None,
                            "usage": assess({}, (), "hold_pct", NOW), "scoped": []}
    for key, value in dict(login="out", paid_fallback=False, offered=[], holds=[HOLD], cost=COST,
                           windows=[WINDOW], observed_at=0).items():
        with pytest.raises(ValueError, match="^invalid_capacity$"):
            checked_state({**empty, key: value}, NOW)


class Text(str):
    pass


class Count(int):
    pass


BAD_TIME = (-1, MAX_ROUTE_TIMESTAMP + 1, True, 1.0, Count(1), "1", None)
BAD_NAME = (False, [], {}, Text("A"), "a\n", "", "é", "x" * 129)
BAD_NUMBER = (-1, True, Count(1), 10**400, float("inf"), float("nan"), None, "0")


@pytest.mark.parametrize("section", ["state", "cost", "hold", "window"])
def test_state_fields(section):
    from aegis_core.team_host_state import checked_state

    row, wrap, faults = {
        "state": (STATE, lambda r: r, {
            "source": (None, "other", "unknown", Text("reader")), "observed_at": (*BAD_TIME, NOW + 61),
            "login": ("other", None, Text("in")), "paid_fallback": (0, 1, "true"),
            "holds": (None, (), [HOLD] * 33), "windows": (None, (), [WINDOW] * 9),
            "offered": ((), ["A", "A"], list(map(str, range(65))), *([v] for v in BAD_NAME))}),
        "cost": (COST, lambda r: dict(STATE, cost=r), {
            "amount": (*BAD_NUMBER, 10**15 + 1), "unit": (*BAD_NAME, "1", "x" * 65),
            "period_s": (False, 1.0, 0, 1000001), "observed_at": (*BAD_TIME, NOW + 1),
            "resets_at": (*BAD_TIME, NOW - 10, NOW + 151)}),
        "hold": (HOLD, lambda r: dict(STATE, holds=[r]), {
            "cause": ("other", Text("rate_limit"), []), "start": (*BAD_TIME, NOW + 1),
            "reset": ([], {}, "x" * 129, Count(NOW)), "check": (*BAD_NAME, "1", "x" * 65)}),
        "window": (WINDOW, lambda r: dict(STATE, windows=[r]), {
            "window": (*BAD_NAME, "0h", "01h", "1H", "123456789s"), "observed_at": (*BAD_TIME, NOW + 1),
            "used_pct": (*BAD_NUMBER, 101), "resets_at": ([], {}, False, 1, "x" * 129, Text("bad"))}),
    }[section]
    invalid = [[], {}, {**row, "extra": None}, {**row, 1: 1}, {Text(k): v for k, v in row.items()}]
    invalid.extend({k: v for k, v in row.items() if k != name} for name in row)
    invalid.extend({**row, key: value} for key, values in faults.items() for value in values)
    if section in ("hold", "window"):
        invalid.append({**row, "model": "A", "group": "b"})
        for field, values in (("model", BAD_NAME), ("group", (*BAD_NAME, "1", "a" * 65))):
            invalid.extend({**{k: v for k, v in row.items() if k != "model"}, field: value} for value in values)
    for bad in invalid:
        with pytest.raises(ValueError, match="^invalid_capacity$"):
            checked_state(wrap(bad), NOW)
    clean = checked_state(wrap(row), NOW)
    assert checked_state(clean, NOW) == clean


def test_repairs_and_limits():
    from aegis_core.team_host_state import checked_state

    for reset in (None, False, -1, 1, 2.0, "x" * 128, MAX_ROUTE_TIMESTAMP + 1):
        state = dict(STATE, holds=[dict(HOLD, reset=reset)])
        assert checked_state(state, NOW)["holds"] == [dict(HOLD, reset=None)]
        assert decide(state)["held"]
        with pytest.raises(ValueError, match="^invalid_capacity$"):
            decide(dict(STATE, holds=[dict(HOLD, reset=reset, check=None)]))
    for reset in ("x" * 128, "1970-01-01t01:00:00z", "1970-02-30T00:00:00Z", None):
        state = dict(STATE, windows=[dict(WINDOW, resets_at=reset)])
        assert checked_state(state, NOW)["windows"] == [dict(WINDOW, resets_at=None)]
        assert decide(state, {"usage_source": "subscription-window"})["reason"] == "uncertain"
    for extra in ({"reset": NOW + 1}, {"reset": 0}, {"model": "A"}, {"group": "b"}, {"check": None}):
        with pytest.raises(ValueError, match="^invalid_capacity$"):
            decide(dict(STATE, holds=[dict(HOLD, cause=REASONS[0], **extra)]))
    for extra in ({"login": "in"}, {"cost": COST}):
        with pytest.raises(ValueError, match="^invalid_capacity$"):
            decide(dict(STATE, source="owner", **extra))
    for amount in (0, 10**15):
        for period in (1, 10**6):
            cost = dict(COST, amount=amount, period_s=period, observed_at=0, resets_at=period + 60)
            state = dict(STATE, holds=[HOLD] * 32, windows=[WINDOW] * 8, cost=cost,
                         offered=list(map(str, range(64))))
            clean = checked_state(state, NOW)
            assert clean["cost"] == cost and len(clean["holds"]) == 32 and clean["offered"] == state["offered"]
            clean["cost"].clear()
            clean["holds"][0].clear()
            clean["windows"][0].clear()
            clean["offered"].clear()
            assert state["holds"][0] == HOLD and state["windows"][0] == WINDOW and len(state["offered"]) == 64
            assert state["cost"] == cost and cost["amount"] == amount


def test_candidates_requests_and_clocks():
    from aegis_core.team_host_state import checked_state

    out = dict(STATE, login="out")
    for now in BAD_TIME:
        for call in (lambda: checked_state(None, now), lambda: decide(out, now=now)):
            with pytest.raises(ValueError, match="^invalid capacity clock$"):
                call()
    for args in (dict(readings=[]), dict(readings=(None,) * 33), dict(threshold=Text("hold_pct")),
                 dict(threshold="absent"), dict(threshold=[])):
        with pytest.raises(ValueError, match="^invalid capacity request$"):
            decide(out, **args)
    for field, values in (("model", BAD_NAME), ("group", (*BAD_NAME, "0", "x" * 65))):
        for value in values:
            with pytest.raises(ValueError, match="^invalid_capacity$"):
                decide(out, **{field: value})
    assert decide(out, readings=(None,) * 32, group="g" * 64, model="." * 128)["held"]
    for t in (0, MAX_ROUTE_TIMESTAMP):
        assert checked_state(dict(STATE, observed_at=t), t)["observed_at"] == t


@pytest.mark.parametrize("alias", [spec.id for spec in hosts.all_hosts()] + ["invented"])
def test_priority(alias):
    for index, reason in enumerate(REASONS):
        hold = dict(HOLD, cause=reason)
        if index:
            hold.update(model="A.alt", reset=NOW + 1)
        following = [dict(HOLD, cause=r) for r in REASONS[index + 1:index + 2]]
        for rows in ([hold], [*following, hold], [hold, *following]):
            state = dict(STATE, holds=rows, observed_at=1, login="in")
            result = decide(state, POLICY, bindings=bindings(alias))
            assert result == {"held": True, "reason": reason, "source": "reader", "observed_at": 1,
                              "age_s": NOW - 1, "login": "unknown" if index else "out", "warning": None,
                              "cause_id": "id." + reason, "check": "probe", "since": 1, "until": hold.get("reset"),
                              "action": None if index else POLICY["login_action"], "scoped": [],
                              "usage": assess(POLICY, (), "hold_pct", NOW)}
        for args in ({"model": "B"}, {"now": NOW + 1}):
            assert decide(dict(STATE, holds=[hold]), POLICY, bindings=bindings(alias), **args)["held"] == (not index)
        with pytest.raises(ValueError, match="^invalid_capacity$"):
            decide(dict(STATE, holds=[dict(hold, check="wrong")]), POLICY, bindings=bindings(alias))
    for observed in (0, NOW):
        answer = decide(dict(STATE, observed_at=observed, login="out", offered=["A"]), POLICY, bindings=bindings(alias))
        assert answer["login"] == "out" and answer["held"] and answer["since"] == observed


def test_qualifying_scope_and_equal_reason():
    for selector in ({"model": "B"}, {"group": "coding"}):
        state = dict(STATE, holds=[dict(HOLD, **selector)])
        assert not decide(state, model="A.alt")["held"]
        for args in ({"model": None}, {"model": "unknown"}, {"group": "coding"}, {"model": "B"}):
            assert decide(state, **args)["held"]
        for edit in ({"host_status": "planned"}, {"levels": {"light": None}},
                     {"admission": {"light": "rejected"}}):
            a, b = bindings("local")
            assert decide(state, bindings=(a, {**b, **edit}))["held"]
    for reason in (REASONS[0], REASONS[2], REASONS[-1]):
        rows = [dict(HOLD, cause=reason, start=start) for start in (2, 1)]
        policy = dict(POLICY, cap=CAP) if reason == REASONS[2] else POLICY
        for holds in (rows, rows[::-1]):
            state = dict(STATE, holds=holds, offered=[], login="out" if reason == REASONS[0] else "in")
            assert decide(state, policy)["since"] == 1
    rows = [dict(HOLD, reset=NOW + 1, check=None), dict(HOLD, reset=NOW + 2)]
    for holds in (rows, rows[::-1]):
        assert decide(dict(STATE, holds=holds), POLICY)["until"] == NOW + 2
    assert decide(dict(STATE, holds=rows[:1]), POLICY)["check"] is None
    assert decide(dict(STATE, login="in", holds=[dict(HOLD, cause=REASONS[0])]))["login"] == "out"


def test_offered_and_freshness():
    policy = dict(POLICY, fresh_s=1)
    for age in (-60, 0, 1, 2):
        state = dict(STATE, observed_at=NOW - age, offered=["A.alt"], login="in", paid_fallback=True)
        answer = decide(state, policy)
        assert not answer["held"] and answer["warning"] == "paid_fallback"
        assert answer["age_s"] == max(0, age) and answer["login"] == ("in" if age <= 1 else "unknown")
        assert decide(state, policy, model="B")["held"] == (age <= 1)
        assert not decide(state, policy, model="unbound")["held"]
        assert decide(dict(state, offered=[]), policy, model=None)["held"] == (age <= 1)
        assert not decide(state, policy, bindings=(), role_models=("A.alt",))["held"]
        assert decide(state, policy, role_models=("C",), model="C")["held"] == (age <= 1)
    for offered in (["A", "A.alt"], ["other"]):
        with pytest.raises(ValueError, match="^invalid_capacity$"):
            decide(dict(STATE, offered=offered, login="out"), role_models=("A.alt",))


@pytest.mark.parametrize("amount", [4.5, 5, 6])
def test_exact_cost(amount):
    policy = dict(POLICY, cap=CAP, fresh_s=10)
    cost = dict(COST, amount=amount)
    for report in (None, dict(cost, unit="Point"), dict(cost, period_s=101), dict(cost, resets_at=NOW),
                   dict(cost, observed_at=NOW - 11), cost):
        state = dict(STATE, cost=report)
        answer = decide(state, policy)
        reached = report == cost and amount >= 5
        assert answer["held"] == (report != cost or reached)
        assert answer["until"] == (NOW + 90 if reached else None)
        assert answer["since"] == (NOW - 10 if reached else NOW)
        if answer["held"]:
            assert (answer["reason"], answer["cause_id"], answer["check"]) == (
                "admission_cap", "id.admission_cap", "probe")
        assert not decide(state)["held"]
    assert decide(None, policy)["since"] == NOW
    assert decide(dict(STATE, cost=cost), dict(policy, fresh_s=200), now=NOW + 90)["held"]


def test_literal_diagnostic_and_independent_replay():
    from aegis_core.team_host_state import match_cause

    for text in ("", "a", "[A].*", "a" * 4096):
        assert match_cause(text, POLICY) is None
    assert match_cause("x" * 4091 + "[a].*", POLICY) == "id.host_unauthenticated"
    for bad in (None, [], b"private", Text("private"), "x" * 4097):
        with pytest.raises(ValueError, match="^invalid_capacity$"):
            match_cause(bad, POLICY)
    state = dict(STATE, login="out", windows=[WINDOW])
    policy = dict(POLICY, usage_source="subscription-window")
    original = deepcopy((state, policy))
    expected = decide(state, policy)
    with ThreadPoolExecutor(max_workers=2) as pool:
        calls = [pool.submit(decide, state, policy) for _ in range(4)]
        for call in calls:
            answer = call.result(timeout=10)
            assert answer == expected and "[a].*" not in repr(answer)
            answer["usage"]["gaps"].clear()
            answer["scoped"][0]["answer"]["last"].clear()
    assert decide(state, policy) == expected and (state, policy) == original


@pytest.mark.parametrize("source", ["owner", "reader"])
def test_holds_survive_refresh_and_request_limits(source):
    state = dict(STATE, source=source, offered=["A"], holds=[dict(HOLD, cause="admission_cap")])
    if source == "reader":
        state.update(login="in", cost=dict(COST, amount=0))
    policy = dict(POLICY, cap=CAP)
    assert decide(state, policy)["since"] == 1
    for kwargs in ({"role_models": ("A",) * 6}, {"role_models": ["A"]},
                   {"role_models": (Text("A"),)}, {"bindings": bindings("a") * 33},
                   {"bindings": []}):
        with pytest.raises(ValueError, match="^invalid_capacity$"):
            decide(state, policy, **kwargs)
    result = decide(state, policy, role_models=("A.alt", "B", "C", "D", "E"))
    assert result["reason"] == "admission_cap" and result["check"] == "probe"
    for selector in ({"model": "unknown"}, {"group": "unknown"}):
        held = dict(state, holds=[dict(HOLD, **selector)])
        assert decide(held)["reason"] == "rate_limit"


def test_exact_end_and_default_freshness():
    for now in (NOW + 1799, NOW + 1800, NOW + 1801):
        result = decide(dict(STATE, login="in", offered=[]), now=now)
        assert (result["login"], result["held"]) == (("in", True) if now <= NOW + 1800 else ("unknown", False))
    for login in ("in", "out", "unknown"):
        state = dict(STATE, login=login, holds=[dict(HOLD, reset=NOW)])
        assert decide(state)["held"] == (login == "out")
    for hold in (dict(HOLD, reset=NOW, check="other"), dict(HOLD, group="coding", check="other")):
        with pytest.raises(ValueError, match="^invalid_capacity$"):
            decide(dict(STATE, holds=[hold]), POLICY)
