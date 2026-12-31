# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Public contracts for company evidence across claims of the same item."""
import json
import traceback
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy

import pytest

from aegis_core.team_item_companies import (
    ACTIONS, CompanyRefusal, Decision, Limits, append_event, companies,
)

AMBER = dict(id="a", claim="a" * 64, kind="start", family="Amber")
BLUE = dict(AMBER, id="b", claim="b" * 64, family="Blue")
AGAIN = dict(AMBER, id="c", claim="c" * 64)
STOP = dict(id="stop", claim="d" * 64, kind="safety", family="Sand", by="Guard", reason="Paused")
BAN = dict(STOP, id="ban", kind="exclude", by="Owner", scope="write")
LIFT = dict(id="lift", claim="e" * 64, kind="lift", target="stop", by="Owner", reason="Cleared")
OFF = dict(id="off", claim="f" * 64, kind="policy", enabled=False, by="Owner", reason="Waiver")
ON = dict(OFF, id="on", enabled=True)
MARKER = "MarkerWord"

EXPECTED = {
    "invalid_company_limits": "Use positive limits within the format bounds.",
    "invalid_company_record": "Restore the item history from verified records.",
    "invalid_company_event": "Correct the company event and its evidence.",
    "invalid_company_query": "Supply a scope and verified company identifiers.",
    "company_limit": "Hold the item and keep its history. Raise the limit within the format bounds or ask the owner.",
    "person_required": "Obtain a recorded decision from a person.",
    "company_event_conflict": "Read the original event before using a fresh identifier.",
    "exclusion_missing": "Select one active exclusion by its identifier.",
    "excluded for this item": "Read the recorded reason and ask a person for a decision.",
    "own work": "Choose a reviewer that wrote no round of this item.",
}


def record(*events):
    return {"version": 1, "events": [event.copy() for event in events]}


def refuses(reason, call, *args, **kwargs):
    with pytest.raises(CompanyRefusal) as caught:
        call(*args, **kwargs)
    error = caught.value
    assert isinstance(error, ValueError)
    assert error.args == (reason,)
    assert error.reason == str(error) == reason
    assert error.next_action == EXPECTED[reason]
    formatted = "".join(traceback.format_exception(type(error), error, error.__traceback__))
    for text in (str(error), repr(error.args), repr(error), error.reason, error.next_action, formatted):
        assert MARKER not in text


def damaged(history, reason="invalid_company_record", limits=Limits()):
    refuses(reason, companies, history, "review", limits=limits)
    refuses(reason, append_event, history, BLUE, person=False, limits=limits)


def test_writers_across_claims():
    history = record()
    for event in (AMBER, BLUE, AGAIN):
        history = json.loads(json.dumps(append_event(history, event, person=False)))
    assert history == record(AMBER, BLUE, AGAIN)
    offers = ["Blue", "Amber", "Blue", "Sand"]
    reasons = (("Blue", "own work"), ("Amber", "own work"))
    assert companies(history, "review", offers) == Decision(
        ("Amber", "Blue"), (), True, ("Sand",), reasons, False)
    assert companies(history, "review", offers[:3]) == Decision(
        ("Amber", "Blue"), (), True, (), reasons, True)
    assert companies(history, "review", ["amber"]).allowed == ("amber",)
    assert companies(history, "write", offers) == Decision(
        ("Amber", "Blue"), (), True, ("Blue", "Amber", "Sand"), (), False)


def test_exclusion_scopes():
    for scope, denied in (("write", ("write",)), ("review", ("review",)), ("both", ("write", "review"))):
        history = append_event(record(), dict(BAN, scope=scope), person=True)
        for query in ("write", "review"):
            answer = companies(history, query, ("Sand", "Sand"))
            if query in denied:
                assert answer == Decision((), ("ban",), True, (), (("Sand", "excluded for this item"),), True)
            else:
                assert answer == Decision((), ("ban",), True, ("Sand",), (), False)


def test_safety_survives_policy():
    history = append_event(record(AMBER, BLUE), STOP, person=False)
    waived = append_event(history, OFF, person=True)
    assert waived == record(AMBER, BLUE, STOP, OFF)
    reasons = (("Sand", "excluded for this item"),)
    for scope in ("write", "review"):
        for source, enabled in ((history, True), (waived, False)):
            assert companies(source, scope, ["Sand"]) == Decision(
                ("Amber", "Blue"), ("stop",), enabled, (), reasons, True)
            assert companies(source, scope, ["Sand", "Stone"]) == Decision(
                ("Amber", "Blue"), ("stop",), enabled, ("Stone",), reasons, False)
        cleared = append_event(waived, LIFT, person=True)
        assert companies(cleared, scope, ["Sand"]) == Decision(
            ("Amber", "Blue"), (), False, ("Sand",), (), False)


def test_start_even_when_excluded():
    start = dict(AMBER, family="Sand")
    history = append_event(record(STOP), start, person=False)
    assert history == record(STOP, start)
    assert companies(history, "write", ["Sand"]).hold
    cleared = append_event(history, LIFT, person=True)
    assert companies(cleared, "write", ["Sand"]).allowed == ("Sand",)
    assert companies(cleared, "review", ["Sand"]) == Decision(
        ("Sand",), (), True, (), (("Sand", "own work"),), True)


def test_lift_only_its_target():
    second = dict(STOP, id="second", by="Monitor")
    remove = dict(LIFT, id="remove", target="second", by="Person")
    one = append_event(record(STOP, second, BAN), remove, person=True)
    assert companies(one, "review", ["Sand"]) == Decision(
        (), ("stop", "ban"), True, (), (("Sand", "excluded for this item"),), True)
    two = append_event(one, LIFT, person=True)
    assert two == record(STOP, second, BAN, remove, LIFT)
    assert companies(two, "review", ["Sand"]) == Decision((), ("ban",), True, ("Sand",), (), False)
    assert companies(two, "write", ["Sand"]).hold


def test_policy_retry_and_precedence():
    offers = ("Amber", "Blue")
    history = append_event(record(AMBER, BLUE), OFF, person=True)
    assert companies(history, "review", offers) == Decision(offers, (), False, offers, (), False)
    restricted = append_event(history, dict(BAN, family="Blue", scope="review"), person=True)
    assert companies(restricted, "review", offers) == Decision(
        offers, ("ban",), False, ("Amber",), (("Blue", "excluded for this item"),), False)
    restored = append_event(restricted, ON, person=True)
    retry = append_event(restored, OFF, person=True)
    assert companies(retry, "review", offers) == Decision(
        offers, ("ban",), True, (), (("Amber", "own work"), ("Blue", "excluded for this item")), True)
    assert retry == restored


def test_person_checked_before_retry():
    for event in (BAN, LIFT, OFF):
        for person in (False, None, 0, 1, "yes"):
            for history in (record(STOP), record(STOP, event)):
                refuses("person_required", append_event, history, event, person=person)
    for event in (AMBER, STOP):
        for person in (True, None, 0, 1):
            for history in (record(), record(event)):
                refuses("invalid_company_event", append_event, history, event, person=person)
    for event in (dict(OFF, enabled=True), dict(BAN, scope="both"), dict(LIFT, by="Person")):
        for person in (False, None):
            refuses("person_required", append_event, record(STOP, BAN, LIFT, OFF), event, person=person)
    for person in (True, 0):
        refuses("invalid_company_event", append_event, record(STOP), dict(STOP, by="Monitor"), person=person)


def test_full_retry():
    history = record(AMBER, STOP, BAN, LIFT, OFF, ON)
    for event in history["events"]:
        reordered = dict(reversed(list(event.items())))
        person = event["kind"] in ("exclude", "lift", "policy")
        retry = append_event(history, reordered, person=person, limits=Limits(events=6))
        assert retry == record(AMBER, STOP, BAN, LIFT, OFF, ON)
        assert companies(retry, "review", ["Sand"]) == Decision(("Amber",), ("ban",), True, ("Sand",), (), False)


def test_conflicts():
    history = record(AMBER, STOP, OFF)
    for event in (dict(STOP, family="Blue"), dict(STOP, claim="e" * 64), dict(STOP, reason="Wait"),
                  dict(STOP, by="Monitor"), dict(AMBER, id="stop"), dict(OFF, enabled=True)):
        refuses("company_event_conflict", append_event, history, event,
                person=event["kind"] == "policy", limits=Limits(events=3))
    assert history == record(AMBER, STOP, OFF)


def test_missing_lift():
    for target in ("missing", "stop", "lift", "off", "a"):
        event = dict(LIFT, id="new", target=target)
        history = record(AMBER, STOP, OFF, LIFT)
        refuses("exclusion_missing", append_event, history, event, person=True, limits=Limits(events=4))
        damaged(record(AMBER, STOP, OFF, LIFT, event))
    damaged(record(LIFT, STOP))


def test_damaged_history():
    for history in (None, [], {}, {"version": 1}, {"events": []}, dict(record(), extra=0),
                    dict(record(), version=True), dict(record(), version=2), dict(record(), version="1"),
                    dict(record(), events=()), dict(record(), events=None), record(AMBER, AMBER),
                    record(AMBER, dict(BLUE, id="a")), dict(record(), events=[None])):
        damaged(history)
    for event in (AMBER, STOP, BAN, LIFT, OFF):
        for key in event:
            broken = event.copy()
            del broken[key]
            damaged(record(AGAIN, broken))
        damaged(record(AGAIN, dict(event, person=True)))


def test_event_form_before_equality():
    history = record(OFF)
    refuses("invalid_company_event", append_event, history, dict(AMBER, by="Person"), person=False)
    refuses("invalid_company_event", append_event, history, dict(OFF, enabled=0), person=False)
    for event in (None, [], {}, dict(BAN, scope="all"), {1: "text"},
                  dict(AMBER, kind=[]), dict(AMBER, kind="route"), dict(BAN, person=True),
                  dict(OFF, enabled=0), dict(OFF, enabled=None), dict(OFF, enabled="false")):
        refuses("invalid_company_event", append_event, history, event, person=True)
    for key in ("id", "target"):
        for bad in ("", ".id", "x" * 65, None):
            refuses("invalid_company_event", append_event, record(STOP), dict(LIFT, **{key: bad}), person=True)


def test_names_claims_and_reasons():
    for name in ("X", "A" * 64, "Unknown", "1_A.b-c"):
        event = dict(STOP, family=name, by=name)
        assert append_event(record(), event, person=False) == record(event)
        assert companies(record(), "review", [name]).allowed == (name,)
    credential = "ghp_" + "x" * 36
    for name in ("", "A" * 65, ".a", "-a", " ", "A/B", "A\n", "é", 4, "unknown", credential):
        for key in ("family", "by"):
            refuses("invalid_company_event", append_event, record(), dict(STOP, **{key: name}), person=False)
        refuses("invalid_company_query", companies, record(), "write", [name])
    for claim in ("a" * 63, "a" * 65, "A" * 64, "g" * 64, None):
        refuses("invalid_company_event", append_event, record(), dict(AMBER, claim=claim), person=False)
    for reason in ("X", "X" * 200, "河川"):
        event = dict(STOP, reason=reason)
        assert append_event(record(), event, person=False) == record(event)
    for reason in ("", " ", "X" * 201, " X", "X ", "X  Y", "X\nY", "X\u2028Y", "X\u200bY",
                   "X\0Y", "\ud800", "\x1b[31mX", credential, None):
        event = dict(STOP, reason=reason)
        refuses("invalid_company_event", append_event, record(), event, person=False)
        damaged(record(event))


def test_query_and_empty_offer():
    history = record(BLUE, STOP)
    for scope in ("both", "security", "", None, []):
        refuses("invalid_company_query", companies, history, scope)
    for offer in ("Sand", {}, {"Sand"}, iter(["Sand"]), ["Blue", "unknown"],
                  ["Stone", []], ["Stone", ""], ["Stone", None]):
        refuses("invalid_company_query", companies, history, "review", offer)
    assert companies(history, "write") == Decision(("Blue",), ("stop",), True, (), (), False)
    for offer in ([], ()):
        assert companies(history, "write", offer) == Decision(("Blue",), ("stop",), True, (), (), True)


def test_exact_types():
    class Text(str):
        pass

    class Rows(list):
        pass

    class Row(dict):
        pass

    class Bounds(Limits):
        pass

    damaged(Row(record()))
    damaged(dict(record(), events=Rows()))
    damaged(dict(record(), events=[Row(AMBER)]))
    damaged(record(dict(AMBER, family=Text("Amber"))))
    refuses("invalid_company_event", append_event, record(), Row(AMBER), person=False)
    refuses("invalid_company_query", companies, record(), Text("write"))
    refuses("invalid_company_query", companies, record(), "review", Rows())
    damaged(record(), "invalid_company_limits", Bounds())


def test_limits_first():
    assert Limits() == (128, 128, 200)
    for field, high in (("events", 129), ("candidates", 129), ("text", 201)):
        for bad in (0, -1, True, 1.5, high):
            damaged(None, "invalid_company_limits", Limits(**{field: bad}))
    for limits in (None, (128, 128, 200)):
        damaged(None, "invalid_company_limits", limits)
    damaged(record(AMBER, BLUE, AGAIN), "company_limit", Limits(events=2))
    for event in (STOP, dict(STOP, id="a")):
        damaged(record(AMBER, event), "company_limit", Limits(text=5))
    refuses("company_limit", append_event, record(), STOP, person=False, limits=Limits(text=5))
    refuses("company_limit", append_event, record(), OFF, person=False, limits=Limits(text=5))
    refuses("invalid_company_event", append_event, record(), dict(OFF, reason="X" * 201),
            person=False, limits=Limits(text=5))
    damaged(record(dict(BAN, scope="all")), limits=Limits(text=5))
    assert append_event(record(), STOP, person=False, limits=Limits(text=6)) == record(STOP)
    refuses("invalid_company_record", companies, None, "bad", [None])
    refuses("invalid_company_record", append_event, None, None, person=None)


def test_capacity_before_processing():
    rows = [dict(AMBER, id=str(i)) for i in range(129)]
    full = record(*rows[:128])
    assert companies(full, "write", ["Blue"] * 128).allowed == ("Blue",)
    for offers in (["Blue"] * 129, ["Blue"] * 128 + [None], [str(i) for i in range(129)]):
        refuses("company_limit", companies, full, "write", offers)
    refuses("company_limit", companies, record(), "review", ["Blue"] * 2, limits=Limits(candidates=1))
    damaged(record(*rows), "company_limit")
    damaged(record({}, *rows[:128]), "company_limit")
    refuses("company_limit", append_event, full, STOP, person=False)
    assert full == record(*rows[:128])
    assert companies(full, "write", ["Sand"]).allowed == ("Sand",)
    three = record(AMBER, BLUE, AGAIN)
    assert append_event(three, STOP, person=False, limits=Limits(events=4)) == record(AMBER, BLUE, AGAIN, STOP)
    refuses("company_limit", append_event, three, STOP, person=False, limits=Limits(events=3))
    assert three == record(AMBER, BLUE, AGAIN)


def test_independent_copies_and_concurrent_branches():
    history = record(AMBER)
    event = STOP.copy()
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(append_event, history, event, person=False)
        second = pool.submit(append_event, history, BLUE, person=False)
        result = first.result(timeout=10)
        branch = second.result(timeout=10)
    assert history == record(AMBER)
    assert event == STOP
    retry = append_event(result, event, person=False)
    assert retry == result == record(AMBER, STOP)
    result["events"][0]["family"] = "Blue"
    result["events"][1]["by"] = "Monitor"
    result["events"].clear()
    assert retry == record(AMBER, STOP)
    assert history == record(AMBER)
    assert event == STOP
    history["events"][0].clear()
    event.clear()
    assert retry == record(AMBER, STOP)
    assert branch == record(AMBER, BLUE)


def test_refusal_messages_and_actions():
    assert ACTIONS == EXPECTED
    with pytest.raises(TypeError):
        ACTIONS["own work"] = MARKER
    event = dict(BAN, by=MARKER)
    original = deepcopy(event)
    damaged(dict(record(), version=MARKER))
    damaged(record(event), "invalid_company_limits", Limits(text=MARKER))
    refuses("invalid_company_event", append_event, record(), dict(event, scope=MARKER), person=True)
    refuses("invalid_company_query", companies, record(), "write", [MARKER + "/"])
    refuses("company_limit", companies, record(), "write", [MARKER] * 2, limits=Limits(candidates=1))
    refuses("person_required", append_event, record(), event, person=False)
    refuses("company_event_conflict", append_event, record(BAN), event, person=True)
    refuses("exclusion_missing", append_event, record(), dict(LIFT, target=MARKER), person=True)
    assert event == original
