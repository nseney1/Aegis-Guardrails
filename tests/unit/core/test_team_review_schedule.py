"""Repository-neutral tests of the review scheduler's public transitions."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, replace
from itertools import permutations
import json
import shutil
from threading import Barrier

import pytest

from aegis_core import model_select, team_hosts, team_profile
from tests.helpers_team_git import git, queue_seed_env


TREE = "a" * 40
EVIDENCE = "b" * 64


@pytest.fixture
def scheduler():
    from aegis_core import team_review_schedule

    return team_review_schedule


def document(**review):
    return {
        "version": 1,
        "preset": "ci-only",
        "policy": {
            "landing": {"target_branch": "workbench/orchard"},
            "review": {
                "require_cross_family": True,
                "cap": 4,
                "lenses": [{"name": "style", "host_pref": ["maple"], "voting": False}],
                **review,
            },
        },
        "model_settings": {
            "hosts": {"cedar": {"kind": "codex-cli"}, **{
                name: {"kind": "claude-code"} for name in ("birch", "maple", "oak")
            }},
            "roles": {
                "writer": {"hosts": ["cedar"]},
                "reviewer.correctness": {"hosts": ["birch", "maple", "oak"]},
            },
        },
        "run_config": {"limits": {"votes_max": 2}},
    }


def open_schedule(scheduler, doc=None):
    resolved = team_profile.resolve(repo=document() if doc is None else doc)
    result = scheduler.create_schedule(resolved)
    assert result.effect.status == "ready"
    return result.state


def vote(scheduler, attempt, *, obj=None, tree=TREE, round_id="round-one", role="reviewer.correctness", retry_of=None):
    target = scheduler.ReviewTarget(obj or attempt, tree, round_id, "review-owner", "codex")
    return scheduler.VoteAttempt(target, attempt, role, retry_of)


def enqueue(scheduler, state, attempt, now):
    result = scheduler.queue_vote(state, attempt, now=now)
    assert result.effect.status == "queued"
    return result.state


def capacity(scheduler, **slots):
    return tuple(scheduler.HostCapacity(host, host + "-reader", "claude", count) for host, count in slots.items())


def dispatch(scheduler, state, event, now, *, current_profile=None, **slots):
    return scheduler.reserve_vote(state, event, capacity(scheduler, **slots), now=now, current_profile=current_profile)


def terminal(scheduler, reservation, at, **changes):
    record = scheduler.TerminalVote(
        reservation.vote, reservation.host, reservation.reviewer, reservation.family, at,
        "completed", "accept", EVIDENCE,
    )
    return replace(record, **changes)


def routed_document():
    doc = document(vote_deadline_s=7, lenses=[{"name": "style", "host_pref": ["birch"], "voting": False}])
    settings = doc["model_settings"]
    band = {"floor": "standard", "default": "standard", "ceiling": "standard"}
    settings["capacity"] = {
        "birch": {"usage_source": "subscription-window", "thresholds": {"flex_route_pct": 65, "route_pct": 85}},
        "maple": {"usage_source": "credits"},
    }
    settings["route_policy"] = {
        "bindings": {"schema": "aegis.model-bindings/v1",
                     "roles": [{"kind": name, "model_class": "coding", "band": dict(band)}
                               for name in ("orchestrator", "decider", "implementer", "integrator", "reviewer")],
                     "hosts": [{"host": host, "class": "coding", "model": host + "-model",
                                "levels": {"standard": "medium"}, "admission": {"standard": "admitted"}}
                               for host in ("cedar", "birch", "maple")]},
        "tiers": [{"name": "swift", "host": "birch", "class": "coding", "effort": "standard", "window": "5h"},
                  {"name": "spare", "host": "maple", "class": "coding", "effort": "standard"}],
        "chains": {"style": ["swift"], "reviewer.correctness": ["swift", "spare"]},
    }
    return doc


def swift_usage(percent, reset="2026-11-16T22:00:00Z"):
    return {"swift": {"windows": {"5h": {"used_pct": percent, "resets_at": reset}}}}


def select_review_route(doc, attempt, route, now):
    policy = {"team_id": "orchard", "manager_family": "codex", "team_family": "codex",
              "target_shares": {"codex": 0.5, "claude": 0.5}, "family_order": ["codex", "claude"],
              "family_hosts": {"codex": ["cedar"], "claude": ["maple", "birch"]}, "flexible_tasks": [],
              "review_families": {"T4": {"primary": "claude"}, "T5": {"primary": "codex"},
                                  "T6": {"primary": "claude", "whole": "codex"}, "T8": {"primary": "opposite"}}}
    bindings = doc["model_settings"]["route_policy"]["bindings"]
    return model_select.select_model(bindings, policy, "T8", "reviewer", [], subject=attempt,
                                     host_kinds=("cedar", "birch", "maple"), author_family="codex",
                                     route=route, now=now)


def two_plan_document():
    doc = routed_document()
    settings = doc["model_settings"]
    settings["capacity"]["maple"] = {"usage_source": "subscription-window"}
    settings["route_policy"]["tiers"][1]["window"] = "7d"
    return doc


def test_live_slots_are_independent_of_plan_readings(scheduler):
    now = 1794862800
    doc = two_plan_document()
    profile = team_profile.resolve(repo=doc)
    state = enqueue(scheduler, open_schedule(scheduler, doc), vote(scheduler, "first"), now)
    for birch, maple, expected in ((0, 1, "maple"), (1, 0, "birch"), (0, 0, None), (1, 1, "birch")):
        live = capacity(scheduler, birch=birch, maple=maple)
        for data in (None, {}, swift_usage(100)):
            result = scheduler.reserve_vote(state, "run", live, now=now, current_profile=profile, tier_capacity=data)
            host = ("maple" if maple else None) if data else expected
            if host:
                assert result.effect.status == "reserved" and result.effect.reservation.host == host
            else:
                assert result.state is state and result.effect.status == "waiting"
                assert result.effect.waits[0].reason == ("tier_held" if birch and data else "route_unavailable")
    data = swift_usage(20)
    data["swift"]["windows"]["7d"] = {"used_pct": 100, "resets_at": "2026-11-16T22:00:00Z"}
    result = scheduler.reserve_vote(state, "run", live, now=now, current_profile=profile, tier_capacity=data)
    assert result.effect.reservation.host == "maple"
    paid = routed_document()
    state = enqueue(scheduler, open_schedule(scheduler, paid), vote(scheduler, "first"), now)
    result = dispatch(scheduler, state, "run", now, current_profile=team_profile.resolve(repo=paid), birch=0, maple=1)
    assert result.state is state and result.effect.waits[0].reason == "tier_held"


def test_new_reservation_uses_current_time_for_freshness(scheduler):
    now = 1794862800
    data = swift_usage(20)
    data["swift"]["observed_at"] = now
    for strict in (False, True):
        doc = routed_document()
        doc["model_settings"]["capacity"]["birch"].update(fresh_s=10, hold_unknown=strict)
        current = team_profile.resolve(repo=doc)
        first = vote(scheduler, "first")
        state = enqueue(scheduler, open_schedule(scheduler, doc), first, now)
        live = capacity(scheduler, birch=1)
        for age in (10, 11):
            attempt = {"id": "first", "status": "current", "deadline": now + age + 7}
            advice = team_hosts.route_advice(current, first.role, data, attempt, now=now + age,
                                             writer_family="codex", allowed_hosts=frozenset({"birch"}))
            result = scheduler.reserve_vote(state, "new", live, now=now + age, tier_capacity=data, current_profile=current)
            assert advice["usage"] == (swift_usage(20)["swift"] if age == 10 else None)
            if strict and age == 11:
                assert result.state is state and result.effect.waits[0].reason == "tier_held"
            else:
                assert result.effect.status == "reserved" and result.effect.reservation.host == "birch"


def test_route_reservation_matrix_requires_current_tier_capacity(scheduler):
    now = 1794862800  # 2026-11-16T21:00:00Z
    style = vote(scheduler, "style", obj="orchard", role="style")
    required = vote(scheduler, "required", obj="orchard")
    doc = routed_document()
    current = team_profile.resolve(repo=doc)
    state = enqueue(scheduler, open_schedule(scheduler, doc), style, now - 2)
    state = enqueue(scheduler, state, required, now - 1)
    unknown = dispatch(scheduler, state, "run", now, current_profile=current, birch=2)
    assert (unknown.effect.reservation.vote, unknown.effect.reservation.host) == (style, "birch")

    for percent in (20, 75, 90):
        for slots in (0, 1, 2):
            live = capacity(scheduler, birch=slots)
            issued = scheduler.reserve_vote(state, "run", live, now=now, tier_capacity=swift_usage(percent),
                                            current_profile=current)
            if slots == 0 or percent == 90:
                assert issued.state is state
                assert issued.effect.status == "waiting"
                assert [wait.reason for wait in issued.effect.waits] == [
                    "tier_held" if slots else "route_unavailable"] * 2
                continue
            row = issued.effect.reservation
            assert row.vote == (style if (percent, slots) == (20, 2) else required)
            assert (row.host, issued.effect.disposition) == ("birch", "current")
            assert issued.effect.route["attempt"] == row.vote.attempt
            assert issued.effect.route["tier"] == "swift"
            assert dict(row.binding)["window"] == "5h"
            provenance = {field: (path, layer) for field, path, layer in row.provenance}
            assert provenance["tier"] == (("model_settings", "route_policy", "chains", row.vote.role), "repo")
            authority = scheduler.RouteAuthority(issued.state)
            route = authority.selection(issued.effect.route, role=row.vote.role, voting=row.voting)
            choice, _ = select_review_route(doc, row.vote.attempt, route, now)
            baseline, _ = select_review_route(doc, row.vote.attempt, None, now)
            assert (choice["host"], choice["model"], baseline["host"]) == ("birch", "birch-model", "maple")

            replay = scheduler.reserve_vote(issued.state, "run", (), now=now + 1)
            assert replay.state is issued.state and replay.effect.reservation == row
            assert (replay.effect.status, replay.effect.disposition, replay.effect.route) == (
                "replayed", "current", None)
            expired = scheduler.reserve_vote(issued.state, "run", (), now=row.deadline)
            assert expired.state is issued.state and expired.effect.reservation == row
            assert (expired.effect.status, expired.effect.disposition, expired.effect.route) == (
                "replayed", "historical", None)
            with pytest.raises(model_select.ModelSelectionError, match="^invalid_route$"):
                select_review_route(doc, row.vote.attempt, route, row.deadline)
            done = scheduler.settle_vote(issued.state, terminal(scheduler, row, now + 1), now=now + 1)
            settled = scheduler.reserve_vote(done.state, "run", (), now=now + 1)
            assert settled.state is done.state and settled.effect.reservation == row
            assert (settled.effect.status, settled.effect.disposition, settled.effect.route) == (
                "replayed", "historical", None)


def test_correctness_hold_cannot_reserve_headroom_on_another_roles_tier(scheduler):
    now = 1794862800
    doc = routed_document()
    registry = doc["model_settings"]["route_policy"]
    registry["tiers"].append({"name": "checked", "host": "birch", "class": "coding",
                              "effort": "standard", "window": "7d"})
    registry["chains"]["reviewer.correctness"] = ["checked"]
    style = vote(scheduler, "style", obj="orchard", role="style")
    required = vote(scheduler, "required", obj="orchard")
    state = enqueue(scheduler, open_schedule(scheduler, doc), required, now)
    state = enqueue(scheduler, state, style, now)
    measurements = {**swift_usage(20), "checked": {"windows": {
        "7d": {"used_pct": 95, "resets_at": "2026-11-16T22:00:00Z"}}}}
    issued = scheduler.reserve_vote(state, "run", capacity(scheduler, birch=1), now=now,
                                    tier_capacity=measurements, current_profile=team_profile.resolve(repo=doc))
    assert issued.state is state and issued.effect.status == "waiting"
    assert [(wait.vote, wait.reason) for wait in issued.effect.waits] == [
        (required, "tier_held"), (style, "tier_held")]


def test_current_profile_change_cannot_issue_a_route_from_old_role_policy(scheduler):
    now = 1794862800
    doc = routed_document()
    old = team_profile.resolve(repo=doc)
    live = capacity(scheduler, birch=1)
    state = enqueue(scheduler, open_schedule(scheduler, doc), vote(scheduler, "first"), now)
    running = scheduler.reserve_vote(state, "running", live, now=now, tier_capacity=swift_usage(20),
                                     current_profile=old)
    candidate = vote(scheduler, "required")
    state = enqueue(scheduler, running.state, candidate, now)
    settings = doc["model_settings"]
    settings["roles"]["reviewer.correctness"]["hosts"] = ["maple"]
    settings["route_policy"]["chains"]["reviewer.correctness"] = ["spare"]
    current = team_profile.resolve(repo=doc)
    result = scheduler.reserve_vote(state, "run", capacity(scheduler, birch=2), now=now,
                                    tier_capacity=swift_usage(20), current_profile=current)
    assert result.state is state and result.effect.reason == "profile_generation_mismatch"
    missing = scheduler.reserve_vote(state, "run", live, now=now, tier_capacity=swift_usage(20))
    assert missing.state is state and missing.effect.reason == "profile_generation_required"
    waiting = scheduler.reserve_vote(state, "run", live, now=now, tier_capacity=swift_usage(20), current_profile=old)
    assert waiting.state is state and waiting.effect.status == "waiting"
    replay = scheduler.reserve_vote(state, "running", (), now=now, current_profile=current)
    assert replay.state is state and replay.effect.disposition == "current" and replay.effect.route is None
    row = running.effect.reservation
    expired = scheduler.reserve_vote(state, "running", (), now=row.deadline, current_profile=current)
    assert expired.state is state and expired.effect.disposition == "historical" and expired.effect.route is None
    done = scheduler.settle_vote(state, terminal(scheduler, row, now + 1), now=now + 1)
    historical = scheduler.reserve_vote(done.state, "running", (), now=now + 1, current_profile=current)
    assert historical.state is done.state and historical.effect.disposition == "historical"


def test_unqueued_correctness_headroom_uses_current_tier_eligibility(scheduler):
    now = 1794862800
    doc = routed_document()
    registry = doc["model_settings"]["route_policy"]
    registry["tiers"].append({"name": "checked", "host": "birch", "class": "coding",
                              "effort": "standard", "window": "7d"})
    registry["chains"]["reviewer.correctness"] = ["checked"]
    style = vote(scheduler, "style", obj="orchard", role="style")
    state = enqueue(scheduler, open_schedule(scheduler, doc), style, now)
    current = team_profile.resolve(repo=doc)
    for percent, reason in ((95, "tier_held"), (20, "route_unavailable")):
        measurements = {**swift_usage(20), "checked": {"windows": {
            "7d": {"used_pct": percent, "resets_at": "2026-11-16T22:00:00Z"}}}}
        result = scheduler.reserve_vote(state, "run", capacity(scheduler, birch=1), now=now,
                                        tier_capacity=measurements, current_profile=current)
        assert result.state is state and result.effect.status == "waiting"
        assert result.effect.waits[0].reason == reason
        if percent == 20:
            assert result.effect.waits[0].skips[0].reason == "correctness_reserved"


def test_two_eligible_correctness_hosts_preserve_fifo_and_concurrency(scheduler):
    now = 1794862800
    style = vote(scheduler, "style", obj="orchard", role="style")
    required = vote(scheduler, "required", obj="orchard")
    doc = routed_document()
    current = team_profile.resolve(repo=doc)
    state = enqueue(scheduler, open_schedule(scheduler, doc), style, now)
    state = enqueue(scheduler, state, required, now)
    live = capacity(scheduler, birch=1, maple=1)
    measurements = {**swift_usage(20), "spare": {"credits_left": 1}}
    first = scheduler.reserve_vote(state, "first", live, now=now, tier_capacity=measurements, current_profile=current)
    assert first.effect.reservation.vote == style
    second = scheduler.reserve_vote(first.state, "second", live, now=now, tier_capacity=measurements,
                                    current_profile=current)
    assert second.effect.reservation.vote == required
    assert second.effect.reservation.host == "maple"


def test_settled_correctness_leaves_no_headroom_for_that_round(scheduler):
    now = 1794862800
    doc = routed_document()
    current = team_profile.resolve(repo=doc)
    required = vote(scheduler, "required", obj="orchard")
    state = enqueue(scheduler, open_schedule(scheduler, doc), required, now)
    live = capacity(scheduler, birch=1)
    measurement = swift_usage(20)
    issued = scheduler.reserve_vote(state, "first", live, now=now, tier_capacity=measurement, current_profile=current)
    done = scheduler.settle_vote(issued.state, terminal(scheduler, issued.effect.reservation, now + 1), now=now + 1)
    style = vote(scheduler, "style", obj="orchard", role="style")
    state = enqueue(scheduler, done.state, style, now + 1)
    result = scheduler.reserve_vote(state, "second", live, now=now + 1, tier_capacity=measurement,
                                    current_profile=current)
    assert result.effect.reservation.vote == style


@pytest.mark.parametrize("owing", ("queued", "unqueued", "settled"))
@pytest.mark.parametrize("eligible", ("held", "one", "two"))
@pytest.mark.parametrize("slots", (1, 2))
def test_routed_headroom_matrix(scheduler, owing, eligible, slots):
    now = 1794862800
    doc = routed_document()
    doc["run_config"]["limits"]["votes_max"] = slots
    registry = doc["model_settings"]["route_policy"]
    registry["tiers"].append({"name": "checked", "host": "birch", "class": "coding",
                              "effort": "standard", "window": "7d"})
    registry["chains"]["reviewer.correctness"] = ["checked", "spare"]
    current = team_profile.resolve(repo=doc)
    state = open_schedule(scheduler, doc)
    style = vote(scheduler, "style", obj="orchard", role="style")
    correct = vote(scheduler, "required", obj="orchard")
    live = capacity(scheduler, birch=1, maple=1)

    def reserve(snapshot, event, at, percent, spare):
        measurements = {**swift_usage(20), "spare": {"credits_left": spare}, "checked": {"windows": {
            "7d": {"used_pct": percent, "resets_at": "2026-11-16T22:00:00Z"}}}}
        return scheduler.reserve_vote(snapshot, event, live, now=at, tier_capacity=measurements,
                                      current_profile=current)

    if owing == "settled":
        state = enqueue(scheduler, state, correct, now - 2)
        issued = reserve(state, "earlier", now - 2, 20, 0)
        receipt = terminal(scheduler, issued.effect.reservation, now - 1)
        state = scheduler.settle_vote(issued.state, receipt, now=now - 1).state
    state = enqueue(scheduler, state, style, now)
    if owing == "queued":
        state = enqueue(scheduler, state, correct, now)
    needs_headroom = owing != "settled" and eligible != "held" and (slots == 1 or eligible == "one")
    result = reserve(state, "first", now, 95 if eligible == "held" else 20, int(eligible == "two"))
    if eligible == "held":
        assert result.state is state and result.effect.status == "waiting"
        assert [(w.vote, w.reason) for w in result.effect.waits] == [
            (v, "tier_held") for v in ((style, correct) if owing == "queued" else (style,))]
    elif needs_headroom and owing == "unqueued":
        assert result.state is state and result.effect.status == "waiting"
        assert any(skip.reason == "correctness_reserved" for skip in result.effect.waits[0].skips)
    else:
        assert result.effect.reservation.vote == (correct if needs_headroom else style)
    if owing != "settled" and eligible == "two" and slots == 2:
        state = result.state if owing == "queued" else enqueue(scheduler, result.state, correct, now)
        second = reserve(state, "second", now, 20, 1)
        assert (second.effect.reservation.vote, second.effect.reservation.host) == (correct, "maple")


@pytest.mark.parametrize("unknown", [False, True], ids=["measured", "unknown"])
def test_routed_fallback_skips_full_host_and_concurrent_replay_cannot_issue(scheduler, unknown):
    now = 1794862800
    first = vote(scheduler, "first")
    second = vote(scheduler, "second")
    doc = two_plan_document() if unknown else routed_document()
    current = team_profile.resolve(repo=doc)
    state = enqueue(scheduler, open_schedule(scheduler, doc), first, now - 1)
    live = capacity(scheduler, birch=1, maple=1)
    measurements = {} if unknown else {**swift_usage(20), "spare": {"credits_left": 1}}
    initial = scheduler.reserve_vote(state, "first-run", live, now=now, tier_capacity=measurements,
                                     current_profile=current)
    assert initial.effect.reservation.host == "birch"
    state = enqueue(scheduler, initial.state, second, now)
    barrier = Barrier(2, timeout=5)

    def reserve(snapshot, event):
        if snapshot is state:
            barrier.wait()
        return scheduler.reserve_vote(snapshot, event, live, now=now, tier_capacity=measurements, current_profile=current)

    with ThreadPoolExecutor(max_workers=2) as pool:
        calls = [pool.submit(reserve, state, "second-run") for _ in range(2)]
        issued, concurrent = (call.result(timeout=2) for call in calls)
    assert issued == concurrent  # The caller publishes just one successor against the shared predecessor.
    assert issued.effect.reservation.vote == second
    state_after = issued.state
    assert (issued.effect.route["host"], issued.effect.route["tier"]) == ("maple", "spare")
    replay = reserve(state_after, "second-run")
    assert replay.state is issued.state and replay.effect.route is None
    assert replay.effect.status == "replayed"


def test_routed_reservation_rechecks_usage_on_replacement(scheduler):
    now = 1794862800
    original = vote(scheduler, "original")
    doc = routed_document()
    current = team_profile.resolve(repo=doc)
    state = enqueue(scheduler, open_schedule(scheduler, doc), original, now)
    live = capacity(scheduler, birch=1)
    issued = scheduler.reserve_vote(state, "original-run", live, now=now, tier_capacity=swift_usage(20),
                                    current_profile=current)
    row = issued.effect.reservation
    expired = terminal(scheduler, row, row.deadline, state="stopped", verdict=None, evidence=None)
    done = scheduler.settle_vote(issued.state, expired, now=row.deadline)
    replacement = replace(original, attempt="replacement", retry_of=original.attempt)
    state = enqueue(scheduler, done.state, replacement, row.deadline)
    refused = scheduler.reserve_vote(state, "replacement-run", live, now=row.deadline,
                                     tier_capacity={"swift\nother": {}}, current_profile=current)
    assert refused.state is state and refused.effect.reason == "invalid_tier_capacity"
    for invalid in ({"retired": {}}, [], dict.fromkeys(map(str, range(33)))):
        refused = scheduler.reserve_vote(state, "new", live, now=row.deadline,
                                         tier_capacity=invalid, current_profile=current)
        assert refused.state is state and refused.effect.reason == "invalid_tier_capacity"
    waiting = scheduler.reserve_vote(state, "replacement-run", live, now=row.deadline,
                                     tier_capacity=swift_usage(90), current_profile=current)
    assert waiting.state is state and waiting.effect.status == "waiting"
    assert waiting.effect.waits[0].reason == "tier_held"
    ended = scheduler.reserve_vote(state, "replacement-run", live, now=row.deadline,
                                   tier_capacity=swift_usage(20, "2026-11-16T21:00:00Z"), current_profile=current)
    assert ended.effect.route["attempt"] == replacement.attempt and ended.effect.reservation.host == "birch"
    issued = scheduler.reserve_vote(state, "replacement-run", live, now=row.deadline, tier_capacity=swift_usage(20),
                                    current_profile=current)
    assert issued.effect.route["attempt"] == replacement.attempt
    old = scheduler.reserve_vote(issued.state, "original-run", live, now=row.deadline)
    assert old.effect.disposition == "historical" and old.effect.route is None


def test_fifo_after_capacity_recovers_in_another_repository(scheduler, tmp_path):
    if shutil.which("git") is None:
        pytest.skip("needs git")
    env = queue_seed_env(tmp_path)
    git(tmp_path, "init", "-q", "-b", "workbench/orchard", env=env)
    (tmp_path / "fruit.txt").write_text("pear\n", encoding="utf-8")
    git(tmp_path, "add", "--", "fruit.txt", env=env)
    tree = git(tmp_path, "write-tree", env=env).decode("ascii").strip()
    assert git(tmp_path, "symbolic-ref", "--short", "HEAD", env=env).strip() == b"workbench/orchard"
    target = tmp_path.joinpath(*team_profile.REPO_PATH)
    target.parent.mkdir(parents=True)
    target.write_text(json.dumps(document()), encoding="utf-8")
    state = open_schedule(scheduler, json.loads(target.read_text(encoding="utf-8")))
    state = enqueue(scheduler, state, vote(scheduler, "running", tree=tree), 0)
    running = dispatch(scheduler, state, "start", 0, birch=1)
    oldest = vote(scheduler, "earlier", tree=tree)
    state = enqueue(scheduler, running.state, oldest, 1)
    state = enqueue(scheduler, state, vote(scheduler, "later", tree=tree), 2)
    waiting = dispatch(scheduler, state, "after-release", 3, birch=1)
    assert waiting.effect.status == "waiting" and waiting.state is state
    done = scheduler.settle_vote(state, terminal(scheduler, running.effect.reservation, 4), now=4)
    issued = dispatch(scheduler, done.state, "after-release", 5, birch=1)
    reservation = issued.effect.reservation
    assert (reservation.vote, reservation.wait_s, reservation.family) == (oldest, 4, "claude")
    assert reservation.deadline == 3605
    assert dispatch(scheduler, issued.state, "after-release", 6, birch=1).effect == issued.effect
    with pytest.raises(FrozenInstanceError):
        issued.state.clock = 99


def test_ineligible_older_waiter_keeps_priority_when_its_route_recovers(scheduler):
    state = open_schedule(scheduler)
    optional = vote(scheduler, "first", role="style")
    state = enqueue(scheduler, state, optional, 1)
    state = enqueue(scheduler, state, vote(scheduler, "second"), 2)
    granted = dispatch(scheduler, state, "grant", 3, birch=0, maple=1, oak=0)
    assert granted.effect.reservation.vote.attempt == "second"
    skip, = granted.effect.waits[0].skips
    assert (skip.host, skip.reason) == ("maple", "correctness_reserved")
    settled = scheduler.settle_vote(granted.state, terminal(scheduler, granted.effect.reservation, 4), now=4)
    granted = dispatch(scheduler, settled.state, "next", 5, birch=1, maple=1)
    assert (granted.effect.reservation.vote, granted.effect.reservation.wait_s) == (optional, 4)


def test_fallback_records_each_skip_and_the_actual_reviewer(scheduler):
    state = open_schedule(scheduler)
    state = enqueue(scheduler, state, vote(scheduler, "fallback"), 1)
    live = (*capacity(scheduler, birch=0, oak=1), scheduler.HostCapacity("maple", "wrong-reader", "codex", 1))
    result = scheduler.reserve_vote(state, "fallback-event", live, now=2)
    row = result.effect.reservation
    assert (row.host, row.reviewer, row.family) == ("oak", "oak-reader", "claude")
    assert [(skip.host, skip.reason) for skip in row.skips] == [
        ("birch", "capacity_exhausted"), ("maple", "family_mismatch"),
    ]


def test_optional_pressure_reserves_global_capacity(scheduler):
    doc = document()
    doc["run_config"]["limits"]["votes_max"] = 1
    state = open_schedule(scheduler, doc)
    state = enqueue(scheduler, state, vote(scheduler, "optional", role="style"), 1)
    state = enqueue(scheduler, state, vote(scheduler, "required"), 2)
    result = dispatch(scheduler, state, "grant", 3, birch=1, maple=1)
    assert result.effect.reservation.vote.attempt == "required"
    assert result.effect.waits[0].skips[0].reason == "correctness_reserved"


@pytest.mark.parametrize("alpha", ["live", "live-with-beta-queued", "cap-exhausted"])
def test_other_round_cannot_hide_correctness_host_protection(scheduler, alpha):
    state = open_schedule(scheduler, document(cap=1, vote_deadline_s=7))
    first = vote(scheduler, "first", obj="alpha")
    active = dispatch(scheduler, enqueue(scheduler, state, first, 1), "alpha-start", 2, birch=1)
    assert active.effect.reservation.host == "birch"
    state = active.state
    birch = 1
    if alpha == "cap-exhausted":
        deadline = active.effect.reservation.deadline
        expired = terminal(scheduler, active.effect.reservation, deadline, state="stopped", verdict=None, evidence=None)
        settled = scheduler.settle_vote(state, expired, now=deadline)
        assert settled.effect.settlement.retry_allowed is True
        retry = replace(first, attempt="alpha-retry", retry_of=first.attempt)
        state = enqueue(scheduler, settled.state, retry, deadline)
        birch = 0

    optional = vote(scheduler, "style", obj="beta", role="style")
    required = vote(scheduler, "required", obj="beta")
    state = enqueue(scheduler, state, optional, 10)
    if alpha == "live-with-beta-queued":
        state = enqueue(scheduler, state, required, 11)
    result = dispatch(scheduler, state, "beta-start", 12, birch=birch, maple=1)
    if alpha != "live-with-beta-queued":
        assert result.effect.status == "waiting" and result.state is state
        if alpha == "cap-exhausted":
            assert (result.effect.waits[0].vote, result.effect.waits[0].reason) == (retry, "review_cap")
        state = enqueue(scheduler, state, required, 13)
        result = dispatch(scheduler, state, "beta-start", 14, birch=birch, maple=1)
    assert (result.effect.reservation.vote, result.effect.reservation.host) == (required, "maple")
    held = next(row for row in result.effect.waits if row.vote == optional)
    assert [(skip.host, skip.reason) for skip in held.skips] == [("maple", "correctness_reserved")]


@pytest.mark.parametrize("settled_verdict", ["accept", "incomplete"])
def test_other_lens_can_use_host_after_correctness_settles(scheduler, settled_verdict):
    doc = document(vote_deadline_s=7,
                   lenses=[{"name": "correctness-peer", "host_pref": ["maple"], "voting": True}])
    doc["run_config"]["limits"]["votes_max"] = 1
    state = open_schedule(scheduler, doc)
    required = vote(scheduler, "required", obj="orchard")
    issued = dispatch(scheduler, enqueue(scheduler, state, required, 1), "start", 2, maple=1)
    row = issued.effect.reservation
    if settled_verdict == "accept":
        record = terminal(scheduler, row, 3)
    else:
        record = terminal(scheduler, row, row.deadline, state="stopped", verdict=None, evidence=None)
    settled = scheduler.settle_vote(issued.state, record, now=record.finished_at)
    assert settled.effect.settlement.verdict == settled_verdict

    peer = vote(scheduler, "peer", obj="orchard", role="correctness-peer")
    state = enqueue(scheduler, settled.state, peer, 10)
    result = dispatch(scheduler, state, "peer-start", 11, maple=1)
    assert result.effect.status == "reserved"
    assert result.effect.reservation.vote == peer


def test_solo_correctness_can_reserve_same_family_host(scheduler):
    doc = {
        "version": 1,
        "preset": "solo",
        "policy": {"review": {"lenses": [{"name": "style", "host_pref": ["primary"], "voting": False}]}},
        "run_config": {"limits": {"votes_max": 1}},
    }
    state = open_schedule(scheduler, doc)
    optional = vote(scheduler, "style", obj="orchard", role="style")
    required = vote(scheduler, "required", obj="orchard")
    state = enqueue(scheduler, enqueue(scheduler, state, optional, 1), required, 2)
    live = (scheduler.HostCapacity("primary", "primary-reader", "codex", 1),)
    result = scheduler.reserve_vote(state, "start", live, now=3)
    row = result.effect.reservation
    assert (row.vote, row.host, row.family) == (required, "primary", "codex")
    assert result.effect.waits[0].skips[0].reason == "correctness_reserved"


def test_cross_family_policy_keeps_pinned_security_exception(scheduler):
    doc = document()
    doc["model_settings"]["roles"]["reviewer.security"] = {"hosts": ["cedar"], "pinned_family": True}
    state = open_schedule(scheduler, doc)
    security = vote(scheduler, "security", obj="orchard", role="reviewer.security")
    required = vote(scheduler, "required", obj="orchard")
    state = enqueue(scheduler, enqueue(scheduler, state, security, 1), required, 2)
    live = (scheduler.HostCapacity("cedar", "cedar-reader", "codex", 1), *capacity(scheduler, birch=1))
    first = scheduler.reserve_vote(state, "security-start", live, now=3)
    assert (first.effect.reservation.vote, first.effect.reservation.family) == (security, "codex")
    second = scheduler.reserve_vote(first.state, "correctness-start", live, now=4)
    assert (second.effect.reservation.vote, second.effect.reservation.family) == (required, "claude")

    doc["model_settings"]["roles"]["reviewer.correctness"] = {"hosts": ["cedar"]}
    with pytest.raises(team_profile.ProfileError) as refused:
        team_profile.resolve(repo=doc)
    assert (refused.value.path, refused.value.exit_code) == ("model_settings.roles.reviewer.correctness.hosts", 1)


def test_schedule_binds_owner_policy(scheduler):
    required = vote(scheduler, "correctness", obj="orchard")
    resolved = team_profile.resolve(preset="pair", repo={"policy": {"review": {"cap": 2}}})
    created = scheduler.create_schedule(resolved, target=required.target)
    assert created.effect.status == "ready"
    formal = created.effect.formal_round
    assert (formal.review_object, formal.round_id, formal.tree, formal.owner) == (
        required.target.review_object, required.target.round_id, required.target.tree, required.target.owner,
    )
    assert (formal.require_cross_family, formal.cap, formal.security_family) == (True, 2, "codex")
    with pytest.raises(FrozenInstanceError):
        formal.require_cross_family = False
    resolved["profile"]["policy"]["review"]["require_cross_family"] = False
    resolved["profile"]["policy"]["review"]["cap"] = 1

    for target in (replace(required.target, round_id="other-round"), replace(required.target, owner="other-owner")):
        for _ in range(2):
            refused = scheduler.queue_vote(created.state, replace(required, target=target), now=1)
            assert refused.state is created.state and refused.effect.reason == "round_mismatch"
    queued = scheduler.queue_vote(created.state, required, now=1)
    assert scheduler.queue_vote(queued.state, required, now=1).state is queued.state
    live = (scheduler.HostCapacity("review", "reader", "claude", 1),)
    dispatch_result = scheduler.reserve_vote(queued.state, "correctness-start", live, now=2)
    assert dispatch_result.effect.reservation.family == "claude"
    assert formal.require_cross_family is True and formal.cap == 2


@pytest.mark.parametrize("setting", [None, False, True], ids=["absent", "off", "on"])
@pytest.mark.parametrize("family", ["codex", "claude"])
def test_formal_schedule_keeps_the_served_family(scheduler, setting, family):
    doc = document()
    if setting is None:
        del doc["policy"]["review"]["require_cross_family"]
    else:
        doc["policy"]["review"]["require_cross_family"] = setting
    host = "cedar" if family == "codex" else "birch"
    doc["model_settings"]["roles"]["reviewer.correctness"] = {"hosts": [host]}
    if setting is True and family == "codex":
        with pytest.raises(team_profile.ProfileError) as refused:
            team_profile.resolve(repo=doc)
        assert (refused.value.path, refused.value.exit_code) == ("model_settings.roles.reviewer.correctness.hosts", 1)
        return

    state = enqueue(scheduler, open_schedule(scheduler, doc), vote(scheduler, "required"), 1)
    live = (scheduler.HostCapacity(host, host + "-reader", family, 1),)
    issued = scheduler.reserve_vote(state, "start", live, now=2)
    assert issued.effect.status == "reserved"
    row = issued.effect.reservation
    assert row.family == family
    other = "codex" if family == "claude" else "claude"
    forged = terminal(scheduler, row, 3, family=other)
    result = scheduler.settle_vote(issued.state, forged, now=3)
    assert result.state is issued.state and result.effect.reason == "reservation_mismatch"
    record = terminal(scheduler, row, 3)
    settled = scheduler.settle_vote(issued.state, record, now=3)
    assert settled.effect.settlement.verdict == "accept"
    assert settled.effect.settlement.terminal.family == family
    assert scheduler.settle_vote(settled.state, record, now=4) == settled


def test_boundary_timeout_releases_once_and_only_admits_unchanged_retry(scheduler):
    state = open_schedule(scheduler, document(vote_deadline_s=7))
    original = vote(scheduler, "original", obj="orchard")
    state = enqueue(scheduler, state, original, 2)
    issued = dispatch(scheduler, state, "run", 3, birch=1)
    row = issued.effect.reservation
    assert row.deadline == 10
    retry = replace(original, attempt="retry", retry_of="original")
    early = scheduler.queue_vote(issued.state, retry, now=9)
    assert early.state is issued.state and early.effect.reason == "retry_not_authorized"
    handoff = scheduler.WriterCheckpoint(original.target, "writer-router", EVIDENCE)
    stopped = terminal(scheduler, row, 10, state="stopped", verdict=None, evidence=None, checkpoint=handoff)
    mismatched = replace(stopped, vote=replace(original, target=replace(original.target, round_id="other")))
    mismatch = scheduler.settle_vote(issued.state, mismatched, now=10)
    assert mismatch.state is issued.state and mismatch.effect.reason == "reservation_mismatch"
    early_stop = scheduler.settle_vote(issued.state, replace(stopped, finished_at=9), now=10)
    assert early_stop.state is issued.state and early_stop.effect.reason == "deadline_not_reached"
    done = scheduler.settle_vote(issued.state, stopped, now=10)
    assert (done.effect.settlement.verdict, done.effect.settlement.checkpoint) == ("incomplete", handoff)
    assert done.effect.settlement.retry_allowed is True
    assert done.effect.next_action == "request_replacement_vote"
    for changed in (
        replace(retry, target=replace(original.target, tree="c" * 40)),
        replace(retry, target=replace(original.target, round_id="different")),
        replace(retry, target=replace(original.target, owner="another-owner")),
    ):
        refused = scheduler.queue_vote(done.state, changed, now=10)
        assert refused.state is done.state and refused.effect.reason == "retry_not_authorized"
    state = enqueue(scheduler, done.state, retry, 10)
    duplicate = scheduler.queue_vote(state, replace(retry, attempt="parallel-retry"), now=10)
    assert duplicate.state is state and duplicate.effect.reason == "retry_not_authorized"
    recovered = dispatch(scheduler, state, "recovered", 10, birch=1)
    assert recovered.effect.reservation.vote == retry
    replay = scheduler.settle_vote(recovered.state, stopped, now=11)
    assert replay.state is recovered.state and replay.effect == done.effect
    waiting = enqueue(scheduler, replay.state, vote(scheduler, "next"), 11)
    assert dispatch(scheduler, waiting, "next", 11, birch=1).effect.status == "waiting"


@pytest.mark.parametrize("finish,expected", [(9, "accept"), (10, "incomplete"), (11, "incomplete")])
def test_completion_receipt_uses_finish_time_and_preserves_checkpoint_action(scheduler, finish, expected):
    state = open_schedule(scheduler, document(vote_deadline_s=7))
    requested = vote(scheduler, "finish")
    state = enqueue(scheduler, state, requested, 2)
    issued = dispatch(scheduler, state, "run", 3, birch=1)
    checkpoint = scheduler.WriterCheckpoint(requested.target, "writer-router", None)
    record = terminal(scheduler, issued.effect.reservation, finish, checkpoint=checkpoint)
    result = scheduler.settle_vote(issued.state, record, now=12)
    assert result.effect.settlement.verdict == expected
    assert result.effect.settlement.terminal.evidence == EVIDENCE
    assert result.effect.settlement.checkpoint == checkpoint
    assert result.effect.next_action == "route_writer_checkpoint"
    assert result.effect.settlement.retry_allowed is (expected == "incomplete")


def test_review_cap_is_object_scoped_and_keeps_correctness_headroom(scheduler):
    doc = document(cap=1, lenses=[{"name": "correctness-peer", "host_pref": ["maple"], "voting": True}])
    state = open_schedule(scheduler, doc)
    peer = vote(scheduler, "peer", obj="orchard", role="correctness-peer")
    state = enqueue(scheduler, state, peer, 0)
    original = vote(scheduler, "sole", obj="orchard")
    state = enqueue(scheduler, state, original, 1)
    reserved = dispatch(scheduler, state, "run", 1, birch=1)
    assert reserved.effect.reservation.vote == original
    assert reserved.effect.waits[0].reason == "review_cap"
    result = scheduler.settle_vote(reserved.state, terminal(scheduler, reserved.effect.reservation, 2), now=2)
    next_round = vote(scheduler, "new-round", obj="orchard")
    next_round = replace(next_round, target=replace(next_round.target, round_id="round-two"))
    state = enqueue(scheduler, result.state, next_round, 3)
    state = enqueue(scheduler, state, vote(scheduler, "another-object"), 4)
    granted = dispatch(scheduler, state, "new-run", 4, birch=1)
    assert granted.effect.reservation.vote.attempt == "another-object"
    assert granted.effect.waits[0].reason == "review_cap"


@pytest.mark.parametrize("cap", [2, 1], ids=["last-slot", "exhausted"])
def test_review_cap_keeps_headroom_for_queued_correctness_replacement(scheduler, cap):
    doc = document(cap=cap, vote_deadline_s=7,
                   lenses=[{"name": "correctness-peer", "host_pref": ["maple"], "voting": True}])
    state = open_schedule(scheduler, doc)
    original = vote(scheduler, "original", obj="orchard")
    state = enqueue(scheduler, state, original, 1)
    issued = dispatch(scheduler, state, "original-start", 2, birch=1, maple=1)
    reservation = issued.effect.reservation
    expired = terminal(scheduler, reservation, reservation.deadline, state="stopped", verdict=None, evidence=None)
    settled = scheduler.settle_vote(issued.state, expired, now=reservation.deadline)
    assert settled.effect.settlement.verdict == "incomplete"
    assert settled.effect.settlement.retry_allowed is True

    peer = vote(scheduler, "peer", obj="orchard", role="correctness-peer")
    replacement = replace(original, attempt="replacement", retry_of=original.attempt)
    state = enqueue(scheduler, settled.state, peer, reservation.deadline)
    state = enqueue(scheduler, state, replacement, reservation.deadline + 1)
    result = dispatch(scheduler, state, "next-start", reservation.deadline + 2, birch=1, maple=1)
    if cap == 1:
        assert result.state is state and result.effect.status == "waiting"
        assert [(row.vote, row.reason) for row in result.effect.waits] == [
            (peer, "review_cap"), (replacement, "review_cap"),
        ]
    else:
        remaining = dispatch(scheduler, result.state, "another-start", reservation.deadline + 2, birch=1, maple=1)
        assert (result.effect.reservation.vote, [(row.vote, row.reason) for row in remaining.effect.waits]) == (
            replacement, [(peer, "review_cap")],
        )
        assert [(row.vote, row.reason) for row in result.effect.waits] == [(peer, "review_cap")]


@pytest.mark.parametrize("correctness", ["live", "completed", "expired", "no-route"])
def test_review_cap_releases_headroom_when_correctness_is_not_owed(scheduler, correctness):
    doc = document(cap=2, vote_deadline_s=7,
                   lenses=[{"name": "correctness-peer", "host_pref": ["maple"], "voting": True}])
    if correctness == "no-route":
        del doc["model_settings"]["roles"]["reviewer.correctness"]
        doc["policy"]["review"].update(require_cross_family=False, cap=1)
    state = open_schedule(scheduler, doc)
    if correctness != "no-route":
        state = enqueue(scheduler, state, vote(scheduler, "original", obj="orchard"), 1)
        issued = dispatch(scheduler, state, "original-start", 2, birch=1, maple=1)
        state = issued.state
        if correctness == "completed":
            state = scheduler.settle_vote(state, terminal(scheduler, issued.effect.reservation, 3), now=3).state
        elif correctness == "expired":
            reservation = issued.effect.reservation
            expired = terminal(scheduler, reservation, reservation.deadline, state="stopped", verdict=None, evidence=None)
            state = scheduler.settle_vote(state, expired, now=reservation.deadline).state

    peer = vote(scheduler, "peer", obj="orchard", role="correctness-peer")
    state = enqueue(scheduler, state, peer, 10)
    result = dispatch(scheduler, state, "peer-start", 11, birch=1, maple=1)
    assert result.effect.reservation.vote == peer
    assert result.effect.waits == ()


@pytest.mark.parametrize("second_round", ["queued", "live", "expired", "replacement", "other-object"])
@pytest.mark.parametrize("cross_family", [False, True], ids=["family-off", "family-on"])
def test_review_cap_reserves_headroom_across_rounds(scheduler, second_round, cross_family):
    second_issued = second_round in ("live", "expired", "replacement")
    doc = document(cap=3 if second_issued else 2, require_cross_family=cross_family, vote_deadline_s=7,
                   lenses=[{"name": "correctness-peer", "host_pref": ["maple"], "voting": True}])
    doc["model_settings"]["roles"]["reviewer.correctness"] = {"hosts": ["birch", "maple"]}
    state = open_schedule(scheduler, doc)
    first = vote(scheduler, "first", obj="orchard")
    issued = dispatch(scheduler, enqueue(scheduler, state, first, 1), "first-start", 2, birch=1, maple=1)
    settled = scheduler.settle_vote(issued.state, terminal(scheduler, issued.effect.reservation, 3), now=3)
    assert settled.effect.settlement.verdict == "accept"

    second = vote(scheduler, "second", obj="nursery" if second_round == "other-object" else "orchard")
    second = replace(second, target=replace(second.target, round_id="round-two", tree="c" * 40))
    state = settled.state
    if second_issued:
        started = dispatch(scheduler, enqueue(scheduler, state, second, 4), "second-start", 5, birch=1, maple=1)
        state = started.state
        if second_round != "live":
            row = started.effect.reservation
            expired = terminal(scheduler, row, row.deadline, state="stopped", verdict=None, evidence=None)
            incomplete = scheduler.settle_vote(state, expired, now=row.deadline)
            assert incomplete.effect.settlement.verdict == "incomplete"
            assert incomplete.effect.settlement.retry_allowed is True
            state = incomplete.state

    peer = vote(scheduler, "peer", obj="orchard", role="correctness-peer")
    state = enqueue(scheduler, state, peer, 13)
    if second_round in ("queued", "other-object"):
        state = enqueue(scheduler, state, second, 14)
    elif second_round == "replacement":
        second = replace(second, attempt="replacement", retry_of=second.attempt)
        state = enqueue(scheduler, state, second, 14)

    if second_round in ("queued", "replacement"):
        waiting = dispatch(scheduler, state, "next-start", 15, birch=0, maple=0)
        with ThreadPoolExecutor(max_workers=2) as pool:
            calls = [pool.submit(dispatch, scheduler, state, "next-start", 16, birch=1, maple=1) for _ in range(2)]
            result, concurrent = (call.result(timeout=5) for call in calls)
        assert result == concurrent
        assert result.effect.reservation.vote == second
        assert [(row.vote, row.reason) for row in result.effect.waits] == [(peer, "review_cap")]
        assert waiting.state is state and waiting.effect.status == "waiting"
        assert [(row.vote, row.reason) for row in waiting.effect.waits] == [
            (peer, "review_cap"), (second, "route_unavailable"),
        ]
        replay = dispatch(scheduler, result.state, "next-start", 17, birch=1, maple=1)
        assert replay.state is result.state and replay.effect == result.effect
        full = dispatch(scheduler, replay.state, "peer-start", 17, birch=1, maple=1)
        assert full.state is replay.state and full.effect.status == "waiting"
        assert [(row.vote, row.reason) for row in full.effect.waits] == [(peer, "review_cap")]
    else:
        granted = dispatch(scheduler, state, "peer-start", 16, birch=1, maple=1)
        assert granted.effect.reservation.vote == peer
        assert granted.effect.waits == ()


def headroom_document(cap, *, cross_family=True):
    doc = document(cap=cap, require_cross_family=cross_family, lenses=[
        {"name": "correctness-peer", "host_pref": ["maple"], "voting": True},
        {"name": "style", "host_pref": ["maple"], "voting": False},
    ])
    doc["model_settings"]["roles"]["reviewer.correctness"] = {"hosts": ["birch", "maple"]}
    return doc


def settle_required_first_round(scheduler, state):
    required = vote(scheduler, "first", obj="orchard")
    started = dispatch(scheduler, enqueue(scheduler, state, required, 1), "first-start", 2, birch=1, maple=1)
    done = scheduler.settle_vote(started.state, terminal(scheduler, started.effect.reservation, 3), now=3)
    assert done.effect.settlement.verdict == "accept"
    return done.state


@pytest.mark.parametrize("known_by", ["pending", "live", "settled"])
@pytest.mark.parametrize("cross_family", [False, True], ids=["family-off", "family-on"])
def test_review_cap_reserves_for_round_known_through_a_lens(scheduler, known_by, cross_family):
    state = open_schedule(scheduler, headroom_document(2, cross_family=cross_family))
    state = settle_required_first_round(scheduler, state)
    peer = vote(scheduler, "peer", obj="orchard", role="correctness-peer")
    required = vote(scheduler, "second", obj="orchard", round_id="round-two")
    if known_by == "pending":
        other_lens = replace(required, attempt="other-lens", role="correctness-peer")
        state = enqueue(scheduler, enqueue(scheduler, state, peer, 4), other_lens, 5)
        waiting_votes = [peer, other_lens]
    else:
        other_lens = replace(required, attempt="other-lens", role="style")
        started = dispatch(scheduler, enqueue(scheduler, state, other_lens, 4), "style-start", 5, birch=1, maple=2)
        assert started.effect.reservation.vote == other_lens and started.effect.reservation.voting is False
        state = started.state
        if known_by == "settled":
            record = terminal(scheduler, started.effect.reservation, 6)
            state = scheduler.settle_vote(state, record, now=6).state
        state = enqueue(scheduler, state, peer, 7)
        waiting_votes = [peer]

    waiting = dispatch(scheduler, state, "second-start", 8, birch=1, maple=2)
    assert waiting.effect.status == "waiting" and waiting.state is state
    assert [(row.vote, row.reason) for row in waiting.effect.waits] == [
        (item, "review_cap") for item in waiting_votes
    ]
    retried = dispatch(scheduler, enqueue(scheduler, state, required, 9), "second-start", 10, birch=1, maple=2)
    assert retried.effect.reservation.vote == required
    assert [(row.vote, row.reason) for row in retried.effect.waits] == [
        (item, "review_cap") for item in waiting_votes
    ]

    done = scheduler.settle_vote(retried.state, terminal(scheduler, retried.effect.reservation, 11), now=11)
    full = dispatch(scheduler, done.state, "peer-start", 12, birch=1, maple=2)
    assert full.state is done.state and full.effect.status == "waiting"
    assert [(row.vote, row.reason) for row in full.effect.waits] == [
        (item, "review_cap") for item in waiting_votes
    ]


@pytest.mark.parametrize("cap", [3, 4], ids=["two-owed-no-spare", "two-owed-one-spare"])
def test_review_cap_reserves_one_entry_per_owing_round(scheduler, cap):
    state = settle_required_first_round(scheduler, open_schedule(scheduler, headroom_document(cap)))
    peer = vote(scheduler, "peer", obj="orchard", role="correctness-peer")
    second = vote(scheduler, "second", obj="orchard", round_id="round-two")
    third = vote(scheduler, "third", obj="orchard", round_id="round-three")
    second_lens = replace(second, attempt="second-lens", role="correctness-peer")
    third_lens = replace(third, attempt="third-lens", role="correctness-peer")
    for now, item in enumerate((peer, second_lens, third_lens, second), start=4):
        state = enqueue(scheduler, state, item, now)

    result = dispatch(scheduler, state, "next-start", 8, birch=2, maple=2)
    if cap == 3:
        assert result.effect.reservation.vote == second
        assert [(row.vote, row.reason) for row in result.effect.waits] == [
            (item, "review_cap") for item in (peer, second_lens, third_lens)
        ]
    else:
        assert result.effect.reservation.vote == peer
        done = scheduler.settle_vote(result.state, terminal(scheduler, result.effect.reservation, 9), now=9)
        result = dispatch(scheduler, done.state, "second-start", 10, birch=2, maple=2)
        assert result.effect.reservation.vote == second
        assert [(row.vote, row.reason) for row in result.effect.waits] == [
            (item, "review_cap") for item in (second_lens, third_lens)
        ]

    result = dispatch(scheduler, enqueue(scheduler, result.state, third, 11), "third-start", 12, birch=2, maple=2)
    assert result.effect.reservation.vote == third
    remaining_lenses = (peer, second_lens, third_lens) if cap == 3 else (second_lens, third_lens)
    assert [(row.vote, row.reason) for row in result.effect.waits] == [
        (item, "review_cap") for item in remaining_lenses
    ]


def test_review_cap_ignores_lens_rounds_of_another_object(scheduler):
    state = settle_required_first_round(scheduler, open_schedule(scheduler, headroom_document(2)))
    other = vote(scheduler, "other", obj="nursery", round_id="round-two", role="correctness-peer")
    peer = vote(scheduler, "peer", obj="orchard", role="correctness-peer")
    state = enqueue(scheduler, enqueue(scheduler, state, peer, 4), other, 5)
    result = dispatch(scheduler, state, "peer-start", 6, birch=2, maple=2)
    assert result.effect.reservation.vote == peer
    assert result.effect.waits == ()


@pytest.mark.parametrize("cap,case_count", [(2, 65), (3, 517)], ids=["two-rounds", "three-rounds"])
def test_review_cap_headroom_for_all_short_request_orders(scheduler, cap, case_count):
    doc = headroom_document(cap)
    doc["run_config"]["limits"]["votes_max"] = 4
    initial = open_schedule(scheduler, doc)
    requests = tuple(
        vote(scheduler, f"{kind}-{index}", obj="orchard", round_id=f"round-{index}", role=role)
        for index in range(cap)
        for kind, role in (("required", "reviewer.correctness"), ("lens", "correctness-peer"))
    )
    tested = 0
    for length in range(5):
        for order in permutations(requests, length):
            state = initial
            known_rounds = set()
            issued_correctness = set()
            issued = 0
            for now, request in enumerate(order, start=1):
                state = enqueue(scheduler, state, request, now)
                known_rounds.add(request.target.round_id)
                result = dispatch(scheduler, state, f"start-{now}", now, birch=4, maple=4)
                state = result.state
                row = result.effect.reservation
                if row is None:
                    assert result.effect.status == "waiting"
                    continue
                assert row.voting is True
                if row.vote.role == "reviewer.correctness":
                    issued_correctness.add(row.vote.target.round_id)
                else:
                    owing_rounds = known_rounds - issued_correctness
                    assert cap - issued > len(owing_rounds), (order, row.vote, owing_rounds)
                issued += 1
            tested += 1
    assert tested == case_count


def test_terminal_binding_and_replay_cannot_release_another_round(scheduler):
    state = open_schedule(scheduler)
    original = vote(scheduler, "original", obj="orchard")
    newer = vote(scheduler, "newer", obj="orchard")
    newer = replace(newer, target=replace(newer.target, round_id="round-two"))
    state = enqueue(scheduler, state, original, 1)
    started = dispatch(scheduler, state, "start", 1, birch=2)
    state = enqueue(scheduler, started.state, newer, 2)
    concurrent = dispatch(scheduler, state, "start-newer", 2, birch=2)
    obsolete = terminal(scheduler, started.effect.reservation, 3, state="superseded", verdict=None, evidence=None)
    for changed in (
        replace(obsolete, vote=replace(original, target=replace(original.target, owner="other-owner"))),
        replace(obsolete, vote=replace(original, target=replace(original.target, tree="c" * 40))),
        replace(obsolete, vote=replace(original, target=replace(original.target, review_object="other-object"))),
        replace(obsolete, vote=replace(original, attempt="newer")),
        replace(obsolete, host="maple"), replace(obsolete, family="codex"), replace(obsolete, reviewer="other-reviewer"),
    ):
        refused = scheduler.settle_vote(concurrent.state, changed, now=3)
        assert refused.state is concurrent.state and refused.effect.reason == "reservation_mismatch"
    retired = scheduler.settle_vote(concurrent.state, obsolete, now=3)
    assert retired.effect.settlement.retry_allowed is False
    conflicting = scheduler.settle_vote(retired.state, replace(obsolete, finished_at=4), now=4)
    assert conflicting.state is retired.state and conflicting.effect.reason == "terminal_conflict"
    pending = enqueue(scheduler, retired.state, vote(scheduler, "third"), 4)
    assert dispatch(scheduler, pending, "waiting", 4, birch=1).effect.status == "waiting"
    replay = scheduler.settle_vote(pending, obsolete, now=4)
    assert replay.state is pending and replay.effect == retired.effect
    live = terminal(scheduler, concurrent.effect.reservation, 4)
    done = scheduler.settle_vote(replay.state, live, now=4)
    assert dispatch(scheduler, done.state, "opened", 5, birch=1).effect.reservation.vote.attempt == "third"


def test_malformed_capacity_and_multiline_identity_leave_state_untouched(scheduler):
    state = open_schedule(scheduler)
    candidate = vote(scheduler, "candidate")
    invalid = scheduler.queue_vote(state, replace(candidate, attempt="candidate\nextra"), now=1)
    assert invalid.state is state and invalid.effect.reason == "invalid_input"
    state = enqueue(scheduler, state, candidate, 1)
    live = capacity(scheduler, birch=1)
    for snapshot, reason in ((live * 17, "limit_exceeded"), (live * 2, "invalid_capacity"), (None, "invalid_input")):
        refused = scheduler.reserve_vote(state, "grant", snapshot, now=1)
        assert refused.state is state and refused.effect.reason == reason
    assert dispatch(scheduler, state, "grant", 1, birch=1).effect.reservation.vote == candidate


def test_concurrent_reconciliation_produces_one_immutable_successor(scheduler):
    state = enqueue(scheduler, open_schedule(scheduler), vote(scheduler, "candidate"), 1)
    result = dispatch(scheduler, state, "grant", 1, birch=1)
    record = terminal(scheduler, result.effect.reservation, 2)
    with ThreadPoolExecutor(max_workers=2) as pool:
        pending = [pool.submit(scheduler.settle_vote, result.state, record, now=2) for _ in range(2)]
        first, second = (item.result(timeout=5) for item in pending)
    assert first.state == second.state and first.effect == second.effect
    assert first.state is not result.state
    replay = scheduler.settle_vote(first.state, record, now=2)
    assert replay.state is first.state and replay.effect == first.effect


def test_recurrence_requires_per_consumer_admission_and_is_lineage_scoped(scheduler):
    state = open_schedule(scheduler)
    first = scheduler.FindingPass("orchard", "cross-ref", "one", EVIDENCE)
    recorded = scheduler.record_finding(state, first)
    assert recorded.effect.status == "recorded"
    second = replace(first, pass_id="two")
    consumers = (
        scheduler.ConsumerSite("fruit-reader", "orchard/fruit.py", "validator-a"),
        scheduler.ConsumerSite("seed-reader", "orchard/seed.py", "validator-b"),
    )
    admissions = tuple(scheduler.ConsumerAdmission(site, "lease-" + site.consumer) for site in consumers)
    comparison = scheduler.Comparison(30, 6, admissions)
    for invalid in (None, replace(comparison, consumers=admissions[:1]),
                    replace(comparison, consumers=(replace(admissions[0], lease=None), admissions[1]))):
        refused = scheduler.record_finding(recorded.state, second, expected_consumers=consumers, comparison=invalid)
        assert refused.state is recorded.state and refused.effect.reason == "comparison_required"
    assessed = scheduler.record_finding(recorded.state, second, expected_consumers=consumers, comparison=comparison)
    assert assessed.effect.status == "comparison_recorded"
    assert assessed.effect.next_action == "request_coordinator_disposition"
    assert assessed.effect.comparison == comparison
    revised = scheduler.record_finding(assessed.state, replace(second, receipt="c" * 64))
    assert revised.state is assessed.state and revised.effect == assessed.effect
    other = scheduler.record_finding(revised.state, replace(first, lineage="nursery"))
    assert other.effect.status == "recorded"
    assert other.effect.comparison is None


def test_explicit_recurrence_threshold_counts_distinct_passes(scheduler):
    state = open_schedule(scheduler, document(recurrence_threshold=3))
    first = scheduler.FindingPass("orchard", "cross-ref", "one", EVIDENCE)
    result = scheduler.record_finding(state, first)
    replay = scheduler.record_finding(result.state, replace(first, receipt="c" * 64))
    assert replay.state is result.state and replay.effect == result.effect
    second = scheduler.record_finding(replay.state, replace(first, pass_id="two"))
    assert second.effect.status == "recorded"
    third = scheduler.record_finding(second.state, replace(first, pass_id="three"))
    assert third.state is second.state and third.effect.reason == "comparison_required"
