# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Public contract for crediting one reviewed gate on a recovered writer."""
from copy import deepcopy
from dataclasses import replace
import json
from threading import Barrier, Thread

from aegis_core import team_gate
from aegis_core.team_review import FormalReviewRound


def _check(candidate):
    from aegis_core.team_delivery import check_gate

    return check_gate(**candidate)


def _run(candidate, key="run", shard=team_gate.DEFAULT_SHARD, attempt=1, state="completed",
         counts=True, extra=None, serialized=False):
    tree = candidate["tree"]
    before = dict(worktree="grove", source_revision="b" * len(tree), source_tree=tree,
                  dirty_content_sha256=team_gate.EMPTY_STATUS, dirty_state_sha256=team_gate.EMPTY_STATUS,
                  dirty_entries=0)
    admitted = dict(before=before, command=deepcopy(candidate["command"]), gate=deepcopy(candidate["gate"]),
                    shard=shard, attempt=attempt)
    candidate["admissions"][key] = dict(admitted, expects_tests=True, origin="direct")
    result = dict(deepcopy(admitted), schema=team_gate.GATE_RECEIPT_SCHEMA, tree=tree, state=state,
                  exit_code=int(state != "completed"), after=deepcopy(before), process_stopped_confirmed=True)
    if counts:
        result["tests"] = dict(total=3, passed=2, failed=0, errors=0, skipped=1)
    result.update(extra or {})
    payload = json.dumps(result, indent=2).encode() if serialized else result
    candidate["completions"][key] = dict(state=state, verified=True, settled=True,
                                         result_sha256=team_gate.evidence_digest(payload))
    candidate["receipts"].append(payload)


def _vote(candidate, key, role, family, *, verdict="accept", **changes):
    formal = candidate["formal_round"]
    owner = dict(role=role, reviewer=key, family=family, tree=formal.tree,
                 review_object=formal.review_object, round_id=formal.round_id, attempt=1)
    owner.update(changes)
    result = dict(owner, verdict=verdict, state="completed")
    candidate["review_evidence"][key] = dict(owner, verified=True, result_sha256=team_gate.evidence_digest(result))
    candidate["reviews"].append(result)


def _candidate(width=40, *, shards=None, second="birch", verdict="accept", reuse=True, required=True, **run):
    tree = "a" * width
    phase = dict(attempt_key="c" * 64, writer_round=1, completed_phase="writer", next_phase="qualification")
    writer = dict(status="done", outcome="done", refused=False, handoff_sha256="d" * 64,
                  phase_receipt=phase, checked_at=36)
    gate = dict(name="harvest", runner="local", selector="list", tests=["fruit.py"],
                must_pass=required, reuse_identical_tree=reuse)
    if shards:
        gate["shards"] = list(shards)
        run.setdefault("shard", shards[0])
    candidate = dict(tree=tree, attempt_key="c" * 64, writer_round=1, handoff_sha256="d" * 64,
                     writer=writer, gate=gate, command=["check", "fruit.py"],
                     formal_round=FormalReviewRound("orchard", "spring", tree, "lead", "oak", True),
                     receipts=[], admissions={}, completions={}, reviews=[], review_evidence={},
                     gate_ids=("run",), vote_ids=("east", "west"))
    _run(candidate, **run)
    _vote(candidate, "east", "reviewer.correctness", "elm")
    _vote(candidate, "west", "reviewer.security", second, verdict=verdict)
    return candidate


def _success(width=40, shards=1):
    return dict(status="done", refused=False, reason="exact_tree_pass", tree="a" * width,
                tests=dict(total=3 * shards, passed=2 * shards, failed=0, errors=0, skipped=shards))


def _hold(reason, advice):
    return dict(status="hold", refused=True, reason=reason, next_action=advice)


def _refusal(code):
    return _hold(code, team_gate.NEXT_ACTIONS[code] + " Re-evaluate after repair before launching any gate run.")


def test_exact_counts_and_serialized_evidence():
    for width in (40, 64):
        for serialized in (False, True):
            candidate = _candidate(width, serialized=serialized)
            assert _check(candidate) == _success(width)
            assert _check(candidate) == _success(width)
            if serialized:
                candidate["receipts"][0] += b" "
                assert _check(candidate) == _refusal("invalid_receipt")


def test_only_completed_writer_before_reading_evidence():
    sample = _candidate()
    writer = sample["writer"]
    phase = writer["phase_receipt"]
    expected = _hold("handoff_mismatch", "Recover the completed writer attempt.")
    legacy = dict(writer)
    del legacy["phase_receipt"]
    missing = dict(phase)
    del missing["completed_phase"]
    bad_phases = [
        missing, dict(phase, extra=True), dict(phase, attempt_key="f" * 64),
        dict(phase, completed_phase="review"), dict(phase, next_phase="launch"),
        dict(phase, writer_round=True), dict(phase, writer_round=2),
    ]
    grant = dict(status="done", refused=False, launch=True, attempt_key=sample["attempt_key"])
    bad_writers = [
        None, grant, legacy, dict(writer, refused=0), dict(writer, status="hold"),
        dict(writer, outcome="red"), dict(writer, outcome="pending"),
        dict(writer, handoff_sha256="e" * 64), *(dict(writer, phase_receipt=p) for p in bad_phases),
    ]
    for bad in bad_writers:
        assert _check(dict(sample, writer=bad, receipts=[b"{"])) == expected
    for field, bad in (("writer_round", True), ("attempt_key", "a" * 64), ("handoff_sha256", "f" * 64)):
        assert _check(dict(sample, receipts=[b"{"], **{field: bad})) == expected
    for invalid in (0, -1, 1.0):
        changed = dict(writer, phase_receipt=dict(phase, writer_round=invalid))
        assert _check(dict(sample, writer_round=invalid, writer=changed)) == expected
    for invalid in ("A" * 64, "b" * 63, "c" * 63 + "\n", None):
        changed = dict(writer, phase_receipt=dict(phase, attempt_key=invalid))
        assert _check(dict(sample, attempt_key=invalid, writer=changed)) == expected
        changed = dict(writer, handoff_sha256=invalid)
        assert _check(dict(sample, handoff_sha256=invalid, writer=changed)) == expected
    assert _check(sample) == _success()


def test_formal_tree_and_resolved_selection():
    sample = _candidate()
    expected = _hold("round_mismatch", "Read the formal round for this tree.")
    for override in (dict(formal_round=None), dict(formal_round={}), dict(tree="A" * 40),
                     dict(tree=None), dict(tree="b" * 40)):
        assert _check(dict(sample, gate=None, **override)) == expected
    assert _check(dict(sample, command=["check", "seed.py"])) == _hold(
        "stale_command", "Run the gate with the current configured local command.")
    assert _check(dict(sample, command=[])) == _hold("invalid_command", team_gate.NEXT_ACTIONS["invalid_command"])
    assert _check(sample) == _success()


def test_required_gate_and_exact_attempt_sets():
    sample = _candidate()
    gate_hold = _hold("gate_binding", "Check the admitted gate attempts.")
    vote_hold = _hold("vote_binding", "Check the admitted review attempts.")
    assert _check(_candidate(required=False)) == gate_hold
    for gate in (None, {}, dict(sample["gate"], must_pass=False), dict(sample["gate"], must_pass=1)):
        assert _check(dict(sample, gate=gate, vote_ids=())) == gate_hold
    for field, maps, maximum, expected in (
        ("gate_ids", ("admissions", "completions"), team_gate.MAX_RECEIPTS, gate_hold),
        ("vote_ids", ("review_evidence",), team_gate.MAX_REVIEWS, vote_hold),
    ):
        ids = sample[field]
        first, rest = ids[0], ids[1:]
        for invalid in ((), list(ids), ids * 2, ("other", *rest), ids + ("extra",), None):
            assert _check(dict(sample, **{field: invalid})) == expected
        for name in maps:
            rows = sample[name]
            for wrong in (None, {}, dict(rows, extra=rows[first]), {"new": rows[first]}):
                assert _check(dict(sample, **{name: wrong})) == expected
        for replacement in ("other", "", "x" * 129, "a\nb", "a\x00", "\u2028", "\ud800", 3, "z" * 128):
            changed = deepcopy(sample)
            for name in maps:
                changed[name][replacement] = changed[name].pop(first)
            assert _check(changed) == expected
            changed[field] = (replacement, *rest)
            if replacement in ("other", "z" * 128):
                assert _check(changed) == _success()
            else:
                assert _check(changed) == expected
        for keys in ((), ids * 2, tuple(str(i) for i in range(maximum + 1))):
            changed = dict(sample, **{field: keys})
            for name in maps:
                changed[name] = dict.fromkeys(keys, sample[name][first])
            assert _check(changed) == expected
    assert _check(dict(sample, gate_ids=(), vote_ids=())) == gate_hold
    assert _check(sample) == _success()


def test_reader_refusals_and_runs():
    sample = _candidate()
    altered = dict(sample["receipts"][0], attempt=2)
    assert _check(dict(sample, receipts=[altered])) == _refusal("invalid_receipt")
    assert _check(_candidate(extra={"unrecognized": "marker"})) == _refusal("invalid_receipt")
    assert _check(dict(sample, receipts=[b"{marker"])) == _refusal("invalid_json")
    assert _check(dict(sample, receipts=[b" " * (team_gate.MAX_RECEIPT_BYTES + 1)])) == _refusal("limit_exceeded")
    assert _check(dict(sample, receipts=[])) == _hold(
        "stale_incomplete", "Run the configured local gate afresh to replace incomplete evidence.")
    assert _check(_candidate(counts=False)) == _hold(
        "missing_test_evidence", "Run the configured local gate with test-count reporting enabled.")
    for state in ("failed", "timed_out"):
        assert _check(_candidate(state=state)) == _hold(
            "red_evidence", "Fix the failing gate run. Rerun the gate to record a newer exact-tree PASS across all shards.")
    assert _check(_candidate(reuse=False)) == _hold(
        "reuse_disabled", "Run the configured local gate; exact-tree reuse is disabled by policy.")
    assert _check(sample) == _success()


def test_only_one_current_direct_run_per_shard():
    sample = _candidate(shards=("seed", "fruit"))
    assert _check(sample) == _hold(
        "partial_evidence", "Run the missing or incomplete gate shards before reusing this tree.")
    _run(sample, "next", "fruit")
    sample["gate_ids"] = ("run", "next")
    assert _check(sample) == _success(shards=2)
    reversed_gate = dict(sample["gate"], shards=["fruit", "seed"])
    assert _check(dict(sample, gate=reversed_gate)) == _hold(
        "stale_config", "Run the gate under the current policy.gates configuration.")
    expected = _hold("gate_binding", "Check the admitted gate attempts.")
    for shard in ("seed", "outside"):
        extra = deepcopy(sample)
        _run(extra, "retry", shard, attempt=2)
        extra["gate_ids"] += ("retry",)
        assert _check(extra) == expected
    for counts in (True, False):
        optional = _candidate(counts=counts)
        optional["admissions"]["run"]["expects_tests"] = False
        assert _check(optional) == expected
    unspecified = _candidate()
    del unspecified["admissions"]["run"]["origin"]
    assert _check(unspecified) == _hold(
        "stale_incomplete", "Run the configured local gate afresh to replace incomplete evidence.")
    assert _check(sample) == _success(shards=2)


def test_formal_votes_and_foreign_evidence():
    unavailable = _hold("review_unavailable", "Complete the required voting reviews before reusing or advancing this gate.")
    sample = _candidate()
    sample["review_evidence"]["west"]["verified"] = False
    assert _check(sample) == unavailable
    sample["review_evidence"]["west"]["verified"] = True
    assert _check(sample) == _success()
    assert _check(dict(sample, reviews=sample["reviews"][:1])) == _refusal("invalid_review")
    encoded = [json.dumps(row, indent=2).encode() for row in sample["reviews"]]
    assert _check(dict(sample, reviews=encoded)) == _refusal("invalid_review")
    assert _check(dict(sample, formal_round=replace(sample["formal_round"], round_id="summer"))) == unavailable
    shared = _candidate(second="elm")
    assert _check(shared) == unavailable
    shared["formal_round"] = replace(shared["formal_round"], require_cross_family=False)
    assert _check(shared) == _success()
    assert _check(_candidate(verdict="reject")) == _hold(
        "review_blocked", "Address the blocking review findings and rerun the gate on the updated tree.")
    for change in (dict(tree="d" * 40), dict(review_object="garden"), dict(round_id="summer")):
        foreign = deepcopy(sample)
        _vote(foreign, "north", "reviewer.security", "ash", **change)
        foreign["vote_ids"] += ("north",)
        assert _check(foreign) == _hold("vote_binding", "Check the admitted review attempts.")
        foreign["admissions"]["run"]["expects_tests"] = False
        assert _check(foreign) == _hold("gate_binding", "Check the admitted gate attempts.")


def test_concurrent_results_are_independent():
    sample = _candidate()
    before = deepcopy(sample)
    held = dict(sample, receipts=[b"marker-not-json"])
    answers = [None, None, None]
    start = Barrier(len(answers), timeout=5)

    def read(index, candidate):
        start.wait()
        answers[index] = _check(candidate)

    threads = [Thread(target=read, args=(i, arg)) for i, arg in enumerate((sample, sample, held))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
        assert not thread.is_alive()
    assert answers == [_success(), _success(), _refusal("invalid_json")]
    answers[0]["tests"]["passed"] = 0
    assert answers[1] == _success()
    assert _check(sample) == _success()
    assert sample == before
