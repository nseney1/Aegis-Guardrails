# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Read-only credit for one required gate on a completed writer attempt."""
from aegis_core import team_gate
from aegis_core.team_review import FormalReviewRound
from aegis_core.team_review_control import ReviewRefusal, closed, sha, tree_oid

__all__ = ["check_gate"]

_PHASE_FIELDS = ("attempt_key", "writer_round", "completed_phase", "next_phase")
_MAX_ID_LENGTH = 128  # team_gate's evidence map key limit


def _hold(reason, next_action):
    return {"status": "hold", "refused": True, "reason": reason, "next_action": next_action}


def _writer_matches(writer, attempt_key, writer_round, handoff_sha256):
    if type(writer) is not dict or writer.get("refused") is not False:
        return False
    if writer.get("status") != "done" or writer.get("outcome") != "done":
        return False
    try:
        phase = closed(writer.get("phase_receipt"), _PHASE_FIELDS)
        return (
            sha(handoff_sha256) == sha(writer.get("handoff_sha256"))
            and sha(attempt_key) == sha(phase["attempt_key"])
            and type(writer_round) is int and writer_round > 0
            and type(phase["writer_round"]) is int and phase["writer_round"] == writer_round
            and phase["completed_phase"] == "writer"
            and phase["next_phase"] == "qualification"
        )
    except ReviewRefusal:
        return False


def _valid_id(value):
    return (type(value) is str and 0 < len(value) <= _MAX_ID_LENGTH
            and "\x00" not in value and value.splitlines() == [value]
            and not any(0xD800 <= ord(char) <= 0xDFFF for char in value))


def _bound(ids, limit, *records):
    if type(ids) is not tuple or not 0 < len(ids) <= limit:
        return False
    if any(type(rows) is not dict or len(rows) != len(ids) for rows in records):
        return False
    if not all(map(_valid_id, ids)):
        return False
    expected = set(ids)
    return len(expected) == len(ids) and all(
        all(map(_valid_id, rows)) and rows.keys() == expected for rows in records
    )


def _gate_hold():
    return _hold("gate_binding", "Check the admitted gate attempts.")


def _vote_hold():
    return _hold("vote_binding", "Check the admitted review attempts.")


def check_gate(*, tree, attempt_key, writer_round, handoff_sha256, writer,
               gate, command, formal_round, receipts, admissions, completions,
               reviews, review_evidence, gate_ids, vote_ids):
    """Credit just this gate and tree. The caller must recheck currency before effects.

    Supply one current owner snapshot for the lane and claim. Bind the tree,
    writer key, round and handoff digest to a fresh successful team_lane.writer
    recovery, the required gate, resolved selection-specific command, admitted
    FormalReviewRound and ordered tuples of expected gate and vote ids.
    Supply admissions, completions and checked review evidence independently
    of the untrusted receipts and reviews. Never derive owner values from them.

    Pass captured values only. gate_command binds the selection and gate_evidence
    covers runs on a commit. Pending edits need fresh qualification, never a
    fabricated clean witness. This check grants no delivery authority.
    """
    if not _writer_matches(writer, attempt_key, writer_round, handoff_sha256):
        return _hold("handoff_mismatch", "Recover the completed writer attempt.")
    try:
        matches = type(formal_round) is FormalReviewRound and tree_oid(tree) == formal_round.tree
    except ReviewRefusal:
        matches = False
    if not matches:
        return _hold("round_mismatch", "Read the formal round for this tree.")
    if type(gate) is not dict or gate.get("must_pass") is not True:
        return _gate_hold()
    if not _bound(gate_ids, team_gate.MAX_RECEIPTS, admissions, completions):
        return _gate_hold()
    if not _bound(vote_ids, team_gate.MAX_REVIEWS, review_evidence):
        return _vote_hold()

    try:
        answer = team_gate.decide_reuse(
            receipts, tree=tree, command=command, gate=gate, formal_round=formal_round,
            reviews=reviews, review_evidence=review_evidence, admissions=admissions, completions=completions,
        )
    except team_gate.GateRefusal as error:
        return _hold(error.code, error.next_action)
    if not answer["reusable"]:
        return _hold(answer["reason"], answer["next_action"])

    # General reuse can ignore historical attempts and votes for other objects.
    if (answer["stale_count"] or len(gate_ids) != len(answer["required_shards"])
            or answer["tests"] is None or any(
                row["expects_tests"] is not True or row.get("origin") != "direct"
                for row in admissions.values()
            )):
        return _gate_hold()
    if any(row["tree"] != tree or row.get("review_object") != formal_round.review_object
           or row.get("round_id") != formal_round.round_id for row in review_evidence.values()):
        return _vote_hold()
    return {"status": "done", "refused": False, "reason": "exact_tree_pass",
            "tree": tree, "tests": dict(answer["tests"])}
