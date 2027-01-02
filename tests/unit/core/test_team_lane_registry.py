# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Exact proposal and coordinator decision recovery through the public API."""
from copy import deepcopy
from dataclasses import FrozenInstanceError
from hashlib import sha256
import json
import os
import stat
from types import SimpleNamespace

import pytest

from aegis_core import storage_confined, team_delivery_handoff, team_lane_journal, team_profile
from aegis_core.team_landing_registry import RegistryRow

ATTEMPT = "a" * 64
MARKED = "docs/index"
WHOLE = "catalog"
BASE = b"\xff\n# BEGIN items\nx|old\n# END items\nend"
OUTPUT = b"\xff\n# BEGIN items\nx|new\n# END items\nend"
SET = dict(path=MARKED, key="x", owner="lake", source_revision="v3", operation="set", value="new")
ADD = dict(SET, path=WHOLE, key="b", value="é")
REMOVE = dict(ADD, operation="remove", value=None)
ROWS = [SET, ADD, SET, REMOVE]
WAIT = "waiting_for_approval"
STALE = "stale_approval"
INVALID = "registry_invalid"
UNAVAILABLE = "registry_unavailable"
ACTIONS = {
    STALE: "Recover current evidence and review again.",
    WAIT: "Ask the coordinator to approve.",
    INVALID: "Reconcile the record with the coordinator.",
    UNAVAILABLE: "Verify private storage and reread.",
    "registry_busy": "Retry after the holder finishes.",
    "handoff_mismatch": "Recover the completed writer attempt.",
    "declarations_missing": "Supply a version 1 encoded handoff.",
    "invalid_declarations": "Correct the version 1 declarations.",
}


@pytest.fixture
def service():
    from aegis_core import team_lane_registry
    return team_lane_registry


@pytest.fixture
def runtime(tmp_path):
    if os.name != "posix" or not storage_confined.descriptor_supported():
        pytest.skip("requires POSIX private descriptor storage")
    path = tmp_path.resolve() / "private" / "records"
    path.mkdir(mode=0o700, parents=True)
    return path


def canonical(data):
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(raw):
    return sha256(raw).hexdigest()


def record_path(runtime, key=ATTEMPT):
    return runtime / (key + ".json")


def evidence(tmp_path, rows=ROWS, branch="stable", key=ATTEMPT, lane="beta", *, empty=False):
    checkout = tmp_path / lane
    checkout.mkdir(exist_ok=True)
    info = checkout.stat()
    specs = [dict(path=WHOLE, separator="\t", key="all", encoding="whole_file"),
             dict(path=MARKED, separator="|", key="items", encoding="line_table")]
    settings = dict(target_branch=branch, registries=[] if empty else specs)
    landing = team_profile.resolve(repo={"policy": {"landing": settings}})["profile"]["policy"]["landing"]
    data = dict(version=1, prose="Ready", requested_tests=[], host_reruns=[], registry_proposals=rows,
                message_paragraphs=[])
    raw = team_delivery_handoff.encode_declarations(key, 2, data, landing=landing)
    writer = dict(refused=False, status="done", outcome="done", handoff_sha256=digest(raw),
                  phase_receipt=dict(attempt_key=key, writer_round=2, completed_phase="writer",
                                     next_phase="qualification"))
    return dict(raw=raw, writer=writer, landing=landing, checkout_id=(info.st_dev, info.st_ino), policy=None,
                bases={MARKED: ("100755", BASE), WHOLE: (None, None)}, lane=lane, claim_revision="c" * 64,
                attempt_key=key, writer_round=2, proposer="lake", source_revision="v3", coordinator="lead",
                authority_revision="d" * 64)


def refused(result, reason, action=None):
    assert result.state == ("stale" if reason == STALE else "hold")
    assert (result.reason, result.next_action) == (reason, action or ACTIONS[reason])
    assert (result.digest, result.generation, result.rows, result.rendered) == ("", "", (), ())


def propose(service, runtime, facts, **kwargs):
    return service.propose_registry(runtime, current=lambda: deepcopy(facts), **kwargs)


def expected_proposal(facts, present=False):
    return dict(lane="beta", claim_revision="c" * 64, attempt_key=ATTEMPT, writer_round=2,
                handoff_sha256=digest(facts["raw"]), proposer="lake", source_revision="v3",
                coordinator="lead", authority_revision="d" * 64, landing_sha256=digest(canonical(facts["landing"])),
                rows=ROWS, tables=[
                    dict(path=MARKED, base_mode="100755", base_sha256=digest(BASE), rendered_sha256=digest(OUTPUT)),
                    dict(path=WHOLE, base_mode="100644" if present else None,
                         base_sha256=digest(b"") if present else None, rendered_sha256=digest(b"") if present else None)])


def frame(proposal, generation, approval=None):
    data = dict(schema="lane-registry-v1", state="approved" if approval else "proposed", generation=generation,
                proposal=proposal, proposal_sha256=digest(canonical(proposal)), approval=approval)
    return canonical(dict(data, checksum=digest(canonical(data))))


def test_proposal(service, tmp_path, runtime):
    facts = evidence(tmp_path)
    for present in (False, True):
        root = runtime / str(present)
        root.mkdir(mode=0o700)
        if present:
            facts["bases"][WHOLE] = ("100644", b"")
        expected = expected_proposal(facts, present)
        result = propose(service, root, facts)
        assert (result.state, result.reason, result.next_action) == ("proposed", WAIT, ACTIONS[WAIT])
        assert result.rows == tuple(RegistryRow(**row) for row in ROWS)
        assert result.rendered == ((MARKED, OUTPUT), (WHOLE, b"" if present else None))
        assert result.digest == digest(canonical(expected))
        assert len(result.generation) == 64 and bytes.fromhex(result.generation).hex() == result.generation
        assert record_path(root).read_bytes() == frame(expected, result.generation)
        assert "catalog" not in repr(result) and result.digest not in repr(result)
        with pytest.raises(FrozenInstanceError):
            result.digest = "other"


def test_reader(service, tmp_path, monkeypatch):
    root = tmp_path / "missing"
    facts = evidence(tmp_path, [], empty=True)
    assert propose(service, root, facts) == service.RegistryResult(state="empty")
    changed = evidence(tmp_path)
    changed["landing"] = facts["landing"]
    refused(propose(service, root, changed), "registry_undeclared", "Check the declared registry path: docs/index.")
    extra = json.loads(json.loads(facts["raw"])["text"])
    extra["approval"] = True
    for text, reason in [(json.dumps(extra), "invalid_declarations"), ("unstructured", "declarations_missing")]:
        raw = team_lane_journal.encode_handoff(ATTEMPT, 2, text)
        facts.update(raw=raw, writer=dict(facts["writer"], handoff_sha256=digest(raw)))
        refused(propose(service, root, facts), reason)
    refused(propose(service, root, dict(facts, raw=b"changed")), "handoff_mismatch")
    valid = evidence(tmp_path)
    for change in (None, dict(valid, coordinator="lake"), dict(valid, writer_round=True),
                   dict(valid, attempt_key="z" * 64), dict(valid, checkout_id=(1, False)),
                   dict(valid, proposer="x\n"), dict(valid, source_revision="é" * 41)):
        refused(propose(service, root, change), STALE)
    monkeypatch.setattr(storage_confined, "descriptor_supported", lambda: False)
    unsupported = tmp_path / "unsupported"
    unsupported.mkdir(mode=0o700)
    refused(propose(service, unsupported.resolve(), valid), UNAVAILABLE)
    assert not list(unsupported.iterdir())
    assert not root.exists()


def test_mismatch(service, tmp_path, runtime):
    bad_key = "gh" + "p_" + "a" * 36
    row = dict(ADD, key=bad_key)
    for rows in ([row, dict(REMOVE, key=bad_key), dict(row, value="foreign")],
                 [dict(row, owner="other")], [dict(row, source_revision="old")]):
        result = propose(service, runtime, evidence(tmp_path, rows))
        refused(result, "registry_mismatch", "Correct the rows or table. beta/catalog/[REDACTED]")
        assert bad_key not in repr(result) and str(runtime) not in repr(result)
    for base in (None, [None, None], (None, b""), (b"100644", BASE), ("100755", None),
                 ("100644", b"bad"), ("100644", b"x" * 1048577)):
        facts = evidence(tmp_path)
        facts["bases"][MARKED] = base
        refused(propose(service, runtime, facts), "registry_mismatch", "Correct the rows or table. beta/docs/index/x")
    assert not list(runtime.iterdir())


def test_record_validation(service, tmp_path, runtime):
    facts = evidence(tmp_path)
    first = propose(service, runtime, facts)
    path = record_path(runtime)
    original = path.read_bytes()
    p = expected_proposal(facts)
    data = json.loads(original)
    del data["checksum"]
    newer = dict(data, schema="lane-registry-v2")
    malformed = [original + b"\n", original.replace(b'"lake"', b'"pond"'), b'{"x":1,"x":2}',
                 b"x" * 262145, b"[" * 20, b"\xff", b"null", b'{"x":NaN}',
                 canonical(dict(newer, checksum=digest(canonical(newer))))]
    for change in (dict(writer_round=True), dict(rows=[]), dict(extra=True), dict(coordinator="lake"),
                   dict(rows=[dict(SET, key=[])], tables=p["tables"][:1]), dict(tables=p["tables"][::-1]),
                   dict(rows=[dict(SET, owner="pond"), ADD]), dict(rows=[SET, ADD, dict(SET, value="other")])):
        malformed.append(frame(dict(p, **change), first.generation))
    for raw in malformed:
        path.write_bytes(raw)
        refused(propose(service, runtime, facts), INVALID)
        assert path.read_bytes() == raw
    divergent = frame(dict(p, claim_revision="e" * 64), first.generation)
    path.write_bytes(divergent)
    refused(propose(service, runtime, facts), STALE)
    assert path.read_bytes() == divergent
    path.write_bytes(original)
    assert propose(service, runtime, facts) == first


def test_custody(service, tmp_path, runtime):
    import fcntl
    from conftest import symlink_or_skip

    facts = evidence(tmp_path)
    for path in (runtime / "missing", runtime.parent, runtime):
        if path != runtime / "missing":
            path.chmod(0o750)
        refused(propose(service, path, facts), UNAVAILABLE)
    runtime.chmod(0o700)
    inside = tmp_path / "beta" / "private"
    inside.mkdir(mode=0o700)
    refused(propose(service, inside.resolve(), facts), UNAVAILABLE)
    fd = os.open(runtime, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        refused(propose(service, runtime, facts), "registry_busy")
    finally:
        os.close(fd)
    assert not list(runtime.iterdir())
    first = propose(service, runtime, facts)
    path = record_path(runtime)
    for mode in (0o640, 0o400, 0o700):
        path.chmod(mode)
        refused(propose(service, runtime, facts), UNAVAILABLE)
    path.chmod(0o600)
    linked = runtime / "other"
    os.link(path, linked)
    refused(propose(service, runtime, facts), UNAVAILABLE)
    linked.unlink()
    path.rename(linked)
    symlink_or_skip(linked, path)
    refused(propose(service, runtime, facts), UNAVAILABLE)
    path.unlink()
    linked.rename(path)
    assert propose(service, runtime, facts) == first
    alias = tmp_path / "alias"
    symlink_or_skip(runtime.parent, alias, target_is_directory=True)
    refused(propose(service, alias / runtime.name, facts), UNAVAILABLE)


def test_capture(service, tmp_path, runtime):
    facts = evidence(tmp_path)
    for change in (None, dict(facts, authority_revision="e" * 64), dict(facts, checkout_id=(1, 3))):
        captures = iter([facts, change])
        refused(service.propose_registry(runtime, current=lambda: next(captures)), STALE)
    assert not list(runtime.iterdir())

    def swap():
        if runtime.exists():
            runtime.parent.rename(tmp_path / "original")
            runtime.mkdir(mode=0o700, parents=True)
        return deepcopy(facts)

    captures = iter([lambda: facts, swap])
    refused(service.propose_registry(runtime, current=lambda: next(captures)()), UNAVAILABLE)
    assert not list(runtime.iterdir()) and not list((tmp_path / "original" / runtime.name).iterdir())


def approve(service, runtime, facts, result, approver="lead", **changes):
    args = dict(current=lambda: deepcopy(facts), expected_digest=result.digest,
                expected_generation=result.generation, approver=approver)
    return service.approve_registry(runtime, **{**args, **changes})


def grant(result):
    return dict(policy_id="release", policy_revision="b" * 64,
                expected_digest=result.digest, expected_generation=result.generation)


def decision(result, policy=None):
    return dict(approver="lead", digest=result.digest, generation=result.generation,
                policy_id=policy and policy["policy_id"], policy_revision=policy and policy["policy_revision"])


def test_empty_approval(service, tmp_path):
    facts = evidence(tmp_path, [], empty=True)
    root = tmp_path / "missing"
    blank = service.RegistryResult("empty")
    assert approve(service, root, facts, blank) == blank
    for change in (dict(expected_digest="x"), dict(expected_generation="x")):
        refused(approve(service, root, facts, blank, **change), STALE)
    assert not root.exists()


def test_personal(service, tmp_path, runtime):
    facts = evidence(tmp_path)
    path = record_path(runtime)
    preview = propose(service, runtime, facts, dry_run=True)
    assert preview.state == "preview" and not preview.generation and preview.rendered
    refused(approve(service, runtime, facts, preview, dry_run=True), STALE)
    assert not list(runtime.iterdir())
    first = propose(service, runtime, facts)
    original = path.read_bytes()
    inode = path.stat().st_ino
    assert propose(service, runtime, facts) == first
    refused(approve(service, runtime, facts, first, None), WAIT)
    for result in (propose(service, runtime, facts, dry_run=True),
                   approve(service, runtime, facts, first, dry_run=True)):
        assert result == service.RegistryResult("preview", "", "", first.digest, first.generation,
                                                first.rows, first.rendered)
    assert path.read_bytes() == original and path.stat().st_ino == inode
    approved = approve(service, runtime, facts, first)
    assert approved == service.RegistryResult("approved", "", "", first.digest, first.generation,
                                              first.rows, first.rendered)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert path.read_bytes() == frame(expected_proposal(facts), first.generation, decision(first))
    after = path.stat().st_ino
    assert after != inode
    assert approve(service, runtime, facts, first) == propose(service, runtime, facts) == approved
    assert approve(service, runtime, facts, first, dry_run=True) == result
    assert propose(service, runtime, facts, dry_run=True) == result
    refused(approve(service, runtime, dict(facts, policy=grant(first)), first, None), STALE)
    assert path.stat().st_ino == after


def test_policy(service, tmp_path, runtime):
    facts = evidence(tmp_path)
    first = propose(service, runtime, facts)
    path = record_path(runtime)
    original = path.read_bytes()
    policy = grant(first)
    for wrong in ([], {}, dict(policy, extra=True), dict(policy, expected_generation="0" * 64),
                  dict(policy, expected_digest="9" * 64), dict(policy, policy_id="x\ny"),
                  dict(policy, policy_revision=False)):
        refused(approve(service, runtime, dict(facts, policy=wrong), first, None), STALE)
    facts["policy"] = policy
    for impersonator in ("other", "lake", "lead\n", True):
        refused(approve(service, runtime, facts, first, impersonator), STALE)
    assert propose(service, runtime, facts) == first
    assert approve(service, runtime, facts, first, None, dry_run=True).state == "preview"
    assert path.read_bytes() == original
    approved = approve(service, runtime, facts, first, None)
    assert approved.state == "approved"
    expected = frame(expected_proposal(facts), first.generation, decision(first, policy))
    assert path.read_bytes() == expected
    inode = path.stat().st_ino
    assert propose(service, runtime, facts) == approve(service, runtime, facts, first, None) == approved
    refused(approve(service, runtime, facts, first), STALE)
    for revoked in (None, dict(policy, policy_revision="1" * 64), dict(policy, policy_id="other")):
        changed = dict(facts, policy=revoked)
        refused(propose(service, runtime, changed), STALE)
        refused(approve(service, runtime, changed, first, None), STALE)
    assert path.read_bytes() == expected and path.stat().st_ino == inode


def test_drift(service, tmp_path, runtime):
    facts = evidence(tmp_path)
    first = propose(service, runtime, facts)
    path = record_path(runtime)
    original = path.read_bytes()
    other = evidence(tmp_path, key="e" * 64)
    refused(approve(service, runtime, other, first), STALE)
    second = propose(service, runtime, other)
    assert second.rendered == first.rendered and second.digest != first.digest
    second_path = record_path(runtime, other["attempt_key"])
    second_bytes = second_path.read_bytes()
    refused(approve(service, runtime, other, first), STALE)
    refused(approve(service, runtime, facts, second), STALE)
    assert second_path.read_bytes() == second_bytes
    for changed in (dict(facts, claim_revision="0" * 64), dict(facts, authority_revision="1" * 64),
                    dict(facts, coordinator="new"), evidence(tmp_path, branch="candidate"),
                    evidence(tmp_path, [SET, SET, ADD, REMOVE])):
        refused(approve(service, runtime, changed, first), STALE)
        refused(propose(service, runtime, changed), STALE)
    for base in (("100644", BASE), ("100755", BASE.replace(b"old", b"prev"))):
        changed = deepcopy(facts)
        changed["bases"][MARKED] = base
        refused(approve(service, runtime, changed, first), STALE)
    for change in (dict(expected_digest="2" * 64), dict(expected_generation="3" * 64)):
        refused(approve(service, runtime, facts, first, **change), STALE)
    assert path.read_bytes() == original
    path.unlink()
    fresh = propose(service, runtime, facts)
    assert fresh.digest == first.digest and fresh.generation != first.generation
    refused(approve(service, runtime, facts, first), STALE)
    assert propose(service, runtime, facts) == fresh


def test_two_lanes(service, tmp_path, runtime):
    left = evidence(tmp_path, [ADD])
    right = evidence(tmp_path, [SET], branch="candidate", key="e" * 64, lane="gamma")
    left["bases"][WHOLE] = ("100644", b"a\told\n")
    table = tmp_path / "beta" / WHOLE
    table.write_bytes(left["bases"][WHOLE][1])
    marked = tmp_path / "gamma" / MARKED
    marked.parent.mkdir()
    marked.write_bytes(BASE)
    one = propose(service, runtime, left)
    two = propose(service, runtime, right)
    assert approve(service, runtime, left, one).state == "approved"
    assert propose(service, runtime, left).state == "approved"
    assert propose(service, runtime, right) == two
    assert two.state == "proposed" and two.reason == WAIT
    assert table.read_bytes() == b"a\told\n" and marked.read_bytes() == BASE


def test_final_capture(service, tmp_path, runtime):
    facts = evidence(tmp_path)
    first = propose(service, runtime, facts)
    path = record_path(runtime)
    original = path.read_bytes()
    for change in (None, dict(facts, claim_revision="1" * 64), evidence(tmp_path, branch="other")):
        sequence = iter([facts, change])
        refused(approve(service, runtime, facts, first, current=lambda: next(sequence)), STALE)
        assert path.read_bytes() == original
    facts["policy"] = grant(first)
    calls = []

    def mutate():
        if calls:
            facts["policy"]["policy_revision"] = "3" * 64
        calls.append(1)
        return facts.copy()

    refused(approve(service, runtime, facts, first, None, current=mutate), STALE)
    assert path.read_bytes() == original
    facts["policy"] = None

    def replace():
        other = runtime / "replacement"
        other.write_bytes(original)
        other.chmod(0o600)
        other.replace(path)
        return facts

    sequence = iter([lambda: facts, replace])
    refused(approve(service, runtime, facts, first, current=lambda: next(sequence)()), UNAVAILABLE)
    assert path.read_bytes() == original
    assert approve(service, runtime, facts, first).state == "approved"
    sequence = iter([facts, None])
    refused(service.propose_registry(runtime, current=lambda: next(sequence)), STALE)


def test_interrupted(service, tmp_path, runtime, monkeypatch):
    facts = evidence(tmp_path)
    path = record_path(runtime)

    def uncertain(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError("private diagnostic")
        os.fsync(fd)

    def before(fd):
        raise OSError("private diagnostic")

    monkeypatch.setattr(storage_confined, "os", SimpleNamespace(**{**vars(os), "fsync": before}))
    refused(propose(service, runtime, facts), UNAVAILABLE)
    assert not list(runtime.iterdir())
    monkeypatch.setattr(storage_confined, "os", SimpleNamespace(**{**vars(os), "fsync": uncertain}))
    refused(propose(service, runtime, facts), UNAVAILABLE)
    inode = path.stat().st_ino
    first = propose(service, runtime, facts)
    assert first.state == "proposed" and path.stat().st_ino == inode
    monkeypatch.setattr(storage_confined, "os", SimpleNamespace(**{**vars(os), "fsync": before}))
    refused(approve(service, runtime, facts, first), UNAVAILABLE)
    assert propose(service, runtime, facts) == first and path.stat().st_ino == inode
    monkeypatch.setattr(storage_confined, "os", SimpleNamespace(**{**vars(os), "fsync": uncertain}))
    refused(approve(service, runtime, facts, first), UNAVAILABLE)
    monkeypatch.setattr(storage_confined, "os", SimpleNamespace(**{**vars(os)}))
    inode = path.stat().st_ino
    assert approve(service, runtime, facts, first).state == "approved"
    assert path.stat().st_ino == inode


def test_bound_record(service, tmp_path, runtime):
    facts = evidence(tmp_path)
    first = propose(service, runtime, facts)
    path = record_path(runtime)
    original = path.read_bytes()
    proposal = expected_proposal(facts)
    for row in (dict(SET, key="a|b"), dict(SET, value="a|b"), dict(SET, path="missing")):
        changed = deepcopy(proposal)
        changed["rows"] = [row, ADD]
        changed["tables"][0]["path"] = row["path"]
        raw = frame(changed, first.generation)
        path.write_bytes(raw)
        refused(approve(service, runtime, facts, first), INVALID)
        assert path.read_bytes() == raw
    for change in (dict(approver="other"), dict(digest="3" * 64), dict(policy_id="only"),
                   dict(extra=True), dict(generation="e" * 64)):
        raw = frame(proposal, first.generation, dict(decision(first), **change))
        path.write_bytes(raw)
        refused(propose(service, runtime, facts), INVALID)
        assert path.read_bytes() == raw
    path.write_bytes(original)
    assert approve(service, runtime, facts, first).state == "approved"


def test_precedence(service, tmp_path, runtime):
    facts = evidence(tmp_path)
    first = propose(service, runtime, facts)
    path = record_path(runtime)
    original = path.read_bytes()
    malformed = dict(facts, policy={"extra": True})
    path.write_bytes(b"{}")
    refused(approve(service, runtime, malformed, first, None), INVALID)
    path.write_bytes(original)
    refused(approve(service, runtime, malformed, first, None), STALE)
    path.chmod(0o640)
    refused(approve(service, runtime, malformed, first, None), UNAVAILABLE)
    stale = dict(malformed, claim_revision=False)
    refused(propose(service, runtime, stale), STALE)
    refused(propose(service, runtime, dict(malformed, raw=b"corrupt")), "handoff_mismatch")
    assert path.read_bytes() == original
