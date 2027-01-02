# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Exact proposal and coordinator decision recovery through the public API."""
from copy import deepcopy
from dataclasses import FrozenInstanceError, replace
from functools import partial
from hashlib import sha256
import json
import os
import stat
from types import SimpleNamespace

import pytest

from aegis_core import storage_confined, team, team_delivery_handoff, team_lane_journal, team_profile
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


UNPROVED = "registry_unproved"
CONFLICT = "registry_lease_conflict"
DESYNC = "registry_desync"
ACTIONS[UNPROVED] = "Obtain application evidence."


def run_registry(operation, runtime, root, facts, result, **changes):
    args = dict(current=lambda: deepcopy(facts), expected_digest=result.digest,
                expected_generation=result.generation)
    return operation(runtime, root, **{**args, **changes})


def authorize(service, runtime, facts, *, written=False):
    first = propose(service, runtime, facts)
    assert first.state == "proposed"
    if written:
        facts["policy"] = grant(first)
    approved = approve(service, runtime, facts, first, None if written else "lead")
    assert approved.state == "approved"
    facts.update(leases=team.LeaseSet(), now=100, authorization=(
        "lead", facts["authority_revision"], facts["claim_revision"], facts["attempt_key"],
        approved.digest, approved.generation, facts["checkout_id"],
        tuple((row.path, row.key, row.operation) for row in approved.rows)))
    return approved


def prepared(service, runtime, tmp_path, *, written=False, mode=0o751):
    facts = evidence(tmp_path, [SET, ADD, SET])
    root = tmp_path / facts["lane"]
    table = root / MARKED
    table.parent.mkdir()
    table.write_bytes(BASE)
    table.chmod(mode)
    return root, facts, authorize(service, runtime, facts, written=written)


def snapshot(*paths):
    return [(p.stat().st_ino, stat.S_IMODE(p.stat().st_mode), p.read_bytes()) if p.exists() else None
            for p in paths]


def test_application_empty(service, tmp_path, monkeypatch):
    missing = tmp_path / "missing"
    blank = service.RegistryResult("empty")
    monkeypatch.setattr(storage_confined, "descriptor_supported", lambda: False)
    for operation in (service.apply_registry, service.verify_registry):
        for empty in (True, False):
            facts = evidence(tmp_path, [], empty=empty)
            assert run_registry(operation, missing, tmp_path, facts, blank) == blank
            refused(run_registry(operation, missing, tmp_path, facts, blank, expected_digest="x"), STALE)
        refused(run_registry(operation, missing, tmp_path, evidence(tmp_path), blank), UNAVAILABLE)
    refused(run_registry(service.apply_registry, missing, tmp_path, facts, blank, dry_run=0), STALE)
    assert not missing.exists()


def test_application_order(service, runtime, tmp_path):
    facts = evidence(tmp_path)
    root = tmp_path / "beta"
    blank = service.RegistryResult("empty")
    for step, reason in enumerate((UNPROVED, WAIT, STALE)):
        if step == 1:
            first = propose(service, runtime, facts)
        if step == 2:
            blank = approve(service, runtime, facts, first)
        for operation in (service.apply_registry, service.verify_registry):
            refused(run_registry(operation, runtime, root, facts, blank), reason)


def test_application_authority(service, runtime, tmp_path):
    import fcntl

    root, facts, approval = prepared(service, runtime, tmp_path, written=True)
    apply = partial(run_registry, service.apply_registry, runtime, root)
    path = record_path(runtime)
    original = snapshot(path, root / MARKED, root / WHOLE)
    with storage_confined.open_directory(None, runtime) as anchor:
        fcntl.flock(anchor.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        refused(apply(facts, approval), "registry_busy")
    grant_key = facts["authorization"]
    for change in (dict(policy=None), dict(claim_revision="9" * 64), dict(authority_revision="8" * 64),
                   dict(bases={**facts["bases"], MARKED: ("100755", OUTPUT)}),
                   dict(authorization=grant_key[:-1] + (grant_key[-1][:2],)),
                   dict(authorization=grant_key[:-1] + (list(grant_key[-1]),)),
                   dict(authorization=grant_key[:3] + ("f" * 64,) + grant_key[4:])):
        refused(apply(dict(facts, **change), approval), STALE)
    for change in (dict(expected_generation="1" * 64), dict(expected_digest="0" * 64), dict(dry_run=1)):
        refused(apply(facts, approval, **change), STALE)
    for changed in (None, dict(facts, authorization=None), dict(facts, policy=None)):
        calls = iter((facts, changed))
        refused(apply(facts, approval, current=lambda: next(calls), dry_run=True), STALE)
    assert snapshot(path, root / MARKED, root / WHOLE) == original
    path.write_bytes(b"null")
    refused(apply(facts, approval), INVALID)
    path.write_bytes(original[0][2])
    assert apply(facts, approval).state == "applied"
    record = json.loads(path.read_bytes())
    del record["checksum"]
    for change in (dict(done=True), dict(done=-1), dict(done=1), dict(done=3), dict(state="applying"),
                   dict(done=True, state="applying"), dict(done=False, state="applying"),
                   dict(extra=0), dict(checkout_id=[False, 1]), dict(modes=[0o644, 0o644]),
                   dict(modes=[0o751, 0o664]), dict(modes=[True, 0o644]), dict(modes=[])):
        bad = dict(record, **change)
        path.write_bytes(canonical(dict(bad, checksum=digest(canonical(bad)))))
        refused(apply(facts, approval), INVALID)
    bad = dict(record, checkout_id=[1, 2])
    path.write_bytes(canonical(dict(bad, checksum=digest(canonical(bad)))))
    refused(apply(facts, approval), STALE)


def test_application_leases(service, runtime, tmp_path):
    key = "gh" + "p_" + "a" * 36
    facts = evidence(tmp_path, [dict(ADD, key=key)])
    approval = authorize(service, runtime, facts)
    root = tmp_path / "beta"
    apply = partial(run_registry, service.apply_registry, runtime, root)
    lease = team.Lease("beta", "writer", "lake", "claim", 1, None, ("/cat*",), 90, 20, "a" * 40)
    before = snapshot(record_path(runtime), root / WHOLE)
    for change in (dict(leases=None), dict(leases=team.LeaseSet([])), dict(leases=team.LeaseSet((None,))),
                   dict(now=None), dict(now=True), dict(now=-1), dict(leases=team.LeaseSet((lease,))),
                   dict(leases=team.LeaseSet(unreadable=(team.Unreadable("beta", "ref", "oid", "bad"),))),
                   dict(now=110, leases=team.LeaseSet((replace(lease, branch="branch"),)))):
        refused(apply(dict(facts, **change), approval), CONFLICT,
                "Resolve the conflicting lease. beta/catalog/[REDACTED]")
    assert snapshot(record_path(runtime), root / WHOLE) == before
    facts.update(now=110, leases=team.LeaseSet((lease,)))

    def advancing():
        facts["now"] += 1
        return facts.copy()

    assert apply(facts, approval, current=advancing).state == "applied"


def test_application_replay(service, runtime, tmp_path):
    root, facts, approved = prepared(service, runtime, tmp_path)
    original = deepcopy(facts)
    paths = record_path(runtime), root / MARKED, root / WHOLE
    apply = partial(run_registry, service.apply_registry, runtime, root, facts, approved)
    verify = partial(run_registry, service.verify_registry, runtime, root, facts, approved)
    before = snapshot(*paths)
    refused(verify(), UNPROVED)
    assert apply(dry_run=True) == service.RegistryResult("preview")
    assert snapshot(*paths) == before
    assert apply() == replace(approved, state="applied")
    after = snapshot(*paths)
    assert verify() == replace(approved, state="verified")
    assert apply() == replace(approved, state="applied")
    assert propose(service, runtime, facts) == approve(service, runtime, facts, approved) == approved
    assert propose(service, runtime, facts, dry_run=True) == replace(approved, state="preview")
    assert approve(service, runtime, facts, approved, dry_run=True) == replace(approved, state="preview")
    assert snapshot(*paths) == after and facts == original
    paths[1].write_bytes(BASE)
    for operation in (verify, apply):
        refused(operation(), DESYNC, "Ask the coordinator to reconcile. beta/docs/index/x")
    assert snapshot(*paths)[0] == after[0] and paths[1].read_bytes() == BASE


@pytest.mark.parametrize("mode,other", [(0o644, 0o664), (0o664, 0o644), (0o755, 0o775), (0o775, 0o755)])
def test_application_modes(service, runtime, tmp_path, mode, other):
    facts = evidence(tmp_path, [SET, REMOVE])
    root = tmp_path / "beta"
    marked, whole = root / MARKED, root / WHOLE
    marked.parent.mkdir()
    raw = b"head\r\n" + BASE + b"\r\n\xfe"
    marked.write_bytes(raw)
    marked.chmod(mode)
    facts["bases"][MARKED] = ("100755" if mode & 0o100 else "100644", raw)
    if mode & 0o100:
        whole.write_bytes(b"b\told\n")
        facts["bases"][WHOLE] = ("100644", whole.read_bytes())
    approved = authorize(service, runtime, facts)
    assert run_registry(service.apply_registry, runtime, root, facts, approved).state == "applied"
    assert marked.read_bytes() == raw.replace(b"old", b"new")
    assert stat.S_IMODE(marked.stat().st_mode) == mode
    assert (whole.read_bytes() if whole.exists() else None) == (b"" if mode & 0o100 else None)
    marked.chmod(other)
    before = snapshot(marked, whole, record_path(runtime))
    assert run_registry(service.verify_registry, runtime, root, facts, approved).state == "verified"
    assert snapshot(marked, whole, record_path(runtime)) == before


def test_application_custody(service, runtime, tmp_path):
    from conftest import symlink_or_skip

    root, facts, approved = prepared(service, runtime, tmp_path)
    table, whole, path = root / MARKED, root / WHOLE, record_path(runtime)
    original = snapshot(path)
    apply = partial(run_registry, service.apply_registry, runtime, root, facts, approved)
    action = "Ask the coordinator to reconcile. beta/docs/index/x"
    refused(run_registry(service.apply_registry, runtime, tmp_path, facts, approved), DESYNC, action)
    other = tmp_path / "other"
    (other / MARKED).parent.mkdir(parents=True)
    (other / MARKED).write_bytes(BASE)
    (other / MARKED).chmod(0o751)
    refused(run_registry(service.apply_registry, runtime, other, facts, approved, dry_run=True), DESYNC, action)
    whole.write_bytes(b"foreign")
    refused(apply(), DESYNC, "Ask the coordinator to reconcile. beta/catalog/b")
    whole.unlink()
    for mode in (0, 0o200):
        table.chmod(mode)
        refused(apply(), UNAVAILABLE)
    table.chmod(0o751)
    os.link(table, whole)
    refused(apply(), DESYNC, action)
    whole.unlink()
    symlink_or_skip(table, whole)
    refused(apply(), DESYNC, "Ask the coordinator to reconcile. beta/catalog/b")
    whole.unlink()
    old = root / "old"
    table.parent.rename(old)
    refused(apply(), DESYNC, action)
    symlink_or_skip(old, table.parent, target_is_directory=True)
    refused(apply(), DESYNC, action)
    table.parent.unlink()
    old.rename(table.parent)
    calls = []

    def swap():
        if calls:
            table.parent.rename(old)
            table.parent.mkdir()
            table.write_bytes(BASE)
            table.chmod(0o751)
        calls.append(1)
        return deepcopy(facts)

    refused(apply(current=swap), DESYNC, action)
    assert snapshot(path) == original and table.read_bytes() == BASE and not whole.exists()
    assert apply().state == "applied"
    table.chmod(0o771)
    refused(apply(), DESYNC, action)


@pytest.mark.parametrize("stop,done", [(1, 0), (2, 0), (3, 1), (4, 1), (5, 2)])
def test_application_resume(service, runtime, tmp_path, monkeypatch, stop, done):
    root, facts, approved = prepared(service, runtime, tmp_path)
    marked, whole, path = root / MARKED, root / WHOLE, record_path(runtime)
    apply = partial(run_registry, service.apply_registry, runtime, root, facts, approved)
    verify = partial(run_registry, service.verify_registry, runtime, root, facts, approved)
    flushed = []

    def interrupt(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            flushed.append(fd)
            if len(flushed) == stop:
                raise OSError("uncertain")
        os.fsync(fd)

    monkeypatch.setattr(storage_confined, "os", SimpleNamespace(**{**vars(os), "fsync": interrupt}))
    refused(apply(), UNAVAILABLE)
    monkeypatch.setattr(storage_confined, "os", os)
    record = json.loads(path.read_bytes())
    assert record["schema"] == "lane-registry-application-v1"
    assert record["state"] == ("applied" if done == 2 else "applying")
    assert record["done"] == done and record["modes"] == [0o751, 0o644]
    assert marked.read_bytes() == (BASE if stop == 1 else OUTPUT)
    assert whole.exists() == (stop >= 4)
    before = snapshot(marked, whole, path)
    if done < 2:
        refused(verify(), UNPROVED)
    assert propose(service, runtime, facts) == approve(service, runtime, facts, approved) == approved
    assert snapshot(marked, whole, path) == before
    assert apply() == replace(approved, state="applied")
    assert verify() == replace(approved, state="verified")
    after = snapshot(marked, whole, path)
    assert after[0][1:] == (0o751, OUTPUT) and after[1][1:] == (0o644, "b\té\n".encode())
    for index, threshold in enumerate((2, 4, 5)):
        if stop >= threshold:
            assert after[index] == before[index]


def test_application_landing(service, runtime, tmp_path):
    from shutil import which
    from aegis_core import team_landing_registry as landing
    from aegis_core.merge_queue_types import Review
    from tests.helpers_team_git import IDENTITY, make_store, owned_git

    if which("git") is None:
        pytest.skip("needs git")
    proofs = []
    for lane, key, rows in (("beta", ATTEMPT, [SET, ADD, dict(SET, key="y")]),
                            ("gamma", "e" * 64, [dict(ADD, path="other")])):
        facts = evidence(tmp_path, rows if lane == "beta" else [ADD], key=key, lane=lane)
        if lane == "gamma":
            policy = facts["landing"]
            policy["registries"] = [dict(policy["registries"][0], path="other")]
            facts["bases"] = {"other": (None, None)}
            data = json.loads(json.loads(facts["raw"])["text"])
            data["registry_proposals"] = rows
            facts["raw"] = team_delivery_handoff.encode_declarations(key, 2, data, landing=policy)
            facts["writer"]["handoff_sha256"] = digest(facts["raw"])
        root = tmp_path / lane
        git = partial(owned_git, root)
        git("init", "-q", "-b", "stable")
        if lane == "beta":
            (root / MARKED).parent.mkdir()
            (root / MARKED).write_bytes(BASE)
            (root / MARKED).chmod(0o755)
        git("add", ".")
        git("commit", "--allow-empty", "-qm", "base")
        base = git("rev-parse", "HEAD").decode().strip()
        git("checkout", "-qb", "reviewed")
        approval = authorize(service, runtime, facts)
        result = run_registry(service.apply_registry, runtime, root, facts, approval)
        assert result.rows == tuple(RegistryRow(**row) for row in rows)
        git("add", ".")
        git("commit", "-qm", "reviewed")
        head, tree = git("rev-parse", "HEAD", "HEAD^{tree}").decode().split()
        proofs.append((root, facts, approval, base, head, tree))
    for root, facts, approval, base, head, tree in proofs:
        verified = run_registry(service.verify_registry, runtime, root, facts, approval)
        assert verified == replace(approval, state="verified")
        inputs = dict(landing=facts["landing"], rows=verified.rows, reviews=(Review("review", head, tree, "ACCEPT", True),))
        with make_store(root) as store:
            proof = landing.build_candidate(store, identity=IDENTITY, reviewed_base=base, target_oid=base,
                                            reviewed_head=head, attempt_id="attempt", **inputs)
            assert proof.rows == verified.rows
            assert landing.recompute_proof(store, proof, **inputs) == proof


def test_application_rechecks(service, runtime, tmp_path):
    root, facts, approved = prepared(service, runtime, tmp_path)
    marked, whole, path = root / MARKED, root / WHOLE, record_path(runtime)
    apply = partial(run_registry, service.apply_registry, runtime, root, facts, approved)
    first = snapshot(path, marked, whole)

    def replace_same(target):
        other = tmp_path / "replacement"
        other.write_bytes(target.read_bytes())
        other.chmod(stat.S_IMODE(target.stat().st_mode))
        other.replace(target)
        return facts

    for target, reason in ((path, UNAVAILABLE), (marked, DESYNC)):
        calls = iter((lambda: facts, lambda: replace_same(target)))
        refused(apply(current=lambda: next(calls)()), reason,
                "Ask the coordinator to reconcile. beta/docs/index/x" if target == marked else None)
    assert path.read_bytes() == first[0][2] and marked.read_bytes() == BASE and not whole.exists()

    def revoke():
        if json.loads(path.read_bytes())["state"] == "applying":
            return dict(facts, authorization=None)
        return facts

    refused(apply(current=revoke), STALE)
    assert json.loads(path.read_bytes())["done"] == 0 and marked.read_bytes() == BASE

    def conflict():
        if marked.read_bytes() == OUTPUT:
            return dict(facts, leases=None)
        return facts

    refused(apply(current=conflict), CONFLICT, "Resolve the conflicting lease. beta/docs/index/x")
    assert json.loads(path.read_bytes())["done"] == 0 and not whole.exists()

    def lose_final():
        return None if json.loads(path.read_bytes())["state"] == "applied" else facts

    refused(apply(current=lose_final), STALE)
    final = snapshot(path, marked, whole)
    assert apply() == replace(approved, state="applied")
    assert snapshot(path, marked, whole) == final


def test_application_exact_output(service, runtime, tmp_path, monkeypatch):
    root, facts, approved = prepared(service, runtime, tmp_path)
    path = record_path(runtime)
    marked, whole = root / MARKED, root / WHOLE
    marked.write_bytes(OUTPUT)
    whole.write_bytes("b\té\n".encode())
    before = snapshot(marked, whole)
    states = []

    def observe():
        record = json.loads(path.read_bytes())
        states.append((record["state"], record.get("done")))
        return facts

    assert run_registry(service.apply_registry, runtime, root, facts, approved, current=observe).state == "applied"
    assert ("applying", 0) in states and ("applying", 1) in states and ("applied", 2) in states
    assert snapshot(marked, whole) == before
    directory = marked.parent.stat()

    def fail_close(fd):
        same = os.path.samestat(os.fstat(fd), directory)
        os.close(fd)
        if same:
            raise OSError("cleanup failed")

    monkeypatch.setattr(storage_confined, "os", SimpleNamespace(**{**vars(os), "close": fail_close}))
    refused(run_registry(service.verify_registry, runtime, root, facts, approved), UNAVAILABLE)
    monkeypatch.setattr(storage_confined, "os", os)
    assert run_registry(service.verify_registry, runtime, root, facts, approved).state == "verified"


def test_application_bounds(service, runtime, tmp_path):
    facts = evidence(tmp_path, [ADD])
    root = tmp_path / "beta"
    facts["checkout_id"] = (10 ** 5000, 0)
    approval = authorize(service, runtime, facts)
    # A different live root must refuse before any prospective progress encoding.
    refused(run_registry(service.apply_registry, runtime, root, facts, approval), DESYNC,
            "Ask the coordinator to reconcile. beta/catalog/b")
    facts["checkout_id"] = (root.stat().st_dev, root.stat().st_ino)
    facts["authorization"] = facts["authorization"][:6] + (facts["checkout_id"], facts["authorization"][-1])
    table = root / WHOLE
    for raw in (b"x" * 1048577, b"b\t\xc3\xa9\r\n", b""):
        table.write_bytes(raw)
        refused(run_registry(service.apply_registry, runtime, root, facts, approval), DESYNC,
                "Ask the coordinator to reconcile. beta/catalog/b")
    assert json.loads(record_path(runtime).read_bytes())["state"] == "approved"


def test_application_creation_race(service, runtime, tmp_path, monkeypatch):
    facts = evidence(tmp_path, [ADD])
    approved = authorize(service, runtime, facts)
    root = tmp_path / "beta"
    whole = root / WHOLE
    apply = partial(run_registry, service.apply_registry, runtime, root, facts, approved)

    def collide(source, target, **kwargs):
        if target == WHOLE:
            whole.mkdir()
        return os.link(source, target, **kwargs)

    monkeypatch.setattr(storage_confined, "os", SimpleNamespace(**{**vars(os), "link": collide}))
    refused(apply(), DESYNC, "Ask the coordinator to reconcile. beta/catalog/b")
    monkeypatch.setattr(storage_confined, "os", os)
    assert whole.is_dir() and json.loads(record_path(runtime).read_bytes())["done"] == 0
    whole.rmdir()
    assert apply() == replace(approved, state="applied")
