# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Independent claim projections and a replayable origin verification witness."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import FrozenInstanceError, fields
from hashlib import sha256
from inspect import Parameter, signature
import json

import pytest

from aegis_core import gitsafe, primitives, team, team_mailbox_primitives as mailbox, team_paths


STATE = "state_unavailable"
LEASE = "lease_unavailable"
ADVICE = {
    STATE: "Reconcile the original claim and attempt records.",
    LEASE: "Check the original repository and lease history.",
}
ENDPOINT = "demo/lane/python"
LANE = "demo-python"


def rows(obj):
    if type(obj) is dict:
        return tuple((key, rows(value)) for key, value in obj.items())
    return obj


def identity(directory):
    info = directory.stat()
    return info.st_dev, info.st_ino


class Evidence:
    def __init__(self, root, width, linked, takeover):
        self.walk = tuple(map(identity, (root, root / "project")))
        private = identity(root / "private")
        common = identity(root / "common") if linked else private
        repo = dict(root="/project", workspace_id=self.walk[-1], git_dir_id=private, common_dir_id=common)
        setup = dict(schema="aegis.hierarchy-provision/v1", initiative="demo", mailbox_root="/mail",
                     source_commit="a" * width, source_tree="b" * width)
        self.data = dict(v=1, lane=LANE, role="implementer", owner=ENDPOINT, claim_id="e" * 16,
                         gen=1, branch="work", paths=["src/**", "doc"], ts=1700000000, ttl_s=1)
        blob = json.dumps(self.data).encode()
        oid = gitsafe.blob_id(blob, width)
        parsed = team.parse_lease(blob, LANE, oid)
        self.reply = primitives.envelope("aegis team claim", dict(workspace="/project", refs=team.LANES_REF,
                                         lane=LANE), schema="aegis.team.claim/v1", now=parsed.ts)
        self.reply.update(status="taken_over" if takeover else "claimed", oid=oid,
                          previous="c" * width if takeover else None, caller=None, warnings=[],
                          lease=team.lease_view(parsed, parsed.ts, []))
        self.reply = json.loads(json.dumps(self.reply))
        self.entry = dict(lane=LANE, claim_id=self.data["claim_id"], gen=1, oid=oid)
        self.claims = dict(version=1, repository=repo, plan_sha256="f" * 64, lanes={ENDPOINT: self.entry})
        self.governing = dict(setup, writer_claims=self.claims)
        self.owner = dict(setup=setup, project="/project", endpoint=ENDPOINT, plan_sha256="f" * 64,
                          branch="work", paths=("src/**", "doc"), done=dict(lease=LANE, oid=oid))
        self.current = dict(repository=repo.copy(), top_id=self.walk[-1], walk=self.walk,
                            ref=team.lane_ref(LANE), oid=oid, blob=blob)
        self.save()

    def pin(self):
        pin = dict(version=1, repository=self.claims["repository"], plan_sha256=self.claims["plan_sha256"],
                   initiative="demo", source_commit=self.governing["source_commit"],
                   source_tree=self.governing["source_tree"], mailbox="/mail", endpoint=ENDPOINT,
                   entry=self.entry)
        encoded = json.dumps(pin, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)
        self.owner["done"]["writer_claim_sha256"] = sha256(encoded.encode("ascii")).hexdigest()

    def save(self, raw=None):
        if raw is None:
            raw = (json.dumps(self.reply, sort_keys=True, indent=2) + "\n").encode()
        digest = sha256(raw).hexdigest()
        self.receipt = dict(raw=raw, index_sha256=digest)
        self.entry["receipt_sha256"] = digest
        self.pin()

    def rehash(self, blob):
        oid = gitsafe.blob_id(blob, len(self.entry["oid"]))
        self.current.update(blob=blob, oid=oid)
        self.entry["oid"] = self.owner["done"]["oid"] = self.reply["oid"] = self.reply["lease"]["oid"] = oid
        self.save()

    def inputs(self):
        return tuple(map(rows, (self.governing, self.owner, self.receipt, self.current)))


def check(args, code=None):
    from aegis_core import team_writer_attempt as attempt

    before = deepcopy(args)
    if code is None:
        result = attempt.verify_origin(*args)
        assert type(result) is attempt.Origin
        actual = (result.governing, result.owner, result.receipt, result.current)
        assert all(left is right for left, right in zip(actual, args))
        with pytest.raises(FrozenInstanceError):
            result.owner = ()
    else:
        with pytest.raises(attempt.AttemptRefusal) as caught:
            attempt.verify_origin(*args)
        exc = caught.value
        assert type(exc) is attempt.AttemptRefusal
        assert exc.code == exc.reason == str(exc) == code
        assert exc.args == (code,) and exc.next_action == ADVICE[code]
        assert exc.__cause__ is None and (exc.__context__ is None or exc.__suppress_context__)
    assert args == before


def physical(base, other):
    for key in ("workspace_id", "git_dir_id", "common_dir_id", "root"):
        case = deepcopy(base)
        case.current["repository"][key] = "/checkout" if key == "root" else other
        if key == "workspace_id":
            case.current.update(top_id=other, walk=(base.walk[0], other))
        check(case.inputs(), LEASE)
    case = deepcopy(base)
    case.current["repository"].update(root="/checkout", workspace_id=other, git_dir_id=other)
    case.current.update(top_id=other, walk=(base.walk[0], other))
    check(case.inputs(), LEASE)
    for change in (dict(top_id=other), dict(walk=base.walk[1:]), dict(walk=base.walk[::-1]),
                   dict(walk=base.walk[1:] * 2), dict(ref=team.lane_ref("demo-teams"))):
        case = deepcopy(base)
        case.current.update(change)
        check(case.inputs(), LEASE)


def selection(base):
    selected = (ENDPOINT, rows(base.entry))
    neighbor = ("demo/lane/teams", rows(dict(base.entry, lane="demo-teams")))
    for lanes, expected in (
        ((neighbor, selected), None), ((selected, neighbor), None), ((selected, selected), STATE),
        ((selected, (neighbor[0], selected[1])), STATE), ((neighbor,), STATE), ((selected, ()), STATE),
        ((selected, ("other/lane/teams", neighbor[1])), STATE), ((selected,) * 10001, STATE),
    ):
        case = deepcopy(base)
        case.claims["lanes"] = lanes
        check(case.inputs(), expected)
    for change in (dict(setup=dict(base.owner["setup"], source_tree="0" * 40)), dict(plan_sha256="0" * 64),
                   dict(endpoint="demo/lane/new"), dict(done=None), dict(paths=("doc", "doc"))):
        case = deepcopy(base)
        case.owner.update(change)
        check(case.inputs(), STATE)
    case = deepcopy(base)
    case.entry["claim_id"] = "0" * 16
    check(case.inputs(), STATE)
    case.pin()
    check(case.inputs(), LEASE)
    case = deepcopy(base)
    for i in range(1500):
        case.claims["lanes"][f"demo/lane/n{i}"] = dict(case.entry, lane=f"demo-n{i}")
    check(case.inputs(), STATE)


def saved(base):
    raw = base.receipt["raw"]
    case = deepcopy(base)
    case.receipt["raw"] = raw.rstrip()
    check(case.inputs(), STATE)
    case.receipt["index_sha256"] = sha256(raw.rstrip()).hexdigest()
    check(case.inputs(), STATE)
    case.save(raw.rstrip())
    check(case.inputs())
    case.reply["lease"]["claim_id"] = "1" * 16
    changed = json.dumps(case.reply).encode()
    case.receipt.update(raw=changed, index_sha256=sha256(changed).hexdigest())
    check(case.inputs(), STATE)
    case.save(changed)
    check(case.inputs(), LEASE)
    for change in (dict(lease=None), dict(status="renewed"), dict(previous="a" * 40),
                   dict(warnings=["\n"]), dict(caller={}), dict(checked_at="bad"), dict(extra=0)):
        case = deepcopy(base)
        case.reply.update(change)
        case.save()
        check(case.inputs(), STATE)
    for bad in (raw[:-3], b'{"caller":null,' + raw[1:], b"\xff", b" " * mailbox.MAX_BYTES + raw):
        case.save(bad)
        check(case.inputs(), STATE)
    case = deepcopy(base)
    del case.reply["scope"]
    case.save()
    check(case.inputs(), STATE)


def lease_details(base):
    for key, value in (
        ("oid", "0" * 40), ("owner", "demo/lane/new"), ("role", "reviewer"), ("claim_id", "0" * 16),
        ("branch", "other"), ("paths", ["doc", "src/**"]), ("gen", True), ("gen", 1.0),
        ("lane", "other"), ("expires_at", "2025-01-01T00:00:00Z"), ("expired", 0), ("clock_skew", 1),
        ("overlaps", ["bad/"]), ("overlaps", ["a", "a"]), ("extra", None),
        ("clock_basis", dict(clock="writer_utc", ts=base.data["ts"], ttl_s=True)),
    ):
        case = deepcopy(base)
        case.reply["lease"][key] = value
        case.save()
        check(case.inputs(), LEASE)
    for section, key, value in (("scope", "workspace", "/checkout"), ("scope", "lane", "other"),
                                ("scope", "refs", "other"), ("clock_basis", "ts", 0),
                                ("clock_basis", "clock", "other"), ("clock_basis", "ttl_s", 2)):
        case = deepcopy(base)
        (case.reply if section == "scope" else case.reply["lease"])[section][key] = value
        case.save()
        check(case.inputs(), LEASE)
    for inner in (False, True):
        case = deepcopy(base)
        del (case.reply["lease"] if inner else case.reply)["oid"]
        case.save()
        check(case.inputs(), LEASE)
    case = deepcopy(base)
    case.reply["lease"].update(expired=True, clock_skew=True, overlaps=["good"])
    case.reply["warnings"] = ["notice"]
    case.save()
    check(case.inputs())
    case.reply["lease"]["gen"] = 2 ** 64
    case.save()
    check(case.inputs(), STATE)
    case = deepcopy(base)
    case.current["blob"] += b" "
    check(case.inputs(), LEASE)
    for blob in (b"{}", b" " * (team.MAX_LEASE_BYTES + 1), json.dumps(dict(base.data, gen=2)).encode()):
        case.rehash(blob)
        check(case.inputs(), LEASE)
    # A mutually consistent view and object still need the original admission.
    for change in (dict(owner="demo/lane/teams"), dict(role="reviewer"), dict(branch="other"),
                   dict(gen=2), dict(claim_id="1" * 16), dict(paths=["doc", "src/**"])):
        case = deepcopy(base)
        case.reply["lease"].update(change)
        case.rehash(json.dumps(dict(base.data, **change)).encode())
        check(case.inputs(), LEASE)


def boundaries(base):
    case = deepcopy(base)
    case.claims["repository"]["root"] = case.current["repository"]["root"] = "/"
    case.owner["project"] = case.reply["scope"]["workspace"] = "/"
    case.current["walk"] = case.walk[1:]
    case.save()
    check(case.inputs())
    for root in ("//", "/x/", "/a/../b", "/.", "/a//b", "/a\\b", "/x" * 129, "/" + "a" * 32740):
        case = deepcopy(base)
        case.owner["project"] = root
        check(case.inputs(), STATE)
    for bad in (False, 1.0, -1, 2 ** 64):
        case = deepcopy(base)
        case.claims["repository"]["workspace_id"] = (bad, 0)
        check(case.inputs(), LEASE)
    for field, bad in (("gen", True), ("gen", 2 ** 53 + 1), ("claim_id", "A" * 16), ("lane", "other")):
        case = deepcopy(base)
        case.entry[field] = bad
        check(case.inputs(), LEASE)
    for field, bad in (("lease", "other"), ("oid", "1" * 40)):
        case = deepcopy(base)
        case.owner["done"][field] = bad
        check(case.inputs(), LEASE)


def structure(base):
    for index, expected in enumerate((STATE, STATE, STATE, LEASE)):
        args = list(base.inputs())
        args[index] = None
        check(tuple(args), expected)
    for index, key, expected in ((1, "project", STATE), (3, "ref", LEASE)):
        args = list(base.inputs())
        row = args[index]
        for malformed in (row[:-1], row + row[:1], row[:1] + row[:1] + row[2:], row[::-1], list(row)):
            args[index] = malformed
            check(tuple(args), expected)
        for value in (team_paths.LeaseGlob(dict(row)[key]), "\x00", "\ud800", float("inf"), []):
            args[index] = tuple((k, value if k == key else v) for k, v in row)
            check(tuple(args), expected)
    case = deepcopy(base)
    case.owner["paths"] = tuple(map(str, range(mailbox.MAX_JSON_ITEMS + 1)))
    check(case.inputs(), STATE)


def precedence(base):
    faults = (
        lambda x: x.claims["repository"].update(root="relative"),
        lambda x: x.entry.update(oid="bad"),
        lambda x: x.owner["done"].update(writer_claim_sha256="0" * 64),
        lambda x: x.owner.update(project="/elsewhere"),
        lambda x: x.receipt.update(index_sha256="0" * 64),
        lambda x: x.current.update(blob=b""),
    )
    for i, fault in enumerate(faults):
        case = deepcopy(base)
        fault(case)
        expected = STATE if i % 2 == 0 else LEASE
        check(case.inputs(), expected)
        if i + 1 < len(faults):
            faults[i + 1](case)
            check(case.inputs(), expected)
    case = deepcopy(base)
    case.claims["repository"]["git_dir_id"] = (True, 1)
    faults[2](case)
    check(case.inputs(), LEASE)


def test_verify_origin(tmp_path):
    from aegis_core import team_writer_attempt as attempt

    assert attempt.__all__ == ("Origin", "Attempt", "AttemptDecision", "AttemptRefusal", "verify_origin",
                               "prepare_attempt", "evaluate_attempt")
    names = ("governing", "owner", "receipt", "current")
    assert tuple(f.name for f in fields(attempt.Origin)) == names
    assert issubclass(attempt.AttemptRefusal, ValueError)
    for function, keys in ((attempt.verify_origin, names), (attempt.Origin, names),
                           (attempt.AttemptRefusal, ("code",))):
        parameters = signature(function).parameters
        assert tuple(parameters) == keys
        assert all(p.kind == Parameter.POSITIONAL_OR_KEYWORD and p.default is Parameter.empty
                   for p in parameters.values())

    for name in ("project", "private", "common", "copy"):
        (tmp_path / name).mkdir()
    other = identity(tmp_path / "copy")
    for width in (40, 64):
        for linked in (False, True):
            for takeover in (False, True):
                case = Evidence(tmp_path, width, linked, takeover)
                check(case.inputs())
                physical(case, other)
    base = Evidence(tmp_path, 40, True, False)
    selection(base)
    saved(base)
    lease_details(base)
    boundaries(base)
    structure(base)
    precedence(base)
    original = base.inputs()
    base.current["repository"]["git_dir_id"] = other
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(check, (original, base.inputs(), original), (None, LEASE, None)))
    check(original)


EVIDENCE = "evidence_unavailable"
LIVE = "writer_live"
ABSENT = "writer_absent"
REPLACED = "writer_replaced"
HAND = "named_handback"
STOP = "Check separate authority for handback or reassignment."
ANSWERS = {
    STATE: ("unknown", STATE, ADVICE[STATE]),
    LEASE: ("unknown", LEASE, ADVICE[LEASE]),
    EVIDENCE: ("unknown", EVIDENCE, "Retain the charge and reconcile the original attempt."),
    LIVE: ("live", LIVE, "Recheck authority and expiry before renewal."),
    ABSENT: ("stopped", ABSENT, STOP),
    REPLACED: ("stopped", REPLACED, STOP),
    HAND: ("stopped", HAND, STOP),
}
PROCESS = ("01234567-89ab-cdef-0123-456789abcdef", "pid:[7]", 23, 2 ** 64)
CHILD = PROCESS[:2] + (24, 19)


def revise(record, **changes):
    return rows(dict(record, **changes))


def custody(subject, grant):
    return rows(dict(subject=subject, active=(subject,), grant=grant, intent=subject))


def survey(case, process=PROCESS, **changes):
    from aegis_core import team_writer_attempt as api

    origin = api.verify_origin(*case.inputs())
    subject = rows(dict(job_id="j", attempt_id="a", reservation_id="r", charged_paths=case.owner["paths"],
                        request_id="req", operation_id="op", wake_id="wake", endpoint=ENDPOINT,
                        host="h", session="s", source_commit=case.governing["source_commit"],
                        start_generation=2, ownership_generation=3, binding_generation=4,
                        writer_claim_sha256=case.owner["done"]["writer_claim_sha256"]))
    subject = revise(subject, **changes)
    grant = rows(dict(request_id="req", initiative="demo", kind="writer", holder=ENDPOINT,
                      state="granted", granted_at="2026-12-31T00:00:00Z"))
    charge = custody(subject, grant)
    attachment = (subject, process)
    binding = (LANE, "e" * 16, 1, process)
    record = dict(governing=origin.governing, owner=origin.owner, receipt=origin.receipt,
                  current=origin.current, custody=charge, expected=subject, fence="f", observed_fence="f",
                  observation_id="n", authority=subject, holds=(), effect=("op", attachment),
                  prior=None, attachment=attachment, binding=binding, probe=process, members=(process,),
                  complete=True, handback=None)
    return api.prepare_attempt(origin, charge), record


def decision(attempt, observation, reason, *, chain=(), reads=1):
    from aegis_core import team_writer_attempt as api

    supplied = rows(observation)
    before = deepcopy(attempt)
    calls = []

    def read(arg):
        calls.append(arg)
        if isinstance(supplied, Exception):
            raise supplied
        return supplied

    result = api.evaluate_attempt(attempt, read, chain=chain)
    assert len(calls) == reads and all(arg is attempt for arg in calls)
    assert type(result) is api.AttemptDecision
    assert (result.state, result.reason, result.next_action) == ANSWERS[reason]
    assert before == attempt
    return result


def preparation(attempt, record):
    from aegis_core import team_writer_attempt as api

    def refused(origin, charge, code=STATE):
        with pytest.raises(api.AttemptRefusal) as caught:
            api.prepare_attempt(origin, charge)
        exc = caught.value
        assert type(exc) is api.AttemptRefusal
        assert exc.code == exc.reason == str(exc) == code
        assert exc.args == (code,) and exc.next_action == ADVICE[code]
        assert exc.__cause__ is None and (exc.__context__ is None or exc.__suppress_context__)

    origin, charge = attempt.origin, attempt.custody
    s, grant = record["expected"], dict(charge)["grant"]
    assert charge is record["custody"]
    assert api.prepare_attempt(origin=origin, custody=charge) == api.Attempt(origin, charge)
    refused(None, charge)
    for bad in (None, list(charge), charge[:-1], revise(charge, active=(s, s)), revise(charge, active=()),
                revise(charge, active=(revise(s, ownership_generation=2),)),
                revise(charge, intent=revise(s, binding_generation=3)), revise(charge, grant=grant[:4])):
        refused(origin, bad)
    for change in (dict(request_id="other"), dict(initiative="else"), dict(holder="demo/lane/teams"),
                   dict(kind="reader"), dict(state="pending"), dict(granted_at="2026-02-31T00:00:00Z"),
                   dict(granted_at="2026-12-31T00:00:00Z\n")):
        refused(origin, custody(s, revise(grant, **change)))
    for change in (dict(reservation_id=" "), dict(attempt_id="x\ny"), dict(endpoint="demo/lane/teams"),
                   dict(charged_paths=("doc", "src/**")), dict(charged_paths=("src/**", "./doc")),
                   dict(charged_paths=NoIteration(("src/**", "doc"))), dict(charged_paths=["src/**", "doc"]),
                   dict(start_generation=True), dict(ownership_generation=0), dict(binding_generation=2 ** 53 + 1),
                   dict(source_commit="b" * 40), dict(writer_claim_sha256="f" * 64),
                   dict(session=team_paths.LeaseGlob("s")), dict(job_id="é" * mailbox.MAX_BYTES)):
        refused(origin, custody(revise(s, **change), grant))
    large = revise(s, host="a" * (mailbox.MAX_BYTES // 2))
    mailbox.bounded_tree(large)
    refused(origin, custody(large, grant))
    broken = api.Origin(origin.governing, origin.owner, origin.receipt, ())
    refused(broken, None, LEASE)
    for bad, reason in ((None, STATE), (origin, STATE), (api.Attempt(None, charge), STATE),
                        (api.Attempt(origin, ()), STATE), (api.Attempt(broken, charge), LEASE)):
        decision(bad, None, reason, reads=0, chain=None)


class NoIteration(tuple):
    def __iter__(self):
        raise AssertionError("unexpected traversal")


def read_boundary(attempt, record, tmp_path):
    from aegis_core import team_writer_attempt as api

    link = rows(dict(subject=record["expected"], transaction_id="tx", action="renewed", outcome="committed",
                     previous="a" * 40, previous_gen=1, now=2, oid="b" * 40, blob=b"x",
                     binding=record["binding"]))
    for chain in ((link,), (link, revise(link, transaction_id="tx2")), [], None, NoIteration()):
        decision(attempt, record, LEASE, chain=chain)
        decision(attempt, None, LEASE, chain=chain)
    decision(attempt, None, EVIDENCE)
    for error in (OSError, FileNotFoundError, PermissionError, TimeoutError):
        for chain in ((), None):
            decision(attempt, error("private detail"), EVIDENCE, chain=chain)
    for error in (KeyError, ValueError, TypeError, RuntimeError, api.AttemptRefusal):
        exc = error(STATE)
        calls = []

        def fail(arg):
            calls.append(arg)
            raise exc

        with pytest.raises(error) as caught:
            api.evaluate_attempt(attempt, fail, chain=None)
        assert caught.value is exc and len(calls) == 1 and calls[0] is attempt
    obs = rows(record)
    for bad in (obs[:-1], obs + obs[:1], obs[:1] + obs[:1] + obs[2:], obs[::-1], list(obs),
                NoIteration(obs), (NoIteration(obs[0]),) + obs[1:], (list(obs[0]),) + obs[1:],
                ((team_paths.LeaseGlob("governing"), obs[0][1]),) + obs[1:]):
        decision(attempt, bad, EVIDENCE)
    for width in (40, 64):
        renewed_surveys(Evidence(tmp_path, width, True, False))


def renewal(case, record, generation, previous, now, *, width=None, raw=None, **changes):
    gen = generation
    data = dict(case.data, gen=gen, ts=now, ttl_s=gen)
    data.update(changes)
    blob = json.dumps(data).encode() if raw is None else raw
    oid = gitsafe.blob_id(blob, width or len(previous))
    return rows(dict(subject=record["expected"], transaction_id=f"tx-{gen}", action="renewed",
                     outcome="committed", previous=previous, previous_gen=gen - 1, now=now,
                     oid=oid, blob=blob, binding=(LANE, "e" * 16, gen, PROCESS)))


def confirmed(record, chain):
    final = dict(chain[-1])
    current = revise(record["current"], oid=final["oid"], blob=final["blob"])
    return dict(record, current=current, binding=final["binding"],
                renewals=tuple(rows(dict(link)) for link in chain))


def renewed_surveys(case):
    attempt, record = survey(case)
    start = case.data["ts"]
    initial = case.entry["oid"]
    first = renewal(case, record, 2, initial, start)
    second = renewal(case, record, 3, dict(first)["oid"], start - 1)
    chain = (first, second)
    live = confirmed(record, chain)
    before = deepcopy((chain, live))
    for history in ((first,), chain):
        for _ in range(2):
            decision(attempt, confirmed(record, history), LIVE, chain=history)
    decision(attempt, live, EVIDENCE)
    decision(attempt, record, LEASE, chain=chain)
    decision(attempt, None, LEASE, chain=chain)
    decision(attempt, TimeoutError(), EVIDENCE, chain=chain)
    decision(attempt, NoIteration(rows(live)), LEASE, chain=chain)
    decision(attempt, rows(record) + (("wrong", chain),), LEASE, chain=chain)
    decision(attempt, rows(record) + (NoIteration(("renewals", chain)),), LEASE, chain=chain)
    if len(initial) == 40:
        # A repeated link would also fail continuity, masking a missing count check.
        history = [first]
        for gen in range(3, mailbox.MAX_RECORDS + 3):
            history.append(renewal(case, record, gen, dict(history[-1])["oid"], start))
        oversized = tuple(history)
        decision(attempt, confirmed(record, oversized), LEASE, chain=oversized)
    for bad in (list(chain), NoIteration(chain), (first,) * (mailbox.MAX_RECORDS + 1),
                (first,), chain[::-1], (first[::-1], second), (NoIteration(first), second),
                (revise(first, previous_gen=True), second),
                (revise(first, transaction_id=team_paths.LeaseGlob("tx-2")), second),
                (revise(first, transaction_id="different"), second)):
        decision(attempt, live, LEASE, chain=bad)
        decision(attempt, dict(live, renewals=bad), LEASE, chain=chain)
    decision(attempt, dict(live, owner=None, renewals=()), LEASE, chain=chain)
    decision(attempt, dict(live, owner=None), STATE, chain=chain)
    decision(attempt, dict(live, renewals=chain[::-1]), LEASE, chain=chain[::-1])
    for history in ((second,), (first, first, second), (first[:-1], second)):
        decision(attempt, dict(live, renewals=history), LEASE, chain=history)

    def reject(link):
        decision(attempt, confirmed(record, (link,)), LEASE, chain=(link,))

    for change in (dict(transaction_id=" "), dict(transaction_id="x" * mailbox.MAX_BYTES),
                   dict(transaction_id="x\ny"), dict(action="transfer"), dict(outcome="pending"),
                   dict(previous="0" * len(initial)), dict(previous_gen=2), dict(previous_gen=True),
                   dict(now=start - 1), dict(now=True), dict(blob=dict(first)["blob"] + b" "),
                   dict(binding=None), dict(binding=record["binding"]),
                   dict(binding=(LANE, "e" * 16, 2, PROCESS[:3] + (True,)))):
        reject(revise(first, **change))
    for key in ("reservation_id", "start_generation", "ownership_generation", "binding_generation"):
        reject(revise(first, subject=revise(record["expected"], **{key: "other" if key == "reservation_id" else 5})))
    for change in (dict(ts=start - 1), dict(gen=3), dict(claim_id="f" * 16), dict(lane="demo-other"),
                   dict(owner="demo/lane/teams"), dict(role="reviewer"), dict(branch="elsewhere"),
                   dict(paths=["doc", "src/**"]), dict(width=64 if len(initial) == 40 else 40),
                   dict(raw=b"{}"), dict(raw=b" " * (team.MAX_LEASE_BYTES + 1))):
        reject(renewal(case, record, 2, initial, start, **change))
    reject(renewal(case, record, 2, initial, start + 1))
    reject(renewal(case, record, 2, initial, start + 1, claim_id="a" * 16))
    reject(revise(renewal(case, record, 2, initial, 1), now=True))
    malformed = revise(first, binding=(LANE, "e" * 16, 2, PROCESS[:3] + (True,)))
    decision(attempt, dict(live, owner=None, renewals=(malformed,)), LEASE, chain=(malformed,))
    skipped = revise(renewal(case, record, 3, initial, start), previous_gen=1)
    reject(skipped)
    duplicate = revise(second, transaction_id="tx-2")
    switched = revise(first, binding=(LANE, "e" * 16, 2, CHILD))
    for history in ((first, duplicate), (switched, second), (switched,)):
        decision(attempt, confirmed(record, history), LEASE, chain=history)
    # Each link fits on its own, even when the pair exceeds the JSON byte budget.
    large = tuple(revise(link, transaction_id=c * (mailbox.MAX_BYTES // 2))
                  for c, link in zip("ab", chain))
    decision(attempt, confirmed(record, large), LIVE, chain=large)
    renewed_runtime(case, attempt, record, live, chain)
    assert (chain, live) == before


def renewed_runtime(case, attempt, record, live, chain):
    from aegis_core import team_writer_attempt as api

    def check_live(reason, **changes):
        decision(attempt, dict(live, **changes), reason, chain=chain)

    ancestor = next((0, i) for i in range(3) if (0, i) not in case.walk)
    for change in (dict(walk=(ancestor, case.walk[-1])), dict(ref=team.lane_ref("demo-other")),
                   dict(blob=b""), dict(oid=case.entry["oid"])):
        check_live(LEASE, current=revise(live["current"], **change))
    competitor = renewal(case, record, 3, dict(chain[0])["oid"], case.data["ts"], ttl_s=5)
    check_live(LEASE, current=confirmed(record, (competitor,))["current"])
    for binding in (record["binding"], None, live["binding"][:3] + (CHILD,)):
        check_live(LEASE, binding=binding)
    missing = dict(live)
    del missing["binding"]
    decision(attempt, missing, EVIDENCE, chain=chain)
    ordinary = rows(live)
    decision(attempt, ordinary[1:2] + ordinary[:1] + ordinary[2:], EVIDENCE, chain=chain)
    other = deepcopy(case)
    other.claims["lanes"]["demo/lane/teams"] = dict(other.entry, lane="demo-teams")
    check_live(LIVE, governing=rows(other.governing))
    s = record["expected"]
    changed = revise(s, ownership_generation=4)
    check_live(STATE, custody=custody(changed, dict(attempt.custody)["grant"]))
    check_live(STATE, expected=changed, binding=None)
    for change in (dict(observed_fence="old"), dict(holds=("pending",)), dict(authority=changed),
                   dict(effect=("other", record["attachment"])), dict(prior=("op", (s, CHILD))),
                   dict(prior=("op", (s, CHILD)), binding=None), dict(complete=False)):
        check_live(EVIDENCE, **change)
    check_live(LIVE, prior=record["effect"])
    absent = PROCESS[:3] + (None,)
    check_live(EVIDENCE, members=(CHILD,), probe=absent)
    check_live(ABSENT, members=(), probe=absent)
    check_live(REPLACED, members=(), probe=PROCESS[:3] + (0,))
    final, stale = live["binding"], record["binding"]
    for proof, hand, expected in ((final, final, HAND), (stale, final, EVIDENCE), (final, stale, EVIDENCE)):
        check_live(expected, members=(), probe=PROCESS[:3] + (("quiescent", "n", proof),),
                   handback=("actor", s, hand))

    def overlapping_read(arg):
        assert arg is attempt
        check_live(LEASE, binding=stale)
        return rows(live)

    with ThreadPoolExecutor(max_workers=2) as pool:
        active = pool.submit(api.evaluate_attempt, attempt, overlapping_read, chain=chain)
        missing_writer = pool.submit(check_live, ABSENT, members=(), probe=absent)
        assert active.result() == api.AttemptDecision(*ANSWERS[LIVE])
        missing_writer.result()
    check_live(LIVE)


def fresh_origin(base, attempt, record):
    case = deepcopy(base)
    lanes = case.claims["lanes"]
    lanes["demo/lane/teams"] = dict(case.entry, lane="demo-teams")
    decision(attempt, dict(record, governing=rows(case.governing)), LIVE)
    neighbor, with_two = survey(case)
    lanes["demo/lane/teams"]["gen"] = 5
    decision(neighbor, dict(with_two, governing=rows(case.governing)), LIVE)
    decision(neighbor, record, LIVE)
    lanes["demo/lane/teams"]["gen"] = False
    decision(neighbor, dict(with_two, governing=rows(case.governing)), STATE)
    ancestor = next((0, i) for i in range(3) if (0, i) not in base.walk)
    walk = (ancestor, base.walk[-1])
    decision(attempt, dict(record, current=revise(record["current"], walk=walk)), LEASE)
    case = deepcopy(base)
    case.save(case.receipt["raw"].rstrip())
    _, repinned = survey(case)
    decision(attempt, repinned, STATE)
    decision(attempt, dict(record, current=(), members=None), LEASE)
    decision(attempt, dict(record, owner=None, current=()), STATE)
    decision(attempt, dict(record, current=revise(record["current"], blob=b"")), LEASE)
    decision(attempt, record, LIVE)


def journal(base, attempt, record):
    s, p, binding = record["expected"], record["probe"], record["binding"]
    grant = dict(attempt.custody)["grant"]
    other = revise(s, operation_id="other")
    for index, prior in enumerate((("wrong", (s, p)), ("op", (s, CHILD)), ("op", (other, p)))):
        first, fresh = survey(base, job_id=f"new-{index}")
        prior_subject = revise(prior[1][0], job_id=f"new-{index}")
        decision(first, dict(fresh, prior=(prior[0], (prior_subject, prior[1][1]))), EVIDENCE)
        decision(first, fresh, LIVE)
    decision(attempt, dict(record, prior=record["effect"]), LIVE)
    decision(attempt, record, LIVE)
    for key in ("ownership_generation", "host", "session", "job_id", "reservation_id", "wake_id"):
        subject = revise(s, **{key: 5 if key == "ownership_generation" else "changed"})
        decision(attempt, dict(record, custody=custody(subject, grant), binding=None), STATE)
    changed = revise(grant, granted_at="2026-12-31T00:00:00.0Z")
    decision(attempt, dict(record, custody=custody(s, changed)), STATE)
    decision(attempt, dict(record, custody=revise(attempt.custody, active=(s, s))), STATE)
    decision(attempt, dict(record, expected=other, binding=None), STATE)
    for changes in (dict(fence=" ", observed_fence=" "), dict(observed_fence="old"), dict(observation_id=""),
                    dict(holds=("pending",)), dict(holds=[]), dict(holds=(NoIteration(),) * (mailbox.MAX_RECORDS + 1)),
                    dict(authority=None), dict(authority=other), dict(effect=None), dict(effect=("pending", (s, p))),
                    dict(effect=("op", (s, CHILD))), dict(attachment=(other, p)), dict(attachment=None),
                    dict(attachment=(s, CHILD), effect=("op", (s, CHILD))), dict(binding=binding[:-1]),
                    dict(binding=binding[:2] + (False, ())), dict(binding=binding[:3] + (CHILD,))):
        decision(attempt, dict(record, **changes), EVIDENCE)
    for triple in ((LANE, "e" * 16, True), (LANE, "e" * 16, 2), (LANE, "f" * 16, 1),
                   ("demo-teams", "e" * 16, 1), (team_paths.LeaseGlob(LANE), "e" * 16, 1)):
        decision(attempt, dict(record, binding=triple + (p,)), LEASE)
        decision(attempt, dict(record, binding=triple + (CHILD,)), LEASE)
    decision(attempt, record, LIVE)


def coverage(base, attempt, record):
    p = record["probe"]
    decision(attempt, dict(record, members=(CHILD, p)), LIVE)
    decision(attempt, dict(record, members=(p, p[:3] + (p[3] + 1,))), EVIDENCE)
    decision(attempt, record, LIVE)
    decision(*survey(base, start_generation=2 ** 53, binding_generation=2 ** 53), LIVE)
    decision(*survey(base, job_id="same", attempt_id="same", reservation_id="same"), LIVE)
    for changes in (dict(complete=False), dict(complete=1), dict(members=()), dict(members=(p, p)),
                    dict(members=(CHILD,)), dict(members=[p]), dict(members=(p, ())), dict(probe=None),
                    dict(probe=("terminal",)), dict(probe=p[:3] + ("unknown",)),
                    dict(probe=("0" * 8 + p[0][8:],) + p[1:]), dict(probe=(p[0], "pid:[8]") + p[2:]),
                    dict(probe=p[:2] + (24, p[3]))):
        decision(attempt, dict(record, **changes), EVIDENCE)
    members = tuple(p[:2] + (i, p[3]) for i in range(1, mailbox.MAX_RECORDS + 2))
    decision(attempt, dict(record, members=members[:-1]), LIVE)
    decision(attempt, dict(record, members=members), EVIDENCE)
    for ticks in (0, 2 ** 64, 10 ** 20 - 1):
        valid = p[:3] + (ticks,)
        decision(*survey(base, valid), LIVE)
    for bad in (p[:3] + (10 ** 20,), p[:3] + (-1,), p[:3] + (True,), p[:2] + (True, 0),
                p[:2] + (2 ** 31, 0), (p[0].upper(),) + p[1:], (p[0], "pid:[٧]", 1, 0)):
        decision(*survey(base, bad), EVIDENCE)
        decision(attempt, dict(record, probe=bad, members=()), EVIDENCE)
    one, small = survey(base, p[:2] + (1, 0), start_generation=1)
    subject = small["expected"]
    bad_subject = revise(subject, start_generation=True)
    invalid = small["probe"][:3] + (False,)
    for key, reason in (("authority", EVIDENCE), ("expected", STATE)):
        decision(one, dict(small, **{key: bad_subject}), reason)
    for key in ("effect", "prior"):
        decision(one, dict(small, **{key: ("op", (subject, invalid))}), EVIDENCE)
    decision(one, dict(small, probe=p[:2] + (True, 0)), EVIDENCE)


def termination(attempt, record):
    p, s, b = record["probe"], record["expected"], record["binding"]
    hand = ("actor", s, b)
    proof = ("quiescent", "n", b)
    wrong = b[:2] + (True, p)
    for ticks, reason in ((None, ABSENT), (0, REPLACED), (proof, EVIDENCE)):
        stopped = dict(record, probe=p[:3] + (ticks,), members=())
        decision(attempt, stopped, reason)
        decision(attempt, dict(stopped, handback=hand), HAND)
        for actor in (hand, None):
            decision(attempt, dict(stopped, handback=actor, members=(CHILD,)), EVIDENCE)
        for bad in (True, (" ", s, b), ("actor", revise(s, reservation_id="foreign"), b),
                    ("actor", s, wrong), ("actor", s, b[:3] + (CHILD,))):
            decision(attempt, dict(stopped, handback=bad), EVIDENCE)
    for ticks in (p[3], ("quiescent", "old", b), ("quiescent", "n", wrong), ("ack", "n", b)):
        decision(attempt, dict(record, handback=hand, members=(), probe=p[:3] + (ticks,)), EVIDENCE)
    decision(attempt, dict(record, handback=hand), EVIDENCE)
    decision(attempt, record, LIVE)


def expiry_and_isolation(base, attempt, record):
    case = deepcopy(base)
    lease = team.parse_lease(case.current["blob"], LANE, case.current["oid"])
    assert lease.expired(1800000000)
    case.reply["lease"]["expired"] = True
    case.data["paths"] = ["other/**"]
    case.owner["paths"] = ("other/**",)
    case.reply["lease"]["paths"] = case.data["paths"]
    case.rehash(json.dumps(case.data).encode())
    separate, live = survey(case, CHILD, reservation_id="separate", job_id="other", attempt_id="b")
    decision(separate, live, LIVE)
    unknown = dict(record, complete=False)
    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(decision, (attempt, separate, attempt, attempt), (unknown, live, record, unknown),
                      (EVIDENCE, LIVE, LIVE, EVIDENCE)))
    decision(separate, live, LIVE)


def test_writer_attempt(tmp_path):
    from aegis_core import team_writer_attempt as api

    for name in ("project", "private", "common"):
        (tmp_path / name).mkdir()
    base = Evidence(tmp_path, 40, True, False)
    attempt, record = survey(base)
    original = deepcopy(record)
    assert type(attempt) is api.Attempt
    result = decision(attempt, record, LIVE)
    assert tuple(f.name for f in fields(attempt)) == ("origin", "custody")
    assert tuple(f.name for f in fields(result)) == ("state", "reason", "next_action")
    with pytest.raises(FrozenInstanceError):
        attempt.origin = None
    with pytest.raises(FrozenInstanceError):
        result.state = None
    for function, keys in ((api.prepare_attempt, ("origin", "custody")),
                           (api.evaluate_attempt, ("attempt", "read_current", "chain"))):
        parameters = signature(function).parameters
        assert tuple(parameters) == keys
        for key, param in parameters.items():
            if key == "chain":
                assert param.kind == Parameter.KEYWORD_ONLY and type(param.default) is tuple and not param.default
            else:
                assert param.kind == Parameter.POSITIONAL_OR_KEYWORD and param.default is Parameter.empty
    preparation(attempt, record)
    read_boundary(attempt, record, tmp_path)
    fresh_origin(base, attempt, record)
    journal(base, attempt, record)
    coverage(base, attempt, record)
    termination(attempt, record)
    expiry_and_isolation(base, attempt, record)
    assert original == record
