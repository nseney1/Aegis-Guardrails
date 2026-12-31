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

    assert attempt.__all__ == ("Origin", "AttemptRefusal", "verify_origin")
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
