# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Join independent projections of a writer's initial lease claim."""
from dataclasses import dataclass
from hashlib import sha256
import json
import re
from typing import Tuple

from aegis_core import gitsafe, team, team_mailbox_primitives as mailbox, team_paths

__all__ = ("Origin", "AttemptRefusal", "verify_origin")
R = Tuple[Tuple[str, object], ...]

_STATE = "state_unavailable"
_LEASE = "lease_unavailable"
_SETUP = ("schema", "initiative", "mailbox_root", "source_commit", "source_tree")
_REPO = ("root", "workspace_id", "git_dir_id", "common_dir_id")
_ENTRY = ("lane", "claim_id", "gen", "oid", "receipt_sha256")
_ATOM = re.compile(r"[a-z0-9][a-z0-9_-]{0,79}")


@dataclass(frozen=True)
class Origin:
    """Evidence only. Use verify_origin to establish agreement."""
    governing: R
    owner: R
    receipt: R
    current: R


class AttemptRefusal(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = self.reason = code
        self.next_action = ("Reconcile the original claim and attempt records." if code == _STATE
                            else "Check the original repository and lease history.")


def _require(condition, code=_STATE):
    if not condition:
        raise AttemptRefusal(code) from None


def _checked(code, function, *args):
    try:
        return function(*args)
    except (ValueError, OverflowError, OSError):
        raise AttemptRefusal(code) from None


def _pair(pair):
    return type(pair) is tuple and len(pair) == 2 and type(pair[0]) is str


def _row(row, keys, code=_STATE):
    _require(type(row) is tuple and len(row) == len(keys), code)
    for pair, key in zip(row, keys):
        _require(_pair(pair) and pair[0] == key, code)
    return dict(row)


def _text(value, limit=mailbox.MAX_BYTES):
    return (type(value) is str and 1 <= len(value) <= limit and value.isprintable()
            and not value.isspace() and len(value.encode("utf-8")) <= mailbox.MAX_BYTES)


def _hex(value, *widths):
    return type(value) is str and len(value) in widths and re.fullmatch("[0-9a-f]+", value) is not None


def _oid(value):
    return _hex(value, 40, 64)


def _path(value):
    return (_text(value, 32740) and value.startswith("/") and "\\" not in value and value.count("/") <= 128
            and (value == "/" or all(part not in ("", ".", "..") for part in value[1:].split("/"))))


def _identity(value):
    return (type(value) is tuple and len(value) == 2
            and all(type(n) is int and 0 <= n < 2 ** 64 for n in value))


def _lane(endpoint, initiative):
    _require(type(endpoint) is str and len(endpoint) <= 166)
    parts = endpoint.split("/")
    _require(len(parts) == 3 and parts[:2] == [initiative, "lane"] and _ATOM.fullmatch(parts[2]))
    lane = initiative + "-" + parts[2]
    _require(team.valid_lane(lane))
    return lane


def _setup(values):
    _require(type(values["schema"]) is str and values["schema"] == "aegis.hierarchy-provision/v1")
    _require(type(values["initiative"]) is str and _ATOM.fullmatch(values["initiative"]))
    _require(_path(values["mailbox_root"]) and _oid(values["source_commit"]) and _oid(values["source_tree"]))


def _scope(paths):
    _require(type(paths) is tuple and 1 <= len(paths) <= mailbox.MAX_JSON_ITEMS)
    remaining = team.MAX_LEASE_BYTES
    for path in paths:
        _require(_text(path, remaining))
        remaining -= len(path)
    _require(_checked(_STATE, team_paths.claim_paths, paths).raw == paths)


def _valid_entry(entry, lane):
    return (type(entry["lane"]) is str and entry["lane"] == lane and _hex(entry["claim_id"], 16)
            and type(entry["gen"]) is int and 1 <= entry["gen"] <= 2 ** 53 and _oid(entry["oid"]))


def _select(lanes, initiative, endpoint):
    _require(type(lanes) is tuple and 1 <= len(lanes) <= mailbox.MAX_RECORDS)
    seen, derived = set(), set()
    selected = None
    for pair in lanes:
        _require(_pair(pair))
        key, value = pair
        lane = _lane(key, initiative)
        _require(key not in seen and lane not in derived)
        seen.add(key)
        derived.add(lane)
        entry = _row(value, _ENTRY)
        _require(_hex(entry["receipt_sha256"], 64))
        if key == endpoint:
            selected = entry
        else:
            _require(_valid_entry(entry, lane))
    _require(selected is not None)
    return selected


def _admit(governing, owner):
    setup = _row(governing, _SETUP + ("writer_claims",))
    claims = _row(setup["writer_claims"], ("version", "repository", "plan_sha256", "lanes"))
    repo = _row(claims["repository"], _REPO)
    local = _row(owner, ("setup", "project", "endpoint", "plan_sha256", "branch", "paths", "done"))
    admitted = _row(local["setup"], _SETUP)
    done = _row(local["done"], ("lease", "oid", "writer_claim_sha256"))
    _setup(setup)
    _setup(admitted)
    _require(governing[:5] == local["setup"])
    _require(type(claims["version"]) is int and claims["version"] == 1)
    _require(_hex(claims["plan_sha256"], 64) and _hex(local["plan_sha256"], 64)
             and claims["plan_sha256"] == local["plan_sha256"])
    _require(_path(repo["root"]) and _path(local["project"]))
    lane = _lane(local["endpoint"], setup["initiative"])
    branch = local["branch"]
    _require(_text(branch, team.LABEL_MAX) and not any(c.isspace() for c in branch))
    _scope(local["paths"])
    entry = _select(claims["lanes"], setup["initiative"], local["endpoint"])
    return setup, claims, repo, local, done, lane, entry


def _pin(setup, claims, repo, endpoint, entry):
    pin = dict(version=claims["version"], repository=repo, plan_sha256=claims["plan_sha256"],
               initiative=setup["initiative"], source_commit=setup["source_commit"],
               source_tree=setup["source_tree"], mailbox=setup["mailbox_root"], endpoint=endpoint,
               entry=entry)
    raw = json.dumps(pin, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    return sha256(raw.encode("ascii")).hexdigest()


def _saved(receipt, entry):
    saved = _row(receipt, ("raw", "index_sha256"))
    raw = saved["raw"]
    _require(type(raw) is bytes and 1 <= len(raw) <= mailbox.MAX_BYTES)
    digest = sha256(raw).hexdigest()
    _require(_hex(saved["index_sha256"], 64) and digest == saved["index_sha256"])
    _require(digest == entry["receipt_sha256"])
    reply = _checked(_STATE, mailbox.strict_json, raw)
    required = {"source", "aegis_version", "checked_at", "scope", "schema", "status", "previous",
                "lease", "caller", "warnings"}
    _require(type(reply) is dict and reply.keys() - {"oid"} == required)
    _require(reply["source"] == "aegis team claim" and reply["schema"] == "aegis.team.claim/v1")
    _require(_text(reply["aegis_version"]) and _text(reply["checked_at"], 64))
    _checked(_STATE, mailbox.parse_time, reply["checked_at"])
    _require((reply["status"] == "claimed" and reply["previous"] is None)
             or (reply["status"] == "taken_over" and _oid(reply["previous"])))
    _require(reply["caller"] is None and type(reply["warnings"]) is list and all(map(_text, reply["warnings"])))
    _require(type(reply["scope"]) is dict and type(reply["lease"]) is dict)
    return reply


def _snapshot(current, repo, lane):
    now = _row(current, ("repository", "top_id", "walk", "ref", "oid", "blob"), _LEASE)
    found = _row(now["repository"], _REPO, _LEASE)
    _require(_path(found["root"]) and all(_identity(found[k]) for k in _REPO[1:]), _LEASE)
    _require(found == repo, _LEASE)
    walk = now["walk"]
    count = 1 if repo["root"] == "/" else 1 + repo["root"].count("/")
    _require(type(walk) is tuple and len(walk) == count and all(map(_identity, walk)), _LEASE)
    _require(len(set(walk)) == count and _identity(now["top_id"])
             and walk[-1] == found["workspace_id"] == now["top_id"], _LEASE)
    _require(_text(now["ref"]) and now["ref"] == team.lane_ref(lane) and _oid(now["oid"]), _LEASE)
    _checked(_LEASE, mailbox.bounded_tree, current[:-1])
    return now


def _view(view, lease):
    overlaps = view.get("overlaps")
    _require(type(overlaps) is list and all(map(team.valid_lane, overlaps))
             and len(set(overlaps)) == len(overlaps), _LEASE)
    clock = view.get("clock_basis")
    _require(type(clock) is dict and type(clock.get("ts")) is int and type(clock.get("ttl_s")) is int
             and type(view.get("gen")) is int, _LEASE)
    expected = _checked(_LEASE, team.lease_view, lease, lease.ts, overlaps)
    for flag in ("expired", "clock_skew"):
        _require(type(view.get(flag)) is bool, _LEASE)
        expected[flag] = view[flag]
    # parse_lease already bounded the clock and generation. Compare the closed
    # view including both integers, the exact expiry stamp and ordered paths.
    _require(view == expected, _LEASE)


def _compare(current, repo, local, entry, reply):
    lane = entry["lane"]
    now = _snapshot(current, repo, lane)
    _require(reply["scope"] == dict(workspace=local["project"], refs=team.LANES_REF, lane=lane), _LEASE)
    oid = entry["oid"]
    _require(now["oid"] == reply.get("oid") == reply["lease"].get("oid") == oid, _LEASE)
    blob = now["blob"]
    _require(type(blob) is bytes and 1 <= len(blob) <= team.MAX_LEASE_BYTES, _LEASE)
    _require(_checked(_LEASE, gitsafe.blob_id, blob, len(oid)) == oid, _LEASE)
    lease = _checked(_LEASE, team.parse_lease, blob, lane, oid)
    _require(lease.lane == lane and lease.role == "implementer" and lease.owner == local["endpoint"]
             and lease.claim_id == entry["claim_id"] and lease.gen == entry["gen"]
             and lease.branch == local["branch"] and lease.paths == local["paths"], _LEASE)
    _view(reply["lease"], lease)


def verify_origin(governing: R, owner: R, receipt: R, current: R) -> Origin:
    """Verify only the initial claim, preserving refusal precedence across records."""
    setup, claims, repo, local, done, lane, entry = _admit(governing, owner)
    _require(all(_identity(repo[key]) for key in _REPO[1:]), _LEASE)
    _require(_valid_entry(entry, lane), _LEASE)
    _require(type(done["lease"]) is str and team.valid_lane(done["lease"]) and _oid(done["oid"]), _LEASE)

    _checked(_STATE, mailbox.bounded_tree, governing)
    _require(type(done["writer_claim_sha256"]) is str)
    _checked(_STATE, mailbox.bounded_tree, owner)
    _require(_hex(done["writer_claim_sha256"], 64)
             and done["writer_claim_sha256"] == _pin(setup, claims, repo, local["endpoint"], entry))

    _require(local["project"] == repo["root"] and done["lease"] == lane and done["oid"] == entry["oid"], _LEASE)
    reply = _saved(receipt, entry)
    _compare(current, repo, local, entry, reply)
    return Origin(governing, owner, receipt, current)
