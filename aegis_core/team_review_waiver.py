# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Verify one owner's decision without changing the review or counting uses.

The calling service supplies trust and checks the facts behind every target
hash. This reader proves equality with the signed obligation, not the truth
of those facts. Different hash computations therefore refuse the decision.
"""
from __future__ import annotations

from functools import wraps
from hashlib import sha256
import math
import re

from aegis_core import approval_shape, manager_policy, team_profile, team_profile_schema
from aegis_core.gitsafe import GitError, blob_sizes, read_blobs, read_object, scrubbed, tree_blobs
from aegis_core.manager_config import load_config, public_file, verify_owner
from aegis_core.primitives import json_preflight, strict_loads
from aegis_core.team_review_control import (
    ReviewRefusal, closed, flag, identifier, label, require, sha, tree_oid, validate_ruling,
)

__all__ = ["OUTCOME", "WaiverRefusal", "preview", "verify"]

OUTCOME = "excused_by_owner"
_IDS = ("repository", "item", "lane", "claim", "review_object", "review_owner", "formal_round_id",
        "role", "attempt", "replacement")
_HASHES = ("reservation", "version", "policy", "replacement_sha256")
_TARGET = (*_IDS, *_HASHES, "head", "tree", "kind", "report_sha256", "finding", "cause", "cross_family")
_TRUST = ("project", "settings_commit", "config_path", "config_sha256", "timeout", "max_commit_bytes")
_MISSING = ("no_verdict", "window_exceeded", "program_failed", "report_too_large", "result_unreadable",
            "unavailable", "killed", "family_mismatch", "family_unproven", "input_too_large",
            "start_failed", "deadline", "launcher_lost", "owner_stop")
_PERSON = "person_must_decide"
_PATH = "/".join(team_profile.REPO_PATH)


class WaiverRefusal(ValueError):
    """A fixed refusal and advice, independent of repository and commit text."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code
        self.next_action = (
            "A person must decide. Name exactly one person for the approval key in "
            "policy.owner_waiver of the landed project profile."
            if code == _PERSON else "Supply the exact owner decision."
        )


def _reading(call):
    """Run one public call with scrubbed Git. A refusal keeps no helper error, whose text may name a path."""
    @wraps(call)
    def guarded(*args, **kwargs):
        try:
            with scrubbed():
                return call(*args, **kwargs)
        except WaiverRefusal:
            raise
        except (ReviewRefusal, GitError, manager_policy.ManagerError, OSError, ValueError, OverflowError,
                RecursionError, KeyError):
            pass
        raise WaiverRefusal("waiver_mismatch")
    return guarded


def _snapshot(value, fields):
    require(type(value) is dict and len(value) == len(fields))
    return closed(value.copy(), fields)


def _obligation(target):
    for name in _IDS:
        identifier(target[name])
    require(target["attempt"] != target["formal_round_id"])
    for name in _HASHES:
        sha(target[name])
    require(len(tree_oid(target["tree"])) == len(tree_oid(target["head"])))
    kind = target["kind"]
    label(kind, ("missing", "dispute", "finding", "independence"))
    cross = flag(target["cross_family"])
    require(kind != "independence" or cross)
    if kind == "missing":
        require(target["report_sha256"] is None)
        label(target["cause"], _MISSING)
    else:
        sha(target["report_sha256"])
        require(target["cause"] is None)
    if kind == "finding":
        sha(target["finding"])
    else:
        require(target["finding"] is None)


def _inputs(target, trust):
    target = _snapshot(target, _TARGET)
    trust = _snapshot(trust, _TRUST)
    _obligation(target)
    require(tree_oid(trust["settings_commit"]) != target["head"])
    sha(trust["config_sha256"])
    for name in ("project", "config_path"):
        team_profile_schema.validate_input(trust[name], {"type": "root", "refusal": "invalid path"})
    timeout = trust["timeout"]
    require(type(timeout) in (int, float) and timeout > 0 and math.isfinite(timeout))
    require(type(trust["max_commit_bytes"]) is int and trust["max_commit_bytes"] > 0)
    return target, trust


def _landed(trust):
    root = trust["project"]
    entries = tree_blobs(root, trust["settings_commit"], paths=[_PATH], timeout=trust["timeout"])
    if _PATH not in entries:
        raise WaiverRefusal(_PERSON)
    raw = read_object(root, entries[_PATH][1], team_profile.MAX_BYTES)
    try:
        text = json_preflight(raw, max_bytes=team_profile.MAX_BYTES, max_depth=team_profile.MAX_DEPTH,
                              max_nodes=team_profile.MAX_NODES, max_items=team_profile.MAX_ITEMS,
                              max_string=team_profile.MAX_STRING)
        profile = strict_loads(text)
        if type(profile) is dict and "version" in profile:
            return team_profile.resolve(repo=profile)["profile"]["policy"]["owner_waiver"]
    except (team_profile.ProfileError, KeyError, ValueError, RecursionError):
        pass
    raise WaiverRefusal(_PERSON)


def _one_owner(raw):
    # The manager verifies the actual SSH key. Here enforce one principal
    # and one key line, allowing options before the key and a trailing comment.
    lines = [line.strip() for line in raw.split(b"\n") if line.strip() and not line.lstrip().startswith(b"#")]
    if len(lines) != 1 or b"cert-authority" in lines[0].lower():
        return False
    return re.fullmatch(
        rb'owner[ \t]+(?:(?:[^ \t"\r\n]|"[^"\r\n]*")+[ \t]+)?'
        rb'(?:ssh-|ecdsa-|sk-)[A-Za-z0-9@._+-]+[ \t]+[A-Za-z0-9+/]+=*(?:[ \t]+[^\r\n]*)?', lines[0]
    ) is not None


def _owner(trust):
    entry = _landed(trust)
    config, pin = load_config(trust["config_path"], expected_digest=trust["config_sha256"])
    require(pin == trust["config_sha256"])
    if config["trusted_signers_digest"] != entry["signers_sha256"]:
        raise WaiverRefusal(_PERSON)
    raw = public_file(config["trusted_signers"], repository_code="trust_root_in_repository")
    if sha256(raw).hexdigest() != entry["signers_sha256"] or not _one_owner(raw):
        raise WaiverRefusal(_PERSON)
    return entry, config


def _message(target, reason, trust, entry, config):
    validate_ruling(reason, "waive")
    require(reason.isprintable() and reason.strip())
    statement = {
        "schema": "aegis.team.review-waiver/v1", "workspace": config["workspace_id"],
        "config_sha256": trust["config_sha256"], "signers_sha256": entry["signers_sha256"],
        "person": entry["person"], "reason": reason, "target": target,
    }
    message = (manager_policy.canonical(statement) + b"\n\nAegis-Manager-Approve: "
               + manager_policy.digest(statement).encode("ascii") + b"\n")
    require(approval_shape.bounds_refusal(message.decode("ascii")) is None)
    return statement, message


@_reading
def preview(target, reason, *, trust):
    """Return exact bytes for the named person to sign unchanged in the control repository.

    Use an empty SSH-signed commit with --allow-empty -S --cleanup=verbatim -F FILE.
    A hook that adds even one line invalidates the approval.
    """
    target, trust = _inputs(target, trust)
    entry, config = _owner(trust)
    return _message(target, reason, trust, entry, config)[1]


def _read_message(root, oid, trust):
    size = blob_sizes(root, [oid], kind="commit", timeout=trust["timeout"])[oid]
    require(0 < size <= trust["max_commit_bytes"])
    raw = read_blobs(root, [oid], kind="commit", timeout=trust["timeout"])[oid]
    require(len(raw) == size)
    end = raw.find(b"\n\n")
    require(end > 0 and size - end - 2 <= approval_shape.MAX_MESSAGE_BYTES)
    message = raw[end + 2:]
    text = message.decode("ascii")
    require(approval_shape.bounds_refusal(text) is None)
    parsed = strict_loads(text.partition("\n")[0])
    require(type(parsed) is dict)
    return message, parsed["reason"]


@_reading
def verify(approval_id, target, *, trust):
    """Reconstruct the approval from current facts and return detached evidence."""
    target, trust = _inputs(target, trust)
    tree_oid(approval_id)
    entry, config = _owner(trust)
    message, reason = _read_message(config["control_root"], approval_id, trust)
    statement, expected = _message(target, reason, trust, entry, config)
    require(message == expected)
    receipt = verify_owner(config, statement, {"statement": statement, "commit": approval_id})
    evidence = {
        "state": "owner_signature_verified", "approval_commit": approval_id,
        "statement_digest": manager_policy.digest(statement), "signers_digest": entry["signers_sha256"],
    }
    require(receipt == evidence)
    return dict(evidence, outcome=OUTCOME, statement=statement)
