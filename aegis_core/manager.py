"""Manager-only audit services, deliberately separate from repository fitness.

Management claims are data. Acknowledgement grants no execution, approval,
delegation authority, native identity or verified completion.
"""
from __future__ import annotations

import copy
import re
import tempfile
import uuid
from contextlib import nullcontext
from pathlib import Path

from aegis_core import approval_shape, gitsafe, gitsafe_run
from aegis_core.diagnostic_messages import receipt_value
from aegis_core.manager_config import initialize, load_config, verify_owner
from aegis_core.manager_policy import (
    ACTIONS, CONTEXT_LIMITS, DECISION_REF_LENGTH, EVIDENCE_LIMITS, MAX_EVIDENCE, MAX_IDEMPOTENCY_KEY_LENGTH,
    MAX_RULE_ID_LENGTH, MAX_RULES, OUTCOMES, REQUIRED_CONTEXT_FIELDS,
    ManagerError, digest, parse_membership, parse_policy, read_candidate,
)
from aegis_core.manager_store import ManagerStore

__all__ = ["ManagerService", "initialize"]
_HEX = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_REF = re.compile(r"[0-9a-f]{64}")
_GIT_PATH_REFUSALS = frozenset({"git_path_limit", "git_path_invalid", "git_path_encoding", "git_path_record_invalid"})
_NO_WORKTREE = b"fatal: this operation must be run in a work tree"
_SHALLOW_FIELDS = ("true", "false", "--is-shallow-repository")
_UNSPECIFIED_ACTIVATION = object()


def _bounded(value, limit):
    return type(value) is str and 0 < len(value) <= limit and "\x00" not in value


def _valid_ref(value):
    return type(value) is str and len(value) == DECISION_REF_LENGTH and _REF.fullmatch(value) is not None


def _pending(rows):
    scanned = {row["decision_ref"] for row in rows if row["kind"] == "decision"}
    reported = {row["request"]["decision_ref"] for row in rows if row["kind"] == "outcome"}
    return sorted(scanned - reported)


def _decision_status(rows, outcomes):
    latest = {row["request"]["decision_ref"]: row for row in outcomes}
    decisions = {}
    for row in rows:
        if row["kind"] != "decision":
            continue
        ref = row["decision_ref"]
        reported = latest.get(ref)
        legacy = "served_at" not in row
        decisions[ref] = {
            "action": row["action"],
            "context": {key: receipt_value(value, limit=CONTEXT_LIMITS[key], identifier=key != "summary")
                        for key, value in row["context"].items()},
            "served_at": row.get("served_at"),
            "legacy": legacy,
            "needs_reconciliation": legacy and reported is None,
            "outcome_state": "pending" if reported is None else "reported",
            "reported_at": None if reported is None else reported.get("reported_at"),
        }
    return decisions


def _activation(rows):
    return next((row for row in reversed(rows) if row["kind"] == "activation"), None)


def _statement(config, fingerprint, candidate, rows):
    previous = _activation(rows)
    return _activation_statement(config, fingerprint, candidate, previous, rows[-1]["hash"], _pending(rows))


def _activation_statement(config, fingerprint, candidate, previous, head, pending):
    return {"schema": "aegis.manager-activation/v1", "workspace_id": config["workspace_id"],
            "config_digest": fingerprint, "control_commit": candidate["control_commit"],
            "policy_digest": candidate["policy_digest"], "membership_digest": candidate["membership_digest"],
            "membership_bindings_digest": digest(candidate["bindings"]),
            "expected_activation": previous["activation_ref"] if previous else None,
            "expected_audit_head": head, "pending_decisions_digest": digest(pending)}


def _changed_statement(prepared, current):
    return {field: value for field, value in current.items() if prepared[field] != value}


def _activation_hold(reason, rows, changed):
    pending = _pending(rows)
    action = ("reconcile_pending_decisions_and_preview_again" if pending
              else "regenerate_activation_proposal")
    error = ManagerError(reason)
    error.activation_hold = {"status": "hold", "reason": reason, "next_action": action,
                             "audit_head": rows[-1]["hash"], "pending_decisions": pending,
                             "changed": changed}
    return error


def _expect_activation(expected, current, rows):
    actual = current["activation_ref"] if current else None
    if expected != actual:
        raise _activation_hold("stale_activation", rows, {"expected_activation": actual})


def _context(value):
    if type(value) is not dict or set(value) - CONTEXT_LIMITS.keys() or not REQUIRED_CONTEXT_FIELDS <= set(value):
        raise ManagerError("invalid_context")
    if any(not _bounded(item, CONTEXT_LIMITS[key]) for key, item in value.items()):
        raise ManagerError("invalid_context")
    return copy.deepcopy(value)


def _serve_option(value):
    if value is None:
        return None
    if type(value) is not dict or set(value) - {"why", "known_policy_digest"}:
        raise ManagerError("invalid_arguments")
    why = value.get("why", True)
    if type(why) is not bool:
        raise ManagerError("invalid_arguments")
    known = None
    if "known_policy_digest" in value:
        known = value["known_policy_digest"]
        if not _valid_ref(known):
            raise ManagerError("invalid_arguments")
    return why, known


def _strip_why(text):
    return text.partition(" Why: ")[0]


def _served_view(rules, policy_digest, option):
    why, known = option
    if known == policy_digest:
        return (
            [{"id": rule["id"], "revision": rule["revision"]} for rule in rules],
            {"why": False, "rules": "ids"},
        )
    if why:
        return copy.deepcopy(rules), {"why": True, "rules": "full"}
    return (
        [{**copy.deepcopy(rule), "text": _strip_why(rule["text"])} for rule in rules],
        {"why": False, "rules": "full"},
    )


def _valid_served_form(value):
    return (
        type(value) is dict
        and set(value) == {"why", "rules"}
        and type(value["why"]) is bool
        and type(value["rules"]) is str
        and value["rules"] in ("full", "ids")
        and not (value["rules"] == "ids" and value["why"])
    )


def _member(candidate, member_id, worktree_id):
    for member in candidate["membership"]["repositories"]:
        if member["id"] == member_id:
            for worktree in member["worktrees"]:
                if worktree["id"] == worktree_id:
                    return member, worktree
    raise ManagerError("unauthorized_membership")


def _safe_runtime_path(path):
    return not any(p.is_symlink() or (getattr(p, "is_junction", lambda: False)())
                   for p in (path, *path.parents)) and path.is_dir() and path.resolve() == path


def _live_member_directory(path):
    try:
        safe = _safe_runtime_path(path)
    except (OSError, RuntimeError, ValueError):
        raise ManagerError("unsafe_path") from None
    if not safe:
        raise ManagerError("unsafe_path")
    return path


def _member_git_scope():
    if gitsafe.custody_active():
        return nullcontext()
    try:
        scratch = Path(tempfile.gettempdir()).resolve()
    except (OSError, RuntimeError):
        raise gitsafe.GitError("Member Git discovery scratch is unavailable.", code="git_failed") from None
    return gitsafe.custody(scratch=scratch, stdout_limit=1024 * 1024)


def _git_discovery_failure():
    return gitsafe.GitError("Member Git discovery did not return a complete answer.", code="git_failed")


def _member_path_output(stdout):
    value = gitsafe_run.path_text(stdout)
    if not value or not stdout.endswith(b"\n"):
        raise _git_discovery_failure()
    return value


def _member_git_path(path, option):
    result = gitsafe.run(["rev-parse", option], path, timeout=5)
    if result.returncode:
        raise _git_discovery_failure()
    return _member_path_output(result.stdout)


def _split_member_layout(path, answer):
    common = _member_git_path(path, "--git-common-dir")
    start = common + "\n"
    if not answer.startswith(start):
        raise _git_discovery_failure()
    top = _member_git_path(path, "--show-toplevel")
    end = "\n" + top
    if not answer.endswith(end):
        raise _git_discovery_failure()
    prefix, separator, shallow = answer[len(start):-len(end)].rpartition("\n")
    if not separator:
        raise _git_discovery_failure()
    return common, prefix, shallow, top


def _member_layout(path):
    result = gitsafe.run(["rev-parse", "--git-common-dir", "--show-prefix",
                         "--is-shallow-repository", "--show-toplevel"], path, timeout=5)
    # Git reports these three fields before refusing --show-toplevel outside a worktree.
    no_worktree = result.returncode == 128 and result.stderr in (_NO_WORKTREE + b"\n", _NO_WORKTREE + b"\r\n")
    if result.returncode and not no_worktree:
        raise _git_discovery_failure()
    answer = _member_path_output(result.stdout)
    if no_worktree:
        common, separator, shallow = answer.rpartition("\n\n")
        if common and separator and shallow in _SHALLOW_FIELDS:
            return path / common, None
        raise _git_discovery_failure()

    fields = answer.split("\n", 4)
    if len(fields) == 4:
        common, prefix, shallow, top = fields
    elif len(fields) == 5 and any("\n" + flag + "\n" in answer for flag in _SHALLOW_FIELDS):
        # Both split answers must fit the original record, including embedded newlines.
        common, prefix, shallow, top = _split_member_layout(path, answer)
    else:
        raise _git_discovery_failure()
    top = Path(top)
    if not common or not top.is_absolute() or shallow not in _SHALLOW_FIELDS:
        raise _git_discovery_failure()
    if prefix and (top == path or not prefix.endswith("/")):
        raise _git_discovery_failure()
    return path / common, top


def _binding_git_error(exc):
    code = "membership_unavailable" if exc.code in _GIT_PATH_REFUSALS else "git_unavailable"
    return ManagerError(code)


@gitsafe.scrubbed()
def _runtime_paths(member, worktree):
    path = Path(worktree["path"])
    with _member_git_scope():
        common, top = _member_layout(path)
        if top is None:
            raise ManagerError("membership_unavailable")
        gitdir = Path(_member_git_path(path, "--absolute-git-dir"))
        if not gitdir.is_absolute():
            raise _git_discovery_failure()
    if top != path or common != Path(member["common_dir"]):
        raise ManagerError("membership_unavailable")
    return {"root": path, "common_dir": common, "git_dir": gitdir}


def _path_identity(path):
    if not _safe_runtime_path(path):
        raise ManagerError("membership_unavailable")
    info = path.stat()
    if not info.st_ino:
        raise ManagerError("identity_unavailable")
    return {"path": str(path), "device": info.st_dev, "inode": info.st_ino}


@gitsafe.scrubbed()
def _bindings(candidate):
    result = {}
    try:
        for member in candidate["membership"]["repositories"]:
            for worktree in member["worktrees"]:
                result[member["id"] + "/" + worktree["id"]] = {
                    key: _path_identity(path) for key, path in _runtime_paths(member, worktree).items()}
    except gitsafe.GitError as exc:
        raise _binding_git_error(exc) from None
    return result


def _verify_live_membership(membership):
    with _member_git_scope():
        for member in membership["repositories"]:
            declared_common = _live_member_directory(Path(member["common_dir"]))
            for worktree in member["worktrees"]:
                path = _live_member_directory(Path(worktree["path"]))
                common, top = _member_layout(path)
                if top != path or _live_member_directory(common) != declared_common:
                    raise ManagerError("membership_identity_mismatch")


def _read_binding_candidate(control_root, revision):
    # Verify live membership here so control-repository Git errors keep their own refusal.
    candidate = read_candidate(control_root, revision, verify_membership=False)
    try:
        _verify_live_membership(candidate["membership"])
    except gitsafe.GitError as exc:
        raise _binding_git_error(exc) from None
    return candidate


@gitsafe.scrubbed()
def _identity(member, worktree, bindings=None):
    path = Path(worktree["path"])
    try:
        if not path.is_dir():
            return "missing"
        current = {key: _path_identity(value) for key, value in _runtime_paths(member, worktree).items()}
        if bindings is not None and current != bindings.get(member["id"] + "/" + worktree["id"]):
            return "mismatched"
    except ManagerError:
        return "mismatched"
    except (gitsafe.GitError, OSError):
        return "unavailable"
    return "available"


def _evidence_input(value):
    if type(value) is not list or len(value) > MAX_EVIDENCE:
        raise ManagerError("invalid_evidence")
    for entry in value:
        if type(entry) is not dict or set(entry) != EVIDENCE_LIMITS.keys():
            raise ManagerError("invalid_evidence")
        if any(not _bounded(item, EVIDENCE_LIMITS[key]) for key, item in entry.items()):
            raise ManagerError("invalid_evidence")
        if not _HEX.fullmatch(entry["source_tree"]) or not re.fullmatch(r"[0-9a-f]{64}", entry["rule_revision"]):
            raise ManagerError("invalid_evidence")
    return copy.deepcopy(value)


@gitsafe.scrubbed()
def _worktree_state(path):
    overrides = gitsafe.filter_overrides(path, scope="all")
    if overrides is None:
        return "unavailable"
    flags = gitsafe.run(["ls-files", "-v", "-z"], path, timeout=5)
    if flags.returncode or any(entry[:1] != b"H" for entry in flags.stdout.split(b"\0") if entry):
        # Hidden/skip-worktree or unmerged entries cannot establish a clean source observation.
        return "unavailable"
    changed = gitsafe.run([*overrides, "diff-index", "--quiet", "--no-ext-diff", "--no-textconv", "HEAD", "--"],
                         path, timeout=5)
    untracked = gitsafe.list_files(path, tracked=False, untracked=True)
    if changed.returncode not in (0, 1) or untracked is None:
        return "unavailable"
    return "dirty" if changed.returncode == 1 or untracked else "clean"


class _WorktreeObservations:
    """Lazy observations shared only within one report or status request."""

    def __init__(self):
        self._identities = {}
        self._sources = {}

    def _key(self, candidate, member, worktree):
        binding = candidate["bindings"].get(member["id"] + "/" + worktree["id"])
        return (member["id"], worktree["id"], member["common_dir"], worktree["path"], digest(binding))

    def identity(self, candidate, member, worktree):
        key = self._key(candidate, member, worktree)
        if key not in self._identities:
            self._identities[key] = _identity(member, worktree, candidate["bindings"])
        return self._identities[key]

    @gitsafe.scrubbed()
    def source(self, candidate, member, worktree):
        key = self._key(candidate, member, worktree)
        if key not in self._sources:
            status, tree = self.identity(candidate, member, worktree), None
            if status == "available":
                try:
                    result = gitsafe.run(["rev-parse", "HEAD^{tree}"], worktree["path"], timeout=5)
                    tree = result.stdout.decode("ascii", "replace").strip() if not result.returncode else None
                    dirty = _worktree_state(worktree["path"])
                    if result.returncode or not tree or not _HEX.fullmatch(tree) or dirty == "unavailable":
                        status = "unavailable"
                    elif dirty == "dirty":
                        status = "dirty"
                except gitsafe.GitError:
                    status = "unavailable"
            self._sources[key] = status, tree
        return self._sources[key]


@gitsafe.scrubbed()
def _evidence_state(candidate, evidence, observations=None):
    if observations is None:
        observations = _WorktreeObservations()
    result = []
    rules = {rule["id"]: rule["revision"] for rule in candidate["policy"]["rules"]}
    for entry in evidence:
        state = {**entry, "check_execution": "unverified", "reference_status": "not_retrieved"}
        state["rule_status"] = "match" if rules.get(entry["rule_id"]) == entry["rule_revision"] else "unavailable"
        try:
            member, worktree = _member(candidate, entry["member_id"], entry["worktree_id"])
            status, tree = observations.source(candidate, member, worktree)
            if status == "available":
                status = "source_match" if tree == entry["source_tree"] else "stale"
            state["source_status"] = status
        except ManagerError:
            state["source_status"] = "unauthorized_membership"
        except gitsafe.GitError:
            state["source_status"] = "unavailable"
        result.append(state)
    return result


def _matching(candidate, action, context):
    return [rule for rule in candidate["policy"]["rules"] if action in rule["actions"]
            and all(context.get(key) == value for key, value in rule["match"].items())]


def _candidate_shape(candidate):
    fields = {"workspace_id", "control_root", "control_commit", "policy_digest", "membership_digest", "policy", "membership", "bindings"}
    if type(candidate) is not dict or set(candidate) != fields or type(candidate["policy"]) is not dict \
            or type(candidate["bindings"]) is not dict or type(candidate["membership"]) is not dict:
        raise ManagerError("audit_corrupt")
    policy = candidate["policy"]
    if set(policy) != {"schema", "workspace_id", "rules"} or type(policy["rules"]) is not list:
        raise ManagerError("audit_corrupt")
    rules = []
    for rule in policy["rules"]:
        if type(rule) is not dict or set(rule) != {"id", "actions", "match", "text", "revision"}:
            raise ManagerError("audit_corrupt")
        rules.append({key: value for key, value in rule.items() if key != "revision"})
    if parse_policy({**policy, "rules": rules}) != policy \
            or parse_membership(candidate["membership"], verify_identity=False) != candidate["membership"]:
        raise ManagerError("audit_corrupt")


def _decision_valid(row, activation):
    result, candidate = row["result"], activation["candidate"]
    expected = {"schema": "aegis.manager-scan/v1", "scope": "manager", "workspace_id": row["workspace_id"],
                "decision_ref": row["decision_ref"], "activation_ref": activation["activation_ref"],
                "control_commit": candidate["control_commit"], "policy_digest": candidate["policy_digest"],
                "membership_digest": candidate["membership_digest"],
                "rules": _matching(candidate, row["action"], row["context"]),
                "provenance": row["provenance"], "fitness_credit": 0, "delegation_authority": False}
    if row["action"] not in ACTIONS or row["context_digest"] != digest(_context(row["context"])) or result != expected:
        raise ManagerError("audit_corrupt")
    if "serve" in row and not _valid_served_form(row["serve"]):
        raise ManagerError("audit_corrupt")


def _outcome_valid(row, decision, activation):
    request, result = row["request"], row["result"]
    if set(request) != {"decision_ref", "rules_used", "outcome", "evidence", "idempotency_key", "tests_passed"}:
        raise ManagerError("audit_corrupt")
    rules = decision["result"]["rules"]
    if type(request["rules_used"]) is not list or any(type(rule) is not str for rule in request["rules_used"]) \
            or type(request["outcome"]) is not str or type(request["idempotency_key"]) is not str \
            or not set(request["rules_used"]) <= {rule["id"] for rule in rules} or request["outcome"] not in OUTCOMES:
        raise ManagerError("audit_corrupt")
    expected = {"schema": "aegis.manager-outcome/v1", "scope": "manager", "workspace_id": row["workspace_id"],
                "decision_ref": decision["decision_ref"], "activation_ref": activation["activation_ref"],
                "rule_revisions": {rule["id"]: rule["revision"] for rule in rules},
                "acknowledgement": "recorded", "fitness_credit": 0, "claimed_outcome": request["outcome"],
                "claimed_tests_passed": request["tests_passed"], "execution": "unverified", "human_approval": "not_established",
                "native_observation": "unavailable", "verified_completion": False,
                "provenance": row["provenance"], "native_enforcement_ready": False,
                "acknowledgement_ref": digest({"request": request, "activation_ref": activation["activation_ref"]})}
    if set(result) != set(expected) | {"evidence"} or any(result[key] != value for key, value in expected.items()):
        raise ManagerError("audit_corrupt")
    _evidence_input(request["evidence"])
    if type(result["evidence"]) is not list or len(result["evidence"]) != len(request["evidence"]):
        raise ManagerError("audit_corrupt")
    for original, observed in zip(request["evidence"], result["evidence"]):
        if type(observed) is not dict or set(observed) != EVIDENCE_LIMITS.keys() | {"source_status", "rule_status", "check_execution", "reference_status"}:
            raise ManagerError("audit_corrupt")
        if any(observed[key] != value for key, value in original.items()) \
                or observed["check_execution"] != "unverified" or observed["reference_status"] != "not_retrieved" \
                or type(observed["source_status"]) is not str or type(observed["rule_status"]) is not str \
                or observed["source_status"] not in {"source_match", "dirty", "stale", "missing", "mismatched", "unavailable", "unauthorized_membership"} \
                or observed["rule_status"] not in {"match", "unavailable"}:
            raise ManagerError("audit_corrupt")


class ManagerService:
    """One immutable startup binding over a shared external audit history."""

    def __init__(self, config_path, provenance=None, expected_config_digest=None):
        self._bind(config_path, provenance, expected_config_digest)
        self._rows(lock=False)

    def _bind(self, config_path, provenance, expected_config_digest):
        self.config_path = Path(config_path)
        self.config, self.config_digest = load_config(self.config_path, expected_config_digest)
        self.provenance = copy.deepcopy(provenance or {"transport": "cli", "native_identity": None})
        self.store = ManagerStore(self.config["store_root"], forbidden_roots=(self.config["control_root"],))

    @classmethod
    @gitsafe.scrubbed()
    def for_adjudication(cls, config_path, expected_config_digest):
        """Bind an owner request to the same validated read used at startup."""
        service = cls.__new__(cls)
        service._bind(config_path, None, expected_config_digest)
        return service, service._adjudication_snapshot(service._validate(service.store.read()))

    def _validate(self, rows):
        if not rows or rows[0].get("kind") != "init" or rows[0].get("config_digest") != self.config_digest:
            raise ManagerError("config_mismatch")
        if any(row.get("workspace_id") != self.config["workspace_id"] for row in rows):
            raise ManagerError("config_mismatch")
        envelope = {"seq", "prev", "hash", "kind", "workspace_id"}
        fields = {"init": {"config_digest"},
                  "activation": {"activation_ref", "candidate", "approval", "statement", "provenance"},
                  "decision": {"decision_ref", "activation_ref", "action", "context", "context_digest", "result", "provenance"},
                  "outcome": {"request", "result", "provenance"}}
        activations, decisions, keys = {}, {}, set()
        try:
            for index, row in enumerate(rows):
                kind = row["kind"]
                # The store has already validated the optional, kind-specific time fields.
                optional = {"served_at", "reported_at", "serve"} if kind == "decision" else {"served_at", "reported_at"}
                if type(kind) is not str or kind not in fields \
                        or row.keys() - optional != envelope | fields[kind] \
                        or (kind == "init" and index != 0):
                    raise ManagerError("audit_corrupt")
                if kind == "activation":
                    if not _valid_ref(row["activation_ref"]) or row["activation_ref"] in activations:
                        raise ManagerError("audit_corrupt")
                    _candidate_shape(row["candidate"])
                    if type(row["approval"]) is not dict or type(row["statement"]) is not dict:
                        raise ManagerError("audit_corrupt")
                    activations[row["activation_ref"]] = row
                elif kind == "decision":
                    if not _valid_ref(row["decision_ref"]) or not _valid_ref(row["activation_ref"]) \
                            or row["decision_ref"] in decisions or type(row["action"]) is not str:
                        raise ManagerError("audit_corrupt")
                    _decision_valid(row, activations[row["activation_ref"]])
                    decisions[row["decision_ref"]] = row
                elif kind == "outcome":
                    request = row["request"]
                    if type(request) is not dict or type(request.get("idempotency_key")) is not str \
                            or not _valid_ref(request.get("decision_ref")) or type(row["result"]) is not dict:
                        raise ManagerError("audit_corrupt")
                    if request["idempotency_key"] in keys:
                        raise ManagerError("audit_corrupt")
                    decision = decisions[request["decision_ref"]]
                    _outcome_valid(row, decision, activations[decision["activation_ref"]])
                    keys.add(request["idempotency_key"])
        except (KeyError, ValueError, AttributeError) as exc:
            raise ManagerError("audit_corrupt") from exc
        return rows

    def _rows(self, *, lock=True):
        load_config(self.config_path, self.config_digest)
        return self._validate(self.store.read(lock=lock))

    def _verified_activation(self, rows):
        current = _activation(rows)
        if current is None:
            return None
        index = rows.index(current)
        if _pending(rows[:index]):
            raise ManagerError("activation_integrity")
        candidate = self._activation_candidate(current)
        statement = _statement(self.config, self.config_digest, candidate, rows[:index])
        self._confirm_activation(current, candidate, statement)
        return current

    def _activation_candidate(self, current):
        candidate = read_candidate(self.config["control_root"], current["candidate"]["control_commit"],
                                   verify_membership=False)
        candidate["bindings"] = current["candidate"].get("bindings", {})
        return candidate

    def _confirm_activation(self, current, candidate, statement):
        if current["candidate"] != candidate or current["statement"] != statement \
                or current["activation_ref"] != digest(statement):
            raise ManagerError("activation_integrity")
        approval = {"statement": statement, "commit": current["approval"].get("approval_commit")}
        if verify_owner(self.config, statement, approval) != current["approval"]:
            raise ManagerError("activation_integrity")

    @gitsafe.scrubbed()
    def adjudication_history(self):
        """Return one validated audit snapshot for offline owner review."""
        try:
            return self._adjudication_snapshot(self._rows())
        except OSError:
            raise ManagerError("adjudication_unavailable") from None

    def _adjudication_snapshot(self, rows):
        try:
            with gitsafe.memo():
                if gitsafe.custody_active():
                    return self._read_adjudication_history(rows)
                with gitsafe.custody(scratch=Path(tempfile.gettempdir()).resolve(), stdout_limit=1024 * 1024):
                    return self._read_adjudication_history(rows)
        except gitsafe.GitError:
            raise ManagerError("git_unavailable") from None

    def _read_adjudication_history(self, rows):
        previous = None
        activations, decisions, pending = {}, {}, set()
        for index in range(1, len(rows)):
            row = rows[index]
            if row["kind"] == "activation":
                if pending:
                    raise ManagerError("activation_integrity")
                candidate = self._activation_candidate(row)
                if candidate["workspace_id"] != self.config["workspace_id"]:
                    raise ManagerError("activation_integrity")
                statement = _activation_statement(self.config, self.config_digest, candidate, previous,
                                                  rows[index - 1]["hash"], [])
                self._preflight_adjudication_approval(row["approval"].get("approval_commit"))
                self._confirm_activation(row, candidate, statement)
                activations[row["activation_ref"]] = row
                previous = row
            elif row["kind"] == "decision":
                if previous is None or row["activation_ref"] != previous["activation_ref"]:
                    raise ManagerError("activation_integrity")
                context = row["context"]
                _member(previous["candidate"], context["member_id"], context["worktree_id"])
                decisions[row["decision_ref"]] = row
                pending.add(row["decision_ref"])
            else:
                pending.discard(row["request"]["decision_ref"])
        checkpoints = {row["hash"]: row["seq"] for row in rows}
        return rows[-1]["hash"], checkpoints, activations, decisions

    def _preflight_adjudication_approval(self, approval):
        root = self.config["control_root"]
        if not _bounded(approval, 64) or not _HEX.fullmatch(approval) or gitsafe.resolve_commit(root, approval) != approval:
            raise ManagerError("activation_integrity")
        sizes = gitsafe.blob_sizes(root, [approval], kind="commit", timeout=5)
        if sizes[approval] > 2 * approval_shape.MAX_MESSAGE_BYTES:
            raise ManagerError("anchor_limit")

    def verify_adjudication_binding(self, activation, decision):
        """Require the served decision's approved worktree identity to remain available."""
        candidate = activation["candidate"]
        context = decision["context"]
        member, worktree = _member(candidate, context["member_id"], context["worktree_id"])
        if _identity(member, worktree, candidate["bindings"]) != "available":
            raise ManagerError("membership_unavailable")

    def _active(self, rows):
        current = self._verified_activation(rows)
        if current is None:
            raise ManagerError("policy_not_active")
        return current

    def _live_candidate(self, revision):
        candidate = _read_binding_candidate(self.config["control_root"], revision)
        if candidate["workspace_id"] != self.config["workspace_id"]:
            raise ManagerError("workspace_mismatch")
        try:
            candidate["bindings"] = _bindings(candidate)
        except (OSError, RuntimeError):
            raise ManagerError("membership_unavailable") from None
        return candidate

    def candidate(self, revision, *, expected=_UNSPECIFIED_ACTIVATION):
        rows = self._rows(lock=False)
        candidate = self._live_candidate(revision)
        current = self._verified_activation(rows)
        if expected is not _UNSPECIFIED_ACTIVATION:
            _expect_activation(expected, current, rows)
        if _pending(rows):
            raise _activation_hold("pending_decisions", rows, {})
        prepared = _statement(self.config, self.config_digest, candidate, rows)

        candidate = self._live_candidate(revision)
        latest = self._rows(lock=False)
        if latest[-1]["hash"] != rows[-1]["hash"]:
            self._verified_activation(latest)
        statement = _statement(self.config, self.config_digest, candidate, latest)
        changed = _changed_statement(prepared, statement)
        if _pending(latest):
            raise _activation_hold("pending_decisions", latest, changed)
        if changed:
            raise _activation_hold("stale_proposal", latest, changed)
        approval_digest = digest(statement)
        return {"status": "awaiting_owner_approval", **candidate, "approval_statement": statement,
                "approval_digest": approval_digest, "required_trailer": "Aegis-Manager-Approve: " + approval_digest,
                "pending_decisions": [], "fitness_credit": 0}

    def activate(self, revision, expected, approval):
        def activate(rows):
            self._validate(rows)
            load_config(self.config_path, self.config_digest)
            candidate = self._live_candidate(revision)
            _expect_activation(expected, self._verified_activation(rows), rows)
            if _pending(rows):
                raise _activation_hold("pending_decisions", rows, {})
            statement = _statement(self.config, self.config_digest, candidate, rows)
            if type(approval) is dict and approval.keys() == {"statement", "commit"}:
                prepared = approval["statement"]
                if type(prepared) is dict and prepared.keys() == statement.keys():
                    changed = _changed_statement(prepared, statement)
                    if changed:
                        raise _activation_hold("approval_mismatch", rows, changed)
            owner = verify_owner(self.config, statement, approval)
            current = _statement(self.config, self.config_digest, self._live_candidate(revision), rows)
            load_config(self.config_path, self.config_digest)
            changed = _changed_statement(statement, current)
            if changed:
                raise _activation_hold("stale_proposal", rows, changed)
            ref = digest(statement)
            event = {"kind": "activation", "workspace_id": self.config["workspace_id"],
                     "activation_ref": ref, "candidate": candidate, "approval": owner,
                     "statement": statement, "provenance": self.provenance}
            result = {"status": "activated", "policy_approval": "approved", "active_revision": ref,
                      "control_commit": revision, "fitness_credit": 0, "native_enforcement_ready": False}
            return event, result
        self._rows(lock=False)
        return self.store.transaction(activate)

    def status(self):
        rows = self._rows(lock=False)
        current = self._verified_activation(rows)
        outcomes = [row for row in rows if row["kind"] == "outcome"]
        references = [(row, entry) for row in outcomes for entry in row["request"]["evidence"]]
        states, memberships = [], []
        observations = _WorktreeObservations()
        if current:
            for row, entry in references[-MAX_EVIDENCE:]:
                decision = next(item for item in rows if item.get("decision_ref") == row["request"]["decision_ref"]
                                and item["kind"] == "decision")
                origin = next(item for item in rows if item.get("activation_ref") == decision["activation_ref"]
                              and item["kind"] == "activation")
                states.extend(_evidence_state(origin["candidate"], [entry], observations))
            for member in current["candidate"]["membership"]["repositories"]:
                for worktree in member["worktrees"]:
                    memberships.append({"member_id": member["id"], "worktree_id": worktree["id"],
                                        "state": observations.identity(current["candidate"], member, worktree)})
        return {"schema": "aegis.manager-status/v1", "workspace_id": self.config["workspace_id"],
                "manager_audit_available": True, "policy_approval": "approved" if current else "draft",
                "active_revision": current["activation_ref"] if current else None,
                "control_commit": current["candidate"]["control_commit"] if current else None,
                "policy_digest": current["candidate"]["policy_digest"] if current else None,
                "membership_digest": current["candidate"]["membership_digest"] if current else None,
                "pending_decisions": _pending(rows), "decisions": _decision_status(rows, outcomes),
                "outcomes": len(outcomes), "evidence": states,
                "evidence_total": len(references), "evidence_omitted": max(0, len(references) - MAX_EVIDENCE),
                "omitted_evidence_state": "unverified", "membership": memberships,
                "fitness_credit": 0, "native_enforcement_ready": False, "teams_mutations_enabled": False,
                "delegation_authority": False, "native_identity": None, "audit_head": rows[-1]["hash"]}

    def list_rules(self):
        current = self._active(self._rows())
        return {"scope": "manager", "workspace_id": self.config["workspace_id"],
                "activation_ref": current["activation_ref"], "control_commit": current["candidate"]["control_commit"],
                "rules": copy.deepcopy(current["candidate"]["policy"]["rules"]), "fitness_credit": 0}

    def scan(self, action, context, serve=None):
        option = _serve_option(serve)
        context = _context(context)
        if type(action) is not str or action not in ACTIONS:
            raise ManagerError("invalid_action")
        def scan(rows):
            self._validate(rows)
            current = self._active(rows)
            candidate = current["candidate"]
            member, worktree = _member(candidate, context["member_id"], context["worktree_id"])
            if _identity(member, worktree, candidate["bindings"]) != "available":
                raise ManagerError("membership_unavailable")
            rules = _matching(candidate, action, context)
            ref = digest({"workspace_id": self.config["workspace_id"], "activation_ref": current["activation_ref"],
                          "action": action, "context_digest": digest(context), "nonce": uuid.uuid4().hex})
            result = {"schema": "aegis.manager-scan/v1", "scope": "manager", "workspace_id": self.config["workspace_id"],
                      "decision_ref": ref, "activation_ref": current["activation_ref"],
                      "control_commit": candidate["control_commit"], "policy_digest": candidate["policy_digest"],
                      "membership_digest": candidate["membership_digest"], "rules": copy.deepcopy(rules),
                      "provenance": self.provenance, "fitness_credit": 0, "delegation_authority": False}
            event = {"kind": "decision", "workspace_id": self.config["workspace_id"], "decision_ref": ref,
                     "activation_ref": current["activation_ref"], "action": action, "context": context,
                     "context_digest": digest(context), "result": result, "provenance": self.provenance}
            if option is None:
                return event, result
            served_rules, served_form = _served_view(rules, candidate["policy_digest"], option)
            event["serve"] = served_form
            return event, {**result, "rules": served_rules, "serve": dict(served_form)}
        self._rows()
        return self.store.transaction(scan)

    def report(self, decision_ref, rules_used, outcome, evidence, idempotency_key, tests_passed=None):
        if not _valid_ref(decision_ref):
            raise ManagerError("unknown_decision")
        if type(rules_used) is not list or len(rules_used) > MAX_RULES \
                or any(not _bounded(rule, MAX_RULE_ID_LENGTH) for rule in rules_used) or len(set(rules_used)) != len(rules_used):
            raise ManagerError("unserved_rules")
        if type(outcome) is not str or outcome not in OUTCOMES or not _bounded(idempotency_key, MAX_IDEMPOTENCY_KEY_LENGTH):
            raise ManagerError("invalid_outcome")
        if tests_passed is not None and type(tests_passed) is not bool:
            raise ManagerError("invalid_outcome")
        request = {"decision_ref": decision_ref, "rules_used": sorted(rules_used), "outcome": outcome,
                   "evidence": _evidence_input(evidence), "idempotency_key": idempotency_key, "tests_passed": tests_passed}
        def report(rows):
            self._validate(rows)
            current = self._active(rows)
            for row in rows:
                if row["kind"] == "outcome" and row["request"]["idempotency_key"] == idempotency_key:
                    if row["request"] != request:
                        raise ManagerError("idempotency_conflict")
                    return None, row["result"]
            decision = next((row for row in rows if row["kind"] == "decision" and row["decision_ref"] == decision_ref), None)
            if decision is None:
                raise ManagerError("unknown_decision")
            if decision["activation_ref"] != current["activation_ref"]:
                raise ManagerError("stale_decision")
            served = {rule["id"] for rule in decision["result"]["rules"]}
            if not set(rules_used) <= served:
                raise ManagerError("unserved_rules")
            result = {"schema": "aegis.manager-outcome/v1", "scope": "manager", "workspace_id": self.config["workspace_id"],
                      "decision_ref": decision_ref, "activation_ref": current["activation_ref"],
                      "rule_revisions": {rule["id"]: rule["revision"] for rule in decision["result"]["rules"]},
                      "acknowledgement": "recorded", "fitness_credit": 0, "claimed_outcome": outcome,
                      "claimed_tests_passed": tests_passed, "execution": "unverified", "human_approval": "not_established",
                      "native_observation": "unavailable", "verified_completion": False,
                      "evidence": _evidence_state(current["candidate"], request["evidence"]),
                      "provenance": self.provenance, "native_enforcement_ready": False}
            result["acknowledgement_ref"] = digest({"request": request, "activation_ref": current["activation_ref"]})
            event = {"kind": "outcome", "workspace_id": self.config["workspace_id"], "request": request,
                     "result": result, "provenance": self.provenance}
            return event, result
        self._rows()
        return self.store.transaction(report)
