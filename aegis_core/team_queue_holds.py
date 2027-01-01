"""Typed scheduling conditions and bounded release evidence for queue claims."""
import ast
from functools import cached_property
import re
from threading import Lock
import warnings

from aegis_core import gitsafe, team, team_paths
from aegis_core.workspace.layout import AEGIS_DIRNAME

__all__ = ["block", "blockers", "capacity", "claim_constraints", "claim_index", "claimable", "valid_commit",
           "compare_migration", "foreign_lease", "live", "ReleaseTarget", "release_condition", "validate_holds"]

_PATH = re.compile(r"[A-Za-z0-9_./-]+")
_SELECTOR = re.compile(r"[A-Za-z0-9_./-]+(?:::[A-Za-z0-9_.-]+)*(?:\[[A-Za-z0-9_., -]+\])?")
_OBJECT_ID = re.compile(rb"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_REGULAR = (b"100644", b"100755")
_DIRECTORY = b"040000"
_TARGET_LIMIT = 1024 * 1024
_SELECTOR_SOURCE_LIMIT = 1024 * 1024
_SELECTOR_FILENAME = "<release selector>"
_SELECTOR_PARSE_LOCK = Lock()
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


def _literal_path(path):
    if _PATH.fullmatch(path) is None:
        return False
    parts = path.casefold().split("/")
    return (all(part and part != ".." and not part.endswith(".") and part != ".git" for part in parts)
            and parts[:2] != [AEGIS_DIRNAME, "state"])


def _validate_release(condition, scope, *, require, strings, check_text, limit):
    require(condition.keys() <= {"kind", "paths", "new_paths", "selectors"})
    paths = strings(condition.get("paths", []), paths=True)
    new_paths = strings(condition.get("new_paths", []), paths=True)
    require(all(_literal_path(path) and team_paths.first_match(scope, path) is not None for path in paths))
    require(set(new_paths) <= set(paths))
    approved = {path.casefold() for path in paths}
    require(len(approved) == len(paths) and not any(parent in approved for path in approved for parent in _parents(path)))
    selectors = condition.get("selectors", [])
    require(type(selectors) is list and len(selectors) <= limit)
    for selector in selectors:
        check_text(selector)
        path, separator, _ = selector.partition("::")
        require(_SELECTOR.fullmatch(selector) is not None and _literal_path(path)
                and ("[" not in selector or bool(separator)))
    require(len(set(selectors)) == len(selectors))


def valid_commit(value):
    return (type(value) is str and len(value) in (40, 64) and value.isascii()
            and _OBJECT_ID.fullmatch(value.encode("ascii")) is not None and value.strip("0") != "")


def validate_holds(conditions, scope, *, identifier, require, strings, check_text, valid_key, limit):
    require(type(conditions) is list and len(conditions) <= limit)
    installed = set()
    has_release = False
    for condition in conditions:
        require(type(condition) is dict and 1 <= len(condition) <= 4)
        kind = condition.get("kind")
        require(type(kind) is str and kind in ("lease_free", "milestone", "owner", "coordinator", "release", "installed"))
        if kind == "installed":
            require(condition.keys() == {"kind", "item_id", "installed_revision"})
            key = condition["item_id"]
            require(valid_key(key) and key != identifier and key not in installed)
            require(valid_commit(condition["installed_revision"]))
            installed.add(key)
        elif kind == "release":
            require(not has_release)
            _validate_release(condition, scope, require=require, strings=strings, check_text=check_text, limit=limit)
            has_release = True
        elif kind == "lease_free":
            require(condition.keys() == {"kind", "paths"})
            require(bool(strings(condition["paths"], paths=True)))
        elif kind == "milestone":
            require(condition.keys() == {"kind", "name"} and valid_key(condition["name"]))
        else:
            require(condition.keys() == {"kind"})


def _parents(path):
    while "/" in path:
        path = path.rpartition("/")[0]
        yield path


def release_condition(item):
    return next((hold for hold in item.get("hold_until", ()) if hold["kind"] == "release"), None)


def _tree_entries(root, tip):
    # The immutable Git tree is the evidence. No item path reaches a Git argument
    # or a filesystem operation, including when the worktree is being replaced.
    with gitsafe.custody(scratch=root.anchor, stdout_limit=_TARGET_LIMIT):
        raw = gitsafe.run_checked(["ls-tree", "-r", "-t", "-z", "--full-tree", tip], root).stdout
    if len(raw) > _TARGET_LIMIT or (raw and not raw.endswith(b"\0")):
        return None
    entries = {}
    for record in raw.split(b"\0")[:-1]:
        metadata, separator, path = record.partition(b"\t")
        fields = metadata.split()
        if len(fields) != 3:
            return None
        mode, _, oid = fields
        if not separator or not path or path in entries or mode not in (*_REGULAR, _DIRECTORY, b"120000", b"160000"):
            return None
        entries[path] = (mode, oid)
    return entries


class ReleaseTarget:
    """Cache one observation of the configured branch tree inside a locked claim."""

    def __init__(self, root, branch):
        self.root, self.branch = root, branch
        self.observed_tip = None

    def current_tip(self):
        try:
            return team.branch_tip(self.root, self.branch)
        except (team.TeamUsageError, gitsafe.GitError):
            return None

    @cached_property
    def snapshot(self):
        tip = self.current_tip()
        self.observed_tip = tip
        try:
            return tip, _tree_entries(self.root, tip) if tip is not None else None
        except gitsafe.GitError:
            return tip, None

    def blockers(self, item, condition):
        paths = condition.get("paths", ())
        writes = item.get("brief_paths", ())
        selectors = condition.get("selectors", ())
        if not paths:
            return [block("release_paths_missing", "Record the approved literal write paths before claiming.")]
        if not writes:
            return [block("release_brief_missing", "Record the brief's exact write paths before claiming.")]
        if set(writes) != set(paths):
            return [block("release_brief_mismatch", "Reconcile the brief's write set with the approved paths.")]
        if not selectors:
            return [block("release_selectors_missing", "Record the brief's test selectors before claiming.")]
        _, entries = self.snapshot
        if entries is None:
            return [block("release_target_unavailable", "Configure or restore the landing target branch and retry.")]
        return _target_blockers(entries, paths, condition.get("new_paths", ())) + _selector_blockers(self.root, entries, selectors)


def _target_blockers(entries, paths, new_paths):
    new = set(new_paths)
    missing = [path for path in paths if path not in new and entries.get(path.encode("ascii"), (None, None))[0] not in _REGULAR]
    occupied = [path for path in new_paths if path.encode("ascii") in entries or any(
        entries.get(parent.encode("ascii"), (None, None))[0] not in (None, _DIRECTORY) for parent in _parents(path))]
    result = []
    if missing:
        result.append(block("release_paths_missing", "Land the existing write paths as regular files or explicitly approve new paths.", paths=missing))
    if occupied:
        result.append(block("release_new_paths_occupied", "Reconcile the new-file declaration with the target tree and its parent paths.", paths=occupied))
    return result


def _selector_blockers(root, entries, selectors):
    absent = []
    unresolved = set()
    nodes_by_blob = {}
    for selector in selectors:
        path, separator, node = selector.partition("::")
        mode, oid = entries.get(path.encode("ascii"), (None, None))
        if mode not in _REGULAR and (mode != _DIRECTORY or separator):
            absent.append(selector)
        elif separator:
            names = node.split("::", 2)
            if len(names) > 2 or "[" in node:
                unresolved.add(selector)
            else:
                nodes_by_blob.setdefault(oid, []).append((selector, names))
    for oid, nodes in nodes_by_blob.items():
        module = _selector_module(root, oid)
        unresolved.update(selector for selector, names in nodes if module is None or not _has_node(module, names))
    result = []
    if absent:
        result.append(block("release_selectors_unavailable", "Correct the brief selectors or land their test paths on the target branch.", selectors=absent))
    if unresolved:
        result.append(block("release_selector_node_unavailable", "Correct the test node selector or use the test file selector.",
                            selectors=[selector for selector in selectors if selector in unresolved]))
    return result


def _selector_module(root, oid):
    if _OBJECT_ID.fullmatch(oid) is None:
        return None
    name = oid.decode("ascii")
    try:
        with gitsafe.custody(scratch=root.anchor, stdout_limit=21):
            raw_size = gitsafe.run_checked(["cat-file", "-s", name], root).stdout.rstrip(b"\n")
        if not 0 < len(raw_size) <= 20 or not raw_size.isdigit():
            return None
        size = int(raw_size)
        if size > _SELECTOR_SOURCE_LIMIT:
            return None
        with gitsafe.custody(scratch=root.anchor, stdout_limit=size):
            source = gitsafe.run_checked(["cat-file", "blob", name], root).stdout
        if len(source) != size or gitsafe.blob_id(source, len(oid)) != name:
            return None
        # On supported Python versions, warning filters are shared across threads.
        with _SELECTOR_PARSE_LOCK, warnings.catch_warnings():
            for category in (SyntaxWarning, DeprecationWarning):
                warnings.filterwarnings("ignore", category=category, module=re.escape(_SELECTOR_FILENAME) + r"\Z")
            return ast.parse(source, filename=_SELECTOR_FILENAME)
    except (gitsafe.GitError, ValueError, SyntaxError, MemoryError, RecursionError):
        return None


def _has_node(module, names):
    for statement in module.body:
        if not isinstance(statement, (*_FUNCTIONS, ast.ClassDef)) or statement.name != names[0]:
            continue
        if len(names) == 1:
            return True
        if isinstance(statement, ast.ClassDef) and any(
            isinstance(child, _FUNCTIONS) and child.name == names[1] for child in statement.body
        ):
            return True
    return False


def live(row, now):
    return row["state"] == "claimed" and row["expires_at"] > now


def block(reason, action, **fields):
    return {"refused": True, "reason": reason, "next_action": action, **fields}


def blockers(item, state, lanes, found, now, queue_paths, *, overlap, config_checked=True, leases_checked=True, release_checked=False, installs=None):
    blockers = []
    current = state["items"].get(item["id"])
    holder = current["lane"] if current is not None and live(current, now) else None
    if config_checked and not lanes:
        blockers.append(block("coordinator", "Ask the coordinator to repair or configure valid lanes in .aegis/team.json."))
    if item.get("hold"):
        blockers.append(block("judgment_hold", "Ask the holding actor to resolve the judgment hold."))
    for dependency in item.get("after", []):
        if dependency not in state["completed"] and state["items"].get(dependency, {}).get("state") != "done":
            blockers.append(block("after", "Complete the prerequisite item before retrying.", item_id=dependency))
    for condition in item.get("hold_until", []):
        kind = condition["kind"]
        if kind == "installed":
            key, revision = condition["item_id"], condition["installed_revision"]
            verdict = installs.verify(key, revision) if installs is not None else "install_unavailable"
            if isinstance(verdict, str):
                blockers.append(block(kind, _INSTALL_ACTIONS[verdict], item_id=key,
                                      installed_revision=revision, cause=verdict))
        elif kind in ("owner", "coordinator"):
            blockers.append(block(kind, "Wait for the named actor to record a decision; this condition never self-clears."))
        elif kind == "milestone" and condition["name"] not in state["milestones"]:
            blockers.append(block(kind, "Wait for the coordinator to record the milestone.", milestone=condition["name"]))
        elif kind == "release" and not release_checked and holder is None:
            blockers.append(block(kind, "Run the claim to check the approved paths and brief against the landing target."))
        elif kind == "lease_free":
            if not leases_checked:
                blockers.append(block(kind, "Run aegis team queue list --json to evaluate current live leases before claiming."))
                continue
            wanted = team_paths.claim_paths(condition["paths"])
            covered = (bool(found.unreadable) or any(lease.lane != holder and not lease.expired(now) and overlap(lease.path_set, wanted)
                       for lease in found.leases) or any(live(row, now) and overlap(queue_paths[row["item"]["id"]], wanted)
                       for row in state["items"].values() if row["item"]["id"] != item["id"]))
            if covered:
                blockers.append(block(kind, "Wait for the covering live leases to expire or be released."))
    return blockers


def claim_constraints(row, state, lanes, found, now, queue_paths, index, overlap, observed=None, *, installs=None):
    """Evaluate item-wide conditions once; typed paths remain inert globs."""
    item = row["item"]
    conditions = (blockers(item, state, lanes, found, now, queue_paths, overlap=overlap, release_checked=True, installs=installs)
                  if observed is None else list(observed))
    scope = queue_paths[item["id"]]
    overlaps = [other for other in index["live"] if overlap(queue_paths[other["item"]["id"]], scope)]
    covering = {lease.lane: lease for lease in index["leases"] if overlap(scope, lease.path_set)}
    return {"blockers": conditions, "overlaps": overlaps, "covering": covering}


def claim_index(state, found, now):
    live_claims = tuple(row for row in state["items"].values() if live(row, now))
    leases = tuple(lease for lease in found.leases if not lease.expired(now))
    busy = {row["lane"] for row in live_claims}
    # COORD-CLAIM-LEASE-OVERLAP: expiry does not resolve custody of a recorded
    # branch, which may still have uncommitted work in a competing checkout.
    covering = tuple(lease for lease in found.leases if lease.branch is not None or not lease.expired(now))
    return {"live": live_claims, "leases": covering, "busy": busy,
            "occupied": busy | {lease.lane for lease in leases}}


def _legacy_delta(text, refusal):
    if text in ("owner", "coordinator"):
        return "hold_until", [{"kind": text}]
    kind, separator, operand = text.partition(":")
    if not separator or kind not in ("after", "milestone", "lease_free", "installed"):
        raise refusal("unknown_hold", next_action="Ask the holding actor to classify the legacy hold.")
    if kind == "after":
        first, comma, second = operand.partition(",")
        if comma and first == second:
            raise refusal("invalid_item")
        return "after", [first, second] if comma else [first]
    if kind == "milestone":
        condition = {"kind": kind, "name": operand}
    elif kind == "lease_free":
        if "," in operand:
            raise refusal("invalid_item")
        condition = {"kind": kind, "paths": [operand]}
    else:
        key, _, revision = operand.partition("@")
        condition = {"kind": kind, "item_id": key, "installed_revision": revision}
    return "hold_until", [condition]


def _project_hold(item, validate, limit, refusal):
    candidate = item.copy()
    if not item.get("hold"):
        return candidate, None
    try:
        field, proposed = _legacy_delta(candidate.pop("hold"), refusal)
        existing = item.get(field, [])
        added = [entry for entry in proposed if entry not in existing]
        if len(existing) + len(added) > limit:
            raise refusal("invalid_item")
        candidate[field] = existing + added
        validate(candidate)
    except refusal as error:
        if error.reason == "unknown_hold":
            raise
        raise refusal("malformed_hold", next_action="Ask the holding actor for corrected typed evidence.") from None
    return candidate, {"field": field, "added": added}


class _PreviewTarget:
    """Both passes have identical release inputs, including the brief and selectors."""

    def __init__(self, target):
        self.target = target
        self.verdict = None

    def blockers(self, item, condition):
        if self.verdict is None:
            self.verdict = tuple(self.target.blockers(item, condition))
        return list(self.verdict)


def compare_migration(payload, root, state, row, lanes, found, moment, queue_paths, comparisons, installs,
                      *, lane, capabilities, branch, validate, limit, check, observation, refusal):
    """Compare candidate admission only. A later publication needs its own fresh evidence."""
    item = row["item"]
    release = release_condition(item)
    index = claim_index(state, found, moment)
    observed = None

    def observe():
        nonlocal observed
        if observed is None:
            tip, error, policy, target = observation(root, branch, release is not None)
            observed = tip, error, policy, _PreviewTarget(target)
        return observed

    def evaluate(candidate):
        try:
            check(root, state, candidate, lanes, found, moment, queue_paths, comparisons, installs,
                  lane=lane, capabilities=capabilities, branch=branch, observe=observe, index=index)
        except refusal as error:
            return dict(claimable=False, reason=error.reason, blockers=error.blockers or [], wait_until=error.wait_until)
        return dict(claimable=True, reason=None, blockers=[], wait_until=None)

    before = evaluate(row)
    comparison = dict(item_id=item["id"], revision=row["revision"], before=before, after=None, changed=None,
                      target_tip=observed[3].target.observed_tip if observed else None,
                      proposed_change=None, release_retained=False)
    try:
        candidate, delta = _project_hold(item, validate, limit, refusal)
    except refusal:
        payload.update(comparison)
        raise
    after = evaluate(dict(row, item=candidate))
    changed = before["claimable"] != after["claimable"]
    payload.update(comparison, after=after, changed=changed, proposed_change=delta,
                   release_retained=release is not None and release_condition(candidate) == release)
    if changed and after["claimable"]:
        raise refusal("premature_eligibility",
                      next_action="Retain the original hold and ask its owner for fresh matching release qualification.")


def foreign_lease(covering, lane, found, now):
    blockers = [
        block("foreign_lease", "Reconcile the expired lease and its checkout before retrying."
               if lease.expired(now) else "Wait for the foreign repository lease to expire or be released.",
               lane=lease.lane, holder=lease.owner, expires_at=lease.expires_at, readable=True)
        for lease in covering.values() if lease.lane != lane
    ]
    blockers.extend(block("foreign_lease", "Repair or release the unreadable lease before retrying.",
                           lane=lease.lane, readable=False) for lease in found.unreadable)
    return blockers


def capacity(index, lane, policy):
    return len(index["occupied"]) + (lane not in index["occupied"]) <= policy["writers_max"]


_INSTALL_ACTIONS = {
    "install_missing": "Obtain or restore the verified installation receipt for this item.",
    "install_pending": "Reconcile the pending activation with the installer.",
    "install_wrong_item": "Reconcile the receipt item binding with the installer.",
    "install_wrong_revision": "Install the approved revision for this item.",
    "install_stale": "Reconcile the installation target and current generation with the owner.",
    "install_invalid": "Restore a valid installation record from owner evidence.",
    "install_untrusted": "Restore the trusted installation store and its custody.",
    "install_unavailable": "Restore access to the trusted installer and its receipts.",
    "install_changed": "Obtain a stable installation observation and retry.",
}


def claimable(state, lanes, found, moment, queue_paths, policy, leases_checked, item_blockers, comparisons,
              *, check_capacity):
    result = []
    if not leases_checked or not policy["valid"]:
        return result
    index = claim_index(state, found, moment)
    eligible = {lane for lane in (lanes or {})
                if lane not in index["busy"] and check_capacity(index, lane, policy)}
    for identifier, row in sorted(state["items"].items()):
        if row["state"] == "done" or live(row, moment):
            continue
        constraints = claim_constraints(row, state, lanes, found, moment, queue_paths, index, comparisons.overlap,
                                         item_blockers[identifier])
        if constraints["blockers"] or constraints["overlaps"] or found.unreadable:
            continue
        # No covering lease permits any eligible lane; one requires that lane.
        # Multiple covering lanes always imply a foreign lease for every lane.
        covering = constraints["covering"]
        if eligible and (not covering or (len(covering) == 1 and covering.keys() <= eligible)):
            result.append([identifier, row["revision"]])
    return result
