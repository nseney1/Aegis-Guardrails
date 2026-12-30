# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Current per-item installation evidence in the isolated installer's owner plane.

Only the host can supply owner_source. Its journal authenticates plans, reserves
globally fresh operation IDs and invalidates every affected item before switching
generations. Its activation lock covers approval, independent readback and the
final queue check, in that order. The queue never takes that lock or installs.
"""
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time

from aegis_core import gitsafe, primitives, storage, storage_confined, team, team_profile, team_writer_binding
from aegis_core.team_claims import valid_revision
from aegis_core.team_queue_holds import live, valid_commit
from aegis_core.workspace.layout import AEGIS_DIRNAME

__all__ = ["InstallRecorder", "observe"]

_HEAD = 4096
_SLOT = 16 * 1024 * 1024
_COUNT = 8192
_MAX = 2**63 - 1
_CONTEXT = {"v", "scope_id", "target_ref", "deployment_id"}
_OPERATION = {"item_id", "operation_id", "generation", "previous_id"}
_PLAN = (_CONTEXT - {"v"}) | _OPERATION | {
    "item_sha256", "claim_revision", "lane", "branch", "inputs_sha256",
    "installed_revision", "tree_oid", "manifest",
}
_BINDING = (_PLAN - {"manifest"}) | {"v", "manifest_sha256", "binding_id"}
_CONFIRMED = _BINDING | {
    "outcome", "observed_revision", "observed_tree_oid", "observed_manifest_sha256",
    "activated_at", "receipt_id",
}
_MEMBER = re.compile(r"[a-zA-Z0-9_./-]+")
_ACTIONS = {
    "install_busy": "Wait for the installer and queue locks to become available.",
    "install_unapproved": "Obtain independent installer approval for the original operation.",
    "install_conflict": "Reconcile the original binding, claim and current installation with the owner.",
    "install_capacity": "Have the owner review installation limits before activation.",
    "install_unconfirmed": "Verify the original operation against the active deployment.",
    "install_outcome_unknown": "Inspect the durable installation head before retrying the original request.",
}


def owner_source(root):
    """Disabled until an isolated installer and trusted reader view are available.

    A future adapter must resolve the same owner source by physical workspace
    without consulting model input, repository configuration or the environment.
    It must also attest that no worker can write the store under the account home,
    whatever is mounted there: this module compares folder identities only.
    A caller supplying a Python object cannot enable this capability.
    """
    return None


def account_home():
    import pwd
    return Path(pwd.getpwuid(os.geteuid()).pw_dir)


class _Refusal(Exception):
    def __init__(self, reason):
        self.reason = reason


def _require(condition, reason="install_invalid"):
    if not condition:
        raise _Refusal(reason)


def _cause(error):
    if isinstance(error, _Refusal):
        return error.reason
    if isinstance(error, storage.ConfinedFileError):
        return {"missing": "install_missing", "unsafe": "install_untrusted",
                "too_large": "install_invalid", "changed": "install_changed"}.get(
                    error.reason, "install_unavailable")
    return "install_unavailable"


def _encode(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode("ascii")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _digest(domain, value):
    return _sha(_encode(["aegis.team.install/v1", domain, value]))


def _decode(data, limit):
    try:
        text = primitives.json_preflight(data, max_bytes=limit, max_depth=8, max_nodes=524288,
                                         max_items=_COUNT, max_string=4096, max_atom=20)
        value = primitives.strict_loads(text)
        _require(type(value) is dict and _encode(value) == data)
        return value
    except (ValueError, RecursionError):
        raise _Refusal("install_invalid") from None


def _positive(value):
    return type(value) is int and 0 < value <= _MAX


def _branch(value):
    if type(value) is not str or not 0 < len(value) <= 1024:
        return None
    try:
        return team.normalize_branch(value)
    except team.TeamUsageError:
        return None


def _target(root):
    name = _branch(team_profile.load(root)["profile"]["policy"]["landing"]["target_branch"])
    _require(name is not None, "install_stale")
    ref = "refs/heads/" + name
    with gitsafe.custody(scratch=root.anchor, stdout_limit=128):
        _require(gitsafe.run(["check-ref-format", ref], root).returncode == 0, "install_stale")
    return ref


def _identity(path, stack):
    anchor = stack.enter_context(storage_confined.open_directory(None, path, retain_ancestors=True))
    return anchor, [str(path), *anchor.identity]


def _common_dir(root):
    # Git may report ../.git from a subdirectory. Keep links unresolved for the walk.
    with gitsafe.custody(scratch=root.anchor, stdout_limit=32768):
        common = gitsafe.common_dir(root)
    return None if common is None else Path(os.path.abspath(common))


@contextmanager
def _scope(root, source, valid_key):
    _require(source is not None and owner_source(root) is source and source.workspace == root,
             "install_unavailable")
    deployment = source.deployment_id
    _require(valid_key(deployment), "install_untrusted")
    with ExitStack() as stack:
        common = _common_dir(root)
        _require(common is not None, "install_unavailable")
        locations = (root, root / AEGIS_DIRNAME / "state", common)
        anchors, identities = zip(*(_identity(path, stack) for path in locations))
        scope = _digest("scope", [os.geteuid(), *identities])
        home = account_home()
        directory = home / ".config" / "aegis" / "team-installs" / scope
        _require(home.is_absolute() and root not in directory.parents and directory != root
                 and directory not in root.parents, "install_untrusted")
        context = dict(v=1, scope_id=scope, deployment_id=deployment, target_ref=_target(root))

        def check():
            for anchor in anchors:
                anchor.check()
            _require(owner_source(root) is source and source.deployment_id == deployment
                     and source.workspace == root and account_home() == home
                     and _target(root) == context["target_ref"], "install_changed")
            _require(_common_dir(root) == common, "install_changed")

        yield context, directory, anchors[0], check
        check()


def _custody(observations, home_index):
    uid = os.geteuid()
    system = observations[0][2]
    for index, (_, _, owner, mode) in enumerate(observations):
        # A system-owned sticky ancestor (e.g. /tmp) protects the owned child.
        sticky = index < home_index and owner == system and mode & stat.S_ISVTX
        _require(owner in (uid, system) and (sticky or not mode & 0o022), "install_untrusted")
        if index >= home_index:
            _require(owner == uid, "install_untrusted")
        if index >= home_index + 3:
            _require(stat.S_IMODE(mode) == 0o700, "install_untrusted")


def _check_disjoint(workspace, anchor, is_store):
    """Neither folder lies on the other's walk from the root.

    Folder identities see every spelling and a workspace that is mounted twice.
    They do not see an administrator's mount of only a part of the workspace, or
    a layered filesystem. The adapter that supplies owner_source answers for those.
    """
    workspace.check()
    anchor.check()
    _require(all(entry[:2] != workspace.identity for entry in anchor.observations), "install_untrusted")
    # A shared ancestor such as home is fine. Only the store itself must
    # also be absent from the workspace's walk.
    if is_store:
        _require(all(entry[:2] != anchor.identity for entry in workspace.observations), "install_untrusted")


@contextmanager
def _store(directory, workspace):
    with storage_confined.open_directory(None, directory, retain_ancestors=True) as anchor:
        _custody(anchor.observations, len(directory.parts) - 5)
        _check_disjoint(workspace, anchor, True)
        yield anchor
        anchor.check()


@contextmanager
def _file(directory, anchor, name):
    anchor.check()
    with storage.confined_file(directory, (name,)) as handle:
        info = handle.parent_stat()
        _require((info.st_dev, info.st_ino) == anchor.identity, "install_changed")
        anchor.check()
        yield handle
        anchor.check()


def _read(directory, anchor, name, limit, expected=None):
    def private(info):
        _require(stat.S_IMODE(info.st_mode) == 0o600, "install_untrusted")

    with _file(directory, anchor, name) as handle:
        return handle.read_checked(limit, owner_uid=os.geteuid(), expected=expected, policy=private)


def _generation(info):
    return info.st_dev, info.st_ino, info.st_ctime_ns, info.st_mtime_ns, info.st_size


def _check_record(record, context, installed, valid_key):
    _require(record.keys() == (_CONFIRMED if installed else _BINDING))
    _require(type(record["v"]) is int and all(record[k] == context[k] for k in _CONTEXT))
    _require(valid_key(record["lane"]) and team.valid_lane(record["lane"]))
    _require(record["branch"] is not None and _branch(record["branch"]) == record["branch"])
    _require(all(valid_revision(record[k]) for k in (
        "claim_revision", "inputs_sha256", "item_sha256", "manifest_sha256")))
    revision, tree = record["installed_revision"], record["tree_oid"]
    _require(valid_commit(revision) and valid_commit(tree) and len(revision) == len(tree))
    binding = {k: record[k] for k in _BINDING - {"binding_id"}}
    _require(_digest("binding", binding) == record["binding_id"])
    if installed:
        _require(record["outcome"] == "installed" and record["observed_revision"] == revision
                 and record["observed_tree_oid"] == tree
                 and record["observed_manifest_sha256"] == record["manifest_sha256"])
        _require(type(record["activated_at"]) is int and 0 <= record["activated_at"] <= _MAX)
        body = {k: v for k, v in record.items() if k != "receipt_id"}
        _require(_digest("receipt", body) == record["receipt_id"])


def _validate(catalog, context, serial, valid_key):
    _require(catalog.keys() == _CONTEXT | {"serial", "items"})
    _require(type(catalog["v"]) is int and catalog["v"] == 1)
    _require(_positive(catalog["serial"]) and catalog["serial"] == serial)
    _require(catalog["scope_id"] == context["scope_id"] and
             catalog["deployment_id"] == context["deployment_id"], "install_untrusted")
    _require(catalog["target_ref"] == context["target_ref"], "install_stale")
    items = catalog["items"]
    _require(type(items) is dict and len(items) <= _COUNT)
    operations = set()
    for key, entry in items.items():
        _require(valid_key(key) and type(entry) is dict and entry.keys() == {"phase", "record"})
        phase, record = entry["phase"], entry["record"]
        _require(phase in ("pending", "installed", "withdrawn") and type(record) is dict)
        _require(_OPERATION <= record.keys())
        _require(record["item_id"] == key, "install_wrong_item")
        op = record["operation_id"]
        _require(valid_key(op) and op not in operations and _positive(record["generation"]))
        operations.add(op)
        _require(record["previous_id"] is None or valid_revision(record["previous_id"]))
        if phase == "withdrawn":
            _require(record.keys() == _OPERATION | {"withdrawal_id"} and record["previous_id"] is not None)
            body = {k: record[k] for k in _OPERATION}
            _require(record["withdrawal_id"] == _digest("withdrawal", [context, body]))
        else:
            _check_record(record, context, phase == "installed", valid_key)


def _load(directory, anchor, context, valid_key):
    raw, first = _read(directory, anchor, "head.json", _HEAD)
    head = _decode(raw, _HEAD)
    _require(head.keys() == {"v", "scope_id", "serial", "slot", "catalog_sha256"})
    _require(type(head["v"]) is int and head["v"] == 1 and _positive(head["serial"]))
    _require(head["scope_id"] == context["scope_id"], "install_untrusted")
    _require(head["slot"] in ("A", "B") and valid_revision(head["catalog_sha256"]))
    name = head["slot"] + ".json"
    data, selected = _read(directory, anchor, name, _SLOT)
    _require(_sha(data) == head["catalog_sha256"], "install_untrusted")
    catalog = _decode(data, _SLOT)
    _validate(catalog, context, head["serial"], valid_key)
    _require(_read(directory, anchor, name, _SLOT, selected)[0] == data, "install_changed")
    _require(_read(directory, anchor, "head.json", _HEAD, first)[0] == raw, "install_changed")
    stamp = (anchor.observations, _generation(first), _generation(selected), raw)
    return catalog, head["slot"], stamp


def _snapshot(root, valid_key):
    with _scope(root, owner_source(root), valid_key) as (context, directory, workspace, check):
        with _store(directory, workspace) as anchor:
            catalog, _, stamp = _load(directory, anchor, context, valid_key)
            check()
            return catalog, stamp


class _Observation:
    """One lazy, private image. Only immutable verified identities leave it."""

    def __init__(self, root, valid_key):
        self.root, self.valid_key = root, valid_key
        self._image = self._error = None
        self._results = {}

    def verify(self, item_id, installed_revision):
        if not self.valid_key(item_id) or not valid_commit(installed_revision):
            return "install_invalid"
        pair = item_id, installed_revision
        if pair not in self._results:
            self._results[pair] = self._lookup(*pair)
        return self._results[pair]

    def _lookup(self, key, revision):
        if self._error is None and self._image is None:
            try:
                self._image = _snapshot(self.root, self.valid_key)
            except Exception as error:
                self._error = _cause(error)
        if self._error is not None:
            return self._error
        entry = self._image[0]["items"].get(key)
        if entry is None:
            return "install_missing"
        if entry["phase"] != "installed":
            return "install_pending" if entry["phase"] == "pending" else "install_stale"
        record = entry["record"]
        if record["installed_revision"] != revision:
            return "install_wrong_revision"
        return record["scope_id"], key, revision, record["generation"], record["receipt_id"]

    @property
    def fingerprint(self):
        if self._results:
            return _digest("verdicts", sorted(self._results.items()))
        return None

    def recheck(self):
        try:
            return self._image is not None and _snapshot(self.root, self.valid_key) == self._image
        except Exception:
            return False


def observe(root, valid_key):
    return _Observation(root, valid_key)


def _receipt(binding, activated):
    body = dict(binding, outcome="installed", observed_revision=binding["installed_revision"],
                observed_tree_oid=binding["tree_oid"], observed_manifest_sha256=binding["manifest_sha256"],
                activated_at=activated)
    return dict(body, receipt_id=_digest("receipt", body))


def _reserve(catalog):
    """Count the worst committed image for all outstanding preparations."""
    _require(len(catalog["items"]) <= _COUNT, "install_capacity")
    worst = dict(catalog, items={}, serial=_MAX)
    pending = 0
    for key, entry in catalog["items"].items():
        if entry["phase"] == "pending":
            pending += 1
            entry = dict(phase="installed", record=_receipt(entry["record"], _MAX))
        worst["items"][key] = entry
    _require(catalog["serial"] + pending <= _MAX, "install_capacity")
    size = 0
    for chunk in json.JSONEncoder(separators=(",", ":")).iterencode(worst):
        size += len(chunk)
        _require(size <= _SLOT, "install_capacity")


def _publish(directory, workspace, check, context, catalog, prior, valid_key, transaction, *, before_commit=None):
    """Commit a validated inactive image, then its selector, under both locks."""
    _reserve(catalog)
    _validate(catalog, context, catalog["serial"], valid_key)
    data = _encode(catalog)
    _decode(data, _SLOT)
    slot = "B" if prior is not None and prior[1] == "A" else "A"
    head = _encode(dict(v=1, scope_id=context["scope_id"], serial=catalog["serial"],
                        slot=slot, catalog_sha256=_sha(data)))
    _decode(head, _HEAD)
    check()
    if prior is None:
        # Under both locks, require an unused scope and check every existing
        # ancestor before letting the storage delegate provision missing ones.
        home = directory.parents[3]
        home_index = len(home.parts) - 1
        for parent in (home, directory.parents[2], directory.parents[1], directory.parent, directory):
            try:
                with storage_confined.open_directory(None, parent, retain_ancestors=True) as existing:
                    _custody(existing.observations, home_index)
                    _check_disjoint(workspace, existing, parent == directory)
            except storage.ConfinedFileError as error:
                if error.reason != "missing" or parent == home:
                    raise
                break
        else:
            raise _Refusal("install_conflict")
        parts = (*directory.relative_to(home).parts, "head.json")
        with storage.confined_file(home, parts, create_parents=True) as handle:
            created = handle.parent_stat()
    with _store(directory, workspace) as anchor:
        if prior is None:
            _require(anchor.identity == (created.st_dev, created.st_ino), "install_changed")
        else:
            _require(_load(directory, anchor, context, valid_key) == prior, "install_changed")
            try:
                _read(directory, anchor, slot + ".json", _SLOT)
            except storage.ConfinedFileError as error:
                if error.reason != "missing":
                    raise
        for name, raw, limit in ((slot + ".json", data, _SLOT), ("head.json", head, _HEAD)):
            check()
            if name == "head.json" and prior is not None:
                _require(_load(directory, anchor, context, valid_key) == prior, "install_changed")
                if before_commit is not None:
                    before_commit()
            with _file(directory, anchor, name) as handle:
                transaction["publishing"] = True
                handle.publish_bytes(raw, replace=prior is not None, mode=0o600)
            _require(_read(directory, anchor, name, limit)[0] == raw, "install_changed")
            # A verified inactive slot leaves the committed head unchanged.
            if name != "head.json":
                transaction["publishing"] = False
        _require(_load(directory, anchor, context, valid_key)[0] == catalog, "install_changed")


def _limits(source):
    limits = getattr(source, "limits", None)
    _require(type(limits) is tuple and len(limits) == 4 and
             all(_positive(n) and n <= bound for n, bound in zip(limits, (8192, 2**30, 2**34, 300))),
             "install_capacity")
    return limits


def _manifest(source, manifest):
    count, per_file, total, _ = _limits(source)
    _require(type(manifest) is list and 0 < len(manifest) <= count, "install_capacity")
    previous = ""
    for member in manifest:
        _require(type(member) is list and len(member) == 4, "install_unapproved")
        name, mode, size, digest = member
        _require(type(name) is str and 0 < len(name) <= 1024 and name > previous
                 and _MEMBER.fullmatch(name) is not None and all(
                     part not in ("", ".", "..") for part in name.split("/")), "install_unapproved")
        _require(type(mode) is int and 0 <= mode <= 0o777 and valid_revision(digest), "install_unapproved")
        _require(type(size) is int and 0 <= size <= min(per_file, total), "install_capacity")
        total -= size
        previous = name
    return _digest("manifest", manifest)


def _binding(source, plan, context, valid_key):
    _require(plan.keys() == _PLAN, "install_unapproved")
    body = {key: plan[key] for key in _PLAN - {"manifest"}}
    _require(all(type(v) is str and len(v) <= 1024 for k, v in body.items()
                 if k not in ("previous_id", "generation")), "install_unapproved")
    body.update(v=1, manifest_sha256=_manifest(source, plan["manifest"]))
    result = dict(body, binding_id=_digest("binding", body))
    try:
        _check_record(result, context, False, valid_key)
    except _Refusal:
        raise _Refusal("install_conflict") from None
    return result


def _measure_file(stream, size, deadline):
    digest = hashlib.sha256()
    while size:
        _require(time.monotonic() < deadline, "install_unconfirmed")
        data = stream.read(min(size, 65536))
        _require(type(data) is bytes and 0 < len(data) <= min(size, 65536), "install_unconfirmed")
        size -= len(data)
        digest.update(data)
    _require(stream.read(1) == b"", "install_unconfirmed")
    return digest.hexdigest()


def _measure(source, plan, binding):
    """The adapter pins an immutable active generation and bounds blocking reads."""
    deadline = time.monotonic() + _limits(source)[3]
    fields = ("generation", "operation_id", "installed_revision", "tree_oid", "deployment_id", "target_ref")
    try:
        with source.read_active() as (identity, files):
            _require(type(identity) is dict and identity.keys() == set(fields) | {"activated_at"})
            _require(_positive(identity["generation"]) and all(identity[k] == binding[k] for k in fields))
            activated = identity["activated_at"]
            _require(type(activated) is int and 0 <= activated <= _MAX)
            observed = []
            members = iter(files)
            for path, mode, size, digest in plan["manifest"]:
                name, actual_mode, stream = next(members)
                _require(type(name) is str and name == path and type(actual_mode) is int and mode == actual_mode)
                actual = _measure_file(stream, size, deadline)
                _require(actual == digest)
                observed.append([name, mode, size, actual])
            end = object()
            _require(next(members, end) is end and _digest("manifest", observed) == binding["manifest_sha256"])
        with source.read_active() as (current, _):
            _require(type(current) is dict and current == {**{k: binding[k] for k in fields}, "activated_at": activated})
            _require(_positive(current["generation"]) and type(current["activated_at"]) is int)
        _require(time.monotonic() <= deadline)
        return activated
    except Exception:
        raise _Refusal("install_unconfirmed") from None


def _check_claim(root, state, binding):
    row = state["items"].get(binding["item_id"])
    _require(row is not None and "unclaim" not in state and row["state"] == "claimed"
             and row["revision"] == binding["claim_revision"] and row["lane"] == binding["lane"]
             and row.get("branch") == binding["branch"]
             and _sha(_encode(row["item"])) == binding["item_sha256"], "install_conflict")
    revision = binding["installed_revision"]
    with gitsafe.custody(scratch=root.anchor, stdout_limit=128):
        _require(gitsafe.resolve_commit(root, revision) == revision, "install_conflict")
        tree = gitsafe.run_checked(["rev-parse", "--verify", revision + "^{tree}"], root).stdout
        _require(tree == binding["tree_oid"].encode("ascii") + b"\n", "install_conflict")
    _require(live(row, int(time.time())), "install_conflict")


def _current(entry):
    if entry is None:
        return None
    field = {"installed": "receipt_id", "withdrawn": "withdrawal_id", "pending": "binding_id"}
    return entry["record"][field[entry["phase"]]]


def _transition(source, context, items, plan, action, expected, valid_key):
    """Return a replay or the one allowed successor for this operation."""
    key, operation = plan["item_id"], plan["operation_id"]
    entry = items.get(key)
    record = entry["record"] if entry else {}
    same = record.get("operation_id") == operation
    if action == "invalidate":
        _require(source.settled is True, "install_unapproved")
        _require(expected is not None and plan["previous_id"] == expected, "install_conflict")
        body = {k: plan[k] for k in _OPERATION}
        withdrawal = dict(body, withdrawal_id=_digest("withdrawal", [context, body]))
        if same:
            _require(record == withdrawal, "install_conflict")
            return None, dict(status="replayed", withdrawal_id=record["withdrawal_id"])
        successor = dict(phase="withdrawn", record=withdrawal)
        result = dict(status="withdrawn", withdrawal_id=withdrawal["withdrawal_id"])
    else:
        binding = _binding(source, plan, context, valid_key)
        if action == "confirm":
            _require(same and binding["binding_id"] == expected == record.get("binding_id"), "install_conflict")
            if entry["phase"] == "installed":
                return None, dict(status="replayed", receipt_id=record["receipt_id"])
            return entry, None
        _require(plan["previous_id"] == expected, "install_conflict")
        if same:
            _require(binding["binding_id"] == record.get("binding_id"), "install_conflict")
            return None, dict(status="replayed", binding_id=binding["binding_id"])
        _require(not entry or entry["phase"] != "pending", "install_conflict")
        successor = dict(phase="pending", record=binding)
        result = dict(status="prepared", binding_id=binding["binding_id"])
    _require(_current(entry) == expected and plan["generation"] > record.get("generation", 0)
             and all(row["record"]["operation_id"] != operation for row in items.values()), "install_conflict")
    return successor, result


class InstallRecorder:
    """Owner library port. No activation or automatic retry occurs here.

    locked(operation_id) yields the journal's approved plan, or None. Enrollment
    uses locked(None) and requires independent fresh-deployment attestation.
    Withdrawal requires the owner's settled disposition for this exact plan.
    read_active() yields metadata and sorted (name, mode, stream) members under
    custody. The host owns stream cleanup and deadlines even on interrupted reads.
    """

    def __init__(self, root, source, validate_root, read_state, valid_key):
        self.root, self.source = root, source
        self.validate_root, self.read_state, self.valid_key = validate_root, read_state, valid_key

    def enroll(self):
        return self._call("enroll", None, None)

    def prepare(self, operation_id, *, expect_current):
        return self._call("prepare", operation_id, expect_current)

    def confirm(self, operation_id, *, expect_binding):
        return self._call("confirm", operation_id, expect_binding)

    def invalidate(self, operation_id, *, expect_current):
        return self._call("invalidate", operation_id, expect_current)

    def _call(self, action, operation, expected):
        transaction = {"publishing": False}
        try:
            root = self.validate_root(self.root)
            source = self.source
            _require(source is not None and owner_source(root) is source, "install_unapproved")
            if action != "enroll":
                _require(self.valid_key(operation) and (expected is None or valid_revision(expected)),
                         "install_conflict")
            with source.locked(operation) as plan:
                result = self._locked(root, action, operation, expected, plan, transaction)
            return result
        except Exception as error:
            if transaction["publishing"]:
                reason = "install_outcome_unknown"
            elif isinstance(error, TimeoutError) or (
                    isinstance(error, team_writer_binding.BindingLockRefused) and error.code == "state_locked"):
                reason = "install_busy"
            else:
                reason = _cause(error)
            return dict(status="refused", reason=reason, next_action=_ACTIONS.get(
                reason, "Restore trusted installer state and reconcile the original operation."))

    def _locked(self, root, action, operation, expected, plan, transaction):
        source = self.source
        if action != "enroll":
            _require(type(plan) is dict and len(plan) <= len(_PLAN) and _OPERATION <= plan.keys(),
                     "install_unapproved")
            _require(plan["operation_id"] == operation and self.valid_key(plan["item_id"])
                     and _positive(plan["generation"])
                     and (plan["previous_id"] is None or valid_revision(plan["previous_id"])), "install_conflict")
        measurement = None
        for attempt in range(2):
            with storage.locked(root, timeout=5.0), team_writer_binding.claim_exclusion(root, validated_workspace=True):
                with _scope(root, source, self.valid_key) as (context, directory, workspace, check):
                    if action == "enroll":
                        _require(source.fresh is True, "install_unapproved")
                        empty = dict(context, serial=1, items={})
                        _publish(directory, workspace, check, context, empty, None, self.valid_key, transaction)
                        return dict(status="enrolled", scope_id=context["scope_id"])
                    _require(all(plan.get(k) == context[k] for k in _CONTEXT - {"v"}), "install_conflict")
                    with _store(directory, workspace) as anchor:
                        prior = _load(directory, anchor, context, self.valid_key)
                        os.fsync(anchor.fd)
                    catalog = prior[0]
                    entry, result = _transition(source, context, catalog["items"], plan, action, expected, self.valid_key)
                    if entry is None:
                        return result
                    def check_live():
                        _check_claim(root, self.read_state(root), entry["record"])

                    if action != "invalidate":
                        check_live()
                    if action == "confirm" and measurement is not None:
                        receipt = _receipt(entry["record"], measurement)
                        entry = dict(phase="installed", record=receipt)
                        result = dict(status="recorded", receipt_id=receipt["receipt_id"])
                    if result is not None:
                        _require(plan["item_id"] in catalog["items"] or len(catalog["items"]) < _COUNT,
                                 "install_capacity")
                        items = {**catalog["items"], plan["item_id"]: entry}
                        updated = dict(catalog, items=items, serial=catalog["serial"] + 1)
                        _publish(directory, workspace, check, context, updated, prior, self.valid_key, transaction,
                                 before_commit=check_live if action != "invalidate" else None)
                        return result
            # Release queue exclusion during potentially slow owner readback.
            _require(attempt == 0, "install_unconfirmed")
            measurement = _measure(source, plan, entry["record"])
