# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Review, apply and verify per-attempt registry rows without granting delivery credit."""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
import errno
from hashlib import sha256
import json
import os
import stat
from typing import Optional

from aegis_core import (gitsafe, primitives, storage_confined, team, team_delivery_handoff,
                        team_lane_label, team_paths, team_profile, team_queue)
from aegis_core.storage_confined import ConfinedFile, ConfinedFileError
from aegis_core.team_git_snapshot import GitRefusal
from aegis_core.team_landing_registry import RegistryRow, preview_registry
from aegis_core.team_lane_journal import JournalRefusal

if os.name == "posix":
    import fcntl

__all__ = ["RegistryResult", "propose_registry", "approve_registry", "apply_registry", "verify_registry"]

_LIMIT = 2 * team_profile.MAX_BYTES
_SCHEMA = "lane-registry-v1"
_APPLICATION = "lane-registry-application-v1"
_IDENTITY = ("lane", "claim_revision", "attempt_key", "writer_round", "proposer",
             "source_revision", "coordinator", "authority_revision")
_PROPOSAL = {*_IDENTITY, "handoff_sha256", "landing_sha256", "rows", "tables"}
_RECORD = {"schema", "state", "generation", "checksum", "proposal", "proposal_sha256", "approval"}
_ROW = {"path", "owner", "source_revision", "operation", "key", "value"}
_TABLE = {"path", "base_mode", "base_sha256", "rendered_sha256"}
_GRANT = {"policy_id", "policy_revision", "expected_digest", "expected_generation"}
_APPROVAL = {"approver", "digest", "generation", "policy_id", "policy_revision"}
_STALE = "stale_approval"
_INVALID = "registry_invalid"
_UNAVAILABLE = "registry_unavailable"
_WAIT = "waiting_for_approval"
_UNPROVED = "registry_unproved"
_CONFLICT = "registry_lease_conflict"
_DESYNC = "registry_desync"
_ACTION = {
    _UNPROVED: "Obtain application evidence.",
    _CONFLICT: "Resolve the conflicting lease.",
    _DESYNC: "Ask the coordinator to reconcile.",
    _STALE: "Recover current evidence and review again.",
    _INVALID: "Reconcile the record with the coordinator.",
    _UNAVAILABLE: "Verify private storage and reread.",
    _WAIT: "Ask the coordinator to approve.",
    "registry_busy": "Retry after the holder finishes.",
    "registry_mismatch": "Correct the rows or table.",
}


@dataclass(frozen=True, repr=False)
class RegistryResult:
    """Only successful private results carry review material. Never log it."""

    state: str
    reason: str = ""
    next_action: str = ""
    digest: str = ""
    generation: str = ""
    rows: tuple[RegistryRow, ...] = ()
    rendered: tuple[tuple[str, Optional[bytes]], ...] = ()


@dataclass(frozen=True, repr=False)
class _Capture:
    proposal: dict
    checkout: tuple
    policy: Optional[dict]
    separators: dict
    rows: tuple
    rendered: tuple
    bases: tuple
    authorization: object = field(compare=False)
    leases: object = field(compare=False)
    now: object = field(compare=False)


class _Refusal(Exception):
    def __init__(self, reason, suffix=""):
        self.reason = reason
        self.result = RegistryResult("stale" if reason == _STALE else "hold", reason, _ACTION[reason] + suffix)


def _require(ok, reason=_INVALID):
    if not ok:
        raise _Refusal(reason)


def _closed(data, fields):
    return (type(data) is dict and len(data) == len(fields)
            and all(type(k) is str for k in data) and data.keys() == fields)


def _canonical(data):
    return json.dumps(data, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()


def _hash(raw):
    return None if raw is None else sha256(raw).hexdigest()


def _identifier(value):
    return team_queue.valid_key(value) and team_lane_label.display_field(value) == value


def _text(value, limit=team_profile.MAX_STRING):
    return (type(value) is str and 0 < len(value) <= limit and value.isprintable()
            and bool(value.strip()) and len(value.encode()) <= limit)


def _identity(data):
    number = data.get("writer_round")
    return (team_lane_label.stable_lane(data.get("lane"))
            and all(team_queue.valid_revision(data.get(k)) for k in ("claim_revision", "attempt_key", "authority_revision"))
            and type(number) is int and 1 <= number <= 1000000
            and _identifier(data.get("proposer")) and _identifier(data.get("coordinator"))
            and data["proposer"] != data["coordinator"]
            and _text(data.get("source_revision"), team_lane_label.MAX_TEXT))


def _written(policy):
    return (_closed(policy, _GRANT) and _identifier(policy["policy_id"])
            and all(team_queue.valid_revision(policy[k]) for k in _GRANT - {"policy_id"}))


def _mismatch(lane, row, reason="registry_mismatch"):
    hidden = "[REDACTED]"
    table = team_lane_label.display_field(row.path) or hidden
    key = row.key if _identifier(row.key) else hidden
    return _Refusal(reason, f" {lane}/{table}/{key}")


def _groups(rows, identity, *, stored=False):
    groups, values = {}, {}
    for row in rows:
        key = row.path, row.key
        if (row.owner != identity["proposer"] or row.source_revision != identity["source_revision"]
                or row.operation == "set" and values.setdefault(key, row.value) != row.value):
            if stored:
                raise _Refusal(_INVALID)
            raise _mismatch(identity["lane"], row)
        groups.setdefault(row.path, []).append(row)
    return groups


def _regular(mode):
    return type(mode) is str and mode in ("100644", "100755")


def _render(data, rows):
    tables, rendered = [], []
    bases = data.get("bases")
    for path, group in _groups(rows, data).items():
        base = bases.get(path) if type(bases) is dict else None
        if type(base) is not tuple or len(base) != 2:
            raise _mismatch(data["lane"], group[0])
        mode, raw = base
        if not (mode is None and raw is None or
                _regular(mode) and type(raw) is bytes and len(raw) <= 1048576):
            raise _mismatch(data["lane"], group[0])
        try:
            output = preview_registry(data["landing"], path, raw, tuple(group))
        except GitRefusal:
            raise _mismatch(data["lane"], group[0]) from None
        rendered.append((path, output))
        tables.append(dict(path=path, base_mode=mode, base_sha256=_hash(raw), rendered_sha256=_hash(output)))
    return tables, tuple(rendered)


def _capture(current):
    data = current()
    _require(type(data) is dict and _identity(data), _STALE)
    checkout = data.get("checkout_id")
    _require(type(checkout) is tuple and len(checkout) == 2 and
             all(type(part) is int and part >= 0 for part in checkout) and "policy" in data, _STALE)
    rows = team_delivery_handoff.read_declarations(
        data.get("raw"), writer=data.get("writer"), attempt_key=data["attempt_key"],
        writer_round=data["writer_round"], landing=data.get("landing")).registry_proposals
    if not rows:
        return None
    tables, rendered = _render(data, rows)
    # Freeze only a bounded, closed grant. An empty mapping marks a bad
    # grant so that custody and record refusals still take precedence.
    policy = data["policy"]
    if policy is not None:
        policy = policy.copy() if _written(policy) else {}
    separators = {entry["path"]: entry["separator"] for entry in data["landing"]["registries"]}
    proposal = {key: data[key] for key in _IDENTITY}
    proposal.update(handoff_sha256=data["writer"]["handoff_sha256"], landing_sha256=_hash(_canonical(data["landing"])),
                    rows=[vars(row).copy() for row in rows], tables=tables)
    bases = tuple(data["bases"][path][1] for path, _ in rendered)
    # Valid optional evidence consists of immutable tuples, scalars and frozen
    # lease objects. Defer rejection of every other shape until after approval.
    return _Capture(proposal, checkout, policy, separators, rows, rendered, bases,
                    data.get("authorization"), data.get("leases"), data.get("now"))


def _validate_proposal(proposal, capture):
    _require(_closed(proposal, _PROPOSAL) and _identity(proposal)
             and team_queue.valid_revision(proposal["handoff_sha256"])
             and team_queue.valid_revision(proposal["landing_sha256"]))
    rows, tables = proposal["rows"], proposal["tables"]
    _require(type(rows) is list and 1 <= len(rows) <= team_profile.MAX_ITEMS)
    _require(type(tables) is list and 1 <= len(tables) <= 32)
    same_landing = proposal["landing_sha256"] == capture.proposal["landing_sha256"]
    for item in rows:
        _require(_closed(item, _ROW) and _text(item["path"]) and _text(item["key"])
                 and item["operation"] in ("set", "remove"))
        _require(_text(item["value"]) if item["operation"] == "set" else item["value"] is None)
        if same_landing:
            separator = capture.separators.get(item["path"])
            _require(separator is not None and separator not in item["key"]
                     and (item["value"] is None or separator not in item["value"]))
    groups = _groups((RegistryRow(**row) for row in rows), proposal, stored=True)
    _require(len(tables) == len(groups))
    for path, table in zip(groups, tables):
        _require(_closed(table, _TABLE) and table["path"] == path)
        mode, base, output = table["base_mode"], table["base_sha256"], table["rendered_sha256"]
        if mode is None:
            _require(base is None and (output is None or team_queue.valid_revision(output)))
        else:
            _require(_regular(mode) and team_queue.valid_revision(base) and team_queue.valid_revision(output))


def _validate_approval(record):
    approval = record["approval"]
    if record["state"] == "proposed":
        _require(approval is None)
        return
    _require(_closed(approval, _APPROVAL)
             and approval["approver"] == record["proposal"]["coordinator"]
             and approval["digest"] == record["proposal_sha256"]
             and approval["generation"] == record["generation"])
    policy_id, revision = approval["policy_id"], approval["policy_revision"]
    _require(policy_id is None and revision is None or _identifier(policy_id) and team_queue.valid_revision(revision))


def _source_mode(mode, source):
    if type(mode) is not int or not 0 <= mode <= 0o777:
        return False
    if source is None:
        return mode == 0o644
    return bool(mode & stat.S_IRUSR) and bool(mode & stat.S_IXUSR) == (source == "100755")


def _validate_progress(record):
    if record["schema"] == _SCHEMA:
        _require(record["state"] in ("proposed", "approved"))
        return
    checkout, modes, done = record["checkout_id"], record["modes"], record["done"]
    tables = record["proposal"]["tables"]
    _require(type(checkout) is list and len(checkout) == 2
             and all(type(part) is int and part >= 0 for part in checkout))
    _require(type(modes) is list and len(modes) == len(tables)
             and all(_source_mode(mode, table["base_mode"]) for mode, table in zip(modes, tables)))
    _require(type(done) is int and 0 <= done <= len(tables)
             and record["state"] == ("applied" if done == len(tables) else "applying"))


def _decode(raw, capture):
    try:
        data = primitives.strict_loads(primitives.json_preflight(
            raw, max_bytes=_LIMIT, max_depth=team_profile.MAX_DEPTH, max_nodes=team_profile.MAX_NODES,
            max_items=team_profile.MAX_ITEMS, max_string=team_profile.MAX_STRING, max_atom=64))
        _require(type(data) is dict and data.get("schema") in (_SCHEMA, _APPLICATION))
        fields = _RECORD if data["schema"] == _SCHEMA else _RECORD | {"checkout_id", "modes", "done"}
        _require(_closed(data, fields) and team_queue.valid_revision(data["generation"]) and _canonical(data) == raw)
        body = {k: v for k, v in data.items() if k != "checksum"}
        _require(data["checksum"] == _hash(_canonical(body)))
        _validate_proposal(data["proposal"], capture)
        _require(data["proposal_sha256"] == _hash(_canonical(data["proposal"])))
        _validate_progress(data)
        _validate_approval(data)
        return data
    except ValueError:
        raise _Refusal(_INVALID) from None


def _encode(capture, digest, generation, approval, *, modes=None, done=0):
    body = dict(schema=_SCHEMA, state="proposed" if approval is None else "approved",
                generation=generation, proposal=capture.proposal, proposal_sha256=digest, approval=approval)
    if modes is not None:
        body.update(schema=_APPLICATION, checkout_id=list(capture.checkout), modes=modes, done=done,
                    state="applied" if done == len(modes) else "applying")
    # A path appears in both the rows and the table frames. Bound the
    # expanded wire representation before allocating the complete record.
    encoder = json.JSONEncoder(sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    size = 0
    checksum = sha256()
    for part in encoder.iterencode(body):
        chunk = part.encode()
        size += len(chunk)
        _require(size + len(b',"checksum":""') + 64 <= _LIMIT)
        checksum.update(chunk)
    raw = _canonical(dict(body, checksum=checksum.hexdigest()))
    _decode(raw, capture)
    return raw


def _private(info, mode):
    _require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == mode, _UNAVAILABLE)


def _check(anchor):
    anchor.check()
    _private(os.fstat(anchor.fd), 0o700)


def _lock(anchor, checkout):
    _require(all(item[:2] != checkout for item in anchor.observations), _UNAVAILABLE)
    _check(anchor)
    try:
        fcntl.flock(anchor.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as error:
        if error.errno in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
            raise _Refusal("registry_busy") from None
        raise
    _check(anchor)


def _read(file, *, expected=None, initial=False):
    try:
        return file.read_checked(_LIMIT, owner_uid=os.geteuid(), expected=expected,
                                 policy=lambda info: _private(info, 0o600))
    except ConfinedFileError as error:
        if initial and error.reason == "missing":
            return None, None
        if initial and error.reason == "too_large":
            raise _Refusal(_INVALID) from None
        raise


def _publish(anchor, file, data, replacing):
    try:
        file.publish_bytes(data, replace=replacing, mode=0o600)
    except (ConfinedFileError, OSError):
        # A directory flush can fail after the entry became visible. Observe
        # the outcome under lock, but never claim durability or roll it back.
        _read(file)
        _check(anchor)
        raise _Refusal(_UNAVAILABLE) from None
    raw, info = _read(file)
    _require(raw == data, _UNAVAILABLE)
    _check(anchor)
    return info


def _recheck(current, capture):
    try:
        latest = _capture(current)
    except (_Refusal, JournalRefusal, GitRefusal, ValueError):
        raise _Refusal(_STALE) from None
    _require(latest == capture, _STALE)
    return latest


def _decision(record, capture, request):
    _require(capture.policy != {}, _STALE)
    if record is None:
        _require(request is None, _STALE)
        return None
    _require(record["proposal"] == capture.proposal, _STALE)
    approval = record["approval"]
    if approval is not None and approval["policy_id"] is not None:
        expected = dict(policy_id=approval["policy_id"], policy_revision=approval["policy_revision"],
                        expected_digest=approval["digest"], expected_generation=approval["generation"])
        _require(capture.policy == expected, _STALE)
    if request is None:
        return approval
    digest, generation, approver = request
    _require(team_queue.valid_revision(digest) and digest == record["proposal_sha256"]
             and team_queue.valid_revision(generation) and generation == record["generation"], _STALE)
    coordinator = capture.proposal["coordinator"]
    policy_id = revision = None
    if approver is None:
        policy = capture.policy
        if policy is None:
            raise _Refusal(_WAIT if approval is None else _STALE)
        _require(policy["expected_digest"] == digest and policy["expected_generation"] == generation, _STALE)
        policy_id, revision = policy["policy_id"], policy["policy_revision"]
    else:
        _require(_identifier(approver) and approver == coordinator, _STALE)
    decision = dict(approver=coordinator, digest=digest, generation=generation,
                    policy_id=policy_id, policy_revision=revision)
    _require(approval is None or approval == decision, _STALE)
    return decision


def _locked(anchor, current, capture, dry_run, request):
    _lock(anchor, capture.checkout)
    file = ConfinedFile(anchor.fd, capture.proposal["attempt_key"] + ".json")
    prior, info = _read(file, initial=True)
    record = None if prior is None else _decode(prior, capture)
    approval = _decision(record, capture, request)
    digest = _hash(_canonical(capture.proposal))
    generation = record["generation"] if record else ""
    data = None
    if not dry_run and (record is None or approval != record["approval"]):
        if record is None:
            generation = os.urandom(32).hex()
        data = _encode(capture, digest, generation, approval)

    _recheck(current, capture)
    _check(anchor)
    if info is not None:
        existing, _ = _read(file, expected=info)
        _require(existing == prior, _UNAVAILABLE)
    else:
        existing, _ = _read(file, initial=True)
        _require(existing is None, _UNAVAILABLE)
    _check(anchor)
    if data is not None:
        _publish(anchor, file, data, info is not None)
    state = "preview" if dry_run else "approved" if approval else "proposed"
    reason = _WAIT if state == "proposed" else ""
    return RegistryResult(state, reason, _ACTION.get(reason, ""), digest, generation, capture.rows, capture.rendered)


def _run(runtime, current, dry_run, request=None, application=None):
    try:
        _require(callable(current) and type(dry_run) is bool, _STALE)
        capture = _capture(current)
        if capture is None:
            _require(request is None or all(type(item) is str and item == "" for item in request[:2]), _STALE)
            return RegistryResult("empty")
        _require(storage_confined.descriptor_supported() and os.name == "posix", _UNAVAILABLE)
        with storage_confined.open_directory(None, runtime, retain_ancestors=True) as anchor:
            if application is not None:
                with ExitStack() as stack:
                    return _application(stack, anchor, current, capture, request, dry_run, *application)
            return _locked(anchor, current, capture, dry_run, request)
    except JournalRefusal as error:
        return RegistryResult("hold", error.reason, error.next_action)
    except _Refusal as error:
        return error.result
    except GitRefusal:
        return _Refusal("registry_mismatch", " [REDACTED]/[REDACTED]/[REDACTED]").result
    except gitsafe.GitError:
        return _Refusal(_CONFLICT, " [REDACTED]/[REDACTED]/[REDACTED]").result
    except (ConfinedFileError, OSError):
        return _Refusal(_UNAVAILABLE).result


def propose_registry(runtime, *, current, dry_run=False) -> RegistryResult:
    """Record or recover the ordered proposal without granting approval.

    The trusted owner must independently recheck active lane, claim, lease,
    authority, admission key and round on every current() call. Return None
    on loss, otherwise fresh recovery, complete handoff, resolved landing,
    proven source bases, checkout identity and current policy. Provision a
    private runtime outside checkout and writer scope under trusted ancestors.
    """
    return _run(runtime, current, dry_run)


def approve_registry(runtime, *, current, expected_digest, expected_generation,
                     approver=None, dry_run=False) -> RegistryResult:
    """Approve exactly one reviewed proposal and generation, or recover it.

    Supply current as for propose_registry. Only the coordinator may call
    personally with its own ID. Omitting it requires an exact live written
    grant. Neither route authenticates a person or protects against rollback
    by another process with the same effective UID.
    """
    return _run(runtime, current, dry_run, (expected_digest, expected_generation, approver))


def _exact(value, expected):
    """Walk only the bounded structure of the independently derived grant."""
    if type(value) is not type(expected):
        return False
    if type(expected) is tuple:
        return len(value) == len(expected) and all(_exact(v, e) for v, e in zip(value, expected))
    return value == expected


def _admit(capture, digest, generation):
    proposal = capture.proposal
    expected = (proposal["coordinator"], proposal["authority_revision"], proposal["claim_revision"],
                proposal["attempt_key"], digest, generation, capture.checkout,
                tuple((r.path, r.key, r.operation) for r in capture.rows))
    _require(_exact(capture.authorization, expected), _STALE)
    leases, now = capture.leases, capture.now
    if not (type(now) is int and now >= 0 and type(leases) is team.LeaseSet
            and type(leases.unreadable) is tuple and not leases.unreadable and type(leases.leases) is tuple
            and all(type(item) is team.Lease and type(item.ts) is int and type(item.ttl_s) is int
                    and type(item.path_set) is team_paths.PathSet for item in leases.leases)):
        raise _mismatch(proposal["lane"], capture.rows[0], _CONFLICT)
    for path, group in _groups(capture.rows, proposal).items():
        if any((item.branch is not None or not item.expired(now))
               and team_paths.first_match(item.path_set, path) is not None for item in leases.leases):
            raise _mismatch(proposal["lane"], group[0], _CONFLICT)


def _table_policy(info):
    _require(info.st_mode & stat.S_IRUSR, _UNAVAILABLE)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) & ~0o777):
        raise ConfinedFileError("unsafe")


@contextmanager
def _table_errors(lane, row):
    try:
        yield
    except ConfinedFileError as error:
        if (error.reason in ("missing", "unsafe", "changed", "too_large", "exists", "invalid_path", "invalid_mode")
                and error.directory_stage not in ("cleanup", "close", "walk_close")):
            raise _mismatch(lane, row, _DESYNC) from None
        raise _Refusal(_UNAVAILABLE) from None


def _compatible(mode, pinned):
    return mode == pinned or {mode, pinned} in ({0o644, 0o664}, {0o755, 0o775})


@dataclass(repr=False)
class _Table:
    lane: str
    row: RegistryRow
    parent: storage_confined.DirectoryAnchor
    file: ConfinedFile
    base: Optional[bytes]
    output: Optional[bytes]
    mode: int
    info: Optional[os.stat_result]
    raw: Optional[bytes]

    def check(self, *, complete):
        with _table_errors(self.lane, self.row):
            self.parent.check()
            raw, _ = _leaf(self.parent, self.file, self.row, self.info)
            if raw != self.raw or raw != self.output and (complete or raw != self.base):
                raise _mismatch(self.lane, self.row, _DESYNC)

    def install(self):
        with _table_errors(self.lane, self.row):
            self.check(complete=False)
            try:
                self.file.publish_bytes(self.output, replace=self.info is not None, mode=self.mode)
            except (ConfinedFileError, OSError) as error:
                if isinstance(error, ConfinedFileError) and error.reason not in ("io", "durability"):
                    raise
                # A failed flush may leave the new entry visible. Never count
                # that observation as a successful publication on this call.
                try:
                    _leaf(self.parent, self.file, self.row, None)
                except (ConfinedFileError, OSError, _Refusal):
                    raise _Refusal(_UNAVAILABLE) from None
                raise
            self.parent.check()
            self.raw, self.info = self.file.read_checked(1048576, policy=_table_policy)
            self.parent.check()
            if self.raw != self.output or stat.S_IMODE(self.info.st_mode) != self.mode:
                raise _mismatch(self.lane, self.row, _DESYNC)


def _leaf(parent, file, row, expected):
    # Pin presence before opening. ENOENT during the checked read of a
    # previously visible name is a change, never permission to create.
    if expected is None:
        try:
            expected = os.stat(row.path.split("/")[-1], dir_fd=parent.fd, follow_symlinks=False)
        except FileNotFoundError:
            parent.check()
            return None, None
    raw, info = file.read_checked(1048576, expected=expected, policy=_table_policy)
    parent.check()
    return raw, info


def _open_tables(stack, root, capture, record):
    lane = capture.proposal["lane"]
    groups = _groups(capture.rows, capture.proposal)
    tables = []
    for index, (path, output) in enumerate(capture.rendered):
        row = groups[path][0]
        parts = path.split("/")
        with _table_errors(lane, row):
            parent = stack.enter_context(storage_confined.open_directory(
                None, root, components=parts[:-1], retain_ancestors=True))
            parent.check()
            if parent.observations[-len(parts)][:2] != capture.checkout:
                raise _mismatch(lane, row, _DESYNC)
            file = ConfinedFile(parent.fd, parts[-1])
            raw, info = _leaf(parent, file, row, None)
            source = capture.proposal["tables"][index]["base_mode"]
            live = stat.S_IMODE(info.st_mode) if info is not None else 0o644
            pinned = record["modes"][index] if "modes" in record else (live if source else 0o644)
            if not _source_mode(pinned, source) or not _compatible(live, pinned):
                raise _mismatch(lane, row, _DESYNC)
            table = _Table(lane, row, parent, file, capture.bases[index], output, pinned, info, raw)
            table.check(complete=index < record.get("done", 0))
            tables.append(table)
    return tables


def _application(stack, anchor, current, capture, request, dry_run, root, verify):
    _lock(anchor, capture.checkout)
    file = ConfinedFile(anchor.fd, capture.proposal["attempt_key"] + ".json")
    prior, info = _read(file, initial=True)
    _require(prior is not None, _UNPROVED)
    record = _decode(prior, capture)
    _require(record["proposal"] == capture.proposal, _STALE)
    approval = record["approval"]
    _require(approval is not None, _WAIT)
    digest, generation = request
    approver = approval["approver"] if approval["policy_id"] is None else None
    _decision(record, capture, (digest, generation, approver))
    if "checkout_id" in record:
        _require(record["checkout_id"] == list(capture.checkout), _STALE)
    _admit(capture, digest, generation)
    tables = _open_tables(stack, root, capture, record)
    done = record.get("done", 0)
    modes = [table.mode for table in tables]

    def refresh(prefix):
        try:
            latest = _recheck(current, capture)
        except gitsafe.GitError:
            raise _mismatch(capture.proposal["lane"], capture.rows[0], _CONFLICT) from None
        _check(anchor)
        existing, _ = _read(file, expected=info)
        _require(existing == prior, _UNAVAILABLE)
        _admit(latest, digest, generation)
        for index, table in enumerate(tables):
            table.check(complete=index < prefix)
        _check(anchor)

    if not verify and done < len(tables):
        # Bound and decode every prospective state before publishing intent.
        start = 0 if record["state"] == "approved" else done + 1
        frames = {n: _encode(capture, digest, generation, approval, modes=modes, done=n)
                  for n in range(start, len(tables) + 1)}
        if not dry_run:
            if start == 0:
                refresh(0)
                info = _publish(anchor, file, frames[0], True)
                prior = frames[0]
            for index in range(done, len(tables)):
                table = tables[index]
                if table.raw != table.output:
                    refresh(index)
                    table.install()
                refresh(index + 1)
                info = _publish(anchor, file, frames[index + 1], True)
                prior = frames[index + 1]
            done = len(tables)
    refresh(done)
    if dry_run:
        return RegistryResult("preview")
    _require(done == len(tables), _UNPROVED)
    return RegistryResult("verified" if verify else "applied", "", "", digest, generation,
                          capture.rows, capture.rendered)


def apply_registry(runtime, root, *, current, expected_digest, expected_generation, dry_run=False) -> RegistryResult:
    """Install approved rows under exclusive checkout custody, resuming a proved prefix.

    Supply propose_registry facts using writer transition="recover". Include an
    independent authorization tuple binding coordinator, authority and claim
    revisions, attempt key, digest, generation, checkout and ordered path/key/
    operation triples. Refresh team.read_leases(root) and integer epoch seconds
    as leases and now on each call. Report listing failure as missing leases.
    The private lock serializes cooperating callers only.
    """
    return _run(runtime, current, dry_run, (expected_digest, expected_generation), (root, False))


def verify_registry(runtime, root, *, current, expected_digest, expected_generation) -> RegistryResult:
    """Prove the completed application with fresh apply_registry facts, without writing."""
    return _run(runtime, current, False, (expected_digest, expected_generation), (root, True))
