"""Exact Git-tree proofs for landing, with one renderer for reviewed rows.

The caller supplies the resolved landing policy and the original admission
facts. This layer reads and constructs private Git objects. It does not issue
queue entries, persist attempts, qualify trees, or update refs.
"""
from dataclasses import dataclass, field, replace
from functools import wraps
import os
import re
from typing import Optional

from aegis_core import approval_shape
from aegis_core.gitsafe_policy import full_oid, ref_name
from aegis_core.merge_queue_types import Review
from aegis_core.storage import confined_descriptor_supported as descriptor_supported
from aegis_core.team_git_snapshot import GitRefusal, index_records, parse_commit_header
from aegis_core.workspace.git_objects import object_id

__all__ = ["LandingGit", "LandingProof", "RegistryRow", "StackEntry", "authenticate_delivery",
           "build_candidate", "build_stacked_candidate", "descriptor_supported", "merge_tree_result",
           "preview_registry", "recompute_proof"]

_RENDERER = "registry-v1"
_MAX_REGISTRIES = 32
_MAX_ROWS = 4096
_MAX_TEXT_BYTES = 4096
_MAX_BLOB_BYTES = 1024 * 1024
_MAX_TREE_BYTES = 1024 * 1024
_MAX_TREE_READ_BYTES = 16 * _MAX_TREE_BYTES
_MAX_TREE_ENTRIES = 10_000
_MAX_TOTAL_TREE_ENTRIES = 64_000
_MAX_PATH_DEPTH = 64
_MAX_COMMIT_BYTES = 1024 * 1024
_MAX_REVIEWS = 32
_MAX_STACK = 8
_REGULAR_MODES = (b"100644", b"100755")
_TREE_MODE = b"40000"
_MODES = (_TREE_MODE, *_REGULAR_MODES, b"120000", b"160000")
_MARKER_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,71}\Z")
_PATH_BREAK = re.compile(r"[\x00\r\n\v\f\x1c-\x1e\x85\u2028\u2029]")
_APPROVAL_COMMIT = re.compile(rb"chore: approve governance state\n\nAegis-Approve: [0-9a-f]{64}\n\Z")


@dataclass(frozen=True)
class RegistryRow:
    path: str = field(repr=False)
    owner: str = field(repr=False)
    source_revision: str = field(repr=False)
    operation: str
    key: str = field(repr=False)
    value: str = field(default=None, repr=False)


@dataclass(frozen=True)
class StackEntry:
    reviewed_base: str
    reviewed_head: str
    rows: tuple = field(repr=False)
    reviews: tuple = field(repr=False)


@dataclass(frozen=True)
class LandingProof:
    operation: str
    attempt_id: str = field(repr=False)
    target_ref: str = field(repr=False)
    target_oid: str
    reviewed_base: str
    reviewed_head: str
    commit: str
    parents: tuple
    tree: str
    rows: tuple = field(repr=False)
    reviews: tuple = field(repr=False)
    delivery_id: str = field(default=None, repr=False)
    renderer: str = _RENDERER
    stack: tuple = field(default=(), repr=False)


def merge_tree_result(run, tip, head, base, *, minimum_version, response_limit):
    """Run the same bounded merge-tree request for landing and legacy planners."""
    raw = run(["version"], stdout_limit=256).stdout
    version = re.match(rb"git version ([0-9]{1,6})\.([0-9]{1,6})(?:\.|\s|$)", raw)
    if version is None or tuple(map(int, version.groups())) < minimum_version[:2]:
        raise GitRefusal("merge_unavailable")
    args = ["merge-tree", "--write-tree", "--name-only", "-z"]
    if base is not None:
        args.append("--merge-base=" + base)
    result = run([*args, tip, head], options=(), allowed=(0, 1, 129))
    if result.returncode == 129:
        raise GitRefusal("merge_unavailable", exit_status=result.returncode)
    if len(result.stdout) > response_limit:
        raise GitRefusal("size_limit")
    return result


class LandingGit:
    """Narrow object operations over the active lane's existing Git transport."""

    def __init__(self, read_object, read_ref, run, merge, write_entries, index_lock, commit, *, object_missing):
        self.object = read_object
        self.missing = object_missing
        self.ref = read_ref
        self.merge = merge
        self.commit = commit
        self._run = run
        self._write_entries = write_entries
        self._index_lock = index_lock

    def head(self):
        result = self._run(["rev-parse", "--verify", "--quiet", "HEAD"], allowed=(0, 1), stdout_limit=65)
        if result.returncode == 1:
            raise GitRefusal("wrong_parent")
        return _oid(result.stdout.removesuffix(b"\n").decode("ascii", "replace"), "invalid_object")

    def contains(self, descendant, ancestor):
        result = self._run(["merge-base", "--is-ancestor", ancestor, descendant],
                           allowed=(0, 1), stdout_limit=0)
        return result.returncode == 0

    def write_tree(self, base, expected, entries):
        if not self._index_lock.acquire(blocking=False):
            raise GitRefusal("store_busy")
        try:
            self._run(["read-tree", base])
            removals = [path for path, mode, _, _ in entries if mode is None]
            if removals:
                zero = b"0" * len(expected)
                records = b"".join(b"0 " + zero + b"\t" + path + b"\0" for path in removals)
                self._run(["update-index", "-z", "--index-info"], stdin=records)
                entries = [entry for entry in entries if entry[1] is not None]
            if self._write_entries(entries) != expected:
                raise GitRefusal("unrecorded_diff")
        finally:
            self._index_lock.release()

    def tree(self, commit):
        """Return the tree of one commit through the strict header reader."""
        return _commit(self, commit)[0]

    def changes(self, left, right, *, limit):
        """Rows (path, left, right) of the leaf paths that differ; a side is (mode, oid) or None."""
        _oid(left)
        _oid(right, length=len(left))
        if type(limit) is not int or limit < 0:
            raise GitRefusal("size_limit")
        trees = _Trees(self, len(left))
        remaining = _MAX_TOTAL_TREE_ENTRIES
        found, pending = {}, [(b"", (_TREE_MODE, left), (_TREE_MODE, right))]
        while pending:
            prefix, old, new = pending.pop()
            if old == new:
                continue
            sides = [trees.entries(side[1]) if side is not None and side[0] == _TREE_MODE else {} for side in (old, new)]
            leaves = tuple(side if side is not None and side[0] != _TREE_MODE else None for side in (old, new))
            if leaves != (None, None):
                if len(found) == limit:
                    raise GitRefusal("size_limit")
                found[prefix] = leaves
            if prefix.count(b"/") >= _MAX_PATH_DEPTH:
                raise GitRefusal("size_limit")
            # Cached trees may recur under many names. Bound expanded paths too.
            for name in sides[0].keys() | sides[1].keys():
                if remaining == 0 or len(prefix) + bool(prefix) + len(name) > _MAX_TEXT_BYTES:
                    raise GitRefusal("size_limit")
                remaining -= 1
                path = prefix + b"/" + name if prefix else name
                pending.append((path, sides[0].get(name), sides[1].get(name)))
        return tuple((path, *found[path]) for path in sorted(found))

    def index_tree(self, *, max_paths, max_path_bytes, max_bytes):
        """Private tree of the staged entries. The real index is only read."""
        raw = self._run(["ls-files", "--stage", "--debug", "-z"], real_index=True, stdout_limit=max_bytes).stdout
        rows = index_records(raw, max_paths=max_paths, max_path_bytes=max_path_bytes, max_bytes=max_bytes)
        if any(cache is None or cache[9] & 0x3000 for _, _, cache in rows.values()):
            raise GitRefusal("index_unmerged",
                             next_action="Finish or abort the open merge in the worktree, then plan again.")
        entries = [(path, mode, oid, None) for path, (mode, oid, _) in rows.items() if oid is not None]
        if not self._index_lock.acquire(blocking=False):
            raise GitRefusal("store_busy")
        try:
            self._run(["read-tree", "--empty"])
            return self._write_entries(entries)
        finally:
            self._index_lock.release()


def _landing_operation(operation):
    @wraps(operation)
    def checked(*args, **kwargs):
        try:
            if not descriptor_supported():
                raise GitRefusal("unsupported_platform")
            return operation(*args, **kwargs)
        except GitRefusal as refusal:
            refusal.exit_code = 1
            raise
    return checked


def _oid(value, reason="invalid_oid", *, length=None):
    if not full_oid(value) or (length is not None and len(value) != length):
        raise GitRefusal(reason)
    return value


def _text(text, limit, reason):
    if type(text) is not str or not 0 < len(text) <= limit or not text.isprintable():
        raise GitRefusal(reason)
    if not text.isascii() and sum(len(char.encode("utf-8")) for char in text) > limit:
        raise GitRefusal(reason)
    return text.encode("utf-8")


def _path(path, reason):
    if (type(path) is not str or not 0 < len(path) <= _MAX_TEXT_BYTES or _PATH_BREAK.search(path)
            or ".." in path or path.startswith(("/", "\\")) or path.count("/") >= _MAX_PATH_DEPTH
            or (len(path) >= 2 and path[0].isalpha() and path[1] == ":")):
        raise GitRefusal(reason)
    try:
        if not path.isascii() and sum(len(char.encode("utf-8")) for char in path) > _MAX_TEXT_BYTES:
            raise GitRefusal(reason)
        raw = os.fsencode(path)
    except UnicodeError:
        raise GitRefusal(reason) from None
    if (len(raw) > _MAX_TEXT_BYTES or any(part.lower() in (b"", b".", b".git") for part in raw.split(b"/"))
            or (os.name == "nt" and (b"\\" in raw or b":" in raw))):
        raise GitRefusal(reason)
    return raw


@dataclass(frozen=True)
class _Table:
    path: bytes
    separator: bytes
    begin: bytes = b""
    end: bytes = b""


def _tables(landing):
    if type(landing) is not dict or len(landing) > 32:
        raise GitRefusal("invalid_registry_profile")
    branch, specs = landing.get("target_branch"), landing.get("registries")
    if type(branch) is not str or len(branch) > 240 or type(specs) is not list or len(specs) > _MAX_REGISTRIES:
        raise GitRefusal("invalid_registry_profile")
    target_ref = "refs/heads/" + branch
    if not ref_name(target_ref):
        raise GitRefusal("invalid_registry_profile")
    tables = {}
    for count, spec in enumerate(specs, 1):
        if count > _MAX_REGISTRIES:
            raise GitRefusal("invalid_registry_profile")
        if type(spec) is not dict or len(spec) != 4 or spec.keys() != {"path", "encoding", "key", "separator"}:
            raise GitRefusal("invalid_registry_profile")
        path = _path(spec["path"], "invalid_registry_profile")
        encoding, separator, key = spec["encoding"], spec["separator"], spec["key"]
        if (type(encoding) is not str or type(separator) is not str
                or encoding not in ("whole_file", "line_table") or separator not in ("\t", "|")
                or any(path == other or path.startswith(other + b"/") or other.startswith(path + b"/") for other in tables)):
            raise GitRefusal("invalid_registry_profile")
        if encoding == "line_table":
            _text(key, 72, "invalid_registry_profile")
            if not _MARKER_KEY.fullmatch(key):
                raise GitRefusal("invalid_registry_profile")
            label = key.encode("ascii")
            table = _Table(path, separator.encode("ascii"), b"# BEGIN " + label, b"# END " + label)
        else:
            table = _Table(path, separator.encode("ascii"))
        tables[path] = table
    return target_ref, tables


def _field(value, separator):
    encoded = _text(value, _MAX_TEXT_BYTES, "invalid_registry_row")
    if separator in encoded:
        raise GitRefusal("invalid_registry_row")
    return encoded


def _declarations(rows, tables):
    if type(rows) is not tuple or len(rows) > _MAX_ROWS:
        raise GitRefusal("invalid_registry_row")
    declarations = {}
    for row in rows:
        if type(row) is not RegistryRow or type(row.operation) is not str:
            raise GitRefusal("invalid_registry_row")
        path = _path(row.path, "invalid_registry_row")
        if path not in tables:
            raise GitRefusal("invalid_registry_row")
        _text(row.owner, 128, "invalid_registry_row")
        _text(row.source_revision, 128, "invalid_registry_row")
        separator = tables[path].separator
        key = _field(row.key, separator)
        if row.operation == "set":
            value = _field(row.value, separator)
        elif row.operation == "remove" and row.value is None:
            value = None
        else:
            raise GitRefusal("invalid_registry_row")
        declarations.setdefault(path, {}).setdefault(key, []).append((row.owner, value))
    return declarations


def _commit(git, oid, *, attempt_id=None, read_message=False):
    try:
        content = git.object(oid, "commit", max_bytes=_MAX_COMMIT_BYTES)
    except GitRefusal as exc:
        if exc.code != "invalid_object" or attempt_id is None or not git.missing(oid):
            raise
        refusal = GitRefusal("object_missing", next_action="aegis team land plan")
        refusal.oid, refusal.attempt_id = oid, attempt_id
        raise refusal from None
    tree, parents, end = parse_commit_header(content, len(oid), scan_limit=65538, max_parents=8)
    message = (content[end + 2:] if read_message and len(content) - end - 2 <= approval_shape.MAX_MESSAGE_BYTES
               else None)
    return tree, parents, message


def _check_reviews(reviews, oid_length):
    if type(reviews) is not tuple or not 1 <= len(reviews) <= _MAX_REVIEWS:
        raise GitRefusal("not_reviewed")
    sessions = set()
    for review in reviews:
        if (type(review) is not Review or type(review.verdict) is not str
                or review.verdict != "ACCEPT" or review.helpers_off is not True):
            raise GitRefusal("not_reviewed")
        _text(review.session, 128, "not_reviewed")
        _oid(review.commit, "not_reviewed", length=oid_length)
        _oid(review.tree, "not_reviewed", length=oid_length)
        if review.session in sessions:
            raise GitRefusal("not_reviewed")
        sessions.add(review.session)


class _Trees:
    """Read exact raw paths from immutable Git objects and hash an exact overlay."""

    def __init__(self, git, oid_length):
        self.git = git
        self.oid_length = oid_length
        self.remaining = _MAX_TREE_READ_BYTES
        self.remaining_entries = _MAX_TOTAL_TREE_ENTRIES
        self.cache = {None: {}}

    def entries(self, oid):
        if oid in self.cache:
            return self.cache[oid]
        raw = self.git.object(oid, "tree", max_bytes=min(self.remaining, _MAX_TREE_BYTES))
        self.remaining -= len(raw)
        entries, pos = {}, 0
        while pos < len(raw):
            if len(entries) == _MAX_TREE_ENTRIES or self.remaining_entries == 0:
                raise GitRefusal("size_limit")
            self.remaining_entries -= 1
            sep = raw.find(b" ", pos, pos + 7)
            end = raw.find(b"\0", sep + 1, sep + _MAX_TEXT_BYTES + 2) if sep >= 0 else -1
            stop = end + 1 + self.oid_length // 2
            if end < 0 or stop > len(raw):
                raise GitRefusal("invalid_object")
            mode, name = raw[pos:sep], raw[sep + 1:end]
            if mode not in _MODES or not name or b"/" in name or name in entries:
                raise GitRefusal("invalid_object")
            entries[name] = (mode, raw[end + 1:stop].hex())
            pos = stop
        self.cache[oid] = entries
        return entries

    def find(self, oid, path):
        parts = path.split(b"/")
        for i, name in enumerate(parts):
            item = self.entries(oid).get(name)
            if item is None or i == len(parts) - 1:
                return item
            mode, oid = item
            if mode != _TREE_MODE:
                raise GitRefusal("unrecorded_diff")

    def overlay(self, oid, changes):
        if not changes:
            return oid
        entries = dict(self.entries(oid))
        for name, branch in changes.items():
            if branch is None:
                entries.pop(name, None)
            elif type(branch) is dict:
                old_mode, old_oid = entries.get(name, (_TREE_MODE, None))
                if old_mode != _TREE_MODE:
                    raise GitRefusal("unrecorded_diff")
                updated = self.overlay(old_oid, branch)
                if updated == object_id(b"", self.oid_length, "tree") and updated != old_oid:
                    entries.pop(name, None)
                else:
                    entries[name] = (_TREE_MODE, updated)
            else:
                entries[name] = branch
        names = sorted(entries, key=lambda name: name + (b"/" if entries[name][0] == _TREE_MODE else b""))
        if sum(len(name) + len(entries[name][0]) + self.oid_length // 2 + 2 for name in names) > _MAX_TREE_BYTES:
            raise GitRefusal("size_limit")
        raw = b"".join(entries[name][0] + b" " + name + b"\0" + bytes.fromhex(entries[name][1]) for name in names)
        return object_id(raw, self.oid_length, "tree")


def _split_table(data, table):
    if not table.begin:
        return b"", data, b""
    # Work on the byte stream. Prefix and suffix need not be UTF-8 or use LF.
    offsets = []
    for marker in (table.begin, table.end):
        framed = b"\n" + marker + b"\n"
        start = 0 if data.startswith(marker + b"\n") else data.find(framed) + 1
        if (not data.startswith(marker + b"\n", start)
                or data.find(framed, start) != -1):
            raise GitRefusal("invalid_registry_encoding")
        offsets.append(start)
    start, stop = offsets
    first_row = start + len(table.begin) + 1
    if first_row > stop:
        raise GitRefusal("invalid_registry_encoding")
    return data[:first_row], data[first_row:stop], data[stop:]


def _parse_rows(data, separator):
    if len(data) > _MAX_BLOB_BYTES or data.count(b"\n") > _MAX_ROWS:
        raise GitRefusal("invalid_registry_row")
    if data and not data.endswith(b"\n"):
        raise GitRefusal("invalid_registry_encoding")
    rows = {}
    previous = b""
    for line in data.split(b"\n")[:-1]:
        if len(line) > 2 * _MAX_TEXT_BYTES + 1:
            raise GitRefusal("invalid_registry_row")
        key, sep, value = line.partition(separator)
        if not sep or key <= previous or separator in value:
            raise GitRefusal("invalid_registry_encoding")
        if max(len(key), len(value)) > _MAX_TEXT_BYTES:
            raise GitRefusal("invalid_registry_row")
        try:
            _field(key.decode("utf-8"), separator)
            _field(value.decode("utf-8"), separator)
        except UnicodeError:
            raise GitRefusal("invalid_registry_encoding") from None
        rows[key] = value
        previous = key
    return rows


def _read_table(trees, tree, table):
    entry = trees.find(tree, table.path)
    if entry is None:
        if table.begin:
            raise GitRefusal("invalid_registry_encoding")
        return None, b"", {}, b""
    mode, oid = entry
    if mode not in _REGULAR_MODES:
        raise GitRefusal("unrecorded_diff")
    try:
        raw = trees.git.object(oid, "blob", max_bytes=_MAX_BLOB_BYTES)
    except GitRefusal as refusal:
        if refusal.code == "git_object_limit":
            raise GitRefusal("invalid_registry_row") from None
        raise
    before, body, after = _split_table(raw, table)
    return mode, before, _parse_rows(body, table.separator), after


def _reviewed_value(base, changes):
    claims, seen = {}, set()
    removed = False
    for owner, value in changes:
        if value is None:
            claims.pop(owner, None)
            if owner not in seen:
                removed = True
        else:
            claims[owner] = value
        seen.add(owner)
    values = set(claims.values())
    if len(values) > 1:
        raise GitRefusal("disputed_registry_key")
    return values.pop() if values else (None if removed else base)


def _set_row(rows, key, value):
    if value is None:
        rows.pop(key, None)
    else:
        rows[key] = value


def _reviewed_rows(base, declarations):
    reviewed = dict(base)
    for key, changes in declarations.items():
        _set_row(reviewed, key, _reviewed_value(base.get(key), changes))
    return reviewed


def _merged_value(base, target, reviewed):
    if reviewed == base:
        return target
    if target != base and target != reviewed:
        raise GitRefusal("disputed_registry_key")
    return reviewed


def _merge_rows(base, target, reviewed):
    rows = dict(target)
    for key in base.keys() | reviewed.keys():
        _set_row(rows, key, _merged_value(base.get(key), target.get(key), reviewed.get(key)))
    return rows


def _verify_table(baseline, reviewed, declarations):
    base_mode, base_prefix, base, base_suffix = baseline
    head_mode, head_prefix, head, head_suffix = reviewed
    if (_reviewed_rows(base, declarations) != head or head_prefix != base_prefix or head_suffix != base_suffix
            or (base_mode is not None and head_mode != base_mode)
            or (base_mode is None and head_mode is not None and (not head or head_mode != b"100644"))):
        raise GitRefusal("unrecorded_diff")


def _bounded_view(mode, prefix, rows, suffix):
    if (len(rows) > _MAX_ROWS or len(prefix) + len(suffix) +
            sum(len(key) + len(value) + 2 for key, value in rows.items()) > _MAX_BLOB_BYTES):
        raise GitRefusal("invalid_registry_row")
    return mode, prefix, rows, suffix


def _encode_table(prefix, rows, suffix, separator):
    return prefix + b"".join(key + separator + rows[key] + b"\n" for key in sorted(rows)) + suffix


def preview_registry(landing: dict, path: str, raw: Optional[bytes],
                     rows: tuple[RegistryRow, ...]) -> Optional[bytes]:
    """Render one reviewed edit against its original blob, before any target merge.

    None denotes an absent whole file. A present file stays present even when
    all its rows are removed.
    """
    _, tables = _tables(landing)
    key = _path(path, "invalid_registry_row")
    if key not in tables:
        raise GitRefusal("invalid_registry_row")
    table = tables[key]
    declarations = _declarations(rows, {key: table}).get(key, {})
    if raw is not None and (type(raw) is not bytes or len(raw) > _MAX_BLOB_BYTES):
        raise GitRefusal("invalid_registry_row")
    prefix, body, suffix = _split_table(b"" if raw is None else raw, table)
    base = _parse_rows(body, table.separator)
    result = _reviewed_rows(base, declarations)
    _bounded_view(None, prefix, result, suffix)
    if raw is None and not result:
        return None
    return _encode_table(prefix, result, suffix, table.separator)


def _registry_mode(tip_mode, reviewed_mode, rows):
    return (tip_mode or reviewed_mode) if rows else tip_mode


def _render_table(baseline, target_view, reviewed, declarations):
    _verify_table(baseline, reviewed, declarations)
    tip_mode, prefix, target, suffix = target_view
    rows = _merge_rows(baseline[2], target, reviewed[2])
    return _bounded_view(_registry_mode(tip_mode, reviewed[0], rows), prefix, rows, suffix)


def _registry_view(trees, tables, declarations, base, target, head, reviews):
    git = trees.git
    head_tree = _reviewed_tree(git, head, reviews)
    if not tables:
        return {}
    base_tree = _commit(git, base)[0]
    tip_tree = _commit(git, target)[0]
    rendered = {}
    for path, table in tables.items():
        baseline = _read_table(trees, base_tree, table)
        reviewed = _read_table(trees, head_tree, table)
        actual = _read_table(trees, tip_tree, table)
        rendered[path] = _render_table(baseline, actual, reviewed, declarations.get(path, {}))
    return rendered


def _render(git, tables, declarations, base, target, head, parents, reviews):
    trees = _Trees(git, len(target))
    rendered = _registry_view(trees, tables, declarations, base, target, head, reviews)
    return _render_tree(trees, tables, parents, rendered)


def _render_tree(trees, tables, parents, rendered, *, withdrawn=()):
    git = trees.git
    plan = git.merge(*parents)
    other = tuple(label for path, label in zip(plan.paths, plan.conflicts) if path not in tables)
    if other or (plan.status == "conflict" and not plan.paths):
        refusal = GitRefusal("unresolved_conflict")
        refusal.conflicts_when_stacked = other
        raise refusal
    changes, entries = {}, []
    for path, (mode, prefix, rows, suffix) in rendered.items():
        existing = trees.find(plan.tree, path)
        if mode is None:
            if existing is None:
                continue
            if path not in withdrawn or existing[0] not in _REGULAR_MODES:
                raise GitRefusal("unrecorded_diff")
            change = None
            entries.append((path, None, None, None))
        else:
            separator = tables[path].separator
            data = _encode_table(prefix, rows, suffix, separator)
            oid = object_id(data, trees.oid_length)
            if existing == (mode, oid):
                continue
            if existing is not None and existing[0] not in _REGULAR_MODES:
                raise GitRefusal("unrecorded_diff")
            change = (mode, oid)
            entries.append((path, mode.decode("ascii"), oid, data))
        parts = path.split(b"/")
        branch = changes
        for name in parts[:-1]:
            branch = branch.setdefault(name, {})
        branch[parts[-1]] = change
    return plan.tree, trees.overlay(plan.tree, changes), entries


def _proof_inputs(store, landing, target_oid, reviewed_base, reviewed_head, rows, reviews, attempt_id):
    target_ref, tables = _tables(landing)
    _oid(target_oid)
    _oid(reviewed_base, length=len(target_oid))
    _oid(reviewed_head, length=len(target_oid))
    if reviewed_head == target_oid:
        raise GitRefusal("wrong_parent")
    _text(attempt_id, 128, "invalid_attempt")
    declarations = _declarations(rows, tables)
    _check_reviews(reviews, len(target_oid))
    git = store.landing_git()
    _current_target(git, target_ref, target_oid)
    _review_ancestry(git, target_oid, reviewed_base, reviewed_head)
    return git, target_ref, tables, declarations


def _review_ancestry(git, target_oid, reviewed_base, reviewed_head):
    if not git.contains(target_oid, reviewed_base) or not git.contains(reviewed_head, reviewed_base):
        raise GitRefusal("invalid_review_base")


def _current_target(git, ref, oid):
    if git.ref(ref) != oid:
        raise GitRefusal("tip_moved")


def _reviewed_tree(git, head, reviews):
    tree, parents, message = _commit(git, head, read_message=True)
    _review_trees(git, reviews, head, tree, parents, message)
    return tree


def _review_trees(git, reviews, head, head_tree, parents, message):
    for review in reviews:
        if review.tree != head_tree:
            raise GitRefusal("not_reviewed")
        if review.commit != head:
            if (parents != (review.commit,) or message is None or not _APPROVAL_COMMIT.fullmatch(message)
                    or _commit(git, review.commit)[0] != head_tree):
                raise GitRefusal("not_reviewed")


def _actual_delivery(git, head, parents):
    tree, actual, _ = _commit(git, head)
    if actual == parents:
        return tree, False
    if len(actual) == 1:
        tree, previous, _ = _commit(git, actual[0])
        if previous == parents:
            return tree, True
    raise GitRefusal("wrong_parent")


@_landing_operation
def authenticate_delivery(store, *, landing, target_oid, reviewed_base, reviewed_head,
                          rows, reviews, attempt_id, delivery_id):
    """Authenticate the actual HEAD with parents (reviewed delivery, target)."""
    _text(delivery_id, 128, "invalid_delivery")
    git, ref, tables, declarations = _proof_inputs(
        store, landing, target_oid, reviewed_base, reviewed_head, rows, reviews, attempt_id)
    head = git.head()
    parents = (reviewed_head, target_oid)
    actual, extra_commit = _actual_delivery(git, head, parents)
    _, tree, _ = _render(git, tables, declarations, reviewed_base, target_oid, reviewed_head, parents, reviews)
    if actual != tree:
        raise GitRefusal("unrecorded_diff")
    if extra_commit:
        raise GitRefusal("extra_commit")
    if git.head() != head:
        raise GitRefusal("head_moved")
    _current_target(git, ref, target_oid)
    return LandingProof("authenticate_delivery", attempt_id, ref, target_oid, reviewed_base, reviewed_head,
                        head, parents, tree, rows, reviews, delivery_id)


@_landing_operation
def build_candidate(store, *, landing, target_oid, reviewed_base, reviewed_head, rows, reviews, attempt_id, identity):
    """Build a deterministic private candidate with parents (target, reviewed head)."""
    git, ref, tables, declarations = _proof_inputs(
        store, landing, target_oid, reviewed_base, reviewed_head, rows, reviews, attempt_id)
    parents = (target_oid, reviewed_head)
    trial, tree, entries = _render(git, tables, declarations, reviewed_base, target_oid, reviewed_head, parents, reviews)
    _current_target(git, ref, target_oid)
    candidate = _private_candidate(git, parents, trial, tree, entries, identity)
    _current_target(git, ref, target_oid)
    return LandingProof("build_candidate", attempt_id, ref, target_oid, reviewed_base, reviewed_head,
                        candidate, parents, tree, rows, reviews)


def _private_candidate(git, parents, trial, tree, entries, identity):
    if entries:
        git.write_tree(trial, tree, entries)
    candidate = git.commit(tree, parents, "Render reviewed landing candidate\n", identity)
    actual, actual_parents, _ = _commit(git, candidate)
    if actual_parents != parents:
        raise GitRefusal("wrong_parent")
    if actual != tree:
        raise GitRefusal("unrecorded_diff")
    return candidate


def _stack_declarations(entries, tables, target_oid):
    if (type(entries) is not tuple or not 1 <= len(entries) <= _MAX_STACK
            or any(type(entry) is not StackEntry for entry in entries)):
        raise GitRefusal("invalid_stack")
    total_rows = 0
    for entry in entries:
        if type(entry.rows) is not tuple or len(entry.rows) > _MAX_ROWS - total_rows:
            raise GitRefusal("invalid_registry_row")
        total_rows += len(entry.rows)
    by_step = []
    for entry in entries:
        _oid(entry.reviewed_base, length=len(target_oid))
        _oid(entry.reviewed_head, length=len(target_oid))
        if entry.reviewed_head == target_oid:
            raise GitRefusal("wrong_parent")
        _check_reviews(entry.reviews, len(target_oid))
        by_step.append(_declarations(entry.rows, tables))
    return by_step


def _stack_registries(git, tables, target_oid, entries, declarations):
    bases = {path: {} for path in tables}
    reviewed_modes = {path: None for path in tables}
    for entry, declared in zip(entries, declarations):
        _review_ancestry(git, target_oid, entry.reviewed_base, entry.reviewed_head)
        head_tree = _reviewed_tree(git, entry.reviewed_head, entry.reviews)
        if tables:
            trees = _Trees(git, len(target_oid))
            base_tree = _commit(git, entry.reviewed_base)[0]
            for path, table in tables.items():
                baseline = _read_table(trees, base_tree, table)
                reviewed = _read_table(trees, head_tree, table)
                changes = declared.get(path, {})
                _verify_table(baseline, reviewed, changes)
                # First reviewed head that carries the path supplies its mode.
                if reviewed_modes[path] is None and reviewed[0] is not None:
                    reviewed_modes[path] = reviewed[0]
                for key in changes:
                    # Compare cumulative changes with the base on which each
                    # key first entered the stack.
                    bases[path].setdefault(key, baseline[2].get(key))
    if not tables:
        return {}, bases, declarations, reviewed_modes
    trees = _Trees(git, len(target_oid))
    target_tree = _commit(git, target_oid)[0]
    targets = {path: _read_table(trees, target_tree, table) for path, table in tables.items()}
    return targets, bases, declarations, reviewed_modes


def _stack_table(target_view, bases, declarations, reviewed_mode, *, defer_disputes):
    tip_mode, prefix, target, suffix = target_view
    rows = dict(target)
    for key, changes in declarations.items():
        base = bases[key]
        try:
            reviewed = _reviewed_value(base, changes)
            merged = _merged_value(base, target.get(key), reviewed)
        except GitRefusal as refusal:
            if refusal.code != "disputed_registry_key" or not defer_disputes:
                raise
            # An intermediate disputed key has no approved new value. Keep
            # the live target value until the later declarations resolve it.
            continue
        _set_row(rows, key, merged)
    return _bounded_view(_registry_mode(tip_mode, reviewed_mode, rows), prefix, rows, suffix)


def _stack_views(targets, bases, declarations, reviewed_modes):
    cumulative = {}
    previous = targets
    for number, declared in enumerate(declarations, 1):
        for path, keys in declared.items():
            combined = cumulative.setdefault(path, {})
            for key, changes in keys.items():
                combined.setdefault(key, []).extend(changes)
        views = {path: _stack_table(view, bases[path], cumulative.get(path, {}), reviewed_modes[path],
                                    defer_disputes=number < len(declarations))
                 for path, view in targets.items()}
        withdrawn = {path for path, view in views.items() if view[0] is None and previous[path][0] is not None}
        yield views, withdrawn
        previous = views


def _stack_inputs(store, landing, target_oid, entries, attempt_id):
    ref, tables = _tables(landing)
    _oid(target_oid)
    _text(attempt_id, 128, "invalid_attempt")
    declarations = _stack_declarations(entries, tables, target_oid)
    git = store.landing_git()
    _current_target(git, ref, target_oid)
    registries = _stack_registries(git, tables, target_oid, entries, declarations)
    # Exhaust the bounded registry plan before Git can write a trial tree.
    for _ in _stack_views(*registries):
        pass
    _current_target(git, ref, target_oid)
    return git, ref, tables, registries


def _stack_result(ref, target_oid, attempt_id, entries, commit, parents, tree):
    final = entries[-1]
    return LandingProof("build_stacked_candidate", attempt_id, ref, target_oid, final.reviewed_base,
                        final.reviewed_head, commit, parents, tree, final.rows, final.reviews, stack=entries)


@_landing_operation
def build_stacked_candidate(store, *, landing, target_oid, entries, attempt_id, identity):
    """Render independently reviewed heads in order onto private predecessors."""
    git, ref, tables, registries = _stack_inputs(store, landing, target_oid, entries, attempt_id)
    predecessor = target_oid
    for entry, (view, withdrawn) in zip(entries, _stack_views(*registries)):
        parents = (predecessor, entry.reviewed_head)
        if parents[0] == parents[1]:
            raise GitRefusal("wrong_parent")
        trial, tree, changes = _render_tree(_Trees(git, len(target_oid)), tables, parents, view, withdrawn=withdrawn)
        _current_target(git, ref, target_oid)
        predecessor = _private_candidate(git, parents, trial, tree, changes, identity)
    _current_target(git, ref, target_oid)
    return _stack_result(ref, target_oid, attempt_id, entries, predecessor, parents, tree)


def _stack_chain(git, proof, entries):
    oid = _oid(proof.commit, length=len(proof.target_oid))
    recorded = []
    for entry in reversed(entries):
        tree, parents, _ = _commit(git, oid, attempt_id=proof.attempt_id)
        if len(parents) != 2 or parents[1] != entry.reviewed_head or parents[0] == parents[1]:
            raise GitRefusal("wrong_parent")
        recorded.append((oid, parents, tree))
        oid = parents[0]
    if oid != proof.target_oid:
        raise GitRefusal("wrong_parent")
    return reversed(recorded)


def _recompute_stack(store, proof, landing, entries):
    if (proof.delivery_id is not None or type(entries) is not tuple
            or not 1 <= len(entries) <= _MAX_STACK or len(proof.stack) != len(entries)
            or any(type(entry) is not StackEntry for entry in (*entries, *proof.stack))
            or entries != proof.stack):
        raise GitRefusal("proof_mismatch")
    target_oid = proof.target_oid
    git, ref, tables, registries = _stack_inputs(store, landing, target_oid, entries, proof.attempt_id)
    chain = _stack_chain(git, proof, entries)
    for (view, withdrawn), (commit, parents, actual) in zip(_stack_views(*registries), chain):
        _, tree, _ = _render_tree(_Trees(git, len(target_oid)), tables, parents, view, withdrawn=withdrawn)
        if actual != tree:
            raise GitRefusal("unrecorded_diff")
    _current_target(git, ref, target_oid)
    observed = _stack_result(ref, target_oid, proof.attempt_id, entries, commit, parents, tree)
    if observed != proof:
        raise GitRefusal("proof_mismatch")
    return observed


@_landing_operation
def recompute_proof(store, proof, *, landing, rows=None, reviews=None, entries=None):
    """Re-read the object and current target, binding fresh declarations to the receipt."""
    if (type(proof) is not LandingProof or type(proof.renderer) is not str or proof.renderer != _RENDERER
            or type(proof.operation) is not str or type(proof.stack) is not tuple):
        raise GitRefusal("proof_mismatch")
    if proof.operation == "build_stacked_candidate":
        if rows is not None or reviews is not None:
            raise GitRefusal("proof_mismatch")
        return _recompute_stack(store, proof, landing, entries)
    if entries is not None or proof.stack:
        raise GitRefusal("proof_mismatch")
    inputs = dict(landing=landing, target_oid=proof.target_oid, reviewed_base=proof.reviewed_base,
                  reviewed_head=proof.reviewed_head, rows=rows, reviews=reviews, attempt_id=proof.attempt_id)
    if proof.operation == "authenticate_delivery":
        observed = authenticate_delivery(store, delivery_id=proof.delivery_id, **inputs)
    elif proof.operation == "build_candidate" and proof.delivery_id is None:
        git, ref, tables, declarations = _proof_inputs(**inputs, store=store)
        parents = (proof.target_oid, proof.reviewed_head)
        commit = _oid(proof.commit, length=len(proof.target_oid))
        actual, actual_parents, _ = _commit(git, commit, attempt_id=proof.attempt_id)
        if actual_parents != parents:
            raise GitRefusal("wrong_parent")
        _, tree, _ = _render(git, tables, declarations, proof.reviewed_base,
                              proof.target_oid, proof.reviewed_head, parents, reviews)
        if actual != tree:
            raise GitRefusal("unrecorded_diff")
        _current_target(git, ref, proof.target_oid)
        observed = replace(proof, target_ref=ref, parents=parents, tree=tree, rows=rows, reviews=reviews)
    else:
        raise GitRefusal("proof_mismatch")
    if observed != proof:
        raise GitRefusal("proof_mismatch")
    return observed
