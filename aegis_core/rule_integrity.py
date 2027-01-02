"""Rule integrity: git is the witness (v4.3 spec T3)."""
from __future__ import annotations

from dataclasses import dataclass, field
from dataclasses import replace as replace  # Compatibility re-export for the 4.3.3 public-name pin.
import hashlib
import json
import os
import re
from typing import Any, Callable, Dict, Iterable, List, Mapping, NamedTuple, Optional, Tuple

from aegis_core import primitives
from aegis_core import gitevidence, gitsafe, governance, rule_inventory
from aegis_core.diagnostic_messages import GuidanceMessage, MESSAGE_TEMPLATES, MessageRow, guidance_value
from aegis_core.config import read_user_config
from aegis_core.errors import AegisError
from aegis_core.guidance_projection import ServedRule
from aegis_core.lane_ast import pytest_config_view
from aegis_core.match import normalize_path, sets_overlap
from aegis_core.rule_inventory import RuleInventory, RuleInventoryEntry, inventory_rules
from aegis_core.rules import KNOWN_KEYS, Rule, RuleCache, RuleSet, VALID_ENFORCEMENT, lf_digest, load_rules, workspace_root
from aegis_core.taxonomy import DIR_RULE_TYPES, RULE_TYPE_DIRS, RULE_TYPES
from aegis_core.workspace.layout import RULES_RELDIR

__all__ = [
    "BaseAnchor",
    "CiReport",
    "Effective",
    "IntegrityError",
    "LOCAL_HEAD_LABEL",
    "MANDATORY_SLOT_CAP",
    "Unreviewed",
    "Weakening",
    "check_ci",
    "effective",
    "effective_ruleset",
    "exact_revision",
    "policy_view",
    "resolve_base",
    "ruleset_revision",
    "weakenings",
]

SCHEMA, SOURCE = "aegis.rule_integrity/v1", "aegis check --ci"
LOCAL_HEAD_LABEL, MANDATORY_SLOT_CAP = "local-head, not review-witnessed", 2

_FORBID_KINDS = ("imports", "calls", "decorators")
_ENFORCEMENT_ORDER = {name: index for index, name in enumerate(VALID_ENFORCEMENT)}
_GIT_TIMEOUT, _MD, _MISSING = 60.0, ".md", object()


class IntegrityError(AegisError):
    """The base cannot be read, or a blob does not hash to its object id."""

    def __init__(self, message: str, *, code: Optional[str] = None, next_action: Optional[str] = None):
        super().__init__(message)
        self.code = code
        self.next_action = next_action


@dataclass(frozen=True)
class BaseAnchor:
    ref: str
    commit: str
    source: str
    witnessed: bool
    label: str


def _user_base_ref(root: str) -> Optional[str]:
    data = read_user_config(root)
    rules = data.get("rules") if data else None
    ref = rules.get("base_ref") if isinstance(rules, dict) else None
    if isinstance(ref, str) and ref.strip() and not ref.strip().startswith("-"):
        return ref.strip()
    return None


def _origin_merge_base(root: str) -> str:
    # Constant refs need no option guard, and one merge-base resolves both: a failure (no
    # origin/HEAD, no common history, not a repository) means no origin anchor.
    try:
        res = gitsafe.run(["merge-base", gitevidence.ORIGIN_HEAD, "HEAD"], root)
    except gitsafe.GitError:
        return ""
    return os.fsdecode(res.stdout.strip()) if res.returncode == 0 else ""


def resolve_base(workspace: Any) -> Optional[BaseAnchor]:
    root = workspace_root(workspace)
    # Inside a request (a scan) every reader shares one set of repository facts and the merge base
    # is kept by object id across requests; a lone call asks git only the question it needs.
    shared = gitsafe.in_memo()
    facts = gitevidence.repo_facts(root) if shared else None
    if shared and facts is None:
        return None
    ref = _user_base_ref(root)
    if ref:
        tip = gitsafe.resolve_commit(root, ref)
        if tip:
            # The fork point, as check --ci and the origin/HEAD anchor compare: a rule the ref changed
            # after the branch forked is not an edit of this branch.
            fork = gitevidence.merge_base_with(facts, tip) if shared else gitsafe.merge_base(root, tip, "HEAD")
            note = "" if fork else "; no common history with HEAD, using its tip"
            return BaseAnchor(ref, fork or tip, "user-config", True, f"rules.base_ref {guidance_value(ref, prose=True)} (user config{note})")
    reviewed = gitevidence.merge_base_with(facts) if shared else _origin_merge_base(root)
    if reviewed:
        return BaseAnchor("origin/HEAD", reviewed, "origin-head", True, "merge-base of HEAD and origin/HEAD")
    head = facts.head if facts is not None else gitsafe.head_commit(root)
    if head:
        return BaseAnchor("HEAD", head, "local-head", False, LOCAL_HEAD_LABEL)
    return None


def _prefix(root: str) -> str:
    try:
        return gitsafe.show_prefix(root)
    except gitsafe.GitError as exc:
        raise IntegrityError(str(exc)) from exc


def _rule_blobs(cwd: str, commit: str) -> Dict[str, str]:
    # Without --full-tree, ls-tree takes and names paths relative to its cwd, the workspace root:
    # a nested workspace needs no prefix lookup. Symlinks and gitlinks are not rules.
    if not commit or commit.startswith("-"):
        raise IntegrityError(f"invalid revision '{guidance_value(str(commit), prose=True)}'")
    found: Dict[str, str] = {}
    listing = gitsafe.run_checked(["ls-tree", "-r", "-z", commit, "--", RULES_RELDIR], cwd, error=IntegrityError,
                                  timeout=_GIT_TIMEOUT).stdout
    for record in listing.split(b"\0"):
        meta, sep, raw_path = record.partition(b"\t")
        fields = meta.split()
        path = os.fsdecode(raw_path)
        if sep and len(fields) == 3 and fields[1] == b"blob" and fields[0] != b"120000" and path.lower().endswith(_MD):
            found[path] = fields[2].decode("ascii", "replace")
    return found


def _read_integrity_blobs(cwd: str, oids: Iterable[str]) -> Dict[str, bytes]:
    try:
        return gitsafe.read_blobs(cwd, oids, timeout=_GIT_TIMEOUT)
    except gitsafe.GitError as exc:
        raise IntegrityError(str(exc)) from exc


def _same_blob(data: bytes, oid: str) -> bool:
    # A CRLF checkout (core.autocrlf) of an LF blob is the reviewed rule: policy_view ignores line endings.
    if gitsafe.blob_id(data, len(oid)) == oid:
        return True
    return b"\r\n" in data and gitsafe.blob_id(data.replace(b"\r\n", b"\n"), len(oid)) == oid


def _inventory_at(root: str, commit: str, working: Optional[RuleInventory] = None,
                  cache: Optional[RuleCache] = None) -> RuleInventory:
    # A commit's listing and a blob's bytes never change.
    if cache is not None:
        blobs = cache.listing((os.path.realpath(root), commit), lambda: _rule_blobs(root, commit))
        read = lambda oids: cache.blobs(list(oids), lambda missing: _read_integrity_blobs(root, missing))  # noqa: E731
    else:
        blobs, read = _rule_blobs(root, commit), lambda oids: _read_integrity_blobs(root, oids)
    present = {e.relative_path: e for e in working.entries} if working is not None else {}
    entries: List[RuleInventoryEntry] = []
    missing: List[Tuple[str, str]] = []
    for path, oid in sorted(blobs.items()):
        local = present.get(path)
        if local is not None and local.size <= rule_inventory.MAX_RULE_BYTES and _same_blob(local.content, oid):
            entries.append(local)
        else:
            missing.append((path, oid))
    contents = read([oid for _path, oid in missing])
    for path, oid in missing:
        data = contents[oid]
        entries.append(
            rule_inventory.captured_entry(
                path,
                os.path.join(root, *path.split("/")),
                data,
            )
        )
    entries.sort(key=lambda e: e.relative_path)
    return RuleInventory(tuple(entries), rule_inventory.fingerprint(entries))


def _tree_files(root: str, commit: str) -> List[str]:
    out = gitsafe.run_checked(["ls-tree", "-r", "-z", "--name-only", commit], root, error=IntegrityError,
                              timeout=_GIT_TIMEOUT).stdout
    return sorted(os.fsdecode(p) for p in out.split(b"\0") if p)


def policy_view(rule: Rule) -> Tuple[Any, Any, Any]:
    return (rule.type, dict(rule.meta), rule.body.replace("\r\n", "\n"))


@dataclass(frozen=True)
class _ComposedRule(Rule):
    """Effective instructions assembled from a reviewed rule and working policy."""


def exact_revision(rule: Rule) -> Optional[str]:
    """Return the captured revision of a servable source rule."""
    identity = exact_policy(rule)
    return identity[0] if identity is not None else None


@dataclass(frozen=True)
class ServedPolicy(ServedRule):
    """A delivered rule with the type captured by the rule loader."""

    rule_type: str


class PolicyProvenance(NamedTuple):
    identity: Optional[Tuple[str, str]] = None
    synthetic: bool = False


def policy_provenance(rule: Rule) -> PolicyProvenance:
    """Classify a served rule using its source, composition marker, and bounded captured bytes."""
    if type(rule) not in (Rule, _ComposedRule) or not rule.served:
        return PolicyProvenance()
    kind, raw, revision = rule.type, rule.raw, rule.digest
    if (not isinstance(kind, str) or kind not in RULE_TYPES
            or type(raw) is not bytes or not 0 < len(raw) <= rule_inventory.MAX_RULE_BYTES
            or not isinstance(revision, str) or len(revision) != 64 or lf_digest(raw) != revision):
        return PolicyProvenance()
    if rule.path != f"{RULES_RELDIR}/{RULE_TYPE_DIRS[kind]}/{rule.id}.md":
        return PolicyProvenance()
    if type(rule) is _ComposedRule:
        return PolicyProvenance(synthetic=True)
    return PolicyProvenance((revision, kind))


def exact_policy(rule: Rule) -> Optional[Tuple[str, str]]:
    return policy_provenance(rule).identity


@dataclass(frozen=True)
class ReportAttribution:
    scan_ref: Optional[str]
    revisions: Mapping[str, str]
    empty_join: bool = False
    live: Optional[Callable[[], bool]] = None
    rule_types: Mapping[str, str] = field(default_factory=dict)


def valid_report_policy(row: Mapping[str, Any]) -> bool:
    """Check typed and historical receipt evidence without consulting working files."""
    from aegis_core.scan_exposure import valid_ref

    revision, kind = row.get("rule_revision"), row.get("rule_type")
    return bool(row.get("tree") and row.get("witness") == "aegis" and valid_ref(row.get("scan_ref"))
                and isinstance(revision, str) and len(revision) == 64 and re.fullmatch(r"[0-9a-f]{64}", revision)
                and ("rule_type" not in row or isinstance(kind, str) and kind in RULE_TYPES))


def _historical_source(output: bytes, expected: Mapping[bytes, str], oid_size: int) -> Optional[Tuple[str, str]]:
    if (type(output) is not bytes or len(output) > sum(len(name) + 80 for name in expected)
            or (output and not output.endswith(b"\0"))):
        raise IntegrityError("historical policy proof unavailable")
    sources, seen = [], set()
    modes = {b"100644": b"blob", b"100755": b"blob", b"120000": b"blob",
             b"040000": b"tree", b"160000": b"commit"}
    for record in output.split(b"\0")[:-1]:
        header, tab, name = record.partition(b"\t")
        fields = header.split()
        if not tab or name not in expected or name in seen or len(fields) != 3:
            raise IntegrityError("historical policy proof unavailable")
        mode, kind, oid = fields
        if (modes.get(mode) != kind or len(oid) != oid_size or not re.fullmatch(rb"[0-9a-f]+", oid)):
            raise IntegrityError("historical policy proof unavailable")
        seen.add(name)
        if mode in (b"100644", b"100755"):
            sources.append((expected[name], oid.decode("ascii")))
    return sources[0] if len(sources) == 1 else None


def historical_policy_type(workspace: Any, tree: str, rule_id: str, revision: str) -> Optional[str]:
    """Recover a unique source type. A completed negative proof returns None."""
    if (len(tree) not in (40, 64) or any(ch not in "0123456789abcdef" for ch in tree)
            or not rule_id or len(rule_id) > 255 or rule_id.startswith(".") or "/" in rule_id or "\0" in rule_id):
        raise IntegrityError("historical policy proof unavailable")
    root = workspace_root(workspace)
    paths = [f"{RULES_RELDIR}/{directory}/{rule_id}.md" for directory in DIR_RULE_TYPES]
    try:
        expected = {os.fsencode(path): path for path in paths}
        # Nonrecursive literal paths yield at most one record per requested file.
        output = gitsafe.run_checked(["--literal-pathspecs", "ls-tree", "-z", tree, "--", *paths], root).stdout
        source = _historical_source(output, expected, len(tree))
        if source is None:
            return None
        path, oid = source
        size = gitsafe.blob_sizes(root, [oid])[oid]
        if size > rule_inventory.MAX_RULE_BYTES:
            return None
        data = gitsafe.read_blobs(root, [oid])[oid]
        if len(data) != size:
            raise IntegrityError("historical policy proof unavailable")
    except (gitsafe.GitError, OSError, ValueError, KeyError):
        raise IntegrityError("historical policy proof unavailable") from None
    entries = (rule_inventory.captured_entry(path, os.path.join(root, *path.split("/")), data),)
    rule = load_rules(root, inventory=RuleInventory(entries, rule_inventory.fingerprint(entries))).get(rule_id)
    identity = exact_policy(rule) if rule is not None else None
    return identity[1] if identity is not None and identity[0] == revision else None


def title_of(rule: Rule) -> str:
    text = rule.id
    for line in rule.body.splitlines():
        stripped = line.strip().lstrip("#").strip()
        if line.lstrip().startswith("#") and stripped:
            text = stripped
            break
    return _one_line(text)


def _one_line(text: str) -> str:
    """Branch-local text an agent reads: one printable line of at most 80 characters."""
    cleaned = " ".join("".join(ch if ch.isprintable() else " " for ch in text).split())
    return cleaned[:77] + "..." if len(cleaned) > 80 else cleaned


@dataclass(frozen=True, init=False)
class Weakening:
    code: str
    rule: str
    path: str
    detail: GuidanceMessage

    def __init__(self, code: str, rule: str, path: str, message: Any):
        object.__setattr__(self, "code", code)
        object.__setattr__(self, "rule", rule)
        object.__setattr__(self, "path", path)
        object.__setattr__(self, "detail", message if isinstance(message, GuidanceMessage)
                           else GuidanceMessage(code, MESSAGE_TEMPLATES["legacy_value"], {"detail": message}))

    @property
    def message(self) -> str:
        """Compatibility display; the stored finding always retains its data."""
        return self.detail.render()

    def as_dict(self) -> Dict[str, Any]:
        return MessageRow(code=self.code, rule=self.rule, path=self.path, message=self.message)


def _dotted_covers(kind: str, broad: str, narrow: str) -> bool:
    if broad == narrow:
        return True
    if kind == "imports":
        return narrow.startswith(broad + ".")
    return narrow.endswith("." + broad)


def _forbid_tokens(spec: Any, kind: str = "calls") -> List[str]:
    from aegis_core.ast.schema import _normalize_ast_token

    values = spec.get(kind) if isinstance(spec, Mapping) else spec
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, (list, tuple)):
        return []
    raw = (
        v
        if isinstance(v, str)
        else (str(v.get("name") or "") if isinstance(v, Mapping) else "")
        for v in values
    )
    return [t for t in (_normalize_ast_token(r) for r in raw if r) if t]


_forbid_patterns = _forbid_tokens

class _CallEntry(NamedTuple):
    name: str
    where: Optional[Mapping[str, Any]]
    builtin: bool


def _call_entries(spec: Any) -> List[_CallEntry]:
    """The ``calls`` entries as ``ast.policy._eval_call_entry`` reads them."""
    from aegis_core.ast.schema import _normalize_ast_token

    values = spec.get("calls") if isinstance(spec, Mapping) else spec
    if isinstance(values, str):
        values = [values]
    entries: List[_CallEntry] = []
    for value in values if isinstance(values, (list, tuple)) else ():
        if isinstance(value, str):
            entry = _CallEntry(_normalize_ast_token(value), None, False)
        elif isinstance(value, Mapping):
            where = value.get("where")
            entry = _CallEntry(
                _normalize_ast_token(str(value.get("name") or "")),
                where if isinstance(where, Mapping) and where else None,
                bool(value.get("builtin")),
            )
        else:
            continue
        if entry.name:
            entries.append(entry)
    return entries


def _same_value(a: Any, b: Any) -> bool:
    # Type-strict: YAML ``true`` and ``1`` match different call sites.
    if isinstance(a, Mapping) and isinstance(b, Mapping):
        return set(a) == set(b) and all(_same_value(a[k], b[k]) for k in a)
    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
        return len(a) == len(b) and all(_same_value(x, y) for x, y in zip(a, b))
    return type(a) is type(b) and a == b


def _call_covers(head: _CallEntry, base: _CallEntry) -> bool:
    if not _dotted_covers("calls", head.name, base.name):
        return False
    if head.builtin and not base.builtin:
        return False
    # A where is a conjunction: a head that keeps a subset of the base conjuncts matches more sites.
    return head.where is None or (
        base.where is not None
        and all(k in base.where and _same_value(c, base.where[k]) for k, c in head.where.items())
    )


def _is_superset(before: Any, after: Any) -> bool:
    if before is None:
        return True
    if after is None:
        return False
    if isinstance(before, (list, tuple)) and isinstance(after, (list, tuple)):
        return all(item in after for item in before)
    return before == after


def _forbid_findings(base: Rule, head: Rule) -> List[GuidanceMessage]:
    before, after = base.meta.get("forbid_ast"), head.meta.get("forbid_ast")
    if before is None:
        return []
    if not isinstance(after, dict):
        return [GuidanceMessage("forbid_ast", MESSAGE_TEMPLATES["forbid_ast"], {})]
    lost: List[GuidanceMessage] = []
    for kind in _FORBID_KINDS:
        if kind == "calls":
            heads = _call_entries(after)
            for entry in _call_entries(before):
                if not any(_call_covers(other, entry) for other in heads):
                    named = any(_dotted_covers(kind, other.name, entry.name) for other in heads)
                    if named:
                        lost.append(GuidanceMessage("forbid_ast", MESSAGE_TEMPLATES["forbid_ast_3"], {"name": entry.name}))
                    else:
                        lost.append(GuidanceMessage("forbid_ast", MESSAGE_TEMPLATES["forbid_ast_4"], {"name": entry.name}))
            continue
        kept = _forbid_patterns(after, kind)
        for pattern in _forbid_patterns(before, kind):
            if not any(_dotted_covers(kind, other, pattern) for other in kept):
                lost.append(GuidanceMessage("forbid_ast", MESSAGE_TEMPLATES["forbid_ast_2"],
                                            {"kind": kind[:-1], "pattern": pattern}))
    return lost


def _level(rule: Rule) -> Tuple[int, int]:
    return rule.rank, _ENFORCEMENT_ORDER.get(rule.enforcement, 0)


_TEST_FILES = "test files"


def _reach_dropped(base: Rule, head: Rule) -> List[str]:
    # target_paths is a union of positive globs, so keeping every base pattern (and not newly
    # skipping tests) is a superset of reach over every file, including ones not yet written.
    kept = {normalize_path(p) for p in head.target_paths}
    dropped = [p for p in base.target_paths if normalize_path(p) not in kept]
    return dropped + ([_TEST_FILES] if head.skips_tests and not base.skips_tests else [])


def _coverage_lost(base: Rule, head: Rule, renames: Mapping[str, str]) -> List[GuidanceMessage]:
    dropped = _reach_dropped(base, head)
    if dropped:
        return [
            GuidanceMessage("coverage", MESSAGE_TEMPLATES["coverage_2"], {})
            if p == _TEST_FILES else GuidanceMessage("coverage",
                MESSAGE_TEMPLATES["coverage_3"], {"pattern": p})
            for p in dropped
        ]
    lost = {new for old, new in renames.items() if base.applies_to(old) and not head.applies_to(new)}
    return [GuidanceMessage("coverage", MESSAGE_TEMPLATES["coverage"], {"path": path})
            for path in sorted(lost)]


def _key_changes(base: Rule, head: Rule) -> List[str]:
    return sorted(
        str(k)
        for k, v in head.meta.items()
        if k not in KNOWN_KEYS and not str(k).startswith("_") and base.meta.get(k, _MISSING) != v
    )


def _oversized(rule: Optional[Rule]) -> bool:
    return rule is not None and rule.size is not None and rule.size > rule_inventory.MAX_RULE_BYTES


def weakenings(base: Rule, head: Optional[Rule], renames: Optional[Mapping[str, str]] = None) -> List[Weakening]:
    """How ``head`` binds less than the reviewed ``base``, in a fixed order. An ``applies_to`` change is
    not among them: check_ci reports it for a rule of any rank (``_applies_to_changed``)."""
    if _oversized(base):
        # Empty content on a refused record is not an empty policy. Its bounded
        # fingerprint and actual size are the only available comparison evidence.
        if head is not None and (base.size, base.digest) == (head.size, head.digest):
            return []
        return [Weakening("deleted", base.id, base.path,
                          GuidanceMessage("deleted", MESSAGE_TEMPLATES["deleted_2"], {"error": "too_large"}))]
    if head is None or not head.ok:
        detail = GuidanceMessage("deleted", MESSAGE_TEMPLATES["deleted"], {}) if head is None else \
            GuidanceMessage("deleted", MESSAGE_TEMPLATES["deleted_2"], {"error": str(head.error)})
        return [
            Weakening(
                "deleted",
                base.id,
                base.path,
                detail,
            )
        ]
    found: List[Weakening] = []
    if _level(head)[0] < _level(base)[0] or _level(head)[1] < _level(base)[1]:
        found.append(
            Weakening(
                "rank",
                base.id,
                head.path,
                GuidanceMessage("rank", MESSAGE_TEMPLATES["rank"],
                                {"prior_rank": base.rank, "prior": base.enforcement, "rank": head.rank, "mode": head.enforcement}),
            )
        )
    for key in _key_changes(base, head):
        found.append(
            Weakening(
                "unknown_key",
                base.id,
                head.path,
                GuidanceMessage("unknown_key", MESSAGE_TEMPLATES["unknown_key"], {"key": key}),
            )
        )
    for message in _forbid_findings(base, head):
        found.append(Weakening("forbid_ast", base.id, head.path, message))
    if ("detect" in base.meta or "detect" in head.meta) and not _is_superset(
        base.meta.get("detect"), head.meta.get("detect")
    ):
        found.append(
            Weakening("detect", base.id, head.path,
                      GuidanceMessage("detect", MESSAGE_TEMPLATES["detect"], {}))
        )
    for message in _coverage_lost(base, head, renames or {}):
        found.append(Weakening("coverage", base.id, head.path, message))
    return found


def _applies_to_changed(reviewed: Optional[Rule], head: Rule) -> bool:
    return (reviewed.meta.get("applies_to") if reviewed is not None else None) != head.meta.get("applies_to")


def _stricter(base: Rule, head: Rule) -> bool:
    if weakenings(base, head) or _applies_to_changed(base, head):
        return False
    return (
        any(base.meta.get(k) != head.meta.get(k) for k in ("target_paths", "forbid_ast", "enforcement"))
        or base.type != head.type
    )


@dataclass(frozen=True)
class Unreviewed:
    """A rank 2+ rule whose branch-local version is not served: one printable line of each text."""

    id: str
    title: str
    change: str


@dataclass(frozen=True)
class Effective:
    ruleset: RuleSet
    anchor: Optional[BaseAnchor]
    unreviewed: Tuple[Unreviewed, ...] = ()


def _compose(root: str, head: RuleSet, base: RuleSet, anchor: BaseAnchor) -> Effective:
    refused = tuple(r for r in base.rules if _oversized(r))
    refused_ids = {r.id for r in refused}
    base_all = {r.id: r for r in base.rules if r.ok}
    binding = {rule_id: r for rule_id, r in base_all.items() if r.rank >= 2}
    served: List[Rule] = list(refused)
    unreviewed: List[Unreviewed] = []
    widened: List[Tuple[int, Rule, Tuple[str, ...]]] = []
    seen_ok, seen_any = set(), set()
    for rule in head.rules:
        if rule.id in refused_ids:
            continue  # A working replacement cannot remove a reviewed refusal.
        seen_any.add(rule.id)
        if not rule.ok:
            served.append(rule)
            continue
        seen_ok.add(rule.id)
        reviewed = binding.get(rule.id)
        if reviewed is None:
            if rule.rank < 2:
                served.append(rule)
            elif rule.id in base_all:
                served.append(base_all[rule.id])
                unreviewed.append(Unreviewed(_one_line(rule.id), title_of(rule), "changed"))
            else:
                unreviewed.append(Unreviewed(_one_line(rule.id), title_of(rule), "new"))
            continue
        if policy_view(reviewed) == policy_view(rule):
            served.append(rule)
        elif _stricter(reviewed, rule):
            merged = _ComposedRule(
                id=reviewed.id,
                type=rule.type,
                path=rule.path,
                meta={
                    **reviewed.meta,
                    **{k: rule.meta[k] for k in ("target_paths", "forbid_ast", "enforcement") if k in rule.meta},
                },
                body=reviewed.body,
                digest=reviewed.digest,
                legacy_keys=reviewed.legacy_keys,
                raw=reviewed.raw,
                size=reviewed.size,
            )
            kept = {normalize_path(p) for p in reviewed.target_paths}
            added = tuple(p for p in merged.target_paths if normalize_path(p) not in kept)
            if merged.mandatory and added:
                widened.append((len(served), reviewed, added))
            served.append(merged)
            unreviewed.append(Unreviewed(_one_line(rule.id), title_of(rule), "changed"))
        else:
            served.append(reviewed)
            unreviewed.append(Unreviewed(_one_line(rule.id), title_of(rule), "changed"))
    for rule_id, reviewed in binding.items():
        if rule_id not in seen_ok:
            served.append(reviewed)
            change = "broken" if rule_id in seen_any else "removed"
            unreviewed.append(Unreviewed(_one_line(rule_id), title_of(reviewed), change))
    # Widening onto paths that may already hold the cap of mandatory rules would crowd one out of
    # a scan (CI flags it as mandatory_cap): serve the reviewed version until that is approved.
    for index, reviewed, added in widened:
        others = [r for r in served if r.ok and r.mandatory and r.id != reviewed.id]
        if sum(1 for o in others if sets_overlap(added, o.target_paths)) >= MANDATORY_SLOT_CAP:
            served[index] = reviewed
    return Effective(
        RuleSet(tuple(served), head.ignored, f"{head.fingerprint}@{anchor.commit}"),
        anchor,
        tuple(unreviewed),
    )


def effective(workspace: Any, cache: Optional[RuleCache] = None) -> Effective:
    root = workspace_root(workspace)
    if cache is not None:
        inventory, head = cache.snapshot(root)
    else:
        inventory = inventory_rules(root)
        head = load_rules(root, inventory=inventory)
    anchor = resolve_base(root)
    if anchor is None:
        return Effective(head, None)

    def load_base() -> Optional[RuleSet]:
        base_inventory = _inventory_at(root, anchor.commit, inventory, cache)
        if base_inventory.fingerprint == inventory.fingerprint:
            return None  # the working rules are the reviewed ones
        if cache is not None:
            return cache.base_rules(root, base_inventory, lambda: load_rules(root, inventory=base_inventory))
        return load_rules(root, inventory=base_inventory)

    # A commit's tree never changes, so these inputs fix the parsed BASE set.
    key = (root, anchor.commit, inventory.fingerprint)
    base = cache.base(key, load_base) if cache is not None else load_base()
    return Effective(head, anchor) if base is None else _compose(root, head, base, anchor)


def effective_ruleset(workspace: Any, cache: Optional[RuleCache] = None) -> RuleSet:
    return effective(workspace, cache).ruleset


def ruleset_revision(ruleset: RuleSet) -> str:
    """sha256 of the served rules, in id order.

    The canonical JSON holds id, type, digest, the sorted unique target_paths, the
    frontmatter forbid_ast and the enforcement property. A composed rule keeps the
    reviewed file's digest, so those other fields are what make a stricter copy differ.
    No machine path, rule path, time, host, slot or budget is included. An empty set
    still has a revision. Digests already ignore CRLF, and this hash uses them as they are.
    """
    rows = [
        {
            "id": rule.id,
            "type": rule.type,
            "digest": rule.digest,
            "target_paths": sorted(set(rule.target_paths)),
            "forbid_ast": rule.meta.get("forbid_ast"),
            "enforcement": rule.enforcement,
        }
        for rule in sorted(ruleset.served, key=lambda rule: rule.id)
    ]
    payload = json.dumps(rows, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


@dataclass(frozen=True)
class CiReport:
    base: str
    head: str
    merge_base: str
    rules_checked: int
    weakenings: Tuple[Weakening, ...]
    approval: Optional[Any]
    governance_categories: Tuple[str, ...] = ()
    governance_paths: Tuple[Tuple[str, str], ...] = ()
    signers_at_base: int = 0
    approval_policy: Optional[Any] = None
    owner_review_required: Tuple[Weakening, ...] = ()
    comparison_ref: Optional[str] = None

    @property
    def governance_gated(self) -> bool:
        """A governance change needs the approval only when the base lists a key to sign it with."""
        mode = self.approval_policy.mode if self.approval_policy is not None else None
        return bool(self.governance_categories) and (mode == "signature" or (mode is None and self.signers_at_base > 0))

    @property
    def passed(self) -> bool:
        if self.approval_policy is not None and self.approval_policy.permits_unsigned:
            return True
        if not self.weakenings and not self.governance_gated:
            return True
        return self.approval is not None and self.approval.valid

    def as_dict(self, workspace: Any = None) -> Dict[str, Any]:
        return {
            **primitives.envelope(SOURCE, {
                "machine": "local",
                "workspace": None if workspace is None else str(workspace),
                "mode": "ci",
                "base": self.base,
                "head": self.head,
                "merge_base": self.merge_base,
            }),
            "schema": SCHEMA,
            **(self.approval_policy.as_dict() if self.approval_policy is not None else {}),
            "status": "pass" if self.passed else "fail",
            "rules_checked": self.rules_checked,
            "weakenings": [w.as_dict() for w in self.weakenings],
            "approval": None if self.approval is None else self.approval.as_dict(workspace),
            **({"owner_review_findings": [w.as_dict() for w in self.owner_review_required]}
               if self.owner_review_required else {}),
            "governance": {
                "categories": list(self.governance_categories),
                "paths": [{"path": path, "category": category} for path, category in self.governance_paths],
                "enforced": self.governance_gated,
                "approved": self.governance_gated and self.passed,
            },
        }


def _renames(root: str, base: str, head: str, prefix: str) -> Dict[str, str]:
    """Old path -> new path of each file moved within the workspace between ``base`` and ``head``."""
    raw = gitsafe.run_checked(["diff-tree", "-r", "-z", "--name-status", "--no-commit-id", "-M50%", base, head], root,
                              error=IntegrityError, timeout=_GIT_TIMEOUT).stdout
    renames: Dict[str, str] = {}
    for status, path, new_path in gitsafe.parse_name_status_z(raw):
        old = gitsafe.relative_to_prefix(prefix, path)
        new = None if new_path is None else gitsafe.relative_to_prefix(prefix, new_path)
        # A path outside the workspace has no old name here (a move into it is an addition).
        if status[:1] == "R" and old is not None and new is not None:
            renames[old] = new
    return renames


def _cap_findings(head: RuleSet, base: RuleSet, files: Callable[[], List[str]]) -> List[Weakening]:
    already = {r.id: r for r in base.served if r.mandatory}
    mandatory = [r for r in head.served if r.mandatory]
    found: List[Weakening] = []
    for rule in sorted(mandatory, key=lambda r: r.id):
        prior = already.get(rule.id)
        if prior is not None and (prior.target_paths, prior.skips_tests) == (rule.target_paths, rule.skips_tests):
            continue
        for path in rule.matching_files(files()):
            if prior is not None and prior.applies_to(path):
                continue  # only where its reach is new
            crowd = [
                o
                for o in mandatory
                if o.id != rule.id and o.applies_to(path) and (o.id in already or o.id < rule.id)
            ]
            if len(crowd) + 1 > MANDATORY_SLOT_CAP:
                found.append(
                    Weakening(
                        "mandatory_cap",
                        rule.id,
                        rule.path,
                        GuidanceMessage("mandatory_cap", MESSAGE_TEMPLATES["mandatory_cap"],
                                        {"count": len(crowd), "path": path, "cap": MANDATORY_SLOT_CAP}),
                    )
                )
                break
    return found


_PYTEST_SECTION_FILES = ("pyproject.toml", "setup.cfg", "tox.ini")
_REGULAR_MODES = ("100644", "100755")


def _same_pytest_view(root: str, merge: str, head: str, path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    before, after = gitsafe.read_blob(root, merge, path), gitsafe.read_blob(root, head, path)
    if before is None or after is None:
        return False
    try:
        return pytest_config_view(name, before) == pytest_config_view(name, after)
    except ValueError:
        return False


def _governance_paths(root: str, merge: str, head: str, prefix: str) -> Tuple[Tuple[str, str], ...]:
    """(path, category) for each changed governance path a signed approval must cover. Edits to the
    checked workspace's own rules (``prefix`` + RULES_RELDIR) are left to the weakening check;
    pyproject.toml, setup.cfg and tox.ini modified as regular files on both sides count only when
    their pytest view differs (a missing or unreadable side counts). --no-renames: a moved
    governance file shows its old name as deleted."""
    own_rules = f"{prefix}{RULES_RELDIR}/"
    found: List[Tuple[str, str]] = []
    for status, old_mode, new_mode, path in gitsafe.diff_entries(root, merge, head):
        gone = status == "D"
        category = governance.category_of(path, deleted=gone)
        if category is None:
            continue
        # Exact case: the weakening check reads the tree by this name, while the category is
        # case-folded (``.AEGIS/rules`` is another workspace's, or a case-insensitive checkout's, rules).
        if category == "rules" and path.startswith(own_rules):
            continue
        # A symlink's blob is its link text, not the file pytest follows the link to, so any side
        # that is not a regular file (a T status, a link, a gitlink) counts whole.
        if (
            status == "M"
            and old_mode in _REGULAR_MODES
            and new_mode in _REGULAR_MODES
            and path.rsplit("/", 1)[-1] in _PYTEST_SECTION_FILES
            and _same_pytest_view(root, merge, head, path)
        ):
            continue
        found.append((path, str(category)))
    return tuple(found)


@gitsafe.scrubbed()
@gitsafe.memo()
def check_ci(workspace: Any, base: str, head: str = "HEAD", *, pull_request: Any = None,
             target: Optional[str] = None, resolution: Any = None, policy: Any = None,
             head_commit: Optional[str] = None) -> CiReport:
    """``pull_request`` (a ``human_gate.PullRequest``): with no signed approval, tier A's approving
    review of that pull request's head may approve instead, and only when the head under check is it."""
    from aegis_core import approval_policy, human_gate

    root = workspace_root(workspace)
    resolved = resolution if resolution is not None else approval_policy.resolve_comparison(root, base)
    base_commit = resolved.commit
    head_commit = head_commit or gitsafe.resolve_commit(root, head)
    if not base_commit:
        raise IntegrityError(
            "base_unavailable: cannot resolve the base to a commit; fetch it or pass the full commit id",
            code="base_unavailable", next_action="fetch it or pass the full commit id"
        )
    if not head_commit:
        raise IntegrityError(f"cannot resolve the head '{guidance_value(str(head), prose=True)}' to a commit")
    # Review identity does not establish a target; only the caller or a verified branch can.
    branch = target if target is not None else resolved.target
    policy = policy if policy is not None else approval_policy.resolve_policy(root, base_commit, head_commit, branch)
    merge = gitsafe.merge_base(root, base_commit, head_commit)
    if not merge:
        raise IntegrityError("comparison_unavailable: the resolved base and head share no history; pass a base from the head's history",
                             code="comparison_unavailable", next_action="pass --base from the head's history")
    prefix = _prefix(root)
    base_rules = load_rules(root, inventory=_inventory_at(root, merge))
    head_rules = load_rules(root, inventory=_inventory_at(root, head_commit))
    refused_base = {r.id: r for r in base_rules.rules if _oversized(r)}
    head_records = {r.path: r for r in head_rules.rules}
    renames = _renames(root, merge, head_commit, prefix)

    found: List[Weakening] = []
    checked = 0
    # A binding rule's applies_to finding comes last among its own; then each other rule's, any rank.
    for rule in base_rules.rules:
        if (rule.ok and rule.rank >= 2) or _oversized(rule):
            checked += 1
            branch = head_records.get(rule.path) if _oversized(rule) else head_rules.get(rule.id)
            found += weakenings(rule, branch, renames)
            if rule.ok and branch is not None and _applies_to_changed(rule, branch):
                found.append(Weakening("applies_to", rule.id, branch.path,
                                       GuidanceMessage("applies_to", MESSAGE_TEMPLATES["applies_to"], {})))
    for rule in head_rules.rules:
        reviewed = refused_base.get(rule.id) or base_rules.get(rule.id)
        if (rule.ok and not _oversized(reviewed) and not (reviewed is not None and reviewed.rank >= 2)
                and _applies_to_changed(reviewed, rule)):
            found.append(Weakening("applies_to", rule.id, rule.path,
                                   GuidanceMessage("applies_to", MESSAGE_TEMPLATES["applies_to"], {})))
    head_files: List[str] = []

    def files() -> List[str]:
        if not head_files:
            head_files.extend(_tree_files(root, head_commit))
        return head_files

    found += _cap_findings(head_rules, base_rules, files)
    paths = _governance_paths(root, merge, head_commit, prefix)
    order = [name for name, _patterns in governance.CATEGORIES] + [governance.DELETED_TESTS]
    categories = tuple(c for c in order if c in {category for _path, category in paths})
    signers = human_gate.signing_keys_at(root, base_commit) if categories else 0
    owner_review = tuple(Weakening(**row) for row in approval_policy.owner_review_changes(root, base_commit, head_commit)) \
        if categories and not signers else ()
    approval = None
    if not policy.permits_unsigned and (found or (categories and (signers or policy.mode == "signature"))):
        try:
            approval = human_gate.find_approval(root, head_commit, base_commit)
        except (human_gate.HumanGateError, gitsafe.GitError):
            approval = None
        if approval is None and pull_request is not None and pull_request.head.lower() == head_commit.lower():
            flagged = [prefix + w.path for w in found] + ([path for path, _c in paths] if signers or policy.mode else [])
            try:
                approval = human_gate.find_review_approval(root, pull_request, base_commit, flagged)
            except (human_gate.HumanGateError, gitsafe.GitError):
                approval = None
    return CiReport(base_commit, head_commit, merge, checked, tuple(found), approval, categories, paths, signers, policy,
                    owner_review, resolved.ref)
