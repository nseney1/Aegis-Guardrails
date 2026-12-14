"""Validate and render writer briefs from admitted lane evidence."""
from __future__ import annotations

from contextlib import contextmanager
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
from typing import NamedTuple

from aegis_core import pathlookup_fence, primitives, storage, team_paths, team_profile, team_queue
from aegis_core.redaction import redact_command_secrets
from aegis_core.storage_confined import ConfinedFile, open_directory
from aegis_core.workspace.layout import AEGIS_DIRNAME

__all__ = ["ArtifactRefusal", "BriefRefusal", "compose"]

_MAX_FIELD = 4096
_LINE_BREAKS = re.compile(r"[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]")
_sanitize = primitives.sanitize_display
_BRIEF_BYTES = team_profile.MAX_BYTES
_BRIEF_PATH = re.compile(r"[A-Za-z0-9_. /-]+")
_SELECTOR = re.compile(r"[A-Za-z0-9_./-]+(?:::[A-Za-z0-9_.-]+)*(?:\[[A-Za-z0-9_., -]+\])?")
_FENCE = re.compile(r"(`{3,}|~{3,})(.*)")
_MACHINE_FENCE = re.compile(r"\s*(?:`{3,}|~{3,})\s*aegis-(?:requested-tests|host-rerun|round-paragraph|registry-rows)\b")
_WRITE_HEADER = re.compile(r"\s*Writes\s*:\s*(.*)", re.IGNORECASE)
_HTML_START = re.compile(r" {0,3}<[A-Za-z/!?]")
_SETEXT = re.compile(r" {0,3}(?:=+|-+) *")
_THEMATIC = re.compile(r" {0,3}(?:(?:- *){3,}|(?:\* *){3,}|(?:_ *){3,})")
_INDENTED_FENCE = re.compile(r" +(?:`{3,}|~{3,})")
_WRITE_TAIL = re.compile(r"\s*Writes\s*:", re.IGNORECASE)
_REQUESTED_FENCE = "```aegis-requested-tests"
_ROUND_FIELDS = frozenset({
    "item_id", "lane", "claim_revision", "number", "writes", "selectors",
    "citations", "disposition", "body", "prior", "handoff",
})
_ARTIFACT_FIELDS = frozenset({"base", "path", "sha256"})


class BriefRefusal(ValueError):
    """Fixed refusal reason for the lane service envelope."""

    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


class ArtifactRefusal(BriefRefusal):
    def __init__(self, base, reason):
        super().__init__(reason)
        clean = _sanitize(str(base), max_len=None)
        self.base = _sanitize(redact_command_secrets(clean), max_len=_MAX_FIELD)


def _require_brief(condition, reason):
    if not condition:
        raise BriefRefusal(reason)


def _brief_line(value, reason):
    _require_brief(type(value) is str and 0 < len(value) <= _MAX_FIELD and _LINE_BREAKS.search(value) is None, reason)
    _require_brief(_sanitize(value, max_len=None) == value and redact_command_secrets(value) == value, reason)
    try:
        value.encode("utf-8")
    except UnicodeError:
        raise BriefRefusal(reason) from None
    return value


def _brief_parts(value, reason):
    _brief_line(value, reason)
    _require_brief(_BRIEF_PATH.fullmatch(value) is not None and value.strip() == value, reason)
    parts = tuple(value.split("/"))
    _require_brief(len(parts) < team_queue.MAX_FIELDS and all(
        0 < len(part) <= 255 and part not in (".", "..") and part.strip() == part and
        not part.startswith("-") and not part.endswith(".") for part in parts), reason)
    return parts


def _reserved_path(parts):
    folded = tuple(part.casefold() for part in parts)
    return ".git" in folded or folded[:2] == (AEGIS_DIRNAME, "state")


def _brief_paths(values, reason):
    _require_brief(type(values) is list and len(values) <= team_queue.MAX_FIELDS, reason)
    paths = []
    for value in values:
        parts = _brief_parts(value, reason)
        _require_brief(not _reserved_path(parts), reason)
        paths.append(value)
    _require_brief(len(set(paths)) == len(paths), reason)
    return paths


def _single_slash_root(path):
    """Refuse an artifact root whose anchor is not one slash."""
    spelling = path if type(path) is str else str(path)
    parsed = path if isinstance(path, Path) else Path(spelling)
    _require_brief(parsed.anchor == "/" and not spelling.startswith("//"), "invalid_writer_round")


def _artifact_parts(base, value):
    reason = "brief_artifact_unavailable"
    try:
        _brief_line(value, reason)
    except BriefRefusal:
        raise ArtifactRefusal(base, reason) from None
    _single_slash_root(base)
    path = Path(value)
    # Relative spellings resolve against the root checked above. An anchor of
    # exactly one slash is the only absolute form; '//' stays a different root.
    _require_brief(path.anchor in ("", "/") and not value.startswith("//"), "invalid_writer_round")
    try:
        if path.anchor:
            _require_brief(str(path) == value and ".." not in path.parts, reason)
            value = path.relative_to(base).as_posix()
        parts = _brief_parts(value, reason)
        location = base.joinpath(*parts)
        _brief_line(str(location), reason)
    except BriefRefusal:
        raise ArtifactRefusal(base, reason) from None
    except ValueError:
        raise ArtifactRefusal(base, reason) from None
    return parts, location


class _ArtifactLocation(NamedTuple):
    display: str
    parent_identity: tuple[int, int]
    name: str
    file_identity: tuple[int, int] | None = None

    def collides_with(self, other):
        same_name = self.parent_identity == other.parent_identity and self.name == other.name
        return same_name or (self.file_identity is not None and other.file_identity is not None
                             and self.file_identity == other.file_identity)


def _check_artifact_location(workspace_identity, base, parts, location, observations):
    """Compare directory identity before any workspace-relative reserved check."""
    workspace = tuple(workspace_identity)
    for index, entry in enumerate(observations):
        if (entry[0], entry[1]) == workspace:
            _require_brief(not _reserved_path(location.parts[index + 1:]), "invalid_writer_round")
    if _reserved_path(parts):
        raise ArtifactRefusal(base, "brief_artifact_unavailable")
    walked = tuple(part for part in (*base.parts, *location.parts) if part not in ("/", "//"))
    _require_brief(all(part.casefold() != ".git" for part in walked), "invalid_writer_round")


def _open_artifact_directory(name, _flags, *, dir_fd):
    return pathlookup_fence.open_directory(dir_fd, name)


@contextmanager
def _artifact_parent(workspace_identity, base, value):
    parts, location = _artifact_parts(base, value)

    def refuse_missing(_parent, _name, seen):
        # Identity is known for every opened ancestor before the missing component.
        _check_artifact_location(workspace_identity, base, parts, location, seen)
        raise storage.ConfinedFileError("missing")

    try:
        with open_directory(_open_artifact_directory, location.parent, retain_ancestors=True,
                            on_missing=refuse_missing) as parent:
            _check_artifact_location(workspace_identity, base, parts, location, parent.observations)
            target = _ArtifactLocation(str(location), parent.identity, parts[-1])
            yield ConfinedFile(parent.fd, parts[-1]), parts, target
            parent.check()
    except storage.ConfinedFileError as error:
        reason = "evidence_changed" if error.reason == "changed" or error.directory_stage == "check" else "brief_artifact_unavailable"
        raise ArtifactRefusal(base, reason) from None
    except OSError:
        raise ArtifactRefusal(base, "brief_artifact_unavailable") from None


def _read_brief_artifact(workspace_identity, base, value, digest, verify_directory):
    with _artifact_parent(workspace_identity, base, value) as (handle, parts, target):
        try:
            observed = handle.parent_stat()
            data, info = handle.read_checked(_BRIEF_BYTES)
            verify_directory(base, parts, observed)
        except BriefRefusal as error:
            raise ArtifactRefusal(base, error.reason) from None
    if sha256(data).hexdigest() != digest:
        raise ArtifactRefusal(base, "evidence_changed")
    return data, target._replace(file_identity=(info.st_dev, info.st_ino))


def _round_record(workspace_identity, base, path, digest, claim, number, verify_directory):
    raw, location = _read_brief_artifact(workspace_identity, base, path, digest, verify_directory)
    try:
        text = primitives.json_preflight(raw, max_bytes=_BRIEF_BYTES, max_depth=5,
                                         max_nodes=1024, max_items=512, max_string=_MAX_FIELD, max_atom=16)
        record = primitives.strict_loads(text)
    except (UnicodeError, ValueError, RecursionError):
        raise BriefRefusal("invalid_writer_round") from None
    _require_brief(type(record) is dict and record.keys() == _ROUND_FIELDS, "invalid_writer_round")
    _require_brief(type(record["number"]) is int and
                   (record["lane"], record["claim_revision"], record["number"]) ==
                   (claim["lane"], claim["revision"], number),
                   "round_mismatch")
    return record, location


def _approved_artifact(workspace_identity, bases, ref, verify_directory, *, prior=None):
    fields = _ARTIFACT_FIELDS if prior is None else _ARTIFACT_FIELDS | {"number"}
    _require_brief(type(ref) is dict and ref.keys() == fields and type(ref["base"]) is str and
                   ref["base"] in bases and team_queue.valid_revision(ref["sha256"]), "invalid_writer_round")
    if prior is not None:
        _require_brief(type(ref["number"]) is int and 1 <= ref["number"] < prior, "round_mismatch")
    return _read_brief_artifact(workspace_identity, bases[ref["base"]], ref["path"], ref["sha256"], verify_directory)


def _disposition(record):
    reason = "invalid_writer_round"
    _require_brief(type(record) is dict and type(record.get("status")) is str, reason)
    status = record["status"]
    if status == "pending":
        raise BriefRefusal("pending_disposition")
    if status == "clear":
        _require_brief(record.keys() == {"status"}, reason)
        return status
    _require_brief(status in ("FIX", "DEFER", "DISMISS") and record.keys() == {"status", "detail"}, reason)
    detail = _brief_line(record["detail"], reason)
    _require_brief(_INDENTED_FENCE.match(detail) is None, reason)
    if status == "DEFER":
        _require_brief(team_queue.valid_key(detail), reason)
    return status + " " + detail


def _write_scope(claim, record, policy):
    reason = "brief_scope_mismatch"
    writes = _brief_paths(claim.get("brief_paths", []), reason)
    proposed = _brief_paths(record["writes"], reason)
    _require_brief(writes and set(writes) == set(proposed), reason)
    scope = team_paths.claim_paths(claim["paths"])
    _require_brief(not any(team_paths.first_match(scope, entry["path"]) is not None
                           for entry in policy["landing"]["registries"]), reason)
    for path in writes:
        _require_brief(team_paths.first_match(scope, path) is not None, reason)
    return writes


def _path_kind(root, parts, verify_directory):
    with storage.confined_file(root, parts) as handle:
        observed = handle.parent_stat()
        try:
            info = os.stat(parts[-1], dir_fd=handle.parent_fd, follow_symlinks=False)
        finally:
            verify_directory(root, parts, observed)
    return info.st_mode


def _selector_path(root, selector, verify_directory):
    reason = "invalid_brief_selector"
    text = _brief_line(selector, reason)
    _require_brief(_SELECTOR.fullmatch(text) is not None, reason)
    path, separator, _ = text.partition("::")
    parts = _brief_parts(path, reason)
    _require_brief(not _reserved_path(parts) and ("[" not in text or bool(separator)), reason)
    try:
        mode = _path_kind(root, parts, verify_directory)
    except (OSError, storage.ConfinedFileError):
        raise BriefRefusal("brief_selector_unavailable") from None
    directory = stat.S_ISDIR(mode)
    _require_brief(stat.S_ISREG(mode) or (directory and not separator), "brief_selector_unavailable")
    return path, directory


def _brief_selectors(root, policy, requested, verify_directory):
    reason = "invalid_brief_selector"
    _require_brief(type(requested) is list and len(requested) <= team_queue.MAX_FIELDS, reason)
    gates = policy["gates"]
    selectors, paths, directories = {}, set(), set()
    for group in [*(gate.get("tests", []) for gate in gates if gate["selector"] == "list"), requested]:
        seen = set()
        for selector in group:
            _require_brief(type(selector) is str and len(selector) <= _MAX_FIELD and selector not in seen, reason)
            seen.add(selector)
            if selector in selectors:
                continue
            _require_brief(len(selectors) < team_queue.MAX_FIELDS, reason)
            path, directory = _selector_path(root, selector, verify_directory)
            selectors[selector] = None
            paths.add(path)
            if directory:
                directories.add(path)
    _require_brief(not any(path.startswith(directory + "/") for directory in directories for path in paths), reason)
    return list(selectors)


def _brief_handoff(workspace_identity, base, path, verify_directory):
    reason = "brief_artifact_unavailable"
    with _artifact_parent(workspace_identity, base, path) as (handle, parts, target):
        try:
            observed = handle.parent_stat()
            try:
                info = os.stat(parts[-1], dir_fd=handle.parent_fd, follow_symlinks=False)
            except FileNotFoundError:
                info = None
            finally:
                verify_directory(base, parts, observed)
            if info is not None:
                _require_brief(stat.S_ISREG(info.st_mode), reason)
                target = target._replace(file_identity=(info.st_dev, info.st_ino))
        except (storage.ConfinedFileError, BriefRefusal):
            raise ArtifactRefusal(base, reason) from None
    return target


def _marker_prefix_end(line):
    """End index of one left-to-right container-marker prefix, or 0 when absent."""
    index = 0
    size = len(line)
    end = 0
    while index < size:
        cursor = index
        while cursor < size and line[cursor] == " ":
            cursor += 1
        if cursor >= size:
            break
        if line[cursor] == ">":
            cursor += 1
            while cursor < size and line[cursor] == " ":
                cursor += 1
            end = cursor
            index = cursor
            continue
        marker = cursor
        if line[marker] in "-*+":
            marker += 1
        else:
            start = marker
            while marker < size and line[marker].isdigit() and marker - start < 9:
                marker += 1
            if marker == start or marker >= size or line[marker] not in ".)":
                break
            marker += 1
        if marker >= size or line[marker] != " ":
            break
        marker += 1
        while marker < size and line[marker] == " ":
            marker += 1
        end = marker
        index = marker
    return end


def _container_fence(line):
    end = _marker_prefix_end(line)
    if end == 0:
        return False
    cursor = end
    size = len(line)
    while cursor < size and line[cursor] == " ":
        cursor += 1
    if cursor >= size or line[cursor] not in "`~":
        return False
    mark = line[cursor]
    run = cursor + 1
    while run < size and line[run] == mark:
        run += 1
    return run - cursor >= 3


def _container_write(line):
    end = _marker_prefix_end(line)
    return end != 0 and _WRITE_TAIL.match(line, end) is not None


def _rejected_line(line):
    """Shapes whose Markdown meaning depends on context this allowlist does not model."""
    if _HTML_START.match(line) or _INDENTED_FENCE.match(line) or _container_fence(line):
        return True
    if _container_write(line):
        return True
    # A thematic break is accepted or refused from separation, not as setext.
    if _THEMATIC.fullmatch(line):
        return False
    return _SETEXT.fullmatch(line) is not None


def _fence_closer(line, opener):
    """A closer is the opener's marks followed by ASCII spaces only."""
    match = _FENCE.fullmatch(line)
    if match is None:
        return False
    marks, rest = match.group(1), match.group(2)
    return marks[0] == opener[0] and marks.startswith(opener) and rest.strip(" ") == ""


def _classify_line(line, *, separated, opener):
    """Allow plain text, column-0 fences, and blank-line thematic breaks."""
    reason = "invalid_writer_round"
    if opener is not None:
        if _fence_closer(line, opener):
            return "close"
        hidden = _WRITE_HEADER.fullmatch(line) or _MACHINE_FENCE.match(line)
        _require_brief(hidden is None and not _INDENTED_FENCE.match(line), reason)
        _require_brief(not _container_fence(line) and not _container_write(line), reason)
        return "text"
    if _THEMATIC.fullmatch(line):
        # Hyphen runs are setext underlines unless blank lines separate them.
        # Indented star and underscore runs stay text, as the prior allowlist did.
        if line[:1] != " " or _SETEXT.fullmatch(line) is not None:
            _require_brief(separated, reason)
        return "text"
    _require_brief(not _rejected_line(line), reason)
    match = _FENCE.fullmatch(line)
    if match:
        marks, info = match.group(1), match.group(2)
        # CommonMark does not open a backtick fence whose info string has a backtick.
        if not (marks.startswith("`") and "`" in info):
            return "machine" if _MACHINE_FENCE.match(line) else "open"
    if _WRITE_HEADER.fullmatch(line):
        return "write"
    return "text"


def _control_lines(lines, *, body=False):
    """Yield allowlisted control lines and refuse every other structural shape."""
    reason = "invalid_brief_body" if body else "invalid_writer_round"
    opener = None
    for index, original in enumerate(lines):
        line = original.removesuffix("\r")
        if body and line:
            _brief_line(line, reason)
        separated = (index == 0 or not lines[index - 1].strip(" \r")) and (
            index + 1 == len(lines) or not lines[index + 1].strip(" \r"))
        kind = _classify_line(line, separated=separated, opener=opener)
        if kind == "close":
            opener = None
            yield index, "close", line
        elif kind in ("open", "machine"):
            opener = _FENCE.fullmatch(line).group(1)
            yield index, kind, line
        elif kind == "write":
            yield index, "write", line
    _require_brief(opener is None, reason)


def _brief_body(raw, writes):
    reason = "invalid_brief_body"
    try:
        lines = raw.decode("utf-8").split("\n")
    except UnicodeError:
        raise BriefRefusal(reason) from None
    declaration, fences = None, []
    for index, kind, text in _control_lines(lines, body=True):
        if kind == "machine":
            raise BriefRefusal(reason)
        elif kind == "write":
            match = _WRITE_HEADER.fullmatch(text)
            _require_brief(declaration is None and sorted(match[1].split(", ")) == sorted(writes), reason)
            declaration = index
        else:
            fences.append((index - (declaration is not None), kind, text))
    if declaration is not None:
        del lines[declaration]
    _require_brief(any(line.strip() for line in lines), reason)
    return lines, fences


def _render_brief(claim, record, body, prior, disposition, gates, fields):
    def metadata(value):
        text = _brief_line(value, reason)
        _require_brief(_classify_line(text, separated=False, opener=None) == "text", reason)
        return text

    reason = "invalid_writer_round"
    _require_brief(claim.get("branch_supported", True) is not False, reason)
    branch = "unspecified" if claim.get("branch") is None else metadata(claim["branch"])
    declaration = "Writes: " + ", ".join(fields["writes"])
    lines = [f"# {claim['id']} writer brief, round {record['number']}", "", metadata(claim["title"]), "",
             f"Lane: {claim['lane']}", f"Branch: {branch}", f"Claim revision: {claim['revision']}",
             declaration]
    controls = [(len(lines) - 1, "write", declaration)]
    for label, values in (("Scope rulings", claim.get("scope_rulings", [])), ("Invariants", claim.get("invariants", [])),
                          ("Citations", fields["citations"])):
        if values:
            lines.extend(("", "## " + label, *("- " + metadata(value) for value in values)))
    lines.extend(("", "Disposition: " + disposition))
    if prior is not None:
        lines.append(f"Prior round {record['prior']['number']}: {prior} ({record['prior']['sha256']})")
    lines.extend((f"Body: {fields['body_path']} ({fields['body_sha256']})", ""))
    body_lines, body_fences = body
    controls.extend((len(lines) + index, kind, text) for index, kind, text in body_fences)
    lines.extend((*body_lines, "", "## Gates"))
    for gate in gates:
        name, runner, python = map(metadata, (gate["name"], gate["runner"], gate.get("python") or "profile default"))
        lines.append(f"- {name} ({runner}, {gate['selector']}, Python {python}, must pass: {gate['must_pass']})")
    lines.extend(("", f"Handoff: {fields['handoff']}"))
    if fields["selectors"]:
        controls.append((len(lines) + 1, "machine", _REQUESTED_FENCE))
        lines.extend(("", _REQUESTED_FENCE, *fields["selectors"], "```"))
        controls.append((len(lines) - 1, "close", "```"))
    observed = list(_control_lines(lines))
    _require_brief(observed == controls, reason)
    return "\n".join(lines) + "\n"


def compose(root, claim, policy, *, workspace_identity, number, base, round_path, round_sha256, verify_directory):
    """Render from the checked claim and profile within the lane's observation window."""
    record, round_location = _round_record(
        workspace_identity, base, round_path, round_sha256, claim, number, verify_directory)
    _require_brief(record["item_id"] == claim["id"], "claim_mismatch")
    disposition = _disposition(record["disposition"])
    writes = _write_scope(claim, record, policy)
    citations = _brief_paths(record["citations"], "invalid_writer_round")
    selectors = _brief_selectors(root, policy, record["selectors"], verify_directory)
    handoff = _brief_handoff(workspace_identity, base, record["handoff"], verify_directory)
    bases = {"workspace": root, "artifacts": base}
    raw, body = _approved_artifact(workspace_identity, bases, record["body"], verify_directory)
    descriptions = [round_location, body]
    prior = None
    if record["prior"] is not None:
        _, previous = _approved_artifact(workspace_identity, bases, record["prior"], verify_directory, prior=number)
        descriptions.append(previous)
        prior = previous.display
    if any(handoff.collides_with(item) for item in descriptions):
        raise ArtifactRefusal(base, "brief_artifact_unavailable")
    fields = dict(claim_revision=claim["revision"], writer_round=number, round_sha256=round_sha256,
                  body_path=body.display, body_sha256=record["body"]["sha256"], writes=writes,
                  citations=citations, selectors=selectors, handoff=handoff.display)
    fields["brief"] = _render_brief(claim, record, _brief_body(raw, writes), prior, disposition, policy["gates"], fields)
    return fields
