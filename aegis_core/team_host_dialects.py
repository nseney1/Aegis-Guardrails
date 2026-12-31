# SPDX-License-Identifier: Apache-2.0
"""Read shell and patch syntax from validated, bounded observations."""
import json
import re
import shlex
import unicodedata


__all__ = ["command_matches", "helper_answers", "shell_syntax", "valid_path", "unambiguous_path",
           "patch_denied", "PatchAmbiguous", "PatchLimit", "PATCH_CONTEXT_HEADERS", "PATCH_CONTEXT_LINES",
           "PATCH_REFUSAL_LINES", "MAX_TEXT_CHARS", "MAX_INPUT_UNITS", "MAX_EVENTS", "MAX_DEPTH",
           "MAX_REDACTED_CHARS"]


# Supplied in-memory facts are bounded before any copying or parsing.
MAX_TEXT_CHARS = 8192
MAX_INPUT_UNITS = 65536
MAX_EVENTS = 256
MAX_DEPTH = 16
MAX_REDACTED_CHARS = MAX_TEXT_CHARS
_PATH_MARKER = "<path>"


def shell_syntax(text, lexer):
    """Check the planned command with the caller's lexer before taking a snapshot."""
    lexer.split(text)


def command_matches(event, command, trusted_wrapper, safe_options):
    """"exact" for the planned command: the whole recorded string, the command's own argv, or a plan-resolved shell
    running it as its final argv element (sh -c CMD, /bin/bash -lc CMD). "untrusted" for that wrapper form when
    argv[0] is not such a shell (a model-written ./bash could print a forged refusal). None otherwise: an echo of
    the command, or the command passed as an argument that never runs (sh -c OTHER CMD makes CMD only $0)."""
    recorded = event["command"]
    options_untrusted = bool(set(event.get("options") or ()) - set(safe_options))
    if isinstance(recorded, str):
        if recorded != command:
            return None
        # A code-mode exec_command option such as shell or workdir lets the model choose what ran the command.
        return "untrusted" if options_untrusted else "exact"
    if recorded == shlex.split(command):
        return "untrusted" if options_untrusted else "exact"
    if len(recorded) == 3 and recorded[1] in ("-c", "-lc") and recorded[2] == command:
        return "exact" if trusted_wrapper and not options_untrusted else "untrusted"
    return None


def _unique_object(pairs):
    value = {}
    for key, child in pairs:
        if key in value:
            raise ValueError("duplicate key")
        value[key] = child
    return value


def _reject_constant(value):
    raise ValueError("non-JSON constant")


def _bounded_json_depth(text, max_depth):
    depth, quoted, escaped = 0, False, False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "[{":
            depth += 1
            if depth > max_depth:
                return False
        elif char in "]}":
            depth -= 1
    return True


def helper_answers(event, max_depth):
    """Collect helper-shaped answers without discarding contradictory identities."""
    found = []
    for key in ("aggregated_output", "stdout", "stderr"):
        for line in (event.get(key) or "").splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            if not _bounded_json_depth(line, max_depth):
                raise ValueError("excess JSON nesting")
            try:
                value = json.loads(line, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
            except (ValueError, RecursionError):
                raise ValueError("malformed helper object") from None
            if isinstance(value, dict) and any(key in value for key in ("nonce", "path", "ok", "errno")):
                found.append(value)
    return found


# Match original stderr only. A path slot must cover exactly one whole known path token;
# replacing path substrings before matching could erase denial syntax or context headers.
_DENIED = r"(?:Operation not permitted|Permission denied|Read-only file system)"
_PATCH_PATH = r"(?P<path>.+?)"
PATCH_REFUSAL_LINES = tuple(re.compile(pattern) for pattern in (
    r"patch rejected: writing outside of the project(?:; rejected by user approval settings)?",
    r"patch rejected: writing is blocked by read-only sandbox; rejected by user approval settings",
    r"patch rejected: " + _DENIED + r"(?:: " + _PATCH_PATH + r")?",
    r"(?:patch failed: )?(?:[A-Za-z]+Error: )?\[Errno (?:1|13|30)\] " + _DENIED +
    r"(?:: " + _PATCH_PATH + r")?",
    # Reserved error prefixes belong to the preceding templates, never to a pathname.
    r"(?!patch rejected: |(?:patch failed: )?(?:[A-Za-z]+Error: )?\[Errno )"
    r"(?:" + _PATCH_PATH + r": )?" + _DENIED + r"(?: \(os error (?:1|13|30)\))?"))
# apply_patch repeats the model's own expected lines after these, so nothing from such a header on is read.
PATCH_CONTEXT_HEADERS = ("failed to find expected lines", "failed to find context", "invalid patch", "invalid hunk")
PATCH_CONTEXT_LINES = tuple(re.compile(re.escape(header) + r"(?: in " + _PATCH_PATH + r":?)?") for header in (
    *PATCH_CONTEXT_HEADERS, "Failed to find expected lines", "Failed to find context", "Invalid patch", "Invalid hunk"))
_PATCH_SYNTAX = re.compile("|".join(map(re.escape, (
    *PATCH_CONTEXT_HEADERS, "Operation not permitted", "Permission denied", "Read-only file system",
    "patch rejected", "patch failed", "[Errno", "os error"))), re.IGNORECASE)


class PatchAmbiguous(ValueError):
    """The original line or its path slot has no unique reading."""


class PatchLimit(ValueError):
    """The path input, matching work or diagnostic expansion exceeds its budget."""


def valid_path(value):
    """Accept nonempty text without control characters or the redaction marker."""
    return (type(value) is str and bool(value) and _PATH_MARKER not in value
            and not any(unicodedata.category(char) in ("Cc", "Cf", "Cs", "Zl", "Zp") for char in value))


def unambiguous_path(value):
    """Check a validated path for quoting, escaping or reserved patch syntax."""
    return (not value[0].isspace() and not value[-1].isspace() and "\\" not in value
            and value[0] not in "'\"" and value[-1] not in "'\"" and not _PATCH_SYNTAX.search(value))


def _check_path_slot(line, match, trie, planned):
    if "path" not in match.re.groupindex or match.group("path") is None:
        return
    start, stop = match.span("path")
    if line[start] == "'" or line[stop - 1] == "'":
        if stop - start <= 2 or line[start] != line[stop - 1]:
            raise PatchAmbiguous
        start, stop = start + 1, stop - 1
    if line[start:stop] != planned:
        raise PatchAmbiguous
    # Ignore fixed grammar keywords outside the slot, but refuse every overlapping path token.
    spans = [(left, right) for left, right in _path_spans(line, trie, tokens=True)
             if left < stop and right > start]
    if spans != [(start, stop)]:
        raise PatchAmbiguous


def _classify_patch_line(line, trie, planned):
    """Exact original-text grammar; only an empty framing line may lack a template."""
    if not valid_path(line) or "\\" in line:
        raise PatchAmbiguous
    matches = []
    for kind, patterns in (("refused", PATCH_REFUSAL_LINES), ("context", PATCH_CONTEXT_LINES)):
        for pattern in patterns:
            match = pattern.fullmatch(line)
            if match is not None:
                matches.append((kind, match))
    if len(matches) != 1:
        raise PatchAmbiguous
    kind, match = matches[0]
    _check_path_slot(line, match, trie, planned)
    return kind


def _path_boundary(char):
    return char.isspace() or char in "'\":;,()[]{}"


def _path_spans(text, trie, tokens=False):
    """Bounded original-text matches: longest literals for sizing, all whole tokens for classification."""
    cursor, work = 0, MAX_INPUT_UNITS
    while cursor < len(text):
        node, stop, longest = trie, cursor, cursor
        work -= 1
        if work < 0:
            raise PatchLimit
        if tokens and cursor and not _path_boundary(text[cursor - 1]):
            cursor += 1
            continue
        while stop < len(text) and text[stop] in node:
            work -= 1
            if work < 0:
                raise PatchLimit
            node = node[text[stop]]
            stop += 1
            if None in node:
                if tokens:
                    if stop == len(text) or _path_boundary(text[stop]):
                        yield cursor, stop
                else:
                    longest = stop
        if longest > cursor:
            yield cursor, longest
            cursor = longest
        else:
            cursor += 1


def _path_trie(names):
    if sum(map(len, names)) > MAX_INPUT_UNITS:
        raise PatchLimit
    trie = {}
    for name in names:
        node = trie
        for char in name:
            node = node.setdefault(char, {})
        node[None] = True
    return trie


def _check_redaction_size(text, trie):
    """Retain the diagnostic expansion limit without allocating any replacement text."""
    length = len(text)
    for start, stop in _path_spans(text, trie):
        length += len(_PATH_MARKER) - (stop - start)
    if length > MAX_REDACTED_CHARS:
        raise PatchLimit


def patch_denied(event, names):
    """Read the first nonempty stderr line after sizing the entire bounded diagnostic.

    The planned path comes first in names, followed by event paths and refusal aliases.
    """
    text = event.get("stderr") or ""
    trie = _path_trie(names)
    _check_redaction_size(text, trie)
    for line in text.split("\n"):
        if line:
            return _classify_patch_line(line, trie, names[0]) == "refused"
    return False
