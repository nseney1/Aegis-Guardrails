# SPDX-License-Identifier: Apache-2.0
"""Read shell commands and helper output from validated, bounded observations."""
import json
import shlex


__all__ = ["command_matches", "helper_answers"]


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
