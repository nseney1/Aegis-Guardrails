# SPDX-License-Identifier: Apache-2.0
"""Host stream, usage and status readers with caller-supplied registry dependencies."""
from io import BytesIO, StringIO
import os

__all__ = [
    "claude_events", "claude_init", "claude_usage", "codex_usage", "claude_turn_items", "claude_auth_check",
]


def _home_value(deps, value):
    if isinstance(value, (str, bytes)):
        return value
    operation = getattr(type(value), "__fspath__", None)
    deps.require(callable(operation))
    result = operation(value)
    deps.require(isinstance(result, (str, bytes)))
    return result


def _check_event_bytes(deps, value, limit):
    """Bound received bytes or str UTF-8/surrogatepass without an encoded copy."""
    size = len(value)
    deps.require(size <= limit, reason="too_large")
    if isinstance(value, str):
        size = 0
        for char in value:
            code = ord(char)
            size += 1 if code < 128 else 2 if code < 2048 else 3 if code < 65536 else 4
            deps.require(size <= limit, reason="too_large")
    return size


def _event_line(deps, readline):
    """Bound one source-defined line without guessing its newline convention."""
    line = readline(deps.MAX_EVENT_BYTES + 1)
    deps.require(isinstance(line, (str, bytes)))
    _check_event_bytes(deps, line, deps.MAX_EVENT_BYTES)
    return line if line else ""


def claude_events(deps, lines):
    """Yield bounded JSON event objects; skip malformed events as in the legacy reader."""
    deps.require(deps.iterable_shape(lines))
    decode_bytes = isinstance(lines, bytes)
    if isinstance(lines, (str, bytes)):
        _check_event_bytes(deps, lines, deps.MAX_STREAM_BYTES)
        newline = b"\n" if decode_bytes else "\n"
        count = lines.count(newline) + bool(lines and not lines.endswith(newline))
        deps.require(count <= deps.MAX_EVENTS_PER_STREAM, reason="too_large")
        lines = BytesIO(lines) if decode_bytes else StringIO(lines, newline="\n")
    elif isinstance(lines, (list, tuple)):
        deps.require(len(lines) <= deps.MAX_EVENTS_PER_STREAM, reason="too_large")
    try:
        readline = getattr(lines, "readline", None)
        items = (iter(lambda: _event_line(deps, readline), "") if callable(readline)
                 else deps.input_items(lines))
        for index, line in enumerate(items):
            deps.require(index < deps.MAX_EVENTS_PER_STREAM, reason="too_large")
            if not isinstance(line, (str, bytes, bytearray)):
                continue
            _check_event_bytes(deps, line, deps.MAX_EVENT_BYTES)
            try:
                event = deps.json.loads(line.decode("utf-8", "replace") if decode_bytes else line)
            except (ValueError, RecursionError):
                continue
            if isinstance(event, dict):
                yield event
    except deps.HostRefusal:
        raise
    except OSError:
        raise deps.HostRefusal("io") from None
    except (ValueError, RecursionError, OverflowError):
        raise deps.HostRefusal("invalid_record") from None


def claude_init(deps, lines):
    found = None
    for event in claude_events(deps, lines):
        if found is None and event.get("type") == "system" and event.get("subtype") == "init":
            found = {name: event.get(source) for name, source in deps.CLAUDE_INIT_KEYS}
    return found


def _counts(mapping, keys):
    if not isinstance(mapping, dict):
        return None
    values = [mapping.get(key) for key in keys]
    # bool is an int subclass, and True is not a token count.
    if all(type(value) is int and value >= 0 for value in values):
        return values
    return None


def claude_usage(deps, lines):
    """Normalized usage from the invocation's one `result` event, or None when it is missing or ambiguous.

    No result means a killed or timed-out turn; two mean the lines span more than one invocation.
    """
    results = [event for event in claude_events(deps, lines) if event.get("type") == "result"]
    if len(results) != 1:
        return None
    result = results[0]
    usage = result.get("usage")
    found = _counts(usage, deps.CLAUDE_USAGE_KEYS)
    if found is None:
        return None
    fresh, cache_write, cache_read, output = found
    # The ledger counts every input token once and reports cached input separately (spec "Efficiency and release
    # handoff"). Claude reports cache reads and writes outside input_tokens, so all three are input.
    return {"input_tokens": fresh + cache_write + cache_read, "cached_input_tokens": cache_read,
            "cache_write_input_tokens": cache_write, "output_tokens": output,
            "native": {"usage": usage, "total_cost_usd": result.get("total_cost_usd"),
                       "num_turns": result.get("num_turns"), "session_id": result.get("session_id")}}


def codex_usage(deps, totals):
    """Normalized usage from rollout_turns-style totals, or None when they are malformed."""
    found = _counts(totals, deps.CODEX_USAGE_KEYS)
    if found is None:
        return None
    # Not summed: Codex reports cached input as a subset of input_tokens, as the turn ledger's
    # all_tokens = input + output assumes.
    total_input, cached, output = found
    if cached > total_input:
        return None
    return {"input_tokens": total_input, "cached_input_tokens": cached, "cache_write_input_tokens": None,
            "output_tokens": output, "native": dict(totals)}


def claude_turn_items(deps, lines):
    """What a Claude print turn did, in hierarchy_team.agent_items' shape: its messages and MCP tool calls."""
    items = []
    for event in claude_events(deps, lines):
        message = event.get("message") if event.get("type") == "assistant" else None
        content = message.get("content") if isinstance(message, dict) else None
        for part in content if isinstance(content, list) else ():
            if not isinstance(part, dict):
                continue
            name = part.get("name")
            if part.get("type") == "text":
                items.append({"type": "agent_message", "text": str(part.get("text"))[:2000]})
            elif part.get("type") == "tool_use" and isinstance(name, str) and name.startswith("mcp__"):
                # Claude names an MCP tool mcp__<server>__<tool>; Codex items carry the tool alone. A server name
                # holding "__" would split wrongly; the team's servers (aegis_mailbox, aegis_board, aegis_decision)
                # have none.
                _, separator, tool = name[len("mcp__"):].partition("__")
                if separator and tool:
                    items.append({"type": "mcp_tool_call", "tool": tool, "arguments": part.get("input")})
    return items


def claude_auth_check(deps, exit_code, status, home):
    """(record, problems) for `claude auth status --json` run against a run's Claude home; no problems is OK."""
    problems = []
    if type(exit_code) is not int or exit_code != 0:
        problems.append("claude auth status exited unsuccessfully")
    if not isinstance(status, dict):
        problems.append("claude auth status printed no JSON object")
        return None, problems
    record = {}
    for key in deps.CLAUDE_AUTH_KEYS:
        if key not in status:
            continue
        if type(status[key]) in deps.CLAUDE_AUTH_TYPES[key]:
            record[key] = status[key]
        else:
            # The value is left out of the message too: it may be the identity this record must never hold.
            problems.append("claude auth status field %s has an unexpected type" % key)
    if status.get("loggedIn") is not True:
        problems.append("not logged in")
    # A subscription login. Any other method, including an apiKeyHelper the billing variables miss, could bill
    # elsewhere.
    if status.get("authMethod") != "claude.ai":
        problems.append("auth method is not claude.ai")
    if status.get("apiProvider") != "firstParty":
        problems.append("api provider is not firstParty")
    configured = status.get("configDirectory")
    # A relative answer would resolve against this process's cwd, not the folder the CLI actually used.
    if not (isinstance(configured, str) and os.path.isabs(configured)) or \
            os.path.realpath(configured) != os.path.realpath(_home_value(deps, home)):
        problems.append("config directory is not the run's claude home")
    return record, problems
