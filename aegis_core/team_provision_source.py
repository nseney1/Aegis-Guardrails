# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Read-only provisioning observations. Callers own policy, exclusion and later rechecks."""
from __future__ import annotations

from contextlib import nullcontext
from importlib.resources import files
import os
from os import stat
from pathlib import Path
import re

from aegis_core.primitives import safe_parts, strict_loads
from aegis_core.storage_confined import ConfinedFile, DirectoryAnchor, checked_read_supported, open_directory
from aegis_core.team_git import GitRefusal, validate_oid
from aegis_core.team_host_plan import MAX_PATH_CHARS, absolute_path
from aegis_core.team_mailbox_primitives import MAX_BYTES, text
from aegis_core.team_roles import capability_vocabulary
from aegis_core.team_run_config import read_file

__all__ = [
    "MAX_BYTES", "SourceRefusal", "parse_json_bytes", "read_json", "checked_file", "template_payload",
    "pin_source", "verify_source", "read_pinned_bindings", "require_interpreter", "assistant_catalog",
]

_ACTIONS = {
    "invalid_json": "Repair the JSON input.",
    "unsafe_input": "Restore the regular file and retry.",
    "source_unavailable": "Restore the pinned source or reprovision.",
    "binding_mismatch": "repair model-bindings.json",
    "template_unavailable": "Restore the installed templates.",
    "invalid_interpreter": "Supply an absolute executable interpreter.",
    "recorded_interpreter": "Restore the interpreter or recreate the unregistered base.",
    "registered_interpreter": "Restore the exact registered interpreter.",
}
_NOTICE = b"<!-- SPDX-License-Identifier: Apache-2.0 -->\n"
_BINDINGS = "tools/hierarchy_templates/model-bindings.json"
_AGENTS = "claude-agents"


class SourceRefusal(ValueError):
    """Stable action with no path, decoded input, or port diagnostics."""

    def __init__(self, code):
        self.code = self.reason = code
        self.next_action = _ACTIONS[code]
        super().__init__(code)


_FAILURES = (ValueError, OSError, GitRefusal, OverflowError, RecursionError, ImportError, KeyError)


def _require(condition):
    if not condition:
        raise ValueError()


def parse_json_bytes(raw, *, limit=MAX_BYTES, digits=128):
    """Decode one bounded UTF-8 document, without selecting a schema."""
    def integer(token):
        _require(len(token) - token.startswith("-") <= digits)
        return int(token)

    try:
        _require(type(limit) is int and limit > 0 and type(digits) is int and digits > 0)
        _require(type(raw) is bytes and len(raw) <= limit)
        return strict_loads(raw.decode("utf-8"), parse_int=integer)
    except _FAILURES:
        pass
    raise SourceRefusal("invalid_json")


def _record_bytes(path, limit):
    try:
        spelling = str(path) if isinstance(path, Path) else path
        _require(type(limit) is int and limit > 0)
        _require(absolute_path(spelling).name)
        if limit == MAX_BYTES and len(spelling) <= 4096:
            raw = read_file(path, "request")
        else:
            raw, _ = checked_file(path, limit=limit)
        return raw
    except _FAILURES:
        pass
    raise SourceRefusal("unsafe_input")


def read_json(path, *, limit=MAX_BYTES):
    """Read ordinary records. Mutable plans need a caller-held anchor and generation."""
    return parse_json_bytes(_record_bytes(path, limit), limit=limit)


def _match_parent(parent, anchor):
    # A borrowed anchor exposes identities, not its spelling. Walk the spelling
    # once through its own descriptors and compare the whole chain: a lookup by
    # absolute path could follow an exchanged ancestor and ends at the system's
    # path limit. Only the lent fd can supply file data.
    with open_directory(None, parent) as named:
        _require([entry[:2] for entry in named.observations] == [entry[:2] for entry in anchor.observations])


def checked_file(path, *, limit=MAX_BYTES, expected=None, optional=False, anchor=None):
    """Return a bounded snapshot and stat, or None only for initial optional absence.

    A lent retained parent stays with the caller across reads. A new walk can
    establish the current parent only, never continuity with an earlier call.
    """
    try:
        path = absolute_path(path)
        _require(path.name and type(limit) is int and limit > 0 and type(optional) is bool)
        _require(expected is None or isinstance(expected, os.stat_result))
        _require(anchor is None or isinstance(anchor, DirectoryAnchor))
        _require(checked_read_supported())
        owner = (open_directory(None, path.parent, retain_ancestors=True) if anchor is None
                 else nullcontext(anchor))
        with owner as parent:
            parent.check()
            try:
                if anchor is not None:
                    _match_parent(path.parent, parent)
                if optional and expected is None:
                    try:
                        expected = stat(path.name, dir_fd=parent.fd, follow_symlinks=False)
                    except FileNotFoundError:
                        return None
                return ConfinedFile(parent.fd, path.name).read_checked(limit, expected=expected)
            finally:
                parent.check()
    except _FAILURES:
        pass
    raise SourceRefusal("unsafe_input")


def _relative(name):
    parts = safe_parts(text(name, "path", MAX_PATH_CHARS), windows=True)
    _require(parts)
    return parts


def _template_parts(name):
    parts = _relative(name)
    if name != "model-bindings.json":
        _require(len(parts) == 2)
        folder, leaf = parts
        markdown = folder in ("roles", _AGENTS) and re.fullmatch(r"[a-z0-9][a-z0-9_-]*\.md", leaf)
        catalog = folder == _AGENTS and re.fullmatch(r"assistants-[a-z0-9][a-z0-9_-]*\.json", leaf)
        _require(markdown or catalog)
    return parts


def template_payload(name):
    """Recover original bytes only from the bounded installed member."""
    try:
        parts = _template_parts(name)
        member = files("aegis_core.team_templates")
        for part in parts:
            member = member.joinpath(part)
        with member.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        _require(type(raw) is bytes and len(raw) <= MAX_BYTES)
        if name.endswith(".json"):
            return raw
        offset = 0
        if parts[0] == _AGENTS:
            _require(raw.startswith(b"---\n"))
            offset = raw.index(b"\n---\n", 3) + 5
        _require(raw.startswith(_NOTICE, offset) and raw.count(_NOTICE[:-1]) == 1)
        return raw[:offset] + raw[offset + len(_NOTICE):]
    except _FAILURES:
        pass
    raise SourceRefusal("template_unavailable")


def _freeze(setup):
    _require(isinstance(setup, dict))
    source = text(setup.get("source"), "source")
    path = absolute_path(source)
    commit, tree = setup.get("source_commit"), setup.get("source_tree")
    _require(type(commit) is str and type(tree) is str)
    return path, dict(source=source, source_commit=validate_oid(commit), source_tree=validate_oid(tree))


def pin_source(source, *, inspect_source, runtime_verify, planned=None):
    """Inspect a no-follow checkout, then verify the observed pin.

    Trusted bounded Git ports use a configurable 60 second default timeout
    and report ValueError, OSError (including timeout) or GitRefusal. Inspection
    proves successful top, HEAD, tree, clean status and regular mailbox helper
    observations. Only explicit False selects the unplanned environment.
    """
    try:
        path = absolute_path(text(source, "source"))
        _require(planned is None or type(planned) is bool)
        _require(callable(inspect_source) and callable(runtime_verify))
        with open_directory(None, path, retain_ancestors=True) as root:
            root.check()
            observed = inspect_source(path, planned)
            _require(type(observed) is tuple and len(observed) == 5)
            top, commit, tree, clean, helper = observed
            _require(isinstance(top, Path) and top == path and clean is True and helper is True)
            root.check()
            setup = dict(source=str(path), source_commit=commit, source_tree=tree)
            verify_source(setup, None, runtime_verify=runtime_verify)
            root.check()
            return path, commit, tree
    except _FAILURES:
        pass
    raise SourceRefusal("source_unavailable")


def verify_source(setup, base, *, runtime_verify):
    """Return verified bootstrap bytes. The trusted port has a configurable 60 second default.

    Require exact root, HEAD and corresponding tree, visible matching index,
    no extra importable code, regular link-free runtime paths equal to their
    blobs and, with base, the identical retained verifier. Never run source code.
    Failed proofs raise ValueError, OSError (including timeout) or GitRefusal.
    """
    try:
        path, pin = _freeze(setup)
        _require(callable(runtime_verify))
        with open_directory(None, path, retain_ancestors=True) as root:
            root.check()
            bootstrap = runtime_verify(pin, base)
            _require(type(bootstrap) is bytes and bootstrap)
            root.check()
            return bootstrap
    except _FAILURES:
        pass
    raise SourceRefusal("source_unavailable")


def _verified_binding(setup, base, runtime_verify, read_blob, binding_path):
    try:
        parts = _relative(binding_path)
        source, pin = _freeze(setup)
        _require(callable(read_blob))
        verify_source(pin, base, runtime_verify=runtime_verify)
        return source, pin, parts
    except _FAILURES:
        pass
    raise SourceRefusal("source_unavailable")


def _binding_bytes(path):
    try:
        raw, _ = checked_file(path)
        return raw
    except _FAILURES:
        pass
    raise SourceRefusal("binding_mismatch")


def _blob(read_blob, source, pin, binding_path):
    try:
        committed = read_blob(source, pin["source_tree"], binding_path, MAX_BYTES)
        _require(type(committed) is bytes and len(committed) <= MAX_BYTES)
        return committed
    except _FAILURES:
        pass
    raise SourceRefusal("source_unavailable")


def read_pinned_bindings(setup, base, *, runtime_verify, read_blob, binding_path=_BINDINGS):
    """Acquire the same bytes for executable and stand-in plans.

    The trusted bounded blob port proves the exact literal regular blob in
    the verified commit's tree, with a configurable 60 second default timeout.
    Failed observations raise ValueError, OSError (including timeout) or GitRefusal.
    """
    source, pin, parts = _verified_binding(setup, base, runtime_verify, read_blob, binding_path)
    path = source.joinpath(*parts)
    raw = _binding_bytes(path)
    committed = _blob(read_blob, source, pin, binding_path)
    if raw != committed or raw != template_payload("model-bindings.json"):
        raise SourceRefusal("binding_mismatch")
    return path, raw


def require_interpreter(python, *, state="new"):
    """Check availability only. An executable interpreter alias is permitted."""
    if type(state) is not str or state not in ("new", "recorded", "registered"):
        raise SourceRefusal("invalid_interpreter")
    code = "invalid_interpreter" if state == "new" else state + "_interpreter"
    try:
        path = Path(text(python, "python"))
        _require(path.is_absolute() and path.is_file() and os.access(python, os.X_OK))
        return None
    except _FAILURES:
        pass
    raise SourceRefusal(code)


def assistant_catalog(source, name, *, catalog_root="tools/hierarchy_templates"):
    """Return the persistent operand. Retain the verified source through use and recheck at launch."""
    try:
        source = absolute_path(source)
        parts = _relative(catalog_root)
        _require(text(name, "assistant") in capability_vocabulary()["assistants"])
        member = f"{_AGENTS}/assistants-{name}.json"
        path = source.joinpath(*parts, member)
        raw, _ = checked_file(path)
        installed = template_payload(member)
        _require(raw == installed)
        return str(path)
    except _FAILURES:
        pass
    raise SourceRefusal("template_unavailable")
