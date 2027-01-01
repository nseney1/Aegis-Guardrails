# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Scoped audit of exercised starts from canonical, trusted scratch modules.

The interpreter retains one observer. Only live sessions own observations.
There is no process wrapper, production review table or session-wide policy.
"""
from __future__ import annotations

import ast
import keyword
import os
from pathlib import Path
import subprocess
import sys
from threading import RLock

__all__ = ["ProcessCensus", "PROCESS_EVENTS", "PROCESS_PACKAGES"]

PROCESS_PACKAGES = ("aegis_core", "aegis_cli", "aegis_mcp", "tools")
PROCESS_EVENTS = frozenset((
    "subprocess.Popen", "os.system", "os.exec", "os.fork", "os.forkpty",
    "os.posix_spawn", "os.spawn", "os.startfile", "os.startfile/2",
    "pty.spawn", "_winapi.CreateProcess",
))
_EXECUTE = subprocess.Popen._execute_child.__code__
_SPAWN = getattr(getattr(subprocess.Popen, "_posix_spawn", None), "__code__", None)
_PROBE = "aegis.process_source_hook"
_UNKNOWN = "process census unresolved product origin"
_LIMIT = "process census observation limit"
_INVALID = "process census registry unreadable"
_FIELD_LIMIT = 1024
_SOURCE_LIMIT = 1024 * 1024
_CAPACITY = 4096


def _valid_path(path):
    if (type(path) is not str or len(path) > _FIELD_LIMIT or not path.endswith(".py")
            or not path.isprintable() or "\\" in path or ":" in path):
        return False
    parts = path.split("/")
    return parts[0] in PROCESS_PACKAGES and all(p not in ("", ".", "..") for p in parts)


def _valid_scope(name):
    if type(name) is not str or not name or len(name) > _FIELD_LIMIT:
        return False
    return name == "<module>" or all(
        part == "<lambda>" or (part.isidentifier() and not keyword.iskeyword(part))
        for part in name.split("."))


def _checked_reviews(rows):
    if type(rows) not in (list, tuple, set, frozenset):
        raise ValueError(_INVALID)
    for row in rows:
        if type(row) is not tuple or len(row) != 3:
            raise ValueError(_INVALID)
        path, scope, event = row
        if (not _valid_path(path) or not _valid_scope(scope) or type(event) is not str
                or event not in PROCESS_EVENTS):
            raise ValueError(_INVALID)
    return frozenset(rows)


def _index(path):
    """Locate lexical scopes by code name and first line on older interpreters."""
    names = {}

    def visit(node, prefix):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            if isinstance(node, ast.Lambda):
                name = "<lambda>"
                line = node.lineno
                body = (node.body,)
            else:
                name = node.name
                line = min([node.lineno] + [d.lineno for d in node.decorator_list])
                body = node.body
            key = name, line
            scope = prefix + name
            names[key] = None if key in names else scope
            # Defaults, bases and decorators run in the enclosing scope.
            children = set(body)
            for child in ast.iter_child_nodes(node):
                visit(child, scope + "." if child in children else prefix)
        else:
            for child in ast.iter_child_nodes(node):
                visit(child, prefix)

    try:
        with path.open("rb") as stream:
            source = stream.read(_SOURCE_LIMIT + 1)
        if len(source) > _SOURCE_LIMIT:
            return {}
        visit(ast.parse(source), "")
    except (OSError, SyntaxError, UnicodeError, ValueError, RecursionError, OverflowError):
        return {}
    return names


def _round_trip():
    acknowledgment = []
    sys.audit(_PROBE, _OBSERVER, acknowledgment)
    return acknowledgment == [_OBSERVER]


def _popen_backend(event, frame):
    if event == "_winapi.CreateProcess":
        return frame.f_code is _EXECUTE
    return (event == "os.posix_spawn" and frame.f_code is _SPAWN
            and frame.f_back is not None and frame.f_back.f_code is _EXECUTE)


class ProcessCensusObserver:
    """Serialize registration, attribution and close across calling threads."""

    def __init__(self):
        self.lock = RLock()
        self.sessions = ()
        self.installed = False

    def push(self, state):
        with self.lock:
            try:
                if not self.installed:
                    sys.addaudithook(self)
                    self.installed = True
                answered = _round_trip()
            except Exception:
                raise ValueError(_UNKNOWN) from None
            if not answered:
                raise ValueError(_UNKNOWN)
            self.sessions += (state,)

    def finish(self, state):
        with self.lock:
            self.sessions = tuple(item for item in self.sessions if item is not state)

    def __call__(self, event, args):
        if event == _PROBE:
            if len(args) == 2 and args[0] is self and type(args[1]) is list:
                args[1].append(self)
            return
        # _getframe and f_code themselves emit audit events.
        if event not in PROCESS_EVENTS or not self.sessions:
            return
        with self.lock:
            sessions = self.sessions
            if not sessions:
                return
            try:
                frame = sys._getframe(1)
            except ValueError:
                frame = None
            if frame is not None and not _popen_backend(event, frame):
                self._attribute(frame, sessions, event)
            if event == "os.exec":
                for state in reversed(sessions):
                    state.refuse()

    @staticmethod
    def _attribute(frame, sessions, event):
        # Stable order puts the last opened session first for equal roots.
        owners = sorted(reversed(sessions), key=lambda s: len(s.prefix), reverse=True)
        while frame is not None:
            code = frame.f_code
            filename = code.co_filename
            for state in owners:
                if filename.startswith(state.packages):
                    state.record(code, event)
                    return
            frame = frame.f_back


_OBSERVER = ProcessCensusObserver()


class ProcessCensus:
    """One explicit fixture review set. Evidence remains readable after close."""

    def __init__(self, *, native_qualnames=True):
        self.native_qualnames = native_qualnames
        self.started = False
        self._observed = set()
        self._failures = set()
        self._indexes = {}

    def start(self, root, reviewed):
        with _OBSERVER.lock:
            if self.started:
                raise ValueError("process census already started")
            self.reviewed = _checked_reviews(reviewed)
            if not isinstance(root, (str, Path)) or not root:
                raise ValueError(_UNKNOWN)
            try:
                directory = Path(root).resolve(strict=True)
                if not directory.is_dir():
                    raise ValueError(_UNKNOWN)
            except (OSError, RuntimeError, ValueError):
                raise ValueError(_UNKNOWN) from None
            self.prefix = os.path.join(str(directory), "")
            self.packages = tuple(self.prefix + p + os.sep for p in PROCESS_PACKAGES)
            _OBSERVER.push(self)
            self.started = True
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        _OBSERVER.finish(self)

    def _scope(self, code, rel):
        if code.co_name == "<module>":
            # Python 3.9 gives it the line of its first statement, not line 1.
            return code.co_name
        native = getattr(code, "co_qualname", None) if self.native_qualnames else None
        if native is not None:
            if len(native) > _SOURCE_LIMIT:
                return None
            native = native.replace(".<locals>", "")
            if code.co_name != "<lambda>":
                return native
        # Even a native lambda name cannot distinguish peers on one line.
        if rel not in self._indexes:
            if len(self._indexes) >= _CAPACITY:
                return None
            self._indexes[rel] = _index(Path(code.co_filename))
        scope = self._indexes[rel].get((code.co_name, code.co_firstlineno))
        return scope if native is None or native == scope else None

    def record(self, code, event):
        """Called under the observer lock, only for the nearest owned frame."""
        if len(code.co_filename) > len(self.prefix) + _FIELD_LIMIT:
            self._failures.add(_UNKNOWN)
            return
        rel = code.co_filename[len(self.prefix):].replace(os.sep, "/")
        scope = self._scope(code, rel) if _valid_path(rel) else None
        if not _valid_scope(scope):
            self._failures.add(_UNKNOWN)
            return
        identity = rel, scope, event
        if identity in self._observed:
            return
        if len(self._observed) >= _CAPACITY:
            self._failures.add(_LIMIT)
            return
        self._observed.add(identity)
        if identity not in self.reviewed:
            self._failures.add(f"unreviewed process site {rel}:{scope} {event}")

    def refusal_rows(self):
        with _OBSERVER.lock:
            return tuple(sorted(self._failures))

    def refuse(self):
        rows = self.refusal_rows()
        if rows:
            raise ValueError(rows[0])
