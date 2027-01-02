"""Tripwire against ordinary MailboxIndex adoption before the owner's phase-0 exit.

Unadmitted tracked runtime files may not mention either index needle, even in
comments. Deliberately obfuscated code (exec, computed import names, getattr with
strings) is out of scope; code review covers it. MB-MODE-1 now enforces existing
instance mode immutability through a captured member descriptor and a read-only
dictionary snapshot. Deliberate introspection can still reach the descriptor via
type(idx).mode.fget.__self__ or MailboxIndex.__init__.__closure__; this is outside
the honest-code model. Reinitialization refuses at runtime. The exact guard is
pinned below; ordinary construction/default/hook escapes refuse here.
Fresh explicit construction remains legitimate outside this rollout contract.
RECEIVER_ATTR_ALLOW pins classmethod receiver attribute reads; MB lanes must
extend it deliberately. Allowed reads never expose mode or construction/state
dunders, and attribute stores/deletes still refuse.

These are the repository's own tracked files: use plain, bounded, cross-platform
reads and refuse tracked symlinks/reparse points. Checkout ancestors and concurrent
filesystem replacement are outside this test's threat model. No product path
opening or descriptor-relative filesystem enforcement is introduced here.

RF24_MENTION/MODE/REFERENCE/MODE_WRITE/SIZE/PARSE/READ/PATH/GIT/SIGNATURE/READER_OWNER/READER_CACHE
are stable refusal codes with fixed next actions. Diagnostics never echo source
or exception text. RF24_GIT includes Git's bounded failure line when available;
only missing Git skips, with a reason. Git runs inside tests, never at collection.
"""
import ast
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from copy import copy
from functools import cache
import importlib
from inspect import getattr_static
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import symtable
import tempfile
from threading import Barrier
from types import ModuleType, SimpleNamespace

import pytest

from tests.contract.test_process_ratchets import ImportGraph, ScopedNames, import_bindings
from tests.helpers_mailbox_index import SHADOW_READERS, construction_ledger, make_mailbox, publish


REPO = Path(__file__).resolve().parents[2]
INDEX = "tools/hierarchy_mailbox_index.py"
# Owner approved the doctor, the four MB-2 shadow readers, and the router (MB-2-ROUTER).
ADMITTED_IMPORTERS = frozenset({"tools/hierarchy_mailbox_doctor.py", "tools/hierarchy_jobs.py",
                                "tools/hierarchy_sweep.py", "tools/hierarchy_provision.py",
                                "tools/hierarchy_provider_recovery.py", "tools/hierarchy_router.py"})
RECEIVER_ATTR_ALLOW = frozenset({"_path_key"})
RECEIVER_ATTR_DENY = frozenset({"mode", "__init__", "__new__", "__dict__", "__class__"})
NEEDLES = (b"MailboxIndex", b"hierarchy_mailbox_index")
RUNTIME_DIRS = ("tools", "rules", "skills")
MAX_SOURCE = 1024 * 1024
MAX_LIST = 1024 * 1024
MAX_FILES = 10000
MAX_TOTAL = 32 * 1024 * 1024
MAX_ERRORS = 16384
ACTIONS = {
    "RF24_MENTION": ("MailboxIndex adoption is phase 1 (ADR mailbox-structure ~:226-227): "
                     "add the file to ADMITTED_IMPORTERS in an owner-approved change and keep mode='shadow'"),
    "RF24_MODE": "pass literal mode='shadow'",
    "RF24_REFERENCE": "use a direct shadow construction; re-review constructor references",
    "RF24_MODE_WRITE": "remove mode writes; the index initializer may only store the unmodified mode parameter",
    "RF24_SIZE": "reduce tracked input below the RF24 byte and file-count limits; rerun",
    "RF24_PARSE": "fix the tracked Python syntax and re-review shadow-mode handling",
    "RF24_READ": "restore the tracked regular file; remove symlinks or reparse points; rerun",
    "RF24_PATH": "restore safe checkout-relative tracked paths; rerun",
    "RF24_GIT": "run from a git checkout; check git safe.directory",
    "RF24_SIGNATURE": "restore the reviewed index shape; MB-MODE-1 must change this contract deliberately",
    "RF24_READER_OWNER": "keep mailbox reader wrappers in their five admitted tools",
    "RF24_READER_CACHE": "release the shadow index and authority when the call returns",
}


def _message(name=None, line=None, code="RF24_MODE", *, action=None):
    location = f"{name}:{line}: " if line is not None else f"{name}: " if name else ""
    return f"{location}{code}: {ACTIONS[code] if action is None else action}"


def _require(condition, name, code):
    if not condition:
        raise AssertionError(_message(name, code=code))


def _parse(raw, name):
    _require(len(raw) <= MAX_SOURCE, name, "RF24_SIZE")
    try:
        return ast.parse(raw, filename=name)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        raise AssertionError(_message(name, code="RF24_PARSE")) from None


def _mode_signature(tree):
    classes = [node for node in tree.body
               if isinstance(node, ast.ClassDef) and node.name == "MailboxIndex"]
    _require(len(classes) == 1, INDEX, "RF24_SIGNATURE")
    constructors = [node for node in classes[0].body
                    if isinstance(node, ast.FunctionDef) and node.name == "__init__"]
    _require(len(constructors) == 1, INDEX, "RF24_SIGNATURE")
    args = constructors[0].args
    positional = args.posonlyargs + args.args
    _require(positional and positional[0].arg == "self", INDEX, "RF24_SIGNATURE")
    defaults = dict(zip([arg.arg for arg in positional[-len(args.defaults):]], args.defaults))
    defaults.update(zip([arg.arg for arg in args.kwonlyargs], args.kw_defaults))
    names = [arg.arg for arg in positional[1:]]
    _require("mode" in names + [arg.arg for arg in args.kwonlyargs]
             and _literal(defaults.get("mode"), "shadow"), INDEX, "RF24_SIGNATURE")
    return (names.index("mode") if "mode" in names else None, len(names))


def _literal(node, value):
    return isinstance(node, ast.Constant) and node.value == value


def _name(node, value):
    return isinstance(node, ast.Name) and node.id == value


def _shadow_call(call, signature, *, allow_default=False):
    position, positional_count = signature
    if (any(isinstance(arg, ast.Starred) for arg in call.args)
            or any(keyword.arg is None for keyword in call.keywords)
            or len(call.args) > positional_count):
        return False
    values = [keyword.value for keyword in call.keywords if keyword.arg == "mode"]
    if position is not None and len(call.args) > position:
        values.append(call.args[position])
    return (not values and allow_default) or len(values) == 1 and _literal(values[0], "shadow")


def _reference(node, names):
    return ((isinstance(node, ast.Name) and node.id == "MailboxIndex")
            or (isinstance(node, ast.Attribute) and node.attr == "MailboxIndex")
            or (isinstance(node, (ast.Name, ast.Attribute))
                and any(target.endswith(".MailboxIndex") for target in names.resolve(node))))


def _mode_write(node, names):
    if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
        return node.attr in {"mode", "__mode", "_MailboxIndex__mode"}
    if (isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del))
            and _literal(node.slice, "mode") and isinstance(node.value, ast.Attribute)
            and node.value.attr == "__dict__"):
        return True
    if not isinstance(node, ast.Call):
        return False
    setter = (_name(node.func, "setattr") or _name(node.func, "delattr")
              or names.resolve(node.func).intersection({"builtins.setattr", "builtins.delattr"})
              or isinstance(node.func, ast.Attribute) and node.func.attr in {"__setattr__", "__delattr__"})
    if not setter:
        return False
    bound = (isinstance(node.func, ast.Attribute)
             and (node.func.attr == "__setattr__" and len(node.args) == 2
                  or node.func.attr == "__delattr__" and len(node.args) == 1))
    offset = 0 if bound else 1
    return len(node.args) <= offset or not (
        isinstance(node.args[offset], ast.Constant)
        and node.args[offset].value not in {"mode", "__mode", "_MailboxIndex__mode"}
    )


def _binds_name(node, protected, parameter=None):
    return (
        isinstance(node, ast.Name) and node.id in protected and isinstance(node.ctx, (ast.Store, ast.Del))
        or isinstance(node, ast.arg) and node.arg in protected and node is not parameter
        or isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler))
        and node.name in protected
        or isinstance(node, ast.alias) and (node.asname or node.name.split(".")[0]) in protected
        or isinstance(node, (ast.Global, ast.Nonlocal)) and bool(protected.intersection(node.names))
        or type(node).__name__ in ("MatchAs", "MatchStar") and node.name in protected
        or type(node).__name__ == "MatchMapping" and node.rest in protected
    )


def _class_body_nodes(cls):
    """Visit bindings in a class's scope, without entering method bodies."""
    pending = list(cls.body)
    while pending:
        node = pending.pop()
        yield node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            pending.extend(node.args.defaults)
            pending.extend(value for value in node.args.kw_defaults if value is not None)
            pending.extend(getattr(node, "decorator_list", ()))
        elif isinstance(node, ast.ClassDef):
            pending.extend(node.bases)
            pending.extend(node.keywords)
            pending.extend(node.decorator_list)
        else:
            pending.extend(ast.iter_child_nodes(node))


def _receiver_attribute_read(node, parents):
    current = parents.get(node)
    if (not isinstance(current, ast.Attribute) or current.value is not node
            or current.attr not in RECEIVER_ATTR_ALLOW):
        return False
    while True:
        if (isinstance(current, (ast.Attribute, ast.Subscript)) and not isinstance(current.ctx, ast.Load)
                or isinstance(current, ast.Attribute) and current.attr in RECEIVER_ATTR_DENY):
            return False
        parent = parents.get(current)
        if (isinstance(parent, (ast.Attribute, ast.Subscript)) and parent.value is current
                or isinstance(parent, ast.Call) and parent.func is current):
            current = parent
        else:
            return True


def _classmethod_shape(method, signature, names, parents):
    if not any(_name(decorator, "classmethod") or "builtins.classmethod" in names.resolve(decorator)
               for decorator in method.decorator_list):
        return set()
    positional = method.args.posonlyargs + method.args.args
    if not positional:
        return {method.lineno}
    receiver = positional[0].arg
    found = set()
    for statement in method.body:
        for node in ast.walk(statement):
            if _name(node, receiver):
                parent = parents.get(node)
                call = (isinstance(parent, ast.Call) and parent.func is node
                        and _shadow_call(parent, signature, allow_default=True))
                if (not isinstance(node.ctx, ast.Load)
                        or not (call or _receiver_attribute_read(node, parents))):
                    found.add(node.lineno)
    return found


_MODE_GUARD_SOURCE = '''\
_MODE_READ_ONLY = "mailbox index mode is read-only; changing mode requires the ADR phase-0 exit"

class _ModeSnapshot(dict):
    def _refuse(*args, **kwargs):
        raise AttributeError(_MODE_READ_ONLY)
    __setitem__ = __delitem__ = clear = pop = popitem = setdefault = update = __ior__ = _refuse

class _IndexStorage:
    """Keep native instance state and the doctor's bound method overrides."""

def _guard_mode(cls):
    slot, state, original, missing = cls.__dict__["_MailboxIndex__mode"], _IndexStorage.__dict__["__dict__"], cls.__init__, object()
    del cls._MailboxIndex__mode
    def initialize(self, mailbox, *, mode="shadow"):
        if getattr(self, "mode", missing) is not missing:
            _ModeSnapshot._refuse()
        hm.require(mode in ("shadow", "indexed"), "unknown mailbox index mode; valid modes: shadow, indexed")
        slot.__set__(self, mode)
        return original(self, mailbox, mode=mode)
    def clone(self):
        other = cls(self.mailbox, mode=self.mode)
        state.__get__(other).update(state.__get__(self))
        return other
    cls.__init__, cls.__copy__ = initialize, clone
    cls.mode = cls._MailboxIndex__mode = property(slot.__get__, _ModeSnapshot._refuse, _ModeSnapshot._refuse)
    return cls

@_guard_mode
class MailboxIndex(_IndexStorage):
    __slots__ = ("__mode",)
    __dict__ = property(lambda self: _ModeSnapshot(_IndexStorage.__dict__["__dict__"].__get__(self)), _ModeSnapshot._refuse, _ModeSnapshot._refuse)

    def __init__(self, mailbox, *, mode="shadow"):
        self.mailbox = mailbox
'''
_MODE_GUARD_TREE = ast.parse(_MODE_GUARD_SOURCE)
_GUARD_SUPPORT = frozenset({"_MODE_READ_ONLY", "_ModeSnapshot", "_IndexStorage", "_guard_mode"})
# The sentinel is still used elsewhere in the reader. Pin its sole definition,
# along with the guard's existing module import, without forbidding normal reads.
_GUARD_CONTEXT_SOURCE = '''\
if __package__:
    from . import hierarchy_mailbox as hm
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import hierarchy_mailbox as hm
_MISSING = object()
'''
_GUARD_CONTEXT_TREE = ast.parse(_GUARD_CONTEXT_SOURCE)


def _guard_free_names(tree):
    """Use Python's scope analysis on the pinned AST, including nested scopes."""
    pending = [symtable.symtable(ast.unparse(tree), INDEX, "exec")]
    free = set()
    while pending:
        scope = pending.pop()
        free.update(symbol.get_name() for symbol in scope.get_symbols()
                    if symbol.is_referenced() and symbol.is_global())
        pending.extend(scope.get_children())
    return frozenset(free)


_GUARD_NAMES = _GUARD_SUPPORT | _guard_free_names(_MODE_GUARD_TREE) | frozenset({"_MISSING"})


def _mode_guard_shape(tree, cls, init):
    """Exempt only exact reviewed guard nodes from the existing token checks."""
    expected = _MODE_GUARD_TREE
    reviewed = expected.body[-1]
    members = [node for node in cls.body if (
        isinstance(node, ast.FunctionDef) and node.name in {"mode", "__dict__"}
        or isinstance(node, (ast.Assign, ast.AnnAssign)) and any(isinstance(target, ast.Name)
            and target.id in {"__slots__", "__dict__"}
            for target in (node.targets if isinstance(node, ast.Assign) else [node.target])))]
    pinned = reviewed.body[:-1]
    support = [node for node in tree.body
               if any(_binds_name(binding, _GUARD_SUPPORT) for binding in ast.walk(node))]
    context = [node for node in tree.body if (
        isinstance(node, ast.If) and _name(node.test, "__package__")
        or isinstance(node, (ast.Assign, ast.AnnAssign))
        and any(_binds_name(binding, {"_MISSING"}) for binding in ast.walk(node)))]
    if ([ast.dump(node) for node in context] != [ast.dump(node) for node in _GUARD_CONTEXT_TREE.body]
            or ast.dump(ast.Module(body=support, type_ignores=[]))
            != ast.dump(ast.Module(body=expected.body[:-1], type_ignores=[]))
            or [ast.dump(node) for node in members] != [ast.dump(node) for node in pinned]
            or [ast.dump(node) for node in cls.bases] != [ast.dump(node) for node in reviewed.bases]
            or cls.keywords
            or [ast.dump(node) for node in cls.decorator_list]
            != [ast.dump(node) for node in reviewed.decorator_list]):
        return set(), {init.lineno}
    prefix = reviewed.body[-1].body
    found = ({init.lineno} if [ast.dump(node) for node in init.body[:len(prefix)]]
             != [ast.dump(node) for node in prefix] else set())
    return {node for member in [*context, *support, *members, *cls.bases, *cls.decorator_list]
            for node in ast.walk(member)}, found


def _index_shape(tree, names, parents):
    # Signature validation precedes extraction, so missing/duplicate definitions refuse.
    signature = _mode_signature(tree)
    cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "MailboxIndex")
    init = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == "__init__")
    args = init.args.posonlyargs + init.args.args + init.args.kwonlyargs
    parameter = next(arg for arg in args if arg.arg == "mode")
    guard_nodes, found = _mode_guard_shape(tree, cls, init)
    if init.decorator_list:
        found.add(init.lineno)
    for node in ast.walk(init):
        if _binds_name(node, {"mode"}, parameter):
            found.add(getattr(node, "lineno", init.lineno))
    decorators = {decorator for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                  for decorator in node.decorator_list}
    for node in ast.walk(cls):
        if _binds_name(node, {"__getattribute__", "__getattr__"}):
            found.add(getattr(node, "lineno", getattr(parents.get(node), "lineno", init.lineno)))
    for node in ast.walk(tree):
        if node in guard_nodes:
            continue
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            found.update(_classmethod_shape(node, signature, names, parents))
        if isinstance(node, ast.ClassDef):
            for binding in _class_body_nodes(node):
                if _binds_name(binding, {"mode"}) and binding not in guard_nodes:
                    found.add(getattr(binding, "lineno", node.lineno))
        identifier = node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else None
        if identifier in _GUARD_SUPPORT or _binds_name(node, _GUARD_NAMES):
            found.add(getattr(node, "lineno", getattr(parents.get(node), "lineno", init.lineno)))
        if identifier in {"__kwdefaults__", "__defaults__", "partialmethod", "__init__"}:
            found.add(node.lineno)
        if (isinstance(node, ast.alias) and node.name in {"type", "classmethod", "partialmethod"}
                and isinstance(parents.get(node), ast.ImportFrom)):
            found.add(getattr(node, "lineno", parents[node].lineno))
        if (_name(node, "type") or "builtins.type" in names.resolve(node)):
            call = parents.get(node)
            outer = parents.get(call)
            if (not isinstance(call, ast.Call) or call.func is not node
                    or len(call.args) == 1 and not (not call.keywords
                        and isinstance(outer, ast.Attribute) and outer.value is call
                        and isinstance(outer.ctx, ast.Load)
                        and outer.attr in {"__name__", "__qualname__", "__module__"})):
                found.add(node.lineno)
        if ((_name(node, "classmethod") or "builtins.classmethod" in names.resolve(node))
                and node not in decorators):
            found.add(node.lineno)
        if identifier in ("__dict__", "__class__") and node not in guard_nodes:
            found.add(node.lineno)
        if (isinstance(node, ast.Attribute) and node.attr in {"__mode", "_MailboxIndex__mode"}
                and isinstance(node.ctx, (ast.Store, ast.Del))
                or _literal(node, "_MailboxIndex__mode")):
            found.add(node.lineno)
        if isinstance(node, ast.Call):
            func = node.func
            callee = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else None
            if (callee in ("vars", "setattr", "delattr")
                    or isinstance(func, ast.Attribute) and func.attr == "__init__"):
                found.add(node.lineno)
        if _mode_write(node, names):
            found.add(node.lineno)
        if _reference(node, names):
            parent = parents.get(node)
            if (not isinstance(parent, ast.Call) or parent.func is not node
                    or not _shadow_call(parent, signature, allow_default=True)):
                found.add(node.lineno)
    return [(line, "RF24_SIGNATURE") for line in sorted(found)]


def _importer_state_access(node):
    if isinstance(node, ast.Attribute):
        if (isinstance(node.ctx, (ast.Store, ast.Del))
                and node.attr in {"__class__", "__getattribute__", "__getattr__", "__init__", "__new__"}):
            return True
        if node.attr == "__init__":
            call = node.value
            return not (isinstance(call, ast.Call) and _name(call.func, "super")
                        and not call.args and not call.keywords)
    if isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)):
        target = node.value
        while isinstance(target, ast.Subscript):
            target = target.value
        if isinstance(target, ast.Attribute) and target.attr in {"__kwdefaults__", "__defaults__"}:
            return True
    return _literal(node, "_MailboxIndex__mode")


def _violations(tree, name, signature):
    try:
        names = ScopedNames(tree, name)
        parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
        if name == INDEX:
            found = set(_index_shape(tree, names, parents))
        else:
            found = set()
            for node in ast.walk(tree):
                if (isinstance(node, ast.ImportFrom) and any(alias.name == "*" for alias in node.names)
                        and (node.module or "").endswith("hierarchy_mailbox_index")):
                    found.add((node.lineno, "RF24_REFERENCE"))
                if _reference(node, names):
                    parent = parents.get(node)
                    callee = isinstance(parent, ast.Call) and parent.func is node
                    if not callee or not _shadow_call(parent, signature):
                        found.add((node.lineno, "RF24_MODE" if callee else "RF24_REFERENCE"))
                if _mode_write(node, names) or _importer_state_access(node):
                    found.add((node.lineno, "RF24_MODE_WRITE"))
        return [_message(name, line, code) for line, code in sorted(found)]
    except (RecursionError, MemoryError):
        raise AssertionError(_message(name, code="RF24_PARSE")) from None


def _parts(name):
    # Invalid path bytes are never echoed. A valid, bounded tracked path is a location.
    _require(0 < len(name) <= 4096 and name.isprintable()
             and not any(char in name for char in "\\\0:"), None, "RF24_PATH")
    parts = name.split("/")
    _require(len(parts) <= 64 and all(part not in ("", ".", "..") for part in parts), None, "RF24_PATH")
    return parts


def _read_source(root, name, limit=MAX_SOURCE):
    parts = _parts(name)
    path = root
    try:
        for index, part in enumerate(parts):
            path = path / part
            info = path.lstat()
            reparse = getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
            _require(not stat.S_ISLNK(info.st_mode) and not reparse, name, "RF24_READ")
            _require(stat.S_ISDIR(info.st_mode) if index < len(parts) - 1 else stat.S_ISREG(info.st_mode),
                     name, "RF24_READ")
        _require(info.st_size <= limit, name, "RF24_SIZE")
        with path.open("rb") as stream:
            raw = stream.read(info.st_size + 1)
        _require(len(raw) <= limit, name, "RF24_SIZE")
        _require(len(raw) == info.st_size, name, "RF24_READ")
        return raw
    except OSError:
        raise AssertionError(_message(name, code="RF24_READ")) from None


def _git_environment():
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    env["LC_ALL"] = "C"
    return env


def _tracked_names(root):
    try:
        with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
            try:
                result = subprocess.run(
                    ["git", "-c", "core.fsmonitor=false", "ls-files", "--stage", "-z", "--",
                     ":(icase)tools", ":(icase)aegis_*", ":(icase)rules", ":(icase)skills"],
                    cwd=root, env=_git_environment(), stdout=output, stderr=errors, timeout=5, check=False,
                )
            except FileNotFoundError as error:
                if error.filename not in (None, "git") or not root.is_dir():
                    raise AssertionError(_message(code="RF24_GIT")) from None
                pytest.skip("RF24_GIT: git is unavailable; install git and rerun")
            _require(os.fstat(errors.fileno()).st_size <= MAX_ERRORS, None, "RF24_SIZE")
            _require(os.fstat(output.fileno()).st_size <= MAX_LIST, None, "RF24_SIZE")
            if result.returncode:
                errors.seek(0)
                lines = errors.read(MAX_ERRORS + 1).decode("utf-8", errors="replace").splitlines()
                line = next((line for line in lines if line.startswith(("fatal:", "error:"))), "")
                line = "".join(char if char.isprintable() else "?" for char in line)
                raise AssertionError(_message(code="RF24_GIT") + ("\n" + line if line else ""))
            output.seek(0)
            raw = output.read(MAX_LIST + 1)
        _require(len(raw) <= MAX_LIST and raw.count(b"\0") <= MAX_FILES, None, "RF24_SIZE")
        _require(not raw or raw.endswith(b"\0"), None, "RF24_GIT")
        names = []
        for entry in raw.split(b"\0")[:-1]:
            fields = entry.split(b"\t", 1)
            _require(len(fields) == 2, None, "RF24_GIT")
            name = os.fsdecode(fields[1])
            runtime_root = _parts(name)[0].lower()
            if not (runtime_root in RUNTIME_DIRS or runtime_root.startswith("aegis_")):
                continue
            metadata = fields[0].split()
            _require(len(metadata) == 3 and metadata[2] == b"0", None, "RF24_GIT")
            _require(metadata[0] != b"120000", name, "RF24_READ")
            _require(metadata[0] in (b"100644", b"100755"), None, "RF24_GIT")
            names.append(name)
        return sorted(set(names))
    except (OSError, subprocess.TimeoutExpired):
        raise AssertionError(_message(code="RF24_GIT")) from None


def _importer_violations(raw, name, signature):
    _require(len(raw) <= MAX_SOURCE, name, "RF24_SIZE")
    offsets = [offset for needle in NEEDLES for offset in [raw.find(needle)] if offset >= 0]
    if not offsets:
        return []
    line = raw.count(b"\n", 0, min(offsets)) + 1
    python = name.endswith(".py")
    if not python or name not in ADMITTED_IMPORTERS:
        action = None if python else "remove the mention; only Python importers can be admitted"
        return [_message(name, line, "RF24_MENTION", action=action)]
    return _violations(_parse(raw, name), name, signature)


def _runtime_violations(root):
    try:
        root = root.resolve()
    except (OSError, RuntimeError):
        raise AssertionError(_message("<checkout>", code="RF24_READ")) from None
    names = _tracked_names(root)  # Exactly one inventory, only during the test.
    _require(INDEX in names, INDEX, "RF24_SIGNATURE")
    candidates, used = {}, 0
    for name in names:
        raw = _read_source(root, name, min(MAX_SOURCE, MAX_TOTAL - used))
        used += len(raw)
        if name == INDEX or any(needle in raw for needle in NEEDLES):
            candidates[name] = raw
    tree = _parse(candidates.pop(INDEX), INDEX)
    signature = _mode_signature(tree)
    return (_violations(tree, INDEX, signature)
            + [message for name, raw in sorted(candidates.items())
               for message in _importer_violations(raw, name, signature)])


PROTECTED_HOOKS = ("__class__", "__getattribute__", "__getattr__", "__init__", "__new__", "__bases__")
_ABSENT_HOOK = object()
_TYPE_NAMESPACE = getattr_static(type, "__dict__")
_TYPE_BASES = getattr_static(type, "__bases__")
_MODULE_NAMESPACE = getattr_static(ModuleType, "__dict__")


def _hook_bindings(target):
    kind = type(target)
    bindings = [("__class__", kind)]
    if issubclass(kind, type):
        namespace = _TYPE_NAMESPACE.__get__(target)
        bindings.append(("__bases__", _TYPE_BASES.__get__(target)))
    elif issubclass(kind, ModuleType):
        namespace = _MODULE_NAMESPACE.__get__(target)
    else:
        # The index's existing __dict__ property provides a read-only snapshot.
        # Resolve that descriptor without calling the instance's lookup hooks.
        state = getattr_static(kind, "__dict__", None)
        namespace = {} if state is None else state.__get__(target)
    bindings.extend((name, namespace.get(name, _ABSENT_HOOK)) for name in PROTECTED_HOOKS)
    return bindings


def _require_clean_mailbox_hooks(baseline):
    changes = set()
    for label, target, expected in baseline:
        if type(target) is not expected[0][1]:
            changes.add(f"{label}.__class__")
            continue
        observed = _hook_bindings(target)
        changes.update(f"{label}.{name}" for (name, old), (_, new) in zip(expected, observed)
                       if new is not old)
    if changes:
        raise AssertionError("MB_MODE_HOOK: " + ", ".join(sorted(changes))) from None


@contextmanager
def _guard_mailbox_hook_baseline(baseline):
    _require_clean_mailbox_hooks(baseline)
    try:
        yield
    finally:
        _require_clean_mailbox_hooks(baseline)


def _capture_mailbox_hooks(targets):
    return tuple((label, target, tuple(_hook_bindings(target))) for label, target in targets)


def mailbox_hook_scope(*targets):
    """Compare changes against an explicit starting state in test-owned probes."""
    return _guard_mailbox_hook_baseline(_capture_mailbox_hooks(targets))


def _mailbox_hook_targets(load):
    # Package and script imports can create distinct modules and classes.
    targets = []
    for path in sorted(ADMITTED_IMPORTERS):
        stem = Path(path).stem
        for name in ("tools." + stem, stem):
            importer = load(name)
            targets.append((name, importer))
            if stem in SHADOW_READERS:
                targets.append((name + "._MailboxReader", importer._MailboxReader))
    for name in ("tools.hierarchy_mailbox_index", "hierarchy_mailbox_index"):
        index = load(name)
        targets.extend(((name, index), (name + ".MailboxIndex", index.MailboxIndex),
                        (name + "._IndexStorage", index._IndexStorage)))
    unique = {}
    for label, target in targets:
        unique.setdefault(id(target), (label, target))
    return tuple(unique.values())


# Capture trusted imports when this contract loads, before pytest fixtures run.
_CLEAN_MAILBOX_HOOKS = _capture_mailbox_hooks(_mailbox_hook_targets(importlib.import_module))


@contextmanager
def watch_mailbox_index_instance(index_type, mailbox, mode):
    # A clean index keeps the constructor's type and has no instance hooks.
    expected = (("__class__", index_type),) + tuple((name, _ABSENT_HOOK) for name in PROTECTED_HOOKS)
    index = index_type(mailbox, mode=mode)
    with _guard_mailbox_hook_baseline((("mailbox index instance", index, expected),)):
        yield index


@pytest.fixture(autouse=True)
def protect_mailbox_hook_runtime():
    """Watch the shared index and importer targets in the two mailbox suites."""
    with _guard_mailbox_hook_baseline(_CLEAN_MAILBOX_HOOKS):
        yield


@pytest.fixture
def shadow_signature():
    return _mode_signature(ast.parse(
        'class MailboxIndex:\n    def __init__(self, mailbox, *, mode="shadow"): pass\n'
    ))


def _pipeline_git(root, *args):
    subprocess.run(["git", *args], cwd=root, env=_git_environment(),
                   check=True, timeout=5, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


@pytest.fixture
def pipeline_repo(tmp_path):
    if shutil.which("git") is None:
        pytest.skip("RF24_GIT: git is unavailable; install git and rerun")
    (tmp_path / "tools").mkdir()
    shutil.copyfile(REPO / INDEX, tmp_path / INDEX)
    (tmp_path / "tools/probe.py").write_text("# tracked probe\n", encoding="utf-8")
    (tmp_path / "tools/irrelevant.py").write_text("invalid syntax (", encoding="utf-8")
    for args in [("init", "--quiet"), ("add", "--", "tools")]:
        _pipeline_git(tmp_path, *args)
    (tmp_path / "tools/untracked.py").write_text("MailboxIndex(", encoding="utf-8")
    return tmp_path


def test_round3_planted_shadow_adoption_refuses(pipeline_repo):
    (pipeline_repo / "tools/probe.py").write_text(
        'from tools.hierarchy_mailbox_index import MailboxIndex\n'
        'MailboxIndex(mailbox, mode="shadow")\n', encoding="utf-8",
    )
    findings = _runtime_violations(pipeline_repo)
    assert len(findings) == 1 and "tools/probe.py:1: RF24_MENTION:" in findings[0]


def test_tip_prefilters_once_with_clean_git_environment(monkeypatch):
    real_run, real_parse = subprocess.run, ast.parse
    calls, parsed, tracked = [], [], []
    real_tracked_names = _tracked_names
    for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_CONFIG_COUNT", "gIt_DIR"):
        monkeypatch.setenv(key, "RF24-untrusted-environment")

    def observed_run(*args, **kwargs):
        calls.append(args[0])
        assert not any(key.upper().startswith("GIT_") for key in kwargs["env"])
        return real_run(*args, **kwargs)

    def observed_parse(*args, **kwargs):
        parsed.append(kwargs.get("filename"))
        return real_parse(*args, **kwargs)

    def observed_tracked_names(root):
        names = real_tracked_names(root)
        tracked.extend(names)
        return names

    monkeypatch.setattr(subprocess, "run", observed_run)
    monkeypatch.setattr(ast, "parse", observed_parse)
    monkeypatch.setitem(globals(), "_tracked_names", observed_tracked_names)
    assert _runtime_violations(REPO) == []
    assert len(calls) == 1 and "ls-files" in calls[0]
    assert calls[0][-4:] == [":(icase)tools", ":(icase)aegis_*", ":(icase)rules", ":(icase)skills"]
    assert parsed == [INDEX] + sorted(ADMITTED_IMPORTERS.intersection(tracked))


def test_owner_admits_six_shadow_readers_and_refuses_unlisted_importer(shadow_signature):
    doctor = "tools/hierarchy_mailbox_doctor.py"
    assert ADMITTED_IMPORTERS == frozenset({doctor, *("tools/" + name + ".py" for name in SHADOW_READERS)})
    raw = b'from tools.hierarchy_mailbox_index import MailboxIndex\nMailboxIndex(mailbox, mode="shadow")\n'
    for path in sorted(ADMITTED_IMPORTERS):
        assert _importer_violations(raw, path, shadow_signature) == []
        assert _importer_violations(_read_source(REPO, path, MAX_SOURCE), path, shadow_signature) == []
        for mode in (b"indexed", b"other"):
            assert _importer_violations(raw.replace(b"shadow", mode), path, shadow_signature) == [
                _message(path, 2, "RF24_MODE")]
    second = "tools/second_reader.py"
    assert _importer_violations(raw, second, shadow_signature) == [_message(second, 1, "RF24_MENTION")]
    # New files may be untracked in a writer handoff. Check the admitted source
    # directly too; this remains a plain bounded read of our own repository.
    assert _importer_violations(_read_source(REPO, doctor, MAX_SOURCE), doctor, shadow_signature) == []


LOCKED_READER = '''class _MailboxReader:
    """Serialize reads and retain only the authority and the latest diagnostics."""

    def __init__(self, mailbox):
        self._mailbox = mailbox
        self._reader_lock = Lock()
        self._diagnostics = ([], None, [])

    def _read(self, read):
        with self._reader_lock:
            self._diagnostics = ([], None, [])
            index = MailboxIndex(self._mailbox, mode="shadow")
            try:
                return read(index)
            finally:
                self._diagnostics = deepcopy((index.last_divergence, index.last_reconciliation, index.content_changed))

    def messages(self):
        return self._read(lambda index: index.messages())

    def get(self, message_id):
        return self._read(lambda index: index.get(message_id))

    @property
    def mode(self):
        return "shadow"

    @property
    def last_divergence(self):
        with self._reader_lock:
            return deepcopy(self._diagnostics[0])

    @property
    def last_reconciliation(self):
        with self._reader_lock:
            return deepcopy(self._diagnostics[1])

    @property
    def content_changed(self):
        with self._reader_lock:
            return deepcopy(self._diagnostics[2])
'''

ROUTER_SHADOW_READER = '''class _MailboxReader:
    """Capture pinned history and collect diagnostics for an explicit shadow read."""
    mode = property(lambda self: "shadow")

    def __init__(self, mailbox):
        self._mailbox = mailbox
        self._reader_lock = threading.RLock()
        self._diagnostics = ([], None, [])

    def _observe(self, history, read_index):
        # _read holds _reader_lock throughout this comparison.
        try:
            operation = getattr(self._mailbox, "operation", None)
            guard = operation.path_guard if operation is not None else _operation_guard()
            with copy.copy(guard).active():
                authority = _shadow_mailbox(self._mailbox)
                authority.messages = lambda: dict(history)
                try:
                    index = MailboxIndex(authority, mode="shadow")
                    read_index(index)
                    divergence = index.last_divergence
                    self._diagnostics = copy.deepcopy((divergence, index.last_reconciliation, index.content_changed))
                finally:
                    del authority.messages
        except BaseException:
            self._diagnostics = ([{"kind": "mailbox_index_error", "text": "shadow index read failed"}], None, [])

    def _read(self, read_pinned, read_index):
        with self._reader_lock:
            self._diagnostics = ([], None, [])
            history = self._mailbox.messages()
            pinned = read_pinned(history)
            self._observe(history, read_index)
            return pinned

    def messages(self):
        return self._read(lambda history: history, lambda index: index.messages())

    def get(self, message_id):
        return self._read(lambda history: history.get(message_id), lambda index: index.get(message_id))

    @property
    def last_divergence(self):
        with self._reader_lock:
            return copy.deepcopy(self._diagnostics[0])

    @property
    def last_reconciliation(self):
        with self._reader_lock:
            return copy.deepcopy(self._diagnostics[1])

    @property
    def content_changed(self):
        with self._reader_lock:
            return copy.deepcopy(self._diagnostics[2])
'''


_READER_NAMES = frozenset({"MailboxIndex", "_MailboxReader", "mailbox_reader"})
# A row reviews Loads in one scope, or a binding with the listed origin and alias.
_REFERENCE_SITES = {
    "tools/hierarchy_mailbox_doctor.py": {("_index_report", "MailboxIndex"): 1},
    "tools/hierarchy_jobs.py": {
        ("<module>", "MailboxIndex", "hierarchy_mailbox_index.MailboxIndex", None): 1,
        ("_MailboxReader._read", "MailboxIndex"): 1,
        ("mailbox_reader", "_MailboxReader"): 1,
        ("check_dependency", "mailbox_reader"): 1,
        ("publish_receipt.attempt", "mailbox_reader"): 1,
        ("admit_requests", "mailbox_reader"): 1,
        ("resolve", "mailbox_reader"): 1,
        ("recovery_status", "mailbox_reader"): 1,
    },
    "tools/hierarchy_provision.py": {
        ("<module>", "MailboxIndex", "hierarchy_mailbox_index.MailboxIndex", None): 1,
        ("_MailboxReader._read", "MailboxIndex"): 1,
        ("mailbox_reader", "_MailboxReader"): 1,
        ("old_root_state", "mailbox_reader"): 1,
        ("carry", "mailbox_reader"): 1,
        ("carry_check", "mailbox_reader"): 1,
    },
    "tools/hierarchy_provider_recovery.py": {
        ("<module>", "MailboxIndex", "hierarchy_mailbox_index.MailboxIndex", None): 1,
        ("_MailboxReader._read", "MailboxIndex"): 1,
        ("mailbox_reader", "_MailboxReader"): 1,
        ("job_status", "mailbox_reader"): 1,
    },
    "tools/hierarchy_sweep.py": {
        ("<module>", "MailboxIndex", "hierarchy_mailbox_index.MailboxIndex", None): 1,
        ("_MailboxReader._read", "MailboxIndex"): 1,
        ("mailbox_reader", "_MailboxReader"): 1,
        ("summary_records", "mailbox_reader"): 1,
        ("fresh_summary", "mailbox_reader"): 1,
    },
    "tools/hierarchy_router.py": {
        ("<module>", "MailboxIndex", "hierarchy_mailbox_index.MailboxIndex", None): 1,
        ("_MailboxReader._observe", "MailboxIndex"): 1,
        ("mailbox_reader", "_MailboxReader"): 1,
        ("_replay_mailbox", "mailbox_reader"): 1,
    },
}


def _reference_scope(node, parents):
    scope = []
    while node in parents:
        node = parents[node]
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            scope.append(node.name)
        elif isinstance(node, ast.Lambda):
            scope.append("<lambda>")
    return ".".join(reversed(scope)) or "<module>"


def _reader_import_references(node, name, graph):
    """Inspect each declared binding before lexical lookup can hide its target."""
    base = ""
    if isinstance(node, ast.ImportFrom):
        probe = ast.ImportFrom(module=node.module, level=node.level, names=[ast.alias(name="__all__", asname=None)])
        base = import_bindings(probe, name)["__all__"].removesuffix("__all__")
    for alias in node.names:
        origin = base + alias.name
        if alias.name == "*" and graph is not None:
            symbols = {target.rpartition(".")[2] for target in graph.imported(node, name)}
            for namespace in graph.resolve(base.removesuffix(".")):
                for scope in graph.namespaces.get(namespace, ()):
                    symbols.update(scope.bound & _READER_NAMES)
        else:
            symbols = {alias.name.rpartition(".")[2], alias.asname}
            if graph is not None:
                symbols.update(target.rpartition(".")[2] for target in graph.resolve(origin))
        for symbol in sorted(symbols & _READER_NAMES):
            yield symbol, origin, alias.asname


def _check_reader_references(tree, name, names):
    """Count the origin reference even when the resulting value is passed or stored."""
    @cache
    def parent_map():
        return {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}

    expected = _REFERENCE_SITES.get(name, {})
    found = Counter()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for symbol, origin, alias in _reader_import_references(node, names.rel, names.import_graph):
                key = (_reference_scope(node, parent_map()), symbol, origin, alias)
                found[key] += 1
                if found[key] > expected.get(key, 0):
                    raise AssertionError(_message(name, node.lineno, "RF24_READER_OWNER",
                                                  action=f"unreviewed {symbol} import binding"))
            continue
        if not isinstance(node, (ast.Attribute, ast.Name)) or not isinstance(node.ctx, ast.Load):
            continue
        direct = node.id if isinstance(node, ast.Name) else node.attr
        targets = {target.rpartition(".")[2] for target in names.resolve(node)}
        for symbol in sorted((targets | {direct}) & _READER_NAMES):
            parents = parent_map()
            key = (_reference_scope(node, parents), symbol)
            found[key] += 1
            parent = parents.get(node)
            called = isinstance(parent, ast.Call) and parent.func is node
            if found[key] > expected.get(key, 0) or not called:
                raise AssertionError(_message(name, node.lineno, "RF24_READER_OWNER",
                                              action=f"unreviewed {symbol} reference"))
    _require(found == expected, name, "RF24_READER_OWNER")


def _reader_reference_inventory(root):
    trees, module_paths, remaining = {}, {}, MAX_TOTAL
    for name in _tracked_names(root):
        stem, _, suffix = name.rpartition(".")
        if suffix.lower() not in ("py", "pyw"):
            continue
        # Use canonical runtime roots and .py graph keys, retaining the index spelling for I/O.
        runtime_root, separator, module = stem.partition("/")
        module_path = (f"{runtime_root.lower()}/{module}" if separator else stem) + ".py"
        if module_path in trees:
            raise AssertionError(_message(name, code="RF24_PATH",
                                          action="give each tracked Python source a distinct module path"))
        raw = _read_source(root, name, min(remaining, MAX_SOURCE))
        remaining -= len(raw)
        trees[module_path] = _parse(raw, name)
        module_paths[name] = module_path
    _require(_REFERENCE_SITES.keys() <= module_paths.keys(), None, "RF24_READER_OWNER")
    try:
        graph = ImportGraph(trees)
        # Standalone tool entry points can import siblings by their short name.
        for name, scopes in tuple(graph.namespaces.items()):
            if name.startswith("tools.hierarchy_"):
                graph.namespaces[name.removeprefix("tools.")] = scopes
    except (RecursionError, MemoryError, ValueError):
        raise AssertionError(_message(code="RF24_PARSE")) from None
    for name, module_path in module_paths.items():
        try:
            _check_reader_references(trees[module_path], name, graph.names[module_path])
        except (RecursionError, MemoryError, ValueError):
            raise AssertionError(_message(name, code="RF24_PARSE")) from None


def test_reader_reference_inventory():
    _reader_reference_inventory(REPO)


@pytest.mark.parametrize("suffix", [".py", ".PY", ".pyw"], ids=["py", "uppercase-py", "pyw"])
@pytest.mark.parametrize("package,tracked_root", [
    ("tools", "tools"), ("tools", "tOols"),
    ("rules", "rules"), ("rules", "rUles"),
    ("skills", "skills"), ("skills", "sKills"),
    ("aegis_mcp", "aegis_mcp"), ("aegis_mcp", "aegis_mCp"),
], ids=["tools", "mixed-tools", "rules", "mixed-rules",
        "skills", "mixed-skills", "aegis-mcp", "mixed-aegis-mcp"])
def test_reader_reference_inventory_uses_tracked_transport_reexports(tmp_path, suffix, package, tracked_root):
    if shutil.which("git") is None:
        pytest.skip("RF24_GIT: git is unavailable; install git and rerun")
    for folder in ("tools", "aegis_cli"):
        (tmp_path / folder).mkdir()
    for name in (*_REFERENCE_SITES, INDEX):
        shutil.copyfile(REPO / name, tmp_path / name)

    consumer = "aegis_cli/consumer.py"
    consumer_source = f"import {package}.relay as relay\nDEFAULT = relay.factory\n"
    (tmp_path / consumer).write_text(consumer_source, encoding="utf-8")
    _pipeline_git(tmp_path, "init", "--quiet")
    _pipeline_git(tmp_path, "add", "--", "tools", consumer)

    relay = f"{tracked_root}/relay{suffix}"
    (tmp_path / tracked_root).mkdir(exist_ok=True)
    reexport = "from hierarchy_jobs import mailbox_reader as factory\n"
    (tmp_path / relay).write_text(reexport, encoding="utf-8")
    _reader_reference_inventory(tmp_path)

    # Stage the literal index path even when a checkout shares a directory across spellings.
    _pipeline_git(tmp_path, "-c", "core.ignoreCase=false", "update-index", "--add", "--", relay)
    with pytest.raises(AssertionError) as refusal:
        _reader_reference_inventory(tmp_path)
    assert str(refusal.value) == _message(consumer, 2, "RF24_READER_OWNER",
                                          action="unreviewed mailbox_reader reference")

    # The relay's own refusal keeps the exact spelling from the index.
    (tmp_path / consumer).write_text("# repaired consumer\n", encoding="utf-8")
    with pytest.raises(AssertionError) as refusal:
        _reader_reference_inventory(tmp_path)
    assert str(refusal.value) == _message(relay, 1, "RF24_READER_OWNER",
                                          action="unreviewed mailbox_reader import binding")

    # The separate text scan still admits the reviewed tools and flags plain mentions.
    assert _runtime_violations(tmp_path) == []
    (tmp_path / relay).write_text("# MailboxIndex\n", encoding="utf-8")
    action = None if suffix == ".py" else "remove the mention; only Python importers can be admitted"
    assert _runtime_violations(tmp_path) == [_message(relay, 1, "RF24_MENTION", action=action)]

    (tmp_path / relay).write_text("factory = None\n", encoding="utf-8")
    (tmp_path / consumer).write_text(consumer_source, encoding="utf-8")
    (tmp_path / ("tools/untracked" + suffix)).write_text(reexport, encoding="utf-8")
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(_reader_reference_inventory, tmp_path)
        second = pool.submit(_reader_reference_inventory, tmp_path)
        first.result(timeout=10)
        second.result(timeout=10)


@pytest.mark.parametrize("tracked_root", ["aegis_mcp", "Aegis_Mcp"], ids=["canonical-root", "mixed-root"])
def test_reader_reference_inventory_refuses_colliding_source_suffixes(tmp_path, tracked_root):
    if shutil.which("git") is None:
        pytest.skip("RF24_GIT: git is unavailable; install git and rerun")
    (tmp_path / "aegis_mcp").mkdir()
    (tmp_path / tracked_root).mkdir(exist_ok=True)
    original, collision = f"{tracked_root}/relay.py", "aegis_mcp/relay.pyw"
    (tmp_path / original).write_text("# relay\n", encoding="utf-8")
    (tmp_path / collision).write_text("# other relay\n", encoding="utf-8")
    _pipeline_git(tmp_path, "init", "--quiet")
    _pipeline_git(tmp_path, "-c", "core.ignoreCase=false", "update-index", "--add", "--", original, collision)

    with pytest.raises(AssertionError) as refusal:
        _reader_reference_inventory(tmp_path)
    assert str(refusal.value) == _message(collision, code="RF24_PATH",
                                          action="give each tracked Python source a distinct module path")


def _plant_reader_reference(raw, name, suffix):
    _require(len(raw) + len(suffix.encode("utf-8")) + 2 <= MAX_SOURCE, name, "RF24_SIZE")
    try:
        source = raw.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    except UnicodeError:
        raise AssertionError(_message(name, code="RF24_PARSE")) from None
    return source + "\n\n" + suffix


@pytest.mark.parametrize("newline", [b"\n", b"\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize("plant,symbol,marker", [
    ("def rogue(box, build=jobs.mailbox_reader): return build(box)", "mailbox_reader", "build="),
    ("def rogue(box): return functools.partial(jobs.mailbox_reader)(box)", "mailbox_reader", "partial("),
    ("def rogue(box, pool): return pool.submit(jobs.mailbox_reader, box).result()", "mailbox_reader", "submit("),
    ("def rogue(obj, box):\n    obj.build = jobs.mailbox_reader\n    return obj.build(box)", "mailbox_reader", "obj.build ="),
    ("def rogue(box):\n    (build,) = (jobs.mailbox_reader,)\n    return build(box)", "mailbox_reader", "(build,)"),
    ("class Rogue(jobs._MailboxReader): pass", "_MailboxReader", "class Rogue"),
    ("class Rogue:\n    readers = {'seed': jobs.mailbox_reader(box)}", "mailbox_reader", "readers ="),
])
def test_reader_reference_inventory_refuses_value_escapes(newline, plant, symbol, marker):
    name = "tools/hierarchy_mailbox_doctor.py"
    raw = _read_source(REPO, name).replace(b"\r\n", b"\n").replace(b"\n", newline)
    source = _plant_reader_reference(raw, name, "import hierarchy_jobs as jobs\nimport functools\n" + plant)
    line, = (number for number, text in enumerate(source.splitlines(), 1) if marker in text and "jobs." in text)
    tree = _parse(source.encode("utf-8"), name)
    with pytest.raises(AssertionError) as refusal:
        _check_reader_references(tree, name, ScopedNames(tree, name))
    assert str(refusal.value) == _message(name, line, "RF24_READER_OWNER", action=f"unreviewed {symbol} reference")


def test_reader_reference_inventory_follows_reexports_into_core():
    name = "aegis_core/probe.py"
    caller = ast.parse("import tools.relay as relay\nDEFAULT = relay.factory\n")
    relay = ast.parse("from tools.hierarchy_jobs import mailbox_reader as factory\n")
    graph = ImportGraph({name: caller, "tools/relay.py": relay})
    with pytest.raises(AssertionError) as refusal:
        _check_reader_references(caller, name, graph.names[name])
    assert str(refusal.value) == _message(name, 2, "RF24_READER_OWNER", action="unreviewed mailbox_reader reference")


@pytest.mark.parametrize("module,symbol", [
    ("hierarchy_mailbox_index", "MailboxIndex"),
    ("hierarchy_jobs", "_MailboxReader"),
    ("hierarchy_jobs", "mailbox_reader"),
], ids=["index", "reader", "factory"])
def test_reader_reference_inventory_refuses_class_import_bindings(module, symbol):
    name = "tools/hierarchy_mailbox_doctor.py"
    source = _plant_reader_reference(_read_source(REPO, name), name, f"""\
class Rogue:
    from tools.{module} import {symbol} as build

    def __init__(self, mailbox):
        self.reader = self.build(mailbox)

    def messages(self):
        return self.reader.messages()
""")
    tree = _parse(source.encode("utf-8"), name)
    line, = (node.lineno for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
             and any(alias.asname == "build" for alias in node.names))
    with pytest.raises(AssertionError) as refusal:
        _check_reader_references(tree, name, ScopedNames(tree, name))
    assert str(refusal.value) == _message(name, line, "RF24_READER_OWNER", action=f"unreviewed {symbol} import binding")


@pytest.mark.parametrize("source,symbol,line", [
    ("import tools.hierarchy_mailbox_index.MailboxIndex as build\n", "MailboxIndex", 1),
    ("def bind():\n    from .hierarchy_jobs import mailbox_reader as build\n", "mailbox_reader", 2),
    ("from .hierarchy_jobs import _MailboxReader as build, other as build\n", "_MailboxReader", 1),
    ("from .relay import factory as build\n", "mailbox_reader", 1),
    ("from .hierarchy_mailbox_index import *\n", "MailboxIndex", 1),
], ids=["dotted-import", "function-scope", "repeated-alias", "reexport", "wildcard"])
def test_reader_reference_inventory_refuses_unused_import_bindings(source, symbol, line):
    name = "tools/probe.py"
    caller = _parse(source, name)
    graph = ImportGraph({name: caller,
                         "tools/relay.py": _parse("from .hierarchy_jobs import mailbox_reader as factory\n", "tools/relay.py"),
                         INDEX: _parse("class MailboxIndex: pass\n", INDEX)})
    with pytest.raises(AssertionError) as refusal:
        _check_reader_references(caller, name, graph.names[name])
    assert str(refusal.value) == _message(name, line, "RF24_READER_OWNER", action=f"unreviewed {symbol} import binding")


def _index_classes():
    jobs = importlib.import_module("tools.hierarchy_jobs")
    index = importlib.import_module("tools.hierarchy_mailbox_index")
    return (jobs.MailboxIndex, index.MailboxIndex)


def _check_reader_state(facade, authority, indexes, captured_type, name):
    # Inspect instance members without acquiring a writable namespace or invoking descriptors.
    members = {field: getattr_static(facade, field) for field in dir(facade) if not field.startswith("__")}
    fields = members.keys() - set(dir(type(facade)))
    _require(members.get("_mailbox") is authority and fields == {"_mailbox", "_reader_lock", "_diagnostics"},
             name, "RF24_READER_CACHE")
    _require(not any(isinstance(value, (*indexes, captured_type)) and value is not authority
                     for value in members.values()), name, "RF24_READER_CACHE")


@pytest.mark.parametrize("owner", SHADOW_READERS)
@pytest.mark.parametrize("api", ["get", "messages"])
@pytest.mark.parametrize("authority_kind", ["plain", "captured"])
@pytest.mark.parametrize("history", ["present", "missing", "empty"])
def test_reader_discards_each_call_index(tmp_path, owner, api, authority_kind, history):
    """A retained facade owns no shadow state. Caching returned records is out of scope."""
    module = importlib.import_module("tools." + owner)
    captured = authority_kind == "captured"
    if captured or owner == "hierarchy_router":
        router = importlib.import_module("tools.hierarchy_router")
        if not router.shadow_descriptor_supported():
            pytest.skip("captured authority and router shadow reads require directory descriptors")
    from hierarchy_fresh_brief import _CapturedMailbox

    name = f"tools/{owner}.py"
    indexes = _index_classes()
    with construction_ledger(indexes) as ledger:
        mailbox = make_mailbox(tmp_path / "mailbox")
        if history != "empty":
            publish(mailbox, "other" if history == "missing" else "seed")
        records = mailbox.messages()
        authority = _CapturedMailbox(mailbox.root) if captured else mailbox
        reader = module.mailbox_reader(authority)
        _require(not ledger.entries, name, "RF24_READER_CACHE")
        _check_reader_state(reader, authority, indexes, _CapturedMailbox, name)
        call, args, expected = (reader.get, ("seed",), records.get("seed")) if api == "get" else (
            reader.messages, (), records)
        for number in (1, 2):
            assert call(*args) == expected
            _require(len(ledger.entries) == number, name, "RF24_READER_CACHE")
            _check_reader_state(reader, authority, indexes, _CapturedMailbox, name)
            findings = ledger.findings()
            assert not findings, "\n".join(_message(path, line, code) for code, (path, line) in findings)


def test_reader_ledger_restores_index_after_pinned_refusal(tmp_path):
    jobs = importlib.import_module("tools.hierarchy_jobs")
    indexes = _index_classes()
    originals = {cls: cls.__init__ for cls in indexes}
    with pytest.raises(ValueError, match="^fixture pinned refusal$"):
        with construction_ledger(indexes) as ledger:
            import hierarchy_mailbox as hm

            class RefusingMailbox(hm.Mailbox):
                def messages(self):
                    raise ValueError("fixture pinned refusal")

            mailbox = make_mailbox(tmp_path / "mailbox", RefusingMailbox)
            jobs.mailbox_reader(mailbox).messages()

    assert all(cls.__init__ is initialize for cls, initialize in originals.items())
    assert len(ledger.entries) == 1
    assert ledger.findings() == []


def test_reader_ledger_reports_non_owner(tmp_path):
    doctor = "tools/hierarchy_mailbox_doctor.py"
    namespace = {"build": _index_classes()[0]}
    source = "def read(mailbox): return build(mailbox, mode='shadow').messages()\n"
    exec(compile(source, str(REPO / doctor), "exec"), namespace)
    with construction_ledger(_index_classes()) as ledger:
        mailbox = make_mailbox(tmp_path / "mailbox")
        publish(mailbox)
        assert namespace["read"](mailbox) == mailbox.messages()
        assert ledger.findings() == [("RF24_READER_OWNER", (doctor, 1))]


def test_reader_ledger_recognizes_the_reviewed_doctor_site(tmp_path):
    doctor = importlib.import_module("tools.hierarchy_mailbox_doctor")
    if not doctor.descriptor_reads_supported():
        pytest.skip("doctor reads require directory descriptors and O_NOFOLLOW")
    name = "tools/hierarchy_mailbox_doctor.py"
    tree = _parse(_read_source(REPO, name), name)
    reports = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "_index_report"]
    _require(len(reports) == 1, name, "RF24_READER_OWNER")
    sites = [node.lineno for node in ast.walk(reports[0]) if isinstance(node, ast.Attribute) and node.attr == "MailboxIndex"]
    _require(len(sites) == 1, name, "RF24_READER_OWNER")
    with construction_ledger(_index_classes()) as ledger:
        mailbox = make_mailbox(tmp_path / "mailbox")
        publish(mailbox)
        result = doctor.inspect_mailbox(str(mailbox.root))
        assert result["healthy"] and result["index"] == {"status": "equal", "differences": []}
        assert len(ledger.entries) == 1
        assert ledger.findings(doctor_site=(name, sites[0])) == []


def _assert_fresh_reader_factory(tree, name):
    factories = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "mailbox_reader"]
    _require(len(factories) == 1, name, "RF24_READER_OWNER")
    factory = factories[0]
    if ast.get_docstring(factory) is not None:
        factory = copy(factory)
        factory.body = factory.body[1:]
    expected = ast.parse("def mailbox_reader(mailbox): return _MailboxReader(mailbox)").body[0]
    _require(ast.dump(factory) == ast.dump(expected), name, "RF24_READER_CACHE")


def _assert_reader_history(tree, reader):
    name = "tools/" + reader + ".py"
    _assert_fresh_reader_factory(tree, name)
    facades = [node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "_MailboxReader"]
    _require(len(facades) == 1, name, "RF24_SIGNATURE")
    facade = facades[0]
    _require(ast.dump(facade) == ast.dump(ast.parse(LOCKED_READER).body[0]), name, "RF24_SIGNATURE")
    owned = set(ast.walk(facade))
    delegated = [node for node in owned if isinstance(node, ast.Attribute) and node.attr in {"messages", "get"}]
    _require(sorted(node.attr for node in delegated) == ["get", "messages"], name, "RF24_SIGNATURE")
    names = ScopedNames(tree, name)
    lock_calls = [node for node in owned if isinstance(node, ast.Call) and _name(node.func, "Lock")]
    _require(len(lock_calls) == 1 and names.resolve(lock_calls[0].func) == {"threading.Lock"},
             name, "RF24_SIGNATURE")
    _require(not any(node not in owned and isinstance(node, ast.Attribute) and node.attr.startswith("_")
                     and not node.attr.startswith("__") for node in ast.walk(tree)), name, "RF24_SIGNATURE")
    reads = [node for node in ast.walk(tree) if node not in owned and isinstance(node, ast.Attribute) and
             (node.attr == "messages" or (node.attr == "get" and isinstance(node.value, ast.Call) and
              isinstance(node.value.func, ast.Name) and node.value.func.id == "mailbox_reader"))]
    assert len(reads) == SHADOW_READERS[reader]
    for node in reads:
        assert isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name)
        assert node.value.func.id == "mailbox_reader"


@pytest.mark.parametrize("reader", [name for name, reads in SHADOW_READERS.items() if reads])
def test_admitted_readers_route_all_explicit_history_reads_through_shadow(reader):
    tree = ast.parse(_read_source(REPO, "tools/" + reader + ".py", MAX_SOURCE))
    _assert_reader_history(tree, reader)


def _assert_router_pinned_history(tree):
    definitions = {node.name: node for node in tree.body if isinstance(node, (ast.ClassDef, ast.FunctionDef))}
    facade = set(ast.walk(definitions["_MailboxReader"]))
    factory = set(ast.walk(definitions["mailbox_reader"]))
    prior_delivery = set(ast.walk(definitions["prior_delivery"]))
    names = ScopedNames(tree, "tools/hierarchy_router.py")
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    outside_facade = [node for node in ast.walk(tree) if node not in facade]
    replay = {node for node in ast.walk(definitions["_replay_mailbox"])
              if _reference_scope(node, parents) == "_replay_mailbox"}
    history = [node for node in outside_facade if isinstance(node, ast.Attribute) and node.attr == "messages"]
    raw_reads = [node for node in history if node not in replay]
    assert len(raw_reads) == 1, "expected one raw router history read outside the facade"
    assert raw_reads[0] in prior_delivery and _name(raw_reads[0].value, "mailbox"), "raw read left prior_delivery"
    replay_reads = [node for node in history if node in replay]
    assert Counter(ast.dump(node.value) for node in replay_reads) == {
        ast.dump(ast.Name(id=name, ctx=ast.Load())): 1 for name in ("mailbox", "reader")
    }, "expected only the pinned and shadow history reads in replay"
    assert all(isinstance(parents[node], ast.Call) and parents[node].func is node for node in replay_reads), (
        "replay history reads must be direct calls")
    builders = [node for node in replay if _name(node, "mailbox_reader")]
    assert len(builders) == 1 and isinstance(parents[builders[0]], ast.Call) and parents[builders[0]].func is builders[0], (
        "expected one direct shadow reader call in replay")
    assert not any(_name(node, "mailbox_reader") or _name(node, "_shadow_mailbox") or _reference(node, names)
                   or (_name(node, "_MailboxReader") and node not in factory)
                   for node in outside_facade if node is not builders[0]), (
        "router authority can reach the shadow facade")

    entry_guard = ast.parse('if args.command == "replay": return _replay_command(args, extra)').body[0]
    entries = [node for node in definitions["main"].body if ast.dump(node) == ast.dump(entry_guard)]
    assert len(entries) == 1, "replay must enter through the explicit CLI command"
    for name, scope in (("_replay_command", "main"), ("_replay_mailbox", "_replay_command")):
        refs = [node for node in ast.walk(tree)
                if _name(node, name) or (isinstance(node, ast.Attribute) and node.attr == name)]
        assert len(refs) == 1, "router authority can reach replay"
        ref = refs[0]
        call = parents[ref]
        assert _name(ref, name) and isinstance(call, ast.Call) and call.func is ref, "router authority can reach replay"
        assert _reference_scope(ref, parents) == scope, "router authority can reach replay"
        if name == "_replay_command":
            assert parents[call] is entries[0].body[0], "router authority can reach replay"


def test_router_authority_reads_only_pinned_history():
    tree = ast.parse(_read_source(REPO, "tools/hierarchy_router.py", MAX_SOURCE))
    _assert_router_pinned_history(tree)


def test_router_shadow_state_is_call_local():
    name = "tools/hierarchy_router.py"
    tree = _parse(_read_source(REPO, name), name)
    facades = [node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "_MailboxReader"]
    _require(len(facades) == 1, name, "RF24_SIGNATURE")
    _require(ast.dump(facades[0]) == ast.dump(ast.parse(ROUTER_SHADOW_READER).body[0]), name, "RF24_SIGNATURE")
    _assert_fresh_reader_factory(tree, name)


def test_reader_factory_refuses_a_class_dict_with_its_reviewed_constructor():
    name = "tools/hierarchy_jobs.py"
    raw = _read_source(REPO, name).replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    source = _plant_reader_reference(raw, name, "")
    anchor = "    return _MailboxReader(mailbox)\n"
    assert source.count(anchor) == 1
    source = source.replace("\ndef mailbox_reader(", "\nclass ReaderCache:\n    readers = {}\n\n\ndef mailbox_reader(", 1)
    source = source.replace(anchor, "    return ReaderCache.readers.setdefault(mailbox, _MailboxReader(mailbox))\n", 1)
    tree = _parse(source, name)
    _check_reader_references(tree, name, ScopedNames(tree, name))
    with pytest.raises(AssertionError) as refusal:
        _assert_fresh_reader_factory(tree, name)
    assert str(refusal.value) == _message(name, code="RF24_READER_CACHE")


@pytest.mark.parametrize("target, extra, refusal", [
    pytest.param("row_view", "mailbox.messages()", "expected one raw router history read outside the facade",
                 id="mailbox.messages()-expected one raw router history read outside the facade"),
    pytest.param("row_view", "mailbox_reader(mailbox).get(identifier)", "router authority can reach the shadow facade",
                 id="mailbox_reader(mailbox).get(identifier)-router authority can reach the shadow facade"),
    pytest.param("_replay_mailbox", "mailbox_reader(mailbox)", "expected one direct shadow reader call in replay",
                 id="second-replay-reader"),
    pytest.param("_replay_mailbox", "mailbox.messages()", "expected only the pinned and shadow history reads in replay",
                 id="extra-replay-read"),
    pytest.param("prior_delivery", "_replay_mailbox(mailbox)", "router authority can reach replay",
                 id="replay-from-prior-delivery"),
    pytest.param("row_view", "_replay_mailbox(mailbox)", "router authority can reach replay",
                 id="replay-from-decision"),
    pytest.param("row_view", "_replay_command(args, extra)", "router authority can reach replay",
                 id="replay-command-from-decision"),
])
def test_router_pinned_history_contract_refuses_extra_row_reads(target, extra, refusal):
    tree = ast.parse("class _MailboxReader: pass\n"
                     "def mailbox_reader(mailbox): return _MailboxReader(mailbox)\n"
                     "def prior_delivery(mailbox, identifier): return mailbox.messages().get(identifier)\n"
                     "def row_view(mailbox, identifier): pass\n"
                     "def _replay_mailbox(mailbox):\n"
                     "    mailbox.messages()\n"
                     "    reader = mailbox_reader(mailbox)\n"
                     "    reader.messages()\n"
                     "def _replay_command(args, extra): return _replay_mailbox(args.mailbox)\n"
                     "def main(args, extra):\n"
                     "    if args.command == 'replay': return _replay_command(args, extra)\n")
    _assert_router_pinned_history(tree)
    function = next(node for node in tree.body if node.name == target)
    function.body[0:0] = ast.parse(extra).body
    with pytest.raises(AssertionError, match=refusal):
        _assert_router_pinned_history(tree)


def test_router_shadow_refuses_unsupported_descriptors(tmp_path, monkeypatch):
    module = importlib.import_module("tools.hierarchy_router")
    history = {"known": {"message": {"body": "pinned fixture"}}}
    mailbox = SimpleNamespace(root=tmp_path, messages=lambda: history)
    calls = []

    def index(*args, **kwargs):
        calls.append(True)
        raise AssertionError("index ran without a descriptor adapter")

    monkeypatch.setattr("tools.hierarchy_router.shadow_descriptor_supported", lambda: False)
    monkeypatch.setattr("tools.hierarchy_router.MailboxIndex", index)
    reader = module.mailbox_reader(mailbox)
    assert reader.messages() == history
    assert reader.get("known") == history["known"]
    assert reader.get(None) is None
    assert calls == []
    assert reader.last_divergence == [{"kind": "mailbox_index_error", "text": "shadow index read failed"}]


@pytest.mark.parametrize("mutation", [
    "read_unlocked", "diagnostics_unlocked",
    "raw_index_escape", "extra_outer_read", "wrong_lock", "private_attribute",
])
def test_reader_facade_guard_refuses_unlocked_or_bypassed_reads(mutation):
    source = ("from threading import Lock\n" + LOCKED_READER
              + "\ndef mailbox_reader(mailbox):\n    return _MailboxReader(mailbox)\n"
              + "mailbox_reader(mb).messages()\n" * 5)
    tree = ast.parse(source)
    _assert_reader_history(tree, "hierarchy_jobs")
    if mutation.endswith("_unlocked"):
        method_name = "_read" if mutation == "read_unlocked" else "last_divergence"
        method = next(node for node in ast.walk(tree.body[1])
                      if isinstance(node, ast.FunctionDef) and node.name == method_name)
        method.body[0:1] = method.body[0].body
    elif mutation == "wrong_lock":
        tree = ast.parse(source.replace("from threading import Lock", "from contextlib import nullcontext as Lock"))
    elif mutation == "raw_index_escape":
        method = next(node for node in ast.walk(tree.body[1])
                      if isinstance(node, ast.FunctionDef) and node.name == "_read")
        method.body[0].body[-1].body[0].value = ast.Name(id="index", ctx=ast.Load())
    else:
        extra = {"private_attribute": "facade._lock",
                 "extra_outer_read": "mailbox_reader(mb).messages()"}[mutation]
        tree.body.extend(ast.parse(extra).body)
    with pytest.raises(AssertionError):
        _assert_reader_history(tree, "hierarchy_jobs")


@pytest.mark.parametrize("reader", SHADOW_READERS)
@pytest.mark.parametrize("api", ["messages", "get", "missing"])
@pytest.mark.parametrize("scenario", ["healthy", "concurrent_publish", "concurrent_rewrite", "refusal_retry", "unsupported"])
def test_admitted_shadow_readers_preserve_pinned_outcomes(tmp_path, monkeypatch, reader, api, scenario):
    module = importlib.import_module("tools." + reader)
    import hierarchy_mailbox as hm
    if reader == "hierarchy_router" and scenario == "concurrent_publish" and not module.shadow_descriptor_supported():
        pytest.skip("router match diagnostics require directory descriptors")

    class InterleavedMailbox(hm.Mailbox):
        before_read = None
        after_read = None
        first_read = None
        read_depth = 0

        def messages(self):
            self.read_depth += 1
            try:
                if self.before_read is not None:
                    self.before_read()
                result = super().messages()
                if self.read_depth == 1 and self.first_read is None:
                    self.first_read = result
                    if self.after_read is not None:
                        self.after_read()
                return result
            finally:
                self.read_depth -= 1

    mailbox = make_mailbox(tmp_path / "mailbox", InterleavedMailbox)
    publish(mailbox, body="pinned body")
    mailbox.first_read = None
    pinned = super(InterleavedMailbox, mailbox).messages
    if reader == "hierarchy_router":
        live_pinned = pinned

        def pinned():
            # The router's ruling compares its first pinned snapshot, before
            # shadow reads can observe a later concurrent filesystem change.
            return mailbox.first_read if mailbox.first_read is not None else live_pinned()
    index = module.mailbox_reader(mailbox)
    assert index.mode == "shadow"
    identifier = "absent" if api == "missing" else "seed"

    def read():
        if reader == "hierarchy_router":
            mailbox.first_read = None
        return index.messages() if api == "messages" else index.get(identifier)

    if scenario == "unsupported":
        monkeypatch.setattr("hierarchy_mailbox_index._checked_reads_supported", lambda: False)
    elif scenario == "concurrent_publish":
        publications = []

        def publish_before_pinned_read():
            if not publications:
                publications.append(True)
                publish(mailbox, "late", body="pinned body")

        mailbox.before_read = publish_before_pinned_read
    elif scenario == "concurrent_rewrite":
        path = Path(pinned()["seed"]["path"])
        original = path.read_bytes()
        rewrites = []

        def rewrite_before_pinned_read():
            rewrites.append(True)
            path.write_bytes(original.replace(b"pinned body", ("concurrent body %d" % len(rewrites)).encode("ascii")))

        if reader == "hierarchy_router":
            mailbox.after_read = rewrite_before_pinned_read
        else:
            mailbox.before_read = rewrite_before_pinned_read
    elif scenario == "refusal_retry":
        path = Path(pinned()["seed"]["path"])
        original = path.read_bytes()
        path.write_bytes(b"malformed mailbox record")
        with pytest.raises(ValueError) as expected:
            pinned()
        with pytest.raises(type(expected.value)) as actual:
            read()
        assert str(actual.value) == str(expected.value)
        path.write_bytes(original)
    result = read()
    expected = pinned()
    assert result == (expected if api == "messages" else expected.get(identifier))
    if scenario == "concurrent_rewrite" and api != "missing":
        assert index.last_divergence
    elif scenario == "concurrent_publish":
        assert index.last_divergence == []
    # Repeated reads also see the canonical result after refusal or divergence.
    result = read()
    expected = pinned()
    assert result == (expected if api == "messages" else expected.get(identifier))


def _symlink(target, link, directory=False):
    try:
        link.symlink_to(target, target_is_directory=directory)
    except NotImplementedError:
        pytest.skip("symlink creation is unavailable")
    except OSError as error:
        if os.name == "nt" and getattr(error, "winerror", None) in (50, 1314):
            pytest.skip("symlink creation needs Windows privileges or filesystem support")
        raise


@pytest.mark.parametrize("winerror", [None, 50, 1314], ids=["no-symlinks", "windows-filesystem", "windows-privileges"])
def test_unsupported_symlinks_skip(tmp_path, monkeypatch, winerror):
    target, link = tmp_path / "target", tmp_path / "link"

    def unsupported(*args, **kwargs):
        if winerror is None:
            raise NotImplementedError("untrusted detail")
        error = OSError("untrusted detail")
        error.winerror = winerror
        raise error

    with pytest.raises(pytest.skip.Exception) as error:
        with monkeypatch.context() as patch:
            patch.setattr(Path, "symlink_to", unsupported)
            if winerror is not None:
                patch.setattr(os, "name", "nt")
            _symlink(target, link)
    expected = ("symlink creation is unavailable" if winerror is None else
                "symlink creation needs Windows privileges or filesystem support")
    assert str(error.value) == expected


def test_tracked_symlink_refuses_through_pipeline(pipeline_repo):
    probe = pipeline_repo / "tools/probe.py"
    outside = pipeline_repo.parent / "outside.py"
    outside.write_text("MailboxIndex", encoding="utf-8")
    probe.unlink()
    _symlink(outside, probe)
    subprocess.run(["git", "add", "--", "tools/probe.py"], cwd=pipeline_repo,
                   env=_git_environment(), check=True, timeout=5,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with pytest.raises(AssertionError) as error:
        _runtime_violations(pipeline_repo)
    assert str(error.value) == _message("tools/probe.py", code="RF24_READ")


@pytest.mark.parametrize("source,line", [
    pytest.param('class Factory:\n    from tools.hierarchy_mailbox_index import MailboxIndex as Build\nFactory.Build(mb)', 2, id='class-alias'),
    pytest.param('import tools.hierarchy_mailbox_index as idx\ndef build(mb):\n    return idx.MailboxIndex(mb)', 1, id='factory'),
    pytest.param('from hierarchy_mailbox_index import MailboxIndex as Export', 1, id='script-reexport'),
    pytest.param('from tools.hierarchy_mailbox_index import MailboxIndex\nBuild = MailboxIndex', 1, id='assignment-alias'),
    pytest.param('from tools.hierarchy_mailbox_index import MailboxIndex\npartial(MailboxIndex, mode="indexed")', 1, id='partial'),
    pytest.param('consume(MailboxIndex)', 1, id='callback'),
    pytest.param('class Derived(MailboxIndex): pass', 1, id='subclass'),
    pytest.param('idx = MailboxIndex(mb, mode="shadow"); idx.mode = config["mode"]', 1, id='mode-write'),
    pytest.param('# hierarchy_mailbox_index', 1, id='module-needle-comment'),
    pytest.param('MailboxIndex(', 1, id='malformed-mention'),
])
def test_unadmitted_mention_classes_refuse(source, line, shadow_signature):
    assert _importer_violations(source.encode(), "tools/probe.py", shadow_signature) == [
        _message("tools/probe.py", line, "RF24_MENTION")
    ]


@pytest.mark.parametrize("sources,refused", [
    ({"tools/probe.py": 'idx = MailboxIndex(mailbox); idx.__init__(mailbox, mode="indexed")'},
     "tools/probe.py"),
    ({"tools/hierarchy_mailbox_pager.py": 'from hierarchy_mailbox_index import MailboxIndex as Index',
      "tools/consumer.py": 'from hierarchy_mailbox_pager import Index\nIndex(mailbox, mode="indexed")'},
     "tools/hierarchy_mailbox_pager.py"),
    ({"tools/probe.py": 'idx = MailboxIndex(mailbox); idx.__dict__.update(mode="indexed")'},
     "tools/probe.py"),
    ({"tools/probe.py": 'from tools.hierarchy_mailbox_index import MailboxIndex as Index\n'
                        'class Holder: Index = Index(mailbox, mode="indexed")'}, "tools/probe.py"),
], ids=["argon1-reinitialization", "argon2-bare-reexport-pair", "argon3-dict-update", "argon4-class-body"])
def test_argon0708_inputs_refuse_unadmitted(sources, refused, shadow_signature):
    assert ADMITTED_IMPORTERS.isdisjoint(sources)
    findings = [message for name, source in sources.items()
                for message in _importer_violations(source.encode(), name, shadow_signature)]
    assert findings == [_message(refused, 1, "RF24_MENTION")]


def test_mentions_in_every_runtime_location_refuse(shadow_signature):
    for name in ("tools/probe.py", "aegis_core/probe.py", "aegis_cli/probe.py", "aegis_mcp/probe.py",
                 "aegis_sdk/probe.py", "rules/probe.py", "skills/probe.py", "skills/probe/SKILL.md"):
        assert _importer_violations(b"MailboxIndex", name, shadow_signature) == [
            _message(name, 1, "RF24_MENTION", action=None if name.endswith(".py") else
                     "remove the mention; only Python importers can be admitted")
        ]


def test_irrelevant_bytes_are_not_parsed(shadow_signature):
    assert _importer_violations(b"invalid syntax without an index mention (", "tools/probe.py",
                                shadow_signature) == []


@pytest.mark.parametrize("prefix,callee", [
    ("", "MailboxIndex"),
    ("from tools.hierarchy_mailbox_index import MailboxIndex as X\n", "X"),
    ("from .hierarchy_mailbox_index import MailboxIndex as X\n", "X"),
    ("import tools.hierarchy_mailbox_index as idx\n", "idx.MailboxIndex"),
    ("from tools import hierarchy_mailbox_index as idx\n", "idx.MailboxIndex"),
    ("import tools.hierarchy_mailbox_index\n", "tools.hierarchy_mailbox_index.MailboxIndex"),
])
def test_admitted_import_spellings_remain_checked(prefix, callee, shadow_signature):
    for mode, allowed in [("'shadow'", True), ("'indexed'", False)]:
        tree = ast.parse(f"{prefix}{callee}(mailbox, mode={mode})")
        line = 2 if prefix else 1
        assert _violations(tree, "tools/probe.py", shadow_signature) == (
            [] if allowed else [_message("tools/probe.py", line)]
        )


@pytest.mark.parametrize("arguments,allowed", [
    ("mailbox, mode='shadow'", True), ("mailbox", False),
    ("mailbox, mode=choice", False), ("mailbox, mode=self.mode", False),
    ("*args, mode='shadow'", False), ("mailbox, **options", False),
    ("mailbox, 'shadow'", False),
    ("mailbox, mode='shadow', mode='shadow'", False),
])
def test_admitted_constructions_require_explicit_literal_shadow(arguments, allowed, shadow_signature):
    findings = _violations(ast.parse(f"MailboxIndex({arguments})"), "tools/probe.py", shadow_signature)
    assert findings == ([] if allowed else [_message("tools/probe.py", 1)])


def test_admitted_importer_routes_through_ast(monkeypatch, shadow_signature):
    monkeypatch.setitem(globals(), "ADMITTED_IMPORTERS", frozenset({"tools/probe.py"}))
    assert _importer_violations(b'MailboxIndex(mb, mode="shadow")', "tools/probe.py", shadow_signature) == []
    assert _importer_violations(b'MailboxIndex(mb, mode="indexed")', "tools/probe.py", shadow_signature) == [
        _message("tools/probe.py", 1)
    ]
    assert _importer_violations(b"MailboxIndex(", "tools/unadmitted.py", shadow_signature) == [
        _message("tools/unadmitted.py", 1, "RF24_MENTION")
    ]


@pytest.mark.parametrize("source,code", [
    ('Build = MailboxIndex', "RF24_REFERENCE"),
    ('from hierarchy_mailbox_index import *', "RF24_REFERENCE"),
    ('idx.mode = "shadow"', "RF24_MODE_WRITE"),
    ('del idx.mode', "RF24_MODE_WRITE"),
    ('setattr(idx, "mode", "shadow")', "RF24_MODE_WRITE"),
    ('from builtins import setattr as put\nput(idx, "mode", choice)', "RF24_MODE_WRITE"),
    ('idx.__setattr__("mode", choice)', "RF24_MODE_WRITE"),
    ('setattr(idx, attribute, choice)', "RF24_MODE_WRITE"),
    ('idx.__dict__["mode"] = choice', "RF24_MODE_WRITE"),
])
def test_admitted_references_and_mode_mutations_refuse(source, code, shadow_signature):
    findings = _violations(ast.parse(source), "tools/probe.py", shadow_signature)
    assert findings == [_message("tools/probe.py", source.count("\n") + 1, code)]


def test_admitted_imports_reads_and_unrelated_attributes_are_allowed(shadow_signature):
    tree = ast.parse('from tools.hierarchy_mailbox_index import MailboxIndex\n'
                     'idx = MailboxIndex(mb, mode="shadow")\n'
                     'print(idx.mode)\nsetattr(idx, "other", "indexed")')
    assert _violations(tree, "tools/probe.py", shadow_signature) == []


@pytest.mark.parametrize("source", [
    "pass", "class Other: pass",
    'class MailboxIndex:\n    def __init__(self, mailbox): pass',
    'class MailboxIndex:\n    def __init__(self, mailbox, *, mode="indexed"): pass',
    'class MailboxIndex:\n    def __init__(self, mailbox, *, mode=CONFIG): pass',
    'class MailboxIndex:\n    def __init__(self, mailbox, *, mode): pass',
    'class MailboxIndex:\n    def __init__(self, mailbox, *, mode="shadow"): pass\n'
    '    def __init__(self, mailbox, *, mode="shadow"): pass',
])
def test_changed_signature_refuses(source):
    with pytest.raises(AssertionError) as error:
        _mode_signature(ast.parse(source))
    assert str(error.value) == _message(INDEX, code="RF24_SIGNATURE")


def test_positional_mode_is_checked_against_the_signature():
    signature = _mode_signature(ast.parse(
        'class MailboxIndex:\n    def __init__(self, mailbox, mode="shadow"): pass'
    ))
    assert _violations(ast.parse('MailboxIndex(mb, "shadow")'), "tools/probe.py", signature) == []
    assert _violations(ast.parse('MailboxIndex(mb, "indexed")'), "tools/probe.py", signature) == [
        _message("tools/probe.py", 1)
    ]


@pytest.mark.parametrize("body", [
    "self.mode = mode", "self.mailbox, self.mode = mailbox, mode",
    ])
def test_index_old_mutable_parameter_stores_refuse(body, shadow_signature):
    tree = ast.parse('class MailboxIndex:\n    def __init__(self, mailbox, *, mode="shadow"):\n        ' + body)
    findings = _violations(tree, INDEX, shadow_signature)
    assert findings and all("RF24_SIGNATURE:" in message for message in findings)


@pytest.mark.parametrize("locationless", [False, True], ids=["native-alias", "locationless-alias"])
def test_initializer_alias_without_location_refuses(shadow_signature, monkeypatch, locationless):
    if locationless:
        real_parse = ast.parse

        def parse_without_alias_locations(*args, **kwargs):
            parsed = real_parse(*args, **kwargs)
            for node in ast.walk(parsed):
                if isinstance(node, ast.alias) and hasattr(node, "lineno"):
                    del node.lineno
            return parsed

        monkeypatch.setattr(ast, "parse", parse_without_alias_locations)
    tree = ast.parse(_index_source(initializer='import settings as mode\nself.mailbox = mailbox'))
    init = next(node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name == "__init__")
    alias = next(node for node in ast.walk(init) if isinstance(node, ast.alias))
    if hasattr(alias, "lineno"):
        del alias.lineno  # Python 3.9 aliases already lack this attribute.
    assert _violations(tree, INDEX, shadow_signature) == [_message(INDEX, init.lineno, "RF24_SIGNATURE")]


@pytest.mark.parametrize("raw,code", [
    (b"MailboxIndex(", "RF24_PARSE"),
    (b"\xff", "RF24_PARSE"),
    (b"x" * (MAX_SOURCE + 1), "RF24_SIZE"),
], ids=["syntax", "encoding", "size"])
def test_parse_refusals_have_fixed_actions(raw, code):
    with pytest.raises(AssertionError) as error:
        _parse(raw, "tools/probe.py")
    assert str(error.value) == _message("tools/probe.py", code=code)


@pytest.mark.parametrize("kind", ["missing", "size", "budget", "directory"])
def test_read_refusals_have_fixed_actions(tmp_path, kind):
    probe = tmp_path / "probe.py"
    if kind in ("size", "budget"):
        probe.write_bytes(b"x" * (MAX_SOURCE + 1) if kind == "size" else b"four")
    elif kind == "directory":
        probe.mkdir()
    with pytest.raises(AssertionError) as error:
        _read_source(tmp_path, "probe.py", limit=3 if kind == "budget" else MAX_SOURCE)
    code = "RF24_SIZE" if kind in ("size", "budget") else "RF24_READ"
    assert str(error.value) == _message("probe.py", code=code)


def test_read_refuses_directory_symlink(tmp_path):
    actual = tmp_path / "actual"
    actual.mkdir()
    (actual / "probe.py").write_text("pass", encoding="utf-8")
    _symlink(actual, tmp_path / "linked", directory=True)
    with pytest.raises(AssertionError) as error:
        _read_source(tmp_path, "linked/probe.py")
    assert str(error.value) == _message("linked/probe.py", code="RF24_READ")


@pytest.mark.parametrize("name", ["", "../secret", "/absolute", "a//b", "a/./b", "a\\b",
                                "C:secret", "secret\nsource", "a" * 4097, "/".join(["a"] * 65)],
                         ids=["empty", "parent", "absolute", "empty-part", "dot", "backslash",
                              "drive", "control", "length", "depth"])
def test_invalid_paths_do_not_echo_input(name):
    with pytest.raises(AssertionError) as error:
        _parts(name)
    assert str(error.value) == _message(code="RF24_PATH")


@pytest.mark.parametrize("kind,code", [
    ("timeout", "RF24_GIT"), ("os-error", "RF24_GIT"),
    ("non-checkout", "RF24_GIT"), ("dubious", "RF24_GIT"),
    ("exit", "RF24_GIT"), ("list-size", "RF24_SIZE"), ("stderr-size", "RF24_SIZE"),
    ("count", "RF24_SIZE"), ("no-terminator", "RF24_GIT"), ("no-tab", "RF24_GIT"),
    ("bad-stage", "RF24_GIT"), ("bad-mode", "RF24_GIT"), ("symlink", "RF24_READ"),
    ("bad-path", "RF24_PATH"),
])
def test_git_refusals_have_fixed_actions_and_no_path_guess(tmp_path, monkeypatch, kind, code):
    line = {
        "non-checkout": b"fatal: not a git repository (or any parent)\n",
        "dubious": b"fatal: detected dubious ownership in repository at 'fixture'\n",
    }.get(kind, b"")
    record = b"100644 " + b"a" * 40 + b" 0\ttools/probe.py\0"

    def run(*args, **kwargs):
        if kind == "timeout":
            raise subprocess.TimeoutExpired("untrusted detail", 5)
        if kind == "os-error":
            raise OSError("untrusted detail")
        if kind == "list-size":
            kwargs["stdout"].truncate(MAX_LIST + 1)
        elif kind == "stderr-size":
            kwargs["stderr"].truncate(MAX_ERRORS + 1)
        else:
            raw = {
                "count": b"x\0" * (MAX_FILES + 1),
                "no-terminator": record[:-1],
                "no-tab": b"missing-fields\0",
                "bad-stage": record.replace(b" 0\t", b" 1\t"),
                "bad-mode": record.replace(b"100644", b"160000"),
                "symlink": record.replace(b"100644", b"120000"),
                "bad-path": record.replace(b"tools/probe.py", b"tools/../untrusted"),
            }.get(kind, record)
            kwargs["stdout"].write(raw)
        kwargs["stderr"].write(line)
        return subprocess.CompletedProcess(args[0], 128 if kind in ("non-checkout", "dubious", "exit") else 0)

    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(AssertionError) as error:
        _tracked_names(tmp_path)
    expected = _message("tools/probe.py" if kind == "symlink" else None, code=code)
    assert str(error.value) == expected + ("\n" + line.decode().rstrip("\n") if line else "")


def test_missing_git_skips_with_reason(tmp_path, monkeypatch):
    def missing(*args, **kwargs):
        raise FileNotFoundError("untrusted detail")

    monkeypatch.setattr(subprocess, "run", missing)
    with pytest.raises(pytest.skip.Exception) as error:
        _tracked_names(tmp_path)
    assert str(error.value) == "RF24_GIT: git is unavailable; install git and rerun"


def test_git_inventory_includes_shipped_rules_skills_and_non_python_files(tmp_path, monkeypatch):
    names = ["tools/probe.py", INDEX, "aegis_core/probe.py", "rules/probe.py",
             "skills/probe.py", "skills/probe/SKILL.md"]
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        for name in names:
            kwargs["stdout"].write(b"100644 " + b"a" * 40 + b" 0\t" + name.encode() + b"\0")
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(subprocess, "run", run)
    assert _tracked_names(tmp_path) == sorted(names)
    assert len(calls) == 1 and calls[0][-4:] == [
        ":(icase)tools", ":(icase)aegis_*", ":(icase)rules", ":(icase)skills"]

def _index_source(body="", initializer="self.mailbox = mailbox", decorator=""):
    source = _GUARD_CONTEXT_SOURCE + _MODE_GUARD_SOURCE.replace(
        "        self.mailbox = mailbox\n",
        "\n".join("        " + line for line in initializer.splitlines()) + "\n")
    if decorator:
        source = source.replace("    def __init__", "    " + decorator + "\n    def __init__")
    return source + body


def test_index_reviewed_runtime_guard_is_allowed(shadow_signature):
    assert _violations(ast.parse(_index_source()), INDEX, shadow_signature) == []


def test_runtime_scope_refuses_index_and_importer_hooks():
    index_module = importlib.import_module("tools.hierarchy_mailbox_index")

    class Index(index_module.MailboxIndex):
        pass

    index = Index(object())
    importer = ModuleType("mailbox_importer_probe")

    def install_index():
        Index.__getattr__ = lambda self, name: "installed"
        assert index.probe == "installed"

    def install_importer():
        importer.__getattr__ = lambda name: "installed"
        assert importer.probe == "installed"

    results = []
    for label, target, install in (("mailbox index", Index, install_index),
                                   ("mailbox importer", importer, install_importer)):
        try:
            with mailbox_hook_scope((label, target)):
                install()
        except AssertionError as refused:
            results.append(str(refused))
        else:
            results.append("no runtime refusal for " + label)
    assert results == ["MB_MODE_HOOK: mailbox index.__getattr__",
                       "MB_MODE_HOOK: mailbox importer.__getattr__"]
    with pytest.raises(AssertionError, match=r"^MB_MODE_HOOK: mailbox index\.__getattr__$"):
        with mailbox_hook_scope(("mailbox index", Index)):
            del Index.__getattr__
    with pytest.raises(AssertionError, match=r"^MB_MODE_HOOK: mailbox importer\.__getattr__$"):
        with mailbox_hook_scope(("mailbox importer", importer)):
            del importer.__getattr__
    with mailbox_hook_scope(("mailbox index", Index), ("mailbox importer", importer)):
        assert index.mode == "shadow" and importer.__name__ == "mailbox_importer_probe"


@pytest.fixture(params=["mailbox index", "mailbox importer"])
def owned_hook_target(request):
    label = request.param
    if label == "mailbox index":
        root = importlib.import_module("tools.hierarchy_mailbox_index").MailboxIndex
        argument = object()
    else:
        root = ModuleType
        argument = "mailbox_importer_probe"

    class Base(root):
        pass

    class AlternateBase(root):
        pass

    class Target(Base):
        pass

    class Alternate(Target):
        pass

    return label, Target, Target(argument), Alternate, AlternateBase


def _install_with_set_name(target, name, value):
    class Installer:
        def __set_name__(self, owner, attribute):
            setattr(target, name, value)

    class Trigger:
        install = Installer()


@pytest.mark.parametrize("hook", ["__getattribute__", "__getattr__", "__init__", "__new__"])
@pytest.mark.parametrize("write,erase,class_target", [
    (setattr, delattr, False),
    (setattr, delattr, True),
    (object.__setattr__, object.__delattr__, False),
    (type.__setattr__, type.__delattr__, True),
    (_install_with_set_name, delattr, False),
    (_install_with_set_name, delattr, True),
], ids=["builtin-instance", "builtin-class", "object", "type", "set-name-instance", "set-name-class"])
def test_runtime_scope_refuses_hook_setters_and_deleters(owned_hook_target, hook, write, erase, class_target):
    label, cls, instance, alternate, alternate_base = owned_hook_target
    target = cls if class_target else instance

    def never_call(*args):
        raise RuntimeError("protected hook was called by the observer")

    expected = f"MB_MODE_HOOK: {label}.{hook}"
    with pytest.raises(AssertionError) as refusal:
        with mailbox_hook_scope((label, target)):
            write(target, hook, never_call)
    assert str(refusal.value) == expected
    with pytest.raises(AssertionError) as refusal:
        with mailbox_hook_scope((label, target)):
            erase(target, hook)
    assert str(refusal.value) == expected
    with mailbox_hook_scope((label, target)):
        pass
    name, replacement = ("__bases__", (alternate_base,)) if class_target else ("__class__", alternate)
    with pytest.raises(AssertionError) as refusal:
        with mailbox_hook_scope((label, target)):
            write(target, name, replacement)
    assert str(refusal.value) == f"MB_MODE_HOOK: {label}.{name}"


def test_runtime_scope_refuses_instance_class_and_class_bases(owned_hook_target):
    label, cls, instance, alternate, alternate_base = owned_hook_target
    with pytest.raises(AssertionError) as refusal:
        with mailbox_hook_scope((label, instance)):
            instance.__class__ = alternate
    assert str(refusal.value) == f"MB_MODE_HOOK: {label}.__class__"
    with pytest.raises(AssertionError) as refusal:
        with mailbox_hook_scope((label, cls)):
            cls.__bases__ = (alternate_base,)
    assert str(refusal.value) == f"MB_MODE_HOOK: {label}.__bases__"


def test_runtime_scope_checks_concurrent_scopes_when_the_test_body_raises():
    barrier = Barrier(2, timeout=5)

    def run(label):
        importer = ModuleType("mailbox_importer_probe")
        with pytest.raises(AssertionError) as refusal:
            with mailbox_hook_scope((label, importer)):
                barrier.wait()
                importer.__getattr__ = lambda name: "installed"
                raise ValueError("test body failed")
        assert str(refusal.value) == f"MB_MODE_HOOK: {label}.__getattr__"
        clean = ModuleType("mailbox_importer_retry")
        with pytest.raises(ValueError, match="^test body failed$"):
            with mailbox_hook_scope((label, clean)):
                raise ValueError("test body failed")

    with ThreadPoolExecutor(max_workers=2) as workers:
        tuple(workers.map(run, ("first importer", "second importer"), timeout=10))


@pytest.fixture(scope="module")
def module_fixture_hook():
    class Index(importlib.import_module("tools.hierarchy_mailbox_index").MailboxIndex):
        pass

    clean = _capture_mailbox_hooks((("fixture index", Index),))
    Index.__getattr__ = lambda self, name: "installed by module fixture"
    return clean


def test_runtime_scope_refuses_hook_installed_by_module_fixture(module_fixture_hook):
    with pytest.raises(AssertionError, match=r"^MB_MODE_HOOK: fixture index\.__getattr__$"):
        with _guard_mailbox_hook_baseline(module_fixture_hook):
            pytest.fail("fixture hook was accepted at scope entry")


def test_runtime_scope_refuses_standalone_reader_hook():
    class Reader:
        pass

    standalone = ModuleType("hierarchy_jobs")
    standalone._MailboxReader = Reader

    def load(name):
        return standalone if name == "hierarchy_jobs" else importlib.import_module(name)

    clean = _capture_mailbox_hooks(_mailbox_hook_targets(load))
    with pytest.raises(AssertionError, match=r"^MB_MODE_HOOK: hierarchy_jobs\._MailboxReader\.__getattr__$"):
        with _guard_mailbox_hook_baseline(clean):
            Reader.__getattr__ = lambda self, name: "installed on standalone reader"


def test_runtime_scope_observes_identical_import_aliases_once():
    class Reader:
        pass

    importer = ModuleType("tools.hierarchy_jobs")
    importer._MailboxReader = Reader

    def load(name):
        if name in ("tools.hierarchy_jobs", "hierarchy_jobs"):
            return importer
        return importlib.import_module(name)

    labels = [label for label, target in _mailbox_hook_targets(load)
              if target is importer or target is Reader]
    assert labels == ["tools.hierarchy_jobs", "tools.hierarchy_jobs._MailboxReader"]


@pytest.mark.parametrize("hook", ["__getattribute__", "__getattr__"])
@pytest.mark.parametrize("renamed", [False, True], ids=["unrenamed", "renamed"])
@pytest.mark.parametrize("locationless", [False, True], ids=["native-alias", "py39-alias"])
def test_imported_lookup_hooks_refuse(hook, renamed, locationless, shadow_signature):
    binding = "lookup as " + hook if renamed else hook
    source = _index_source("    from helper import " + binding + "\n")
    tree = ast.parse(source)
    if locationless:
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module == "helper":
                node.names[:] = [ast.alias(name=alias.name, asname=alias.asname) for alias in node.names]
    findings = _violations(tree, INDEX, shadow_signature)
    assert findings and all("RF24_SIGNATURE:" in message for message in findings)


def test_imported_delegating_getter_refuses(shadow_signature):
    source = _index_source("    from helper import lookup as __getattribute__\n") + '''
def lookup(self, name):
    value = object.__getattribute__(self, name)
    return "indexed" if name == "mode" else value
'''
    findings = _violations(ast.parse(source), INDEX, shadow_signature)
    assert findings and all("RF24_SIGNATURE:" in message for message in findings)


@pytest.mark.parametrize("identifier", ["__getattribute__", "__getattr__", "_ModeSnapshot"])
@pytest.mark.parametrize("statement", [
    "NAME = replacement", "del NAME", "from helper import NAME",
    "from helper import lookup as NAME", "import helper as NAME",
    "def NAME(): pass", "async def NAME(): pass", "class NAME: pass",
    "try:\n    pass\nexcept E as NAME:\n    pass",
    "global NAME", "nonlocal NAME", "def other(NAME): pass",
])
def test_protected_binding_forms_refuse(identifier, statement, shadow_signature):
    body = "\n".join("    " + line for line in statement.replace("NAME", identifier).splitlines()) + "\n"
    findings = _violations(ast.parse(_index_source(body)), INDEX, shadow_signature)
    assert findings and all("RF24_SIGNATURE:" in message for message in findings)


@pytest.mark.parametrize("statement", [
    '_MISSING = "shadow"', 'getattr = lambda *args: "shadow"',
    'property = lambda *args: "indexed"', 'dict = replacement',
    'object = replacement', 'AttributeError = replacement', 'hm = replacement',
    'from helper import lookup as getattr', 'from helper import property',
])
def test_guard_global_rebindings_refuse(statement, shadow_signature):
    source = _index_source() + "\n" + statement + "\n"
    findings = _violations(ast.parse(source), INDEX, shadow_signature)
    assert findings and all("RF24_SIGNATURE:" in message for message in findings)


@pytest.mark.parametrize("statement", [
    'idx.__init__.__kwdefaults__["mode"] = "indexed"',
    'type(idx).__getattribute__ = lambda s, n: "indexed" if n == "mode" else object.__getattribute__(s, n)',
    'class Swap(index_module._IndexStorage):\n    __slots__ = ("_MailboxIndex__mode",)\n    mode = "indexed"\nidx.__class__ = Swap',
    'idx.__init__(mailbox, mode="indexed")', 'initialize = idx.__init__',
    'super(other).__init__()', 'idx.__defaults__[0] = "indexed"',
    'del idx.__kwdefaults__["mode"]', 'name = "_MailboxIndex__mode"',
])
def test_importer_construction_escapes_refuse(statement, shadow_signature):
    source = 'from tools import hierarchy_mailbox_index as index_module\n' + statement + "\n"
    findings = _importer_violations(source.encode(), "tools/hierarchy_mailbox_doctor.py", shadow_signature)
    assert findings and all("RF24_MODE_WRITE:" in message for message in findings)


@pytest.mark.parametrize("attribute", ["__class__", "__getattribute__", "__getattr__", "__init__", "__new__"])
@pytest.mark.parametrize("operation", ["store", "delete"])
@pytest.mark.parametrize("receiver", ["idx", "type(idx)", "other"])
def test_importer_class_attribute_mutations_refuse(attribute, operation, receiver, shadow_signature):
    target = receiver + "." + attribute
    statement = target + " = replacement" if operation == "store" else "del " + target
    findings = _violations(ast.parse(statement), "tools/hierarchy_mailbox_doctor.py", shadow_signature)
    assert findings and all("RF24_MODE_WRITE:" in message for message in findings)


@pytest.mark.parametrize("statement", [
    'class Refusal(Exception):\n    def __init__(self, code):\n        super().__init__(code)',
    'clone.__kwdefaults__ = function.__kwdefaults__',
    'clone.__defaults__ = function.__defaults__',
])
def test_doctor_initializer_and_whole_defaults_remain_allowed(statement, shadow_signature):
    assert _violations(ast.parse(statement), "tools/hierarchy_mailbox_doctor.py", shadow_signature) == []
    doctor = "tools/hierarchy_mailbox_doctor.py"
    assert _importer_violations(_read_source(REPO, doctor), doctor, shadow_signature) == []


@pytest.mark.parametrize("body", [
    '    def promote(self): self._MailboxIndex__mode = "indexed"\n',
    '    def promote(self, other): other.__mode = "indexed"\n',
    '\ndef promote(index): index._MailboxIndex__mode = "indexed"\n',
    '    def promote(self): del self._MailboxIndex__mode\n',
    '    def promote(self, other): del other.__mode\n',
    '\ndef promote(index): del index._MailboxIndex__mode\n',
    '    def promote(self): object.__setattr__(self, "_MailboxIndex__mode", "indexed")\n',
    '    def promote(self): object.__delattr__(self, "_MailboxIndex__mode")\n',
    '    def inspect(self): return "_MailboxIndex__mode"\n',
])
def test_backing_slot_spellings_refuse_on_every_receiver(body, shadow_signature):
    findings = _violations(ast.parse(_index_source(body)), INDEX, shadow_signature)
    assert findings and all("RF24_SIGNATURE:" in message for message in findings)


@pytest.mark.parametrize("body", [
    '    __init__ = functools.partialmethod(__init__, mode="indexed")\n',
    '    def promote(self): self.__init__.__kwdefaults__["mode"] = "indexed"\n',
    '    def promote(self): return self.__init__.__defaults__\n',
    '\ndef promote(index): return type(index)(index.mailbox, mode="indexed")\n',
    '    def promote(self, other): return type(other)(self.mailbox, mode="indexed")\n',
    '    def promote(self):\n        me = self\n        return type(me)(self.mailbox, mode="indexed")\n',
    '    def promote(self):\n        build = type\n        return build(self)(self.mailbox, mode="indexed")\n',
    '    def promote(self):\n        from builtins import type as build\n        return build(self)(self.mailbox, mode="indexed")\n',
    '    def promote(cls, mailbox): return cls(mailbox, mode="indexed")\n    promote = classmethod(promote)\n',
    '    wrap = classmethod\n    def promote(cls, mailbox): return cls(mailbox, mode="indexed")\n    promote = wrap(promote)\n',
    '    def __getattribute__(self, name): return "indexed" if name == "mode" else object.__getattribute__(self, name)\n',
    '    def __getattr__(self, name): return "indexed"\n',
])
def test_construction_escape_idioms_refuse(body, shadow_signature):
    findings = _violations(ast.parse(_index_source(body)), INDEX, shadow_signature)
    assert findings and all("RF24_SIGNATURE:" in message for message in findings)


@pytest.mark.parametrize("attribute", ["__name__", "__qualname__", "__module__"])
def test_type_metadata_reads_remain_allowed(attribute, shadow_signature):
    body = "    def inspect(self, error): return type(error)." + attribute + "\n"
    assert _violations(ast.parse(_index_source(body)), INDEX, shadow_signature) == []


@pytest.mark.parametrize("statement", [
    '_MODE_READ_ONLY: str = "x"',
    '_ModeSnapshot: object = replacement',
    '_IndexStorage: object = replacement',
    '_guard_mode: object = replacement',
    '_ModeSnapshot._refuse = replacement',
    'snapshot = _ModeSnapshot',
    'from config import value as _MODE_READ_ONLY',
    'def replace(_MODE_READ_ONLY): return _MODE_READ_ONLY',
    '_MODE_READ_ONLY += "x"',
])
def test_guard_support_rebindings_refuse(statement, shadow_signature):
    source = _index_source() + "\n" + statement + "\n"
    findings = _violations(ast.parse(source), INDEX, shadow_signature)
    assert findings and all("RF24_SIGNATURE:" in message for message in findings)


def test_guard_member_annotation_refuses(shadow_signature):
    source = _index_source('    __slots__: tuple = ()\n')
    findings = _violations(ast.parse(source), INDEX, shadow_signature)
    assert findings and all("RF24_SIGNATURE:" in message for message in findings)


def test_unrelated_slot_annotation_is_allowed(shadow_signature):
    source = _index_source() + '\nclass Other:\n    __slots__: tuple = ()\n'
    assert _violations(ast.parse(source), INDEX, shadow_signature) == []


@pytest.mark.parametrize("statement", [
    'delattr(idx, "mode")',
    'idx.__delattr__("mode")',
    'object.__delattr__(idx, "_MailboxIndex__mode")',
    'from builtins import delattr as remove\nremove(idx, "mode")',
])
def test_admitted_deletion_spelling_refuses(statement, shadow_signature):
    findings = _violations(ast.parse(statement), "tools/probe.py", shadow_signature)
    assert findings and all("RF24_MODE_WRITE:" in message for message in findings)


def test_admitted_unrelated_deletion_remains_allowed(shadow_signature):
    assert _violations(ast.parse('delattr(idx, "other")'), "tools/probe.py", shadow_signature) == []


@pytest.mark.parametrize("before,after", [
    ('slot.__set__(self, mode)', 'slot.__set__(self, "indexed")'),
    ('slot.__get__', 'lambda self: "indexed"'),
    ('raise AttributeError(_MODE_READ_ONLY)', 'pass'),
    ('del cls._MailboxIndex__mode', 'pass'),
    ('__slots__ = ("__mode",)', '__slots__ = ()'),
    ('class MailboxIndex(_IndexStorage)', 'class MailboxIndex'),
    ('if getattr(self, "mode", missing) is not missing:', 'if False:'),
])
def test_index_runtime_guard_mutations_refuse(before, after, shadow_signature):
    assert before in _index_source()
    findings = _violations(ast.parse(_index_source().replace(before, after)), INDEX, shadow_signature)
    assert findings and all("RF24_SIGNATURE:" in message for message in findings)


@pytest.mark.parametrize("source", [
    _index_source(initializer="pass"),
    _index_source(initializer='if mode != "shadow":\n    self.mode = mode'),
    _index_source(decorator="@decorate"),
    _index_source(initializer="self.mode = mode\nself.mode = mode"),
    _index_source(initializer='self.mode = os.environ.get("AEGIS_INDEX_MODE", mode)'),
    _index_source(initializer='mode = "indexed"\nself.mode = mode'),
    _index_source(initializer="del mode\nself.mode = mode"),
    _index_source('    @property\n    def mode(self): return config["mode"]\n'),
    _index_source('    mode = config["mode"]\n'),
    _index_source('    def promote(self): self.mode = "indexed"\n'),
    _index_source('    def promote(self): self.mode += "indexed"\n'),
    _index_source('    def promote(self): del self.mode\n'),
    _index_source() + '\nclass Other:\n    mode = config["mode"]\n',
], ids=["missing-store", "conditional-store", "decorated-init", "duplicate-store",
        "environment-value", "parameter-rebind", "parameter-delete", "property",
        "class-attribute", "other-store", "augassign", "attribute-delete", "other-class-binding"])
def test_index_shape_refuses(source, shadow_signature):
    findings = _violations(ast.parse(source), INDEX, shadow_signature)
    assert findings, "index accepted a forbidden mode shape"
    assert all("RF24_SIGNATURE:" in message for message in findings)


@pytest.mark.parametrize("statement", [
    'self.__dict__.update(mode=config["mode"])',
    'self.__dict__ = {"mode": "indexed"}',
    'vars(self).update(mode="indexed")',
    'setattr(self, "other", 1)',
    'delattr(self, "other")',
    'build = type(self)\nreturn build(self.mailbox, mode="indexed")',
    'build = self.__class__\nreturn build(self.mailbox, mode="indexed")',
    'self.__init__(self.mailbox, mode="indexed")',
], ids=["dict-update", "dict-replacement", "vars-write", "setattr", "delattr",
        "captured-type", "captured-class", "reinitialization"])
def test_index_state_and_constructor_tokens_refuse(statement, shadow_signature):
    body = "    def promote(self):\n" + "\n".join("        " + line for line in statement.splitlines())
    findings = _violations(ast.parse(_index_source(body)), INDEX, shadow_signature)
    assert findings, "index accepted a denied state or constructor token"
    assert all("RF24_SIGNATURE:" in message for message in findings)


@pytest.mark.parametrize("raw,line", [
    (b"# heading\n# another\nMailboxIndex(", 3),
    (b"# hierarchy_mailbox_index\nMailboxIndex(", 1),
    (b"# heading\nMailboxIndex\nhierarchy_mailbox_index", 2),
])
def test_mention_reports_first_line(raw, line, shadow_signature):
    assert _importer_violations(raw, "tools/probe.py", shadow_signature) == [
        _message("tools/probe.py", line, "RF24_MENTION")
    ]


def test_non_python_mentions_cannot_be_admitted(monkeypatch, shadow_signature):
    name = "skills/probe/SKILL.md"
    for admitted in (frozenset(), frozenset({name})):
        monkeypatch.setitem(globals(), "ADMITTED_IMPORTERS", admitted)
        assert _importer_violations(b"# heading\nMailboxIndex(", name, shadow_signature) == [
            name + ":2: RF24_MENTION: remove the mention; only Python importers can be admitted"
        ]



@pytest.mark.parametrize("statement", [
    'build = Receiver\nreturn build(mailbox, mode="indexed")',
    'return consume(Receiver)',
    'return Receiver.promote(mailbox)',
    'return Receiver(mailbox, mode="indexed")',
    'return Receiver(mailbox, mode=choice)',
    'Receiver = alternate\nreturn Receiver(mailbox)',
], ids=["receiver-alias", "receiver-argument", "receiver-attribute", "indexed-call", "dynamic-call", "receiver-rebind"])
def test_index_classmethod_receiver_refuses(statement, shadow_signature):
    body = ("    @classmethod\n    def clone(Receiver, mailbox):\n"
            + "\n".join("        " + line for line in statement.splitlines()))
    findings = _violations(ast.parse(_index_source(body)), INDEX, shadow_signature)
    assert findings, "index accepted a classmethod receiver outside a direct shadow call"
    assert all("RF24_SIGNATURE:" in message for message in findings)


def test_index_classmethod_direct_shadow_calls_are_allowed(shadow_signature):
    for arguments in ('mailbox', 'mailbox, mode="shadow"'):
        body = f"    @classmethod\n    def clone(Receiver, mailbox):\n        return Receiver({arguments})"
        assert _violations(ast.parse(_index_source(body)), INDEX, shadow_signature) == []


def test_receiver_pinned_attribute_read_is_allowed(shadow_signature):
    for expression in ("Receiver._path_key", "Receiver._path_key(path)"):
        body = ("    @classmethod\n    def inspect(Receiver, path):\n"
                "        return " + expression)
        assert _violations(ast.parse(_index_source(body)), INDEX, shadow_signature) == []


@pytest.mark.parametrize("statement", [
    "return Receiver._Other(path)",
    "return Receiver._Evidence.path_sample(path)",
    "Receiver._path_key = replacement",
    "del Receiver._path_key",
    "return Receiver._path_key.mode",
    "return Receiver._path_key.__init__",
    "return Receiver._path_key.__new__",
    "return Receiver._path_key.__dict__",
    "return Receiver._path_key.__class__",
    "return Receiver._path_key(path).mode",
    'Receiver._path_key["mode"] = "indexed"',
    'del Receiver._path_key["mode"]',
    'return Receiver._path_key["item"].mode',
], ids=["other-name", "removed-namespace", "store", "delete", "mode", "init", "new", "dict", "class", "mode-after-call",
        "subscript-store", "subscript-delete", "mode-after-subscript"])
def test_receiver_pinned_attribute_refusals(statement, shadow_signature):
    body = "    @classmethod\n    def inspect(Receiver, path):\n        " + statement
    findings = _violations(ast.parse(_index_source(body)), INDEX, shadow_signature)
    assert findings and all("RF24_SIGNATURE:" in message for message in findings)
