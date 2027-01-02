#!/usr/bin/env python3
"""Test-only replay of reviewed reconstructed legacy foundation fixtures."""
from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
import errno
import hashlib
import importlib.abc
import importlib.util
from inspect import getmembers
from io import BytesIO
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
from threading import Lock
from types import SimpleNamespace
from uuid import uuid4


__all__ = ("AcceptanceError", "descriptor_supported", "inspect_legacy", "main")

# dogfood doc successor (PIN-RB2B, owner-approved 2026-11-11)
# lifecycle fixture peer timeout successor (PIN-FLAKE-LIFECYCLE, owner-approved 2026-11-17)
MANIFEST_SHA256 = "300b3d8d1bf06cf3c3f6f8670d146e966b32a7660931f034734e2477eefa5708"
# fd-ownership successor (MAILBOX-FD-1 round 2, owner-approved 2026-11-11T13:13Z); historical corpus pins retained.
MAILBOX_SHA256 = "472c96ab7959f5fbcfdee2e3d3a11a78864b0eb7a708029a1e419f410825a905"
# Small-change terminal writer successor; historical request/corpus pins are retained.
# This fixture replay pin is separate from every active team's runtime source pin.
LIFECYCLE_SHA256 = "c941520a185de54a2e8e3419689220cd627aab5d80ea97ea36fb09f965d28ebf"
WAKE_SHA256 = "cd5586fb0799c18b217b255fd3cbc455ff98ed2cfff7bb6b7fc813232f569668"
# Separately reviewed fixture successor; the corpus retains its historical pins.
WATCH_TEST_SHA256 = "cf5df318f327c2f0b535b4bc9dadbef9d2c730d61aa287f57e95e201071155f9"
MAX_FILE = 1048576
MAX_TOTAL = 4194304
MAX_MANIFEST = 65536
ACL_ATTRIBUTES = frozenset({
    "system.posix_acl_access", "system.posix_acl_default", "system.nfs4_acl", "system.richacl",
})
SHA = re.compile(r"[a-f0-9]{64}\Z")
ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,79}\Z")
JSON_STRING = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"', re.DOTALL)
JSON_ATOM = re.compile(r'[^][{}:," \t\r\n]{1,129}')
_REPLAY_MODULES = {}
_PRODUCER_LOCK = Lock()


class AcceptanceError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def require(condition, code="FOUNDATION_CORPUS_INVALID"):
    if not condition:
        raise AcceptanceError(code)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("utf-8")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def exact(value, keys):
    require(type(value) is dict and set(value) == set(keys))


def check_json_limits(text):
    """Bound nesting and container/number allocation before JSON decoding."""
    containers = []
    position = 0
    while position < len(text):
        first = text[position]
        position += 1
        if first in "]}":
            require(containers)
            containers.pop()
        elif first == ",":
            require(containers and containers[-1] < 31)
            containers[-1] += 1
        elif first not in " \t\r\n:":
            require(len(containers) <= 16)
            if first in "[{":
                containers.append(0)
            elif first == '"':
                match = JSON_STRING.match(text, position - 1)
                require(match is not None)
                position = match.end()
            else:
                match = JSON_ATOM.match(text, position - 1)
                require(match.end() - match.start() <= 128)
                position = match.end()


def read_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result)
            result[key] = value
        return result

    def invalid_constant(value):
        raise AcceptanceError("FOUNDATION_CORPUS_INVALID")

    def finite_float(value):
        number = float(value)
        require(math.isfinite(number))
        return number

    try:
        text = raw.decode("utf-8")
        check_json_limits(text)
        return json.loads(text, object_pairs_hook=pairs, parse_constant=invalid_constant,
                          parse_float=finite_float)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise AcceptanceError("FOUNDATION_CORPUS_INVALID") from exc


def relative(name):
    require(type(name) is str and 0 < len(name) <= 200, "FOUNDATION_CORPUS_PATH_INVALID")
    require(not any(c in name for c in ("\\", "\0", ":")), "FOUNDATION_CORPUS_PATH_INVALID")
    require(not PurePosixPath(name).is_absolute()
            and all(part not in ("", ".", "..") for part in name.split("/")),
            "FOUNDATION_CORPUS_PATH_INVALID")
    return name


def search_descriptor_flag():
    return getattr(os, "O_SEARCH", 0) or getattr(os, "O_PATH", 0)


def descriptor_supported():
    """Whether the host can walk and qualify protected paths by descriptor."""
    if not (os.name == "posix" and sys.platform == "linux" and search_descriptor_flag()
            and hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW")
            and hasattr(os, "O_NONBLOCK") and os.open in os.supports_dir_fd
            and os.stat in os.supports_dir_fd and os.stat in os.supports_follow_symlinks
            and os.scandir in os.supports_fd and hasattr(os, "geteuid") and hasattr(os, "listxattr")
            and {os.mkdir, os.unlink, os.rmdir} <= os.supports_dir_fd):
        return False
    try:
        code = "FOUNDATION_UNSUPPORTED_HOST"
        with directory_at(None, ("/",)) as root:
            root_info = os.fstat(root)
            descriptor_xattrs(root, root_info, code)
            with directory_at(root, ("proc",)) as proc:
                proc_info = os.fstat(proc)
                require(not os.path.samestat(root_info, proc_info), code)
                descriptor_xattrs(proc, proc_info, code)
    except AcceptanceError:
        return False
    return True


def absolute_root(value):
    try:
        spelling = os.fspath(value)
        require(type(spelling) is str and 0 < len(spelling) <= 4096 and "\0" not in spelling,
                "FOUNDATION_CORPUS_PATH_INVALID")
        os.fsencode(spelling)
        root = Path(spelling).absolute()
    except AcceptanceError:
        raise
    except (TypeError, ValueError, OSError) as exc:
        raise AcceptanceError("FOUNDATION_CORPUS_PATH_INVALID") from exc
    require(".." not in root.parts, "FOUNDATION_CORPUS_PATH_INVALID")
    return root


@contextmanager
def file_refusals():
    try:
        yield
    except FileNotFoundError as exc:
        raise AcceptanceError("FOUNDATION_CORPUS_MISSING") from exc
    except OSError as exc:
        code = ("FOUNDATION_CORPUS_PATH_INVALID" if exc.errno in
                (errno.ELOOP, errno.ENOTDIR, errno.ENAMETOOLONG) else "FOUNDATION_CORPUS_INVALID")
        raise AcceptanceError(code) from exc


@contextmanager
def directory_at(parent, parts, *, readable=False, verify=None):
    access = os.O_RDONLY if readable else search_descriptor_flag()
    flags = access | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = None
    with file_refusals():
        try:
            for index, part in enumerate(parts):
                child = os.open(part, flags, dir_fd=parent)
                if fd is not None:
                    old, fd = fd, child
                    os.close(old)
                else:
                    fd = child
                parent = child
                if verify is not None:
                    verify(parent, index)
            yield parent
        finally:
            if fd is not None:
                os.close(fd)


def file_generation(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def descriptor_xattrs(fd, info, code):
    # Linux O_PATH descriptors cannot enumerate xattrs directly. This proc
    # alias identifies the held inode, never a path supplied by a caller.
    handle = "/proc/self/fd/%d" % fd
    try:
        require(os.path.samestat(info, os.stat(handle)), code)
        return os.listxattr(handle)
    except OSError as exc:
        raise AcceptanceError(code) from exc


def require_plain_permissions(fd, info, code):
    require(not ACL_ATTRIBUTES.intersection(descriptor_xattrs(fd, info, code)), code)


def require_quiescent_corpus(fd, index=None):
    code = "FOUNDATION_CORPUS_INVALID"
    info = os.fstat(fd)
    require(info.st_uid in (0, os.geteuid()) and not info.st_mode & 0o022, code)
    require_plain_permissions(fd, info, code)


def read_file(root, name, limit=MAX_FILE, *, records=None, protected=False):
    parts = relative(name).split("/")
    verify = require_quiescent_corpus if protected else None
    with directory_at(root, parts[:-1], verify=verify) as parent:
        leaf = parts[-1]
        before = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        require(stat.S_ISREG(before.st_mode), "FOUNDATION_CORPUS_PATH_INVALID")
        require(before.st_size <= limit, "FOUNDATION_CORPUS_TOO_LARGE")
        fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and os.path.samestat(before, info),
                    "FOUNDATION_CORPUS_PATH_INVALID")
            require(info.st_size <= limit, "FOUNDATION_CORPUS_TOO_LARGE")
            if protected:
                require_quiescent_corpus(fd)
            with os.fdopen(fd, "rb", closefd=False) as stream:
                raw = stream.read(limit + 1)
            require(len(raw) <= limit, "FOUNDATION_CORPUS_TOO_LARGE")
            generation = file_generation(info)
            require(file_generation(before) == generation == file_generation(os.fstat(fd)),
                    "FOUNDATION_FIXTURE_HASH_MISMATCH")
            if records is not None:
                records[name] = generation
            return raw
        finally:
            os.close(fd)


@contextmanager
def directory_entries(parent, parts=(".",)):
    with directory_at(parent, parts, readable=True) as folder:
        with os.scandir(folder) as entries:
            yield entries


def corpus_inventory(root, *, protected=False):
    files = {}

    def visit(folder, prefix, visited):
        if protected:
            require_quiescent_corpus(folder)
        original = file_generation(os.fstat(folder))
        with directory_entries(folder) as entries:
            for entry in entries:
                visited += 1
                require(visited <= 128, "FOUNDATION_CORPUS_TOO_LARGE")
                name = relative(prefix + entry.name)
                info = os.stat(entry.name, dir_fd=folder, follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    with directory_at(folder, (entry.name,)) as child:
                        require(os.path.samestat(info, os.fstat(child)),
                                "FOUNDATION_FIXTURE_HASH_MISMATCH")
                        visited = visit(child, name + "/", visited)
                else:
                    require(stat.S_ISREG(info.st_mode), "FOUNDATION_CORPUS_PATH_INVALID")
                    files[name] = file_generation(info)
                    require(len(files) <= 33, "FOUNDATION_CORPUS_TOO_LARGE")
        require(file_generation(os.fstat(folder)) == original, "FOUNDATION_FIXTURE_HASH_MISMATCH")
        return visited

    with file_refusals():
        visit(root, "", 0)
    return files


def manifest(raw):
    value = read_json(raw)
    exact(value, {"schema", "provenance", "source_files", "files", "legacy_cases", "matrix"})
    require(value["schema"] == "aegis.foundation-corpus/v1")
    exact(value["provenance"], {"kind", "reference_commit", "reference_tests", "historical_execution_captured"})
    require(value["provenance"]["kind"] == "reconstructed_legacy_fixture"
            and value["provenance"]["historical_execution_captured"] is False)
    for key in ("files", "source_files"):
        require(type(value[key]) is dict and 0 < len(value[key]) <= 32)
        for name, sha in value[key].items():
            relative(name)
            require(type(sha) is str and SHA.fullmatch(sha))
    relative(value["matrix"])
    require(value["matrix"] in value["files"])
    cases = value["legacy_cases"]
    require(type(cases) is list and 0 < len(cases) <= 4)
    identities = set()
    for case in cases:
        exact(case, {"case_id", "prefix", "request_id", "receipt_id", "expected_operator",
                     "expected_intent", "expected_sequence"})
        for key in ("case_id", "request_id", "receipt_id", "expected_operator"):
            require(type(case[key]) is str and ID.fullmatch(case[key]))
        relative(case["prefix"])
        require(case["expected_intent"] is None or (type(case["expected_intent"]) is str
                                                    and ID.fullmatch(case["expected_intent"])))
        require(type(case["expected_sequence"]) is int and 1 <= case["expected_sequence"] <= 16)
        require(case["case_id"] not in identities)
        identities.add(case["case_id"])
    # The caller cannot supply a new oracle or a different dependency source map.
    require(digest(raw) == MANIFEST_SHA256, "FOUNDATION_MANIFEST_MISMATCH")
    return value


class _VerifiedSourceLoader(importlib.abc.SourceLoader):
    """Load only the already verified source snapshot, without bytecode reads."""

    def __init__(self, name, path, raw, mailbox):
        self.name, self.path, self.raw = name, str(path), raw
        self.mailbox = mailbox

    def get_filename(self, fullname):
        require(fullname == self.name, "FOUNDATION_SOURCE_MISMATCH")
        return self.path

    def get_data(self, path):
        require(path == self.path, "FOUNDATION_SOURCE_MISMATCH")
        return self.raw

    def get_code(self, fullname):
        return self.source_to_code(self.raw, self.get_filename(fullname))

    def exec_module(self, module):
        if self.mailbox is not None:
            # The pinned standalone producer sets sys.path and dont_write_bytecode
            # on import. Bind those writes to this producer's own namespace.
            local_sys = SimpleNamespace(**{**vars(sys), "path": list(sys.path)})

            def producer_import(name, *args, **kwargs):
                if name == "sys":
                    return local_sys
                if name == "hierarchy_mailbox":
                    return self.mailbox
                return __import__(name, *args, **kwargs)

            builtins = __builtins__
            if not isinstance(builtins, dict):
                builtins = dict(getmembers(builtins))
            module.__builtins__ = {**builtins, "__import__": producer_import}
        super().exec_module(module)
        if self.mailbox is not None:
            # Only the owned scratch path view needs a descriptor-aware admission.
            legacy_safe_path = module.safe_path

            def safe_path(path):
                return path if isinstance(path, _ScratchPath) else legacy_safe_path(path)

            module.safe_path = safe_path


def verify_source(expected):
    pins = {**expected, "tools/hierarchy_mailbox.py": MAILBOX_SHA256, "tools/hierarchy_wake.py": WAKE_SHA256,
            "tools/hierarchy_lifecycle.py": LIFECYCLE_SHA256,
            "tests/integration/test_hierarchy_watch_bridge.py": WATCH_TEST_SHA256}
    sources = {}
    try:
        root = Path(__file__).resolve(strict=True).parents[2]
        with directory_at(None, root.parts) as root_fd:
            for name, sha in pins.items():
                sources[name] = read_file(root_fd, name)
                require(digest(sources[name]) == sha, "FOUNDATION_SOURCE_MISMATCH")
    except (AcceptanceError, IndexError, OSError, RuntimeError) as exc:
        raise AcceptanceError("FOUNDATION_SOURCE_MISMATCH") from exc
    with _PRODUCER_LOCK:
        return load_producers(root, sources)


def load_producers(root, sources):
    names = ("hierarchy_mailbox", "hierarchy_lifecycle")
    cold = not _REPLAY_MODULES
    absent = object()
    code = "FOUNDATION_SOURCE_MISMATCH"
    try:
        before = None
        for _ in range(2):
            entries = {}
            for name in names:
                cached = sys.modules.get(name, absent)
                entries[name] = cached
            if before is not None:
                require(all(entries[name] is before[name] for name in names), code)
                break
            before = entries
            # A finder can change either cache entry, including the entry for
            # the other producer. Take both samples around all finder calls.
            for name, cached in before.items():
                path = root / "tools" / (name + ".py")
                if cached is absent:
                    spec = importlib.util.find_spec(name)
                    require(spec is None or spec.origin == str(path), code)
                else:
                    # A warm witness still uses its own pinned producer pair.
                    require(not cold and cached is not None, code)
                    require(cached.__spec__ is not None and cached.__spec__.origin == str(path), code)
        if cold:
            mailbox = load_private_producer(root, sources, names[0])
            lifecycle = load_private_producer(root, sources, names[1], mailbox)
            _REPLAY_MODULES.update(zip(names, (mailbox, lifecycle)))
        lifecycle = _REPLAY_MODULES["hierarchy_lifecycle"]
        return lifecycle.Lifecycle, lifecycle.checkpoint
    except AcceptanceError:
        raise
    except Exception as exc:
        raise AcceptanceError("FOUNDATION_SOURCE_MISMATCH") from exc


def load_private_producer(root, sources, name, mailbox=None):
    relative_path = "tools/" + name + ".py"
    path = root / relative_path
    private_name = "_foundation_replay_" + name
    loader = _VerifiedSourceLoader(private_name, path, sources[relative_path], mailbox)
    spec = importlib.util.spec_from_file_location(private_name, path, loader=loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def held_cases(raw, legacy_ids):
    value = read_json(raw)
    exact(value, {"schema", "provenance", "cases"})
    require(value["schema"] == "aegis.foundation-case-matrix/v1"
            and type(value["cases"]) is list and 0 < len(value["cases"]) <= 32)
    held, seen, legacy = [], set(), set()
    for case in value["cases"]:
        exact(case, {"case_id", "kind", "requires", "observable"})
        require(type(case["case_id"]) is str and ID.fullmatch(case["case_id"]))
        require(case["case_id"] not in seen)
        seen.add(case["case_id"])
        require(case["kind"] in ("legacy", "coupled") and type(case["requires"]) is list)
        require(type(case["observable"]) is str and 0 < len(case["observable"]) <= 1024)
        if case["kind"] == "legacy":
            require(case["requires"] == [])
            legacy.add(case["case_id"])
        else:
            require(0 < len(case["requires"]) <= 16 and all(
                type(item) is str and 0 < len(item) <= 256 for item in case["requires"]))
            held.append({"case_id": case["case_id"], "requires": case["requires"]})
    require(legacy == legacy_ids)
    return held


def fixture_inputs(root):
    require_quiescent_corpus(root)
    records = {}
    raw_manifest = read_file(root, "manifest.json", MAX_MANIFEST, records=records, protected=True)
    definition = manifest(raw_manifest)
    payloads, remaining = {}, MAX_TOTAL - len(raw_manifest)
    for name, sha in definition["files"].items():
        limit = MAX_MANIFEST if name == definition["matrix"] else MAX_FILE
        raw = read_file(root, name, min(remaining, limit), records=records, protected=True)
        remaining -= len(raw)
        require(digest(raw) == sha, "FOUNDATION_FIXTURE_HASH_MISMATCH")
        payloads[name] = raw
    inventory = corpus_inventory(root, protected=True)
    require(set(inventory) == set(records))
    require(inventory == records, "FOUNDATION_FIXTURE_HASH_MISMATCH")
    return raw_manifest, definition, payloads, records


class _ScratchPath:
    """Read-only path view used by the pinned lifecycle's replay methods."""

    def __init__(self, root, parts=()):
        self.root, self.parts = root, parts

    @property
    def name(self):
        return self.parts[-1]

    def __truediv__(self, name):
        require("/" not in relative(name), "FOUNDATION_LEGACY_MISMATCH")
        return _ScratchPath(self.root, (*self.parts, name))

    def __lt__(self, other):
        if not isinstance(other, _ScratchPath):
            return NotImplemented
        return self.parts < other.parts

    def iterdir(self):
        with directory_entries(self.root, self.parts) as entries:
            for index, entry in enumerate(entries):
                require(index < 16, "FOUNDATION_LEGACY_MISMATCH")
                yield self / entry.name

    def stat(self):
        with directory_at(self.root, self.parts[:-1]) as parent:
            return os.stat(self.name, dir_fd=parent, follow_symlinks=False)

    def open(self, mode):
        require(mode == "rb", "FOUNDATION_LEGACY_MISMATCH")
        return BytesIO(read_file(self.root, "/".join(self.parts)))


def scratch_parent_is_trusted(fd, info, *, system_anchor=False):
    # A sticky directory owned by root or the caller protects its trusted
    # entries from a child with a different UID, even when common /tmp is used.
    require((system_anchor or info.st_uid in (0, os.geteuid())) and
            (not info.st_mode & 0o022 or info.st_mode & stat.S_ISVTX),
            "FOUNDATION_LEGACY_MISMATCH")
    require_plain_permissions(fd, info, "FOUNDATION_LEGACY_MISMATCH")


def write_scratch(cleanup, parent, name, raw):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(name, flags, 0o600, dir_fd=parent)
    try:
        cleanup.callback(os.unlink, name, dir_fd=parent)
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(raw)
    finally:
        os.close(fd)


@contextmanager
def trusted_scratch_directory():
    code = "FOUNDATION_LEGACY_MISMATCH"
    spelling = os.environ.get("TMPDIR", "")
    require(spelling.startswith("/"), code)
    path = absolute_root(spelling)
    parts = path.parts[1:]
    require(path.anchor == "/" and parts and str(path) == spelling, code)
    with directory_at(None, ("/",)) as root:
        root_info = os.fstat(root)
        scratch_parent_is_trusted(root, root_info, system_anchor=True)

        def verify(fd, index):
            info = os.fstat(fd)
            # Recognize a remapped filesystem owner only at fixed system anchors.
            system_anchor = (info.st_uid == root_info.st_uid
                             and parts[:index + 1] in {("tmp",), ("var",), ("var", "tmp")})
            scratch_parent_is_trusted(fd, info, system_anchor=system_anchor)
            if index == len(parts) - 1:
                require(info.st_uid == os.geteuid() and not info.st_mode & 0o077
                        and info.st_mode & 0o300 == 0o300, code)

        with directory_at(root, parts, verify=verify) as parent:
            yield parent


@contextmanager
def replay_scratch(case, payloads):
    prefix = case["prefix"] + "/"
    try:
        with ExitStack() as cleanup:
            parent = cleanup.enter_context(trusted_scratch_directory())
            name = "aegis-legacy-replay-" + uuid4().hex
            os.mkdir(name, mode=0o700, dir_fd=parent)
            cleanup.callback(os.rmdir, name, dir_fd=parent)
            store = cleanup.enter_context(directory_at(parent, (name,)))
            os.mkdir("events", mode=0o700, dir_fd=store)
            cleanup.callback(os.rmdir, "events", dir_fd=store)
            events = cleanup.enter_context(directory_at(store, ("events",)))
            write_scratch(cleanup, store, "policy.json", payloads[prefix + "policy.json"])
            for sequence in range(1, case["expected_sequence"] + 1):
                leaf = "%06d.json" % sequence
                write_scratch(cleanup, events, leaf, payloads[prefix + "events/" + leaf])
            yield store
    except (AcceptanceError, OSError, RuntimeError) as exc:
        raise AcceptanceError("FOUNDATION_LEGACY_MISMATCH") from exc


def scratch_snapshot(store):
    return {name: read_file(store, name) for name in corpus_inventory(store)}


def replay_case(case, payloads, Lifecycle, checkpoint):
    prefix = case["prefix"] + "/"
    try:
        with replay_scratch(case, payloads) as store:
            before = scratch_snapshot(store)
            lifecycle = Lifecycle(_ScratchPath(store))
            policy, state = lifecycle.load()
            observed = checkpoint(policy, state)
            status = lifecycle.status()
            expected = read_json(payloads[prefix + "checkpoint.json"])
            receipt = read_json(payloads[prefix + "receipt.json"])
            request = read_json(payloads[prefix + "request.json"])
            row = state["requests"].get(case["request_id"])
            require(observed == expected and row is not None, "FOUNDATION_LEGACY_MISMATCH")
            require(row["raw"] == request and "association" not in row
                    and "observations" not in row and "cancellation" not in row,
                    "FOUNDATION_LEGACY_MISMATCH")
            require((row["intent"]["id"] if row["intent"] else None) == case["expected_intent"]
                    and state["current"]["operator"] == case["expected_operator"]
                    and state["receipts"].get(case["receipt_id"]) == receipt
                    and status["head"] == state["head"] and status["execution_enabled"] is False,
                    "FOUNDATION_LEGACY_MISMATCH")
            require(scratch_snapshot(store) == before, "FOUNDATION_LEGACY_MISMATCH")
            return {"case_id": case["case_id"], "state": "verified",
                    "request_sha256": request["sha256"], "journal_head": state["head"],
                    "receipt_sha256": digest(payloads[prefix + "receipt.json"]),
                    "checkpoint_sha256": observed["sha256"], "bytes_unchanged": True}
    except AcceptanceError:
        raise
    except (ValueError, OSError, TypeError, KeyError, RuntimeError) as exc:
        raise AcceptanceError("FOUNDATION_LEGACY_MISMATCH") from exc


def inspect_legacy(fixtures_root):
    """Replay a pinned, quiescent corpus in trusted job scratch."""
    require(descriptor_supported(), "FOUNDATION_UNSUPPORTED_HOST")
    root = absolute_root(fixtures_root)
    with directory_at(None, root.parts) as corpus:
        original_root = file_generation(os.fstat(corpus))
        raw_manifest, definition, payloads, records = fixture_inputs(corpus)
        held = held_cases(payloads[definition["matrix"]], {c["case_id"] for c in definition["legacy_cases"]})
        Lifecycle, checkpoint = verify_source(definition["source_files"])
        results = [replay_case(case, payloads, Lifecycle, checkpoint) for case in definition["legacy_cases"]]
        verify_corpus_unchanged(root, original_root, {"manifest.json": raw_manifest, **payloads}, records)
    return {"schema": "aegis.foundation-acceptance/v1", "qualification": "reconstructed_fixture_only",
            "corpus_sha256": digest(raw_manifest), "source_manifest_sha256": digest(encoded(definition["source_files"])),
            "legacy_cases": results, "dependency_held": held, "native_authority": "not_established",
            "workflow_restart": "held"}


def verify_corpus_unchanged(root, original_root, payloads, records):
    with directory_at(None, root.parts) as corpus:
        require(file_generation(os.fstat(corpus)) == original_root, "FOUNDATION_FIXTURE_HASH_MISMATCH")
        require_quiescent_corpus(corpus)
        for name, raw in payloads.items():
            try:
                current = read_file(corpus, name, len(raw), protected=True)
            except AcceptanceError as exc:
                if exc.code == "FOUNDATION_CORPUS_TOO_LARGE":
                    raise AcceptanceError("FOUNDATION_FIXTURE_HASH_MISMATCH") from exc
                raise
            require(current == raw, "FOUNDATION_FIXTURE_HASH_MISMATCH")
        inventory = corpus_inventory(corpus, protected=True)
        require(set(inventory) == set(payloads))
        require(inventory == records, "FOUNDATION_FIXTURE_HASH_MISMATCH")


class _ReplayParser(argparse.ArgumentParser):
    def error(self, message):
        raise AcceptanceError("FOUNDATION_CORPUS_INVALID")


def main(argv=None):
    parser = _ReplayParser(description=__doc__)
    parser.add_argument("--fixtures", required=True)
    parser.add_argument("command", choices=("legacy",))
    try:
        args = parser.parse_args(argv)
        result = inspect_legacy(args.fixtures)
    except AcceptanceError as exc:
        print(encoded({"schema": "aegis.foundation-acceptance-error/v1", "code": exc.code}).decode())
        return 2
    print(encoded(result).decode())
    return 0


if __name__ == "__main__":
    sys.exit(main())
