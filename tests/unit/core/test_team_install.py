# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""One start keeps the physical environment selected by its approved link."""
import base64
from contextlib import nullcontext
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
from types import SimpleNamespace

import pytest

from conftest import symlink_or_skip
from aegis_core import kernel_identity, team_install as install
from aegis_core.team_host_registry import HOST_KINDS
from aegis_core.team_install_files import InstallRefusal, PackageFile, PACKAGES

MARKER = "unapproved-marker"
DATA = "aegis_core/data.txt"
SITE = "lib/runtime/site"
ACTIONS = dict(InstallRefusal.actions, **{
    "capability_missing": "Use Linux storage with descriptor operations, directory locking and sync.",
    "unsafe_root": "Use physical folders of the owner, the install folder with mode 700 and the environments made with umask 022, then retry.",
    "busy": "Wait for the holder to finish and retry.",
    "lock_unavailable": "Restore directory locking before retrying.",
    "record_io": "Inspect the saved state, restore storage and run a fresh check.",
    "record_missing": "Run check for the intended pair.",
    "record_invalid": "Preserve the evidence and restore the trusted control record before checking again.",
    "stage_present": "Inspect the unexpected entry and have its owner clear the conflict before checking.",
    "target_present": "Resolve the named target conflict and check again.",
    "target_unreadable": "Restore access to the target and check again.",
    "facts_unavailable": "Restore local mount and resolver observations and check again.",
    "facts_changed": "Review the changed host settings and run a fresh check.",
    "lease_unavailable": "Restore the lease reader and run a fresh check.",
    "lease_invalid": "Obtain a complete typed lease census and check again.",
    "lease_blocked": "Wait for the named operation to finish and check again.",
    "lease_stale": "Refresh the named lease evidence and check again.",
    "stale_pass": "Run a new check for this exact request.",
    "newer_state": "Use the journal-aware version to inspect and recover the installation.",
    "request_invalid": "Supply approved installed targets in the documented form.",
    "wrong_link": "Inspect the physical environments and select the installation with the approved current link.",
    "unexpected_write": "Prepare a new environment with the approved file permissions, for example with umask 022.",
    "mode_changed": "Prepare a new environment with the approved modes.",
    "bytes_changed": "Check the approved package and prepare a matching environment.",
    "binding_changed": "Verify the physical environments and run a new check.",
    "evidence_limit": "Use a smaller approved installation and bounded evidence.",
})


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(0o644)


def prepare(root, env, value, extra=False, omit=False):
    site = root / env / SITE
    payload = {name + "/__init__.py": b"" for name in PACKAGES}
    payload["aegis_core/_version.py"] = b'__version__ = "1.0"\n'
    if not omit:
        payload[DATA] = value
    if extra:
        payload["aegis_core/" + MARKER] = b"extra"
    rows, lines = [], []
    for name, data in sorted(payload.items()):
        write(site / name, data)
        sha = hashlib.sha256(data)
        rows.append(PackageFile(name, 0o644, len(data), sha.hexdigest()))
        encoded = base64.urlsafe_b64encode(sha.digest()).rstrip(b"=").decode("ascii")
        lines.append(f"{name},sha256={encoded},{len(data)}\n")
    record = "sample-1.0.dist-info/RECORD"
    write(site / record, ("".join(lines) + record + ",,\n").encode("ascii"))
    for folder, _, _ in os.walk(root / env):
        Path(folder).chmod(0o755)
    body = [[row.name, row.size, row.sha256] for row in rows]
    text = json.dumps(["aegis.installed-package/v1", body], separators=(",", ":"))
    return install.Target(env, SITE, hashlib.sha256(text.encode("ascii")).hexdigest(), tuple(rows))


@pytest.fixture
def package(tmp_path):
    if not kernel_identity.descriptor_supported():
        pytest.skip("requires descriptor storage and directory locks")
    root = tmp_path / MARKER
    root.mkdir()
    root.chmod(0o700)
    first = prepare(root, "a", b"old")
    second = prepare(root, "b", b"new")
    symlink_or_skip("a", root / "current")
    return root, first, second


def snapshot(root):
    state = {}
    for path in [root, *root.rglob("*")]:
        info = path.lstat()
        contents = None
        if stat.S_ISLNK(info.st_mode):
            contents = os.readlink(path)
        elif stat.S_ISREG(info.st_mode):
            contents = path.read_bytes()
        state[path.relative_to(root)] = info.st_mode, info.st_ctime_ns, contents
    return state


def count_open():
    if kernel_identity.descriptor_supported():
        return len(os.listdir("/proc/self/fd"))
    return None


def refused(root, target, reason, place="", *, watch=None, changed=None):
    watched = watch if watch is not None else root
    before = snapshot(watched)
    count = count_open()
    with pytest.raises(install.CheckRefusal) as caught:
        install.resolve_current(root, target)
    assert count_open() == count
    assert snapshot(watched) == (changed[0] if changed else before)
    error = caught.value
    for shown in (error.args, str(error), repr(error), error.as_dict()):
        assert MARKER not in str(shown)
    assert error.__suppress_context__
    assert error.as_dict() == dict(reason=reason, place=place, next_action=ACTIONS[reason],
                                   code=1, status="refused")


def storage_os(*, readlink=os.readlink, stat_entry=os.stat, fsync=os.fsync):
    return SimpleNamespace(readlink=readlink, supports_dir_fd={readlink}, stat=stat_entry,
                           fsencode=os.fsencode, geteuid=os.geteuid, fsync=fsync)


def test_physical_start(package, monkeypatch):
    root, first, second = package
    calls = []

    def observed(name, *, dir_fd):
        calls.append(name)
        return os.readlink(name, dir_fd=dir_fd)

    monkeypatch.setattr(install, "os", storage_os(readlink=observed))
    before, count = snapshot(root), count_open()
    folder = install.resolve_current(root, first)
    assert count_open() == count and snapshot(root) == before
    assert calls == ["current"]
    assert folder == root / "a"
    (root / "current").unlink()
    symlink_or_skip("b", root / "current")
    assert (folder / SITE / DATA).read_bytes() == b"old"
    assert install.resolve_current(root, second) == root / "b"
    assert calls == ["current", "current"]


def test_exact_link(package):
    root, target, _ = package
    link = root / "current"
    link.unlink()
    refused(root, target, "wrong_link", "current")
    write(link, b"a")
    refused(root, target, "wrong_link", "current")
    for text in ("./a", "../a", str(root / "a"), "b", "missing", "a\n"):
        link.unlink()
        symlink_or_skip(text, link)
        refused(root, target, "wrong_link", "current")
    link.unlink()
    symlink_or_skip("a", link)
    (root / "a").rename(root / "hidden")
    refused(root, target, "wrong_link", "current")


def test_approved_bytes(package):
    root, target, _ = package
    site = root / "a" / SITE
    path = site / DATA
    write(path, b"bad")
    refused(root, target, "file_changed", "current/" + DATA)
    path.unlink()
    refused(root, target, "file_missing", "current/" + DATA)
    prepare(root, "a", b"bad")
    refused(root, target, "bytes_changed", "current/" + DATA)
    path.unlink()
    prepare(root, "a", b"", omit=True)
    refused(root, target, "bytes_changed", "current/" + DATA)
    prepare(root, "a", b"old", extra=True)
    refused(root, target, "bytes_changed", "current")
    (site / "aegis_core" / MARKER).unlink()
    refused(root, target, "file_missing", "current")
    prepare(root, "a", b"old")
    refused(root, target._replace(digest="0" * 64), "bytes_changed", "current")
    write(site / "aegis_core" / MARKER, b"extra")
    refused(root, target, "file_unlisted", "current/aegis_core")


def test_modes(package):
    root, target, _ = package
    for disk, approved, reason in (
        (0o444, 0o644, "mode_changed"), (0o644, 0o444, "unexpected_write"),
        (0o664, 0o644, "unexpected_write"), (0o664, 0o664, "unexpected_write"),
        (0o4644, 0o4644, "unexpected_write"),
    ):
        (root / "a" / SITE / DATA).chmod(disk)
        rows = tuple(row._replace(mode=approved) if row.name == DATA else row for row in target.files)
        refused(root, target._replace(files=rows), reason, "current/" + DATA)


def test_folders(package):
    root, target, _ = package
    for bad in (str(root), Path("relative"), Path("//bad"), root / "..", root / "x\0",
                root / "absent", root / ("é" * 4096), root.joinpath(*(["x"] * 128))):
        refused(bad, target, "unsafe_root", watch=root)
    alias = root.parent / "alias"
    symlink_or_skip(root, alias)
    refused(alias, target, "unsafe_root", watch=root.parent)
    root.chmod(0o755)
    refused(root, target, "unsafe_root")
    root.chmod(0o700)
    for folder in (root / "a", root / "a/lib", root / "a" / SITE):
        folder.chmod(0o775)
        refused(root, target, "unsafe_root", "current")
        folder.chmod(0o755)
    middle = root / "a/lib/runtime"
    middle.rename(root / "moved")
    refused(root, target, "root_missing", "current")
    symlink_or_skip(root / "moved", middle)
    refused(root, target, "unsafe_root", "current")


def test_binding(package, monkeypatch):
    root, target, _ = package
    original = install.measure

    def exchange(*args, **kwargs):
        result = original(*args, **kwargs)
        if change == "mode":
            (root / "a/lib").chmod(0o750)
        else:
            folder = root if change == "root" else root / "a"
            old = folder.rename(root.parent / ("old-" + change))
            shutil.copytree(old, folder, symlinks=True)
        changed.append(snapshot(root.parent))
        return result

    monkeypatch.setattr(install, "measure", exchange)
    for change in ("env", "mode", "root"):
        changed = []
        reason, place = ("unsafe_root", "") if change == "root" else ("binding_changed", "current")
        refused(root, target, reason, place, watch=root.parent, changed=changed)


def test_shapes(package, monkeypatch):
    root, target, _ = package
    rows = target.files
    monkeypatch.setattr(install, "open_directory", lambda *a, **kw: pytest.fail("opened before validation"))
    for bad in (None, target._replace(files=list(rows)), target._replace(files=()),
                target._replace(files=rows + rows[-1:]), target._replace(files=rows[::-1]),
                target._replace(digest="A" * 64), target._replace(env="é"), target._replace(env="a\n"),
                target._replace(site="lib/../site"), target._replace(site="lib//site"),
                target._replace(site="x/" * 8 + "x"), target._replace(site="x" * 65)):
        refused(root, bad, "request_invalid")
    for name in ("current", "switch.json", "check.json", ".next"):
        refused(root, target._replace(env=name), "request_invalid")
    for row in (rows[0]._replace(size=True), rows[0]._replace(mode=False),
                rows[0]._replace(mode=0o10000), rows[0]._replace(sha256="z" * 64),
                rows[0]._replace(size=install.MAX_FILE_BYTES + 1), tuple(rows[0])):
        refused(root, target._replace(files=(row,)), "request_invalid")
    for name in ("aegis_core", "other/a", "aegis_core/.", "aegis_core/__pycache__/a",
                 "aegis_core/..", "aegis_core/" + "x" * 256, "aegis_core/" + "a/" * 15 + "x"):
        refused(root, target._replace(files=(rows[0]._replace(name=name),)), "request_invalid")
    for bad in (Path("/" + "x" * 4093), Path("/").joinpath(*(["x"] * 125))):
        refused(bad, target, "evidence_limit", watch=root)


def test_limits(package, monkeypatch):
    root, target, _ = package
    count, total = len(target.files), sum(row.size for row in target.files)
    monkeypatch.setattr(install, "MAX_FILES", count)
    monkeypatch.setattr(install, "MAX_TOTAL_BYTES", total)
    assert install.resolve_current(root, target) == root / "a"
    monkeypatch.setattr(install, "MAX_FILES", count - 1)
    refused(root, target, "evidence_limit")
    monkeypatch.setattr(install, "MAX_FILES", count)
    monkeypatch.setattr(install, "MAX_TOTAL_BYTES", total - 1)
    refused(root, target, "evidence_limit")


def test_unsupported(tmp_path, monkeypatch):
    monkeypatch.setattr(install, "descriptor_supported", lambda: False)
    row = PackageFile(DATA, 0o644, 1, "0" * 64)
    refused(tmp_path, install.Target("a", SITE, row.sha256, (row,)), "capability_missing")


def test_lock(package, monkeypatch):
    root, target, _ = package
    original = install.measure
    calls = []

    def concurrent(*args, **kwargs):
        if not calls:
            calls.append(True)
            refused(root, target, "busy")
        return original(*args, **kwargs)

    def failed(directory):
        raise kernel_identity.IdentityError(cause)

    monkeypatch.setattr(install, "measure", concurrent)
    assert install.resolve_current(root, target) == root / "a"
    assert calls
    assert install.resolve_current(root, target) == root / "a"
    monkeypatch.setattr(install, "owner_directory_lock", failed)
    for cause, reason in (("unsupported", "capability_missing"), ("unavailable", "lock_unavailable")):
        refused(root, target, reason)


def test_newer_state(package):
    root, target, _ = package
    path = root / "switch.json"
    write(path, b"")
    refused(root, target, "newer_state")
    path.unlink()
    symlink_or_skip("absent", path)
    refused(root, target, "newer_state")


def test_storage_errors(package, monkeypatch):
    root, target, _ = package
    original = install.open_directory

    def fail_close(descriptor):
        os.close(descriptor)
        raise OSError(MARKER)

    def opening(*args, **kwargs):
        return original(*args, close_fd=fail_close, **kwargs)

    monkeypatch.setattr(install, "open_directory", opening)
    refused(root, target, "record_io")
    (root / "current").unlink()
    refused(root, target, "wrong_link", "current")
    monkeypatch.setattr(install, "open_directory", original)

    def broken_stat(*args, **kwargs):
        raise OSError(MARKER)

    monkeypatch.setattr(install, "os", storage_os(stat_entry=broken_stat))
    refused(root, target, "record_io")


def test_inherited(package, monkeypatch):
    root, target, _ = package
    assert install.CheckRefusal.actions == ACTIONS

    def fail(*args, **kwargs):
        raise InstallRefusal(reason, "aegis_core")

    monkeypatch.setattr(install, "measure", fail)
    for reason in InstallRefusal.actions:
        refused(root, target, reason, "current/aegis_core")


def compact(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def fingerprint(value):
    return hashlib.sha256(compact(value)).hexdigest()


def record(body):
    return compact([body, fingerprint(body)])


def plant(root, raw):
    path = root / "check.json"
    path.write_bytes(raw)
    path.chmod(0o600)
    return path


@pytest.fixture
def history(package):
    root, old, new = package

    def side(target):
        return [target.env, target.site, [7, 1], [7, 2], "1!2+local", "a-1!2+local.dist-info",
                target.digest, [list(row) for row in target.files]]

    leases = [["current", "run", "active", 0, "a", "a" * 64],
              ["update", "change", "done", 2**64 - 1, "b", "b" * 64]]
    body = ["check/1", "PASS", "c" * 32, fingerprint(None), [7, 3], side(old), side(new),
            ["d", "e"], [True, leases], [7, 2**64 - 1, "d" * 64, "e" * 64], None]
    return root, body


def inspect_history(root, expected, *, changed=None):
    before, count = snapshot(root), count_open()
    if isinstance(expected, str):
        with pytest.raises(install.CheckRefusal) as caught:
            install.read_check(root)
        error = caught.value
        for shown in (error.args, str(error), repr(error), error.as_dict()):
            assert MARKER not in str(shown)
        assert error.__suppress_context__
        assert error.as_dict() == dict(reason=expected, place="", next_action=ACTIONS[expected],
                                       code=1, status="refused")
    else:
        result = install.read_check(root)
        assert type(result) is install.Decision
        assert result == expected
        assert MARKER not in repr(result)
    assert count_open() == count
    assert snapshot(root) == (changed[0] if changed else before)


def test_historical_pass(history):
    root, body = history
    plant(root, record(body))
    expected = ("PASS", fingerprint(body), "", "", "")
    inspect_history(root, expected)
    (root / "current").unlink()
    for env in ("a", "b"):
        shutil.rmtree(root / env)
    inspect_history(root, expected)


def test_historical_hold(history):
    root, _ = history
    for reason, advice in ACTIONS.items():
        plant(root, record(["check/1", "HOLD", reason, "leases/item"]))
        inspect_history(root, ("HOLD", None, reason, "leases/item", advice))


def test_history_storage(history):
    root, body = history
    inspect_history(root, "record_missing")
    path = root / "check.json"
    other = root / "other"
    symlink_or_skip(other, path)
    inspect_history(root, "record_invalid")
    path.unlink()
    raw = record(body)
    plant(root, raw)
    os.link(path, other)
    inspect_history(root, "record_invalid")
    other.unlink()
    for mode in (0o400, 0o644, 0o700, 0o4600):
        path.chmod(mode)
        inspect_history(root, "record_invalid")
    path.chmod(0o600)
    with path.open("ab") as stream:
        stream.truncate(16 * 1024 * 1024 + 1)
    inspect_history(root, "record_invalid")
    plant(root, raw)
    inspect_history(root, ("PASS", fingerprint(body), "", "", ""))


def test_history_encoding(history):
    root, body = history
    raw = record(body)
    for damaged in (raw[:-1], raw + b"\n", raw.replace(b"PASS", b"P\\u0041SS"),
                    b'{"x":1,"x":2}', b'\xff', compact([body, "0" * 64]), compact([body]),
                    record([]), record("abcd"), record(body[:-1]), record(body + [0]),
                    record(["check/2", "HOLD", "busy", ""]),
                    record(["check/1", "HOLD", MARKER, ""]),
                    record(["check/1", "HOLD", "busy", "../" + MARKER]),
                    record(["check/1", "HOLD", "busy", None])):
        plant(root, damaged)
        inspect_history(root, "record_invalid")


def test_history_preflight(history, monkeypatch):
    root, _ = history

    def unexpected(text):
        pytest.fail("parser reached before lexical refusal")

    monkeypatch.setattr(install, "strict_loads", unexpected)
    for raw in (b"[" * 13 + b"]" * 13, compact(["x" * 4097]), b"1" * 21,
                compact([0] * 8193), compact([[0] * 8000] * 25)):
        plant(root, raw)
        inspect_history(root, "record_invalid")


def test_history_nested(history):
    root, body = history
    rows = body[8][1]
    for path, values in (
        ((0,), (1, "check/2")), ((1,), (True, "HOLD")), ((2,), (0, "F" * 32, "a" * 31)),
        ((3,), (None, "f" * 64)), ((4,), ("12", [True, 0], [7, 2**64], [7, -1])),
        ((5,), ("abcdefgh", [])), ((6,), (None, body[5])), ((7,), ("de", ["e", "d"],
         ["e", "e"], ["a"], ["b"], ["current"], [1], [f"z{i:03}" for i in range(129)])),
        ((8,), ("xy", [1, []], [False, []])), ((9,), ("abcd", [])), ((10,), ("a" * 64,)),
        ((5, 0), ("current",)), ((6, 1), ("../site",)), ((5, 2), ("12", [False, 1])),
        ((6, 3), ([1], [0, True])), ((5, 4), (1, "", " x", "x\ny", "x" * 65)),
        ((6, 5), (1, "a", ".dist-info", "a/b.dist-info", "a\\b.dist-info",
                  "a b.dist-info", "aé.dist-info", "a" * 246 + ".dist-info")),
        ((6, 6), (0, "x" * 64)), ((5, 7), ("", [], ["abcd"], [[1]], [[DATA, 1, True, "a" * 64]])),
        ((8, 1), ("", ["abcdef"], [rows[0], rows[0]], rows[::-1],
                  [[f"r{i:04}", *rows[0][1:]] for i in range(1025)])),
        ((8, 1, 0, 0), ("bad/name", None)), ((8, 1, 0, 1), ("change", "other", [])),
        ((8, 1, 0, 2), ("stale", "other", None)), ((8, 1, 0, 3), (True, -1, 2**64)),
        ((8, 1, 0, 4), ("current",)), ((8, 1, 0, 5), ("X" * 64,)),
        ((9, 0), (8, True)), ((9, 1), (True, -1, 2**64)), ((9, 2), (None,)), ((9, 3), ("",)),
    ):
        for value in values:
            damaged = json.loads(compact(body))
            target = damaged
            for index in path[:-1]:
                target = target[index]
            target[path[-1]] = value
            plant(root, record(damaged))
            inspect_history(root, "record_invalid")


def test_history_unsupported(tmp_path, monkeypatch):
    monkeypatch.setattr(install, "descriptor_supported", lambda: False)
    monkeypatch.setattr(install, "open_directory", lambda *a, **kw: pytest.fail("opened"))
    inspect_history(tmp_path, "capability_missing")


def test_history_exclusion(history, monkeypatch):
    root, body = history
    plant(root, b"bad")
    switch = root / "switch.json"
    symlink_or_skip("missing", switch)
    inspect_history(root, "newer_state")
    switch.unlink()
    original = install.ConfinedFile

    def concurrent(parent, name):
        inspect_history(root, "busy")
        return original(parent, name)

    monkeypatch.setattr(install, "ConfinedFile", concurrent)
    inspect_history(root, "record_invalid")
    plant(root, record(body))
    inspect_history(root, ("PASS", fingerprint(body), "", "", ""))


def test_history_io(history, monkeypatch):
    root, body = history
    plant(root, record(body))
    original = install.ConfinedFile

    def fail(*args, **kwargs):
        raise fault

    monkeypatch.setattr(install, "ConfinedFile", lambda *args: SimpleNamespace(read_checked=fail))
    for fault in (OSError(MARKER), install.ConfinedFileError("changed"),
                  install.ConfinedFileError("io")):
        inspect_history(root, "record_io")
    monkeypatch.setattr(install, "ConfinedFile", original)
    inspect_history(root, ("PASS", fingerprint(body), "", "", ""))


def test_history_replaced_root(history, monkeypatch):
    root, body = history
    plant(root, record(body))
    original = install.ConfinedFile
    changed = []

    def exchange(parent, name):
        old = root.rename(root.parent / "moved")
        shutil.copytree(old, root, symlinks=True)
        changed.append(snapshot(root))
        return original(parent, name)

    monkeypatch.setattr(install, "ConfinedFile", exchange)
    inspect_history(root, "unsafe_root", changed=changed)


RUN = install.Lease("run1", "run", "active", 1, "retained", "1" * 64)
DONE = install.Lease("update", "change", "done", 2, "b", "2" * 64)


def unchanged_tree(root):
    state = snapshot(root)
    state.pop(Path("check.json"), None)
    mode, _, data = state[Path(".")]
    state[Path(".")] = mode, None, data
    return state


class Live:
    def __init__(self, root, old, new):
        self.root = root
        self.path = root / "check.json"
        self.request = install.Request(old, new, ("d", "e"), None)
        self.observed = install.Facts(root.stat().st_dev, 7, "3" * 64, "4" * 64)
        self.census = install.Census(True, ())
        self.facts = lambda fd: self.observed
        self.leases = lambda: self.census
        self.changed = None

    def call(self, *token, reason="", place="", writes=False):
        root = self.root
        before, count = snapshot(root), count_open()
        tree = unchanged_tree(root)
        action = install.verify if token else install.check
        with pytest.raises(install.CheckRefusal) if reason else nullcontext() as caught:
            result = action(root, self.request, *token, leases=self.leases, facts=self.facts)
        assert count_open() == count
        if writes or not token and not reason:
            assert unchanged_tree(root) == (self.changed if self.changed is not None else tree)
            assert stat.S_IMODE(self.path.stat().st_mode) == 0o600
            assert MARKER.encode() not in self.path.read_bytes()
        else:
            assert snapshot(root) == (self.changed if self.changed is not None else before)
        self.changed = None
        if reason:
            error = caught.value
            for shown in (error.args, str(error), repr(error), error.as_dict()):
                assert MARKER not in str(shown)
            assert error.__suppress_context__
            assert error.as_dict() == dict(reason=reason, place=place, next_action=ACTIONS[reason],
                                           code=1, status="refused")
        else:
            assert type(result) is install.Decision
            assert MARKER not in repr(result)
            return result

    def passed(self):
        decision = self.call()
        assert decision == ("PASS", fingerprint(json.loads(self.path.read_bytes())[0]), "", "", "")
        return decision

    def hold(self, reason, place="", *token):
        expected = install.Decision("HOLD", None, reason, place, ACTIONS[reason])
        if token:
            self.call(*token, reason=reason, place=place, writes=True)
        else:
            assert self.call() == expected
        assert self.path.read_bytes() == record(["check/1", "HOLD", reason, place])
        inspect_history(self.root, expected)
        self.call("bad", reason=reason, place=place)


@pytest.fixture
def live(package):
    return Live(*package)


def test_live_pass(live):
    def identity(path):
        info = path.stat()
        return [info.st_dev, info.st_ino]

    def side(target):
        env = live.root / target.env
        return [target.env, SITE, identity(env), identity(env / SITE), "1.0",
                "sample-1.0.dist-info", target.digest, [list(row) for row in target.files]]

    runs = tuple(RUN._replace(record=host, binding=fingerprint(host)) for host in HOST_KINDS)
    for rows in ((), (DONE,), (DONE, *runs)):
        live.census = install.Census(True, rows)
        saved = live.passed()
        nonce = json.loads(live.path.read_bytes())[0][2]
        assert len(nonce) == 32 and bytes.fromhex(nonce).hex() == nonce
        body = ["check/1", "PASS", nonce, fingerprint(None), identity(live.root),
                side(live.request.old), side(live.request.new), ["d", "e"],
                [True, sorted(map(list, rows))], list(live.observed), None]
        assert live.path.read_bytes() == record(body)
        assert saved == ("PASS", fingerprint(body), "", "", "")
        inspect_history(live.root, saved)
        assert live.call(saved.token) == saved
        assert live.passed().token != saved.token
        live.call(saved.token, reason="stale_pass")


def timeout(*args):
    raise TimeoutError(MARKER)


def test_live_leases(live):
    blocked = DONE._replace(state="active")
    stale = RUN._replace(state="stale")
    for rows, reason, place in (
        ((blocked, stale), "lease_stale", "leases/run1"),
        ((stale, blocked._replace(record="a")), "lease_blocked", "leases/a"),
        ((blocked, blocked), "lease_invalid", "leases/1"),
        ((blocked, RUN._replace(revision=True)), "lease_invalid", "leases/1"),
        ((blocked, RUN._replace(state=MARKER)), "lease_invalid", "leases/1"),
    ):
        live.census = install.Census(True, rows)
        live.hold(reason, place)
    live.census = install.Census(False, ())
    live.hold("lease_invalid")
    live.leases = timeout
    live.hold("lease_unavailable")


def test_live_renewal(live):
    for rows in ((DONE,), (RUN, DONE, RUN._replace(record="b")), (RUN._replace(revision=2), DONE),
                 (RUN._replace(binding="5" * 64), DONE), (RUN._replace(env="a"), DONE),
                 (RUN._replace(state="done"), DONE), (RUN, DONE._replace(kind="run")),
                 (DONE._replace(revision=3), RUN._replace(revision=2))):
        baseline = live.census = install.Census(True, (DONE, RUN))
        token = live.passed().token
        live.census = install.Census(True, rows)
        name = "b" if len(rows) == 3 else "update" if rows[0] == RUN else "run1"
        live.hold("lease_stale", "leases/" + name, token)
        live.census = baseline
        live.call(token, reason="lease_stale", place="leases/" + name)


def test_live_bytes(live):
    root = live.root
    for env, side, data in (("a", "old", b"old"), ("b", "new", b"new")):
        path = root / env / SITE / DATA
        token = live.passed().token
        write(path, b"bad")
        live.hold("file_changed", side + "/" + DATA, token)
        path.unlink()
        live.hold("file_missing", side + "/" + DATA)
        prepare(root, env, b"bad")
        live.hold("bytes_changed", side + "/" + DATA)
        prepare(root, env, data)
        live.call(token, reason="bytes_changed", place=side + "/" + DATA)
    new = live.request.new
    live.request = live.request._replace(new=new._replace(digest="0" * 64))
    live.hold("bytes_changed", "new")
    live.request = live.request._replace(new=new)
    prepare(root, "b", b"new", extra=True)
    live.hold("bytes_changed", "new")
    (root / "b" / SITE / "aegis_core" / MARKER).unlink()
    live.hold("file_missing", "new")


def test_live_modes(live):
    for side, target in (("old", live.request.old), ("new", live.request.new)):
        folder = live.root / target.env / SITE
        for disk, approved, reason in (
            (0o444, 0o644, "mode_changed"), (0o644, 0o444, "unexpected_write"),
            (0o664, 0o644, "unexpected_write"), (0o664, 0o664, "unexpected_write"),
            (0o4644, 0o4644, "unexpected_write"),
        ):
            (folder / DATA).chmod(disk)
            rows = tuple(row._replace(mode=approved) if row.name == DATA else row for row in target.files)
            live.request = live.request._replace(**{side: target._replace(files=rows)})
            live.hold(reason, side + "/" + DATA)
        live.request = live.request._replace(**{side: target})
        (folder / DATA).chmod(0o644)
        folder.chmod(0o775)
        live.hold("unsafe_root", side)
        folder.chmod(0o755)
        moved = folder.rename(live.root / "missing")
        live.hold("root_missing", side)
        moved.rename(folder)


def test_live_link(live):
    root = live.root
    link = root / "current"
    link.unlink()
    live.hold("wrong_link", "current")
    write(link, b"a")
    live.hold("wrong_link", "current")
    for text in ("./a", "../a", str(root / "a"), "b", "missing", "a\n"):
        link.unlink()
        symlink_or_skip(text, link)
        live.hold("wrong_link", "current")
    link.unlink()
    symlink_or_skip("a", link)
    for env, reason, place in (("a", "wrong_link", "current"), ("b", "root_missing", "new")):
        moved = (root / env).rename(root / "missing")
        live.hold(reason, place)
        moved.rename(root / env)


def test_live_binding(live):
    for name, side in (("a", "old"), ("b", "new"), ("b/" + SITE, "new"), ("", "")):
        token = live.passed().token
        folder = live.root / name
        moved = folder.rename(live.root.parent / ("copy-" + token))
        shutil.copytree(moved, folder, symlinks=True)
        live.hold("binding_changed", side, token)


def test_live_absence(live, monkeypatch):
    entry = live.root / "d"
    for kind in ("file", "directory", "link"):
        token = live.passed().token
        if kind == "file":
            write(entry, b"x")
        elif kind == "directory":
            entry.mkdir()
        else:
            symlink_or_skip("missing", entry)
        live.hold("target_present", "absent/0", token)
        if kind == "directory":
            entry.rmdir()
        else:
            entry.unlink()
        live.call(token, reason="target_present", place="absent/0")
    stage = live.root / ".next"
    symlink_or_skip("missing", stage)
    live.hold("stage_present")
    stage.unlink()

    def denied(name, *, dir_fd, follow_symlinks):
        assert not follow_symlinks
        if name == fault:
            raise PermissionError(MARKER)
        return os.stat(name, dir_fd=dir_fd, follow_symlinks=False)

    monkeypatch.setattr(install, "os", storage_os(stat_entry=denied))
    for fault, place in (("e", "absent/1"), (".next", "")):
        live.hold("target_unreadable", place)


def test_live_races(live):
    root = live.root

    def racing():
        if change == "absence":
            write(root / "e", b"x")
        elif change == "link":
            (root / "current").unlink()
            symlink_or_skip("b", root / "current")
        else:
            (root / change / "lib").chmod(0o750)
        live.changed = unchanged_tree(root)
        return live.census

    for change, reason, place in (("a", "binding_changed", "old"), ("b", "binding_changed", "new"),
                                  ("absence", "target_present", "absent/1"),
                                  ("link", "wrong_link", "current")):
        live.leases = lambda: live.census
        token = live.passed().token
        live.leases = racing
        live.hold(reason, place, token)
        if change == "absence":
            (root / "e").unlink()


def test_live_root_exchange(live):
    root = live.root
    saved = live.passed()
    before = snapshot(root)
    moved = root.parent / "moved"

    def exchange():
        root.rename(moved)
        shutil.copytree(moved, root, symlinks=True)
        live.changed = snapshot(root)
        return live.census

    live.leases = exchange
    live.call(saved.token, reason="unsafe_root")
    assert live.path.read_bytes() == (moved / "check.json").read_bytes() == before[Path("check.json")][2]


def test_live_facts(live, monkeypatch):
    calls = []
    measure = install.measure

    def measured(site, *, checkout):
        calls.append(site)
        return measure(site, checkout=checkout)

    def observe(fd):
        assert os.fstat(fd).st_ino == live.root.stat().st_ino
        calls.append("facts")
        live.call(reason="busy")
        return live.observed

    def leases():
        calls.append("leases")
        return live.census

    monkeypatch.setattr(install, "measure", measured)
    live.facts, live.leases = observe, leases
    saved = live.passed()
    assert live.call(saved.token) == saved
    assert calls == [live.root / "a" / SITE, live.root / "b" / SITE, "facts", "leases"] * 2
    for wrong in (None, saved.token + "\n", "0" * 64):
        live.call(wrong, reason="stale_pass")
    live.request = live.request._replace(absent=())
    live.hold("stale_pass", "", saved.token)
    assert len(calls) == 8
    good = live.observed
    for changed in (good._replace(mount_id=8), good._replace(mount_hash="6" * 64),
                    good._replace(resolver_hash="7" * 64)):
        token = live.passed().token
        live.observed = changed
        live.hold("facts_changed", "", token)
        live.observed = good
        live.call(token, reason="facts_changed")
    seen = calls.count("leases")
    for failed in (lambda fd: None, lambda fd: good._replace(device=good.device + 1), timeout):
        live.facts = failed
        live.hold("facts_unavailable")
    assert calls.count("leases") == seen


def test_live_files(live, monkeypatch):
    count = len(live.request.old.files)
    assert count < 11
    monkeypatch.setattr(install, "MAX_FILES", count)
    assert live.call(live.passed().token).status == "PASS"
    live.path.unlink()
    monkeypatch.setattr(install, "MAX_FILES", count - 1)
    live.call(reason="evidence_limit")
    live.call("bad", reason="evidence_limit")


def test_live_total(live, monkeypatch):
    total = sum(row.size for row in live.request.old.files)
    monkeypatch.setattr(install, "MAX_TOTAL_BYTES", total)
    live.passed()
    live.path.unlink()
    monkeypatch.setattr(install, "MAX_TOTAL_BYTES", total - 1)
    live.call(reason="evidence_limit")


def test_live_absent_limit(live, monkeypatch):
    monkeypatch.setattr(install, "MAX_ABSENT", 2)
    live.passed()
    live.path.unlink()
    monkeypatch.setattr(install, "MAX_ABSENT", 1)
    live.call(reason="evidence_limit")


def test_live_lease_limit(live, monkeypatch):
    live.census = install.Census(True, (RUN, DONE))
    monkeypatch.setattr(install, "MAX_LEASES", 2)
    live.passed()
    live.path.unlink()
    monkeypatch.setattr(install, "MAX_LEASES", 1)
    live.hold("evidence_limit")


def test_live_limits(live, monkeypatch):
    live.passed()
    length = live.path.stat().st_size
    live.path.unlink()
    monkeypatch.setattr(install, "MAX_CHECK_BYTES", length)
    live.passed()
    live.path.unlink()
    monkeypatch.setattr(install, "MAX_CHECK_BYTES", length - 1)
    live.hold("evidence_limit")
    size = live.path.stat().st_size
    live.path.unlink()
    monkeypatch.setattr(install, "MAX_CHECK_BYTES", size)
    live.hold("evidence_limit")
    live.path.unlink()
    monkeypatch.setattr(install, "MAX_CHECK_BYTES", size - 1)
    live.call(reason="record_io")


def test_live_unsupported(tmp_path, monkeypatch):
    row = PackageFile(DATA, 0o644, 1, "0" * 64)
    old = install.Target("a", SITE, row.sha256, (row,))
    live = Live(tmp_path, old, old._replace(env="b"))
    monkeypatch.setattr(install, "descriptor_supported", lambda: False)
    monkeypatch.setattr(install, "open_directory", lambda *a, **kw: pytest.fail("opened"))
    for token in ((), ("bad",)):
        live.call(*token, reason="capability_missing")
        for bad in (row._replace(size=install.MAX_FILE_BYTES + 1),
                    row._replace(name="aegis_core/" + "x/" * (install.MAX_DEPTH - 1) + "x")):
            live.request = live.request._replace(old=old._replace(files=(bad,)))
            live.call(*token, reason="request_invalid")
        live.request = live.request._replace(old=old)


def test_live_guards(live, monkeypatch):
    live.call("bad", reason="record_missing")
    plant(live.root, MARKER.encode())
    switch = live.root / "switch.json"

    def both(reason):
        live.call(reason=reason)
        live.call("bad", reason=reason)

    both("record_invalid")
    symlink_or_skip("missing", switch)
    both("newer_state")
    switch.unlink()

    def failed(fd):
        raise kernel_identity.IdentityError(cause)

    monkeypatch.setattr(install, "owner_directory_lock", failed)
    for cause, reason in (("locked", "busy"), ("unsupported", "capability_missing"),
                          ("unavailable", "lock_unavailable")):
        both(reason)


def test_live_publication(live, monkeypatch):
    original = install.ConfinedFile
    saved = live.passed()
    previous = live.path.read_bytes()

    def sync(fd):
        if fault == "sync":
            raise OSError(MARKER)
        os.fsync(fd)

    class Storage(original):
        def publish_bytes(self, raw, **kwargs):
            writes.append(raw)
            if fault == "before":
                raise OSError(MARKER)
            super().publish_bytes(raw, **kwargs)
            if fault == "after":
                raise install.ConfinedFileError("io")

        def read_checked(self, *args, **kwargs):
            raw, info = super().read_checked(*args, **kwargs)
            if writes:
                if fault == "read":
                    raise OSError(MARKER)
                if fault == "data":
                    return previous, info
                if fault == "mode":
                    return raw, SimpleNamespace(st_mode=0o644)
            return raw, info

    monkeypatch.setattr(install, "os", storage_os(fsync=sync))
    monkeypatch.setattr(install, "ConfinedFile", Storage)
    for fault in ("sync", "before", "after", "read", "data", "mode"):
        plant(live.root, previous)
        writes = []
        live.census = install.Census(False, ())
        reason = "capability_missing" if fault == "sync" else "record_io"
        visible = fault not in ("sync", "before")
        live.call(saved.token, reason=reason, writes=visible)
        expected = record(["check/1", "HOLD", "lease_invalid", ""])
        assert writes == ([] if fault == "sync" else [expected])
        assert live.path.read_bytes() == (expected if visible else previous)
    fault = None
    writes = []
    live.census = install.Census(True, ())
    live.passed()


def test_live_confirmation(live, monkeypatch):
    original = install.open_directory

    def opening(*args, **kwargs):
        folder = original(*args, **kwargs)
        if kwargs["components"]:
            return folder

        def check():
            folder.check()
            if live.path.exists():
                checks.append(True)
                if len(checks) == fail_at:
                    raise install.ConfinedFileError("unsafe")

        return SimpleNamespace(fd=folder.fd, identity=folder.identity, observations=folder.observations,
                               close=folder.close, check=check)

    monkeypatch.setattr(install, "open_directory", opening)
    for fail_at in (1, 2):
        checks = []
        live.call(reason="record_io", writes=True)
        assert len(checks) == fail_at
        body = json.loads(live.path.read_bytes())[0]
        assert body[1] == "PASS" and live.path.read_bytes() == record(body)
        live.path.unlink()


def test_live_inherited(live, monkeypatch):
    site = live.root / "b" / SITE
    manifest = "sample-1.0+local.dist-info"
    (site / "sample-1.0.dist-info").rename(site / manifest)
    live.passed()
    assert json.loads(live.path.read_bytes())[0][6][5] == manifest
    measure = install.measure

    def fail(path, *, checkout):
        if path == site:
            raise InstallRefusal(reason, place)
        return measure(path, checkout=checkout)

    monkeypatch.setattr(install, "measure", fail)
    for reason in InstallRefusal.actions:
        for place, expected in (("aegis_core", "new/aegis_core"), (MARKER, "new")):
            live.hold(reason, expected)


def test_live_side_bounds(live, monkeypatch):
    def encode(path):
        if path == site:
            return b"x" * 4097
        return os.fsencode(path)

    boundary = storage_os()
    boundary.fsencode = encode
    monkeypatch.setattr(install, "os", boundary)
    for name, side in (("a", "old"), ("b", "new")):
        site = live.root / name / SITE
        live.hold("evidence_limit", side)
    site = None
    for name, side in (("a", "old"), ("b", "new")):
        manifest = live.root / name / SITE / "sample-1.0.dist-info"
        invalid = manifest.rename(manifest.with_name("bad name.dist-info"))
        live.hold("manifest_invalid", side)
        invalid.rename(manifest)
    live.passed()


def test_live_root_before_hold(live):
    root = live.root
    saved = live.passed()
    moved = root.parent / "retained"
    previous = live.path.read_bytes()

    def exchange():
        root.rename(moved)
        shutil.copytree(moved, root, symlinks=True)
        live.changed = snapshot(root)
        raise TimeoutError(MARKER)

    live.leases = exchange
    live.call(reason="unsafe_root")
    assert live.path.read_bytes() == (moved / "check.json").read_bytes() == previous
    live.leases = lambda: live.census
    live.hold("binding_changed", "", saved.token)
