# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""One start keeps the physical environment selected by its approved link."""
import base64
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


def storage_os(*, readlink=os.readlink, stat_entry=os.stat):
    return SimpleNamespace(readlink=readlink, supports_dir_fd={readlink}, stat=stat_entry,
                           fsencode=os.fsencode, geteuid=os.geteuid)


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
