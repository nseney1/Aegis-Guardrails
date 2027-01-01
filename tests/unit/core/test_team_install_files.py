# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Installed-package list, hash and comparison."""
import hashlib
import json
import os
from pathlib import Path
import stat
import threading
import time
from types import SimpleNamespace

import pytest

from conftest import symlink_or_skip
from aegis_core import team_install_files as core
from aegis_core.storage_confined import ConfinedFileError, descriptor_supported

MARKER = "marker-secret-value"
DIST = "ne-1.0.dist-info"


def needs_store():
    if not descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")


def record_hash(data):
    digest = hashlib.sha256(data).digest()
    return "sha256=" + __import__("base64").urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def write_install(root, version="1.2.3", dist=DIST, files=None):
    payload = {
        "aegis_cli/__init__.py": b"",
        "aegis_core/__init__.py": b"",
        "aegis_core/_version.py": ('__version__ = "%s"\n' % version).encode("ascii"),
        "aegis_core/schema.json": b"{}\n",
        "aegis_mcp/__init__.py": b"",
        "aegis_sdk/__init__.py": b"",
    }
    if files:
        payload.update(files)
    for name, data in payload.items():
        path = root.joinpath(*name.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    _write_record(root, dist, payload)
    return root


def _write_record(root, dist, payload):
    lines = ["%s,%s,%s" % (name, record_hash(payload[name]), len(payload[name]))
             for name in sorted(payload)]
    lines.append("../../../bin/aegis,%s,3" % record_hash(b"bin"))
    lines.append("%s/METADATA,%s,4" % (dist, record_hash(b"meta")))
    lines.append("%s/RECORD,," % dist)
    lines.append("aegis_core/__pycache__/__init__.cpython-312.pyc,,")
    record = root / dist / "RECORD"
    record.parent.mkdir(parents=True, exist_ok=True)
    record.write_bytes(("\n".join(lines) + "\n").encode("ascii"))


def rebuild_record(root, dist=DIST, version=None):
    if version is not None:
        path = root / "aegis_core" / "_version.py"
        path.write_bytes(('__version__ = "%s"\n' % version).encode("ascii"))
    payload = {}
    for package in core.PACKAGES:
        base = root / package
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [name for name in dirnames if name != "__pycache__"]
            for name in filenames:
                file_path = Path(dirpath) / name
                if file_path.is_symlink() or not file_path.is_file():
                    continue
                payload[file_path.relative_to(root).as_posix()] = file_path.read_bytes()
    _write_record(root, dist, payload)


def disk_rows(root):
    rows = []
    for package in core.PACKAGES:
        for dirpath, dirnames, filenames in os.walk(root / package):
            dirnames[:] = [name for name in dirnames if name != "__pycache__"]
            for name in filenames:
                path = Path(dirpath) / name
                if path.is_symlink() or not path.is_file():
                    continue
                data = path.read_bytes()
                rel = path.relative_to(root).as_posix()
                rows.append((rel, stat.S_IMODE(path.stat().st_mode), len(data),
                             hashlib.sha256(data).hexdigest()))
    return sorted(rows)


def digest_from(rows):
    body = [[name, size, sha] for name, _mode, size, sha in rows]
    text = json.dumps(["aegis.installed-package/v1", body], separators=(",", ":"))
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def snapshot(root):
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            path = Path(dirpath) / name
            info = path.lstat()
            found.append((path.relative_to(root).as_posix(), info.st_mode, info.st_size,
                          info.st_mtime_ns, info.st_ctime_ns))
    return tuple(sorted(found))


def descriptors():
    proc = "/proc/self/fd"
    if not os.path.isdir(proc):
        return None
    return len(os.listdir(proc))


def expect(root, reason, place="", *, stable=True, **kwargs):
    opened = descriptors()
    before = snapshot(root) if isinstance(root, Path) and root.exists() else None
    with pytest.raises(core.InstallRefusal) as caught:
        core.measure(root, **kwargs)
    error = caught.value
    assert (error.reason, error.place) == (reason, place)
    assert error.code == 1 and error.status == "refused"
    assert error.next_action == core.InstallRefusal.actions[reason]
    assert not error.place.startswith("/") and "\n" not in error.place
    assert descriptors() == opened
    if before is not None and stable:
        assert snapshot(root) == before
    return error


def hidden(error, marker):
    blob = " ".join((error.reason, error.place, error.next_action, str(error), repr(error),
                     str(error.args), str(error.as_dict())))
    assert marker not in blob


def remove_manifest(root, dist=DIST):
    record = root / dist
    for child in record.iterdir():
        child.unlink()
    record.rmdir()


def test_good_installation_matches_an_independent_digest(tmp_path):
    needs_store()
    root = write_install(tmp_path / "install")
    opened = descriptors()
    before = snapshot(root)
    found = core.measure(root)
    rows = disk_rows(root)
    assert [(item.name, item.mode, item.size, item.sha256) for item in found.files] == rows
    assert found.files == tuple(sorted(found.files))
    assert found.version == "1.2.3"
    assert found.manifest == DIST
    assert found.digest == digest_from(rows)
    assert found.identity == {"version": "1.2.3", "digest": found.digest}
    assert found.root == root
    assert snapshot(root) == before and descriptors() == opened


def test_path_mode_and_distribution_name_do_not_change_the_digest(tmp_path):
    needs_store()
    left = write_install(tmp_path / "left", dist="ne-1.0.dist-info")
    right = write_install(tmp_path / "right", dist="other-9.dist-info")
    os.chmod(left / "aegis_core" / "schema.json", 0o644)
    os.chmod(right / "aegis_core" / "schema.json", 0o600)
    first, second = core.measure(left), core.measure(right)
    assert first.digest == second.digest == digest_from(disk_rows(left))
    assert first.version == second.version
    assert core.compare(first.files, second.files) == (
        core.Change("aegis_core/schema.json", "mode"),)


@pytest.mark.parametrize("case,reason,place", [
    ("missing", "file_missing", "aegis_core/schema.json"),
    ("changed", "file_changed", "aegis_core/schema.json"),
    ("module", "file_unlisted", "aegis_core"),
    ("empty_folder", "file_unlisted", "aegis_core"),
    ("folder_file", "file_unlisted", "aegis_core"),
    ("bytecode", "file_unlisted", "aegis_core"),
    ("unusual", "file_unlisted", "aegis_core"),
    ("link", "file_unsafe", "aegis_core/schema.json"),
    ("package_link", "file_unsafe", "aegis_sdk"),
    ("pipe", "file_unsafe", "aegis_core/schema.json"),
])
def test_file_defects(tmp_path, case, reason, place):
    needs_store()
    root = write_install(tmp_path / "install")
    schema = root / "aegis_core" / "schema.json"
    if case == "missing":
        schema.unlink()
    elif case == "changed":
        schema.write_bytes(schema.read_bytes() + b"x")
    elif case == "module":
        (root / "aegis_core" / "extra.py").write_bytes(b"x = 1\n")
    elif case == "empty_folder":
        (root / "aegis_core" / "extra").mkdir()
    elif case == "folder_file":
        folder = root / "aegis_core" / "extra"
        folder.mkdir()
        (folder / "inside.py").write_bytes(b"x = 1\n")
    elif case == "bytecode":
        (root / "aegis_core" / "extra.pyc").write_bytes(b"pyc")
    elif case == "unusual":
        (root / "aegis_core" / "odd name.json").write_bytes(b"x")
    elif case == "link":
        outside = tmp_path / "outside.json"
        outside.write_bytes(schema.read_bytes())
        schema.unlink()
        symlink_or_skip(outside, schema)
    elif case == "package_link":
        moved = tmp_path / "sdk-real"
        (root / "aegis_sdk").rename(moved)
        symlink_or_skip(moved, root / "aegis_sdk", target_is_directory=True)
    else:
        if os.name != "posix" or not hasattr(os, "mkfifo"):
            pytest.skip("named pipes are unavailable")
        schema.unlink()
        os.mkfifo(schema)
        box = []

        def run():
            try:
                core.measure(root)
            except core.InstallRefusal as error:
                box.append(error)

        worker = threading.Thread(target=run)
        worker.start()
        worker.join(2)
        assert not worker.is_alive()
        assert (box[0].reason, box[0].place) == (reason, place)
        return
    expect(root, reason, place)


def test_bytecode_cache_is_ignored_and_a_link_of_that_name_is_refused(tmp_path):
    needs_store()
    root = write_install(tmp_path / "install")
    cache = root / "aegis_core" / "__pycache__"
    cache.mkdir()
    (cache / "__init__.cpython-312.pyc").write_bytes(b"bytecode")
    (cache / "x.cpython-312.pyc.140012345").write_bytes(b"temporary")
    assert core.measure(root).version == "1.2.3"
    linked = write_install(tmp_path / "linked")
    symlink_or_skip(cache, linked / "aegis_core" / "__pycache__", target_is_directory=True)
    expect(linked, "file_unsafe", "aegis_core")


@pytest.mark.parametrize("case", [
    "absent", "utf8", "not_csv", "two_fields", "md5", "repeated", "dotdot",
    "long_field", "other_digits", "percent",
])
def test_manifest_defects(tmp_path, case):
    needs_store()
    root = write_install(tmp_path / "install")
    record = root / DIST / "RECORD"
    if case == "absent":
        record.unlink()
        expect(root, "manifest_missing")
        return
    if case == "utf8":
        record.write_bytes(b"\xff")
    elif case == "not_csv":
        record.write_bytes(b"not-a-record\n")
    elif case == "two_fields":
        record.write_bytes(b"aegis_core/__init__.py,sha256=abc\n")
    elif case == "md5":
        text = record.read_text(encoding="ascii").replace("sha256=", "md5=", 1)
        record.write_bytes(text.encode("ascii"))
    elif case == "repeated":
        text = record.read_text(encoding="ascii")
        first = text.splitlines()[0]
        record.write_bytes((first + "\n" + text).encode("ascii"))
    elif case == "long_field":
        # The csv module stops at 131072 characters, in the middle of the reading.
        record.write_bytes(record.read_bytes() + b"a" * 131073 + b",,\n")
    elif case == "other_digits":
        # str.isdigit() accepts this character, int() does not.
        row = "aegis_core/more.py,%s,\u00b2\n" % record_hash(b"")
        record.write_bytes(record.read_bytes() + row.encode("utf-8"))
    elif case == "percent":
        # The same letters after URL decoding, but another name on disk.
        record.write_bytes(record.read_bytes().replace(b"aegis_core/schema", b"aegis_core/%73chema"))
    else:
        text = record.read_text(encoding="ascii")
        record.write_bytes(("aegis_core/../../outside,sha256=abcd,1\n" + text).encode("ascii"))
    expect(root, "manifest_invalid")


def test_two_distributions_are_ambiguous_and_strangers_are_ignored(tmp_path):
    needs_store()
    root = write_install(tmp_path / "install")
    record = (root / DIST / "RECORD").read_bytes()
    other = root / "other-2.0.dist-info"
    other.mkdir()
    assert core.measure(root).manifest == DIST
    (root / "~ne-1.dist-info").mkdir()
    (root / "~ne-1.dist-info" / "RECORD").write_bytes(record)
    assert core.measure(root).manifest == DIST
    (other / "RECORD").write_bytes(record)
    expect(root, "manifest_ambiguous")


@pytest.mark.parametrize("case", ["missing", "relative", "number", "null", "dotdot", "link"])
def test_root_refusals(tmp_path, case):
    if case == "relative":
        expect(Path("install"), "root_unsafe")
        return
    if case == "number":
        expect(7, "root_unsafe")
        return
    if case == "null":
        expect("/tmp/bad\x00root", "root_unsafe")
        return
    if case == "dotdot":
        expect(Path("/tmp") / ".." / "outside", "root_unsafe")
        return
    needs_store()
    if case == "missing":
        expect(tmp_path / "missing", "root_missing")
        return
    root = write_install(tmp_path / "install")
    link = tmp_path / "link"
    symlink_or_skip(root, link, target_is_directory=True)
    expect(link, "root_unsafe")


def _swap(root, other):
    parent = root.parent
    hold = parent / "hold-install"
    os.rename(root, hold)
    os.rename(other, root)
    return hold


def _unswap(root, other, hold):
    os.rename(root, other)
    os.rename(hold, root)


def test_root_replaced_during_the_read(tmp_path, monkeypatch):
    needs_store()
    root = write_install(tmp_path / "install", version="1.0.0")
    other = write_install(tmp_path / "other", version="2.0.0")
    real = core.open_directory

    def wrapped(opener, path, components=(), **kwargs):
        if components[:1] == ("aegis_cli",):
            _swap(root, other)
        return real(opener, path, components=components, **kwargs)

    monkeypatch.setattr(core, "open_directory", wrapped)
    expect(root, "changed_while_reading", stable=False)


def test_root_replaced_then_restored_is_still_a_change(tmp_path, monkeypatch):
    needs_store()
    root = write_install(tmp_path / "install")
    other = write_install(tmp_path / "other")
    real = core.open_directory
    state = []

    def wrapped(opener, path, components=(), **kwargs):
        if components[:1] == ("aegis_cli",) and not state:
            hold = _swap(root, other)
            try:
                return real(opener, path, components=components, **kwargs)
            finally:
                _unswap(root, other, hold)
                state.append("done")
        return real(opener, path, components=components, **kwargs)

    monkeypatch.setattr(core, "open_directory", wrapped)
    expect(root, "changed_while_reading", checkout=True)


def test_install_during_the_second_manifest_open(tmp_path, monkeypatch):
    needs_store()
    root = write_install(tmp_path / "install", version="1.0.0")
    real = core.open_directory
    seen = []

    def wrapped(opener, path, components=(), **kwargs):
        if components and str(components[0]).endswith(".dist-info"):
            seen.append(components[0])
            if len(seen) == 2:
                rebuild_record(root, version="2.0.0")
        return real(opener, path, components=components, **kwargs)

    monkeypatch.setattr(core, "open_directory", wrapped)
    expect(root, "changed_while_reading", stable=False)
    monkeypatch.setattr(core, "open_directory", real)
    assert core.measure(root).version == "2.0.0"


@pytest.mark.parametrize("gone,checkout", [("zz-1.dist-info", False), ("sub", True)])
def test_folder_that_vanishes_before_it_is_opened_is_a_change(tmp_path, monkeypatch, gone, checkout):
    needs_store()
    root = write_install(tmp_path / "install", files={"aegis_core/sub/more.py": b""})
    if checkout:
        remove_manifest(root)
    else:
        (root / gone).mkdir()
    real = core.open_directory

    def wrapped(opener, path, components=(), **kwargs):
        if components and components[-1] == gone:
            next(root.rglob(gone)).rename(tmp_path / "moved")
        return real(opener, path, components=components, **kwargs)

    monkeypatch.setattr(core, "open_directory", wrapped)
    expect(root, "changed_while_reading", stable=False, checkout=checkout)
    monkeypatch.setattr(core, "open_directory", real)
    assert core.measure(root, checkout=checkout).version == "1.2.3"


def test_install_during_the_sdk_open(tmp_path, monkeypatch):
    needs_store()
    root = write_install(tmp_path / "install", version="1.0.0")
    real = core.open_directory
    seen = []

    def wrapped(opener, path, components=(), **kwargs):
        if components[:1] == ("aegis_sdk",) and not seen:
            seen.append("sdk")
            rebuild_record(root, version="3.0.0")
        return real(opener, path, components=components, **kwargs)

    monkeypatch.setattr(core, "open_directory", wrapped)
    expect(root, "changed_while_reading", stable=False)
    monkeypatch.setattr(core, "open_directory", real)
    assert core.measure(root).version == "3.0.0"


def test_source_folder_and_running_packages(tmp_path):
    needs_store()
    root = write_install(tmp_path / "src", version="9.9.9")
    remove_manifest(root)
    expect(root, "manifest_missing")
    found = core.measure(root, checkout=True)
    assert found.manifest is None and found.version == "9.9.9"
    assert found.digest == digest_from(disk_rows(root))
    (root / "aegis_core" / "_version.py").unlink()
    expect(root, "package_incomplete", "aegis_core/_version.py", checkout=True)
    import aegis_core
    live = core.measure(checkout=True)
    assert live.version == aegis_core.__version__
    assert live.identity["version"] == aegis_core.__version__


def test_version_text_is_not_executed(tmp_path):
    needs_store()
    root = write_install(tmp_path / "src")
    remove_manifest(root)
    path = root / "aegis_core" / "_version.py"
    path.write_bytes(b'__version__ = "1" + ".2"\n')
    expect(root, "package_incomplete", "aegis_core/_version.py", checkout=True)
    path.write_bytes(b'__version__ = "1.2\\n3"\n')
    expect(root, "package_incomplete", "aegis_core/_version.py", checkout=True)
    path.write_bytes(b"x = " + b"-" * 200000 + b"1\n")  # deeper than the parser goes
    expect(root, "package_incomplete", "aegis_core/_version.py", checkout=True)


def test_measure_does_not_import_package_files(tmp_path):
    needs_store()
    root = write_install(tmp_path / "install")
    payload = b"from pathlib import Path\nPath(__file__).with_name('marker').write_text('ran')\n"
    (root / "aegis_core" / "side_effect.py").write_bytes(payload)
    rebuild_record(root)
    core.measure(root)
    assert not (root / "aegis_core" / "marker").exists()


def test_missing_package_folder(tmp_path):
    needs_store()
    root = write_install(tmp_path / "install")
    for child in (root / "aegis_sdk").iterdir():
        child.unlink()
    (root / "aegis_sdk").rmdir()
    expect(root, "package_incomplete", "aegis_sdk")


def test_limit_files(tmp_path, monkeypatch):
    needs_store()
    monkeypatch.setattr(core, "MAX_FILES", 1)
    expect(write_install(tmp_path / "install"), "too_large")


def test_limit_depth(tmp_path, monkeypatch):
    needs_store()
    monkeypatch.setattr(core, "MAX_DEPTH", 1)
    expect(write_install(tmp_path / "install"), "too_large")


def test_limit_file_bytes(tmp_path, monkeypatch):
    needs_store()
    monkeypatch.setattr(core, "MAX_FILE_BYTES", 1)
    expect(write_install(tmp_path / "install"), "too_large")


def test_limit_record_bytes(tmp_path, monkeypatch):
    needs_store()
    monkeypatch.setattr(core, "MAX_RECORD_BYTES", 1)
    expect(write_install(tmp_path / "install"), "too_large")


def test_limit_total_bytes(tmp_path, monkeypatch):
    needs_store()
    monkeypatch.setattr(core, "MAX_TOTAL_BYTES", 1)
    expect(write_install(tmp_path / "install"), "too_large")


def test_limit_distributions(tmp_path, monkeypatch):
    needs_store()
    monkeypatch.setattr(core, "MAX_DISTRIBUTIONS", 1)
    root = write_install(tmp_path / "install")
    (root / "other-2.0.dist-info").mkdir()
    expect(root, "too_large")


def test_limit_root_entries(tmp_path, monkeypatch):
    needs_store()
    monkeypatch.setattr(core, "MAX_ROOT_ENTRIES", 1)
    expect(write_install(tmp_path / "install"), "too_large")


def test_unlisted_file_name_is_not_echoed(tmp_path):
    needs_store()
    root = write_install(tmp_path / "install")
    (root / "aegis_core" / MARKER).write_bytes(b"x")
    hidden(expect(root, "file_unlisted", "aegis_core"), MARKER)


def test_unlisted_folder_name_is_not_echoed(tmp_path):
    needs_store()
    root = write_install(tmp_path / "install")
    (root / "aegis_core" / MARKER).mkdir()
    hidden(expect(root, "file_unlisted", "aegis_core"), MARKER)


def test_root_path_is_not_echoed(tmp_path):
    needs_store()
    root = write_install(tmp_path / MARKER)
    (root / "aegis_core" / "schema.json").unlink()
    hidden(expect(root, "file_missing", "aegis_core/schema.json"), MARKER)


def test_unsupported_platform(monkeypatch, tmp_path):
    def blocked(opener, path, components=(), **kwargs):
        raise ConfinedFileError("unsupported")

    monkeypatch.setattr(core, "open_directory", blocked)
    expect(tmp_path, "unsupported_platform")


def test_unreadable_read(monkeypatch, tmp_path):
    def blocked(opener, path, components=(), **kwargs):
        raise ConfinedFileError("io")

    monkeypatch.setattr(core, "open_directory", blocked)
    expect(tmp_path, "unreadable")


def test_every_reason_has_its_next_action():
    reasons = {
        "root_missing": "Name the folder that holds the installed packages, then retry.",
        "root_unsafe": "Name the physical absolute folder of the installed packages, without links, then retry.",
        "unsupported_platform": "Use a platform with descriptor-relative no-follow storage.",
        "manifest_missing": "Install the built package into an environment instead of using a source folder, then retry.",
        "manifest_invalid": "Install the package into a new environment, then retry.",
        "manifest_ambiguous": "Create a new environment with one installation of this package, then retry.",
        "package_incomplete": "Install the package into a new environment, then retry.",
        "file_missing": "Install the package into a new environment, then retry.",
        "file_changed": "Install the package into a new environment, then retry.",
        "file_unlisted": "Install the package into a new environment, then retry.",
        "file_unsafe": "Install the package as real files, without links, into a new environment, then retry.",
        "changed_while_reading": "Wait until the running install or upgrade has ended, then retry.",
        "too_large": "Use an environment that holds only this package, then retry.",
        "unreadable": "Check the folder and its permissions, then retry.",
    }
    assert core.InstallRefusal.actions == reasons
    for reason, action in reasons.items():
        error = core.InstallRefusal(reason)
        assert error.next_action == action and error.code == 1 and error.status == "refused"
        assert error.as_dict()["next_action"] == action


def test_concurrent_measures_stay_separate(tmp_path):
    needs_store()
    good = write_install(tmp_path / "good", version="1.0.0")
    bad = write_install(tmp_path / "bad", version="2.0.0")
    (bad / "aegis_core" / "schema.json").write_bytes(b"changed")
    barrier = threading.Barrier(2)
    results = []

    def run(slot, root):
        barrier.wait(2)
        try:
            found = core.measure(root)
        except core.InstallRefusal as error:
            results.append((slot, error.reason, error.place))
        else:
            results.append((slot, "ok", found.version))

    workers = (threading.Thread(target=run, args=("good", good)),
               threading.Thread(target=run, args=("bad", bad)))
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(2)
        assert not worker.is_alive()
    assert sorted(results) == [
        ("bad", "file_changed", "aegis_core/schema.json"),
        ("good", "ok", "1.0.0"),
    ]


def test_compare_names_each_kind_and_survives_json():
    row = core.PackageFile("aegis_core/schema.json", 0o644, 3, "ab" * 32)
    other = core.PackageFile("aegis_sdk/__init__.py", 0o644, 0, "cd" * 32)
    assert core.compare((row, other), (other, row)) == ()
    encoded = json.loads(json.dumps([list(row), list(other)]))
    rebuilt = tuple(core.PackageFile(*item) for item in encoded)
    assert core.compare((row, other), rebuilt) == ()
    assert core.compare((row, other), (row,)) == (core.Change(other.name, "missing"),)
    assert core.compare((row,), (row, other)) == (core.Change(other.name, "added"),)
    changed = row._replace(size=4, sha256="ef" * 32)
    assert core.compare((row,), (changed,)) == (core.Change(row.name, "bytes"),)
    assert core.compare((row,), (row._replace(mode=0o600),)) == (core.Change(row.name, "mode"),)
    both = row._replace(mode=0o600, sha256="ef" * 32)
    assert core.compare((row,), (both,)) == (
        core.Change(row.name, "bytes"), core.Change(row.name, "mode"))


BODY = b"cli-body-content"


def _source(root, checkout):
    if checkout:
        remove_manifest(root)
    return root


def during_core(monkeypatch, action):
    real = core.open_directory
    fired = []

    def wrapped(opener, path, components=(), **kwargs):
        if components[:1] == ("aegis_core",) and not fired:
            fired.append("once")
            action()
        return real(opener, path, components=components, **kwargs)

    monkeypatch.setattr(core, "open_directory", wrapped)


def _exchange_folder(root, case):
    package = root / "aegis_cli"
    if case == "link_other":
        other = root.parent / "other-code"
        other.mkdir()
        (other / "payload.py").write_bytes(b"other-code")
        package.rename(root.parent / "cli-kept")
        symlink_or_skip(other, package, target_is_directory=True)
    elif case == "link_moved":
        moved = root.parent / "cli-moved"
        package.rename(moved)
        symlink_or_skip(moved, package, target_is_directory=True)
    elif case == "other_folder":
        other = root.parent / "other-cli"
        other.mkdir()
        (other / "__init__.py").write_bytes(b"other")
        package.rename(root.parent / "cli-kept")
        other.rename(package)
    elif case == "nested_link":
        sub = package / "sub"
        moved = root.parent / "sub-moved"
        sub.rename(moved)
        symlink_or_skip(moved, sub, target_is_directory=True)
    elif case == "empty_folder":
        folder = package / "empty"
        folder.rename(root.parent / "empty-kept")
        folder.mkdir()
    else:
        raise AssertionError(case)


def _rewrite_inplace(path):
    info = path.stat()
    payload = bytes(byte ^ 0x5A for byte in path.read_bytes())
    if payload == path.read_bytes():
        payload = b"Q" * info.st_size
    deadline = time.monotonic() + 2
    while True:
        fd = os.open(path, os.O_WRONLY | os.O_TRUNC)
        try:
            view = memoryview(payload)
            while view:
                wrote = os.write(fd, view)
                if wrote <= 0:
                    raise OSError("short write")
                view = view[wrote:]
        finally:
            os.close(fd)
        os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
        now = path.stat()
        if (now.st_ino == info.st_ino and now.st_size == info.st_size
                and now.st_mtime_ns == info.st_mtime_ns and now.st_ctime_ns != info.st_ctime_ns):
            return
        if time.monotonic() >= deadline:
            pytest.skip("filesystem clock did not change ctime within 2 seconds")


def _exchange_file(root, case):
    target = root / "aegis_cli" / "body.py"
    if case == "same_size":
        outside = root.parent / "replacement"
        outside.write_bytes(b"X" * target.stat().st_size)
        assert target.exists()
        os.replace(outside, target)
    elif case == "link":
        outside = root.parent / "same-bytes"
        outside.write_bytes(target.read_bytes())
        target.unlink()
        symlink_or_skip(outside, target)
    elif case == "removed":
        target.unlink()
    elif case == "added":
        (root / "aegis_cli" / "beside.py").write_bytes(b"beside")
    elif case == "in_place":
        _rewrite_inplace(target)
    else:
        raise AssertionError(case)


@pytest.mark.parametrize("case,checkout", [
    ("link_other", False),
    ("link_other", True),
    ("link_moved", False),
    ("link_moved", True),
    ("other_folder", False),
    ("other_folder", True),
    ("nested_link", False),
    ("nested_link", True),
    ("empty_folder", True),
])
def test_folder_exchanged_after_it_was_read(tmp_path, monkeypatch, case, checkout):
    needs_store()
    files = {"aegis_cli/sub/inside.py": b"inside"} if case == "nested_link" else None
    root = _source(write_install(tmp_path / "install", files=files), checkout)
    if case == "empty_folder":
        (root / "aegis_cli" / "empty").mkdir()
    during_core(monkeypatch, lambda: _exchange_folder(root, case))
    expect(root, "changed_while_reading", stable=False, checkout=checkout)


@pytest.mark.parametrize("case,checkout", [
    ("same_size", False),
    ("same_size", True),
    ("link", False),
    ("link", True),
    ("removed", False),
    ("removed", True),
    ("added", False),
    ("added", True),
    ("in_place", False),
    ("in_place", True),
])
def test_file_exchanged_after_it_was_read(tmp_path, monkeypatch, case, checkout):
    needs_store()
    root = _source(write_install(tmp_path / "install", files={"aegis_cli/body.py": BODY}), checkout)
    during_core(monkeypatch, lambda: _exchange_file(root, case))
    expect(root, "changed_while_reading", stable=False, checkout=checkout)


@pytest.mark.parametrize("case,checkout", [
    ("made", False),
    ("made", True),
    ("removed", False),
    ("removed", True),
    ("link", False),
    ("link", True),
    ("file", False),
    ("file", True),
])
def test_pycache_changed_during_the_read(tmp_path, monkeypatch, case, checkout):
    needs_store()
    root = _source(write_install(tmp_path / "install"), checkout)
    cache = root / "aegis_cli" / "__pycache__"
    if case == "removed":
        cache.mkdir()
        (cache / "body.cpython-312.pyc").write_bytes(b"bytecode")

    def act():
        if case == "made":
            cache.mkdir()
            (cache / "body.cpython-312.pyc").write_bytes(b"bytecode")
        elif case == "removed":
            cache.rename(root.parent / "cache-kept")
        elif case == "link":
            other = root.parent / "other-cache"
            other.mkdir()
            symlink_or_skip(other, cache, target_is_directory=True)
        else:
            cache.write_bytes(b"not-a-directory")

    during_core(monkeypatch, act)
    if case in ("made", "removed"):
        opened = descriptors()
        found = core.measure(root, checkout=checkout)
        rows = disk_rows(root)
        assert [(item.name, item.mode, item.size, item.sha256) for item in found.files] == rows
        assert found.digest == digest_from(rows)
        assert found.version == "1.2.3"
        assert descriptors() == opened
        return
    expect(root, "changed_while_reading", stable=False, checkout=checkout)


def test_damaged_schema_and_exchanged_folder_is_a_change(tmp_path, monkeypatch):
    needs_store()
    root = write_install(tmp_path / "install")
    schema = root / "aegis_core" / "schema.json"
    schema.write_bytes(schema.read_bytes() + b"x")
    during_core(monkeypatch, lambda: _exchange_folder(root, "link_other"))
    expect(root, "changed_while_reading", stable=False)


class _RaisingScan:
    def __init__(self, scan):
        self._scan = scan
        self._count = 0
        self._closed = False

    def __iter__(self):
        return self

    def __next__(self):
        self._count += 1
        if self._count == 2:
            self.close()
            raise OSError(MARKER)
        return next(self._scan)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def close(self):
        if not self._closed:
            self._closed = True
            self._scan.close()


def _listing(monkeypatch, folder, when, index):
    target = folder.stat()
    state = {"count": 0}

    def scandir(path):
        matched = False
        if type(path) is int:
            try:
                matched = os.path.samestat(os.fstat(path), target)
            except OSError:
                matched = False
        scan = os.scandir(path)
        if not matched:
            return scan
        state["count"] += 1
        if state["count"] != index:
            return scan
        if when == "call":
            try:
                scan.close()
            except OSError:
                pass
            raise OSError(MARKER)
        return _RaisingScan(scan)

    monkeypatch.setattr(core, "os", SimpleNamespace(scandir=scandir, stat=os.stat, fspath=os.fspath))


@pytest.mark.parametrize("where,when", [
    ("root", "call"),
    ("root", "advance"),
    ("package", "call"),
    ("package", "advance"),
])
def test_listing_error_is_unreadable(tmp_path, monkeypatch, where, when):
    needs_store()
    root = write_install(tmp_path / "install")
    folder = root if where == "root" else root / "aegis_cli"
    _listing(monkeypatch, folder, when, 1)
    hidden(expect(root, "unreadable"), MARKER)


@pytest.mark.parametrize("when", ["call", "advance"])
def test_second_listing_error_is_a_change(tmp_path, monkeypatch, when):
    needs_store()
    root = write_install(tmp_path / "install")
    _listing(monkeypatch, root / "aegis_cli", when, 2)
    hidden(expect(root, "changed_while_reading"), MARKER)
