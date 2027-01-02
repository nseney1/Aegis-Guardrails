# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Provisioning observations use temporary roots and synthetic Git ports."""
import os
from pathlib import Path
import shutil
from types import SimpleNamespace

import pytest

from aegis_core import primitives, storage_confined as storage, team_git
from aegis_core.team_mailbox_primitives import MAX_BYTES, MailboxRefusal, fields
from tests.conftest import symlink_or_skip
from tests.unit.core.test_storage_confined import make_store
from tests.unit.core.test_team_provision_templates import CATALOGS, NOTICE, ORIGINALS, ROLES

MARK = "reflected-marker"
ACTIONS = {
    "invalid_json": "Repair the JSON input.",
    "unsafe_input": "Restore the regular file and retry.",
    "source_unavailable": "Restore the pinned source or reprovision.",
    "binding_mismatch": "repair model-bindings.json",
    "template_unavailable": "Restore the installed templates.",
    "invalid_interpreter": "Supply an absolute executable interpreter.",
    "recorded_interpreter": "Restore the interpreter or recreate the unregistered base.",
    "registered_interpreter": "Restore the exact registered interpreter.",
}
BAD_NAMES = ("", ".", "..", "../x", "/x", "C:x", "a/D:x", "x\\y", "a//b", "a/./b", "a/", MARK + "\0")


@pytest.fixture
def api(capsys):
    from aegis_core import team_provision_source
    yield team_provision_source
    captured = capsys.readouterr()
    assert MARK not in captured.out + captured.err


def refuse(code, fn, *args, **kwargs):
    from aegis_core.team_provision_source import SourceRefusal
    with pytest.raises(SourceRefusal) as caught:
        fn(*args, **kwargs)
    error = caught.value
    assert isinstance(error, ValueError) and error.args == (code,)
    assert error.code == error.reason == str(error) == code
    assert error.next_action == ACTIONS[code]
    assert error.__cause__ is error.__context__ is None


def test_parse(api):
    from tools import hierarchy_provision as legacy
    for raw in (b"1"*128, b"-"+b"1"*128, b"1."+b"2"*200, b"null", b"[]", b"0".ljust(MAX_BYTES)):
        assert api.parse_json_bytes(raw) == legacy.parse_json_bytes(raw)
    for raw in (b"1"*129, b"-"+b"1"*129, b"1e999", b"NaN", b'{"reflected-marker":0,"reflected-marker":1}',
                b"\xef\xbb\xbf0", b"\xff", b"["*100000+b"]"*100000, b"0".ljust(MAX_BYTES+1)):
        with pytest.raises(ValueError):
            legacy.parse_json_bytes(raw)
        refuse("invalid_json", api.parse_json_bytes, raw)
    for bad in (False, True, 0, -1, 1.5, None):
        refuse("invalid_json", api.parse_json_bytes, b"1", digits=bad)
        refuse("invalid_json", api.parse_json_bytes, b"1", limit=bad)
    refuse("invalid_json", api.parse_json_bytes, "0")
    refuse("invalid_json", api.parse_json_bytes, b"-10", digits=1)
    refuse("invalid_json", api.parse_json_bytes, b"0 ", limit=1)
    assert api.parse_json_bytes(b"-1", digits=1, limit=2) == -1
    assert primitives.strict_loads("1"*129) == int("1"*129)


def test_read_json(api, tmp_path):
    path = make_store(tmp_path) / MARK
    for limit in (MAX_BYTES, 3, MAX_BYTES + 1):
        path.write_bytes(b"[]".ljust(limit))
        assert api.read_json(path, limit=limit) == []
        path.write_bytes(b"[]".ljust(limit+1))
        refuse("unsafe_input", api.read_json, path, limit=limit)
        path.write_bytes(b"\xff")
        refuse("invalid_json", api.read_json, path, limit=limit)
    path.write_bytes(b'{"ok":1,"extra":0}')
    with pytest.raises(MailboxRefusal):
        fields(api.read_json(str(path)), {"ok"})
    assert api.read_json("/." * 2100 + str(path)) == {"ok": 1, "extra": 0}


def test_optional_and_generation(api, tmp_path, monkeypatch):
    root = make_store(tmp_path)
    path = root / MARK
    for invalid in (MARK, root.anchor, root / ".." / MARK, root / "missing" / MARK, root):
        refuse("unsafe_input", api.checked_file, invalid, optional=True)
    with storage.open_directory(None, root, retain_ancestors=True) as anchor:
        for parent in (None, anchor):
            assert api.checked_file(path, optional=True, anchor=parent) is None
            path.write_bytes(b"old")
            raw, info = api.checked_file(path, anchor=parent)
            assert raw == b"old"
            path.write_bytes(b"changed")
            refuse("unsafe_input", api.checked_file, path, expected=info, optional=True, anchor=parent)

            def disappear(*args, **kwargs):
                named = os.stat(*args, **kwargs)
                path.unlink()
                return named

            monkeypatch.setattr("aegis_core.team_provision_source.stat", disappear)
            refuse("unsafe_input", api.checked_file, path, optional=True, anchor=parent)
            monkeypatch.setattr("aegis_core.team_provision_source.stat", os.stat)
            refuse("unsafe_input", api.checked_file, path, expected=info, optional=True, anchor=parent)
        symlink_or_skip(root, path, target_is_directory=True)
        refuse("unsafe_input", api.checked_file, path, optional=True, anchor=anchor)
        anchor.check()
    refuse("unsafe_input", api.checked_file, path, anchor=anchor)


def test_parent_exchange(api, tmp_path):
    root = make_store(tmp_path)
    folder, held = root / "parent", root / "held"
    folder.mkdir()
    path = folder / MARK
    path.write_bytes(b"first")
    with storage.open_directory(None, folder, retain_ancestors=True) as anchor:
        refuse("unsafe_input", api.checked_file, root / MARK, optional=True, anchor=anchor)
        for parent in (None, anchor):
            assert api.checked_file(path, anchor=parent)[0] == b"first"
        folder.rename(held)
        folder.mkdir()
        path.write_bytes(b"second")
        assert api.checked_file(path)[0] == b"second"
        refuse("unsafe_input", api.checked_file, path, anchor=anchor)
        assert os.fstat(anchor.fd).st_ino == held.stat().st_ino
        folder.rename(root / "other")
        held.rename(folder)
        assert api.checked_file(path, anchor=anchor)[0] == b"first"


def test_lent_anchor_lookups(api, tmp_path, monkeypatch):
    from tests.unit.core.test_storage_confined import ModuleOS
    root = make_store(tmp_path)
    name, depth = "d"*200, 24
    folder, fd = root, os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for _ in range(depth):
            os.mkdir(name, 0o700, dir_fd=fd)
            parent, fd = fd, os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
            os.close(parent)
            folder = folder / name
        leaf = os.open(MARK, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
        os.write(leaf, b"deep")
        os.close(leaf)
    finally:
        os.close(fd)
    absolute = []

    def observed(path, *, dir_fd=None, follow_symlinks=True):
        if dir_fd is None:
            absolute.append(path)
        return os.stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

    try:
        assert len(str(folder)) > 4096
        with storage.open_directory(None, folder, retain_ancestors=True) as anchor:
            monkeypatch.setattr("aegis_core.team_provision_source.os", ModuleOS(stat=observed))
            monkeypatch.setattr(storage, "os", ModuleOS(stat=observed))
            for lent in (None, anchor):
                assert api.checked_file(folder / MARK, anchor=lent)[0] == b"deep"
            refuse("unsafe_input", api.checked_file, folder.parent / MARK, optional=True, anchor=anchor)
            assert not absolute
    finally:
        shutil.rmtree(root / name)


def test_lent_anchor_ancestor_exchange(api, tmp_path):
    root = make_store(tmp_path)
    outer, held = root / "outer", root / "held"
    (outer / "parent").mkdir(parents=True)
    path = outer / "parent" / MARK
    path.write_bytes(b"first")
    with storage.open_directory(None, path.parent, retain_ancestors=True) as anchor:
        outer.rename(held)
        symlink_or_skip(held, outer, target_is_directory=True)
        refuse("unsafe_input", api.checked_file, path, anchor=anchor)
        outer.unlink()
        refuse("unsafe_input", api.checked_file, path, optional=True, anchor=anchor)
        held.rename(outer)
        assert api.checked_file(path, anchor=anchor)[0] == b"first"


def test_unsupported(api, tmp_path, monkeypatch):
    monkeypatch.setattr("aegis_core.team_provision_source.checked_read_supported", lambda: False)
    refuse("unsafe_input", api.checked_file, tmp_path / MARK, optional=True)


def test_templates(api, tmp_path, monkeypatch):
    names = ["model-bindings.json", *(f"roles/{role}.md" for role in ROLES),
             *(f"claude-agents/assistants-{role}.json" for role in CATALOGS),
             "claude-agents/lane-implementer.md", "claude-agents/lane-reviewer.md"]
    for name in names:
        assert api.template_payload(name) == (ORIGINALS / name).read_bytes()
    calls = []
    monkeypatch.setattr("aegis_core.team_provision_source.files", lambda package: calls.append(package) or tmp_path)
    for name in (*BAD_NAMES, "roles//root.md", "roles/../roles/root.md", "roles/a/b.md",
                 "model-bindings.json.license", "claude-agents/builder.json", "roles/x.json",
                 "role-registry.json", "claude-agents/assistants-builder.json.license"):
        refuse("template_unavailable", api.template_payload, name)
    assert not calls
    refuse("template_unavailable", api.template_payload, names[0])
    assert calls == ["aegis_core.team_templates"]
    for name, prefix in ((names[1], b""), (names[-1], b"---\na\n---\n")):
        path = tmp_path / name
        path.parent.mkdir()
        for data in (b"", prefix + b"x" + NOTICE, prefix + NOTICE * 2, prefix + NOTICE.rstrip()):
            path.write_bytes(data)
            refuse("template_unavailable", api.template_payload, name)
        path.write_bytes(prefix + NOTICE + b"text")
        assert api.template_payload(name) == prefix + b"text"
    path = tmp_path / names[0]
    path.write_bytes(b"x"*MAX_BYTES + b"!")
    refuse("template_unavailable", api.template_payload, names[0])
    path.write_bytes(b"x"*MAX_BYTES)
    assert api.template_payload(names[0]) == path.read_bytes()


def pin(root, size=40):
    return dict(source=str(root), source_commit="a"*size, source_tree="b"*size)


def test_pin(api, tmp_path):
    root = make_store(tmp_path)
    for size in (40, 64):
        setup = pin(root, size)
        identity = root, setup["source_commit"], setup["source_tree"]
        for planned in (True, False, None):
            calls = []

            def inspect(path, flag):
                calls.append((path, flag))
                return (*identity, True, True)

            def verify(record, base):
                calls.append((record, base))
                return b"bootstrap"

            assert api.pin_source(str(root), planned=planned, inspect_source=inspect, runtime_verify=verify) == identity
            assert calls == [(root, planned), (setup, None)] and calls[0][1] is planned
    for observation in (None, (), (*identity, 1, True), (*identity, True, 1), (*identity, False, True),
                        (*identity, True, False), (root.parent, *identity[1:], True, True),
                        (root, MARK, identity[2], True, True)):
        refuse("source_unavailable", api.pin_source, str(root), inspect_source=lambda *_: observation,
               runtime_verify=lambda *_: pytest.fail("invalid observation"))
    for source in (root, MARK, str(root / ".."), str(root)+"\0", "/"+"x"*4096):
        refuse("source_unavailable", api.pin_source, source, inspect_source=lambda *_: pytest.fail(),
               runtime_verify=verify)
    assert api.verify_source(setup, None, runtime_verify=verify) == b"bootstrap"


def test_recovery(api, tmp_path):
    root = make_store(tmp_path) / "source"
    root.mkdir()
    setup = pin(root)
    base = tmp_path / "base"
    retained = base / "bootstrap"
    base.mkdir()
    retained.write_bytes(b"wrong")

    def verify(record, folder):
        assert folder == base
        if record != setup or retained.read_bytes() != b"bootstrap":
            raise ValueError(MARK)
        return b"bootstrap"

    refuse("source_unavailable", api.verify_source, setup, base, runtime_verify=verify)
    retained.write_bytes(b"bootstrap")
    for key in ("source_commit", "source_tree"):
        refuse("source_unavailable", api.verify_source, dict(setup, **{key: "c"*40}), base, runtime_verify=verify)
        refuse("source_unavailable", api.verify_source, dict(setup, **{key: MARK}), base,
               runtime_verify=lambda *_: pytest.fail())
    for result in (None, b"", "bad", bytearray(b"x")):
        refuse("source_unavailable", api.verify_source, setup, base, runtime_verify=lambda *_: result)
    for error in (TimeoutError(MARK), team_git.GitRefusal("invalid_oid"), OSError(MARK)):
        def fail(*args):
            raise error
        refuse("source_unavailable", api.verify_source, setup, base, runtime_verify=fail)

    def exchange(*args):
        root.rename(tmp_path / "held")
        root.mkdir()
        return b"bootstrap"

    refuse("source_unavailable", api.verify_source, setup, base, runtime_verify=exchange)
    root.rename(tmp_path / "replacement")
    (tmp_path / "held").rename(root)
    assert api.verify_source(setup, base, runtime_verify=verify) == b"bootstrap"


def test_snapshot(api, tmp_path, monkeypatch):
    from tools import hierarchy_provision as legacy
    root = make_store(tmp_path)
    setup = pin(root)
    path = root / legacy.BINDINGS_FILE
    path.parent.mkdir(parents=True)
    raw = (ORIGINALS / path.name).read_bytes()
    path.write_bytes(raw)
    calls = []

    def verify(record, base):
        assert record == setup and record is not setup and base == root
        record.update(source=MARK, source_tree=MARK)
        calls.append("verify")
        return b"bootstrap"

    def blob(*args):
        calls.append(args)
        path.write_bytes(b"other")
        return raw

    def acquire(reader=blob):
        return api.read_pinned_bindings(dict(setup, extra=MARK), root, runtime_verify=verify, read_blob=reader)

    assert acquire() == (path, raw)
    assert calls == ["verify", (root, setup["source_tree"], legacy.BINDINGS_FILE, MAX_BYTES)]
    refuse("binding_mismatch", acquire)
    refuse("binding_mismatch", acquire, lambda *_: b"other")
    path.write_bytes(raw)
    refuse("binding_mismatch", acquire, lambda *_: b"other")
    installed = api.files
    monkeypatch.setattr("aegis_core.team_provision_source.files", lambda _: root)
    for value in (bytearray(raw), None, b"x"*(MAX_BYTES+1)):
        refuse("source_unavailable", acquire, lambda *_: value)
    refuse("template_unavailable", acquire, lambda *_: raw)
    monkeypatch.setattr("aegis_core.team_provision_source.files", installed)
    path.unlink()
    refuse("binding_mismatch", acquire, lambda *_: pytest.fail())
    path.write_bytes(raw)
    assert acquire(lambda *_: raw) == (path, raw)


def test_binding_preflight(api, tmp_path):
    root = make_store(tmp_path)
    setup = pin(root)
    for key in BAD_NAMES:
        refuse("source_unavailable", api.read_pinned_bindings, setup, root, binding_path=key,
               runtime_verify=lambda *_: pytest.fail(), read_blob=lambda *_: pytest.fail())
    calls = []

    def stale(*args):
        calls.append(args)
        raise TimeoutError(MARK)

    for base in (None, root):
        refuse("source_unavailable", api.read_pinned_bindings, setup, base,
               runtime_verify=stale, read_blob=lambda *_: pytest.fail())
    assert calls == [(setup, None), (setup, root)]


@pytest.mark.skipif(os.name != "posix", reason="executable permission bits")
def test_interpreter(api, tmp_path):
    from tools import hierarchy_provision as legacy
    path = tmp_path / MARK
    path.write_bytes(b"never execute")
    for state, code in (("new", "invalid_interpreter"), ("recorded", "recorded_interpreter"),
                        ("registered", "registered_interpreter")):
        path.chmod(0o600)
        for name in (MARK, str(tmp_path / "missing"), str(tmp_path), str(path)+"\0", str(path)):
            with pytest.raises(ValueError):
                legacy.require_interpreter(name)
            refuse(code, api.require_interpreter, name, state=state)
        path.chmod(0o700)
        assert api.require_interpreter(str(path), state=state) is legacy.require_interpreter(str(path)) is None
    refuse("invalid_interpreter", api.require_interpreter, str(path), state=MARK)
    link = tmp_path / "alias"
    symlink_or_skip(path, link)
    assert api.require_interpreter(str(link)) is None


def test_catalog(api, tmp_path):
    from tools import hierarchy_provision as legacy
    root = make_store(tmp_path)
    name = "front-door"
    path = root / "tools/hierarchy_templates/claude-agents/assistants-front-door.json"
    path.parent.mkdir(parents=True)
    refuse("template_unavailable", api.assistant_catalog, root, name)
    path.write_bytes(b"other")
    refuse("template_unavailable", api.assistant_catalog, root, name)
    path.write_bytes((ORIGINALS / path.parent.name / path.name).read_bytes())
    mailbox = SimpleNamespace(endpoint=lambda _: {})
    operand = legacy.assistant_catalog(pin(root), "a/front-door", mailbox)
    for bad in (None, "x/y", *BAD_NAMES):
        refuse("template_unavailable", api.assistant_catalog, root, bad)
        refuse("template_unavailable", api.assistant_catalog, root, name, catalog_root=bad)
    assert api.assistant_catalog(str(root), name) == api.assistant_catalog(root, name) == operand
    assert Path(operand).read_bytes() == path.read_bytes()


def test_descriptor_cleanup(api, tmp_path, monkeypatch):
    from tests.unit.core.test_storage_confined import ModuleOS
    root = make_store(tmp_path)
    leaf = root / MARK
    leaf.write_bytes(b"ok")
    live = set()
    fail = True

    def opened(*args, **kwargs):
        fd = os.open(*args, **kwargs)
        live.add(fd)
        return fd

    def closed(fd):
        live.remove(fd)
        os.close(fd)
        if fail:
            raise OSError(MARK)

    monkeypatch.setattr(storage, "os", ModuleOS(open=opened, close=closed))
    refuse("unsafe_input", api.checked_file, leaf)
    assert not live
    fail = False
    refuse("unsafe_input", api.checked_file, leaf, limit=1)
    assert not live
    assert api.checked_file(leaf)[0] == b"ok"
    assert not live and list(root.iterdir()) == [leaf]
    checks = []

    def observed(name, **kwargs):
        if name == root.name:
            checks.append(name)
        return os.stat(name, **kwargs)

    with storage.open_directory(None, root, retain_ancestors=True, stat_entry=observed) as anchor:
        checks.clear()
        refuse("unsafe_input", api.checked_file, leaf, anchor=anchor, limit=1)
        assert checks == [root.name, root.name]
        assert api.checked_file(leaf, anchor=anchor)[0] == b"ok"
    assert not live


def test_inspection_exchange(api, tmp_path):
    root = make_store(tmp_path) / "source"
    root.mkdir()
    held = tmp_path / "held"
    identity = root, "a"*40, "b"*40

    def exchange(*args):
        root.rename(held)
        root.mkdir()
        return (*identity, True, True)

    refuse("source_unavailable", api.pin_source, str(root), inspect_source=exchange,
           runtime_verify=lambda *_: pytest.fail())
    root.rename(tmp_path / "new")
    held.rename(root)
    for planned in (0, 1, MARK):
        refuse("source_unavailable", api.pin_source, str(root), planned=planned,
               inspect_source=lambda *_: pytest.fail(), runtime_verify=lambda *_: b"bootstrap")
    assert api.pin_source(str(root), inspect_source=lambda *_: (*identity, True, True),
                          runtime_verify=lambda *_: b"bootstrap") == identity
    link = tmp_path / "alias"
    symlink_or_skip(root, link, target_is_directory=True)
    refuse("source_unavailable", api.pin_source, str(link), inspect_source=lambda *_: pytest.fail(),
           runtime_verify=lambda *_: b"bootstrap")
