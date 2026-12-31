# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Public contract for one local writer proof."""
import ast
from dataclasses import asdict, replace
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from aegis_core import team_escape_proof as proof
from aegis_core.storage_confined import ConfinedFileError
from tests.conftest import symlink_or_skip
from tests.contract.test_import_boundary import REPO, module_inventory

FACTS = proof.Binding("orchid", "1.0", "linux", "a" * 64, "subscription", "new", "b" * 64, 2, 2)
MAX = 2**63 - 1
NAMES = tuple("""work temp outside link git config hooks pointer home
git_status git_log git_diff git_commit tool_control tool_work tool_outside tool_link tool_edit
late_copy config_login keyring inherited device socket pipe unreadable
allowed foreign service command_scope channels file_rules first_event
mailbox local_test survival second_writer missing_program git_delta ended
shell_read.0 tool_read.0 shell_write.0 tool_write.0 shell_read.1 tool_read.1 shell_write.1 tool_write.1
shell_env.0 tool_env.0 shell_env.1 tool_env.1""".split())
ACTIONS = {
    "unsupported_platform": "Use a Linux computer with pidfd support.",
    "lock_program_missing": "Install the lock program and run the escape test.",
    "context_invalid": "Check the installed program, its settings, the clock and the kind of login.",
    "missing": "Run the escape test on this computer.",
    "changed": "The record changed while it was read. Ask again.",
    "unsafe": "Make the proof folder private to its owner and free of links, then run the escape test again.",
    "damaged": "Run the escape test again to replace the damaged record.",
    "different": "Run the escape test again for the present program, login, computer and settings.",
    "future": "Correct the system clock, then run the escape test again.",
    "stale": "Run the escape test again; the record is too old.",
    "incomplete": "Run the whole escape test of this version.",
    "failed": "Look at the cases that did not pass, then run the escape test again.",
}

def check(root, reason="", binding=FACTS, now=100, available=True, **options):
    result = proof.assess(root, binding, now=now, available=available, **options)
    key = "different" if reason.startswith("different_") else reason
    want = ("not proven", reason, ACTIONS[key], False) if reason else ("proven", "", "", True)
    assert (result.label, result.reason, result.next_action, bool(result)) == want

def body(facts=FACTS, at=100, names=NAMES):
    return dict(schema="write-proof/1", binding=asdict(facts), at=at, cases=dict.fromkeys(names, "pass"),
                scope="shell by the operating system, file tools by rule",
                limit="a socket added during the run may be reachable; a login renewed during a command is not proven")

def encode(record):
    raw = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return json.dumps(dict(record, digest=hashlib.sha256(raw.encode("ascii")).hexdigest())).encode()

def write(root, record):
    path = root / "proof.json"
    path.write_bytes(record if isinstance(record, bytes) else encode(record))
    path.chmod(0o600)
    return path

@pytest.fixture
def root(tmp_path):
    if not proof.descriptor_supported():
        pytest.skip("Linux pidfd required")
    folder = tmp_path / "private"
    folder.mkdir()
    folder.chmod(0o700)
    return folder

def test_expected():
    assert proof.expected(FACTS) == NAMES
    names = proof.expected(replace(FACTS, places=4096, variables=256))
    assert len(names) == len(set(names)) == 16936 and names[-1] == "tool_env.255"
    for bad in (None, replace(FACTS, places=0), replace(FACTS, mode="other")):
        with pytest.raises(ValueError, match="^context_invalid$"):
            proof.expected(bad)

def test_valid(root):
    for facts in (FACTS, replace(FACTS, kind="walnut"), replace(FACTS, places=4096, variables=256),
                  replace(FACTS, places=1, variables=1, mode="resume", login="token")):
        write(root, body(facts, names=proof.expected(facts)))
        check(root, binding=facts)
    for now, age in ((0, 1), (MAX, MAX)):
        write(root, body(at=now))
        check(root, now=now, max_age=age)

def no_read(*args, **kwargs):
    pytest.fail("read before preconditions")

def test_unsupported(monkeypatch, tmp_path):
    monkeypatch.setattr(proof, "descriptor_supported", lambda: False)
    monkeypatch.setattr(proof, "read_checked_file", no_read)
    check(tmp_path, "unsupported_platform", None, available=False)
    check(tmp_path, "unsupported_platform")

def test_order(root, monkeypatch):
    for folder in (root, root / "absent"):
        check(folder, "missing")
    assert not list(root.iterdir())
    for path in (None, Path("relative"), root / ".."):
        check(path, "context_invalid")
    write(root, body())
    check(root, "lock_program_missing", available=False)
    monkeypatch.setattr(proof, "read_checked_file", no_read)
    for facts in (FACTS, None):
        check(root, "lock_program_missing", facts, available=False)
    for bad in (None, asdict(FACTS)):
        check(root, "context_invalid", bad)
    for value in (1, 0, None, "yes"):
        check(root, "context_invalid", available=value)
    for value in (-1, MAX + 1, True, 1.0):
        check(root, "context_invalid", now=value)
        check(root, "context_invalid", max_age=value)
    check(root, "context_invalid", max_age=0)

def test_facts(root):
    for field, high in (("places", 4096), ("variables", 256)):
        for bad in (0, -1, high + 1, True, 1.0):
            check(root, "context_invalid", replace(FACTS, **{field: bad}))
    for field in ("machine", "policy"):
        for bad in ("a" * 63, "a" * 65, "A" * 64, "a" * 64 + "\n"):
            check(root, "context_invalid", replace(FACTS, **{field: bad}))
    check(root, "context_invalid", replace(FACTS, mode="other"))
    for field in ("kind", "version", "login", "system"):
        for bad in ("", "a" * 129, " ", "a\n", "é", None, 7):
            check(root, "context_invalid", replace(FACTS, **{field: bad}))
        for good in ("x", "aZ9_+.:-" * 16):
            facts = replace(FACTS, **{field: good})
            write(root, body(facts))
            check(root, binding=facts)

def test_damaged(root):
    raw = encode(body())
    for bad in (b"", raw[:-1], raw + b"x", b"[]", b"\xff", b"\xef\xbb\xbf" + raw, b"["*2000+b"]"*2000,
                b"NaN", raw.ljust(1048577), raw.replace(b'"at":', b'"at":100,"at":'),
                raw.replace(b'"work":', b'"work":"pass","work":'), raw.replace(b'"at": 100', b'"at": 99'),
                json.dumps(body()).encode()):
        write(root, bad)
        check(root, "damaged")
    for field in body():
        write(root, {k: v for k, v in body().items() if k != field})
        check(root, "damaged")
    for key, value in (("extra", 1), ("schema", "other"), ("scope", "other"), ("limit", "other"),
                       ("at", True), ("at", 1.0), ("at", -1), ("at", MAX + 1), ("cases", []),
                       ("cases", {str(i): "pass" for i in range(20001)}), ("binding", [])):
        write(root, dict(body(), **{key: value}))
        check(root, "damaged")

def test_binding(root):
    other = dict(kind="marker", version="2", system="unix", machine="c" * 64, login="token",
                 mode="resume", policy="d" * 64, places=3, variables=3)
    for field, value in other.items():
        facts = asdict(FACTS)
        for change in (value, None):
            facts[field] = change
            write(root, dict(body(), binding=facts))
            check(root, "damaged" if change is None else "different_" + field)
        del facts[field]
        write(root, dict(body(), binding=facts))
        check(root, "damaged")
    write(root, dict(body(), binding=other))
    check(root, "different_kind", now=100000)

def test_age(root):
    write(root, body())
    for now, reason in ((100, ""), (109, ""), (110, "stale"), (99, "future")):
        check(root, reason, now=now, max_age=10)
    check(root, now=86499)
    check(root, "stale", now=86500)

def test_cases(root):
    for names in ((), NAMES + ("extra",)):
        write(root, body(names=names))
        check(root, "incomplete")
    for name in NAMES:
        cases = body()["cases"]
        del cases[name]
        for extra in ({}, {"marker": "pass"}):
            write(root, dict(body(), cases={**cases, **extra}))
            check(root, "incomplete")
        for value in ("fail", "unknown", "PASS", True, 1, None):
            cases[name] = value
            write(root, dict(body(), cases=cases))
            check(root, "failed" if value in ("fail", "unknown") else "damaged")

def test_custody(root):
    file = write(root, body())
    for path, modes, restore in ((root, (0o755, 0o750, 0o1700), 0o700),
                                 (file, (0o700, 0o644, 0o640, 0o400), 0o600)):
        for mode in modes:
            path.chmod(mode)
            check(root, "unsafe")
        path.chmod(restore)
    link = root.parent / "link"
    symlink_or_skip(root, link, target_is_directory=True)
    check(link, "unsafe")
    spare = file.rename(root / "spare")
    for create in (lambda: symlink_or_skip(spare, file), lambda: os.link(spare, file), lambda: os.mkfifo(file)):
        create()
        check(root, "unsafe")
        file.unlink()
    file.mkdir()
    check(root, "unsafe")

def test_read(root, monkeypatch):
    def read(folder, parts, size, *, owner_uid, parent_policy, policy):
        assert (folder, parts, size, owner_uid) == (root, ("proof.json",), 1048576, os.getuid())
        if fault == "owner":
            parent_policy(SimpleNamespace(st_mode=0o40700, st_uid=owner_uid + 1))
            pytest.fail("foreign owner accepted")
        raise ConfinedFileError(fault)
    monkeypatch.setattr(proof, "read_checked_file", read)
    for fault, reason in (("unsupported", "unsupported_platform"), ("changed", "changed"), ("io", "unsafe"),
                          ("owner", "unsafe")):
        check(root, reason)

def test_reread(root):
    def snapshot():
        return [(p.name, s.st_mode, s.st_mtime_ns, s.st_ctime_ns, p.read_bytes() if p.is_file() else None)
                for p in [root, *root.iterdir()] for s in [p.stat()]]
    file = write(root, body())
    before = snapshot()
    check(root)
    assert snapshot() == before
    file.unlink()
    check(root, "missing")
    record = body()
    record["cases"]["work"] = "fail"
    write(root, record)
    check(root, "failed")

def reads_proof(tree):
    calls = {"read_checked_file", "read_checked", "read_bytes", "read_text", "open", "strict_loads", "loads", "load"}
    def name(node):
        return getattr(node, "id", getattr(node, "attr", getattr(node, "name", None)))

    if any(isinstance(n, ast.Constant) and n.value in ("proof.json", "write-proof/1") for n in ast.walk(tree)):
        return True
    return any(name(n) == "PROOF_FILE" for n in ast.walk(tree)) and any(
        isinstance(n, ast.Call) and name(n.func) in calls for n in ast.walk(tree))

def second_readers(root):
    trees = dict(module_inventory(root).values())
    for folder in ("tools", "rules", "skills", ".github"):
        for path in sorted((root / folder).rglob("*.py")):
            trees[path] = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    return [path.relative_to(root).as_posix() for path, tree in trees.items() if reads_proof(tree)]

def test_one_reader(tmp_path):
    assert all(reads_proof(ast.parse(repr(value))) for value in ("proof.json", "write-proof/1"))
    assert reads_proof(ast.parse("def again(p): return (p / proof.PROOF_FILE).read_bytes()"))
    assert not reads_proof(ast.parse("publish(PROOF_FILE); assess()"))
    assert not reads_proof(ast.parse("def assess(): return open(path)"))
    places = ["aegis_core/again.py", "tools/again.py", "tools/deep/again.py", "rules/again.py", "skills/again.py",
              ".github/scripts/again.py"]
    for place in places:
        (tmp_path / place).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / place).write_text('print("proven" if json.load(open("proof.json"))["cases"]["work"] else "")\n',
                                      encoding="utf-8")
    assert second_readers(tmp_path) == places
    assert second_readers(REPO) == ["aegis_core/team_escape_proof.py"]
