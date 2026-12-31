# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Independent wire examples for offline wake record assessment."""
from dataclasses import FrozenInstanceError, astuple, replace
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from aegis_core import team_wake_proof as proof
from aegis_core.storage_confined import ConfinedFileError, read_checked_file
from aegis_core.team_session_wake import LAUNCH_ACK_PROTOCOL
from tests.conftest import symlink_or_skip

ACK = "aegis.detached-launch/v1"
AT = 1700000000
MAX = 2**63 - 1
LIMIT = 262144
KEYS = ("alias", "kind", "mode", "ack", "workspace", "machine", "program", "adapter",
        "settings", "observer", "kernel")
PRINT = proof.Facts("primary", "local", "print", "none", *(c * 64 for c in "abcdef0"))
BACKGROUND = replace(PRINT, alias="review", mode="background")
DECLARED = replace(BACKGROUND, alias="Fifth É", ack=ACK)
BASE = ("start", "prompt", "live", "end")
RECIPES = (
    (PRINT, (BASE, BASE)),
    (BACKGROUND, (BASE + ("control",), BASE + ("control", "late"))),
    (DECLARED, (BASE + ("control", "ack"), BASE + ("control", "late", "ack"))),
)
ACTIONS = {
    "context_invalid": "Supply current wake facts, an absolute slot and a valid clock and lifetime.",
    "unsupported_platform": "Use owner-checked descriptor storage.",
    "missing": "Ask the owner to run the wake test.",
    "changed": "Read the stable wake record again.",
    "unsafe": "Restore private owner storage and check the wake record.",
    "damaged": "Ask the owner to replace the damaged wake record.",
    "different": "Ask the owner to test the current wake configuration.",
    "future": "Check the clock before requesting a new wake test.",
    "stale": "Ask the owner to renew the wake test.",
    "incomplete": "Ask the owner to run the complete wake test.",
    "failed": "Review the failed wake test and confirm cleanup.",
}


def record(recipe=RECIPES[0]):
    facts, starts = recipe
    samples = [dict(evidence=str(i) * 64, cases=dict.fromkeys(names, "pass"), wake_id="wake-" + str(i) * 32)
               for i, names in enumerate(starts, 1)]
    return dict(samples=samples, run="b" * 32, at=AT, facts=dict(zip(KEYS, astuple(facts))),
                test="wake/1", schema="wake-test/1")


def sealed(body):
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return dict(body, digest=hashlib.sha256(canonical.encode("ascii")).hexdigest())


def put(slot, raw):
    path = slot / "wake.json"
    path.write_bytes(raw)
    path.chmod(0o600)
    return path


def install(slot, body):
    wire = sealed(body)
    put(slot, json.dumps(wire, indent=2, ensure_ascii=False).encode("utf-8", "backslashreplace"))
    return wire["digest"]


def check(slot, reason="", facts=PRINT, *, now=AT, expected="", **options):
    result = proof.assess(slot, facts, now=now, **options)
    if reason:
        key = "different" if reason.startswith("different_") else reason
        assert result == proof.Verdict(reason, ACTIONS[key], "")
        assert not result and result.digest == ""
    else:
        assert expected and result == proof.Verdict("", "", expected)
        assert result


@pytest.fixture
def slot(tmp_path):
    if (os.name != "posix" or not hasattr(os, "getuid") or not hasattr(os, "O_NOFOLLOW")
            or not hasattr(os, "O_DIRECTORY") or not {os.open, os.stat} <= os.supports_dir_fd
            or os.stat not in os.supports_follow_symlinks):
        pytest.skip("requires descriptor reads and owner metadata")
    root = tmp_path.resolve() / "private"
    root.mkdir(mode=0o700)
    root.chmod(0o700)
    return root


def test_recipes(slot):
    for recipe in RECIPES:
        check(slot, facts=recipe[0], expected=install(slot, record(recipe)))
    for name in ("x", "É" * 128):
        facts = replace(PRINT, alias=name, kind=name)
        body = record((facts, (BASE, BASE)))
        for when, lifetime in ((0, 1), (MAX, MAX)):
            check(slot, facts=facts, now=when, max_age=lifetime, expected=install(slot, dict(body, at=when)))


def test_contract():
    assert proof.MAX_AGE == 2592000
    assert ACK == LAUNCH_ACK_PROTOCOL
    with pytest.raises(FrozenInstanceError):
        PRINT.kind = "changed"
    with pytest.raises(FrozenInstanceError):
        proof.Verdict("", "", "a" * 64).digest = ""


def test_differences(slot):
    expected = install(slot, record(RECIPES[1]))
    changes = dict(zip(KEYS, ("Review", "Local", "print", ACK, *("9" * 64 for _ in KEYS[4:]))))
    for key, value in changes.items():
        check(slot, "different_" + key, replace(BACKGROUND, **{key: value}))
    check(slot, "different_alias", replace(BACKGROUND, alias="other", kernel="3" * 64), now=MAX)
    check(slot, "different_machine", replace(BACKGROUND, machine="3" * 64, program="4" * 64), now=0)
    check(slot, facts=BACKGROUND, expected=expected)


def invalid_values():
    for key in ("alias", "kind"):
        for bad in ("", "x" * 129, "bad\x00", "\ud800", False, 1, None):
            yield key, bad
    for key in KEYS[4:]:
        for bad in ("a" * 63, "A" * 64, "a" * 65, "b" * 64 + "\n", None, True, {}):
            yield key, bad
    for key, values in (("mode", ("Print", "", None, [])), ("ack", (ACK, "NONE", None, []))):
        for bad in values:
            yield key, bad


def no_read(*args, **kwargs):
    pytest.fail("unexpected storage access")


def test_context(tmp_path, monkeypatch):
    class OtherFacts(proof.Facts):
        pass

    class OtherText(str):
        def __eq__(self, other):
            pytest.fail("comparison before type validation")

    monkeypatch.setattr(proof, "read_checked_file", no_read)
    for bad in (None, record()["facts"], OtherFacts(*astuple(PRINT)), replace(PRINT, program=tmp_path),
                replace(PRINT, settings=no_read), replace(PRINT, observer=object())):
        check(tmp_path, "context_invalid", bad)
    for key, value in zip(KEYS, astuple(PRINT)):
        check(tmp_path, "context_invalid", replace(PRINT, **{key: OtherText(value)}))
    for key, value in invalid_values():
        check(tmp_path, "context_invalid", replace(PRINT, **{key: value}))
    for bad in (-1, MAX + 1, True, False, 1.0, None):
        check(tmp_path, "context_invalid", now=bad)
        check(tmp_path, "context_invalid", max_age=bad)
    check(tmp_path, "context_invalid", max_age=0)
    for path in (None, str(tmp_path), Path("relative"), tmp_path / "..", tmp_path / "\0",
                 tmp_path / "\udcff", tmp_path / ("x" * 32768)):
        check(path, "context_invalid")


def test_capabilities(tmp_path, monkeypatch):
    monkeypatch.setattr(proof, "read_checked_file", no_read)
    monkeypatch.setattr(proof, "os", SimpleNamespace(getuid=no_read))
    monkeypatch.setattr(proof, "read_supported", lambda: False)
    check(Path("relative"), "context_invalid")
    check(tmp_path, "context_invalid", now=True)
    check(tmp_path, "unsupported_platform")


def test_minimum_read_support(tmp_path, monkeypatch):
    fake = SimpleNamespace(name="posix", O_DIRECTORY=1, O_NOFOLLOW=2, supports_dir_fd={os.open, os.stat},
                           supports_follow_symlinks={os.stat})
    monkeypatch.setattr(proof, "os", fake)
    monkeypatch.setattr(proof, "read_checked_file", no_read)
    check(tmp_path, "unsupported_platform")
    fake.getuid = no_read
    fake.supports_follow_symlinks = set()
    check(tmp_path, "unsupported_platform")
    fake.supports_follow_symlinks = {os.stat}
    fake.getuid = lambda: 42

    def missing(*args, **kwargs):
        raise ConfinedFileError("missing")

    monkeypatch.setattr(proof, "read_checked_file", missing)
    check(tmp_path, "missing")


def test_age(slot):
    expected = install(slot, record())
    for offset in (0, 2591999):
        check(slot, now=AT + offset, expected=expected)
    check(slot, "stale", now=AT + 2592000)
    check(slot, "future", now=AT - 1)
    check(slot, "stale", now=AT + 1, max_age=1)
    check(slot, now=AT + 2592000, max_age=3000000, expected=expected)


def test_malformed_wire(slot):
    wire = sealed(record())
    raw = json.dumps(wire).encode()
    for bad in (b"", b"\xff", b"NaN", b"[" * 64 + b"]" * 64, b"null", raw[:-1], raw.ljust(LIMIT + 1),
                raw.replace(b'"schema":', b'"schema":"wake-test/1","schema":'),
                raw.replace(b'"live":', b'"live":"pass","live":'),
                json.dumps(dict(wire, digest="0" * 64)).encode(), json.dumps(record()).encode()):
        put(slot, bad)
        check(slot, "damaged")
    put(slot, raw.ljust(LIMIT))
    check(slot, expected=wire["digest"])


def test_closed_objects(slot):
    for select in (lambda d: d, lambda d: d["facts"], lambda d: d["samples"][0], lambda d: d["samples"][1]):
        for key in (*select(record()), "extra"):
            body = record()
            obj = select(body)
            if key == "extra":
                obj[key] = "extra"
            else:
                del obj[key]
            install(slot, body)
            check(slot, "damaged")
    for key, value in invalid_values():
        body = record()
        body["facts"][key] = value
        install(slot, body)
        check(slot, "damaged")
    for key, values in (("schema", ["wake-test/2"]), ("test", ["wake/2"]), ("facts", [[]]),
                        ("at", [-1, MAX + 1, True, 1.0, None]), ("samples", [None, {}, [1]]),
                        ("run", ["f" * 31, "f" * 33, "F" * 32, "a" * 32 + "\n", None, []])):
        for value in values:
            install(slot, dict(record(), **{key: value}))
            check(slot, "damaged")


def test_structure_first(slot):
    for key, values in (("wake_id", ["bad", "wake-" + "F" * 32, "wake-" + "e" * 31, None]),
                        ("evidence", [0, "a" * 63, "A" * 64, []]), ("cases", [None, [], {"live": True}])):
        for value in values:
            body = record()
            body["samples"][1][key] = value
            install(slot, body)
            check(slot, "damaged", replace(PRINT, alias="other"))
            check(slot, "damaged", now=MAX)
            install(slot, dict(body, samples=body["samples"][1:]))
            check(slot, "damaged")
    install(slot, dict(record(), samples=[]))
    check(slot, "different_kind", replace(PRINT, kind="other"))
    check(slot, "stale", now=MAX)


def test_distinct_starts(slot):
    samples = record()["samples"]
    third = dict(samples[0], wake_id="wake-" + "3" * 32, evidence="3" * 64)
    for starts in ([], samples[:1], samples + [third]):
        install(slot, dict(record(), samples=starts))
        check(slot, "incomplete")
    for key in ("wake_id", "evidence"):
        body = record(RECIPES[1])
        body["samples"][1][key] = body["samples"][0][key]
        install(slot, body)
        check(slot, "incomplete", BACKGROUND)


def test_case_sets(slot):
    for recipe in RECIPES:
        facts, starts = recipe
        for index, names in enumerate(starts):
            for key in (*names, "extra", "ack", "late", "control"):
                body = record(recipe)
                cases = body["samples"][index]["cases"]
                if key in cases:
                    del cases[key]
                else:
                    cases[key] = "pass"
                install(slot, body)
                check(slot, "incomplete", facts)
    body = record()
    body["samples"][1]["cases"] = {}
    install(slot, body)
    check(slot, "incomplete")
    body["samples"][0]["cases"]["live"] = "fail"
    install(slot, body)
    check(slot, "incomplete")


def test_outcomes(slot):
    for recipe in RECIPES:
        facts, starts = recipe
        for index, names in enumerate(starts):
            for key in names:
                for value in ("fail", "unknown", True, 1, None, "Pass", "other", [], {}):
                    body = record(recipe)
                    body["samples"][index]["cases"][key] = value
                    install(slot, body)
                    check(slot, "failed" if value in ("fail", "unknown") else "damaged", facts)
        check(slot, facts=facts, expected=install(slot, record(recipe)))


def test_custody(slot):
    expected = install(slot, record())
    path = slot / "wake.json"
    for target, good, modes in ((slot, 0o700, (0o750, 0o1700)), (path, 0o600, (0o400, 0o640, 0o700))):
        for mode in modes:
            target.chmod(mode)
            check(slot, "unsafe")
        target.chmod(good)
        check(slot, expected=expected)
    spare = path.rename(slot / "spare")
    os.link(spare, path)
    check(slot, "unsafe")
    path.unlink()
    path.mkdir()
    check(slot, "unsafe")


def test_links(slot):
    install(slot, record())
    link = slot.parent / "link"
    symlink_or_skip(slot, link, target_is_directory=True)
    check(link, "unsafe")
    path = slot / "wake.json"
    spare = path.rename(slot / "spare")
    symlink_or_skip(spare, path)
    check(slot, "unsafe")


def test_storage_refusals(slot, monkeypatch):
    def read(folder, parts, size, *, owner_uid, parent_policy, policy):
        assert (folder, parts, size, owner_uid) == (slot, ("wake.json",), LIMIT, os.getuid())
        if fault == "parent":
            parent_policy(SimpleNamespace(st_mode=0o40700, st_uid=owner_uid + 1))
            pytest.fail("accepted foreign folder")
        if fault == "leaf":
            policy(SimpleNamespace(st_mode=0o100600, st_uid=owner_uid + 1))
            pytest.fail("accepted foreign leaf")
        if fault == "os":
            raise OSError("distinctive-invalid-input")
        raise ConfinedFileError(fault)

    monkeypatch.setattr(proof, "read_checked_file", read)
    for fault, reason in (("parent", "unsafe"), ("leaf", "unsafe"), ("io", "unsafe"), ("os", "unsafe"),
                          ("changed", "changed"), ("unsupported", "unsupported_platform"),
                          ("invalid_path", "context_invalid"), ("too_large", "damaged")):
        check(slot, reason)


def test_replaced_during_read(slot, monkeypatch):
    expected = install(slot, record())
    path = slot / "wake.json"
    replacement = slot / "incoming"
    replacement.write_bytes(path.read_bytes())
    replacement.chmod(0o600)

    def read(*args, policy, **kwargs):
        def swap(info):
            policy(info)
            replacement.replace(path)

        return read_checked_file(*args, policy=swap, **kwargs)

    monkeypatch.setattr(proof, "read_checked_file", read)
    check(slot, "changed")
    monkeypatch.setattr(proof, "read_checked_file", read_checked_file)
    check(slot, expected=expected)


def test_reread(slot):
    def snapshot():
        return sorted((p.name, s.st_mode, s.st_mtime_ns, s.st_ctime_ns, p.read_bytes() if p.is_file() else None)
                      for p in [slot, *slot.iterdir()] for s in [p.stat()])

    before = snapshot()
    check(slot / "absent", "missing")
    assert snapshot() == before
    for state in ("good", "damaged", "repaired", "missing"):
        if state == "damaged":
            put(slot, b"distinctive-invalid-input")
        elif state == "missing":
            (slot / "wake.json").unlink()
        else:
            expected = install(slot, record())
        before = snapshot()
        if state in ("damaged", "missing"):
            check(slot, state)
        else:
            check(slot, expected=expected)
        assert snapshot() == before
