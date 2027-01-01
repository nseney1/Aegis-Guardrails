# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Exercise the public offline comparison with a synthetic owner and a real install."""
from dataclasses import astuple, replace
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from aegis_core import team_wake_facts as wake
from aegis_core.storage_confined import descriptor_supported
from aegis_core.team_wake_adapters import WakeAdapter, defaults
from aegis_core.team_wake_proof import Facts, MAX_AGE
from tests.conftest import symlink_or_skip
from tests.unit.core.test_team_install_files import digest_from, disk_rows, write_install
from tests.unit.core.test_team_wake_proof import ACK, AT, RECIPES, install, record

NAMES = ("process", "table", "folder", "transcript", "delivery", "control", "ack", "timing", "settlement")
ACTIONS = {
    "wake_adapter_missing": "Supply the bound host's wake adapter.",
    "invalid_record": "Check the wake recipe and bound profile.",
    "wake_liveness_missing": "Supply the tested session liveness operation.",
    "facts_unavailable": "Restore the current wake inputs and measure again.",
}


class Operation:
    starts = 0

    def __call__(self, *args):
        self.starts += 1
        raise AssertionError("unexpected start")

    def __eq__(self, other):
        return True


class Owner:
    def __init__(self, inputs, second=None):
        self.inputs, self.second, self.calls = inputs, second, []

    def read(self, alias, target):
        self.calls.append((alias, target))
        if self.second and len(self.calls) == 2:
            return self.second()
        return replace(self.inputs)


def profile(host, path, cwd):
    return dict(schema="aegis.hierarchy-wake-profile/v1", host=host, endpoint="reserved",
                session="same", generation=7, cwd=cwd, timeout_seconds=60, prompt_via="argv",
                argv=[path, "--resume", "same", "same", "--dir", cwd, "7", "reserved"])


def refused(row, p, owner, reason="facts_unavailable", target="reservation"):
    with pytest.raises(wake.WakeFactsRefusal) as caught:
        wake.measure(row, p, owner, target=target)
    error = caught.value
    assert (str(error), error.reason, error.next_action) == (reason, reason, ACTIONS[reason])
    assert error.__cause__ is None and error.__suppress_context__


def unsupported():
    with patch.object(wake, "os", SimpleNamespace(name="nt")):
        row = WakeAdapter("primary", ("print",), Operation())
        owner = Owner(None)
        refused(row, profile(row.host, "/tool", "/work"), owner)
        assert not owner.calls


def test_unsupported_platform():
    unsupported()


def setup_inputs(root):
    cwd = str(root)
    package = str(write_install(root / "installed"))
    op = Operation()
    row = WakeAdapter("primary", ("print", "background"), op)

    def file(role, name):
        path = root / name
        path.write_bytes(name.encode())
        path.chmod(0o700)
        return wake.File(role, str(path), str(path), "v1")

    launch = tuple(file(name, name) for name in ("exec", "wrapper", "interpreter", "payload"))
    control = (file("exec", "stop"),)
    code = wake.Code(op, "outside.probe", "check", (file("code", "probe"),))
    binder = wake.Code(op, "aegis_core.bind", "live", ())
    binding = wake.Binding("same", 7, "reserved", cwd, False)
    p = profile(row.host, launch[0].path, cwd)
    p.update(mode="background", control=[control[0].path, "same"], launch_ack=ACK)
    argv = (launch[0].path, "--resume", ("session",), "same", "--dir", ("cwd",),
            ("generation",), ("endpoint",))
    recipe = wake.Recipe(argv, (control[0].path, ("session",)), cwd, 60, "argv", "writer",
                         "local", "high", "private", "both homes", "team", (("A", "B"),), ())
    data = wake.Inputs(row, "local", "local", cwd, "work", "install", package, binding, recipe,
                       launch, control, binder, tuple((name, code) for name in NAMES))
    return data, p


def expected(data):
    def checksum(value):
        return hashlib.sha256(
            json.dumps(value, separators=(",", ":"), sort_keys=True).encode()).hexdigest()

    def files(items):
        return [(*astuple(item), hashlib.sha256(Path(item.resolved).read_bytes()).hexdigest())
                for item in items]

    u = os.uname()
    info = Path(data.project).stat()
    identity = dict(version="1.2.3", digest=digest_from(disk_rows(Path(data.package))))
    return Facts("primary", "local", "background", ACK,
                 checksum([data.project, "work", info.st_dev, info.st_ino]),
                 checksum(["install", os.getuid(), u.machine]),
                 checksum([files(data.launch), files(data.control)]),
                 checksum([data.package, identity, ["aegis_core.bind", "live", []],
                           ("print", "background"), "host", data.row.stop]),
                 checksum([astuple(data.recipe), info.st_dev, info.st_ino]),
                 checksum([[name, ["outside.probe", "check", files(code.files)]]
                           for name, code in data.observers]),
                 checksum([u.sysname, u.release, u.version]))


def measure(data, p):
    owner = Owner(data)
    facts = wake.measure(data.row, p, owner, target="reservation")
    assert owner.calls == [(p["host"], "reservation")] * 2
    return facts


def registration(d, p):
    for alias in ("primary", "review", "fifth", "grok-cli", "antigravity"):
        row = WakeAdapter(alias, ("print", "background"), Operation())
        current = replace(d, row=row, binder=replace(d.binder, operation=row.bind))
        for isolated in (False, True):
            current = replace(current, binding=replace(d.binding, isolated=isolated))
            facts = measure(current, dict(p, host=alias))
            assert (facts.alias, facts.kind) == (alias, "local")
            plain = replace(current, recipe=replace(d.recipe, control=()), control=())
            printed = measure(plain, profile(alias, p["argv"][0], p["cwd"]))
            assert (printed.mode, printed.ack) == ("print", "none")
        refused(row, dict(p, host=alias), Owner(replace(current, row=replace(row))))
        refused(row, dict(p, host=alias), Owner(replace(current, run_kind="other")))
    refused(d.row, dict(p, host="wrong"), None, "wake_adapter_missing")
    refused(d.row, dict(p, host="wrong", mode="bad"), None, "wake_adapter_missing")
    disabled = defaults()["grok-cli"]
    refused(disabled, dict(p, host=disabled.host), None, "invalid_record")
    missing = replace(d.row, bind=None)
    refused(replace(missing, modes=("print",)), p, None, "invalid_record")
    refused(missing, p, None, "wake_liveness_missing")
    plain = profile(d.row.host, p["argv"][0], p["cwd"])
    refused(missing, dict(plain, launch_ack=ACK), None, "invalid_record")
    for changes in (dict(extra=True), dict(generation=True), dict(timeout_seconds=86401),
                    dict(prompt_via="stdin"), dict(control=[]), dict(mode="other"),
                    dict(launch_ack="none"), dict(cwd=p["cwd"] + "/."), dict(argv=tuple(p["argv"])),
                    dict(cwd="/back\\slash"), dict(session="s" * 257), dict(generation=1000001)):
        refused(d.row, dict(p, **changes), None, "invalid_record")


def expansion(d, p, root, facts):
    scratch = root / "scratch"
    scratch.mkdir()
    bound = wake.Binding("trial", 8, "temporary", str(scratch), True)
    isolated = replace(d, binding=bound)
    argv = [p["argv"][0], "--resume", "trial", "same", "--dir", str(scratch), "8", "temporary"]
    trial = dict(p, session="trial", generation=8, endpoint="temporary", cwd=str(scratch),
                 argv=argv, control=[p["control"][0], "trial"])
    assert measure(isolated, trial) == facts
    refused(d.row, trial, Owner(replace(isolated, binding=replace(bound, isolated=False))), "invalid_record")
    refused(d.row, dict(trial, control=p["control"]), Owner(isolated), "invalid_record")
    argv[3] = "trial"
    refused(d.row, trial, Owner(isolated), "invalid_record")
    refused(d.row, p, Owner(replace(d, control=())), "invalid_record")
    refused(d.row, p, Owner(replace(d, launch=d.control)), "invalid_record")
    refused(d.row, p, Owner(replace(d, control=d.launch)), "invalid_record")
    for change in (dict(timeout=61), dict(route="stdin"), dict(argv=tuple(p["argv"])),
                   dict(argv=(("cwd",),) + d.recipe.argv[1:])):
        refused(d.row, p, Owner(replace(d, recipe=replace(d.recipe, **change))), "invalid_record")


def verdicts(d, p, root, facts):
    slot = root / "slot"
    slot.mkdir(mode=0o700)
    checksum = install(slot, record((facts, RECIPES[2][1])))
    path = slot / "wake.json"
    before = path.read_bytes(), path.stat()

    def check(reason="", data=d, call=p, **clock):
        result = wake.inspect_wake(slot, data.row, call, Owner(data), target="reservation",
                                   **dict({"now": AT}, **clock))
        assert (result.reason, result.digest) == (reason, "" if reason else checksum)
        assert bool(result) == (not reason)
        assert (path.read_bytes(), path.stat()) == before

    check()
    alias = replace(d.row, host="fifth")
    check("different_alias", replace(d, row=alias), dict(p, host="fifth"))
    check("different_kind", replace(d, kind="new", run_kind="new"))
    plain = profile(d.row.host, p["argv"][0], p["cwd"])
    check("different_mode", replace(d, recipe=replace(d.recipe, control=()), control=()), plain)
    check("different_ack", call={k: v for k, v in p.items() if k != "launch_ack"})
    check("different_workspace", replace(d, workspace_id="new"))
    check("different_machine", replace(d, installation="new"))
    for name in ("payload", "wrapper", "stop", "probe"):
        leaf = root / name
        original = leaf.read_bytes()
        leaf.write_bytes(b"X" + original[1:])
        check("different_observer" if name == "probe" else "different_program")
        leaf.write_bytes(original)
    check("different_adapter", replace(d, row=replace(d.row, modes=("background", "print"))))
    check("different_adapter", replace(d, binder=replace(d.binder, policy="new")))
    check("different_adapter", replace(d, binder=replace(d.binder, files=d.observers[0][1].files)))
    check("different_program", replace(d, launch=(replace(d.launch[0], version="v2"),) + d.launch[1:]))
    check("different_settings", replace(d, recipe=replace(d.recipe, account="second")))
    check("different_settings", replace(d, recipe=replace(d.recipe, settings=(("a", "b"),))))
    check("different_settings", replace(d, recipe=replace(d.recipe, environment=())))
    changed_code = replace(d.observers[0][1], policy="inactive")
    check("different_observer", replace(d, observers=(("process", changed_code),) + d.observers[1:]))
    check("different_observer", replace(d, observers=d.observers[::-1]))
    recipe = replace(d.recipe, argv=d.recipe.argv[:3] + ("fixed",) + d.recipe.argv[4:],
                     control=d.recipe.control + ("also",))
    changed = dict(p, argv=p["argv"][:3] + ["fixed"] + p["argv"][4:], control=p["control"] + ["also"])
    check("different_settings", replace(d, recipe=recipe), changed)
    u = os.uname()

    def kernel():
        return SimpleNamespace(sysname=u.sysname, release=u.release, version="new", machine=u.machine)

    with patch.object(wake, "os", SimpleNamespace(**{**vars(os), "uname": kernel})):
        check("different_kernel")
    check("future", now=AT - 86400)
    check("stale", now=AT + MAX_AGE)
    check("stale", now=AT + 2, max_age=2)
    check("context_invalid", now=True)
    check()
    def change_package():
        write_install(Path(d.package), files={"aegis_core/extra.py": b"#"})
        return d

    refused(d.row, p, Owner(d, change_package))
    check("different_adapter")
    assert d.row.bind.starts == 0


def sources(d, p, root, facts):
    def reject(**changes):
        refused(d.row, p, Owner(replace(d, **changes)))

    refused(d.row, p, None)
    refused(d.row, p, Owner(d), target="t" * 129)
    for second in (lambda: replace(d, row=replace(d.row)), lambda: replace(d, installation="new"),
                   lambda: replace(d, binding=replace(d.binding, session="changed")),
                   lambda: None, lambda: replace(d, observers=tuple(
                       (key, replace(code, operation=Operation())) for key, code in d.observers))):
        refused(d.row, p, Owner(d, second))

    def timeout():
        raise TimeoutError("private marker")

    refused(d.row, p, Owner(d, timeout))
    reject(binder=replace(d.binder, operation=Operation()))
    reject(binder=replace(d.binder, entry="outside.bind"))
    reject(binder=replace(d.binder, files=d.launch))
    reject(observers=d.observers[:-1] + (("other", d.binder),))
    reject(observers=(("process", replace(d.binder, operation=None)),) + d.observers[1:])
    reject(observers=d.observers[:-1] + d.observers[:1])
    reject(launch=d.launch[:1] + (replace(d.launch[1], version=""),))
    reject(launch=d.launch[::-1])
    reject(launch=d.launch + (d.launch[1],))
    reject(launch=d.launch + (replace(d.launch[-1], path=str(root / "exec"), resolved=str(root / "exec")),))
    reject(control=(replace(d.control[0], role="code"),))
    reject(project=str(root / ".."))
    reject(package=str(root / "missing"))
    reject(installation="i" * 129)
    reject(launch=(replace(d.launch[0], version="x" * 4097),))
    reject(launch=(replace(d.launch[0], role="payload"),))
    reject(launch=(replace(d.launch[0], resolved=str(root / "absent")),))
    reject(workspace_id="w" * 129)
    reject(kind="k" * 129, run_kind="k" * 129)
    reject(recipe=replace(d.recipe, home="h" * 4097))
    reject(recipe=replace(d.recipe, timeout=True))
    reject(binding=replace(d.binding, isolated=1))
    for pairs in ((("a", "x"), ("a", "y")), (("z", "x"), ("a", "y")), (("a", ""),), []):
        reject(recipe=replace(d.recipe, settings=pairs))
    pairs = tuple((str(i).zfill(3), "a") for i in range(257))
    measure(replace(d, recipe=replace(d.recipe, settings=pairs[:-1])), p)
    reject(recipe=replace(d.recipe, settings=pairs))
    reject(recipe=replace(d.recipe, settings=tuple((k, "x" * 4096) for k, _ in pairs[:-1])))
    # Fill the canonical settings document to the byte, including JSON overhead.
    prefix = tuple((str(i).zfill(3), "x" * 4096) for i in range(63))
    recipe = replace(d.recipe, settings=prefix + (("last", "x"),))
    info = root.stat()
    raw = json.dumps([astuple(recipe), info.st_dev, info.st_ino], separators=(",", ":"))
    final = "x" * (262144 - len(raw) + 1)
    recipe = replace(recipe, settings=prefix + (("last", final),))
    measure(replace(d, recipe=recipe), p)
    reject(recipe=replace(recipe, settings=prefix + (("last", final + "x"),)))
    full = d.launch + (d.launch[-1],) * (256 - len(d.launch) - len(d.control) - len(d.observers))
    measure(replace(d, launch=full), p)
    reject(launch=full + (d.launch[-1],))
    exe = root / "exec"
    for name in ("exec", "wrapper", "interpreter", "stop"):
        (root / name).chmod(0o600)
        reject()
        (root / name).chmod(0o700)
    assert measure(d, p) == facts
    exe.write_bytes(b"")
    reject()
    exe.write_bytes(b"exec")
    link = root / "link"
    symlink_or_skip(exe, link)
    linked = replace(d, launch=(replace(d.launch[0], path=str(link)),) + d.launch[1:],
                     recipe=replace(d.recipe, argv=(str(link),) + d.recipe.argv[1:]))
    linked_p = dict(p, argv=[str(link)] + p["argv"][1:])
    measure(linked, linked_p)

    def redirect():
        link.unlink()
        symlink_or_skip(root / "stop", link)
        return linked

    refused(d.row, linked_p, Owner(linked, redirect))
    refused(d.row, linked_p, Owner(linked))
    reject(launch=d.launch[:-1] + (replace(d.launch[-1], resolved=str(link)),))
    assert measure(d, p) == facts


def changes_during_read(d, p, root):
    for change in ("first", "last", "before", "truncated", "extra", "error"):
        reads, closed = [], []

        def read(fd, count):
            assert 0 < count <= 1024 * 1024
            block = os.read(fd, count)
            if block:
                reads.append(fd)
                if change == "truncated":
                    return b""
                if change == "error":
                    raise OSError("private marker")
                if change == "first" and len(reads) == 1:
                    (root / "exec").write_bytes(b"edit")
                if change == "last" and len(reads) == 1:
                    (root / "probe").write_bytes(b"edit!")
            elif change == "extra":
                return b"x"
            return block

        def close(fd):
            closed.append(fd)
            os.close(fd)

        def opening(*args, **kwargs):
            if change == "before":
                (root / "exec").write_bytes(b"edit")
            return os.open(*args, **kwargs)

        boundary = SimpleNamespace(**{**vars(os), "open": opening, "read": read, "close": close})
        with patch.object(wake, "os", boundary):
            refused(d.row, p, Owner(d))
        assert len(closed) == (len(d.launch + d.control) + 1 if change == "last" else 1)
        (root / "exec").write_bytes(b"exec")
        (root / "probe").write_bytes(b"probe")
        measure(d, p)


def folder_changes(d, p, root):
    real = root / "real"
    real.mkdir()
    alias = root / "alias"
    symlink_or_skip(real, alias, target_is_directory=True)
    refused(d.row, p, Owner(replace(d, project=str(alias))))
    nested = real / "payload"
    nested.write_bytes(b"data")
    name = str(alias / "payload")
    payload = replace(d.launch[-1], path=name, resolved=name)
    refused(d.row, p, Owner(replace(d, launch=d.launch[:-1] + (payload,))))
    current = replace(d, project=str(real))

    def swap():
        real.rename(root / "moved")
        real.mkdir()
        return current

    refused(d.row, p, Owner(current, swap))
    measure(current, p)


def streaming(d, p, root):
    exe = root / "exec"
    for on_read in (1, len(d.launch + d.control) + len(d.observers)):
        reads = []

        def read(fd, count):
            assert 0 < count <= 1024 * 1024
            block = os.read(fd, count)
            if block:
                reads.append(fd)
                if len(reads) == on_read:
                    new = root / "new"
                    new.write_bytes(b"exec")
                    new.chmod(0o700)
                    new.replace(exe)
            return block

        with patch.object(wake, "os", SimpleNamespace(**{**vars(os), "read": read})):
            refused(d.row, p, Owner(d))
        assert len(reads) >= on_read
        measure(d, p)
    big = root / "payload"
    limit = 256 * 1024 * 1024
    with big.open("wb") as stream:
        stream.truncate(limit)
    first = (d.launch[0], d.launch[-1])
    large = replace(d, launch=first, observers=tuple((key, d.binder) for key in NAMES))
    with (root / "stop").open("wb") as stream:
        stream.truncate(limit - exe.stat().st_size)
    measure(large, p)
    with exe.open("ab") as stream:
        stream.write(b"x")
    refused(d.row, p, Owner(large))
    (root / "stop").write_bytes(b"stop")
    with big.open("ab") as stream:
        stream.write(b"x")
    refused(d.row, p, Owner(replace(d, launch=first)))


def test_measure_and_inspect(tmp_path):
    unsupported()
    if os.name != "posix" or not descriptor_supported() or os.access not in os.supports_follow_symlinks:
        pytest.skip("needs descriptor reads, execute checks and POSIX metadata")
    root = tmp_path.resolve()
    data, call = setup_inputs(root)
    registration(data, call)
    facts = expected(data)
    assert measure(data, call) == facts
    expansion(data, call, root, facts)
    sources(data, call, root, facts)
    changes_during_read(data, call, root)
    folder_changes(data, call, root)
    verdicts(data, call, root, facts)
    streaming(data, call, root)
