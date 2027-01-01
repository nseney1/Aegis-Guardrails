# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Exercise real inert launches and synthetic replacement events in scratch modules."""
from __future__ import annotations

import importlib.util
import inspect
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from tests import helpers_process_census as census

PROBE = "aegis_core/probe.py"
POPEN = "subprocess.Popen"
SITE = (PROBE, "go", POPEN)
SUPPLIER = ("aegis_core/data.py", "<module>", POPEN)
ROW = "unreviewed process site aegis_core/probe.py:go subprocess.Popen"
UNKNOWN = "process census unresolved product origin"
LIMIT = "process census observation limit"


def _command():
    return [sys.executable, "-I", "-c", "pass"]


def _write(root, source, rel=PROBE):
    path = root.resolve() / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    return path


def _load(path, **siblings):
    spec = importlib.util.spec_from_file_location("scratch." + path.stem, path)
    module = importlib.util.module_from_spec(spec)
    if siblings:
        # Give only this fixture its siblings, without publishing a package
        # or changing the interpreter's search path or module map.
        def resolve(name, namespace, local, names, level):
            if level == 1 or name in siblings:
                return siblings[name]
            return __import__(name, namespace, local, names, level)

        module.__builtins__ = {"__import__": resolve}
    try:
        spec.loader.exec_module(module)
    finally:
        if siblings:
            del module.__builtins__
    return module


def _route_sources(route):
    data = ("import subprocess\npick = subprocess.run\nbox = [None]\n"
            "async def stream():\n    yield pick\n")
    body = {
        "aug": "box = []\n    box += [pick]",
        "walrus": "(box := [pick])",
        "append": "box = []\n    box.append(pick)",
        "unpack": "box, other = [pick], 0",
    }
    if route.removeprefix("local_") in body:
        pick = ("import subprocess\npick = subprocess.run" if route.startswith("local_")
                else "from .data import pick")
        probe = (pick + "\ndef go(cmd):\n    " + body[route.removeprefix("local_")]
                 + "\n    return box[0](cmd, timeout=30)")
    elif route == "async":
        probe = ("from .data import stream\nasync def go(cmd):\n    box = [None]\n"
                 "    async for box[0] in stream():\n        return box[0](cmd, timeout=30)")
    elif route.startswith("export"):
        data += ("import target as api\n" if route == "export"
                 else "import target\napi = target\n")
        probe = ("from .data import api, pick\napi.launch = pick\n"
                 "def go(cmd):\n    start = api.launch\n    return start(cmd, timeout=30)")
    elif route == "direct":
        probe = "import subprocess\ndef go(cmd):\n    return subprocess.run(cmd, timeout=30)"
    else:
        names = "*" if route == "star" else "box, pick"
        store = {"extend": "box += [pick]", "mutate": "box.append(pick)"}.get(route, "box[0] = pick")
        probe = (f"from .data import {names}\n{store}\ndef go(cmd):\n"
                 "    start = box[-1]\n    return start(cmd, timeout=30)")
    return data, probe


def _forward(root, route="aug", reverse=False):
    data, probe = _route_sources(route)
    inventory = [(SUPPLIER[0], data), (PROBE, probe)]
    if reverse:
        inventory.reverse()
    for rel, text in inventory:
        _write(root, text, rel)
    target = _load(_write(root, "", "aegis_core/target.py"))
    provider = _load(root.resolve() / SUPPLIER[0], target=target)
    return _load(root.resolve() / PROBE, data=provider)


def _complete(coroutine):
    # These fixtures never suspend, so they need no shared event loop policy.
    try:
        with pytest.raises(StopIteration) as result:
            coroutine.send(None)
        return result.value.value
    finally:
        coroutine.close()


def _launch(probe):
    result = probe.go(_command())
    if inspect.iscoroutine(result):
        result = _complete(result)
    assert result.returncode == 0


def _observe(root, reviews=(), native=True):
    return census.ProcessCensus(native_qualnames=native).start(root, reviews)


def _refuses(state, *rows):
    assert state.refusal_rows() == rows
    for _ in range(2):
        with pytest.raises(ValueError) as caught:
            state.refuse()
        assert caught.value.args == (rows[0],)
        assert state.refusal_rows() == rows


def _clean(state):
    assert state.refusal_rows() == ()
    assert state.refuse() is None


def test_forwarded_launch(tmp_path):
    mismatches = {}
    for route in ("aug", "walrus", "append", "unpack", "async", "store", "mutate",
                  "extend", "star", "export", "export_assignment", "direct",
                  "local_aug", "local_walrus", "local_append", "local_unpack"):
        for reviewed in ((), (SUPPLIER,)):
            root = tmp_path / route / ("provider" if reviewed else "empty")
            probe = _forward(root, route, reverse=bool(reviewed))
            try:
                with _observe(root, reviewed, native=bool(reviewed)) as state:
                    for attempt in range(2):
                        _launch(probe)
                        if state.refusal_rows() != (ROW,):
                            mismatches[route, bool(reviewed), attempt] = state.refusal_rows()
                        else:
                            _refuses(state, ROW)
            finally:
                if route.startswith("export"):
                    del probe.api.launch
    assert mismatches == {}, f"expected only {ROW}"


def test_exact_review(tmp_path):
    for native in (False, True):
        probe = _forward(tmp_path, reverse=native)
        for site in (SITE, (PROBE, "other", POPEN), (SUPPLIER[0], "go", POPEN),
                     (PROBE, "go", "os.system")):
            with _observe(tmp_path, [site], native) as state:
                for _ in range(2):
                    _launch(probe)
                    if site == SITE:
                        _clean(state)
                    else:
                        _refuses(state, ROW)


def test_immediate_backend_only(tmp_path):
    event = "_winapi.CreateProcess" if os.name == "nt" else "os.posix_spawn"
    probe = _load(_write(tmp_path, """
import subprocess
import sys

class Program:
    def __fspath__(self):
        sys.audit(self.event)
        return sys.executable

def go(cmd, event):
    program = Program()
    program.event = event
    return subprocess.run(cmd, executable=program, close_fds=False, timeout=30)

def direct(event):
    sys.audit(event)
"""))
    callback = f"unreviewed process site {PROBE}:Program.__fspath__ {event}"
    with _observe(tmp_path, [SITE]) as state:
        assert probe.go(_command(), event).returncode == 0
        _refuses(state, callback)
        probe.direct(event)
        _refuses(state, callback, f"unreviewed process site {PROBE}:direct {event}")


def _bounce(depth, action):
    if depth:
        return _bounce(depth - 1, action)
    return action()


def test_session_ownership(tmp_path):
    outer = tmp_path / "root"
    inner = outer / "aegis_core/sub"
    first = _forward(outer)
    second = _forward(inner)
    other = _forward(tmp_path / "root-sibling")
    bridge = _load(_write(outer, "def relay(call):\n    return call()", "tools/relay.py"))
    assert subprocess.run(_command(), timeout=30).returncode == 0
    with _observe(inner) as deep, _observe(outer) as shallow:
        _launch(other)
        assert subprocess.run(_command(), timeout=30).returncode == 0
        _clean(shallow)
        bridge.relay(lambda: _launch(second))
        _refuses(deep, ROW)
        _clean(shallow)
        with pytest.raises(RuntimeError, match="^fixture exit$"):
            with _observe(outer, [SITE]) as nested:
                _launch(first)
                _clean(nested)
                _clean(shallow)
                raise RuntimeError("fixture exit")
        _launch(first)
        _clean(nested)
        _refuses(shallow, ROW)
        with _observe(outer, [SITE]) as again:
            _launch(first)
            _clean(again)
            _refuses(shallow, ROW)
    with _observe(inner) as later:
        _launch(first)
        _clean(later)
        sys.audit("os.exec")


def test_deep_concurrent_callers(tmp_path):
    left, right = tmp_path / "a", tmp_path / "b"
    a, b = _forward(left), _forward(right)
    barrier = Barrier(2)

    def exercise(probe):
        barrier.wait(timeout=15)
        _launch(probe)

    with _observe(left) as owner, _observe(right, [SITE]) as reviewed:
        with ThreadPoolExecutor(max_workers=2) as pool:
            calls = [pool.submit(exercise, probe) for probe in (a, b)]
            for call in calls:
                call.result(timeout=60)
        _refuses(owner, ROW)
        _clean(reviewed)
        # The launching frame is below the harness recursion.
        relay = _load(_write(left, "def go(bounce, run):\n    bounce(180, run)", "tools/relay.py"))
        relay.go(_bounce, _launch_harness)
        _refuses(owner, ROW, "unreviewed process site tools/relay.py:go subprocess.Popen")


def _launch_harness():
    assert subprocess.run(_command(), timeout=30).returncode == 0


def test_scopes(tmp_path):
    body = """
import sys
sys.audit("os.fork")
def decorate(fn):
    return fn
class One:
    @staticmethod
    @decorate
    def go():
        sys.audit("os.fork")
class Two:
    @classmethod
    async def go(cls):
        def nested():
            sys.audit("os.fork")
        nested()
def factory():
    return lambda: sys.audit("os.fork")
pair = lambda: sys.audit("os.fork"), lambda: sys.audit("os.fork")
"""
    for package in ("aegis_core", "aegis_cli", "aegis_mcp", "tools"):
        rel = package + "/scopes.py"
        path = _write(tmp_path, body, rel)
        for native in (False, True):
            with _observe(tmp_path, native=native) as state:
                probe = _load(path)
                probe.One.go()
                _complete(probe.Two.go())
                probe.factory()()
                rows = tuple(f"unreviewed process site {rel}:{name} os.fork"
                             for name in ("<module>", "One.go", "Two.go.nested", "factory.<lambda>"))
                _refuses(state, *rows)
                probe.pair[0]()
                probe.pair[1]()
                probe.One.go()
                _refuses(state, UNKNOWN, *rows)


def test_module_first_line(tmp_path):
    # Python 3.9 gives a module the line of its first statement. Show it on every version.
    path = _write(tmp_path, "import sys\nsys.audit('os.fork')")
    code = compile(path.read_text(encoding="utf-8"), str(path), "exec").replace(co_firstlineno=7)
    for native in (False, True):
        with _observe(tmp_path, native=native) as state:
            exec(code, {})
            _refuses(state, f"unreviewed process site {PROBE}:<module> os.fork")


def test_unreportable_frame(tmp_path):
    relay = _load(_write(tmp_path, "def go(action):\n    action()"))
    filename = tmp_path.resolve().joinpath("aegis_core", *(["x" * 210] * 5), "deep.py")
    program = compile("import sys\nsys.audit('os.spawn')", str(filename), "exec")
    with _observe(tmp_path, [(PROBE, "go", "os.spawn")]) as state:
        relay.go(lambda: exec(program, {}))
        _refuses(state, UNKNOWN)
        relay.go(lambda: sys.audit("os.spawn"))
        _refuses(state, UNKNOWN)


def test_capacity(tmp_path):
    body = "import sys\n" + "".join(
        f"def f{i}(): sys.audit('os.fork')\n" for i in range(4097))
    body += "initial = [" + ",".join(f"f{i}" for i in range(4096)) + "]\n"
    probe = _load(_write(tmp_path, body))
    with _observe(tmp_path, [(PROBE, "f0", "os.fork")]) as state:
        for emit in probe.initial:
            emit()
        rows = sorted(f"unreviewed process site {PROBE}:f{i} os.fork" for i in range(1, 4096))
        _refuses(state, *rows)
        probe.f0()
        _refuses(state, *rows)
        probe.f4096()
        probe.f1()
        _refuses(state, LIMIT, *rows)


def test_replacement(tmp_path):
    probe = _load(_write(tmp_path, "import sys\ndef go(event): sys.audit(event)"))
    with _observe(tmp_path) as state:
        sys.audit("os.exec")
        _clean(state)
        row = f"unreviewed process site {PROBE}:go os.exec"
        with pytest.raises(ValueError) as caught:
            probe.go("os.exec")
        assert caught.value.args == (row,)
        _refuses(state, row)
    with _observe(tmp_path, [(PROBE, "go", "os.exec")]) as state:
        probe.go("os.exec")
        _clean(state)
        events = ("os.fork", "os.forkpty", "os.posix_spawn", "os.spawn", "os.startfile",
                  "os.startfile/2", "os.system", "pty.spawn", "_winapi.CreateProcess")
        for event in events:
            probe.go(event)
        rows = sorted(f"unreviewed process site {PROBE}:go {event}" for event in events)
        (tmp_path / "other").mkdir()
        with _observe(tmp_path / "other") as idle:
            for replace in (lambda: sys.audit("os.exec"), lambda: probe.go("os.exec")):
                with pytest.raises(ValueError) as caught:
                    replace()
                assert caught.value.args == (rows[0],)
                _refuses(state, *rows)
                _clean(idle)


def test_bad_reviews_and_missing_ack(tmp_path, monkeypatch):
    probe = _forward(tmp_path)
    invalid = [SITE[:2], (PROBE, "go", "os.unknown"), ("tools/../probe.py", "go", POPEN),
               ("aegis_core/" + "x" * 1024 + ".py", "go", POPEN)]
    for name in ("", "<unresolved>", "a.<unresolved>", "a.<locals>.b", "a..b",
                 "a\nb", "a/b", "a.", "bad scope", "x" * 1025, None):
        invalid.append((PROBE, name, POPEN))
    for row in invalid:
        with pytest.raises(ValueError, match="^process census registry unreadable$"):
            _observe(tmp_path, [row])
    original = census._round_trip
    monkeypatch.setattr(census, "_round_trip", lambda: False)
    with pytest.raises(ValueError, match=f"^{UNKNOWN}$"):
        _observe(tmp_path)
    monkeypatch.setattr(census, "_round_trip", original)
    _launch(probe)
    sys.audit("os.exec")
    with _observe(tmp_path, [SITE]) as retry:
        _launch(probe)
        _clean(retry)


def test_missing_root_and_source(tmp_path):
    with pytest.raises(ValueError, match=f"^{UNKNOWN}$"):
        _observe(tmp_path / "missing")
    path = _write(tmp_path, "import sys\ndef go(): sys.audit('os.spawn')")
    probe = _load(path)
    path.unlink()
    with _observe(tmp_path, native=False) as state:
        probe.go()
        _refuses(state, UNKNOWN)


def test_scope_limit_and_ambiguous_review(tmp_path):
    valid = "a" * 1024
    too_long = valid + "b"
    body = ("import sys\n"
            f"def {valid}(): sys.audit('os.fork')\n"
            f"def {too_long}(): sys.audit('os.fork')\n"
            f"at_limit, over_limit = {valid}, {too_long}\n"
            "pair = lambda: sys.audit('os.spawn'), lambda: sys.audit('os.spawn')\n")
    probe = _load(_write(tmp_path, body))
    for native in (False, True):
        with _observe(tmp_path, [(PROBE, valid, "os.fork")], native) as state:
            probe.at_limit()
            _clean(state)
            probe.over_limit()
            _refuses(state, UNKNOWN)
        with _observe(tmp_path, [(PROBE, "<lambda>", "os.spawn")], native) as state:
            probe.pair[0]()
            _refuses(state, UNKNOWN)
