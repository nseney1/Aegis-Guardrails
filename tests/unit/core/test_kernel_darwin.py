# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Darwin kernel observations through the public snapshot and probe."""
from concurrent.futures import ThreadPoolExecutor
import ctypes as c
import errno
import os
import struct
from threading import Barrier, local
from types import SimpleNamespace

import pytest

from aegis_core import kernel_identity as kernel


BOOT = b"ABCDEF01-2345-6789-ABCD-0123456789AB"
SCOPE = {"boot_id": BOOT.decode().lower(), "pid_namespace": "darwin-us-v1"}
SELF = os.getpid()
PID = 2147483647 if SELF != 2147483647 else 1
ORDER = ["boot", SELF, PID, SELF, "boot"]
GONE = (0, errno.ESRCH)
LIVE = (136, 0, SELF, 123, 7)
GOOD = (BOOT, 36, 0, 0)


def refused(reason, function, *args, **kwargs):
    with pytest.raises(kernel.IdentityError) as caught:
        function(*args, **kwargs)
    assert str(caught.value) == "kernel identity unavailable"
    assert caught.value.reason == reason
    assert caught.value.__cause__ is None
    if caught.value.__context__ is not None:
        assert caught.value.__suppress_context__


def native(monkeypatch, *, boots=(), births=(), missing=None, interleave=None):
    """Script replies per call, leaving errno untouched unless explicitly set."""
    calls = []
    boot_data, proc_data = iter(boots), iter(births)

    def load(name, *, use_errno):
        calls.append("load")
        assert name is None and use_errno is True

        def sysctl(key, buf, size, new, length):
            calls.append("boot")
            assert sysctl.restype is c.c_int
            assert list(sysctl.argtypes) == [c.c_char_p, c.c_void_p, c.POINTER(c.c_size_t),
                                            c.c_void_p, c.c_size_t]
            assert (key, new, length) == (b"kern.bootsessionuuid", None, 0)
            assert c.sizeof(buf) == size[0] == 37 and c.get_errno() == 0
            data, size[0], result, error = next(boot_data, GOOD)
            buf[:len(data)] = data
            if error:
                c.set_errno(error)
            return result

        def info(pid, flavor, arg, buf, length):
            calls.append(pid)
            assert info.restype is c.c_int
            assert list(info.argtypes) == [c.c_int, c.c_int, c.c_uint64, c.c_void_p, c.c_int]
            assert (flavor, arg, c.sizeof(buf), length) == (3, 0, 136, 136)
            assert c.get_errno() == 0
            reply = next(proc_data, (136, 0, pid, 123, 7))
            if isinstance(reply, BaseException):
                raise reply
            result, error, *fields = reply
            if fields:
                returned, sec, usec = fields
                struct.pack_into("<II", buf, 12, returned, 42)
                struct.pack_into("<QQ", buf, 120, sec, usec)
            if error:
                c.set_errno(error)
            if interleave and pid != SELF:
                interleave(buf)
            return result

        symbols = {"sysctlbyname": sysctl, "proc_pidinfo": info}
        symbols.pop(missing, None)
        return SimpleNamespace(**symbols)

    abi = SimpleNamespace(**{**vars(c), "CDLL": load})
    monkeypatch.setattr(kernel, "sys", SimpleNamespace(platform="darwin", byteorder="little"))
    monkeypatch.setattr(kernel, "_darwin_ctypes", lambda: abi)
    return calls, abi


@pytest.fixture(autouse=True)
def restore_errno():
    saved = c.get_errno()
    yield
    c.set_errno(saved)


def test_platform_isolation(monkeypatch):
    monkeypatch.setattr(kernel, "_darwin_ctypes", lambda: pytest.fail("loaded off Darwin"))
    for platform in ("linux", "win32"):
        monkeypatch.setattr(kernel, "sys", SimpleNamespace(platform=platform, byteorder="little"))
        refused("unsupported", kernel.darwin_snapshot, True)
        assert kernel.darwin_supported() is False
    calls, _ = native(monkeypatch)
    assert kernel.darwin_supported() is True
    assert kernel.descriptor_supported() is False
    for read, args in [(kernel.process_identity, (PID,)), (kernel.boot_id, ()),
                       (kernel.pid_namespace, ()), (kernel.scope, ())]:
        refused("unsupported", read, *args, confined_file=lambda *a: pytest.fail("proc opened"))
    refused("unsupported", kernel.owner_directory_lock(-1).__enter__)
    assert calls == ["load", "boot", SELF, SELF, "boot"]


def test_exact_birth_and_scope(monkeypatch):
    assert {"darwin_snapshot", "darwin_supported"} <= set(kernel.__all__)
    calls, _ = native(monkeypatch, boots=[(BOOT + b"\0", 37, 0, 0), GOOD])
    assert kernel.darwin_snapshot(SELF) == (SCOPE, {"pid": SELF, "start_ticks": 123000007})
    assert calls == ["load", "boot", SELF, SELF, "boot"]
    for sec, usec, expected in [(123, 7, 123000007), (123, 8, 123000008),
                                (123, 8, 123000008), (122, 999999, 122999999),
                                (18446744073709, 551615, 2**64 - 1)]:
        calls, _ = native(monkeypatch, births=[LIVE, (136, 0, PID, sec, usec)])
        assert kernel.darwin_snapshot(PID) == (SCOPE, {"pid": PID, "start_ticks": expected})
        assert calls == ["load"] + ORDER


def test_preconditions_and_probe_retry(monkeypatch):
    calls, abi = native(monkeypatch)
    for pid in (True, 0, -1, 2**31, 1.0, "1", None):
        refused("invalid", kernel.darwin_snapshot, pid)
    assert calls == []
    layout = dict(c_void_p=c.c_void_p, c_int=c.c_int, c_size_t=c.c_size_t, c_uint64=c.c_uint64)
    for field in layout:
        wrong = SimpleNamespace(sizeof=c.sizeof, **{**layout, field: c.c_short})
        monkeypatch.setattr(kernel, "_darwin_ctypes", lambda: wrong)
        refused("unsupported", kernel.darwin_snapshot, True)
    monkeypatch.setattr(kernel, "_darwin_ctypes", raise_missing)
    refused("unsupported", kernel.darwin_snapshot, True)
    monkeypatch.setattr(kernel, "_darwin_ctypes", lambda: abi)
    monkeypatch.setattr(kernel, "sys", SimpleNamespace(platform="darwin", byteorder="big"))
    refused("unsupported", kernel.darwin_snapshot, True)
    assert calls == []
    for symbol in ("sysctlbyname", "proc_pidinfo"):
        calls, _ = native(monkeypatch, missing=symbol)
        refused("unsupported", kernel.darwin_snapshot, PID)
        assert calls == ["load"]
    _, abi = native(monkeypatch)
    del abi.CDLL
    refused("unsupported", kernel.darwin_snapshot, PID)
    assert kernel.darwin_supported() is False
    native(monkeypatch)
    assert kernel.darwin_supported() is True


def raise_missing():
    raise ImportError("native module unavailable")


def test_boot_bytes_and_counts(monkeypatch):
    for raw, length in [(BOOT + b"\0", 35), (BOOT, 35), (BOOT, 38), (BOOT, 37), (BOOT[:-1], 36),
                        (BOOT + b"\n", 37), (BOOT[:-1] + b"\0\0", 37),
                        (b"\xff" + BOOT[1:], 36), (b"G" + BOOT[1:], 36),
                        (BOOT.replace(b"-", b"0"), 36), (BOOT[:5] + b"\0" + BOOT[6:], 36),
                        (b"00000000-0000-0000-0000-000000000000", 36)]:
        calls, _ = native(monkeypatch, boots=[(raw, length, 0, 0)])
        refused("invalid", kernel.darwin_snapshot, PID)
        assert calls == ["load", "boot"]
    for result, error in [(-1, 0), (0, errno.EACCES)]:
        native(monkeypatch, boots=[(BOOT, 36, result, error)])
        refused("unavailable", kernel.darwin_snapshot, PID)


def test_process_bytes_and_counts(monkeypatch):
    for fields in [(SELF, 123, 7), (PID, 0, 7), (PID, 1, 1000000),
                   (PID, 18446744073709, 551616), (PID, 2**64 - 1, 0)]:
        native(monkeypatch, births=[LIVE, (136, 0, *fields)])
        refused("invalid", kernel.darwin_snapshot, PID)
    for result, error in [(135, 0), (135, errno.ESRCH), (137, 0), (-1, errno.ESRCH),
                          (0, 0), (0, errno.EPERM), (0, errno.EACCES), (136, errno.ESRCH)]:
        calls, _ = native(monkeypatch, births=[LIVE, (result, error, PID, 123, 7)])
        refused("unavailable", kernel.darwin_snapshot, PID)
        assert calls == ["load"] + ORDER[:3]


def test_absence_requires_both_witnesses(monkeypatch):
    calls, _ = native(monkeypatch, births=[LIVE, GONE, LIVE, LIVE, (0, 0)])
    assert kernel.darwin_snapshot(PID) == (SCOPE, None)
    assert calls == ["load"] + ORDER
    c.set_errno(errno.ESRCH)
    refused("unavailable", kernel.darwin_snapshot, PID)
    assert calls == ["load"] + ORDER + ["load"] + ORDER[:3]
    calls, _ = native(monkeypatch, births=[GONE])
    assert kernel.darwin_supported() is False
    assert calls == ["load", "boot", SELF]
    for candidate in (GONE, (136, 0, PID, 1, 0)):
        for second in (GONE, (136, 0, SELF, 123, 8)):
            calls, _ = native(monkeypatch, births=[LIVE, candidate, second])
            refused("unavailable", kernel.darwin_snapshot, PID)
            assert calls == ["load"] + ORDER[:4]
        for end in [(BOOT, 36, -1, errno.EIO), (BOOT.lower().replace(b"a", b"b"), 36, 0, 0)]:
            calls, _ = native(monkeypatch, births=[LIVE, candidate], boots=[GOOD, end])
            refused("unavailable", kernel.darwin_snapshot, PID)
            assert calls == ["load"] + ORDER


def test_independent_calls_and_retry(monkeypatch):
    native(monkeypatch, births=[OSError("private diagnostic"), KeyboardInterrupt()])
    refused("unavailable", kernel.darwin_snapshot, PID)
    with pytest.raises(KeyboardInterrupt):
        kernel.darwin_snapshot(SELF)
    scope, identity = kernel.darwin_snapshot(PID)
    scope.clear()
    identity.clear()
    assert kernel.darwin_snapshot(PID) == (SCOPE, {"pid": PID, "start_ticks": 123000007})

    barrier = Barrier(2)
    buffers = []

    def interleave(buf):
        buffers.append(c.addressof(buf))
        barrier.wait(timeout=5)

    thread = local()
    _, live = native(monkeypatch, interleave=interleave)
    _, denied = native(monkeypatch, births=[LIVE, (0, errno.EPERM, PID, 99, 1)], interleave=interleave)
    monkeypatch.setattr(kernel, "_darwin_ctypes", lambda: thread.abi)

    def sample(abi):
        thread.abi = abi
        return kernel.darwin_snapshot(PID)

    with ThreadPoolExecutor(max_workers=2) as pool:
        good = pool.submit(sample, live)
        bad = pool.submit(sample, denied)
        assert good.result(timeout=10) == (SCOPE, {"pid": PID, "start_ticks": 123000007})
        refused("unavailable", bad.result, 10)
    assert len(set(buffers)) == 2
