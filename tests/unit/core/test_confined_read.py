"""Descriptor ownership at the three bounded report readers' public APIs."""

import errno
import os

import pytest

from aegis_core import language_runtime, testexec
from aegis_core.workspace import confinement


_REPORT = b'<testsuite tests="1"><testcase name="test_ok"/></testsuite>'


class ReadBoundary:
    O_RDONLY = os.O_RDONLY
    O_BINARY = getattr(os, "O_BINARY", 0)
    O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
    O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
    path = os.path
    fstat = staticmethod(os.fstat)
    close = staticmethod(os.close)

    def __init__(self, failure):
        self.failure = failure
        self.opened = []
        self.overlap = None

    def open(self, path, flags):
        if self.failure == "open":
            self.failure = None
            raise OSError(errno.EIO, "open refused")
        fd = os.open(path, flags)
        self.opened.append(fd)
        return fd

    def fdopen(self, fd, mode, **kwargs):
        if self.failure == "fdopen":
            self.failure = None
            self.overlap()
            raise OSError(errno.EIO, "fdopen refused")
        return os.fdopen(fd, mode, **kwargs)

    def assert_closed(self, count):
        assert len(self.opened) == count
        for fd in self.opened:
            with pytest.raises(OSError) as closed:
                os.fstat(fd)
            assert closed.value.errno == errno.EBADF
        self.opened.clear()

    def close_leaked_descriptors(self):
        for fd in set(self.opened):
            try:
                os.fstat(fd)
            except OSError as closed:
                assert closed.errno == errno.EBADF
            else:
                os.close(fd)


@pytest.mark.parametrize("reader", ["runtime", "confined", "junit"])
@pytest.mark.parametrize("failure", ["open", "fdopen"])
def test_bounded_readers_release_descriptors(tmp_path, monkeypatch, reader, failure):
    path = tmp_path / "report.xml"
    path.write_bytes(_REPORT)
    boundary = ReadBoundary(failure)

    if reader == "runtime":
        monkeypatch.setattr(language_runtime, "os", boundary)
        read = language_runtime.read_runtime_report
        expected = _REPORT.decode("utf-8")
    elif reader == "confined":
        monkeypatch.setattr(confinement, "os", boundary)

        def read(report):
            return confinement.read_confined_bytes(tmp_path, report, max_bytes=len(_REPORT))

        expected = _REPORT
    else:
        monkeypatch.setattr(testexec, "os", boundary)
        read = testexec.parse_junit_cases
        expected = ({"test_ok"}, set(), [])

    def overlap():
        # Complete a second read while the first reader still owns its raw descriptor.
        first_fd, = boundary.opened
        assert read(path) == expected
        assert os.fstat(first_fd).st_size == len(_REPORT)

    boundary.overlap = overlap
    problem = OSError(errno.EIO, f"{failure} refused")
    try:
        if reader == "runtime":
            with pytest.raises(language_runtime.RuntimeUnavailable) as refused:
                read(path)
            assert refused.value.reason == "report_unreadable"
            assert refused.value.detail == f"{path.name}: {problem}"
        elif reader == "confined":
            with pytest.raises(OSError) as refused:
                read(path)
            assert type(refused.value) is OSError
            assert refused.value.args == problem.args
        else:
            assert read(path) == (set(), set(), [])

        boundary.assert_closed(2 if failure == "fdopen" else 0)
        assert read(path) == expected
        boundary.assert_closed(1)
    finally:
        boundary.close_leaked_descriptors()
