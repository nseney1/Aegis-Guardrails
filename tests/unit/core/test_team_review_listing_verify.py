"""Public verification of digest listings in a history-free review copy."""
from __future__ import annotations

import errno
import hashlib
import json
import os
import tracemalloc
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from types import SimpleNamespace

import pytest

from aegis_core import team_review_copy as review_copy


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _rows(*values):
    return b"".join(json.dumps(value).encode("ascii") + b"\n" for value in values)


def _listing(out, raw):
    (out / "candidate.files.jsonl").write_bytes(raw)
    manifest = {
        "schema": "aegis.hierarchy-review/v1",
        "base": {"commit": "a" * 40, "listing_sha256": _sha(b"")},
        "candidate": {"commit": "b" * 40, "listing_sha256": _sha(raw)},
        "diff_sha256": _sha(b""),
        "commits_sha256": _sha(b""),
        "git_scaffold_sha256": _sha(b""),
    }
    encoded = json.dumps(manifest).encode("ascii")
    (out / "manifest.json").write_bytes(encoded)
    return _sha(encoded)


@pytest.fixture
def review_folder(tmp_path):
    if os.name != "posix" or not review_copy.descriptor_support():
        pytest.skip("dir_fd and O_NOFOLLOW are unavailable")
    folders = [tmp_path / name for name in (".git", "base", "candidate")]
    for folder in folders:
        folder.mkdir()
    target = tmp_path / "candidate" / "kept.txt"
    target.write_bytes(b"original")
    target.chmod(0o444)
    for name in ("base.files.jsonl", "changes.diff", "commits.txt"):
        (tmp_path / name).write_bytes(b"")
    for folder in folders:
        folder.chmod(0o555)
    try:
        yield tmp_path
    finally:
        for folder in folders:
            folder.chmod(0o755)


def _mixed_rows(digest):
    return _rows(
        {"path": "kept.txt", "sha256": _sha(b"older")},
        {"path": "kept.txt", "sha256": digest},
        {"path": "kept.txt", "sha256": 7},
        {"path": 7, "sha256": digest},
        {"path": "submodule", "mode": "160000", "commit": "c" * 40},
        ["kept.txt", digest],
    )


def _capture_listing_opens(monkeypatch):
    opened = []

    def open_listing(name, flags, *args, **kwargs):
        fd = os.open(name, flags, *args, **kwargs)
        if name in ("base.files.jsonl", "candidate.files.jsonl"):
            opened.append(fd)
        return fd

    ports = SimpleNamespace(**{**vars(os), "open": open_listing,
                               "supports_dir_fd": os.supports_dir_fd | {open_listing}})
    monkeypatch.setattr(review_copy, "os", ports)
    return opened


def _verify_and_check_listing_descriptors(out, opened, **kwargs):
    opened.clear()
    result = review_copy.verify(str(out), **kwargs)
    assert len(opened) == 2
    for fd in opened:
        with pytest.raises(OSError) as closed:
            os.fstat(fd)
        assert closed.value.errno == errno.EBADF
    return result


def _check_listings(out, opened):
    digest = _sha(b"original")
    matching = _mixed_rows(digest) + b"\n"
    recorded = _listing(out, matching)
    code, verified = _verify_and_check_listing_descriptors(out, opened, expect_manifest=recorded)
    assert code == 0 and verified["problems"] == []
    assert verified["manifest_sha256"] == recorded

    (out / "candidate.files.jsonl").write_bytes(matching + b"\n")
    code, changed = _verify_and_check_listing_descriptors(out, opened, expect_manifest=recorded)
    assert code == 3 and changed["code"] == "copy_differs"
    assert changed["problems"] == ["candidate.files.jsonl changed"]

    differing = _mixed_rows(_sha(b"changed")) + _rows({"path": "absent.txt", "sha256": digest})
    _listing(out, differing)
    code, changed = _verify_and_check_listing_descriptors(out, opened)
    assert code == 3 and changed["code"] == changed["reason"] == "copy_differs"
    assert changed["problems"] == ["candidate/kept.txt changed", "candidate/absent.txt is missing"]

    for malformed_row in (b"NOT-JSON private marker\n", b"\xff\n",
                          b'{"path":"ignored","path":"duplicate"}\n', b'{"ignored":NaN}\n'):
        _listing(out, matching + malformed_row)
        code, refused = _verify_and_check_listing_descriptors(out, opened)
        assert code == 2 and refused["code"] == refused["reason"] == "manifest_shape"
        assert "private marker" not in json.dumps(refused)


def _check_prepass_and_retry(out, opened):
    matching = _mixed_rows(_sha(b"original"))
    malformed = b"NOT-JSON private marker\n"
    line_limit = 6 * review_copy.MAX_PATH_BYTES + review_copy.MAX_HEADER_BYTES
    for raw in (malformed + b"{}\n" * review_copy.MAX_ENTRIES, malformed + b"x" * (line_limit + 1)):
        _listing(out, raw)
        code, refused = _verify_and_check_listing_descriptors(out, opened)
        assert code == 2 and refused["code"] == refused["reason"] == "limit_exceeded"
        assert "private marker" not in json.dumps(refused)
    recorded = _listing(out, matching)
    begin = Barrier(2, timeout=10)

    def verify_again():
        begin.wait()
        return review_copy.verify(str(out), expect_manifest=recorded)

    with ThreadPoolExecutor(max_workers=2) as pool:
        requests = [pool.submit(verify_again) for _ in range(2)]
        for request in requests:
            code, body = request.result(timeout=10)
            assert code == 0 and body["problems"] == [] and body["manifest_sha256"] == recorded
    assert (out / "candidate.files.jsonl").read_bytes() == matching


def _check_peak(out):
    row = _rows({"path": "kept.txt", "sha256": _sha(b"original"), "metadata": [0] * 1000})
    raw = row * 1024
    recorded = _listing(out, raw)
    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        before, _ = tracemalloc.get_traced_memory()
        code, body = review_copy.verify(str(out), expect_manifest=recorded)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        if not tracing:
            tracemalloc.stop()
    assert code == 0 and body["problems"] == []
    # The bounded byte snapshot and join can coexist. Decoded metadata must fit
    # inside the remaining allowance regardless of how many rows carry it.
    assert peak - before < 3 * len(raw), (peak - before, len(raw))


def test_verify_listing_projection(review_folder, monkeypatch):
    opened = _capture_listing_opens(monkeypatch)
    _check_listings(review_folder, opened)
    _check_prepass_and_retry(review_folder, opened)
    _check_peak(review_folder)
