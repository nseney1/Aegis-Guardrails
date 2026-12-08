"""Exercise bounded listing publication through the public prepare API."""
from __future__ import annotations

import errno
import hashlib
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import pytest

from aegis_core import team_review_copy as review_copy
from tests.unit.core import test_team_review_copy as review_cases


@pytest.fixture
def review_ports():
    review_cases._require_git_descriptors()
    with TemporaryDirectory(prefix="aegis-review-records-") as root:
        yield review_cases._keywords(review_cases.real_spawn, Path(root))


def test_prepare_streams_exact_listings_and_recovers_from_refusals(monkeypatch, tmp_path, review_ports):
    repo = review_cases._scripted_repo(tmp_path)
    git = review_cases._git
    git(repo, "commit", "--allow-empty", "-qm", "empty base")
    base = git(repo, "rev-parse", "HEAD").decode("ascii").strip()
    paths = [f"module-{index:04d}-é" for index in range(900)]
    gitlinks = "".join(f"160000 {base}\t{path}\0" for path in paths)
    git(repo, "update-index", "-z", "--index-info", input_bytes=gitlinks.encode("utf-8"))
    blob = b"ordinary file\n"
    (repo / "ordinary.txt").write_bytes(blob)
    git(repo, "add", "ordinary.txt")
    git(repo, "commit", "-qm", "candidate with a large listing")
    candidate = git(repo, "rev-parse", "HEAD").decode("ascii").strip()
    rows = [{"commit": base, "mode": "160000", "path": path} for path in paths]
    rows.append({"mode": "100644", "path": "ordinary.txt", "sha256": hashlib.sha256(blob).hexdigest()})
    lines = [(json.dumps(row, sort_keys=True) + "\n").encode("ascii") for row in rows]
    expected = b"".join(lines)

    out = tmp_path / "copies" / "review"
    records = Path(review_ports["preparation_dir"])
    descriptors = review_cases._fds()
    written = bytearray()
    requests = []
    fault = "overflow"

    def write(fd, data):
        name = Path(os.readlink(f"/proc/self/fd/{fd}")).name
        if name != "candidate.files.jsonl":
            return os.write(fd, data)
        requests.append(len(data))
        if fault == "write" and written:
            raise OSError(errno.ENOSPC, "injected listing write failure")
        if fault == "destination" and not written:
            out.mkdir()
        size = os.write(fd, data[:8192])
        written.extend(data[:size])
        return size

    def prepare():
        written.clear()
        requests.clear()
        result = review_copy.prepare(str(repo), base, candidate, str(out), **review_ports)
        assert review_cases._fds() == descriptors
        assert list(out.parent.glob(".pending-*")) == []
        return result

    monkeypatch.setattr(review_copy, "os", SimpleNamespace(**{**vars(os), "write": write}))
    monkeypatch.setattr(review_copy, "MAX_LISTING_BYTES", len(expected) - 1)
    status, refusal = prepare()
    assert (status, refusal["code"], refusal["reason"]) == (2, "limit_exceeded", "limit_exceeded")
    assert 0 < len(written) <= len(expected) - len(lines[-1])
    assert written == expected[:len(written)]
    assert not out.parent.exists() and list(records.iterdir()) == []

    monkeypatch.setattr(review_copy, "MAX_LISTING_BYTES", len(expected))
    fault = "write"
    status, refusal = prepare()
    assert (status, refusal["code"], refusal["reason"]) == (2, "filesystem", "filesystem")
    assert "injected" not in json.dumps(refusal)
    assert written == expected[:8192] and len(requests) == 2
    assert not out.parent.exists() and list(records.iterdir()) == []

    fault = "destination"
    status, refusal = prepare()
    assert (status, refusal["code"]) == (2, "output_exists")
    assert list(out.iterdir()) == [] and list(records.iterdir()) == []
    out.rmdir()

    fault = None
    status, result = prepare()
    assert status == 0, result
    assert len(requests) > 1 and max(requests) <= 64 * 1024
    assert written == expected == (out / "candidate.files.jsonl").read_bytes()
    assert (out / "base.files.jsonl").read_bytes() == b""
    assert (out / "candidate" / "ordinary.txt").read_bytes() == blob
    manifest = review_cases._manifest(out)
    for side, payload, count in (("base", b"", 0), ("candidate", expected, len(rows))):
        assert result[side] == manifest[side]
        assert manifest[side]["files"] == count
        assert manifest[side]["listing_sha256"] == hashlib.sha256(payload).hexdigest()
    verified, verification = review_copy.verify(str(out), expect_manifest=result["manifest_sha256"])
    assert verified == 0 and verification["ok"] is True
    assert review_copy.remove(str(out), preparation_dir=str(records))[0] == 0


def test_prepare_refuses_without_descriptor_support(monkeypatch, tmp_path):
    monkeypatch.setattr(review_copy, "descriptor_support", lambda: False)
    out = tmp_path / "review"
    status, refusal = review_copy.prepare(None, None, None, str(out))
    assert (status, refusal["code"], refusal["reason"]) == (2, "unsupported_platform", "unsupported_platform")
    assert not out.exists()
