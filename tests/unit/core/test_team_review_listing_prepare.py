"""Exercise bounded listing publication through the public prepare API."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import errno
import hashlib
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from types import SimpleNamespace

import pytest

from aegis_core import gitsafe, team_review_copy as review_copy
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


@pytest.fixture
def blob_batch_case(monkeypatch, tmp_path, review_ports):
    repo = review_cases._scripted_repo(tmp_path)
    git = review_cases._git
    trees = tuple({path: (letter.encode("ascii") + b"\0") * 512 for path, letter in zip("abcdef", sequence)}
                  for sequence in ("abcd", "abacac"))
    commits = []
    for files in trees:
        for path, data in files.items():
            (repo / path).write_bytes(data)
        git(repo, "add", ".")
        git(repo, "commit", "-qm", "review batch")
        commits.append(git(repo, "rev-parse", "HEAD").decode("ascii").strip())
    monkeypatch.setattr(review_copy, "MAX_OBJECT_BYTES", 2 * len(trees[0]["a"]))
    records = Path(review_ports["preparation_dir"])
    published = []

    def prepare(out):
        result = review_copy.prepare(str(repo), *commits, str(out), **review_ports)
        if result[0] == 0:
            published.append(out)
        return result

    yield prepare, trees, records
    for out in published:
        if out.exists():
            assert review_copy.remove(str(out), preparation_dir=str(records))[0] == 0


def _readers(read_blobs):
    return SimpleNamespace(blob_sizes=gitsafe.blob_sizes, read_blobs=read_blobs,
                           custody=gitsafe.custody, GitError=gitsafe.GitError)


def test_prepare_batches_distinct_content_and_hashes_once_per_batch(monkeypatch, tmp_path, blob_batch_case):
    prepare, (base, candidate), records = blob_batch_case
    a, b, c, d = map(gitsafe.blob_id, base.values())
    batches, digested = [], []

    def read(cwd, oids, *, timeout):
        batches.append(oids)
        return gitsafe.read_blobs(cwd, oids, timeout=timeout)

    def sha256(data=b""):
        if data in base.values():
            digested.append(data)
        return hashlib.sha256(data)

    monkeypatch.setattr(review_copy, "gitsafe", _readers(read))
    monkeypatch.setattr(review_copy, "hashlib", SimpleNamespace(sha256=sha256))
    out = tmp_path / "copies" / "review"
    descriptors = review_cases._fds()

    monkeypatch.setattr(review_copy, "MAX_SIDE_BYTES", sum(map(len, candidate.values())) - 1)
    status, refusal = prepare(out)
    assert (status, refusal["code"], refusal["reason"]) == (2, "limit_exceeded", "limit_exceeded")
    assert batches == [(a, b), (c, d)]
    assert not out.parent.exists() and list(records.iterdir()) == []
    assert review_cases._fds() == descriptors

    batches.clear()
    digested.clear()
    monkeypatch.setattr(review_copy, "MAX_SIDE_BYTES", sum(map(len, candidate.values())))
    status, result = prepare(out)
    assert status == 0, result
    assert batches == [(a, b), (c, d), (a, b), (c, a)]
    assert digested == [*base.values(), base["a"], base["b"], base["c"], base["a"]]
    identities = set()
    for side, files in (("base", base), ("candidate", candidate)):
        rows = ({"path": path, "mode": "100644", "sha256": hashlib.sha256(data).hexdigest()}
                for path, data in files.items())
        expected = "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows).encode("ascii")
        assert (out / (side + ".files.jsonl")).read_bytes() == expected
        assert result[side]["listing_sha256"] == hashlib.sha256(expected).hexdigest()
        for path, data in files.items():
            file = out / side / path
            assert file.read_bytes() == data
            info = file.stat()
            identities.add((info.st_dev, info.st_ino))
    assert len(identities) == len(base) + len(candidate)
    assert review_copy.verify(str(out), expect_manifest=result["manifest_sha256"])[0] == 0
    assert review_copy.remove(str(out), preparation_dir=str(records))[0] == 0
    assert review_cases._fds() == descriptors


@pytest.mark.parametrize(("fault", "code"), [
    ("length", "object_truncated"), ("type", "object_truncated"), ("deadline", "git_timeout"),
])
def test_prepare_blob_batch_refusal_rolls_back_and_retries(monkeypatch, tmp_path, blob_batch_case, fault, code):
    prepare, _, records = blob_batch_case
    out = tmp_path / "copies" / "review"
    descriptors = review_cases._fds()
    clock = [0]
    timeouts = []

    def read(cwd, oids, *, timeout):
        timeouts.append(timeout)
        clock[0] += review_copy.GIT_TIMEOUT_SECONDS if fault == "deadline" and len(timeouts) == 3 else 1
        kind = "commit" if fault == "type" and len(timeouts) == 4 else "blob"
        blobs = gitsafe.read_blobs(cwd, oids, timeout=timeout, kind=kind)
        if fault == "length" and len(timeouts) == 4:
            blobs[oids[0]] = b""
        return blobs

    monkeypatch.setattr(review_copy, "gitsafe", _readers(read))
    monkeypatch.setattr(review_copy, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    status, refusal = prepare(out)
    assert (status, refusal["code"], refusal["reason"]) == (2, code, code)
    deadline = review_copy.GIT_TIMEOUT_SECONDS
    assert timeouts == [deadline - step for step in range(3 if fault == "deadline" else 4)]
    assert not out.parent.exists() and list(records.iterdir()) == []
    assert review_cases._fds() == descriptors

    fault = None
    timeouts.clear()
    status, result = prepare(out)
    assert status == 0, result
    assert timeouts == [deadline - step for step in range(4)]
    assert review_copy.verify(str(out), expect_manifest=result["manifest_sha256"])[0] == 0
    assert review_copy.remove(str(out), preparation_dir=str(records))[0] == 0
    assert review_cases._fds() == descriptors


def test_overlapping_prepares_use_independent_blob_batches(monkeypatch, tmp_path, blob_batch_case):
    prepare, (base, _), records = blob_batch_case
    shared_batch = tuple(map(gitsafe.blob_id, tuple(base.values())[:2]))
    barrier = Barrier(2, timeout=10)
    descriptors = review_cases._fds()

    def read(cwd, oids, *, timeout):
        if oids == shared_batch:
            barrier.wait()
        return gitsafe.read_blobs(cwd, oids, timeout=timeout)

    monkeypatch.setattr(review_copy, "gitsafe", _readers(read))
    outputs = [tmp_path / name for name in ("first", "second")]
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(prepare, outputs, timeout=30))
    for out, (status, result) in zip(outputs, results):
        assert status == 0, result
        assert review_copy.verify(str(out), expect_manifest=result["manifest_sha256"])[0] == 0
    assert (outputs[0] / "candidate.files.jsonl").read_bytes() == (outputs[1] / "candidate.files.jsonl").read_bytes()
    assert not (outputs[0] / "candidate" / "a").samefile(outputs[1] / "candidate" / "a")
    for out in outputs:
        assert review_copy.remove(str(out), preparation_dir=str(records))[0] == 0
    assert review_cases._fds() == descriptors
