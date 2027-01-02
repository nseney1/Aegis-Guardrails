# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Publication evidence for an approved round in a foreign workspace."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from hashlib import sha256
import os
from pathlib import Path
import shutil
import stat
import sys

import pytest

from aegis_core import team_lane, team_lane_brief_file as service, team_profile
from aegis_core.primitives import envelope
from aegis_core.storage_confined import ConfinedFile, ConfinedFileError, open_directory
from aegis_core.workspace.layout import WorkspaceLayout
from conftest import symlink_or_skip
from tests.unit.core.test_team_lane import make_repo, writer_brief_case, writer_recheck  # noqa: F401

if os.name == "posix":
    import fcntl

_ADVICE = {
    "invalid_arguments": "Check the workspace, clock, byte limit and old digest. Use a relative output name "
                         "of letters, digits, dots, dashes and underscores that does not look like a credential.",
    "unsupported_platform": "Use a system with no-follow descriptors and file locks.",
    "queue_io_unavailable": "Check the current workspace and its existing lock.",
    "writer_busy": "Wait for the current queue, writer or brief operation to finish, then retry.",
    "runtime_unavailable": "Choose a private artifact directory outside the checkout.",
    "brief_path_conflict": "Choose a separate file for the brief.",
    "brief_file_unavailable": "Check the parent and use a regular single-link file.",
    "brief_missing": "Check the name and omit the old digest to create.",
    "brief_too_large": "Choose another name or review the old file and increase the read limit.",
    "brief_exists": "Check the existing bytes and supply their digest or choose another name.",
    "brief_unverified": "Inspect the destination before retrying. Publication may have occurred.",
}
_WARNING = "publication_uncertain"
_WRONG = "a" * 64


def _head(now):
    return envelope("aegis team lane brief", {}, schema="aegis.team.lane.brief/v1", now=now)


def _refusal(reason, now=101):
    return dict(_head(now), status="refused", refused=True, reason=reason,
                next_action=_ADVICE[reason], exit_code=2 if reason == "invalid_arguments" else 1)


def _digest(raw):
    return sha256(raw).hexdigest()


def _snapshot(folder):
    result = {}
    for path in folder.rglob("*"):
        info = path.lstat()
        data = path.read_bytes() if stat.S_ISREG(info.st_mode) else None
        result[path] = (info.st_mode, info.st_ino, info.st_mtime_ns, info.st_ctime_ns, data)
    return result


class _Case:
    def __init__(self, fixture):
        self.root, self.base, self.writer, self.authorize = fixture
        self.lock = WorkspaceLayout(self.root).lock_file
        self.args = {k: v for k, v in self.writer.items() if k not in ("host", "attempt", "brief_sha256")}
        self.name = "handoffs/brief.md"
        self.calls = []
        self.hooks = {}

    @property
    def output(self):
        return self.args["artifact_root"] / self.name

    def render(self, **changes):
        return team_lane.brief(self.root, "south", **{**self.args, **changes})

    def publish(self, **changes):
        self.calls.clear()
        return service.publish_brief(self.root, "south", **dict(self.args, brief_path=self.name, **changes))

    def unchanged(self, expected, **changes):
        before = _snapshot(self.root.parent)
        result = self.publish(**changes)
        assert result == (_refusal(expected) if isinstance(expected, str) else expected)
        assert self.calls == []
        assert _snapshot(self.root.parent) == before

    def success(self, *, replace=False, warning=None, **changes):
        rendered = self.render()
        data = rendered["brief"].encode()
        result = self.publish(**changes)
        assert self.calls == [replace]
        assert self.output.read_bytes() == data
        assert stat.S_IMODE(self.output.stat().st_mode) == 0o600
        assert result == dict(_head(self.args["now"]), refused=False, status="done", exit_code=0,
                              brief_path=self.name, brief_sha256=_digest(self.output.read_bytes()),
                              claim_revision=rendered["claim_revision"], writer_round=rendered["writer_round"],
                              round_sha256=rendered["round_sha256"], warning=warning)
        return result

    def body(self, raw, base="artifacts"):
        path = "chosen.md"
        (self.base if base == "artifacts" else self.root).joinpath(path).write_bytes(raw)
        self.args["round_sha256"] = self.authorize(body=dict(path=path, base=base, sha256=_digest(raw)))


@pytest.fixture
def case(writer_recheck, monkeypatch):
    current = _Case(writer_recheck)

    class Observed(ConfinedFile):
        def read_checked(self, *args, **kwargs):
            try:
                if current.calls and "proof" in current.hooks:
                    current.hooks["proof"]()
                return super().read_checked(*args, **kwargs)
            finally:
                if not current.calls and "read" in current.hooks:
                    current.hooks.pop("read")()

        def publish_bytes(self, data, replace=False, mode=0o600):
            current.calls.append(replace)
            if "before" in current.hooks:
                current.hooks["before"](data)
            if not current.hooks.get("omit"):
                super().publish_bytes(data, replace=replace, mode=mode)
            if "after" in current.hooks:
                current.hooks["after"](data)

    monkeypatch.setattr(service, "ConfinedFile", Observed)
    return current


def test_create(case):
    case.body("Café\n\n```sh\n$(example)\n```\n".encode())
    case.success()
    assert "Café" in case.output.read_text(encoding="utf-8")


def test_admission(case):
    result = case.publish()
    assert case.calls == [False]
    before = _snapshot(Path.home())

    def admit(digest):
        return team_lane.writer(case.root, "south", **dict(case.writer, brief_sha256=digest))

    assert admit(_WRONG)["reason"] == "brief_mismatch"
    assert _snapshot(Path.home()) == before
    admitted = admit(result["brief_sha256"])
    assert admitted["status"] == "done" and admitted["launch"] is True
    assert admit(result["brief_sha256"])["reason"] == "writer_pending"


def test_retry(case):
    result = case.success()
    case.unchanged(result)
    case.output.chmod(0o644)
    case.unchanged(result, replace_sha256=_WRONG)
    case.output.write_bytes(b"old")
    consent = _digest(b"old")
    assert case.success(replace=True, replace_sha256=consent) == result
    case.unchanged(result, replace_sha256=consent)


def test_renderer_refusals(case):
    case.success()

    def check(reason, **changes):
        expected = case.render(**changes)
        assert expected["reason"] == reason
        case.unchanged(expected, **changes)

    check("claim_mismatch", now=130)
    check("claim_mismatch", claim_revision=_WRONG)
    check("invalid_arguments", writer_round=True)
    body = case.base / "chosen.md"
    raw = body.read_bytes()
    body.write_bytes(raw + b"x")
    check("evidence_changed")
    body.unlink()
    check("brief_artifact_unavailable")
    body.write_bytes(raw)
    pending = case.authorize(disposition={"status": "pending"})
    check("evidence_changed")
    check("pending_disposition", round_sha256=pending)


def test_replacement(case):
    case.unchanged("brief_missing", replace_sha256=_WRONG)
    for raw in (b"other", b"", b"\xff\x00"):
        case.output.write_bytes(raw)
        case.output.chmod(0o644)
        inode = case.output.stat().st_ino
        case.unchanged("brief_exists")
        case.unchanged("brief_exists", replace_sha256=_WRONG)
        case.success(replace=True, replace_sha256=_digest(raw))
        assert case.output.stat().st_ino != inode
    case.name = "first.md"
    case.unchanged("brief_exists")


def test_arguments(tmp_path, monkeypatch):
    probes = []
    monkeypatch.setattr(team_lane, "descriptor_supported", lambda: probes.append(True))

    def unexpected(*args, **kwargs):
        pytest.fail("unexpected I/O")

    monkeypatch.setattr(service, "open_directory", unexpected)
    monkeypatch.setattr(service, "ConfinedFile", unexpected)
    args = dict(root=str(tmp_path), lane="south", claim_revision=_WRONG, writer_round=1,
                round_path="round", round_sha256=_WRONG, artifact_root=tmp_path, brief_path="ok", now=101)
    before = _snapshot(tmp_path)
    for name in (None, "", "/absolute", "..", "x//y", "x\\y", "x y", ".x", "x.", "a\0b", "a\nb",
                 "x" * 81, "/".join(["x"] * 128), "token.md", "task-1.md", "x" * 4097, "_name"):
        assert service.publish_brief(**dict(args, brief_path=name)) == _refusal("invalid_arguments")
    for field, values in (("replace_sha256", ["A" * 64, "123", _WRONG + "\n"]),
                          ("now", [True, -1, 4102444801, 0.5]), ("root", [42, "relative", "../out"]),
                          ("previous_bytes_limit", [0, True, sys.maxsize + 1])):
        for value in values:
            assert service.publish_brief(**{**args, field: value}) == _refusal(
                "invalid_arguments", 0 if field == "now" else 101)
    assert probes == []
    for second in (0, 4102444800):
        assert service.publish_brief(**dict(args, now=second, previous_bytes_limit=sys.maxsize)) == _refusal(
            "unsupported_platform", second)
    assert probes == [True, True]
    assert _snapshot(tmp_path) == before


def test_protected_names(case):
    for path in ("current.json", str(case.base / "current.json")):
        case.args["round_path"] = path
        for name in ("current.json", "chosen.md", "handoffs/second.md", "handoffs/SECOND.md"):
            case.name = name
            digest = _digest(case.output.read_bytes()) if case.output.exists() else None
            case.unchanged("brief_path_conflict", replace_sha256=digest)
        case.name = "handoffs/second.md"
        case.output.write_bytes(b"finished")
        case.unchanged("brief_path_conflict", replace_sha256=_digest(b"finished"))
    case.name = "handoffs/chosen.md"
    case.success()
    case.body(b"From workspace\n", base="workspace")
    case.name = "separate.md"
    case.success()


def test_places(case, tmp_path):
    case.base.chmod(0o755)
    case.unchanged("runtime_unavailable")
    case.base.chmod(0o700)
    inside = case.root / "artifacts"
    shutil.copytree(case.base, inside)
    case.args["artifact_root"] = inside
    case.unchanged("runtime_unavailable")
    tmp_path.chmod(0o700)
    for path in case.base.iterdir():
        if path.is_file():
            shutil.copyfile(path, tmp_path / path.name)
    (tmp_path / "handoffs").mkdir()
    case.args["artifact_root"] = tmp_path
    case.name = f"{case.root.name}/brief.md"
    case.unchanged("runtime_unavailable")
    case.name = "outside.md"
    case.success()


def test_unsafe_entries(case):
    target = case.base / "other"
    target.write_bytes(b"keep")
    symlink_or_skip(target, case.base / "linked")
    symlink_or_skip(case.base / "handoffs", case.base / "alias", target_is_directory=True)
    os.link(target, case.base / "hard")
    os.mkfifo(case.base / "pipe")
    for name in ("linked", "alias/out", "hard", "handoffs", "missing/out", "pipe"):
        case.name = name
        with ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(case.unchanged, "brief_file_unavailable", replace_sha256=_digest(b"keep")).result(timeout=15)


@contextmanager
def _held(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def test_locks(case):
    locks = (case.lock, case.output.parent)
    for path in locks:
        with _held(path):
            case.unchanged("writer_busy")

    observed = []

    def check(*args):
        for path in locks:
            with pytest.raises(BlockingIOError), _held(path):
                pytest.fail("acquired held lock")
        observed.append(True)

    case.hooks.update(before=check, proof=check)
    case.success()
    assert observed == [True, True]


def test_bad_lock(case):
    saved = case.lock.rename(case.base / "saved")
    case.unchanged("queue_io_unavailable")
    symlink_or_skip(saved, case.lock)
    case.unchanged("queue_io_unavailable")
    case.lock.unlink()
    os.link(saved, case.lock)
    case.unchanged("queue_io_unavailable")
    saved.unlink()
    case.success()


def _move(case, which):
    if which == "lock":
        case.lock.rename(case.lock.with_name("old"))
        case.lock.touch()
    else:
        parent = case.lock.parent if which == "folder" else case.output.parent
        parent.rename(parent.with_name("moved"))
        parent.mkdir()


@pytest.mark.parametrize("which", ["lock", "folder", "output"])
def test_before_write(case, which):
    after = {}

    def move():
        _move(case, which)
        after.update(_snapshot(case.root.parent))

    case.hooks["read"] = move
    reason = "brief_file_unavailable" if which == "output" else "queue_io_unavailable"
    assert case.publish() == _refusal(reason)
    assert not case.calls and _snapshot(case.root.parent) == after


def test_concurrent_change(case):
    case.output.write_bytes(b"old")
    after = {}

    def change():
        case.output.write_bytes(b"new")
        after.update(_snapshot(case.root.parent))

    case.hooks["read"] = change
    assert case.publish(replace_sha256=_digest(b"old")) == _refusal("brief_file_unavailable")
    assert not case.calls and _snapshot(case.root.parent) == after


def test_racing_create(case):
    def arrive(data):
        case.output.write_bytes(b"foreign" if case.name == "other" else data)
        case.output.chmod(0o600)

    case.hooks["before"] = arrive
    case.name = "other"
    assert case.publish() == _refusal("brief_unverified")
    assert case.calls == [False] and case.output.read_bytes() == b"foreign"
    case.name = "identical"
    case.success(warning=_WARNING)


def _fault(*args):
    raise OSError("PrivateMarker")


def test_publication_error(case):
    for replace in (False, True):
        case.name = "replace" if replace else "create"
        if replace:
            case.output.write_bytes(b"old")
        consent = _digest(b"old") if replace else None
        before = _snapshot(case.root.parent)
        case.hooks["before"] = _fault
        assert case.publish(replace_sha256=consent) == _refusal("brief_unverified")
        assert case.calls == [replace] and _snapshot(case.root.parent) == before
        case.hooks.clear()
        case.hooks["after"] = _fault
        answer = case.success(replace=replace, warning=_WARNING, replace_sha256=consent)
        case.hooks.clear()
        case.unchanged(dict(answer, warning=None), replace_sha256=consent)


def test_close_error(case, monkeypatch):
    @contextmanager
    def closing(opener, path, **kwargs):
        with open_directory(opener, path, **kwargs) as held:
            yield held
        if path == fault and (opener is None or path == case.lock.parent):
            raise ConfinedFileError("io")

    monkeypatch.setattr(service, "open_directory", closing)
    for name, fault in (("handoffs/out", case.output.parent), ("file", case.lock.parent)):
        case.name = name
        answer = case.success(warning=_WARNING)
        case.unchanged(answer)
        case.output.write_bytes(b"foreign")
        case.unchanged("brief_exists")


def test_input_close_preserves_conflict(case, monkeypatch):
    @contextmanager
    def closing(opener, path, **kwargs):
        try:
            with open_directory(opener, path, **kwargs) as held:
                yield held
        finally:
            if opener is not None and path == case.base:
                raise ConfinedFileError("io")

    monkeypatch.setattr(service, "open_directory", closing)
    case.name = "current.json"
    case.unchanged("brief_path_conflict")


@pytest.mark.parametrize("fault", ["omit", "bytes", "output", "lock", "proof", "mode"])
def test_wrong_result(case, fault):
    after = {}

    def change(data):
        if fault in ("output", "lock"):
            _move(case, fault)
        elif fault == "bytes":
            case.output.write_bytes(b"x" * len(data))
        elif fault == "mode":
            case.output.chmod(0o400)
        after.update(_snapshot(case.root.parent))

    case.hooks.update(after=change, omit=fault == "omit")
    if fault == "proof":
        case.hooks["proof"] = _fault
    assert case.publish() == _refusal("brief_unverified")
    assert case.calls == [False] and _snapshot(case.root.parent) == after


def test_size(case):
    case.body((b"example\n" * team_profile.MAX_BYTES)[:team_profile.MAX_BYTES])
    result = case.success(previous_bytes_limit=1)
    case.unchanged(result, previous_bytes_limit=1)
    for raw in (b"ab", b"x" * (len(case.output.read_bytes()) + 1)):
        case.output.write_bytes(raw)
        case.unchanged("brief_too_large", previous_bytes_limit=1)
        case.unchanged("brief_too_large", previous_bytes_limit=1, replace_sha256=_digest(raw))
        case.success(replace=True, previous_bytes_limit=len(raw), replace_sha256=_digest(raw))


def test_no_leaks(case):
    base = case.base.rename(case.base.with_name("PrivateMarker"))
    case.args["artifact_root"] = base
    (base / "handoffs/second.md").write_bytes(b"kept")
    directory = next((p for p in map(Path, ("/proc/self/fd", "/dev/fd")) if p.is_dir()), None)

    def count():
        return len(list(directory.iterdir())) if directory else None

    def protected():
        return _snapshot(case.root), _snapshot(Path.home()), (base / "handoffs/second.md").read_bytes()

    before, initial = protected(), count()
    case.success()
    assert count() == initial and protected() == before
    case.name = "chosen.md"
    case.unchanged("brief_path_conflict")
    assert count() == initial
    case.name = "another"
    case.hooks["before"] = _fault
    assert case.publish() == _refusal("brief_unverified")
    assert case.calls == [False] and count() == initial and protected() == before
