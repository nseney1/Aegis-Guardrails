"""Reviewed mailbox host-observation port.

Legacy parity (test only; the core module does not import tools):

- tools/hierarchy_mailbox.py GIT_STATUS_TIMEOUT_SECONDS is 60, and every
  observation uses that bound.
- git() treats a non-zero exit, including ancestor exit 1, as refusal.
- git_is_ancestor maps exit 0 to True and exit 1 to False; any other exit refuses.
- source_witness hashes exact status bytes and counts porcelain -z records.
- readiness observation requires the worktree to be a directory (legacy line 849).
"""
from datetime import datetime, timezone
import ast
import errno
import hashlib
import json
import os
import shutil
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from conftest import symlink_or_skip
from aegis_core import pathlookup
from aegis_core import team_mailbox as mail
from aegis_core import team_mailbox_host_ports as host_ports
from aegis_core import team_mailbox_store as store_module
from aegis_core.gitsafe import GitError
from aegis_core.pathlookup_gitcache import bound_ordinary_root
from aegis_core.team_mailbox_primitives import (
    MAX_BYTES, MAX_STATUS_EVIDENCE_BYTES, MailboxRefusal, RoleTables,
)
from aegis_core.workspace.layout import UserLayout
from tools import hierarchy_mailbox as legacy


NOW = datetime(2026, 11, 21, tzinfo=timezone.utc)
REVISION = "a" * 40
TREE = "b" * 40
MANIFEST = {
    "schema": "aegis.hierarchy-pilot/v1", "writer_limit": 2,
    "endpoints": {"a/front-door": {}, "a/orchestrator": {}, "a/root": {},
                  "a/lane/work": {"kind": "implementer"}},
    "counterparts": [],
}
ROLES = RoleTables(writes={"owner": frozenset({
    "initialize", "bind", "publish", "source_witness",
})})


def require_bind():
    if not host_ports.descriptor_supported():
        pytest.skip("descriptor-relative no-follow observation required")


@pytest.fixture
def isolated_git_markers(tmp_path, monkeypatch):
    """Limit the filesystem's checkout markers to the temporary fixture."""
    require_bind()
    ambient = {parent / ".git" for parent in tmp_path.resolve().parents}

    def stat_marker(path, *, dir_fd=None, follow_symlinks=True):
        if isinstance(path, str) and os.path.basename(path) == ".git":
            marker = Path(path) if dir_fd is None else Path(os.readlink(f"/proc/self/fd/{dir_fd}")) / path
            if marker in ambient:
                raise FileNotFoundError(errno.ENOENT, "marker outside the fixture")
        return os.stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(pathlookup, "os", SimpleNamespace(**{**vars(os), "stat": stat_marker}))


def descriptors():
    if not os.path.isdir("/proc/self/fd"):
        return None
    return set(os.listdir("/proc/self/fd"))


def assert_closed(before):
    if before is not None:
        assert descriptors() == before


def install_runner(monkeypatch, responder):
    calls = []

    def run_observation(arguments, cwd, timeout, limit, *, invocation_root=None):
        calls.append((arguments, cwd, timeout, limit))
        result = responder(arguments, cwd, timeout, limit)
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(host_ports, "run_observation", run_observation)
    return calls


def directory(tmp_path, name="worktree"):
    path = tmp_path / name
    path.mkdir()
    return path


def refusal(reason):
    return pytest.raises(MailboxRefusal, match="^mailbox refused: " + reason + "$")


def _tree_argument(arguments):
    return (type(arguments) is tuple and len(arguments) == 2 and arguments[0] == "rev-parse"
            and type(arguments[1]) is str and arguments[1].endswith("^{tree}")
            and arguments[1][:-len("^{tree}")] in {"HEAD", REVISION})


def test_legacy_timeout_parity_is_recorded_only_in_the_test():
    assert legacy.GIT_STATUS_TIMEOUT_SECONDS == host_ports.OBSERVATION_TIMEOUT_SECONDS == 60
    source = Path(host_ports.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported = []
    handlers = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.append((node.module or "").split(".")[0])
        elif isinstance(node, ast.ExceptHandler) and node.type is not None:
            handlers.extend(name.id for name in ast.walk(node.type) if isinstance(name, ast.Name))
    assert "tools" not in imported and "subprocess" not in imported
    assert "TypeError" not in handlers and "MailboxRefusal" not in handlers
    assert host_ports.__all__
    for name in host_ports.__all__:
        assert hasattr(host_ports, name)


def test_unsupported_platform_is_a_fixed_refusal_before_open(tmp_path, monkeypatch):
    monkeypatch.setattr(host_ports, "descriptor_supported", lambda: False)
    before = descriptors()
    port = host_ports.HostPorts()
    with refusal("unsupported_platform") as caught:
        port.observe_readiness({"worktree": str(tmp_path / "SECRET")})
    assert str(tmp_path) not in str(caught.value) and "SECRET" not in str(caught.value)
    assert_closed(before)
    with refusal("unsupported_platform"):
        port.git(tmp_path, "rev-parse", "HEAD")
    assert_closed(before)


def test_unavailable_status_snapshot_refuses_before_metadata_open(monkeypatch):
    monkeypatch.setattr(host_ports, "_git_program", lambda cwd, root: os.path.abspath("git"))
    monkeypatch.setattr(host_ports, "_status_snapshot_supported", lambda: False)
    monkeypatch.setattr(host_ports, "_status_git_dirs",
                        lambda *args: pytest.fail("unsupported status opened Git metadata"))
    for extra in ((), ("-z",)):
        with refusal("host_unavailable"):
            host_ports.run_observation(("status", "--porcelain=v1", *extra, "--untracked-files=all"),
                                       "/proc/self/fd/0", 60, MAX_BYTES)


def test_missing_directory_file_and_symlink_refuse_without_a_runner(tmp_path, monkeypatch):
    require_bind()
    calls = install_runner(monkeypatch, lambda *args: pytest.fail("runner must not start"))
    port = host_ports.HostPorts()
    missing = tmp_path / "missing"
    before = descriptors()
    with refusal("host_unavailable") as caught:
        port.observe_readiness({"worktree": str(missing)})
    assert str(missing) not in str(caught.value) and calls == []
    assert_closed(before)
    leaf = tmp_path / "file"
    leaf.write_bytes(b"not a directory")
    with refusal("host_unavailable") as caught:
        port.git(leaf, "rev-parse", "HEAD")
    assert "not a directory" not in str(caught.value)
    assert_closed(before)
    target = directory(tmp_path, "target")
    link = tmp_path / "link"
    symlink_or_skip(target, link)
    with refusal("host_unavailable") as caught:
        port.git(link, "rev-parse", "--show-toplevel")
    assert str(link) not in str(caught.value) and calls == []
    assert_closed(before)
    nested = tmp_path / "nested"
    nested.mkdir()
    (nested / "blocking").write_bytes(b"x")
    with refusal("host_unavailable"):
        port.observe_readiness({"worktree": str(nested / "blocking" / "child")})
    assert calls == []
    assert_closed(before)


def test_unknown_command_and_multiline_revision_refuse_before_the_runner(tmp_path, monkeypatch):
    require_bind()
    calls = install_runner(monkeypatch, lambda *args: pytest.fail("runner must not start"))
    worktree = directory(tmp_path)
    port = host_ports.HostPorts()
    before = descriptors()
    with refusal("host_unavailable"):
        port.git(worktree, "config", "core.editor")
    with refusal("host_unavailable"):
        port.git_is_ancestor(worktree, "HEAD\nSECRET", "HEAD")
    with refusal("host_unavailable"):
        port.git_is_ancestor(worktree, REVISION, "HEAD^{tree}")
    with refusal("unsafe_path"):
        port.git("relative/SECRET", "rev-parse", "HEAD")
    assert calls == []
    assert_closed(before)


def test_bounded_text_observations_refuse_multiline_oversize_and_nonzero(tmp_path, monkeypatch):
    require_bind()
    worktree = directory(tmp_path)
    port = host_ports.HostPorts()

    def responder(arguments, cwd, timeout, limit):
        assert timeout == host_ports.OBSERVATION_TIMEOUT_SECONDS
        assert cwd.startswith("/proc/self/fd/")
        assert limit == MAX_BYTES
        fd = int(cwd.rsplit("/", 1)[1])
        assert stat.S_ISDIR(os.fstat(fd).st_mode)
        if arguments == ("rev-parse", "HEAD"):
            return 0, (REVISION + "\n").encode("ascii")
        if arguments == ("rev-parse", "HEAD^{tree}"):
            return 0, (TREE + "\r\n").encode("ascii")
        if arguments == ("branch", "--show-current"):
            return 0, b"\n"
        if arguments == ("rev-parse", "--show-toplevel"):
            return 0, (str(worktree) + "\n").encode("ascii")
        if arguments == ("status", "--porcelain=v1", "--untracked-files=all"):
            return 0, b" M owned.py\n?? other.py\n"
        return 0, b""

    install_runner(monkeypatch, responder)
    assert port.git(worktree, "rev-parse", "HEAD") == REVISION
    assert port.git(worktree, "rev-parse", "HEAD^{tree}") == TREE
    assert port.git(worktree, "branch", "--show-current") == ""
    assert port.git(worktree, "rev-parse", "--show-toplevel") == str(worktree)
    assert port.git(worktree, "status", "--porcelain=v1", "--untracked-files=all") == " M owned.py\n?? other.py"

    def malformed(arguments, cwd, timeout, limit):
        return 0, b"abc\nSECRET\n"

    install_runner(monkeypatch, malformed)
    before = descriptors()
    with refusal("host_unavailable") as caught:
        port.git(worktree, "rev-parse", "HEAD")
    assert "SECRET" not in str(caught.value) and "abc SECRET" not in str(caught.value)
    assert_closed(before)

    def oversized(arguments, cwd, timeout, limit):
        return 0, b"\xff" * (MAX_BYTES + 1)

    install_runner(monkeypatch, oversized)
    with refusal("too_large") as caught:
        port.git(worktree, "rev-parse", "HEAD")
    assert "\xff" not in str(caught.value)
    assert_closed(before)

    def nonzero(arguments, cwd, timeout, limit):
        return 2, b"SECRET diagnostic\n"

    install_runner(monkeypatch, nonzero)
    with refusal("host_unavailable") as caught:
        port.git(worktree, "rev-parse", "HEAD")
    assert "SECRET" not in str(caught.value)
    assert_closed(before)


def test_ancestor_exit_codes_timeout_and_runner_refusal(tmp_path, monkeypatch):
    require_bind()
    worktree = directory(tmp_path)
    port = host_ports.HostPorts()
    seen = {}

    def responder(arguments, cwd, timeout, limit):
        seen["timeout"] = timeout
        seen["arguments"] = arguments
        return seen["code"], b"SECRET\n"

    install_runner(monkeypatch, responder)
    seen["code"] = 0
    assert port.git_is_ancestor(worktree, REVISION, "HEAD") is True
    assert seen["timeout"] == 60
    assert seen["arguments"] == ("merge-base", "--is-ancestor", REVISION, "HEAD")
    seen["code"] = 1
    assert port.git_is_ancestor(worktree, "HEAD", TREE) is False
    seen["code"] = 7
    before = descriptors()
    with refusal("host_unavailable") as caught:
        port.git_is_ancestor(worktree, REVISION, TREE)
    assert "SECRET" not in str(caught.value)
    assert_closed(before)

    def timed_out(arguments, cwd, timeout, limit):
        assert timeout == 60
        raise GitError("SECRET timed out", code="git_timeout")

    install_runner(monkeypatch, timed_out)
    with refusal("host_unavailable") as caught:
        port.git(worktree, "rev-parse", "HEAD")
    assert "SECRET" not in str(caught.value)
    assert_closed(before)

    def limited(arguments, cwd, timeout, limit):
        raise GitError("SECRET bytes", code="git_output_limit")

    install_runner(monkeypatch, limited)
    with refusal("host_unavailable") as caught:
        port.git(worktree, "rev-parse", "HEAD")
    assert "SECRET" not in str(caught.value)

    def refused(arguments, cwd, timeout, limit):
        raise MailboxRefusal("too_large")

    install_runner(monkeypatch, refused)
    with refusal("too_large"):
        port.git(worktree, "branch", "--show-current")
    assert_closed(before)


def test_concurrent_replacement_refuses_and_retry_observes_the_replacement(tmp_path, monkeypatch):
    require_bind()
    worktree = directory(tmp_path, "held")
    original = worktree.stat().st_ino
    port = host_ports.HostPorts()
    state = {"swap": True}

    def responder(arguments, cwd, timeout, limit):
        fd = int(cwd.rsplit("/", 1)[1])
        found = os.fstat(fd).st_ino
        if state["swap"]:
            assert found == original
            worktree.rename(tmp_path / "moved")
            replacement = tmp_path / "held"
            replacement.mkdir()
            state["replacement"] = replacement.stat().st_ino
        else:
            assert found == state["replacement"]
        return 0, (REVISION + "\n").encode("ascii")

    install_runner(monkeypatch, responder)
    before = descriptors()
    with refusal("host_unavailable") as caught:
        port.git(worktree, "rev-parse", "HEAD")
    assert "held" not in str(caught.value)
    assert_closed(before)
    state["swap"] = False
    assert port.git(tmp_path / "held", "rev-parse", "HEAD") == REVISION
    assert_closed(before)
    assert (tmp_path / "held").stat().st_ino == state["replacement"]


def test_source_witness_validates_before_publish_and_retries(tmp_path, monkeypatch):
    require_bind()
    worktree = directory(tmp_path)
    status = b" M owned.py\0"
    digest = hashlib.sha256(status).hexdigest()
    published = []
    port = host_ports.HostPorts()

    def responder(arguments, cwd, timeout, limit):
        if arguments == ("rev-parse", "HEAD"):
            return 0, (REVISION + "\n").encode("ascii")
        if _tree_argument(arguments):
            return 0, (TREE + "\n").encode("ascii")
        assert arguments == ("status", "--porcelain=v1", "-z", "--untracked-files=all")
        assert limit == MAX_STATUS_EVIDENCE_BYTES
        assert timeout == 60
        return 0, status

    install_runner(monkeypatch, responder)
    record = port.source_witness(worktree, None)
    assert record == {
        "worktree": str(worktree), "source_revision": REVISION, "source_tree": TREE,
        "dirty_state_sha256": digest, "dirty_entries": 1,
    }
    assert published == []
    stage = str(tmp_path / "stage")

    def publish(directory, raw, sha256):
        published.append((raw, sha256))
        return stage + "/" + sha256 + ".status"

    capability = SimpleNamespace(store=SimpleNamespace(publish_status_evidence=publish))
    witnessed = port.source_witness(worktree, capability)
    assert witnessed["dirty_evidence"] == stage + "/" + digest + ".status"
    assert published == [(status, digest)]

    def fail_tree(arguments, cwd, timeout, limit):
        if _tree_argument(arguments):
            return 3, b"SECRET\n"
        return responder(arguments, cwd, timeout, limit)

    install_runner(monkeypatch, fail_tree)
    before = list(published)
    with refusal("host_unavailable") as caught:
        port.source_witness(worktree, capability)
    assert published == before and "SECRET" not in str(caught.value)

    install_runner(monkeypatch, responder)
    monkeypatch.setattr(host_ports, "MAX_STATUS_EVIDENCE_BYTES", 4)

    def short_status(arguments, cwd, timeout, limit):
        if arguments[0] == "status":
            assert limit == 4
            return 0, b"abcdef"
        return responder(arguments, cwd, timeout, limit)

    def explode(raw):
        raise AssertionError("status was parsed before the size refusal")

    monkeypatch.setattr(host_ports, "status_entries", explode)
    install_runner(monkeypatch, short_status)
    with refusal("too_large"):
        port.source_witness(worktree, capability)
    assert published == before
    plain = tmp_path / "plain-evidence"
    with refusal("host_unavailable"):
        port.source_witness(worktree, str(plain))
    assert not plain.exists()


def test_clean_witness_omits_evidence_and_runner_failure_closes_descriptors(tmp_path, monkeypatch):
    require_bind()
    worktree = directory(tmp_path)
    port = host_ports.HostPorts()

    def responder(arguments, cwd, timeout, limit):
        if arguments == ("rev-parse", "HEAD"):
            return 0, (REVISION + "\n").encode("ascii")
        if _tree_argument(arguments):
            return 0, (TREE + "\n").encode("ascii")
        return 0, b""

    install_runner(monkeypatch, responder)
    record = port.source_witness(worktree, SimpleNamespace(store=SimpleNamespace(
        publish_status_evidence=lambda *args: pytest.fail("clean status must not publish"))))
    assert record["dirty_entries"] == 0 and "dirty_evidence" not in record
    assert record["dirty_state_sha256"] == hashlib.sha256(b"").hexdigest()

    def boom(arguments, cwd, timeout, limit):
        raise OSError("SECRET os text")

    install_runner(monkeypatch, boom)
    before = descriptors()
    with refusal("host_unavailable") as caught:
        port.source_witness(worktree, None)
    assert "SECRET" not in str(caught.value)
    assert_closed(before)


def test_real_runner_refusal_closes_scratch_and_descriptors(tmp_path):
    require_bind()
    import subprocess

    program = _git_or_skip()
    worktree = directory(tmp_path)
    # An unborn HEAD produces a real refusal even inside an enclosing checkout.
    subprocess.run([program, "init", "-q", "--template=", str(worktree)],
                   check=True, capture_output=True, timeout=10)
    prefix = "aegis-mailbox-host-"
    scratch = Path(os.environ.get("TMPDIR", "/tmp"))
    before_dirs = {path.name for path in scratch.glob(prefix + "*")} if scratch.is_dir() else set()
    before = descriptors()
    with bound_ordinary_root(str(tmp_path)):
        with refusal("host_unavailable"):
            host_ports.HostPorts().git(worktree, "rev-parse", "HEAD")
    assert_closed(before)
    if scratch.is_dir():
        assert {path.name for path in scratch.glob(prefix + "*")} == before_dirs


def test_readiness_ancestor_and_missing_port_through_the_mailbox(tmp_path, owner_home, monkeypatch):
    if not store_module.descriptor_supported() or not host_ports.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    root = tmp_path / "mail"
    mail.initialize(root, MANIFEST, roles=ROLES, caller_role="owner")
    worktree = directory(tmp_path)
    hosts = {"primary": host_ports.HostPorts()}

    def responder(arguments, cwd, timeout, limit):
        assert timeout == 60
        if arguments == ("rev-parse", "--show-toplevel"):
            return 0, (str(worktree) + "\n").encode("ascii")
        if arguments == ("branch", "--show-current"):
            return 0, b"lane\n"
        if arguments[:2] == ("merge-base", "--is-ancestor"):
            return 0, b""
        if arguments == ("rev-parse", "HEAD"):
            return 0, (REVISION + "\n").encode("ascii")
        return 1, b""

    install_runner(monkeypatch, responder)
    readiness = {"worktree": str(worktree), "branch": "lane", "base_revision": REVISION,
                 "lease_ref": "refs/aegis/lanes/work", "lease_oid": "c" * 40,
                 "lease_expires_at": "2099-01-01T00:00:00Z", "owned_paths": ["owned.py"],
                 "scan_workspace": str(worktree), "scan_evidence": "scan",
                 "enforcement_tier": "advisory", "hook_evidence": "hook"}
    with mail.Mailbox(root, clock=lambda: NOW, roles=ROLES, hosts=hosts, caller_role="owner") as box:
        for endpoint in MANIFEST["endpoints"]:
            box.bind({"endpoint": endpoint, "host": "primary", "session": endpoint, "expected_generation": 0})
        box.readiness(readiness)
        assert box.git_is_ancestor(worktree, REVISION, "HEAD") is True
    with mail.Mailbox(root, clock=lambda: NOW, roles=ROLES, hosts={"primary": SimpleNamespace()},
                      caller_role="owner") as box:
        with refusal("host_unavailable") as caught:
            box.git(worktree, "rev-parse", "HEAD")
        assert "untrusted" not in str(caught.value)


@pytest.fixture
def owner_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".aegis").mkdir(parents=True, mode=0o700)

    class Isolated(UserLayout):
        def __init__(self, path):
            assert Path(path) == home
            super().__init__(path)

        @classmethod
        def current(cls):
            return Isolated(home)

    monkeypatch.setattr(store_module, "UserLayout", Isolated)
    monkeypatch.setattr(store_module, "pwd", SimpleNamespace(
        getpwuid=lambda uid: SimpleNamespace(pw_dir=str(home))))
    return home


def test_writing_lane_acceptance_failure_then_success(tmp_path, owner_home, monkeypatch):
    if not store_module.descriptor_supported() or not host_ports.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage and observation required")
    root = tmp_path / "mail"
    mail.initialize(root, MANIFEST, roles=ROLES, caller_role="owner")
    hosts = {"primary": host_ports.HostPorts(invocation_root=tmp_path)}
    brief = tmp_path / "brief.md"
    brief.write_bytes(b"bounded brief\n")
    reference = {"path": str(brief), "sha256": hashlib.sha256(brief.read_bytes()).hexdigest()}
    message = {"host": "primary", "binding_generation": 1, "body": "hello"}

    def snapshot():
        return {str(path.relative_to(root)): path.read_bytes() for path in root.rglob("*") if path.is_file()}

    with mail.Mailbox(root, clock=lambda: NOW, roles=ROLES, hosts=hosts, caller_role="owner") as box:
        for endpoint in MANIFEST["endpoints"]:
            box.bind({"endpoint": endpoint, "host": "primary", "session": endpoint, "expected_generation": 0})
        dispatch = box.publish({**message, "message_id": "dispatch", "from": "a/orchestrator",
                                "to": "a/lane/work", "session": "a/orchestrator",
                                "type": "dispatch", "brief": reference})
        assert dispatch["message"]["message_id"] == "dispatch"
        missing = tmp_path / "SECRET-worktree"
        missing.write_bytes(b"not a directory")
        readiness = {"worktree": str(missing), "branch": "lane", "base_revision": REVISION,
                     "lease_ref": "refs/aegis/lanes/work", "lease_oid": "c" * 40,
                     "lease_expires_at": "2099-01-01T00:00:00Z", "owned_paths": ["owned.py"],
                     "scan_workspace": str(missing), "scan_evidence": "scan",
                     "enforcement_tier": "advisory", "hook_evidence": "hook"}
        acceptance = {**message, "message_id": "accepted", "from": "a/lane/work", "to": "a/orchestrator",
                      "session": "a/lane/work", "type": "ack", "acknowledgment": "accepted",
                      "in_reply_to": "dispatch", "readiness": readiness}
        before = snapshot()
        with refusal("host_unavailable") as caught:
            box.publish(acceptance)
        result = caught.value.as_dict()
        assert result["code"] == 1 and result["reason"] == "host_unavailable" and result["next_action"]
        assert "SECRET" not in json.dumps(result) and snapshot() == before
        worktree = directory(tmp_path)
        readiness["worktree"] = str(worktree)
        readiness["scan_workspace"] = str(worktree)
        observation = {"root": worktree, "branch": b"lane\n"}

        def run_observation(arguments, cwd, timeout, limit, *, invocation_root):
            assert timeout == 60 and cwd.startswith("/proc/self/fd/")
            assert invocation_root == tmp_path
            if arguments == ("rev-parse", "HEAD"):
                return 0, REVISION.encode("ascii") + b"\n"
            if arguments == ("rev-parse", "--show-toplevel"):
                return 0, os.fsencode(observation["root"]) + b"\n"
            if arguments == ("branch", "--show-current"):
                return 0, observation["branch"]
            if arguments[:2] == ("merge-base", "--is-ancestor"):
                return 0, b""
            return 1, b"SECRET\n"

        monkeypatch.setattr(host_ports, "run_observation", run_observation)
        for field, value in (("root", tmp_path), ("branch", b"SECRET\n")):
            original = observation[field]
            observation[field] = value
            with refusal("invalid_record") as caught:
                box.publish(acceptance)
            refused = caught.value.as_dict()
            assert refused["code"] == 1 and refused["reason"] == "invalid_record" and refused["next_action"]
            assert "SECRET" not in json.dumps(refused) and snapshot() == before
            observation[field] = original
        expires = readiness["lease_expires_at"]
        readiness["lease_expires_at"] = "2000-01-01T00:00:00Z"
        with refusal("invalid_record") as caught:
            box.publish(acceptance)
        expired = caught.value.as_dict()
        assert expired["code"] == 1 and expired["reason"] == "invalid_record" and snapshot() == before
        readiness["lease_expires_at"] = expires
        sent = box.publish(acceptance)
        assert sent["message"]["verification"]["git_identity"] == "observed"
        assert "SECRET" not in json.dumps(sent)
        with refusal("invalid_record") as caught:
            box.publish(acceptance)
        again = caught.value.as_dict()
        assert again["code"] == 1 and again["reason"] == "invalid_record" and snapshot() != before


def test_mailbox_source_witness_uses_the_port_and_failure_does_not_publish(tmp_path, owner_home, monkeypatch):
    if not store_module.descriptor_supported() or not host_ports.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    root = tmp_path / "mail"
    mail.initialize(root, MANIFEST, roles=ROLES, caller_role="owner")
    worktree = directory(tmp_path)
    status = b"?? new.py\0"
    state = {"fail": False}

    def responder(arguments, cwd, timeout, limit):
        if state["fail"]:
            raise GitError("SECRET", code="git_timeout")
        if arguments == ("rev-parse", "HEAD"):
            return 0, (REVISION + "\n").encode("ascii")
        if _tree_argument(arguments):
            return 0, (TREE + "\n").encode("ascii")
        return 0, status

    install_runner(monkeypatch, responder)
    evidence = tmp_path / "evidence"
    with mail.Mailbox(root, clock=lambda: NOW, roles=ROLES, hosts={"primary": host_ports.HostPorts()},
                      caller_role="owner", delivery_roots=(tmp_path / "delivery",)) as box:
        state["fail"] = True
        before = {path.relative_to(tmp_path).as_posix() for path in tmp_path.rglob("*")}
        with refusal("host_unavailable") as caught:
            box.source_witness(worktree, str(evidence))
        assert "SECRET" not in str(caught.value)
        assert {path.relative_to(tmp_path).as_posix() for path in tmp_path.rglob("*")} == before
        state["fail"] = False
        record = box.source_witness(worktree, str(evidence))
    assert record["dirty_entries"] == 1
    assert Path(record["dirty_evidence"]).read_bytes() == status


def test_captured_revision_tree_is_allowlisted_and_head_tree_stays_one_line():
    assert host_ports._text_command(("rev-parse", REVISION + "^{tree}")) == (
        "rev-parse", REVISION + "^{tree}")
    with refusal("host_unavailable"):
        host_ports._text_command(("rev-parse", "HEAD~1^{tree}"))
    with refusal("host_unavailable"):
        host_ports._text_command(("rev-parse", REVISION + "^{tree}\n"))


def test_source_witness_derives_the_tree_and_refuses_a_moved_head_before_publish(tmp_path, monkeypatch):
    require_bind()
    worktree = directory(tmp_path)
    published = []
    calls = []
    state = {"reads": 0}

    def responder(arguments, cwd, timeout, limit):
        calls.append(arguments)
        if arguments == ("rev-parse", "HEAD"):
            state["reads"] += 1
            token = REVISION if state["reads"] == 1 else "c" * 40
            return 0, (token + "\n").encode("ascii")
        if arguments == ("rev-parse", REVISION + "^{tree}"):
            return 0, (TREE + "\n").encode("ascii")
        if arguments[0] == "status":
            return 0, b" M owned.py\0"
        return 1, b""

    install_runner(monkeypatch, responder)
    before = descriptors()
    with refusal("host_unavailable") as caught:
        host_ports.HostPorts().source_witness(worktree, SimpleNamespace(store=SimpleNamespace(
            publish_status_evidence=lambda *args: published.append(args))))
    assert "c" * 40 not in str(caught.value)
    assert published == []
    assert ("rev-parse", "HEAD^{tree}") not in calls
    assert ("rev-parse", REVISION + "^{tree}") in calls
    assert_closed(before)


def test_readiness_uses_one_revision_and_refuses_when_head_moves(tmp_path, monkeypatch):
    require_bind()
    worktree = directory(tmp_path)
    calls = []
    state = {"advance": False, "revision": REVISION, "branch": b"lane\n"}

    def responder(arguments, cwd, timeout, limit):
        calls.append(arguments)
        if arguments == ("rev-parse", "HEAD"):
            return 0, (state["revision"] + "\n").encode("ascii")
        if arguments == ("branch", "--show-current"):
            if state["advance"]:
                state["revision"] = "d" * 40
            return 0, state["branch"]
        if arguments[:2] == ("merge-base", "--is-ancestor"):
            return 0, b""
        if arguments == ("rev-parse", "--show-toplevel"):
            return 0, (str(worktree) + "\n").encode("ascii")
        return 1, b""

    install_runner(monkeypatch, responder)
    port = host_ports.HostPorts()
    readiness = {"worktree": str(worktree), "branch": "lane", "base_revision": REVISION}
    before = descriptors()
    assert port.observe_readiness(readiness) is True
    assert port.git(worktree, "rev-parse", "--show-toplevel") == str(worktree)
    calls.clear()
    state["branch"] = b"other\n"
    with refusal("invalid_record"):
        port.observe_readiness(readiness)
    assert not any(item[0] == "merge-base" for item in calls)
    state.update(branch=b"lane\n", advance=True)
    with refusal("host_unavailable"):
        port.observe_readiness(readiness)
    calls.clear()
    assert port.git(worktree, "branch", "--show-current") == "lane"
    assert calls == [("branch", "--show-current")]
    assert_closed(before)


@pytest.mark.parametrize("change", ["directory", "branch", "revision"])
def test_readiness_refuses_changes_during_ancestry(tmp_path, monkeypatch, change):
    require_bind()
    worktree = directory(tmp_path)
    original = worktree.stat()
    state = {"branch": b"lane\n", "revision": REVISION}

    def responder(arguments, cwd, timeout, limit):
        bound = os.stat(cwd)
        assert (bound.st_dev, bound.st_ino) == (original.st_dev, original.st_ino)
        if arguments == ("rev-parse", "HEAD"):
            return 0, state["revision"].encode("ascii") + b"\n"
        if arguments == ("rev-parse", "--show-toplevel"):
            return 0, os.fsencode(worktree) + b"\n"
        if arguments == ("branch", "--show-current"):
            return 0, state["branch"]
        assert arguments == ("merge-base", "--is-ancestor", TREE, REVISION)
        if change == "directory":
            worktree.rename(tmp_path / "moved")
            worktree.mkdir()
        elif change == "branch":
            state["branch"] = b"other\n"
        else:
            state["revision"] = TREE
        return 0, b""

    calls = install_runner(monkeypatch, responder)
    before = descriptors()
    with refusal("host_unavailable"):
        host_ports.HostPorts().observe_readiness(
            {"worktree": str(worktree), "branch": "lane", "base_revision": TREE})
    assert len({cwd for _, cwd, _, _ in calls}) == 1
    assert sum(command[0] == "merge-base" for command, *_ in calls) == 1
    assert_closed(before)


@pytest.mark.parametrize("case", ["subdirectory", "explicit-root", "disagreement", "failed-discovery"])
def test_observation_fences_the_enclosing_checkout_and_explicit_workspace(
        tmp_path, monkeypatch, isolated_git_markers, case):
    from contextlib import nullcontext

    checkout = directory(tmp_path, "lane")
    (checkout / ".git").mkdir()
    child = directory(checkout, "child")
    manager = directory(tmp_path, "manager")
    safe = directory(tmp_path, "outside")
    for folder in (checkout, manager, safe):
        directory(folder, "bin")
    search_path = os.pathsep.join(str(folder / "bin") for folder in (checkout, manager, safe))
    monkeypatch.setattr(host_ports, "os", SimpleNamespace(**{**vars(os), "environ": {"PATH": search_path}}))
    explicit = manager if case in {"explicit-root", "disagreement"} else None
    ordinary = str(safe if case == "disagreement" else manager) if case != "explicit-root" else None
    with bound_ordinary_root(ordinary):
        if case == "failed-discovery":
            discover = pathlookup.git_fence
            monkeypatch.setattr(pathlookup, "git_fence", lambda cwd: discover(tmp_path / "missing"))
        resolved = []

        def custody_program(cwd, *, environ):
            assert cwd.startswith("/proc/self/fd/") and os.path.samefile(cwd, child)
            resolved.append(environ["PATH"])
            return "/usr/bin/git" if environ["PATH"] else None

        monkeypatch.setattr(host_ports.gitsafe, "custody_program", custody_program)
        monkeypatch.setattr(host_ports.gitsafe, "custody", lambda **kwargs: nullcontext())
        monkeypatch.setattr(host_ports.gitsafe, "run", lambda *args, **kwargs: SimpleNamespace(
            returncode=0, stdout=REVISION.encode("ascii") + b"\n"))
        port = host_ports.HostPorts() if explicit is None else host_ports.HostPorts(invocation_root=explicit)
        if case in {"disagreement", "failed-discovery"}:
            with refusal("host_unavailable"):
                port.git(child, "rev-parse", "HEAD")
            assert resolved == ([] if case == "disagreement" else [""])
        else:
            assert port.git(child, "rev-parse", "HEAD") == REVISION
            assert resolved == [str(safe / "bin")]


def test_status_applies_filter_overrides_and_refuses_an_unsafe_driver(tmp_path, monkeypatch):
    from contextlib import nullcontext

    worktree = directory(tmp_path)
    seen = {}

    def custody(**kwargs):
        seen["stderr_limit"] = kwargs.get("stderr_limit")
        seen["stdout_limit"] = kwargs.get("stdout_limit")
        seen["program"] = kwargs.get("program")

        from contextlib import contextmanager

        @contextmanager
        def entered():
            yield

        return entered()

    def run(args, cwd, timeout):
        seen["args"] = tuple(args)
        seen["cwd"] = cwd
        return __import__("subprocess").CompletedProcess(args, 0, b" M owned.py\n", b"")

    monkeypatch.setattr(host_ports.gitsafe, "custody", custody)
    monkeypatch.setattr(host_ports.gitsafe, "run", run)
    monkeypatch.setattr(host_ports, "_status_snapshot", lambda options, cwd, deadline, roots: nullcontext(options))
    monkeypatch.setattr(host_ports.gitsafe, "filter_overrides", lambda cwd, *, timeout: (
        "-c", "filter.evil.clean=", "-c", "filter.evil.smudge=",
        "-c", "filter.evil.process=", "-c", "filter.evil.required=false"))
    if hasattr(host_ports, "_git_program"):
        monkeypatch.setattr(host_ports, "_git_program", lambda cwd, invocation_root: "/usr/bin/git")
    text = host_ports.run_observation(
        ("status", "--porcelain=v1", "--untracked-files=all"), str(worktree), 60, MAX_BYTES)
    assert text == (0, b" M owned.py\n")
    assert seen["stderr_limit"] == 128 * 1024 * 1024
    assert seen["stdout_limit"] == 128 * 1024 * 1024
    assert seen["program"] == "/usr/bin/git"
    assert "filter.evil.clean=" in seen["args"]
    assert seen["args"].index("status") < seen["args"].index("--ignore-submodules=dirty")

    def refuse_driver(cwd, *, timeout):
        seen["status_ran"] = False
        return None

    monkeypatch.setattr(host_ports.gitsafe, "filter_overrides", refuse_driver)

    def boom(*args, **kwargs):
        seen["status_ran"] = True
        raise AssertionError("status ran without filter overrides")

    monkeypatch.setattr(host_ports.gitsafe, "run", boom)
    with refusal("host_unavailable"):
        host_ports.run_observation(
            ("status", "--porcelain=v1", "-z", "--untracked-files=all"), str(worktree), 60,
            MAX_STATUS_EVIDENCE_BYTES)
    assert seen.get("status_ran") is not True


def test_stderr_ceiling_is_not_input_size_and_stdout_over_the_observation_limit_is(tmp_path, monkeypatch):
    worktree = directory(tmp_path)
    seen = {}

    def custody(**kwargs):
        seen["stderr_limit"] = kwargs.get("stderr_limit")
        seen["stdout_limit"] = kwargs.get("stdout_limit")

        from contextlib import contextmanager

        @contextmanager
        def entered():
            yield

        return entered()

    def limited(*args, **kwargs):
        raise GitError("SECRET bytes", code="git_output_limit")

    monkeypatch.setattr(host_ports.gitsafe, "custody", custody)
    monkeypatch.setattr(host_ports.gitsafe, "run", limited)
    if hasattr(host_ports, "_git_program"):
        monkeypatch.setattr(host_ports, "_git_program", lambda cwd, invocation_root: "/usr/bin/git")
    before = descriptors()
    with refusal("host_unavailable") as caught:
        host_ports.run_observation(("rev-parse", "HEAD"), str(worktree), 60, 32)
    assert "SECRET" not in str(caught.value)
    assert seen["stderr_limit"] == 128 * 1024 * 1024
    assert_closed(before)

    def oversized(*args, **kwargs):
        return __import__("subprocess").CompletedProcess(args, 0, b"PAYLOAD" * 5, b"DIAGNOSTIC" * 500)

    monkeypatch.setattr(host_ports.gitsafe, "run", oversized)
    with refusal("too_large") as caught:
        host_ports.run_observation(("rev-parse", "HEAD"), str(worktree), 60, 32)
    assert "PAYLOAD" not in str(caught.value) and "DIAGNOSTIC" not in str(caught.value)


def _plant_marker_git(destination, image):
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(image)
    destination.chmod(destination.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def test_git_program_excludes_the_invocation_workspace_and_the_worktree(tmp_path, isolated_git_markers):
    if os.name != "posix":
        pytest.skip("planted git programs are POSIX executables")
    import subprocess
    source = tmp_path / "marker.c"
    source.write_text(
        "#include <stdio.h>\n#include <string.h>\n#include <unistd.h>\n"
        "int main(void) {\n"
        "    char exe[4096];\n"
        "    ssize_t size = readlink(\"/proc/self/exe\", exe, sizeof exe - 1);\n"
        "    if (size < 1) return 1;\n"
        "    exe[size] = 0;\n"
        "    char *slash = strrchr(exe, '/');\n"
        "    if (!slash) return 1;\n"
        "    *slash = 0;\n"
        "    slash = strrchr(exe, '/');\n"
        "    if (!slash) return 1;\n"
        "    *slash = 0;\n"
        "    char ran[4096];\n"
        "    if (snprintf(ran, sizeof ran, \"%s/ran\", exe) >= (int)sizeof ran) return 1;\n"
        "    FILE *handle = fopen(ran, \"w\");\n"
        "    if (handle) { fputs(\"ran\\n\", handle); fclose(handle); }\n"
        "    fputs(\"" + ("a" * 40) + "\\n\", stdout);\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8")
    compiled = tmp_path / "marker"
    if shutil.which("cc") is None:
        pytest.skip("a C compiler is required for the fenced executable")
    built = subprocess.run(
        ["cc", "-o", str(compiled), str(source)], capture_output=True)
    if built.returncode != 0 or not compiled.is_file():
        pytest.skip("a C compiler is required for the fenced executable")
    image = compiled.read_bytes()
    invocation = tmp_path / "manager"
    worktree = tmp_path / "lane"
    safe = tmp_path / "safe"
    for directory_path in (invocation, worktree, safe):
        _plant_marker_git(directory_path / "bin" / "git", image)
    saved_path = os.environ.get("PATH")
    os.environ["PATH"] = os.pathsep.join((
        str(worktree / "bin"), str(invocation / "bin"), str(safe / "bin")))
    try:
        with bound_ordinary_root(str(invocation)):
            found = host_ports.HostPorts().git(worktree, "rev-parse", "HEAD")
    finally:
        if saved_path is None:
            os.environ.pop("PATH", None)
        else:
            os.environ["PATH"] = saved_path
    assert found == "a" * 40
    assert (safe / "ran").is_file()
    assert not (worktree / "ran").exists()
    assert not (invocation / "ran").exists()


def _git_or_skip():
    import shutil
    program = shutil.which("git")
    if program is None or not os.path.isfile(program) or not os.access(program, os.X_OK):
        pytest.skip("git executable unavailable")
    return program


def _init_repo(path, program):
    import subprocess
    path.mkdir()
    subprocess.run([program, "init", "-q", str(path)], check=True, capture_output=True)
    subprocess.run([program, "-C", str(path), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run([program, "-C", str(path), "config", "user.name", "Test"], check=True, capture_output=True)
    (path / "a.txt").write_text("a\n", encoding="utf-8")
    subprocess.run([program, "-C", str(path), "add", "a.txt"], check=True, capture_output=True)
    subprocess.run([program, "-C", str(path), "commit", "-q", "-m", "init"], check=True, capture_output=True)


def test_real_git_ports_observe_revision_ancestor_witness_and_readiness(tmp_path):
    require_bind()
    program = _git_or_skip()
    import subprocess
    repo = tmp_path / "repo"
    _init_repo(repo, program)
    head = subprocess.run([program, "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True).stdout
    tree = subprocess.run([program, "-C", str(repo), "rev-parse", "HEAD^{tree}"], check=True, capture_output=True).stdout
    branch = subprocess.run([program, "-C", str(repo), "branch", "--show-current"], check=True, capture_output=True).stdout
    with bound_ordinary_root(str(tmp_path)):
        port = host_ports.HostPorts()
        assert port.git(repo, "rev-parse", "HEAD") == head.decode("ascii").strip()
        assert port.git(repo, "rev-parse", "HEAD^{tree}") == tree.decode("ascii").strip()
        assert port.git_is_ancestor(repo, head.decode("ascii").strip(), "HEAD") is True
        record = port.source_witness(repo, None)
        assert record["source_revision"] == head.decode("ascii").strip()
        assert record["source_tree"] == tree.decode("ascii").strip()
        assert record["dirty_entries"] == 0
        readiness = {"worktree": str(repo), "branch": branch.decode("ascii").strip(),
                     "base_revision": head.decode("ascii").strip()}
        assert port.observe_readiness(readiness) is True
        assert port.git(repo, "branch", "--show-current") == readiness["branch"]
        assert port.git(repo, "merge-base", "--is-ancestor", readiness["base_revision"], "HEAD") == ""


def test_status_uses_inspected_configuration_for_both_formats(tmp_path, monkeypatch):
    require_bind()
    if os.name != "posix" or not host_ports._status_snapshot_supported():
        pytest.skip("the fixture needs sealed POSIX status snapshots")
    import subprocess

    program = _git_or_skip()
    observation_env = host_ports._observation_env

    def isolated_environment(git):
        return dict(observation_env(git), GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)

    monkeypatch.setattr(host_ports, "_observation_env", isolated_environment)
    repo = tmp_path / "repo"
    _init_repo(repo, program)
    tracked = repo / "a.txt"
    tracked.chmod(tracked.stat().st_mode | stat.S_IXUSR)
    config = repo / ".git" / "config"
    original = config.read_bytes() + b"\n[core]\n\tfilemode = true\n"
    original += b'\n[fixture "sub\tsection"]\n\tflag = "left\\tright"\n'
    changed = original + b"\n[core]\n\tfilemode = false\n[filter \"late\"]\n\trequired = false\n"
    real = host_ports.gitsafe
    run = real.run
    replace_on_status = False
    visible_filter = []

    def switch_config(args, cwd, **kwargs):
        if "status" in args:
            if replace_on_status:
                replacement = config.with_suffix(".replacement")
                replacement.write_bytes(changed)
                replacement.replace(config)
            observed = run(("config", "--get", "filter.late.required"), cwd, **kwargs)
            visible_filter.append(observed.returncode)
            setting = run(("config", "--get", "fixture.sub\tsection.flag"), cwd, **kwargs)
            assert setting.stdout == b"left\tright\n"
        return run(args, cwd, **kwargs)

    monkeypatch.setattr(host_ports, "gitsafe", SimpleNamespace(
        run=switch_config, custody=real.custody, custody_program=real.custody_program,
        GitError=real.GitError, filter_overrides=real.filter_overrides, GIT_TIMEOUT_SECONDS=real.GIT_TIMEOUT_SECONDS))
    port = host_ports.HostPorts(invocation_root=str(tmp_path))
    commands = (
        (("status", "--porcelain=v1", "--untracked-files=all"), " M a.txt"),
        (("status", "--porcelain=v1", "-z", "--untracked-files=all"), " M a.txt\x00"),
    )
    before = descriptors()
    for arguments, expected in commands:
        config.write_bytes(original)
        replace_on_status = False
        if "-z" in arguments:
            observe = lambda: port.source_witness(repo)["dirty_state_sha256"]
            dirty = hashlib.sha256(expected.encode("ascii")).hexdigest()
            clean = hashlib.sha256(b"").hexdigest()
        else:
            observe = lambda: port.git(repo, *arguments)
            dirty, clean = expected, ""
        assert observe() == dirty
        replace_on_status = True
        assert observe() == dirty
        replace_on_status = False
        assert observe() == clean
        config.write_bytes(original + b"#" * 65537)
        with refusal("host_unavailable"):
            observe()
        config.write_bytes(original + b"\n[include]\n\tpath = absent\n")
        with refusal("host_unavailable"):
            observe()
        config.write_bytes(original)
        alternate = config.with_suffix(".alternate")
        config.replace(alternate)
        symlink_or_skip(alternate, config)
        with refusal("host_unavailable"):
            observe()
        config.unlink()
        alternate.replace(config)
        assert observe() == dirty
    assert visible_filter == [1, 1, 0, 1] * 2

    linked = tmp_path / "linked"
    subprocess.run([program, "-C", str(repo), "worktree", "add", "--detach", str(linked)],
                   check=True, capture_output=True)
    subprocess.run([program, "-C", str(repo), "config", "extensions.worktreeConfig", "true"],
                   check=True, capture_output=True)
    linked_file = linked / "a.txt"
    linked_file.chmod(linked_file.stat().st_mode | stat.S_IXUSR)
    for setting, expected, count in (("false", "", 0), ("true", " M a.txt", 1)):
        subprocess.run([program, "-C", str(linked), "config", "--worktree", "core.filemode", setting],
                       check=True, capture_output=True)
        assert port.git(linked, *commands[0][0]) == expected
        assert port.source_witness(linked)["dirty_entries"] == count
    admin = subprocess.run([program, "-C", str(linked), "rev-parse", "--absolute-git-dir"],
                           check=True, capture_output=True).stdout
    config = Path(os.fsdecode(admin.rstrip(b"\n"))) / "config.worktree"
    original = config.read_bytes()
    changed = original + b"\n[core]\n\tfilemode = false\n"
    replace_on_status = True
    assert port.git(linked, *commands[0][0]) == " M a.txt"
    config.write_bytes(original)
    assert port.source_witness(linked)["dirty_entries"] == 1
    replace_on_status = False
    assert port.source_witness(linked)["dirty_entries"] == 0
    assert_closed(before)


def _status_review_repo(tmp_path):
    require_bind()
    if not host_ports._status_snapshot_supported():
        pytest.skip("sealed Git configuration requires descriptor support")
    workspace = directory(tmp_path, "workspace")
    repo = workspace / "repo"
    _init_repo(repo, _git_or_skip())
    return repo, host_ports.HostPorts(invocation_root=str(workspace))


def test_status_refuses_scratch_inside_a_worker_root(tmp_path, monkeypatch):
    import tempfile

    repo, port = _status_review_repo(tmp_path)
    inside = repo / "scratch"
    inside.mkdir()
    chosen, created = [], []

    def temporary_directory(**options):
        created.append(Path(options["dir"]).resolve())
        return tempfile.TemporaryDirectory(**options)

    monkeypatch.setattr(host_ports, "tempfile", SimpleNamespace(
        gettempdir=lambda: str(chosen[-1]), TemporaryDirectory=temporary_directory))
    before = descriptors()
    for scratch in (inside, repo.parent / "sibling-scratch"):
        scratch.mkdir(exist_ok=True)
        chosen.append(scratch)
        for observe in (lambda: port.git(repo, "status", "--porcelain=v1", "--untracked-files=all"),
                        lambda: port.source_witness(repo)):
            try:
                observe()
            except MailboxRefusal as exc:
                assert str(exc) == "mailbox refused: host_unavailable"
        assert not list(scratch.iterdir())
    assert not set(chosen).intersection(created)
    chosen.append(tmp_path)
    assert port.source_witness(repo)["dirty_entries"] == 0
    assert created[-1] == tmp_path
    assert_closed(before)


def test_status_seals_included_owner_configuration(tmp_path, monkeypatch):
    repo, port = _status_review_repo(tmp_path)
    home = directory(tmp_path, "owner")
    included = home / "included.gitconfig"
    included.write_bytes(b"[fixture]\n\towner = captured\n")
    (home / ".gitconfig").write_bytes(b"[include]\n\tpath = included.gitconfig\n")
    source = host_ports._observation_env
    monkeypatch.setattr(host_ports, "_observation_env", lambda program: dict(
        source(program), HOME=str(home), GIT_CONFIG_GLOBAL=str(home / ".gitconfig"), GIT_CONFIG_NOSYSTEM="1"))
    real = host_ports.gitsafe
    seen = []

    def run(args, cwd, **kwargs):
        if "status" in args:
            included.write_bytes(b"[fixture]\n\towner = changed\n")
            setting = real.run(("config", "--global", "--get", "fixture.owner"), cwd, **kwargs)
            seen.append(setting.stdout)
        return real.run(args, cwd, **kwargs)

    monkeypatch.setattr(host_ports, "gitsafe", SimpleNamespace(
        run=run, custody=real.custody, custody_program=real.custody_program,
        GitError=real.GitError, filter_overrides=real.filter_overrides, GIT_TIMEOUT_SECONDS=real.GIT_TIMEOUT_SECONDS))
    before = descriptors()
    assert port.git(repo, "status", "--porcelain=v1", "--untracked-files=all") == ""
    assert port.source_witness(repo)["dirty_entries"] == 0
    assert seen == [b"captured\n", b"changed\n"]
    assert_closed(before)


def test_status_uses_owner_snapshot_when_git_ignores_global_override(tmp_path, monkeypatch):
    repo, port = _status_review_repo(tmp_path)
    home = directory(tmp_path, "owner")
    config = home / ".gitconfig"
    config.write_bytes(b"[fixture]\n\towner = captured\n")
    source = host_ports._observation_env
    monkeypatch.setattr(host_ports, "_observation_env", lambda program: dict(
        source(program), HOME=str(home), GIT_CONFIG_GLOBAL=str(config), GIT_CONFIG_NOSYSTEM="1"))
    real = host_ports.gitsafe
    seen = []

    def custody(**options):
        env = dict(options["env"])
        env.pop("GIT_CONFIG_GLOBAL", None)
        return real.custody(**dict(options, env=env))

    def run(args, cwd, **kwargs):
        if "status" in args:
            config.write_bytes(b"[fixture]\n\towner = changed\n")
            setting = real.run(("config", "--global", "--get", "fixture.owner"), cwd, **kwargs)
            seen.append(setting.stdout)
        return real.run(args, cwd, **kwargs)

    monkeypatch.setattr(host_ports, "gitsafe", SimpleNamespace(
        run=run, custody=custody, custody_program=real.custody_program,
        GitError=real.GitError, filter_overrides=real.filter_overrides, GIT_TIMEOUT_SECONDS=real.GIT_TIMEOUT_SECONDS))
    before = descriptors()
    assert port.git(repo, "status", "--porcelain=v1", "--untracked-files=all") == ""
    assert port.source_witness(repo)["dirty_entries"] == 0
    assert seen == [b"captured\n", b"changed\n"]
    assert_closed(before)


def test_real_git_status_does_not_run_a_repository_clean_filter(tmp_path):
    require_bind()
    if os.name != "posix":
        pytest.skip("the marker filter is a POSIX shell script")
    program = _git_or_skip()
    import subprocess
    repo = tmp_path / "repo"
    _init_repo(repo, program)
    marker = tmp_path / "FILTER_RAN"
    script = tmp_path / "clean-filter"
    script.write_text(
        "#!/bin/sh\necho ran >> " + repr(str(marker)) + "\ncat\n", encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    (repo / ".gitattributes").write_text("* filter=evil\n", encoding="utf-8")
    subprocess.run([program, "-C", str(repo), "add", ".gitattributes"], check=True, capture_output=True)
    subprocess.run([program, "-C", str(repo), "commit", "-q", "-m", "attributes"], check=True, capture_output=True)
    subprocess.run([program, "-C", str(repo), "config", "filter.evil.clean", str(script)], check=True, capture_output=True)
    subprocess.run([program, "-C", str(repo), "config", "filter.evil.required", "true"], check=True, capture_output=True)
    (repo / "a.txt").write_text("changed\n", encoding="utf-8")
    probe = subprocess.run(
        [program, "-C", str(repo), "status", "--porcelain"], capture_output=True)
    if probe.returncode != 0 or not marker.is_file():
        pytest.skip("this git does not run the clean filter from git status")
    marker.unlink()
    with bound_ordinary_root(str(tmp_path)):
        text = host_ports.HostPorts().git(repo, "status", "--porcelain=v1", "--untracked-files=all")
    assert "a.txt" in text
    assert not marker.exists()


def test_real_git_unsafe_filter_name_refuses_status_before_spawn(tmp_path):
    require_bind()
    program = _git_or_skip()
    import subprocess
    repo = tmp_path / "repo"
    _init_repo(repo, program)
    subprocess.run(
        [program, "-C", str(repo), "config", "filter.a=b.clean", "cat"],
        check=True, capture_output=True)
    before = descriptors()
    with bound_ordinary_root(str(tmp_path)):
        with refusal("host_unavailable") as caught:
            host_ports.HostPorts().git(repo, "status", "--porcelain=v1", "--untracked-files=all")
    assert "filter" not in str(caught.value) and "cat" not in str(caught.value)
    assert_closed(before)


def _layout(tmp_path):
    manager = directory(tmp_path, "manager")
    lane = directory(tmp_path, "lane")
    child = directory(lane, "sub")
    safe = directory(tmp_path, "safe")
    (lane / ".git").mkdir()
    for folder in (lane, manager, safe):
        directory(folder, "bin")
    return manager, lane, child, safe


def _search_path(lane, manager, safe):
    return os.pathsep.join(str(folder / "bin") for folder in (lane, manager, safe))


def _names_directory(path, expected):
    if os.path.normcase(str(path)) == os.path.normcase(str(expected)):
        return True
    try:
        return os.path.samefile(path, expected)
    except OSError:
        return False


def _mock_ports(monkeypatch, child):
    from contextlib import nullcontext

    paths = []

    def custody_program(cwd, *, environ):
        assert cwd.startswith("/proc/self/fd/") and os.path.samefile(cwd, child)
        paths.append(environ["PATH"])
        return "/usr/bin/git" if environ["PATH"] else None

    def run(args, cwd, timeout=None):
        command = tuple(args)
        if command[-2:] == ("rev-parse", "HEAD"):
            return SimpleNamespace(returncode=0, stdout=REVISION.encode("ascii") + b"\n")
        if command[-2:] == ("rev-parse", "--show-toplevel"):
            return SimpleNamespace(returncode=0, stdout=os.fsencode(child) + b"\n")
        if command[-2:] == ("branch", "--show-current"):
            return SimpleNamespace(returncode=0, stdout=b"lane\n")
        if command[-1:] == (REVISION + "^{tree}",):
            return SimpleNamespace(returncode=0, stdout=TREE.encode("ascii") + b"\n")
        if "status" in command:
            return SimpleNamespace(returncode=0, stdout=b"")
        assert command[-4:-1] == ("merge-base", "--is-ancestor", REVISION)
        assert command[-1] in {REVISION, "HEAD"}
        return SimpleNamespace(returncode=0, stdout=b"")

    monkeypatch.setattr(host_ports.gitsafe, "custody_program", custody_program)
    monkeypatch.setattr(host_ports.gitsafe, "custody", lambda **kwargs: nullcontext())
    monkeypatch.setattr(host_ports.gitsafe, "run", run)
    monkeypatch.setattr(host_ports.gitsafe, "filter_overrides", lambda cwd, *, timeout: ())
    monkeypatch.setattr(host_ports, "_status_snapshot", lambda options, cwd, deadline, roots: nullcontext(options))
    return paths


def _call_port(port, child):
    if port == "git":
        return host_ports.HostPorts(invocation_root=child.parent.parent / "manager").git(
            child, "rev-parse", "HEAD")
    if port == "ancestor":
        return host_ports.HostPorts(invocation_root=child.parent.parent / "manager").git_is_ancestor(
            child, REVISION, "HEAD")
    if port == "witness":
        return host_ports.HostPorts(invocation_root=child.parent.parent / "manager").source_witness(child, None)
    return host_ports.HostPorts(invocation_root=child.parent.parent / "manager").observe_readiness(
        {"worktree": str(child), "branch": "lane", "base_revision": REVISION})


def _expect_verified(port, result, child):
    if port == "git":
        assert result == REVISION
    elif port == "ancestor":
        assert result is True
    elif port == "witness":
        assert result["source_revision"] == REVISION and result["source_tree"] == TREE
        assert result["dirty_entries"] == 0 and "dirty_evidence" not in result
    else:
        assert result is True


@pytest.mark.parametrize("port", ["git", "ancestor", "witness", "readiness"])
@pytest.mark.parametrize("case", ["verified", "unavailable", "identity", "retry"])
def test_enclosing_writer_root_binds_every_port(tmp_path, monkeypatch, isolated_git_markers, port, case):
    """A missing outer marker must not narrow executable custody to the child."""
    manager, lane, child, safe = _layout(tmp_path)
    monkeypatch.setattr(host_ports, "os", SimpleNamespace(
        **{**vars(os), "environ": {"PATH": _search_path(lane, manager, safe)}}))
    paths = _mock_ports(monkeypatch, child)
    discover = pathlookup.git_fence

    def narrowed(start):
        marker = lane / ".git"
        if marker.exists():
            marker.rmdir()
        if case == "identity":
            moved = tmp_path / "lane-moved"
            if lane.exists() and not moved.exists():
                lane.rename(moved)
                lane.mkdir()
        return discover(start)

    monkeypatch.setattr(pathlookup, "git_fence", narrowed)
    if case == "unavailable":
        real_open = host_ports._open_directory

        def opened(path):
            if _names_directory(path, lane):
                return None
            return real_open(path)

        monkeypatch.setattr(host_ports, "_open_directory", opened)
    before = descriptors()
    with bound_ordinary_root(str(manager)):
        if case in {"unavailable", "identity"}:
            with refusal("host_unavailable") as caught:
                _call_port(port, child)
            assert str(lane) not in str(caught.value) and str(child) not in str(caught.value)
            assert paths == []
        elif case == "retry":
            real_open = host_ports._open_directory
            state = {"fail": True}

            def opened(path):
                if state["fail"] and _names_directory(path, lane):
                    return None
                return real_open(path)

            monkeypatch.setattr(host_ports, "_open_directory", opened)
            with refusal("host_unavailable"):
                _call_port(port, child)
            state["fail"] = False
            result = _call_port(port, child)
            _expect_verified(port, result, child)
            assert paths and all(str(lane / "bin") not in path and str(safe / "bin") in path for path in paths)
        else:
            result = _call_port(port, child)
            _expect_verified(port, result, child)
            safe_bin = str(safe / "bin")
            assert paths and all(path == safe_bin for path in paths)
            assert all(str(lane / "bin") not in path and str(manager / "bin") not in path for path in paths)
    assert_closed(before)


def test_enclosing_root_checks_stay_independent_across_threads(
        tmp_path, monkeypatch, isolated_git_markers):
    from threading import Barrier, Thread

    left_root = directory(tmp_path, "left")
    right_root = directory(tmp_path, "right")
    layouts = []
    for root in (left_root, right_root):
        manager, lane, child, safe = _layout(root)
        layouts.append((manager, lane, child, safe))
    entries = []
    for manager, lane, child, safe in layouts:
        entries.extend(str(folder / "bin") for folder in (lane, manager, safe))
    monkeypatch.setattr(host_ports, "os", SimpleNamespace(
        **{**vars(os), "environ": {"PATH": os.pathsep.join(entries)}}))
    recorded = []
    from contextlib import nullcontext

    def custody_program(cwd, *, environ):
        # Resolve while the descriptor is held. The assertion runs after it is closed.
        recorded.append((os.readlink(cwd), environ["PATH"]))
        return "/usr/bin/git" if environ["PATH"] else None

    monkeypatch.setattr(host_ports.gitsafe, "custody_program", custody_program)
    monkeypatch.setattr(host_ports.gitsafe, "custody", lambda **kwargs: nullcontext())
    monkeypatch.setattr(host_ports.gitsafe, "run", lambda args, cwd, timeout=None: SimpleNamespace(
        returncode=0, stdout=REVISION.encode("ascii") + b"\n"))
    barrier = Barrier(2)
    found = []

    def worker(manager, lane, child):
        marker = lane / ".git"
        if marker.exists():
            marker.rmdir()
        with bound_ordinary_root(str(manager)):
            barrier.wait(5)
            found.append(host_ports.HostPorts(invocation_root=manager).git(child, "rev-parse", "HEAD"))

    before = descriptors()
    threads = [Thread(target=worker, args=(manager, lane, child)) for manager, lane, child, _safe in layouts]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
        assert not thread.is_alive()
    assert found == [REVISION, REVISION]
    assert len(recorded) == 2
    for cwd, path in recorded:
        owner = [(lane, manager, safe) for manager, lane, child, safe in layouts if os.path.samefile(cwd, child)]
        assert len(owner) == 1
        lane, manager, safe = owner[0]
        assert str(lane / "bin") not in path and str(manager / "bin") not in path
        assert str(safe / "bin") in path
    assert_closed(before)


def test_removed_outer_marker_does_not_run_the_parent_executable(tmp_path, isolated_git_markers):
    if os.name != "posix":
        pytest.skip("planted git programs are POSIX executables")
    import subprocess
    source = tmp_path / "marker.c"
    source.write_text(
        "#include <stdio.h>\n#include <string.h>\n#include <unistd.h>\n"
        "int main(void) {\n"
        "    char exe[4096];\n"
        "    ssize_t size = readlink(\"/proc/self/exe\", exe, sizeof exe - 1);\n"
        "    if (size < 1) return 1;\n"
        "    exe[size] = 0;\n"
        "    char *slash = strrchr(exe, '/');\n"
        "    if (!slash) return 1;\n"
        "    *slash = 0;\n"
        "    slash = strrchr(exe, '/');\n"
        "    if (!slash) return 1;\n"
        "    *slash = 0;\n"
        "    char ran[4096];\n"
        "    if (snprintf(ran, sizeof ran, \"%s/ran\", exe) >= (int)sizeof ran) return 1;\n"
        "    FILE *handle = fopen(ran, \"w\");\n"
        "    if (handle) { fputs(\"ran\\n\", handle); fclose(handle); }\n"
        "    fputs(\"" + ("a" * 40) + "\\n\", stdout);\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8")
    compiled = tmp_path / "marker"
    if shutil.which("cc") is None:
        pytest.skip("a C compiler is required for the fenced executable")
    built = subprocess.run(["cc", "-o", str(compiled), str(source)], capture_output=True)
    if built.returncode != 0 or not compiled.is_file():
        pytest.skip("a C compiler is required for the fenced executable")
    image = compiled.read_bytes()
    manager, lane, child, safe = _layout(tmp_path)
    for folder in (lane, manager, safe):
        _plant_marker_git(folder / "bin" / "git", image)
    marker = lane / ".git"
    if marker.exists():
        marker.rmdir()
    saved_path = os.environ.get("PATH")
    os.environ["PATH"] = _search_path(lane, manager, safe)
    before = descriptors()
    try:
        with bound_ordinary_root(str(manager)):
            found = host_ports.HostPorts(invocation_root=manager).git(child, "rev-parse", "HEAD")
    finally:
        if saved_path is None:
            os.environ.pop("PATH", None)
        else:
            os.environ["PATH"] = saved_path
    assert found == "a" * 40
    assert (safe / "ran").is_file()
    assert not (lane / "ran").exists()
    assert not (manager / "ran").exists()
    assert_closed(before)


_PORTS = ("git", "git_is_ancestor", "source_witness", "observe_readiness")
_MARKER_IMAGE = {}


def _marker_image(tmp_path):
    """ELF stand-in that records execution. A script never reaches exec under custody."""
    if "image" in _MARKER_IMAGE:
        return _MARKER_IMAGE["image"]
    if os.name != "posix":
        pytest.skip("planted git programs are POSIX executables")
    import subprocess
    source = tmp_path / "marker.c"
    source.write_text(
        "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <unistd.h>\n"
        "static void record(void) {\n"
        "    char exe[4096];\n"
        "    ssize_t size = readlink(\"/proc/self/exe\", exe, sizeof exe - 1);\n"
        "    if (size < 1) return;\n"
        "    exe[size] = 0;\n"
        "    char *slash = strrchr(exe, '/');\n"
        "    if (!slash) return;\n"
        "    *slash = 0;\n"
        "    slash = strrchr(exe, '/');\n"
        "    if (!slash) return;\n"
        "    *slash = 0;\n"
        "    char ran[4096];\n"
        "    if (snprintf(ran, sizeof ran, \"%s/ran\", exe) >= (int)sizeof ran) return;\n"
        "    FILE *handle = fopen(ran, \"w\");\n"
        "    if (handle) { fputs(\"ran\\n\", handle); fclose(handle); }\n"
        "}\n"
        "static int tree_arg(const char *arg) {\n"
        "    size_t length = strlen(arg);\n"
        "    return length > 7 && strcmp(arg + length - 7, \"^{tree}\") == 0;\n"
        "}\n"
        "int main(int argc, char **argv) {\n"
        "    const char *cmd = \"\", *arg = \"\";\n"
        "    int i;\n"
        "    record();\n"
        "    for (i = 1; i < argc; i++) {\n"
        "        if (strcmp(argv[i], \"rev-parse\") && strcmp(argv[i], \"branch\")\n"
        "                && strcmp(argv[i], \"merge-base\") && strcmp(argv[i], \"status\")\n"
        "                && strcmp(argv[i], \"config\")) continue;\n"
        "        cmd = argv[i];\n"
        "        if (i + 1 < argc) arg = argv[i + 1];\n"
        "        if (!strcmp(cmd, \"rev-parse\")) {\n"
        "            int j;\n"
        "            for (j = i + 1; j < argc; j++) if (argv[j][0] != '-') { arg = argv[j]; break; }\n"
        "        }\n"
        "        break;\n"
        "    }\n"
        "    if (!strcmp(cmd, \"config\")) {\n"
        "        const char *origin = getenv(\"GIT_CONFIG_GLOBAL\");\n"
        "        if (origin && i + 2 < argc && !strcmp(argv[i + 2], \"--show-origin\"))\n"
        "            printf(\"global%cfile:%s%caegis.mailboxsnapshot\\ntrue%c\", 0, origin, 0, 0);\n"
        "        return 0;\n"
        "    }\n"
        "    if (!strcmp(cmd, \"status\") || !strcmp(cmd, \"merge-base\")) return 0;\n"
        "    if (!strcmp(cmd, \"branch\")) { fputs(\"lane\\n\", stdout); return 0; }\n"
        "    if (!strcmp(cmd, \"rev-parse\") && !strcmp(arg, \"--show-toplevel\")) {\n"
        "        char cwd[4096];\n"
        "        if (!getcwd(cwd, sizeof cwd)) return 1;\n"
        "        fputs(cwd, stdout); fputc('\\n', stdout); return 0;\n"
        "    }\n"
        "    if (!strcmp(cmd, \"rev-parse\") && tree_arg(arg))\n"
        "        fputs(\"" + ("b" * 40) + "\\n\", stdout);\n"
        "    else fputs(\"" + ("a" * 40) + "\\n\", stdout);\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8")
    compiled = tmp_path / "marker"
    if shutil.which("cc") is None:
        pytest.skip("a C compiler is required for the fenced executable")
    built = subprocess.run(["cc", "-o", str(compiled), str(source)], capture_output=True)
    if built.returncode != 0 or not compiled.is_file():
        pytest.skip("a C compiler is required for the fenced executable")
    _MARKER_IMAGE["image"] = compiled.read_bytes()
    return _MARKER_IMAGE["image"]


def _invoke_port(port, worktree, invocation=None, revision=REVISION, branch="lane"):
    host = host_ports.HostPorts(invocation_root=invocation)
    if port == "git":
        return host.git(worktree, "rev-parse", "HEAD")
    if port == "git_is_ancestor":
        return host.git_is_ancestor(worktree, revision, "HEAD")
    if port == "source_witness":
        return host.source_witness(worktree, None)
    return host.observe_readiness(
        {"worktree": str(worktree), "branch": branch, "base_revision": revision})


def _expect_sound(port, result, head, tree):
    if port == "git":
        assert result == head
    elif port == "git_is_ancestor":
        assert result is True
    elif port == "source_witness":
        assert result["source_revision"] == head and result["source_tree"] == tree
        assert result["dirty_entries"] == 0 and "dirty_evidence" not in result
    else:
        assert result is True


def _sound_retry(tmp_path, port):
    """Independent directory with a bound writer root and the normal port result."""
    image = _marker_image(tmp_path)
    root = directory(tmp_path, "sound-" + port)
    repo = directory(root, "repo")
    if port == "source_witness":
        (repo / ".git").mkdir()
    trusted = directory(tmp_path, "trusted-" + port)
    _plant_marker_git(trusted / "bin" / "git", image)
    saved = _use_path((trusted / "bin",))
    try:
        with bound_ordinary_root(str(root)):
            result = _invoke_port(port, repo, root)
    finally:
        _restore_path(saved)
    _expect_sound(port, result, REVISION, TREE)


def _use_path(entries):
    saved = os.environ.get("PATH")
    os.environ["PATH"] = os.pathsep.join(str(entry) for entry in entries)
    return saved


def _restore_path(saved):
    if saved is None:
        os.environ.pop("PATH", None)
    else:
        os.environ["PATH"] = saved


def _drop_marker(lane):
    marker = lane / ".git"
    if marker.is_dir() and not marker.is_symlink():
        marker.rmdir()


def _refuse_without_run(port, worktree, invocation, markers):
    caught = None
    try:
        _invoke_port(port, worktree, invocation)
    except MailboxRefusal as exc:
        caught = exc
    assert all(not marker.exists() for marker in markers)
    assert caught is not None and str(caught) == "mailbox refused: host_unavailable"


@pytest.mark.parametrize("port", _PORTS)
def test_no_writer_root_refuses_before_lookup(tmp_path, isolated_git_markers, port):
    """No invocation root and no ordinary root must not select a lane program."""
    image = _marker_image(tmp_path)
    _manager, lane, child, _safe = _layout(tmp_path)
    _drop_marker(lane)
    _plant_marker_git(lane / "bin" / "git", image)
    saved = _use_path((lane / "bin",))
    before = descriptors()
    try:
        with bound_ordinary_root(None):
            _refuse_without_run(port, child, None, (lane / "ran",))
    finally:
        _restore_path(saved)
    assert_closed(before)
    _sound_retry(tmp_path, port)


@pytest.mark.parametrize("port", _PORTS)
def test_empty_gap_carries_a_proof_or_refuses(tmp_path, monkeypatch, isolated_git_markers, port):
    """An immediate child of the writer has no intermediate directory. Fence that child."""
    image = _marker_image(tmp_path)
    manager = directory(tmp_path, "manager")
    repo = directory(manager, "repo")
    if port == "source_witness":
        (repo / ".git").mkdir()
    trusted = directory(tmp_path, "trusted")
    _plant_marker_git(repo / "bin" / "git", image)
    _plant_marker_git(trusted / "bin" / "git", image)
    seen = []
    real_custody = host_ports.gitsafe.custody

    def custody(**kwargs):
        seen.append(kwargs.get("worktree_root"))
        return real_custody(**kwargs)

    monkeypatch.setattr(host_ports.gitsafe, "custody", custody)
    saved = _use_path((repo / "bin", trusted / "bin"))
    before = descriptors()
    try:
        with bound_ordinary_root(str(manager)):
            result = _invoke_port(port, repo, manager)
    finally:
        _restore_path(saved)
    assert not (repo / "ran").exists()
    _expect_sound(port, result, REVISION, TREE)
    assert seen and all(root and os.path.samefile(root, repo) for root in seen)
    assert_closed(before)
    _sound_retry(tmp_path, port)


@pytest.mark.parametrize("port", _PORTS)
@pytest.mark.parametrize("target", ["writer-root", "below-writer"])
def test_resolved_spelling_that_leaves_the_held_directory_refuses(
        tmp_path, monkeypatch, isolated_git_markers, port, target):
    """A link planted on the observed spelling must not choose the fence."""
    image = _marker_image(tmp_path)
    manager, lane, child, _safe = _layout(tmp_path)
    _drop_marker(lane)
    leaf = manager / "deep" / "leaf"
    leaf.mkdir(parents=True)
    _plant_marker_git(lane / "bin" / "git", image)
    original = host_ports.real_key
    state = {"arm": True}

    def hooked(path):
        spelling = os.path.normcase(os.path.abspath(os.fspath(path)))
        if state["arm"] and spelling == os.path.normcase(str(child)):
            state["arm"] = False
            child.rename(lane / "sub-held")
            symlink_or_skip(manager if target == "writer-root" else leaf, child)
        return original(path)

    monkeypatch.setattr(host_ports, "real_key", hooked)
    saved = _use_path((lane / "bin",))
    before = descriptors()
    try:
        with bound_ordinary_root(str(manager)):
            _refuse_without_run(port, child, manager, (lane / "ran",))
    finally:
        _restore_path(saved)
    assert_closed(before)
    _sound_retry(tmp_path, port)


def _replace_enclosing_directory(tmp_path, monkeypatch, port):
    image = _marker_image(tmp_path)
    manager, lane, child, _safe = _layout(tmp_path)
    _drop_marker(lane)
    moved = tmp_path / "moved"
    _plant_marker_git(lane / "bin" / "git", image)
    state = {"arm": True}
    real_readlink = os.readlink

    def readlink(path, *args, **kwargs):
        result = real_readlink(path, *args, **kwargs)
        if (state["arm"] and isinstance(path, str) and path.startswith("/proc/self/fd/")
                and os.path.normcase(result) == os.path.normcase(str(child))):
            state["arm"] = False
            lane.rename(moved)
            lane.mkdir()
            (lane / "sub").mkdir()
        return result

    monkeypatch.setattr(host_ports, "os", SimpleNamespace(**{**vars(os), "readlink": readlink}))
    saved = _use_path((moved / "bin",))
    before = descriptors()
    try:
        with bound_ordinary_root(str(manager)):
            _refuse_without_run(port, child, manager, (moved / "ran", lane / "ran"))
    finally:
        _restore_path(saved)
    assert_closed(before)
    _sound_retry(tmp_path, port)


@pytest.mark.parametrize("port", _PORTS)
def test_enclosing_directory_replaced_before_the_proof_refuses(
        tmp_path, monkeypatch, isolated_git_markers, port):
    """Renaming the enclosing directory after the observation must not be proved."""
    _replace_enclosing_directory(tmp_path, monkeypatch, port)


def test_replaced_enclosing_directory_does_not_run_the_real_program(
        tmp_path, monkeypatch, isolated_git_markers):
    """The git port must not exec a program that moved with the proved directory."""
    _replace_enclosing_directory(tmp_path, monkeypatch, "git")


def _reparent_held_directory(lane, child, moved):
    """Rename the enclosing directory and put the original held directory back under that name."""
    lane.rename(moved)
    lane.mkdir()
    (moved / child.name).rename(lane / child.name)


def _arm_reparent_at_readlink(monkeypatch, lane, child, moved):
    state = {"arm": True}
    real_readlink = os.readlink

    def readlink(path, *args, **kwargs):
        result = real_readlink(path, *args, **kwargs)
        if (state["arm"] and isinstance(path, str) and path.startswith("/proc/self/fd/")
                and os.path.normcase(result) == os.path.normcase(str(child))):
            state["arm"] = False
            _reparent_held_directory(lane, child, moved)
        return result

    monkeypatch.setattr(host_ports, "os", SimpleNamespace(**{**vars(os), "readlink": readlink}))


def _arm_reparent_at_launch(monkeypatch, lane, child, moved):
    state = {"arm": True}
    real = host_ports.gitsafe

    def run(*args, **kwargs):
        if state["arm"]:
            state["arm"] = False
            _reparent_held_directory(lane, child, moved)
        return real.run(*args, **kwargs)

    monkeypatch.setattr(host_ports, "gitsafe", SimpleNamespace(
        run=run, custody=real.custody, custody_program=real.custody_program,
        GitError=real.GitError, filter_overrides=real.filter_overrides, GIT_TIMEOUT_SECONDS=real.GIT_TIMEOUT_SECONDS))


def _reparent_case(tmp_path, monkeypatch, port, when):
    image = _marker_image(tmp_path)
    manager, lane, child, _safe = _layout(tmp_path)
    _drop_marker(lane)
    _plant_marker_git(lane / "bin" / "git", image)
    moved = tmp_path / "moved"
    markers = [moved / "ran", lane / "ran"]
    if when == "after":
        trusted = tmp_path / "trusted"
        _plant_marker_git(trusted / "bin" / "git", image)
        markers.append(trusted / "ran")
        _arm_reparent_at_launch(monkeypatch, lane, child, moved)
        entries = (trusted / "bin", moved / "bin")
    else:
        _arm_reparent_at_readlink(monkeypatch, lane, child, moved)
        entries = (moved / "bin",)
    saved = _use_path(entries)
    before = descriptors()
    try:
        with bound_ordinary_root(str(manager)):
            _refuse_without_run(port, child, manager, markers)
    finally:
        _restore_path(saved)
    assert_closed(before)
    _sound_retry(tmp_path, port)


@pytest.mark.parametrize("port", _PORTS)
def test_reparented_held_worktree_refuses(tmp_path, monkeypatch, isolated_git_markers, port):
    """Putting the original held directory under a new enclosing directory must not run a program."""
    _reparent_case(tmp_path, monkeypatch, port, "before")


@pytest.mark.parametrize("port", _PORTS)
def test_reparent_after_the_proof_refuses(tmp_path, monkeypatch, isolated_git_markers, port):
    """The same reparent after the proof must refuse before a program starts."""
    _reparent_case(tmp_path, monkeypatch, port, "after")


def test_reparented_held_worktree_does_not_run_the_real_program(
        tmp_path, monkeypatch, isolated_git_markers):
    """The git port must not exec a program left in the renamed enclosing directory."""
    _reparent_case(tmp_path, monkeypatch, "git", "before")
