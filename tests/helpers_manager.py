"""Real Git repositories and ephemeral SSH owner keys for manager surface tests."""
from contextlib import contextmanager
import json
import os
import subprocess
import tempfile
from pathlib import Path

import pytest

from aegis_core import pathlookup

GIT_PLACEMENT_NAMES = (".git", ".git.", ".git ", ".git::$INDEX_ALLOCATION", ".GIT",
                       ".git.::$INDEX_ALLOCATION", ".git ::$DATA", ".git .:x")

_PLATFORM_KEYS = frozenset({
    "PATH", "TEMP", "TMP", "TMPDIR", "LANG", "LANGUAGE", "LC_ALL", "LC_COLLATE",
    "LC_CTYPE", "LC_MESSAGES", "LC_MONETARY", "LC_NUMERIC", "LC_TIME",
})
_WINDOWS_KEYS = frozenset({"COMSPEC", "PATHEXT", "SYSTEMDRIVE", "SYSTEMROOT", "WINDIR"})


def platform_environment(source, *, is_windows):
    if is_windows:
        return {key.upper(): value for key, value in source.items()
                if key.upper() in _PLATFORM_KEYS | _WINDOWS_KEYS}
    return {key: source[key] for key in _PLATFORM_KEYS if key in source}


def manager_environment(home, *, source=None, overrides=None):
    """Own the home and Git configuration, and forward only declared inputs."""
    is_windows = os.name == "nt"
    environment = platform_environment(os.environ if source is None else source, is_windows=is_windows)
    home.mkdir(mode=0o700, exist_ok=True)
    environment.update(HOME=str(home), USERPROFILE=str(home), XDG_CONFIG_HOME=str(home),
                       GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_ATTR_NOSYSTEM="1")
    for key, value in (overrides or {}).items():
        environment[key.upper() if is_windows else key] = value
    return environment


@contextmanager
def _manager_call_environment(environment):
    """Give a synchronous product call and its children the fixture environment."""
    previous = dict(os.environ)
    try:
        os.environ.clear()
        os.environ.update(environment)
        yield
    finally:
        os.environ.clear()
        os.environ.update(previous)


@pytest.fixture(params=["repo", "alias"])
def missing_traversal_path(tmp_path_factory, request):
    from tests.conftest import symlink_or_skip

    root = tmp_path_factory.mktemp("missing-traversal")
    repo = root / "repo"
    repo.mkdir()
    (repo / ".git").mkdir()
    if request.param == "alias":
        symlink_or_skip(repo, root / "alias", target_is_directory=True)
    yield root / "missing" / ".." / request.param / "audit"
    assert not (root / "missing").exists()
    assert not (repo / "audit").exists()
    assert (repo / ".git").is_dir()


@pytest.fixture
def unsearchable_manager_alias(tmp_path_factory):
    if os.name != "posix" or os.geteuid() == 0:
        pytest.skip("requires non-root POSIX search permissions")
    from tests.conftest import symlink_or_skip

    root = tmp_path_factory.mktemp("unsearchable-placement")
    target = root / "repo" / "sub"
    target.mkdir(parents=True)
    (target.parent / ".git").mkdir()
    blocked = root / "blocked"
    blocked.mkdir()
    alias = blocked / "alias"
    symlink_or_skip(target, alias, target_is_directory=True)
    blocked.chmod(0)
    try:
        try:
            alias.stat()
        except PermissionError:
            pass
        else:
            pytest.skip("chmod does not remove directory search permission")
        yield alias
    finally:
        blocked.chmod(0o700)


@pytest.fixture
def manager_root():
    """External manager files must not rely on pytest's Git discovery ceiling."""
    from aegis_core.manager_store import in_git_worktree
    from aegis_core.manager_policy import ManagerError

    candidates = [tempfile.gettempdir()]
    candidates.extend(os.environ[name] for name in ("TMPDIR", "TEMP", "TMP") if os.environ.get(name))
    if os.name == "nt":
        if os.environ.get("SystemRoot"):
            candidates.append(str(Path(os.environ["SystemRoot"]) / "Temp"))
    else:
        candidates.extend(("/tmp", "/var/tmp", "/usr/tmp"))
    for candidate in dict.fromkeys(candidates):
        try:
            parent = Path(candidate).resolve()
            if in_git_worktree(parent):
                continue
            temporary = tempfile.TemporaryDirectory(prefix="aegis-manager-", dir=parent)
        except (OSError, RuntimeError, ManagerError):
            continue
        try:
            try:
                root = Path(temporary.name).resolve()
                refused = in_git_worktree(root)
            except (OSError, RuntimeError, ManagerError):
                continue
            if refused:
                continue
            yield root
            return
        finally:
            temporary.cleanup()
    pytest.skip("no writable directory outside a Git worktree: audit-store placement correctly refuses")


def git(root, *args, environment=None):
    if environment is None:
        with tempfile.TemporaryDirectory(prefix="aegis-manager-git-") as home:
            return git(root, *args, environment=manager_environment(Path(home)))
    program = pathlookup.which("git", path=environment.get("PATH", os.defpath),
                               pathext=environment.get("PATHEXT", ""))
    assert program is not None, "disposable Git command unavailable"
    return subprocess.run([program, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                           "-c", "commit.gpgsign=false", *args], cwd=root, check=True,
                          env=environment, capture_output=True, text=True, timeout=10).stdout.strip()


def prepare(tmp_path, *, source=None):
    from aegis_core.manager import initialize
    environment = manager_environment(tmp_path / "fixture-home", source=source)
    signer = pathlookup.which("ssh-keygen", path=environment.get("PATH", os.defpath),
                              outside=tmp_path, pathext=environment.get("PATHEXT", ""))
    if signer is None:
        pytest.skip("SSH approval verification requires ssh-keygen")
    member = tmp_path / "member"
    member.mkdir()
    git(member, "init", "-q", environment=environment)
    (member / "source.txt").write_text("baseline\n")
    git(member, "add", "source.txt", environment=environment)
    git(member, "commit", "-qm", "baseline", environment=environment)
    control = tmp_path / "control"
    control.mkdir()
    git(control, "init", "-q", environment=environment)
    payload = control / "manager-policy"
    payload.mkdir()
    policy = {"schema": "aegis.manager-policy/v1", "workspace_id": "test-manager",
              "rules": [{"id": "manager-handoff", "actions": ["handoff"], "match": {},
                         "text": "Review evidence before acknowledging a management handoff."}]}
    membership = {"schema": "aegis.manager-membership/v1", "workspace_id": "test-manager",
                  "repositories": [{"id": "aegis", "common_dir": str(member / ".git"),
                                    "worktrees": [{"id": "main", "path": str(member)}]}]}
    (payload / "policy.json").write_text(json.dumps(policy))
    (payload / "membership.json").write_text(json.dumps(membership))
    git(control, "add", "manager-policy", environment=environment)
    git(control, "commit", "-qm", "draft policy", environment=environment)
    key = tmp_path / "owner-key"
    subprocess.run([signer, "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                   cwd=tmp_path, env=environment, check=True, capture_output=True, timeout=10)
    signers = tmp_path / "trusted-signers"
    signers.write_text("owner " + key.with_suffix(".pub").read_text())
    signers.chmod(0o600)
    config = tmp_path / "manager-config.json"
    state = tmp_path / "audit"
    with _manager_call_environment(environment):
        initialize(config, workspace_id="test-manager", control_root=control, store_root=state,
                   trusted_signers=signers)
    return {"member": member, "control": control,
            "revision": git(control, "rev-parse", "HEAD", environment=environment),
            "config": config, "store": state, "key": key, "signers": signers,
            "environment": environment, "signer": signer,
            "context": {"member_id": "aegis", "worktree_id": "main", "summary": "handoff review"}}


def approve(env, candidate):
    from aegis_core.manager_policy import digest
    statement = candidate["approval_statement"]
    message = "Owner approval\n\nAegis-Manager-Approve: " + digest(statement)
    environment = env["environment"]
    git(env["control"], "-c", "gpg.format=ssh", "-c", "gpg.ssh.program=" + env["signer"],
        "-c", "user.signingkey=" + str(env["key"]), "commit", "--allow-empty", "--no-verify",
        "-S", "-qm", message, environment=environment)
    commit = git(env["control"], "rev-parse", "HEAD", environment=environment)
    return {"statement": statement, "commit": commit}


def active(env):
    from aegis_core.manager import ManagerService
    with _manager_call_environment(env["environment"]):
        service = ManagerService(env["config"], provenance={"transport": "test", "native_identity": None})
        candidate = service.candidate(env["revision"])
        service.activate(env["revision"], expected=None, approval=approve(env, candidate))
    return service
