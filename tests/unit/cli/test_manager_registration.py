"""Offline manager candidates and fixed refusals for live operations."""

from copy import deepcopy
from hashlib import sha256
import os
import stat
import sys
from types import SimpleNamespace

import pytest

from aegis_cli import manager_registration as registration
from aegis_core.config import ENV_WORKSPACE, manager_registration_env
from aegis_core.manager import initialize
from aegis_core.manager_policy import ManagerError
from aegis_core.storage import confined_descriptor_supported
from tests.conftest import symlink_or_skip
from tests.helpers_manager import active, manager_root as external_manager_root_fixture, prepare

external_manager_root = external_manager_root_fixture
SCOPES = [("claude", "project"), ("claude", "local"), ("claude", "user"),
          ("codex", "user"), ("codex", "project")]
CODE = "registration_verification_unavailable"
RECOVERY = "Use host-native registration controls after reviewing the current host configuration."
LABEL = "aegis-manager: proposed (unverified)"
PRIOR_RECEIPT = "a" * 32


def make_store():
    if os.name != "posix" or not confined_descriptor_supported():
        pytest.skip("requires the supported descriptor platform")


def deny_io(*args, **kwargs):
    pytest.fail("offline registration attempted to access live state")


class Unreadable:
    __getattribute__ = __str__ = __fspath__ = deny_io


@pytest.fixture
def no_live_io(monkeypatch, tmp_path):
    mounted_homes, queried_homes = {}, []

    class LexicalOS:
        path = SimpleNamespace(isabs=os.path.isabs, normpath=os.path.normpath)
        fsencode = staticmethod(os.fsencode)

        def stat(self, path, *, dir_fd=None, **kwargs):
            if dir_fd is not None or str(path) not in mounted_homes:
                deny_io()
            queried_homes.append(path)
            return mounted_homes[str(path)]

        def __getattr__(self, name):
            return deny_io

    filesystem = LexicalOS()

    class LexicalPath(type(tmp_path)):
        open = lstat = iterdir = readlink = resolve = mkdir = unlink = rename = replace = deny_io

        def stat(self, **kwargs):
            return filesystem.stat(self, **kwargs)

    monkeypatch.setattr(registration, "Path", LexicalPath)
    monkeypatch.setattr(registration, "os", filesystem)
    return mounted_homes, queried_homes


@pytest.fixture
def disposable(tmp_path):
    make_store()
    sample = "ghp_" + "Z" * 36
    root = tmp_path / sample
    root.mkdir()
    project, home = root / "source", root / "host"
    control, audit, backups = root / "control", root / "audit", root / "backups"
    for directory in (project, control, audit, home, backups):
        directory.mkdir(mode=0o700)
    config = root / "manager.json"
    raw = b"manager configuration preserved as supplied"
    config.write_bytes(raw)
    config.chmod(0o600)
    digest = sha256(raw).hexdigest()
    entry = {"command": sys.executable, "args": ["-I", "-m", "aegis_mcp"],
             "env": manager_registration_env(config, digest)}
    return SimpleNamespace(root=root, sample=sample, project=project, home=home, backups=backups, audit=audit,
                           inputs={"registration": {"aegis-manager": entry}, "executable": sys.executable,
                                   "config_path": str(config), "config_digest": digest, "manager": Unreadable(),
                                   "environment": {"HOME": str(home), "CODEX_HOME": str(home),
                                                   "CLAUDE_CONFIG_DIR": str(home)}})


def host(owner, kind, placement):
    host_id = {"claude": "claude-code", "codex": "codex-cli"}[kind]
    return registration.HostScope(host_id, placement, str(owner.home), str(owner.project))


def target(owner, kind, placement):
    if kind == "codex":
        root = owner.home if placement == "user" else owner.project / ".codex"
        return root / "config.toml"
    return owner.project / ".mcp.json" if placement == "project" else owner.home / ".claude.json"


def write(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    path.chmod(0o640)


def inventory(root):
    result = {}
    for path in root.rglob("*"):
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            value = os.readlink(path)
        else:
            value = path.read_bytes() if stat.S_ISREG(info.st_mode) else None
        result[path.relative_to(root)] = (value, info.st_mode, info.st_ino, info.st_mtime_ns, info.st_nlink)
    return result


def stage_host_files(owner, kind, placement, form):
    selected = target(owner, kind, placement)
    write(selected, b"selected host configuration")
    alternate = target(owner, kind, "user" if placement == "project" else "project")
    if form == "symlinked_alternate":
        # Codex user scope has an optional project directory. Other scopes
        # can have an alternate file link under an existing parent.
        if kind == "codex" and placement == "user":
            symlink_or_skip(owner.home, alternate.parent, target_is_directory=True)
        else:
            alternate.parent.mkdir(parents=True, exist_ok=True)
            symlink_or_skip(selected, alternate)
    else:
        write(alternate, b"alternate host configuration")
    if form == "mounted_alias":
        # Represent an external mount spelling and its project-side source.
        # The I/O trap prevents querying either path during registration.
        write(owner.project / "host-settings" / "source", b"project-side host home")
    write(owner.backups / (PRIOR_RECEIPT + ".json"), b"prior receipt bytes")
    write(owner.backups / (PRIOR_RECEIPT + ".started"), b"")
    write(owner.audit / "audit.jsonl", b"manager audit bytes")
    return selected


def call_live(operation, candidate, owner):
    args = {"manager": owner.inputs["manager"], "environment": owner.inputs["environment"]}
    if operation == "inspect":
        return registration.inspect(candidate, **args)
    if operation == "apply":
        return registration.apply(candidate, backup_root=owner.backups, owner_approved=True, **args)
    return registration.rollback(candidate.scope, backup_root=owner.backups,
                                 receipt=PRIOR_RECEIPT, owner_approved=True)


def assert_unavailable(call, *args, **kwargs):
    with pytest.raises(registration.RegistrationError, match=f"^{CODE}$") as refusal:
        call(*args, **kwargs)
    assert refusal.value.code == CODE
    assert refusal.value.recovery == RECOVERY


@pytest.mark.parametrize("kind,placement", SCOPES)
@pytest.mark.parametrize("form", ["plain", "mounted_alias", "symlinked_alternate"])
@pytest.mark.parametrize("operation", ["preview", "inspect", "apply", "rollback"])
def test_offline_candidate_reads_no_host_file_matrix(disposable, no_live_io, kind, placement, form, operation):
    owner = disposable
    selected = stage_host_files(owner, kind, placement, form)
    scope = host(owner, kind, placement)
    mounted_homes, queried_homes = no_live_io
    if form == "mounted_alias":
        mounted_homes[str(owner.home)] = (owner.project / "host-settings").stat()
    before = inventory(owner.root)
    entry = deepcopy(owner.inputs["registration"])
    environment = deepcopy(owner.inputs["environment"])
    for _ in range(2):
        candidate = registration.preview(scope, **owner.inputs)
        if operation == "preview":
            assert candidate.target == selected
            assert candidate.state == "unverified"
            assert candidate.diff == LABEL
            assert not hasattr(candidate, "receipt")
            rendered = candidate.render()
            assert rendered.startswith(f"{scope.host} {placement} ")
            assert rendered.endswith(f"/{selected.name}\n{LABEL}")
            assert "[REDACTED_VCS_TOKEN]" in rendered
            assert owner.sample not in rendered and owner.sample not in repr(candidate)
        else:
            assert_unavailable(call_live, operation, candidate, owner)
    assert owner.inputs["registration"] == entry
    assert owner.inputs["environment"] == environment
    assert not queried_homes
    assert inventory(owner.root) == before


@pytest.mark.parametrize("operation", ["inspect", "apply", "rollback"])
def test_owner_operations_refuse_before_any_io(monkeypatch, no_live_io, operation):
    monkeypatch.setattr(registration, "descriptor_supported", lambda: True)
    unreadable = Unreadable()
    if operation == "inspect":
        assert_unavailable(registration.inspect, unreadable, manager=unreadable, environment=unreadable)
        return
    if operation == "apply":
        call = registration.apply
        args = {"backup_root": unreadable, "manager": unreadable, "environment": unreadable}
    else:
        call = registration.rollback
        args = {"backup_root": unreadable, "receipt": unreadable}
    for approval in (False, None, 1):
        with pytest.raises(ManagerError, match="^owner_approval_required$"):
            call(unreadable, owner_approved=approval, **args)
    assert_unavailable(call, unreadable, owner_approved=True, **args)


@pytest.mark.parametrize("kind,placement", SCOPES)
@pytest.mark.parametrize("defect,code", [
    ("workspace", "conflicting_manager_scope"), ("entry_workspace", "conflicting_manager_scope"),
    ("executable", "registration_mismatch"), ("config_path", "invalid_path"),
    ("digest", "registration_mismatch"), ("arguments", "registration_mismatch"),
    ("long_path", "invalid_path"), ("multiline_digest", "registration_mismatch"),
    ("home_unknown", "host_home_unknown"), ("home_mismatch", "host_home_mismatch"),
    ("environment", "invalid_environment"),
])
def test_binding_refusals_are_stable(disposable, no_live_io, kind, placement, defect, code):
    owner = disposable
    scope = host(owner, kind, placement)
    inputs = owner.inputs
    entry = inputs["registration"]["aegis-manager"]
    if defect == "workspace":
        inputs["environment"][ENV_WORKSPACE] = ""
    elif defect == "entry_workspace":
        entry["env"][ENV_WORKSPACE] = "/other"
    elif defect == "executable":
        entry["command"] = str(owner.home / "different")
    elif defect == "config_path":
        inputs["config_path"] = "relative-config"
    elif defect == "digest":
        inputs["config_digest"] = "0" * 64
    elif defect == "arguments":
        entry["args"].append("--workspace")
    elif defect == "long_path":
        inputs["config_path"] = "/" + "a" * 4096
    elif defect == "multiline_digest":
        inputs["config_digest"] = inputs["config_digest"] + "\n"
    elif defect == "home_unknown":
        inputs["environment"] = {}
    elif defect == "home_mismatch":
        key = "CLAUDE_CONFIG_DIR" if kind == "claude" else "CODEX_HOME"
        inputs["environment"][key] = str(owner.root / "other-home")
    else:
        inputs["environment"] = ()
    before = inventory(owner.root)
    with pytest.raises(ManagerError, match=f"^{code}$"):
        registration.preview(scope, **inputs)
    assert not target(owner, kind, placement).exists()
    assert not list(owner.backups.iterdir())
    assert inventory(owner.root) == before


@pytest.mark.parametrize("kind", ["claude", "codex"])
def test_default_effective_home_is_supported(disposable, no_live_io, kind):
    owner = disposable
    owner.inputs["environment"] = {"HOME": str(owner.home)}
    if kind == "codex":
        owner.home /= ".codex"
    scope = host(owner, kind, "user")
    plan = registration.preview(scope, **owner.inputs)
    assert plan.state == "unverified"
    assert plan.target == target(owner, kind, "user")
    assert not target(owner, kind, "user").exists()


def test_codex_refuses_exact_lexical_scope_collision(disposable, no_live_io):
    owner = disposable
    owner.home = owner.project / ".codex"
    owner.inputs["environment"]["CODEX_HOME"] = str(owner.home)
    with pytest.raises(ManagerError, match="^ambiguous_scope$"):
        registration.preview(host(owner, "codex", "user"), **owner.inputs)


def test_manager_config_cannot_be_selected_as_the_host_target(disposable, no_live_io):
    owner = disposable
    scope = host(owner, "claude", "user")
    path = target(owner, "claude", "user")
    write(path, b"existing manager configuration")
    digest = sha256(path.read_bytes()).hexdigest()
    owner.inputs.update(config_path=str(path), config_digest=digest)
    owner.inputs["registration"]["aegis-manager"]["env"] = manager_registration_env(path, digest)
    with pytest.raises(ManagerError, match="^conflicting_manager_scope$"):
        registration.preview(scope, **owner.inputs)
    assert sha256(path.read_bytes()).hexdigest() == digest


@pytest.mark.parametrize("kind", ["claude", "codex"])
def test_disposable_signed_manager_data_is_preserved(disposable, external_manager_root, kind):
    owner = disposable
    repo = prepare(external_manager_root)
    prepared = initialize(repo["config"], workspace_id="test-manager", control_root=repo["control"],
                          store_root=repo["store"], trusted_signers=repo["signers"])
    service = active(repo)
    owner.project = repo["member"]
    scope = host(owner, kind, "project")
    owner.inputs.update(registration=prepared["registration"], config_path=repo["config"],
                        config_digest=prepared["config_digest"], manager=service)
    original = service.status()["audit_head"]
    original_audit = inventory(repo["store"])
    original_config = repo["config"].read_bytes(), repo["config"].stat().st_mode
    selected = target(owner, kind, "project")
    write(selected, b"existing host settings")
    original_host = selected.read_bytes(), selected.stat().st_mode
    candidate = registration.preview(scope, **owner.inputs)
    assert candidate.state == "unverified"
    for operation in ("inspect", "apply", "rollback"):
        assert_unavailable(call_live, operation, candidate, owner)
    assert service.status()["audit_head"] == original
    assert inventory(repo["store"]) == original_audit
    assert (repo["config"].read_bytes(), repo["config"].stat().st_mode) == original_config
    assert (selected.read_bytes(), selected.stat().st_mode) == original_host
    assert not list(owner.backups.iterdir())


def test_unsupported_descriptor_platform_refuses_before_io(monkeypatch, tmp_path, no_live_io):
    monkeypatch.setattr(registration, "descriptor_supported", lambda: False)
    scope = registration.HostScope("claude-code", "local", tmp_path / "home", tmp_path / "project")
    with pytest.raises(ManagerError, match="^unsupported_platform$"):
        registration.preview(scope, registration={}, executable=sys.executable, config_path=tmp_path / "cfg",
                             config_digest="0" * 64, manager=None, environment={})
    with pytest.raises(ManagerError, match="^unsupported_platform$"):
        registration.inspect(scope, manager=None, environment={})
    with pytest.raises(ManagerError, match="^unsupported_platform$"):
        registration.apply(scope, backup_root=None, owner_approved=True, manager=None, environment={})
    with pytest.raises(ManagerError, match="^unsupported_platform$"):
        registration.rollback(scope, backup_root=None, receipt=None, owner_approved=True)
    assert not list(tmp_path.iterdir())
