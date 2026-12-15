"""Owner approvals share the single-authority message contract."""
import errno
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from aegis_core import manager_config, storage_confined
from aegis_core.manager_policy import ManagerError, canonical, digest
from tests import helpers_humangate as hg
from tests.helpers_manager import GIT_PLACEMENT_NAMES, git, manager_root, missing_traversal_path, unsearchable_manager_alias
from tests.conftest import symlink_or_skip


@pytest.mark.parametrize("operation", ["public_file", "load_config", "initialize"])
def test_config_refuses_missing_parent_traversal(missing_traversal_path, operation):
    with pytest.raises(ManagerError, match="^unsafe_config$"):
        if operation == "initialize":
            manager_config.initialize(missing_traversal_path, workspace_id="placement-test",
                                      control_root=missing_traversal_path, store_root=missing_traversal_path,
                                      trusted_signers=missing_traversal_path)
        else:
            getattr(manager_config, operation)(missing_traversal_path)


@pytest.mark.parametrize("location", ["config", "signer"])
@pytest.mark.parametrize("name", GIT_PLACEMENT_NAMES)
@pytest.mark.parametrize("position", ["final", "intermediate"])
def test_initialize_refuses_git_components_before_creating_anything(manager_root, location, name, position):
    control = manager_root / "control"
    control.mkdir()
    git(control, "init", "-q")
    signers = manager_root / "signers"
    signers.write_bytes(b"public signer fixture\n")
    config = manager_root / "config.json"
    missing = manager_root / "missing"
    reserved = missing / name if position == "final" else missing / name / "file"
    if location == "config":
        config = reserved
    else:
        signers = reserved
    audit = manager_root / "audit"

    refusal = "config_in_repository" if location == "config" else "trust_root_in_repository"
    with pytest.raises(ManagerError, match="^" + refusal + "$"):
        manager_config.initialize(config, workspace_id="placement-test", control_root=control,
                                  store_root=audit, trusted_signers=signers)
    assert not missing.exists()
    assert not config.exists()
    assert not audit.exists()
    assert not (missing / ".git").exists()


@pytest.mark.parametrize("error", [errno.EACCES, errno.ELOOP, errno.ENAMETOOLONG, errno.EIO])
@pytest.mark.parametrize("stage", ["prefix", "marker"])
def test_initialize_metadata_errors_are_unsafe_config(tmp_path, monkeypatch, error, stage):
    from aegis_core import manager_store

    control = tmp_path / "control"
    control.mkdir()
    git(control, "init", "-q")
    signers = tmp_path / "signers"
    signers.write_bytes(b"public signer fixture\n")
    config = tmp_path / "config.json"
    audit = tmp_path / "audit"
    real_os = manager_store.os

    def failing_lstat(path, *args, **kwargs):
        if (stage == "prefix" and Path(path) == config) or (stage == "marker" and Path(path).name == ".git"):
            raise OSError(error, "simulated placement metadata failure")
        return real_os.lstat(path, *args, **kwargs)

    monkeypatch.setattr(manager_store, "os", SimpleNamespace(**{**vars(real_os), "lstat": failing_lstat}))
    with pytest.raises(ManagerError, match="^unsafe_config$"):
        manager_config.initialize(config, workspace_id="placement-test", control_root=control,
                                  store_root=audit, trusted_signers=signers)
    assert not config.exists()
    assert not audit.exists()
    assert not (tmp_path / ".git").exists()


def test_unsearchable_prefix_is_unsafe_config(unsearchable_manager_alias):
    with pytest.raises(ManagerError, match="^unsafe_config$"):
        manager_config.public_file(unsearchable_manager_alias / "signers")
    target = unsearchable_manager_alias.parent.parent / "repo" / "sub"
    assert list(target.iterdir()) == []


def test_config_symlink_loop_is_unsafe(tmp_path):
    loop = tmp_path / "loop"
    symlink_or_skip("loop", loop, target_is_directory=True)
    with pytest.raises(ManagerError, match="^unsafe_config$"):
        manager_config.public_file(loop / "config.json")
    assert list(tmp_path.iterdir()) == [loop]


@pytest.mark.skipif(not storage_confined.descriptor_supported(),
                    reason="requires descriptor-relative no-follow directory opens")
@pytest.mark.parametrize("change", ["stable", "before", "during", "retarget", "link", "leaf_link", "fdopen"])
def test_public_read_binds_parent_and_closes_descriptors(tmp_path, monkeypatch, change):
    root = tmp_path.resolve()
    parent = root / "physical"
    parent.mkdir()
    source = parent / "signers"
    source.write_bytes(b"original")
    spare = root / "spare"
    spare.mkdir()
    (spare / source.name).write_bytes(b"replacement")
    alias = root / "alias"
    symlink_or_skip(parent, alias, target_is_directory=True)
    if change in ("link", "leaf_link"):
        symlink_or_skip(spare if change == "link" else spare / source.name,
                        root / "unused-link", target_is_directory=change == "link")
    real_os = manager_config.os
    opened = []
    leaf_parents = []

    def open_file(name, flags, *args, **kwargs):
        if change in ("before", "link") and not opened:
            parent.rename(root / "displaced")
            replacement = spare if change == "before" else root / "unused-link"
            replacement.rename(parent)
        if Path(name).name == source.name:
            leaf_parents.append(kwargs.get("dir_fd"))
            if change == "leaf_link":
                (root / "unused-link").replace(source)
        fd = real_os.open(name, flags, *args, **kwargs)
        opened.append(fd)
        return fd

    def wrap(fd, *args, **kwargs):
        if change == "fdopen":
            raise OSError(errno.EIO, "simulated stream wrapping failure")
        if change == "during":
            parent.rename(root / "displaced")
            spare.rename(parent)
        if change == "retarget":
            alias.unlink()
            symlink_or_skip(spare, alias, target_is_directory=True)
        return real_os.fdopen(fd, *args, **kwargs)

    monkeypatch.setattr(manager_config, "os", SimpleNamespace(**{
        **vars(real_os), "open": open_file, "fdopen": wrap,
    }))
    try:
        if change == "stable":
            assert manager_config.public_file(alias / source.name) == b"original"
        else:
            reason = "config_unavailable" if change == "fdopen" else "unsafe_config"
            with pytest.raises(ManagerError, match="^" + reason + "$"):
                manager_config.public_file(alias / source.name)
        assert opened
        for descriptor in opened:
            with pytest.raises(OSError) as error:
                real_os.fstat(descriptor)
            assert error.value.errno == errno.EBADF
    finally:
        for descriptor in set(opened):
            try:
                real_os.fstat(descriptor)
            except OSError as error:
                assert error.errno == errno.EBADF
            else:
                real_os.close(descriptor)
    if change in ("stable", "during", "retarget", "leaf_link", "fdopen"):
        [parent_fd] = leaf_parents
        assert parent_fd in opened
    if change in ("before", "link", "during", "retarget", "leaf_link"):
        monkeypatch.setattr(manager_config, "os", real_os)
        assert manager_config.public_file(spare / source.name if spare.exists() else source) == b"replacement"


def test_public_read_refuses_unsupported_non_windows_before_open(tmp_path, monkeypatch):
    source = tmp_path / "signers"
    source.write_bytes(b"original")
    real_os = manager_config.os
    opened = []

    def open_file(*args, **kwargs):
        opened.append(args)
        return real_os.open(*args, **kwargs)

    filesystem = SimpleNamespace(**{
        **vars(real_os), "name": "posix", "supports_dir_fd": set(), "open": open_file,
    })
    monkeypatch.setattr(manager_config, "os", filesystem)
    monkeypatch.setattr(storage_confined, "os", filesystem)
    with pytest.raises(ManagerError, match="^config_unavailable$"):
        manager_config.public_file(source)
    assert opened == []


def test_public_read_keeps_portable_open_on_windows(tmp_path, monkeypatch):
    source = tmp_path.resolve() / "signers"
    source.write_bytes(b"original")
    real_os = manager_config.os
    opened = []

    def open_file(name, flags, **kwargs):
        opened.append((name, kwargs))
        return real_os.open(name, flags, **kwargs)

    monkeypatch.setattr(manager_config, "os", SimpleNamespace(**{
        **vars(real_os), "name": "nt", "open": open_file,
    }))
    assert manager_config.public_file(source) == b"original"
    assert opened == [(str(source), {})]


def test_public_file_closes_descriptor_when_fdopen_fails(tmp_path, monkeypatch):
    config = tmp_path / "config.json"
    config.write_bytes(b"config")
    signers = tmp_path / "signers"
    signers.write_bytes(b"signers")
    real_os = manager_config.os
    failed = []
    closed = []

    def wrap(fd, *args, **kwargs):
        if not failed:
            failed.append(fd)
            assert manager_config.public_file(signers) == b"signers"
            real_os.fstat(fd)
            raise OSError(errno.EIO, "simulated stream wrapping failure")
        return real_os.fdopen(fd, *args, **kwargs)

    def close(fd):
        closed.append(fd)
        real_os.close(fd)

    monkeypatch.setattr(manager_config, "os", SimpleNamespace(**{**vars(real_os), "fdopen": wrap, "close": close}))

    try:
        with pytest.raises(ManagerError, match="^config_unavailable$"):
            manager_config.public_file(config)
        [failed_fd] = failed
        with pytest.raises(OSError) as error:
            real_os.fstat(failed_fd)
        assert error.value.errno == errno.EBADF
        assert closed.count(failed_fd) == 1
    finally:
        if failed and failed[0] not in closed:
            real_os.close(failed[0])

    assert manager_config.public_file(config) == b"config"
    with pytest.raises(ManagerError, match="^config_unavailable$"):
        manager_config.public_file(tmp_path / "missing")


def test_benign_external_symlink_prefix_prepares(manager_root):
    control = manager_root / "control"
    control.mkdir()
    git(control, "init", "-q")
    target = manager_root / "files"
    target.mkdir()
    (target / "signers").write_bytes(b"public signer fixture\n")
    alias = manager_root / "alias"
    symlink_or_skip(target, alias, target_is_directory=True)

    result = manager_config.initialize(alias / "new" / "config.json", workspace_id="placement-test",
                                       control_root=control, store_root=alias / "audit",
                                       trusted_signers=alias / "signers")
    assert result["status"] == "prepared"
    config, _ = manager_config.load_config(alias / "new" / "config.json")
    assert config["store_root"] == str(target / "audit")
    assert (target / "audit" / "audit.jsonl").is_file()


def _ceiling_workspace(tmp_path, monkeypatch, marker):
    outer = tmp_path / "outer"
    outer.mkdir()
    git(outer, "init", "-q")
    if marker == "gitfile":
        metadata = tmp_path / "outer.git"
        (outer / ".git").rename(metadata)
        (outer / ".git").write_text("gitdir: " + str(metadata) + "\n", encoding="utf-8")
    ceiling = outer / "ceiling"
    workspace = ceiling / "workspace"
    workspace.mkdir(parents=True)
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(ceiling))
    return workspace


def _config_file(path, signers, control):
    path.write_text(json.dumps({
        "schema": "aegis.manager-config/v1", "workspace_id": "placement-test",
        "control_root": str(control), "store_root": str(path.parent / "audit"),
        "trusted_signers": str(signers),
        "trusted_signers_digest": hashlib.sha256(signers.read_bytes()).hexdigest(),
    }), encoding="utf-8")
    path.chmod(0o600)


@pytest.mark.skipif(not storage_confined.descriptor_supported(),
                    reason="requires descriptor-relative no-follow directory opens")
@pytest.mark.parametrize(("record", "reason"), [
    ("config", "config_in_repository"), ("signers", "trust_root_in_repository"),
])
def test_load_config_checks_worktree_placement_through_read(manager_root, monkeypatch, record, reason):
    config = manager_root / "registration" / "config.json"
    signers = manager_root / "trust" / "signers"
    for path in (config, signers):
        path.parent.mkdir()
    signers.write_bytes(b"public fixture")
    _config_file(config, signers, manager_root / "control")
    marker = (config if record == "config" else signers).parent / ".git"
    selected = (config if record == "config" else signers).stat()
    real_os = manager_config.os

    def wrap(fd, *args, **kwargs):
        opened = real_os.fstat(fd)
        if (opened.st_dev, opened.st_ino) == (selected.st_dev, selected.st_ino):
            marker.mkdir()
        return real_os.fdopen(fd, *args, **kwargs)

    monkeypatch.setattr(manager_config, "os", SimpleNamespace(**{**vars(real_os), "fdopen": wrap}))
    with pytest.raises(ManagerError, match="^" + reason + "$"):
        manager_config.load_config(config)
    assert marker.is_dir()
    marker.rmdir()
    monkeypatch.setattr(manager_config, "os", real_os)
    result, _ = manager_config.load_config(config)
    assert result["trusted_signers"] == str(signers)


def test_public_file_accepts_the_cap_and_refuses_one_byte_over(tmp_path):
    path = tmp_path / "signers"
    raw = b"x" * 65_536
    path.write_bytes(raw)
    assert manager_config.public_file(path) == raw

    path.write_bytes(raw + b" ")
    with pytest.raises(ManagerError, match="^unsafe_config$"):
        manager_config.public_file(path)


@pytest.mark.parametrize("operation", ["public_file", "load_config", "initialize"])
def test_manager_read_refuses_growth_after_fstat(manager_root, monkeypatch, operation):
    signers = manager_root / "signers"
    signers.write_bytes(b"public signer fixture\n")
    config = manager_root / "registration" / "config.json"
    control = manager_root / "control"
    audit = manager_root / "audit"
    source = signers
    if operation == "load_config":
        config = manager_root / "config.json"
        _config_file(config, signers, control)
        source = config
    elif operation == "initialize":
        control.mkdir()
        git(control, "init", "-q")

    capped = source.read_bytes().ljust(65_536, b" ")
    source.write_bytes(capped)
    real_os = manager_config.os
    checked = []
    closed = []

    def grow_after_fstat(fd):
        info = real_os.fstat(fd)
        if not checked:
            assert info.st_size == len(capped)
            checked.append(fd)
            with source.open("ab") as writer:
                writer.write(b" ")
        return info

    def close(fd):
        real_os.close(fd)
        closed.append(fd)

    def read():
        if operation == "load_config":
            return manager_config.load_config(config)
        if operation == "initialize":
            return manager_config.initialize(config, workspace_id="placement-test", control_root=control,
                                             store_root=audit, trusted_signers=signers)
        return manager_config.public_file(source)

    monkeypatch.setattr(manager_config, "os", SimpleNamespace(**{
        **vars(real_os), "fstat": grow_after_fstat, "close": close,
    }))
    try:
        with pytest.raises(ManagerError, match="^unsafe_config$"):
            read()
        [checked_fd] = checked
        assert closed == [checked_fd]
        with pytest.raises(OSError) as error:
            real_os.fstat(checked_fd)
        assert error.value.errno == errno.EBADF
    finally:
        if checked and checked[0] not in closed:
            real_os.close(checked[0])

    assert source.read_bytes() == capped + b" "
    assert not audit.exists()
    if operation == "initialize":
        assert not config.parent.exists()

    source.write_bytes(capped)
    result = read()
    if operation == "load_config":
        assert result[0]["workspace_id"] == "placement-test"
    elif operation == "initialize":
        assert result["status"] == "prepared"
    else:
        assert result == capped


@pytest.mark.parametrize("marker", ["directory", "gitfile"])
def test_load_config_refuses_repository_hidden_by_ceiling(tmp_path, monkeypatch, marker):
    workspace = _ceiling_workspace(tmp_path, monkeypatch, marker)
    signers = workspace / "signers"
    signers.write_bytes(b"public signer fixture\n")
    path = workspace / "config.json"
    _config_file(path, signers, workspace / "control")

    with pytest.raises(ManagerError, match="^config_in_repository$"):
        manager_config.load_config(path)
    assert not (workspace / "audit").exists()


@pytest.mark.parametrize("marker", ["directory", "gitfile"])
def test_initialize_refuses_repository_hidden_by_ceiling(tmp_path, monkeypatch, marker):
    workspace = _ceiling_workspace(tmp_path, monkeypatch, marker)
    control = workspace / "control"
    control.mkdir()
    git(control, "init", "-q")
    signers = workspace / "signers"
    signers.write_bytes(b"public signer fixture\n")
    path = workspace / "new" / "config.json"

    with pytest.raises(ManagerError, match="^config_in_repository$"):
        manager_config.initialize(path, workspace_id="placement-test", control_root=control,
                                  store_root=workspace / "audit", trusted_signers=signers)
    assert not path.parent.exists()
    assert not (workspace / "audit").exists()


@pytest.mark.parametrize("marker", ["directory", "gitfile"])
def test_load_config_refuses_signer_hidden_by_ceiling(manager_root, tmp_path, monkeypatch, marker):
    workspace = _ceiling_workspace(tmp_path, monkeypatch, marker)
    signers = workspace / "signers"
    signers.write_bytes(b"public signer fixture\n")
    path = manager_root / "config.json"
    _config_file(path, signers, workspace / "control")

    with pytest.raises(ManagerError, match="^trust_root_in_repository$"):
        manager_config.load_config(path)
    assert not (manager_root / "audit").exists()


@pytest.mark.parametrize("marker", ["directory", "gitfile"])
def test_initialize_refuses_signer_hidden_by_ceiling(manager_root, tmp_path, monkeypatch, marker):
    workspace = _ceiling_workspace(tmp_path, monkeypatch, marker)
    control = workspace / "control"
    control.mkdir()
    git(control, "init", "-q")
    signers = workspace / "signers"
    signers.write_bytes(b"public signer fixture\n")
    path = manager_root / "config.json"

    with pytest.raises(ManagerError, match="^trust_root_in_repository$"):
        manager_config.initialize(path, workspace_id="placement-test", control_root=control,
                                  store_root=manager_root / "audit", trusted_signers=signers)
    assert not path.exists()
    assert not (manager_root / "audit").exists()


@pytest.fixture
def owner(tmp_path, monkeypatch):
    if not hg.signing_ok():
        pytest.skip("needs git >= 2.34 and ssh-keygen")
    key, public = hg.keygen(tmp_path / "keys", "owner")
    repo = hg.make_repo(tmp_path)
    for name, value in repo.home.env.items():
        monkeypatch.setenv(name, value)
    signers = tmp_path / "trusted-signers"
    raw = ("owner " + public + "\n").encode("utf-8")
    signers.write_bytes(raw)
    config = {"control_root": str(repo.root), "trusted_signers": str(signers),
              "trusted_signers_digest": hashlib.sha256(raw).hexdigest()}
    return config, repo, key


@pytest.mark.parametrize("extra", [
    "Aegis-Approve: ", "Aegis-Approve-Insight: ", "Aegis-Exempt-Test: ",
    "Aegis-Future: ", "continued ",
])
def test_owner_approval_refuses_other_authority_unknown_lines_and_continuation(owner, extra):
    config, repo, key = owner
    statement = {"purpose": "one owner decision"}
    message = "Owner approval\n\nAegis-Manager-Approve: " + digest(statement) + "\n" + extra + "b" * 64
    commit = repo.commit(message, sign_key=key, allow_empty=True)
    with pytest.raises(ManagerError, match="^invalid_owner_signature$"):
        manager_config.verify_owner(config, statement, {"statement": statement, "commit": commit})


def test_owner_approval_keeps_check_and_signoff_metadata(owner):
    config, repo, key = owner
    statement = {"purpose": "one owner decision"}
    message = ("Owner approval\n\nAegis-Manager-Approve: " + digest(statement) + "\n"
               "Aegis-Check: tree=" + "b" * 40 + " exit=0\nSigned-off-by: Owner <owner@example.invalid>\n")
    commit = repo.commit(message, sign_key=key, allow_empty=True)
    result = manager_config.verify_owner(config, statement, {"statement": statement, "commit": commit})
    assert result["state"] == "owner_signature_verified"


@pytest.mark.parametrize("separator", ["\r", "\u2028"])
def test_owner_approval_does_not_split_or_join_a_multiline_signed_value(owner, separator):
    config, repo, key = owner
    statement = {"purpose": "one owner decision"}
    message = "Owner approval\n\nAegis-Manager-Approve: " + digest(statement) + separator + "continued\n"
    commit = repo.commit(message, sign_key=key, allow_empty=True)
    with pytest.raises(ManagerError, match="^invalid_owner_signature$"):
        manager_config.verify_owner(config, statement, {"statement": statement, "commit": commit})


def test_owner_message_limits_precede_the_owner_regex(owner, monkeypatch):
    config, repo, key = owner
    statement = {"purpose": "one owner decision"}
    message = ("Owner approval\n\nAegis-Manager-Approve: " + digest(statement) + "\n"
               "Signed-off-by:" + " " * 8192 + "\r\n")
    repo.git("-c", "gpg.format=ssh", "-c", "user.signingkey=" + str(key), "commit", "-q", "-S",
             "--allow-empty", "--cleanup=verbatim", "-F", "-", stdin=message)

    class UnreachablePattern:
        def findall(self, *_args):
            pytest.fail("owner regex ran before the message limits")

    monkeypatch.setattr(manager_config, "_OWNER_LINE", UnreachablePattern())
    with pytest.raises(ManagerError, match="^invalid_owner_signature$"):
        manager_config.verify_owner(config, statement, {"statement": statement, "commit": repo.head()})


def _control_dir(root, operation):
    control = root / "control"
    control.mkdir()
    if operation == "initialize":
        git(control, "init", "-q")
    return control


def _private_bytes(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    path.chmod(0o600)


def _placement_config(control, store, signers, payload):
    body = canonical({
        "schema": "aegis.manager-config/v1", "workspace_id": "placement-test",
        "control_root": str(control), "store_root": str(store), "trusted_signers": str(signers),
        "trusted_signers_digest": hashlib.sha256(payload).hexdigest(),
    })
    return body


def _swap_directory_for_symlink(parent, spare):
    parent.rename(parent.with_name(parent.name + "-held"))
    symlink_or_skip(spare, parent, target_is_directory=True)


def _call_config(operation, root, *, config, signers, control, store):
    if operation == "load_config":
        return manager_config.load_config(config)
    if operation == "initialize":
        return manager_config.initialize(config, workspace_id="placement-test", control_root=control,
                                         store_root=store, trusted_signers=signers)
    return manager_config.public_file(config)


@pytest.mark.skipif(not storage_confined.descriptor_supported(),
                    reason="requires descriptor-relative no-follow directory opens")
@pytest.mark.parametrize(("operation", "record"), [
    ("load_config", "config"), ("load_config", "signers"),
    ("initialize", "config"), ("initialize", "signers"),
])
def test_read_refuses_parent_symlink_substituted_between_resolutions(tmp_path, monkeypatch, operation, record):
    root = tmp_path.resolve()
    control = _control_dir(root, operation)
    store = root / "audit"
    payload = b"public signer fixture\n"
    if record == "config":
        held = root / "held-config"
        spare = root / "spare-config"
        signers = root / "trust" / "signers"
        config = held / "config.json"
    else:
        held = root / "held-trust"
        spare = root / "spare-trust"
        signers = held / "signers"
        config = root / "cfg" / "config.json"
    victim = config if record == "config" else signers
    _private_bytes(signers, payload)
    spare.mkdir()
    body = _placement_config(control, store, signers, payload)
    _private_bytes(config, body)
    if record == "config":
        _private_bytes(spare / "config.json", body)
    else:
        _private_bytes(spare / "signers", b"replacement signer fixture\n")
    seen = {"n": 0}
    resolve = manager_config.resolve_placement_path

    def resolve_once(target, *, unsafe_code="unsafe_store"):
        path = Path(os.fspath(target))
        if path == victim or path == victim.parent:
            seen["n"] += 1
            if seen["n"] == 2:
                _swap_directory_for_symlink(victim.parent, spare)
        return resolve(target, unsafe_code=unsafe_code)

    monkeypatch.setattr(manager_config, "resolve_placement_path", resolve_once)
    with pytest.raises(ManagerError, match="^unsafe_config$"):
        _call_config(operation, root, config=config, signers=signers, control=control, store=store)


@pytest.mark.skipif(not storage_confined.descriptor_supported(),
                    reason="requires descriptor-relative no-follow directory opens")
@pytest.mark.parametrize(("operation", "record"), [
    ("load_config", "config"), ("load_config", "signers"),
    ("initialize", "config"), ("initialize", "signers"),
])
def test_read_refuses_alias_retargeted_during_caller_read(tmp_path, monkeypatch, operation, record):
    root = tmp_path.resolve()
    control = _control_dir(root, operation)
    store = root / "audit"
    physical = root / "physical"
    spare = root / "spare"
    physical.mkdir()
    spare.mkdir()
    payload = b"public signer fixture\n"
    _private_bytes(physical / "signers", payload)
    _private_bytes(spare / "signers", b"replacement signer fixture\n")
    alias = root / "alias"
    symlink_or_skip(physical, alias, target_is_directory=True)
    recorded = alias / "signers" if operation == "load_config" else physical / "signers"
    body = _placement_config(control, store, recorded, payload)
    _private_bytes(physical / "config.json", body)
    _private_bytes(spare / "config.json", body)
    config = alias / "config.json"
    signers = alias / "signers"
    victim = physical / ("config.json" if record == "config" else "signers")
    victim_id = victim.stat()
    victim_id = (victim_id.st_dev, victim_id.st_ino)
    real_os = manager_config.os
    retargeted = {"done": False}

    def wrap(fd, *args, **kwargs):
        info = real_os.fstat(fd)
        if not retargeted["done"] and (info.st_dev, info.st_ino) == victim_id:
            retargeted["done"] = True
            alias.unlink()
            symlink_or_skip(spare, alias, target_is_directory=True)
        return real_os.fdopen(fd, *args, **kwargs)

    monkeypatch.setattr(manager_config, "os", SimpleNamespace(**{**vars(real_os), "fdopen": wrap}))
    with pytest.raises(ManagerError, match="^unsafe_config$"):
        _call_config(operation, root, config=config, signers=signers, control=control, store=store)
    assert retargeted["done"]


@pytest.mark.skipif(not storage_confined.descriptor_supported(),
                    reason="requires descriptor-relative no-follow directory opens")
@pytest.mark.parametrize(("operation", "record"), [
    ("public_file", "file"),
    ("load_config", "config"), ("load_config", "signers"),
    ("initialize", "config"), ("initialize", "signers"),
])
@pytest.mark.parametrize("variant", ["parent_swap", "unlink_relink"])
def test_read_refuses_leaf_symlink_whose_parent_changes_around_lstat(
        tmp_path, monkeypatch, operation, record, variant):
    root = tmp_path.resolve()
    control = _control_dir(root, operation)
    store = root / "audit"
    directory = root / "dir"
    spare = root / "spare"
    directory.mkdir()
    spare.mkdir()
    payload = b"public signer fixture\n"
    replacement = b"replacement signer fixture\n"
    _private_bytes(spare / "signers", replacement)
    _private_bytes(spare / "config.json", _placement_config(control, store, spare / "signers", replacement))
    _private_bytes(directory / "plain-signers", payload)
    signer_path = directory / "signers"
    config_path = directory / "config.json"
    if record == "signers":
        _private_bytes(config_path, _placement_config(control, store, signer_path, replacement))
        leaf = signer_path
        leaf_target = spare / "signers"
    elif operation == "public_file":
        leaf = directory / "signers"
        leaf_target = spare / "signers"
        config_path = leaf
    else:
        leaf = config_path
        leaf_target = spare / "config.json"
        _private_bytes(signer_path, payload)
    symlink_or_skip(leaf_target, leaf)
    real_os = manager_config.os
    armed = {"done": False}

    def lstat(target, *args, **kwargs):
        if not armed["done"] and Path(target) == leaf:
            armed["done"] = True
            if variant == "unlink_relink":
                leaf.unlink()
                try:
                    return real_os.lstat(target, *args, **kwargs)
                finally:
                    symlink_or_skip(leaf_target, leaf)
            _swap_directory_for_symlink(directory, spare)
        return real_os.lstat(target, *args, **kwargs)

    monkeypatch.setattr(manager_config, "os", SimpleNamespace(**{**vars(real_os), "lstat": lstat}))
    with pytest.raises(ManagerError, match="^unsafe_config$"):
        if operation == "public_file":
            manager_config.public_file(leaf)
        else:
            _call_config(operation, root, config=config_path, signers=signer_path, control=control, store=store)


_REPOSITORY_CODES = {"config_in_repository", "trust_root_in_repository", "store_in_worktree"}
_BOUND_ENTRIES = ("load_config", "initialize_fresh", "initialize_matching", "verify_owner", "public_file")
_LEAF_ENTRIES = ("load_config", "initialize", "verify_owner", "public_file")


def _stamp_tree(path):
    if not path.exists():
        return ()
    rows = []
    for item in sorted(path.rglob("*")):
        kind = "dir" if item.is_dir() and not item.is_symlink() else "file"
        size = item.stat().st_size if item.is_file() and not item.is_symlink() else 0
        rows.append((str(item.relative_to(path)), kind, size))
    return tuple(rows)


def _count_resolves(victim, call):
    seen = {"n": 0}
    resolve = manager_config.resolve_placement_path

    def resolve_once(target, *, unsafe_code="unsafe_store"):
        path = Path(os.fspath(target))
        if path == victim or path == victim.parent:
            seen["n"] += 1
        return resolve(target, unsafe_code=unsafe_code)

    manager_config.resolve_placement_path = resolve_once
    try:
        try:
            call()
        except ManagerError:
            pass
    finally:
        manager_config.resolve_placement_path = resolve
    return seen["n"]


def _prepare_bound(root, entry, path_kind, substitution):
    control = root / "control"
    control.mkdir()
    git(control, "init", "-q")
    payload = b"public signer fixture\n"
    spare = root / "spare"
    spare.mkdir()
    if substitution == "alias":
        physical = root / "physical"
        physical.mkdir()
        held = root / "alias"
        symlink_or_skip(physical, held, target_is_directory=True)
        recorded = physical
    else:
        held = root / "held"
        held.mkdir()
        recorded = held
    config = held / "config.json"
    signers = held / "signers"
    victim = config if path_kind == "configuration" else signers
    _private_bytes(signers, payload)
    recorded_signers = recorded / "signers" if entry.startswith("initialize") else signers
    body = _placement_config(control, root / "audit", recorded_signers, payload)
    _private_bytes(config, body)
    canary = b"substitute-signer-bytes\n" if path_kind == "signers" else b"substitute-config-bytes\n"
    _private_bytes(spare / victim.name, canary)
    if path_kind == "configuration":
        _private_bytes(spare / "signers", b"substitute-signer-bytes\n")
    else:
        other = _placement_config(control, spare / "audit", spare / victim.name, canary)
        _private_bytes(spare / "config.json", other)
    return {
        "control": control, "store": root / "audit", "config": config, "signers": signers,
        "victim": victim, "parent": held, "spare": spare, "body": body, "canary": canary,
        "payload": payload,
    }


def _hide_leaf(prepared, leaf):
    if leaf == "missing" and prepared["victim"].exists():
        prepared["victim"].unlink()


def _drive_bound(entry, prepared):
    config = prepared["config"]
    signers = prepared["signers"]
    control = prepared["control"]
    store = prepared["store"]
    if entry == "load_config":
        return manager_config.load_config(config)
    if entry == "public_file":
        return manager_config.public_file(prepared["victim"])
    if entry == "verify_owner":
        statement = {"purpose": "bound path"}
        return manager_config.verify_owner(
            {"control_root": str(control), "trusted_signers": str(signers),
             "trusted_signers_digest": hashlib.sha256(prepared["payload"]).hexdigest()},
            statement, {"statement": statement, "commit": "a" * 40})
    return manager_config.initialize(config, workspace_id="placement-test", control_root=control,
                                     store_root=store, trusted_signers=signers)


def _probe_bound(entry, path_kind, leaf):
    import tempfile
    with tempfile.TemporaryDirectory(prefix="aegis-bound-probe-") as raw:
        root = Path(raw).resolve()
        prepared = _prepare_bound(root, entry, path_kind, "parent")
        if entry == "initialize_matching":
            _drive_bound(entry, prepared)
        _hide_leaf(prepared, leaf)

        def call():
            _drive_bound(entry, prepared)

        return _count_resolves(prepared["victim"], call)


def _bound_cases():
    cases = [{"id": "control-stable-alias", "kind": "control-stable-alias"}]
    cases.append({"id": "control-windows-portable", "kind": "control-windows-portable"})
    for entry in _BOUND_ENTRIES:
        cases.append({"id": "control-unsubstituted-" + entry, "kind": "control-unsubstituted", "entry": entry})
    if not storage_confined.descriptor_supported():
        return cases
    for entry in _BOUND_ENTRIES:
        for path_kind in ("configuration", "signers"):
            for leaf in ("present", "missing"):
                count = _probe_bound(entry, path_kind, leaf)
                if count <= 0:
                    continue
                for substitution in ("parent", "alias"):
                    for index in range(count):
                        cases.append({
                            "id": "-".join((entry, path_kind, leaf, substitution, str(index))),
                            "kind": "attack", "entry": entry, "path_kind": path_kind,
                            "leaf": leaf, "substitution": substitution, "index": index,
                        })
    return cases


def _leaf_cases():
    cases = [{"id": "control-stable-alias", "kind": "control-stable-alias"}]
    cases.append({"id": "control-windows-portable", "kind": "control-windows-portable"})
    for entry in _LEAF_ENTRIES:
        cases.append({"id": "control-unsubstituted-" + entry, "kind": "control-unsubstituted", "entry": entry})
    for entry in _LEAF_ENTRIES:
        for target in ("outside", "worktree", "store"):
            for variant in ("plain", "parent_swap", "unlink_relink"):
                cases.append({
                    "id": "-".join((entry, target, variant)),
                    "kind": "attack", "entry": entry, "target": target, "variant": variant,
                })
    return cases


def pytest_generate_tests(metafunc):
    if "bound_case" in metafunc.fixturenames:
        found = _bound_cases()
        metafunc.parametrize("bound_case", found, ids=[item["id"] for item in found])
    if "leaf_case" in metafunc.fixturenames:
        found = _leaf_cases()
        metafunc.parametrize("leaf_case", found, ids=[item["id"] for item in found])


def _run_stable_alias(root):
    control = root / "control"
    control.mkdir()
    git(control, "init", "-q")
    target = root / "files"
    target.mkdir()
    (target / "signers").write_bytes(b"public signer fixture\n")
    (target / "signers").chmod(0o600)
    alias = root / "alias"
    symlink_or_skip(target, alias, target_is_directory=True)
    result = manager_config.initialize(alias / "new" / "config.json", workspace_id="placement-test",
                                       control_root=control, store_root=alias / "audit",
                                       trusted_signers=alias / "signers")
    assert result["status"] == "prepared"
    config, _fingerprint = manager_config.load_config(alias / "new" / "config.json")
    assert config["store_root"] == str(target / "audit")
    assert (target / "audit" / "audit.jsonl").is_file()


def _run_windows_portable(tmp_path, monkeypatch):
    source = tmp_path.resolve() / "signers"
    source.write_bytes(b"original")
    real_os = manager_config.os
    opened = []

    def open_file(name, flags, **kwargs):
        opened.append((name, kwargs))
        return real_os.open(name, flags, **kwargs)

    monkeypatch.setattr(manager_config, "os", SimpleNamespace(**{
        **vars(real_os), "name": "nt", "open": open_file,
    }))
    assert manager_config.public_file(source) == b"original"
    assert opened == [(str(source), {})]


def _run_unsubstituted(root, entry):
    control = root / "control"
    control.mkdir()
    git(control, "init", "-q")
    payload = b"public signer fixture\n"
    signers = root / "trust" / "signers"
    config = root / "cfg" / "config.json"
    _private_bytes(signers, payload)
    body = _placement_config(control, root / "audit", signers, payload)
    if entry == "public_file":
        assert manager_config.public_file(signers) == payload
        return
    if entry == "verify_owner":
        statement = {"purpose": "unsubstituted"}
        with pytest.raises(ManagerError, match="^invalid_owner_signature$"):
            manager_config.verify_owner(
                {"control_root": str(control), "trusted_signers": str(signers),
                 "trusted_signers_digest": hashlib.sha256(payload).hexdigest()},
                statement, {"statement": statement, "commit": "b" * 40})
        return
    _private_bytes(config, body)
    if entry == "load_config":
        loaded, _fingerprint = manager_config.load_config(config)
        assert loaded["trusted_signers"] == str(signers.resolve())
        return
    result = manager_config.initialize(config, workspace_id="placement-test", control_root=control,
                                       store_root=root / "audit", trusted_signers=signers)
    assert result["status"] == "prepared"
    if entry == "initialize_matching":
        config.unlink()
        restored = manager_config.initialize(config, workspace_id="placement-test", control_root=control,
                                             store_root=root / "audit", trusted_signers=signers)
        assert restored["status"] == "prepared"
        assert config.read_bytes() == body


def test_bound_path_is_the_only_authority(tmp_path, monkeypatch, bound_case):
    if bound_case["kind"] == "control-stable-alias":
        _run_stable_alias(tmp_path.resolve())
        return
    if bound_case["kind"] == "control-windows-portable":
        _run_windows_portable(tmp_path, monkeypatch)
        return
    if bound_case["kind"] == "control-unsubstituted":
        _run_unsubstituted(tmp_path.resolve(), bound_case["entry"])
        return
    if not storage_confined.descriptor_supported():
        pytest.skip("requires descriptor-relative no-follow directory opens")
    root = tmp_path.resolve()
    prepared = _prepare_bound(root, bound_case["entry"], bound_case["path_kind"], bound_case["substitution"])
    if bound_case["entry"] == "initialize_matching":
        _drive_bound(bound_case["entry"], prepared)
    _hide_leaf(prepared, bound_case["leaf"])
    victim = prepared["victim"]
    spare = prepared["spare"]
    seen = {"n": 0}
    resolve = manager_config.resolve_placement_path

    def resolve_once(target, *, unsafe_code="unsafe_store"):
        path = Path(os.fspath(target))
        if path == victim or path == victim.parent:
            seen["n"] += 1
            if seen["n"] == bound_case["index"] + 1:
                if bound_case["substitution"] == "alias":
                    prepared["parent"].unlink()
                    symlink_or_skip(spare, prepared["parent"], target_is_directory=True)
                else:
                    _swap_directory_for_symlink(prepared["parent"], spare)
        return resolve(target, unsafe_code=unsafe_code)

    monkeypatch.setattr(manager_config, "resolve_placement_path", resolve_once)
    before = _stamp_tree(spare)
    with pytest.raises(ManagerError, match="^unsafe_config$") as refusal:
        _drive_bound(bound_case["entry"], prepared)
    assert refusal.value.args[0] not in _REPOSITORY_CODES
    assert _stamp_tree(spare) == before
    assert seen["n"] >= bound_case["index"] + 1


def _arm_leaf(monkeypatch, leaf, variant, directory, spare):
    real_os = manager_config.os
    armed = {"done": False}
    target = os.readlink(leaf) if variant == "unlink_relink" else None

    def lstat_restoring(target_path, *args, **kwargs):
        if not armed["done"] and Path(target_path) == leaf and variant == "unlink_relink":
            armed["done"] = True
            leaf.unlink()
            try:
                return real_os.lstat(target_path, *args, **kwargs)
            finally:
                symlink_or_skip(target, leaf, target_is_directory=True)
        if not armed["done"] and Path(target_path) == leaf and variant == "parent_swap":
            armed["done"] = True
            _swap_directory_for_symlink(directory, spare)
        return real_os.lstat(target_path, *args, **kwargs)

    if variant != "plain":
        monkeypatch.setattr(manager_config, "os", SimpleNamespace(**{**vars(real_os), "lstat": lstat_restoring}))
    return armed


def test_leaf_link_never_selects_the_target_parent(tmp_path, monkeypatch, leaf_case):
    if leaf_case["kind"] == "control-stable-alias":
        _run_stable_alias(tmp_path.resolve())
        return
    if leaf_case["kind"] == "control-windows-portable":
        _run_windows_portable(tmp_path, monkeypatch)
        return
    if leaf_case["kind"] == "control-unsubstituted":
        _run_unsubstituted(tmp_path.resolve(), leaf_case["entry"] if leaf_case["entry"] != "initialize"
                          else "initialize_fresh")
        return
    if not storage_confined.descriptor_supported():
        pytest.skip("requires descriptor-relative no-follow directory opens")
    root = tmp_path.resolve()
    control = root / "control"
    control.mkdir()
    git(control, "init", "-q")
    outside = root / "outside"
    outside.mkdir()
    work = root / "work"
    work.mkdir()
    git(work, "init", "-q")
    store = work / "audit-target"
    store.mkdir()
    chosen = {"outside": outside, "worktree": work, "store": store}[leaf_case["target"]]
    payload = b"public signer fixture\n"
    signers = root / "trust" / "signers"
    _private_bytes(signers, payload)
    config = root / "cfg" / "config.json"
    directory = root / "linked"
    directory.mkdir()
    spare = root / "spare"
    spare.mkdir()
    git(spare, "init", "-q")
    leaf_name = "signers" if leaf_case["entry"] == "verify_owner" else "config.json"
    leaf = directory / leaf_name
    symlink_or_skip(chosen, leaf, target_is_directory=True)
    if leaf_case["entry"] != "verify_owner":
        _private_bytes(signers, payload)
        body = _placement_config(control, root / "audit", signers, payload)
        if leaf_name != "config.json":
            _private_bytes(config, body)
    else:
        body = b""
    armed = _arm_leaf(monkeypatch, leaf, leaf_case["variant"], directory, spare)
    code = "unsafe_store" if leaf_case["entry"] == "initialize" and leaf_case["target"] == "store" else "unsafe_config"
    # The store spelling itself is the link when initialize is given that target,
    # so the refusal is the store code. Other links are configuration or signer leaves.
    if leaf_case["entry"] == "initialize" and leaf_case["target"] == "store":
        plain_config = root / "plain" / "config.json"
        _private_bytes(plain_config, _placement_config(control, leaf, signers, payload))
        with pytest.raises(ManagerError, match="^unsafe_store$") as refusal:
            manager_config.initialize(plain_config, workspace_id="placement-test", control_root=control,
                                      store_root=leaf, trusted_signers=signers)
    elif leaf_case["entry"] == "load_config" and leaf_case["target"] == "store":
        _private_bytes(config, _placement_config(control, leaf, signers, payload))
        with pytest.raises(ManagerError, match="^unsafe_store$") as refusal:
            manager_config.load_config(config)
    else:
        with pytest.raises(ManagerError, match="^" + code + "$") as refusal:
            if leaf_case["entry"] == "public_file":
                manager_config.public_file(leaf)
            elif leaf_case["entry"] == "verify_owner":
                statement = {"purpose": "leaf link"}
                manager_config.verify_owner(
                    {"control_root": str(control), "trusted_signers": str(leaf),
                     "trusted_signers_digest": hashlib.sha256(payload).hexdigest()},
                    statement, {"statement": statement, "commit": "c" * 40})
            elif leaf_case["entry"] == "load_config":
                manager_config.load_config(leaf)
            else:
                manager_config.initialize(leaf, workspace_id="placement-test", control_root=control,
                                          store_root=root / "audit", trusted_signers=signers)
    assert refusal.value.args[0] not in _REPOSITORY_CODES
    if leaf_case["variant"] != "plain":
        assert armed["done"]


def test_initialize_disappearing_parent_is_refused(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    control = root / "control"
    control.mkdir()
    git(control, "init", "-q")
    parent = root / "held"
    parent.mkdir()
    payload = b"public signer fixture\n"
    signers = root / "trust" / "signers"
    _private_bytes(signers, payload)
    config = parent / "config.json"
    _private_bytes(config, _placement_config(control, root / "audit", signers, payload))
    real_os = manager_config.os
    seen = {"n": 0}

    def lstat(target, *args, **kwargs):
        if Path(target) == parent:
            seen["n"] += 1
            if seen["n"] == 2:
                raise FileNotFoundError(errno.ENOENT, "parent disappeared")
        return real_os.lstat(target, *args, **kwargs)

    monkeypatch.setattr(manager_config, "os", SimpleNamespace(**{**vars(real_os), "lstat": lstat}))
    with pytest.raises(ManagerError, match="^unsafe_config$"):
        manager_config.initialize(config, workspace_id="placement-test", control_root=control,
                                  store_root=root / "audit", trusted_signers=signers)
    assert not (root / "audit").exists()


@pytest.mark.parametrize("record", ["config", "signers"])
def test_missing_worktree_directory_is_repository_refusal(tmp_path, record):
    root = tmp_path.resolve()
    work = root / "work"
    work.mkdir()
    git(work, "init", "-q")
    control = root / "control"
    control.mkdir()
    git(control, "init", "-q")
    payload = b"public signer fixture\n"
    if record == "config":
        path = work / "missing-dir" / "config.json"
        with pytest.raises(ManagerError, match="^config_in_repository$"):
            manager_config.load_config(path)
        with pytest.raises(ManagerError, match="^config_in_repository$"):
            manager_config.initialize(path, workspace_id="placement-test", control_root=control,
                                      store_root=root / "audit", trusted_signers=root / "signers")
    else:
        signers = work / "missing-dir" / "signers"
        config = root / "config.json"
        _private_bytes(root / "real-signers", payload)
        _private_bytes(config, _placement_config(control, root / "audit", signers, payload))
        with pytest.raises(ManagerError, match="^trust_root_in_repository$"):
            manager_config.load_config(config)
        with pytest.raises(ManagerError, match="^trust_root_in_repository$"):
            manager_config.initialize(root / "fresh.json", workspace_id="placement-test", control_root=control,
                                      store_root=root / "audit", trusted_signers=signers)
    assert not (work / "missing-dir").exists()


def test_missing_parent_outside_worktree_stays_unavailable(tmp_path):
    root = tmp_path.resolve()
    missing = root / "missing-dir" / "config.json"
    with pytest.raises(ManagerError, match="^config_unavailable$"):
        manager_config.public_file(missing)
    with pytest.raises(ManagerError, match="^config_unavailable$"):
        manager_config.load_config(missing)
    assert not missing.parent.exists()


@pytest.mark.parametrize("error", [errno.EACCES, errno.EIO])
def test_ancestor_metadata_errors_are_unsafe_config(tmp_path, monkeypatch, error):
    root = tmp_path.resolve()
    control = root / "control"
    control.mkdir()
    git(control, "init", "-q")
    payload = b"public signer fixture\n"
    signers = root / "signers"
    _private_bytes(signers, payload)
    config = root / "config.json"
    _private_bytes(config, _placement_config(control, root / "audit", signers, payload))
    real_os = manager_config.os
    blocked = config.parent.parent

    def lstat(target, *args, **kwargs):
        if Path(target) == blocked:
            raise OSError(error, "ancestor metadata refused")
        return real_os.lstat(target, *args, **kwargs)

    monkeypatch.setattr(manager_config, "os", SimpleNamespace(**{**vars(real_os), "lstat": lstat}))
    with pytest.raises(ManagerError, match="^unsafe_config$"):
        manager_config.load_config(config)
    with pytest.raises(ManagerError, match="^unsafe_config$"):
        manager_config.public_file(signers)


@pytest.mark.parametrize("shape", ["nul", "root"])
@pytest.mark.parametrize("entry", ["public_file", "load_config", "initialize_config", "initialize_signers"])
def test_leaf_spelling_rejects_nul_and_root(tmp_path, shape, entry):
    root = tmp_path.resolve()
    bad = "/" if shape == "root" else str(root / "bad\x00leaf")
    payload = b"public signer fixture\n"
    signers = root / "signers"
    _private_bytes(signers, payload)
    control = root / "control"
    control.mkdir()
    git(control, "init", "-q")
    config = root / "config.json"
    _private_bytes(config, _placement_config(control, root / "audit", signers, payload))
    with pytest.raises(ManagerError, match="^unsafe_config$"):
        if entry == "public_file":
            manager_config.public_file(bad)
        elif entry == "load_config":
            manager_config.load_config(bad)
        elif entry == "initialize_config":
            manager_config.initialize(bad, workspace_id="placement-test", control_root=control,
                                      store_root=root / "audit", trusted_signers=signers)
        else:
            manager_config.initialize(config, workspace_id="placement-test", control_root=control,
                                      store_root=root / "audit", trusted_signers=bad)
