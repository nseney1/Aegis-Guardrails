"""Inbox nudge polling and subscription parsing, guarded where descriptors are needed."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import sys

import pytest

from tests.integration.test_hierarchy_mailbox import ROOT, invoke


@contextmanager
def _standalone_tools_path():
    previous_path = sys.path[:]
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        yield
    finally:
        sys.path[:] = previous_path


@pytest.fixture(autouse=True)
def tools_import_path():
    """Expose the standalone tools for this test and restore the import path."""
    with _standalone_tools_path():
        yield


@pytest.fixture
def polling_mailbox(tmp_path):
    root = tmp_path.resolve() / "mailbox"
    invoke(root, "init", {"schema": "aegis.hierarchy-pilot/v1", "writer_limit": 3, "counterparts": [],
                          "endpoints": {"a/" + role: {} for role in ("front-door", "root", "router", "orchestrator")}})
    return root


@pytest.mark.parametrize("change", ["mail", "none", "removed", "stop"])
def test_nudge_wait_is_stat_only_and_bounded(polling_mailbox, monkeypatch, change):
    from types import SimpleNamespace
    import hierarchy_loop_subscriptions as helper
    now, sleeps, stopped, changed = [0.0], [], [False], [False]

    def sleep(seconds):
        now[0] += seconds
        sleeps.append(seconds)
        if now[0] >= 1 and change == "mail" and not changed[0]:
            (polling_mailbox / "a" / "root" / "test-new.md").touch()
            changed[0] = True
        elif now[0] >= 1 and change == "removed" and not changed[0]:
            (polling_mailbox / "a" / "root").rename(polling_mailbox / "a" / "root-old")
            changed[0] = True
        elif change == "stop":
            stopped[0] = True

    clock = SimpleNamespace(monotonic=lambda: now[0], sleep=sleep)
    monkeypatch.setattr("hierarchy_loop_subscriptions.time", clock)
    with helper.InboxNudge([polling_mailbox]) as watcher:
        def unexpected_open(*args, **kwargs):
            pytest.fail("nudge wait must use stat calls only")
        monkeypatch.setattr("hierarchy_loop_subscriptions.os", SimpleNamespace(**{**vars(os), "open": unexpected_open}))
        watcher.wait(30, 2, lambda: stopped[0])
    assert now[0] == (30 if change == "none" else 2 if change in {"mail", "removed"} else 0.2)
    assert sleeps and max(sleeps) <= 0.2


@pytest.mark.parametrize("failed", [False, True])
def test_nudge_closes_all_descriptors_on_success_and_partial_open_failure(polling_mailbox, monkeypatch, failed):
    import errno
    from types import SimpleNamespace
    import hierarchy_loop_subscriptions as helper
    if not helper.read_supported():
        pytest.skip("descriptor confinement unavailable")
    opened = []

    def open_directory(*args, **kwargs):
        if failed and len(opened) == 3:
            raise OSError(errno.EMFILE, "test-owned descriptor refusal")
        descriptor = os.open(*args, **kwargs)
        opened.append(descriptor)
        return descriptor

    monkeypatch.setattr("hierarchy_loop_subscriptions.os", SimpleNamespace(**{**vars(os), "open": open_directory}))
    if failed:
        with pytest.raises(OSError) as caught:
            helper.InboxNudge([polling_mailbox])
        assert caught.value.errno == errno.EMFILE
    else:
        with helper.InboxNudge([polling_mailbox]):
            assert opened
    for descriptor in opened:
        with pytest.raises(OSError) as caught:
            os.fstat(descriptor)
        assert caught.value.errno == errno.EBADF


def test_r2_nudge_shares_ancestor_descriptors(polling_mailbox):
    import hierarchy_loop_subscriptions as helper
    if not helper.read_supported():
        pytest.skip("descriptor confinement unavailable")
    with helper.InboxNudge([polling_mailbox]) as watcher:
        identities = [(os.fstat(fd).st_dev, os.fstat(fd).st_ino) for fd in watcher.descriptors]
        assert len(identities) == len(set(identities))


@pytest.mark.parametrize("change", [False, True])
def test_r2_nudge_portable_stat_polling(polling_mailbox, monkeypatch, change):
    from types import SimpleNamespace
    import hierarchy_loop_subscriptions as helper
    now = [0.0]

    def sleep(seconds):
        now[0] += seconds
        if change and now[0] >= 1:
            (polling_mailbox / "a" / "root" / "new.md").touch()

    monkeypatch.setattr("hierarchy_loop_subscriptions.read_supported", lambda: False)
    monkeypatch.setattr("hierarchy_loop_subscriptions.time", SimpleNamespace(monotonic=lambda: now[0], sleep=sleep))
    args = SimpleNamespace(subscriptions=None, nudge_seconds="2", interval=5)
    helper.configure(args)
    with helper.InboxNudge([polling_mailbox]) as watcher:
        watcher.wait(5, args.nudge_seconds, lambda: False)
    assert now[0] == (2 if change else 5)


def test_r2_nudge_unsupported_is_typed_and_recoverable(polling_mailbox, monkeypatch):
    from types import SimpleNamespace
    import hierarchy_loop_subscriptions as helper
    monkeypatch.setattr("hierarchy_loop_subscriptions.active_mailboxes", lambda _: [{"mailbox_root": str(polling_mailbox)}])
    monkeypatch.setattr("hierarchy_loop_subscriptions.read_supported", lambda: False)
    monkeypatch.setattr("hierarchy_loop_subscriptions.path_polling_supported", lambda: False)
    watcher, error = helper.prepare_nudge(SimpleNamespace(store="unused"))
    assert watcher is None and error.code == "NUDGE_UNSUPPORTED"
    assert str(error) == "nudge metadata polling unavailable"
    monkeypatch.setattr("hierarchy_loop_subscriptions.path_polling_supported", lambda: True)
    watcher, error = helper.prepare_nudge(SimpleNamespace(store="unused"))
    assert error is None
    watcher.close()


def test_r2_nudge_unavailable_store_is_typed(tmp_path, monkeypatch):
    from types import SimpleNamespace
    import hierarchy_loop_subscriptions as helper
    monkeypatch.setattr("hierarchy_loop_subscriptions.supported", lambda: False)
    watcher, error = helper.prepare_nudge(SimpleNamespace(store=tmp_path / "missing-store"))
    assert watcher is None and error.code == "NUDGE_IO"
    assert str(error) == "nudge metadata I/O refused"


def test_r2_nudge_budget_exhaustion_is_typed_and_recoverable(polling_mailbox, monkeypatch):
    from types import SimpleNamespace
    import hierarchy_loop_subscriptions as helper
    if not helper.read_supported():
        pytest.skip("descriptor confinement unavailable")
    monkeypatch.setattr("hierarchy_loop_subscriptions.active_mailboxes", lambda _: [{"mailbox_root": str(polling_mailbox)}])
    monkeypatch.setattr("hierarchy_loop_subscriptions.descriptor_capacity", lambda: 0)
    watcher, error = helper.prepare_nudge(SimpleNamespace(store="unused"))
    assert watcher is None and error.code == "NUDGE_LIMIT"
    monkeypatch.setattr("hierarchy_loop_subscriptions.descriptor_capacity", lambda: 64)
    watcher, error = helper.prepare_nudge(SimpleNamespace(store="unused"))
    assert error is None
    watcher.close()


def test_r4_discovery_without_o_path_uses_store_portable_reader(tmp_path, polling_mailbox, monkeypatch):
    from types import SimpleNamespace
    import hierarchy_loop_subscriptions as helper
    from tests.integration.test_hierarchy_workspace import Workspace
    workspace = Workspace(tmp_path)
    workspace.run("init", {"writer_limit": 3, "heavy_limit": 3})
    workspace.register("a", mailbox_root=str(polling_mailbox), delivery_dir=str(tmp_path / "delivery"))
    portable_os = SimpleNamespace(**{**vars(os)})
    if hasattr(portable_os, "O_PATH"):
        del portable_os.O_PATH
    monkeypatch.setattr("hierarchy_loop_subscriptions.os", portable_os)
    monkeypatch.setattr("hierarchy_workspace.os", portable_os)
    monkeypatch.setattr("hierarchy_loop_subscriptions.read_supported", lambda: False)
    assert [row["id"] for row in helper.active_mailboxes(workspace.store)] == ["a"]
    watcher, error = helper.prepare_nudge(SimpleNamespace(store=workspace.store))
    assert error is None
    with watcher:
        assert not watcher.descriptors


@pytest.mark.parametrize("reason", ["EMFILE", "ENFILE", "EACCES"])
def test_r4_descriptor_capacity_maps_exhaustion_and_preserves_other_refusals(monkeypatch, reason):
    import errno
    from types import SimpleNamespace
    import hierarchy_loop_subscriptions as helper
    pytest.importorskip("resource", reason="descriptor limits require POSIX resource support")

    def unavailable(*args, **kwargs):
        raise OSError(getattr(errno, reason), "secret=never-echo")

    monkeypatch.setattr("hierarchy_loop_subscriptions.os", SimpleNamespace(**{**vars(os), "scandir": unavailable}))
    with pytest.raises(helper.NudgeError) as caught:
        helper.descriptor_capacity()
    assert caught.value.code == ("NUDGE_UNSUPPORTED" if reason == "EACCES" else "NUDGE_LIMIT")
    assert "secret" not in str(caught.value)
    monkeypatch.setattr("hierarchy_loop_subscriptions.os", os)
    assert 0 <= helper.descriptor_capacity() <= helper.MAX_NUDGE_DESCRIPTORS


@pytest.mark.parametrize("reason", ["EMFILE", "ENFILE", "EIO"])
def test_r4_nudge_open_failure_is_typed_closes_descriptors_and_recovers(polling_mailbox, monkeypatch, reason):
    import errno
    from types import SimpleNamespace
    import hierarchy_loop_subscriptions as helper
    if not helper.read_supported():
        pytest.skip("descriptor confinement unavailable")
    opened = []

    def open_directory(*args, **kwargs):
        if len(opened) == 3:
            raise OSError(getattr(errno, reason), "secret=never-echo")
        descriptor = os.open(*args, **kwargs)
        opened.append(descriptor)
        return descriptor

    monkeypatch.setattr("hierarchy_loop_subscriptions.active_mailboxes", lambda _: [{"mailbox_root": str(polling_mailbox)}])
    monkeypatch.setattr("hierarchy_loop_subscriptions.os", SimpleNamespace(**{**vars(os), "open": open_directory}))
    args = SimpleNamespace(store="unused")
    watcher, error = helper.prepare_nudge(args)
    assert watcher is None and error.code == ("NUDGE_IO" if reason == "EIO" else "NUDGE_LIMIT")
    assert "secret" not in str(error)
    for descriptor in opened:
        with pytest.raises(OSError) as caught:
            os.fstat(descriptor)
        assert caught.value.errno == errno.EBADF
    monkeypatch.setattr("hierarchy_loop_subscriptions.os", os)
    watcher, error = helper.prepare_nudge(args)
    assert error is None
    watcher.close()


@pytest.mark.parametrize("reader", ["descriptor", "portable"])
@pytest.mark.parametrize("stage", ["registry", "directory", "enumeration", "file", "watcher"])
@pytest.mark.parametrize("reason", ["EMFILE", "ENFILE", "EIO"])
def test_r4b_real_registry_nudge_exhaustion_recovers(tmp_path, polling_mailbox, monkeypatch, reader, stage, reason):
    from concurrent.futures import ThreadPoolExecutor
    import errno
    from types import SimpleNamespace
    import hierarchy_loop_subscriptions as helper
    import hierarchy_workspace as registry
    from tests.integration.test_hierarchy_workspace import Workspace
    if reader == "descriptor" and not registry._memo_supported():
        pytest.skip("descriptor registry replay unavailable")
    if stage == "watcher" and not helper.read_supported():
        pytest.skip("descriptor watcher unavailable")
    workspace = Workspace(tmp_path)
    workspace.run("init", {"writer_limit": 3, "heavy_limit": 3})
    workspace.register("a", mailbox_root=str(polling_mailbox), delivery_dir=str(tmp_path / "delivery"))
    events = workspace.store / "events"
    enabled, hits, opened, watcher_opened = [True], [], [], []

    def refuse(at):
        if enabled[0] and stage == at:
            hits.append(at)
            raise OSError(getattr(errno, reason), "secret=never-echo")

    class RegistryPath(type(polling_mailbox)):
        def stat(self, *args, **kwargs):
            if self == events and kwargs.get("follow_symlinks", True):
                refuse("registry")
            return super().stat(*args, **kwargs)

        def iterdir(self):
            if self == events:
                refuse("directory")
            for path in super().iterdir():
                if self == events:
                    refuse("enumeration")
                yield path

        def open(self, *args, **kwargs):
            if self.parent == events:
                refuse("file")
            stream = super().open(*args, **kwargs)
            opened.append(stream.fileno())
            return stream

    def registry_open(path, *args, **kwargs):
        if path == "events":
            refuse("directory")
        elif str(path).endswith(".json"):
            refuse("file")
        descriptor = os.open(path, *args, **kwargs)
        opened.append(descriptor)
        return descriptor

    def registry_scandir(path):
        refuse("enumeration")
        return os.scandir(path)

    def watcher_open(*args, **kwargs):
        if len(watcher_opened) >= 3:
            refuse("watcher")
        descriptor = os.open(*args, **kwargs)
        opened.append(descriptor)
        watcher_opened.append(descriptor)
        return descriptor

    monkeypatch.setattr("hierarchy_mailbox.Path", RegistryPath)
    monkeypatch.setattr("hierarchy_workspace._memo_supported", lambda: reader == "descriptor")
    monkeypatch.setattr("hierarchy_workspace.os", SimpleNamespace(**{**vars(os), "open": registry_open,
                                                                  "scandir": registry_scandir}))
    monkeypatch.setattr("hierarchy_loop_subscriptions.os", SimpleNamespace(**{**vars(os), "open": watcher_open}))
    if stage != "watcher":
        monkeypatch.setattr("hierarchy_loop_subscriptions.read_supported", lambda: False)
    args = SimpleNamespace(store=workspace.store)

    def refused(_):
        watcher, error = helper.prepare_nudge(args)
        assert watcher is None and error.code == ("NUDGE_IO" if reason == "EIO" else "NUDGE_LIMIT")
        assert str(error) == ("nudge metadata I/O refused" if reason == "EIO"
                              else "nudge descriptor or metadata budget exhausted")

    refused(None)
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(refused, range(2)))
    assert hits == [stage] * 3
    for descriptor in set(opened):
        with pytest.raises(OSError) as caught:
            os.fstat(descriptor)
        assert caught.value.errno == errno.EBADF
    enabled[0] = False
    watcher, error = helper.prepare_nudge(args)
    assert error is None
    with watcher:
        assert watcher.snapshot() == watcher.baseline
    for descriptor in set(opened):
        with pytest.raises(OSError) as caught:
            os.fstat(descriptor)
        assert caught.value.errno == errno.EBADF


@pytest.mark.parametrize("links", ["cause", "context", "branched", "cycle", "cycle_without_exhaustion"])
@pytest.mark.parametrize("reason", ["EMFILE", "ENFILE", "EIO"])
def test_r4b_registry_refusal_chain_is_classified_before_io(tmp_path, polling_mailbox, monkeypatch, links, reason):
    import errno
    from types import SimpleNamespace
    import hierarchy_loop_subscriptions as helper
    from tests.integration.test_hierarchy_workspace import Workspace
    workspace = Workspace(tmp_path)
    workspace.run("init", {"writer_limit": 3, "heavy_limit": 3})
    workspace.register("a", mailbox_root=str(polling_mailbox), delivery_dir=str(tmp_path / "delivery"))
    enabled, hits = [True], []
    wrapper = OSError(errno.EIO, "secret=wrapped")
    failure = OSError(getattr(errno, reason), "secret=never-echo")
    if links == "cause":
        wrapper.__cause__ = failure
    elif links == "context":
        wrapper.__context__ = failure
    else:
        wrapper.__cause__ = ValueError("unrelated branch")
        if links != "cycle_without_exhaustion":
            wrapper.__context__ = failure
        if links in {"cycle", "cycle_without_exhaustion"}:
            wrapper.__cause__.__context__ = wrapper

    class RegistryPath(type(polling_mailbox)):
        def stat(self, *args, **kwargs):
            if self == workspace.store / "events" and kwargs.get("follow_symlinks", True) and enabled[0]:
                hits.append(True)
                raise wrapper from wrapper.__cause__
            return super().stat(*args, **kwargs)

    monkeypatch.setattr("hierarchy_mailbox.Path", RegistryPath)
    monkeypatch.setattr("hierarchy_loop_subscriptions.read_supported", lambda: False)
    for _ in range(2):
        watcher, error = helper.prepare_nudge(SimpleNamespace(store=workspace.store))
        assert watcher is None
        assert error.code == ("NUDGE_LIMIT" if reason != "EIO" and links != "cycle_without_exhaustion" else "NUDGE_IO")
        assert "secret" not in str(error)
    assert len(hits) == 2
    enabled[0] = False
    watcher, error = helper.prepare_nudge(SimpleNamespace(store=workspace.store))
    assert error is None
    watcher.close()


def test_read_capabilities_select_descriptor_polling_without_publisher_writes(polling_mailbox, monkeypatch):
    import errno
    import hierarchy_loop_subscriptions as helper
    if not helper.read_supported():
        pytest.skip("read descriptor polling unavailable")
    monkeypatch.setattr("hierarchy_loop_subscriptions.supported", lambda: False)
    with helper.InboxNudge([polling_mailbox]) as watcher:
        assert watcher.confined is True and watcher.descriptors
        opened = list(watcher.descriptors)
    for descriptor in opened:
        with pytest.raises(OSError) as caught:
            os.fstat(descriptor)
        assert caught.value.errno == errno.EBADF


def test_read_capability_probe_refuses_or_uses_portable_polling(polling_mailbox, monkeypatch):
    from types import SimpleNamespace
    import hierarchy_loop_subscriptions as helper
    monkeypatch.setattr("hierarchy_loop_subscriptions.read_supported", lambda: False)
    monkeypatch.setattr("hierarchy_loop_subscriptions.active_mailboxes", lambda _: [{"mailbox_root": str(polling_mailbox)}])
    monkeypatch.setattr("hierarchy_loop_subscriptions.path_polling_supported", lambda: False)
    watcher, error = helper.prepare_nudge(SimpleNamespace(store="unused"))
    assert watcher is None and error.code == "NUDGE_UNSUPPORTED"
    assert str(error) == "nudge metadata polling unavailable"
    monkeypatch.setattr("hierarchy_loop_subscriptions.path_polling_supported", lambda: True)
    watcher, error = helper.prepare_nudge(SimpleNamespace(store="unused"))
    assert error is None and watcher is not None and watcher.confined is False and not watcher.descriptors
    watcher.close()


def test_loop_module_keeps_subscription_status_out_of_the_pass_body():
    source = (ROOT / "tools" / "hierarchy_loop.py").read_text(encoding="utf-8")
    assert "subscriptions_sha256" not in source
    assert len(source.splitlines()) < 960


class _NotifyWork:
    def __init__(self):
        self.holds, self.steps = [], []
        self.subscription_suppressed = []
        self.subscription_suppressed_complete = False

    def hold(self, step, kind, why, act, **where):
        self.holds.append({"step": step, "kind": kind, "detail": why, "act": act, **where})


def _bound_initiative(root, prefix):
    endpoints = {prefix + "/" + role: {} for role in ("front-door", "root", "router", "orchestrator")}
    invoke(root, "init", {"schema": "aegis.hierarchy-pilot/v1", "endpoints": endpoints,
                          "counterparts": [], "writer_limit": 3})
    for endpoint in endpoints:
        invoke(root, "bind", {"endpoint": endpoint, "host": "host-one", "session": endpoint,
                              "expected_generation": 0})
    return root


@pytest.fixture(scope="module")
def initiative_templates(tmp_path_factory):
    with _standalone_tools_path():
        import hierarchy_loop_subscriptions as helper
    if not helper.supported():
        return None
    base = tmp_path_factory.mktemp("initiative-templates")
    return {prefix: _bound_initiative(base / prefix, prefix) for prefix in ("a", "b", "c")}


def _copy_initiatives(tmp_path, templates):
    if templates is None:
        pytest.skip("subscription descriptor operations unavailable")
    parent = tmp_path / "mail"
    parent.mkdir()
    roots = {}
    for prefix, template in templates.items():
        root = parent / prefix
        shutil.copytree(template, root)
        roots[prefix] = root
    return parent, roots


def _subscription_config(path):
    path.write_text(json.dumps({"schema": "aegis.team-subscriptions/v1", "subscriptions": [
        {"subscriber": "a/root", "match": [{"type": "info", "from": "a/orchestrator"}],
         "budget": {"notices_per_hour": 6}},
        {"subscriber": "b/root", "match": [{"type": "info", "from": "b/orchestrator"}],
         "budget": {"notices_per_hour": 6}},
    ]}), encoding="utf-8")
    return path


def _registered_workspace(tmp_path, roots):
    from tests.integration.test_hierarchy_workspace import Workspace
    workspace = Workspace(tmp_path)
    workspace.run("init", {"writer_limit": 3, "heavy_limit": 3})
    for number, prefix in enumerate(("a", "b", "c")):
        delivery = tmp_path / "delivery" / prefix
        delivery.mkdir(parents=True)
        workspace.register(prefix, priority=10 + number, mailbox_root=str(roots[prefix]),
                           delivery_dir=str(delivery))
    workspace.run("update", {"initiative": "c", "source": "owner", "state": "paused"})
    return workspace


def _publish_info(root, prefix, identifier):
    from tests.integration.test_hierarchy_mailbox import message
    import hierarchy_mailbox as hm
    with hm.writer_lock(root):
        return hm.Mailbox(root).publish(message(prefix + "/orchestrator", prefix + "/root", identifier=identifier))


def _assert_one_parse(counts):
    assert sorted(name for label, name in counts if label == "loop") == ["a", "b", "c"]
    assert [item for item in counts if item[0] == "notify"] == []


def _install_parse_counters(monkeypatch):
    from threading import Lock, get_ident
    import hierarchy_loop_subscriptions as helper
    import hierarchy_subscriptions as subscriptions
    grouped, guard = {}, Lock()

    def wrap(label, original):
        def constructed(root):
            with guard:
                grouped.setdefault(get_ident(), []).append((label, Path(root).name))
            return original(root)
        return constructed

    monkeypatch.setattr("hierarchy_loop_subscriptions.Mailbox", wrap("loop", helper.Mailbox))
    monkeypatch.setattr("hierarchy_subscriptions.hm.Mailbox", wrap("notify", subscriptions.hm.Mailbox))
    return grouped


def test_pass_parses_each_mailbox_once_and_skips_seen_references(tmp_path, initiative_templates, monkeypatch):
    import hierarchy_loop_subscriptions as helper
    parent, roots = _copy_initiatives(tmp_path, initiative_templates)
    for name in ("seen0", "seen1", "seen2"):
        _publish_info(roots["a"], "a", name)
    workspace = _registered_workspace(tmp_path, roots)
    config = _subscription_config(tmp_path / "subscriptions.json")
    runner = helper.LoopSubscriptions(workspace.store, str(config))
    import hierarchy_subscriptions as subscriptions
    referenced = []
    real_build = subscriptions._reference_from_verified

    def build(record, digest):
        referenced.append(record["message"]["message_id"])
        return real_build(record, digest)

    monkeypatch.setattr("hierarchy_subscriptions._reference_from_verified", build)
    grouped = _install_parse_counters(monkeypatch)
    for expected_refs, published in (({"seen0", "seen1", "seen2"}, 1), (set(), 0)):
        grouped.clear()
        referenced.clear()
        work = _NotifyWork()
        runner.run(work)
        assert work.holds == []
        _assert_one_parse(next(iter(grouped.values())))
        assert set(referenced) == expected_refs
        assert work.steps[-1]["published"] == published
        assert work.steps[-1]["complete"] is True
    assert not (parent / "subscriptions").is_symlink()


def _holds(work):
    return sorted((row["kind"], row.get("initiative"), row["detail"]) for row in work.holds)


def test_manifest_parse_failure_is_path_hold_and_retries(tmp_path, initiative_templates, monkeypatch):
    import hierarchy_loop_subscriptions as helper
    parent, roots = _copy_initiatives(tmp_path, initiative_templates)
    _publish_info(roots["a"], "a", "waiting")
    workspace = _registered_workspace(tmp_path, roots)
    config = _subscription_config(tmp_path / "subscriptions.json")
    runner = helper.LoopSubscriptions(workspace.store, str(config))
    manifest = roots["c"] / "manifest.json"
    original = manifest.read_bytes()
    manifest.write_text("{", encoding="utf-8")
    before = {path.relative_to(parent): path.read_bytes() for path in parent.rglob("*") if path.is_file()}
    grouped = _install_parse_counters(monkeypatch)
    failed = _NotifyWork()
    runner.run(failed)
    assert {path.relative_to(parent): path.read_bytes() for path in parent.rglob("*") if path.is_file()} == before
    assert not (parent / "subscriptions").exists()
    assert sorted((row["kind"], row.get("initiative")) for row in failed.holds) == [
        ("SUBSCRIPTIONS_PATH", "a"), ("SUBSCRIPTIONS_PATH", "b")]
    assert [row["detail"] for row in sorted(failed.holds, key=lambda row: row["initiative"])] == [
        "invalid subscription path", "invalid subscription path"]
    assert failed.steps[-1]["state"] == "hold" and failed.steps[-1]["published"] is None
    _assert_one_parse(next(iter(grouped.values())))
    grouped.clear()
    retried = _NotifyWork()
    runner.run(retried)
    assert sorted((row["kind"], row.get("initiative")) for row in retried.holds) == [
        ("SUBSCRIPTIONS_PATH", "a"), ("SUBSCRIPTIONS_PATH", "b")]
    assert not (parent / "subscriptions").exists()
    _assert_one_parse(next(iter(grouped.values())))
    manifest.write_bytes(original)
    grouped.clear()
    recovered = _NotifyWork()
    runner.run(recovered)
    assert recovered.holds == []
    assert recovered.steps[-1]["state"] == "ok" and recovered.steps[-1]["published"] == 1
    _assert_one_parse(next(iter(grouped.values())))


def test_malformed_active_manifest_keeps_each_caller_code_and_parses_once(tmp_path, initiative_templates, monkeypatch):
    import hierarchy_loop_subscriptions as helper
    parent, roots = _copy_initiatives(tmp_path, initiative_templates)
    _publish_info(roots["b"], "b", "waiting")
    workspace = _registered_workspace(tmp_path, roots)
    config = _subscription_config(tmp_path / "subscriptions.json")
    runner = helper.LoopSubscriptions(workspace.store, str(config))
    manifest = roots["a"] / "manifest.json"
    original = manifest.read_bytes()
    manifest.write_text("{", encoding="utf-8")
    before = {path.relative_to(parent): path.read_bytes() for path in parent.rglob("*") if path.is_file()}
    grouped = _install_parse_counters(monkeypatch)
    failed = _NotifyWork()
    runner.run(failed)
    assert {path.relative_to(parent): path.read_bytes() for path in parent.rglob("*") if path.is_file()} == before
    assert not (parent / "subscriptions").exists()
    assert _holds(failed) == [
        ("SUBSCRIPTIONS_MAILBOX", "a", "subscription mailbox refused"),
        ("SUBSCRIPTIONS_PATH", "b", "invalid subscription path")]
    assert failed.steps[-1]["state"] == "hold" and failed.steps[-1]["published"] is None
    names = [name for label, name in next(iter(grouped.values())) if label == "loop"]
    assert [item for item in next(iter(grouped.values())) if item[0] == "notify"] == []
    assert names.count("a") == 1 and names.count("b") == 1 and len(names) == len(set(names))
    grouped.clear()
    retried = _NotifyWork()
    runner.run(retried)
    assert _holds(retried) == _holds(failed)
    names = [name for label, name in next(iter(grouped.values())) if label == "loop"]
    assert names.count("a") == 1 and len(names) == len(set(names))
    manifest.write_bytes(original)
    grouped.clear()
    recovered = _NotifyWork()
    runner.run(recovered)
    assert recovered.holds == []
    assert recovered.steps[-1]["state"] == "ok" and recovered.steps[-1]["published"] == 1
    _assert_one_parse(next(iter(grouped.values())))


def test_concurrent_passes_parse_each_mailbox_once(tmp_path, initiative_templates, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier, get_ident
    import hierarchy_loop_subscriptions as helper
    _parent, roots = _copy_initiatives(tmp_path, initiative_templates)
    _publish_info(roots["a"], "a", "racing")
    workspace = _registered_workspace(tmp_path, roots)
    config = _subscription_config(tmp_path / "subscriptions.json")
    runner = helper.LoopSubscriptions(workspace.store, str(config))
    grouped = _install_parse_counters(monkeypatch)
    barrier = Barrier(2)

    def once(_):
        barrier.wait(10)
        work = _NotifyWork()
        runner.run(work)
        return get_ident(), work

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(once, range(2)))
    assert len(grouped) == 2
    for counts in grouped.values():
        _assert_one_parse(counts)
    for _ident, work in results:
        assert all(row["kind"] == "SUBSCRIPTIONS_BUSY" for row in work.holds)
    grouped.clear()
    retried = _NotifyWork()
    runner.run(retried)
    assert retried.holds == []
    _assert_one_parse(next(iter(grouped.values())))


def test_concurrent_passes_parse_a_malformed_manifest_once(tmp_path, initiative_templates, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier, get_ident
    import hierarchy_loop_subscriptions as helper
    _parent, roots = _copy_initiatives(tmp_path, initiative_templates)
    workspace = _registered_workspace(tmp_path, roots)
    config = _subscription_config(tmp_path / "subscriptions.json")
    runner = helper.LoopSubscriptions(workspace.store, str(config))
    (roots["c"] / "manifest.json").write_text("{", encoding="utf-8")
    grouped = _install_parse_counters(monkeypatch)
    barrier = Barrier(2)

    def once(_):
        barrier.wait(10)
        work = _NotifyWork()
        runner.run(work)
        return get_ident(), work

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(once, range(2)))
    assert len(grouped) == 2
    for counts in grouped.values():
        _assert_one_parse(counts)
    for _ident, work in results:
        assert _holds(work) == [
            ("SUBSCRIPTIONS_PATH", "a", "invalid subscription path"),
            ("SUBSCRIPTIONS_PATH", "b", "invalid subscription path")]
