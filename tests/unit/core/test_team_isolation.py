"""TA-6c public isolation plans, verification and mount contracts."""
from concurrent.futures import ThreadPoolExecutor
import dataclasses
import json
import stat
from threading import Barrier

import pytest

from aegis_core import hosts, team_host_registry, team_isolation as core
from aegis_core import team_isolation_mounts as mounts
from aegis_core import team_isolation_verify as verifier
from aegis_core.team_isolation_refusal import plan_response, plan_text
from tests.helpers_isolation_argv import HOME, IMAGE, ISOLATION, PREFIX, PROJECT, RUN, SOURCE, TABLE, observe
from tests.helpers_isolation_catalogue import catalogue_config_parts, home_config_parts


def config():
    return dict(schema="aegis.team-run/v2", isolation=ISOLATION, run=RUN, project=PROJECT,
                source=SOURCE, recipes={"python": PREFIX + "/bin/python"})


def _inputs(**options):
    values = dict(observer=observe, owner_homes=lambda: dict.fromkeys(
        ("explicit", "ambient", "password"), HOME), owner_uid=0, owner_gid=0, cpu_count=4,
        platform="linux", host_table=TABLE, source=SOURCE)
    values.update(options)
    return values


def check(value, **options):
    raw = value if type(value) is bytes else json.dumps(value).encode()
    return core.check(raw, **_inputs(**options))


def direct(value, **options):
    return core.check(value, **_inputs(**options))


def refused_as(code, stage=None):
    reason = mounts.REFUSALS[code]
    if stage == "image-inspection" and code in ("document_invalid", "document_size"):
        reason = "Check local engine inspection for the configured image and retry."
    body = {"status": "refused", "code": code, "reason": reason,
            "next_action": {"actor": "operator", "command": reason}}
    if stage is not None:
        body["stage"] = stage
    return body


def _document_stage(code):
    if code in ("document_invalid", "document_read", "document_size"):
        return "config"
    return None


def _same_object(value, snapshot):
    assert value == snapshot
    if type(value) is dict:
        assert all(value[key] is snapshot[key] for key in value)


HOST = {"status": "ok", "mode": "host", "isolation": None, "mounts": [], "create_argv": None}


@pytest.mark.parametrize("value", [{}, {"isolation": {"mode": "host"}, "schema": "aegis.team-run/v2"}])
def test_host_plan_does_not_observe_or_lookup_owner(value):
    def unexpected(*args, **kwargs):
        pytest.fail("host plan touched a container dependency")

    assert check(value, observer=unexpected, owner_homes=unexpected,
                 platform="win32") == {"status": "ok", "mode": "host", "isolation": None,
                                       "mounts": [], "create_argv": None}
    assert check(value, inspect=lambda: b"[]", observer=unexpected, owner_homes=unexpected,
                 inspector=unexpected)["code"] == "container_required"


@pytest.mark.parametrize(("value", "code"), [
    ([], "document_invalid"), ({"schema": "bad"}, "team_run_schema"),
    ({"isolation": {}}, "team_run_schema"), ({"unknown": "opaque"}, "team_run_fields"),
    (b'{"schema":1,"schema":2}', "document_invalid"),
    (b"x" * (1024 * 1024 + 1), "document_size"),
    (dict(config(), recipes=None), "team_run_recipes"),
    (dict(config(), recipes={"python": "/venv/python"}), "python_bin"),
    (dict(config(), recipes={"python": "/venv/bin/python", "unknown": "opaque"}), "team_run_fields"),
    (dict(config(), live_checkouts=["/a"] * 125), "mount_rows"),
], ids=["shape", "schema", "required-schema", "unknown", "duplicate", "oversized",
        "recipes", "bin", "recipe-fields", "live-limit"])
def test_plan_refusal_and_retry(value, code):
    refused = check(value)
    assert refused == refused_as(code, _document_stage(code))
    assert set(refused) == ({"status", "code", "reason", "next_action", "stage"}
                            if _document_stage(code) else {"status", "code", "reason", "next_action"})
    retry = check(config())
    assert retry["status"] == "ok" and "stage" not in retry


def test_inferred_prefix_and_concurrent_plans():
    value = config()
    expected = check(value)
    assert [row["source"] for row in expected["mounts"]] == [SOURCE, PREFIX, PROJECT, RUN]
    with ThreadPoolExecutor(max_workers=3) as pool:
        assert list(pool.map(lambda _: check(value), range(6))) == [expected] * 6

    def absent(paths, homes, *, marker, protected_names):
        facts = observe(paths, homes, marker=None, protected_names=protected_names)
        if marker is not None:
            facts[marker] = None
        return facts

    assert check(value, observer=absent)["code"] == "python_prefix"
    assert check(dict(value, python_prefix=PREFIX), observer=absent)["status"] == "ok"


def unexpected_observer(*args, **kwargs):
    pytest.fail("malformed container input reached observation")


def test_inspection_refusal_order_and_retry():
    value, inspected, good_image = _matching_inspections()
    calls = []

    def inspector(argv):
        calls.append(argv)
        return good_image

    refused = check(value, inspect=lambda: b"bad", inspector=inspector, observer=unexpected_observer)
    assert refused == refused_as("document_invalid", "container-inspection") and not calls
    assert check(value, inspect=lambda: inspected, inspector=inspector) == {"status": "ok", "mismatches": []}
    assert calls == [["docker", "image", "inspect", IMAGE]]
    assert check(value, inspect=lambda: inspected, inspector=lambda _: b"{}") == refused_as("image_inspect")
    assert check(value, inspect=lambda: inspected, inspector=lambda _: b"{") == (
        refused_as("document_invalid", "image-inspection"))
    assert check(value, inspect=lambda: inspected, inspector=inspector) == {"status": "ok", "mismatches": []}


@pytest.mark.parametrize("stage", ["container-inspection", "image-inspection"])
def test_typed_reader_refusal_has_its_document_stage_and_retries(stage):
    value, inspected, good_image = _matching_inspections()

    class ReaderRefusal(mounts.IsolationRefusal):
        pass

    def unreadable(*args):
        error = ReaderRefusal("document_read")
        error.message = "untrusted\nreader message"
        raise error

    if stage == "container-inspection":
        refused = check(value, inspect=unreadable, inspector=unexpected_observer, observer=unexpected_observer)
    else:
        refused = check(value, inspect=lambda: inspected, inspector=unreadable)
    assert refused == refused_as("document_read", stage)
    assert check(value, inspect=lambda: inspected, inspector=lambda _: good_image) == (
        {"status": "ok", "mismatches": []})


def test_document_stages_stay_isolated_across_concurrent_checks():
    value, inspected, good_image = _matching_inspections()

    def project(index):
        kind = index % 3
        if kind == 0:
            body = check(b"{")
        elif kind == 1:
            body = check(value, inspect=lambda: b"{", observer=unexpected_observer,
                         inspector=unexpected_observer)
        else:
            body = check(value, inspect=lambda: inspected, inspector=lambda _argv: [{"extra": 1 << 128}])
        retry = check(value, inspect=lambda: inspected, inspector=lambda _argv: good_image)
        return body, retry

    with ThreadPoolExecutor(max_workers=3) as pool:
        found = list(pool.map(project, range(9)))
    success = {"status": "ok", "mismatches": []}
    assert found[0::3] == [(refused_as("document_invalid", "config"), success)] * 3
    assert found[1::3] == [(refused_as("document_invalid", "container-inspection"), success)] * 3
    assert found[2::3] == [(refused_as("document_size", "image-inspection"), success)] * 3


@pytest.mark.parametrize("rw", [False, True])
@pytest.mark.parametrize("path", [HOME, HOME + "/.ssh", HOME + "/.local", HOME + "/.next-host"])
def test_create_rejects_protected_sources(path, rw):
    table = {**TABLE, "fixture": {"home": {"variable": "FIXTURE_STATE", "run_folder": "fixture-state",
                                          "owner_folder": ".next-host"}}}
    facts = observe((path,), (HOME,), protected_names=mounts.host_policy(table).protected_names)
    if path != HOME:
        credentials = dict(device=1, inode=101, uid=0, gid=0, mode=stat.S_IFDIR | 0o700, acl=None)
        facts[path] = dict(credentials, after=dict(credentials))
    with pytest.raises(mounts.IsolationRefusal, match="^unsafe_mount$"):
        core.create_argv(ISOLATION, run=RUN, mounts=[dict(source=path, destination=path, rw=rw)], host_table=table,
                         cpu_count=4, platform="linux", uid=0, gid=0, home=HOME, observed=facts,
                         owner_uid=0, owner_homes=dict.fromkeys(("explicit", "ambient", "password"), HOME))


@pytest.mark.parametrize("raw", [b"0", b"[]", b"[{},{}]", b'"[{}]"'])
def test_invalid_inspection_envelope_has_no_container_dependencies(raw):
    def unexpected(*args, **kwargs):
        pytest.fail("invalid inspection reached a container dependency")

    assert check(config(), inspect=lambda: raw, observer=unexpected, owner_homes=unexpected,
                 inspector=unexpected) == {"status": "mismatch", "mismatches": ["inspect"]}


def _without_containers(**options):
    def unexpected(*args, **kwargs):
        pytest.fail("inert aliases reached a container dependency")

    options.setdefault("observer", unexpected)
    options.setdefault("owner_homes", unexpected)
    return options


def test_legacy_aliases_are_inert_for_host_and_container_inputs():
    """Bytes and direct dicts share one field policy and never take the caller's object."""
    families = (
        {"codex_home": "/unused"},
        {"claude_home": "/unused"},
        {"codex_home": "/unused", "claude_home": ""},
        {"codex_home": None, "claude_home": False},
        {"codex_home": {"nested": [1, "ok"]}, "claude_home": 0},
        {"codex_home": "h" * 16384, "claude_home": "/unused"},
        {"isolation": {"mode": "host"}, "schema": "aegis.team-run/v2",
         "codex_home": "/unused", "claude_home": "/unused"},
        {"schema": "aegis.team-run/v1", "claude_home": "/unused"},
    )
    for value in families:
        owned = dict(value)
        assert direct(owned, platform="win32", **_without_containers()) == HOST
        _same_object(owned, value)
        assert check(value, platform="win32", **_without_containers()) == HOST
    raw = b'{"codex_home":"/unused","claude_home":"/unused"}'
    assert check(raw, platform="win32", **_without_containers()) == HOST
    assert direct(raw, platform="win32", **_without_containers()) == HOST

    bare = dict(config(), isolation=dict(ISOLATION), recipes={"python": PREFIX + "/bin/python"})
    expected = check(bare)
    for extra in ({}, {"codex_home": "/unused"}, {"claude_home": "/unused"},
                  {"codex_home": "/unused", "claude_home": "/unused"}):
        aliased = dict(bare, **extra)
        isolation, recipes = aliased["isolation"], aliased["recipes"]
        assert direct(aliased) == expected == check(aliased)
        assert aliased["isolation"] is isolation and aliased["recipes"] is recipes
        assert "/unused" not in json.dumps(expected)


def test_ignored_alias_failures_keep_the_caller_and_then_retry():
    junk = {"codex_home": "/unused", "not-a-field": "marker"}
    schema = {"claude_home": "/unused", "schema": "nope"}
    oversized = {"codex_home": "m" * 16385}
    wide = {"claude_home": 1 << 129}
    chunk = "y" * 16384
    bulky = {"codex_home": [chunk] * (mounts.MAX_DOCUMENT_BYTES // 16384 + 1)}
    duplicate = b'{"codex_home":"/a","codex_home":"/marker"}'
    cases = (
        (junk, "team_run_fields"), (schema, "team_run_schema"), (oversized, "document_size"),
        (wide, "document_size"), (bulky, "document_size"), (duplicate, "document_invalid"),
        ([], "document_invalid"),
    )
    for value, code in cases:
        snapshot = dict(value) if type(value) is dict else list(value) if type(value) is list else value
        assert direct(value) == refused_as(code, _document_stage(code))
        assert check(value) == refused_as(code, _document_stage(code))
        rendered = json.dumps(direct(value))
        assert "marker" not in rendered and "m" * 40 not in rendered and "y" * 40 not in rendered
        _same_object(value, snapshot)
    odd = {1: "marker"}
    assert direct(odd) == refused_as("document_invalid", "config")
    _same_object(odd, {1: "marker"})
    assert "marker" not in json.dumps(direct(odd))
    assert direct({"codex_home": "m" * 16384}) == HOST
    assert check(config())["status"] == "ok"
    assert direct(dict(config()))["status"] == "ok"


def test_aliased_documents_remain_caller_owned_under_concurrency():
    shared = dict(config(), isolation=dict(ISOLATION), codex_home="/unused", claude_home="/unused")
    recipes = shared["recipes"]
    expected = check({key: value for key, value in shared.items()
                      if key not in ("codex_home", "claude_home")})
    assert expected["status"] == "ok"
    with ThreadPoolExecutor(max_workers=3) as pool:
        assert list(pool.map(lambda _: direct(shared), range(6))) == [expected] * 6
    assert shared["codex_home"] == "/unused" and shared["claude_home"] == "/unused"
    assert shared["recipes"] is recipes
    bad = {"codex_home": "m" * 16385, "claude_home": "/unused"}
    with ThreadPoolExecutor(max_workers=3) as pool:
        assert list(pool.map(lambda _: direct(bad)["code"], range(6))) == ["document_size"] * 6
    assert bad["codex_home"] == "m" * 16385
    assert direct(dict(config()))["status"] == "ok"


@pytest.mark.parametrize("value", ["{}", "1" * 200], ids=["encoded-object", "digits"])
def test_core_run_does_not_decode_strings(value):
    def unexpected(*args, **kwargs):
        pytest.fail("non-object config reached a container dependency")

    refused = core.check(value, observer=unexpected, owner_homes=unexpected, owner_identity=unexpected,
                         cpu_count=unexpected, host_table=unexpected, platform="linux", source="/source")
    assert refused == refused_as("document_invalid", "config")


def _matching_inspections():
    value = config()
    value["isolation"] = dict(ISOLATION, engine="docker", allow_unqualified=True)
    plan = check(value)
    argv = plan["create_argv"]
    inspected = {"Name": "/" + verifier.container_name(RUN), "Image": "sha256:" + "b" * 64,
                 "Config": {"Labels": {"aegis.team.run": RUN}, "User": "0:0",
                            "Env": [argv[i + 1] for i, item in enumerate(argv) if item == "--env"]},
                 "HostConfig": {"ReadonlyRootfs": True, "Privileged": False, "CapAdd": [], "Devices": [],
                                "PidMode": "", "IpcMode": "private", "UsernsMode": "", "NetworkMode": "bridge",
                                "SecurityOpt": ["systempaths=unconfined"], "NanoCpus": 1000000000,
                                "Memory": 1073741824, "PidsLimit": 64,
                                "Tmpfs": {"/tmp": "rw,nosuid,nodev", "/dev/shm": "rw,nosuid,nodev"}},
                 "Mounts": [dict(Type="bind", Source=row["source"], Destination=row["destination"], RW=row["rw"])
                            for row in plan["mounts"]]}

    image = [{"Id": "sha256:" + "b" * 64, "RepoDigests": [IMAGE], "Config": {"Env": []}}]
    return value, json.dumps([inspected]), image


def _verification_context():
    return dict(host_table=TABLE, home=HOME, observed=observe((RUN, PROJECT, SOURCE, PREFIX), (HOME,)),
                owner_uid=0, owner_homes=_inputs()["owner_homes"]())


@pytest.mark.parametrize(("cpus", "code", "reason"), [
    (1 << 128, "document_size", "Reduce the isolation input to its documented size limits."),
    ("\ud800untrusted-cpu", "document_invalid", "Supply a valid bounded JSON document."),
], ids=["size", "invalid"])
def test_expected_plan_stages_config_document_refusal_then_verifies(cpus, code, reason):
    value, container, image = _matching_inspections()
    rows = check(value)["mounts"]
    context = _verification_context()

    def expected(isolation):
        return verifier.expected_plan(isolation, run=RUN, mounts=rows, image_inspect=image,
                                      uid=0, gid=0, cpu_count=4, platform="linux", **context)

    isolation = dict(value["isolation"], cpus=cpus)
    with pytest.raises(mounts.IsolationRefusal, match="^" + code + "$") as caught:
        expected(isolation)
    error = caught.value
    assert error.stage == "config"
    assert error.exit_code == 1
    body = plan_response(error)
    assert body == {"status": "refused", "code": code, "reason": reason, "stage": "config",
                    "next_action": {"actor": "operator", "command": reason}}
    assert plan_text(body) == code + " — " + reason + " (config)"

    isolation["cpus"] = value["isolation"]["cpus"]
    assert verifier.verify(container, expected(isolation), **context) == []


@pytest.mark.parametrize("entry", ["decoded", "text", "bytes", "argv"])
@pytest.mark.parametrize(("cpus", "code", "stage"), [
    (1 << 128, "document_size", "config"),
    ("\ud800untrusted-cpu", "document_invalid", "config"),
    (5, "isolation_cpus", None),
], ids=["size", "invalid", "semantic"])
def test_config_readers_and_argv_distinguish_document_and_field_errors(entry, cpus, code, stage):
    isolation = dict(ISOLATION, cpus=cpus)
    limits = dict(cpu_count=4, platform="linux")
    with pytest.raises(mounts.IsolationRefusal, match="^" + code + "$") as caught:
        if entry == "decoded":
            mounts.read_isolation(isolation, **limits)
        elif entry == "argv":
            core.create_argv(isolation, run=RUN, mounts=check(config())["mounts"], uid=0, gid=0,
                             **_verification_context(), **limits)
        else:
            text = json.dumps(isolation)
            mounts.load_isolation(text.encode() if entry == "bytes" else text, **limits)
    assert caught.value.stage == stage
    assert plan_response(caught.value) == refused_as(code, stage)


def test_isolation_readers_keep_their_input_domains():
    limits = dict(cpu_count=4, platform="linux")
    text = json.dumps(ISOLATION)
    for reader, raw, code, stage in (
        (mounts.read_isolation, text, "isolation_object", None),
        (mounts.read_isolation, text.encode(), "document_invalid", "config"),
        (mounts.load_isolation, ISOLATION, "document_invalid", "config"),
        (mounts.load_isolation, b'{"untrusted":', "document_invalid", "config"),
        (mounts.load_isolation, json.dumps(text), "isolation_object", None),
    ):
        with pytest.raises(mounts.IsolationRefusal, match="^" + code + "$") as caught:
            reader(raw, **limits)
        assert plan_response(caught.value) == refused_as(code, stage)


@pytest.mark.parametrize("entry", ["decoded", "text", "bytes"])
def test_isolation_readers_bound_each_config_document_once(entry, monkeypatch):
    decodes, bounds = [], []
    strict_loads, bounded_value = mounts.strict_loads, mounts.bounded_value

    def decode(text):
        decodes.append(text)
        return strict_loads(text)

    def bound(value):
        bounds.append(value)
        bounded_value(value)

    monkeypatch.setattr(mounts, "strict_loads", decode)
    monkeypatch.setattr(mounts, "bounded_value", bound)
    text = json.dumps(ISOLATION)
    limits = dict(cpu_count=4, platform="linux")
    if entry == "decoded":
        result = mounts.read_isolation(ISOLATION, **limits)
        assert decodes == []
    else:
        result = mounts.load_isolation(text.encode() if entry == "bytes" else text, **limits)
        assert decodes == [text]
    assert bounds == [ISOLATION]
    assert result == dict(ISOLATION, allow_unqualified=False)


def test_config_and_inspection_refusal_stages_are_call_local():
    value, container, image = _matching_inspections()
    rows = check(value)["mounts"]
    context = _verification_context()
    large = 1 << 128

    def expected(isolation, evidence):
        return verifier.expected_plan(isolation, run=RUN, mounts=rows, image_inspect=evidence,
                                      uid=0, gid=0, cpu_count=4, platform="linux", **context)

    isolation = value["isolation"]
    record = expected(isolation, image)
    cases = (
        (lambda: expected(dict(isolation, cpus=large), image), "config"),
        (lambda: expected(isolation, [{"extra": large}]), "image-inspection"),
        (lambda: verifier.verify([{"extra": large}], record, **context), "container-inspection"),
        (lambda: verifier.verify(container, dict(record, extra=large), **context), None),
        (lambda: verifier.verify(container, record, **dict(context, observed={"extra": large})), None),
        (lambda: mounts.load_document(json.dumps({"extra": large})), None),
    )
    start = Barrier(len(cases), timeout=10)

    def project(case):
        operation, stage = case
        start.wait()
        with pytest.raises(mounts.IsolationRefusal, match="^document_size$") as caught:
            operation()
        assert caught.value.stage == stage
        assert plan_response(caught.value) == refused_as("document_size", stage)

    with ThreadPoolExecutor(max_workers=len(cases)) as pool:
        list(pool.map(project, cases))
    assert verifier.verify(container, record, **context) == []


def test_core_rejects_double_encoded_matching_inspection():
    value, raw, image = _matching_inspections()

    def unexpected(*args, **kwargs):
        pytest.fail("twice-encoded matching data reached container dependencies")

    assert check(value, inspect=lambda: raw, inspector=lambda _: image) == {"status": "ok", "mismatches": []}
    assert check(value, inspect=lambda: json.dumps(raw), inspector=unexpected, observer=unexpected) == (
        {"status": "mismatch", "mismatches": ["inspect"]})


def test_check_walks_container_inspection_once(monkeypatch):
    value, raw, image = _matching_inspections()
    document = json.loads(raw)
    walks = []
    bounded_value = mounts.bounded_value

    def track(candidate):
        if candidate == document or candidate == document[0]:
            walks.append(candidate)
        bounded_value(candidate)

    monkeypatch.setattr(mounts, "bounded_value", track)
    monkeypatch.setattr(verifier, "bounded_value", track)
    assert check(value, inspect=lambda: raw, inspector=lambda _: image) == {"status": "ok", "mismatches": []}
    assert walks == [document]


def test_concurrent_checks_compare_their_own_inspection():
    value, raw, image = _matching_inspections()
    changed = json.loads(raw)
    changed[0]["Name"] += "-different"
    admitted = Barrier(2, timeout=5)

    def inspector(_argv):
        admitted.wait()
        return image

    def compare(document):
        return check(value, inspect=lambda: document, inspector=inspector)

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(compare, (raw, json.dumps(changed)))) == [
            {"status": "ok", "mismatches": []},
            {"status": "mismatch", "mismatches": ["name"]},
        ]


@pytest.mark.parametrize("encode", [lambda value: value, json.dumps, lambda value: json.dumps(value).encode()],
                         ids=["decoded", "text", "bytes"])
def test_verifier_stages_input_limits_and_bounds_each_inspection_once(encode, monkeypatch):
    value, container, image = _matching_inspections()
    container = json.loads(container)
    rows = check(value)["mounts"]
    context = _verification_context()
    invalid = [{"extra": 1 << 128}]

    def expected(evidence):
        return verifier.expected_plan(value["isolation"], run=RUN, mounts=rows, image_inspect=evidence,
                                      uid=0, gid=0, cpu_count=4, platform="linux", **context)

    def verify(evidence, record):
        return verifier.verify(evidence, record, **context)

    with pytest.raises(mounts.IsolationRefusal, match="^document_size$") as error:
        expected(encode(invalid))
    assert error.value.stage == "image-inspection"
    record = expected(encode(image))
    with pytest.raises(mounts.IsolationRefusal, match="^document_size$") as error:
        verify(encode(invalid), record)
    assert error.value.stage == "container-inspection"
    with pytest.raises(mounts.IsolationRefusal, match="^document_size$") as error:
        verify(encode(container), dict(record, extra=1 << 128))
    assert error.value.stage is None

    bounds = []
    bounded_value = mounts.bounded_value

    def track(candidate):
        bounds.append(candidate)
        bounded_value(candidate)

    monkeypatch.setattr(mounts, "bounded_value", track)
    monkeypatch.setattr(verifier, "bounded_value", track)
    assert expected(encode(image)) == record
    assert bounds.count(image) == 1
    bounds.clear()
    assert verify(encode(container), record) == []
    assert bounds.count(container) == 1


# Credential roots that remain covered after a host row leaves the catalogue.
# File versus directory is part of this minimum. `.local` is the reserved home root.
_FIXED_MINIMUM = (
    (".aws", "dir"),
    (".config", "dir"),
    (".docker", "dir"),
    (".git-credentials", "file"),
    (".gnupg", "dir"),
    (".kube", "dir"),
    (".local", "dir"),
    (".netrc", "file"),
    (".ssh", "dir"),
)
# Run homes only. A catalogue root is refused when the fixed exclusion set contains it.
_BASELINE_HOSTS = {
    "claude": {"home": {"variable": "CLAUDE_CONFIG_DIR", "run_folder": "claude-home"}},
    "codex": {"home": {"variable": "CODEX_HOME", "run_folder": "codex-home"}},
}
_ELIGIBLE_NAME = ".eligible-notes"
_ELIGIBLE = HOME + "/" + _ELIGIBLE_NAME
_LOCAL_CHILD = HOME + "/.local/share/eligible"


def _catalogue_roots(rows):
    """Each top-level root can be a directory. Only leaves can also be files."""
    roots = set()
    directories = set()
    for parts in catalogue_config_parts(rows, HOME):
        roots.add(parts[0])
        if len(parts) > 1:
            directories.add(parts[0])
    return tuple(sorted({(name, "dir") for name in roots}
                        | {(name, "file") for name in roots - directories}))


def _non_teams_catalogue_host(config_paths):
    """Copy of a catalogue host outside the Teams registry, with injected paths."""
    source = next(row for row in hosts.HOSTS if row.id not in team_host_registry.TEAM_HOSTS)
    return dataclasses.replace(source, config_paths=config_paths)


def _refusal_roots(rows):
    return tuple(sorted(set(_catalogue_roots(rows)) | set(_FIXED_MINIMUM)))


_ROOTS = _refusal_roots(hosts.HOSTS)
_OBSERVED_ROOTS = dict.fromkeys((name for name, _kind in _ROOTS), "dir") | dict(_FIXED_MINIMUM)


def _owners():
    return dict.fromkeys(("explicit", "ambient", "password"), HOME)


def _bind(path, rw):
    text = "type=bind,src=" + path + ",dst=" + path
    return text if rw else text + ",readonly"


def _mode(kind):
    return (stat.S_IFREG | 0o600) if kind == "file" else (stat.S_IFDIR | 0o700)


def _install(facts, path, kind, ident):
    row = dict(device=1, inode=ident, uid=0, gid=0, mode=_mode(kind), acl=None)
    facts[path] = dict(row, after=dict(row))


def _fill(facts, homes, extra=()):
    observations = {home + "/" + name: kind for home in dict.fromkeys(homes)
                    for name, kind in _OBSERVED_ROOTS.items()}
    observations.update(extra)
    for ident, (path, kind) in enumerate(observations.items(), 1000):
        _install(facts, path, kind, ident)


def _complete(extra=()):
    facts = observe(tuple(path for path, _kind in extra), (HOME,),
                    protected_names=mounts.secret_names())
    _fill(facts, (HOME,), extra)
    return facts


def _observing(extra=()):
    def observer(paths, homes, *, marker, protected_names):
        facts = observe(paths, homes, marker=marker, protected_names=protected_names)
        _fill(facts, homes, extra)
        return facts

    return observer


def _create(path, rw, observed):
    return core.create_argv(
        ISOLATION, run=RUN, mounts=[dict(source=path, destination=path, rw=rw)],
        host_table=_BASELINE_HOSTS, cpu_count=4, platform="linux", uid=0, gid=0, home=HOME,
        observed=observed, owner_uid=0, owner_homes=_owners())


def _plan(path, rw, extra=()):
    field = "project" if rw else "source"
    return check(dict(config(), **{field: path}), observer=_observing(extra), host_table=_BASELINE_HOSTS)


def _assert_catalogue_roots_observed(rows, observed_roots):
    catalogue = {parts[0] for parts in catalogue_config_parts(rows, HOME)}
    assert catalogue
    assert catalogue <= observed_roots


def test_catalogue_oracle_covers_home_relative_config_roots():
    """The refusal matrix follows the host catalogue and keeps the fixed minimum."""
    _assert_catalogue_roots_observed(hosts.HOSTS, _OBSERVED_ROOTS.keys())
    minimum = {
        (".aws", "dir"), (".config", "dir"), (".docker", "dir"), (".git-credentials", "file"),
        (".gnupg", "dir"), (".kube", "dir"), (".local", "dir"), (".netrc", "file"), (".ssh", "dir"),
    }
    assert set(_refusal_roots(())) == minimum
    assert minimum <= set(_ROOTS)
    assert _ELIGIBLE_NAME not in _OBSERVED_ROOTS


def _matrix_cases(roots):
    """Read-only and writable cases for each catalogue or minimum root."""
    return tuple((name, kind, rw) for name, kind in roots for rw in (False, True))


_MATRIX_CASES = _matrix_cases(_ROOTS)


def test_catalogue_row_shapes_in_matrix_and_coverage():
    """Even with known roots present, both coverage consumers refuse malformed rows."""
    baseline = (_non_teams_catalogue_host(("~/.ssh/state",)),)
    baseline_cases = set(_matrix_cases(_refusal_roots(baseline)))
    path = "~/other/../.next-host/config"
    item_error = "catalogue-defect: config_paths members must be strings"
    cases = [(path, "catalogue-defect: config_paths must be a list or tuple", False)]
    for sequence in (list, tuple):
        cases.extend([
            (sequence([None, path]), item_error, False),
            (sequence([path, None]), item_error, False),
            (sequence(), None, False),
            (sequence(["/outside"]), None, False),
            (sequence([path]), None, True),
        ])

    def check(case):
        paths, error, adds_root = case
        rows = (*baseline, _non_teams_catalogue_host(paths))
        if error is not None:
            with pytest.raises(AssertionError) as matrix:
                _matrix_cases(_refusal_roots(rows))
            with pytest.raises(AssertionError) as coverage:
                _assert_catalogue_roots_observed(rows, {".ssh", ".next-host"})
            assert str(matrix.value) == str(coverage.value) == error
            return

        extra_cases = {(".next-host", "dir", False), (".next-host", "dir", True)} if adds_root else set()
        assert set(_matrix_cases(_refusal_roots(rows))) == baseline_cases | extra_cases
        names = {".ssh", ".next-host"} if adds_root else {".ssh"}
        _assert_catalogue_roots_observed(rows, names)

    for case in cases:
        check(case)
    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(check, cases, timeout=10))


@pytest.mark.parametrize("reverse", [False, True])
def test_catalogue_matrix_covers_both_leaf_kinds_and_directory_ancestors(reverse):
    rows = (
        _non_teams_catalogue_host(("~/.claude.json", "~/.ssh", "~/.gemini")),
        _non_teams_catalogue_host(("~/other/../.gemini/config", "~/.ssh", "/outside")),
    )
    if reverse:
        rows = rows[::-1]
    assert set(_matrix_cases(_catalogue_roots(rows))) == {
        (".claude.json", "dir", False), (".claude.json", "dir", True),
        (".claude.json", "file", False), (".claude.json", "file", True),
        (".ssh", "dir", False), (".ssh", "dir", True),
        (".ssh", "file", False), (".ssh", "file", True),
        (".gemini", "dir", False), (".gemini", "dir", True),
    }
    assert {kind for name, kind in _refusal_roots(rows) if name == ".ssh"} == {"dir", "file"}


def _matrix_failure(root):
    return "matrix-failure: missing exclusion for " + HOME + "/" + root


def _public_matrix_case(root, kind, rw):
    """One case of test_public_mount_refuses_catalogued_and_minimum_roots.

    A catalogue root the public policy allows raises AssertionError with the
    matrix-failure message for that path. Callers do not treat that as success.
    """
    path = HOME + "/" + root
    extra = ((path, kind), (_ELIGIBLE, kind))
    facts = _complete(extra)
    for observed_path, observed_kind in extra:
        row = facts[observed_path]
        assert row["mode"] == row["after"]["mode"] == _mode(observed_kind)
    before = json.dumps(facts, sort_keys=True)
    try:
        _create(path, rw, facts)
    except mounts.IsolationRefusal as refusal:
        caught = refusal
    else:
        raise AssertionError(_matrix_failure(root))
    assert str(caught) == "unsafe_mount"
    assert caught.message == mounts.REFUSALS["unsafe_mount"]
    assert path not in caught.message
    assert json.dumps(facts, sort_keys=True) == before
    assert _bind(_ELIGIBLE, rw) in _create(_ELIGIBLE, rw, facts)
    assert _plan(path, rw, extra=extra) == refused_as("unsafe_mount")
    assert check(config(), host_table=_BASELINE_HOSTS)["status"] == "ok"


@pytest.mark.parametrize(
    ("root", "kind", "rw"), _MATRIX_CASES,
    ids=[name + "-" + kind + ("-writable" if rw else "-read-only") for name, kind, rw in _MATRIX_CASES],
)
def test_public_mount_refuses_catalogued_and_minimum_roots(root, kind, rw):
    """Each catalogue root and fixed minimum refuses both access modes.

    Observations name every such root. A sibling path stays eligible on the same
    facts. The public refusal is the documented code and does not echo the path.
    A later ordinary plan still succeeds.
    """
    _public_matrix_case(root, kind, rw)


@pytest.mark.parametrize("rw", [False, True], ids=["read-only", "writable"])
def test_comparable_eligible_mount_with_complete_observations(rw):
    facts = _complete(((_ELIGIBLE, "dir"),))
    for name, kind in _OBSERVED_ROOTS.items():
        assert facts[HOME + "/" + name]["mode"] == _mode(kind)
    assert stat.S_ISDIR(facts[_ELIGIBLE]["mode"])
    assert _bind(_ELIGIBLE, rw) in _create(_ELIGIBLE, rw, facts)
    planned = _plan(_ELIGIBLE, rw, extra=((_ELIGIBLE, "dir"),))
    assert planned["status"] == "ok"
    assert any(row["source"] == _ELIGIBLE and row["rw"] is rw for row in planned["mounts"])
    before = json.dumps(facts, sort_keys=True)
    with pytest.raises(mounts.IsolationRefusal, match="^unsafe_mount$"):
        _create(HOME + "/.ssh", True, facts)
    assert json.dumps(facts, sort_keys=True) == before
    assert _bind(_ELIGIBLE, rw) in _create(_ELIGIBLE, rw, facts)


@pytest.mark.parametrize("rw", [False, True], ids=["read-only", "writable"])
def test_absent_local_root_stays_reserved(rw):
    path = HOME + "/.local"
    facts = _complete(((_ELIGIBLE, "dir"),))
    facts[path] = None
    before = json.dumps(facts, sort_keys=True)
    with pytest.raises(mounts.IsolationRefusal, match="^unsafe_mount$") as caught:
        _create(path, rw, facts)
    assert str(caught.value) == "unsafe_mount"
    assert path not in caught.value.message
    assert json.dumps(facts, sort_keys=True) == before
    assert _bind(_ELIGIBLE, rw) in _create(_ELIGIBLE, rw, facts)


@pytest.mark.parametrize("rw", [False, True], ids=["read-only", "writable"])
def test_local_descendant_stays_eligible(rw):
    facts = _complete(((HOME + "/.local/share", "dir"), (_LOCAL_CHILD, "dir")))
    assert stat.S_ISDIR(facts[HOME + "/.local"]["mode"])
    with pytest.raises(mounts.IsolationRefusal, match="^unsafe_mount$"):
        _create(HOME + "/.local", rw, facts)
    assert _bind(_LOCAL_CHILD, rw) in _create(_LOCAL_CHILD, rw, facts)
    assert _bind(_LOCAL_CHILD, rw) in _create(_LOCAL_CHILD, rw, facts)


@pytest.mark.parametrize("rw", [False, True], ids=["read-only", "writable"])
@pytest.mark.parametrize("root", tuple(_OBSERVED_ROOTS))
def test_missing_root_observation_refuses_on_that_root_then_retries(root, rw):
    """Dropping one exclusion's observation refuses that case, then a complete retry works."""
    facts = _complete(((_ELIGIBLE, "dir"),))
    del facts[HOME + "/" + root]
    before = json.dumps(facts, sort_keys=True)
    with pytest.raises(mounts.IsolationRefusal, match="^mount_metadata$") as caught:
        _create(_ELIGIBLE, rw, facts)
    assert str(caught.value) == "mount_metadata"
    assert root not in caught.value.message
    assert json.dumps(facts, sort_keys=True) == before
    with pytest.raises(mounts.IsolationRefusal, match="^mount_metadata$"):
        _create(_ELIGIBLE, rw, facts)
    restored = _complete(((_ELIGIBLE, "dir"),))
    assert _bind(_ELIGIBLE, rw) in _create(_ELIGIBLE, rw, restored)


def test_catalogue_refusals_and_eligible_mounts_are_isolated_under_concurrency():
    def refuse(item):
        _public_matrix_case(*item)

    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(refuse, _MATRIX_CASES, timeout=10))

    shared = _complete(((_ELIGIBLE, "dir"),))
    shared[HOME + "/.local"] = None
    before = json.dumps(shared, sort_keys=True)

    def share(rw):
        try:
            _create(HOME + "/.local", rw, shared)
        except mounts.IsolationRefusal as exc:
            refused = exc.code
        else:
            refused = "allowed"
        argv = _create(_ELIGIBLE, rw, shared)
        return refused, _bind(_ELIGIBLE, rw) in argv

    with ThreadPoolExecutor(max_workers=3) as pool:
        assert list(pool.map(share, [False, True] * 3, timeout=10)) == [("unsafe_mount", True)] * 6
    assert json.dumps(shared, sort_keys=True) == before


_DOTTED_NEXT = ("~/./.next-host", "~/a/../.next-host", "~//.next-host", "~///.next-host")


@pytest.mark.parametrize("config_path", ["~/.", "~/./.", "~/foo/..", "~/"])
def test_catalogue_entry_that_is_the_home_directory_is_a_catalogue_defect(config_path):
    """A home-relative entry that normalizes to HOME itself is never skipped."""
    with pytest.raises(AssertionError, match="^catalogue-defect: config path normalizes to the home directory$"):
        home_config_parts(config_path, HOME)
    host = _non_teams_catalogue_host((config_path,))
    assert host.id not in team_host_registry.TEAM_HOSTS
    with pytest.raises(AssertionError, match="^catalogue-defect: config path normalizes to the home directory$"):
        _catalogue_roots((host,))


@pytest.mark.parametrize("config_path", ["~/..", "~/../.next-host", "~/foo/../..", "~/a/../../.next-host"])
def test_catalogue_entry_outside_home_is_a_catalogue_defect(config_path):
    """A home-relative entry that normalizes outside HOME is never skipped."""
    with pytest.raises(AssertionError, match="^catalogue-defect: config path normalizes outside the home directory$"):
        home_config_parts(config_path, HOME)
    host = _non_teams_catalogue_host((config_path,))
    assert host.id not in team_host_registry.TEAM_HOSTS
    with pytest.raises(AssertionError, match="^catalogue-defect: config path normalizes outside the home directory$"):
        _catalogue_roots((host,))


def test_dotted_spellings_name_the_same_top_level_root():
    """Every injected spelling survives normalization as one non-Teams catalogue root."""
    host = _non_teams_catalogue_host(_DOTTED_NEXT)
    assert host.id not in team_host_registry.TEAM_HOSTS
    assert tuple(catalogue_config_parts((host,), HOME)) == ((".next-host",),) * len(_DOTTED_NEXT)
    assert _catalogue_roots((host,)) == ((".next-host", "dir"), (".next-host", "file"))


def test_normalized_catalogue_roots_stay_stable_under_concurrency():
    """Concurrent readers of the same spellings agree, and a bad entry still fails."""
    def once(spelling):
        host = _non_teams_catalogue_host((spelling,))
        try:
            parts = home_config_parts(spelling, HOME)
            found = _catalogue_roots((host,))
        except AssertionError as exc:
            return "defect" if str(exc).startswith("catalogue-defect:") else spelling
        if parts == (".next-host",) and found == ((".next-host", "dir"), (".next-host", "file")):
            return "ok"
        return spelling

    spellings = [*_DOTTED_NEXT, "~/.", "~/.."] * 3
    with ThreadPoolExecutor(max_workers=3) as pool:
        assert list(pool.map(once, spellings, timeout=10)) == (["ok"] * 4 + ["defect", "defect"]) * 3


@pytest.mark.parametrize("spelling", ["~/./.ssh", "~/a/../.ssh"])
@pytest.mark.parametrize("rw", [False, True], ids=["read-only", "writable"])
def test_dotted_spelling_of_a_fixed_root_is_refused_then_retried(spelling, rw):
    """A dotted spelling of an excluded root is refused in both modes, then again."""
    host = _non_teams_catalogue_host((spelling,))
    assert home_config_parts(spelling, HOME) == (".ssh",)
    roots = _catalogue_roots((host,))
    assert roots == ((".ssh", "dir"), (".ssh", "file"))
    for root, kind in roots:
        _public_matrix_case(root, kind, rw)
        _public_matrix_case(root, kind, rw)


def test_dotted_fixed_root_refusal_is_isolated_under_concurrency():
    """Concurrent dotted spellings of a fixed root each refuse on their own facts."""
    def once(item):
        spelling, rw = item
        host = _non_teams_catalogue_host((spelling,))
        roots = _catalogue_roots((host,))
        assert roots == ((".ssh", "dir"), (".ssh", "file"))
        for root, kind in roots:
            _public_matrix_case(root, kind, rw)

    items = [(spelling, rw) for spelling in ("~/./.ssh", "~/a/../.ssh") for rw in (False, True)]
    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(once, items, timeout=10))


def _assert_missing_exclusion(root, kind, rw):
    with pytest.raises(AssertionError) as caught:
        _public_matrix_case(root, kind, rw)
    assert str(caught.value) == _matrix_failure(root)


@pytest.mark.parametrize("spelling", _DOTTED_NEXT,
                         ids=["dot-slash", "parent-dotdot", "double-slash", "triple-slash"])
def test_missing_normalized_root_fails_its_matrix_case(spelling):
    """A dotted non-Teams spelling enters the matrix and the case body reports the gap.

    The public policy allows $HOME/.next-host. The shared matrix case fails with
    the matrix-failure message for that path, and a second call fails the same way.
    """
    host = _non_teams_catalogue_host((spelling,))
    assert host.id not in team_host_registry.TEAM_HOSTS
    cases = _matrix_cases(_catalogue_roots((host,)))
    assert set(cases) == {
        (".next-host", "dir", False), (".next-host", "dir", True),
        (".next-host", "file", False), (".next-host", "file", True),
    }
    for root, kind, rw in cases:
        _assert_missing_exclusion(root, kind, rw)
        _assert_missing_exclusion(root, kind, rw)


def test_missing_normalized_root_matrix_failures_are_isolated_under_concurrency():
    """Each dotted spelling fails its own matrix case without disturbing the other."""
    def once(spelling):
        host = _non_teams_catalogue_host((spelling,))
        roots = _catalogue_roots((host,))
        assert roots == ((".next-host", "dir"), (".next-host", "file"))
        for root, kind, rw in _matrix_cases(roots):
            _assert_missing_exclusion(root, kind, rw)

    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(once, _DOTTED_NEXT, timeout=10))


# RELEASE RULING 2026-11-21T15:14:28Z. Paired just-inside and just-outside records for the
# three pure-builder exceptions. Legacy calls are a read-only oracle. Product code is unchanged.
