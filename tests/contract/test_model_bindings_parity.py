"""The independent tools/core validators agree on shared binding-schema rules.

Provision also requires admitted band endpoints; selector enforcement is filed
separately as MR-1c-SEL.

Only the tools reader boundary is replaced: source pin verification is covered by
the provisioning integration suite. Both real validation functions run below.
The core's host registry is passed as data, preserving its vendor independence.
"""
import copy
from concurrent.futures import ThreadPoolExecutor
import importlib
import json
from pathlib import Path

import pytest

from aegis_core import model_select

REPO = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("failure", ["missing-row", "role-class", "null-endpoint", "missing-endpoint"])
def test_r3_all_structure_precedes_admission_in_both_validators(tmp_path, monkeypatch, failure):
    import tools.hierarchy_provision as provision
    data = fixture_case("valid")
    claude = next(row for row in data["hosts"] if (row["host"], row["class"]) == ("claude-code", "coding"))
    claude["admission"]["standard"] = "unprobed"
    if failure == "missing-row":
        data["hosts"] = [row for row in data["hosts"] if (row["host"], row["class"]) != ("codex-cli", "coding")]
    elif failure == "role-class":
        next(role for role in data["roles"] if role["kind"] == "implementer")["model_class"] = "scout"
    elif failure == "null-endpoint":
        claude["levels"]["max"] = None
    else:
        del claude["levels"]["max"]
        del claude["admission"]["max"]
    raw = json.dumps(data).encode()
    path = tmp_path / "bindings.json"
    monkeypatch.setattr("tools.hierarchy_provision.read_pinned_bindings", lambda setup, base: (path, raw))
    before = copy.deepcopy(data)

    def refuse(_):
        codes = []
        for operation in (lambda: model_select.validate_bindings(data, host_kinds=("claude-code", "codex-cli")),
                          lambda: provision.load_model_bindings({}, tmp_path)):
            with pytest.raises(ValueError) as caught:
                operation()
            message = str(caught.value)
            # Provision retains its documented structural envelope; core uses the bare code.
            codes.append("invalid_bindings" if message.startswith("invalid model bindings ") else message)
        assert codes == ["invalid_bindings", "invalid_bindings"]

    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(refuse, range(3)))
    refuse(None)
    assert data == before
    data.clear()
    data.update(fixture_case("valid"))
    raw = json.dumps(data).encode()
    model_select.validate_bindings(data, host_kinds=("claude-code", "codex-cli"))
    provision.load_model_bindings({}, tmp_path)


@pytest.mark.parametrize("surface", ["load", "resolve"])
@pytest.mark.parametrize("secret", ["github", "slack"])
def test_r3_provision_locators_do_not_echo_secrets(tmp_path, monkeypatch, surface, secret):
    from types import SimpleNamespace
    import tools.hierarchy_provision as provision
    data = fixture_case("valid")
    host = ("ghp_" + "A" * 24 if secret == "github" else
            ("xox" + "b-" + "0123456789.") * 7 + ("xox" + "b-" + "0123456789"))
    shown = "[REDACTED_TOKEN]" if secret == "github" else ".".join(["[REDACTED_TOKEN]"] * 8)
    for row in data["hosts"]:
        if row["host"] == "codex-cli":
            row["host"] = host
            if row["class"] == "coding":
                row["admission"]["deep"] = "unprobed"
    if surface == "load":
        monkeypatch.setattr("tools.hierarchy_provision.hierarchy_hosts",
                            SimpleNamespace(TEAM_HOSTS=("claude-code", host)))
    raw = json.dumps(data).encode()
    path = tmp_path / "bindings.json"
    monkeypatch.setattr("tools.hierarchy_provision.read_pinned_bindings", lambda setup, base: (path, raw))
    roles = {row["kind"]: row for row in data["roles"]}
    hosts = {(row["host"], row["class"]): row for row in data["hosts"]}
    before = copy.deepcopy(data)

    def refuse(_):
        with pytest.raises(ValueError) as caught:
            if surface == "resolve":
                provision.planned_model_settings((roles, hosts, "0" * 64, path), host, "implementer",
                    {"model": hosts[host, "coding"]["model"], "effort": "high"}, None)
            else:
                provision.load_model_bindings({}, tmp_path)
        message = str(caught.value)
        assert host not in message
        assert shown in message
        assert message == ("binding_not_admitted: %s/coding intent deep for implementer; "
                           "probe the level or repair model-bindings.json" % shown)

    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(refuse, range(3)))
    refuse(None)
    assert data == before


@pytest.mark.parametrize("failure", [ImportError, ValueError])
@pytest.mark.parametrize("host,shown", [
    ("claude-code", "claude-code"), ("codex-cli", "codex-cli"),
    ("future.host-1", "future.host-1"), ("ghp_" + "A" * 24, "ghp_" + "A" * 24),
    ("bad host", "<redacted locator>"), ("bad\nｘ", "<redacted locator>"),
    (".bad", "<redacted locator>"), ("a" * 129, "<redacted locator>"),
])
def test_r5_unavailable_table_admission_uses_canonical_identifiers(tmp_path, monkeypatch, failure, host, shown):
    import tools.hierarchy_provision as provision
    data = fixture_case("valid")
    row = next(row for row in data["hosts"] if (row["host"], row["class"]) == ("codex-cli", "coding"))
    row["host"] = host
    row["admission"]["deep"] = "unprobed"
    # Exercise the resolution diagnostic boundary with a supplied binding snapshot.
    roles = {row["kind"]: row for row in data["roles"]}
    hosts = {(row["host"], row["class"]): row for row in data["hosts"]}
    hosts[host, "coding"] = row
    before = copy.deepcopy(data)

    def unavailable():
        raise failure("secret table unavailable")

    monkeypatch.setattr("tools.hierarchy_provision.secret_patterns", unavailable)
    expected = ("binding_not_admitted: %s/coding intent deep for implementer; "
                "probe the level or repair model-bindings.json" % shown)

    def refuse(_):
        with pytest.raises(ValueError) as caught:
            provision.planned_model_settings((roles, hosts, "0" * 64, tmp_path / "bindings.json"), host,
                "implementer", {"model": row["model"], "effort": "high"}, None)
        assert str(caught.value) == expected

    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(refuse, range(3)))
    refuse(None)
    assert data == before


@pytest.mark.parametrize("inferred", [False, True])
def test_r3_host_refusal_is_seed_independent_and_matches_provision(inferred):
    import os
    import subprocess
    import sys
    data = fixture_case("valid")
    for row in data["hosts"]:
        if row["class"] == "coding" and row["host"] in ("claude-code", "codex-cli"):
            row["admission"]["deep"] = "unprobed"
    script = """import json, sys
from pathlib import Path
from aegis_core.model_select import validate_bindings
from tools import hierarchy_provision as provision
data = json.load(sys.stdin)
provision.read_pinned_bindings = lambda setup, base: (Path('bindings.json'), json.dumps(data).encode())
registry = None if sys.argv[1] == 'inferred' else ('claude-code', 'codex-cli')
messages = []
for operation in (lambda: validate_bindings(data, host_kinds=registry), lambda: provision.load_model_bindings({}, Path('.'))):
    try:
        operation()
    except ValueError as error:
        messages.append(str(error))
print(json.dumps(messages))
"""
    results = []
    for seed in ("0", "1"):
        env = dict(os.environ, PYTHONHASHSEED=seed, PYTHONPATH=str(REPO))
        run = subprocess.run([sys.executable, "-c", script, "inferred" if inferred else "provided"],
                             input=json.dumps(data), cwd=REPO, env=env, text=True, capture_output=True, timeout=20)
        assert run.returncode == 0, run.stderr
        assert run.stderr == ""
        results.append(json.loads(run.stdout))
    expected = ("binding_not_admitted: claude-code/coding intent deep for implementer; "
                "probe the level or repair model-bindings.json")
    assert results == [[expected, expected], [expected, expected]]


@pytest.mark.parametrize("registry", ["caller", "inferred", "set", "frozenset"])
def test_r3_host_order_respects_ordered_inputs_and_canonicalizes_sets(registry):
    data = fixture_case("valid")
    for row in data["hosts"]:
        if row["class"] == "coding" and row["host"] in ("claude-code", "codex-cli"):
            row["admission"]["deep"] = "unprobed"
    if registry == "inferred":
        data["hosts"].sort(key=lambda row: row["host"] != "codex-cli")
    kinds = {"caller": ["codex-cli", "claude-code", "codex-cli"], "inferred": None,
             "set": {"codex-cli", "claude-code"}, "frozenset": frozenset(("codex-cli", "claude-code"))}[registry]
    host = "codex-cli" if registry in ("caller", "inferred") else "claude-code"
    expected = ("binding_not_admitted: %s/coding intent deep for implementer; "
                "probe the level or repair model-bindings.json" % host)
    before = copy.deepcopy(data)

    def refuse(_):
        with pytest.raises(model_select.ModelSelectionError) as caught:
            model_select.validate_bindings(data, host_kinds=kinds)
        assert str(caught.value) == expected

    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(refuse, range(3)))
    refuse(None)
    assert data == before


@pytest.mark.parametrize("host", ["claude-code", "codex-cli"])
@pytest.mark.parametrize("intent", ["standard", "deep", "max"])
@pytest.mark.parametrize("state", ["admitted", "unprobed", "rejected"])
@pytest.mark.parametrize("planned", [False, True])
def test_mr1c_load_requires_admitted_band_endpoints(tmp_path, monkeypatch, host, intent, state, planned):
    import tools.hierarchy_provision as provision
    data = fixture_case("valid")
    coding = next(row for row in data["hosts"] if (row["host"], row["class"]) == (host, "coding"))
    coding["admission"][intent] = state
    if planned:
        for row in data["hosts"]:
            if row["host"] == host:
                row["host_status"] = "planned"
    path = tmp_path / "bindings.json"
    raw = json.dumps(data).encode()
    path.write_bytes(raw)
    monkeypatch.setattr("tools.hierarchy_provision.read_pinned_bindings",
                        lambda setup, base: (path, path.read_bytes()))

    def load(_):
        try:
            _, rows, digest, _ = provision.load_model_bindings({}, tmp_path)
        except ValueError as exc:
            return str(exc)
        return "loaded", rows[host, "coding"]["admission"][intent], digest

    with ThreadPoolExecutor(max_workers=3) as workers:
        answers = list(workers.map(load, range(6)))
    assert all(answer == answers[0] for answer in answers)
    assert load(None) == answers[0]
    assert path.read_bytes() == raw
    if planned or state == "admitted":
        assert answers[0][:2] == ("loaded", state)
        if planned:
            with pytest.raises(ValueError, match="^host is planned; Teams support is not qualified$"):
                provision.require_selectable_host(provision.load_model_bindings({}, tmp_path), host)
    else:
        assert answers[0] == ("binding_not_admitted: %s/coding intent %s for %s; "
                              "probe the level or repair model-bindings.json" %
                              (host, intent, "orchestrator" if intent == "standard" else "implementer"))
        coding["admission"][intent] = "admitted"
        path.write_text(json.dumps(data))
        assert load(None)[:2] == ("loaded", "admitted")


def test_mr1c_registry_admits_only_probed_supported_coding_levels():
    data = fixture_case("valid")
    for row in data["hosts"]:
        for intent, level in row["levels"].items():
            expected = ("admitted" if row["host"] in ("claude-code", "codex-cli") and
                        row["class"] == "coding" and level is not None else "unprobed")
            assert row["admission"][intent] == expected


@pytest.mark.parametrize("host", ["claude-code", "codex-cli"])
@pytest.mark.parametrize("kind", ["orchestrator", "decider", "implementer", "integrator", "reviewer"])
@pytest.mark.parametrize("edge", ["default", "ceiling"])
@pytest.mark.parametrize("state", ["unprobed", "rejected"])
def test_mr1c_sel_all_roles_share_load_and_resolution_refusal(tmp_path, monkeypatch, host, kind, edge, state):
    import tools.hierarchy_provision as provision
    data = fixture_case("valid")
    for role in data["roles"]:
        role["band"] = {"floor": "light", "default": "standard", "ceiling": "max"}
    roles = {role["kind"]: role for role in data["roles"]}
    intent = "deep" if edge == "default" else "extended"
    roles[kind]["band"][edge] = intent
    coding = next(row for row in data["hosts"] if (row["host"], row["class"]) == (host, "coding"))
    coding["admission"][intent] = state
    raw = json.dumps(data).encode()
    path = tmp_path / "model-bindings.json"
    monkeypatch.setattr("tools.hierarchy_provision.read_pinned_bindings", lambda setup, base: (path, raw))
    before = copy.deepcopy(data)
    expected = ("binding_not_admitted: %s/coding intent %s for %s; "
                "probe the level or repair model-bindings.json" % (host, intent, kind))
    bindings = (roles, {(host, "coding"): coding}, "0" * 64, path)

    def refused(_):
        for operation in (
                lambda: model_select.validate_bindings(data, host_kinds=provision.hierarchy_hosts.TEAM_HOSTS),
                lambda: provision.load_model_bindings({}, tmp_path),
                lambda: provision.planned_model_settings(bindings, host, kind,
                    {"model": coding["model"], "effort": coding["levels"][intent]}, None)):
            with pytest.raises(ValueError) as caught:
                operation()
            assert str(caught.value) == expected

    with ThreadPoolExecutor(max_workers=3) as workers:
        list(workers.map(refused, range(3)))
    refused(None)
    assert data == before
    coding["admission"][intent] = "admitted"
    raw = json.dumps(data).encode()
    model_select.validate_bindings(data, host_kinds=provision.hierarchy_hosts.TEAM_HOSTS)
    provision.load_model_bindings({}, tmp_path)
    assert provision.planned_model_settings(bindings, host, kind,
        {"model": coding["model"], "effort": coding["levels"][intent]}, None)[1]["admission"] == "admitted"


@pytest.mark.parametrize("host", ["claude-code", "codex-cli"])
@pytest.mark.parametrize("state", ["admitted", "rejected", "unprobed", "null"])
def test_mr1c_planned_admission_is_repeatable_and_does_not_mutate_inputs(host, state):
    import tools.hierarchy_provision as provision
    data = fixture_case("valid")
    roles = {row["kind"]: row for row in data["roles"]}
    row = next(row for row in data["hosts"] if (row["host"], row["class"]) == (host, "coding"))
    row["admission"]["extended"] = "admitted" if state == "null" else state
    if state == "null":
        row["levels"]["extended"] = None
    bindings = (roles, {(host, "coding"): row}, "0" * 64, REPO / "bindings.json")
    options = {"model": row["model"], "effort": "xhigh"}
    before = copy.deepcopy((bindings, options))

    def resolve(_):
        try:
            return provision.planned_model_settings(bindings, host, "implementer", options, None)
        except ValueError as exc:
            return str(exc)

    with ThreadPoolExecutor(max_workers=3) as workers:
        answers = list(workers.map(resolve, range(6)))
    assert all(answer == answers[0] for answer in answers)
    assert resolve(None) == answers[0]
    assert (bindings, options) == before
    if state == "admitted":
        assert answers[0][1]["admission"] == "admitted"
    elif state == "null":
        assert answers[0] == ("implementer effort xhigh has no supported intent; supported intents: "
                              "light, standard, deep, max; choose a supported effort")
    else:
        assert answers[0] == ("binding_not_admitted: %s/coding intent extended for implementer; "
                              "probe the level or repair model-bindings.json or choose an admitted level within the band" % host)


def fixture_case(case):
    data = json.loads((REPO / "tools/hierarchy_templates/model-bindings.json").read_text())
    row = data["hosts"][0]
    if case == "valid":
        pass
    elif case == "punctuation-model":
        row["model"] = ".-model"
    elif case == "band-policy-data":
        data["roles"][0]["band"] = {"floor": "deep", "default": "deep", "ceiling": "max"}
    elif case == "schema":
        data["schema"] = "unknown"
    elif case == "extra-key":
        data["unexpected"] = True
    elif case == "duplicate-role":
        data["roles"].append(copy.deepcopy(data["roles"][0]))
    elif case == "missing-role":
        data["roles"].pop()
    elif case == "band-order":
        data["roles"][0]["band"]["floor"] = "max"
    elif case == "role-class":
        data["roles"][0]["model_class"] = "scout"
    elif case == "duplicate-host-class":
        data["hosts"].append(copy.deepcopy(row))
    elif case == "duplicate-host-model":
        data["hosts"][1]["model"] = row["model"]
    elif case == "unknown-host":
        row["host"] = "other-host"
    elif case == "missing-coding":
        data["hosts"].pop(0)
    elif case == "missing-entire-host":
        data["hosts"] = [r for r in data["hosts"] if r["host"] != "codex-cli"]
    elif case == "bad-model-token":
        row["model"] = "bad model"
    elif case == "level-alias":
        row["levels"]["beyond"] = "ultra"
    elif case == "duplicate-native-level":
        row["levels"]["max"] = row["levels"]["deep"]
    elif case == "admission-shape":
        del row["admission"]["deep"]
    elif case == "admission-state":
        row["admission"]["deep"] = "unknown"
    elif case == "null-levels":
        row["levels"]["extended"] = None
    elif case in ("null-default", "null-ceiling"):
        row["levels"]["deep" if case == "null-default" else "max"] = None
    elif case == "optional-fields":
        row.update(effort_encoding="flag", served_aliases=["usage-only"], host_status="selectable")
    elif case == "unknown-encoding":
        row["effort_encoding"] = "shell"
    elif case == "unknown-status":
        row["host_status"] = "ready"
    elif case == "mixed-status":
        row["host_status"] = "planned"
    elif case == "bad-aliases":
        row["served_aliases"] = "usage-only"
    elif case == "duplicate-aliases":
        row["served_aliases"] = ["usage-only", "usage-only"]
    elif case == "bad-alias-token":
        row["served_aliases"] = ["token=private\nvalue"]
    elif case == "long-effective-model":
        row.update(model="a" * 128, effort_encoding="model_suffix")
    elif case == "too-many-aliases":
        row["served_aliases"] = ["served-%d" % i for i in range(257)]
    elif case == "unhashable-status":
        row["host_status"] = {"token": "private"}
    elif case == "unhashable-level":
        row["levels"]["ultra"] = ["private"]
    elif case == "unhashable-alias":
        row["served_aliases"] = [["private"]]
    elif case in ("missing-default", "missing-ceiling"):
        intent = "deep" if case == "missing-default" else "max"
        del row["levels"][intent]
        del row["admission"][intent]
    elif case in ("rejected-default", "rejected-ceiling"):
        row["admission"]["deep" if case == "rejected-default" else "max"] = "rejected"
    return data


@pytest.mark.parametrize("case", ["valid", "punctuation-model", "band-policy-data", "schema", "extra-key",
    "duplicate-role", "missing-role", "band-order", "role-class", "duplicate-host-class", "duplicate-host-model",
    "unknown-host", "missing-coding", "missing-entire-host", "bad-model-token", "level-alias",
    "duplicate-native-level", "admission-shape", "admission-state", "missing-default", "missing-ceiling",
    "rejected-default", "rejected-ceiling", "null-levels", "optional-fields", "unknown-encoding",
    "unknown-status", "mixed-status", "bad-aliases", "duplicate-aliases", "bad-alias-token",
    "long-effective-model", "too-many-aliases", "unhashable-status", "unhashable-level",
    "unhashable-alias", "null-default", "null-ceiling"])
def test_core_and_mr1_binding_validation_agree(case, tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(REPO / "tools"))
    provision = importlib.import_module("hierarchy_provision")
    data = fixture_case(case)
    expected_error = {
        "rejected-default": "binding_not_admitted: claude-code/coding intent deep for implementer; "
                            "probe the level or repair model-bindings.json",
        "rejected-ceiling": "binding_not_admitted: claude-code/coding intent max for implementer; "
                            "probe the level or repair model-bindings.json",
    }.get(case, "invalid_bindings")
    path = tmp_path / "model-bindings.json"
    path.write_text(json.dumps(data))
    monkeypatch.setattr(provision, "read_pinned_bindings", lambda setup, base: (path, path.read_bytes()))
    try:
        provision.load_model_bindings({}, tmp_path)
    except ValueError:
        tools_accepts = False
    else:
        tools_accepts = True
    try:
        model_select.validate_bindings(data, host_kinds=provision.hierarchy_hosts.TEAM_HOSTS)
    except model_select.ModelSelectionError as exc:
        assert str(exc) == expected_error
        core_accepts = False
    else:
        core_accepts = True
    assert core_accepts == tools_accepts
    assert tools_accepts == (case in ("valid", "punctuation-model", "band-policy-data",
                                     "null-levels", "optional-fields"))
    policy = {"team_id": "parity", "team_family": "first", "manager_family": "second",
              "target_shares": {"first": 0.7, "second": 0.3}, "family_order": ["first", "second"],
              "family_hosts": {"first": ["codex-cli"], "second": ["claude-code"]}, "flexible_tasks": ["T9"],
              "review_families": {"T4": {"primary": "first"}, "T5": {"primary": "second"},
                                  "T6": {"primary": "first", "whole": "second"},
                                  "T8": {"primary": "opposite", "second": "author"}}}
    try:
        model_select.select_model(data, policy, "T9", "implementer", [], subject="parity",
                                  host_kinds=provision.hierarchy_hosts.TEAM_HOSTS)
    except model_select.ModelSelectionError as exc:
        assert str(exc) == expected_error
        selection_accepts = False
    else:
        selection_accepts = True
    assert selection_accepts == tools_accepts


def test_large_valid_registry_has_mr1_parity(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(REPO / "tools"))
    provision = importlib.import_module("hierarchy_provision")
    data = fixture_case("valid")
    registry = tuple("host-%d" % i for i in range(8))
    templates = [row for row in data["hosts"] if row["host"] == "codex-cli"]
    data["hosts"] = [dict(copy.deepcopy(row), host=host) for host in registry for row in templates]
    assert len(data["hosts"]) == 32
    path = tmp_path / "large-model-bindings.json"
    path.write_text(json.dumps(data))
    monkeypatch.setattr(provision.hierarchy_hosts, "TEAM_HOSTS", registry)
    monkeypatch.setattr(provision, "read_pinned_bindings", lambda setup, base: (path, path.read_bytes()))
    expected_roles, expected_hosts, _, _ = provision.load_model_bindings({}, tmp_path)
    assert model_select.validate_bindings(data, host_kinds=registry) == (expected_roles, expected_hosts)


def test_mr4_registry_records_capabilities_without_admitting_hosts():
    data = fixture_case("valid")
    rows = {(row["host"], row["class"]): row for row in data["hosts"]}
    for model_class, model in (("frontier", "gemini-4-carbon"),
                               ("scout", "gemini-4-argon"),
                               ("mechanical", "gemini-3.8-flash")):
        row = rows["antigravity", model_class]
        assert row["model"] == model
        assert row["effort_encoding"] == "model_suffix"
        assert row["host_status"] == "planned"
        assert row["levels"] == {"light": "low", "standard": "medium", "deep": "high",
                                 "extended": None, "max": None, "ultra": None}
        assert set(row["admission"].values()) == {"unprobed"}
    grok = rows["grok", "coding"]
    assert grok["model"] == "grok-4.7"
    assert grok["host_status"] == "planned"
    assert grok["served_aliases"] == ["grok-4.7-build"]
    assert grok["levels"] == {"light": "low", "standard": "medium", "deep": "high",
                              "extended": "xhigh", "max": None, "ultra": None}
    assert set(grok["admission"].values()) == {"unprobed"}
    for row in data["hosts"]:
        assert list(row["levels"]) == ["light", "standard", "deep", "extended", "max", "ultra"]
        assert row["levels"]["ultra"] is None
        assert row["admission"]["ultra"] == "unprobed"


def test_mr4_optional_capabilities_have_validator_parity(tmp_path, monkeypatch):
    import tools.hierarchy_provision as provision
    data = fixture_case("valid")
    planned = copy.deepcopy(data["hosts"][0])
    planned.update(host="future-host", host_status="planned", effort_encoding="model_suffix",
                   served_aliases=["served-model"])
    planned["levels"].update(extended=None, max=None)
    data["hosts"].append(planned)
    path = tmp_path / "bindings.json"
    raw = json.dumps(data).encode()
    monkeypatch.setattr("tools.hierarchy_provision.read_pinned_bindings", lambda setup, base: (path, raw))
    roles, hosts, _, _ = provision.load_model_bindings({}, tmp_path)
    assert model_select.validate_bindings(data, host_kinds=provision.hierarchy_hosts.TEAM_HOSTS) == (roles, hosts)


def test_mr4_provision_renders_suffix_after_capability_admission():
    import tools.hierarchy_provision as provision
    data = fixture_case("valid")
    roles = {row["kind"]: row for row in data["roles"]}
    # Exercise rendering independently of the provisional registry classes/host plan.
    row = copy.deepcopy(data["hosts"][0])
    row.update(host="antigravity", model="gemini-4-carbon", effort_encoding="model_suffix")
    row["admission"]["deep"] = "admitted"
    bindings = (roles, {("antigravity", "coding"): row}, "0" * 64, REPO / "bindings.json")
    options, record = provision.planned_model_settings(
        bindings, "antigravity", "implementer", {"effort": "high"}, None)
    assert options["model"] == record["model"] == "gemini-4-carbon-high"


@pytest.mark.parametrize("model", [None, "gemini-4-carbon", "gemini-4-carbon-high"])
def test_mr4_provision_suffix_retries_and_refusals(model):
    import tools.hierarchy_provision as provision
    data = fixture_case("valid")
    roles = {row["kind"]: row for row in data["roles"]}
    row = copy.deepcopy(data["hosts"][0])
    row.update(host="antigravity", model="gemini-4-carbon", effort_encoding="model_suffix")
    row["levels"].update(extended=None, max=None)
    bindings = (roles, {("antigravity", "coding"): row}, "0" * 64, REPO / "bindings.json")
    options = {"model": model, "effort": "high"}
    before = copy.deepcopy((bindings, options))
    first = provision.planned_model_settings(bindings, "antigravity", "implementer", options, None)
    assert first[0]["model"] == first[1]["model"] == "gemini-4-carbon-high"
    assert first == provision.planned_model_settings(bindings, "antigravity", "implementer", *first)
    assert (bindings, options) == before
    with pytest.raises(ValueError, match="^implementer effort xhigh has no supported intent; "
                             "supported intents: light, standard, deep; choose a supported effort$"):
        provision.planned_model_settings(bindings, "antigravity", "implementer", {"effort": "xhigh"}, None)
    row["host_status"] = "planned"
    for _ in range(2):
        with pytest.raises(ValueError, match="host is planned; Teams support is not qualified"):
            provision.planned_model_settings(bindings, "antigravity", "implementer", options, None)


def test_mr4_served_alias_is_not_a_provision_model():
    import tools.hierarchy_provision as provision
    data = fixture_case("valid")
    roles = {row["kind"]: row for row in data["roles"]}
    row = copy.deepcopy(data["hosts"][0])
    row["served_aliases"] = ["usage-only"]
    bindings = (roles, {("claude-code", "coding"): row}, "0" * 64, REPO / "bindings.json")
    with pytest.raises(ValueError, match="^request model usage-only is not bound for host claude-code;"):
        provision.planned_model_settings(bindings, "claude-code", "implementer",
                                         {"model": "usage-only", "effort": "high"}, None)


@pytest.mark.parametrize("collision", ["suffix-flag", "suffix-base", "alias-base", "alias-suffix"])
@pytest.mark.parametrize("state", ["unprobed", "admitted", "rejected"])
@pytest.mark.parametrize("reverse", [False, True])
def test_mr4_2h_rendered_identity_collisions_refuse_in_both_validators(tmp_path, monkeypatch,
                                                                    collision, state, reverse):
    import tools.hierarchy_provision as provision
    data = fixture_case("valid")
    coding = next(r for r in data["hosts"] if (r["host"], r["class"]) == ("claude-code", "coding"))
    other = next(r for r in data["hosts"] if (r["host"], r["class"]) == ("claude-code", "frontier"))
    coding.update(model="m", effort_encoding="model_suffix")
    other["admission"]["deep"] = state
    if collision in ("suffix-flag", "suffix-base"):
        other["model"] = "m-high"
        if collision == "suffix-base":
            other["effort_encoding"] = "model_suffix"
    elif collision == "alias-base":
        coding["served_aliases"] = [other["model"]]
    else:
        other["served_aliases"] = ["m-high"]
    if reverse:
        data["hosts"].reverse()
    path = tmp_path / "bindings.json"
    raw = json.dumps(data).encode()
    monkeypatch.setattr("tools.hierarchy_provision.read_pinned_bindings", lambda setup, base: (path, raw))
    for _ in range(2):
        with pytest.raises(model_select.ModelSelectionError, match="^invalid_bindings$"):
            model_select.validate_bindings(data, host_kinds=provision.hierarchy_hosts.TEAM_HOSTS)
        with pytest.raises(ValueError, match="ambiguous effective model identity; repair model-bindings.json$"):
            provision.load_model_bindings({}, tmp_path)


@pytest.mark.parametrize("reverse", [False, True])
def test_mr4_2h_provision_never_chooses_an_ambiguous_first_match(reverse):
    import tools.hierarchy_provision as provision
    data = fixture_case("valid")
    roles = {r["kind"]: r for r in data["roles"]}
    coding, other = copy.deepcopy(data["hosts"][:2])
    coding.update(model="m", effort_encoding="model_suffix")
    other["model"] = "m-high"
    rows = [coding, other]
    if reverse:
        rows.reverse()
    bindings = (roles, {(r["host"], r["class"]): r for r in rows}, "0" * 64, REPO / "bindings.json")
    with pytest.raises(ValueError, match="^ambiguous model binding$"):
        provision.planned_model_settings(bindings, "claude-code", "implementer",
                                         {"model": "m-high", "effort": "high"}, None)


def test_mr4_2h_native_ultra_is_not_advertised_or_accepted(tmp_path, monkeypatch):
    import tools.hierarchy_provision as provision
    data = fixture_case("valid")
    assert all(row["levels"]["ultra"] is None for row in data["hosts"])
    row = next(r for r in data["hosts"] if (r["host"], r["class"]) == ("codex-cli", "coding"))
    row["levels"]["extended"] = "ultra"
    path = tmp_path / "bindings.json"
    raw = json.dumps(data).encode()
    monkeypatch.setattr("tools.hierarchy_provision.read_pinned_bindings", lambda setup, base: (path, raw))
    with pytest.raises(model_select.ModelSelectionError, match="^invalid_bindings$"):
        model_select.validate_bindings(data, host_kinds=provision.hierarchy_hosts.TEAM_HOSTS)
    with pytest.raises(ValueError, match="unknown native level 'ultra'; repair model-bindings.json$"):
        provision.load_model_bindings({}, tmp_path)


def project_model(host="codex-cli", model="project-code", **changes):
    return {"host": host, "class": "coding", "model": model, "levels": {"deep": "medium"},
            "admission": {"deep": "admitted"}, **changes}


def project_models(*rows):
    return json.dumps({"schema": "aegis.team-models/v1", "hosts": rows}).encode()


def project_file_errors():
    row = project_model()
    shipped = next(r["model"] for r in fixture_case("valid")["hosts"]
                   if (r["host"], r["class"]) == ("codex-cli", "coding"))
    yield b"{", "invalid JSON"
    yield b'{"hosts":[],"hosts":[]}', "duplicate JSON key 'hosts'"
    key = json.dumps("ｇｈｐ＿" + "A" * 88)
    yield ('{%s:0,%s:1}' % (key, key)).encode(), "duplicate JSON key '[REDACTED_TOKEN]'"
    yield b'{"schema":"other","hosts":[]}', "unsupported schema"
    yield b'{"schema":"aegis.team-models/v1","hosts":{}}', "hosts must be a list"
    yield b'{"hosts":[]}', "missing top-level keys"
    yield b'{"schema":"aegis.team-models/v1","hosts":[],"roles":[]}', "unexpected top-level keys"
    yield b" " * 262145, "input exceeds 262144 bytes"
    yield project_models(*([row] * 65)), "hosts must have at most 64 rows"
    yield project_models(None), "host must be an object"
    yield project_models({}), "missing host keys"
    yield project_models(dict(row, extra=True)), "unexpected host keys"
    yield project_models(dict(row, host="grok", host_status="selectable")), "unexpected host keys"
    yield project_models(dict(row, host="bad host")), "invalid host identifier"
    yield project_models(dict(row, host="unlisted", levels={})), "unknown host 'unlisted'"
    for host in ("antigravity", "grok"):
        yield (project_models(dict(row, host=host, effort_encoding="bad")),
               "host '%s' is planned; an owner row needs a selectable host" % host)
    yield project_models(dict(row, model=shipped)), "duplicate host/model row: codex-cli/" + shipped
    yield project_models(row, row), "duplicate host/model row: codex-cli/project-code"
    yield project_models(dict(row, served_aliases=[shipped])), "ambiguous effective model identity"
    yield (project_models(dict(row, effort_encoding="model_suffix"), project_model(model="project-code-medium")),
           "ambiguous effective model identity")
    yield project_models(dict(row, levels={"deep": "ultra"})), "unknown native level 'ultra'"
    yield project_models(dict(row, admission={})), "admission must map exactly supported intents"
    yield project_models(dict(row, admission={"deep": "maybe"})), "unknown admission value 'maybe'"


def project_selection_errors():
    row = project_model()
    yield dict(row, **{"class": "scout"}), "medium", (
        "implementer model project-code has class scout, requires class coding; choose model gpt-6.1-sol")
    yield project_model(model="ghp_" + "A" * 24, **{"class": "scout"}), "medium", (
        "implementer model [REDACTED_TOKEN] has class scout, requires class coding; choose model gpt-6.1-sol")
    yield dict(row, **{"class": "frontier"}), "medium", (
        "implementer model project-code has class frontier, requires class coding; choose model gpt-6.1-sol")
    yield row, "high", "implementer effort high has no supported intent; supported intents: deep; choose a supported effort"
    yield dict(row, admission={"deep": "rejected"}), "medium", (
        "binding_not_admitted: codex-cli/coding intent deep for implementer; probe the level or repair team-models.json")
    yield dict(row, levels={"light": "medium"}, admission={"light": "admitted"}), "medium", (
        "implementer effort medium maps to intent light outside band standard..max; choose an effort within the band")
    hint = "implementer has no effort; set %s (intent %s, %s) in request effort or team.json reasoning"
    yield row, None, hint % ("medium", "deep", "band default")
    yield dict(row, **{"class": "scout"}), None, hint % ("high", "deep", "band default")
    for deep in ({}, {"deep": None}, {"deep": "high"}):
        levels = {"extended": "xhigh", "standard": "low", **deep}
        states = {key: "unprobed" if key == "deep" else "admitted" for key in levels}
        yield dict(row, levels=levels, admission=states), None, hint % ("low", "standard", "in band")
    yield dict(row, admission={"deep": "unprobed"}), None, (
        "implementer model project-code has no admitted level inside band standard..max; "
        "probe the level or repair team-models.json")


@pytest.fixture
def project_registry(tmp_path, monkeypatch):
    import tools.hierarchy_provision as provision
    shipped = fixture_case("valid")
    monkeypatch.setattr("tools.hierarchy_provision.read_pinned_bindings",
                        lambda setup, base: (tmp_path / "bindings.json", json.dumps(shipped).encode()))
    return provision, shipped, tmp_path / "team-models.json"


def test_project_models_merge_and_select(tmp_path, project_registry):
    import hashlib
    import os
    provision, shipped, path = project_registry
    baseline = provision.load_model_bindings({}, tmp_path)
    assert baseline[:2] == model_select.validate_bindings(shipped, host_kinds=provision.hierarchy_hosts.TEAM_HOSTS)
    assert baseline[2:] == (hashlib.sha256(json.dumps(shipped).encode()).hexdigest(), tmp_path / "bindings.json")
    if os.name != "posix" or not provision.root_retention_supported():
        pytest.skip("project file reads require directory descriptors")
    path.write_bytes(project_models())
    assert provision.load_model_bindings({}, tmp_path) == baseline
    row = project_model(effort_encoding="model_suffix", served_aliases=["reported"])
    others = [project_model("claude-code")] + [project_model(model="extra-%d" % i) for i in range(62)]
    path.write_bytes(project_models(row, *others).ljust(262144))
    bindings = provision.load_model_bindings({}, tmp_path)
    roles, hosts, digest, source = bindings
    assert (roles, digest, source) == (baseline[0], baseline[2], baseline[3])
    expected = {(r["host"], r["class"], r["model"]): r for r in [row, *others]}
    assert hosts == {**baseline[1], **expected}
    default = provision.planned_model_settings(baseline, "codex-cli", "implementer", {"effort": "high"}, None)
    assert provision.planned_model_settings(bindings, "codex-cli", "implementer", {"effort": "high"}, None) == default
    assert "model_row_sha256" not in default[1]
    request = {"model": "project-code", "effort": "medium"}
    selected = provision.planned_model_settings(bindings, "codex-cli", "implementer", request, None)
    assert selected[0] == dict(request, model="project-code-medium")
    assert selected[1]["model_row_sha256"] == hashlib.sha256(provision.encoded(row)).hexdigest()
    assert selected[1]["bindings_sha256"] == digest
    assert selected[1]["intent"] == "deep" and selected[1]["model_from"] == "request"
    assert provision.planned_model_settings(bindings, "codex-cli", "implementer", *selected) == selected
    assert provision.planned_model_settings(bindings, "claude-code", "implementer", request, None)[0] == request

    def load(_):
        return provision.load_model_bindings({}, tmp_path)

    for raw, problem in project_file_errors():
        path.write_bytes(raw)
        with pytest.raises(ValueError) as caught:
            load(None)
        assert str(caught.value) == "invalid team models %s: %s; repair team-models.json" % (path, problem)
    for candidate, effort, problem in project_selection_errors():
        path.write_bytes(project_models(candidate))
        options = {"model": candidate["model"]}
        if effort is not None:
            options["effort"] = effort
        with pytest.raises(ValueError) as caught:
            provision.planned_model_settings(load(None), "codex-cli", "implementer", options, None)
        assert str(caught.value) == problem
    path.write_bytes(project_models(row))
    with ThreadPoolExecutor(max_workers=3) as pool:
        for result in pool.map(load, range(3)):
            assert provision.planned_model_settings(result, "codex-cli", "implementer", request, None) == selected


def test_project_models_cannot_repair_shipped_policy(tmp_path, project_registry):
    provision, shipped, path = project_registry
    row = next(r for r in shipped["hosts"] if (r["host"], r["class"]) == ("codex-cli", "coding"))
    shipped["hosts"].remove(row)
    path.write_bytes(project_models(row))
    with pytest.raises(ValueError) as caught:
        provision.load_model_bindings({}, tmp_path)
    assert str(caught.value) == ("invalid model bindings %s: missing host/class rows: codex-cli/coding; "
                                 "repair model-bindings.json" % (tmp_path / "bindings.json"))
    shipped["hosts"].append(row)
    row["admission"]["standard"] = "unprobed"
    path.write_bytes(b"{")
    with pytest.raises(provision.BindingAdmissionError) as caught:
        provision.load_model_bindings({}, tmp_path)
    assert str(caught.value) == ("binding_not_admitted: codex-cli/coding intent standard for orchestrator; "
                                 "probe the level or repair model-bindings.json")


def test_project_models_unsupported_reader(tmp_path, project_registry, monkeypatch):
    provision, _, path = project_registry
    monkeypatch.setattr("tools.hierarchy_provision.root_retention_supported", lambda: False)
    provision.load_model_bindings({}, tmp_path)
    path.write_bytes(project_models())
    with pytest.raises(ValueError) as caught:
        provision.load_model_bindings({}, tmp_path)
    assert str(caught.value) == ("invalid team models %s: secure file reads are unavailable on this platform; "
                                 "repair team-models.json" % path)


def test_project_models_refuse_links_and_replacement(tmp_path, project_registry, monkeypatch):
    import os
    from types import SimpleNamespace
    from tests.conftest import symlink_or_skip
    provision, _, path = project_registry
    if os.name != "posix" or not provision.root_retention_supported():
        pytest.skip("requires directory descriptors")
    actual = tmp_path / "actual"
    actual.write_bytes(project_models())
    symlink_or_skip(actual, path)
    with pytest.raises(ValueError) as caught:
        provision.load_model_bindings({}, tmp_path)
    assert str(caught.value) == ("invalid team models %s: symlink paths are not supported: %s; "
                                 "repair team-models.json" % (path, path))
    base = tmp_path / "base"
    base.mkdir()
    (base / path.name).write_bytes(project_models())
    moved = tmp_path / "moved"

    def swap(name, flags, **kwargs):
        fd = os.open(name, flags, **kwargs)
        if name == path.name and not moved.exists():
            base.rename(moved)
            base.mkdir()
            (base / path.name).write_bytes(project_models(project_model()))
        return fd

    monkeypatch.setattr("tools.hierarchy_provision.os", SimpleNamespace(**{**vars(os), "open": swap}))
    with pytest.raises(ValueError) as caught:
        provision.load_model_bindings({}, base)
    assert str(caught.value) == ("invalid team models %s: file changed during read; repair team-models.json"
                                 % (base / path.name))
    assert ("codex-cli", "coding", "project-code") in provision.load_model_bindings({}, base)[1]
