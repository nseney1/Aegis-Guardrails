"""Exercise pure route advice through the resolved profile and measured usage."""

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from aegis_core import team_hosts, team_profile
from tests.helpers_team_git import git, queue_seed_env

NOW = int(datetime(2026, 11, 16, 21, tzinfo=timezone.utc).timestamp())
RESET = "2026-11-16T22:00:00Z"
ROLE = "reviewer.correctness"
PREFIX = "model_settings.route_policy."


def document():
    roles = [{"kind": kind, "model_class": "coding",
              "band": {"floor": "light", "default": "standard", "ceiling": "deep"}}
             for kind in ("orchestrator", "decider", "implementer", "integrator", "reviewer")]
    bindings = [{"host": host, "class": "coding", "model": model,
                 "levels": {"light": "low", "standard": "medium", "deep": "high"},
                 "admission": dict.fromkeys(("light", "standard", "deep"), "admitted")}
                for host, model in (("birch", "orchard-alpha"), ("maple", "orchard-beta"))]
    registry = {
        "bindings": {"schema": "aegis.model-bindings/v1", "roles": roles, "hosts": bindings},
        "aliases": {"critique": ROLE},
        "tiers": [
            {"name": "swift", "host": "birch", "class": "coding", "effort": "deep", "window": "5h", "weight": 0.25},
            {"name": "steady", "host": "birch", "class": "coding", "effort": "standard", "window": "7d", "weight": 0.75},
            {"name": "spare", "host": "maple", "class": "coding", "effort": "standard", "window": "7d"},
        ],
        "chains": {ROLE: ["swift", "steady", "spare"], "style": ["swift"]},
    }
    return {
        "version": 1, "preset": "ci-only",
        "policy": {"landing": {"target_branch": "workbench/orchard"},
                   "review": {"require_cross_family": True,
                              "lenses": [{"name": "style", "host_pref": ["birch"], "voting": False}]}},
        "model_settings": {
            "hosts": {"cedar": {"kind": "codex-cli"}, "birch": {"kind": "claude-code"}, "maple": {"kind": "claude-code"}},
            "roles": {"writer": {"hosts": ["cedar"]}, ROLE: {"hosts": ["birch", "maple"]}},
            "capacity": {
                "birch": {"usage_source": "subscription-window",
                          "window_thresholds": {"5h": {"route_pct": 85, "flex_route_pct": 65}}},
                "maple": {"usage_source": "subscription-window"},
            },
            "route_policy": registry,
        },
    }


def attempt(status="current", deadline=NOW + 60):
    return {"id": "review-attempt-17", "status": status, "deadline": deadline}


def usage(window, pct, reset=RESET):
    return {"windows": {window: {"used_pct": pct, "resets_at": reset}}}


def advise(resolved, measurements, *, role=ROLE, request=None, now=NOW, family="codex", blind=False):
    return team_hosts.route_advice(resolved, role, measurements, attempt() if request is None else request,
                                   now=now, writer_family=family, blind=blind)


@pytest.mark.parametrize("mode", ["import", "neutral", "declared"])
def test_profile_startup_loads_selector_only_for_route_policy(tmp_path, mode):
    root = Path(__file__).resolve().parents[3]
    environment = dict(os.environ, PYTHONPATH=str(root))
    environment.pop("AEGIS_WORKSPACE", None)
    watched = ["aegis_core.model_select", "aegis_core.team_route_policy"]
    script = """import json
import sys

from aegis_core import team_profile

mode, repo, watched = json.loads(sys.argv[1])
if mode != "import":
    team_profile.resolve(repo=repo)
loaded = [name for name in watched if name in sys.modules]
refusal = None
if mode == "declared":
    hosts = repo["model_settings"]["route_policy"]["bindings"]["hosts"]
    hosts.append(hosts[0])
    try:
        team_profile.resolve(repo=repo)
    except team_profile.ProfileError as error:
        refusal = [str(error), error.path]
print(json.dumps([loaded, refusal]))
"""
    args = json.dumps([mode, document() if mode == "declared" else None, watched])
    result = subprocess.run([sys.executable, "-c", script, args], cwd=tmp_path, env=environment,
                            capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, result.stderr
    expected = [watched, ["invalid route model bindings", PREFIX + "bindings"]] if mode == "declared" else [[], None]
    assert json.loads(result.stdout) == expected


def test_route_registry_refuses_invalid_combinations_at_load():
    doc = document()
    settings = doc["model_settings"]["route_policy"]
    resolved = team_profile.resolve(repo=doc)
    assert resolved["profile"]["model_settings"]["route_policy"] == settings
    for field, key, value, path in (
        ("aliases", "critique", "unknown", "aliases.critique"),
        ("aliases", "style", ROLE, "aliases.style"),
        ("aliases", "review", ROLE, "aliases.review"),
        ("tiers", 0, {**settings["tiers"][0], "effort": "ultra"}, "tiers.0.effort"),
        ("tiers", 0, {**settings["tiers"][0], "effort": "wrong"}, "tiers.0.effort"),
        ("tiers", 1, {**settings["tiers"][1], "name": "swift"}, "tiers.1.name"),
        ("chains", "style", ["spare"], "chains.style.0"),
        ("chains", ROLE, ["swift", "swift"], "chains.reviewer.correctness.1"),
        ("chains", "unknown", ["swift"], "chains.unknown"),
    ):
        bad = deepcopy(doc)
        bad["model_settings"]["route_policy"][field][key] = value
        for _ in range(2):
            with pytest.raises(team_profile.ProfileError) as refused:
                team_profile.resolve(repo=bad)
            assert refused.value.exit_code == 1 and refused.value.layer == "repo"
            assert refused.value.path == PREFIX + path
    settings["bindings"]["hosts"][0]["admission"]["light"] = "unprobed"
    settings["tiers"][0]["effort"] = "light"
    with pytest.raises(team_profile.ProfileError) as refused:
        team_profile.resolve(repo=doc)
    assert refused.value.path == PREFIX + "tiers.0.effort"


def test_host_limit_applies_to_every_tier_and_only_winning_preferences_count():
    doc = document()
    data = {"swift": usage("5h", 85), "steady": usage("7d", 30)}
    resolved = team_profile.resolve(repo=doc)
    result = advise(resolved, data, role="critique")
    assert result["decision"] == "route" and result["role"] == ROLE
    assert result["held_tiers"] == ["swift", "steady"]
    binding = result["binding"]
    assert (binding["tier"], binding["host"], binding["model"], binding["effort"]) == (
        "spare", "maple", "orchard-beta", "medium")
    assert (binding["window"], binding["weight"]) == ("7d", 1)
    assert result["usage"] is None
    assert result["availability"] == {"held": False, "reason": "unknown", "until": None, "since": NOW}
    assert result["provenance"]["alias"]["layer"] == "repo"
    assert advise(resolved, {"swift": usage("5h", 75)})["binding"]["tier"] == "swift"
    doc["model_settings"]["route_policy"]["overrides"] = [
        {"role": ROLE, "tier": "steady", "starts_at": NOW, "expires_at": NOW + 10}]
    resolved = team_profile.resolve(repo=doc)
    held = advise(resolved, data)
    assert held["held_tiers"] == ["steady", "swift"] and held["binding"]["tier"] == "spare"
    assert "override" not in held["provenance"]
    data["swift"] = usage("5h", 20)
    result = advise(resolved, data)
    binding = result["binding"]
    assert (binding["tier"], binding["model"], binding["effort"], binding["weight"]) == (
        "steady", "orchard-alpha", "medium", 0.75)
    assert result["usage"] == {"windows": {"5h": {"used_pct": 20, "resets_at": RESET},
                                          "7d": {"used_pct": 30, "resets_at": RESET}}}
    assert result["reason"] == "The configured route has current capacity."
    assert result["provenance"]["weight"]["path"] == ["model_settings", "route_policy", "tiers", "1", "weight"]
    assert result["provenance"]["override"]["layer"] == "repo"


def test_allowed_hosts_never_replace_evidence():
    resolved = team_profile.resolve(repo=document())
    data = {"steady": usage("7d", 100)}
    style = advise(resolved, data, role="style")
    assert style["decision"] == "hold" and style["held_tiers"] == ["swift"]
    assert style["availability"] == {"held": True, "reason": "limit", "until": NOW + 3600, "since": NOW}
    assert style["usage"] is None

    def choose(allowed, request=None):
        return team_hosts.route_advice(resolved, ROLE, data, request or attempt(), now=NOW,
                                       writer_family="codex", allowed_hosts=allowed)

    assert choose(None) == advise(resolved, data)
    for allowed in (frozenset(), frozenset({"cedar"})):
        denied = choose(allowed)
        assert denied["decision"] == "unavailable" and denied["held_tiers"] == []
        assert denied["binding"] is denied["availability"] is None
    only = choose(frozenset({"birch"}))
    assert only["decision"] == "hold" and only["held_tiers"] == ["swift", "steady"]
    peer = choose(frozenset({"maple"}))
    assert peer["binding"]["host"] == "maple" and peer["held_tiers"] == []
    for bad in ({"birch"}, frozenset({"missing"}), frozenset({1}), ["maple"]):
        assert choose(bad)["decision"] == "refused"
        assert choose(bad, attempt("settled"))["decision"] == "historical"
    for bad in (None, [], {"swift": usage("5h", 10), "retired": {}}, dict.fromkeys(map(str, range(33)))):
        result = advise(resolved, bad)
        assert result["decision"] == "unavailable" and result["availability"] is None


def test_joined_readings_are_never_truncated():
    resolved = team_profile.resolve(repo=document())
    rows = {str(i) + "h": {"used_pct": 10, "resets_at": RESET} for i in range(1, 9)}
    data = {"swift": {"windows": rows}, "steady": usage("9h", 20)}
    for extra in (data["steady"], {"window": rows["5h"]}, None):
        result = advise(resolved, {"swift": data["swift"], "steady": extra})
        assert result["binding"]["tier"] == "swift" and result["usage"] is None
        assert result["reason"] == "The configured route is available; its current usage is unknown."
    data["steady"] = usage("9h", 100)
    assert advise(resolved, data)["held_tiers"] == ["swift", "steady"]


def test_credit_tiers_share_a_balance():
    doc = document()
    settings = doc["model_settings"]
    settings["capacity"]["birch"] = {"usage_source": "credits"}
    for tier in settings["route_policy"]["tiers"][:2]:
        del tier["window"]
    resolved = team_profile.resolve(repo=doc)
    for data in ({}, {"swift": {"credits_left": 10}, "steady": {"credits_left": 0}}):
        assert advise(resolved, data)["held_tiers"] == ["swift", "steady"]
    shared = advise(resolved, {"steady": {"credits_left": 10}})
    assert shared["binding"]["tier"] == "swift" and shared["usage"] == {"credits_left": 10}


def test_policy_refusal_and_unavailable_host_have_distinct_fixed_reasons():
    resolved = team_profile.resolve(repo=document())
    eligible = {"swift": usage("5h", 75)}
    style = advise(resolved, eligible, role="style")
    named = advise(resolved, eligible, blind=True)
    forbidden = advise(resolved, {"swift": {"private": "private staff account"}}, role="style", blind=True)
    unavailable = advise(resolved, {"retired": {"private": "private staff account"}, **eligible})
    same_family = advise(resolved, eligible, blind=True, family="claude")
    assert style["decision"] == "hold" and style["held_tiers"] == ["swift"]
    assert named["decision"] == "route" and named["binding"]["family"] == "claude"
    assert forbidden["decision"] == same_family["decision"] == "refused"
    assert unavailable["decision"] == "unavailable"
    assert forbidden["reason"] != unavailable["reason"]
    assert "private staff account" not in repr((forbidden, unavailable))
    for reading in (usage("5h", 2, "2026-11-16T21:00:00Z"), usage("7d", 2), {"private": "private staff account"}):
        unknown = advise(resolved, {"swift": reading})
        assert unknown["decision"] == "route" and unknown["binding"]["tier"] == "swift"
        assert unknown["usage"] is None and "private staff account" not in repr(unknown)
        assert unknown["reason"] == "The configured route is available; its current usage is unknown."


def test_binding_provenance_requires_matching_resolved_value():
    resolved = team_profile.resolve(repo=document())
    row = resolved["profile"]["model_settings"]["route_policy"]["bindings"]["hosts"][0]
    row["model"] = "orchard-revised"
    result = advise(resolved, {"swift": usage("5h", 1)})
    assert result["binding"]["model"] == "orchard-revised"
    assert result["provenance"]["model"]["layer"] == "unknown"
    assert result["provenance"]["host"]["layer"] == "repo"


@pytest.mark.parametrize("patch", [
    {"bindings": {"hosts": "untrusted-path"}},
    {"tiers": [{} for _ in range(33)]},
    {"aliases": {"critique": "reviewer.correctness\nstyle"}},
    {"overrides": [{"role": ROLE, "tier": "swift", "starts_at": NOW + 10, "expires_at": NOW}]},
])
def test_closed_route_registry_refuses_malformed_inputs(patch):
    doc = document()
    doc["model_settings"]["route_policy"].update(patch)
    with pytest.raises(team_profile.ProfileError) as refused:
        team_profile.resolve(repo=doc)
    assert refused.value.exit_code == 1 and refused.value.path.startswith(PREFIX)
    assert "untrusted-path" not in str(refused.value)


@pytest.mark.parametrize("measurements", [
    {"swift": {"windows": {"5h": {"used_pct": 20, "resets_at": RESET + "\nforged"}}}},
    {"swift": {"windows": {"5h": {"used_pct": float("nan"), "resets_at": RESET}}}},
    {"swift": {"credits_left": -1}},
    {"swift": {"windows": {f"{index + 1}h": {} for index in range(9)}}},
])
def test_damaged_observation_keeps_plan_with_unknown_usage(measurements):
    resolved = team_profile.resolve(repo=document())
    selected = advise(resolved, {**measurements, "steady": usage("7d", 20)})
    assert selected["decision"] == "route" and selected["binding"]["tier"] == "swift"
    assert selected["held_tiers"] == []
    assert selected["usage"] is None
    assert advise(resolved, measurements)["binding"]["tier"] == "swift"


def test_current_advice_replays_and_historical_attempts_have_no_route():
    resolved = team_profile.resolve(repo=document())
    capacity, request = {"swift": usage("5h", 10)}, attempt()
    before = deepcopy((resolved, capacity, request))

    def choose(_):
        return advise(resolved, capacity, request=request)

    with ThreadPoolExecutor(max_workers=3) as pool:
        decisions = tuple(pool.map(choose, range(6)))
    assert all(decision == decisions[0] for decision in decisions)
    assert decisions[0]["attempt"] == request["id"] and decisions[0]["disposition"] == "current"
    assert decisions[0]["decision"] == "route"
    assert (resolved, capacity, request) == before
    for request in (attempt("settled"), attempt("expired"), attempt(deadline=NOW)):
        decision = advise(resolved, capacity, request=request)
        assert (decision["decision"], decision["disposition"], decision["binding"]) == (
            "historical", "historical", None)
    malformed = advise(resolved, capacity, request=attempt("secret status"))
    assert malformed["decision"] == "refused" and "secret status" not in repr(malformed)


@pytest.mark.parametrize("offset,tier", [(-1, "swift"), (0, "spare"), (9, "spare"), (10, "swift")])
def test_timed_override_inside_and_outside_its_window(offset, tier):
    doc = document()
    doc["model_settings"]["route_policy"]["overrides"] = [
        {"role": ROLE, "tier": "spare", "starts_at": NOW, "expires_at": NOW + 10},
    ]
    resolved = team_profile.resolve(repo=doc)
    result = advise(resolved, {"swift": usage("5h", 20), "spare": usage("7d", 30)}, now=NOW + offset)
    assert result["binding"]["tier"] == tier
    if tier == "spare":
        assert result["provenance"]["override"]["path"][-2:] == ["0", "tier"]


def test_pinned_and_exhausted_chains():
    doc = document()
    doc["model_settings"]["roles"][ROLE]["pinned_family"] = True
    registry = doc["model_settings"]["route_policy"]
    registry["chains"][ROLE] = ["swift", "steady"]
    resolved = team_profile.resolve(repo=doc)
    data = {"swift": usage("5h", 95), "steady": usage("7d", 20)}
    pinned = advise(resolved, data)
    assert pinned["decision"] == "hold" and pinned["held_tiers"] == ["swift"]
    doc["model_settings"]["roles"][ROLE]["pinned_family"] = False
    result = advise(team_profile.resolve(repo=doc), {"swift": usage("5h", 95), "steady": usage("7d", 99)})
    assert result["decision"] == "hold" and result["held_tiers"] == ["swift", "steady"]
    doc["model_settings"]["roles"][ROLE]["pinned_family"] = True
    registry["overrides"] = [{"role": ROLE, "tier": "steady", "starts_at": NOW, "expires_at": NOW + 10}]
    with pytest.raises(team_profile.ProfileError) as refused:
        team_profile.resolve(repo=doc)
    assert refused.value.path == PREFIX + "overrides.0.tier"


def test_neutral_repository_and_configured_binding(tmp_path):
    if not team_profile.descriptor_supported():
        pytest.skip("requires descriptor-relative nofollow operations")
    if shutil.which("git") is None:
        pytest.skip("needs git")
    env = queue_seed_env(tmp_path)
    git(tmp_path, "init", "-q", "-b", "workbench/orchard", env=env)
    path = tmp_path.joinpath(*team_profile.REPO_PATH)
    path.parent.mkdir(parents=True)
    neutral = {"version": 1, "policy": {"landing": {"target_branch": "workbench/orchard"}}}
    path.write_text(json.dumps(neutral), encoding="utf-8")
    loaded = team_profile.load(tmp_path, user_root=tmp_path)
    assert git(tmp_path, "symbolic-ref", "--short", "HEAD", env=env).strip() == b"workbench/orchard"
    assert team_hosts.HostCapacity(loaded).check("primary", "writer")["decision"] == "go"
    assert advise(loaded, {})["decision"] == "refused"
    doc = document()
    path.write_text(json.dumps(doc), encoding="utf-8")
    loaded = team_profile.load(tmp_path, user_root=tmp_path)
    data = {"swift": usage("5h", 10)}
    assert advise(loaded, data)["binding"]["model"] == "orchard-alpha"
    doc["model_settings"]["route_policy"]["bindings"]["hosts"][0]["model"] = "orchard-gamma"
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert advise(team_profile.load(tmp_path, user_root=tmp_path), data)["binding"]["model"] == "orchard-gamma"


def test_deep_reviewer_refuses_standard_fallback_at_load():
    doc = document()
    registry = doc["model_settings"]["route_policy"]
    reviewer = next(role for role in registry["bindings"]["roles"] if role["kind"] == "reviewer")
    reviewer["band"] = dict.fromkeys(("floor", "default", "ceiling"), "deep")
    with pytest.raises(team_profile.ProfileError, match="^route tier effort is outside the binding role band$") as error:
        team_profile.resolve(repo=doc)
    assert error.value.path == PREFIX + "chains.reviewer.correctness.1"


@pytest.mark.parametrize("model_class", ["coding", "scout", "frontier", "mechanical"])
@pytest.mark.parametrize("effort", ["light", "standard", "deep"])
@pytest.mark.parametrize("mode", ["load", "override", "fallback"])
def test_role_band_qualifies_every_chain_entry(model_class, effort, mode):
    doc = document()
    registry = doc["model_settings"]["route_policy"]
    reviewer = next(role for role in registry["bindings"]["roles"] if role["kind"] == "reviewer")
    reviewer["band"] = dict.fromkeys(("floor", "default", "ceiling"), "standard")
    registry["tiers"][0]["effort"] = "standard"
    registry["tiers"][1].update({"class": model_class, "effort": effort})
    if model_class != "coding":
        registry["bindings"]["hosts"].append({
            **registry["bindings"]["hosts"][0], "class": model_class, "model": "orchard-" + model_class,
        })
    if mode == "override":
        registry["overrides"] = [{"role": ROLE, "tier": "steady", "starts_at": NOW, "expires_at": NOW + 30}]
    if model_class != "coding" or effort != "standard":
        reason = ("route tier class differs from the binding role class" if model_class != "coding"
                  else "route tier effort is outside the binding role band")
        with pytest.raises(team_profile.ProfileError, match="^" + reason + "$") as error:
            team_profile.resolve(repo=doc)
        assert (error.value.path, error.value.layer, error.value.exit_code) == (PREFIX + "chains." + ROLE + ".1", "repo", 1)
        return
    resolved = team_profile.resolve(repo=doc)
    data = {"swift": usage("5h", 90 if mode == "fallback" else 20), "steady": usage("7d", 20)}
    advice = advise(resolved, data, role="critique")
    assert advice["decision"] == "route"
    assert advice["binding"]["tier"] == {"load": "swift", "override": "steady", "fallback": "spare"}[mode]


@pytest.mark.parametrize("job,binding_role", [
    ("writer", "implementer"),
    ("research", "implementer"),
    ("doc", "implementer"),
    (ROLE, "reviewer"),
    ("reviewer.security", "reviewer"),
    ("lens.extra", "reviewer"),
    ("style", "reviewer"),
])
def test_each_job_uses_its_binding_role(job, binding_role):
    doc = document()
    doc["policy"]["review"]["require_cross_family"] = False
    settings = doc["model_settings"]
    if job not in ("doc", "style"):
        settings["roles"][job] = {"hosts": ["birch"]}
    registry = settings["route_policy"]
    registry["chains"] = {job: ["swift"]}
    registry["aliases"] = {}
    registry["tiers"][0]["effort"] = "standard"
    declaration = next(role for role in registry["bindings"]["roles"] if role["kind"] == binding_role)
    declaration["band"] = dict.fromkeys(("floor", "default", "ceiling"), "deep")
    with pytest.raises(team_profile.ProfileError, match="^route tier effort is outside the binding role band$") as error:
        team_profile.resolve(repo=doc)
    assert error.value.path == PREFIX + "chains." + job + ".0"


def writer_family_document(pinned, cross_family):
    doc = document()
    doc["policy"]["review"]["require_cross_family"] = cross_family
    settings = doc["model_settings"]
    settings["roles"]["writer"] = {"hosts": ["cedar"] if pinned else ["cedar", "birch"], "pinned_family": pinned}
    settings["roles"][ROLE]["hosts"] = ["birch"] if (pinned and cross_family) else ["birch", "cedar"]
    settings["roles"]["reviewer.security"] = {"hosts": ["birch"], "pinned_family": True}
    settings["capacity"]["cedar"] = {"usage_source": "subscription-window"}
    registry = settings["route_policy"]
    first_binding = registry["bindings"]["hosts"][0]
    registry["bindings"]["hosts"].append({**first_binding, "host": "cedar", "model": "orchard-cedar"})
    registry["tiers"].append({"name": "cedar-vote", "host": "cedar", "class": "coding",
                              "effort": "standard", "window": "7d"})
    registry["chains"][ROLE] = ["swift"] if (pinned and cross_family) else ["swift", "cedar-vote"]
    registry["chains"]["reviewer.security"] = ["swift"]
    return doc


@pytest.mark.parametrize("pinned", [False, True], ids=["two-writer-families", "pinned-writer"])
@pytest.mark.parametrize("cross_family", [False, True], ids=["any-family", "cross-family"])
@pytest.mark.parametrize("blind", [False, True], ids=["ordinary", "blind"])
@pytest.mark.parametrize("family", ["codex", "unknown"], ids=["writer-family", "outside-family"])
@pytest.mark.parametrize("role", [ROLE, "reviewer.security"], ids=["correctness", "pinned-security"])
def test_independent_advice_uses_all_writer_families(pinned, cross_family, blind, family, role):
    doc = writer_family_document(pinned, cross_family)
    if cross_family and not pinned:
        with pytest.raises(team_profile.ProfileError, match="^cross-family review route reaches the writer family$"):
            team_profile.resolve(repo=doc)
        return
    resolved = team_profile.resolve(repo=doc)
    independent = blind or (cross_family and role == ROLE)
    expected = "refused" if independent and (not pinned or family == "unknown") else "route"
    data = {"swift": usage("5h", 20), "cedar-vote": usage("7d", 20)}
    result = advise(resolved, data, role=role, blind=blind, family=family)
    assert result["decision"] == expected
    if expected == "route":
        assert result["binding"]["host"] == "birch"
    else:
        assert result["binding"] is None and result["held_tiers"] == []


@pytest.mark.parametrize("family", ["claude", "codex"])
def test_independent_advice_counts_writer_restarts_after_terminal(family):
    doc = writer_family_document(False, False)
    doc["model_settings"]["capacity"]["cedar"]["fallback"] = {"writer": ["hold"]}
    resolved = team_profile.resolve(repo=doc)
    data = {"swift": usage("5h", 20), "cedar-vote": usage("7d", 20)}
    result = advise(resolved, data, blind=True, family=family)
    assert result["decision"] == "refused" and result["binding"] is None
