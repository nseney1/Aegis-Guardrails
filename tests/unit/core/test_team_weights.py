# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Host accounting through resolved profiles, independent of routing and live use."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import replace
import json
import math

import pytest

from aegis_core import team_profile as profile, team_weights
from tests.unit.core.test_team_route_policy import document as route_document


ACCOUNTING = "model_settings.accounting"
ROW = ACCOUNTING + ".weights.elm"
GOVERNED = "governance policy is repository-only; use the approval-before-merge path"


def document():
    return {"version": 1, "preset": "ci-only", "model_settings": {
        "hosts": {"lake.east": {"kind": "codex-cli"}, "elm": {"kind": "claude-code"},
                  "reed": {"kind": "claude-code"}},
        "roles": {"writer": {"hosts": ["elm", "reed"]}},
        "accounting": {"baseline_host": "lake.east", "weights": {
            "elm": {"value": 0.25, "source": "measured 2026-01-05"}}},
    }}


def settings(repo):
    return profile.resolve(repo=repo)["profile"]["model_settings"]


def refused(reason, path, layer="repo", **kwargs):
    with pytest.raises(profile.ProfileError) as caught:
        profile.resolve(**kwargs)
    error = caught.value
    assert (str(error), error.layer, error.path, error.exit_code) == (reason, layer, path, 1)


def test_weight_table():
    current = settings(document())
    table = team_weights.effective_weights(current)
    assert table == {
        "baseline_host": "lake.east", "baseline_source": "profile",
        "hosts": {
            "elm": {"weight": 0.25, "origin": "host", "source": "measured 2026-01-05"},
            "lake.east": {"weight": 1.0, "origin": "profile", "source": "profile"},
            "reed": {"weight": "unknown", "origin": "unknown", "source": "unknown"},
        },
        "tiers": {},
    }
    assert list(table) == ["baseline_host", "baseline_source", "hosts", "tiers"]
    assert list(table["hosts"]) == ["elm", "lake.east", "reed"]
    assert all(list(row) == ["weight", "origin", "source"] for row in table["hosts"].values())


def test_registry_baseline(monkeypatch):
    for preset, alias in (("solo", None), ("ci-only", None), ("pair", "review"), ("mixed", "review")):
        table = team_weights.effective_weights(settings({"preset": preset}))
        assert table["baseline_host"] == alias
        assert table["baseline_source"] == ("registry" if alias else "no_baseline")
        if alias:
            assert table["hosts"][alias] == {"weight": 1.0, "origin": "registry", "source": "registry"}

    repo = document()
    accounting = repo["model_settings"]["accounting"]
    del accounting["baseline_host"]
    table = team_weights.effective_weights(settings(repo))
    assert table["baseline_host"] is None and table["baseline_source"] == "no_baseline"
    assert table["hosts"] == {alias: {"weight": "unknown", "origin": "no_baseline", "source": "no baseline"}
                              for alias in ("elm", "lake.east", "reed")}
    accounting["baseline_host"] = "reed"
    assert team_weights.effective_weights(settings(repo))["hosts"]["reed"]["weight"] == 1.0

    hosts = team_weights.all_hosts()
    assert [host.id for host in hosts if host.team_baseline] == ["claude-code"]
    changed = tuple(replace(host, team_baseline=host.id == "codex-cli") for host in hosts)
    monkeypatch.setattr(team_weights, "all_hosts", lambda: changed)
    assert team_weights.effective_weights(settings({"preset": "pair"}))["baseline_host"] == "primary"


@pytest.mark.parametrize("layer", ["user", "flags"])
def test_accounting_layers(layer):
    repo = document()
    for value in ({}, document()["model_settings"]["accounting"]):
        overlay = {layer: {"model_settings": {"accounting": value}}}
        refused(GOVERNED, None, layer, **overlay)
        repo["model_settings"]["accounting"] = value
        refused(GOVERNED, None, layer, repo=repo, **overlay)
    for value in ({"weights": {"elm": {}}}, {"baseline_host": "gone"}):
        refused(GOVERNED, None, layer, **{layer: {"model_settings": {"accounting": value}}})
    bad = {"model_settings": {"accounting": {"baseline_host": False}}}
    refused("wrong type: " + ACCOUNTING + ".baseline_host", ACCOUNTING + ".baseline_host", layer, **{layer: bad})
    refused("wrong type: " + ACCOUNTING + ".baseline_host", ACCOUNTING + ".baseline_host",
            repo=bad, user={"unknown": 1})


def test_accounting_refusals():
    def reject(accounting, reason, path):
        repo = document()
        repo["model_settings"]["accounting"] = accounting
        refused(reason + path if reason.endswith(": ") else reason, path, repo=repo)

    def row(item, reason, path):
        reject({"weights": {"elm": item}}, reason, path)

    reject({"extra": 1}, "unknown key: ", ACCOUNTING + ".extra")
    reject({"weights": {"bad name": {}}}, "unknown key: ", ACCOUNTING + ".weights")
    row({"extra": 1}, "unknown key: ", ROW + ".extra")
    reject({"baseline_host": "bad name"}, "invalid identifier: ", ACCOUNTING + ".baseline_host")
    reject({"baseline_host": "a" * 65}, "profile string size limit exceeded", ACCOUNTING + ".baseline_host")
    reject({"weights": {f"h{i}": {} for i in range(17)}}, "profile object size limit exceeded", ACCOUNTING + ".weights")
    for value in (True, "0", None):
        row({"value": value}, "wrong type: ", ROW + ".value")
    for value in (-1, 1000001, math.nan, math.inf):
        row({"value": value}, "value out of range: ", ROW + ".value")
    for source in ("", "   ", "bad\n", "café"):
        row({"source": source}, "invalid identifier: ", ROW + ".source")
    row({"source": "a" * 129}, "profile string size limit exceeded", ROW + ".source")
    row({"source": False}, "wrong type: ", ROW + ".source")
    reject({"baseline_host": "gone", "weights": {"alien": {}}}, "undeclared baseline host",
           ACCOUNTING + ".baseline_host")
    reject({"weights": {"gone": {}, "alien": {}}}, "undeclared weight host", ACCOUNTING + ".weights.alien")
    for incomplete in ({"value": 0}, {"source": "measured"}, {}):
        row(incomplete, "weight needs value and source", ROW)
    zero = {"value": 0, "source": "measured"}
    reject({"baseline_host": "elm", "weights": {"elm": zero}}, "baseline weight must be one", ROW + ".value")
    refused("baseline weight must be one", ACCOUNTING + ".weights.review.value",
            repo={"preset": "pair", "model_settings": {"accounting": {"weights": {"review": zero}}}})


def test_file_refusals_and_retry(tmp_path):
    if not profile.descriptor_supported():
        pytest.skip("requires descriptor-relative nofollow operations")
    target = tmp_path.joinpath(*profile.REPO_PATH)
    target.parent.mkdir(parents=True)
    for fragment, reason in [('{"weights":{},"weights":{}}', "duplicate key in profile JSON"),
                             ('{"weights":{"elm":{"value":NaN}}}', "invalid profile JSON")]:
        target.write_text('{"version":1,"model_settings":{"accounting":' + fragment + '}}', encoding="utf-8")
        with pytest.raises(profile.ProfileError) as caught:
            profile.load(tmp_path, user_root=tmp_path)
        error = caught.value
        assert (str(error), error.layer, error.path, error.exit_code) == (reason, "repo", None, 1)
    target.write_text(json.dumps(document()), encoding="utf-8")
    assert profile.load(tmp_path, user_root=tmp_path)["profile"]["model_settings"] == settings(document())


def test_limits_and_baseline_source():
    current = document()["model_settings"]
    current["hosts"].update({f"h{i}": {"kind": "codex-cli"} for i in range(13)})
    weights = {name: {"value": 1000000, "source": "!" * 128} for name in current["hosts"]}
    weights["lake.east"] = {"value": 1, "source": "chosen"}
    current["accounting"]["weights"] = weights
    checked = settings({"preset": "ci-only", "model_settings": current})
    table = team_weights.effective_weights(checked)
    assert len(table["hosts"]) == 16
    assert table["hosts"]["lake.east"] == {"weight": 1.0, "origin": "profile", "source": "chosen"}
    assert table["hosts"]["elm"] == {"weight": 1000000, "origin": "host", "source": "!" * 128}


def test_equivalent_total():
    repo = document()
    rows = repo["model_settings"]["accounting"]["weights"]
    raw = {"lake.east": 3, "elm": 8}
    for weight, expected in ((0.25, 5.0), (0, 3.0)):
        rows["elm"]["value"] = weight
        current = settings(repo)
        before = deepcopy((current, raw))
        for amounts in (raw, dict(reversed(raw.items()))):
            result = team_weights.equivalent_total(current, amounts)
            assert result == {"total": expected, "missing": []}
        assert (current, raw) == before
    rows["elm"]["value"] = 1000000
    rows["reed"] = {"value": 1, "source": "measured"}
    result = team_weights.equivalent_total(settings(repo), {"elm": 10**15, "reed": 1})
    assert type(result["total"]) is float
    assert result == {"total": math.fsum((10**15 * 1000000, 1)), "missing": []}


def test_missing_weights():
    repo = document()
    current = settings(repo)
    raw = {"alien": 1, "reed": 0, "elm": None, "lake.east": 5}
    assert team_weights.equivalent_total(current, raw) == {"total": None, "missing": ["alien", "elm", "reed"]}
    assert team_weights.equivalent_total(current, {}) == {"total": 0.0, "missing": []}
    assert team_weights.equivalent_total(current, {"lake.east": 5, "reed": 0}) == {"total": None, "missing": ["reed"]}
    accounting = repo["model_settings"]["accounting"]
    accounting["weights"]["reed"] = {"value": 0, "source": "free"}
    assert team_weights.equivalent_total(settings(repo), {"lake.east": 5, "reed": 7}) == {"total": 5.0, "missing": []}
    del accounting["baseline_host"]
    current = settings(repo)
    assert team_weights.equivalent_total(current, {}) == {"total": None, "missing": []}
    assert team_weights.equivalent_total(current, raw) == {"total": None, "missing": sorted(raw)}


def test_raw_validation():
    class Totals(dict):
        pass

    for current in (settings(document()), settings({"preset": "solo"})):
        for raw in ([], Totals(), {1: 0}, {"bad alias": 0}, {"alias\n": 0}, {"a" * 65: 0},
                    {f"h{i}": 0 for i in range(17)},
                    *({"alien": value} for value in (True, -1, "1", 10**15 + 1, math.nan, math.inf))):
            with pytest.raises(ValueError, match="^invalid raw totals$"):
                team_weights.equivalent_total(current, raw)
    for amount in (0, 10**15, 0.125):
        assert team_weights.equivalent_total(settings(document()), {"lake.east": amount}) == {
            "total": float(amount), "missing": []}


def test_explicit_tiers_only():
    repo = route_document()
    model = repo["model_settings"]
    model["accounting"] = {"baseline_host": "birch"}
    for weight in (0.25, 0):
        model["route_policy"]["tiers"][0]["weight"] = weight
        current = settings(repo)
        table = team_weights.effective_weights(current)
        assert list(table["tiers"]) == ["swift", "steady"]
        assert table["tiers"] == {
            "swift": {"weight": weight, "origin": "tier", "source": "tier"},
            "steady": {"weight": 0.75, "origin": "tier", "source": "tier"},
        }
        assert list(table["tiers"]["swift"]) == ["weight", "origin", "source"]
        assert table["hosts"]["birch"]["weight"] == 1.0
        assert team_weights.equivalent_total(current, {"birch": 8}) == {"total": 8.0, "missing": []}


def test_checked_display():
    repo = document()
    token = "ghp_" + "A" * 20
    repo["model_settings"]["accounting"]["weights"]["elm"]["source"] = token
    resolved = profile.resolve(repo=repo)
    view = {"schema": "aegis.team.config.show/v1", "status": "done", **resolved,
            "effective_weights": {"stale": True}, "next_action": "retry"}
    before = deepcopy(view)
    shown = profile.display_profile(view)
    assert token not in json.dumps(shown)
    assert list(shown)[-1] == "effective_weights"
    assert shown["effective_weights"]["hosts"]["elm"]["weight"] == 0.25
    assert view == before
    assert "effective_weights" not in profile.display_profile(resolved)
    for other in ({"schema": "aegis.team.config.init/v1", "status": "done", "profile": resolved["profile"]},
                  {"schema": view["schema"], "status": "refused"}, {**view, "status": "pending"}):
        assert "effective_weights" not in profile.display_profile({**other, "effective_weights": {"stale": True}})
    broken = deepcopy(resolved)
    del broken["profile"]["model_settings"]["hosts"]["lake.east"]
    with pytest.raises(profile.ProfileError, match="^undeclared baseline host$"):
        profile.validate_resolved(broken)
    with pytest.raises(profile.ProfileError, match="^unknown key: effective_weights$"):
        profile.validate_resolved({**resolved, "effective_weights": {}})

    model = repo["model_settings"]
    model["hosts"][token] = model["hosts"].pop("lake.east")
    model["accounting"]["baseline_host"] = token
    table = profile.display_profile({**view, **profile.resolve(repo=repo)})["effective_weights"]
    assert token not in table["baseline_host"]
    assert table["hosts"][token]["origin"] == "profile"


def test_concurrent_reads_are_detached():
    current = settings(document())
    raw = {"elm": 4}
    before = deepcopy((current, raw))

    def read(_):
        table = team_weights.effective_weights(current)
        table["hosts"]["elm"]["weight"] = 0
        return team_weights.equivalent_total(current, raw)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(read, range(4)))
    results[0]["missing"].append("alien")
    assert results[1:] == [{"total": 1.0, "missing": []}] * 3
    assert (current, raw) == before
