# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Parity with the provisioning reader and the immutable session check."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json

import pytest

from aegis_core import team_host_plan as plan
from aegis_core import team_provision_generation as core
from tools import hierarchy_provision as provision


FIRST = {"model_from": "team.json", "effort_from": "registry", "reasoning_from": "kind"}
DEFAULT = {
    "model_class": None, "model": None, "intent": None, "native_effort": None, "band": None,
    "model_from": "host-default", "effort_from": "host-default", "reasoning_from": "host-default",
    "bindings_sha256": None, "signals": [], "ultracode": False, "launch_config": {},
}


def configuration():
    return {"runtime_pin": {"source_commit": "a" * 40, "source_tree": "b" * 40},
            "launch": {"argv": ["one", "two"]}, "files": {"out/profile": {"enabled": True}}}


def unchanged(root, operation, *args):
    def snapshot():
        return {p.relative_to(root): p.read_bytes() if p.is_file() else None for p in root.rglob("*")}

    before, inputs = snapshot(), deepcopy(args)
    try:
        return operation(*args)
    finally:
        assert args == inputs
        assert snapshot() == before


def build(root, request, team, config, expected):
    for module in (provision, core):
        result = unchanged(root, module.generation_model_profile, request, team, config)
        assert list(result.items()) == list(expected.items())
        assert result["ultracode"] is expected["ultracode"]
    return result


def test_defaults_and_fresh_signals(tmp_path):
    first = build(tmp_path, {}, None, {}, DEFAULT)
    second = build(tmp_path, {}, None, {}, DEFAULT)
    assert first["signals"] is not second["signals"]


def test_independent_sources(tmp_path):
    model = dict(DEFAULT, model="m", model_from="request")
    effort = dict(DEFAULT, native_effort="high", effort_from="request", reasoning_from="request")
    build(tmp_path, {"model": "m"}, None, {}, model)
    build(tmp_path, {"effort": "high"}, {}, {}, effort)
    build(tmp_path, {"model": "m"}, FIRST, {}, dict(model, **FIRST))
    falsey = {"model_from": "", "effort_from": False, "reasoning_from": None}
    build(tmp_path, {"effort": "high"}, falsey, {}, dict(effort, **falsey))
    build(tmp_path, {"effort": "", "model": None}, None, {}, dict(effort, native_effort=""))


def candidate(root):
    request = {"model": "m", "effort": "high", "ultracode": 1}
    team = {"model_class": "coding", "intent": "deep", "band": {"min": 1}, "reasoning": "different",
            "bindings_sha256": "c" * 64, "admission": {}, "downgrade": True, "deprecated": "old"}
    expected = {
        "model_class": "coding", "model": "m", "intent": "deep", "native_effort": "high",
        "band": {"min": 1}, "model_from": "request", "effort_from": "request",
        "reasoning_from": "request", "bindings_sha256": "c" * 64, "signals": [],
    }
    for row in ({}, {"model_row_sha256": None}, {"model_row_sha256": "d" * 64}):
        result = build(root, request, {**team, **row}, configuration(),
                       {**expected, **row, "ultracode": True, "launch_config": configuration()})
    return result


def test_complete_profile(tmp_path):
    candidate(tmp_path)


def session(profile):
    record = plan.session_record("alpha/root", "root", provision.CODEX, "exec", "run", 1,
                                 False, {"boundary": "reader"})
    return dict(record, model_profile=profile)


def retry(root, profile, previous, expected):
    path = plan.session_record_path(root, "alpha/root", 1)
    if previous is not None:
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(previous), encoding="utf-8")
        previous = json.loads(path.read_bytes())
    else:
        assert not path.exists()
    legacy = unchanged(root, provision.first_selection_provenance, profile, path)
    result = unchanged(root, core.first_selection_provenance, profile, previous)
    assert list(result.items()) == list(legacy.items()) == list(expected.items())
    return result


def test_requires_full_record(tmp_path):
    profile = candidate(tmp_path)
    bare = dict(profile, **FIRST)
    for previous in (None, [], {}, bare, session(None), session([])):
        assert retry(tmp_path, profile, previous, profile) is profile


def test_allowed_first_sources(tmp_path):
    profile = candidate(tmp_path)
    for key, values in (
        ("model_from", ("request", "team.json", "model-bindings.json", "host-default")),
        ("effort_from", ("request", "team.json", "registry", "host-default")),
        ("reasoning_from", ("request", "kind", "default", "registry", "host-default")),
    ):
        for value in values:
            expected = {**profile, **FIRST, key: value}
            old = dict(expected, launch_config=dict(reversed(configuration().items())))
            retry(tmp_path, profile, session(old), expected)


def test_changes_and_invalid_sources_keep_all_new_sources(tmp_path):
    profile = candidate(tmp_path)
    old = dict(profile, **FIRST)
    for key, value in (("files", {"out/profile": {"enabled": False}}),
                       ("runtime_pin", dict(configuration()["runtime_pin"], source_tree="e" * 40)),
                       ("launch", {"argv": ["two", "one"]})):
        changed = dict(old, launch_config={**configuration(), key: value})
        assert retry(tmp_path, profile, session(changed), profile) is profile
    for key, value in (("band", {"min": 2}), ("signals", ["changed"]), ("extra", None),
                       ("model_row_sha256", "f" * 64), ("bindings_sha256", None),
                       ("model", "other"), ("native_effort", None), ("model_class", None),
                       ("ultracode", False), ("intent", None)):
        assert retry(tmp_path, profile, session({**old, key: value}), profile) is profile
    for key in ("model_row_sha256", *FIRST):
        missing = {k: v for k, v in old.items() if k != key}
        assert retry(tmp_path, profile, session(missing), profile) is profile
    for key, wrong in (("model_from", "registry"), ("effort_from", "model-bindings.json"),
                       ("reasoning_from", "team.json")):
        for value in (wrong, None, [], {}):
            assert retry(tmp_path, profile, session({**old, key: value}), profile) is profile


def test_session_check(tmp_path):
    if not plan.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    profile = candidate(tmp_path)
    path = plan.session_record_path(tmp_path, "alpha/root", 1)
    assert unchanged(tmp_path, plan.session_recorded, path, session(profile)) is False
    old = dict(profile, **FIRST)
    changed = deepcopy(profile)
    changed["launch_config"]["files"]["out/profile"]["enabled"] = False
    for prior, current, expected in ((old, profile, old), (old, changed, changed),
                                     (dict(old, effort_from=[]), profile, profile)):
        restored = retry(tmp_path, current, session(prior), expected)
        if expected is old:
            assert unchanged(tmp_path, plan.session_recorded, path, session(restored)) is True
        else:
            with pytest.raises(plan.HostRefusal) as caught:
                unchanged(tmp_path, plan.session_recorded, path, session(restored))
            assert (caught.value.reason, caught.value.code) == ("session_mismatch", 1)


def test_unsupported_session_check(tmp_path, monkeypatch):
    monkeypatch.setattr(plan, "descriptor_supported", lambda: False)
    path = plan.session_record_path(tmp_path, "alpha/root", 1)
    with pytest.raises(plan.HostRefusal) as caught:
        unchanged(tmp_path, plan.session_recorded, path, session(candidate(tmp_path)))
    assert caught.value.reason == "unsupported_platform"


def test_concurrent_retries_keep_selections_separate(tmp_path):
    profile = candidate(tmp_path)
    old = dict(profile, **FIRST)
    equivalent, conflict = session(old), session(dict(old, signals=["changed"]))
    for prior, expected in ((equivalent, old), (conflict, profile)):
        retry(tmp_path, profile, prior, expected)

    def select(previous):
        return unchanged(tmp_path, core.first_selection_provenance, profile, previous)

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(select, [equivalent, conflict] * 4)) == [old, profile] * 4
