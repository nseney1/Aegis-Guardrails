"""Actionable host command envelopes and documented decision exit codes."""
import argparse
import json

import pytest

from aegis_cli import team
from aegis_core import team_hosts as hosts, team_profile as profile


def fixed_clock(monkeypatch):
    from types import SimpleNamespace
    from tests.unit.core.test_team_route_policy import NOW

    monkeypatch.setattr(team, "time", SimpleNamespace(time=lambda: NOW))


def invoke(root, capsys, *argv, machine=True):
    parser = argparse.ArgumentParser()
    team.TeamCommand().configure_parser(parser)
    args = parser.parse_args(list(argv) + (["--json"] if machine else []))
    args.workspace, args.json = str(root), machine
    code = team.run_team(args)
    captured = capsys.readouterr()
    return code, json.loads(captured.out) if machine else captured.out + captured.err


@pytest.fixture
def configured(tmp_path, monkeypatch):
    doc = profile.resolve(repo={"model_settings": {
        "hosts": {"other": {"kind": "claude-code"}},
        "capacity": {"primary": {"usage_source": "subscription-window", "fallback": {"doc": ["other"]}}}}})
    monkeypatch.setattr(profile, "load", lambda root: doc)
    return tmp_path, doc


@pytest.mark.parametrize("decision,chain,used,expected", [
    ("go", [], 10, 0), ("hold", [], 100, 3),
    ("fallback:other", ["other"], 100, 4), ("skip", ["skip"], 100, 5)])
def test_check_exit_codes_and_standalone_context(configured, monkeypatch, capsys, decision, chain, used, expected):
    fixed_clock(monkeypatch)
    root, doc = configured
    doc["profile"]["model_settings"]["capacity"]["primary"]["fallback"]["doc"] = chain
    monkeypatch.setattr(hosts, "usage_adapter", lambda kind: hosts.FakeUsageAdapter({
        "primary": {"window": {"used_pct": used, "resets_at": "2026-11-16T22:00:00Z"}}}))
    code, out = invoke(root, capsys, "hosts", "check", "primary", "doc")
    assert code == expected and out["decision"] == decision
    assert out["schema"] == "aegis.team.hosts.check/v1" and out["status"] == "done"
    assert out["host"] == "primary" and out["kind"] == "doc"
    assert out["reason"] and out["next_action"] and out["write_scope"]
    assert out["governance"]["approval"] == "not checked"
    assert out["exit_codes"] == {"go": 0, "hold": 3, "fallback": 4, "skip": 5, "refused": 1, "usage": 2}


@pytest.mark.parametrize("verb", ("status", "usage"))
def test_read_commands_have_per_host_sources_and_no_totals(configured, capsys, verb):
    root, _ = configured
    code, doc = invoke(root, capsys, "hosts", verb)
    assert code == 0 and doc["status"] == "done"
    assert doc["schema"] == "aegis.team.hosts." + verb + "/v1"
    assert {row["host"] for row in doc["hosts"]} == {"primary", "other"}
    assert doc["hosts"][0]["usage_source"] == "subscription-window"
    assert doc["next_action"] and "total" not in doc
    if verb == "status":
        assert doc["hosts"][0]["decisions"]


def test_doctor_reports_usage_and_decisions(configured, monkeypatch, capsys):
    from types import SimpleNamespace
    root, _ = configured
    monkeypatch.setattr(profile, "pathlookup", SimpleNamespace(which=lambda *a, **kw: "/installed/cli"))
    code, doc = invoke(root, capsys, "doctor")
    assert code == 0
    assert doc["hosts"][0]["usage_source"] == "subscription-window"
    assert doc["hosts"][0]["decisions"]


@pytest.mark.parametrize("argv,code", [(("hosts",), 2), (("hosts", "check"), 2),
    (("hosts", "check", "token=private\nforged", "doc"), 2),
    (("hosts", "check", "primary", "token=private"), 2)])
def test_usage_refusals_do_not_echo_input(configured, capsys, argv, code):
    result, doc = invoke(configured[0], capsys, *argv)
    assert result == code and doc["status"] == "refused" and doc["next_action"]
    assert "private" not in json.dumps(doc)


@pytest.mark.parametrize("verb", ("check", "status", "usage"))
def test_unreadable_profile_refuses_before_usage(tmp_path, monkeypatch, capsys, verb):
    def unavailable(root):
        raise profile.ProfileError("unknown key", layer="repo", file=".aegis/team/profile.json")
    def never(kind):
        pytest.fail("profile refusal must precede adapter access")
    monkeypatch.setattr(profile, "load", unavailable)
    monkeypatch.setattr(hosts, "usage_adapter", never)
    code, doc = invoke(tmp_path, capsys, "hosts", verb, *(("primary", "doc") if verb == "check" else ()))
    assert code == 1 and doc["status"] == "refused" and doc["layer"] == "repo"


def test_unsupported_platform_uses_profile_refusal(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(profile, "descriptor_supported", lambda: False)
    code, doc = invoke(tmp_path, capsys, "hosts", "status")
    assert code == 1 and doc["status"] == "refused" and "unsupported platform" in doc["reason"]


@pytest.mark.parametrize("machine", (False, True))
def test_snapshot_display_canonicalizes_redacts_then_truncates(configured, monkeypatch, capsys, machine):
    root, doc = configured
    root = root / ("x" * max(0, 490 - len(str(root)) - 1) + " token=\x1b[31mprivate-credential")
    monkeypatch.setattr(hosts, "usage_adapter", lambda kind: hosts.FakeUsageAdapter({
        "primary": RuntimeError("token=private-credential\ntraceback")}))
    _, out = invoke(root, capsys, "hosts", "status", machine=machine)
    rendered = json.dumps(out) if machine else out
    assert "private-credential" not in rendered and "\\u001b" not in rendered
    assert "REDACTED" in rendered


def test_public_entrypoint(configured, monkeypatch, capsys):
    from aegis_cli.cli import main
    root, _ = configured
    (root / ".aegis/rules").mkdir(parents=True)
    monkeypatch.chdir(root)
    assert main(["team", "hosts", "usage", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["schema"] == "aegis.team.hosts.usage/v1"


def bind_graph(monkeypatch, *, roles=None, lenses=None, fallbacks=None, used=100):
    fixed_clock(monkeypatch)
    from types import SimpleNamespace
    document = {"preset": "ci-only", "model_settings": {
        "hosts": {"primary": {"kind": "codex-cli"}, "other": {"kind": "claude-code"}},
        "roles": roles or {}, "capacity": {"primary": {
            "usage_source": "subscription-window", "fallback": fallbacks or {}}}},
        "policy": {"review": {"lenses": lenses or []}}}
    monkeypatch.setattr(profile, "load", lambda root: profile.resolve(repo=document))
    monkeypatch.setattr(profile, "pathlookup", SimpleNamespace(which=lambda *a, **kw: "/installed/cli"))
    monkeypatch.setattr(hosts, "usage_adapter", lambda kind: hosts.FakeUsageAdapter({
        "primary": {"window": {"used_pct": used, "resets_at": "2026-11-16T22:00:00Z"}}}))
    return document


@pytest.mark.parametrize("kind", ("writer", "review", "reviewer.correctness", "reviewer.security",
                                   "research", "extra-review", "lens.extra", "audit"))
def test_absent_role_is_layered_refusal(tmp_path, monkeypatch, capsys, kind):
    bind_graph(monkeypatch)
    code, doc = invoke(tmp_path, capsys, "hosts", "check", "primary", kind)
    assert code == 1 and doc["status"] == "refused"
    assert doc["layer"] == "repo" and doc["file"].endswith(".aegis/team/profile.json")
    assert "not declared" in doc["reason"] and doc["next_action"]


@pytest.mark.parametrize("kind,generic", [("writer", "writer"), ("reviewer.correctness", "review"),
    ("reviewer.security", "review"), ("research", "research"), ("lens.extra", "extra-review"),
    ("audit", "review"), ("doc", "doc")])
@pytest.mark.parametrize("chain,expected,direct", [(["hold", "other"], "hold", 1),
    (["other", "hold"], "fallback:other", 0), (["hold", "skip", "other"], "hold", 1)])
def test_terminal_table_agrees_across_public_views(tmp_path, monkeypatch, capsys, kind, generic, chain, expected, direct):
    roles = {} if kind in ("audit", "doc") else {kind: {"hosts": ["primary"]}}
    lenses = [{"name": "audit", "host_pref": ["primary"], "voting": False}] if kind == "audit" else []
    bind_graph(monkeypatch, roles=roles, lenses=lenses, fallbacks={generic: chain})
    code, doc = invoke(tmp_path, capsys, "hosts", "check", "primary", kind)
    assert doc["decision"] == expected and code == (3 if expected == "hold" else 4)
    code, destination = invoke(tmp_path, capsys, "hosts", "check", "other", kind)
    # doc is explicitly generic and can start on any declared host.
    assert code == (0 if kind == "doc" else direct)
    if code == 1:
        assert destination["layer"] == "repo" and destination["file"] and destination["next_action"]
    for command in (("hosts", "status"), ("doctor",)):
        code, view = invoke(tmp_path, capsys, *command)
        assert code == 0
        row = next(row for row in view["hosts"] if row.get("host", row.get("name")) == "primary")
        decision = next(item for item in row["decisions"] if item["kind"] == kind)
        assert decision["decision"] == expected


@pytest.mark.parametrize("kind,generic", [("research", "research"), ("lens.extra", "extra-review"), ("audit", "review")])
def test_skip_terminal_excludes_later_host(tmp_path, monkeypatch, capsys, kind, generic):
    bind_graph(monkeypatch, roles={} if kind == "audit" else {kind: {"hosts": ["primary"]}},
               lenses=[{"name": "audit", "host_pref": ["primary"], "voting": False}] if kind == "audit" else [],
               fallbacks={generic: ["skip", "other"]})
    assert invoke(tmp_path, capsys, "hosts", "check", "primary", kind)[0] == 5
    code, doc = invoke(tmp_path, capsys, "hosts", "check", "other", kind)
    assert code == 1 and doc["layer"] == "repo"


@pytest.mark.parametrize("alias,canonical", [("review", "reviewer.correctness"), ("extra-review", "lens.extra")])
@pytest.mark.parametrize("generic,specific,expected", [(["hold"], ["other"], "fallback:other"),
    (["other"], ["hold"], "hold"), (["other"], [], "hold")])
def test_aliases_canonicalize_before_override(tmp_path, monkeypatch, capsys, alias, canonical, generic, specific, expected):
    bind_graph(monkeypatch, roles={canonical: {"hosts": ["primary"]}},
               fallbacks={alias: generic, canonical: specific})
    for kind in (alias, canonical):
        _, doc = invoke(tmp_path, capsys, "hosts", "check", "primary", kind)
        assert doc["decision"] == expected
        assert invoke(tmp_path, capsys, "hosts", "check", "other", kind)[0] == (0 if expected == "fallback:other" else 1)


@pytest.mark.parametrize("kind,generic", [("reviewer.correctness", "review"),
    ("reviewer.security", "review"), ("lens.extra", "extra-review")])
def test_pinned_override_does_not_union_generic_chain(tmp_path, monkeypatch, capsys, kind, generic):
    bind_graph(monkeypatch, roles={kind: {"hosts": ["primary"], "pinned_family": True}},
               fallbacks={generic: ["other"], kind: ["hold", "other"]})
    for command in (("hosts", "check", "primary", kind), ("hosts", "status"), ("doctor",)):
        code, doc = invoke(tmp_path, capsys, *command)
        assert code == (3 if "check" in command else 0), doc
    assert invoke(tmp_path, capsys, "hosts", "check", "other", kind)[0] == 1


@pytest.mark.parametrize("lenses,reason", [([{"host_pref": ["primary"]}], "name required"),
    ([{"name": "audit"}], "host_pref required"),
    ([{"name": "audit", "host_pref": ["primary"]}, {"name": "audit", "host_pref": ["other"]}], "duplicate review lens name"),
    ([{"name": "audit", "host_pref": ["primary", "other"]},
      {"name": "audit", "host_pref": ["primary"], "pinned_family": True}], "duplicate review lens name")])
@pytest.mark.parametrize("command", [("hosts", "check", "primary", "audit"), ("hosts", "status"), ("doctor",)])
def test_lens_identity_refuses_at_load(tmp_path, monkeypatch, capsys, lenses, reason, command):
    bind_graph(monkeypatch, lenses=lenses)
    code, doc = invoke(tmp_path, capsys, *command)
    assert code == 1 and doc["status"] == "refused" and reason in doc["reason"]
    assert doc["layer"] == "repo" and doc["file"].endswith(".aegis/team/profile.json") and doc["next_action"]


@pytest.mark.parametrize("voting,expected", [(True, "go"), (False, "hold")])
def test_custom_lens_threshold_matches_voting_status(tmp_path, monkeypatch, capsys, voting, expected):
    bind_graph(monkeypatch, lenses=[{"name": "audit", "host_pref": ["primary"], "voting": voting}], used=90)
    _, doc = invoke(tmp_path, capsys, "hosts", "check", "primary", "audit")
    assert doc["decision"] == expected
    for command in (("hosts", "status"), ("doctor",)):
        _, view = invoke(tmp_path, capsys, *command)
        assert next(d for d in view["hosts"][0]["decisions"] if d["kind"] == "audit")["decision"] == expected


WRITER_SETTING = "policy.write_boundary.unproven_writers"
WRITER_BLOCK = "writer host has no proven OS write limit; name its kind in " + WRITER_SETTING


def writer_views(root, capsys, expected, decision, exit_code):
    views = []
    for args in (("hosts", "check", "primary", "writer"), ("hosts", "status"), ("doctor",)):
        code, payload = invoke(root, capsys, *args)
        assert code == (exit_code if "check" in args else 0)
        item = payload
        if "check" not in args:
            row = next(r for r in payload["hosts"] if r.get("host", r.get("name")) == "primary")
            item = next(d for d in row["decisions"] if d["kind"] == "writer")
        assert (item["decision"], item["exit_code"], item["selected_host"]) == (decision, exit_code, expected["host"])
        assert json.dumps(item["write_boundary"]) == json.dumps(expected)
        assert str(root / "private-new") not in json.dumps(payload)
        assert str(root / "private-resume") not in json.dumps(payload)
        item["write_boundary"].pop("proof")
        views.append(json.dumps(payload))
    return views


def expected_boundary(host, new="", resume="", *, listed=True):
    actions = {
        "": "",
        "not_tested": ("Not tested yet: Aegis has no lock test for this host kind. Without a proven limit, "
                       "policy.write_boundary.unproven_writers decides whether it may write."),
        "missing": "Run the escape test on this computer.",
        "failed": "Look at the cases that did not pass, then run the escape test again.",
        "different_mode": "Run the escape test again for the present program, login, computer and settings.",
    }

    def verdict(reason):
        return {"label": "not proven" if reason else "proven", "reason": reason, "next_action": actions[reason]}

    primary = host == "primary"
    proven = not (new or resume)
    return {
        "host": host, "kind": "codex-cli" if primary else "claude-code",
        "boundary": "OS sandbox, qualification pending T2(b)" if primary else "permission rules, not OS-enforced",
        "os_enforced": None if primary else False, "allowed_by": WRITER_SETTING if listed else None,
        "proof": {"label": "proven" if proven else "not proven", "new": verdict(new), "resume": verdict(resume),
                  "scope": "shell by the operating system, file tools by rule" if proven else None,
                  "limit": ("a socket added during the run may be reachable; a login renewed during a command "
                            "is not proven") if proven else None},
    }


def test_writer_proof_without_settings(tmp_path, monkeypatch, capsys):
    bind_graph(monkeypatch, roles={"writer": {"hosts": ["primary"]}}, used=10)
    monkeypatch.setattr(hosts, "assess", lambda *a, **kw: pytest.fail("no settings row"))
    writer_views(tmp_path, capsys, expected_boundary("primary", "not_tested", "not_tested"), "go", 0)
    monkeypatch.setattr(hosts, "writer_facts", lambda *a: pytest.fail("no writer decision"))
    for args in (("hosts", "usage"), ("hosts", "check", "primary", "doc"), ("config", "show")):
        code, payload = invoke(tmp_path, capsys, *args)
        assert code == 0 and '"proof":' not in json.dumps(payload)


def supply_writer_records(root, monkeypatch, kind, new="", resume=""):
    from dataclasses import replace
    from aegis_core.team_write_lock import descriptor_supported
    from tests.unit.core.test_team_escape_proof import FACTS, body, write
    from tests.unit.core.test_team_route_policy import NOW

    if not descriptor_supported():
        pytest.skip("Linux pidfd required")
    records = {}
    for mode, reason in (("new", new), ("resume", resume)):
        if reason == "different_mode":
            records[mode] = records["new"]
            continue
        folder = root / ("private-" + mode)
        folder.mkdir(mode=0o700)
        binding = replace(FACTS, kind=kind, mode=mode)
        records[mode] = hosts.WriterFacts(folder, binding, True)
        if reason != "missing":
            record = body(binding, NOW)
            if reason == "failed":
                record["cases"]["tool_edit"] = "fail"
            write(folder, record)

    def facts(host, mode):
        assert host["kind"] == kind
        return records[mode]

    monkeypatch.setattr(hosts, "writer_facts", facts)


@pytest.mark.parametrize("new,resume", [
    ("", ""), ("missing", ""), ("", "missing"), ("", "failed"), ("", "different_mode")],
    ids=["both", "resume-only", "new-only", "failed", "wrong-mode"])
def test_writer_proof_follows_fallback(tmp_path, monkeypatch, capsys, new, resume):
    doc = bind_graph(monkeypatch, roles={"writer": {"hosts": ["primary", "other"]}}, used=10)
    doc["policy"]["write_boundary"] = {"unproven_writers": ["claude-code"]}
    supply_writer_records(tmp_path, monkeypatch, "claude-code", new, resume)
    writer_views(tmp_path, capsys, expected_boundary("other", new, resume), "fallback:other", 4)


@pytest.mark.parametrize("listed,decision,code", [(True, "go", 0), (False, "hold", 3)])
def test_writer_proof_preserves_permission(tmp_path, monkeypatch, capsys, listed, decision, code):
    doc = bind_graph(monkeypatch, roles={"writer": {"hosts": ["primary"]}}, used=10)
    doc["policy"]["write_boundary"] = {"unproven_writers": ["codex-cli"] if listed else []}
    before = expected_boundary("primary", "not_tested", "not_tested", listed=listed)
    original = writer_views(tmp_path, capsys, before, decision, code)
    supply_writer_records(tmp_path, monkeypatch, "codex-cli")
    after = expected_boundary("primary", listed=listed)
    assert writer_views(tmp_path, capsys, after, decision, code) == original


def test_empty_writer_list_stops_only_writer(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    if not profile.descriptor_supported():
        pytest.skip("requires descriptor-relative nofollow operations")
    root = tmp_path.resolve()
    target = root.joinpath(*profile.REPO_PATH)
    target.parent.mkdir(parents=True)
    document = {"version": 1, "policy": {"write_boundary": {"unproven_writers": []}}}
    target.write_text(json.dumps(document), encoding="utf-8")
    load = profile.load
    monkeypatch.setattr(profile, "load", lambda workspace: load(workspace, user_root=root))
    monkeypatch.setattr(profile, "pathlookup", SimpleNamespace(which=lambda *a, **kw: "/installed/cli"))
    code, writer = invoke(root, capsys, "hosts", "check", "primary", "writer")
    assert code == 3 and writer["decision"] == "hold"
    assert writer["reason"] == WRITER_BLOCK + "; fallback chain exhausted or held"
    assert writer["write_boundary"]["allowed_by"] is None
    assert writer["passed_over"] == [{"host": "primary", "host_kind": "codex-cli", "reason": WRITER_BLOCK}]
    assert WRITER_SETTING in writer["next_action"] and "another writer" in writer["next_action"]
    assert "approval" in writer["next_action"] and "merge" in writer["next_action"]
    for command in (("hosts", "check", "primary", "doc"), ("hosts", "status"), ("hosts", "usage"),
                    ("doctor",), ("config", "show")):
        code, doc = invoke(root, capsys, *command)
        assert code == 0 and doc["status"] == "done"
        if command in (("hosts", "status"), ("doctor",)):
            decisions = doc["hosts"][0]["decisions"]
            assert [row["kind"] for row in decisions if row["decision"] == "hold"] == ["writer"]
        elif command[-1] == "doc":
            assert doc["decision"] == "go" and "passed_over" not in doc


def test_writer_boundary_fallback(tmp_path, monkeypatch, capsys):
    doc = bind_graph(monkeypatch, roles={"writer": {"hosts": ["primary", "other"]}}, used=10)
    doc["policy"]["write_boundary"] = {"unproven_writers": ["claude-code"]}
    code, decision = invoke(tmp_path, capsys, "hosts", "check", "primary", "writer")
    assert code == 4 and decision["decision"] == "fallback:other"
    assert decision["write_boundary"]["allowed_by"] == WRITER_SETTING
    assert decision["passed_over"] == [{"host": "primary", "host_kind": "codex-cli", "reason": WRITER_BLOCK}]
    code, decision = invoke(tmp_path, capsys, "hosts", "check", "other", "writer")
    assert code == 0 and decision["decision"] == "go" and "passed_over" not in decision


def test_writer_usage_only_fallback_unchanged(tmp_path, monkeypatch, capsys):
    doc = bind_graph(monkeypatch, roles={"writer": {"hosts": ["primary", "other"]}})
    code, result = invoke(tmp_path, capsys, "hosts", "check", "primary", "writer")
    assert code == 4 and result["decision"] == "fallback:other" and "passed_over" not in result
    assert result["reason"] == "usage reaches capacity threshold; fallback usage tracking disabled by profile"
    doc["policy"]["write_boundary"] = {"unproven_writers": ["claude-code", "codex-cli"]}
    again, explicit = invoke(tmp_path, capsys, "hosts", "check", "primary", "writer")
    assert again == code
    for view in (result, explicit):
        view.pop("checked_at")
    assert json.dumps(explicit) == json.dumps(result)


def test_writer_mixed_hold(tmp_path, monkeypatch, capsys):
    doc = bind_graph(monkeypatch, roles={"writer": {"hosts": ["primary", "other"]}})
    doc["policy"]["write_boundary"] = {"unproven_writers": ["codex-cli"]}
    passed = [{"host": "primary", "host_kind": "codex-cli", "reason": "usage reaches capacity threshold"},
              {"host": "other", "host_kind": "claude-code", "reason": WRITER_BLOCK}]
    code, result = invoke(tmp_path, capsys, "hosts", "check", "primary", "writer")
    assert code == 3 and result["decision"] == "hold" and result["passed_over"] == passed
    for command in (("hosts", "status"), ("doctor",)):
        code, result = invoke(tmp_path, capsys, *command)
        assert code == 0
        first, second = [next(d for d in row["decisions"] if d["kind"] == "writer") for row in result["hosts"]]
        assert first["decision"] == second["decision"] == "hold"
        assert first["passed_over"] == passed and second["passed_over"] == passed[1:]
        assert first["write_boundary"]["allowed_by"] == WRITER_SETTING
        assert second["write_boundary"]["allowed_by"] is None


def test_pinned_unlisted_writer_holds(tmp_path, monkeypatch, capsys):
    doc = bind_graph(monkeypatch, roles={"writer": {"hosts": ["primary"], "pinned_family": True}},
                     fallbacks={"writer": ["other"]}, used=10)
    doc["policy"]["write_boundary"] = {"unproven_writers": ["claude-code"]}
    code, result = invoke(tmp_path, capsys, "hosts", "check", "primary", "writer")
    assert code == 3 and result["decision"] == "hold"
    assert result["reason"] == WRITER_BLOCK + "; pinned role or lens cannot fall back"
    assert result["write_boundary"]["allowed_by"] is None


def test_writer_capacity_ignores_write_boundary(monkeypatch):
    doc = bind_graph(monkeypatch, roles={"writer": {"hosts": ["primary", "other"]}}, used=10)
    doc["policy"]["write_boundary"] = {"unproven_writers": []}
    service = hosts.HostCapacity(profile.resolve(repo=doc))
    assert [state for row, state in service.writer_capacity()] == ["available", "available"]


def test_proven_writer_needs_no_listing(tmp_path, monkeypatch, capsys):
    rows = profile.PRESET_DATA["hosts"]
    proven = {**rows["codex-cli"], "os_enforced": True}
    monkeypatch.setattr(profile, "PRESET_DATA", {**profile.PRESET_DATA, "hosts": {**rows, "codex-cli": proven}})
    document = bind_graph(monkeypatch, roles={"writer": {"hosts": ["primary"]}}, used=10)
    document["policy"]["write_boundary"] = {"unproven_writers": []}
    code, doc = invoke(tmp_path, capsys, "hosts", "check", "primary", "writer")
    assert code == 0
    assert doc["write_boundary"]["os_enforced"] is True
    assert doc["write_boundary"]["allowed_by"] is None


def test_writer_destination_boundary_in_check_status_and_doctor(tmp_path, monkeypatch, capsys):
    bind_graph(monkeypatch, roles={"writer": {"hosts": ["primary"]}}, fallbacks={"writer": ["other"]})
    for host in ("primary", "other"):
        code, doc = invoke(tmp_path, capsys, "hosts", "check", host, "writer")
        assert code == (4 if host == "primary" else 0)
        assert doc["selected_host"] == "other"
        assert doc["write_scope"] == ["write scope: permission rules, not OS-enforced"]
        assert doc["write_boundary"]["os_enforced"] is False
        assert doc["write_boundary"]["allowed_by"] == "policy.write_boundary.unproven_writers"
    for command in (("hosts", "status"), ("doctor",)):
        code, doc = invoke(tmp_path, capsys, *command)
        assert code == 0
        writer = next(d for d in doc["hosts"][0]["decisions"] if d["kind"] == "writer")
        assert writer["selected_host"] == "other" and "not OS-enforced" in str(writer["write_scope"])
        assert writer["write_boundary"]["os_enforced"] is False
        assert writer["write_boundary"]["allowed_by"] == "policy.write_boundary.unproven_writers"
        if command == ("doctor",):
            assert "not OS-enforced" in str(doc["write_scope"])


@pytest.mark.parametrize("kind", ("extra-review", "lens.extra"))
def test_empty_optional_role_is_layered_refusal(tmp_path, monkeypatch, capsys, kind):
    bind_graph(monkeypatch, roles={"lens.extra": {"hosts": [], "optional": True}})
    code, doc = invoke(tmp_path, capsys, "hosts", "check", "primary", kind)
    assert code == 1 and "disabled" in doc["reason"]
    assert doc["layer"] == "repo" and doc["file"] and doc["next_action"]


def test_nested_terminal_excludes_later_branches(tmp_path, monkeypatch, capsys):
    document = bind_graph(monkeypatch, roles={"research": {"hosts": ["primary"]}},
                          fallbacks={"research": ["other", "third"]})
    document["model_settings"]["hosts"]["third"] = {"kind": "codex-cli"}
    document["model_settings"]["capacity"]["other"] = {"fallback": {"research": ["hold"]}}
    assert invoke(tmp_path, capsys, "hosts", "check", "primary", "research")[0] == 4
    assert invoke(tmp_path, capsys, "hosts", "check", "third", "research")[0] == 1
    for command in (("hosts", "status"), ("doctor",)):
        code, doc = invoke(tmp_path, capsys, *command)
        assert code == 0
        assert all(d["kind"] != "research" for d in doc["hosts"][2]["decisions"])


@pytest.mark.parametrize("route", profile.CAPACITY_KINDS)
def test_argon_every_fallback_identifier_is_preserved(tmp_path, monkeypatch, capsys, route):
    fixed_clock(monkeypatch)
    from types import SimpleNamespace
    name = "ghp_" + "A" * 20
    roles = {} if route == "doc" else {({"review": "reviewer.correctness", "extra-review": "lens.extra"}.get(route, route)): {"hosts": ["primary"]}}
    document = {"preset": "ci-only", "model_settings": {
        "hosts": {"primary": {"kind": "codex-cli"}, name: {"kind": "claude-code"}},
        "roles": roles, "capacity": {"primary": {"usage_source": "subscription-window", "fallback": {route: [name]}}}}}
    monkeypatch.setattr(profile, "load", lambda root: profile.resolve(repo=document))
    monkeypatch.setattr(profile, "pathlookup", SimpleNamespace(which=lambda *a, **kw: "/installed/cli"))
    monkeypatch.setattr(hosts, "usage_adapter", lambda kind: hosts.FakeUsageAdapter({
        "primary": {"window": {"used_pct": 100, "resets_at": "2026-11-16T22:00:00Z"}}}))
    code, doc = invoke(tmp_path, capsys, "config", "show")
    assert code == 0 and doc["profile"]["model_settings"]["capacity"]["primary"]["fallback"][route] == [name]
    assert doc["values"]["model_settings.capacity.primary.fallback." + route]["value"] == [name]
    _, doc = invoke(tmp_path, capsys, "hosts", "check", "primary", route)
    assert doc["decision"] == "fallback:" + name and doc["selected_host"] == name
    for command in (("hosts", "usage"), ("hosts", "status"), ("doctor",)):
        code, doc = invoke(tmp_path, capsys, *command)
        assert code == 0
        assert doc["hosts"][1].get("host", doc["hosts"][1].get("name")) == name


@pytest.mark.parametrize("host,kind,code,layer", [("unknown", "writer", 2, "flags"),
    ("primary", "extra-review", 1, "repo"), ("primary", "audit", 1, "repo")])
def test_argon_capacity_refusals_always_identify_input(tmp_path, monkeypatch, capsys, host, kind, code, layer):
    bind_graph(monkeypatch, roles={"lens.extra": {"hosts": [], "optional": True}})
    actual, doc = invoke(tmp_path, capsys, "hosts", "check", host, kind)
    assert actual == code and doc["status"] == "refused"
    assert doc["layer"] == layer and doc["file"] and doc["next_action"]


def bind_later_host(monkeypatch, kind, *, cycle=False, pinned=False):
    canonical = {"review": "reviewer.correctness", "extra-review": "lens.extra"}.get(kind, kind)
    lens = canonical == "audit"
    role = {"hosts": ["primary", "other"], "pinned_family": pinned}
    document = bind_graph(monkeypatch, roles={} if lens else {canonical: role},
                          lenses=[{"name": "audit", "host_pref": ["primary", "other"],
                                   "voting": False, "pinned_family": pinned}] if lens else [])
    settings = document["model_settings"]
    if pinned:
        settings["hosts"]["other"]["kind"] = "codex-cli"
    route = "review" if lens else canonical
    settings["capacity"] = {
        "primary": {"usage_source": "credits", "fallback": {route: ["other"]} if cycle else {}},
        "other": {"usage_source": "credits", "fallback": {route: ["primary"]}},
    }
    monkeypatch.setattr(hosts, "usage_adapter", lambda host_kind: hosts.FakeUsageAdapter({
        "primary": {"credits_left": 0 if cycle else 1}, "other": {"credits_left": 0}}))


def later_host_decision(root, capsys, command, kind):
    if command == "check":
        code, doc = invoke(root, capsys, "hosts", "check", "other", kind)
        return code, doc
    code, doc = invoke(root, capsys, *(("doctor",) if command == "doctor" else ("hosts", "status")))
    assert code == 0
    canonical = {"review": "reviewer.correctness", "extra-review": "lens.extra"}.get(kind, kind)
    row = next(row for row in doc["hosts"] if row.get("host", row.get("name")) == "other")
    decision = next(item for item in row["decisions"] if item["kind"] == canonical)
    return decision["exit_code"], decision


@pytest.mark.parametrize("kind", ("writer", "reviewer.correctness", "review", "reviewer.security",
                                   "research", "lens.extra", "extra-review", "audit"))
@pytest.mark.parametrize("command", ("check", "status", "doctor"))
def test_later_host_can_fall_back_to_available_earlier_host(tmp_path, monkeypatch, capsys, kind, command):
    bind_later_host(monkeypatch, kind)
    code, decision = later_host_decision(tmp_path, capsys, command, kind)
    assert code == 4 and decision["decision"] == "fallback:primary"
    assert decision["selected_host"] == "primary"
    if kind == "writer":
        assert decision["write_boundary"]["host"] == "primary"
        assert decision["write_boundary"]["os_enforced"] is None
        assert decision["write_boundary"]["allowed_by"] == "policy.write_boundary.unproven_writers"
        assert "OS sandbox" in decision["write_scope"][0]


@pytest.mark.parametrize("kind", ("writer", "reviewer.correctness", "review", "reviewer.security",
                                   "research", "lens.extra", "extra-review", "audit"))
@pytest.mark.parametrize("command", ("check", "status", "doctor"))
def test_later_host_fallback_cycle_exhausts(tmp_path, monkeypatch, capsys, kind, command):
    bind_later_host(monkeypatch, kind, cycle=True)
    code, decision = later_host_decision(tmp_path, capsys, command, kind)
    assert code == 3 and decision["decision"] == "hold"
    assert "exhausted" in decision["reason"]


@pytest.mark.parametrize("command", ("check", "status", "doctor"))
def test_later_pinned_security_host_waits_for_its_own_capacity(tmp_path, monkeypatch, capsys, command):
    bind_later_host(monkeypatch, "reviewer.security", pinned=True)
    code, decision = later_host_decision(tmp_path, capsys, command, "reviewer.security")
    assert code == 3 and decision["decision"] == "hold" and "pinned" in decision["reason"]


@pytest.mark.parametrize("command", ("check", "status", "doctor"))
def test_next_action_preserves_identifiers_and_redacts_free_text(tmp_path, monkeypatch, capsys, command):
    from types import SimpleNamespace
    host, lens = "ghp_" + "A" * 20, "ghp_" + "L" * 20
    document = {"preset": "ci-only", "model_settings": {
        "hosts": {"primary": {"kind": "codex-cli"}, host: {"kind": "claude-code"}},
        "capacity": {"primary": {"usage_source": "credits", "fallback": {"review": [host]}},
                     host: {"usage_source": "credits"}}},
        "policy": {"review": {"lenses": [{"name": lens, "host_pref": ["primary"], "voting": False}]}}}
    monkeypatch.setattr(profile, "load", lambda root: profile.resolve(repo=document))
    monkeypatch.setattr(profile, "pathlookup", SimpleNamespace(which=lambda *a, **kw: "/installed/cli"))
    monkeypatch.setattr(hosts, "usage_adapter", lambda host_kind: hosts.FakeUsageAdapter({
        "primary": {"credits_left": 0}, host: {"credits_left": 1}}))
    root = tmp_path / "token=private-free-text"
    if command == "check":
        code, doc = invoke(root, capsys, "hosts", "check", "primary", lens)
        assert code == 4
        decision = doc
    else:
        code, doc = invoke(root, capsys, *(("doctor",) if command == "doctor" else ("hosts", "status")))
        assert code == 0
        decision = next(item for item in doc["hosts"][0]["decisions"] if item["kind"] == lens)
    expected = "aegis team hosts check " + host + " " + lens + " --json"
    assert expected in decision["next_action"]
    assert "private-free-text" not in json.dumps(doc) and "REDACTED" in doc["scope"]["workspace"]
    code, direct = invoke(root, capsys, "hosts", "check", host, lens)
    assert code == 0 and host in direct["next_action"]


def test_mcp_masks_capacity_identifier_while_cli_suggestion_keeps_it_runnable(tmp_path, monkeypatch, capsys):
    from copy import deepcopy
    from aegis_mcp.tools import execute_tool

    host = "ghp_" + "A" * 20
    resolved = profile.resolve(repo={"preset": "ci-only", "model_settings": {
        "hosts": {"primary": {"kind": "codex-cli"}, host: {"kind": "claude-code"}},
        "roles": {"writer": {"hosts": ["primary"]}},
        "capacity": {"primary": {"usage_source": "credits", "fallback": {"writer": [host]}},
                     host: {"usage_source": "credits"}}}})
    monkeypatch.setattr(profile, "load", lambda root: resolved)
    monkeypatch.setattr(hosts, "usage_adapter", lambda kind: hosts.FakeUsageAdapter({
        "primary": {"credits_left": 0}, host: {"credits_left": 1}}))
    code, decision = invoke(tmp_path, capsys, "hosts", "check", "primary", "writer")
    assert code == 4 and decision["selected_host"] == host
    assert decision["next_action"] == ("Run aegis team hosts check " + host +
                                       " writer --json; use that declared host if admitted.")
    code, config = invoke(tmp_path, capsys, "config", "show")
    assert code == 0
    assert config["profile"]["model_settings"]["capacity"]["primary"]["fallback"]["writer"] == [host]
    actual = execute_tool("aegis_team_config", {"workspace": str(tmp_path)})
    expected_profile, expected_values = deepcopy(config["profile"]), deepcopy(config["values"])
    expected_profile["model_settings"]["capacity"]["primary"]["fallback"]["writer"] = ["ghp_REDACTED"]
    expected_values["model_settings.capacity.primary.fallback.writer"]["value"] = ["ghp_REDACTED"]
    assert actual["status"] == "done" and actual["profile"] == expected_profile
    assert actual["values"] == expected_values


@pytest.mark.parametrize("terminal", ("hold", "skip"))
@pytest.mark.parametrize("command", ("check", "status", "doctor"))
@pytest.mark.parametrize("kind", (*profile.CAPACITY_KINDS, "audit-vote", "audit-flex"))
def test_reserved_terminal_host_refuses_across_views(tmp_path, monkeypatch, capsys, terminal, command, kind):
    from types import SimpleNamespace
    canonical = {"review": "reviewer.correctness", "extra-review": "lens.extra"}.get(kind, kind)
    lens = kind.startswith("audit-")
    route = "review" if lens else kind
    roles = {} if lens or kind == "doc" else {canonical: {"hosts": ["primary"]}}
    document = {"preset": "ci-only", "model_settings": {
        "hosts": {"primary": {"kind": "codex-cli"}, terminal: {"kind": "claude-code"}}, "roles": roles,
        "capacity": {"primary": {"usage_source": "credits", "fallback": {route: [terminal]}},
                     terminal: {"usage_source": "credits"}}}}
    if lens:
        document["policy"] = {"review": {"lenses": [
            {"name": kind, "host_pref": ["primary"], "voting": kind == "audit-vote"}]}}
    monkeypatch.setattr(profile, "load", lambda root: profile.resolve(repo=document))
    monkeypatch.setattr(profile, "pathlookup", SimpleNamespace(which=lambda *args, **kwargs: "/installed/cli"))
    monkeypatch.setattr(hosts, "usage_adapter", lambda kind: hosts.FakeUsageAdapter({
        "primary": {"credits_left": 0}, terminal: {"credits_left": 1}}))
    code, result = invoke(tmp_path, capsys, *(("hosts", "check", "primary", kind) if command == "check" else
                                           ("doctor",) if command == "doctor" else ("hosts", "status")))
    assert code == 1 and result["status"] == "refused"
    assert result["reason"] == "host alias is reserved for a fallback terminal"
    assert result["layer"] == "repo" and result["file"] and result["next_action"]


@pytest.mark.parametrize("terminal", ("hold", "skip"))
@pytest.mark.parametrize("command", ("check", "status", "usage", "doctor"))
def test_consumer_revalidation_refuses_reserved_host_aliases(tmp_path, monkeypatch, capsys, terminal, command):
    from types import SimpleNamespace
    snapshot = profile.resolve()
    settings = snapshot["profile"]["model_settings"]
    settings["hosts"][terminal] = {"kind": "claude-code"}
    settings["capacity"]["primary"] = {"fallback": {"doc": [terminal]}}
    monkeypatch.setattr(profile, "load", lambda root: snapshot)
    monkeypatch.setattr(profile, "pathlookup", SimpleNamespace(which=lambda *args, **kwargs: "/installed/cli"))
    code, result = invoke(tmp_path, capsys, *(("hosts", "check", "primary", "doc") if command == "check" else
                                           ("doctor",) if command == "doctor" else ("hosts", command)))
    assert code == 1 and result["status"] == "refused"
    assert result["reason"] == "host alias is reserved for a fallback terminal"
    assert result["layer"] == "repo" and result["file"] and result["next_action"]


@pytest.mark.parametrize("command", ("check", "status", "doctor"))
@pytest.mark.parametrize("start", ("primary", "other", "last"))
@pytest.mark.parametrize("backward", (False, True))
def test_arg1138_three_bound_hosts_preserve_declared_restart_order(tmp_path, monkeypatch, capsys, command, start, backward):
    from types import SimpleNamespace
    binding = ["primary", "other", "last"]
    document = {"preset": "solo", "model_settings": {
        "hosts": {name: {"kind": "codex-cli"} for name in binding},
        "roles": {"writer": {"hosts": binding}},
        "capacity": {name: {"usage_source": "credits"} for name in binding}}}
    document["model_settings"]["capacity"]["primary"]["fallback"] = {"writer": ["last"]}
    if backward:
        document["model_settings"]["capacity"]["last"]["fallback"] = {"writer": ["other"]}
    available = "last" if start == "other" else "other"
    monkeypatch.setattr(profile, "load", lambda root: profile.resolve(repo=document))
    monkeypatch.setattr(profile, "pathlookup", SimpleNamespace(which=lambda *args, **kwargs: "/installed/cli"))
    monkeypatch.setattr(hosts, "usage_adapter", lambda kind: hosts.FakeUsageAdapter({
        name: {"credits_left": int(name == available)} for name in binding}))
    if command == "check":
        code, decision = invoke(tmp_path, capsys, "hosts", "check", start, "writer")
    else:
        code, result = invoke(tmp_path, capsys, *(("doctor",) if command == "doctor" else ("hosts", "status")))
        assert code == 0
        row = next(row for row in result["hosts"] if row.get("host", row.get("name")) == start)
        decision = next(item for item in row["decisions"] if item["kind"] == "writer")
        code = decision["exit_code"]
    if start == "last" and not backward:
        assert code == 3 and decision["decision"] == "hold" and decision["selected_host"] == start
    else:
        assert code == 4 and decision["decision"] == "fallback:" + available
        assert decision["selected_host"] == available


def test_malformed_action_parts_do_not_exempt_free_text():
    doc = team.display_profile({"next_action": "token=private-action",
                                "next_action_parts": [{"identifier": "token=private-fragment"}]}, capacity=True)
    assert "private-action" not in json.dumps(doc) and "private-fragment" not in json.dumps(doc)


def test_structured_action_free_fragment_is_redacted_after_canonicalization():
    host = "ghp_" + "A" * 20
    doc = team.display_profile({"next_action": "unused", "next_action_parts": [
        "Use ", {"identifier": host}, {"text": " token=\x1b[31mprivate-fragment"}]}, capacity=True)
    assert host in doc["next_action"] and "REDACTED" in doc["next_action"]
    assert "private-fragment" not in json.dumps(doc) and "\\u001b" not in json.dumps(doc)


def test_unrecognized_action_literal_is_free_text():
    doc = team.display_profile({"next_action": "unused", "next_action_parts": ["token=private-fragment"]}, capacity=True)
    assert "private-fragment" not in json.dumps(doc) and "REDACTED" in doc["next_action"]


@pytest.mark.parametrize("command", ("check", "status", "doctor"))
def test_arg0841_exact_solo_subscription_writer_action(tmp_path, monkeypatch, capsys, command):
    fixed_clock(monkeypatch)
    from types import SimpleNamespace
    host = "ghp_" + "A" * 20
    document = {"preset": "solo", "model_settings": {
        "hosts": {host: {"kind": "claude-code"}},
        "capacity": {"primary": {"usage_source": "subscription-window", "fallback": {"writer": [host]}},
                     host: {"usage_source": "subscription-window"}}}}
    monkeypatch.setattr(profile, "load", lambda root: profile.resolve(repo=document))
    monkeypatch.setattr(profile, "pathlookup", SimpleNamespace(which=lambda *a, **kw: "/installed/cli"))
    monkeypatch.setattr(hosts, "usage_adapter", lambda host_kind: hosts.FakeUsageAdapter({
        "primary": {"window": {"used_pct": 100, "resets_at": "2026-11-16T22:00:00Z"}},
        host: {"window": {"used_pct": 10, "resets_at": "2026-11-16T22:00:00Z"}}}))
    if command == "check":
        code, decision = invoke(tmp_path, capsys, "hosts", "check", "primary", "writer")
        assert code == 4
    else:
        code, doc = invoke(tmp_path, capsys, *(("doctor",) if command == "doctor" else ("hosts", "status")))
        assert code == 0
        decision = next(d for d in doc["hosts"][0]["decisions"] if d["kind"] == "writer")
    assert decision["decision"] == "fallback:" + host
    assert "aegis team hosts check " + host + " writer --json" in decision["next_action"]
    assert decision["write_boundary"]["host"] == host
    assert decision["write_boundary"]["os_enforced"] is False
    assert decision["write_boundary"]["allowed_by"] == "policy.write_boundary.unproven_writers"


PLAN_KINDS = ("writer", "reviewer.correctness", "review", "reviewer.security", "research",
              "lens.extra", "extra-review", "audit-vote", "audit-flex", "doc")
PLAN_TERMINALS = (None, "hold", "skip")


def bind_cyclic_plan(monkeypatch, kind, first, second, *, hidden_destination=False):
    canonical = {"review": "reviewer.correctness", "extra-review": "lens.extra"}.get(kind, kind)
    lens = kind.startswith("audit-")
    voting = canonical.startswith("reviewer.") or kind == "audit-vote"
    document = bind_graph(monkeypatch, roles={} if lens or canonical == "doc" else {canonical: {"hosts": ["primary"]}},
                          lenses=[{"name": kind, "host_pref": ["primary"], "voting": voting}] if lens else [])
    route = "review" if voting or lens else "extra-review" if canonical == "lens.extra" else canonical
    tail = ["third"] if hidden_destination else ([] if first is None else [first])
    settings = document["model_settings"]
    settings["capacity"] = {
        "primary": {"usage_source": "credits", "fallback": {route: ["other", *tail]}},
        "other": {"usage_source": "credits", "fallback": {route: ["primary"] + ([] if second is None else [second])}},
    }
    if hidden_destination:
        settings["hosts"]["third"] = {"kind": "codex-cli"}
    monkeypatch.setattr(hosts, "usage_adapter", lambda host_kind: hosts.FakeUsageAdapter({
        "primary": {"credits_left": 0}, "other": {"credits_left": 0}}))
    return document, canonical, voting


@pytest.mark.parametrize("kind", PLAN_KINDS)
@pytest.mark.parametrize("first", PLAN_TERMINALS)
@pytest.mark.parametrize("second", PLAN_TERMINALS)
@pytest.mark.parametrize("command", ("check", "status", "doctor"))
def test_plan_table_cycles_and_terminals(tmp_path, monkeypatch, capsys, kind, first, second, command):
    _, canonical, voting = bind_cyclic_plan(monkeypatch, kind, first, second)
    refused = (canonical == "writer" or voting) and "skip" in (first, second)
    if command == "check":
        for host, terminal in (("primary", second or first), ("other", first or second)):
            code, doc = invoke(tmp_path, capsys, "hosts", "check", host, kind)
            if refused:
                assert code == 1 and doc["status"] == "refused" and "skip" in doc["reason"]
                assert doc["layer"] == "repo" and doc["file"] and doc["next_action"]
            else:
                expected = "skip" if terminal == "skip" else "hold"
                assert doc["decision"] == expected and code == (5 if expected == "skip" else 3)
    else:
        code, doc = invoke(tmp_path, capsys, *(("doctor",) if command == "doctor" else ("hosts", "status")))
        if refused:
            assert code == 1 and "skip" in doc["reason"] and doc["layer"] == "repo" and doc["file"]
        else:
            assert code == 0
            for row, terminal in zip(doc["hosts"], (second or first, first or second)):
                decision = next(d for d in row["decisions"] if d["kind"] == canonical)
                assert decision["decision"] == ("skip" if terminal == "skip" else "hold")


@pytest.mark.parametrize("kind", [kind for kind in PLAN_KINDS if kind != "doc"])
@pytest.mark.parametrize("command", ("check", "status", "doctor"))
def test_restarted_plan_cannot_introduce_unadmitted_destination(tmp_path, monkeypatch, capsys, kind, command):
    bind_cyclic_plan(monkeypatch, kind, None, "hold", hidden_destination=True)
    code, doc = invoke(tmp_path, capsys, *(("hosts", "check", "other", kind) if command == "check" else
                                        ("doctor",) if command == "doctor" else ("hosts", "status")))
    assert code == 1 and doc["status"] == "refused"
    assert "not admitted" in doc["reason"] and doc["layer"] == "repo" and doc["file"] and doc["next_action"]


@pytest.mark.parametrize("scenario", ("family", "skip"))
@pytest.mark.parametrize("command", ("check", "status", "doctor"))
def test_formal0915_exact_restarted_policy_scenarios(tmp_path, monkeypatch, capsys, scenario, command):
    from types import SimpleNamespace
    if scenario == "family":
        document = {"preset": "pair", "model_settings": {
            "hosts": {"alternate": {"kind": "claude-code"}},
            "capacity": {"review": {"usage_source": "credits", "fallback": {"review": ["alternate", "primary"]}},
                         "alternate": {"usage_source": "credits", "fallback": {"review": ["review", "hold"]}},
                         "primary": {"usage_source": "credits"}}}}
        monkeypatch.setattr(profile, "load", lambda root: profile.resolve(repo=document))
        host = "alternate"
    else:
        bind_cyclic_plan(monkeypatch, "review", "skip", "hold")
        host = "other"
    monkeypatch.setattr(profile, "pathlookup", SimpleNamespace(which=lambda *a, **kw: "/installed/cli"))
    monkeypatch.setattr(hosts, "usage_adapter", lambda host_kind: hosts.FakeUsageAdapter({
        "primary": {"credits_left": 1 if scenario == "family" else 0}, "other": {"credits_left": 0},
        "review": {"credits_left": 0}, "alternate": {"credits_left": 0}}))
    code, doc = invoke(tmp_path, capsys, *(("hosts", "check", host, "review") if command == "check" else
                                        ("doctor",) if command == "doctor" else ("hosts", "status")))
    assert code == 1 and doc["status"] == "refused" and doc["layer"] == "repo" and doc["file"]
    assert ("cross-family" if scenario == "family" else "skip") in doc["reason"]


@pytest.mark.parametrize("scenario", ("writer", "pin"))
@pytest.mark.parametrize("command", ("check", "status", "doctor"))
def test_arg0915_bound_host_restart_refuses(tmp_path, monkeypatch, capsys, scenario, command):
    from types import SimpleNamespace
    kind = "writer" if scenario == "writer" else "reviewer.security"
    route = "writer" if scenario == "writer" else "review"
    document = {"preset": "pair", "model_settings": {
        "hosts": {"other": {"kind": "codex-cli"}},
        "roles": {kind: {"hosts": ["primary", "other"]}},
        "capacity": {"primary": {"usage_source": "credits", "fallback": {route: ["other", "review"]}},
                     "other": {"usage_source": "credits", "fallback": {route: ["primary", "hold"]}},
                     "review": {"usage_source": "credits"}}}}
    monkeypatch.setattr(profile, "load", lambda root: profile.resolve(repo=document))
    monkeypatch.setattr(profile, "pathlookup", SimpleNamespace(which=lambda *a, **kw: "/installed/cli"))
    monkeypatch.setattr(hosts, "usage_adapter", lambda host_kind: hosts.FakeUsageAdapter({
        "primary": {"credits_left": 0}, "other": {"credits_left": 0}, "review": {"credits_left": 1}}))
    code, doc = invoke(tmp_path, capsys, *(("hosts", "check", "other", kind) if command == "check" else
                                        ("doctor",) if command == "doctor" else ("hosts", "status")))
    assert code == 1 and doc["status"] == "refused" and doc["layer"] == "repo" and doc["file"] and doc["next_action"]
    assert ("not admitted" if scenario == "writer" else "pinned") in doc["reason"]


@pytest.mark.parametrize("machine", (False, True))
@pytest.mark.parametrize("fresh", (False, True))
@pytest.mark.parametrize("mode", ("active", "expired", "naive", "multiline", "pinned"))
def test_timed_override_operator_views(tmp_path, monkeypatch, capsys, machine, fresh, mode):
    from types import SimpleNamespace
    from tests.unit.core.test_team_route_policy import NOW, ROLE, document, usage

    doc = document()
    settings = doc["model_settings"]
    route = settings["route_policy"]
    preference = {"role": ROLE, "tier": "spare", "starts_at": NOW, "expires_at": NOW + 10}
    bad_time = {"naive": "2026-11-16T21:00:10", "multiline": "2026-11-16T21:00:10Z\nprivate-input"}
    if mode in bad_time:
        preference["expires_at"] = bad_time[mode]
    if mode == "pinned":
        settings["roles"][ROLE]["pinned_family"] = True
        route["chains"][ROLE] = ["swift", "steady"]
        preference["tier"] = "swift"
    route["overrides"] = [preference]
    reader = hosts.FakeUsageAdapter({
        "birch": usage("5h", 95 if mode == "pinned" else 30) if fresh else OSError("adapter unavailable"),
        "maple": usage("7d", 30) if fresh else OSError("adapter unavailable"),
    })
    monkeypatch.setattr(profile, "load", lambda root: profile.resolve(repo=doc))
    monkeypatch.setattr(hosts, "usage_adapter", lambda kind: reader)
    monkeypatch.setattr(team, "time", SimpleNamespace(time=lambda: NOW + (10 if mode == "expired" else 0)))

    code, config = invoke(tmp_path, capsys, "config", "show", machine=machine)
    if mode in bad_time:
        assert code == 1 and not reader.calls
        assert "private-input" not in str(config) and bad_time[mode] not in str(config)
        for argv in (("hosts", "status"), ("hosts", "check", "birch", ROLE)):
            code, refusal = invoke(tmp_path, capsys, *argv, machine=machine)
            assert code == 1 and "expires_at" in str(refusal) and "private-input" not in str(refusal)
        assert not reader.calls
        return

    assert code == 0 and not reader.calls
    show = config if machine else json.loads(config)
    effective = show["effective_overrides"]
    assert [row["tier"] for row in effective] == (["spare"] if mode == "active" else [])
    if effective:
        assert effective[0]["expires_at"] == NOW + 10 and effective[0]["provenance"]["layer"] == "repo"
    code, status = invoke(tmp_path, capsys, "hosts", "status", machine=machine)
    assert code == 0
    status = status if machine else json.loads(status)
    row = next(item for item in status["hosts"] if item["host"] == "birch")
    decision = next(item for item in row["decisions"] if item["kind"] == ROLE)
    code, check = invoke(tmp_path, capsys, "hosts", "check", "birch", ROLE, machine=machine)
    check = check if machine else json.loads(check)
    expected = {"active": (4, "fallback:maple"), "expired": (0, "go"),
                "pinned": (3, "hold") if fresh else (0, "go")}
    assert (code, check["decision"]) == expected[mode]
    assert check["selected_host"] == ("maple" if mode == "active" else "birch")
    assert all(check[key] == value for key, value in decision.items())
    if mode == "active":
        assert check["override"]["applied"] is True
        assert check["override"]["expires_at"] == NOW + 10
        if fresh:
            assert check["headroom"]["windows"]["7d"]["remaining_pct"] == 65
        else:
            assert check["headroom"] is None
    else:
        assert "override" not in check


def test_paid_reader_failure_advice(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    doc = profile.resolve(repo={"model_settings": {"capacity": {"primary": {"usage_source": "credits"}}}})
    reader = hosts.FakeUsageAdapter({"primary": OSError("private")})
    monkeypatch.setattr(team, "time", SimpleNamespace(time=lambda: 100))
    monkeypatch.setattr(profile, "load", lambda root: doc)
    monkeypatch.setattr(profile, "pathlookup", SimpleNamespace(which=lambda *a, **kw: "/installed/cli"))
    monkeypatch.setattr(hosts, "usage_adapter", lambda kind: reader)
    for args in (("doctor",), ("hosts", "status"), ("hosts", "usage"), ("hosts", "check", "primary", "writer")):
        code, view = invoke(tmp_path, capsys, *args)
        assert code == (3 if "check" in args else 0)
        row = view["usage"] if "check" in args else view["hosts"][0]
        assert row["next_action"] == "Configure or repair this host kind's usage adapter, then recheck."
        assert "private" not in str(view) and "does not block" not in str(view)
