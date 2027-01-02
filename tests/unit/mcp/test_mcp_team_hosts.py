"""Private host reads through the installed profile and capacity service."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from threading import Barrier
from types import SimpleNamespace

import pytest

from aegis_cli import team as cli
from aegis_core import team_hosts as capacity, team_profile
from aegis_core.workspace.layout import UserLayout
from aegis_mcp import server, team_hosts as projection
from aegis_mcp.team_hosts import project_hosts
from tests.unit.cli.test_team_hosts_cli import invoke
from tests.unit.core.test_team_profile import make_store
from tests.unit.core.test_team_route_policy import NOW, RESET, ROLE, advise, attempt, document


def instant(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc)


def role_at(result, host="birch", kind=ROLE):
    row = next(item for item in result["hosts"] if item["host"] == host)
    return next(item for item in row["decisions"] if item["kind"] == kind)


def tier_at(result, role=ROLE):
    return next(row for row in result["role_tiers"] if row["role"] == role)


@pytest.fixture
def repository(tmp_path, monkeypatch):
    layout = UserLayout(tmp_path / "home")
    layout.home.mkdir()
    root = tmp_path / "orchard"
    root.mkdir()
    monkeypatch.setattr(team_profile, "UserLayout", SimpleNamespace(current=lambda: layout))
    if team_profile.descriptor_supported():
        return make_store(root)

    def load(workspace):
        return team_profile.resolve(
            repo=json.loads(workspace.joinpath(*team_profile.REPO_PATH).read_text(encoding="utf-8")))

    monkeypatch.setattr(team_profile, "load", load)
    return root


def write_profile(root, repo):
    path = root.joinpath(*team_profile.REPO_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(repo), encoding="utf-8")
    return path


def snapshots(mode):
    return {
        "birch": OSError("private adapter diagnostic") if mode == "unknown" else {
            "windows": {"5h": {"used_pct": 95 if mode == "pinned" else 14, "resets_at": RESET}},
            "tokens": 17, "runs": 2,
        },
        "maple": {"windows": {"7d": {"used_pct": 21, "resets_at": RESET}}, "tokens": 29},
        "cedar": {"credits_left": 43, "runs": 3},
    }


def orchard(mode):
    repo = document()
    settings = repo["model_settings"]
    settings["capacity"]["cedar"] = {"usage_source": "credits"}
    route = settings["route_policy"]
    route["overrides"] = [{"role": ROLE, "tier": "spare", "starts_at": NOW, "expires_at": NOW + 10}]
    if mode == "pinned":
        settings["roles"][ROLE]["pinned_family"] = True
        repo["policy"]["review"]["lenses"].append(
            {"name": "independent", "host_pref": ["maple"], "voting": False})
        # Keep a live preference for an unpinned lens alongside the pinned role.
        route["chains"][ROLE] = ["swift", "steady"]
        route["chains"]["independent"] = ["spare"]
        route["overrides"][0]["role"] = "independent"
    return repo


def assert_matches_cli(project, root, capsys, reader, mode, seconds):
    reader.calls.clear()
    refusal = {"status": "refused", "reason": "invalid_arguments", "exit_code": 2}
    assert project(root, {"workspace": "private caller path"}, now=instant(seconds)) == refusal
    assert project(root, {"record": True}, now=instant(seconds)) == refusal
    assert project(root, None, now=instant(seconds)) == refusal
    assert reader.calls == []
    result = project(root, {}, now=instant(seconds))
    assert set(result) == {"status", "hosts", "effective_overrides", "role_tiers"}
    assert result["status"] == "done"
    assert sorted(reader.calls) == [
        ("birch", "subscription-window"), ("cedar", "credits"), ("maple", "subscription-window"),
    ]

    code, status = invoke(root, capsys, "hosts", "status")
    assert code == 0
    displayed = role_at(result)
    cli_check = role_at(status)
    for key in ("host", "kind", "decision", "selected_host", "exit_code", "headroom", "reason", "availability"):
        assert displayed[key] == cli_check[key]
    code, usage = invoke(root, capsys, "hosts", "usage")
    assert code == 0
    for projected, observed in zip(result["hosts"], usage["hosts"]):
        assert projected["host"] == observed["host"]
        assert projected["usage"] == observed["usage"]
    code, config = invoke(root, capsys, "config", "show")
    assert code == 0
    assert [row["expires_at"] for row in result["effective_overrides"]] == [
        row["expires_at"] for row in config.get("effective_overrides", [])
    ]

    live = seconds < NOW + 10
    assert [row["tier"] for row in result["effective_overrides"]] == (["spare"] if live else [])
    check = role_at(result)
    expected = "hold" if mode == "pinned" else "fallback:maple" if live else "go"
    assert check["decision"] == expected
    assert check["usage"]["usage_status"] == ("unknown" if mode == "unknown" else "known")
    if mode == "unknown":
        assert check["usage"]["usage"] == {}
        assert "private adapter diagnostic" not in json.dumps(result)
    if live and mode != "pinned":
        headroom = {"windows": {"7d": {"remaining_pct": 74, "resets_at": RESET}}}
    elif mode == "unknown":
        headroom = None
    else:
        headroom = {"windows": {"5h": {"remaining_pct": 0 if mode == "pinned" else 71, "resets_at": RESET}}}
    assert check["headroom"] == headroom
    assert next(row["usage"] for row in result["hosts"] if row["host"] == "cedar") == {
        "credits_left": 43, "runs": 3,
    }


class ConcurrentUsageAdapter(capacity.FakeUsageAdapter):
    def __init__(self):
        super().__init__(snapshots("available"))
        self.boundary = Barrier(2, timeout=5)

    def read(self, host, source):
        if host == "birch":
            self.boundary.wait()
        return super().read(host, source)


def assert_parallel_reads(project, root, reader):
    with ThreadPoolExecutor(max_workers=2) as pool:
        live = pool.submit(project, root, {}, now=instant(NOW))
        expired = pool.submit(project, root, {}, now=instant(NOW + 10))
        assert role_at(live.result(timeout=10))["decision"] == "fallback:maple"
        assert role_at(expired.result(timeout=10))["decision"] == "go"
        assert tier_at(live.result())["binding"]["tier"] == "spare"
        assert tier_at(expired.result())["binding"]["tier"] == "swift"
    assert sorted(reader.calls) == sorted([
        ("birch", "subscription-window"), ("cedar", "credits"), ("maple", "subscription-window"),
    ] * 2)


def test_private_host_projection(tmp_path, monkeypatch, capsys):
    root, home = tmp_path / "orchard", tmp_path / "home"
    root.mkdir()
    home.mkdir()
    layout = UserLayout(home)
    monkeypatch.setattr(team_profile, "UserLayout", SimpleNamespace(current=lambda: layout))
    supported = team_profile.descriptor_supported()
    profile_refusal = {"status": "refused", "reason": "profile_unavailable", "exit_code": 1}

    if supported:
        root = make_store(root)
    else:
        # Keep CLI/service parity coverage where the installed profile read refuses.
        def load(workspace):
            return team_profile.resolve(
                repo=json.loads(workspace.joinpath(*team_profile.REPO_PATH).read_text(encoding="utf-8")))
        monkeypatch.setattr(team_profile, "load", load)

    for mode in ("available", "pinned", "unknown"):
        profile_path = write_profile(root, orchard(mode))
        before = profile_path.read_bytes()
        reader = capacity.FakeUsageAdapter(snapshots(mode))
        monkeypatch.setattr(capacity, "usage_adapter", lambda kind: reader)
        for seconds in (NOW, NOW + 10):
            monkeypatch.setattr(cli, "time", SimpleNamespace(time=lambda: seconds))
            assert_matches_cli(project_hosts, root, capsys, reader, mode, seconds)
        assert profile_path.read_bytes() == before
        assert list(root.rglob("*")) == [root / ".aegis", profile_path.parent, profile_path]
        assert not list(home.iterdir())

    profile_path = write_profile(root, orchard("available"))
    if supported:
        reader.calls.clear()
        profile_path.write_text("not a profile: private caller path", encoding="utf-8")
        assert project_hosts(root, {}, now=instant(NOW)) == profile_refusal
        assert reader.calls == []
        write_profile(root, orchard("available"))

    reader = ConcurrentUsageAdapter()
    monkeypatch.setattr(capacity, "usage_adapter", lambda kind: reader)
    assert_parallel_reads(project_hosts, root, reader)


def test_projection_unsupported_platform(tmp_path, monkeypatch):
    monkeypatch.setattr(team_profile, "UserLayout", SimpleNamespace(current=lambda: UserLayout(tmp_path)))
    monkeypatch.setattr(team_profile, "descriptor_supported", lambda: False)
    reader = capacity.FakeUsageAdapter({})
    monkeypatch.setattr(capacity, "usage_adapter", lambda kind: reader)
    assert project_hosts(tmp_path, {}) == {
        "status": "refused", "reason": "profile_unavailable", "exit_code": 1,
    }
    assert reader.calls == []


def test_projection_capacity_identity(repository, monkeypatch, capsys):
    first, peer, literal = "ghp_" + "A" * 20, "ghp_" + "B" * 20, "ghp_REDACTED"
    repo = orchard("available")
    settings = repo["model_settings"]
    for host in ("birch", "maple"):
        settings["capacity"][host] = {"usage_source": "credits"}
    settings["hosts"]["literal"] = {"kind": "claude-code"}
    settings["capacity"]["literal"] = {"usage_source": "credits"}
    policy = settings["route_policy"]
    for row in policy["tiers"]:
        del row["window"]
    source = json.dumps(repo)
    for old, new in (("birch", first), ("maple", peer), ("literal", literal),
                     ("swift", first), ("steady", literal), ("spare", peer)):
        source = source.replace(json.dumps(old), json.dumps(new))
    write_profile(repository, json.loads(source))
    credits = {first: 0, peer: 11, literal: 29, "cedar": 7}
    reader = capacity.FakeUsageAdapter({host: {"credits_left": value} for host, value in credits.items()})
    monkeypatch.setattr(capacity, "usage_adapter", lambda kind: reader)
    monkeypatch.setattr(cli, "time", SimpleNamespace(time=lambda: NOW))
    result = project_hosts(repository, {}, now=instant(NOW))
    assert len(result["hosts"]) == len(credits)
    assert {row["host"]: row["usage"]["credits_left"] for row in result["hosts"]} == credits
    assert sorted(reader.calls) == sorted((host, "credits") for host in credits)
    code, cli_check = invoke(repository, capsys, "hosts", "check", first, ROLE)
    assert code == 4
    check = role_at(result, first)
    assert check["decision"] == "fallback:" + peer
    assert check["selected_host"] == check["override"]["host"] == peer
    assert check["next_action"] == cli_check["next_action"]
    assert {"identifier": peer} in check["next_action_parts"]
    assert result["effective_overrides"][0]["host"] == result["effective_overrides"][0]["tier"] == peer
    assert check["override"]["tier"] == peer
    tier = tier_at(result)
    assert tier["binding"]["host"] == tier["binding"]["tier"] == peer
    assert tier["usage"] == {"credits_left": 11}

    expired = tier_at(project_hosts(repository, {}, now=instant(NOW + 10)))
    assert expired["held_tiers"] == [first, literal]
    assert expired["binding"]["host"] == expired["binding"]["tier"] == peer


def writer_routes():
    repo = document()
    repo["policy"]["review"]["require_cross_family"] = False
    settings = repo["model_settings"]
    settings["hosts"]["maple"]["kind"] = "codex-cli"
    settings["roles"]["writer"]["hosts"] = ["birch", "maple"]
    settings["route_policy"]["chains"]["writer"] = ["swift", "spare"]
    return repo


@pytest.mark.parametrize("listed,expected,held", [
    (["claude-code", "codex-cli"], "swift", []),
    (["codex-cli"], "spare", ["swift"]),
    ([], None, ["swift", "spare"]),
], ids=["both", "second", "neither"])
def test_writer_tier_boundary(repository, monkeypatch, listed, expected, held):
    repo = writer_routes()
    repo["policy"]["write_boundary"] = {"unproven_writers": listed}
    write_profile(repository, repo)
    data = snapshots("available")
    reader = capacity.FakeUsageAdapter(data)
    monkeypatch.setattr(capacity, "usage_adapter", lambda kind: reader)
    evidence = {"swift": data["birch"], "spare": data["maple"]}
    resolved = team_profile.resolve(repo=repo)
    advice = advise(resolved, evidence, role="writer")
    queued = capacity.queued_route(resolved, "writer", evidence, attempt(), session="session", now=NOW)
    view = project_hosts(repository, {}, now=instant(NOW))
    tier = tier_at(view, "writer")
    check = role_at(view, kind="writer")
    assert advice["decision"] == queued["decision"] == tier["decision"] == ("route" if expected else "hold")
    assert advice["held_tiers"] == tier["held_tiers"] == held
    assert check["decision"] == {"swift": "go", "spare": "fallback:maple", None: "hold"}[expected]
    assert [row["host"] for row in check.get("passed_over", [])] == [
        {"swift": "birch", "spare": "maple"}[name] for name in held]
    if expected:
        assert advice["binding"]["tier"] == queued["proposal"]["tier"] == tier["binding"]["tier"] == expected
        assert check["selected_host"] == queued["proposal"]["host"] == tier["binding"]["host"]
    else:
        assert advice["binding"] is queued["proposal"] is tier["binding"] is None
        assert advice["reason"] == capacity.WRITER_UNPROVEN
        assert queued["measurement"] == "unknown"


def test_writer_tier_mixed_hold():
    repo = writer_routes()
    repo["policy"]["write_boundary"] = {"unproven_writers": ["claude-code"]}
    evidence = {"swift": snapshots("available")["birch"]}
    evidence["swift"]["windows"]["5h"]["used_pct"] = 100
    result = advise(team_profile.resolve(repo=repo), evidence, role="writer")
    assert result["decision"] == "hold" and result["held_tiers"] == ["swift", "spare"]
    assert result["reason"].count(capacity.WRITER_UNPROVEN) == 1
    assert result["reason"].count("A configured tier has reached its capacity limit.") == 1
    del evidence["swift"]["windows"]["5h"]["resets_at"]
    result = advise(team_profile.resolve(repo=repo), evidence, role="writer")
    assert result["reason"] == "A configured tier has reached its capacity limit. " + capacity.WRITER_UNPROVEN
    assert result["availability"] == {"held": True, "reason": "uncertain", "until": None, "since": NOW}
    assert result["usage"] is None


def test_writer_tier_hold_needs_no_measurement():
    repo = writer_routes()
    repo["policy"]["write_boundary"] = {"unproven_writers": ["claude-code"]}
    resolved = team_profile.resolve(repo=repo)
    result = advise(resolved, None, role="writer")
    assert (result["decision"], result["held_tiers"], result["reason"]) == (
        "hold", ["spare"], capacity.WRITER_UNPROVEN)
    assert result["availability"] is None
    empty = advise(resolved, {}, role="writer")
    assert empty["binding"]["tier"] == "swift" and empty["usage"] is None
    denied = capacity.route_advice(resolved, "writer", None, attempt(), now=NOW, allowed_hosts=frozenset())
    assert denied["decision"] == "unavailable" and denied["held_tiers"] == []


def test_writer_override_requires_permission(repository, monkeypatch):
    repo = writer_routes()
    repo["model_settings"]["route_policy"]["overrides"] = [
        {"role": "writer", "tier": "spare", "starts_at": NOW, "expires_at": NOW + 10}]
    data = snapshots("available")
    monkeypatch.setattr(capacity, "usage_adapter", lambda kind: capacity.FakeUsageAdapter(data))
    for allowed in (True, False):
        if not allowed:
            repo["policy"]["write_boundary"] = {"unproven_writers": ["claude-code"]}
        write_profile(repository, repo)
        view = project_hosts(repository, {}, now=instant(NOW))
        assert view["status"] == "done", view
        check = role_at(view, kind="writer")
        tier = tier_at(view, "writer")
        assert check["override"]["applied"] is tier["override_applied"] is allowed
        assert check["selected_host"] == tier["binding"]["host"] == ("maple" if allowed else "birch")
        assert tier["held_tiers"] == ([] if allowed else ["spare"])
        evidence = {"swift": data["birch"], "spare": data["maple"]}
        advice = advise(team_profile.resolve(repo=repo), evidence, role="writer")
        assert advice["binding"] == tier["binding"] and advice["held_tiers"] == tier["held_tiers"]
        assert ("override" in advice["provenance"]) is allowed
        if not allowed:
            assert check["passed_over"] == [
                {"host": "maple", "host_kind": "codex-cli", "reason": capacity.WRITER_UNPROVEN}]


def test_projection_role_tier(repository, monkeypatch):
    for mode, seconds, expected in (
        ("available", NOW, "spare"), ("available", NOW + 10, "swift"),
        ("unknown", NOW + 10, "swift"), ("pinned", NOW + 10, None),
    ):
        repo = orchard(mode)
        write_profile(repository, repo)
        data = snapshots(mode)
        reader = capacity.FakeUsageAdapter(data)
        monkeypatch.setattr(capacity, "usage_adapter", lambda kind: reader)
        result = project_hosts(repository, {}, now=instant(seconds))
        tier = tier_at(result)
        evidence = {"swift": data["birch"], "steady": data["birch"], "spare": data["maple"]}
        advice = advise(team_profile.resolve(repo=repo), evidence, now=seconds)
        assert tier["decision"] == advice["decision"]
        assert tier["binding"] == advice["binding"]
        assert tier["usage"] == advice["usage"]
        assert tier["held_tiers"] == advice["held_tiers"]
        assert (tier["binding"]["tier"] if tier["binding"] else None) == expected
        assert sorted(reader.calls) == [
            ("birch", "subscription-window"), ("cedar", "credits"), ("maple", "subscription-window"),
        ]
        if mode == "unknown":
            assert role_at(result)["selected_host"] == "birch"
            assert tier["binding"]["host"] == "birch" and tier["usage"] is None
            assert "private adapter diagnostic" not in json.dumps(result)


def test_projection_window_expiry(repository, monkeypatch):
    repo = orchard("available")
    repo["model_settings"]["route_policy"]["overrides"] = []
    write_profile(repository, repo)
    ended = {"used_pct": 14, "resets_at": instant(NOW).isoformat().replace("+00:00", "Z")}
    fresh = {"used_pct": 14, "resets_at": RESET}
    for reading in ({"window": ended, "tokens": 7}, {"windows": {"5h": ended}, "runs": 3},
                    {"windows": {"5h": fresh, "7d": ended}}):
        data = {**snapshots("available"), "birch": reading}
        reader = capacity.FakeUsageAdapter(data)
        monkeypatch.setattr(capacity, "usage_adapter", lambda kind: reader)
        for seconds in (NOW - 1, NOW, NOW + 1):
            reader.calls.clear()
            result = project_hosts(repository, {}, now=instant(seconds))
            check = role_at(result)
            row = next(row for row in result["hosts"] if row["host"] == "birch")
            assert check["usage"] == {key: value for key, value in row.items() if key != "decisions"}
            assert sorted(reader.calls) == [
                ("birch", "subscription-window"), ("cedar", "credits"), ("maple", "subscription-window"),
            ]
            mixed = reading.get("windows", {}).get("5h") == fresh
            if seconds < NOW:
                assert row["usage_status"] == "known" and check["decision"] == "go"
                assert row["usage"] == reading and "stale_usage" not in row
            elif mixed:
                assert row["usage_status"] == "known" and check["decision"] == "go"
                assert row["usage"] == reading and "stale_usage" not in row
                assert set(check["headroom"]["windows"]) == {"5h"}
            else:
                assert row["usage_status"] == "unknown" and row["unknown_since"] == ended["resets_at"]
                assert row["usage"] == reading and "stale_usage" not in row
                assert check["decision"] == "go" and check["headroom"] is None
                assert check["exit_code"] == 0 and "next_action_parts" not in check
                assert tier_at(result)["binding"]["tier"] == "swift"
                assert tier_at(result)["usage"] is None

    write_profile(repository, orchard("available"))
    reader = capacity.FakeUsageAdapter({
        **snapshots("available"), "maple": {"windows": {"5h": fresh, "7d": ended}},
    })
    monkeypatch.setattr(capacity, "usage_adapter", lambda kind: reader)
    result = project_hosts(repository, {}, now=instant(NOW))
    check = role_at(result)
    assert result["effective_overrides"][0]["tier"] == "spare"
    assert check["decision"] == "fallback:maple" and check["override"]["applied"] is True
    assert set(check["headroom"]["windows"]) == {"5h"} and "next_action_parts" in check
    assert tier_at(result)["binding"]["tier"] == "spare"
    assert tier_at(result)["usage"] == {"windows": {"5h": fresh}}
    assert tier_at(result)["override_applied"] is True


def test_projection_uses_all_windows_before_unknown_fallback(repository, monkeypatch):
    repo = orchard("available")
    repo["model_settings"]["route_policy"]["overrides"] = []
    write_profile(repository, repo)
    birch = {"windows": {"5h": {"used_pct": 12, "resets_at": RESET}, "7d": {"used_pct": 100, "resets_at": RESET}}}
    reader = capacity.FakeUsageAdapter({"birch": birch, "maple": OSError("private adapter diagnostic")})
    monkeypatch.setattr(capacity, "usage_adapter", lambda kind: reader)
    result = project_hosts(repository, {}, now=instant(NOW))
    tier = tier_at(result)
    assert tier == {"role": ROLE, "decision": "route", "usage": None, "held_tiers": ["swift", "steady"],
                    "override_applied": False,
                    "binding": {"tier": "spare", "host": "maple", "host_kind": "claude-code", "family": "claude",
                                "class": "coding", "model": "orchard-beta", "effort": "medium", "intent": "standard",
                                "effort_encoding": "flag", "window": "7d", "weight": 1}}
    advice = advise(team_profile.resolve(repo=repo), {"swift": birch})
    for key in ("decision", "binding", "usage", "held_tiers"):
        assert tier[key] == advice[key]
    assert "private adapter diagnostic" not in json.dumps(result)
    assert sorted(reader.calls) == [
        ("birch", "subscription-window"), ("cedar", "credits"), ("maple", "subscription-window"),
    ]


@pytest.fixture
def public_connection():
    server.handle_request({"jsonrpc": "2.0", "id": 0, "method": "initialize"})


def public_host_call(**params):
    response = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                      "params": {"name": "aegis_team_hosts", **params}})
    assert "result" in response, response
    result = response["result"]
    return result["isError"], json.loads(result["content"][0]["text"])


@pytest.mark.parametrize("key", sorted(server.SERVER_OWNED_KEYS | {"files", "record", "unknown"}))
def test_public_hosts_refuses_each_client_key_before_binding(public_connection, monkeypatch, key):
    def unexpected_binding(*args, **kwargs):
        pytest.fail("a nonempty client object reached workspace binding")

    monkeypatch.setattr(server, "_bind", unexpected_binding)
    assert public_host_call(arguments={key: ["private client input\nforged"]}) == (
        True, {"status": "refused", "reason": "invalid_arguments", "exit_code": 2},
    )


@pytest.mark.parametrize("arguments", [None, [], False, "private client input"],
                         ids=["null", "array", "boolean", "string"])
def test_public_hosts_refuses_nonobjects(public_connection, arguments):
    assert public_host_call(arguments=arguments) == (
        True, {"status": "refused", "reason": "invalid_arguments", "exit_code": 2},
    )


@pytest.mark.parametrize("pinned", [False, True], ids=["unbound", "missing-pin"])
def test_public_hosts_unavailable_binding_is_fixed(public_connection, tmp_path, monkeypatch, pinned):
    if pinned:
        monkeypatch.setattr(server, "_canonical_workspace", str(tmp_path / "private-missing-workspace"))
    assert public_host_call() == (
        True, {"status": "refused", "reason": "profile_unavailable", "exit_code": 1},
    )


def test_public_hosts_reads_bound_workspace_and_matches_cli(public_connection, repository, monkeypatch, capsys):
    (repository / ".aegis" / "rules").mkdir(parents=True)
    path = write_profile(repository, orchard("available"))
    before = path.read_bytes()
    monkeypatch.setattr(server, "_canonical_workspace", str(repository))
    monkeypatch.setattr(projection, "datetime", SimpleNamespace(now=lambda zone: instant(NOW)))
    monkeypatch.setattr(cli, "time", SimpleNamespace(time=lambda: NOW))
    reader = capacity.FakeUsageAdapter(snapshots("available"))
    monkeypatch.setattr(capacity, "usage_adapter", lambda kind: reader)
    is_error, projected = public_host_call()
    assert is_error is False
    assert projected == project_hosts(repository, {})
    code, status = invoke(repository, capsys, "hosts", "status")
    assert code == 0
    assert role_at(projected)["selected_host"] == role_at(status)["selected_host"] == "maple"
    code, usage = invoke(repository, capsys, "hosts", "usage")
    assert code == 0
    assert {row["host"]: row["usage"] for row in projected["hosts"]} == {
        row["host"]: row["usage"] for row in usage["hosts"]
    }

    load_profile = team_profile.load

    def unreadable(root):
        raise OSError("private profile diagnostic")

    monkeypatch.setattr(team_profile, "load", unreadable)
    assert public_host_call(arguments={}) == (
        True, {"status": "refused", "reason": "profile_unavailable", "exit_code": 1},
    )
    assert capsys.readouterr().err == ""
    monkeypatch.setattr(team_profile, "load", load_profile)
    parallel = ConcurrentUsageAdapter()
    monkeypatch.setattr(capacity, "usage_adapter", lambda kind: parallel)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(public_host_call, arguments={})
        second = pool.submit(public_host_call)
        assert first.result(timeout=10) == second.result(timeout=10) == (False, projected)
    assert path.read_bytes() == before


def test_public_hosts_refuses_unsupported_platform(public_connection, tmp_path, monkeypatch):
    (tmp_path / ".aegis" / "rules").mkdir(parents=True)
    monkeypatch.setattr(server, "_canonical_workspace", str(tmp_path))
    monkeypatch.setattr(team_profile, "UserLayout", SimpleNamespace(current=lambda: UserLayout(tmp_path)))
    monkeypatch.setattr(team_profile, "descriptor_supported", lambda: False)
    reader = capacity.FakeUsageAdapter({})
    monkeypatch.setattr(capacity, "usage_adapter", lambda kind: reader)
    assert public_host_call() == (
        True, {"status": "refused", "reason": "profile_unavailable", "exit_code": 1},
    )
    assert reader.calls == []


def test_host_check_and_cli_share_evidence(repository, monkeypatch, capsys):
    repo = orchard("available")
    repo["model_settings"]["route_policy"]["overrides"] = []
    write_profile(repository, repo)
    monkeypatch.setattr(cli, "time", SimpleNamespace(time=lambda: NOW))
    ended = {"used_pct": 100, "resets_at": instant(NOW).strftime("%Y-%m-%dT%H:%M:%SZ")}
    low = {"used_pct": 10, "resets_at": RESET}
    for reading, expected in (
        ({"window": ended}, "go"), (RuntimeError("private"), "go"),
        ({"windows": {"5h": low, "7d": {**low, "used_pct": 100}}}, "fallback:maple"),
        ({"windows": {"5h": {"used_pct": 100}, "7d": low}}, "fallback:maple"),
    ):
        reader = capacity.FakeUsageAdapter({**snapshots("available"), "birch": reading})
        monkeypatch.setattr(capacity, "usage_adapter", lambda kind: reader)
        result = project_hosts(repository, {}, now=instant(NOW))
        check = role_at(result)
        code, direct = invoke(repository, capsys, "hosts", "check", "birch", ROLE)
        assert check["decision"] == expected and check["exit_code"] == code
        for key in ("decision", "reason", "availability", "headroom"):
            assert check[key] == direct[key]
        if isinstance(reading, dict) and reading.get("windows", {}).get("7d") == low:
            assert "reset unknown" in check["reason"]
            assert tier_at(result)["binding"]["host"] == "maple"
