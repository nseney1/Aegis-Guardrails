"""Exercise planned add-role host refusals through the public command."""

import pytest

from aegis_core.team_host_registry import NATIVE, TEAM_HOSTS
from tests.integration.test_hierarchy_host_plan import CODEX_SESSION, posix, unbound, write_plan
from tests.integration.test_hierarchy_provision import Setup, provision, worker_source_seed


ENDPOINTS = {
    "front-door": "pilot/front-door",
    "orchestrator": "pilot/orchestrator",
    "root": "pilot/root",
    "router": "pilot/router",
    "decider": "pilot/decider",
    "implementer": "pilot/lane/f2",
    "integrator": "pilot/lane/integration",
    "reviewer": "pilot/lane/review",
}


@pytest.fixture
def initiative(tmp_path, tmp_path_factory, request):
    built = Setup(tmp_path, source_seed=worker_source_seed(tmp_path_factory, request))
    initialized = provision("init", built.init_request(roles=["router", "decider"]))
    assert set(initialized["endpoints"]) == set(ENDPOINTS.values())
    return built


@posix
@pytest.mark.parametrize("endpoint,assigned,request_kind", [
    pytest.param(endpoint, host, request_kind, id=f"{role}-{host}-{request_kind}")
    for role, endpoint in ENDPOINTS.items()
    for host in TEAM_HOSTS
    for request_kind in ("unassigned", "native")
])
def test_planned_add_role_refuses_unassigned_host(initiative, endpoint, assigned, request_kind):
    other = next(host for host in TEAM_HOSTS if host != assigned)
    requested = NATIVE if request_kind == "native" else other
    write_plan(initiative, root=assigned, team=assigned, stand_ins={"pilot/front-door": assigned})

    for _ in range(2):
        refused = initiative.add_role(endpoint, requested, session=CODEX_SESSION, cwd=str(initiative.source), expect=2)
        assert refused == {"error": f"{endpoint} runs on {assigned} in this run's host plan, not {requested}"}
        assert unbound(initiative, endpoint)
        assert not any((initiative.base / name).exists() for name in ("sessions", "connections", "profiles"))
