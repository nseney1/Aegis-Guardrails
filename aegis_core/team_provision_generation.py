# SPDX-License-Identifier: Apache-2.0
"""Model selection metadata for an already rendered session generation."""

__all__ = ["generation_model_profile", "first_selection_provenance"]


def generation_model_profile(request, team, configuration):
    """Record the effective settings and the sources of the initial selection."""
    team = team or {}
    model, effort = request.get("model"), request.get("effort")
    effort_source = "request" if effort is not None else "host-default"
    return {
        "model_class": team.get("model_class"),
        "model": model,
        "intent": team.get("intent"),
        "native_effort": effort,
        "band": team.get("band"),
        "model_from": team.get("model_from", "request" if model is not None else "host-default"),
        "effort_from": team.get("effort_from", effort_source),
        "reasoning_from": team.get("reasoning_from", effort_source),
        "bindings_sha256": team.get("bindings_sha256"),
        "signals": [],
        **({"model_row_sha256": team["model_row_sha256"]} if "model_row_sha256" in team else {}),
        "ultracode": bool(request.get("ultracode", False)),
        "launch_config": configuration,
    }


def first_selection_provenance(profile, previous):
    """Reuse all three sources only for an equivalent prior session profile.

    The caller reads the prior record and still checks the complete session for conflicts.
    """
    prior = previous.get("model_profile") if isinstance(previous, dict) else None
    if not isinstance(prior, dict) or prior.keys() != profile.keys():
        return profile
    sources = {
        "model_from": {"request", "team.json", "model-bindings.json", "host-default"},
        "effort_from": {"request", "team.json", "registry", "host-default"},
        "reasoning_from": {"request", "kind", "default", "registry", "host-default"},
    }
    if any(prior[key] != value for key, value in profile.items() if key not in sources):
        return profile
    if any(not isinstance(prior[key], str) or prior[key] not in allowed
           for key, allowed in sources.items()):
        return profile
    return {**profile, **{key: prior[key] for key in sources}}
