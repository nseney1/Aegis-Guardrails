"""Pure defaults, inheritance and validation order for capacity thresholds."""

__all__ = ["CAPACITY_DEFAULTS", "capacity_thresholds", "first_threshold_violation"]

CAPACITY_DEFAULTS = {"hold_pct": 99, "route_pct": 95, "flex_route_pct": 80}


def capacity_thresholds(capacity, *, window=None):
    """Inherited values fit a lower explicit hold/route threshold."""
    supplied = capacity.get("thresholds", {})
    defaults = CAPACITY_DEFAULTS
    if window is not None:
        defaults = capacity_thresholds(capacity)
        supplied = capacity.get("window_thresholds", {}).get(window, {})
    hold = supplied.get("hold_pct", defaults["hold_pct"])
    route = supplied.get("route_pct", min(hold, defaults["route_pct"]))
    flex = supplied.get("flex_route_pct", min(route, defaults["flex_route_pct"]))
    return {"hold_pct": hold, "route_pct": route, "flex_route_pct": flex}


def first_threshold_violation(capacity):
    """Return (invalid, window), checking the host before windows in identifier order."""
    for window in (None, *sorted(capacity.get("window_thresholds", {}))):
        thresholds = capacity_thresholds(capacity, window=window)
        if not thresholds["flex_route_pct"] <= thresholds["route_pct"] <= thresholds["hold_pct"]:
            return True, window
    return False, None
