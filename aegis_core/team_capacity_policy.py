"""Pure duration matching, inheritance and validation for capacity thresholds."""

import re

__all__ = [
    "CAPACITY_DEFAULTS", "CAPACITY_WINDOW_PATTERN", "accepts_threshold_preferences", "capacity_thresholds",
    "compatible_threshold_hosts", "first_conflicting_window", "first_threshold_violation", "matching_windows",
    "threshold_refusal", "window_duration",
]

CAPACITY_DEFAULTS = {"hold_pct": 99, "route_pct": 95, "flex_route_pct": 80}
CAPACITY_WINDOW_PATTERN = r"^[1-9][0-9]{0,7}(?:s|m|h|d|w|mo)$"
_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def window_duration(window):
    """Return a bounded duration identity, with calendar months in their own unit."""
    if type(window) is not str or len(window) > 10 or not re.fullmatch(CAPACITY_WINDOW_PATTERN, window):
        return None
    if window.endswith("mo"):
        return "mo", int(window[:-2])
    return "s", int(window[:-1]) * _SECONDS[window[-1]]


def matching_windows(windows, window):
    """Yield each matching entry in an already bounded policy or measurement map."""
    duration = window_duration(window)
    if duration is not None:
        for name, value in windows.items():
            if window_duration(name) == duration:
                yield name, value


def _effective_thresholds(supplied, defaults):
    hold = supplied.get("hold_pct", defaults["hold_pct"])
    route = supplied.get("route_pct", min(hold, defaults["route_pct"]))
    flex = supplied.get("flex_route_pct", min(route, defaults["flex_route_pct"]))
    return {"hold_pct": hold, "route_pct": route, "flex_route_pct": flex}


def capacity_thresholds(capacity, *, window=None):
    """Resolve inherited thresholds for a host or a spelling of a duration."""
    defaults = _effective_thresholds(capacity.get("thresholds", {}), CAPACITY_DEFAULTS)
    if window is None:
        return defaults
    overrides = matching_windows(capacity.get("window_thresholds", {}), window)
    return _effective_thresholds(next((fields for _, fields in overrides), {}), defaults)


def first_threshold_violation(capacity):
    """Return (invalid, window), checking the host before windows in identifier order."""
    defaults = capacity_thresholds(capacity)
    overrides = capacity.get("window_thresholds", {})
    for window in (None, *sorted(overrides)):
        thresholds = defaults if window is None else _effective_thresholds(overrides[window], defaults)
        if not thresholds["flex_route_pct"] <= thresholds["route_pct"] <= thresholds["hold_pct"]:
            return True, window
    return False, None


def first_conflicting_window(capacity):
    """Return the first alias whose effective policy differs for the same duration."""
    defaults = capacity_thresholds(capacity)
    overrides = capacity.get("window_thresholds", {})
    seen = {}
    for window in sorted(overrides):
        duration = window_duration(window)
        effective = _effective_thresholds(overrides[window], defaults)
        if seen.setdefault(duration, effective) != effective:
            return window
    return None


def threshold_refusal(capacity):
    """Return the first threshold error and its field in a host capacity entry."""
    invalid, window = first_threshold_violation(capacity)
    if invalid:
        field = "thresholds" if window is None else "window_thresholds." + window
        return "capacity thresholds must satisfy flex_route_pct <= route_pct <= hold_pct", field
    conflict = first_conflicting_window(capacity)
    if conflict is not None:
        return "equivalent capacity windows have conflicting thresholds", "window_thresholds." + conflict
    return None, None


def accepts_threshold_preferences(capacity, preferences):
    """Check the resulting thresholds before applying a user's host preferences."""
    thresholds = {**capacity.get("thresholds", {}), **preferences}
    refusal, _ = threshold_refusal({**capacity, "thresholds": thresholds})
    return refusal is None


def compatible_threshold_hosts(capacities, names, preferences):
    """Keep the declared host order when checking a user's threshold preferences."""
    return [name for name in names if accepts_threshold_preferences(capacities.get(name, {}), preferences)]
