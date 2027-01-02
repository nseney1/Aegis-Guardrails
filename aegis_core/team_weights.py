# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Compare usage in one common unit using only checked profile settings."""
import math
import re

from aegis_core.hosts import all_hosts
from aegis_core.team_profile_schema import ALIAS_PATTERN, MAX_HOSTS


__all__ = ["MAX_RAW", "check_accounting", "effective_weights", "equivalent_total"]

MAX_RAW = 10**15


def _baseline(settings):
    accounting = settings.get("accounting", {})
    if "baseline_host" in accounting:
        return accounting["baseline_host"], "profile"
    marked = {host.id for host in all_hosts() if host.team_baseline}
    aliases = [name for name, host in settings["hosts"].items() if host["kind"] in marked]
    if len(aliases) == 1:
        return aliases[0], "registry"
    return None, "no_baseline"


def check_accounting(settings, refusal):
    """Check cross-references after schema validation and layer admission."""
    baseline, _ = _baseline(settings)
    if baseline is not None and baseline not in settings["hosts"]:
        raise refusal("undeclared baseline host", path="model_settings.accounting.baseline_host")
    for name, row in sorted(settings.get("accounting", {}).get("weights", {}).items()):
        path = "model_settings.accounting.weights." + name
        if name not in settings["hosts"]:
            raise refusal("undeclared weight host", path=path)
        if "value" not in row or "source" not in row:
            raise refusal("weight needs value and source", path=path)
        if name == baseline and row["value"] != 1:
            raise refusal("baseline weight must be one", path=path + ".value")


def effective_weights(settings):
    """Return host weights and explicit tier exceptions with their sources."""
    baseline, origin = _baseline(settings)
    weights = settings.get("accounting", {}).get("weights", {})
    hosts = {}
    for name in sorted(settings["hosts"]):
        if baseline is None:
            row = {"weight": "unknown", "origin": "no_baseline", "source": "no baseline"}
        elif name == baseline:
            row = {"weight": 1.0, "origin": origin, "source": weights.get(name, {}).get("source", origin)}
        elif name in weights:
            row = {"weight": weights[name]["value"], "origin": "host", "source": weights[name]["source"]}
        else:
            row = {"weight": "unknown", "origin": "unknown", "source": "unknown"}
        hosts[name] = row
    tiers = {tier["name"]: {"weight": tier["weight"], "origin": "tier", "source": "tier"}
             for tier in settings.get("route_policy", {}).get("tiers", []) if "weight" in tier}
    return {"baseline_host": baseline, "baseline_source": origin, "hosts": hosts, "tiers": tiers}


def equivalent_total(settings, raw):
    """Sum host usage only when a baseline and every contribution are known."""
    if type(raw) is not dict or len(raw) > MAX_HOSTS:
        raise ValueError("invalid raw totals")
    for name, amount in raw.items():
        if type(name) is not str or not re.fullmatch(ALIAS_PATTERN, name):
            raise ValueError("invalid raw totals")
        if amount is not None and (type(amount) not in (int, float) or not 0 <= amount <= MAX_RAW):
            raise ValueError("invalid raw totals")

    table = effective_weights(settings)
    hosts = table["hosts"]
    missing = sorted(name for name, amount in raw.items()
                     if amount is None or name not in hosts or hosts[name]["weight"] == "unknown")
    total = None
    if not missing and table["baseline_host"] is not None:
        total = math.fsum(amount * hosts[name]["weight"] for name, amount in raw.items())
    return {"total": total, "missing": missing}
