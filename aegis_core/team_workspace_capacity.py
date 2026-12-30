# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Measured workspace admission. Replay uses only the durable charge.

The controller owns the single admission domain, not the requesting process.
Its independent witness is mandatory even when all files are readable.
"""
from contextvars import ContextVar
import hashlib
import os
from pathlib import Path
import re
import time

from aegis_core import kernel_identity, storage_confined, team_host_plan
from aegis_core.team_mailbox_primitives import strict_json

__all__ = ["assess_start", "clocks", "consume", "controller_witness", "decision_view", "descriptor_supported",
           "fixed_full", "observe_host", "remaining_capacity", "reserve", "valid_charge"]

_KINDS = ("heavy", "heavy-tests", "writer")
_MAX = 2**63 - 1
_WINDOW = 5000
_PENDING = ContextVar("pending_workspace_grant", default=None)
_UNITS = {"count": "jobs", "cpu": "mcpu", "memory": "bytes", "load": "milli_load"}
_FIELDS = ("policy", "costs", "active", "controller", "grant", "recipe", "observation", "platform", "plan")


def descriptor_supported():
    return kernel_identity.descriptor_supported() and hasattr(time, "CLOCK_BOOTTIME")


def controller_witness(root):
    """No publisher is enabled. Local files alone never prove custody.

    A controller must independently attest exclusive store and mount custody,
    current policy, complete manifest and census digests, scope limits and
    verified terminal/release pairs under the allocation lock. Absence means
    the domain is unknown. No configuration or request can install a witness.
    """
    return None


def clocks():
    return time.time_ns() // 1000000, time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1000000


def _integer(value, minimum=1):
    return type(value) is int and minimum <= value <= _MAX


def _digest(value):
    return type(value) is str and len(value) == 64 and re.fullmatch("[a-f0-9]{64}", value) is not None


def _keys(row, names):
    return type(row) is dict and len(row) == len(names) and row.keys() == set(names)


def _checked(condition):
    if not condition:
        raise ValueError("invalid capacity evidence")


def _positive(row, names):
    _checked(all(_integer(row[key]) for key in names))


def _list(rows):
    _checked(type(rows) is list and len(rows) <= 256)
    return rows


def _refusal(cause, field, *, age=None, limit=None):
    result = dict(cause=cause, field=field, next_action="refresh_evidence", units="ms" if age is not None else "evidence")
    if age is not None:
        result.update(age=age, limit=limit)
    return result


def _limit(cause, current, requested, limit):
    return dict(cause=cause, units=_UNITS[cause], current=current, requested=requested,
                projected=current + requested, limit=limit, next_action="wait_for_capacity")


def decision_view(row):
    """Only closed codes and bounded integers may cross the jobs boundary."""
    if type(row) is not dict or len(row) > 7 or type(row.get("cause")) is not str or len(row["cause"]) > 16:
        return None
    cause = row["cause"]
    if cause in _UNITS:
        names = ("current", "requested", "limit")
        if not all(_integer(row.get(k), 0) for k in names + ("projected",)):
            return None
        safe = _limit(cause, *(row[k] for k in names))
    elif cause in ("missing", "stale", "invalid", "scope_unknown"):
        field = row.get("field")
        if type(field) is not str or len(field) > 16 or field not in _FIELDS:
            return None
        if "age" in row:
            if cause != "stale" or not _integer(row["age"], -_MAX) or not _integer(row.get("limit"), 0):
                return None
            safe = _refusal(cause, field, age=row["age"], limit=row["limit"])
        else:
            safe = _refusal(cause, field)
    else:
        return None
    return safe if safe == row else None


class _Veto(Exception):
    def __init__(self, cause, field, **figures):
        super().__init__("capacity unavailable")
        self.detail = _refusal(cause, field, **figures)


def _proc(name, size):
    with storage_confined.confined_file(Path("/proc"), (name,)) as handle:
        return handle.read_bytes(size)


def observe_host():
    load = _proc("loadavg", 512).split()[0]
    _checked(re.fullmatch(rb"[0-9]{1,9}(?:\.[0-9]{1,9})?", load))
    whole, _, fraction = load.partition(b".")
    scale = 10 ** len(fraction)
    pressure = 1000 * int(whole) + (1000 * int(fraction or b"0") + scale - 1) // scale
    memory = {}
    for line in _proc("meminfo", 65536).splitlines():
        key, _, value = line.partition(b":")
        if key in (b"MemTotal", b"MemAvailable"):
            _checked(key not in memory and re.fullmatch(rb" +[0-9]{1,16} kB", value))
            memory[key] = int(value.split()[0]) * 1024
    return dict(load=pressure, cpu=len(os.sched_getaffinity(0)) * 1000, total=memory[b"MemTotal"],
                available=memory[b"MemAvailable"], **kernel_identity.scope())


def _read(directory, name, digest):
    try:
        handle = storage_confined.ConfinedFile(directory.fd, name + ".json")
        raw, _ = handle.read_checked(262144, owner_uid=os.geteuid())
        directory.check()
    except storage_confined.ConfinedFileError as error:
        if error.reason == "missing":
            raise _Veto("missing", "plan" if name == "host-plan" else name) from None
        raise
    _checked(_digest(digest) and hashlib.sha256(raw).hexdigest() == digest)
    return strict_json(raw)


def _policy(row):
    numbers = ("generation", "cpu", "memory", "cpu_reserve", "memory_reserve", "cutoff",
               "cost_age_ms", "live_age_ms", "pool", "writers_max")
    hashes = ("host", "domain", "meter", "plan")
    _checked(_keys(row, numbers + hashes + ("version", "classes")))
    _checked(_integer(row["version"]) and row["version"] == 1 and all(_digest(row[k]) for k in hashes))
    _positive(row, numbers)
    classes = {}
    for item in _list(row["classes"]):
        _checked(_keys(item, ("kind", "recipe", "runtime", "caps", "cpu", "memory", "limit")))
        _positive(item, ("cpu", "memory", "limit"))
        _checked(item["kind"] in _KINDS and all(_digest(item[k]) for k in ("recipe", "runtime", "caps")))
        key = item["kind"], item["recipe"]
        _checked(key not in classes)
        classes[key] = item
    _checked(classes)
    return classes


def _receipts(manifest, policy, classes, witness, now):
    _checked(_keys(manifest, ("revision", "rows", "policy")) and _integer(manifest["revision"]))
    _checked(manifest["policy"] == witness["policy"])
    costs, seen, expiry = {}, set(), _MAX
    numbers = ("started_ms", "finished_ms", "expires_ms", "elapsed_ms", "cpu_ms", "peak")
    hashes = ("recipe", "runtime", "caps", "job", "attempt", "result")
    for row in _list(manifest["rows"]):
        _checked(_keys(row, numbers + hashes + ("kind", "outcome", "stopped", "isolated", "final")))
        _positive(row, numbers)
        _checked(all(_digest(row[k]) for k in hashes))
        _checked(row["outcome"] == "completed" and all(row[k] is True for k in ("stopped", "isolated", "final")))
        identity = row["job"], row["attempt"]
        _checked(identity not in seen and witness["releases"][identity] == row["result"])
        seen.add(identity)
        _checked(row["kind"] in _KINDS)
        key = row["kind"], row["recipe"]
        item = classes[key]
        _checked(item["runtime"] == row["runtime"] and item["caps"] == row["caps"])
        elapsed = row["elapsed_ms"]
        _checked(elapsed <= row["finished_ms"] - row["started_ms"])
        age = now - row["finished_ms"]
        limit = min(policy["cost_age_ms"], row["expires_ms"] - row["finished_ms"])
        _checked(limit > 0)
        if not 0 <= age < limit:
            raise _Veto("stale", "costs", age=age, limit=limit)
        expiry = min(expiry, row["finished_ms"] + limit)
        cpu, memory = costs.get(key, (item["cpu"], item["memory"]))
        costs[key] = max(cpu, (1000 * row["cpu_ms"] + elapsed - 1) // elapsed), max(memory, row["peak"])
        _checked(_integer(costs[key][0]))
    if costs.keys() != classes.keys():
        raise _Veto("missing", "costs")
    _checked(seen == witness["releases"].keys())
    return costs, expiry


def _profile(root, ledger, now):
    pin = ledger.capacity_policy_sha256
    if not pin:
        raise _Veto("missing", "policy")
    if not descriptor_supported():
        raise _Veto("scope_unknown", "platform")
    with storage_confined.open_directory(None, root, components=("capacity",), retain_ancestors=True) as directory:
        for _, _, uid, mode in directory.observations[-2:]:
            _checked(uid == os.geteuid() and not mode & 0o022)
        _checked(not directory.observations[-1][3] & 0o077)
        policy = _read(directory, "policy", pin)
        classes = _policy(policy)
        witness = controller_witness(root)
        if type(witness) is not dict or witness["exclusive"] is not True or witness["complete"] is not True:
            raise _Veto("scope_unknown", "controller")
        _checked(all(type(witness[k]) is dict for k in ("attempts", "owners", "releases")))
        _positive(witness, ("generation", "revision"))
        _checked(witness["policy"] == pin)
        _checked(all(policy[k] == witness[k] for k in ("host", "domain", "meter", "generation")))
        plan = team_host_plan.validate_plan(_read(directory, "host-plan", policy["plan"]))
        for initiative in ledger.initiatives.values():
            if "mailbox_root" in initiative:
                home = Path(initiative["mailbox_root"]).parent
                if team_host_plan.base_plan(home, initiative["id"]) != plan:
                    raise _Veto("invalid", "plan")
        manifest = _read(directory, "costs", witness["costs"])
        costs, expiry = _receipts(manifest, policy, classes, witness, now)
        active = _read(directory, "active", witness["active"])
        directory.check()
    return policy, classes, costs, expiry, active, manifest["revision"], witness


def _class_cost(costs, kind):
    matches = [cost for (group, _), cost in costs.items() if group == kind]
    if not matches:
        raise _Veto("missing", "costs")
    return tuple(map(max, zip(*matches)))


def _charges(ledger, active, witness, host, costs, outside, kind, retained):
    """Union by exact reservation. Unproved overlap receives no credit."""
    _checked(_keys(active, ("policy", "revision", "observed_ms", "boot_id", "pid_namespace", "charges")))
    _positive(active, ("revision", "observed_ms"))
    _checked(active["policy"] == witness["policy"] and active["revision"] == witness["revision"])
    if any(active[k] != host[k] for k in ("boot_id", "pid_namespace")):
        raise _Veto("scope_unknown", "active")
    charges, identities, processes = {}, set(), {}
    candidate = _class_cost(costs, kind)
    for group in _KINDS:
        for row in ledger.held(group):
            charge = row["charge"]
            _checked(charge["generation"] == witness["generation"])
            cpu, memory = _class_cost(costs, group)
            cpu, memory = max(cpu, charge["cpu"]), max(memory, charge["memory"])
            if row["request_id"] == retained:
                _checked(group == kind)
            charges[row["request_id"]] = (group, cpu, memory, cpu, memory)
    for item in _list(active["charges"]):
        _checked(_keys(item, ("kind", "identity", "cpu", "memory", "used_cpu", "used_memory", "reflected",
                              "process", "request")))
        group, identity, process = item["kind"], item["identity"], item["process"]
        _checked(group in _KINDS + ("review", "worker", "outside") and _digest(identity) and identity not in identities)
        identities.add(identity)
        _positive(item, ("cpu", "memory"))
        _checked(all(_integer(item[k], 0) for k in ("used_cpu", "used_memory")))
        _checked(type(item["reflected"]) is bool)
        key = item["request"]
        own = key is not None and key == retained
        if process is not None:
            _checked(_keys(process, ("pid", "start_ticks")))
            _positive(process, ("pid", "start_ticks"))
            if process["pid"] in processes or kernel_identity.process_identity(process["pid"]) != process:
                raise _Veto("scope_unknown", "active")
            # The candidate's PID must be unique but cannot account for outside work.
            processes[process["pid"]] = None if own else group
        else:
            _checked(not (item["reflected"] or item["used_cpu"] or item["used_memory"]))
        if key is not None:
            _checked(type(key) is str and key.startswith("req-") and key in charges)
            owner = ledger.requests[key]
            attempt = witness["attempts"][(owner["initiative"], owner["holder"])]
            _checked(_digest(attempt) and witness["owners"][identity] == (key, attempt))
            old_group, cpu, memory, _, _ = charges.pop(key)
            _checked(group == old_group)
        else:
            cpu, memory = _class_cost(costs, group) if group in _KINDS else (0, 0)
        cpu = max(cpu, item["cpu"], item["used_cpu"])
        memory = max(memory, item["memory"], item["used_memory"])
        if own:
            # The previous step may have stopped since observation. Charge the next start in full.
            candidate = cpu, memory
            continue
        charges[identity] = (group, cpu, memory, 0 if item["reflected"] else cpu, memory - item["used_memory"])
    if retained in charges:
        candidate = charges.pop(retained)[1:3]
    if any(not _integer(pid) or processes.get(pid) != kind for pid in outside):
        raise _Veto("scope_unknown", "active")
    return list(charges.values()), candidate


def _calculate(ledger, kind, policy, classes, witness, host, charges, candidate):
    cpu, memory = candidate
    limit = min(ledger.limits[kind], *(v["limit"] for (group, _), v in classes.items() if group == kind))
    if kind == "writer":
        limit = min(limit, 3, policy["writers_max"])
    used = sum(row[0] == kind for row in charges)
    if kind != "writer":
        shared = sum(row[0] in ("heavy", "heavy-tests") for row in charges)
        if policy["pool"] - shared < limit - used:
            limit, used = policy["pool"], shared
    fixed = limit - used
    _positive(witness, ("cpu", "memory"))
    _positive(host, ("total", "cpu"))
    _checked(_integer(host["load"], 0) and _integer(host["available"], 0) and host["available"] <= host["total"])
    _checked(_integer(witness["available"], 0) and witness["available"] <= witness["memory"])
    ceiling = min(host["cpu"], witness["cpu"], policy["cpu"])
    total = min(host["total"], witness["memory"], policy["memory"])
    available = min(host["available"], witness["available"])
    load, cutoff = host["load"], min(8000, policy["cutoff"])
    demand, allocated, pending, growth = (sum(row[i] for row in charges) for i in range(1, 5))
    _checked(all(_integer(n, 0) for n in (demand, allocated, pending, growth)))
    pressure = load + pending
    reserve, protected = policy["cpu_reserve"], policy["memory_reserve"]
    used_cpu = max(demand, pressure) + reserve
    hcpu = min(ceiling - used_cpu, cutoff - pressure)
    hmem = min(total - allocated, available - growth) - protected
    _checked(all(_integer(n, 0) for n in (used_cpu + cpu, pressure + cpu, allocated + protected + memory)))
    additional = max(0, min(fixed, hcpu // cpu, hmem // memory)) if load < cutoff else 0
    if fixed <= 0:
        detail = _limit("count", used, 1, limit)
    elif load >= cutoff:
        detail = _limit("load", load, 0, cutoff)
    elif cutoff - pressure < cpu:
        detail = _limit("load", pressure, cpu, cutoff)
    elif hcpu < cpu:
        detail = _limit("cpu", used_cpu, cpu, ceiling)
    elif total - allocated <= available - growth:
        detail = _limit("memory", allocated + protected, memory, total)
    else:
        detail = _limit("memory", growth + protected, memory, available)
    if additional:
        rooms = {"count": fixed, "cpu": (ceiling - used_cpu) // cpu, "load": (cutoff - pressure) // cpu,
                 "memory": hmem // memory}
        detail = dict(constraint=min(rooms, key=rooms.get), next_action="recheck_at_start")
    return dict(valid=True, additional=additional, fixed=fixed, load=load, cutoff=cutoff, pressure=pressure,
                cpu=cpu, memory=memory, demand=demand, allocated=allocated, growth=growth,
                cpu_reserve=reserve, memory_reserve=protected, hcpu=hcpu, hmem=hmem,
                ceiling=ceiling, total=total, available=available, **detail)


def _fresh(view):
    now, live = clocks()
    age = live - view["observed_ms"]
    if now < view["now"] or live < view["live"] or not 0 <= age < view["ttl"]:
        raise _Veto("stale", "observation", age=age, limit=view["ttl"])
    if now >= view["expiry"]:
        raise _Veto("stale", "costs", age=now - view["now"], limit=view["expiry"] - view["now"])


def _verify(root, view, witness):
    try:
        if controller_witness(root) != witness:
            raise _Veto("stale", "controller")
        _fresh(view)
    except (OSError, ValueError, AttributeError, LookupError, ArithmeticError):
        raise _Veto("scope_unknown", "controller") from None


def _assess(store, ledger, kinds, outside=(), retained=None, recipe=None, attempt=None):
    now, live = clocks() if descriptor_supported() else (0, 0)
    policy, classes, costs, expiry, active, revision, witness = _profile(store.path, ledger, now)
    if retained is not None:
        owner = ledger.requests[retained]
        key = owner["initiative"], owner["holder"]
        if not _digest(attempt) or witness["attempts"].get(key) != attempt:
            raise _Veto("invalid", "grant")
    host = observe_host()
    _checked(type(host) is dict)
    views = {}
    for kind in kinds:
        if recipe is not None and (kind, recipe) not in classes:
            raise _Veto("invalid", "recipe")
        if not any(group == kind for group, _ in classes):
            views[kind] = _unknown(_refusal("missing", "costs"))
            continue
        rows, candidate = _charges(ledger, active, witness, host, costs, outside, kind, retained)
        view = _calculate(ledger, kind, policy, classes, witness, host, rows, candidate)
        view.update(policy=witness["policy"], domain=policy["domain"], generation=policy["generation"],
                    revision=active["revision"], cost_revision=revision, now=now, live=live, expiry=expiry,
                    observed_ms=active["observed_ms"], ttl=min(_WINDOW, policy["live_age_ms"]))
        _checked(active["observed_ms"] <= live)
        views[kind] = view
    latest = store.load()
    if (latest.seq != ledger.seq or latest.capacity_policy_sha256 != ledger.capacity_policy_sha256
            or latest.requests != ledger.requests or latest.initiatives != ledger.initiatives
            or latest.limits != ledger.limits):
        raise _Veto("stale", "grant")
    for view in views.values():
        if view["valid"]:
            _verify(store.path, view, witness)
    return views, witness


def _unknown(detail):
    return dict(valid=False, additional=0, **detail)


def _decision(store, ledger, kinds, **kwargs):
    try:
        return _assess(store, ledger, kinds, **kwargs)
    except _Veto as error:
        detail = error.detail
    except storage_confined.ConfinedFileError as error:
        detail = _refusal("missing" if error.reason == "missing" else "invalid", "policy")
    except (OSError, ValueError, AttributeError, LookupError, ArithmeticError, RecursionError):
        detail = _refusal("invalid", "observation")
    return {kind: _unknown(detail) for kind in kinds}, None


def remaining_capacity(store, ledger):
    """Readiness never spends a slot or creates a write lock."""
    return _decision(store, ledger, _KINDS)[0]


def _detail(view):
    return {key: view[key] for key in ("cause", "field", "age", "units", "current", "requested",
                                      "projected", "limit", "next_action") if key in view}


def fixed_full(ledger, kind, outside):
    return {"measurement": _limit("count", ledger.granted_counts[kind] + len(outside), 1, ledger.limits[kind])}


def valid_charge(ledger, request, charge):
    numbers = ("cpu", "memory", "generation", "revision", "cost_revision", "observed_ms", "now", "fixed",
               "cpu_reserve", "memory_reserve", "ceiling", "total", "available", "cutoff")
    usage = ("load", "pressure", "demand", "allocated", "growth")
    return (_keys(charge, numbers + usage + ("policy", "kind", "seq")) and _integer(charge["seq"], 0)
            and all(_integer(charge[k], 0) for k in usage)
            and charge["seq"] == ledger.seq and charge["policy"] == ledger.capacity_policy_sha256
            and charge["kind"] == request["kind"] and all(_integer(charge[k]) for k in numbers)
            and charge["load"] <= charge["pressure"] <= charge["cutoff"] - charge["cpu"]
            and charge["cutoff"] <= 8000 and charge["growth"] <= charge["allocated"]
            and max(charge["pressure"], charge["demand"]) + charge["cpu"] + charge["cpu_reserve"] <= charge["ceiling"]
            and charge["memory"] + charge["memory_reserve"] <= min(charge["available"] - charge["growth"],
                                                                    charge["total"] - charge["allocated"])
            and (request["kind"] != "writer" or ledger.granted_counts["writer"] < 3))


def reserve(store, ledger, chosen, outside):
    """Only this locked, synchronous callback can consume the decision."""
    if not getattr(store._local, "locked", False):
        return _refusal("scope_unknown", "grant")
    kind = chosen["kind"]
    if ledger.requests.get(chosen["request_id"]) is not chosen or chosen["state"] != "queued":
        return _refusal("invalid", "grant")
    views, witness = _decision(store, ledger, (kind,), outside=outside)
    view = views[kind]
    if not view["additional"]:
        return _detail(view)
    charge = {k: view[k] for k in ("cpu", "memory", "policy", "generation", "revision", "cost_revision",
                                  "observed_ms", "now", "fixed", "cpu_reserve", "memory_reserve", "ceiling",
                                  "total", "available", "cutoff", "load", "pressure", "demand", "allocated", "growth")}
    charge.update(kind=kind, seq=ledger.seq)
    data = dict(request_id=chosen["request_id"], charge=charge)
    destination = getattr(store, "original", store)
    token = _PENDING.set((store, destination, ledger, data, (data["request_id"], dict(charge)), view, witness))
    try:
        store.append(ledger, "grant", data)
    except _Veto as error:
        return error.detail
    finally:
        _PENDING.reset(token)
    return None


def consume(store, ledger, data):
    pending = _PENDING.get()
    if pending is None:
        return False
    _PENDING.set(None)
    owner, target, snapshot, event, (identifier, charge), view, witness = pending
    if (not getattr(owner._local, "locked", False) or target is not store or snapshot is not ledger or data is not event
            or data.get("request_id") != identifier or data.get("charge") != charge or ledger.seq != charge["seq"]):
        return False
    _verify(store.path, view, witness)
    return True


def assess_start(store, ledger, request_id, kind, holder, initiative, recipe, pin, attempt, *, outside):
    request = ledger.requests.get(request_id)
    if not pin:
        return _refusal("missing", "policy")
    if not _digest(recipe):
        return _refusal("invalid", "recipe")
    if (ledger.capacity_policy_sha256 != pin or not request or request["state"] != "granted" or request["kind"] != kind
            or request["holder"] != holder or request["initiative"] != initiative):
        return _refusal("missing", "grant")
    if outside is None:
        return _refusal("scope_unknown", "active")
    # Replace only this verified reservation with the candidate. Preserve the
    # fixed ceiling even when the controller has not yet observed an outside PID.
    used = ledger.granted_counts[kind] - 1 + len(outside)
    if used >= ledger.limits[kind]:
        return _limit("count", used, 1, ledger.limits[kind])
    views, _ = _decision(store, ledger, (kind,), outside=outside, retained=request_id, recipe=recipe, attempt=attempt)
    return None if views[kind]["additional"] else _detail(views[kind])
