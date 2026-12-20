"""Read-only admission for owner operations and their turn logs."""

import hashlib
import json
import stat

import hierarchy_hosts
from hierarchy_mailbox import MAX_BYTES, require

__all__ = ("PLAN_HISTORY_UNAVAILABLE", "require_owner_plan", "require_turn_log")


PLAN_HISTORY_UNAVAILABLE = "cannot verify this run's host plan history"
MISSING_V2_PLAN = "v2 MAIN host plan is missing or differs from team-run.json"
MISSING_ISSUED_PLAN = "this run's issued host plan is missing; restore host-plan.json before continuing"

def require_owner_plan(run, state, *, v2, index_schema, front_door_host, os, refuse):
    """Validate the issued plan or prove that the run has never issued one."""
    from aegis_core import storage_confined as storage, team_host_plan
    from aegis_core.primitives import json_preflight
    from aegis_core.team_mailbox_primitives import MAX_JSON_DEPTH, MAX_JSON_ITEMS, MAX_JSON_NODES, strict_json as bounded_json

    def read(folder, name):
        with storage.open_directory(os.open, folder, retain_ancestors=True) as parent:
            try:
                if name is None:
                    return os.stat("sessions", dir_fd=parent.fd, follow_symlinks=False)
                return storage.ConfinedFile(parent.fd, name).read_checked(MAX_BYTES)[0]
            except FileNotFoundError:
                return None
            except storage.ConfinedFileError as error:
                if error.reason != "missing":
                    raise
                return None
            finally:
                parent.check()

    unavailable = PLAN_HISTORY_UNAVAILABLE
    mismatch = MISSING_V2_PLAN if v2 else unavailable
    name = hierarchy_hosts.PLAN_FILE
    try:
        require(storage.descriptor_supported() and state.get("host_plan_issued", True) is True, unavailable)
        raw = read(run.base, name)
        if raw is not None:
            plan_sha256 = hashlib.sha256(raw).hexdigest()
            plan = team_host_plan.validate_plan(bounded_json(raw))
            config = read(run.config_path.parent, run.config_path.name) if v2 else None
            require(not v2 or config, unavailable)
            if ((run.plan_sha256 and run.plan_sha256 != plan_sha256) or
                    plan["hierarchy"] != run.id or any(plan[key] != host for key, host in run.hosts.items()) or
                    plan["stand_ins"] != {run.endpoint("front-door"): front_door_host} or
                    (config and plan["config_sha256"] != hashlib.sha256(config).hexdigest())):
                refuse(mismatch, record_command=False)
            run.plan, run.plan_sha256 = plan, plan_sha256
            return
        if v2:
            refuse(mismatch, record_command=False)
        issued = run.plan_sha256 or "host_plan_issued" in state
        # Provision creates this directory exclusively for bindings covered by a plan.
        sessions = None if issued else read(run.base, None)
        if sessions is not None:
            require(stat.S_ISDIR(sessions.st_mode), unavailable)
            issued = True
        raw = read(run.evidence, "index.json")
        try:
            index = bounded_json(raw)
        except ValueError:
            if raw is not None and not issued and read(run.evidence, name) is None:
                # Recover only the historical decoder's diagnostic, with the same parse bounds.
                json.loads(json_preflight(raw.decode("utf-8"), max_bytes=MAX_BYTES, max_depth=MAX_JSON_DEPTH,
                                          max_nodes=MAX_JSON_NODES, max_items=MAX_JSON_ITEMS,
                                          max_string=MAX_BYTES, max_atom=64))
            raise
        require(isinstance(index, dict) and index.get("schema") == index_schema and
                isinstance(index.get("files"), dict), unavailable)
        if issued or name in index["files"] or read(run.evidence, name) is not None:
            refuse(MISSING_ISSUED_PLAN, record_command=False)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        refuse(str(error))
    except (ValueError, OSError):
        refuse(unavailable, record_command=False)


def require_turn_log(run, name, *, os, refuse, display):
    """Check the existing log boundary while the caller holds the writer lock."""
    if run.plan_sha256 is None:
        return
    from aegis_core.storage_confined import open_directory
    tail = b"\n"
    try:
        with open_directory(os.open, run.evidence, retain_ancestors=True) as directory:
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory.fd)
            except FileNotFoundError:
                fd = None
            if fd is not None:
                try:
                    before = os.fstat(fd)
                    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "unsafe turn log")
                    if before.st_size:
                        os.lseek(fd, before.st_size - 1, os.SEEK_SET)
                        tail = os.read(fd, 1)
                    after = os.stat(name, dir_fd=directory.fd, follow_symlinks=False)
                    require(os.path.samestat(before, after) and before.st_ctime_ns == after.st_ctime_ns,
                            "turn log changed")
                finally:
                    os.close(fd)
            directory.check()
    except (OSError, ValueError):
        refuse("cannot verify the turn log; inspect the evidence directory before retrying", record_command=False)
    if tail != b"\n":
        refuse("turn log has an incomplete final line: %s; preserve or repair its trailing bytes "
               "before starting another turn" % display(name), record_command=False)
