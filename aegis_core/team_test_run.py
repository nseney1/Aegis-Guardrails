# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Run a validated recipe once in a private export of an exact project tree."""
from contextlib import contextmanager, ExitStack
import copy
from dataclasses import asdict
import errno
import os
from pathlib import Path
import time
from uuid import uuid4
from xml.etree import ElementTree

from aegis_core import atomicio, kernel_identity, primitives, storage, storage_confined, testexec
from aegis_core import team_mailbox_primitives as mailbox, team_test_copy, team_write_lock as lock
from aegis_core.diagnostic_messages import receipt_value
from aegis_core.errors import LockTimeoutError, PathTraversalError
from aegis_core.redaction import redact_insight_text
from aegis_core.team_jobs_recipes import JobRecipesRefusal, MAX_JUNIT_BYTES, MAX_PATHS, Recipes
from aegis_core.workspace.layout import UserLayout

__all__ = ["run_exact", "status", "ask_stop", "ExactRunRefusal", "RECIPES", "START_SCHEMA", "RESULT_SCHEMA",
           "OUTPUT_LIMIT", "RESULT_LIMIT"]

RECIPES = Recipes(mailbox_helpers=mailbox)
START_SCHEMA = "aegis.team.test-run.start/v1"
RESULT_SCHEMA = "aegis.team.test-run/v1"
OUTPUT_LIMIT = 8 * 1024 * 1024
RESULT_LIMIT = 262144
_ACTIONS = {
    "recipe_unsupported": "Use a recipe of kind command with sandbox bwrap that keeps nothing but run/junit.xml.",
    "place_hidden": "Take this folder out of hide, or open a smaller folder in ro_binds.",
    "folder_unsafe": "Choose a folder outside the worktree whose parent exists and has no link in its path.",
    "folder_unusable": "Give your account the right to write in this folder, then retry.",
    "run_exists": "Use a new folder for each run; a run is never repeated under its name.",
    "run_missing": "Name the folder of a run that exists.",
    "record_invalid": "Look at the files of this run; a record is damaged.",
    "run_busy": "This run is being finished or removed; ask again in a moment.",
    "disk_low": "Free disk space, or lower min_free_gigabytes, then retry.",
    "no_free_place": "Wait until another test run has ended, then retry.",
    "places_invalid": "Set between 1 and 64 places.",
    "tests_invalid": ("Name test files that exist in the project, for example tests/test_a.py::test_b; "
                      "name none when the recipe has no $paths."),
    "stop_asked": "The run was withdrawn before it started; ask for a new one if it is still needed.",
}


class ExactRunRefusal(ValueError):
    """A refusal before execution, with safe recovery information."""

    def __init__(self, reason, *, place=None, figures=None, next_action=None):
        super().__init__(reason)
        self.reason = reason
        self.place = receipt_value(os.fsdecode(place), limit=256) if isinstance(place, (str, bytes, Path)) else None
        self.figures = figures
        self.next_action = _ACTIONS.get(reason) if next_action is None else next_action

    def as_dict(self):
        return dict(status="refused", reason=self.reason, next_action=self.next_action,
                    place=self.place, figures=self.figures)


def _parent(checkout, folder):
    if (not folder.is_absolute() or not folder.name or ".." in folder.parts
            or folder.is_relative_to(checkout) or folder.is_relative_to(os.path.realpath(checkout))):
        raise ExactRunRefusal("folder_unsafe", place=folder)
    try:
        return storage_confined.open_directory(None, folder.parent, retain_ancestors=True)
    except storage_confined.ConfinedFileError as error:
        reason = "folder_unusable" if error.reason == "io" else "folder_unsafe"
        raise ExactRunRefusal(reason, place=folder) from None


def _settings(path, recipe, work):
    cfg = RECIPES.load_recipes(path)
    if type(recipe) is not str or recipe not in cfg["recipes"]:
        raise JobRecipesRefusal("unknown_recipe")
    plan = cfg["recipes"][recipe]
    if (plan["kind"] != "command" or plan["sandbox"] != "bwrap"
            or plan.get("keep", []) not in ([], ["run/junit.xml"])):
        raise ExactRunRefusal("recipe_unsupported", place=recipe)
    opened = (*lock.SYSTEM_PLACES, *cfg.get("ro_binds", []), work / "source", work / "write")
    roots = {Path(p) for place in opened for p in (place, os.path.realpath(place))}
    system = {Path(p) for place in lock.SYSTEM_PLACES for p in (place, os.path.realpath(place))}
    for hidden in cfg.get("hide", []):
        for path in (Path(hidden), Path(os.path.realpath(hidden))):
            # A folder that the recipe names, or the run's own, may lie inside a hidden one. A system place may not.
            if path in roots or not roots.isdisjoint(path.parents) or any(path in place.parents for place in system):
                raise ExactRunRefusal("place_hidden", place=hidden)
    return cfg, plan


def _disk(parent, cfg, first):
    try:
        usage = os.statvfs(parent)
    except OSError:
        raise ExactRunRefusal("folder_unusable", place=parent) from None
    free = usage.f_bavail * usage.f_frsize
    needed = cfg.get("min_free_gigabytes", 0) * 1024**3 + OUTPUT_LIMIT + MAX_JUNIT_BYTES + RESULT_LIMIT
    if first:
        needed += 2 * team_test_copy.MAX_WORKTREE_BYTES
    if free < needed:
        raise ExactRunRefusal("disk_low", place=parent, figures=dict(free_bytes=free, needed_bytes=needed))


@contextmanager
def _place(root, places):
    if root is None:
        layout = UserLayout.current()
        if layout is None:
            raise lock.LockRefusal("login_places_missing")
        root = layout.aegis_dir / "test-places"
    if not isinstance(root, (str, Path)) or not Path(root).is_absolute():
        raise ExactRunRefusal("folder_unusable", place=root)
    root = Path(root)
    path = root
    with ExitStack() as stack:
        try:
            # Provision missing components privately, even on concurrent first use.
            with storage_confined.confined_file(root.anchor, (*root.parts[1:], "place-01"),
                                               create_parents=True) as handle:
                handle.parent_stat()
            anchor = stack.enter_context(storage_confined.open_directory(None, root, retain_ancestors=True))
            for number in range(1, places + 1):
                path = root / f"place-{number:02d}"
                try:
                    stack.enter_context(storage.file_lock(path, timeout=0.0, dir_fd=anchor.fd))
                except LockTimeoutError:
                    continue
                anchor.check()
                break
            else:
                raise ExactRunRefusal("no_free_place", place=root)
        except ExactRunRefusal:
            raise
        except (OSError, ValueError):
            raise ExactRunRefusal("folder_unusable", place=path) from None
        yield


@contextmanager
def _guard(folder):
    """Serialize publication, withdrawal and removal. Never retry the protected body."""
    with storage_confined.open_directory(None, folder, retain_ancestors=True) as anchor, ExitStack() as stack:
        deadline = time.monotonic() + lock.STOP_SECONDS
        while time.monotonic() < deadline:
            try:
                stack.enter_context(kernel_identity.owner_directory_lock(anchor.fd))
                break
            except kernel_identity.IdentityError as error:
                if error.reason != "locked":
                    raise
                time.sleep(max(0, min(0.05, deadline - time.monotonic())))
        else:
            raise kernel_identity.IdentityError("locked")
        anchor.check()
        yield anchor


def _encode(value):
    data = mailbox.encoded(value)
    if len(data) >= RESULT_LIMIT:
        raise ValueError("record too large")
    return data + b"\n"


def _start(cfg, recipe, tests):
    try:
        identity = kernel_identity.process_identity(os.getpid())
        if identity is None:
            raise lock.LockRefusal("unsupported_platform")
        runner = {**identity, **kernel_identity.scope()}
    except kernel_identity.IdentityError:
        raise lock.LockRefusal("unsupported_platform") from None
    if type(tests) not in (tuple, list) or len(tests) > MAX_PATHS:
        raise ExactRunRefusal("tests_invalid")
    names = list(tests)
    if any(type(name) is not str for name in names):
        raise ExactRunRefusal("tests_invalid")
    start = dict(schema=START_SCHEMA, runner=runner, recipe=recipe, recipes_sha256=cfg["recipes_sha256"],
                 tests=names, started_at=primitives.utc_stamp())
    try:
        return start, _encode(start)
    except ValueError:
        raise ExactRunRefusal("tests_invalid") from None


def _clear(path):
    """Reopen each directory without links. The copy seals even its root."""
    with storage_confined.open_directory(None, path) as anchor:
        os.fchmod(anchor.fd, 0o700)
        with os.scandir(anchor.fd) as children:
            for child in children:
                if child.is_dir(follow_symlinks=False):
                    _clear(path / child.name)
                else:
                    os.unlink(child.name, dir_fd=anchor.fd)
        with storage_confined.open_directory(None, path.parent, retain_ancestors=True) as parent:
            parent.check()
            current = os.stat(path.name, dir_fd=parent.fd, follow_symlinks=False)
            if not os.path.samestat(current, os.fstat(anchor.fd)):
                raise ValueError("directory moved")
            os.rmdir(path.name, dir_fd=parent.fd)


def _unused(parent, folder):
    parent.check()
    try:
        os.stat(folder.name, dir_fd=parent.fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise ExactRunRefusal("run_exists", place=folder)


def _claim(parent, folder, raw):
    _unused(parent, folder)
    stage = folder.with_name(".new-" + uuid4().hex)
    os.mkdir(stage.name, mode=0o700, dir_fd=parent.fd)
    try:
        if not atomicio.create_private_file(stage / "start.json", raw):
            raise ExactRunRefusal("folder_unusable", place=stage)
        _unused(parent, folder)
        try:
            os.rename(stage.name, folder.name, src_dir_fd=parent.fd, dst_dir_fd=parent.fd)
        except OSError as error:
            if error.errno in (errno.EEXIST, errno.ENOTEMPTY, errno.ENOTDIR, errno.EISDIR):
                raise ExactRunRefusal("run_exists", place=folder) from None
            raise
    except BaseException as original:
        try:
            _clear(stage)
        except (OSError, ValueError, RecursionError) as cleanup:
            raise original from cleanup
        raise


def _selection(names, plan, source):
    try:
        return RECIPES.checked_paths({"paths": names} if names else {}, plan, source)
    except JobRecipesRefusal as error:
        if error.reason in ("invalid_packet", "unsafe_path", "too_large"):
            raise ExactRunRefusal("tests_invalid") from None
        raise


def _commands(cfg, plan, work, names):
    write = work / "write"
    scratch = write / "scratch/run"
    values = {"$checkout": str(work / "source"), "$scratch": str(scratch),
              "$python": cfg["python"], "$cargo_target": str(write / "cargo")}
    env = testexec.hermetic_env(write / "home", "/tmp")
    env.update(PATH=":".join(cfg["path"]), TMP="/tmp", TEMP="/tmp", PYTHONDONTWRITEBYTECODE="1",
               PYTHONNOUSERSITE="1", CARGO_TARGET_DIR=values["$cargo_target"], GIT_CEILING_DIRECTORIES=str(work),
               GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="safe.bareRepository", GIT_CONFIG_VALUE_0="explicit")
    env.update({key: values.get(value, value) for key, value in cfg.get("env", {}).items()})
    for step in plan["steps"]:
        argv = list(cfg.get("prefix", []))
        for word in step:
            if word == "$paths":
                if len(argv) + len(names) > 4096:
                    raise lock.LockRefusal("program_not_started")
                argv.extend(names)
            elif word.startswith("$scratch/"):
                argv.append(str(scratch / word[len("$scratch/"):]))
            else:
                argv.append(values.get(word, word))
        yield argv, env


def _steps(cfg, plan, work, login, names, output, stop, steps):
    source, write = work / "source", work / "write"
    read, writable = tuple(cfg.get("ro_binds", [])), (str(write),)
    if plan.get("writable_checkout", False):
        writable += (str(source),)
        def failed(error):
            raise error

        try:
            for _, _, _, fd in os.fwalk(source, follow_symlinks=False, onerror=failed):
                os.fchmod(fd, 0o700)
        except (OSError, ValueError, RecursionError):
            raise ExactRunRefusal("folder_unusable", place=source) from None
    else:
        read += (str(source),)
    rules = lock.LockRules(read, writable, str(write / "tmp"), str(source), login)
    seconds, remaining = plan["timeout_seconds"], OUTPUT_LIMIT
    try:
        withdrawn = stop()
    except (OSError, ValueError):
        withdrawn = True
    if withdrawn:
        raise ExactRunRefusal("stop_asked", place=work.parent)
    try:
        for argv, env in _commands(cfg, plan, work, names):
            step = lock.run_locked(rules, argv, env, timeout=seconds, output=output,
                                   output_limit=remaining, stop_asked=stop)
            steps.append(asdict(step))
            seconds = max(0, seconds - step.seconds)
            remaining = max(0, remaining - step.output_bytes)
            if step.ended != "exited" or step.exit != 0 or not step.proved:
                break
    except lock.LockRefusal as error:
        if not steps:
            raise
        return error.reason
    return None


def _lost_failures(raw):
    """Failures that a report names although its totals hide them. A report that cannot be read names none.
    The names are those that testexec.parse_junit_cases gives to the same cases."""
    try:
        text = raw.decode("utf-8")
        if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
            return []
        root = ElementTree.fromstring(text)
    except (ElementTree.ParseError, ValueError):
        return []
    bad = ("failure", "error")
    failed = set()
    errors = ["<suite:%s>" % suite.get("name", "testsuite") for suite in root.iter("testsuite")
              if any(suite.find(tag) is not None for tag in bad)]
    for case in root.iter("testcase"):
        place, name = (case.get(key, "").strip() for key in ("classname", "name"))
        error = case.find("error")
        if error is not None and (not place or error.get("message") == "collection failure"):
            errors.append(name or place or "<collection>")
        elif name and (error is not None or case.find("failure") is not None):
            failed.add("%s::%s" % (place, name) if place else name)
    return sorted(failed) + errors or ["<report>"] * any(next(root.iter(tag), None) is not None for tag in bad)


def _report(folder):
    try:
        with storage_confined.confined_file(folder / "work/write/scratch", ("run", "junit.xml")) as handle:
            raw = handle.read_bytes(MAX_JUNIT_BYTES)
    except (OSError, ValueError):
        return None, None, [], False
    counts, problem = RECIPES.junit_counts(raw)
    saved = folder / "junit.xml"
    try:
        if not atomicio.create_private_file(saved, raw):
            return raw, counts, [], True
    except (OSError, ValueError):
        return raw, counts, [], True
    passed, failed, errors = set(), set(), []
    if not problem:
        try:
            passed, failed, errors = testexec.parse_junit_cases(saved)
        except (LookupError, ValueError, OverflowError):
            passed, failed, errors = set(), set(), []
    names = sorted(failed) + errors
    if not names:
        # Totals that the cases do not show prove no pass. A failure in either of them still fails the run.
        names = _lost_failures(raw)
        if counts and not (names or counts["failed"] or counts["errors"]) and counts["passed"] != len(passed):
            counts = None
    shown = [redact_insight_text(primitives.sanitize_display(name, max_len=None), 200) for name in names[:20]]
    return raw, counts, shown, False


def _tail(path):
    data = storage.read_tail_bytes(path, OUTPUT_LIMIT)
    # Preserve the 4,001-field window, including the empty field after a final LF.
    terminal = int(data.endswith(b"\n"))
    end = len(data) - terminal
    kept = []
    length = 0
    for _ in range(4001 - terminal):
        start = data.rfind(b"\n", 0, end)
        line = data[start + 1:end].decode("utf-8", "replace")
        clean = primitives.sanitize_display(line, max_len=None)
        indent = min(40, len(clean) - len(clean.lstrip(" ")))
        shown = " " * indent + redact_insight_text(clean, 400)
        # Count separators only between retained lines, including blank ones.
        length += len(shown) + (1 if kept else 0)
        kept.append(shown)
        if length >= 4000 or start < 0:
            break
        end = start
    return "\n".join(reversed(kept))[-4000:]


def _grade(steps, stopped, refusal, unwritable, counts, names, required):
    last = steps[-1]
    if not stopped:
        return "unproven", "stop_unconfirmed"
    if last["ended"] == "lock_killed":
        return "unproven", "lock_killed"
    if unwritable or last["ended"] == "output_unwritable":
        return "unproven", "output_unwritable"
    if last["ended"] in ("timed_out", "output_limit", "stop_asked"):
        return "failed", last["ended"]
    if refusal:
        return "failed", refusal
    if names or counts and (counts["failed"] or counts["errors"]):
        return "failed", "tests_failed"
    if last["exit"] != 0 or last["ended"] != "exited":
        return "failed", "step_failed"
    if required and counts is None:
        return "failed", "report_unreadable"
    if required and not counts["passed"]:
        return "failed", "no_tests"
    return "passed", None


def _finish(folder, result, evidence, raw):
    """Only the bounded record read back inside both locks earns credit."""
    try:
        with _guard(folder) as anchor:
            record = dict(result)
            if evidence is not None:
                pair = evidence(copy.deepcopy(result), raw)
                if (type(pair) is not dict or len(pair) != 2 or set(pair) != {"aggregate", "skip_details"}
                        or any(type(value) is not dict or not value for value in pair.values())):
                    raise ValueError("incomplete evidence")
                record.update(pair)
            try:
                data = _encode(record)
            except ValueError:
                record["lock"] = dict(result["lock"], opened=None)
                data = _encode(record)
            anchor.check()
            atomicio.atomic_write_bytes(folder / "result.json", data, mode=0o600, follow_links=False)
            with storage_confined.confined_file(folder, ("result.json",)) as handle:
                saved = handle.read_bytes(RESULT_LIMIT)
            anchor.check()
            if data == saved:
                return mailbox.strict_json(saved)
    except (OSError, ValueError):
        pass
    if result["reason"] not in ("stop_unconfirmed", "lock_killed"):
        result.update(state="unproven", reason="output_unwritable")
    return result


def _result(folder, cfg, plan, login, start, source, steps, refusal, unwritable):
    stopped = all(step["processes_gone"] and step["output_closed"] for step in steps)
    raw, counts, names, failed_save = _report(folder) if stopped else (None, None, [], False)
    required = plan.get("expects_tests", False)
    state, reason = _grade(steps, stopped, refusal, unwritable or failed_save, counts, names, required)
    cleanup = "kept"
    if stopped:
        try:
            _clear(folder / "work")
            cleanup = "done"
        except (OSError, ValueError, RecursionError):
            cleanup = "incomplete"
    result = {key: start[key] for key in ("recipe", "recipes_sha256", "tests", "started_at")}
    result.update(schema=RESULT_SCHEMA, state=state, reason=reason, source=source, finished_at=primitives.utc_stamp(),
                  expects_tests=required, writable_checkout=plan.get("writable_checkout", False),
                  steps=steps, counts=counts, failed_tests=names, tail=_tail(folder / "output.log"),
                  stopped=stopped, cleanup=cleanup, lock=dict(program="bwrap", network=False,
                                                             opened=cfg.get("ro_binds", []), login_places=len(login)))
    return result, raw


def run_exact(checkout, folder, recipes_path, recipe, *, tests=(), commit=None, tree=None, stop_asked=None,
              places=1, places_folder=None, evidence=None) -> dict:
    """Own the run name from the start receipt through a single publication attempt."""
    def stop():
        try:
            (folder / "stop").lstat()
        except FileNotFoundError:
            return stop_asked is not None and stop_asked()
        return True

    executing = False
    steps = []
    try:
        if not lock.descriptor_supported():
            raise lock.LockRefusal("unsupported_platform")
        if type(places) is not int or not 1 <= places <= 64:
            raise ExactRunRefusal("places_invalid")
        if not isinstance(folder, (str, Path)) or not isinstance(checkout, (str, Path)):
            raise ExactRunRefusal("folder_unsafe", place=folder)
        folder, checkout = Path(folder), Path(checkout)
        work = folder / "work"
        with _parent(checkout, folder) as parent:
            cfg, plan = _settings(recipes_path, recipe, work)
            _disk(folder.parent, cfg, True)
            login = lock.login_places()
            if not login:
                raise lock.LockRefusal("login_places_missing")
            with _place(places_folder, places):
                start, data = _start(cfg, recipe, tests)
                _claim(parent, folder, data)
                try:
                    work.mkdir(mode=0o700)
                    source = team_test_copy.copy_exact(checkout, work, commit=commit, tree=tree,
                                                       git_stub=plan.get("export_git", False))
                    names = _selection(start["tests"], plan, work / "source")
                    _disk(folder.parent, cfg, False)
                    for directory in ("write", "write/home", "write/tmp", "write/cargo",
                                      "write/scratch", "write/scratch/run"):
                        (work / directory).mkdir(mode=0o700)
                    output = open(folder / "output.log", "xb", buffering=0)
                    unwritable = False
                    try:
                        executing = True
                        refusal = _steps(cfg, plan, work, login, names, output, stop, steps)
                    finally:
                        try:
                            output.close()
                        except OSError:
                            unwritable = True
                except (OSError, ValueError) as original:
                    if executing and not isinstance(original, (ExactRunRefusal, lock.LockRefusal)):
                        raise
                    executing = False
                    try:
                        with _guard(folder):
                            _clear(folder)
                    except (OSError, ValueError, RecursionError) as cleanup:
                        raise original from cleanup
                    raise
                result, raw = _result(folder, cfg, plan, login, start, source, steps, refusal, unwritable)
                return _finish(folder, result, evidence, raw)
    except ExactRunRefusal:
        raise
    except (lock.LockRefusal, JobRecipesRefusal, team_test_copy.ExactCopyRefusal) as error:
        place = getattr(error, "place", None)
        if isinstance(error, JobRecipesRefusal):
            place = recipe if error.reason == "unknown_recipe" else recipes_path
        raise ExactRunRefusal(error.reason, place=place, next_action=error.next_action) from None
    except (OSError, ValueError) as error:
        if executing:
            raise
        raise ExactRunRefusal("folder_unusable", place=getattr(error, "filename", None) or folder) from None


def _valid_start(record):
    runner = record.get("runner")
    fields = {"pid": int, "start_ticks": int, "boot_id": str, "pid_namespace": str}
    return (record.get("schema") == START_SCHEMA and type(record.get("tests")) is list
            and all(type(record.get(key)) is str and record[key] for key in ("recipe", "recipes_sha256", "started_at"))
            and type(runner) is dict and runner.keys() == fields.keys()
            and all(type(runner[key]) is kind for key, kind in fields.items()))


def _valid_result(record, start):
    evidence = ("aggregate", "skip_details")
    return (record.get("schema") == RESULT_SCHEMA and record.get("state") in ("passed", "failed", "unproven")
            and all(record.get(key) == start[key] for key in ("recipe", "recipes_sha256", "tests", "started_at"))
            and (not any(key in record for key in evidence)
                 or all(type(record.get(key)) is dict and record[key] for key in evidence)))


def _record(folder, anchor, start=None):
    name = "start.json" if start is None else "result.json"
    try:
        handle = storage_confined.ConfinedFile(anchor.fd, name)
        raw, _ = handle.read_checked(RESULT_LIMIT, owner_uid=os.getuid())
        record = mailbox.strict_json(raw, limit=RESULT_LIMIT)
        if type(record) is dict and (_valid_start(record) if start is None else _valid_result(record, start)):
            return record
    except storage_confined.ConfinedFileError as error:
        if error.reason == "missing":
            if start is not None:
                return None
            raise ExactRunRefusal("run_missing", place=folder) from None
    except (OSError, ValueError):
        pass
    raise ExactRunRefusal("record_invalid", place=folder / name)


@contextmanager
def _run_folder(folder):
    if not lock.descriptor_supported():
        raise ExactRunRefusal("unsupported_platform", next_action=lock.LockRefusal("unsupported_platform").next_action)
    try:
        # The confined walk checks length, absolute spelling and traversal before opening anything.
        with storage_confined.open_directory(None, folder, retain_ancestors=True) as anchor:
            folder = Path(folder)
            start = _record(folder, anchor)
            anchor.check()
            yield folder, anchor, start
            anchor.check()
    except ExactRunRefusal:
        raise
    except storage_confined.ConfinedFileError as error:
        reason = {"missing": "run_missing", "io": "folder_unusable"}.get(error.reason, "folder_unsafe")
        raise ExactRunRefusal(reason, place=folder) from None
    except kernel_identity.IdentityError as error:
        reason = "run_busy" if error.reason == "locked" else "folder_unusable"
        raise ExactRunRefusal(reason, place=folder) from None
    except PathTraversalError:
        raise ExactRunRefusal("folder_unsafe", place=folder) from None
    except FileNotFoundError:
        raise ExactRunRefusal("run_missing", place=folder) from None
    except (OSError, ValueError):
        raise ExactRunRefusal("folder_unusable", place=folder) from None


def _runner_state(runner):
    try:
        scope = kernel_identity.scope()
        if scope["boot_id"] != runner["boot_id"]:
            return "gone"
        if scope["pid_namespace"] != runner["pid_namespace"]:
            return "unknown"
        current = kernel_identity.process_identity(runner["pid"])
    except kernel_identity.IdentityError:
        return "unknown"
    return "alive" if current == {key: runner[key] for key in ("pid", "start_ticks")} else "gone"


def status(folder) -> dict:
    """Observe the runner first so a result published during the lookup still counts."""
    with _run_folder(folder) as (folder, anchor, start):
        runner = _runner_state(start["runner"])
        result = _record(folder, anchor, start)
        if result is None:
            state = "running" if runner == "alive" else "unproven"
        else:
            state = "unproven" if result["state"] == "unproven" else "finished"
        return dict(state=state, runner=runner, start=start, result=result)


def ask_stop(folder) -> None:
    """Request withdrawal under the publication lock. Check status for proof of completion."""
    with _run_folder(folder) as (folder, original, start), _guard(folder) as anchor:
        if anchor.identity != original.identity or _record(folder, anchor) != start:
            raise ExactRunRefusal("folder_unsafe", place=folder)
        try:
            os.stat("result.json", dir_fd=anchor.fd, follow_symlinks=False)
        except FileNotFoundError:
            anchor.check()
            # Give the path-only creator the locked directory even if an ancestor moves.
            atomicio.create_private_file(Path(f"/proc/self/fd/{anchor.fd}") / "stop", b"")
