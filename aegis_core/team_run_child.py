# SPDX-License-Identifier: Apache-2.0
"""Prepare and start team children at one checked boundary."""
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import partial
import io
import os
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import sys
import time
from typing import Optional
import unicodedata

from aegis_core import gitsafe, pathlookup
from aegis_core.redaction import SECRET_REPLACEMENTS
from aegis_core.team_host_registry import MAX_EVENT_BYTES, TEAM_HOSTS, child_environment
from aegis_core.team_isolation_mounts import BASE_ENV_ALLOWLIST
from aegis_core.team_mailbox_primitives import GIT_ID, MAX_BYTES
from aegis_core.team_run_config import HOME_KEYS, TeamRunRefusal
from aegis_core.team_run_homes import (MANAGED, CheckedRun, TeamHomeRefusal, home_variables,
                                      revalidate_homes, revalidate_run)
from aegis_core.team_run_recipes import current_recipes, recipe_needs, recipe_path

__all__ = ["TeamChildRefusal", "ChildPolicy", "ChildResult", "child_env", "start_child", "git",
           "preconditions", "interpreter_display"]


class TeamChildRefusal(TeamRunRefusal):
    actions = {
        "plan_unknown": "Verify plan history before launch.",
        "unsupported_start": "Select an available start mode for this host.",
        "invalid_start": "Check the launch request and its limits.",
        "child_environment": "Check the run environment and program path.",
        "unsupported_platform": "Use a platform supporting the requested process controls.",
        "start_failed": "Check the selected executable and working folder.",
        "child_timeout": "Inspect the incomplete child result before retrying.",
        "child_limit": "Inspect the incomplete child result before retrying.",
        "child_io": "Inspect the incomplete child result before retrying.",
        "child_event": "Discard the turn and check the first event.",
        "reserved_path": "Choose fresh run and home folders.",
        "managed_exists": "Choose fresh run and home folders.",
        "home_exists": "Choose fresh run and home folders.",
        "live_checkout": "Use the root of a fresh clone.",
        "clone_root": "Use the root of a fresh clone.",
        "base_mismatch": "Restore the configured base.",
        "tree_mismatch": "Restore the configured base.",
        "dirty_clone": "Use a clean clone with unused lane branches.",
        "branch_exists": "Use a clean clone with unused lane branches.",
        "git_failed": "Check access to the clone and Git program.",
    }

    def __init__(self, reason, place="", *, record_command=True, legacy_disposition="refused"):
        super().__init__(reason, place)
        self.record_command, self.legacy_disposition = record_command, legacy_disposition


def _reject(reason="invalid_start", place=""):
    failed = reason in ("start_failed", "child_timeout", "child_limit", "child_io", "git_failed")
    raise TeamChildRefusal(reason, place, record_command=reason != "reserved_path",
                           legacy_disposition="failed" if failed else "refused") from None


@dataclass(frozen=True)
class ChildPolicy:
    route: str
    purpose: str
    plan_state: str
    write_locked: bool
    kind: Optional[str] = None
    git_program: Optional[str] = None
    scratch: Optional[Path] = None
    timeout: Optional[float] = None
    max_bytes: Optional[int] = None
    chunk_bytes: int = 65536
    reap_timeout: float = 5.0


@dataclass(frozen=True)
class ChildResult:
    returncode: int
    stdout: bytes = field(repr=False)
    stderr: bytes = field(repr=False)


def _seconds(value):
    return type(value) in (float, int) and 0 < value <= sys.float_info.max


def _text(value):
    return isinstance(value, str) and "\0" not in value


def _absolute(value):
    return isinstance(value, Path) and value.is_absolute() and "\0" not in str(value)


def _validate(run, p):
    if not isinstance(p, ChildPolicy):
        _reject()
    host = p.route in ("interactive", "status", "approval", "turn", "refresh")
    if not host and p.route not in ("tool", "package", "loop", "adapter", "git"):
        _reject("unsupported_start")
    if p.plan_state not in ("fresh", "governed", "historical"):
        _reject("plan_unknown")
    if type(p.write_locked) is not bool or p.purpose != ("host-cli" if host else "no-host"):
        _reject()
    if not _seconds(p.reap_timeout) or type(p.chunk_bytes) is not int or p.chunk_bytes <= 0:
        _reject()
    if p.route in ("loop", "interactive"):
        if p.timeout is not None or p.max_bytes is not None:
            _reject()
    elif not _seconds(p.timeout) or type(p.max_bytes) is not int or p.max_bytes <= 0:
        _reject()
    if not host and p.kind is not None:
        _reject()
    if p.route == "git":
        if p.plan_state != "fresh" or p.write_locked:
            _reject("plan_unknown")
        if (run is not None or not _text(p.git_program) or not os.path.isabs(p.git_program)
                or not _absolute(p.scratch)):
            _reject()
    else:
        if not isinstance(run, CheckedRun) or p.git_program is not None or p.scratch is not None:
            _reject()
        if p.plan_state == "historical" and run.document["schema"] != "aegis.team-run/v1":
            _reject("plan_unknown")
        if host and (p.kind not in TEAM_HOSTS or not run.uses(p.kind)):
            _reject("unsupported_start")


def _key(name):
    return name.upper() if os.name == "nt" else name


def _loop_path(run, path):
    recipes = current_recipes(run)
    if recipe_needs(recipes)[0] is not None:
        cargo = pathlookup.which("cargo", path=recipe_path(recipes), outside=run.project, fence_program=True)
        if cargo is None:
            raise TeamHomeRefusal("recipe_program_missing", "cargo") from None
        directory = os.path.dirname(cargo)
        parts = (path or "").split(os.pathsep)
        if parts[0] != directory:
            return os.pathsep.join([directory] + [part for part in parts if part])
    return path


def child_env(run, source, *, policy, path=None):
    """Return a new environment and the original spellings of absent names."""
    _validate(run, policy)
    if not isinstance(source, Mapping) or (path is not None and not _text(path)):
        _reject("child_environment")
    original, snapshot = {}, {}
    for name, value in source.items():
        if not _text(name) or not name or "=" in name or not _text(value) or _key(name) in original:
            _reject("child_environment")
        original[_key(name)] = name
        snapshot[name] = value
    if policy.route == "git":
        if path is not None:
            _reject()
        env = dict(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0")
    else:
        revalidate_run(run)
        revalidate_homes(run)
        inherit = policy.plan_state == "historical" and not policy.write_locked
        replacements = {k: str(v) for k, v in home_variables(run).items()}
        replacements["PYTHONDONTWRITEBYTECODE"] = "1"
        if inherit:
            replace = set(replacements)
            if path is not None or policy.route == "loop":
                replace.add("PATH")
            env = {(_key(k) if _key(k) in replace else k): v for k, v in snapshot.items()}
        else:
            env = {_key(k): v for k, v in child_environment(snapshot, "no-host").items() if _key(k) in BASE_ENV_ALLOWLIST}
        env.update(replacements)
        if path is not None:
            env["PATH"] = path
        if policy.route == "loop":
            final = _loop_path(run, env.get("PATH"))
            if final is not None:
                env["PATH"] = final
        if policy.route == "package":
            for name in ("AEGIS_WORKSPACE", "AEGIS_MANAGER_CONFIG", "AEGIS_MANAGER_CONFIG_SHA256", "GITHUB_BASE_REF"):
                env.pop(original.get(name, name), None)
        if not inherit and not env.get("PATH"):
            _reject("child_environment")
    return env, tuple(sorted(original[key] for key in original.keys() - set(map(_key, env))))


def _streams(route, argv, data, fds, log):
    if data is not None and (type(data) is not bytes or route not in ("tool", "turn", "adapter")):
        _reject()
    if route == "adapter" and data is None:
        _reject()
    if type(fds) is not tuple or len(fds) > 1 or (fds and route not in ("tool", "interactive")):
        _reject()
    try:
        if fds:
            if type(fds[0]) is not int or fds[0] < 3:
                _reject()
            os.fstat(fds[0])
        if route == "loop":
            if not isinstance(log, (io.BufferedIOBase, io.RawIOBase)) or log.closed or not log.writable():
                _reject()
            os.fstat(log.fileno())
        elif log is not None:
            _reject()
    except (OSError, ValueError, OverflowError):
        _reject()
    if route == "tool":
        flags = [i for i, arg in enumerate(argv) if arg == "--request-fd" or arg.startswith("--request-fd=")]
        if flags or fds:
            if not fds or len(flags) != 1 or argv[flags[0]:flags[0]+2] != ("--request-fd", str(fds[0])):
                _reject()


def _remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        _reject("child_timeout")
    return left


def _first(prefix, chunk, remaining, check):
    room = MAX_EVENT_BYTES - len(prefix)
    end = chunk.find(b"\n", 0, min(room, remaining))
    if end < 0:
        if not chunk or room <= min(len(chunk), remaining):
            _reject("child_event")
        return check
    line = bytes(prefix) + chunk[:end]
    try:
        accepted = check(line.removesuffix(b"\r"))
    except Exception:
        accepted = False
    if accepted is not True:
        _reject("child_event")
    return None


def _pump(proc, data, p, deadline, first_line):
    output = {proc.stdout: bytearray(), proc.stderr: bytearray()}
    remaining = p.max_bytes
    pending = memoryview(data or b"")
    with selectors.DefaultSelector() as selector:
        for stream in output:
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ)
        if pending:
            os.set_blocking(proc.stdin.fileno(), False)
            selector.register(proc.stdin, selectors.EVENT_WRITE)
        elif proc.stdin is not None:
            proc.stdin.close()
        while selector.get_map():
            for key, event in selector.select(min(_remaining(deadline), 86400)):
                _remaining(deadline)
                try:
                    if event & selectors.EVENT_WRITE:
                        count = os.write(key.fd, pending[:p.chunk_bytes])
                        if not count:
                            _reject("child_io")
                        pending = pending[count:]
                        if pending:
                            continue
                    else:
                        chunk = os.read(key.fd, min(p.chunk_bytes, remaining + 1, 1048576))
                        if key.fileobj is proc.stdout and first_line is not None:
                            first_line = _first(output[proc.stdout], chunk, remaining, first_line)
                        if len(chunk) > remaining:
                            _reject("child_limit")
                        if chunk:
                            remaining -= len(chunk)
                            output[key.fileobj].extend(chunk)
                            continue
                except BlockingIOError:
                    continue
                except BrokenPipeError:
                    if key.fileobj is not proc.stdin:
                        raise
                    # The child stopped reading. Close stdin and keep collecting its result.
                selector.unregister(key.fileobj)
                key.fileobj.close()
    code = proc.wait(timeout=_remaining(deadline))
    _remaining(deadline)
    return ChildResult(code, bytes(output[proc.stdout]), bytes(output[proc.stderr]))


def _capture(proc, data, p, deadline, first_line):
    try:
        try:
            return _pump(proc, data, p, deadline, first_line)
        except TeamChildRefusal:
            raise
        except subprocess.TimeoutExpired:
            _reject("child_timeout")
        except (OSError, ValueError, OverflowError):
            _reject("child_io")
        except Exception:
            if first_line is None:
                raise
        _reject("child_io")
    finally:
        failed = False
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            try:
                if stream is not None and not stream.closed:
                    stream.close()
            except OSError:
                failed = True
        if proc.returncode is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                failed = True
            try:
                proc.wait(timeout=p.reap_timeout)
            except (OSError, subprocess.TimeoutExpired):
                failed = True
        if failed:
            _reject("child_io")


def start_child(run, *, route, argv, cwd, source, policy, path=None, input_bytes=None, pass_fds=(), log=None,
                first_line=None):
    """A checked capture can be stopped at the first event after work has begun."""
    if not isinstance(policy, ChildPolicy) or route != policy.route or not _absolute(cwd):
        _reject()
    if not isinstance(argv, (list, tuple)):
        _reject()
    argv = tuple(argv)
    if not argv or not all(map(_text, argv)) or not argv[0]:
        _reject()
    _streams(route, argv, input_bytes, pass_fds, log)
    capture = route not in ("interactive", "loop", "git")
    if first_line is not None and (not capture or not callable(first_line)):
        _reject()
    if capture or pass_fds:
        if os.name != "posix" or (capture and (not callable(getattr(os, "killpg", None))
                or not callable(getattr(os, "set_blocking", None)) or not callable(selectors.DefaultSelector))):
            _reject("unsupported_platform")
    env, _ = child_env(run, source, policy=policy, path=path)
    if route == "git":
        return _query(argv, cwd, policy, env)
    if (route == "loop" and cwd != run.run) or (route == "approval" and cwd != run.project):
        _reject()
    if pathlookup.is_bare(argv[0]) and not any(v for k, v in env.items() if _key(k) == "PATH"):
        _reject("child_environment")
    stdin = subprocess.PIPE if input_bytes is not None or route == "refresh" else subprocess.DEVNULL
    deadline = time.monotonic() + policy.timeout if capture else None
    try:
        proc = subprocess.Popen(argv, cwd=cwd, env=env, pass_fds=pass_fds, close_fds=True, shell=False,
                                stdin=None if route == "interactive" else stdin,
                                stdout=subprocess.PIPE if capture else log,
                                stderr=subprocess.PIPE if capture else subprocess.STDOUT if log is not None else None,
                                start_new_session=route != "interactive")
    except (OSError, ValueError, subprocess.SubprocessError, OverflowError):
        _reject("start_failed")
    if route == "loop":
        return proc
    if capture:
        try:
            return _capture(proc, input_bytes, policy, deadline, first_line)
        except TeamChildRefusal as error:
            if first_line is not None:
                error.returncode = proc.returncode if type(proc.returncode) is int else None
            raise
    try:
        return ChildResult(proc.wait(), b"", b"")
    except OSError:
        _reject("child_io")


def _query(args, cwd, p, env):
    status = args == ("status", "--porcelain", "--untracked-files=all")
    if not status:
        if args[0] != "rev-parse":
            _reject()
        if len(args) == 2:
            if args[1] not in ("--show-toplevel", "HEAD") and not (
                    args[1].endswith("^{tree}") and GIT_ID.fullmatch(args[1][:-7])):
                _reject()
        elif not (len(args) == 4 and args[1:3] == ("--verify", "--quiet")
                  and args[3].startswith("refs/heads/") and args[3][11:]):
            _reject()
    try:
        info = p.scratch.lstat()
        private = (stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o077 and hasattr(os, "geteuid")
                   and info.st_uid == os.geteuid() and p.scratch.resolve(strict=True) == p.scratch
                   and not p.scratch.is_relative_to(cwd.resolve()))
    except (OSError, ValueError, RuntimeError):
        _reject()
    if not private:
        _reject()
    try:
        with gitsafe.custody(scratch=p.scratch, env=env, replace_env=True, program=p.git_program,
                             stdout_limit=p.max_bytes, stderr_limit=p.max_bytes):
            if status:
                result = gitsafe.run(["status", "--porcelain", "--untracked-files=all"], cwd, timeout=p.timeout)
            else:
                result = gitsafe.run(["rev-parse", *args[1:]], cwd, timeout=p.timeout)
    except gitsafe.GitError as error:
        _reject("invalid_start" if error.code == "invalid_custody" else "git_failed")
    return ChildResult(result.returncode, result.stdout, result.stderr)


def _decode(result):
    try:
        return result.stdout.decode("utf-8").strip()
    except UnicodeError:
        _reject("git_failed")


def git(cwd, *arguments, program, scratch, ok=False, timeout=60.0, max_bytes=MAX_BYTES):
    policy = ChildPolicy("git", "no-host", "fresh", False, git_program=program, scratch=scratch,
                         timeout=timeout, max_bytes=max_bytes)
    result = start_child(None, route="git", argv=arguments, cwd=cwd, source={}, policy=policy)
    if ok:
        return result
    if result.returncode:
        _reject("git_failed")
    return _decode(result)


def _exists(path, place):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False
    except (OSError, ValueError):
        _reject("child_environment", place)


def _real(path, place):
    _exists(path, place)
    try:
        return path.resolve()
    except (OSError, ValueError, RuntimeError):
        _reject("child_environment", place)


def preconditions(run, *, program, scratch, timeout=60.0, max_bytes=MAX_BYTES):
    """Observe a fresh run and clone without creating either."""
    revalidate_run(run)
    revalidate_homes(run)
    used = [(HOME_KEYS[k], run.checked_homes[k]) for k in TEAM_HOSTS if run.uses(k)]
    reserved = run.run / ".owner-custody"
    for place, home in used:
        if home.is_relative_to(reserved):
            _reject("reserved_path", place)
    if _exists(reserved, "run"):
        _reject("reserved_path", "run")
    if any(_exists(run.run / name, "run") for name in MANAGED):
        _reject("managed_exists", "run")
    for place, home in used:
        if _exists(home, place):
            _reject("home_exists", place)
    project = _real(run.project, "project")
    if any(project.is_relative_to(_real(live, "live_checkouts")) for live in run.live):
        _reject("live_checkout", "project")
    query = partial(git, run.project, program=program, scratch=scratch, timeout=timeout, max_bytes=max_bytes)
    result = query("rev-parse", "--show-toplevel", ok=True)
    top = "" if result.returncode else _decode(result)
    if not top or _real(Path(top), "project") != project:
        _reject("clone_root", "project")
    if query("rev-parse", "HEAD") != run.base_commit:
        _reject("base_mismatch", "base")
    tree = query("rev-parse", run.base_commit + "^{tree}")
    if not GIT_ID.fullmatch(tree):
        _reject("git_failed")
    if run.base_tree is not None and tree != run.base_tree:
        _reject("tree_mismatch", "base_tree")
    if query("status", "--porcelain", "--untracked-files=all"):
        _reject("dirty_clone", "project")
    for lane in run.implementers:
        code = query("rev-parse", "--verify", "--quiet", "refs/heads/" + lane.branch, ok=True).returncode
        if code == 0:
            _reject("branch_exists", "lanes")
        if code != 1:
            _reject("git_failed")
    return tree


def interpreter_display(value):
    canonical = unicodedata.normalize("NFKC", value)
    canonical = " ".join("".join(char for char in canonical if unicodedata.category(char)[0] != "C").split())
    for pattern, _ in SECRET_REPLACEMENTS:
        canonical = pattern.sub("[REDACTED]", canonical)
    return canonical[:256] + ("..." if len(canonical) > 256 else "")
