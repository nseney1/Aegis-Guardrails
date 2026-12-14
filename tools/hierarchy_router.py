#!/usr/bin/env python3
"""Route ROOT-approved canonical requests from the lifecycle journal to the team's orchestrator.

The workspace ledger supplies the team's mailbox. The router checks live approval
and previews journal acceptance before publication through its configured binding.
Delivery and journal IDs derive from the request hash, so a later pass can record
a delivery whose journal write was lost, even after revocation. Mutation requires
--evidence-only because actor and binding identities are configured.
"""
from __future__ import annotations

import argparse
import copy
from contextlib import contextmanager
from functools import wraps
import os
import stat
import sys
import threading
from types import SimpleNamespace
import time
from pathlib import Path, PurePath, PureWindowsPath

sys.dont_write_bytecode = True
# With -I the script directory is absent from sys.path. Add only this reviewed directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from hierarchy_lifecycle import MAX_EVENTS, Lifecycle, reduce_event  # noqa: E402
from hierarchy_mailbox_index import MailboxIndex  # noqa: E402
from hierarchy_mailbox import (MAX_BYTES, Mailbox, cli_path, digest, encoded, matching, parse_time, require, SLUG,  # noqa: E402
                               timestamp)
from hierarchy_workspace import Store  # noqa: E402
import hierarchy_hosts  # noqa: E402


STATUS = "aegis.router-status/v1"
RUN = "aegis.router-run/v1"
ROUTED = "aegis.routed-request/v1"
MAX_BODY = 65536
EVIDENCE_ONLY = "routing requires --evidence-only; the router is configuration-bound and unauthenticated"


def _path_context():
    # The canonical reader owns the context, including when this file is a CLI __main__.
    from hierarchy_fresh_brief import _PATH_GUARD
    return _PATH_GUARD


def _operation_guard():
    return _path_context().get() or _CapturedPathGuard()


def _request_context(function):
    """Nested captures share the request's policy snapshot, but keep their own failure latches."""
    @wraps(function)
    def requested(*args, **kwargs):
        operation = kwargs.get("_operation")
        if operation is None and args:
            operation = getattr(args[0], "operation", None)
        guard = _path_context().get()
        if guard is None:
            if operation is None:
                from hierarchy_fresh_brief import _Operation
                operation = _Operation()
            guard = operation.path_guard
        with guard.active():
            try:
                result = function(*args, **kwargs)
                guard.current()
                return result
            except ERRORS as exc:
                from hierarchy_fresh_brief import _raise_global
                _raise_global(exc, operation=operation, guard=guard)
                raise
    return requested


class PrivatePathError(ValueError):
    """A privacy refusal, distinguishable from malformed configuration."""
    def __init__(self, path, detail="owner-private host directory is not an input"):
        super().__init__(detail)
        self.path = Path(path)


class CapturedPolicyError(ValueError):
    """The request's owner-private policy changed; no further capture is usable."""


class SymlinkPathError(ValueError):
    """An unsupported component, separate from a private identity match."""
    def __init__(self, path):
        super().__init__("symlink paths are not supported: " + str(path))
        self.path = Path(path)


def _lexical_path(value):
    path = value if isinstance(value, PurePath) else Path(value)
    if isinstance(path, PureWindowsPath) and path.anchor:
        drive = path.drive
        if not (len(drive) == 2 and drive[0].isascii() and drive[0].isalpha()
                and drive[1] == ":" and path.root == "\\"):
            raise PrivatePathError(path, "unsupported Windows path anchor")
    return Path("/", *path.parts[1:]) if path.anchor == "//" else path


def _inside(path, root, *, folded=False):
    left, right = path.parts, root.parts
    if folded:
        left, right = tuple(p.casefold() for p in left), tuple(p.casefold() for p in right)
    return len(left) >= len(right) and left[:len(right)] == right


def _case_insensitive(directory, roots, *, _guard=None):
    """Read-only probe of public sibling entries, never a private root or its contents.

    An unobservable/empty directory is ambiguous: keep the conservative privacy refusal.
    Each differing path component is probed in its own parent, including across mounts.
    """
    guard = _operation_guard() if _guard is None else _guard
    if any(_inside(directory, root, folded=True) for root in roots):
        return True
    descriptor = listing = None
    try:
        from hierarchy_fresh_brief import _reference_descriptors, _reference_parent, _raise_global
        if not _reference_descriptors():
            return True
        descriptor, _ancestors = _reference_parent(directory, _guard=guard)
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK
        listing = os.open(".", flags, dir_fd=descriptor)
        with os.scandir(listing) as entries:
            for number, entry in enumerate(entries):
                if number >= 64:
                    return True
                name = entry.name
                alternate = name.swapcase()
                if alternate == name or any(_inside(directory/name, root, folded=True) for root in roots):
                    continue
                original = os.stat(name, dir_fd=listing, follow_symlinks=False)
                try:
                    changed = os.stat(alternate, dir_fd=listing, follow_symlinks=False)
                except FileNotFoundError:
                    return False
                if not original.st_ino or not changed.st_ino:
                    return True
                return (original.st_dev, original.st_ino) == (changed.st_dev, changed.st_ino)
    except (ValueError, OSError) as exc:
        _raise_global(exc, guard=guard)
        return True
    finally:
        if listing is not None: os.close(listing)
        if descriptor is not None: os.close(descriptor)
    return True


def preflight_paths(*paths, _guard=None):
    # Preserve the public API's exact ValueError refusal; row replay uses the
    # typed private seam below without broad/message-based exception matching.
    try:
        _preflight_private_paths(*paths, _guard=_guard)
    except PrivatePathError as exc:
        raise ValueError(str(exc)) from exc


def _owner_home():
    if os.name == "posix":
        import pwd
        try:
            value = pwd.getpwuid(os.getuid()).pw_dir
        except (KeyError, OSError) as exc:
            raise ValueError("cannot determine owner's home folder") from exc
    elif os.name == "nt":
        # CSIDL_PROFILE asks Windows for this user's default profile; HOME and
        # USERPROFILE may name a run's temporary home and are not owner identity.
        import ctypes
        try:
            buffer = ctypes.create_unicode_buffer(32768)
            result = ctypes.windll.shell32.SHGetFolderPathW(None, 0x28, None, 0, buffer)
        except (AttributeError, OSError) as exc:
            raise ValueError("cannot determine owner's home folder") from exc
        require(result == 0 and bool(buffer.value), "cannot determine owner's home folder")
        value = buffer.value
    else:
        raise ValueError("cannot determine owner's home folder")
    home = _lexical_path(value)
    require(home.is_absolute() and ".." not in home.parts, "invalid owner home directory")
    return home


def _home_declarations():
    declarations = set()
    for host in hierarchy_hosts.describe()["hosts"].values():
        declaration = host.get("home")
        if declaration is None:
            continue
        variable, folder = declaration["variable"], declaration["owner_folder"]
        require(isinstance(variable, str) and isinstance(folder, str), "invalid host home declaration")
        declarations.add((variable, folder))
    return tuple(sorted(declarations))


def _private_roots(home, declarations):
    roots = set()
    for variable, folder in declarations:
        if variable in os.environ:
            configured = _lexical_path(os.environ[variable])
            require(configured.is_absolute() and ".." not in configured.parts, "configured host home must be absolute without traversal")
            roots.add(configured)
        if home is not None:
            roots.add(home/folder)
    return roots


def _private_root_identities(roots):
    """Only trusted root metadata is read; aliases are compared by filesystem identity."""
    identities = set()
    for root in roots:
        try:
            info = os.stat(root)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as exc:
            raise ValueError("cannot determine private directory identity") from exc
        require(bool(info.st_ino), "private directory identity unavailable")
        identities.add((info.st_dev, info.st_ino))
    return identities


def _refuse_private_identity(path, info, identities):
    if (info.st_dev, info.st_ino) in identities:
        raise PrivatePathError(path)


def _refuse_private_paths(paths, roots, *, _guard=None):
    for value in paths:
        path = _lexical_path(value)
        for private in roots:
            if _inside(path, private):
                raise PrivatePathError(path)
        for private in roots:
            if _inside(path, private, folded=True):
                differences = [i for i, part in enumerate(private.parts) if path.parts[i] != part]
                if all(_case_insensitive(Path(*private.parts[:i]), roots, _guard=_guard) for i in differences):
                    raise PrivatePathError(path)


def _preflight_private_paths(*paths, _guard=None):
    """Registry-derived private roots; refuse before discovery of any supplied input."""
    paths = tuple(_lexical_path(path) for path in paths)
    guard = _guard or _operation_guard()
    invalid = next((index for index, path in enumerate(paths)
                    if not path.is_absolute() or ".." in path.parts), len(paths))
    if invalid < len(paths):
        # Preflight is a privacy check, not the caller's argument validator.
        # Leave malformed paths to its existing flag-specific refusal. Never
        # probe them, even for case sensitivity; retain lexical privacy
        # refusals across the batch, then check the valid prefix the
        # caller can inspect before it reaches the malformed argument.
        for path in paths:
            if path.is_absolute() and ".." not in path.parts:
                guard.refuse(path)
            elif any(_inside(path, root) for root in guard.roots):
                raise PrivatePathError(path)
        for path in paths[:invalid]:
            guard.check(path)
        return
    for path in paths:
        guard.refuse(path)
    for path in paths:
        guard.check(path)


class _CapturedPathGuard:
    """One operation's privacy policy, never an authority or a persistent cache."""
    def __init__(self):
        self.home, self.declarations = _owner_home(), _home_declarations()
        self.uid = os.getuid() if os.name == "posix" else None
        self.environment = tuple((name, os.environ.get(name)) for name, _folder in self.declarations)
        self.roots = _private_roots(self.home, self.declarations)
        self._identities = None
        self._identity_error = None
        self._global_failure = None
        self._snapshot_lock = threading.RLock()

    def _latch_global(self, error):
        with self._snapshot_lock:
            if self._global_failure is None:
                self._global_failure = error
            self._global_failure._global_path_failure = True
            return self._global_failure

    def identities(self):
        """Lazily snapshot trusted root metadata once, including a failed attempt."""
        with self._snapshot_lock:
            self.current()
            if self._identities is None:
                try:
                    self._identities = _private_root_identities(self.roots)
                except ValueError as exc:
                    self._identity_error = exc
                    self._latch_global(exc)
                    raise
            return self._identities

    def current(self):
        if self._global_failure is not None:
            raise self._global_failure.with_traceback(None)
        if self._identity_error is not None:
            raise self._latch_global(self._identity_error).with_traceback(None)
        uid = os.getuid() if os.name == "posix" else None
        if uid != self.uid or self.environment != tuple((name, os.environ.get(name))
                for name, _folder in self.declarations):
            raise self._latch_global(CapturedPolicyError("host-home configuration changed during capture"))

    def __call__(self, *paths):
        self.refuse(*paths)

    @contextmanager
    def active(self):
        context = _path_context()
        token = context.set(self)
        try:
            yield
        finally:
            context.reset(token)

    def check_identity(self, path, info):
        _refuse_private_identity(path, info, self.identities())

    def check(self, path, *, scope=False):
        path = _lexical_path(path)
        require(path.is_absolute() and ".." not in path.parts, "path must be absolute without traversal")
        self.refuse(path)
        from hierarchy_fresh_brief import _reference_check
        return _reference_check(path, _guard=self, _scope=scope)

    def refuse(self, *paths):
        self.current()
        _refuse_private_paths(paths, self.roots, _guard=self)

    def verify(self):
        self.current()
        if self.home != _owner_home() or self.declarations != _home_declarations():
            raise self._latch_global(CapturedPolicyError("owner-home policy changed during capture"))


def route_id(sha256):
    return "route-" + sha256


def route_body(request_id, raw):
    """The orchestrator gets the exact canonical bytes and their hash, so it can check what was approved."""
    return encoded({"schema": ROUTED, "request_id": request_id, "request_sha256": raw["sha256"],
                    "request": {"raw": raw["raw"], "sha256": raw["sha256"]}}).decode("utf-8")


def patient(action, wait):
    """Both writer locks fail fast by design. A moment's contention should not hold a request."""
    deadline = time.monotonic() + wait
    while True:
        try:
            return action()
        except ValueError as exc:
            if "busy" not in str(exc) or time.monotonic() >= deadline:
                raise
            time.sleep(0.05)


def locked_load(lifecycle, wait):
    """Read under the journal's lock. A lock-free read can meet a half-published entry and fail."""
    guard = lifecycle.operation.path_guard if hasattr(lifecycle, "operation") else _operation_guard()
    def attempt():
        guard.check(lifecycle.root)
        with guard.active():
            with writer_lock(lifecycle.root):
                return lifecycle.load()
    return patient(attempt, wait)


@contextmanager
def writer_lock(root):
    """Keep lock creation and removal on one checked directory identity."""
    from hierarchy_fresh_brief import _reference_parent, _walk_error, _disposition
    guard = _operation_guard()
    lock = Path(root) / ".write.lock"
    try:
        directory, _ = _reference_parent(Path(root), _guard=guard, _checking=True)
    except (ValueError, OSError) as exc:
        if isinstance(exc, SymlinkPathError):
            _disposition(exc, guard=guard, seam="lock", path=lock)
        _walk_error(exc, lock, seam="lock")
    descriptor, identity, created = None, None, False
    try:
        try:
            descriptor = os.open(".write.lock", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                 0o600, dir_fd=directory)
        except FileExistsError as exc:
            raise ValueError("mailbox writer is busy; inspect an abandoned lock before retrying") from exc
        except OSError as exc:
            _walk_error(exc, lock, seam="lock")
        created = True
        try:
            info = os.fstat(descriptor)
        except OSError as exc:
            raise ValueError("cannot inspect journal lock") from exc
        identity = info.st_dev, info.st_ino
        raw = encoded({"pid": os.getpid(), "created_at": timestamp()})
        while raw:
            try:
                written = os.write(descriptor, raw)
            except OSError as exc:
                raise ValueError("cannot write journal lock") from exc
            require(written > 0, "cannot write journal lock")
            raw = raw[written:]
        os.close(descriptor)
        descriptor = None
        yield
    finally:
        try:
            if descriptor is not None:
                os.close(descriptor)
        finally:
            try:
                if created:
                    if identity is not None:
                        current = os.stat(".write.lock", dir_fd=directory, follow_symlinks=False)
                        require((current.st_dev, current.st_ino) == identity, "journal lock identity changed")
                    os.unlink(".write.lock", dir_fd=directory)
            finally:
                os.close(directory)


def last_decision(state, identifier):
    decisions = [d for d in state["decisions"] if d["request_id"] == identifier]
    return decisions[-1]["decision"] if decisions else None


def decision_state(state, row, at):
    """Where a request stands on the journal alone: None means approved, live and not yet routed."""
    value = row["request"]
    decision = last_decision(state, value["id"])
    if row["routed"] is not None:
        return "routed", None
    resolution = row["resolution"]
    if resolution and resolution["kind"] in {"complete", "next"}:
        return "closed", None
    if "small_change" in row:
        return "held", "small_change_dispatch_unavailable"
    if decision is None:
        return "awaiting_decision", None
    if decision == "deny":
        return "denied", None
    if value["operation"] == "delegate-merge":
        # An approved delegation is the team Decider's scope, not work for the orchestrator.
        return "delegation", None
    if parse_time(at) >= parse_time(value["continuation"]["expires_at"]):
        return "held", "approval_expired"
    return None, None


def team_mailbox(ledger, team):
    """Return (mailbox_root, reason). The initiative ledger is the team registry."""
    initiative = ledger.initiatives.get(team)
    if initiative is None:
        return None, "team_unregistered"
    if initiative["state"] != "active":
        return None, "team_inactive"
    if "mailbox_root" not in initiative:
        return None, "team_has_no_mailbox"
    return initiative["mailbox_root"], None


def endpoint_reason(mailbox, team):
    """Why the team mailbox cannot take a routed request now, or None. Every write re-checks under the lock."""
    endpoints = mailbox.manifest["endpoints"]
    # Every manifest has <team>/orchestrator (validate_manifest), but a router endpoint is optional.
    sender, recipient = team + "/router", team + "/orchestrator"
    if sender not in endpoints:
        return "router_endpoint_missing"
    if not mailbox.bindings(sender):
        return "router_unbound"
    if not mailbox.bindings(recipient):
        return "orchestrator_unbound"
    if not mailbox.ready(mailbox.current_binding(sender)):
        return "router_handoff_unacknowledged"
    return None


def expected_message(team, key, raw):
    return {"from": team + "/router", "to": team + "/orchestrator", "type": "info", "body": route_body(key, raw)}


def shadow_descriptor_supported():
    from hierarchy_fresh_brief import _reference_descriptors
    return _reference_descriptors() and os.scandir in os.supports_fd


def _shadow_mailbox(mailbox):
    from hierarchy_fresh_brief import _CapturedMailbox, _Operation, _read_reference
    require(shadow_descriptor_supported(), "shadow descriptor reads unavailable")
    operation = _Operation(_path_guard=_operation_guard())
    guard = operation.path_guard
    authority = _CapturedMailbox(mailbox.root, _operation=operation)
    authority.shadow_io = SimpleNamespace(
        lstat=lambda path: (guard.check(path) or (None,))[0],
        names=lambda path: operation._directory_members(path)[1],
        read=lambda path: _read_reference(path, limit=MAX_BYTES, capture=True, _guard=guard)[1],
    )
    return authority


class _MailboxReader:
    """Capture pinned history and collect diagnostics for an explicit shadow read."""
    mode = property(lambda self: "shadow")

    def __init__(self, mailbox):
        self._mailbox = mailbox
        self._reader_lock = threading.RLock()
        self._diagnostics = ([], None, [])

    def _observe(self, history, read_index):
        # _read holds _reader_lock throughout this comparison.
        try:
            operation = getattr(self._mailbox, "operation", None)
            guard = operation.path_guard if operation is not None else _operation_guard()
            with copy.copy(guard).active():
                authority = _shadow_mailbox(self._mailbox)
                authority.messages = lambda: dict(history)
                try:
                    index = MailboxIndex(authority, mode="shadow")
                    read_index(index)
                    divergence = index.last_divergence
                    self._diagnostics = copy.deepcopy((divergence, index.last_reconciliation, index.content_changed))
                finally:
                    del authority.messages
        except BaseException:
            self._diagnostics = ([{"kind": "mailbox_index_error", "text": "shadow index read failed"}], None, [])

    def _read(self, read_pinned, read_index):
        with self._reader_lock:
            self._diagnostics = ([], None, [])
            history = self._mailbox.messages()
            pinned = read_pinned(history)
            self._observe(history, read_index)
            return pinned

    def messages(self):
        return self._read(lambda history: history, lambda index: index.messages())

    def get(self, message_id):
        return self._read(lambda history: history.get(message_id), lambda index: index.get(message_id))

    @property
    def last_divergence(self):
        with self._reader_lock:
            return copy.deepcopy(self._diagnostics[0])

    @property
    def last_reconciliation(self):
        with self._reader_lock:
            return copy.deepcopy(self._diagnostics[1])

    @property
    def content_changed(self):
        with self._reader_lock:
            return copy.deepcopy(self._diagnostics[2])


def mailbox_reader(mailbox):
    """Construct a shadow reader for this mailbox authority."""
    return _MailboxReader(mailbox)


def prior_delivery(mailbox, team, key, raw):
    """Classify the pinned route ID, ignoring the sender's binding generation."""
    identifier = route_id(raw["sha256"])
    prior = mailbox.messages().get(identifier)
    if prior is None:
        return None
    expected = expected_message(team, key, raw)
    return "same" if all(prior["message"].get(k) == v for k, v in expected.items()) else "conflict"


def authority_rows(state):
    # Continuation members are named, by ID and hash, inside their authority request's bytes; only the
    # authority gets a ROOT decision, so only the authority is routed.
    return sorted((key, row) for key, row in state["requests"].items() if row["request"]["authority"] == key)


def oversized(key, raw):
    return len(route_body(key, raw).encode("utf-8")) > MAX_BODY


def row_view(state, key, row, ledger, at):
    value = row["request"]
    team = value["team"]
    view = {"request_id": key, "request_sha256": row["raw"]["sha256"], "team": team,
            "orchestrator": team + "/orchestrator"}
    revoked = last_decision(state, key) == "deny"
    stage, reason = decision_state(state, row, at)
    if stage == "routed":
        view.update(state="routed", to=row["routed"]["to"], routed=row["routed"], revoked_after_route=revoked)
        return view
    # A delivery whose journal write was lost is still a delivery, whatever ROOT decided since.
    initiative = ledger.initiatives.get(team)
    mailbox = None
    if initiative is not None and "mailbox_root" in initiative:
        try:
            from hierarchy_fresh_brief import _CapturedMailbox
            mailbox = _CapturedMailbox(initiative["mailbox_root"])
            prior = prior_delivery(mailbox, team, key, row["raw"])
            mailbox.operation.verify()
        except (ValueError, OSError, UnicodeError) as exc:
            from hierarchy_fresh_brief import _raise_global
            _raise_global(exc, guard=_operation_guard())
            prior = None
            if stage is None:
                stage, reason, view["detail"] = "held", "team_mailbox_unreadable", str(exc)[:1024]
        if prior == "same":
            view.update(state="delivered_unrecorded", to=team + "/orchestrator", revoked_after_route=revoked)
            return view
        if prior == "conflict" and stage is None:
            stage, reason = "held", "route_message_conflict"
    if stage is None:
        root, reason = team_mailbox(ledger, team)
        if reason is None and oversized(key, row["raw"]):
            reason = "request_too_large"
        if reason is None:
            try:
                from hierarchy_fresh_brief import _CapturedMailbox
                mailbox = mailbox if mailbox is not None else _CapturedMailbox(root)
                reason = endpoint_reason(mailbox, team)
                mailbox.operation.verify()
            except (ValueError, OSError, UnicodeError) as exc:
                from hierarchy_fresh_brief import _raise_global
                _raise_global(exc, guard=_operation_guard())
                reason, view["detail"] = "team_mailbox_unreadable", str(exc)[:1024]
        stage = "ready" if reason is None else "held"
    view["state"] = stage
    if reason is not None:
        view["reason"] = reason
    return view


@_request_context
def report(lifecycle, store, wait, held=None):
    from hierarchy_fresh_brief import _Operation
    from hierarchy_small_change_dispatch import _CapturedStore
    operation = lifecycle.operation if hasattr(lifecycle, "operation") else _Operation()
    lifecycle = operation.lifecycle(lifecycle.root)
    _policy, state = locked_load(lifecycle, wait)
    ledger = _CapturedStore(store.path, operation).load()
    operation.verify()
    return request_rows(state, ledger, held, getattr(lifecycle, "refusals_for", None))


def request_rows(state, ledger, held=None, references=None):
    at = timestamp()
    rows = []
    from hierarchy_small_change_dispatch import mixed_teams
    mixed = mixed_teams(state)
    for key, row in authority_rows(state):
        if "small_change" in row:
            continue
        view = row_view(state, key, row, ledger, at)
        failures = references(key) if references is not None else []
        if failures and view["state"] not in {"delivered_unrecorded", "routed", "closed", "denied"}:
            view.update(state="held", reason="reference_unavailable", detail=failures[0][1])
        if row["request"]["team"] in mixed and view["state"] == "ready":
            view.update(state="held", reason="small_change_mixed_queue")
        if held and key in held:
            # A delivery attempt this run failed after the checks passed; say why instead of "ready".
            if "partial_publication" in held[key]:
                # The event exists, but its post-commit durability/witness check
                # failed. Report that known effect on this pass, without replay.
                view.update(state="held", **held[key])
            elif view["state"] == "ready":
                view["state"] = "held"
            if view["state"] in {"held", "delivered_unrecorded"}:
                view.update(held[key])
        rows.append(view)
    return rows


def escalations(state):
    """What the Decider handed to ROOT. ROOT decides on a canonical request; until then the Router voices it."""
    rows = []
    for entry in state.get("delegated_decisions", []):
        if entry["decision"] != "escalate":
            continue
        rows.append({"request_id": entry["request_id"], "request_sha256": entry["request_sha256"],
                     "team": state["requests"][entry["request_id"]]["request"]["team"],
                     "delegation_id": entry["delegation_id"], "actor": entry["actor"], "at": entry["at"],
                     "reason": entry["reason"], "root_decision": last_decision(state, entry["request_id"])})
    return rows


ERRORS = (ValueError, OSError, UnicodeError, RecursionError)


def blamed(source, action):
    """Run action and tag a refusal with the component that failed.

    A status caller (the loop) escalates only a journal it cannot read to the owner's journal lock; a broken
    workspace store or a bad argument is a different fix, and an untagged exit 2 cannot say which."""
    try:
        return action()
    except ERRORS as exc:
        if not hasattr(exc, "source"):
            exc.source = source
        raise


@_request_context
def status(lifecycle, store, wait, recipes=None, *, _operation=None):
    from hierarchy_fresh_brief import _Operation
    operation = _Operation() if _operation is None else _operation
    preflight_paths(lifecycle.root, store.path, *([recipes] if recipes is not None else []),
                    _guard=operation.path_guard)
    captured = operation.lifecycle(lifecycle.root)
    _policy, state = blamed("journal", lambda: locked_load(captured, wait))
    operation.verify()
    from hierarchy_small_change_dispatch import _CapturedStore
    def load_store():
        checked = operation.path_guard.check(store.path)
        require(checked is None or stat.S_ISDIR(checked[0].st_mode), "workspace store is not initialized")
        return _CapturedStore(store.path, operation).load()
    ledger = blamed("store", load_store)
    operation.verify()
    # The current router comes from journal custody, so a caller that routes as it follows a succession without
    # its own record of who the router is.
    result = {"schema": STATUS, "execution_enabled": False, "identity": "configured", "authenticated": False,
            "router": state["current"]["router"], "requests": request_rows(state, ledger, references=captured.refusals_for),
            "escalations": escalations(state)}
    if any("small_change" in row for row in state["requests"].values()):
        from hierarchy_small_change_dispatch import project
        result.update(project(lifecycle, store, wait, recipes))
    return result


def router_actor(policy, state, actor):
    require(actor in policy["actors"], "router actor is not in the lifecycle policy: " + actor)
    role = policy["actors"][actor]["role"]
    require(role == "router", "actor %s is a %s, not a router" % (actor, role))
    current = state["current"]["router"]
    require(current == actor, "router actor %s is not the current router (%s)" % (actor, current))
    return policy["actors"][actor]


def route_envelope(policy, state, actor, key, raw, to):
    root_actor = state["current"]["root"]
    return {"id": route_id(raw["sha256"]), "actor": actor, "generation": policy["actors"][actor]["generation"],
            "custody": {"cid": root_actor, "generation": policy["actors"][root_actor]["generation"]},
            "event": {"type": "route", "request_id": key, "request_sha256": raw["sha256"], "to": to}}


def journal_accepts(policy, state, envelope):
    """Replay the route event on a copy, so a message goes out only when the journal will record it.

    Without this, a capped or full journal would leave a delivery the journal never records."""
    trial = copy.deepcopy(state)
    require(trial["sequence"] < MAX_EVENTS, "lifecycle event limit reached")
    require(envelope["id"] not in trial.get("_refused_event_ids", []), "event id belongs to refused journal input")
    previous = trial["receipts"].get(envelope["id"])
    require(previous is None or previous["event_sha256"] == digest(envelope), "event id conflicts with different bytes")
    reduce_event(policy, trial, envelope, timestamp())


@_request_context
def deliver(lifecycle, ledger, actor, key, wait):
    """Publish and record under mailbox-then-journal lock order."""
    from hierarchy_fresh_brief import _CapturedLifecycle, _CommittedEvent, _Operation
    try:
        if not isinstance(lifecycle, _CapturedLifecycle):
            lifecycle = _Operation().lifecycle(lifecycle.root)
        preflight_paths(lifecycle.root, _guard=lifecycle.operation.path_guard)
        _policy, state = locked_load(lifecycle, wait)
        team = state["requests"][key]["request"]["team"]
        initiative = ledger.initiatives.get(team)
        if initiative is None or "mailbox_root" not in initiative:
            return None, {"reason": team_mailbox(ledger, team)[1]}
        root = initiative["mailbox_root"]

        def attempt():
            with writer_lock(Path(root)):
                from hierarchy_fresh_brief import _CapturedMailbox
                mailbox = _CapturedMailbox(root)
                policy, state = locked_load(lifecycle, wait)
                router_actor(policy, state, actor)
                row = state["requests"][key]
                raw = row["raw"]
                if row["routed"] is not None:
                    return None, {"reason": "already_routed"}
                expected = expected_message(team, key, raw)
                envelope = route_envelope(policy, state, actor, key, raw, expected["to"])
                prior = prior_delivery(mailbox, team, key, raw)
                if prior == "conflict":
                    return None, {"reason": "route_message_conflict"}
                if prior is None:
                    failures = lifecycle.refusals_for(key)
                    if failures:
                        return None, {"reason": "reference_unavailable", "detail": failures[0][1]}
                    from hierarchy_small_change_dispatch import mixed_teams
                    if team in mixed_teams(state):
                        return None, {"reason": "small_change_mixed_queue"}
                    stage, why = decision_state(state, row, timestamp())
                    if stage is not None:
                        return None, {"reason": why or stage}
                    why = team_mailbox(ledger, team)[1] or ("request_too_large" if oversized(key, raw) else None)
                    why = why or endpoint_reason(mailbox, team)
                    if why is not None:
                        return None, {"reason": why}
                    journal_accepts(policy, state, envelope)
                    binding = mailbox.current_binding(expected["from"])
                    lifecycle.operation.verify()
                    mailbox.operation.verify()
                    # Keep the canonical Router publication API/authority. The
                    # captured dispatcher's publish override accepts only scw/j/r.
                    published = Mailbox.publish(mailbox, {"message_id": envelope["id"], "host": binding["host"], "session": binding["session"],
                                                         "binding_generation": binding["generation"], **expected})
                    mailbox.operation.accept(published["path"], published["sha256"])
                    mailbox.operation.verify()
                receipt = patient(lambda: lifecycle.record(envelope), wait)
                return {"request_id": key, "request_sha256": raw["sha256"], "to": expected["to"],
                        "message_id": envelope["id"], "delivered": prior is None, "receipt": receipt}, None

        return patient(attempt, wait)
    except _CommittedEvent as exc:
        from hierarchy_fresh_brief import _raise_global
        _raise_global(exc, guard=_operation_guard())
        return None, {"reason": "delivery_error", "detail": str(exc)[:1024], "partial_publication": exc.record}
    except (ValueError, OSError, UnicodeError) as exc:
        from hierarchy_fresh_brief import _raise_global
        _raise_global(exc, guard=_operation_guard())
        return None, {"reason": "delivery_error", "detail": str(exc)[:1024]}


@_request_context
def route(lifecycle, store, actor, wait, only=None, *, _operation=None):
    from hierarchy_fresh_brief import _Operation
    operation = _Operation() if _operation is None else _operation
    lifecycle = operation.lifecycle(lifecycle.root)
    matching(actor, SLUG, "router actor")
    policy, state = locked_load(lifecycle, wait)
    router_actor(policy, state, actor)
    if only is not None:
        require(only in state["requests"], "unknown request id: " + only)
        authority = state["requests"][only]["request"]["authority"]
        require(authority == only, "only an authority request is routed; %s travels inside %s" % (only, authority))
    from hierarchy_small_change_dispatch import _CapturedStore
    ledger = _CapturedStore(store.path, operation).load()
    operation.verify()
    at = timestamp()
    routed, held = [], {}
    from hierarchy_small_change_dispatch import mixed_teams
    mixed = mixed_teams(state)
    for key, row in authority_rows(state):
        if "small_change" in row:
            continue
        if only is not None and key != only:
            continue
        view = row_view(state, key, row, ledger, at)
        if row["request"]["team"] in mixed and view["state"] != "delivered_unrecorded":
            continue
        if view["state"] not in {"ready", "delivered_unrecorded"}:
            continue
        result, failure = deliver(lifecycle, ledger, actor, key, wait)
        if result is not None:
            routed.append(result)
        else:
            held[key] = failure
    result = {"schema": RUN, "actor": actor, "execution_enabled": False, "identity": "configured",
              "authenticated": False, "routed": routed}
    try:
        result["requests"] = report(lifecycle, store, wait, held)
    except (ValueError, OSError, UnicodeError) as exc:
        from hierarchy_fresh_brief import _raise_global
        _raise_global(exc, operation=operation)
        # The routes above are recorded; losing the closing report must not hide them.
        result.update(requests=None, held=held, report_error=str(exc)[:1024])
    return result


def _replay_mailbox(root):
    from hierarchy_fresh_brief import _CapturedMailbox
    try:
        mailbox = _CapturedMailbox(root)
        records = mailbox.messages()
        mailbox.operation.verify()
    except ERRORS:
        return {"pinned": {"state": "refused", "reason": "pinned_mailbox_unreadable"},
                "index": {"state": "skipped"}, "divergences": []}
    reader = mailbox_reader(mailbox)
    reader.messages()
    differences = reader.last_divergence
    indexed = {"state": "diverged" if differences else "matched"}
    if differences and differences[0]["kind"] == "mailbox_index_error":
        indexed.update(state="refused", reason="mailbox_index_error")
    return {"pinned": {"state": "observed", "records": len(records)},
            "index": indexed, "divergences": differences}


def _replay_command(args, extra):
    from hierarchy_fresh_brief import _Operation
    from hierarchy_small_change_dispatch import _CapturedStore
    from hierarchy_workspace_display import _display_refusals
    result = {"schema": "aegis.router-replay/v1", "execution_enabled": False}
    if extra or max(len(args.lifecycle), len(args.store)) > MAX_BYTES:
        result.update(state="hold", reason="replay_invalid_arguments")
    elif not shadow_descriptor_supported():
        result.update(state="hold", reason="replay_descriptors_unavailable")
    else:
        try:
            operation = _Operation()
            with operation.capture():
                _, state = _display_refusals(operation.lifecycle(_lexical_path(args.lifecycle)).load)()
                ledger = _CapturedStore(_lexical_path(args.store), operation).load()
                operation.verify()
                teams = {}
                for _, row in authority_rows(state):
                    if row["routed"] is None or "small_change" in row:
                        teams.setdefault(row["request"]["team"], []).append(row["raw"]["sha256"])
                mailboxes = [
                    {"team_sha256": digest(team), "requests": sorted(teams[team]),
                     **_replay_mailbox(initiative["mailbox_root"])}
                    for team, initiative in sorted(ledger.initiatives.items())
                    if team in teams and "mailbox_root" in initiative]
                operation.path_guard.current()
        except ERRORS + (OverflowError,):
            result.update(state="hold", reason="replay_input_unreadable")
        else:
            result["mailboxes"] = mailboxes
            if any(row["pinned"]["state"] == "refused" for row in mailboxes):
                result.update(state="hold", reason="replay_pinned_refused")
    sys.stdout.buffer.write(encoded(result) + b"\n")
    return 2 if result.get("state") == "hold" else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--lifecycle", required=True, help="Absolute path to the lifecycle journal")
    parser.add_argument("--store", required=True, help="Absolute path to the workspace store (the team registry)")
    commands = parser.add_subparsers(dest="command", required=True)
    reader = commands.add_parser("status", help="Where each authority request stands; changes nothing")
    reader.add_argument("--recipes", help="Configured recipes for read-only small-change preflight")
    reader.add_argument("--wait", type=float, default=5.0)
    runner = commands.add_parser("route", help="Deliver every approved, unrouted request and record the route")
    runner.add_argument("--actor", required=True, help="The configured router actor CID; not authenticated")
    runner.add_argument("--evidence-only", action="store_true")
    runner.add_argument("--request", default=None, help="Route only this request ID")
    runner.add_argument("--wait", type=float, default=5.0, help="Seconds to wait out a busy writer lock")
    dispatch = commands.add_parser("dispatch", help="Progress admitted small changes without planning model turns")
    dispatch.add_argument("--recipes", required=True)
    dispatch.add_argument("--evidence-only", action="store_true")
    dispatch.add_argument("--wait", type=float, default=5.0)
    commands.add_parser("replay", help="Compare pinned and index delivery history without routing")
    args, extra = parser.parse_known_args(argv)
    if args.command == "replay":
        return _replay_command(args, extra)
    if extra:
        parser.error("unrecognized arguments: " + " ".join(extra))
    from hierarchy_fresh_brief import _Operation
    try:
        for value, flag in ((args.lifecycle, "--lifecycle"), (args.store, "--store"),
                            (getattr(args, "recipes", None), "--recipes")):
            if value is not None:
                parsed = _lexical_path(value)
                if not parsed.is_absolute() or ".." in parsed.parts:
                    cli_path(value, flag)  # Pinned lexical refusal, before any metadata.
        operation = _Operation()
        with operation.capture():
            preflight_paths(args.lifecycle, args.store, *([args.recipes] if getattr(args, "recipes", None) is not None else []), _guard=operation.path_guard)
            lifecycle_path, store_path = cli_path(args.lifecycle, "--lifecycle"), cli_path(args.store, "--store")
            lifecycle = blamed("journal", lambda: Lifecycle(lifecycle_path))
            store = blamed("store", lambda: Store(store_path))
            if args.command == "status":
                require(0 <= args.wait <= 60, "--wait must be between 0 and 60 seconds")
                result = status(lifecycle, store, args.wait, cli_path(args.recipes, "--recipes") if args.recipes else None, _operation=operation)
            elif args.command == "dispatch":
                require(args.evidence_only, EVIDENCE_ONLY)
                require(0 <= args.wait <= 60, "wait must be between 0 and 60 seconds")
                from hierarchy_small_change_dispatch import project
                result = {"schema": "aegis.small-change-dispatch-run/v1", "execution_enabled": False,
                          "identity": "configured", "authenticated": False,
                          **project(lifecycle, store, args.wait, cli_path(args.recipes, "--recipes"), mutate=True)}
            else:
                require(args.evidence_only, EVIDENCE_ONLY)
                require(0 <= args.wait <= 60, "--wait must be between 0 and 60 seconds")
                result = route(lifecycle, store, args.actor, args.wait, args.request, _operation=operation)
    except ERRORS as exc:
        refused = {"state": "hold", "execution_enabled": False, "error": str(exc)[:1024]}
        if args.command == "status":
            # journal: the lifecycle read failed; store: the workspace store did; arguments: anything else.
            refused["source"] = getattr(exc, "source", "arguments")
        sys.stdout.buffer.write(encoded(refused) + b"\n")
        return 2
    sys.stdout.buffer.write(encoded(result) + b"\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
