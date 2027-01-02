# SPDX-License-Identifier: Apache-2.0
"""Atomic provisioning of a private watch for an existing lifecycle.

The deployment must keep every writer except trusted, cooperating owners
out of this namespace, including model children sharing the owner's UID.
SQLite resolves a pathname. Identity checks detect lost custody but cannot
prevent a trusted writer redirecting a pathname between checks.
"""
from contextlib import closing, contextmanager, ExitStack
import os
from pathlib import Path
import sqlite3
import stat
import uuid

from aegis_core.storage_confined import (
    ConfinedFile, ConfinedFileError, checked_read_supported, descriptor_supported, open_directory,
)
from aegis_core.team_lifecycle_writers import Lifecycle
from aegis_core.team_mailbox import Mailbox
from aegis_core.team_mailbox_primitives import SLUG, digest, matching, parse_time, strict_json
from aegis_core.team_mailbox_refusals import refusal_boundary, safe_path
from aegis_core.team_mailbox_store import Store, descriptor_supported as mailbox_supported
from aegis_core.team_native_watch_records import (
    CREATE_TABLES, MAX_ATTEMPTS, MAX_HISTORY, MAX_OBSERVATION_SECONDS, MAX_RECORD_BYTES,
    SCHEMA, WatchRefusal, advice, config_bytes, hold, initial,
)
from aegis_core.team_run_state import TeamStateRefusal, writer_lock

__all__ = [
    "MAX_ATTEMPTS", "MAX_HISTORY", "MAX_RECORD_BYTES", "MAX_OBSERVATION_SECONDS",
    "SCHEMA", "CREATE_TABLES", "WatchRefusal", "advice", "hold", "config_bytes", "initial",
    "inputs", "sample", "initialize", "flock_supported",
]

_CONFIG = "config.json"
_DB = "watch.sqlite"
_JOURNAL = _DB + "-journal"
_FAILURES = (WatchRefusal, ConfinedFileError, TeamStateRefusal, OSError, sqlite3.Error)


def flock_supported():
    try:
        import fcntl
    except ImportError:
        return False
    return (callable(getattr(fcntl, "flock", None)) and hasattr(fcntl, "LOCK_EX")
            and hasattr(fcntl, "LOCK_NB"))


def _platform():
    if (os.name != "posix" or not descriptor_supported() or not checked_read_supported()
            or not mailbox_supported() or not flock_supported()
            or getattr(os, "O_NOFOLLOW", None) is None or getattr(os, "O_DIRECTORY", None) is None
            or getattr(os, "O_NONBLOCK", None) is None
            or "link" not in {fn.__name__ for fn in os.supports_follow_symlinks}
            or not callable(getattr(os, "fsync", None)) or not callable(getattr(os, "fchmod", None))
            or not callable(getattr(os, "geteuid", None))):
        raise WatchRefusal("unsupported_platform")


def _boundary(code):
    return refusal_boundary(passthrough=(WatchRefusal, ConfinedFileError, TeamStateRefusal),
                            translate=lambda kind, reason: WatchRefusal(code))


def _path(value):
    with _boundary("unsafe_path"):
        path = safe_path(value)
        if path == path.parent:
            raise WatchRefusal("unsafe_path")
        return path


def _arguments(paths, mailbox, mutation, evidence_only):
    _platform()
    if type(mutation) is not bool:
        raise WatchRefusal("invalid_input")
    if mutation and evidence_only is not True:
        raise WatchRefusal("evidence_only_required")
    if any(type(value) is not str and not isinstance(value, Path) for value in paths):
        raise WatchRefusal("invalid_input")
    if (not isinstance(mailbox, Mailbox) or not isinstance(getattr(mailbox, "store", None), Store)
            or mailbox.store.fd is None or not callable(getattr(mailbox, "clock", None))):
        raise WatchRefusal("invalid_input")


def inputs(root, mailbox, *, mutation=False, evidence_only=False):
    _arguments((root,), mailbox, mutation, evidence_only)
    return _path(root)


class _ClockFailure(Exception):
    """Keep clock failures distinct through the lifecycle's ValueError boundary."""


def sample(root, mailbox):
    root = inputs(root, mailbox)

    def clock():
        with refusal_boundary(passthrough=(WatchRefusal, ConfinedFileError),
                              translate=lambda kind, reason: _ClockFailure()):
            at = mailbox.timestamp()
            parse_time(at)
            return at

    try:
        with _boundary("lifecycle_unavailable"):
            return Lifecycle(root, mailbox=mailbox, clock=clock).status()
    except _ClockFailure:
        raise WatchRefusal("io") from None


def _check(condition):
    if not condition:
        raise WatchRefusal("unsafe_path")


def _custody(anchor):
    observations = anchor.observations
    owners = (os.geteuid(), 0, observations[0][2])
    for _, _, uid, mode in observations[:-1]:
        _check(uid in owners and (not mode & 0o022 or mode & stat.S_ISVTX))
    info = os.fstat(anchor.fd)
    _check(info.st_uid == os.geteuid() and not info.st_mode & 0o022)
    anchor.check()


def _verify_name(path, fd):
    with _boundary("unsafe_path"):
        _check(Store.directory_name_status(path, fd) == "verified")


def _parent_check(path, anchor, fd):
    anchor.check()
    with open_directory(None, path, retain_ancestors=True) as fresh:
        _custody(fresh)
        _check(fresh.identity == anchor.identity and os.path.samestat(os.fstat(fd), os.fstat(fresh.fd)))
    _verify_name(path, fd)


@contextmanager
def _locked_parent(path):
    with open_directory(None, path, retain_ancestors=True) as anchor:
        _custody(anchor)
        _verify_name(path, anchor.fd)
        with writer_lock(path, "watch"):
            with _boundary("unsafe_path"):
                store = Store.from_parent(path)
            with closing(store):
                _parent_check(path, anchor, store.fd)
                yield anchor, store.fd
                _parent_check(path, anchor, store.fd)


def _absent(fd, name):
    try:
        os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise WatchRefusal("already_exists")


def _private(info, directory=False):
    _check(info.st_uid == os.geteuid())
    if directory:
        _check(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700)
    else:
        _check(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1)
    return info


class _Stage:
    """Only the recorded new identities can participate in publication or unwind."""

    def __init__(self, path, parent, fd):
        self.path = path
        self.parent = parent
        self.parent_fd = fd
        self.files = {}
        self.journal = None

    def bind(self, stack):
        private = _private(os.stat(self.path.name, dir_fd=self.parent_fd, follow_symlinks=False), True)
        _check(os.path.samestat(self.identity, private))
        self.anchor = stack.enter_context(open_directory(None, self.path, retain_ancestors=True))
        self.fd = self.anchor.fd
        self.check()

    def note(self):
        """The identity of the folder that was just made, before anything else can fail."""
        made = os.stat(self.path.name, dir_fd=self.parent_fd, follow_symlinks=False)
        _check(stat.S_ISDIR(made.st_mode) and made.st_uid == os.geteuid())
        self.identity = made
        return stat.S_IMODE(made.st_mode)

    def unbound(self):
        """Prove that the name still means the folder that was made, although it was never opened."""
        _parent_check(self.path.parent, self.parent, self.parent_fd)
        current = os.stat(self.path.name, dir_fd=self.parent_fd, follow_symlinks=False)
        _check(os.path.samestat(self.identity, current))

    def directory(self):
        _parent_check(self.path.parent, self.parent, self.parent_fd)
        self.anchor.check()
        _check(os.path.samestat(self.identity, _private(os.fstat(self.fd), True)))
        _verify_name(self.path, self.fd)

    def leaf(self, name):
        return _private(os.stat(name, dir_fd=self.fd, follow_symlinks=False))

    def check(self, *, active=False):
        self.directory()
        seen = set()
        with os.scandir(self.fd) as entries:
            for entry in entries:
                name = entry.name
                if active and name == _JOURNAL:
                    current = self.leaf(name)
                    if self.journal is not None:
                        _check(os.path.samestat(self.journal, current))
                    self.journal = current
                else:
                    _check(name in self.files and os.path.samestat(self.files[name], self.leaf(name)))
                    seen.add(name)
        _check(seen == self.files.keys())

    def publish(self, name, raw):
        self.check()
        leaf = ConfinedFile(self.fd, name)
        try:
            leaf.publish_bytes(raw, mode=0o600, replace=False)
        except ConfinedFileError as error:
            if error.reason == "durability":
                # The final directory flush may have failed after exclusive link.
                try:
                    self.remember(name, raw)
                except FileNotFoundError:
                    pass
            raise
        self.remember(name, raw)

    def remember(self, name, raw):
        info = self.leaf(name)
        actual, opened = ConfinedFile(self.fd, name).read_checked(
            MAX_RECORD_BYTES, owner_uid=os.geteuid(), expected=info)
        _check(actual == raw)
        self.files[name] = opened

    def published(self, root, stack):
        self.path = root
        self.anchor = stack.enter_context(open_directory(None, root, retain_ancestors=True))
        self.fd = self.anchor.fd
        self.check()


@contextmanager
def _database(stage, *, readonly=False):
    """One explicit transaction. Only the private writer may have a rollback journal."""
    mode = "ro" if readonly else "rw"
    uri = (stage.path / _DB).as_uri() + "?mode=" + mode
    stage.check()
    with closing(sqlite3.connect(uri, uri=True, timeout=1, isolation_level=None)) as db:
        try:
            stage.check()
            if not readonly:
                db.execute("PRAGMA synchronous=FULL")
                stage.check()
            db.execute("BEGIN" if readonly else "BEGIN IMMEDIATE")
            stage.check(active=not readonly)
            yield db
            stage.check(active=not readonly)
            db.commit()
        finally:
            if db.in_transaction:
                db.rollback()
    stage.check()


def _populate(stage, cfg, raw):
    stage.publish(_CONFIG, raw)
    stage.publish(_DB, b"")
    control = (SCHEMA, digest(cfg), 1, 0, "{}")
    with _database(stage) as db:
        for statement in CREATE_TABLES:
            stage.check(active=True)
            db.execute(statement)
        stage.check(active=True)
        db.execute("INSERT INTO control VALUES (?, ?, ?, ?, ?)", control)
        # Compare in SQLite so even a mismatched field need not be fetched into Python.
        for statement in CREATE_TABLES:
            stage.check(active=True)
            if db.execute("SELECT count(*) FROM sqlite_master WHERE sql=?", (statement,)).fetchone() != (1,):
                raise WatchRefusal("unsupported_schema")
        stage.check(active=True)
        counts = db.execute(
            "SELECT (SELECT count(*) FROM sqlite_master WHERE sql IS NOT NULL), "
            "(SELECT count(*) FROM control), (SELECT count(*) FROM attempts), (SELECT count(*) FROM history), "
            "(SELECT count(*) FROM control WHERE schema=? AND config_sha256=? AND generation=? "
            "AND iterations=? AND holds=?)", control).fetchone()
        if counts != (3, 1, 0, 0, 1):
            raise WatchRefusal("invalid_config")
        actual, _ = ConfinedFile(stage.fd, _CONFIG).read_checked(
            MAX_RECORD_BYTES, owner_uid=os.geteuid(), expected=stage.files[_CONFIG])
        with _boundary("invalid_config"):
            if actual != raw or strict_json(actual, limit=MAX_RECORD_BYTES) != cfg:
                raise WatchRefusal("invalid_config")


def _refusal(error):
    if isinstance(error, WatchRefusal):
        return error
    if isinstance(error, TeamStateRefusal):
        return WatchRefusal(error.reason if error.reason in ("busy", "unsupported_platform") else "unsafe_path")
    if isinstance(error, ConfinedFileError):
        if error.reason == "unsupported":
            return WatchRefusal("unsupported_platform")
        if error.reason not in ("io", "durability"):
            return WatchRefusal("unsafe_path")
    return WatchRefusal("database_error" if isinstance(error, sqlite3.Error) else "io")


def initialize(root, lifecycle_root, watch_id, *, mailbox, evidence_only=False):
    """Publish only a complete, validated store; never recover by adopting a sibling."""
    _arguments((root, lifecycle_root), mailbox, True, evidence_only)
    with _boundary("invalid_input"):
        matching(watch_id, SLUG, "watch id")
    root, lifecycle_root = _path(root), _path(lifecycle_root)
    cfg = dict(schema=SCHEMA, lifecycle_root=str(lifecycle_root), watch_id=watch_id, evidence_only=True)
    raw = config_bytes(cfg)
    uncertain = False
    try:
        with _locked_parent(root.parent) as (parent, fd), ExitStack() as stack:
            _absent(fd, root.name)
            result = initial(cfg, sample(lifecycle_root, mailbox))
            name = ".watch-" + uuid.uuid4().hex
            _check(name != root.name)
            stage = _Stage(root.parent / name, parent, fd)
            _parent_check(root.parent, parent, fd)
            try:
                os.mkdir(name, 0o700, dir_fd=fd)
            except FileExistsError:
                # Exclusive creation lost. This sibling is not ours.
                raise WatchRefusal("io") from None
            except OSError:
                uncertain = True
                _absent(fd, name)
                uncertain = False
                raise
            uncertain = True
            mode = stage.note()
            try:
                if mode != 0o700:
                    # The umask can take away the owner's own bits. The locked private parent holds only our names.
                    os.chmod(name, 0o700, dir_fd=fd)
                stage.bind(stack)
            except _FAILURES:
                # It is empty, and rmdir takes nothing else.
                stage.unbound()
                os.rmdir(name, dir_fd=fd)
                os.fsync(fd)
                uncertain = False
                raise
            try:
                _populate(stage, cfg, raw)
                os.fsync(stage.fd)
                stage.check()
                _absent(fd, root.name)
                os.rename(name, root.name, src_dir_fd=fd, dst_dir_fd=fd)
            except _FAILURES:
                # If rename took effect, the old name fails proof. Never touch the target.
                stage.check()
                for leaf in tuple(stage.files):
                    stage.check()
                    os.unlink(leaf, dir_fd=stage.fd)
                    del stage.files[leaf]
                stage.check()
                os.rmdir(name, dir_fd=fd)
                os.fsync(fd)
                _parent_check(root.parent, parent, fd)
                uncertain = False
                raise
            os.fsync(fd)
            stage.published(root, stack)
        return result
    except _FAILURES as error:
        if uncertain:
            return hold("store_uncertain")
        raise _refusal(error) from None
