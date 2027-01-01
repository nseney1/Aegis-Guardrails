"""Insight keys and the user-scope log: the link key, session hashes, the workspace id, row I/O.

The leaf of the package: capture, review and recurrence import it, it imports none of them.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from pathlib import Path
import secrets
import stat
from typing import Any, Dict, List, Optional, Sequence, Tuple

from aegis_core import gitsafe, storage
from aegis_core.errors import PathTraversalError
from aegis_core.primitives import real_key
from aegis_core.storage import append_jsonl, read_jsonl, workspace_relative
from aegis_core.workspace.binding import bounded_walk_up, git_discovery_paths
from aegis_core.workspace.layout import UserLayout

__all__ = [
    "KEY_SIZE",
    "SUPPORTED_INSIGHT_HOSTS",
    "create_link_key",
    "insight_workspace_id",
    "insights_path",
    "read_insight_rows",
    "read_link_key",
    "session_hs",
]

KEY_SIZE = 32
INSIGHT_SCHEMA_VERSION = 1
_HS_DOMAIN = b"aegis-hs/v1"
COUNTABLE_LEVELS = frozenset({"H", "cli", "W2"})
SUPPORTED_INSIGHT_HOSTS = ("claude-code", "codex-cli")
_O_FLAGS = getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)


def _user_layout(home: Optional[Path] = None) -> Optional[UserLayout]:
    if home is not None:
        return UserLayout(Path(home))
    return UserLayout.current()


def _lstat_or_none(path: Path) -> Optional[os.stat_result]:
    try:
        return os.lstat(path)
    except OSError:
        return None


def _ensure_private_dir(directory: Path) -> None:
    """``directory`` (made with its parents if missing) at 0o700. POSIX sets the mode through a
    descriptor opened without following a link, so a link swapped in is refused, never chmodded."""
    try:
        directory.mkdir(parents=True, mode=0o700)
    except FileExistsError:
        pass
    invalid = PathTraversalError(f"refusing to use {directory}: invalid directory", path=str(directory))
    if os.name != "posix":  # no directory descriptor and no POSIX bits: the lstat check is the guard
        st = _lstat_or_none(directory)
        if st is None or stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise invalid
        return
    try:
        fd = os.open(str(directory), os.O_RDONLY | _O_FLAGS | getattr(os, "O_DIRECTORY", 0))
    except OSError as exc:
        if os.path.islink(directory) or not os.path.isdir(directory):
            raise invalid from exc
        raise
    try:
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            raise invalid
        try:
            os.fchmod(fd, 0o700)
        except OSError:  # another user's directory: left as it is, as chmod by name did
            pass
    finally:
        os.close(fd)


def create_link_key(home: Optional[Path] = None) -> Tuple[Path, bool]:
    layout = _user_layout(home)
    if layout is None:
        raise OSError("cannot resolve home directory for link.key")
    _ensure_private_dir(layout.aegis_dir)
    key_path = layout.aegis_dir / "link.key"
    if storage.create_private_file(key_path, secrets.token_bytes(KEY_SIZE)):
        return key_path, True
    try:
        fd = os.open(str(key_path), os.O_RDONLY | _O_FLAGS | getattr(os, "O_NONBLOCK", 0))
    except OSError as exc:
        if os.path.islink(key_path):  # swapped in since create_private_file looked
            raise PathTraversalError(f"refusing to use {key_path}: it is a symlink", path=str(key_path)) from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PathTraversalError(f"refusing to use {key_path}: it is not a regular file", path=str(key_path))
        if st.st_size != KEY_SIZE:
            raise ValueError(f"corrupt {key_path}: expected {KEY_SIZE} bytes, found {st.st_size}")
        if hasattr(os, "fchmod"):
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
    finally:
        os.close(fd)
    return key_path, False


def read_link_key(home: Optional[Path] = None) -> Optional[bytes]:
    layout = _user_layout(home)
    st = _lstat_or_none(layout.aegis_dir / "link.key") if layout else None
    if not layout or not st or stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return None
    try:
        fd = os.open(str(layout.aegis_dir / "link.key"), os.O_RDONLY | _O_FLAGS)
        try:
            fh = os.fdopen(fd, "rb")
        except OSError:
            os.close(fd)
            raise
        with fh:
            data = fh.read(KEY_SIZE + 1) if stat.S_ISREG(os.fstat(fd).st_mode) else b""
    except OSError:
        return None
    return data if len(data) == KEY_SIZE else None


def session_hs(host: str, value: str, link_key: Optional[bytes] = None, *, home: Optional[Path] = None) -> Optional[str]:
    if not isinstance(host, str) or not host.strip() or not isinstance(value, str):
        return None
    clean = value.strip()
    if not (1 <= len(clean) <= 128) or not all(0x20 <= ord(ch) <= 0x7E for ch in clean):
        return None
    key = link_key if link_key is not None else read_link_key(home)
    if key is None or len(key) != KEY_SIZE:
        return None
    payload = _HS_DOMAIN + b"\x00" + host.encode("utf-8") + b"\x00" + clean.encode("ascii")
    return hmac.new(key, payload, hashlib.sha256).hexdigest()[:32]


def _ensure_hs(host: str, session: Optional[str], home: Optional[Path] = None) -> Optional[str]:
    if not isinstance(session, str) or not session.strip():
        return None
    key = read_link_key(home)
    if key is None:
        try:
            create_link_key(home)
            key = read_link_key(home)
        except (OSError, ValueError, PathTraversalError):
            return None
    return session_hs(host, session, key, home=home)


def _entry_generation(info: os.stat_result) -> Tuple[int, ...]:
    # Git writes into its directory all the time; that changes times and size, never the place.
    place = info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)
    return place if stat.S_ISDIR(info.st_mode) else (*place, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _leads_to(dot_git: Path, entry: os.stat_result) -> Optional[os.stat_result]:
    """What a ``.git`` entry stands for: itself, or the target of a link or a Windows junction."""
    if not (stat.S_ISLNK(entry.st_mode) or getattr(entry, "st_reparse_tag", 0)):
        return entry
    try:
        return os.stat(dot_git)
    except OSError:
        return None


def _require_first_look(dot_git: Path, entry: os.stat_result, target: Optional[os.stat_result],
                        located: Optional[Path] = None) -> None:
    """Refuse when the entry, or what it leads to, is no longer what the walk found first.

    An entry that took its place could name an outer repository. ``located`` is the resolved
    path of a directory and must be that directory. ``os.stat`` opens nothing, so a pipe left
    in the place cannot block.
    """
    try:
        if (target is not None and _entry_generation(os.stat(dot_git)) == _entry_generation(target)
                and (located is None or stat.S_ISDIR(target.st_mode)
                     and os.path.samestat(os.lstat(located), target))
                and _entry_generation(os.lstat(dot_git)) == _entry_generation(entry)):
            return
    except OSError:
        pass
    raise gitsafe.GitError("Git metadata path is unavailable.", code="git_path_unavailable",
                           git_path_source="gitfile")


def _names_a_parent(top: Optional[Path], stopped: Path) -> bool:
    """True when Git's toplevel is strictly above the directory where discovery stopped."""
    if top is None:
        return False
    try:
        found = Path(os.path.realpath(top))
        here = Path(os.path.realpath(stopped))
    except (OSError, RuntimeError, ValueError):
        return False
    return found in here.parents


def _fast_git_common_and_top(root: Path) -> Optional[Tuple[Optional[Path], Path]]:
    """Common dir and work tree, or ``(None, stopped)`` when a marker ends the walk.

    ``None`` means no marker was found. A stopped walk must not take a repository
    above ``stopped``; the caller asks Git and refuses that answer.
    """
    cur = Path(os.path.realpath(root))
    for cand in git_discovery_paths(cur):
        dot_git = cand / ".git"
        st = _lstat_or_none(dot_git)
        if not st:
            continue
        target = _leads_to(dot_git, st)
        if stat.S_ISDIR(st.st_mode):
            located = Path(os.path.realpath(dot_git))
            _require_first_look(dot_git, st, target, located)
            return located, cand
        linked = stat.S_ISLNK(st.st_mode)
        if stat.S_ISREG(st.st_mode) or linked:
            from aegis_core.git_path_codec import path_text, read_marker

            try:
                raw, parent = read_marker(dot_git, checkout=cand, missing_ok=linked, first_look=target)
            except gitsafe.GitError as exc:
                # Reached this directory but did not see a regular file: the entry
                # was replaced, or was never a file. Without descriptors the parent
                # stays unset, and Git is still asked for this same directory.
                if exc.marker_alias or (exc.marker_parent is not None and not exc.marker_file_seen):
                    raise
                return None, cand
            located = Path(os.path.realpath(dot_git)) if raw is None else None
            _require_first_look(dot_git, st, target, located)
            if located is not None:
                return located, cand
            if not raw.startswith(b"gitdir: "):
                return None, cand
            g_raw = path_text(raw, gitfile=True)
            gitdir = parent / g_raw
            try:
                common_raw, resolved_gitdir = read_marker(gitdir / "commondir", checkout=cand, missing_ok=True)
            except gitsafe.GitError as exc:
                if exc.marker_alias or not exc.marker_file_seen:
                    if exc.marker_parent is None:
                        # The walk could not reach the admin directory named by the gitfile.
                        exc.git_path_source = "gitfile"
                    raise
                return exc.marker_parent, cand
            if common_raw is not None:
                common_path = resolved_gitdir / path_text(common_raw, record=True)
                try:
                    return common_path.resolve(), cand
                except (OSError, RuntimeError, ValueError):
                    raise gitsafe.GitError("Git metadata path is unavailable.", code="git_path_unavailable",
                                           git_path_source="commondir") from None
            return resolved_gitdir, cand
        # An existing entry that is neither a directory, a regular file nor a
        # link is unavailable. Skipping it would adopt an outer repository.
        raise gitsafe.GitError("Git metadata path is unavailable.", code="git_path_unavailable",
                               git_path_source="gitfile")
    return None


def insight_workspace_id(workspace: Any) -> str:
    # The identity follows Git discovery, including the operator's ceiling environment.
    # Keyed to the governed root (the nearest .aegis inside the git boundary), so a hook
    # running in a subdirectory and `review` at the root share one file.
    root = Path(os.fspath(workspace)).resolve()
    root = bounded_walk_up(root) or root
    try:
        fast = _fast_git_common_and_top(root)
    except (OSError, RuntimeError, ValueError):
        raise gitsafe.GitError("Git metadata path is unavailable.", code="git_path_unavailable",
                               git_path_source="query") from None
    stopped = fast[1] if fast is not None and fast[0] is None else None
    if stopped is not None:
        fast = None
    if fast is not None:
        common, top = fast
        norm_root, norm_top = real_key(root), real_key(top)
        try:
            rel = os.path.relpath(norm_root, norm_top).replace(os.sep, "/") if norm_root and norm_top else "."
        except ValueError:
            rel = "."
        canon = f"{common.as_posix()}\x00{rel}"
    else:
        # One answer of Git serves all three questions. The marker can change between
        # two calls, and a later one would then name an outer repository.
        with gitsafe.memo():
            # Explicit layouts bypass ceilings, retaining ancestor validation.
            top_fb = gitsafe.toplevel(root)
            if top_fb is not None:
                try:
                    top_fb = top_fb.resolve()
                except (OSError, RuntimeError, ValueError):
                    top_fb = None
            explicit = "GIT_DIR" in os.environ or "GIT_WORK_TREE" in os.environ
            # The marker that stopped the walk owns this directory. Git may name that
            # directory, or no repository; an ancestor is the outer repository.
            if stopped is not None and not explicit and _names_a_parent(top_fb, stopped):
                raise gitsafe.GitError("Git metadata path is unavailable.", code="git_path_unavailable",
                                       git_path_source="gitfile")
            permitted = (top_fb is not None and (top_fb == root or top_fb in root.parents)
                         and (explicit or top_fb in git_discovery_paths(root)))
            c_fb = gitsafe.common_dir(root) if permitted else None
            r_fb = workspace_relative(root) if c_fb is not None else None
        if c_fb and r_fb:
            canon = f"{Path(os.path.realpath(c_fb)).as_posix()}\x00{r_fb}"
        else:
            canon = Path(os.path.realpath(root)).as_posix()
    return hashlib.sha256(canon.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def insights_path(workspace: Any, home: Optional[Path] = None) -> Path:
    layout = _user_layout(home)
    if layout is None:
        raise OSError("cannot resolve user home directory for insights storage")
    return layout.aegis_dir / "insights" / f"{insight_workspace_id(workspace)}.jsonl"


#: How long one insight append waits for the log's lock. The lock is held only for one
#: O_APPEND write and its fsync, but that lock is not fair: a busy writer (another session's
#: prompts, a parallel suite) can keep a poller out past file_lock's generic 5 s, and a
#: timeout drops the row (the prompt hook fails open). Rows are written only under the
#: lock, so none is torn; the bound stays under a host's 60 s default hook timeout.
INSIGHT_APPEND_LOCK_TIMEOUT_SECONDS = 30.0


def _append_user_insights(path: Path, rows: Sequence[Dict[str, Any]]) -> None:
    if not rows:
        return
    _ensure_private_dir(path.parent.parent)
    _ensure_private_dir(path.parent)
    with storage.file_lock(path.with_suffix(".lock"), timeout=INSIGHT_APPEND_LOCK_TIMEOUT_SECONDS):
        append_jsonl(path, list(rows), mode=0o600)  # the mode is set through the descriptor


def read_insight_rows(workspace: Any, home: Optional[Path] = None) -> List[Dict[str, Any]]:
    try:
        return list(read_jsonl(insights_path(workspace, home=home)).rows)
    except OSError:
        return []
