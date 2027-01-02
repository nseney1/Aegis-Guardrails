# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Export one exact tree into caller-owned private storage."""
import os
import time
from uuid import uuid4

from aegis_core import gitsafe, team_git, team_jobs_source
from aegis_core.diagnostic_messages import receipt_value
from aegis_core.team_jobs_source import JobSource, JobSourceRefusal

__all__ = ("copy_exact", "ExactCopyRefusal", "MAX_WORKTREE_BYTES")

MAX_WORKTREE_BYTES = team_git.MAX_SNAPSHOT_BYTES
_OBJECT_KEYS = ("GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES")
_REMOVE = "Remove nested repositories, submodules and special files from the worktree, or ignore them."
_ACTIONS = {
    "commit_missing": "Name a commit that exists in this repository.",
    "unsafe_link": "Remove this link, or let it point to a place inside the worktree by a relative path.",
    "tree_changed": "Read the tree again; the files changed after the run was asked for.",
    "export_io": "Free disk space, or give your account the right to write in this folder, then retry.",
    "size_limit": (
        "Ignore files that are not part of the project, or test a commit instead of the worktree. "
        "A worktree may have 10,000 files, 16 MiB for one file and 128 MiB for all together."),
    "unsafe_path": _REMOVE,
    "unsupported_file": _REMOVE,
    "worktree_changed": "Files changed while Aegis copied them. Let the work in this worktree rest, then retry.",
    "path_unreadable": (
        "Give your account the right to read all files of the worktree, or ignore the file, then retry."),
    "conversion_unavailable": (
        "Aegis cannot apply a configured content filter, for example for large files, or the index "
        "of this worktree is split into two files. Test a commit instead of the worktree."),
    "git_failed": "Free disk space or repair the Git repository, then retry.",
}


class ExactCopyRefusal(ValueError):
    """A stable reason and recovery step, with an optional display-safe location."""

    def __init__(self, reason, *, action=None, place=None):
        self.reason = reason
        self.next_action = action or _ACTIONS.get(reason, _ACTIONS["git_failed"])
        self.place = receipt_value(os.fsdecode(place), limit=256) if type(place) in (str, bytes) else None
        super().__init__(reason)


def _check_tree(actual, expected):
    if expected is not None and actual != expected:
        raise ExactCopyRefusal("tree_changed")


def _head(checkout, work, program):
    with gitsafe.custody(scratch=work, env=team_git.object_read_env(), replace_env=True,
                         program=program, stdout_limit=256):
        return gitsafe.head_commit(checkout)


def _from_worktree(checkout, work, program, expected):
    base = _head(checkout, work, program)
    if base is None:
        raise ExactCopyRefusal("commit_missing")
    scratch = work / "git"
    scratch.mkdir(mode=0o700)
    (scratch / "objects").mkdir(mode=0o700)
    with team_git.GitStore(checkout, scratch) as store:
        actual = team_git.snapshot_tree(store)
        # Only a base that is still HEAD belongs to these files: a reset moves both.
        if _head(checkout, work, program) != base:
            raise ExactCopyRefusal("worktree_changed")
        _check_tree(actual, expected)
        identity = team_git.CommitIdentity("Aegis", "aegis@example.invalid", "%d +0000" % time.time())
        exported = team_git.commit_tested(store, actual, base, "Private snapshot " + str(uuid4()), identity)
        return base, actual, exported, {key: store.env[key] for key in _OBJECT_KEYS}


def _from_commit(checkout, work, program, commit, expected):
    if type(commit) is not str:
        raise ExactCopyRefusal("commit_missing")
    try:
        team_git.validate_oid(commit)
    except team_git.GitRefusal:
        raise ExactCopyRefusal("commit_missing", place=commit) from None

    env = team_git.object_read_env()
    with gitsafe.custody(scratch=work, env=env, replace_env=True, program=program,
                         stdout_limit=len(commit) + 33):
        try:
            length = gitsafe.blob_sizes(checkout, [commit], kind="commit").get(commit)
        except gitsafe.GitError as error:
            # A SHA-256 object selected by a 40-digit prefix can overrun a SHA-1 header.
            if error.code not in ("ERR_AEGIS", "object_missing", "git_output_limit"):
                raise
            length = None
    if length is None:
        raise ExactCopyRefusal("commit_missing", place=commit)

    limit = len(commit) + len("commit") + len(str(length)) + length + 4
    reading = False
    try:
        with gitsafe.custody(scratch=work, env=env, replace_env=True, program=program, stdout_limit=limit):
            reading = True
            data = gitsafe.read_blobs(checkout, [commit], kind="commit").get(commit)
    except gitsafe.GitError as error:
        if not reading and error.code == "invalid_custody":
            raise ExactCopyRefusal("git_output_limit") from None
        if reading and error.code in ("ERR_AEGIS", "object_mismatch", "object_incomplete", "git_output_limit"):
            raise ExactCopyRefusal("invalid_object") from None
        raise
    if type(data) is not bytes or len(data) != length:
        raise ExactCopyRefusal("invalid_object")
    end = 5 + len(commit)
    if not data.startswith(b"tree ") or data[end:end + 1] != b"\n":
        raise ExactCopyRefusal("git_protocol")
    try:
        actual = team_git.validate_oid(data[5:end].decode("ascii"))
    except (UnicodeError, team_git.GitRefusal):
        raise ExactCopyRefusal("git_protocol") from None
    _check_tree(actual, expected)
    return commit, actual, commit, {}


def _read_git(checkout, argv, env, *, timeout, limit, stdin):
    result = gitsafe.run(argv, checkout, timeout=timeout, stdin=stdin)
    return result.returncode, result.stdout


def copy_exact(checkout, work, *, commit=None, tree=None, git_stub=False) -> dict:
    """Copy into work/source. The caller owns both trusted roots and all cleanup."""
    try:
        if not team_jobs_source.descriptor_supported():
            raise JobSourceRefusal("unsupported_platform")
        with gitsafe.custody(scratch=work, env=team_git.object_read_env(), replace_env=True, stdout_limit=256):
            probe = gitsafe.run(team_git.object_read_argv("version"), checkout)
        if probe.returncode:
            raise ExactCopyRefusal("git_failed")
        program = probe.args[0]
        if commit is None:
            base, actual, exported, objects = _from_worktree(checkout, work, program, tree)
        else:
            base, actual, exported, objects = _from_commit(checkout, work, program, commit, tree)

        def environment(overrides=None, *, inherit_config=False):
            env = team_git.object_read_env(overrides, inherit_config=inherit_config)
            env.update(objects)
            return env

        reader = JobSource(run=_read_git, object_read_argv=team_git.object_read_argv,
                           object_read_env=environment, child_environment=lambda env, _host: env,
                           program=program)
        record = reader.export_commit(checkout, exported, actual, work / "source", git_stub)
        return {"kind": "worktree" if commit is None else "commit", "base": base, "tree": actual,
                "entries": record["entries"], "bytes": record["bytes"]}
    except JobSourceRefusal as error:
        action = None if error.reason in ("unsafe_link", "export_io") else error.next_action
        raise ExactCopyRefusal(error.reason, action=action, place=error.path) from None
    except gitsafe.GitError as error:
        reason = "git_failed" if error.code == "ERR_AEGIS" else error.code
        raise ExactCopyRefusal(reason, action=getattr(error, "next_action", None)) from None
    except OSError:
        raise ExactCopyRefusal("export_io") from None
