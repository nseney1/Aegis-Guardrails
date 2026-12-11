"""One whole-tree test recipe shared by recorded checks and commit replay.

A global user command takes precedence and runs once. Automatic language runs
retain independent evidence: one passing suite cannot certify another language.
"""
from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import stat
import time
from typing import Any

from aegis_core import rule_inventory, testexec
from aegis_core.diagnostic_messages import receipt_value
from aegis_core.lane_ast import pytest_settings
from aegis_core.primitives import real_path
from aegis_core.rule_inventory import RuleInventoryError, read_rule_file
from aegis_core.testplans import rebase_snapshot_arguments

_ERRORS = ('build_errors', 'collection_errors', 'incomplete_errors', 'conflict_errors', 'mapping_errors')
_NATIVE = frozenset(('.go', '.rs', '.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs'))
_PYTEST_CONFIG = frozenset(('pytest.ini', '.pytest.ini', 'pytest.toml', '.pytest.toml',
                           'pyproject.toml', 'tox.ini', 'setup.cfg'))


@dataclass(frozen=True)
class SnapshotTests(testexec.TestsRun):
    """Compatible aggregate counts with the complete per-language results attached."""
    languages: tuple[dict[str, Any], ...] = ()

    @property
    def evidence(self) -> bool:
        return super().evidence and bool(self.languages) and all(row['evidence'] for row in self.languages)

    def as_dict(self) -> dict[str, Any]:
        return {**super().as_dict(), 'languages': list(self.languages)}


def _python(workspace, snapshot, scratch, command, timeout, *, deadline=None):
    logical = None
    try:
        scratch.mkdir()
        junit, home, tmp = scratch / 'junit.xml', scratch / 'home', scratch / 'tmp'
        home.mkdir(mode=0o700)
        tmp.mkdir(mode=0o700)
        argv, logical = testexec.plan_command(command, junit)
        argv = rebase_snapshot_arguments(argv, workspace, snapshot)
        if deadline is not None:
            timeout = deadline - time.monotonic()
        if timeout > 0:
            return testexec.run_tests(argv, snapshot, testexec.hermetic_env(home, tmp), timeout, junit,
                                      scratch / 'output.txt'), logical
    except (OSError, ValueError):
        if deadline is None or time.monotonic() < deadline:
            raise
    return testexec.TestsRun(exit=124, timed_out=True, complete=False), logical or list(testexec.DEFAULT_COMMAND)


class _InventoryRefusal(ValueError):
    def __init__(self, reason, file):
        name = receipt_value(file, limit=240, identifier=True) or '.'
        super().__init__(f'snapshot test inventory {reason}: {name}')


def _inventory_stat(path, file, parent=None, *, reason='cannot inspect'):
    try:
        info = path.lstat() if parent is None else os.stat(path.name, dir_fd=parent, follow_symlinks=False)
    except (OSError, ValueError):
        raise _InventoryRefusal(reason, file) from None
    if (stat.S_ISLNK(info.st_mode)
            or getattr(info, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0)):
        raise _InventoryRefusal('refuses symbolic links', file)
    return info


def _same_directory(expected, current):
    return (stat.S_ISDIR(current.st_mode) and os.path.samestat(expected, current)
            and (expected.st_mtime_ns, expected.st_ctime_ns) == (current.st_mtime_ns, current.st_ctime_ns))


def _validated_snapshot_root(snapshot):
    raw = _inventory_stat(snapshot, '.', reason='cannot list')
    if not stat.S_ISDIR(raw.st_mode):
        raise _InventoryRefusal('cannot list', '.')
    try:
        if os.name == 'nt':
            # Win32 can collapse a parent component before looking up its prefix.
            parts = snapshot.parts
            for index, component in enumerate(parts):
                if index and component == '..' and not Path(*parts[:index]).is_dir():
                    raise _InventoryRefusal('cannot list', '.')
        root = Path(real_path(snapshot))
    except (OSError, ValueError):
        raise _InventoryRefusal('cannot list', '.') from None
    resolved = _inventory_stat(root, '.', reason='cannot list')
    if not stat.S_ISDIR(resolved.st_mode) or not os.path.samestat(raw, resolved):
        raise _InventoryRefusal('cannot list', '.')
    return root


def _inventory_directory(path, file, expected, parent, anchored):
    try:
        with ExitStack() as owned:
            fd = None
            if anchored:
                spelling = path if parent is None else path.name
                fd = os.open(spelling, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                owned.callback(os.close, fd)
                current = os.fstat(fd)
            else:
                current = _inventory_stat(path, file, reason='cannot list')
            if not _same_directory(expected, current):
                raise _InventoryRefusal('cannot list', file)
            with os.scandir(path if fd is None else fd) as entries:
                # Match Path ordering, including its case-insensitive ordering on Windows.
                names = iter(sorted(Path(entry.name) for entry in entries))
            return path, file, expected, fd, names, owned.pop_all()
    except OSError:
        raise _InventoryRefusal('cannot list', file) from None


def _inventory_paths(root):
    anchored = rule_inventory.descriptor_supported() and os.scandir in os.supports_fd
    info = _inventory_stat(root, '.', reason='cannot list')
    if not stat.S_ISDIR(info.st_mode):
        raise _InventoryRefusal('cannot list', '.')
    pending = [_inventory_directory(root, '.', info, None, anchored)]
    files = []
    try:
        while pending:
            path, file, expected, fd, names, owner = pending[-1]
            name = next(names, None)
            if name is None:
                parent = pending[-2][3] if len(pending) > 1 else None
                if not _same_directory(expected, _inventory_stat(path, file, parent, reason='cannot list')):
                    raise _InventoryRefusal('cannot list', file)
                pending.pop()
                owner.close()
                continue
            child = path / name
            relative = child.relative_to(root).as_posix()
            info = _inventory_stat(child, relative, fd)
            if stat.S_ISDIR(info.st_mode):
                pending.append(_inventory_directory(child, relative, info, fd, anchored))
            elif stat.S_ISREG(info.st_mode):
                files.append(child)
    except OSError:
        raise _InventoryRefusal('cannot list', file) from None
    finally:
        # Attempt every remaining close if a scan fails partway down the tree.
        try:
            with ExitStack() as cleanup:
                for *_, owner in pending:
                    cleanup.callback(owner.close)
        except OSError:
            raise _InventoryRefusal('cannot list', file) from None
    return files


def _has_pytest_settings(snapshot, path):
    try:
        # The existing inventory reader checks the byte cap on the file and bounds
        # growth before decoding. It uses the snapshot as the trusted read root.
        data = read_rule_file(path, root=snapshot)
        return pytest_settings(path.name, data) is not None
    except (OSError, RuleInventoryError, ValueError):
        raise _InventoryRefusal('cannot read', path.relative_to(snapshot).as_posix()) from None


def _inventory(snapshot):
    groups, python = {}, False
    for path in _inventory_paths(snapshot):
        file = path.relative_to(snapshot).as_posix()
        python |= path.suffix == '.py' or (path.name in _PYTEST_CONFIG and _has_pytest_settings(snapshot, path))
        if path.suffix in _NATIVE:
            from aegis_core.verification.regression_identity import test_language

            language = test_language(file)
            if language is not None:
                groups.setdefault(language, []).append(file)
    return groups, python


def _native_row(selection, outcome):
    errors = {field: sorted(getattr(outcome, field)) for field in _ERRORS}
    passed, failed, skipped = (getattr(outcome, field) for field in ('passed_ids', 'failed_ids', 'skipped_ids'))
    reasons = [reason for field in _ERRORS for reason in errors[field]]
    reason = (selection.plan.reason or ('timeout' if outcome.timed_out else '') or
              (reasons[0] if reasons else 'failed_tests' if failed else 'ok' if outcome.evidence else 'no_tests_passed'))
    return {'language': outcome.language, 'witness': outcome.witness, 'exit': outcome.exit_code,
            'exit_code': outcome.exit_code, 'timed_out': outcome.timed_out,
            'collected': len(passed | failed | skipped), 'passed': len(passed), 'failed': len(failed),
            'skipped': len(skipped), 'deselected': 0, 'complete': not reasons and not outcome.timed_out,
            'evidence': outcome.evidence, 'reason': reason, 'detail': selection.plan.detail,
            'files': list(selection.plan.files), **errors,
            **{field: [list(identity) for identity in sorted(getattr(outcome, field))]
               for field in ('passed_ids', 'failed_ids', 'skipped_ids')}}


def _recipe(workspace, selection):
    from aegis_core.testplans import language_settings

    plan = selection.plan
    try:
        settings = language_settings(workspace, plan.language)
        command = list(settings.command) if settings.command is not None else 'default'
        timeout = settings.timeout_s
    except ValueError as error:
        command, timeout = {'invalid_settings': str(error)}, None
    return {'language': plan.language, 'command': command, 'timeout_s': timeout, 'files': list(plan.files),
            'mode': 'all-selected-packages' if plan.language == 'go' and command == 'default' else 'selected-files',
            'go_tests': [(item.file, item.package, item.name) for item in plan.go_tests],
            'rust_targets': sorted({(target.package, target.target_kind, target.target_name)
                                    for _, targets in plan.rust_targets for target in targets}),
            'owners': selection.owners}


def _aggregate(rows, duration, pytest_missing):
    identities = [{key: row[key] for key in ('language', 'nodeid_digest', 'passed_ids', 'failed_ids', 'skipped_ids')
                   if key in row} for row in rows]
    digest = hashlib.sha256(json.dumps(identities, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    exit_code = next((row['exit'] for row in rows if row['exit']), 0)
    if not all(row['evidence'] for row in rows) and not exit_code:
        exit_code = 1
    counts = {key: sum(row[key] for row in rows) for key in ('collected', 'passed', 'failed', 'skipped', 'deselected')}
    return SnapshotTests(exit=exit_code, timed_out=any(row['timed_out'] for row in rows), **counts,
                         nodeid_digest=digest, duration_s=duration, pytest_missing=pytest_missing,
                         complete=all(row['complete'] for row in rows), languages=tuple(rows))


def _refused(started, recipe, *, reason=None):
    refused = testexec.TestsRun(exit=2, complete=False)
    row = {'language': 'global', 'witness': 'aegis', **refused.as_dict(),
           'evidence': False, 'reason': reason or recipe}
    return _aggregate([row], time.monotonic() - started, False), [recipe]


def run_snapshot_tests(workspace: Path, snapshot: Path, scratch: Path, *, timeout: float | None = None):
    """Run a global wrapper or all supported test languages under one aggregate deadline.

    Returned logical commands identify the same recipe across scratch roots and
    resolved runtime paths; record and trailer replay both use this entry point.
    """
    started = time.monotonic()
    limit = testexec.DEFAULT_TIMEOUT_S if timeout is None else timeout
    deadline = started + limit
    try:
        command = testexec.user_test_command(workspace)
    except ValueError:
        return _refused(started, 'invalid tests.command')
    if command is not None:
        return _python(workspace, snapshot, scratch / 'wrapper', command, limit)
    try:
        root = _validated_snapshot_root(snapshot)
        groups, python = _inventory(root)
    except _InventoryRefusal as error:
        return _refused(started, 'snapshot test inventory refused', reason=str(error))
    if not groups:
        return _python(workspace, root, scratch / 'python', None, limit)
    rows, recipes, pytest_missing = [], [], False
    if python:
        run, logical = _python(workspace, root, scratch / 'python', None, limit, deadline=deadline)
        # Only actual complete discovery can establish that Python has no suite.
        # An empty run supplies no passing evidence; missing pytest or a bad report still fails.
        empty = (run.exit == 5 and run.complete and not run.timed_out and
                 not any((run.collected, run.passed, run.failed, run.skipped, run.deselected)))
        if not empty:
            row = {'language': 'python', 'witness': 'aegis', **run.as_dict(), 'evidence': run.evidence,
                   'reason': 'ok' if run.evidence else 'incomplete_report' if not run.complete else 'failed_tests'}
            if run.timed_out:
                row['incomplete_errors'] = ['deadline_exceeded']
            rows.append(row)
        recipes.append({'language': 'python', 'command': logical})
        pytest_missing = run.pytest_missing
    from aegis_core.verification.language_tests import run_language_snapshot
    from aegis_core.verification.regression_identity import prepare_native_selection

    for language, files in sorted(groups.items()):
        selection = prepare_native_selection(workspace, root, language, files,
                                             scratch=scratch / (language + '-selection'), deadline=deadline)
        if language == 'go' and selection.plan.available and _recipe(workspace, selection)['command'] == 'default':
            command = list(selection.plan.command)
            index = command.index('-run')
            del command[index:index + 2]
            selection = replace(selection, plan=replace(selection.plan, command=tuple(command)))
        outcome = run_language_snapshot(selection.plan, root, workspace, scratch / (language + '-run'),
                                        deadline=deadline)
        rows.append(_native_row(selection, outcome))
        recipes.append(_recipe(workspace, selection))
    logical = ['aegis-snapshot-tests-v1', json.dumps(recipes, sort_keys=True, separators=(',', ':'))]
    return _aggregate(rows, time.monotonic() - started, pytest_missing), logical
