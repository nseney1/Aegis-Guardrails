"""aegis migrate: maintain an existing Aegis workspace (dry run by default).

The work is aegis_core.migrate; this module parses flags and prints the plan.
``--apply`` also tightens the repository's shared state (``<git common dir>/aegis``) to
directories 0700 and files 0600, whatever the umask made them; the report's ``state_modes``
counts what was looser, never naming it. The state directory and its lock may be created
before a refusal. Exit codes: 0 done (or nothing to do), 1 refused (no rule, config.json or .aegis/.gitignore was changed: an unconfined path,
the lock held by another process, files that changed between planning and applying, or
an unsupported workspace layout) or something was left unchanged (an unmapped type,
a destination conflict or an unreadable file), 2 usage error.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import stat
import sys
from typing import Any, Dict

from aegis_cli.base import AegisCommand, CommandCategory
from aegis_core.errors import WorkspaceNotFoundError
from aegis_core.guidance_grammar import clip_redacted
from aegis_core.guidance_projection import GuidanceProjectionError, MAX_GUIDANCE_CHARS, project_error_name
from aegis_core.workspace.discovery import has_retired_workspace_marker
from aegis_core.workspace.layout import WorkspaceLayout, is_aegis_workspace

__all__ = ["MigrateCommand", "MigrationLayoutRefused", "accepts_migration_workspace", "run_migrate"]

_UNSUPPORTED_WORKSPACE = "Error: not an Aegis workspace (missing .aegis/); run aegis init"
_INVALID_MARKER_ADVICE = "Move the invalid .aegis entry aside before initializing."


class MigrationLayoutRefused(WorkspaceNotFoundError):
    """Stop migration discovery at an unsupported workspace boundary."""

    def __init__(self, root: Path, *, invalid_marker: bool = False):
        super().__init__(root=root, invalid_marker=invalid_marker)


def _workspace_marker_mode(root: Path) -> int | None:
    try:
        return WorkspaceLayout(root).aegis_dir.lstat().st_mode
    except (FileNotFoundError, NotADirectoryError):
        return None


def accepts_migration_workspace(root: Path) -> bool:
    """Accept supported workspaces and stop the walk at an incompatible marker."""
    try:
        if is_aegis_workspace(root):
            return True
        marker_mode = _workspace_marker_mode(root)
    except OSError:
        raise MigrationLayoutRefused(root) from None
    if marker_mode is not None or has_retired_workspace_marker(root):
        raise MigrationLayoutRefused(root, invalid_marker=marker_mode is not None and stat.S_ISREG(marker_mode))
    return False


def _refuse_workspace(*, invalid_marker: bool = False) -> int:
    print(_UNSUPPORTED_WORKSPACE, file=sys.stderr)
    if invalid_marker:
        print(_INVALID_MARKER_ADVICE, file=sys.stderr)
    return 1


def _display_unreadable_path(path: str) -> str:
    if len(path) > MAX_GUIDANCE_CHARS:
        return GuidanceProjectionError.code
    canonical = "".join(char if char.isprintable() else " " for char in path)
    try:
        shown = project_error_name(canonical)
    except GuidanceProjectionError as error:
        return error.code
    return shown if len(shown) <= 1024 else clip_redacted(shown, 1021) + "..."


def _print_report(report: Dict[str, Any], applied: bool, backup: Any, tightened: bool) -> None:
    root = report["root"]
    if report["status"] == "refused":
        print(f"aegis migrate: {root}: refused: {report['refusal']}")
        return
    if report["status"] == "up_to_date":
        print(f"aegis migrate: {root} is already on the v4 layout; nothing to do.")
    elif applied:
        print(f"aegis migrate: migrated {root} (backup: {backup})")
    else:
        print(f"aegis migrate: {root} (dry run: nothing written; rerun with --apply)")
    for move in report["rules"]:
        print(f"  rule: {move['from']} -> {move['to']} (type {move['type']})")
    for strip in report["strip"]:
        print(f"  strip: {', '.join(strip['keys'])} from {strip['path']}")
    for entry in report["retype"]:
        print(f"  type: {entry['from']} -> {entry['to']} in {entry['path']}")
    for entry in report["unmapped"]:
        print(f"  ! unmapped type {entry['type']!r}: {entry['path']} left in place (no canonical type; not guessed)")
    for entry in report["conflicts"]:
        print(f"  ! {entry['to']} already exists: {entry['path']} left in place")
    for path in report["unreadable"]:
        print(f"  ! cannot read {_display_unreadable_path(path)}: left in place")
    for entry in report["skipped"]:
        print(f"  ! {entry['path']}: {entry['reason']}")
    for path in report["already_moved"]:
        print(f"  remove (already converted, backed up first): {path}")
    modes = report.get("state_modes")
    if modes and modes["looser"]:
        if tightened:
            print(f"  state modes: tightened {modes['fixed']} of {modes['looser']} loose entries "
                  f"in the shared state (0700 directories, 0600 files)")
        else:
            print(f"  state modes: {modes['looser']} entries in the shared state are looser than 0700/0600 "
                  "(--apply tightens them)")


def _state_modes(root: Path, tighten: bool) -> Any:
    """The shared state's mode counts (tightened when ``tighten``), or None when unreadable."""
    from aegis_core import storage
    from aegis_core.errors import AegisError

    try:
        return storage.shared_state_modes(root, fix=tighten).as_dict()
    except (AegisError, OSError):
        return None


def run_migrate(args: argparse.Namespace) -> int:
    """CLI handler for aegis migrate."""
    from aegis_core import migrate
    from aegis_core.errors import LockTimeoutError
    refusal = getattr(args, "_migration_layout_refusal", None)
    if refusal is not None:
        return _refuse_workspace(invalid_marker=refusal.invalid_marker)
    root = Path(getattr(args, "workspace", None) or getattr(args, "_project_root", None) or Path.cwd())
    if not root.is_dir():
        print("Error: workspace path does not exist", file=sys.stderr)
        return 2
    try:
        if not accepts_migration_workspace(root):
            return _refuse_workspace()
    except MigrationLayoutRefused as error:
        return _refuse_workspace(invalid_marker=error.invalid_marker)
    plan = migrate.plan(root)
    apply_it = bool(getattr(args, "apply", False))
    report = plan.to_dict()  # before applying: the report describes what was planned
    backup = None
    if apply_it and not plan.refusal:
        try:
            backup = migrate.apply(plan).backup
        except (migrate.MigrationRefused, LockTimeoutError) as exc:  # state/ and its lock may already exist
            report["status"], report["refusal"] = "refused", str(exc)
    if apply_it and report["status"] == "pending":
        report["status"] = "applied"
    # An up-to-date workspace has no backup but is still tightened, so this is not "applied".
    tighten = apply_it and report["status"] != "refused"
    report["state_modes"] = _state_modes(root, tighten=tighten)
    report["backup"] = str(backup) if backup else None
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2))
    else:
        _print_report(report, apply_it and backup is not None, backup, tighten)
    if report["status"] == "refused":
        return 1
    left_behind = report["unmapped"] or report["conflicts"] or report["unreadable"] or report["skipped"]
    return 1 if apply_it and left_behind else 0


class MigrateCommand(AegisCommand):
    """Maintain an existing Aegis workspace."""

    name = "migrate"
    aliases = ()
    category = CommandCategory.SETUP
    help = "Maintain an existing Aegis workspace (dry run unless --apply)"
    description = (
        "Plan maintenance for an existing .aegis workspace. Use --apply to normalize rule "
        "types and directories, remove derived keys from rule frontmatter, merge local worktree "
        "ledgers into the shared ledger, and tighten shared state permissions. Maintenance backs "
        "up affected workspace files under .aegis/state/migrate-backup-<time>/. "
        "Archive unsupported state outside the workspace before running maintenance."
    )

    def configure_parser(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--apply", action="store_true", help="Perform the migration (default: dry run)")
        parser.add_argument("--dry-run", action="store_true", help="Only report what would change (the default)")

    def workspace_refusal(self, args: argparse.Namespace, error: Exception) -> int | None:
        if isinstance(error, MigrationLayoutRefused):
            return _refuse_workspace(invalid_marker=error.invalid_marker)
        binding = getattr(error, "binding", None)
        if binding is not None and binding.reason == "pin_not_a_workspace":
            pin = dict(binding.details).get("pin")
            try:
                mode = _workspace_marker_mode(Path(os.path.expanduser(pin))) if pin else None
            except OSError:
                mode = None
            return _refuse_workspace(invalid_marker=mode is not None and stat.S_ISREG(mode))
        return None

    def execute(self, args: argparse.Namespace) -> int:
        # Both flags are store_true options of this parser, so they are always set.
        if args.apply and args.dry_run:
            print("Error: --apply and --dry-run are mutually exclusive", file=sys.stderr)
            return 2
        return run_migrate(args)
