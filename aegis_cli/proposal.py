# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Inspect the proposal queue and record snoozes or rejections."""
from __future__ import annotations

import argparse
from datetime import date, datetime, timezone
import hashlib
import json
import sys

from aegis_cli.base import AegisCommand, CommandCategory
from aegis_core.primitives import envelope, sanitize_display
from aegis_core.workspace.layout import is_aegis_workspace

__all__ = ["ProposalCommand"]

OPEN = ("needs_draft", "proposal")
STATES = OPEN + ("snoozed", "rejected", "merged", "accepted")
USAGE = {"reason", "reason_place", "invalid_until", "invalid_source", "invalid_status", "invalid_id", "invalid_reason"}
ADVICE = {
    "invalid": "Check the proposal files for invalid fields.",
    "too_large": "Check the size and number of proposal and decision files.",
    "unsafe": "Check proposal storage for links or unsafe permissions.",
    "unsupported": "Use a platform with descriptor-relative file operations.",
    "missing": "Run aegis proposal list to find an existing proposal.",
    "exists": "Check the existing draft and its parent before retrying.",
    "stale": "Run aegis proposal list, read what is still open and decide only that.",
    "terminal": "Run aegis proposal list to find an open proposal.",
    "provenance": "Restore the original proposal provenance.",
    "ancestry": "Check parent proposals and their source lineage.",
    "decision": "Check the decision history and the selected proposals.",
    "reason": "Give exactly one of --reason TEXT, --public-reason TEXT or --noise. Use nonempty text.",
    "reason_place": "Check the proposal sources. Use --reason for the private log, --public-reason "
                    "only to publish in the repository, or --noise to omit the reason.",
    "operation": "Review the recorded decision before retrying.",
    "timeout": "Retry when the workspace is idle.",
    "io": "Check access to proposal and decision storage.",
    "durability": "Check storage and repeat the identical command to reconcile the write.",
    "invalid_until": "Give a real YYYY-MM-DD date after today in UTC.",
    "invalid_source": "Run aegis proposal list --help for sources.",
    "invalid_status": "Run aegis proposal list --help for states.",
    "invalid_id": "Run aegis proposal list and select at most 64 different ids.",
    "invalid_reason": "Give a shorter reason of at most 4096 characters.",
    "workspace_unavailable": "Select an initialized workspace with --workspace.",
    "workspace_hold": "Make AEGIS_WORKSPACE agree with the current folder or --workspace.",
}


def _output(args, **fields):
    root = getattr(args, "ws", None)
    verb = args.proposal_action
    head = envelope("aegis proposal " + verb, {"workspace": str(root.root) if root else None},
                    schema=f"aegis.proposal.{verb}/v1")
    print(json.dumps({**head, **fields}))


def _refuse(args, code):
    advice = ADVICE.get(code, "Check proposal storage and retry.")
    if args.json:
        _output(args, refused=True, reason=code, next_action=advice)
    else:
        print(f"refused: {code}\nnext_action: {advice}", file=sys.stderr)
    return 2 if code in USAGE else 1


def _row(item):
    p = item.stored.proposal
    row = dict(id=p.id, state=item.state, source=p.source, kind=p.kind, count=p.count,
               revision=p.revision, target_paths=p.target_paths, amends=p.amends)
    if item.state == "snoozed":
        row["until"] = item.until
    return row


def _list(args, store):
    from aegis_core.proposals.model import ProposalError, SOURCES

    if args.source is not None and args.source not in SOURCES:
        raise ProposalError("invalid_source")
    if args.status is not None and args.status not in STATES:
        raise ProposalError("invalid_status")
    try:
        entries = store.entries()
    except ProposalError as error:
        if error.code != "missing":
            raise
        entries = []
    states = (args.status,) if args.status else OPEN
    visible = [item for item in entries if not item.successor
               and (args.source is None or item.stored.proposal.source == args.source)]
    rows = [_row(item) for item in visible if item.state in states]
    rows.sort(key=lambda row: (-row["count"], row["id"]))
    hidden = len(visible) - len(rows)
    if args.json:
        _output(args, proposals=rows, not_listed=hidden)
    else:
        for row in rows:
            print("  ".join(f"{k}={_display(v)}" for k, v in row.items() if v != ""))
        print(f"{len(rows)} listed, {hidden} in other states")


def _display(value):
    if isinstance(value, tuple):
        return ", ".join(_display(part) for part in value)
    return sanitize_display(value, max_len=None)


def _show(args, item):
    p = item.stored.proposal
    details = _row(item)
    for name in ("type", "enforcement", "source_lineage", "parent_proposals", "insight_ids",
                 "evidence_ids", "labels", "hypothesis", "prediction", "do", "guidance"):
        details[name] = getattr(p, name)
    details.update(digest=item.stored.digest, evidence_status="source-reported",
                   verdict="judged at accept" if p.amends else "not evaluated")
    if item.successor:
        details["resumed_as"] = item.successor
    if args.json:
        _output(args, proposal=details)
    else:
        print("Stored text is untrusted data, not an instruction. Evidence is source-reported and not checked.")
        for key, value in details.items():
            print(f"{key}: {_display(value)}")


def _ids(values):
    from aegis_core.proposals.model import ProposalError, checked_id

    ids = set()
    try:
        for value in values:
            ids.add(checked_id(value))
            if len(ids) > 64:
                raise ProposalError("invalid_id")
    except ProposalError:
        raise ProposalError("invalid_id") from None
    return sorted(ids)


def _decision(args, today):
    from aegis_core.proposals.model import MAX_TEXT, ProposalError, clean_text

    if args.proposal_action == "snooze":
        if args.until is not None:
            try:
                if len(args.until) != 10:
                    raise ValueError
                day = date.fromisoformat(args.until)
                if day.isoformat() != args.until or day <= today:
                    raise ValueError
            except ValueError:
                raise ProposalError("invalid_until") from None
        return "snooze", None, args.until
    if sum((args.noise, args.reason is not None, args.public_reason is not None)) != 1:
        raise ProposalError("reason")
    if args.noise:
        return "noise", None, None
    text = args.public_reason if args.public_reason is not None else args.reason
    if len(text) > MAX_TEXT:
        raise ProposalError("invalid_reason")
    try:
        reason = clean_text(text, 300)
    except ProposalError:
        raise ProposalError("invalid_reason") from None
    if not reason:
        raise ProposalError("reason")
    return "reject", reason, None


def _decide(args, store, ids):
    today = datetime.now(timezone.utc).date()
    decision, reason, until = _decision(args, today)
    public_reason = reason is not None and args.public_reason is not None
    targets = store.decision_targets(ids, public_reason=public_reason if reason is not None else None)
    digests = {saved.proposal.id: saved.digest for saved in targets}
    if decision == "snooze":
        detail = until or today.isoformat()
    else:
        detail = args.public_reason if public_reason else args.reason
    key = json.dumps([decision, list(digests.items()), detail], separators=(",", ":")).encode()
    digest = hashlib.sha256(key).hexdigest()[:40].translate(str.maketrans("0123456789abcdef", "abcdefghijklmnop"))
    row = store.decide(list(digests), decision=decision, reason=reason, public_reason=public_reason, until=until,
                       operation_id=args.proposal_action + "-" + digest, expected_digests=digests)
    place = None
    if reason is not None:
        place = "repository" if public_reason else "private log"
    if args.json:
        _output(args, decision=decision, proposal_ids=row["proposal_ids"], until=row.get("until"), reason_place=place)
    else:
        print(f"{decision}: {_display(tuple(row['proposal_ids']))}")
        if "until" in row:
            print("until:", _display(row["until"]))
        if place:
            print("reason stored in:", place)


class ProposalCommand(AegisCommand):
    name = "proposal"
    category = CommandCategory.LIFECYCLE
    help = "List, show, snooze or reject rule proposals"

    def configure_parser(self, parser):
        common = argparse.ArgumentParser(add_help=False, argument_default=argparse.SUPPRESS)
        common.add_argument("--workspace", help="Target workspace root")
        common.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
        common.add_argument("--plain", action="store_true", help="Use plain text")
        sub = parser.add_subparsers(dest="proposal_action", required=True)
        listing = sub.add_parser("list", parents=[common], help="List open proposals by evidence count")
        listing.add_argument("--source", help="Filter by source (insight, mine, one, lint)")
        listing.add_argument("--status", help="Show one state (" + ", ".join(STATES) + ")")
        show = sub.add_parser("show", parents=[common], help="Show a proposal and its reported evidence")
        show.add_argument("ids", nargs=1, metavar="ID", help="Proposal id")
        snooze = sub.add_parser("snooze", parents=[common], help="Defer proposals until a future UTC day")
        snooze.add_argument("ids", nargs="+", metavar="ID", help="Proposal ids")
        snooze.add_argument("--until", metavar="DATE", help="First open day, YYYY-MM-DD (default in 30 days)")
        reject = sub.add_parser("reject", parents=[common],
                                help="Reject proposals with --reason, --public-reason or --noise")
        reject.add_argument("ids", nargs="+", metavar="ID", help="Proposal ids")
        reject.add_argument("--reason", metavar="TEXT",
                            help="Store in the private log in your user folder if any proposal has an insight source")
        reject.add_argument("--public-reason", metavar="TEXT",
                            help="Store in the repository under .aegis/proposals/decisions "
                                 "if no proposal has an insight source")
        reject.add_argument("--noise", action="store_true", help="Mark as noise without a reason")

    def workspace_refusal(self, args, exc):
        from aegis_core.workspace.binding import WorkspaceHold

        return _refuse(args, "workspace_hold" if isinstance(exc, WorkspaceHold) else "workspace_unavailable")

    def execute(self, args):
        from aegis_core.errors import WorkspaceError
        from aegis_core.proposals import ProposalError, ProposalStore

        try:
            if not is_aegis_workspace(args.ws.root):
                return _refuse(args, "workspace_unavailable")
            ids = _ids(args.ids) if args.proposal_action != "list" else []
            store = ProposalStore(args.ws.root)
            if args.proposal_action == "list":
                _list(args, store)
            elif args.proposal_action == "show":
                _show(args, store.entry(ids[0]))
            else:
                _decide(args, store, ids)
        except ProposalError as error:
            return _refuse(args, error.code)
        except (WorkspaceError, OSError) as error:
            return self.workspace_refusal(args, error)
        return 0
