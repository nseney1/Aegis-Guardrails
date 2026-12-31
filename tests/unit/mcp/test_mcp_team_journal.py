# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Journal connection: one configured actor, one tool, one lifecycle record."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
from threading import Event, Thread
from types import SimpleNamespace

import pytest

from aegis_core import team_lifecycle as domain
from aegis_core import team_lifecycle_writers as writers
from aegis_core import team_mailbox as mail
from aegis_core import team_mailbox_records as records
from aegis_core import team_mailbox_store as store_module
from aegis_core import team_profile
from aegis_core import team_roles
from aegis_core.team_mailbox_primitives import MailboxRefusal
from aegis_mcp.mail_gate import Gate
from aegis_mcp.mail_journal import JOURNAL_TOOLS, JournalConnection, main
from aegis_mcp.mail_server import answer
from tests.helpers_owner_plane import owner_plane
from tests.unit.core.test_team_lifecycle import SOURCE, policy, raw, request

HOST, EARLY = "primary", "2026-01-01T00:00:00.000000Z"
NOW = datetime(2026, 11, 16, 12, 0, tzinfo=timezone.utc)
BINDING = "refresh the connection from the current acknowledged endpoint binding"
HOSTS = {HOST: object()}
ENDPOINTS = {
    "alpha/front-door": {}, "alpha/orchestrator": {}, "alpha/router": {}, "alpha/decider": {},
    "alpha/root": {}, "alpha/lane/implementer": {"kind": "implementer"},
    "alpha/lane/integrator": {"kind": "integrator"}, "alpha/lane/reviewer": {"kind": "reviewer"},
}
NAMED = {"unauthorized", "scope", "binding", "busy", "missing", "invalid_record", "unsafe_path",
         "unsupported_platform"}
CUSTODY = {"cid": "root-1", "generation": 1}


def require_store():
    if not store_module.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")


def descriptors():
    return None if os.name != "posix" else set(os.listdir("/proc/self/fd"))


def private(path):
    path.mkdir(mode=0o700)
    path.chmod(0o700)
    return path


def owner_tables():
    names = {"initialize", "bind", "publish", "acknowledge_handoff", "draft_handoff", "source_witness"}
    return replace(team_roles.role_tables(), writes={"owner": names})


def files_of(root):
    return {str(path.relative_to(root)): path.read_bytes() for path in Path(root).rglob("*") if path.is_file()}


def team_policy(note):
    body = policy()
    actor = json.loads(json.dumps(body["actors"]["reviewer-1"]))
    actor["role"] = "decider"
    body["actors"]["decider-1"] = actor
    body["current"]["decider"] = "decider-1"
    body["authority"] = [{"path": note.as_posix(), "sha256": hashlib.sha256(note.read_bytes()).hexdigest()}]
    return body


def ask(identifier, operation, tree, expires, starts):
    value = request()
    paths = [tree.as_posix()] if operation == "delegate-merge" else [(tree / "leaf").as_posix()]
    value.update(id=identifier, authority=identifier, operation=operation, paths=paths,
                 continuation={"members": [], "max_starts": starts, "expires_at": expires})
    return value


def build(base, *, layout="team", expires="2099-01-01T00:00:00Z", starts=2, stamp=None, grant="approve"):
    require_store()
    private(base) if not base.exists() else base.chmod(0o700)
    if layout == "beside":
        home = private(base / "seat")
        box_root, journal, anchor = home / "mailbox", home / "lifecycle", home
    else:
        run = private(base / "run")
        private(private(run / "initiatives") / "alpha")
        box_root, journal, anchor = run / "initiatives" / "alpha" / "mailbox", run / "lifecycle", run
    mail.initialize(box_root, {"schema": "aegis.hierarchy-pilot/v1", "endpoints": ENDPOINTS,
                               "counterparts": [], "writer_limit": 2}, roles=owner_tables(), caller_role="owner")
    note, tree = base / "note.md", private(base / "tree")
    note.write_bytes(b"note\n")
    (tree / "leaf").write_bytes(b"leaf\n")
    body = team_policy(note)
    with mail.Mailbox(box_root, clock=lambda: NOW, roles=owner_tables(), caller_role="owner", hosts=HOSTS) as box:
        for endpoint in ENDPOINTS:
            box.bind({"endpoint": endpoint, "host": HOST, "session": endpoint, "expected_generation": 0})
        with store_module.Store(anchor) as held:
            writers.initialize(journal, body, mailbox=box, store=held)
            life = writers.Lifecycle(journal, mailbox=box, store=held, clock=lambda: stamp or box.timestamp())
            shas = {}
            for identifier, operation in (("grant", "delegate-merge"), ("merge-1", "merge"),
                                          ("merge-2", "merge"), ("other-1", "targeted-tests")):
                packed = raw(ask(identifier, operation, tree, expires, starts))
                life.record({"id": "pub-" + identifier, "actor": "coordinator-1", "generation": 1,
                             "custody": CUSTODY, "event": {"type": "publish", "request": packed}})
                shas[identifier] = packed["sha256"]
            if grant in ("approve", "deny"):
                life.record({"id": "grant-" + grant, "actor": "root-1", "generation": 1, "custody": CUSTODY,
                             "event": {"type": "decision", "request_id": "grant", "request_sha256": shas["grant"],
                                       "decision": grant, "reason": "recorded"}})
    return SimpleNamespace(base=base, mailbox=box_root, journal=journal, shas=shas, review=body["authority"])


@pytest.fixture
def seat(tmp_path, owner_plane):
    return build(tmp_path)


@contextmanager
def opened(seat, endpoint, actor, journal=None, session=None, generation=1):
    gate = Gate(str(seat.mailbox), endpoint, HOST, session or endpoint, generation, clock=lambda: NOW, hosts=HOSTS)
    try:
        connection = JournalConnection(gate, str(journal or seat.journal), actor)
    except BaseException:
        gate.mailbox.close()
        raise
    try:
        yield connection
    finally:
        connection.close()


def invoke(connection, name, arguments):
    return answer(connection, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": name, "arguments": arguments}})


def parsed(response):
    return json.loads(response["result"]["content"][0]["text"])


def accepted(response):
    assert response["result"].get("isError") is not True, response
    body = parsed(response)
    assert (body["identity"], body["authenticated"], body["execution_enabled"]) == ("configured", False, False)
    return body


def refusal(response):
    assert response["result"].get("isError") is True
    body = parsed(response)
    reason = body.get("reason", "")
    if reason in NAMED:
        return reason
    if body.get("code") in NAMED:
        return body["code"]
    return reason.split(": ", 1)[1] if reason.startswith("lifecycle refused: ") else reason


def root_args(seat, decision="approve", event_id="root-merge", request_id="merge-1"):
    return {"event_id": event_id, "request_id": request_id, "request_sha256": seat.shas[request_id],
            "decision": decision, "reason": "reviewed"}


def decider_args(seat, decision="approve", event_id="decider-merge", request_id="merge-1", delegation="grant",
                 sha=None, grant_sha=None):
    return {"event_id": event_id, "request_id": request_id,
            "request_sha256": sha or seat.shas.get(request_id, "b" * 64), "delegation_id": delegation,
            "delegation_sha256": grant_sha or seat.shas["grant"], "commit": SOURCE["commit"],
            "review": seat.review, "decision": decision, "reason": "reviewed"}


def digest_ref(path, text):
    path.write_bytes(text)
    return {"path": str(path), "sha256": hashlib.sha256(text).hexdigest()}


def replace_session(seat, endpoint, session):
    brief = digest_ref(seat.mailbox.parent / "brief.md", b"lane brief\n")
    with mail.Mailbox(seat.mailbox, clock=lambda: NOW, roles=owner_tables(), caller_role="owner", hosts=HOSTS) as box:
        draft = box.draft_handoff({"endpoint": endpoint, "host": HOST, "session": session,
                                    "outgoing_stopped": True, "briefs": [brief]})
        return box.bind({"endpoint": draft["endpoint"], "host": draft["host"], "session": draft["session"],
                         "expected_generation": draft["expected_generation"], "checkpoint": draft["checkpoint"]})


def unchanged(root, before):
    assert files_of(root) == before


@pytest.mark.parametrize("endpoint,actor,expected", [
    ("alpha/root", "root-1", "root_decide"), ("alpha/decider", "decider-1", "decider_record"),
    ("alpha/front-door", "root-1", "unauthorized"), ("alpha/orchestrator", "root-1", "unauthorized"),
    ("alpha/router", "router-1", "unauthorized"), ("alpha/lane/implementer", "decider-1", "unauthorized"),
    ("alpha/lane/integrator", "root-1", "unauthorized"), ("alpha/lane/reviewer", "reviewer-1", "unauthorized"),
    ("alpha/root", "decider-1", "unauthorized"), ("alpha/decider", "root-1", "unauthorized"),
    ("alpha/root", "router-1", "unauthorized"), ("alpha/decider", "missing-actor", "unauthorized"),
])
def test_endpoint_and_actor_gate_closes_descriptors(seat, endpoint, actor, expected):
    before = descriptors()
    if expected in ("root_decide", "decider_record"):
        with opened(seat, endpoint, actor) as connection:
            assert list(connection.tools) == [expected]
    else:
        with pytest.raises(MailboxRefusal) as caught:
            with opened(seat, endpoint, actor):
                pass
        assert caught.value.reason == expected
    assert before is None or descriptors() == before


def test_missing_and_damaged_journal_close_descriptors(seat):
    before = descriptors()
    with pytest.raises(MailboxRefusal) as caught:
        with opened(seat, "alpha/root", "root-1", journal=seat.base / "absent"):
            pass
    assert caught.value.reason == "missing"
    (seat.journal / "policy.json").write_bytes(b"{")
    with pytest.raises(domain.LifecycleRefusal) as caught:
        with opened(seat, "alpha/decider", "decider-1"):
            pass
    assert caught.value.code == "invalid_record" and (before is None or descriptors() == before)


def test_unsupported_platform_refuses_before_a_descriptor(seat, monkeypatch):
    gate = Gate(str(seat.mailbox), "alpha/root", HOST, "alpha/root", 1, clock=lambda: NOW, hosts=HOSTS)
    monkeypatch.setattr(store_module, "descriptor_supported", lambda: False)
    before = descriptors()
    try:
        with pytest.raises(MailboxRefusal) as caught:
            JournalConnection(gate, str(seat.journal), "root-1")
        assert caught.value.reason == "unsupported_platform" and (before is None or descriptors() == before)
    finally:
        gate.mailbox.close()


def test_team_layout_records_beside_opens_and_other_run_is_scope(seat, tmp_path):
    with opened(seat, "alpha/root", "root-1") as connection:
        assert accepted(invoke(connection, "root_decide", root_args(seat, event_id="layout-root")))["receipt"]["event_id"] == "layout-root"
    with opened(seat, "alpha/decider", "decider-1") as connection:
        accepted(invoke(connection, "decider_record", decider_args(seat, "escalate", "layout-decider", "other-1")))
    beside = build(tmp_path / "beside", layout="beside")
    with opened(beside, "alpha/decider", "decider-1") as connection:
        accepted(invoke(connection, "decider_record", decider_args(beside, event_id="beside-decider")))
    other = build(tmp_path / "other-run")
    saved = files_of(seat.journal), files_of(other.journal)
    for endpoint, actor in (("alpha/root", "root-1"), ("alpha/decider", "decider-1")):
        before = descriptors()
        with pytest.raises(MailboxRefusal) as caught:
            with opened(seat, endpoint, actor, journal=other.journal):
                pass
        assert caught.value.reason == "scope" and (before is None or descriptors() == before)
    assert (files_of(seat.journal), files_of(other.journal)) == saved


def test_tool_definitions_match_the_old_adapter():
    from tools import hierarchy_mailbox_mcp as old
    assert JOURNAL_TOOLS["root_decide"] == old.ROOT_TOOL_SPECS["root_decide"]
    assert JOURNAL_TOOLS["decider_record"] == old.LIFECYCLE_TOOL_SPECS["decider_record"]


def test_root_decide_retries_the_same_receipt(seat):
    arguments = root_args(seat)
    with opened(seat, "alpha/root", "root-1") as connection:
        first = accepted(invoke(connection, "root_decide", arguments))
        second = accepted(invoke(connection, "root_decide", arguments))
        saved = files_of(seat.journal)
        assert first["receipt"] == second["receipt"]
        assert refusal(invoke(connection, "root_decide", root_args(seat, "deny"))) == "invalid_record"
        unchanged(seat.journal, saved)
        accepted(invoke(connection, "root_decide", root_args(seat, "deny", "root-deny", "other-1")))
        state = connection.lifecycle.load()[1]["decisions"]
    merge = [row for row in state if row["request_id"] == "merge-1"]
    denied = [row for row in state if row["request_id"] == "other-1"]
    assert len(merge) == 1 and merge[0]["actor"] == "root-1" and merge[0]["generation"] == 1
    assert merge[0]["decision"] == "approve" and denied[0]["decision"] == "deny" and denied[0]["actor"] == "root-1"


def test_closed_arguments_and_choices_are_invalid(seat):
    with opened(seat, "alpha/root", "root-1") as connection:
        saved = files_of(seat.journal)
        for key, value in (("actor", "decider-1"), ("generation", 1), ("custody", "no"), ("endpoint", "alpha/root")):
            arguments = root_args(seat, event_id="closed-" + key)
            arguments[key] = value
            assert refusal(invoke(connection, "root_decide", arguments)) == "invalid_record"
        direct = root_args(seat, event_id="direct-root")
        direct["actor"] = "root-1"
        with pytest.raises((MailboxRefusal, domain.LifecycleRefusal)):
            connection._decide(direct, lambda _page: None)
        assert refusal(invoke(connection, "root_decide", root_args(seat, "escalate", "root-escalate"))) == "invalid_record"
        unchanged(seat.journal, saved)
    with opened(seat, "alpha/decider", "decider-1") as connection:
        saved = files_of(seat.journal)
        assert refusal(invoke(connection, "decider_record", decider_args(seat, "deny", "decider-deny"))) == "invalid_record"
        arguments = decider_args(seat, event_id="split-commit")
        arguments["commit"] = SOURCE["commit"] + "\n"
        assert refusal(invoke(connection, "decider_record", arguments)) == "invalid_record"
        unchanged(seat.journal, saved)


def test_decider_refusals_leave_the_journal(seat, tmp_path):
    with opened(seat, "alpha/decider", "decider-1") as connection:
        saved = files_of(seat.journal)
        cases = (decider_args(seat, delegation="missing-grant", event_id="no-grant"),
                 decider_args(seat, request_id="missing-req", event_id="unknown-request"),
                 decider_args(seat, sha="b" * 64, event_id="wrong-request"),
                 decider_args(seat, grant_sha="c" * 64, event_id="wrong-grant"))
        for arguments in cases:
            assert refusal(invoke(connection, "decider_record", arguments)) == "invalid_record"
        unchanged(seat.journal, saved)
        first = accepted(invoke(connection, "decider_record", decider_args(seat)))
        assert accepted(invoke(connection, "decider_record", decider_args(seat)))["receipt"] == first["receipt"]
    samples = ((build(tmp_path / "denied", grant="deny"), "denied-grant", "merge-1"),
               (build(tmp_path / "expired", expires="2026-06-01T00:00:00Z", stamp=EARLY), "expired-grant", "merge-1"))
    for sample, event_id, request_id in samples:
        with opened(sample, "alpha/decider", "decider-1") as connection:
            saved = files_of(sample.journal)
            assert refusal(invoke(connection, "decider_record", decider_args(sample, event_id=event_id, request_id=request_id))) == "invalid_record"
            unchanged(sample.journal, saved)
    exhausted = build(tmp_path / "exhausted", starts=1)
    with opened(exhausted, "alpha/decider", "decider-1") as connection:
        accepted(invoke(connection, "decider_record", decider_args(exhausted, event_id="spent-1")))
        saved = files_of(exhausted.journal)
        assert refusal(invoke(connection, "decider_record", decider_args(exhausted, event_id="spent-2", request_id="merge-2"))) == "invalid_record"
        unchanged(exhausted.journal, saved)


def test_decider_approves_only_a_merge(seat):
    with opened(seat, "alpha/decider", "decider-1") as connection:
        saved = files_of(seat.journal)
        assert refusal(invoke(connection, "decider_record", decider_args(seat, request_id="other-1", event_id="other-approve"))) == "unauthorized"
        unchanged(seat.journal, saved)
        accepted(invoke(connection, "decider_record", decider_args(seat, "escalate", "other-escalate", "other-1")))


def test_stale_binding_and_manifest_write_no_event(seat):
    with opened(seat, "alpha/decider", "decider-1") as connection:
        path, original = seat.mailbox / "manifest.json", (seat.mailbox / "manifest.json").read_bytes()
        path.write_bytes(original.replace(b'"writer_limit":2', b'"writer_limit":3', 1))
        saved = files_of(seat.journal)
        response = invoke(connection, "decider_record", decider_args(seat, event_id="manifest-event"))
        assert refusal(response) == "binding" and parsed(response)["next_action"] == BINDING
        path.write_bytes(original)
        unchanged(seat.journal, saved)
    saved = files_of(seat.journal)
    with opened(seat, "alpha/root", "root-1") as connection:
        binding = replace_session(seat, "alpha/root", "root-next")
        response = invoke(connection, "root_decide", root_args(seat, event_id="replaced-event"))
        assert refusal(response) == "binding" and parsed(response)["next_action"] == BINDING
    with opened(seat, "alpha/root", "root-1", session=binding["session"], generation=binding["generation"]) as connection:
        response = invoke(connection, "root_decide", root_args(seat, event_id="unacked-event"))
        assert refusal(response) == "binding" and parsed(response)["next_action"] == BINDING
    unchanged(seat.journal, saved)


def test_rebinding_during_the_record_is_busy(seat):
    with mail.Mailbox(seat.mailbox, clock=lambda: NOW, roles=owner_tables(), caller_role="owner", hosts=HOSTS) as owner:
        brief = digest_ref(seat.mailbox.parent / "during.md", b"lane brief\n")
        draft = owner.draft_handoff({"endpoint": "alpha/root", "host": HOST, "session": "root-during",
                                      "outgoing_stopped": True, "briefs": [brief]})
        with opened(seat, "alpha/root", "root-1") as connection:
            original, seen = connection.gate.fence, []

            def fence(*, ready=False):
                original(ready=ready)
                try:
                    owner.bind({"endpoint": draft["endpoint"], "host": draft["host"], "session": draft["session"],
                                "expected_generation": draft["expected_generation"], "checkpoint": draft["checkpoint"]})
                except MailboxRefusal as error:
                    seen.append(error.reason)
                else:
                    seen.append("through")

            connection.gate.fence = fence
            accepted(invoke(connection, "root_decide", root_args(seat, event_id="during-record")))
            rows = connection.lifecycle.load()[1]["decisions"]
            assert seen == ["busy"]
    assert any(row["request_id"] == "merge-1" and row["actor"] == "root-1" for row in rows)


def test_journal_and_account_locks_are_busy_until_free(seat, monkeypatch):
    monkeypatch.setattr(records, "LOCK_WAIT_SECONDS", 0.15)
    lock = seat.journal / ".write.lock"
    lock.write_bytes(b"")
    try:
        with opened(seat, "alpha/root", "root-1") as connection:
            sequence = connection.lifecycle.load()[1]["sequence"]
            assert refusal(invoke(connection, "root_decide", root_args(seat, event_id="journal-lock"))) == "busy"
            assert connection.lifecycle.load()[1]["sequence"] == sequence
    finally:
        lock.unlink()
    with opened(seat, "alpha/root", "root-1") as connection:
        accepted(invoke(connection, "root_decide", root_args(seat, event_id="journal-lock")))
    started, release, errors = Event(), Event(), []

    def hold_account():
        try:
            with store_module.Store(seat.journal.parent) as held:
                with held.evidence_transaction():
                    started.set()
                    assert release.wait(5)
        except Exception as error:
            errors.append(error)
            started.set()

    thread = Thread(target=hold_account)
    thread.start()
    assert started.wait(5)
    try:
        with opened(seat, "alpha/root", "root-1") as connection:
            sequence = connection.lifecycle.load()[1]["sequence"]
            assert refusal(invoke(connection, "root_decide", root_args(seat, "deny", "account-lock", "other-1"))) == "busy"
            assert connection.lifecycle.load()[1]["sequence"] == sequence
    finally:
        release.set()
        thread.join(5)
    assert errors == [] and not thread.is_alive()
    with opened(seat, "alpha/root", "root-1") as connection:
        accepted(invoke(connection, "root_decide", root_args(seat, "deny", "account-lock", "other-1")))


def test_main_refuses_another_role(seat, monkeypatch, capsys):
    if not team_profile.descriptor_supported():
        pytest.skip("anchored profile storage required")
    layout = store_module.UserLayout.current()
    monkeypatch.setattr(team_profile, "UserLayout", SimpleNamespace(current=lambda: layout))
    code = main(["--root", str(seat.mailbox), "--workspace", str(private(seat.base / "workspace")),
                 "--endpoint", "alpha/orchestrator", "--host", HOST, "--session", "alpha/orchestrator",
                 "--generation", "1", "--lifecycle", str(seat.journal), "--actor", "root-1"])
    assert code == 1 and "unauthorized" in capsys.readouterr().err
