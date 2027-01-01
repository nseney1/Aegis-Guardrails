# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Wake planning and observation through owner-supplied rows and synthetic passes."""
from dataclasses import FrozenInstanceError, replace
from functools import partial
import json
import os

import pytest

from aegis_core import team_session_wake as wake
from aegis_core import team_wake_adapters as adapters
from aegis_core.team_host_registry import CLAUDE, CODEX
from aegis_core.team_mailbox_primitives import MAX_RECORDS

NEUTRAL = "Use the wake control for this background session."
CLAUDE_STOP = "a background claude session stops through claude stop; use the wake tool's control"
ACTIONS = {
    "wake_adapter_missing": "Supply the bound host's wake adapter.",
    "invalid_record": "Reconcile the profile or stored session record against its schema.",
    "wake_test_missing": "Supply a current passing wake test for this host and mode.",
    "wake_liveness_missing": "Supply the tested session liveness operation.",
    "wake_liveness_failed": "Restore session observation before retrying.",
}


def refused(reason, function, *args):
    with pytest.raises(adapters.AdapterRefusal) as caught:
        function(*args)
    error = caught.value
    assert isinstance(error, ValueError)
    assert error.reason == str(error) == reason
    assert error.args == (reason,)
    assert error.next_action == ACTIONS[reason]
    assert "untrusted-marker" not in repr(error)


def passing(row, mode):
    return adapters.WakePass(row, mode, "a" * 64, True)


def unexpected(*args, **kwargs):
    pytest.fail("unexpected probe or binder")


def test_defaults_isolate_tables_and_preserve_frozen_rows():
    rows = adapters.defaults()
    assert type(rows) is dict
    assert list(rows) == [CODEX, CLAUDE, "grok-cli", "antigravity"]
    saved = rows.copy()
    rows.clear()
    assert adapters.defaults() == saved
    for host, row in saved.items():
        assert adapters.defaults()[host] is row
        assert adapters.select(host) is row
        assert row.host == host
        assert row.modes == {CODEX: ("print",), CLAUDE: ("print", "background")}.get(host, ())
        assert row.label == ("claude" if host == CLAUDE else "host")
        assert row.stop == (CLAUDE_STOP if host == CLAUDE else NEUTRAL)
        assert adapters.supports_background(host) is (host == CLAUDE)
        if not row.modes:
            assert row.bind is None
        with pytest.raises(FrozenInstanceError):
            row.host = "review"


class Text(str):
    pass


def test_select_bounds_and_exact_keys():
    class Table(dict):
        pass

    for host in ("x", "x" * 128):
        row = adapters.WakeAdapter(host, (), None)
        assert adapters.select(host, {host: row}) is row
    for host in ("x" * 129, "", "x\0", "\ud800", Text(CODEX), 3, None, []):
        refused("wake_adapter_missing", adapters.select, host)
        if isinstance(host, str):
            row = adapters.WakeAdapter(host, (), None)
            refused("wake_adapter_missing", adapters.select, host, {host: row})
    for host in ("codex", "agy", CODEX.upper(), "untrusted-marker"):
        refused("wake_adapter_missing", adapters.select, host)
    rows = {str(i): adapters.WakeAdapter(str(i), (), None) for i in range(MAX_RECORDS)}
    assert adapters.select("0", rows) is rows["0"]
    rows["extra"] = rows["0"]
    refused("wake_adapter_missing", adapters.select, "0", rows)
    row = adapters.select(CODEX)
    for table in ({}, [], Table(adapters.defaults()), {CLAUDE: row}, {CODEX: adapters.select(CLAUDE)}, {CODEX: {}}):
        refused("wake_adapter_missing", adapters.select, CODEX, table)
        refused("wake_adapter_missing", adapters.supports_background, CODEX, table)


def test_bad_rows_refuse_before_evidence_and_hide_input():
    class Row(adapters.WakeAdapter):
        pass

    row = adapters.select(CODEX)
    marker = "untrusted-marker"
    for bad in (None, {}, {marker: row}, Row(CODEX, ("print",), unexpected),
                replace(row, host=1), replace(row, host=Text(CODEX)),
                replace(row, modes=[marker]), replace(row, modes=("print", "print")),
                replace(row, modes=("print", "background", "print")), replace(row, modes=(marker,)),
                replace(row, modes=(Text("print"),)), replace(row, modes=([],)),
                replace(row, stop=marker), replace(row, label=marker), replace(row, stop=Text(NEUTRAL)),
                replace(row, label=Text("host")), replace(row, stop=CLAUDE_STOP, label="claude")):
        refused("wake_adapter_missing", adapters.admit, bad, marker, marker)
        refused("wake_adapter_missing", adapters.select, CODEX, {CODEX: bad})
    wrong = adapters.WakeAdapter(CLAUDE, ("print",), None)
    refused("wake_adapter_missing", adapters.select, CLAUDE, {CLAUDE: wrong})
    refused("invalid_record", adapters.admit, row, marker, None)
    refused("wake_test_missing", adapters.admit, row, "print", marker)
    refused("wake_liveness_failed", row.bind(None, lambda _: marker, None, None), marker)


def test_pass_binds_each_attempt_to_identity_mode_digest_and_result():
    class Pass(adapters.WakePass):
        pass

    for host in (CODEX, CLAUDE):
        row = adapters.select(host)
        for mode in row.modes:
            good = passing(row, mode)
            other = adapters.select(CLAUDE if host == CODEX else CODEX)
            wrong_mode = "background" if mode == "print" else "print"
            with pytest.raises(FrozenInstanceError):
                good.passed = False
            for bad in (None, {}, Pass(row, mode, good.digest, True),
                        replace(good, passed=False), replace(good, passed=1),
                        replace(good, adapter=replace(row)), replace(good, adapter=other),
                        replace(good, mode=wrong_mode), replace(good, mode=Text(mode))):
                refused("wake_test_missing", adapters.admit, row, mode, bad)
            for digest in ("a" * 63, "a" * 65, "A" * 64, "a" * 64 + "\n", "g" * 64,
                           "untrusted-marker", Text(good.digest), None):
                refused("wake_test_missing", adapters.admit, row, mode, replace(good, digest=digest))
            assert adapters.admit(row, mode, good) is row
            refused("invalid_record", adapters.admit, row, Text(mode), good)
            assert adapters.admit(row, mode, good) is row


def test_pending_and_unsupported_modes_refuse_in_order():
    for host in ("grok-cli", "antigravity"):
        pending = adapters.select(host)
        for mode in ("print", "background"):
            refused("wake_test_missing", adapters.admit, pending, mode, None)
            refused("wake_liveness_missing", adapters.admit, pending, mode, passing(pending, mode))
            bound = replace(pending, bind=unexpected)
            refused("invalid_record", adapters.admit, bound, mode, passing(bound, mode))
    row = adapters.select(CODEX)
    for mode in ("exec", "background", None, []):
        for evidence in (None, passing(row, mode)):
            refused("invalid_record", adapters.admit, row, mode, evidence)
    missing = replace(row, bind="untrusted-marker")
    assert adapters.select(CODEX, {CODEX: missing}) is missing
    refused("wake_liveness_missing", adapters.admit, missing, "print", passing(missing, "print"))


def test_process_only_observes_each_call():
    bind = adapters.select(CODEX).bind
    refused("wake_liveness_missing", bind, None, None, unexpected, unexpected)
    seen = []

    def process(session):
        seen.append(session)
        return session == "here"

    live = bind(None, process, unexpected, unexpected)
    assert not seen
    assert live("here") is True
    assert live("gone") is False
    assert seen == ["here", "gone"]
    for value in (None, 0, 1, "", []):
        refused("wake_liveness_failed", bind(None, lambda _: value, None, None), "id")


def test_process_then_table_snapshots_and_observes_afresh():
    trace = []
    entry = {"home": {"owner_folder": "old"}, "other": True}
    answers = iter([True, False, False])
    records = iter([False, True])

    def validate(value):
        assert value is entry
        trace.append("validate")
        return value["home"]["owner_folder"]

    def process(session):
        trace.append(("process", session))
        return next(answers)

    def table(session, *, host_entry):
        trace.append(("table", session, host_entry))
        return next(records)

    bind = adapters.select(CLAUDE).bind
    live = bind(entry, process, validate, table)
    assert trace == ["validate"]
    entry["home"]["owner_folder"] = "new"
    assert live("id") is True
    assert trace == ["validate", ("process", "id")]
    assert live("id") is False
    assert live("id") is True
    assert trace[2:] == [("process", "id"), ("table", "id", {"home": {"owner_folder": "old"}})] * 2


def test_probes_reject_uncertain_answers_and_allow_retry():
    bind = adapters.select(CLAUDE).bind
    for slot in range(3):
        probes = [unexpected, unexpected, unexpected]
        probes[slot] = None
        refused("wake_liveness_missing", bind, {}, *probes)
    for value in (None, 0, 1, "", []):
        process = iter([value, True])
        live = bind({}, lambda _: next(process), lambda _: "owner", unexpected)
        refused("wake_liveness_failed", live, "id")
        assert live("id") is True
        table = iter([value, False])
        live = bind({}, lambda _: False, lambda _: "owner", lambda *a, **kw: next(table))
        refused("wake_liveness_failed", live, "id")
        assert live("id") is False


def test_overlapping_bindings_keep_their_own_folders_and_passes():
    first = adapters.select(CLAUDE)
    second = replace(first)
    evidence = passing(first, "background")
    folders = []

    def table(session, *, host_entry):
        folders.append((session, host_entry["home"]["owner_folder"]))
        return False

    def process(session):
        refused("wake_test_missing", adapters.admit, second, "background", evidence)
        assert other("other") is False
        return False

    live = first.bind("one", process, str, table)
    other = second.bind("two", lambda _: False, str, table)
    assert live("original") is False
    assert folders == [("other", "two"), ("original", "one")]
    assert adapters.admit(first, "background", evidence) is first


def test_probe_exceptions_propagate_unchanged():
    fault = OSError("probe failed")

    def fail(*args, **kwargs):
        raise fault

    bind = adapters.select(CLAUDE).bind
    for observe in (lambda: bind({}, unexpected, fail, unexpected),
                    lambda: bind({}, fail, lambda _: "owner", unexpected)("id"),
                    lambda: bind({}, lambda _: False, lambda _: "owner", fail)("id"),
                    lambda: adapters.select(CODEX).bind({}, fail, None, None)("id")):
        with pytest.raises(OSError) as caught:
            observe()
        assert caught.value is fault


def test_custom_table_replaces_defaults_without_running_binders():
    seen = []

    def bind(entry, process, validate, table):
        seen.append(entry)
        return lambda session: session == "live"

    row = adapters.WakeAdapter("fifth", ("background",), bind)
    table = {row.host: row}
    assert adapters.select("fifth", table) is row
    assert adapters.supports_background("fifth", table)
    refused("wake_adapter_missing", adapters.select, CODEX, table)
    refused("invalid_record", adapters.admit, row, "print", passing(row, "print"))
    evidence = passing(row, "background")
    refused("wake_test_missing", adapters.admit, replace(row), "background", evidence)
    assert adapters.admit(row, "background", evidence) is row
    assert not seen
    assert row.bind({}, unexpected, unexpected, unexpected)("live") is True
    assert seen == [{}]
    original = adapters.select(CLAUDE)
    review = replace(original, host="review", stop=NEUTRAL, label="host")
    assert adapters.select("review", {"review": review}) is review
    assert review.bind is original.bind


def test_fixed_texts_and_actions():
    assert adapters.NEUTRAL == NEUTRAL
    assert adapters.stop_instruction(CLAUDE) == CLAUDE_STOP
    for key in (CODEX, "grok-cli", "antigravity", "codex", "review", None, [], "x" * 100000,
                Text(CLAUDE), "\ud800", "untrusted-marker"):
        assert adapters.stop_instruction(key) == NEUTRAL
    assert adapters.ACTIONS == ACTIONS
    with pytest.raises(TypeError):
        adapters.ACTIONS["invalid_record"] = "changed"


def test_bound_table_sees_new_session_record(tmp_path):
    if not wake.descriptor_supported():
        pytest.skip("descriptor-relative no-follow storage required")
    table = partial(wake.claude_table_lists_session, home=tmp_path)
    live = adapters.select(CLAUDE).bind({}, lambda _: False, lambda _: "owner", table)
    assert live("current") is False
    folder = tmp_path / "owner" / "sessions"
    folder.mkdir(parents=True)
    record = {"sessionId": "current", "pid": os.getpid()}
    (folder / "record.json").write_text(json.dumps(record), encoding="utf-8")
    assert live("current") is True


def test_bound_table_propagates_unsupported_platform(monkeypatch, tmp_path):
    monkeypatch.setattr(wake, "descriptor_supported", lambda: False)
    table = partial(wake.claude_table_lists_session, home=tmp_path)
    live = adapters.select(CLAUDE).bind({}, lambda _: False, lambda _: "owner", table)
    with pytest.raises(wake.WakeRefusal, match="^wake refused: unsupported_platform$"):
        live("current")
