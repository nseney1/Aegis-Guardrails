# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Public proposal commands, including retries across independent processes."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from aegis_cli.cli import main
from aegis_core.insights.keys import insights_path
from aegis_core.proposals import Proposal, ProposalError, ProposalStore, store as store_module
from aegis_core.proposals.model import SOURCES
from aegis_core.storage import confined_descriptor_supported
from tests.conftest import symlink_or_skip


@pytest.fixture
def queue(tmp_path):
    if not confined_descriptor_supported():
        pytest.skip("requires descriptor-relative nofollow operations")
    (tmp_path / ".aegis").mkdir()
    return ProposalStore(tmp_path)


def add(queue, pid="mine-one", count=1, source="mine", **fields):
    queue.write(Proposal(pid, source, "review", "review:change",
                         evidence_ids=tuple(f"event:{i}" for i in range(count)),
                         target_paths=("src/**",), **fields))


def files(root):
    return {path.relative_to(root): path.read_bytes() for path in root.rglob("*")
            if not path.is_symlink() and path.is_file()}


def call(root, capsys, *argv, code=0, refusal=None, text=False):
    args = ["proposal", *argv, "--workspace", str(root)]
    result = main(args if text else args + ["--json"])
    out, err = capsys.readouterr()
    assert result == code, (out, err)
    if text:
        if refusal:
            assert not out and err.startswith(f"refused: {refusal}\nnext_action: ")
        else:
            assert not err
        return err or out
    assert not err
    obj = json.loads(out)
    assert obj["schema"] == f"aegis.proposal.{argv[0]}/v1"
    assert obj["source"] == "aegis proposal " + argv[0]
    if refusal:
        assert obj["refused"] is True and obj["reason"] == refusal and obj["next_action"]
    return obj


def test_proposal_lifecycle(queue, capsys):
    root = queue.root
    assert call(root, capsys, "list")["proposals"] == []
    call(root, capsys, "show", "unknown", code=1, refusal="missing")
    add(queue, amends="old-rule", labels=("one",), guidance=("Check it.",))
    add(queue, "mine-two", 3, status="proposal")
    add(queue, "lint-new", 3, source="lint")
    listing = call(root, capsys, "list")
    assert listing["scope"]["workspace"] == str(root)
    assert [p["id"] for p in listing["proposals"]] == ["lint-new", "mine-two", "mine-one"]
    assert listing["not_listed"] == 0
    shown = call(root, capsys, "show", "mine-one")["proposal"]
    assert shown["verdict"] == "judged at accept" and shown["evidence_status"] == "source-reported"
    assert shown["digest"] == queue.read("mine-one").digest
    assert shown["guidance"] == ["Check it."] and shown["labels"] == ["one"]
    assert call(root, capsys, "show", "mine-two")["proposal"]["verdict"] == "not evaluated"
    text = call(root, capsys, "show", "mine-one", text=True)
    assert "untrusted" in text.splitlines()[0] and "judged at accept" in text
    assert "source-reported" in text and "not checked" in text
    assert "mine-two" in call(root, capsys, "list", text=True)
    for verb, flags, decision in [("snooze", [], "snooze"), ("reject", ["--public-reason", "defer"], "reject")]:
        pid = "mine-one" if verb == "snooze" else "mine-two"
        row = call(root, capsys, verb, pid, pid, *flags)
        assert row["proposal_ids"] == [pid] and row["decision"] == decision
        if verb == "snooze":
            assert row["until"] == (datetime.now(timezone.utc).date() + timedelta(days=30)).isoformat()
        before = files(root)
        assert decision in call(root, capsys, verb, pid, *flags, text=True)
        call(root, capsys, "reject", pid, "--public-reason", "different", code=1, refusal="terminal")
        assert files(root) == before
    assert call(root, capsys, "list", "--source", "mine")["not_listed"] == 2
    assert call(root, capsys, "list", "--source", "lint")["not_listed"] == 0


def test_filters_and_closed_states(queue, capsys):
    states = {"proposal": None, "needs_draft": None, "rejected": "noise", "merged": "merge-into-rule",
              "accepted": "accept", "snoozed": "snooze"}
    for pid, decision in states.items():
        add(queue, pid, status="proposal" if pid == "proposal" else "needs_draft")
        if decision:
            queue.decide([pid], decision=decision, operation_id="earlier-" + pid)
    for pid, decision in states.items():
        view = call(queue.root, capsys, "list", "--status", pid)
        row, = view["proposals"]
        assert row["id"] == row["state"] == pid and view["not_listed"] == len(states) - 1
        assert ("until" in row) == (pid == "snoozed")
        if decision:
            for args in (["snooze", pid], ["reject", pid, "--noise"]):
                call(queue.root, capsys, *args, code=1, refusal="terminal")
    for flag in ("source", "status"):
        result = call(queue.root, capsys, "list", "--" + flag, "bad-value", code=2, refusal="invalid_" + flag)
        assert "bad-value" not in str(result)


def test_dates_and_resumed_chain(queue, capsys):
    add(queue)
    today = datetime.now(timezone.utc).date()
    for day in ("2027-1-1", "20270201", "2027-02-30", "2000-01-01", today.isoformat()):
        call(queue.root, capsys, "snooze", "mine-one", "--until", day, code=2, refusal="invalid_until")
    for index in range(2):
        pid = "mine-one" if not index else queue.resume("mine-one").proposal.id
        queue.decide([pid], decision="snooze", until="2000-01-01", operation_id=f"past-{index}")
        row, = call(queue.root, capsys, "list")["proposals"]
        assert row["id"] == pid and "until" not in row
    args = ["snooze", "mine-one", pid, "--until", "9999-12-31"]
    result = call(queue.root, capsys, *args)
    latest = call(queue.root, capsys, "show", pid)["proposal"]["resumed_as"]
    assert result["proposal_ids"] == [latest] and queue.state(latest) == "snoozed"
    before = files(queue.root)
    assert call(queue.root, capsys, *args)["until"] == "9999-12-31"
    assert files(queue.root) == before


@pytest.mark.parametrize("batch", ["public", "private", "mixed"])
@pytest.mark.parametrize("args,reason", [
    ([], "reason"), (["--reason", ""], "reason"), (["--reason", "\u200b"], "reason"),
    (["--reason", "hidden", "--noise"], "reason"), (["--reason", "x" * 4097], "invalid_reason"),
    (["--public-reason", ""], "reason"), (["--public-reason", "\u200b"], "reason"),
    (["--public-reason", "x" * 4097], "invalid_reason"),
    (["--public-reason", "hidden", "--noise"], "reason"),
    (["--public-reason", "hidden", "--reason", "hidden"], "reason"),
    (["--public-reason", "hidden", "--reason", "hidden", "--noise"], "reason"),
    (["invalid/value", "--noise"], "invalid_id"),
    ([f"more-{i}" for i in range(64)] + ["--noise"], "invalid_id"),
])
def test_invalid_rejection_before_resume(queue, capsys, args, reason, batch):
    ids = ["mine-one"]
    if batch == "public":
        add(queue)
    else:
        add(queue, source="insight", insight_ids=("ins-example",))
        if batch == "mixed":
            add(queue, "other")
            ids.append("other")
    queue.decide(ids, decision="snooze", until="2000-01-01", operation_id="past")
    before = files(queue.root)
    home = files(queue.home)
    for text in (True, False):
        error = call(queue.root, capsys, "reject", *ids, *args, code=2, refusal=reason, text=text)
        assert all(s not in str(error) for s in ("hidden", "invalid/value", "xxxx", "more-63"))
        assert files(queue.root) == before
        assert files(queue.home) == home


@pytest.mark.parametrize("mixed", [False, True])
def test_noise_with_insight_never_reports_a_reason(queue, capsys, mixed):
    add(queue, source="insight", insight_ids=("ins-example",))
    ids = ["mine-one"]
    if mixed:
        add(queue, "other")
        ids.append("other")
    args = ["reject", *ids, "--noise"]
    assert call(queue.root, capsys, *args)["reason_place"] is None
    assert "reason stored in:" not in call(queue.root, capsys, *args, text=True)


@pytest.mark.parametrize("verb,flags", [("reject", ["--noise"]), ("snooze", [])])
def test_batch_preflight_and_retry(queue, capsys, verb, flags):
    add(queue)
    add(queue, "other")
    add(queue, "closed")
    queue.decide(["closed"], decision="noise", operation_id="close")
    queue.decide(["other"], decision="snooze", until="2000-01-01", operation_id="old")
    before = files(queue.root)
    for extra, why in [("unknown", "missing"), ("closed", "terminal")]:
        call(queue.root, capsys, verb, "mine-one", "other", extra, *flags, code=1, refusal=why)
        assert files(queue.root) == before
    first = call(queue.root, capsys, verb, "mine-one", "other", *flags)
    assert first["reason_place"] is None
    assert len(first["proposal_ids"]) == 2 and "other" not in first["proposal_ids"]
    saved = files(queue.root)
    repeated = call(queue.root, capsys, verb, "other", "mine-one", *flags)
    assert "reason stored in:" not in call(queue.root, capsys, verb, "other", "mine-one", *flags, text=True)
    assert repeated["proposal_ids"] == first["proposal_ids"] and files(queue.root) == saved


@pytest.mark.parametrize("verb,flags", [("reject", ["--noise"]), ("snooze", []),
                                        ("reject", ["--public-reason", "reviewed"])])
def test_file_changed_between_resolving_and_deciding(queue, capsys, monkeypatch, verb, flags):
    add(queue)
    path = queue.root / ".aegis/proposals/mine-one.md"
    first = path.read_bytes()
    resolve = ProposalStore.decision_targets

    def edited(store, ids, **kwargs):
        targets = resolve(store, ids, **kwargs)
        path.write_bytes(first.replace(b"revision: 1", b"revision: 2"))
        return targets

    monkeypatch.setattr(ProposalStore, "decision_targets", edited)
    call(queue.root, capsys, verb, "mine-one", *flags, code=1, refusal="stale")
    assert path.read_bytes() != first and queue.read("mine-one").proposal.revision == 2
    assert not (queue.root / ".aegis/proposals/decisions").exists()
    # The file is stable now: the same call decides revision 2, and once only.
    for _ in range(2):
        assert call(queue.root, capsys, verb, "mine-one", *flags)["proposal_ids"] == ["mine-one"]
        saved = files(queue.root)
    assert call(queue.root, capsys, verb, "mine-one", *flags) and files(queue.root) == saved
    row, = (queue.root / ".aegis/proposals/decisions").glob("*.json")
    assert json.loads(row.read_bytes())["revisions"] == {"mine-one": 2}


@pytest.mark.parametrize("verb,flags,state", [("reject", ["--public-reason", "not useful"], "rejected"),
                                              ("snooze", ["--until", "9999-12-31"], "snoozed")])
def test_text_changed_after_a_decision_is_open_again(queue, capsys, verb, flags, state):
    add(queue, hypothesis="first text")
    path = queue.root / ".aegis/proposals/mine-one.md"
    first = path.read_bytes()
    texts = (first, first.replace(b"first text", b"other text"))
    for number, raw in enumerate(texts, 1):
        path.write_bytes(raw)
        row, = call(queue.root, capsys, "list")["proposals"]
        shown = call(queue.root, capsys, "show", "mine-one")["proposal"]
        assert row["state"] == shown["state"] == "needs_draft" and "until" not in shown
        # The same call decides each text once.
        for _ in range(2):
            assert call(queue.root, capsys, verb, "mine-one", *flags)["proposal_ids"] == ["mine-one"]
            assert len(list((queue.root / ".aegis/proposals/decisions").glob("*.json"))) == number
        assert call(queue.root, capsys, "show", "mine-one")["proposal"]["state"] == state
    saved = files(queue.root)
    for raw in texts:
        path.write_bytes(raw)
        assert call(queue.root, capsys, "show", "mine-one")["proposal"]["state"] == state
        call(queue.root, capsys, verb, "mine-one", *flags)
    assert files(queue.root) == saved


def test_file_changed_during_the_publication(queue, capsys, monkeypatch):
    add(queue)
    add(queue, "mine-two")
    path = queue.root / ".aegis/proposals/mine-one.md"
    first, publish = path.read_bytes(), store_module._publish

    def changing(*args, **kwargs):
        publish(*args, **kwargs)
        path.write_bytes(first.replace(b"revision: 1", b"revision: 2"))

    monkeypatch.setattr(store_module, "_publish", changing)
    refused = call(queue.root, capsys, "reject", "mine-one", "mine-two", "--noise", code=1, refusal="stale")
    monkeypatch.setattr(store_module, "_publish", publish)
    # The decision stands for the file that did not change. The advice leads to the one that is open.
    assert "aegis proposal list" in refused["next_action"]
    assert call(queue.root, capsys, "show", "mine-two")["proposal"]["state"] == "rejected"
    row, = call(queue.root, capsys, "list")["proposals"]
    assert (row["id"], row["state"]) == ("mine-one", "needs_draft")
    call(queue.root, capsys, "reject", "mine-one", "--noise")
    rows = [json.loads(row.read_bytes()) for row in (queue.root / ".aegis/proposals/decisions").glob("*.json")]
    assert sorted(row["revisions"]["mine-one"] for row in rows) == [1, 2]
    assert len({row["digests"]["mine-one"] for row in rows}) == 2


@pytest.mark.parametrize("private", [True, False])
def test_reason_destination(queue, capsys, private):
    if private:
        add(queue, source="insight", insight_ids=("ins-example",))
    else:
        add(queue)
    reason = "duplicate review"
    before, home = files(queue.root), files(queue.home)
    wrong = "--public-reason" if private else "--reason"
    error = call(queue.root, capsys, "reject", "mine-one", wrong, reason, code=2, refusal="reason_place")
    assert reason not in str(error)
    assert files(queue.root) == before and files(queue.home) == home
    args = ["reject", "mine-one", "--reason" if private else "--public-reason", reason]
    place = "private log" if private else "repository"
    assert call(queue.root, capsys, *args)["reason_place"] == place
    assert "reason stored in: " + place in call(queue.root, capsys, *args, text=True).splitlines()
    assert reason not in str(call(queue.root, capsys, *args))
    assert reason not in call(queue.root, capsys, *args, text=True)
    assert (reason.encode() in b"".join(files(queue.root).values())) is not private
    if private:
        assert json.loads(insights_path(queue.root, home=Path.home()).read_bytes())["reason"] == reason
    else:
        path, = (queue.root / ".aegis/proposals/decisions").glob("*.json")
        assert json.loads(path.read_bytes())["reason"] == reason


def test_changed_proposal_cannot_publish_private_reason(queue, capsys):
    add(queue, source="insight", insight_ids=("ins-example",))
    path = queue.root / ".aegis/proposals/mine-one.md"
    raw = path.read_bytes().replace(b'"insight"', b'"mine"')
    path.write_bytes(raw.replace(b'insight_ids:\n  - "ins-example"', b'insight_ids: []'))
    before = files(queue.root)
    log = insights_path(queue.root, home=queue.home)
    reason = "about a person"
    for text in (True, False):
        error = call(queue.root, capsys, "reject", "mine-one", "--reason", reason,
                     code=2, refusal="reason_place", text=text)
        assert reason not in str(error)
        if not text:
            assert "reason_place" not in error
        assert files(queue.root) == before and not log.exists()
    args = ["reject", "mine-one", "--public-reason", reason]
    assert call(queue.root, capsys, *args)["reason_place"] == "repository"
    row, = (path.parent / "decisions").glob("*.json")
    assert json.loads(row.read_bytes())["reason"] == reason
    saved = files(queue.root)
    assert "reason stored in: repository" in call(queue.root, capsys, *args, text=True).splitlines()
    error = call(queue.root, capsys, "reject", "mine-one", "--public-reason", "other words",
                 code=1, refusal="terminal")
    assert "other words" not in str(error)
    assert files(queue.root) == saved and not log.exists()


@pytest.mark.parametrize("expired", [False, True])
@pytest.mark.parametrize("private", [False, True])
def test_batch_reason_preflight(queue, capsys, private, expired):
    add(queue)
    if private:
        add(queue, "other", source="insight", insight_ids=("ins-example",))
    else:
        add(queue, "other")
    ids = ["mine-one", "other"]
    if expired:
        queue.decide(ids, decision="snooze", until="2000-01-01", operation_id="past")
    before, home = files(queue.root), files(queue.home)
    wrong, right = ("--public-reason", "--reason") if private else ("--reason", "--public-reason")
    for text in (True, False):
        error = call(queue.root, capsys, "reject", *ids, wrong, "batch explanation",
                     code=2, refusal="reason_place", text=text)
        assert "batch explanation" not in str(error)
        assert files(queue.root) == before and files(queue.home) == home
    result = call(queue.root, capsys, "reject", *ids, right, "batch explanation")
    assert result["reason_place"] == ("private log" if private else "repository")
    assert (b"batch explanation" in b"".join(files(queue.root).values())) is not private
    assert (b"batch explanation" in b"".join(files(queue.home).values())) is private


@pytest.mark.parametrize("args", [["list"], ["show", "mine-one"], ["snooze", "mine-one"],
                                  ["reject", "mine-one", "--noise"]])
@pytest.mark.parametrize("text", [False, True])
def test_workspace_and_platform_refusals(tmp_path, capsys, monkeypatch, args, text):
    call(tmp_path, capsys, *args, code=1, refusal="workspace_unavailable", text=text)
    assert not list(tmp_path.iterdir())
    (tmp_path / ".aegis").mkdir()
    monkeypatch.setattr(store_module, "descriptor_supported", lambda: False)
    call(tmp_path, capsys, *args, code=1, refusal="unsupported", text=text)
    assert list((tmp_path / ".aegis").iterdir()) == []
    pin = tmp_path / "other"
    (pin / ".aegis").mkdir(parents=True)
    result = program(tmp_path, args + ([] if text else ["--json"]), AEGIS_WORKSPACE=str(pin))
    assert result.returncode == 1 and str(pin) not in result.stdout + result.stderr
    if text:
        assert result.stderr.startswith("refused: workspace_hold\nnext_action: ")
    else:
        head = json.loads(result.stdout)
        assert head["reason"] == "workspace_hold" and head["scope"]["workspace"] is None


def test_untrusted_data(queue, capsys):
    add(queue, labels=("replace-me",))
    path = queue.root / ".aegis/proposals/mine-one.md"
    raw = path.read_bytes()
    path.write_bytes(raw.replace(b"replace-me", br"\u001b[31mwarning\u202e"))
    output = call(queue.root, capsys, "show", "mine-one", text=True)
    assert "warning" in output and "\x1b" not in output and "\u202e" not in output
    path.write_bytes(raw.replace(b'needs_draft', b'accepted'))
    for code in ("invalid", "unsafe"):
        for args in (["list"], ["show", "mine-one"], ["snooze", "mine-one"], ["reject", "mine-one", "--noise"]):
            for text in (True, False):
                call(queue.root, capsys, *args, code=1, refusal=code, text=text)
        if code == "invalid":
            target = path.rename(queue.root / "target")
            symlink_or_skip(target, path)


def program(root, args, **overrides):
    script = "import sys; from aegis_cli.cli import main; sys.exit(main(sys.argv[1:]))"
    return subprocess.run([sys.executable, "-c", script, "proposal", *args, "--workspace", str(root)],
                          env={**os.environ, **overrides}, capture_output=True, text=True, timeout=30)


def test_simultaneous_reject(queue):
    add(queue)
    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(lambda _: program(queue.root, ["reject", "mine-one", "--noise"]), range(3)))
    assert [r.returncode for r in results] == [0, 0, 0]
    assert queue.state("mine-one") == "rejected"
    assert len(list((queue.root / ".aegis/proposals/decisions").glob("*.json"))) == 1


def test_parser_and_advice(capsys):
    from aegis_cli.proposal import ADVICE

    categories = ProposalError.__doc__.split("Categories: ")[1].split(".")[0]
    assert all(ADVICE.get(word.strip()) for word in categories.split(","))
    assert "reason_place" in categories
    for code in ("reason", "reason_place"):
        assert all(flag in ADVICE[code] for flag in ("--reason", "--public-reason", "--noise"))
    with pytest.raises(SystemExit) as help_exit:
        main(["proposal", "list", "--help"])
    assert help_exit.value.code == 0
    assert ", ".join(SOURCES) in " ".join(capsys.readouterr().out.split())
    script = ("import sys; from aegis_cli.cli import main; main([]); "
              "assert not any(s.startswith('aegis_core.proposals') for s in sys.modules)")
    subprocess.run([sys.executable, "-c", script], check=True, capture_output=True, timeout=30)
