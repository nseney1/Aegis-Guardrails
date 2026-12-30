# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Behaviour of the immutable team register and the views derived from it."""
import contextlib
import errno
import hashlib
import json
import multiprocessing
import os
import shutil
import signal
from types import SimpleNamespace

import pytest

from aegis_core import primitives, storage, storage_confined, team_register
from tests.conftest import symlink_or_skip


_RECORD = "aegis.team.register.record/v1"
_VIEWS = ("policy", "questions", "governance", "all")


@pytest.fixture
def store(tmp_path):
    if not storage.confined_descriptor_supported():
        pytest.skip("requires descriptor-relative nofollow operations")
    root = tmp_path / "workspace"
    root.mkdir()
    return root


def _body(kind, words=None, ref=None, **extra):
    if kind == "decision":
        item = {
            "type": "decision",
            "subject": {"ref": "retention-period" if ref is None else ref},
            "words": "Keep the operational records for a stated period." if words is None else words,
            "source": [{"ref": "retention-note"}],
        }
    else:
        item = {
            "type": "question",
            "subject": {"ref": "retention-question" if ref is None else ref},
            "words": "How long is the operational record period?" if words is None else words,
            "source": [{"ref": "retention-note"}],
            "needed_actor": "owner",
        }
    item.update(extra)
    return item


def _stored(kind, moment=100, **extra):
    record = {"schema": _RECORD, "recorded_at": primitives.utc_stamp(moment)}
    record.update(_body(kind, **extra))
    return record


def _canonical(record):
    payload = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    digest = hashlib.sha256(payload.encode("ascii")).hexdigest()[:32]
    prefix = "d" if record["type"] == "decision" else "q"
    return "%s-%s" % (prefix, digest)


def _plant(root, record):
    rid = _canonical(record)
    folder = root / ".aegis" / "team" / "register"
    folder.mkdir(parents=True, exist_ok=True)
    text = json.dumps(record, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    (folder / ("%s.json" % rid)).write_text(text, encoding="utf-8")
    return rid


def _folder(root):
    return root / ".aegis" / "team" / "register"


def _record_names(root):
    folder = _folder(root)
    if not folder.is_dir():
        return []
    return sorted(path.name for path in folder.iterdir() if path.name.endswith(".json"))


def _forbid_state_words(value):
    if type(value) is str:
        assert value != "approved"
        assert "applied" not in value
    elif type(value) is dict:
        for key, item in value.items():
            assert "applied" not in key
            if key != "answered_unapproved":
                assert "approved" not in key
            _forbid_state_words(item)
    elif type(value) is list:
        for item in value:
            _forbid_state_words(item)


def _head(result, kind, now):
    assert list(result)[:5] == ["schema", "source", "aegis_version", "checked_at", "scope"]
    assert result["schema"] == "aegis.team.register.%s/v1" % kind
    assert result["source"] == "aegis team register"
    assert result["scope"] == {}
    if now is not None:
        assert result["checked_at"] == primitives.utc_stamp(now)
    _forbid_state_words(result)
    return json.dumps(result)


def _hold(result, reason, kind="view", now=100):
    _head(result, kind, now)
    assert result["refused"] is True
    assert result["status"] == "hold"
    assert result["reason"] == reason
    assert result["exit_code"] == 1
    assert result["next_action"]
    assert "rows" not in result
    assert result["records"] == sorted(set(result["records"]))
    assert len(result["records"]) <= 16


def _refusal(result, reason, kind="add", now=100, code=1):
    dumped = _head(result, kind, now)
    assert result["refused"] is True
    assert result["status"] == "refused"
    assert result["reason"] == reason
    assert result["exit_code"] == code
    assert result["next_action"]
    assert "rows" not in result
    assert len(result["records"]) <= 16
    return dumped


def _done(result, kind, now=100):
    _head(result, kind, now)
    assert result["refused"] is False
    assert result["status"] == "done"
    assert result["exit_code"] == 0


def _views(root, now=100):
    found = {name: team_register.view(root, name, now=now) for name in _VIEWS}
    found["audit"] = team_register.audit(root, now=now)
    return found


def _fault_bytes(name):
    schema = b'{"schema": "aegis.team.register.record/v1"'
    if name == "cutoff":
        return schema
    if name == "empty":
        return b""
    if name == "utf8":
        return b"\xff"
    if name == "json_list":
        return b"[]"
    if name == "deep":
        return (b'{"k":' * 40) + b"1" + (b"}" * 40)
    if name == "unknown_schema":
        return b'{"schema": "aegis.other/v1"}\n'
    if name == "missing_schema":
        return b'{"type": "decision"}\n'
    raise AssertionError(name)


def _write_fault(root, name):
    folder = _folder(root)
    folder.mkdir(parents=True, exist_ok=True)
    if name == "doubled":
        record = _stored("decision")
        rendered = json.dumps(record, sort_keys=True, indent=2, ensure_ascii=False)
        marker = '"words": ' + json.dumps(record["words"])
        rendered = rendered.replace(marker, marker + ",\n  " + marker, 1)
        (folder / (_canonical(record) + ".json")).write_text(rendered + "\n", encoding="utf-8")
        return
    if name == "unknown_field":
        record = _stored("decision")
        record["note"] = "marker-value"
        _plant(root, record)
        return
    if name == "oversize":
        record = _stored("decision")
        raw = (json.dumps(record, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        padded = raw + b" " * (team_register.MAX_RECORD_BYTES + 1 - len(raw))
        (folder / (_canonical(record) + ".json")).write_bytes(padded)
        return
    (folder / ("d-" + ("ab" * 16) + ".json")).write_bytes(_fault_bytes(name))


def _fault_reason(name):
    if name in ("unknown_schema", "missing_schema"):
        return "unknown_schema"
    return "unreadable_record"


def _call(root, kind):
    if kind == "view":
        return team_register.view(root, "all", now=100)
    if kind == "audit":
        return team_register.audit(root, now=100)
    return team_register.add(root, _body("decision", words="Keep a further period."), now=300)


def test_constants():
    assert team_register.MAX_RECORD_BYTES == 131072
    assert team_register.MAX_RECORDS == 10000
    assert team_register.MAX_TOTAL_BYTES == 67108864


def test_missing_folder_holds_without_creating_and_add_creates(store):
    for kind, call in (("view", lambda: team_register.view(store, "policy", now=100)),
                       ("audit", lambda: team_register.audit(store, now=100))):
        _hold(call(), "register_missing", kind)
        assert not (store / ".aegis").exists()
    added = team_register.add(store, _body("decision"), now=100)
    _done(added, "add")
    assert added["already_recorded"] is False
    assert added["state"] == "current"
    assert added["path"] == ".aegis/team/register/%s.json" % added["id"]
    assert _record_names(store) == ["%s.json" % added["id"]]
    opened = (store / added["path"]).read_text(encoding="utf-8")
    parsed = json.loads(opened)
    assert opened == json.dumps(parsed, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    assert _canonical(parsed) == added["id"]
    assert "id" not in parsed


def test_empty_folder_and_ignored_names_are_missing(store):
    folder = _folder(store)
    folder.mkdir(parents=True)
    _hold(team_register.view(store, "all", now=100), "register_missing")
    (folder / ".gitkeep").write_text("", encoding="utf-8")
    _hold(team_register.audit(store, now=100), "register_missing", "audit")
    added = team_register.add(store, _body("question"), now=100)
    _done(added, "add")
    assert added["state"] == "open"
    assert (folder / ".gitkeep").is_file()


@pytest.mark.parametrize("kind", ["decision", "question"])
def test_first_record_views(store, kind):
    added = team_register.add(store, _body(kind), now=100)
    _done(added, "add")
    found = _views(store)
    for name in _VIEWS:
        _done(found[name], "view")
        assert found[name]["total_records"] == 1
        assert found[name]["register_sha256"]
        assert found[name]["findings"] == []
    assert [row["id"] for row in found["all"]["rows"]] == [added["id"]]
    row = found["all"]["rows"][0]
    assert row["state"] == ("current" if kind == "decision" else "open")
    assert row["redacted"] is False
    assert row["needed_actors"] == (["owner"] if kind == "question" else [])
    assert row["superseded_by"] == [] and row["about_by"] == []
    if kind == "decision":
        assert found["policy"]["count"] == 1 and found["questions"]["count"] == 0
        assert found["governance"]["count"] == 0
        assert row["approval"] == "pending" and row["approval_reason"] == "unsigned"
        assert "answered_by" not in row and "answer_records" not in row
    else:
        assert found["policy"]["count"] == 0 and found["questions"]["count"] == 1
        assert row["answered_by"] is None and row["answer_records"] == []
        assert row["answer_approval"] is None
        assert "approval" not in row
    assert found["questions"]["answered_unapproved"] == 0
    audit = found["audit"]
    assert audit["status"] == "clean" and audit["exit_code"] == 0 and audit["refused"] is False
    assert "rows" not in audit and audit["total_records"] == 1
    counts = {"decision": {"current": 0, "superseded": 0},
              "question": {"open": 0, "answered": 0, "superseded": 0}}
    counts[kind][{"decision": "current", "question": "open"}[kind]] = 1
    assert audit["counts"] == counts
    digest = hashlib.sha256((added["id"] + "\n").encode("ascii")).hexdigest()
    assert found["all"]["register_sha256"] == digest


@pytest.mark.parametrize("kind", ["decision", "question"])
def test_same_request_again_keeps_one_file(store, kind):
    body = _body(kind)
    first = team_register.add(store, body, now=100)
    before = (store / first["path"]).read_bytes()
    second = team_register.add(store, body, now=250)
    _done(second, "add", 250)
    assert second["already_recorded"] is True
    assert second["id"] == first["id"]
    assert second["state"] == first["state"]
    assert (store / first["path"]).read_bytes() == before
    assert _record_names(store) == ["%s.json" % first["id"]]
    found = _views(store, 260)
    assert found["all"]["count"] == 1 and found["all"]["rows"][0]["id"] == first["id"]
    assert found["audit"]["total_records"] == 1 and found["audit"]["status"] == "clean"
    if kind == "decision":
        assert found["policy"]["count"] == 1 and found["questions"]["count"] == 0
        assert found["governance"]["count"] == 0
    else:
        assert found["questions"]["count"] == 1 and found["policy"]["count"] == 0
        assert found["governance"]["count"] == 0


def test_smallest_id_wins_when_content_matches(store):
    first = _plant(store, _stored("decision", 100))
    second = _plant(store, _stored("decision", 200))
    result = team_register.add(store, _body("decision"), now=300)
    _done(result, "add", 300)
    assert result["already_recorded"] is True
    assert result["id"] == min(first, second)
    assert _record_names(store) == sorted("%s.json" % rid for rid in (first, second))


@pytest.mark.parametrize("kind", ["decision", "question"])
def test_unknown_target_and_wrong_type(store, kind):
    missing = "d-" + ("ab" * 16)
    early = team_register.add(store, _body(kind, words="Keep a missing target.", supersedes=[missing]), now=90)
    early_dump = _refusal(early, "unknown_record", now=90)
    assert early["records"] == [missing]
    assert "missing target" not in early_dump
    assert _record_names(store) == []
    other = "question" if kind == "decision" else "decision"
    present = team_register.add(store, _body(other), now=100)
    unknown = team_register.add(store, _body(kind, words="Keep another period.", supersedes=[missing]), now=110)
    dumped = _refusal(unknown, "unknown_record", now=110)
    assert missing in unknown["records"]
    assert "another period" not in dumped
    wrong = team_register.add(store, _body(kind, words="Keep a typed period.", supersedes=[present["id"]]), now=120)
    _refusal(wrong, "unknown_record", now=120)
    assert present["id"] in wrong["records"]
    kept = [present["id"]]
    if kind == "decision":
        extra = team_register.add(store, _body("decision", ref="typed-period",
                                              words="Keep a typed decision."), now=125)
        _done(extra, "add", 125)
        kept.append(extra["id"])
        answered = team_register.add(store, _body("decision", words="Answer the other record.",
                                                 answers=[extra["id"]]), now=130)
        _refusal(answered, "unknown_record", now=130)
        assert extra["id"] in answered["records"]
        missing_question = "q-" + ("11" * 16)
        missing_answer = team_register.add(store, _body("decision", words="Answer a missing question.",
                                                       answers=[missing_question]), now=140)
        _refusal(missing_answer, "unknown_record", now=140)
        assert missing_answer["records"] == [missing_question]
    assert _record_names(store) == sorted("%s.json" % rid for rid in kept)
    found = _views(store, 160)
    assert sorted(row["id"] for row in found["all"]["rows"]) == sorted(kept)
    assert found["audit"]["status"] == "clean" and found["audit"]["total_records"] == len(kept)


def test_unknown_about_is_recorded_and_open(store):
    missing = "q-" + ("cd" * 16)
    added = team_register.add(store, _body("question", about=missing), now=100)
    _done(added, "add")
    found = _views(store)
    assert found["questions"]["count"] == 1
    assert found["questions"]["rows"][0]["state"] == "open"
    assert found["all"]["findings"] == [{"finding": "dangling_about", "record": added["id"], "target": missing}]
    audit = found["audit"]
    assert audit["status"] == "findings" and audit["exit_code"] == 1 and audit["refused"] is False
    assert audit["findings"] == found["all"]["findings"]
    assert "rows" not in audit


def test_about_an_existing_record_links_both_rows(store):
    decision = team_register.add(store, _body("decision"), now=100)
    question = team_register.add(store, _body("question", about=decision["id"]), now=110)
    found = team_register.view(store, "all", now=120)
    _done(found, "view", 120)
    rows = {row["id"]: row for row in found["rows"]}
    assert rows[question["id"]]["about"] == decision["id"]
    assert rows[decision["id"]]["about_by"] == [question["id"]]
    assert found["findings"] == []


def test_supersede_keeps_bytes_and_names_both_sides(store):
    first = team_register.add(store, _body("decision", words="Keep the first period."), now=100)
    before = (store / first["path"]).read_bytes()
    second = team_register.add(store, _body("decision", words="Keep the revised period.",
                                            supersedes=[first["id"]]), now=110)
    _done(second, "add", 110)
    assert second["state"] == "current"
    assert (store / first["path"]).read_bytes() == before
    found = _views(store, 120)
    assert [row["id"] for row in found["policy"]["rows"]] == [second["id"]]
    assert found["questions"]["count"] == 0 and found["governance"]["count"] == 0
    assert found["audit"]["status"] == "clean"
    assert found["audit"]["counts"]["decision"] == {"current": 1, "superseded": 1}
    rows = {row["id"]: row for row in found["all"]["rows"]}
    assert rows[first["id"]]["superseded_by"] == [second["id"]]
    assert rows[first["id"]]["state"] == "superseded"
    assert rows[second["id"]]["supersedes"] == [first["id"]]
    assert rows[second["id"]]["state"] == "current"
    names = _record_names(store)
    again = team_register.add(store, _body("decision", words="Keep a third period.",
                                           supersedes=[first["id"]]), now=130)
    _refusal(again, "already_superseded", now=130)
    assert again["records"] == [second["id"]]
    assert _record_names(store) == names


def test_question_supersede_and_second_attempt(store):
    first = team_register.add(store, _body("question"), now=100)
    second = team_register.add(store, _body("question", words="Which period applies now?",
                                            needed_actor="lane", supersedes=[first["id"]]), now=110)
    _done(second, "add", 110)
    assert second["state"] == "open"
    found = _views(store, 120)
    assert [row["id"] for row in found["questions"]["rows"]] == [second["id"]]
    assert found["policy"]["count"] == 0 and found["governance"]["count"] == 0
    assert found["audit"]["counts"]["question"] == {"open": 1, "answered": 0, "superseded": 1}
    rows = {row["id"]: row for row in found["all"]["rows"]}
    assert rows[first["id"]]["needed_actors"] == ["owner"]
    assert rows[second["id"]]["needed_actors"] == ["lane", "owner"]
    assert rows[second["id"]]["state"] == "open"
    again = team_register.add(store, _body("question", words="Ask once more.",
                                           supersedes=[first["id"]]), now=130)
    _refusal(again, "already_superseded", now=130)
    assert again["records"] == [second["id"]]


def test_answer_then_supersede_retargets(store):
    question = team_register.add(store, _body("question"), now=100)
    question_bytes = (store / question["path"]).read_bytes()
    answer = team_register.add(store, _body("decision", words="Keep the records for one year.",
                                            answers=[question["id"]]), now=110)
    _done(answer, "add", 110)
    assert (store / question["path"]).read_bytes() == question_bytes
    found = _views(store, 120)
    assert found["questions"]["count"] == 0
    assert found["questions"]["answered_unapproved"] == 1
    assert found["questions"]["total_records"] == 2
    row = {item["id"]: item for item in found["all"]["rows"]}[question["id"]]
    assert row["state"] == "answered"
    assert row["answered_by"] == answer["id"]
    assert row["answer_records"] == [answer["id"]]
    assert row["answer_approval"] == "pending"
    later = team_register.add(store, _body("decision", words="Keep the records for two years.",
                                           supersedes=[answer["id"]]), now=130)
    _done(later, "add", 130)
    assert (store / question["path"]).read_bytes() == question_bytes
    assert (store / answer["path"]).read_bytes()
    again = team_register.view(store, "all", now=140)
    retargeted = {item["id"]: item for item in again["rows"]}[question["id"]]
    assert retargeted["answered_by"] == later["id"]
    assert retargeted["answer_approval"] == "pending"
    assert retargeted["answer_records"] == [answer["id"]]
    quiet = team_register.view(store, "questions", now=140)
    assert quiet["count"] == 0 and quiet["answered_unapproved"] == 1 and quiet["total_records"] == 3


def test_already_answered_writes_nothing(store):
    question = team_register.add(store, _body("question"), now=100)
    answer = team_register.add(store, _body("decision", words="Keep the records for one year.",
                                            answers=[question["id"]]), now=110)
    names = _record_names(store)
    refused = team_register.add(store, _body("decision", words="Keep the records for two years.",
                                             answers=[question["id"]]), now=120)
    _refusal(refused, "already_answered", now=120)
    assert refused["records"] == [answer["id"]]
    assert _record_names(store) == names
    quiet = team_register.view(store, "questions", now=120)
    assert quiet["count"] == 0 and quiet["answered_unapproved"] == 1
    assert team_register.view(store, "policy", now=120)["count"] == 1
    assert team_register.audit(store, now=120)["status"] == "clean"
    question_id = team_register.add(store, _body("question"), now=100)["id"]
    superseded = team_register.add(store, _body("question", words="Which later period applies?",
                                               supersedes=[question["id"]]), now=130)
    refused_old = team_register.add(store, _body("decision", words="Answer the old question.",
                                                answers=[question["id"]]), now=140)
    _refusal(refused_old, "already_superseded", now=140)
    assert refused_old["records"] == [superseded["id"]]
    assert question_id


def test_already_answered_names_the_current_end(store):
    question = team_register.add(store, _body("question"), now=100)
    answer = team_register.add(store, _body("decision", words="Keep the records for one year.",
                                            answers=[question["id"]]), now=110)
    later = team_register.add(store, _body("decision", words="Keep the records for two years.",
                                           supersedes=[answer["id"]]), now=120)
    _done(later, "add", 120)
    names = _record_names(store)
    refused = team_register.add(store, _body("decision", words="Keep the records for three years.",
                                             answers=[question["id"]]), now=130)
    _refusal(refused, "already_answered", now=130)
    assert refused["records"] == [later["id"]]
    assert _record_names(store) == names
    repair = team_register.add(store, _body("decision", words="Keep one stated period.",
                                            supersedes=[later["id"]], answers=[question["id"]]), now=140)
    _done(repair, "add", 140)
    quiet = team_register.view(store, "questions", now=150)
    assert quiet["count"] == 0 and quiet["answered_unapproved"] == 1
    row = {item["id"]: item for item in team_register.view(store, "all", now=150)["rows"]}[question["id"]]
    assert row["answered_by"] == repair["id"] and row["state"] == "answered"


def test_two_answers_conflict_then_repair(store):
    question = team_register.add(store, _body("question"), now=100)
    first = team_register.add(store, _body("decision", words="Keep the records for one year.",
                                           answers=[question["id"]]), now=110)
    second = team_register.add(store, _body("decision", words="Keep the records for two years.",
                                            answers=[question["id"]]), now=120)
    _refusal(second, "already_answered", now=120)
    # Two current answers are planted as a merge of two branches.
    other = _stored("decision", 120, words="Keep the records for two years.", answers=[question["id"]])
    other_id = _plant(store, other)
    found = _views(store, 130)
    assert found["questions"]["count"] == 1
    assert found["questions"]["rows"][0]["state"] == "open"
    assert found["all"]["findings"] == [
        {"finding": "answer_conflict", "record": question["id"], "target": target}
        for target in sorted((first["id"], other_id))
    ]
    assert found["audit"]["status"] == "findings" and found["audit"]["exit_code"] == 1
    assert found["audit"]["refused"] is False and found["audit"]["findings"] == found["all"]["findings"]
    unrelated = team_register.add(store, _body("decision", ref="unrelated-period",
                                              words="Keep an unrelated period."), now=135)
    _done(unrelated, "add", 135)
    repair = team_register.add(store, _body("decision", words="Keep the records for one stated period.",
                                            supersedes=[first["id"], other_id], answers=[question["id"]]), now=140)
    _done(repair, "add", 140)
    quiet = team_register.view(store, "questions", now=150)
    assert quiet["count"] == 0 and quiet["answered_unapproved"] == 1
    row = {item["id"]: item for item in team_register.view(store, "all", now=150)["rows"]}[question["id"]]
    assert row["state"] == "answered" and row["answered_by"] == repair["id"]
    assert team_register.audit(store, now=150)["findings"] == []


def test_answer_conflict_stays_visible_when_the_question_is_superseded(store):
    question = team_register.add(store, _body("question"), now=100)
    ends = sorted(_plant(store, _stored("decision", 110, words="Keep the records for %s." % period,
                                        answers=[question["id"]])) for period in ("one year", "two years"))
    later = team_register.add(store, _body("question", words="Which period holds now?",
                                           supersedes=[question["id"]]), now=120)
    _done(later, "add", 120)
    found = _views(store, 130)
    expected = [{"finding": "answer_conflict", "record": question["id"], "target": target} for target in ends]
    assert found["audit"]["status"] == "findings" and found["audit"]["findings"] == expected
    assert found["all"]["findings"] == expected
    states = {row["id"]: row["state"] for row in found["all"]["rows"]}
    assert states[question["id"]] == "superseded" and states[later["id"]] == "open"
    repair = team_register.add(store, _body("decision", words="Keep one stated period.",
                                            supersedes=ends), now=140)
    _done(repair, "add", 140)
    assert team_register.audit(store, now=150)["status"] == "clean"


def test_governance_inherits_needed_actor(store):
    first = team_register.add(store, _body("decision", needed_actor="owner"), now=100)
    second = team_register.add(store, _body("decision", words="Keep the same period, plain wording.",
                                            supersedes=[first["id"]]), now=110)
    third = team_register.add(store, _body("decision", words="Keep the same period, still plain.",
                                           supersedes=[second["id"]]), now=120)
    found = _views(store, 130)
    assert [row["id"] for row in found["governance"]["rows"]] == [third["id"]]
    row = found["governance"]["rows"][0]
    assert row["needed_actors"] == ["owner"] and row["approval"] == "pending"
    assert row["approval_reason"] == "unsigned"
    assert [item["id"] for item in found["policy"]["rows"]] == [third["id"]]
    everyone = {item["id"]: item for item in found["all"]["rows"]}
    assert everyone[first["id"]]["state"] == "superseded"
    assert "needed_actor" not in everyone[third["id"]]


def test_needed_actor_on_the_record_on_both_and_on_none(store):
    plain = team_register.add(store, _body("decision", ref="plain-period"), now=100)
    owned = team_register.add(store, _body("decision", ref="owned-period", needed_actor="owner"), now=110)
    both = team_register.add(store, _body("decision", ref="both-period", words="Name both roles.",
                                          needed_actor="lane", supersedes=[owned["id"]]), now=120)
    found = team_register.view(store, "governance", now=130)
    rows = {row["id"]: row for row in found["rows"]}
    assert plain["id"] not in rows
    assert rows[both["id"]]["needed_actors"] == ["lane", "owner"]
    assert owned["id"] not in rows
    solo = team_register.add(store, _body("decision", ref="solo-period", needed_actor="coordinator"), now=140)
    _done(solo, "add", 140)
    later = team_register.view(store, "governance", now=150)
    later_rows = {row["id"]: row for row in later["rows"]}
    assert later_rows[solo["id"]]["needed_actors"] == ["coordinator"]
    assert later_rows[solo["id"]]["approval"] == "pending"
    assert later_rows[solo["id"]]["approval_reason"] == "unsigned"
    assert plain["id"] not in later_rows


def test_signatures_stay_pending(store):
    short = "a" * 40
    long = "b" * 64
    signed = team_register.add(store, _body("decision", signatures=[short, long]), now=100)
    _done(signed, "add")
    row = team_register.view(store, "policy", now=100)["rows"][0]
    assert row["approval"] == "pending" and row["approval_reason"] == "not_checked"
    assert row["signatures"] == [short, long]
    bare = team_register.add(store, _body("decision", ref="unsigned-period"), now=110)
    bare_row = {item["id"]: item for item in team_register.view(store, "all", now=120)["rows"]}[bare["id"]]
    assert bare_row["approval_reason"] == "unsigned"
    refused = team_register.add(store, _body("decision", ref="bad-signature", signatures=["abc"]), now=130)
    _refusal(refused, "invalid_request", now=130, code=2)


def test_questions_view_counts_answered_unapproved(store):
    first_q = team_register.add(store, _body("question", ref="first-question"), now=100)
    second_q = team_register.add(store, _body("question", ref="second-question",
                                             words="Is a second period required?"), now=110)
    team_register.add(store, _body("decision", words="Keep the first period.",
                                   answers=[first_q["id"]]), now=120)
    team_register.add(store, _body("decision", ref="second-answer", words="Keep the second period.",
                                   answers=[second_q["id"]]), now=130)
    found = team_register.view(store, "questions", now=140)
    _done(found, "view", 140)
    assert found["count"] == 0 and found["rows"] == []
    assert found["total_records"] == 4 and found["answered_unapproved"] == 2


def test_rows_sort_by_subject_then_time_then_id(store):
    later = _plant(store, _stored("decision", 200, ref="beta-period", words="Keep the later beta period."))
    early = _plant(store, _stored("decision", 100, ref="beta-period", words="Keep the early beta period."))
    alpha = _plant(store, _stored("decision", 150, ref="alpha-period", words="Keep the alpha period."))
    same_a = _plant(store, _stored("decision", 100, ref="same-period", words="Keep the same period, wording one."))
    same_b = _plant(store, _stored("decision", 100, ref="same-period", words="Keep the same period, wording two."))
    found = team_register.view(store, "policy", now=100)
    assert [row["id"] for row in found["rows"]] == [alpha, early, later] + sorted((same_a, same_b))


def test_multiline_and_non_ascii_round_trip(store):
    words = "line one\nline two \"quoted\" \u00e9"
    added = team_register.add(store, _body("decision", words=words), now=100)
    _done(added, "add")
    raw = (store / added["path"]).read_text(encoding="utf-8")
    assert "\u00e9" in raw and "\\u00e9" not in raw
    row = team_register.view(store, "all", now=100)["rows"][0]
    assert row["words"] == words and row["redacted"] is False


def test_single_line_newline_is_refused_and_not_joined(store):
    marker = "line-one\nline-two"
    result = team_register.add(store, _body("decision", ref=marker), now=100)
    dumped = _refusal(result, "invalid_text", now=100, code=2)
    assert "line-one" not in dumped and "line-two" not in dumped
    assert "line-one line-two" not in dumped
    assert not (store / ".aegis").exists()


@pytest.mark.parametrize("words", ["", "x" * 16385])
def test_word_bounds_are_invalid_text(store, words):
    result = team_register.add(store, _body("decision", words=words), now=100)
    _refusal(result, "invalid_text", now=100, code=2)
    assert not _record_names(store)


def test_request_shape_refuses_before_any_file(store):
    question = _body("question")
    question.pop("needed_actor")
    decision = _body("decision", about="q-" + "ab" * 16)
    decision_answers = _body("decision")
    samples = (
        _body("decision", schema=_RECORD),
        _body("decision", id="d-" + "ab" * 16),
        _body("decision", recorded_at=primitives.utc_stamp(100)),
        _body("decision", extra=1),
        question,
        decision,
        _body("question", answers=["q-" + "ab" * 16]),
        _body("question", signatures=["a" * 40]),
        _body("decision", supersedes=[]),
        _body("decision", supersedes=["d-" + "ab" * 16, "d-" + "ab" * 16]),
        _body("decision", subject={"ref": "retention-period", "sha256": "abcd", "extra": 1}),
        [],
    )
    assert decision_answers
    for sample in samples:
        result = team_register.add(store, sample, now=100)
        _refusal(result, "invalid_request", now=100, code=2)
        assert not (store / ".aegis").exists()


def test_credential_sentence_and_token_are_refused(store):
    sentence = "The API key is " + "rotated" + " every 90 days."
    token = "gh" + "p_" + ("a" * 36)
    for words in (sentence, "token is " + token):
        result = team_register.add(store, _body("decision", words=words), now=100)
        dumped = _refusal(result, "credential_like_text", now=100, code=2)
        assert "rotated" not in dumped and token not in dumped and "90" not in dumped
        assert "REDACTED" in result["next_action"]
        assert "bracket" in result["next_action"] and "[" not in result["next_action"]
        assert "source" in result["next_action"] and "is" in result["next_action"]
        assert not (store / ".aegis").exists()


def test_bracket_form_refuses_and_plain_redacted_sentence_round_trips(store):
    bracket = "The API key is " + "[" + "REDACTED" + "]" + " every 90 days."
    refused = team_register.add(store, _body("decision", words=bracket), now=100)
    dumped = _refusal(refused, "credential_like_text", now=100, code=2)
    assert "[REDACTED]" not in dumped and "90" not in dumped
    plain = "The API key is " + "REDACTED" + " every 90 days."
    added = team_register.add(store, _body("decision", words=plain), now=110)
    _done(added, "add", 110)
    row = team_register.view(store, "all", now=110)["rows"][0]
    assert row["words"] == plain and row["redacted"] is False


def test_control_character_is_invalid_text(store):
    result = team_register.add(store, _body("decision", words="Keep\u0000period"), now=100)
    dumped = _refusal(result, "invalid_text", now=100, code=2)
    assert "Keep" not in dumped
    assert not (store / ".aegis").exists()


@pytest.mark.parametrize("moment", [-1, 4102444801, True, 1.5, "100"])
def test_invalid_clock_is_invalid_request(store, moment):
    stamped = 0 if type(moment) is int else None
    calls = (
        ("view", lambda: team_register.view(store, "all", now=moment)),
        ("audit", lambda: team_register.audit(store, now=moment)),
        ("add", lambda: team_register.add(store, _body("decision"), now=moment)),
    )
    for kind, call in calls:
        result = call()
        _refusal(result, "invalid_request", kind, stamped, 2)
        if type(moment) is not int:
            assert result["checked_at"] == primitives.utc_stamp(0)
    assert not (store / ".aegis").exists()


def test_unknown_view_is_invalid_request(store):
    result = team_register.view(store, "reports", now=100)
    _refusal(result, "invalid_request", "view", code=2)
    assert not (store / ".aegis").exists()


def test_clock_none_reads_the_missing_register(store):
    result = team_register.view(store, "all")
    assert result["reason"] == "register_missing" and result["status"] == "hold"
    assert result["checked_at"]


@pytest.mark.parametrize("kind", ["view", "audit", "add"])
@pytest.mark.parametrize("fault", [
    "doubled", "cutoff", "empty", "utf8", "json_list", "deep", "oversize",
    "unknown_schema", "missing_schema", "unknown_field",
])
def test_damaged_record_holds_without_rows(store, fault, kind):
    if fault == "deep":
        json.loads(_fault_bytes(fault))
    _write_fault(store, fault)
    before = _record_names(store)
    result = _call(store, kind)
    _hold(result, _fault_reason(fault), kind, 300 if kind == "add" else 100)
    dumped = json.dumps(result)
    assert "zeta-marker" not in dumped and "marker-value" not in dumped and "foreign-field" not in dumped
    assert _record_names(store) == before
    assert "rows" not in result


def test_lower_case_stamp_is_unreadable(store):
    rid = _plant(store, _stored("decision"))
    path = _folder(store) / ("%s.json" % rid)
    path.write_bytes(path.read_bytes().replace(b"Z", b"z"))
    _hold(team_register.view(store, "all", now=100), "unreadable_record")
    _hold(team_register.audit(store, now=100), "unreadable_record", "audit")
    refused = team_register.add(store, _body("decision", words="Keep another period."), now=110)
    _hold(refused, "unreadable_record", "add", 110)


def test_wrong_name_and_changed_words_mismatch_the_id(store):
    rid = _plant(store, _stored("decision"))
    folder = _folder(store)
    path = folder / ("%s.json" % rid)
    wrong = folder / ("d-" + ("0" * 32) + ".json")
    path.rename(wrong)
    _hold(team_register.view(store, "policy", now=100), "id_mismatch")
    assert team_register.view(store, "policy", now=100)["records"] == ["d-" + ("0" * 32)]
    wrong.rename(path)
    text = path.read_text(encoding="utf-8").replace("stated", "changed")
    path.write_text(text, encoding="utf-8")
    _hold(team_register.audit(store, now=100), "id_mismatch", "audit")
    refused = team_register.add(store, _body("decision", words="Keep a further period."), now=110)
    _hold(refused, "id_mismatch", "add", 110)
    assert _record_names(store) == ["%s.json" % rid]


def test_foreign_name_holds(store):
    _plant(store, _stored("decision"))
    (_folder(store) / "notes.txt").write_text("hello", encoding="utf-8")
    result = team_register.view(store, "all", now=100)
    _hold(result, "foreign_entry")
    assert result["records"] == []
    _hold(team_register.audit(store, now=100), "foreign_entry", "audit")
    refused = team_register.add(store, _body("decision", words="Keep a further period."), now=110)
    _hold(refused, "foreign_entry", "add", 110)


@pytest.mark.parametrize("neighbour", ["confined", "gitkeep", "licence"])
def test_ignored_neighbour_does_not_hold(store, neighbour):
    rid = _plant(store, _stored("decision"))
    folder = _folder(store)
    if neighbour == "confined":
        (folder / ".confined-leftover").write_text("tmp", encoding="utf-8")
    elif neighbour == "gitkeep":
        (folder / ".gitkeep").write_text("", encoding="utf-8")
    else:
        (folder / ("%s.json.license" % rid)).write_text("licence\n", encoding="utf-8")
    found = team_register.view(store, "all", now=100)
    _done(found, "view")
    assert found["count"] == 1 and found["findings"] == []


def test_crlf_file_still_reads(store):
    rid = _plant(store, _stored("decision"))
    path = _folder(store) / ("%s.json" % rid)
    path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
    found = team_register.view(store, "all", now=100)
    _done(found, "view")
    assert found["rows"][0]["words"] == "Keep the operational records for a stated period."
    assert found["rows"][0]["id"] == rid


def test_record_count_limit_and_replay_at_the_limit(store, monkeypatch):
    monkeypatch.setattr(team_register, "MAX_RECORDS", 1)
    first = team_register.add(store, _body("decision"), now=100)
    _done(first, "add")
    refused = team_register.add(store, _body("decision", words="Keep a further period."), now=110)
    _hold(refused, "register_too_large", "add", 110)
    assert _record_names(store) == ["%s.json" % first["id"]]
    replay = team_register.add(store, _body("decision"), now=120)
    _done(replay, "add", 120)
    assert replay["already_recorded"] is True and replay["id"] == first["id"]
    _plant(store, _stored("decision", 130, words="Keep a planted extra period.", ref="extra-period"))
    _hold(team_register.view(store, "all", now=140), "register_too_large", now=140)
    _hold(team_register.audit(store, now=140), "register_too_large", "audit", 140)
    ( _folder(store) / (first["id"] + ".json.license")).write_text("licence\n", encoding="utf-8")
    # Two record files still exceed the patched count; the neighbour is not a third.
    assert team_register.view(store, "all", now=140)["reason"] == "register_too_large"


@pytest.mark.parametrize("name", ["d-%032x.json", "d-%032x.json.license", ".left-%d"])
def test_a_listing_over_the_limit_ends_early(store, monkeypatch, name):
    """Neither the rest of the folder nor any file is looked at once the count is too high."""
    monkeypatch.setattr(team_register, "MAX_RECORDS", 2)
    folder = _folder(store)
    folder.mkdir(parents=True, exist_ok=True)
    for index in range(20):
        (folder / (name % index)).write_bytes(b"")
    taken = []

    @contextlib.contextmanager
    def scandir(fd):
        with os.scandir(fd) as listing:
            yield (taken.append(entry.name) or entry for entry in listing)

    def no_stat(*args):
        pytest.fail("a file was looked at")

    monkeypatch.setattr(team_register, "os", SimpleNamespace(**{**vars(os), "scandir": scandir}))
    monkeypatch.setattr(team_register, "_stat_names", no_stat)
    _hold(team_register.view(store, "all", now=100), "register_too_large")
    assert 2 < len(taken) < 10
    taken.clear()
    _hold(team_register.add(store, _body("decision"), now=110), "register_too_large", "add", 110)
    assert 2 < len(taken) < 10


def test_licence_neighbour_does_not_count_toward_limits(store, monkeypatch):
    rid = _plant(store, _stored("decision"))
    folder = _folder(store)
    (folder / (rid + ".json.license")).write_bytes(b"x" * 5000)
    (folder / ".gitkeep").write_bytes(b"y" * 5000)
    size = (folder / (rid + ".json")).stat().st_size
    monkeypatch.setattr(team_register, "MAX_RECORDS", 1)
    monkeypatch.setattr(team_register, "MAX_TOTAL_BYTES", size)
    found = team_register.view(store, "all", now=100)
    _done(found, "view")
    assert found["count"] == 1


def test_byte_sum_limit_refuses_before_write(store, monkeypatch):
    first = team_register.add(store, _body("decision"), now=100)
    second = _stored("decision", 110, words="Keep a second period.", ref="second-period")
    second_id = _plant(store, second)
    total = sum(path.stat().st_size for path in _folder(store).glob("*.json"))
    monkeypatch.setattr(team_register, "MAX_TOTAL_BYTES", total - 1)
    _hold(team_register.view(store, "policy", now=120), "register_too_large", now=120)
    _hold(team_register.audit(store, now=120), "register_too_large", "audit", 120)
    folder = _folder(store)
    (folder / ("%s.json" % second_id)).unlink()
    size = (folder / ("%s.json" % first["id"])).stat().st_size
    monkeypatch.setattr(team_register, "MAX_TOTAL_BYTES", size)
    refused = team_register.add(store, _body("decision", words="Keep a second period."), now=130)
    _hold(refused, "register_too_large", "add", 130)
    assert _record_names(store) == ["%s.json" % first["id"]]


def test_publish_flush_then_replay(store, monkeypatch):
    original = storage_confined.ConfinedFile.publish_bytes

    def fail_after(self, data, replace=False, mode=0o600):
        original(self, data, replace=replace, mode=mode)
        raise storage.ConfinedFileError("durability")

    monkeypatch.setattr(storage_confined.ConfinedFile, "publish_bytes", fail_after)
    body = _body("decision")
    failed = team_register.add(store, body, now=100)
    _hold_or_refusal = failed["reason"]
    assert _hold_or_refusal == "write_failed"
    _refusal(failed, "write_failed")
    assert failed["next_action"] == "Repeat the same call; it finds the record or writes it."
    assert len(_record_names(store)) == 1
    monkeypatch.setattr(storage_confined.ConfinedFile, "publish_bytes", original)
    replay = team_register.add(store, body, now=200)
    _done(replay, "add", 200)
    assert replay["already_recorded"] is True
    assert len(_record_names(store)) == 1


def test_replay_fsyncs_the_register_folder(store, monkeypatch):
    body = _body("decision")
    first = team_register.add(store, body, now=100)
    seen = []
    real = os.fsync

    def spy(fd):
        info = os.fstat(fd)
        seen.append((info.st_dev, info.st_ino))
        return real(fd)

    monkeypatch.setattr("aegis_core.team_register.os.fsync", spy)
    second = team_register.add(store, body, now=200)
    _done(second, "add", 200)
    assert second["already_recorded"] is True and second["id"] == first["id"]
    info = _folder(store).stat()
    assert (info.st_dev, info.st_ino) in seen


def test_replay_flush_failure_then_success(store, monkeypatch):
    body = _body("decision")
    first = team_register.add(store, body, now=100)
    real = team_register._sync_folder

    def fail(fd):
        raise OSError(errno.EIO, "unique-folder-flush")

    monkeypatch.setattr(team_register, "_sync_folder", fail)
    failed = team_register.add(store, body, now=200)
    dumped = _refusal(failed, "write_failed", now=200)
    assert "unique-folder-flush" not in dumped
    monkeypatch.setattr(team_register, "_sync_folder", real)
    replay = team_register.add(store, body, now=300)
    _done(replay, "add", 300)
    assert replay["already_recorded"] is True and replay["id"] == first["id"]
    assert len(_record_names(store)) == 1


def test_publish_fails_before_the_file_exists(store, monkeypatch):
    original = storage_confined.ConfinedFile.publish_bytes

    def fail_before(self, data, replace=False, mode=0o600):
        raise storage.ConfinedFileError("io")

    monkeypatch.setattr(storage_confined.ConfinedFile, "publish_bytes", fail_before)
    body = _body("decision")
    failed = team_register.add(store, body, now=100)
    _refusal(failed, "write_failed")
    assert _record_names(store) == []
    monkeypatch.setattr(storage_confined.ConfinedFile, "publish_bytes", original)
    added = team_register.add(store, body, now=200)
    _done(added, "add", 200)
    assert added["already_recorded"] is False
    assert _record_names(store) == ["%s.json" % added["id"]]


def _race_add(root, request, moment, start, reporter):
    assert start.wait(20)
    reporter.send(team_register.add(root, request, now=moment))


def test_two_processes_one_supersede_wins(store):
    first = team_register.add(str(store), _body("decision"), now=100)
    context = multiprocessing.get_context("spawn")
    start = context.Event()
    requests = (
        _body("decision", words="Keep the shorter period.", supersedes=[first["id"]]),
        _body("decision", words="Keep the longer period.", supersedes=[first["id"]]),
    )
    readers, processes = [], []
    try:
        for index, request in enumerate(requests):
            reader, writer = context.Pipe(duplex=False)
            readers.append(reader)
            try:
                process = context.Process(target=_race_add,
                                          args=(str(store), request, 200 + index, start, writer))
                process.start()
                processes.append(process)
            finally:
                writer.close()
        start.set()
        results = []
        for reader in readers:
            assert reader.poll(20), "register writer did not finish"
            results.append(reader.recv())
        for process in processes:
            process.join(20)
            assert process.exitcode == 0
    finally:
        for process in processes:
            if process.is_alive():
                process.kill()
                process.join(5)
        for reader in readers:
            reader.close()
    wins = [item for item in results if item["status"] == "done" and item["already_recorded"] is False]
    loses = [item for item in results if item.get("reason") == "already_superseded"]
    assert len(wins) == 1 and len(loses) == 1
    assert loses[0]["records"] == [wins[0]["id"]]
    assert len(_record_names(store)) == 2


def test_merge_supersede_conflict_and_repair(store, tmp_path):
    right = tmp_path / "right"
    right.mkdir()
    base = _body("decision", words="Keep the shared period.")
    left_id = team_register.add(store, base, now=100)["id"]
    right_id = team_register.add(right, base, now=100)["id"]
    assert left_id == right_id
    left_body = _body("decision", words="Keep the left period.", supersedes=[left_id])
    right_body = _body("decision", words="Keep the right period.", supersedes=[right_id])
    left_new = team_register.add(store, left_body, now=110)
    right_new = team_register.add(right, right_body, now=120)
    source = right / right_new["path"]
    target = store / right_new["path"]
    target.write_bytes(source.read_bytes())
    held = team_register.view(store, "policy", now=130)
    _hold(held, "supersede_conflict", now=130)
    assert held["next_action"] == (
        "Record one new item that supersedes every listed end; repeat while the hold stays."
    )
    assert held["records"] == sorted((left_new["id"], right_new["id"]))
    audited = team_register.audit(store, now=130)
    _hold(audited, "supersede_conflict", "audit", 130)
    assert audited["records"] == held["records"]
    neither = team_register.add(store, _body("decision", words="Keep an unrelated period."), now=140)
    _hold(neither, "supersede_conflict", "add", 140)
    one = team_register.add(store, _body("decision", words="Keep only one end.",
                                         supersedes=[left_new["id"]]), now=150)
    _hold(one, "supersede_conflict", "add", 150)
    replay = team_register.add(store, left_body, now=160)
    _done(replay, "add", 160)
    assert replay["already_recorded"] is True and replay["id"] == left_new["id"]
    repair = team_register.add(store, _body("decision", words="Keep one period.",
                                            supersedes=[left_new["id"], right_new["id"]]), now=170)
    _done(repair, "add", 170)
    policy = team_register.view(store, "policy", now=180)
    assert [row["id"] for row in policy["rows"]] == [repair["id"]]


def test_conflict_plus_unreadable_hides_the_conflict(store, tmp_path):
    right = tmp_path / "right-bad"
    right.mkdir()
    base = _body("decision")
    left_id = team_register.add(store, base, now=100)["id"]
    team_register.add(right, base, now=100)
    left_new = team_register.add(store, _body("decision", words="Keep the left period.",
                                             supersedes=[left_id]), now=110)
    right_new = team_register.add(right, _body("decision", words="Keep the right period.",
                                              supersedes=[left_id]), now=120)
    (store / right_new["path"]).write_bytes((right / right_new["path"]).read_bytes())
    (_folder(store) / ("d-" + "ff" * 16 + ".json")).write_bytes(b"\xff")
    before = _record_names(store)
    held = team_register.view(store, "all", now=130)
    _hold(held, "unreadable_record", now=130)
    _hold(team_register.audit(store, now=130), "unreadable_record", "audit", 130)
    repair = team_register.add(store, _body("decision", words="Keep one period.",
                                            supersedes=[left_new["id"], right_new["id"]]), now=140)
    _hold(repair, "unreadable_record", "add", 140)
    assert _record_names(store) == before


def test_missing_middle_does_not_restore_policy(store):
    first = team_register.add(store, _body("decision", words="Keep the first period."), now=100)
    middle = team_register.add(store, _body("decision", words="Keep the middle period.",
                                            supersedes=[first["id"]]), now=110)
    team_register.add(store, _body("decision", words="Keep the latest period.",
                                   supersedes=[middle["id"]]), now=120)
    (_folder(store) / ("%s.json" % middle["id"])).unlink()
    held = team_register.view(store, "policy", now=130)
    _hold(held, "dangling_supersedes", now=130)
    assert held["next_action"] == (
        "Restore every record named by supersedes, with the same type, before using the register."
    )
    assert middle["id"] in held["records"]
    assert first["id"] not in held["records"]
    audited = team_register.audit(store, now=130)
    _hold(audited, "dangling_supersedes", "audit", 130)
    assert middle["id"] in audited["records"]
    refused = team_register.add(store, _body("decision", words="Keep yet another period."), now=140)
    _hold(refused, "dangling_supersedes", "add", 140)


def test_names_change_once_then_succeed(store, monkeypatch):
    rid = _plant(store, _stored("decision"))
    real = team_register._names
    state = {"n": 0}

    def fake(fd):
        state["n"] += 1
        names = list(real(fd))
        if state["n"] == 1:
            return names + ["extra.txt"]
        return names

    monkeypatch.setattr(team_register, "_names", fake)
    found = team_register.view(store, "all", now=100)
    _done(found, "view")
    assert [row["id"] for row in found["rows"]] == [rid]


def test_names_change_always_is_busy(store, monkeypatch):
    _plant(store, _stored("decision"))
    real = team_register._names
    state = {"n": 0}

    def fake(fd):
        state["n"] += 1
        names = list(real(fd))
        if state["n"] % 2 == 1:
            return names + ["extra.txt"]
        return names

    monkeypatch.setattr(team_register, "_names", fake)
    busy = team_register.view(store, "all", now=100)
    _hold(busy, "busy")
    assert busy["next_action"] == (
        "Retry after the register listing stops changing or when no other command uses the workspace."
    )


def _replace_after_reading(store, monkeypatch, replace, times):
    """The seam sits behind the last byte of a read: all records are parsed, then one is replaced."""
    real = team_register._parse_all
    reads = []

    def parse(fd, sizes):
        outcome = real(fd, sizes)
        reads.append(1)
        if len(reads) <= times:
            replace(len(reads))
        return outcome

    monkeypatch.setattr(team_register, "_parse_all", parse)
    return reads


@pytest.mark.parametrize("kind", ["damaged", "link", "same", "in place"])
def test_record_replaced_after_it_was_read_is_read_again(store, tmp_path, monkeypatch, kind):
    rid = _plant(store, _stored("decision"))
    path = _folder(store) / (rid + ".json")
    good = path.read_bytes()

    def replace(_count):
        if kind == "in place":
            path.write_bytes(b"{damaged")
            return
        fresh = tmp_path / "fresh"
        if kind == "link":
            symlink_or_skip(tmp_path / "elsewhere", fresh)
        else:
            fresh.write_bytes(b"{damaged" if kind == "damaged" else good.replace(b"\n", b"\r\n"))
        os.replace(fresh, path)

    reads = _replace_after_reading(store, monkeypatch, replace, 1)
    found = team_register.view(store, "all", now=100)
    if kind == "same":
        _done(found, "view")
        assert [row["id"] for row in found["rows"]] == [rid] and len(reads) == 2
    else:
        _hold(found, "unsafe_store" if kind == "link" else "unreadable_record")
        assert found["records"] == [rid]


def test_record_replaced_after_every_read_is_busy(store, tmp_path, monkeypatch):
    rid = _plant(store, _stored("decision"))
    path = _folder(store) / (rid + ".json")
    good = path.read_bytes()

    def replace(count):
        fresh = tmp_path / "fresh"
        fresh.write_bytes(good + b"\n" * count)
        os.replace(fresh, path)

    reads = _replace_after_reading(store, monkeypatch, replace, 3)
    _hold(team_register.audit(store, now=100), "busy", "audit")
    assert len(reads) == 3
    _done(team_register.view(store, "all", now=110), "view", 110)


def test_folder_that_grows_past_the_limit_while_it_is_read(store, monkeypatch):
    _plant(store, _stored("decision"))
    monkeypatch.setattr(team_register, "MAX_RECORDS", 2)

    def replace(_count):
        for index in range(4):
            (_folder(store) / ("d-%032x.json" % index)).write_bytes(b"")

    _replace_after_reading(store, monkeypatch, replace, 1)
    _hold(team_register.view(store, "all", now=100), "register_too_large")


def test_file_vanishes_behind_the_second_listing(store, monkeypatch):
    rid = _plant(store, _stored("decision"))
    real = team_register._names
    calls = []

    def names(fd):
        found = real(fd)
        calls.append(found)
        if len(calls) == 2:
            (_folder(store) / (rid + ".json")).unlink()
        return found

    monkeypatch.setattr(team_register, "_names", names)
    _hold(team_register.view(store, "all", now=100), "register_missing")
    assert calls == [[rid + ".json"]] * 2 + [[]] * 2


def test_file_vanishes_once_then_succeed(store, monkeypatch):
    rid = _plant(store, _stored("decision"))
    real = storage_confined.ConfinedFile.read_bytes
    state = {"n": 0}

    def fake(self, limit):
        state["n"] += 1
        if state["n"] == 1:
            raise storage.ConfinedFileError("missing")
        return real(self, limit)

    monkeypatch.setattr(storage_confined.ConfinedFile, "read_bytes", fake)
    found = team_register.view(store, "all", now=100)
    _done(found, "view")
    assert [row["id"] for row in found["rows"]] == [rid]


def test_file_vanishes_always_is_busy(store, monkeypatch):
    _plant(store, _stored("decision"))

    def fake(self, limit):
        raise storage.ConfinedFileError("missing")

    monkeypatch.setattr(storage_confined.ConfinedFile, "read_bytes", fake)
    _hold(team_register.audit(store, now=100), "busy", "audit")


def test_recursion_error_is_unreadable(store, monkeypatch):
    _plant(store, _stored("decision"))

    def boom(text):
        raise RecursionError("unique-recursion")

    monkeypatch.setattr(primitives, "strict_loads", boom)
    result = team_register.view(store, "all", now=100)
    dumped = json.dumps(result)
    _hold(result, "unreadable_record")
    assert "unique-recursion" not in dumped


def test_unsupported_platform_before_any_effect(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "confined_descriptor_supported", lambda: False)
    root = tmp_path / "workspace"
    root.mkdir()
    view = team_register.view(root, "all", now=100)
    audit = team_register.audit(root, now=100)
    added = team_register.add(root, _body("decision"), now=100)
    again = team_register.add(root, _body("decision"), now=110)
    for result, kind, moment in ((view, "view", 100), (audit, "audit", 100), (added, "add", 100), (again, "add", 110)):
        _hold(result, "unsupported_platform", kind, moment)
        assert result["next_action"] == "Use a platform supporting descriptor-relative no-follow file operations."
    assert not (root / ".aegis").exists()


def test_later_redaction_pattern_masks_text(store, monkeypatch):
    added = team_register.add(store, _body("decision"), now=100)
    raw = (store / added["path"]).read_bytes()

    def mask(text):
        return text.replace("period", "span")

    monkeypatch.setattr(team_register, "redact_command_secrets", mask)
    found = team_register.view(store, "all", now=100)
    _done(found, "view")
    row = found["rows"][0]
    assert row["redacted"] is True
    assert "period" not in row["words"] and "span" in row["words"]
    assert row["subject"]["ref"] == "retention-span"
    assert row["source"] == [{"ref": "retention-note"}]
    assert (store / added["path"]).read_bytes() == raw

    def grow(text):
        return text + ("Z" * 20000)

    monkeypatch.setattr(team_register, "redact_command_secrets", grow)
    wide = team_register.view(store, "all", now=110)
    shown = wide["rows"][0]
    assert shown["redacted"] is True
    assert len(shown["words"]) == 16384 and shown["words"].endswith("Z")
    assert len(shown["subject"]["ref"]) == 512 and shown["subject"]["ref"].endswith("Z")
    assert len(shown["source"][0]["ref"]) == 512 and shown["source"][0]["ref"].startswith("retention-note")


def test_lock_timeout_is_busy(store, monkeypatch):
    def refuse(*args, **kwargs):
        raise storage.LockTimeoutError("unique-lock-token")

    original = storage.locked
    monkeypatch.setattr(storage, "locked", refuse)
    result = team_register.add(store, _body("decision"), now=100)
    dumped = json.dumps(result)
    _hold(result, "busy", "add")
    assert result["next_action"] == (
        "Retry after the register listing stops changing or when no other command uses the workspace."
    )
    assert "unique-lock-token" not in dumped
    assert not (store / ".aegis" / "team").exists()
    monkeypatch.setattr(storage, "locked", original)
    added = team_register.add(store, _body("decision"), now=110)
    _done(added, "add", 110)
    assert added["already_recorded"] is False
    assert _record_names(store) == ["%s.json" % added["id"]]


def test_lock_oserror_is_write_failed_without_echo(store, monkeypatch):
    def refuse(*args, **kwargs):
        raise OSError(errno.EIO, "unique-lock-oserror")

    monkeypatch.setattr(storage, "locked", refuse)
    result = team_register.add(store, _body("decision"), now=100)
    dumped = _refusal(result, "write_failed")
    assert "unique-lock-oserror" not in dumped
    assert result["next_action"] == "Repeat the same call; it finds the record or writes it."


def test_symlink_record_is_unsafe(store):
    from tests.conftest import symlink_or_skip
    folder = _folder(store)
    folder.mkdir(parents=True)
    target = folder / "target.txt"
    target.write_text("x", encoding="utf-8")
    link = folder / ("d-" + ("cd" * 16) + ".json")
    symlink_or_skip(target, link)
    before = _record_names(store)
    result = team_register.view(store, "all", now=100)
    _hold(result, "unsafe_store")
    assert "target.txt" not in json.dumps(result)
    _hold(team_register.audit(store, now=100), "unsafe_store", "audit")
    refused = team_register.add(store, _body("decision", words="Keep another period."), now=110)
    _hold(refused, "unsafe_store", "add", 110)
    assert _record_names(store) == before


def test_symlink_register_folder_is_unsafe(store, tmp_path):
    from tests.conftest import symlink_or_skip
    real = tmp_path / "elsewhere"
    real.mkdir()
    link = _folder(store)
    link.parent.mkdir(parents=True)
    symlink_or_skip(real, link, target_is_directory=True)
    _hold(team_register.view(store, "all", now=100), "unsafe_store")
    _hold(team_register.audit(store, now=100), "unsafe_store", "audit")
    refused = team_register.add(store, _body("decision", words="Keep another period."), now=110)
    _hold(refused, "unsafe_store", "add", 110)
    assert list(real.iterdir()) == []


def test_directory_record_name_is_unsafe(store):
    folder = _folder(store)
    folder.mkdir(parents=True)
    (folder / ("d-" + ("ef" * 16) + ".json")).mkdir()
    before = _record_names(store)
    _hold(team_register.view(store, "all", now=100), "unsafe_store")
    _hold(team_register.audit(store, now=100), "unsafe_store", "audit")
    refused = team_register.add(store, _body("decision", words="Keep another period."), now=110)
    _hold(refused, "unsafe_store", "add", 110)
    assert _record_names(store) == before


def test_named_pipe_does_not_block(store):
    if os.name != "posix" or not hasattr(os, "mkfifo"):
        pytest.skip("requires a named pipe")
    folder = _folder(store)
    folder.mkdir(parents=True)
    os.mkfifo(str(folder / ("d-" + ("ab" * 16) + ".json")))

    def _alarm(signum, frame):
        raise TimeoutError("pipe blocked")

    signal.signal(signal.SIGALRM, _alarm)
    signal.alarm(5)
    try:
        result = team_register.view(store, "all", now=100)
        audited = team_register.audit(store, now=100)
        refused = team_register.add(store, _body("decision", words="Keep another period."), now=110)
    finally:
        signal.alarm(0)
    _hold(result, "unsafe_store")
    _hold(audited, "unsafe_store", "audit")
    _hold(refused, "unsafe_store", "add", 110)
    assert _record_names(store) == ["d-" + ("ab" * 16) + ".json"]


def test_chain_of_1200_does_not_recurse(store):
    previous = None
    first = None
    last = None
    for index in range(1200):
        extra = {} if previous is None else {"supersedes": [previous]}
        record = _stored("decision", 1000 + index, words="Keep period %s." % index,
                         ref="chain-period", **extra)
        last = _plant(store, record)
        if first is None:
            first = last
        previous = last
    policy = team_register.view(store, "policy", now=100)
    _done(policy, "view")
    assert [row["id"] for row in policy["rows"]] == [last]
    everyone = team_register.view(store, "all", now=100)
    assert everyone["count"] == 1200
    oldest = next(row for row in everyone["rows"] if row["id"] == first)
    assert oldest["state"] == "superseded"


def test_dangling_answers_is_a_finding(store):
    missing = "q-" + ("ef" * 16)
    record = _stored("decision", answers=[missing])
    rid = _plant(store, record)
    found = team_register.view(store, "all", now=100)
    _done(found, "view")
    assert found["findings"] == [{"finding": "dangling_answers", "record": rid, "target": missing}]
    assert found["rows"][0]["state"] == "current"
    audited = team_register.audit(store, now=100)
    assert audited["status"] == "findings" and audited["exit_code"] == 1 and audited["refused"] is False
    assert audited["findings"] == found["findings"] and "rows" not in audited


def test_listing_oserror_is_read_failed(store, monkeypatch):
    _plant(store, _stored("decision"))

    def boom(fd):
        raise OSError(errno.EIO, "unique-list-error")

    monkeypatch.setattr(team_register, "_names", boom)
    result = team_register.view(store, "all", now=100)
    dumped = json.dumps(result)
    _hold(result, "read_failed")
    assert "unique-list-error" not in dumped
    _hold(team_register.audit(store, now=100), "read_failed", "audit")
    refused = team_register.add(store, _body("decision", words="Keep another period."), now=110)
    _hold(refused, "read_failed", "add", 110)
    assert "unique-list-error" not in json.dumps(refused)


def test_add_touches_only_register_and_lock_state(store):
    signed = team_register.add(store, _body("decision", signatures=["a" * 40]), now=100)
    question = team_register.add(store, _body("question"), now=110)
    _done(signed, "add")
    _done(question, "add", 110)
    allowed = (".aegis/team/register/", ".aegis/state/")
    seen = []
    for dirpath, _dirnames, filenames in os.walk(store):
        for name in filenames:
            rel = os.path.relpath(os.path.join(dirpath, name), store).replace(os.sep, "/")
            seen.append(rel)
            assert rel.startswith(allowed)
    assert signed["path"] in seen and question["path"] in seen
    policy = team_register.view(store, "policy", now=120)["rows"][0]
    assert policy["approval"] == "pending" and policy["approval_reason"] == "not_checked"
    assert policy["id"] == signed["id"]


def _two_ends(root, kind, label, moment):
    base = _plant(root, _stored(kind, moment, ref="%s-base" % label,
                                words="Keep the %s base period." % label))
    left = _plant(root, _stored(kind, moment + 1, ref="%s-left" % label,
                                words="Keep the %s left period." % label,
                                supersedes=[base]))
    right = _plant(root, _stored(kind, moment + 2, ref="%s-right" % label,
                                 words="Keep the %s right period." % label,
                                 supersedes=[base]))
    return left, right


def _repair(root, kind, label, ends, moment):
    return team_register.add(root, _body(kind, ref="%s-repair" % label,
                                         words="Keep the %s repaired period." % label,
                                         supersedes=list(ends)), now=moment)


def test_two_decision_conflicts_report_one_then_the_next(store):
    left = _two_ends(store, "decision", "alpha", 100)
    right = _two_ends(store, "decision", "beta", 200)
    pairs = (left, right)
    pivot = min(left + right)
    first = left if pivot in left else right
    second = right if first == left else left
    held = team_register.view(store, "policy", now=300)
    _hold(held, "supersede_conflict", now=300)
    assert held["records"] == sorted(first)
    assert set(second).isdisjoint(held["records"])
    mixed = team_register.add(store, _body(
        "decision", ref="one-from-each", words="Keep one end from each conflict.",
        supersedes=[left[0], right[0]]), now=305)
    _hold(mixed, "supersede_conflict", "add", 305)
    assert mixed["records"] == held["records"]
    repair = _repair(store, "decision", "alpha" if first == left else "beta", first, 310)
    _done(repair, "add", 310)
    later = team_register.view(store, "policy", now=320)
    _hold(later, "supersede_conflict", now=320)
    assert later["records"] == sorted(second)
    other = _repair(store, "decision", "beta" if first == left else "alpha", second, 330)
    _done(other, "add", 330)
    policy = team_register.view(store, "policy", now=340)
    _done(policy, "view", 340)
    assert sorted(row["id"] for row in policy["rows"]) == sorted((repair["id"], other["id"]))


def test_decision_and_question_conflicts_report_one_then_the_next(store):
    decisions = _two_ends(store, "decision", "ruled", 100)
    questions = _two_ends(store, "question", "asked", 200)
    held = team_register.view(store, "all", now=300)
    _hold(held, "supersede_conflict", now=300)
    assert held["records"] == sorted(decisions)
    assert set(questions).isdisjoint(held["records"])
    repair = _repair(store, "decision", "ruled", decisions, 310)
    _done(repair, "add", 310)
    later = team_register.audit(store, now=320)
    _hold(later, "supersede_conflict", "audit", 320)
    assert later["records"] == sorted(questions)
    other = _repair(store, "question", "asked", questions, 330)
    _done(other, "add", 330)
    policy = team_register.view(store, "policy", now=340)
    _done(policy, "view", 340)
    assert [row["id"] for row in policy["rows"]] == [repair["id"]]
    opened = team_register.view(store, "questions", now=340)
    assert [row["id"] for row in opened["rows"]] == [other["id"]]
    assert opened["rows"][0]["state"] == "open"


def _answered_branch(root, levels):
    previous = None
    ends = []
    for level in range(levels):
        extra = {} if previous is None else {"supersedes": [previous]}
        question = _plant(root, _stored(
            "question", 1000 + level, ref="branch-q-%s" % level,
            words="How long is main %s?" % level))
        previous = _plant(root, _stored(
            "decision", 2000 + level, ref="branch-main",
            words="Keep main %s." % level, answers=[question], **extra))
        if level:
            ends.append(_plant(root, _stored(
                "decision", 5000 + level, ref="branch-side",
                words="Keep side %s." % level, **extra)))
    ends.append(previous)
    return ends


def test_answered_branch_bounds_the_walk(store, monkeypatch):
    ends = _answered_branch(store, 1600)
    calls = {"n": 0}
    real = team_register._span

    def counting(snap, seeds, backward, limit=None):
        calls["n"] += 1
        return real(snap, seeds, backward, limit)

    monkeypatch.setattr("aegis_core.team_register._span", counting)
    held = team_register.view(store, "all", now=100)
    _hold(held, "supersede_conflict")
    assert held["records"] == sorted(ends)[:16]
    assert calls["n"] <= 40, calls["n"]
    calls["n"] = 0
    repair = team_register.add(store, _body(
        "decision", ref="branch-repair", words="Keep one repaired period.",
        supersedes=list(held["records"])), now=110)
    _done(repair, "add", 110)
    assert repair["already_recorded"] is False
    assert calls["n"] <= 120, calls["n"]


def test_answer_inside_a_conflict_keeps_the_hold(store):
    question = team_register.add(store, _body("question"), now=100)
    _done(question, "add")
    answer = team_register.add(store, _body(
        "decision", words="Keep the records for one year.", answers=[question["id"]]), now=110)
    _done(answer, "add", 110)
    left = _plant(store, _stored(
        "decision", 120, ref="conflict-left", words="Keep the left stated period.",
        supersedes=[answer["id"]]))
    right = _plant(store, _stored(
        "decision", 130, ref="conflict-right", words="Keep the right stated period.",
        supersedes=[answer["id"]]))
    held = team_register.view(store, "all", now=140)
    _hold(held, "supersede_conflict", now=140)
    assert held["records"] == sorted((left, right))
    refused = team_register.add(store, _body(
        "decision", words="Keep a third stated period.", answers=[question["id"]]), now=150)
    _hold(refused, "supersede_conflict", "add", 150)
    assert refused["records"] == held["records"]
    assert len(_record_names(store)) == 4


def test_two_answers_that_meet_are_one_answer(store):
    question = team_register.add(store, _body(
        "question", ref="meet-question", words="How long is the joined period?"), now=100)
    _done(question, "add")
    first = _plant(store, _stored(
        "decision", 110, ref="meet-left", words="Keep the left joined period.",
        answers=[question["id"]]))
    second = _plant(store, _stored(
        "decision", 120, ref="meet-right", words="Keep the right joined period.",
        answers=[question["id"]]))
    merged = team_register.add(store, _body(
        "decision", ref="meet-merged", words="Keep the joined period.",
        supersedes=[first, second]), now=130)
    _done(merged, "add", 130)
    found = team_register.view(store, "all", now=140)
    _done(found, "view", 140)
    row = {item["id"]: item for item in found["rows"]}[question["id"]]
    assert row["state"] == "answered" and row["answered_by"] == merged["id"]
    assert row["answer_records"] == sorted((first, second))
    assert row["answer_approval"] == "pending"
    assert found["findings"] == []
    audited = team_register.audit(store, now=140)
    assert audited["status"] == "clean" and audited["findings"] == []


def test_branched_chain_names_one_conflict(store):
    previous = None
    ends = []
    for level in range(1600):
        extra = {} if previous is None else {"supersedes": [previous]}
        previous = _plant(store, _stored("decision", 1000 + level, ref="branch-main",
                                         words="Keep main %s." % level, **extra))
        if level:
            ends.append(_plant(store, _stored("decision", 5000 + level, ref="branch-side",
                                             words="Keep side %s." % level, **extra)))
    ends.append(previous)
    held = team_register.view(store, "all", now=100)
    _hold(held, "supersede_conflict")
    assert held["records"] == sorted(ends)[:16]


def test_many_missing_targets_name_sixteen(store):
    missing = ["d-%032x" % index for index in range(16000)]
    for index in range(1000):
        _plant(store, _stored("decision", 1000 + index, ref="gap-%s" % index,
                              words="Keep period %s." % index,
                              supersedes=missing[index * 16:(index + 1) * 16]))
    held = team_register.view(store, "policy", now=100)
    _hold(held, "dangling_supersedes")
    assert held["records"] == sorted(missing)[:16]


def test_record_at_the_byte_limit_is_read(store):
    record = _stored("decision")
    rid = _canonical(record)
    raw = (json.dumps(record, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    assert len(raw) < team_register.MAX_RECORD_BYTES
    folder = _folder(store)
    folder.mkdir(parents=True)
    (folder / (rid + ".json")).write_bytes(raw + b" " * (team_register.MAX_RECORD_BYTES - len(raw)))
    found = team_register.view(store, "all", now=100)
    _done(found, "view")
    assert [row["id"] for row in found["rows"]] == [rid]


_REFUSED_CODES = (
    0x0000, 0x0008, 0x000B, 0x000D, 0x001F, 0x007F, 0x009F, 0x2028, 0x2029,
    0x202A, 0x202E, 0x2066, 0x2069, 0xD800, 0xDFFF,
)


@pytest.mark.parametrize("field", ["words", "ref"])
@pytest.mark.parametrize("code", _REFUSED_CODES, ids=["%04X" % code for code in _REFUSED_CODES])
def test_refused_character_is_invalid_text(store, field, code):
    char = chr(code)
    kwargs = {"words": "Keep " + char + " period."} if field == "words" else {"ref": "period-" + char}
    result = team_register.add(store, _body("decision", **kwargs), now=100)
    dumped = _refusal(result, "invalid_text", now=100, code=2)
    assert char not in dumped and not (store / ".aegis").exists()


@pytest.mark.parametrize("char", ["\t", "\n"], ids=["tab", "line-feed"])
def test_tab_and_line_feed_follow_the_line_rule(store, char):
    words = "Keep" + char + "period"
    added = team_register.add(store, _body("decision", words=words), now=100)
    _done(added, "add")
    assert team_register.view(store, "all", now=100)["rows"][0]["words"] == words
    refused = team_register.add(store, _body("decision", ref="period" + char,
                                             words="Keep another period."), now=110)
    _refusal(refused, "invalid_text", now=110, code=2)
    assert _record_names(store) == ["%s.json" % added["id"]]


def test_stored_direction_mark_is_unreadable(store):
    record = _stored("decision", words="Keep the \u202aperiod.")
    rid = _plant(store, record)
    held = team_register.view(store, "all", now=100)
    _hold(held, "unreadable_record")
    assert held["records"] == [rid]
    assert "\u202a" not in json.dumps(held)


def test_replaced_register_folder_is_read_again(store, tmp_path, monkeypatch):
    if os.name == "nt":
        pytest.skip("an open directory cannot be replaced on Windows")
    rid = _plant(store, _stored("decision"))
    calls = {"n": 0}
    real = team_register._names

    def fake(fd):
        calls["n"] += 1
        names = list(real(fd))
        if calls["n"] == 1:
            folder = _folder(store)
            held = tmp_path / "held-register"
            folder.rename(held)
            folder.mkdir()
            for item in held.iterdir():
                (folder / item.name).write_bytes(item.read_bytes())
        return names

    monkeypatch.setattr(team_register, "_names", fake)
    found = team_register.view(store, "all", now=100)
    _done(found, "view")
    assert [row["id"] for row in found["rows"]] == [rid]
    assert calls["n"] == 4


def test_conflict_with_a_missing_record_reports_the_gap(store):
    ends = _two_ends(store, "decision", "split", 100)
    missing = "d-" + ("ab" * 16)
    _plant(store, _stored("decision", 200, ref="gap-period", words="Keep a period that names a gap.",
                          supersedes=[missing]))
    held = team_register.view(store, "policy", now=210)
    _hold(held, "dangling_supersedes", now=210)
    assert missing in held["records"]
    assert set(ends).isdisjoint(held["records"])
    repair = _repair(store, "decision", "split", ends, 220)
    _hold(repair, "dangling_supersedes", "add", 220)


def test_stored_supersedes_of_the_other_type_is_dangling(store):
    question = team_register.add(store, _body("question"), now=100)
    _done(question, "add")
    rid = _plant(store, _stored("decision", 110, words="Keep a period over a question.",
                                supersedes=[question["id"]]))
    held = team_register.view(store, "all", now=120)
    _hold(held, "dangling_supersedes", now=120)
    assert question["id"] in held["records"]
    assert rid not in held["records"]


def test_wrong_subject_sha256_is_the_only_fault(store):
    record = _stored("decision")
    record["subject"]["sha256"] = "g" * 64
    rid = _plant(store, record)
    held = team_register.view(store, "all", now=100)
    _hold(held, "unreadable_record")
    assert held["records"] == [rid]
    assert "g" * 16 not in json.dumps(held)


def test_next_actions_name_the_safe_repair(store, monkeypatch):
    mismatch = _plant(store, _stored("decision"))
    path = _folder(store) / ("%s.json" % mismatch)
    path.write_text(path.read_text(encoding="utf-8").replace("stated", "changed"), encoding="utf-8")
    mismatched = team_register.view(store, "policy", now=100)
    _hold(mismatched, "id_mismatch")
    assert mismatched["next_action"] == (
        "Restore the register folder from Git history; do not rename or edit a record."
    )
    path.write_text(path.read_text(encoding="utf-8").replace(_RECORD, "aegis.other/v1"), encoding="utf-8")
    unknown = team_register.view(store, "policy", now=110)
    _hold(unknown, "unknown_schema", now=110)
    assert unknown["next_action"] == (
        "Read the register with the Aegis version that wrote the record, "
        "or restore the recorded file from Git history."
    )
    invalid = team_register.view(store, "reports", now=120)
    _refusal(invalid, "invalid_request", "view", 120, 2)
    assert invalid["next_action"] == (
        "Send a decision or question with the documented fields and a whole clock "
        "from 0 to 4102444800, or a view named policy, questions, governance or all."
    )
    folder = _folder(store)
    (folder / ("d-" + ("cd" * 16) + ".json")).mkdir()
    unsafe = team_register.view(store, "all", now=130)
    _hold(unsafe, "unsafe_store", now=130)
    assert unsafe["next_action"] == (
        "Replace the link, pipe or folder with a regular record file, and replace "
        "anything else in the place of the register folder with the folder."
    )
    (folder / ("d-" + ("cd" * 16) + ".json")).rmdir()

    def boom(fd):
        raise OSError(errno.EIO, "unique-list-error")

    real_names = team_register._names
    monkeypatch.setattr(team_register, "_names", boom)
    failed = team_register.view(store, "all", now=140)
    _hold(failed, "read_failed", now=140)
    assert failed["next_action"] == (
        "Retry the read when the register folder can be listed again and every record file can be read."
    )
    monkeypatch.setattr(team_register, "_names", real_names)
    sentence = "The API key is " + "rotated" + " every 90 days."
    refused = team_register.add(store, _body("decision", ref="fresh-period", words=sentence), now=150)
    _refusal(refused, "credential_like_text", now=150, code=2)
    assert refused["next_action"] == (
        "Replace a secret with the word REDACTED without brackets. In an ordinary "
        'sentence, replace the word after "is" in the same way, and name the place of '
        "the full text in source."
    )
    assert '"is"' in team_register.__doc__
    documentation = " ".join(team_register.__doc__.split())
    assert "Removing a record file that no other record names shows only in Git history." in documentation
    assert "already stored with the same content" in team_register.add.__doc__


@pytest.mark.parametrize("order", ["free-e1-e2", "e1-free-e2", "e1-e2-free"])
def test_repair_admits_a_free_decision_beside_both_ends(store, tmp_path, order):
    right = tmp_path / "right"
    right.mkdir()
    base = _body("decision", words="Keep the shared period.")
    base_id = team_register.add(store, base, now=100)["id"]
    team_register.add(right, base, now=100)
    free = team_register.add(store, _body(
        "decision", ref="free-period", words="Keep a free period."), now=105)
    _done(free, "add", 105)
    left = team_register.add(store, _body(
        "decision", words="Keep the left period.", supersedes=[base_id]), now=110)
    _done(left, "add", 110)
    other = team_register.add(right, _body(
        "decision", words="Keep the right period.", supersedes=[base_id]), now=120)
    _done(other, "add", 120)
    (store / other["path"]).write_bytes((right / other["path"]).read_bytes())
    names = {"free": free["id"], "e1": left["id"], "e2": other["id"]}
    supersedes = [names[part] for part in order.split("-")]
    repair = team_register.add(store, _body(
        "decision", ref="repair-period", words="Keep one period.",
        supersedes=supersedes), now=170)
    _done(repair, "add", 170)
    assert repair["already_recorded"] is False
    policy = team_register.view(store, "policy", now=180)
    _done(policy, "view", 180)
    assert [row["id"] for row in policy["rows"]] == [repair["id"]]


@pytest.mark.parametrize("field,size,accepted", [
    ("source", 16, True),
    ("source", 17, False),
    ("supersedes", 16, True),
    ("supersedes", 17, False),
    ("answers", 16, True),
    ("answers", 17, False),
    ("signatures", 16, True),
    ("signatures", 17, False),
    ("ref", 512, True),
    ("ref", 513, False),
])
def test_count_and_ref_edges(store, field, size, accepted):
    extra = {}
    if field == "ref":
        extra["ref"] = "r" * size
    elif field == "source":
        extra["source"] = [{"ref": "source-edge-%02d" % index} for index in range(size)]
    elif field == "signatures":
        extra["signatures"] = ["%040x" % index for index in range(size)]
    elif field == "supersedes":
        if accepted:
            extra["supersedes"] = [
                team_register.add(store, _body(
                    "decision", ref="edge-decision-%02d" % index,
                    words="Keep edge period %s." % index), now=100 + index)["id"]
                for index in range(size)
            ]
        else:
            extra["supersedes"] = ["d-%032x" % index for index in range(size)]
    else:
        if accepted:
            extra["answers"] = [
                team_register.add(store, _body(
                    "question", ref="edge-question-%02d" % index,
                    words="How long is edge %s?" % index), now=100 + index)["id"]
                for index in range(size)
            ]
        else:
            extra["answers"] = ["q-%032x" % index for index in range(size)]
    result = team_register.add(store, _body(
        "decision", words="Keep the bounded period.", **extra), now=400)
    if not accepted:
        reason = "invalid_text" if field == "ref" else "invalid_request"
        _refusal(result, reason, now=400, code=2)
        assert not (store / ".aegis").exists()
        return
    _done(result, "add", 400)
    rows = {row["id"]: row for row in team_register.view(store, "all", now=500)["rows"]}
    row = rows[result["id"]]
    if field == "ref":
        assert row["subject"]["ref"] == "r" * size and len(row["subject"]["ref"]) == size
    elif field == "source":
        assert [item["ref"] for item in row["source"]] == [
            "source-edge-%02d" % index for index in range(size)]
    elif field == "signatures":
        assert row["signatures"] == extra["signatures"]
    elif field == "supersedes":
        assert row["supersedes"] == extra["supersedes"] and row["state"] == "current"
    else:
        assert row["answers"] == extra["answers"] and row["state"] == "current"
        assert all(rows[item]["answered_by"] == result["id"] for item in extra["answers"])


def test_register_leaves_queue_owner_hold(tmp_path):
    if not storage.confined_descriptor_supported():
        pytest.skip("requires descriptor-relative nofollow operations")
    if shutil.which("git") is None:
        pytest.skip("requires git")
    from tests.unit.core.test_team_queue import build_queue_checkout
    from aegis_core import team_queue
    root = tmp_path / "repo"
    build_queue_checkout(root)
    home = tmp_path / "home"
    home.mkdir()
    # Restored by the repository's autouse environment-isolation fixture.
    os.environ.update({"HOME": str(home), "USERPROFILE": str(home)})
    item = {"id": "retention", "title": "Record the period", "paths": ["src/**"],
            "capabilities": ["core"], "hold_until": [{"kind": "owner"}]}
    queued = team_queue.add(root, item, now=100, caller="lane")
    assert queued["refused"] is False
    revision = queued["item"]["revision"]
    before = (root / ".aegis" / "state" / "team-queue.json").read_bytes()
    question = team_register.add(root, _body("question"), now=100)
    decision = team_register.add(root, _body("decision", words="Keep the records for one year.",
                                            answers=[question["id"]]), now=110)
    assert question["status"] == "done" and decision["status"] == "done"
    assert decision["state"] == "current"
    policy = team_register.view(root, "policy", now=120)["rows"][0]
    assert policy["approval"] == "pending"
    assert (root / ".aegis" / "state" / "team-queue.json").read_bytes() == before
    audit = team_queue.audit(root, now=120)
    assert any(row["reason"] == "owner" for row in audit["items"][0]["blockers"])
    claimed = team_queue.claim(root, "retention", expect=revision, lane="alpha",
                               capabilities=["core"], now=120, caller="lane", branch="lane/alpha")
    assert claimed["reason"] == "blocked"
    assert any(row["reason"] == "owner" for row in claimed["blockers"])
    assert claimed["blockers"][0]["next_action"] == "Wait for the named actor to record a decision; this condition never self-clears." or any(
        row["reason"] == "owner" and row["next_action"] == "Wait for the named actor to record a decision; this condition never self-clears."
        for row in claimed["blockers"])
