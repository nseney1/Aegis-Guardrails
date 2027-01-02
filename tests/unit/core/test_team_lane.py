"""Read-only join of stable lane identity, queue item, and observed lease.

Foreign repositories, empty lanes, stale or unreadable evidence, and a changed
assignment are observed without rewriting the queue or the lease refs.
"""
from __future__ import annotations

import base64
from hashlib import sha256
import json
import os
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest

from aegis_core import gitsafe, team, team_queue, team_status
from aegis_core import team_lane, team_lane_journal, team_lane_label, team_profile
from conftest import symlink_or_skip


@pytest.fixture
def writer_brief_case(make_repo, tmp_path, monkeypatch):
    root = make_repo()
    home = Path.home()
    monkeypatch.setattr(team_lane, "_writer_home", lambda: home)
    _writer_store(root).mkdir(mode=0o700, parents=True)
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "handoffs").mkdir()
    for name in ("docs/guide.md", "checks/check_guide.py", "docs/source.md"):
        filename = root / name
        filename.parent.mkdir(exist_ok=True)
        filename.write_text("sample\n", encoding="utf-8")

    item = _item("WORK-1", "Revise the guide", ["docs/**"])
    item.update(brief_paths=["docs/guide.md"], invariants=["Keep the example valid."],
                scope_rulings=["Layout changes deferred to WORK-2."])
    queued = team_queue.add(root, item, now=100)
    claimed = _claim(root, "WORK-1", queued["item"]["revision"], "south")
    assert not claimed["refused"], claimed
    revision = claimed["item"]["revision"]

    body = b"Invariant: Keep the examples valid.\n\n```sh\n$(example)\n```\n"
    (evidence / "chosen.md").write_bytes(body)
    previous = b"Round one text should stay in its original artifact.\n"
    (evidence / "first.md").write_bytes(previous)
    profile_dir = root / ".aegis" / "team"
    profile_dir.mkdir()
    (profile_dir / "profile.json").write_text(json.dumps({
        "version": 1, "policy": {"gates": [{"name": "proof", "runner": "local",
            "selector": "list", "tests": ["checks/check_guide.py"], "must_pass": True,
            "reuse_identical_tree": True}]},
    }), encoding="utf-8")

    record = {
        "item_id": "WORK-1", "lane": "south", "claim_revision": revision, "number": 2,
        "writes": ["docs/guide.md"], "selectors": ["checks/check_guide.py::test_example"],
        "citations": ["docs/source.md"], "disposition": {"status": "FIX", "detail": "Correct the sample."},
        "body": {"base": "artifacts", "path": "chosen.md", "sha256": sha256(body).hexdigest()},
        "prior": {"number": 1, "base": "artifacts", "path": "first.md", "sha256": sha256(previous).hexdigest()},
        "handoff": "handoffs/second.md",
    }

    def authorize(**changes):
        data = json.dumps({**record, **changes}).encode()
        (evidence / "current.json").write_bytes(data)
        return sha256(data).hexdigest()

    def render(digest, *, round_number=2, artifact_root=evidence, round_path="current.json", claim_revision=revision):
        return team_lane.brief(root, "south", claim_revision=claim_revision, writer_round=round_number,
                               artifact_root=artifact_root, round_path=round_path, round_sha256=digest, now=101)

    return root, evidence, body, previous, revision, record, authorize, render


def _assert_brief_handoff_collision(result, evidence):
    assert set(result) == REFUSAL_KEYS | {"artifact_base"}, result
    assert result["refused"] and result["reason"] == "brief_artifact_unavailable", result
    assert result["artifact_base"] == str(evidence), result


@pytest.mark.parametrize("field", ["body", "prior", "round"])
def test_brief_handoff_refuses_existing_artifact_entries(writer_brief_case, field):
    _, evidence, _, _, _, record, authorize, render = writer_brief_case
    source = "current.json" if field == "round" else record[field]["path"]
    _assert_brief_handoff_collision(render(authorize(handoff=source)), evidence)

    for handoff in ("output.md", f"handoffs/{source}"):
        digest = authorize(handoff=handoff)
        original = evidence / source
        target = evidence / handoff
        before = original.read_bytes()
        os.link(original, target)
        with ThreadPoolExecutor(max_workers=2) as pool:
            repeated = list(pool.map(render, (digest, digest), timeout=30))
        assert original.read_bytes() == target.read_bytes() == before
        for refused in repeated:
            _assert_brief_handoff_collision(refused, evidence)

        target.unlink()
        accepted = render(digest)
        assert not accepted["refused"] and accepted["handoff"] == str(target), accepted
        assert not target.exists()
        target.write_bytes(before)
        assert render(digest) == accepted
        target.unlink()


def _artifact_bytes(evidence):
    return {
        "chosen.md": (evidence / "chosen.md").read_bytes(),
        "first.md": (evidence / "first.md").read_bytes(),
        "current.json": (evidence / "current.json").read_bytes(),
    }


@pytest.mark.parametrize("field", ["body", "prior", "round"])
def test_brief_handoff_refuses_hard_link_in_another_directory(writer_brief_case, field):
    _, evidence, _, _, _, record, authorize, render = writer_brief_case
    source = "current.json" if field == "round" else record[field]["path"]
    handoff = "handoffs/output.md"
    digest = authorize(handoff=handoff)
    original = evidence / source
    target = evidence / handoff
    before = original.read_bytes()
    saved = _artifact_bytes(evidence)
    os.link(original, target)
    with ThreadPoolExecutor(max_workers=2) as pool:
        repeated = list(pool.map(render, (digest, digest), timeout=30))
    assert original.read_bytes() == target.read_bytes() == before
    assert _artifact_bytes(evidence) == saved
    for refused in repeated:
        _assert_brief_handoff_collision(refused, evidence)

    target.unlink()
    accepted = render(digest)
    assert not accepted["refused"] and accepted["handoff"] == str(target), accepted
    assert not target.exists()
    target.write_bytes(before)
    assert render(digest) == accepted
    assert _artifact_bytes(evidence) == saved
    target.unlink()


def test_brief_handoff_accepts_distinct_same_leaf_in_another_directory(writer_brief_case):
    _, evidence, body, previous, _, record, authorize, render = writer_brief_case
    leaf = record["body"]["path"]
    target = evidence / "handoffs" / leaf
    distinct = b"distinct handoff that only shares the body leaf name\n"
    target.write_bytes(distinct)
    digest = authorize(handoff="handoffs/" + leaf)
    saved = _artifact_bytes(evidence)
    with ThreadPoolExecutor(max_workers=2) as pool:
        repeated = list(pool.map(render, (digest, digest), timeout=30))
    assert repeated[0] == repeated[1]
    for accepted in repeated:
        assert not accepted["refused"] and accepted["handoff"] == str(target), accepted
    assert target.read_bytes() == distinct
    assert (evidence / leaf).read_bytes() == body
    assert (evidence / record["prior"]["path"]).read_bytes() == previous
    assert _artifact_bytes(evidence) == saved


@pytest.mark.parametrize("folds_case", [False, True], ids=["case-preserving", "case-folding"])
def test_brief_handoff_observes_the_directory_case_behavior(writer_brief_case, folds_case):
    _, evidence, _, _, _, record, authorize, render = writer_brief_case
    if (evidence / "CHOSEN.MD").exists() != folds_case:
        pytest.skip("requires a case-folding directory" if folds_case else "requires a case-sensitive directory")

    for source in (record["body"]["path"], record["prior"]["path"], "current.json"):
        target = evidence / source.upper()
        result = render(authorize(handoff=target.name))
        if folds_case:
            _assert_brief_handoff_collision(result, evidence)
        else:
            assert not result["refused"] and result["handoff"] == str(target), result
            assert not target.exists()


def test_writer_brief_binds_the_live_claim_and_authorized_round(writer_brief_case, tmp_path, monkeypatch):
    root, evidence, body, previous, revision, record, authorize, render = writer_brief_case
    digest = authorize()
    before = _aegis_bytes(root), _refs(root)
    first = render(digest)
    assert not first["refused"], first
    assert first["claim_revision"] == revision
    assert first["writer_round"] == 2
    assert first["writes"] == ["docs/guide.md"]
    assert first["citations"] == ["docs/source.md"]
    assert first["handoff"] == str(evidence / "handoffs" / "second.md")
    assert first["selectors"] == ["checks/check_guide.py", "checks/check_guide.py::test_example"]
    assert first["brief"].count("```aegis-requested-tests\n") == 1
    assert first["brief"].count("Writes: docs/guide.md\n") == 1
    assert "Layout changes deferred to WORK-2." in first["brief"]
    assert "Correct the sample." in first["brief"]
    assert body.decode() in first["brief"]
    assert previous.decode() not in first["brief"]
    assert str(evidence / "first.md") in first["brief"]
    original_directory = Path.cwd()
    try:
        os.chdir(tmp_path)
        with ThreadPoolExecutor(max_workers=2) as pool:
            repeated = list(pool.map(render, (digest, digest), timeout=30))
    finally:
        os.chdir(original_directory)
    assert repeated == [first, first]
    assert (_aegis_bytes(root), _refs(root)) == before
    assert not (evidence / "handoffs" / "second.md").exists()

    refusals = [
        ({"disposition": {"status": "pending"}}, "pending_disposition"),
        ({"disposition": {"status": "DISMISS", "detail": "First\u2028Second"}}, "invalid_writer_round"),
        ({"number": 1}, "round_mismatch"),
        ({"prior": {**record["prior"], "number": 2}}, "round_mismatch"),
        ({"claim_revision": "0" * 64}, "round_mismatch"),
        ({"item_id": "WORK-2"}, "claim_mismatch"),
        ({"writes": []}, "brief_scope_mismatch"),
        ({"writes": [".git/config"]}, "brief_scope_mismatch"),
        ({"writes": ["docs/source.md"]}, "brief_scope_mismatch"),
        ({"selectors": ["checks/missing.py"]}, "brief_selector_unavailable"),
        ({"selectors": ["checks/../checks/check_guide.py"]}, "invalid_brief_selector"),
        ({"selectors": ["checks"]}, "invalid_brief_selector"),
        ({"body": {**record["body"], "path": "../chosen.md"}}, "brief_artifact_unavailable"),
        ({"body": {**record["body"], "path": "missing.md"}}, "brief_artifact_unavailable"),
        ({"handoff": "current.json"}, "brief_artifact_unavailable"),
    ]
    for changes, reason in refusals:
        refused = render(authorize(**changes))
        assert refused["refused"] and refused["reason"] == reason, refused
        assert "brief" not in refused
        assert refused["next_action"]

    assert render(authorize(), round_number=1)["reason"] == "round_mismatch"
    assert render("0" * 64)["reason"] == "evidence_changed"
    assert render(authorize()) == first
    assert render(authorize(body={**record["body"], "path": str(evidence / "chosen.md")}))["brief"] == first["brief"]
    (evidence / "large.md").write_bytes(b"x" * 262145)
    too_large = render(authorize(body={**record["body"], "path": "large.md"}))
    assert too_large["reason"] == "brief_artifact_unavailable"
    assert too_large["artifact_base"] == str(evidence)
    symlink_or_skip(root / "docs" / "guide.md", evidence / "redirect.md")
    refused = render(authorize(body={**record["body"], "path": "redirect.md"}))
    assert refused["reason"] == "brief_artifact_unavailable"
    assert refused["artifact_base"] == str(evidence)

    for prefix, expected in (
        (b"Writes: docs/guide.md\n", None),
        (b"Writes: docs/source.md\n", "invalid_brief_body"),
        (b"```aegis-requested-tests\nchecks/check_guide.py\n```\n", "invalid_brief_body"),
    ):
        content = prefix + body
        (evidence / "chosen.md").write_bytes(content)
        report = render(authorize(body={**record["body"], "sha256": sha256(content).hexdigest()}))
        assert report.get("reason") == expected, report
        if expected is None:
            assert report["brief"].count("Writes: docs/guide.md\n") == 1
            assert body.decode() in report["brief"]
    (evidence / "chosen.md").write_bytes(body)

    parked = tmp_path / "parked"
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "chosen.md").write_bytes(body)
    verify = team_lane._verify_ref_directory

    def swap_before_namespace_check(base, parts, stamp):
        if base == evidence and parts == ("chosen.md",):
            evidence.rename(parked)
            symlink_or_skip(outside, evidence, target_is_directory=True)
        return verify(base, parts, stamp)

    digest = authorize()
    monkeypatch.setattr(team_lane, "_verify_ref_directory", swap_before_namespace_check)
    try:
        assert render(digest)["reason"] == "evidence_changed"
    finally:
        monkeypatch.setattr(team_lane, "_verify_ref_directory", verify)
        if evidence.is_symlink():
            evidence.unlink()
        if parked.exists():
            parked.rename(evidence)
    assert render(digest) == first
    assert (_aegis_bytes(root), _refs(root)) == before
    released = team_queue.release(root, "WORK-1", expect=revision, lane="south", now=102)
    assert not released["refused"], released
    assert render(digest)["reason"] == "claim_mismatch"


def _brief_metadata_changes(root, channel, value):
    if channel == "citations":
        return {"citations": [value]}
    if channel.startswith("gate_"):
        path = root / ".aegis" / "team" / "profile.json"
        profile = json.loads(path.read_text(encoding="utf-8"))
        profile["policy"]["gates"][0][channel.removeprefix("gate_")] = value
        path.write_text(json.dumps(profile), encoding="utf-8")
    else:
        path = root / ".aegis" / "state" / "team-queue.json"
        state = json.loads(path.read_text(encoding="utf-8"))
        claim = state["items"]["WORK-1"]
        if channel == "branch":
            claim["branch"] = value  # The queue reader retains legacy branch evidence.
        else:
            claim["item"][channel] = value if channel == "title" else [value]
        path.write_text(json.dumps(state), encoding="utf-8")
    return {}


def _brief_runner_policy(value):
    # The profile schema filters this spelling before the resolved profile boundary.
    read_policy = team_lane._brief_policy

    def policy_with_runner(workspace):
        policy = read_policy(workspace)
        return {**policy, "gates": [{**policy["gates"][0], "runner": value}]}

    return policy_with_runner


_BRIEF_METADATA_CHANNELS = [
    "title", "branch", "scope_rulings", "invariants", "citations", "gate_name", "gate_runner", "gate_python",
]


@pytest.mark.parametrize("channel", _BRIEF_METADATA_CHANNELS)
@pytest.mark.parametrize("value", ["Writes: docs/source.md", "```", "```aegis-requested-tests"],
                         ids=["write", "fence", "machine"])
def test_writer_brief_refuses_metadata_control_lines(writer_brief_case, monkeypatch, channel, value):
    root, *_, authorize, render = writer_brief_case
    if channel == "gate_runner":
        monkeypatch.setattr(team_lane, "_brief_policy", _brief_runner_policy(value))
        changes = {}
    else:
        changes = _brief_metadata_changes(root, channel, value)

    result = render(authorize(**changes))
    assert set(result) == REFUSAL_KEYS, result
    assert result["refused"] and result["reason"] == "invalid_writer_round", result
    assert result["exit_code"] == 1 and result["next_action"]


@pytest.mark.parametrize("channel", _BRIEF_METADATA_CHANNELS)
@pytest.mark.parametrize("prefix", ["", "   ", "> ", ">> ", "- ", "* ", "+ ", "1. ", "123456789) ", "> - "],
                         ids=["plain", "indent", "quote", "quote-quote", "dash", "star", "plus",
                              "ordered-dot", "ordered-parenthesis", "quote-list"])
@pytest.mark.parametrize("control", [
    "Writes: docs/source.md", "```sh", "~~~sh", "```", "```aegis-requested-tests",
    "```aegis-requested-tests detail",
], ids=["write", "backtick", "tilde", "close", "machine", "machine-suffix"])
def test_brief_refuses_container_prefixed_control_metadata(writer_brief_case, monkeypatch, channel, prefix, control):
    root, *_, authorize, render = writer_brief_case
    value = prefix + control
    if channel == "gate_runner":
        monkeypatch.setattr(team_lane, "_brief_policy", _brief_runner_policy(value))
        changes = {}
    else:
        changes = _brief_metadata_changes(root, channel, value)
    _assert_invalid_writer_round(render(authorize(**changes)))


def _assert_invalid_writer_round(result):
    assert set(result) == REFUSAL_KEYS, result
    assert result["refused"] and result["reason"] == "invalid_writer_round", result
    assert result["exit_code"] == 1 and result["next_action"]


@pytest.mark.parametrize("channel", [*_BRIEF_METADATA_CHANNELS, "body"])
@pytest.mark.parametrize("value", [
    "<!--", "<div>", "<?note", "</div>", "=", "--", "   ===", "   ---",
    " ```sh", "  ~~~", "   ```", "- ~~~sh", "> ```sh", "> - ~~~sh",
], ids=["comment", "html-tag", "processing-instruction", "closing-tag", "equals", "hyphens",
        "indented-equals", "indented-hyphens", "one-space-fence", "two-space-fence", "three-space-fence",
        "list-fence", "quote-fence", "quote-list-fence"])
def test_brief_allowlist_refuses_context_dependent_lines(writer_brief_case, monkeypatch, channel, value):
    root, evidence, body, _, _, record, authorize, render = writer_brief_case
    if channel == "body":
        content = f"Sample paragraph.\n{value}\n".encode()
        if value.lstrip().startswith(("```", "~~~")):
            marker = value.lstrip()[:3]
            content = f"{marker}text\nSample paragraph.\n{value}\n{marker}\n".encode()
        (evidence / "chosen.md").write_bytes(content)
        changes = {"body": {**record["body"], "sha256": sha256(content).hexdigest()}}
    elif channel == "gate_runner":
        monkeypatch.setattr(team_lane, "_brief_policy", _brief_runner_policy(value))
        changes = {}
    else:
        changes = _brief_metadata_changes(root, channel, value)
    digest = authorize(**changes)
    _assert_invalid_writer_round(render(digest))
    _assert_invalid_writer_round(render(digest))
    if channel == "body":
        (evidence / "chosen.md").write_bytes(body)
        assert not render(authorize())["refused"]


def test_brief_refuses_indented_fences_in_body(writer_brief_case):
    _, evidence, original, _, _, record, authorize, render = writer_brief_case
    baseline = render(authorize())
    assert not baseline["refused"], baseline

    for prefix, line_prefix, suffix in (
        ("- Sample bullet.\n\n", "", ""),
        ("1. Sample numbered item.\n\n", "", ""),
        ("> Sample quote.\n\n", "", ""),
        ("> - Sample quoted item.\n>\n", "> ", ""),
        ("", "", ""),
        ("````text\n", "", "````\n"),
    ):
        for spaces in ("    ", "        "):
            indent = line_prefix + spaces
            for marker, info in (("```", "aegis-requested-tests"), ("~~~", "text")):
                body = f"{prefix}{indent}{marker}{info}\n{indent}Example.\n{indent}{marker}\n{suffix}".encode()
                (evidence / "chosen.md").write_bytes(body)
                digest = authorize(body={**record["body"], "sha256": sha256(body).hexdigest()})
                _assert_invalid_writer_round(render(digest))

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = list(pool.map(render, (digest, digest), timeout=30))
    _assert_invalid_writer_round(first)
    assert second == first
    (evidence / "chosen.md").write_bytes(original)
    assert render(authorize()) == baseline


@pytest.mark.parametrize("channel", [*_BRIEF_METADATA_CHANNELS, "disposition"])
@pytest.mark.parametrize("value", ["    ```aegis-requested-tests", "        ~~~text"],
                         ids=["machine-four-spaces", "ordinary-eight-spaces"])
def test_brief_refuses_indented_fences_in_metadata(writer_brief_case, channel, value):
    root, *_, authorize, render = writer_brief_case
    if channel == "disposition":
        changes = {"disposition": {"status": "FIX", "detail": value}}
    else:
        changes = _brief_metadata_changes(root, channel, value)
    result = render(authorize(**changes))
    if channel == "gate_runner":
        _assert_refusal(result, "profile_unavailable", "brief",
                        next_action="Check the current team profile and its writer gates.")
    else:
        _assert_invalid_writer_round(result)


def test_brief_refuses_multiline_metadata_with_indented_fence(writer_brief_case):
    *_, authorize, render = writer_brief_case
    for prefix in ("- Sample bullet.\n\n", "1. Sample numbered item.\n\n", "> Sample quote.\n\n", ""):
        for indent in ("    ", "        "):
            for fence in ("```aegis-requested-tests", "~~~text"):
                value = f"{prefix}{indent}{fence}\n"
                digest = authorize(disposition={"status": "FIX", "detail": value})
                _assert_invalid_writer_round(render(digest))


@pytest.mark.parametrize("marker", ["```", "~~~"])
@pytest.mark.parametrize("space", ["\u00a0", "\u2003"], ids=["no-break-space", "em-space"])
def test_brief_requires_ascii_space_after_closing_fence(writer_brief_case, marker, space):
    _, evidence, _, _, _, record, authorize, render = writer_brief_case
    body = f"{marker}text\nExample.\n{marker}{space}\n{marker}  \n".encode()
    (evidence / "chosen.md").write_bytes(body)
    result = render(authorize(body={**record["body"], "sha256": sha256(body).hexdigest()}))
    assert not result["refused"], result
    assert body.decode() in result["brief"]


@pytest.mark.parametrize("marker", ["Writes: docs/guide.md", "```aegis-requested-tests"],
                         ids=["write", "machine"])
def test_brief_refuses_marker_in_fenced_example(writer_brief_case, marker):
    _, evidence, _, _, _, record, authorize, render = writer_brief_case
    body = f"````text\n{marker}\n````\n".encode()
    (evidence / "chosen.md").write_bytes(body)
    _assert_invalid_writer_round(render(authorize(body={**record["body"], "sha256": sha256(body).hexdigest()})))


@pytest.mark.parametrize("body", [
    b"Sample paragraph.\n\n---\n\n- Sample list item.\n",
    b"Sample paragraph.\n\n* * *\n\n~~~text\nExample.\n~~~  \n",
    b"Sample paragraph.\n\n___\n\n```text\nExample.\n```\n",
    b"- Sample item.\n\n    Indented prose.\n        ``Inline code``\n",
], ids=["hyphen-break", "star-break", "underscore-break", "indented-text"])
def test_brief_allowlist_preserves_benign_lines(writer_brief_case, body):
    _, evidence, original, _, _, record, authorize, render = writer_brief_case
    baseline = render(authorize())
    (evidence / "chosen.md").write_bytes(body)
    digest = sha256(body).hexdigest()
    result = render(authorize(body={**record["body"], "sha256": digest}))
    expected = baseline["brief"].replace(original.decode(), body.decode()).replace(sha256(original).hexdigest(), digest)
    assert result["brief"].encode() == expected.encode()


def test_brief_preserves_benign_metadata_shapes(writer_brief_case):
    root, *_, authorize, render = writer_brief_case
    baseline = render(authorize())
    value = "        ``Inline code``"
    changes = _brief_metadata_changes(root, "title", value)
    result = render(authorize(**changes))
    expected = baseline["brief"].replace("\nRevise the guide\n", f"\n{value}\n")
    assert result["brief"] == expected

    result = render(authorize(disposition={"status": "FIX", "detail": "```text"}))
    assert result["brief"] == expected.replace("Disposition: FIX Correct the sample.\n", "Disposition: FIX ```text\n")


@pytest.mark.parametrize("content", [
    b"> ```aegis-requested-tests detail\n> checks/check_guide.py\n> ```\n",
    b"```show `code` ```\n\nWrites: docs/source.md\n\n```sh\necho sample\n```\n",
    b"> ```sh\n\nWrites: docs/source.md\n\n> ```\n",
], ids=["nested-machine", "backtick-info", "quote-fence-leak"])
def test_assembled_brief_refuses_control_lines_outside_renderer_positions(writer_brief_case, content):
    _, evidence, _, _, _, record, authorize, render = writer_brief_case
    (evidence / "chosen.md").write_bytes(content)
    result = render(authorize(body={**record["body"], "sha256": sha256(content).hexdigest()}))
    if content == b"```show `code` ```\n\nWrites: docs/source.md\n\n```sh\necho sample\n```\n":
        assert set(result) == REFUSAL_KEYS, result
        assert result["refused"] and result["reason"] == "invalid_brief_body", result
        assert result["exit_code"] == 1 and result["next_action"]
    else:
        _assert_invalid_writer_round(result)


def test_brief_ordered_list_marker_cannot_interrupt_paragraph_to_hide_write(writer_brief_case):
    _, evidence, _, _, _, record, authorize, render = writer_brief_case
    body = b"Sample paragraph.\n2. ```sh\n   Writes: docs/source.md\n   ```\n"
    (evidence / "chosen.md").write_bytes(body)
    result = render(authorize(body={**record["body"], "sha256": sha256(body).hexdigest()}))
    _assert_invalid_writer_round(result)


@pytest.mark.parametrize("content", [
    "<!--\n```sh\n-->\n\nWrites: docs/source.md\n\n```\n",
    "<!--\n~~~sh\n-->\n\nWrites: docs/source.md\n\n~~~",
    "=\n2. ~~~sh\n   Writes: docs/source.md\n   ~~~\n",
    "--\n2. ~~~sh\n   Writes: docs/source.md\n   ~~~\n",
    "===\n2. ~~~sh\n   Writes: docs/source.md\n   ~~~\n",
], ids=["html-backtick", "html-tilde", "equals", "hyphens", "equals-run"])
def test_brief_refuses_reviewed_context_lines(writer_brief_case, content):
    _, evidence, _, _, _, record, authorize, render = writer_brief_case
    body = content.encode()
    (evidence / "chosen.md").write_bytes(body)
    _assert_invalid_writer_round(render(authorize(body={**record["body"], "sha256": sha256(body).hexdigest()})))


def test_brief_refuses_unicode_space_fence_closer(writer_brief_case):
    _, evidence, _, _, _, record, authorize, render = writer_brief_case
    body = "~~~sh\n~~~\u00a0\n~~~\n\nWrites: docs/source.md\n\n~~~\n".encode()
    (evidence / "chosen.md").write_bytes(body)
    result = render(authorize(body={**record["body"], "sha256": sha256(body).hexdigest()}))
    assert set(result) == REFUSAL_KEYS, result
    assert result["refused"] and result["reason"] == "invalid_brief_body", result
    assert "brief" not in result


def test_brief_refuses_machine_marker_inside_quoted_fence(writer_brief_case):
    _, evidence, _, _, _, record, authorize, render = writer_brief_case
    body = "````md\n> ```aegis-requested-tests\n> checks/check_guide.py\n> ```\n````\n".encode()
    (evidence / "chosen.md").write_bytes(body)
    _assert_invalid_writer_round(render(authorize(body={**record["body"], "sha256": sha256(body).hexdigest()})))


@pytest.mark.parametrize("field", ["round", "body", "prior", "handoff"])
@pytest.mark.parametrize("absolute", [False, True], ids=["relative", "absolute"])
@pytest.mark.parametrize("reserved", [False, True], ids=["ordinary", "reserved"])
def test_brief_checks_artifact_paths_relative_to_workspace(writer_brief_case, tmp_path, field, absolute, reserved):
    root, evidence, body, previous, _, record, _, render = writer_brief_case
    state = root / ".aegis" / "state"
    queue_bytes = _queue_bytes(root)
    paths = {"round": evidence / "current.json", "body": evidence / "chosen.md",
             "prior": evidence / "first.md", "handoff": evidence / "handoffs" / "second.md"}
    if reserved:
        paths[field] = state / ("team-queue.json" if field == "handoff" else paths[field].name)

    def spelling(path):
        return str(path if absolute else path.relative_to(tmp_path))

    updated = {**record, "handoff": spelling(paths["handoff"])}
    for name, content in (("body", body), ("prior", previous)):
        paths[name].write_bytes(content)
        updated[name] = {**record[name], "path": spelling(paths[name])}
    raw = json.dumps(updated).encode("utf-8")
    paths["round"].write_bytes(raw)
    result = render(sha256(raw).hexdigest(), artifact_root=tmp_path, round_path=spelling(paths["round"]))
    if reserved:
        _assert_invalid_writer_round(result)
    else:
        assert not result["refused"], result
        assert result["handoff"] == str(paths["handoff"])
    assert _queue_bytes(root) == queue_bytes


@pytest.mark.parametrize("field", ["artifact_root", "round", "body", "prior", "handoff"])
@pytest.mark.parametrize("reserved", [False, True], ids=["ordinary", "reserved"])
def test_brief_refuses_non_root_path_anchors(writer_brief_case, field, reserved):
    root, evidence, body, previous, _, record, authorize, render = writer_brief_case
    location = root / ".aegis" / "state" if reserved else evidence
    options, changes = {}, {}
    if field == "artifact_root":
        options[field] = "/" + str(location)
    elif field == "round":
        options["round_path"] = "/" + str(location / "current.json")
    elif field == "handoff":
        changes[field] = "/" + str(location / record[field])
    else:
        changes[field] = {**record[field], "path": "/" + str(location / record[field]["path"])}
    digest = authorize(**changes)
    if reserved:
        (location / "current.json").write_bytes((evidence / "current.json").read_bytes())
        (location / "chosen.md").write_bytes(body)
        (location / "first.md").write_bytes(previous)
        (location / "handoffs").mkdir()
    _assert_invalid_writer_round(render(digest, **options))
    ordinary = authorize()
    first = render(ordinary)
    assert not first["refused"], first
    assert render(ordinary) == first


def test_brief_refuses_double_slash_root_over_queue(writer_brief_case):
    root, _, _, _, _, record, authorize, render = writer_brief_case
    parent = root.parent
    digest = authorize(handoff=f"{root.name}/.aegis/state/team-queue.json")
    _assert_invalid_writer_round(render(digest, artifact_root="/" + str(parent)))
    ordinary = authorize()
    assert not render(ordinary)["refused"]


def test_brief_refuses_artifact_root_below_reserved_directory(writer_brief_case, tmp_path):
    _, evidence, _, _, _, _, authorize, render = writer_brief_case
    digest = authorize()
    reserved = tmp_path / ".git" / "evidence"
    reserved.parent.mkdir()
    evidence.rename(reserved)
    _assert_invalid_writer_round(render(digest, artifact_root=reserved))
    reserved.rename(evidence)
    assert not render(digest)["refused"]


def test_brief_refuses_missing_handoff_parent_in_workspace_state(writer_brief_case, tmp_path):
    root, evidence, _, _, _, record, _, render = writer_brief_case
    raw = json.dumps({**record,
                      "body": {**record["body"], "path": str(evidence / "chosen.md")},
                      "prior": {**record["prior"], "path": str(evidence / "first.md")},
                      "handoff": str(root / ".aegis" / "state" / "absent" / "result.md")}).encode()
    (evidence / "current.json").write_bytes(raw)
    _assert_invalid_writer_round(render(sha256(raw).hexdigest(), artifact_root=tmp_path,
                                        round_path=str(evidence / "current.json")))


def test_brief_refuses_unsupported_claim_branch_and_accepts_reclaim(writer_brief_case):
    root, _, _, _, revision, _, authorize, render = writer_brief_case
    _brief_metadata_changes(root, "branch", "refs/heads/refs/tags/legacy")
    view = next(item for item in team_queue.list(root, now=101)["items"] if item["id"] == "WORK-1")
    assert view["branch_supported"] is False
    _assert_invalid_writer_round(render(authorize()))

    released = team_queue.release(root, "WORK-1", expect=revision, lane="south", now=101)
    assert not released["refused"], released
    claimed = _claim(root, "WORK-1", released["item"]["revision"], "south", now=101)
    assert not claimed["refused"], claimed
    current = claimed["item"]["revision"]
    result = render(authorize(claim_revision=current), claim_revision=current)
    assert not result["refused"], result
    assert "\nBranch: work-south\n" in result["brief"]


@pytest.mark.parametrize("has_selectors", [True, False], ids=["with-selectors", "without-selectors"])
def test_writer_brief_benign_output_bytes(writer_brief_case, has_selectors):
    root, evidence, body, previous, revision, _, authorize, render = writer_brief_case
    path = root / ".aegis" / "team" / "profile.json"
    profile = json.loads(path.read_text(encoding="utf-8"))
    gate = profile["policy"]["gates"][0]
    gate["python"] = "3.12"
    changes = {}
    if not has_selectors:
        gate["selector"] = "whole"
        gate.pop("tests")
        changes["selectors"] = []
    path.write_text(json.dumps(profile), encoding="utf-8")
    body = body.replace(b"$(example)\n", b"$(example)\nSample code line.\n")
    (evidence / "chosen.md").write_bytes(body)
    body_digest = sha256(body).hexdigest()
    changes["body"] = {"base": "artifacts", "path": "chosen.md", "sha256": body_digest}

    result = render(authorize(**changes))
    assert not result["refused"], result
    expected = (
        "# WORK-1 writer brief, round 2\n\nRevise the guide\n\n"
        f"Lane: south\nBranch: work-south\nClaim revision: {revision}\nWrites: docs/guide.md\n\n"
        "## Scope rulings\n- Layout changes deferred to WORK-2.\n\n"
        "## Invariants\n- Keep the example valid.\n\n"
        "## Citations\n- docs/source.md\n\nDisposition: FIX Correct the sample.\n"
        f"Prior round 1: {evidence / 'first.md'} ({sha256(previous).hexdigest()})\n"
        f"Body: {evidence / 'chosen.md'} ({body_digest})\n\n{body.decode()}\n\n"
        f"## Gates\n- proof (local, {gate['selector']}, Python 3.12, must pass: True)\n\n"
        f"Handoff: {evidence / 'handoffs' / 'second.md'}\n"
    )
    if has_selectors:
        expected += "\n```aegis-requested-tests\nchecks/check_guide.py\nchecks/check_guide.py::test_example\n```\n"
    assert result["brief"].encode("utf-8") == expected.encode("utf-8")


_CONTAINER_MARKERS = {"quote": "> ", "bullet": "- ", "numbered": "1. ", "mixed": "> - "}
_CONTAINER_SUFFIXES = {"prose": "plain prose", "fence": "```", "write": "Writes: docs/source.md"}
_CONTAINER_COUNTS = (200, 2000)
_BRIEF_LINE_LIMIT = 4096
_ROUND5_BENIGN_BODIES = (
    b"Sample paragraph.\n\n---\n\n- Sample list item.\n",
    b"Sample paragraph.\n\n* * *\n\n~~~text\nExample.\n~~~  \n",
    b"Sample paragraph.\n\n___\n\n```text\nExample.\n```\n",
)


def _container_line(kind, count, suffix):
    return _CONTAINER_MARKERS[kind] * count + _CONTAINER_SUFFIXES[suffix]


def _container_reason(surface, line, suffix):
    if len(line) > _BRIEF_LINE_LIMIT:
        if surface == "metadata":
            return "invalid_writer_round"
        return "invalid_brief_body"
    if suffix == "prose":
        return None
    return "invalid_writer_round"


def _assert_pinned_body(render, authorize, record, original, baseline, body):
    digest = sha256(body).hexdigest()
    result = render(authorize(body={**record["body"], "sha256": digest}))
    expected = baseline["brief"].replace(original.decode(), body.decode()).replace(
        sha256(original).hexdigest(), digest)
    assert result["brief"].encode() == expected.encode(), result


@pytest.mark.parametrize("surface", ["body", "metadata", "assembled"])
def test_brief_container_lines_finish_within_bound(writer_brief_case, monkeypatch, surface):
    """Marker prefixes are scanned once. Each line stays inside a fixed bound."""
    _, evidence, body, _, _, record, authorize, render = writer_brief_case
    elapsed = 0.0
    for kind in _CONTAINER_MARKERS:
        for count in _CONTAINER_COUNTS:
            for suffix in _CONTAINER_SUFFIXES:
                line = _container_line(kind, count, suffix)
                reason = _container_reason(surface, line, suffix)
                if surface == "metadata":
                    monkeypatch.setattr(team_lane, "_brief_policy", _brief_runner_policy(line))
                    changes = {}
                else:
                    content = (line + "\n").encode()
                    (evidence / "chosen.md").write_bytes(content)
                    changes = {"body": {**record["body"], "sha256": sha256(content).hexdigest()}}
                started = time.perf_counter()
                result = render(authorize(**changes))
                delta = time.perf_counter() - started
                elapsed += delta
                assert delta < 2, (surface, kind, count, suffix, delta)
                label = (surface, kind, count, suffix, result.get("reason"))
                if reason is None:
                    assert not result["refused"], label
                    if surface == "metadata":
                        assert "plain prose" in result["brief"]
                    else:
                        assert line in result["brief"]
                else:
                    assert result["refused"] and result["reason"] == reason, label
                    assert "brief" not in result
    assert elapsed < 10, (surface, elapsed)
    (evidence / "chosen.md").write_bytes(body)


def _parent_artifact_spelling():
    spelling = "../chosen.md"
    assert ".." in Path(spelling).parts
    return spelling


def _noncanonical_absolute(path):
    text = str(path)
    prefix, slash, tail = text[1:].partition("/")
    assert slash and tail
    spelling = "/" + prefix + "//" + tail
    assert str(Path(spelling)) != spelling
    assert not spelling.startswith("//")
    assert ".." not in Path(spelling).parts
    return spelling


def _overflow_relative(base):
    limit = _BRIEF_LINE_LIMIT
    need = limit - len(str(base))
    part = "p" * 200
    pieces = []
    while len(pieces) < 120:
        extra = "/".join([*pieces, part])
        if len(extra) > need:
            break
        pieces.append(part)
    value = "/".join(pieces)
    short = need - len(value) - (1 if value else 0)
    if short > 0:
        tail = "q" * short
        value = tail if not value else value + "/" + tail
    joined = str(base.joinpath(*value.split("/")))
    assert len(value) <= limit and len(joined) > limit, (len(value), len(joined))
    assert all(0 < len(part) <= 255 and part not in (".", "..") for part in value.split("/"))
    return value


def _artifact_spelling(evidence, shape):
    if shape == "parent":
        return _parent_artifact_spelling()
    if shape == "noncanonical":
        return _noncanonical_absolute(evidence / "chosen.md")
    return _overflow_relative(evidence)


def _apply_artifact_spelling(record, field, spelling):
    if field == "round":
        return {}, {"round_path": spelling}
    if field == "handoff":
        return {"handoff": spelling}, {}
    if field == "body":
        return {"body": {**record["body"], "path": spelling}}, {}
    return {"prior": {**record["prior"], "path": spelling}}, {}


@pytest.mark.parametrize("field", ["round", "body", "prior", "handoff"])
@pytest.mark.parametrize("shape", ["parent", "noncanonical", "joined"])
def test_brief_path_refusal_keeps_artifact_base(writer_brief_case, field, shape):
    _, evidence, _, _, _, record, authorize, render = writer_brief_case
    spelling = _artifact_spelling(evidence, shape)
    changes, options = _apply_artifact_spelling(record, field, spelling)
    result = render(authorize(**changes), **options)
    assert result["refused"] and result["reason"] == "brief_artifact_unavailable", (field, shape, result)
    assert result["artifact_base"] == str(evidence), (field, shape, result)
    assert set(result) == REFUSAL_KEYS | {"artifact_base"}
    assert "brief" not in result


def _thematic_body(marker, spaces, *, separated):
    line = " " * spaces + marker * 3
    if separated:
        return f"Sample paragraph.\n\n{line}\n\nNext paragraph.\n".encode(), line
    return f"Sample paragraph.\n{line}\n".encode(), line


def test_brief_accepts_spaced_thematic_breaks_and_backtick_spans(writer_brief_case):
    root, evidence, original, _, _, record, authorize, render = writer_brief_case
    baseline = render(authorize())
    bodies = [_thematic_body(marker, spaces, separated=True)[0]
              for marker in "-*_" for spaces in range(4)]
    bodies.append(b"Sample paragraph.\n\n```a`b```\n\nNext paragraph.\n")
    bodies.extend(_ROUND5_BENIGN_BODIES)
    for body in bodies:
        (evidence / "chosen.md").write_bytes(body)
        _assert_pinned_body(render, authorize, record, original, baseline, body)
    (evidence / "chosen.md").write_bytes(original)
    span = "```a`b```"
    assert baseline["brief"].count("Revise the guide") == 1
    _brief_metadata_changes(root, "title", span)
    titled = render(authorize())
    assert titled["brief"].encode() == baseline["brief"].replace("Revise the guide", span).encode()


def test_brief_thematic_break_neighbours(writer_brief_case):
    """Four leading spaces stay text. A hyphen run under a paragraph stays refused."""
    _, evidence, original, _, _, record, authorize, render = writer_brief_case
    baseline = render(authorize())
    for marker in "-*_":
        for spaces in range(4):
            body, _line = _thematic_body(marker, spaces, separated=False)
            refused = marker == "-" or spaces == 0
            (evidence / "chosen.md").write_bytes(body)
            if refused:
                digest = sha256(body).hexdigest()
                result = render(authorize(body={**record["body"], "sha256": digest}))
                _assert_invalid_writer_round(result)
            else:
                _assert_pinned_body(render, authorize, record, original, baseline, body)
        for separated in (True, False):
            body = f"Sample paragraph.\n{' ' * 4}{marker * 3}\n".encode()
            if separated:
                body = f"Sample paragraph.\n\n{' ' * 4}{marker * 3}\n\nNext paragraph.\n".encode()
            (evidence / "chosen.md").write_bytes(body)
            _assert_pinned_body(render, authorize, record, original, baseline, body)


@pytest.mark.parametrize("kind", ["relative", "double-slash", "single-root"])
def test_brief_artifact_root_anchor_order(writer_brief_case, kind):
    _, evidence, _, _, _, _, authorize, render = writer_brief_case
    digest = authorize()
    if kind == "relative":
        result = render(digest, artifact_root="evidence")
        _assert_invalid_writer_round(result)
    elif kind == "double-slash":
        result = render(digest, artifact_root="//x")
        _assert_invalid_writer_round(result)
    else:
        result = render(digest, artifact_root=evidence)
        assert not result["refused"], result
        assert "Writes: docs/guide.md\n" in result["brief"]


@pytest.mark.parametrize("artifact_root", ["", "../evidence", None], ids=["empty", "dotdot", "type"])
def test_brief_malformed_artifact_root_stays_invalid_arguments(writer_brief_case, artifact_root):
    _, _, _, _, _, _, authorize, render = writer_brief_case
    result = render(authorize(), artifact_root=artifact_root)
    assert result["reason"] == "invalid_arguments", result
    assert set(result) == REFUSAL_KEYS
    assert "artifact_base" not in result


def test_writer_brief_refuses_unsupported_platform_without_reading(tmp_path, monkeypatch):
    monkeypatch.setattr(team_lane, "descriptor_supported", lambda: False)
    result = team_lane.brief(tmp_path, "south", claim_revision="1" * 64, writer_round=1,
                            artifact_root=tmp_path, round_path="absent.json", round_sha256="2" * 64, now=101)
    _assert_refusal(result, "unsupported_platform", "brief")


NEXT = {
    "writer_unproven": "Name the host kind in policy.write_boundary.unproven_writers or choose another writer.",
    "invalid_arguments": "Use an absolute workspace, a single-line lane name, and a whole-second clock.",
    "unsupported_platform": "Use a platform supporting descriptor-relative no-follow file operations.",
    "queue_io_unavailable": "Check the trusted workspace and queue paths, then list lanes before retrying.",
    "invalid_queue_state": "Ask the coordinator to repair the queue state from trusted evidence.",
    "queue_size_limit": "Ask the coordinator to repair the queue from trusted evidence before listing lanes.",
    "queue_lock_timeout": "Wait for the workspace writer to finish, then list lanes again.",
    "lease_io_unavailable": "Check that the workspace is a readable git repository, then list lanes again.",
    "lane_absent": "List lanes and select a configured or observed lane.",
    "observation_limit": "Reduce configured lanes, leases, or claims below the observation cap, then list again.",
    "workspace_mismatch": "Select the physical Git worktree root and retry.",
    "evidence_changed": "Retry after the lane assignment stops changing.",
    "unclaim_recovery_required": "Run aegis team queue list for unclaim recovery instructions before retrying.",
}
ROW_KEYS = {
    "lane", "configured", "item_id", "title", "item_state",
    "lease_state", "lease_oid", "lease_expired", "lease_owner", "lease_branch",
    "correspondence",
}
LIST_KEYS = {
    "schema", "source", "aegis_version", "checked_at", "scope",
    "refused", "status", "exit_code", "policy_state", "lanes", "withheld_lane_count",
}
STATUS_KEYS = {
    "schema", "source", "aegis_version", "checked_at", "scope",
    "refused", "status", "exit_code", "policy_state", "lane", "withheld_lane_count",
}
REFUSAL_KEYS = {
    "schema", "source", "aegis_version", "checked_at", "scope",
    "refused", "status", "exit_code", "reason", "next_action",
}
CHECKOUT = Path(__file__).resolve().parents[3]


def _require_tools():
    if not team_queue.descriptor_supported():
        pytest.skip("requires descriptor-relative nofollow operations")
    if shutil.which("git") is None:
        pytest.skip("requires git")


def _init_git(root, *, reftable=False):
    root.mkdir()
    command = ["git", "init", "-q"]
    if reftable:
        command.append("--ref-format=reftable")
    result = subprocess.run([*command, str(root)], capture_output=True, timeout=20)
    if reftable and b"unknown option" in result.stderr and b"ref-format" in result.stderr:
        pytest.skip("requires Git with reftable support")
    result.check_returncode()
    return root


@pytest.fixture
def make_repo(tmp_path):
    def build(lanes=True, *, reftable=False):
        _require_tools()
        root = _init_git(tmp_path / "foreign", reftable=reftable)
        assert root.resolve() != CHECKOUT
        aegis = root / ".aegis"
        aegis.mkdir()
        if lanes:
            (aegis / "team.json").write_text(json.dumps({
                "v": 1,
                "lanes": {"north": ["src/**"], "south": ["docs/**"], "east": ["notes/**"]},
            }), encoding="utf-8")
        home = tmp_path / "home"
        home.mkdir()
        # Restored by the repository's autouse environment-isolation fixture.
        os.environ.update({"HOME": str(home), "USERPROFILE": str(home)})
        return root
    return build


def _item(identifier, title, paths):
    return {"id": identifier, "title": title, "paths": paths, "capabilities": ["edit"]}


def _add(root, identifier="WORK-1", title="Write the notes", paths=None):
    result = team_queue.add(
        root, _item(identifier, title, ["docs/**"] if paths is None else paths), now=100)
    assert result["refused"] is False, result
    return result["item"]["revision"]


def _claim(root, identifier, revision, lane, now=100, ttl_s=30):
    return team_queue.claim(
        root, identifier, expect=revision, lane=lane, capabilities=["edit"],
        ttl_s=ttl_s, branch="work-" + lane, now=now)


def _queue_bytes(root):
    path = root / ".aegis" / "state" / "team-queue.json"
    if not path.is_file():
        return None
    return path.read_bytes()


def _aegis_bytes(root):
    base = root / ".aegis"
    found = []
    if not base.exists():
        return tuple(found)
    for path in sorted(base.rglob("*")):
        relative = str(path.relative_to(root))
        if path.is_symlink():
            found.append((relative, "symlink"))
        elif path.is_file():
            found.append((relative, path.read_bytes()))
    return tuple(found)


def _refs(root):
    return tuple(gitsafe.list_refs(root, team.LANES_REF))


def _status_text(root, now):
    return json.dumps(team_status.status(root, now), sort_keys=True, separators=(",", ":"))


def _index(report):
    return {row["lane"]: row for row in report["lanes"]}


def _assert_refusal(report, reason, verb, *, next_action=None):
    assert set(report) == REFUSAL_KEYS
    assert report["refused"] is True
    assert report["status"] == "refused"
    assert report["reason"] == reason
    assert report["next_action"] == (NEXT[reason] if next_action is None else next_action)
    assert report["exit_code"] == (2 if reason == "invalid_arguments" else 1)
    assert report["schema"] == "aegis.team.lane." + verb + "/v1"
    assert report["source"] == "aegis team lane " + verb
    assert report["scope"] == {}


def test_display_field_canonicalizes_then_redacts_then_truncates():
    assert team_lane.display_field("north\nsouth") is None
    assert team_lane.display_field("north\r\nsouth") is None
    assert team_lane.display_field("north\u2028south") is None
    assert team_lane.display_field(None) is None
    hidden = "tok" + "\x7f" + "en=abcd"
    shown = team_lane.display_field(hidden)
    assert shown is not None
    assert "abcd" not in shown
    assert "REDACTED" in shown
    token = "ghp_" + ("a" * 20)
    # A letter before ghp_ hides the token from the redaction boundary.
    clipped = team_lane.display_field(("n" * 60) + " " + token + ("z" * 20))
    assert clipped is not None
    assert token not in clipped
    assert "ghp_aaa" not in clipped
    assert "RED" in clipped


def test_display_field_bounds_length_before_canonicalizing(monkeypatch):
    def boom(*_args, **_kwargs):
        raise AssertionError("canonicalize")

    monkeypatch.setattr(team_lane_label, "_sanitize", boom)
    assert team_lane.display_field("x" * 5000) is None
    assert team_lane.display_field("a\nb") is None
    refused = team_lane.status("side-repo", "a\nb", now=100)
    _assert_refusal(refused, "invalid_arguments", "status")
    oversize = team_lane.status("side-repo", "n" * 65, now=100)
    _assert_refusal(oversize, "invalid_arguments", "status")
    assert "side-repo" not in json.dumps(refused)


def test_foreign_repository_without_policy_is_empty_and_read_only(make_repo):
    root = make_repo(lanes=False)
    before = _aegis_bytes(root)
    before_status = _status_text(root, 100)
    report = team_lane.list_lanes(root, now=100)
    assert set(report) == LIST_KEYS
    assert report["refused"] is False
    assert report["status"] == "done"
    assert report["exit_code"] == 0
    assert report["policy_state"] == "absent"
    assert report["lanes"] == []
    assert report["withheld_lane_count"] == 0
    assert report["checked_at"] == "1970-01-01T00:01:40Z"
    assert report["schema"] == "aegis.team.lane.list/v1"
    assert report["source"] == "aegis team lane list"
    assert report["scope"] == {}
    assert "reason" not in report
    assert team_lane.list_lanes(root, now=100) == report
    assert _aegis_bytes(root) == before
    assert _status_text(root, 100) == before_status
    assert _refs(root) == ()


def test_missing_aegis_directory_refuses_without_creating_it(tmp_path):
    _require_tools()
    root = _init_git(tmp_path / "foreign")
    report = team_lane.list_lanes(root, now=100)
    _assert_refusal(report, "queue_io_unavailable", "list")
    assert not (root / ".aegis").exists()


def test_configured_empty_lane_matches_across_list_and_status(make_repo):
    root = make_repo()
    before = _aegis_bytes(root)
    before_status = _status_text(root, 100)
    listed = team_lane.list_lanes(root, now=100)
    assert set(listed) == LIST_KEYS
    rows = _index(listed)
    assert list(rows) == ["east", "north", "south"]
    east = rows["east"]
    assert set(east) == ROW_KEYS
    assert east["configured"] is True
    assert east["item_state"] == "absent"
    assert east["item_id"] is None and east["title"] is None
    assert east["lease_state"] == "absent"
    assert east["correspondence"] == "unknown"
    assert east["lease_oid"] is None and east["lease_expired"] is None
    one = team_lane.status(root, "east", now=100)
    assert set(one) == STATUS_KEYS
    assert one["lane"] == east
    assert one["policy_state"] == "present"
    assert one["withheld_lane_count"] == 0
    assert "lanes" not in one
    assert team_lane.list_lanes(root, now=100) == listed
    assert _aegis_bytes(root) == before
    assert _status_text(root, 100) == before_status
    absent = team_lane.status(root, "quiet", now=100)
    _assert_refusal(absent, "lane_absent", "status")
    assert "quiet" not in json.dumps(absent)


def _store_historical_lease(root, lane, owner, *, branch=None, ttl_s=3600):
    payload = {"v": 1, "lane": lane, "role": "implementer", "owner": owner,
               "claim_id": "0123456789abcdef", "gen": 1, "branch": branch,
               "paths": ["src/**"], "ts": 100, "ttl_s": ttl_s}
    oid = gitsafe.write_blob(root, json.dumps(payload).encode("ascii"))
    assert gitsafe.update_ref(root, team.lane_ref(lane), oid, None) is None


def test_join_live_stale_and_moved_assignment_without_mutation(make_repo):
    root = make_repo()
    token = "ghp_" + ("b" * 20)
    owner = ("n" * 60) + " " + token
    _store_historical_lease(root, "north", owner, branch="lane-north", ttl_s=10)
    revision = _add(root, "WORK-1", "Write the notes", ["docs/**"])
    claimed = _claim(root, "WORK-1", revision, "north", now=100, ttl_s=30)
    assert claimed["refused"] is False, claimed

    def observe(moment):
        before_queue = _queue_bytes(root)
        before_refs = _refs(root)
        before_status = _status_text(root, moment)
        listed = team_lane.list_lanes(root, now=moment)
        again = team_lane.list_lanes(root, now=moment)
        one = team_lane.status(root, "north", now=moment)
        assert listed == again
        assert _queue_bytes(root) == before_queue
        assert _refs(root) == before_refs
        assert _status_text(root, moment) == before_status
        return listed, one

    listed, one = observe(105)
    north = _index(listed)["north"]
    assert north["item_state"] == "live"
    assert north["item_id"] == "WORK-1"
    assert north["title"] == "Write the notes"
    assert north["lease_state"] == "live"
    assert north["lease_expired"] is False
    assert north["lease_branch"] == "lane-north"
    assert north["correspondence"] == "mismatch"
    assert north["configured"] is True
    dumped = json.dumps(listed)
    assert token not in dumped
    assert "ghp_bbb" not in dumped
    assert "RED" in north["lease_owner"]
    assert one["lane"] == north
    assert _index(listed)["south"]["item_state"] == "absent"
    assert _index(listed)["east"]["lease_state"] == "absent"

    listed, _one = observe(120)
    north = _index(listed)["north"]
    assert north["lease_state"] == "expired"
    assert north["lease_expired"] is True
    assert north["item_state"] == "live"
    assert north["item_id"] == "WORK-1"

    released = team_queue.release(
        root, "WORK-1", expect=claimed["item"]["revision"], lane="north", now=120)
    assert released["refused"] is False, released
    moved = _claim(root, "WORK-1", released["item"]["revision"], "south", now=120, ttl_s=30)
    assert moved["refused"] is False, moved
    listed, north_status = observe(120)
    rows = _index(listed)
    assert rows["south"]["item_state"] == "live"
    assert rows["south"]["item_id"] == "WORK-1"
    assert rows["south"]["title"] == "Write the notes"
    assert rows["south"]["lease_state"] == "absent"
    assert rows["north"]["item_state"] == "absent"
    assert rows["north"]["item_id"] is None
    assert rows["north"]["lease_state"] == "expired"
    assert rows["east"]["item_state"] == "absent"
    assert north_status["lane"] == rows["north"]
    south_status = team_lane.status(root, "south", now=120)
    assert south_status["lane"] == rows["south"]


def test_unreadable_lease_is_visible_without_its_text(make_repo):
    root = make_repo()
    blob = b"not a lease\n"
    oid = gitsafe.write_blob(root, blob)
    assert gitsafe.update_ref(root, team.LANES_REF + "/west", oid, None) is None
    before_queue = _queue_bytes(root)
    before_refs = _refs(root)
    before_status = _status_text(root, 100)
    report = team_lane.list_lanes(root, now=100)
    west = _index(report)["west"]
    assert west["configured"] is False
    assert west["lease_state"] == "unreadable"
    assert west["lease_oid"] == oid
    assert west["lease_expired"] is None
    assert west["lease_owner"] is None
    assert west["lease_branch"] is None
    assert west["item_state"] == "absent"
    dumped = json.dumps(report)
    assert "not a lease" not in dumped
    assert "not a JSON lease" not in dumped
    assert "error" not in west
    assert team_lane.status(root, "west", now=100)["lane"] == west
    assert _queue_bytes(root) == before_queue
    assert _refs(root) == before_refs
    assert _status_text(root, 100) == before_status


def test_secret_shaped_lease_is_withheld(make_repo):
    root = make_repo(lanes=False)
    secret = "ghp_" + ("a" * 20)
    assert team.valid_lane(secret)
    assert team_queue.valid_lane(secret) is False
    _store_historical_lease(root, secret, "keeper")
    report = team_lane.list_lanes(root, now=100)
    dumped = json.dumps(report)
    assert report["refused"] is False
    assert secret not in dumped
    assert "ghp_" not in dumped
    assert report["withheld_lane_count"] >= 1
    assert all(row["lane"] != secret for row in report["lanes"])
    assert report["policy_state"] == "absent"


def test_ambiguous_live_claims_are_not_joined(make_repo):
    root = make_repo()
    first = _add(root, "WORK-1", "Write the notes", ["docs/**"])
    _add(root, "WORK-2", "Write the other notes", ["docs/**"])
    claimed = _claim(root, "WORK-1", first, "north", now=100, ttl_s=30)
    assert claimed["refused"] is False, claimed
    path = root / ".aegis" / "state" / "team-queue.json"
    state = json.loads(path.read_bytes().decode("ascii"))
    second = state["items"]["WORK-2"]
    second["state"] = "claimed"
    second["lane"] = "north"
    second["expires_at"] = 200
    second["branch"] = "work-north"
    raw = json.dumps(state, separators=(",", ":")).encode("ascii")
    path.write_bytes(raw)
    visible = team_queue.list(root, now=100)
    assert visible["refused"] is False, visible
    report = team_lane.list_lanes(root, now=100)
    north = _index(report)["north"]
    assert north["item_state"] == "ambiguous"
    assert north["item_id"] is None and north["title"] is None
    dumped = json.dumps(report)
    assert "Write the notes" not in dumped
    assert "WORK-1" not in dumped and "WORK-2" not in dumped
    assert path.read_bytes() == raw


def test_single_expired_claim_stays_visible(make_repo):
    root = make_repo()
    revision = _add(root, "WORK-1", "Write the notes", ["docs/**"])
    claimed = _claim(root, "WORK-1", revision, "north", now=100, ttl_s=10)
    assert claimed["refused"] is False, claimed
    before = _queue_bytes(root)
    report = team_lane.list_lanes(root, now=120)
    north = _index(report)["north"]
    assert north["item_state"] == "expired"
    assert north["item_id"] == "WORK-1"
    assert north["title"] == "Write the notes"
    assert north["lease_state"] == "absent"
    assert _queue_bytes(root) == before
    assert team_lane.status(root, "north", now=120)["lane"] == north


@pytest.mark.parametrize("policy,expected", [
    pytest.param({"lanes": {"docs": ["docs/**"], "core": []}}, "present", id="ordinary"),
    pytest.param({"lanes": {"ab12" * 5: []}}, "opaque_label", id="hex"),
    pytest.param({"lanes": {"docs": [], "ab12" * 5: [], "core": []}}, "opaque_label", id="mixed"),
    pytest.param({"lanes": {".".join(["abcd"] * 5): []}}, "opaque_label", id="dotted-hex"),
    pytest.param({"lanes": {"_".join(["abcd"] * 5): []}}, "opaque_label", id="underscored-hex"),
    pytest.param({"lanes": {"fix-" + "-".join(["abcd"] * 6): []}}, "opaque_label", id="dashed-hex"),
    pytest.param({"lanes": {"g1" * 9 + "g": []}}, "present", id="flat-19"),
    pytest.param({"lanes": {"g1" * 10: []}}, "opaque_label", id="flat-20"),
    pytest.param({"lanes": {"a" * 40: []}}, "opaque_label", id="repeated-hex"),
    pytest.param({"lanes": {"g" * 40: []}}, "present", id="repeated-nonhex"),
    pytest.param({"lanes": {"prefixghp_" + "short": []}}, "present", id="withheld"),
    pytest.param({}, "absent", id="no-lanes"),
    pytest.param({"lanes": {}}, "present", id="empty-lanes"),
    pytest.param({"lanes": {"bad/name": []}}, "unreadable", id="bad-name"),
    pytest.param({"extra": 1}, "unreadable", id="unknown-key"),
    pytest.param({"lanes": {"a" * 20: []}, "extra": 1}, "unreadable", id="opaque-unknown-key"),
    pytest.param({"lanes": {"a" * 20: [], "docs": [""]}}, "unreadable", id="opaque-then-bad-glob"),
    pytest.param({"lanes": {"a" * 20: [], "bad/name": []}}, "unreadable", id="opaque-then-bad-name"),
    pytest.param(b"{", "unreadable", id="invalid-json"),
    pytest.param("oversize", "unreadable", id="oversize"),
    pytest.param("linked", "unreadable", id="linked"),
    pytest.param("missing", "absent", id="missing"),
])
def test_policy_state_matches_strict_reader(tmp_path, policy, expected):
    if not team_queue.descriptor_supported():
        pytest.skip("requires descriptor-relative nofollow operations")
    path = tmp_path / team.TEAM_FILE
    path.parent.mkdir()
    lanes = ()
    if policy == "missing":
        assert team.load_team(tmp_path).lanes is None
    elif policy in ("linked", "oversize"):
        raw = b'{"v":1,"lanes":{}}'
        if policy == "linked":
            target = tmp_path / "target.json"
            target.write_bytes(raw)
            symlink_or_skip(target, path)
            reason = "is a symlink"
        else:
            path.write_bytes(raw.ljust(team.MAX_CONFIG_BYTES + 1))
            reason = f"larger than {team.MAX_CONFIG_BYTES // 1024} KiB"
        with pytest.raises(team.TeamFileError) as caught:
            team.load_team(tmp_path)
        assert caught.value.reason == reason
    else:
        raw = policy if isinstance(policy, bytes) else json.dumps({"v": 1, **policy}).encode()
        path.write_bytes(raw)
        if expected == "unreadable":
            with pytest.raises(team.TeamFileError) as historical:
                team.parse_team(raw, historical=True)
            with pytest.raises(team.TeamFileError) as strict:
                team.parse_team(raw)
            # The strict reader can stop before a later malformed entry.
            if historical.value.reason.startswith("lanes entry 2 "):
                assert strict.value.reason == "opaque_label"
            else:
                assert strict.value.reason == historical.value.reason
        elif expected == "opaque_label":
            lanes = team.parse_team(raw, historical=True).lanes
            with pytest.raises(team.TeamFileError) as strict:
                team.parse_team(raw)
            assert strict.value.reason == "opaque_label"
        else:
            parsed = team.parse_team(raw)
            assert (parsed.lanes is None) == (expected == "absent")
            if parsed.lanes is not None:
                lanes = parsed.lanes
    assert team_lane._policy(tmp_path) == (lanes, expected)


def test_opaque_policy_state_follows_rename_without_changing_lane_rows(make_repo):
    root = make_repo(lanes=False)
    opaque = ".".join(["abcd"] * 5)
    for name, state in ((opaque, "opaque_label"), ("core", "present"), (opaque, "opaque_label")):
        policy = {"v": 1, "lanes": {"docs": ["docs/**"], name: ["src/**"]}}
        (root / team.TEAM_FILE).write_text(json.dumps(policy), encoding="utf-8")
        before = _aegis_bytes(root), _refs(root)
        with ThreadPoolExecutor(max_workers=2) as pool:
            pending = pool.submit(team_lane.list_lanes, root, now=100)
            ordinary = team_lane.status(root, "docs", now=100)
            listed = pending.result(timeout=30)
        other = team_lane.status(root, name, now=100)
        assert (_aegis_bytes(root), _refs(root)) == before
        for report in (listed, ordinary, other):
            assert report["refused"] is False
            assert report["status"] == "done"
            assert report["exit_code"] == 0
            assert report["withheld_lane_count"] == 0
        rows = [
            {"lane": lane, "configured": True, "item_id": None, "title": None, "item_state": "absent",
             "lease_state": "absent", "lease_oid": None, "lease_expired": None, "lease_owner": None,
             "lease_branch": None, "correspondence": "unknown"}
            for lane in (name, "docs")
        ]
        assert listed["lanes"] == rows
        assert [other["lane"], ordinary["lane"]] == rows
        assert listed["policy_state"] == ordinary["policy_state"] == other["policy_state"] == state


def test_corrupt_policy_still_joins_and_symlink_is_not_followed(make_repo):
    root = make_repo()
    revision = _add(root, "WORK-1", "Write the notes", ["docs/**"])
    claimed = _claim(root, "WORK-1", revision, "north", now=100, ttl_s=30)
    assert claimed["refused"] is False, claimed
    policy = root / ".aegis" / "team.json"
    policy.write_bytes(b"{")
    before = _queue_bytes(root)
    report = team_lane.list_lanes(root, now=100)
    assert report["policy_state"] == "unreadable"
    assert report["refused"] is False
    assert _index(report)["north"]["item_id"] == "WORK-1"
    assert _index(report)["north"]["configured"] is False
    assert policy.read_bytes() == b"{"
    assert _queue_bytes(root) == before
    outside = root / "outside.json"
    outside.write_text("{}\n", encoding="utf-8")
    policy.unlink()
    symlink_or_skip(outside, policy)
    linked = team_lane.list_lanes(root, now=100)
    assert linked["policy_state"] == "unreadable"
    assert _index(linked)["north"]["item_id"] == "WORK-1"
    assert policy.is_symlink()
    assert outside.read_text(encoding="utf-8") == "{}\n"
    assert _queue_bytes(root) == before


def test_policy_parent_swap_after_queue_read_stays_confined(make_repo, monkeypatch):
    root = make_repo()
    aegis = root / ".aegis"
    saved = root / "saved-policy"
    replacement = root / "replacement"
    replacement.mkdir()
    (replacement / "team.json").write_text(json.dumps({
        "v": 1, "lanes": {"decoy": ["docs/**"]},
    }), encoding="utf-8")
    before = _aegis_bytes(root)
    refs = _refs(root)
    read_assignments = team_queue.read_assignments

    def swap_after_read(path, *, now, lane):
        assignments = read_assignments(path, now=now, lane=lane)
        aegis.rename(saved)
        symlink_or_skip(replacement, aegis, target_is_directory=True)
        return assignments

    monkeypatch.setattr(team_lane, "_read_assignments", swap_after_read)
    try:
        report = team_lane.list_lanes(root, now=100)
        _assert_refusal(report, "queue_io_unavailable", "list")
        assert "decoy" not in json.dumps(report)
    finally:
        monkeypatch.setattr(team_lane, "_read_assignments", read_assignments)
        if aegis.is_symlink():
            aegis.unlink()
        if saved.exists():
            saved.rename(aegis)

    retried = team_lane.list_lanes(root, now=100)
    assert retried["policy_state"] == "present"
    assert sorted(_index(retried)) == ["east", "north", "south"]
    assert _aegis_bytes(root) == before
    assert _refs(root) == refs


def test_foreign_git_environment_cannot_redirect_the_lease_join(make_repo):
    root = make_repo()
    other = _init_git(root.parent / "other")
    team.claim(other, "west", ["docs/**"], owner="other-owner", now=100)
    revision = _add(root)
    assert _claim(root, "WORK-1", revision, "south")["refused"] is False
    team.claim(root, "south", ["docs/**"], owner="selected-owner", now=100)
    before = _aegis_bytes(root), _refs(root), _refs(other)
    clean = team_lane.list_lanes(root, now=105)
    assert _index(clean)["south"]["lease_owner"] == "selected-owner"

    foreign_git = {"GIT_DIR": str(other / ".git"), "GIT_WORK_TREE": str(other)}
    previous = {key: os.environ.get(key) for key in foreign_git}
    os.environ.update(foreign_git)
    try:
        assert team_lane.list_lanes(root, now=105) == clean
        assert team_lane.status(root, "south", now=105)["lane"] == _index(clean)["south"]
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    assert team_lane.list_lanes(root, now=105) == clean
    assert (_aegis_bytes(root), _refs(root), _refs(other)) == before


def test_corrupt_queue_refuses_and_retry_keeps_bytes(make_repo):
    root = make_repo()
    _add(root)
    path = root / ".aegis" / "state" / "team-queue.json"
    original = path.read_bytes()
    path.write_bytes(b"{")
    refused = team_lane.list_lanes(root, now=100)
    _assert_refusal(refused, "invalid_queue_state", "list")
    assert path.read_bytes() == b"{"
    bulky = b" " * (team_queue.MAX_BYTES + 1)
    path.write_bytes(bulky)
    limited = team_lane.list_lanes(root, now=100)
    _assert_refusal(limited, "queue_size_limit", "list")
    assert path.read_bytes() == bulky
    path.write_bytes(original)
    restored = team_lane.list_lanes(root, now=100)
    assert restored["refused"] is False
    assert _index(restored)["north"]["configured"] is True
    assert path.read_bytes() == original


def test_lease_read_failure_is_a_refusal_then_retry_succeeds(make_repo, monkeypatch):
    root = make_repo()
    real = team_lane._read_leases

    def broken(*_args, **_kwargs):
        raise gitsafe.GitError("secret-marker")

    monkeypatch.setattr(team_lane, "_read_leases", broken)
    refused = team_lane.list_lanes(root, now=100)
    _assert_refusal(refused, "lease_io_unavailable", "list")
    assert "secret-marker" not in json.dumps(refused)
    monkeypatch.setattr(team_lane, "_read_leases", real)
    restored = team_lane.list_lanes(root, now=100)
    assert restored["refused"] is False
    assert list(_index(restored)) == ["east", "north", "south"]


def test_queue_projection_limits_refuse_without_writing(make_repo, monkeypatch):
    root = make_repo()
    before = _aegis_bytes(root)

    def oversized(_path, *, now, lane):
        return dict.fromkeys(range(team_queue.MAX_ITEMS + 1), {})

    monkeypatch.setattr(team_lane, "_read_assignments", oversized)
    limited = team_lane.list_lanes(root, now=100)
    _assert_refusal(limited, "queue_size_limit", "list")

    def broken(_path, *, now, lane):
        return {"WORK-1": 1}

    monkeypatch.setattr(team_lane, "_read_assignments", broken)
    invalid = team_lane.list_lanes(root, now=100)
    _assert_refusal(invalid, "invalid_queue_state", "list")

    def unknown(_path, *, now, lane):
        raise team_queue.QueueRefusal("profile_unavailable", blockers=["secret-marker"])

    monkeypatch.setattr(team_lane, "_read_assignments", unknown)
    mapped = team_lane.list_lanes(root, now=100)
    _assert_refusal(mapped, "queue_io_unavailable", "list")
    assert "profile_unavailable" not in json.dumps(mapped)
    assert "secret-marker" not in json.dumps(mapped)
    assert _aegis_bytes(root) == before


def test_malformed_queue_refusal_reason_returns_fixed_code_and_retries(make_repo, monkeypatch):
    root = make_repo()
    before = _aegis_bytes(root)

    def malformed(_path, *, now, lane):
        raise team_queue.QueueRefusal(["secret-marker"])

    monkeypatch.setattr(team_lane, "_read_assignments", malformed)
    report = team_lane.list_lanes(root, now=100)
    _assert_refusal(report, "queue_io_unavailable", "list")
    assert "secret-marker" not in json.dumps(report)

    monkeypatch.setattr(team_lane, "_read_assignments", team_queue.read_assignments)
    assert team_lane.list_lanes(root, now=100)["refused"] is False
    assert _aegis_bytes(root) == before


def test_default_clock_is_retained_in_a_refusal(tmp_path, monkeypatch):
    monkeypatch.setattr(team_lane, "descriptor_supported", lambda: False)
    report = team_lane.status(tmp_path, "north")
    _assert_refusal(report, "unsupported_platform", "status")
    assert report["checked_at"] != "1970-01-01T00:00:00Z"


def test_display_field_refuses_all_line_separators():
    for separator in ("\n", "\r", "\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"):
        assert team_lane.display_field("north" + separator + "south") is None


def test_observation_cap_refuses_without_writing(make_repo, monkeypatch):
    root = make_repo()
    before = _aegis_bytes(root)
    monkeypatch.setattr(team_lane, "MAX_LANES", 1)
    report = team_lane.list_lanes(root, now=100)
    _assert_refusal(report, "observation_limit", "list")
    assert "north" not in json.dumps(report)
    assert _aegis_bytes(root) == before


def test_concurrent_reads_agree_and_leave_storage_unchanged(make_repo):
    root = make_repo()
    before = _aegis_bytes(root)
    before_refs = _refs(root)

    def once(_index):
        listed = team_lane.list_lanes(root, now=105)
        one = team_lane.status(root, "east", now=105)
        return listed, one

    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(once, range(6)))
    assert results == [results[0]] * 6
    assert results[0][0]["refused"] is False
    assert results[0][1]["lane"]["lane"] == "east"
    assert _aegis_bytes(root) == before
    assert _refs(root) == before_refs


@pytest.mark.parametrize("root_kind,now,lane,verb", [
    ("none", 100, None, "list"),
    ("int", 100, None, "list"),
    ("bytes", 100, None, "list"),
    ("relative", 100, None, "list"),
    ("oversize", 100, None, "list"),
    ("empty", 100, None, "list"),
    ("absolute", True, None, "list"),
    ("absolute", -1, None, "list"),
    ("absolute", 1.5, None, "list"),
    ("absolute", 10 ** 18, None, "list"),
    ("absolute", "1", None, "list"),
    ("absolute", 100, "North", "status"),
    ("absolute", 100, "north\nsouth", "status"),
    ("absolute", 100, "n" * 65, "status"),
    ("absolute", 100, "", "status"),
    ("absolute", 100, None, "status"),
    ("absolute", 100, "north south", "status"),
    ("absolute", 100, "auth_extra", "status"),
    ("absolute", 100, "token_extra", "status"),
    ("absolute", 100, 7, "status"),
])
def test_invalid_input_refuses_before_platform_probe(monkeypatch, tmp_path, root_kind, now, lane, verb):
    def probed():
        raise AssertionError("platform probed")

    monkeypatch.setattr(team_lane, "descriptor_supported", probed)
    roots = {
        "none": None,
        "int": 1,
        "bytes": b"/tmp/x",
        "relative": "workspace",
        "oversize": "x" * 32769,
        "empty": "",
        "absolute": str(tmp_path / "absent"),
    }
    root = roots[root_kind]
    previous = os.getcwd()
    os.chdir(tmp_path)
    try:
        if verb == "list":
            report = team_lane.list_lanes(root, now=now)
        else:
            report = team_lane.status(root, lane, now=now)
    finally:
        os.chdir(previous)
    _assert_refusal(report, "invalid_arguments", verb)
    dumped = json.dumps(report)
    if type(lane) is str and lane and lane not in report["next_action"]:
        assert lane not in dumped
    if type(root) is str and len(root) > 80:
        assert root not in dumped
    if type(now) is int and now > 4102444800:
        assert str(now) not in dumped
    if now == 100:
        assert report["checked_at"] == "1970-01-01T00:01:40Z"
    elif type(now) is not int or now < 0 or now > 4102444800:
        assert report["checked_at"] == "1970-01-01T00:00:00Z"
    assert not (tmp_path / "workspace").exists()
    assert not (tmp_path / "absent").exists()


def test_secret_lane_argument_is_refused_before_io(monkeypatch, tmp_path):
    def probed():
        raise AssertionError("platform probed")

    monkeypatch.setattr(team_lane, "descriptor_supported", probed)
    secret = "ghp_" + ("c" * 20)
    report = team_lane.status(tmp_path, secret, now=100)
    _assert_refusal(report, "invalid_arguments", "status")
    dumped = json.dumps(report)
    assert secret not in dumped
    assert "ghp_" not in dumped


def test_unsupported_platform_does_not_read_the_queue(tmp_path, monkeypatch):
    monkeypatch.setattr(team_lane, "descriptor_supported", lambda: False)

    def boom(*_args, **_kwargs):
        raise AssertionError("queue read")

    monkeypatch.setattr(team_lane, "_read_assignments", boom)
    root = tmp_path / "absent"
    report = team_lane.list_lanes(root, now=100)
    _assert_refusal(report, "unsupported_platform", "list")
    assert not root.exists()
    status = team_lane.status(root, "north", now=100)
    _assert_refusal(status, "unsupported_platform", "status")
    assert not root.exists()


def test_round1b_nested_workspace_refuses_before_reading_state(make_repo):
    root = make_repo()
    team.claim(root, "north", ["src/**"], owner="parent-owner", now=100)
    child = root / "nested"
    (child / ".aegis" / "state").mkdir(parents=True)
    queue_file = child / ".aegis" / "state" / "team-queue.json"
    queue_file.write_bytes(b"{")
    _assert_refusal(team_lane.list_lanes(child, now=105), "workspace_mismatch", "list")
    _assert_refusal(team_lane.status(child, "north", now=105), "workspace_mismatch", "status")
    assert queue_file.read_bytes() == b"{"
    assert team_lane.status(root, "north", now=105)["lane"]["lease_owner"] == "parent-owner"


def test_round1b_swapped_git_directory_refuses_and_retries(make_repo, monkeypatch):
    root = make_repo()
    other = _init_git(root.parent / "other")
    team.claim(root, "north", ["src/**"], owner="selected", now=100)
    team.claim(other, "north", ["src/**"], owner="decoy", now=100)
    original = root / ".git"
    parked = root / "parked-git"
    foreign = other / ".git"
    before = _queue_bytes(root), _refs(root), _refs(other)

    def swap(path, *, now, lane):
        assignments = team_queue.read_assignments(path, now=now, lane=lane)
        original.rename(parked)
        foreign.rename(original)
        return assignments

    monkeypatch.setattr(team_lane, "_read_assignments", swap)
    try:
        refused = team_lane.status(root, "north", now=105)
        _assert_refusal(refused, "evidence_changed", "status")
        assert "decoy" not in json.dumps(refused)
    finally:
        monkeypatch.setattr(team_lane, "_read_assignments", team_queue.read_assignments)
        if parked.exists():
            if original.exists():
                original.rename(foreign)
            parked.rename(original)
    report = team_lane.status(root, "north", now=105)
    assert report["lane"]["lease_owner"] == "selected"
    assert (_queue_bytes(root), _refs(root), _refs(other)) == before


def test_round1b_linked_worktree_uses_its_own_queue_and_shared_lease(make_repo):
    root = make_repo()
    subprocess.run(["git", "-C", str(root), "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                    "commit", "-qm", "fixture", "--allow-empty"], check=True)
    linked = root.parent / "linked"
    subprocess.run(["git", "-C", str(root), "worktree", "add", "-q", "--detach", str(linked), "HEAD"], check=True)
    (linked / ".aegis").mkdir()
    shutil.copyfile(root / ".aegis" / "team.json", linked / ".aegis" / "team.json")
    assert _claim(linked, "LINKED", _add(linked, "LINKED"), "north")["refused"] is False
    team.claim(root, "north", ["src/**"], owner="keeper", branch="refs/heads/work-north", now=100)
    before = _queue_bytes(linked), _refs(root)
    row = team_lane.status(linked, "north", now=105)["lane"]
    assert (row["item_id"], row["lease_owner"], row.get("correspondence")) == ("LINKED", "keeper", "consistent")
    assert team_lane.status(root, "north", now=105)["lane"]["item_state"] == "absent"
    assert (_queue_bytes(linked), _refs(root)) == before


@pytest.mark.parametrize("verb", ["list", "status"])
def test_round1b_same_id_and_branch_turnover_requires_retry(make_repo, monkeypatch, verb):
    root = make_repo()
    initial = _claim(root, "WORK-1", _add(root), "north")
    assert initial["refused"] is False
    old = team.claim(root, "north", ["src/**"], owner="outgoing", branch="work-north", now=100)
    read_leases = team_lane._read_leases
    changed = []

    def turnover(path, *args, **kwargs):
        release = team_queue.release(path, "WORK-1", expect=initial["item"]["revision"], lane="north", now=105)
        assert release["refused"] is False
        reclaim = _claim(path, "WORK-1", release["item"]["revision"], "north", now=105)
        assert reclaim["refused"] is False
        assert reclaim["item"]["revision"] != initial["item"]["revision"]
        team.transfer(path, "north", old.oid, "incoming", now=105)
        changed.append((_queue_bytes(root), _refs(root)))
        return read_leases(path, *args, **kwargs)

    def observe():
        return team_lane.list_lanes(root, now=106) if verb == "list" else team_lane.status(root, "north", now=106)

    monkeypatch.setattr(team_lane, "_read_leases", turnover)
    _assert_refusal(observe(), "evidence_changed", verb)
    monkeypatch.setattr(team_lane, "_read_leases", read_leases)
    retried = observe()
    row = _index(retried)["north"] if verb == "list" else retried["lane"]
    assert (row["item_id"], row["lease_owner"], row["correspondence"]) == ("WORK-1", "incoming", "consistent")
    assert changed == [(_queue_bytes(root), _refs(root))]


@pytest.mark.parametrize("branch,expected", [(None, "unknown"), ("refs/tags/work-north", "unknown"),
                                             ("other", "mismatch"), ("refs/heads/work-north", "consistent")])
def test_round1b_correspondence_uses_normalized_branch_evidence(make_repo, branch, expected):
    root = make_repo()
    assert _claim(root, "WORK-1", _add(root), "north")["refused"] is False
    team.claim(root, "north", ["src/**"], owner="keeper", branch=branch, now=100)
    row = team_lane.status(root, "north", now=105)["lane"]
    assert (row["item_state"], row["lease_state"], row.get("correspondence")) == ("live", "live", expected)


def test_round1b_status_ignores_the_list_union_cap(make_repo, monkeypatch):
    root = make_repo(lanes=False)
    lanes = {"lane-{:03d}".format(index): ["docs/**"] for index in range(256)}
    (root / ".aegis" / "team.json").write_text(json.dumps({"v": 1, "lanes": lanes}), encoding="utf-8")
    team.claim(root, "retired", ["src/**"], owner="keeper", now=100)
    seen = []
    read_leases = team_lane._read_leases

    def record(path, *args, **kwargs):
        seen.append((args, kwargs))
        return read_leases(path, *args, **kwargs)

    monkeypatch.setattr(team_lane, "_read_leases", record)
    _assert_refusal(team_lane.list_lanes(root, now=105), "observation_limit", "list")
    report = team_lane.status(root, "lane-000", now=105)
    assert report["refused"] is False
    assert report["withheld_lane_count"] == 0
    assert report["lane"]["lease_state"] == "absent"
    assert seen == [((), {"lane": None}), ((), {"lane": "lane-000"})]


@pytest.mark.parametrize("name", [
    "update-python39-xml-bridge", "fix-qml-and-web-proxy-123", "fix-qml-and-web-proxy-v123",
    "update-python39-schema", "update-python39-scripts",
])
def test_admitted_ordinary_labels_stay_visible_with_historical_lanes(make_repo, name):
    root = make_repo(lanes=False)
    owner = "writer@example.org"
    branch = "feature/update-python39-src-checks"
    historical = "prefixghp_" + "short"
    opaque = "01234.56789_abcde-f0123"
    data = json.dumps({"v": 1, "lanes": {name: ["src/**"], historical: ["docs/**"], opaque: []}}).encode()
    (root / team.TEAM_FILE).write_bytes(data)
    change = team.claim(root, name, ["src/**"], owner=owner, branch=branch, now=100)
    team.renew(root, name, change.oid, now=101)

    before = _aegis_bytes(root), _refs(root)
    listed = team_lane.list_lanes(root, now=105)
    row = team_lane.status(root, name, now=105)["lane"]
    assert listed["policy_state"] == "opaque_label"
    assert row == _index(listed)[name]
    assert (row["configured"], row["lease_owner"], row["lease_branch"]) == (True, owner, branch)
    assert team_lane.status(root, opaque, now=105)["lane"] == _index(listed)[opaque]
    assert _index(listed)[opaque]["configured"] is True
    assert listed["withheld_lane_count"] == 1
    assert historical not in json.dumps(listed)
    assert (_aegis_bytes(root), _refs(root)) == before


@pytest.mark.parametrize("label_kind", ["basic", "provider"])
def test_round1b_complete_labels_are_screened_and_unsafe_keys_withheld(make_repo, label_kind):
    root = make_repo(lanes=False)
    token = "prefixghp_" + "c" * 24
    basic_payload = base64.b64encode(b"sample-user:sample-value").decode("ascii")
    basic = "Basic " + basic_payload
    label = basic if label_kind == "basic" else token
    policy = {"v": 1, "lanes": {"north": ["docs/**"]}}
    policy_path = root / team.TEAM_FILE
    policy_path.write_text(json.dumps(policy), encoding="utf-8")
    assert _claim(root, token, _add(root, token, "x" * 70 + " " + label), "north")["refused"] is False
    policy["lanes"][token] = ["src/**"]
    policy_path.write_text(json.dumps(policy), encoding="utf-8")
    _store_historical_lease(root, "north", label, branch=token)
    listed = team_lane.list_lanes(root, now=105)
    row = team_lane.status(root, "north", now=105)
    assert row["lane"] == _index(listed)["north"]
    assert row["lane"]["item_id"] is None
    assert listed["withheld_lane_count"] == 1
    assert row["withheld_lane_count"] == 0
    for field in ("title", "lease_owner", "lease_branch"):
        assert "REDACTED" in row["lane"][field]
    assert token not in json.dumps(listed)
    assert basic_payload not in json.dumps(listed)
    _assert_refusal(team_lane.status(root, token, now=105), "invalid_arguments", "status")
    _assert_refusal(team_lane.status(root, basic, now=105), "invalid_arguments", "status")
    assert "REDACTED" in team_lane.display_field("x" * 79 + basic)


@pytest.mark.parametrize("verb", ["list", "status"])
def test_round1b_observation_reads_assignment_twice_and_lease_once(make_repo, monkeypatch, verb):
    root = make_repo()
    profile = root / ".aegis" / "team" / "profile.json"
    profile.parent.mkdir()
    profile.write_text(json.dumps({"version": 1, "run_config": {"limits": {"writers_max": 2}}}), encoding="utf-8")
    north = team.claim(root, "north", ["src/**"], owner="a", branch="work-north", now=100)
    south = team.claim(root, "south", ["notes/**"], owner="b", branch="work-south", now=100)
    first = _claim(root, "ONE", _add(root, "ONE"), "north")
    assert first["refused"] is False, first
    second = _claim(root, "TWO", _add(root, "TWO", paths=["other/**"]), "south")
    assert second["refused"] is False, second
    events = []

    def assignments(path, *, now, lane):
        result = team_queue.read_assignments(path, now=now, lane=lane)
        events.append(("queue", lane, now, sorted(result)))
        return result

    def blob(path, oid, limit):
        events.append(("lease", oid))
        assert limit == team.MAX_LEASE_BYTES
        return gitsafe.read_object(path, oid, limit)

    monkeypatch.setattr(team_lane, "_read_assignments", assignments)
    monkeypatch.setattr(team_lane, "_read_lease_object", blob)
    if verb == "list":
        report = team_lane.list_lanes(root, now=105)
        reading = ("queue", None, 105, ["ONE", "TWO"])
        assert events == [reading, ("lease", north.oid), ("lease", south.oid), reading]
    else:
        report = team_lane.status(root, "north", now=105)
        reading = ("queue", "north", 105, ["ONE"])
        assert events == [reading, ("lease", north.oid), reading]
    assert report["refused"] is False


def test_round1b_ref_count_is_checked_before_any_lease_blob(make_repo, monkeypatch):
    root = make_repo()
    oid = gitsafe.write_blob(root, b"{}")
    names = ["lane-{:03d}".format(index) for index in range(team_lane.MAX_LANES + 1)]
    commands = "".join(f"create {team.LANES_REF}/{name} {oid}\n" for name in names)
    subprocess.run(["git", "-C", str(root), "update-ref", "--stdin"], input=commands.encode("ascii"), check=True)
    reads = []

    def blob(path, oid, limit):
        reads.append(oid)
        return gitsafe.read_object(path, oid, limit)

    monkeypatch.setattr(team_lane, "_read_lease_object", blob)
    _assert_refusal(team_lane.list_lanes(root, now=105), "observation_limit", "list")
    assert reads == []
    assert team_lane.status(root, names[-1], now=105)["lane"]["lease_state"] == "unreadable"
    assert reads == [oid]


def test_round1b_pending_recovery_action_never_returns_private_blockers(make_repo):
    root = make_repo()
    claimed = _claim(root, "WORK-1", _add(root), "north")
    assert claimed["refused"] is False
    queue_file = root / ".aegis" / "state" / "team-queue.json"
    original = queue_file.read_bytes()
    value = json.loads(original)
    value["unclaim"] = {"id": "WORK-1", "revision": claimed["item"]["revision"], "lane": "north",
                        "caller": "private-caller", "reason": "private-recovery", "lease_oid": None,
                        "to_revision": "ab" * 32}
    pending = json.dumps(value).encode("ascii")
    queue_file.write_bytes(pending)
    for verb, report in (("list", team_lane.list_lanes(root, now=105)),
                         ("status", team_lane.status(root, "north", now=105))):
        _assert_refusal(report, "unclaim_recovery_required", verb)
        assert "private-" not in json.dumps(report)
    assert queue_file.read_bytes() == pending
    queue_file.write_bytes(original)
    assert team_lane.status(root, "north", now=105)["lane"]["item_id"] == "WORK-1"


@pytest.mark.parametrize("field", ["title", "lease_owner", "lease_branch", "lane", "item_id"])
@pytest.mark.parametrize("form", ["basic", "bearer", "embedded_github", "clip_boundary", "basic_overlap",
                                  "bearer_spacing", "keyed_prefix", "url", "partial", "context",
                                  "auth_underscore", "token_underscore", "control", "ambiguous", "ordinary"])
@pytest.mark.parametrize("now", [105, 140], ids=["live", "expired"])
def test_lane_display_boundary(make_repo, field, form, now):
    root = make_repo()
    assert _claim(root, "WORK-1", _add(root), "north")["refused"] is False
    lease = team.claim(root, "north", ["src/**"], owner="keeper", branch="work-north", ttl_s=30, now=100)
    token = "ghp_" + "c" * 24
    basic = "Basic " + base64.b64encode(b"sample:user-value").decode("ascii")
    ordinary = {"title": "Review notes (draft)", "lease_owner": "writer@example.org",
                "lease_branch": "feature/next-1", "lane": "extra-lane", "item_id": "WORK-2"}
    label = {
        "basic": basic,
        "bearer": "prefix" + "Bearer " + "d" * 24,
        "embedded_github": "prefix" + token,
        "clip_boundary": "x" * 74 + token,
        "basic_overlap": "Fix basic " + basic,
        "bearer_spacing": "prefixBearer" + " " * 9 + "d" * 24,
        "keyed_prefix": "a" * 40 + "token=" + "sample-value",
        "url": "https://sample:" + "p" * 40 + "@example.org",
        "partial": "prefixghp_" + "short",
        "context": "prefixbearer",
        "auth_underscore": "auth_extra",
        "token_underscore": "token_extra",
        "control": "north\x7fsouth",
        "ambiguous": "quote<value>",
        "ordinary": ordinary[field],
    }[form]
    if field == "lane":
        policy = {"v": 1, "lanes": {"north": ["docs/**"], label: ["extra/**"]}}
        (root / ".aegis" / "team.json").write_text(json.dumps(policy), encoding="utf-8")
    elif field in {"title", "item_id"}:
        path = root / ".aegis" / "state" / "team-queue.json"
        queue = json.loads(path.read_bytes())
        row = queue["items"]["WORK-1"]
        if field == "item_id":
            row["item"]["id"] = label
            queue["items"][label] = queue["items"].pop("WORK-1")
        else:
            row["item"]["title"] = label
        path.write_text(json.dumps(queue), encoding="utf-8")
    else:
        blob = json.loads(gitsafe.read_object(root, lease.oid, team.MAX_LEASE_BYTES))
        blob[field.removeprefix("lease_")] = label
        oid = gitsafe.write_blob(root, json.dumps(blob).encode("ascii"))
        gitsafe.update_ref(root, team.lane_ref("north"), oid, lease.oid)

    before = _aegis_bytes(root), _refs(root)
    listed = team_lane.list_lanes(root, now=now)
    status = team_lane.status(root, "north", now=now)
    if form != "ordinary":
        assert label not in json.dumps([listed, status])
    invalid_title = field == "title" and team_queue.parse_item(json.dumps(_item("WORK-1", label, ["docs/**"])))["refused"]
    if invalid_title or (field == "item_id" and not team_queue.valid_key(label)):
        _assert_refusal(listed, "invalid_queue_state", "list")
        _assert_refusal(status, "invalid_queue_state", "status")
    else:
        row = status["lane"]
        assert row == _index(listed)["north"]
        if form == "ordinary":
            if field == "lane":
                assert team_lane.status(root, label, now=now)["lane"] == _index(listed)[label]
            else:
                assert row[field] == label
        elif field == "lane":
            unsafe = team_lane.status(root, label, now=now)
            _assert_refusal(unsafe, "invalid_arguments", "status")
            assert label not in json.dumps(unsafe)
            assert listed["withheld_lane_count"] == int(team_queue.valid_lane(label))
            assert status["withheld_lane_count"] == 0
        elif field == "item_id":
            assert row["item_id"] is None
        elif field.startswith("lease_") and (form == "control" or (field == "lease_branch" and " " in label)):
            assert row["lease_state"] == "unreadable" and row[field] is None
        else:
            assert row[field] == "[REDACTED]"
    assert (_aegis_bytes(root), _refs(root)) == before


def test_lane_display_boundary_helper_limits():
    assert team_lane.display_field("") == ""
    assert team_lane.display_field("author") == "author"
    assert team_lane.display_field("authorization") == "[REDACTED]"
    assert team_lane.display_field("Review notes (draft)", 10) == "Review ..."
    assert team_lane.display_field("x" * 4097) is None
    assert team_lane.display_field("north\nsouth") is None
    assert team_lane.display_field("north\ud800south") is None
    for label in ("token=" + "s" * 600, "https://sample:" + "s" * 513 + "@example.org",
                  "prefixghp_" + "ab tail", "prefixBearer" + " " * 20 + "opaque", "review\x7fnotes",
                  "nonascii\u200bvalue", "review<draft>"):
        assert team_lane.display_field(label) == "[REDACTED]"
        assert team_lane.display_field(label, 4) == "[..."


def test_ordinary_context_word_stays_visible_in_every_lane_field(make_repo):
    root = make_repo(lanes=False)
    name = "tokenizer"
    title = "Improve tokenizer performance"
    owner = "qa-tokenizer@example.org"
    branch = "feature/tokenizer"
    policy = {"v": 1, "lanes": {name: ["docs/**"]}}
    (root / ".aegis" / "team.json").write_text(json.dumps(policy), encoding="utf-8")
    assert _claim(root, name, _add(root, name, title), name)["refused"] is False
    team.claim(root, name, ["docs/**"], owner=owner, branch=branch, now=100)

    before = _aegis_bytes(root), _refs(root)
    for now in (105, 140):
        listed = team_lane.list_lanes(root, now=now)
        report = team_lane.status(root, name, now=now)
        assert listed["withheld_lane_count"] == report["withheld_lane_count"] == 0
        row = report["lane"]
        assert _index(listed)[name] == row
        assert (row["lane"], row["item_id"], row["title"]) == (name, name, title)
        assert (row["lease_owner"], row["lease_branch"]) == (owner, branch)
    assert (_aegis_bytes(root), _refs(root)) == before


@pytest.mark.parametrize("word", [
    "basic", "bearer", "digest", "negotiate", "password", "passwd", "pwd",
    "secret", "token", "credential", "authorization", "auth",
    "api-key", "access-key", "private-key", "client-key",
])
def test_credential_context_requires_right_boundary(word):
    assert team_lane.display_field("x" + word) == "[REDACTED]"
    assert team_lane.display_field("x" + word + " value") == "[REDACTED]"
    assert team_lane.display_field("x" + word + "_extra") == "[REDACTED]"
    assert team_lane.display_field("x" + word + "2") == "x" + word + "2"
    assert team_lane.display_field("x" + word + "izer") == "x" + word + "izer"


def test_relaxed_lane_scan_checks_only_fixed_markers():
    # The relaxed search can restart anywhere in an approved label. It only
    # needs the fixed marker: the shared tail alternatives permit empty tails.
    markers = team_lane_label._PARTIAL_CREDENTIAL.pattern.split("|")
    assert 0 < len(markers) <= 49
    assert all(0 < len(marker) <= 12 and all(c.isalnum() or c in "_-" for c in marker)
               for marker in markers)
    label = "x" * (4096 - len("ghp_")) + "ghp_"
    assert team_lane.display_field(label) == "[REDACTED]"
    assert team_lane.display_field("x" * 4096) == "x" * 77 + "..."


def test_reviewed_credential_forms_across_lane_fields_and_sources(make_repo):
    prefixes = (
        "xoxc-", "xoxd-", "xoxe-", "xapp-", "ABIA", "whsec_", "gldt-", "glrt-",
        "glsoat-", "gloas-", "shpat_", "shpca_", "shppa_", "shpss_", "dop_v1_",
        "doo_v1_", "dor_v1_", "SG.", "hvs.", "hvb.", "hvr.",
    )
    contexts = (
        "DPoP", "OAuth2", "GNAP", "HOBA", "AWS4-HMAC-SHA256", "SCRAM-SHA-1",
        "SCRAM-SHA-256", "SCRAM-SHA-512", "NTLM", "Passphrase", "API Key",
        "Access-Key", "Private Key", "Client Key", "SharedKey", "Signing_Key",
        "Session-Key", "Master Key", "SharedKeyLite",
    )
    ordinary = ("tokenizer", "author", "xauth2", "update-python39-xml-bridge",
                "dpop2", "oauth22", "session-keyring", "hvs-notes")
    cases = [(f"build-{prefix}aa", f"build-{prefix}aa", True) for prefix in prefixes]
    cases.extend((f"build-{context} aa", "build-" + context.lower().replace(" ", "-") + "-aa", True)
                 for context in contexts)
    cases.extend((label, label, False) for label in ordinary)

    root = make_repo()
    claimed = _claim(root, "WORK-1", _add(root), "north")
    assert claimed["refused"] is False, claimed
    lease = team.claim(root, "north", ["src/**"], owner="keeper", branch="work-north", ttl_s=30, now=100)
    lease_template = json.loads(gitsafe.read_object(root, lease.oid, team.MAX_LEASE_BYTES))
    queue_path = root / ".aegis" / "state" / "team-queue.json"
    queue = json.loads(queue_path.read_bytes())
    assignment = queue["items"]["WORK-1"]

    def claim_row(lane, item_id, title):
        item = {**assignment["item"], "id": item_id, "title": title}
        queue["items"][item_id] = {**assignment, "lane": lane, "item": item}

    def lease_ref(lane, owner, branch):
        blob = {**lease_template, "lane": lane, "owner": owner, "branch": branch}
        oid = gitsafe.write_blob(root, json.dumps(blob).encode("ascii"))
        gitsafe.update_ref(root, team.lane_ref(lane), oid, None)

    policy = {"north": ["docs/**"]}
    expected_fields = {}
    expected_sources = {}
    withheld = set()
    for index, (label, key, private) in enumerate(cases):
        lane = f"case-{index}"
        policy[lane] = ["docs/**"]
        claim_row(lane, key, label)
        lease_ref(lane, label, key)
        expected_fields[lane] = ((None, "[REDACTED]", "[REDACTED]", "[REDACTED]")
                                 if private else (key, label, label, key))

        configured, claimed, observed = (f"{source}-{key}" for source in ("configured", "claimed", "observed"))
        if not team.valid_lane(configured):
            # Uppercase provider prefixes fit item IDs and labels. The lane grammar refuses them.
            continue
        policy[configured] = ["docs/**"]
        claim_row(claimed, f"CLAIM-{index}", "Review notes")
        lease_ref(observed, "keeper", "work-north")
        if private:
            withheld.update((configured, claimed, observed))
        else:
            expected_sources[configured] = (True, "absent", "absent")
            expected_sources[claimed] = (False, "live", "absent")
            expected_sources[observed] = (False, "absent", "live")

    (root / ".aegis" / "team.json").write_text(json.dumps({"v": 1, "lanes": policy}), encoding="utf-8")
    queue_path.write_text(json.dumps(queue), encoding="utf-8")
    before = _aegis_bytes(root), _refs(root)
    with ThreadPoolExecutor(max_workers=2) as pool:
        pending_list = pool.submit(team_lane.list_lanes, root, now=105)
        pending_status = pool.submit(team_lane.status, root, "north", now=105)
        listed = pending_list.result(timeout=30)
        status = pending_status.result(timeout=30)
    assert listed["refused"] is False, listed
    assert status["refused"] is False, status
    rows = _index(listed)
    assert status["lane"] == rows["north"]
    for lane, expected in expected_fields.items():
        row = rows[lane]
        assert (row["item_id"], row["title"], row["lease_owner"], row["lease_branch"]) == expected
        assert (row["item_state"], row["lease_state"]) == ("live", "live")
        assert team_lane.status(root, lane, now=105)["lane"] == row
    for lane, expected in expected_sources.items():
        row = rows[lane]
        assert (row["configured"], row["item_state"], row["lease_state"]) == expected
    assert set(rows) == {"north", *expected_fields, *expected_sources}
    assert listed["withheld_lane_count"] == len(withheld)
    for lane in sorted(withheld):
        refused = team_lane.status(root, lane, now=105)
        _assert_refusal(refused, "invalid_arguments", "status")
        assert lane not in json.dumps(refused)
    assert team_lane.list_lanes(root, now=105) == listed
    assert (_aegis_bytes(root), _refs(root)) == before


def test_lane_display_boundary_withholds_one_key_across_sources(make_repo):
    root = make_repo()
    name = "prefixbearer"
    policy = {"v": 1, "lanes": {"north": ["docs/**"], name: ["extra/**"]}}
    (root / ".aegis" / "team.json").write_text(json.dumps(policy), encoding="utf-8")
    assert _claim(root, "WORK-1", _add(root), name)["refused"] is False
    team.claim(root, name, ["src/**"], owner="keeper", branch="work-north", now=100)
    before = _aegis_bytes(root), _refs(root)
    listed = team_lane.list_lanes(root, now=105)
    assert listed["withheld_lane_count"] == 1
    assert name not in json.dumps(listed)
    _assert_refusal(team_lane.status(root / "missing", name, now=105), "invalid_arguments", "status")
    assert team_lane.status(root, "north", now=105)["withheld_lane_count"] == 0
    assert (_aegis_bytes(root), _refs(root)) == before


def test_symbolic_lease_refusal(make_repo, monkeypatch):
    root = make_repo()
    oid = gitsafe.write_blob(root, b"{}")
    direct, symbolic = team.lane_ref("east"), team.lane_ref("north")
    gitsafe.update_ref(root, direct, oid, None)
    subprocess.run(["git", "-C", str(root), "symbolic-ref", symbolic, direct], check=True)
    reads = []
    read_object = team_lane._read_lease_object

    def read(path, lease_oid, limit):
        reads.append(lease_oid)
        return read_object(path, lease_oid, limit)

    def observed_refs():
        return gitsafe.run_checked(["for-each-ref", "--format=%(refname) %(symref) %(objectname)",
                                    team.LANES_REF], root).stdout

    monkeypatch.setattr(team_lane, "_read_lease_object", read)
    before = _aegis_bytes(root), observed_refs()
    with ThreadPoolExecutor(max_workers=2) as pool:
        listed = pool.submit(team_lane.list_lanes, root, now=105)
        status = pool.submit(team_lane.status, root, "north", now=105)
        _assert_refusal(listed.result(timeout=20), "queue_io_unavailable", "list")
        _assert_refusal(status.result(timeout=20), "queue_io_unavailable", "status")
    assert reads == []
    assert team_lane.status(root, "east", now=105)["lane"]["lease_state"] == "unreadable"
    assert reads == [oid]
    assert (_aegis_bytes(root), observed_refs()) == before
    subprocess.run(["git", "-C", str(root), "update-ref", "--no-deref", "-d", direct], check=True)
    dangling = root.joinpath(".git", *symbolic.split("/"))
    before = _aegis_bytes(root), observed_refs(), dangling.read_bytes()
    reads.clear()
    _assert_refusal(team_lane.list_lanes(root, now=105), "queue_io_unavailable", "list")
    _assert_refusal(team_lane.status(root, "north", now=105), "queue_io_unavailable", "status")
    assert team_lane.status(root, "east", now=105)["lane"]["lease_state"] == "absent"
    assert reads == []
    assert (_aegis_bytes(root), observed_refs(), dangling.read_bytes()) == before
    subprocess.run(["git", "-C", str(root), "symbolic-ref", "--delete", symbolic], check=True)
    gitsafe.update_ref(root, symbolic, oid, None)
    repaired = _aegis_bytes(root), observed_refs()
    assert _index(team_lane.list_lanes(root, now=105))["north"]["lease_state"] == "unreadable"
    assert team_lane.status(root, "north", now=105)["lane"]["lease_state"] == "unreadable"
    assert (_aegis_bytes(root), observed_refs()) == repaired


def test_dangling_symbolic_lease_in_linked_worktree(make_repo, monkeypatch):
    root = make_repo()
    subprocess.run(["git", "-C", str(root), "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                    "commit", "-qm", "fixture", "--allow-empty"], check=True)
    linked = root.parent / "linked"
    subprocess.run(["git", "-C", str(root), "worktree", "add", "-q", "--detach", str(linked), "HEAD"], check=True)
    (linked / ".aegis").mkdir()
    oid = gitsafe.write_blob(root, b"{}")
    gitsafe.update_ref(root, team.lane_ref("east"), oid, None)
    symbolic, target = team.lane_ref("unconfigured"), "refs/other/missing"
    subprocess.run(["git", "-C", str(root), "symbolic-ref", symbolic, target], check=True)

    def unexpected_blob(*_args):
        pytest.fail("refusal must precede blob reads")

    monkeypatch.setattr(team_lane, "_read_lease_object", unexpected_blob)
    before = _aegis_bytes(linked), root.joinpath(".git", *symbolic.split("/")).read_bytes()
    _assert_refusal(team_lane.list_lanes(linked, now=105), "queue_io_unavailable", "list")
    _assert_refusal(team_lane.status(linked, "unconfigured", now=105), "queue_io_unavailable", "status")
    _assert_refusal(team_lane.status(linked, "north", now=105), "lane_absent", "status")
    assert (_aegis_bytes(linked), root.joinpath(".git", *symbolic.split("/")).read_bytes()) == before


@pytest.mark.parametrize("verb", ["list", "status"])
def test_symbolic_lease_installed_after_git_census_refuses_before_blob(make_repo, monkeypatch, verb):
    root = make_repo()
    oid = gitsafe.write_blob(root, b"{}")
    symbolic = team.lane_ref("north")
    gitsafe.update_ref(root, symbolic, oid, None)
    bounded_git = team_lane._bounded_git
    read_object = team_lane._read_lease_object
    installed = []

    def replace_after_census(path, arguments, limit, **options):
        raw = bounded_git(path, arguments, limit, **options)
        if arguments[0] == "for-each-ref" and not installed:
            subprocess.run(["git", "-C", str(root), "symbolic-ref", symbolic, "refs/other/missing"], check=True)
            installed.append(True)
        return raw

    def unexpected_blob(*_args):
        pytest.fail("refusal must precede blob reads")

    before = _aegis_bytes(root)
    monkeypatch.setattr(team_lane, "_bounded_git", replace_after_census)
    monkeypatch.setattr(team_lane, "_read_lease_object", unexpected_blob)
    report = (team_lane.list_lanes(root, now=105) if verb == "list" else
              team_lane.status(root, "north", now=105))
    _assert_refusal(report, "queue_io_unavailable", verb)
    assert installed == [True]
    assert _aegis_bytes(root) == before
    subprocess.run(["git", "-C", str(root), "symbolic-ref", "--delete", symbolic], check=True)
    gitsafe.update_ref(root, symbolic, oid, None)
    monkeypatch.setattr(team_lane, "_bounded_git", bounded_git)
    monkeypatch.setattr(team_lane, "_read_lease_object", read_object)
    assert team_lane.status(root, "north", now=105)["lane"]["lease_state"] == "unreadable"


@pytest.mark.parametrize("replacement", ["directory", "symlink"])
def test_loose_ref_scan_refuses_renamed_ancestor(make_repo, monkeypatch, replacement):
    root = make_repo()
    oid = gitsafe.write_blob(root, b"{}")
    gitsafe.update_ref(root, team.lane_ref("east"), oid, None)
    namespace = root / ".git" / "refs" / "aegis"
    parked = root / ".git" / "parked"
    foreign = root.parent / "foreign-refs"
    (foreign / "lanes").mkdir(parents=True)
    prepared = root / ".git" / "prepared"
    if replacement == "symlink":
        symlink_or_skip(foreign, prepared, target_is_directory=True)
    else:
        (prepared / "lanes").mkdir(parents=True)
    confined_file = team_lane.ConfinedFile
    read_object = team_lane._read_lease_object
    moved = []

    def swap_ancestor(directory, name):
        namespace.rename(parked)
        prepared.rename(namespace)
        moved.append(True)
        return confined_file(directory, name)

    def unexpected_blob(*_args):
        pytest.fail("refusal must precede blob reads")

    before = _aegis_bytes(root), _refs(root)
    try:
        monkeypatch.setattr(team_lane, "ConfinedFile", swap_ancestor)
        monkeypatch.setattr(team_lane, "_read_lease_object", unexpected_blob)
        _assert_refusal(team_lane.list_lanes(root, now=105), "evidence_changed", "list")
        assert moved == [True]
    finally:
        if parked.exists():
            namespace.rename(prepared)
            parked.rename(namespace)
    monkeypatch.setattr(team_lane, "ConfinedFile", confined_file)
    monkeypatch.setattr(team_lane, "_read_lease_object", read_object)
    assert _index(team_lane.list_lanes(root, now=105))["east"]["lease_state"] == "unreadable"
    assert (_aegis_bytes(root), _refs(root)) == before


def test_loose_ref_scan_bounds_skipped_entries_before_blob_reads(make_repo, monkeypatch):
    root = make_repo()
    oid = gitsafe.write_blob(root, b"{}")
    direct = team.lane_ref("east")
    gitsafe.update_ref(root, direct, oid, None)
    lock = root.joinpath(".git", *direct.split("/")).with_suffix(".lock")
    lock.write_bytes(b"")
    read_object = team_lane._read_lease_object

    def unexpected_blob(*_args):
        pytest.fail("refusal must precede blob reads")

    before = _aegis_bytes(root), _refs(root), lock.read_bytes()
    monkeypatch.setattr(team_lane, "_MAX_LOOSE_REF_ENTRIES", 1)
    monkeypatch.setattr(team_lane, "_read_lease_object", unexpected_blob)
    _assert_refusal(team_lane.list_lanes(root, now=105), "observation_limit", "list")
    monkeypatch.setattr(team_lane, "_read_lease_object", read_object)
    assert team_lane.status(root, "east", now=105)["lane"]["lease_state"] == "unreadable"
    assert (_aegis_bytes(root), _refs(root), lock.read_bytes()) == before


_STATUS_REFTABLE = "Use aegis team lane status <lane> to inspect a known lane."
_INSPECT_REF_STORAGE = "Inspect the repository's Git metadata for extensions.refStorage, then retry."


def _observe_lease_reads(monkeypatch, events):
    read_object = team_lane._read_lease_object

    def read(path, oid, limit):
        events.append(oid)
        return read_object(path, oid, limit)

    monkeypatch.setattr(team_lane, "_read_lease_object", read)


def test_lane_list_requires_files_ref_storage_before_blob_reads(make_repo, monkeypatch):
    root = make_repo()
    lease = team.claim(root, "east", ["notes/**"], owner="keeper", now=100)
    events = []
    fail_check = 0
    outcome = None

    def observe_git(arguments, path):
        if arguments[0] == "config" and arguments[-1] == "extensions.refStorage":
            events.append("backend")
            if events.count("backend") == fail_check:
                if isinstance(outcome, gitsafe.GitError):
                    raise outcome
                return outcome
        elif arguments[0] == "for-each-ref":
            events.append("refs")
        return gitsafe.run_checked(arguments, path)

    monkeypatch.setattr(team_lane, "gitsafe", SimpleNamespace(
        custody=gitsafe.custody, run_checked=observe_git, run=gitsafe.run, GitError=gitsafe.GitError))
    _observe_lease_reads(monkeypatch, events)
    before = _aegis_bytes(root), _refs(root)
    cases = (
        (subprocess.CompletedProcess([], 0, b"reftable\0", b""), _STATUS_REFTABLE),
        (subprocess.CompletedProcess([], 0, b"files\0", b"private diagnostic"), _INSPECT_REF_STORAGE),
        (subprocess.CompletedProcess([], 0, b"reftable\0", b"private diagnostic"), _INSPECT_REF_STORAGE),
        (subprocess.CompletedProcess([], 0, b"", b""), _INSPECT_REF_STORAGE),
        (subprocess.CompletedProcess([], 0, b"files\nreftable\0", b""), _INSPECT_REF_STORAGE),
        (subprocess.CompletedProcess([], 0, b"files\0reftable\0", b""), _INSPECT_REF_STORAGE),
        (gitsafe.GitError("private diagnostic", code="git_failed", returncode=128), _INSPECT_REF_STORAGE),
        (gitsafe.GitError("private diagnostic", code="git_output_limit"), _INSPECT_REF_STORAGE),
        (gitsafe.GitError("private diagnostic", code="git_timeout"), _INSPECT_REF_STORAGE),
    )
    for fail_check, expected_events in ((1, ["backend"]), (2, ["backend", "refs", "backend"])):
        for outcome, next_action in cases:
            events.clear()
            report = team_lane.list_lanes(root, now=105)
            _assert_refusal(report, "queue_io_unavailable", "list", next_action=next_action)
            assert "private diagnostic" not in json.dumps(report)
            assert events == expected_events
            events.clear()
            exact = team_lane.status(root, "east", now=105)["lane"]
            assert exact["lease_state"] == "live"
            assert events == ["refs", lease.oid]
            assert (_aegis_bytes(root), _refs(root)) == before

    fail_check = 0
    events.clear()
    listed = _index(team_lane.list_lanes(root, now=105))["east"]
    assert listed == exact
    assert events == ["backend", "refs", "backend", lease.oid]
    assert (_aegis_bytes(root), _refs(root)) == before


@pytest.mark.parametrize("declaration,reftable_value", [
    pytest.param(b"reftable\n\trefStorage = files", False, id="reftable-files"),
    pytest.param(b"files\n\trefStorage = reftable", True, id="files-reftable"),
    pytest.param(b"files\0reftable", False, id="files-nul"),
    pytest.param(b"reftable\0files", True, id="reftable-nul"),
])
@pytest.mark.parametrize("format_version", [0, 1])
@pytest.mark.parametrize("placement", ["entry", "first-check", "second-check"])
def test_lane_census_observes_real_ref_storage_config(
        make_repo, monkeypatch, declaration, reftable_value, format_version, placement):
    root = make_repo()
    lease = team.claim(root, "east", ["notes/**"], owner="keeper", now=100)
    control = team_lane.list_lanes(root, now=105)
    assert _index(control)["east"]["lease_oid"] == lease.oid
    assert team_lane.status(root, "east", now=105)["lane"] == _index(control)["east"]
    before = _aegis_bytes(root), _refs(root)

    config = root / ".git" / "config"
    original = config.read_bytes()
    version_field = b"repositoryformatversion = 0"
    assert version_field in original
    versioned = original.replace(version_field, b"repositoryformatversion = %d" % format_version, 1)
    edited = versioned + b"\n[extensions]\n\trefStorage = " + declaration + b"\n"
    config.write_bytes(edited)
    # Git 2.43 ignores this extension in format 0 and rejects it in format 1.
    # Ask Git whether it recognizes the fixture so newer Git can take its real path.
    recognized = gitsafe.run(["rev-parse", "--show-toplevel"], root).returncode == 0
    if placement != "entry":
        config.write_bytes(original)

    bounded_git = team_lane._bounded_git
    events = []

    def observe_git(path, arguments, limit, **options):
        if arguments[0] == "config" and arguments[-1] == "extensions.refStorage":
            check = "second-check" if "backend" in events else "first-check"
            if placement == check:
                config.write_bytes(edited)
            events.append("backend")
        elif arguments[0] == "for-each-ref":
            events.append("refs")
        return bounded_git(path, arguments, limit, **options)

    monkeypatch.setattr(team_lane, "_bounded_git", observe_git)
    _observe_lease_reads(monkeypatch, events)
    report = team_lane.list_lanes(root, now=105)
    if not recognized and placement == "entry":
        _assert_refusal(report, "workspace_mismatch", "list")
        assert events == []
    elif not recognized or reftable_value:
        next_action = _STATUS_REFTABLE if recognized else _INSPECT_REF_STORAGE
        _assert_refusal(report, "queue_io_unavailable", "list", next_action=next_action)
        expected = ["backend", "refs", "backend"] if placement == "second-check" else ["backend"]
        assert events == expected
    else:
        assert report == control
        assert events == ["backend", "refs", "backend", lease.oid]
    assert config.read_bytes() == edited

    config.write_bytes(original)
    monkeypatch.setattr(team_lane, "_bounded_git", bounded_git)
    events.clear()
    assert team_lane.list_lanes(root, now=105) == control
    assert events == [lease.oid]
    assert (_aegis_bytes(root), _refs(root)) == before


def test_reftable_symbolic_lease_refusal(make_repo, monkeypatch):
    root = make_repo(reftable=True)
    lease = team.claim(root, "east", ["notes/**"], owner="keeper", now=100)
    read_object = team_lane._read_lease_object
    reads = []

    def read(path, oid, limit):
        reads.append(oid)
        return read_object(path, oid, limit)

    monkeypatch.setattr(team_lane, "_read_lease_object", read)
    before = _aegis_bytes(root), _refs(root)
    _assert_refusal(team_lane.list_lanes(root, now=105), "queue_io_unavailable", "list",
                    next_action=_STATUS_REFTABLE)
    assert reads == []
    assert team_lane.status(root, "east", now=105)["lane"]["lease_oid"] == lease.oid
    assert reads == [lease.oid]
    reads.clear()

    target = "refs/other/missing"
    for lane in ("north", "unconfigured"):
        ref = team.lane_ref(lane)
        command = ["git", "-C", str(root), "symbolic-ref"]
        subprocess.run([*command, ref, target], check=True, timeout=20)
        _assert_refusal(team_lane.list_lanes(root, now=105), "queue_io_unavailable", "list",
                        next_action=_STATUS_REFTABLE)
        _assert_refusal(team_lane.status(root, lane, now=105), "queue_io_unavailable", "status")
        assert reads == []
        assert subprocess.check_output([*command, "--no-recurse", ref], timeout=20).strip() == target.encode()
        subprocess.run([*command, "--delete", ref], check=True, timeout=20)

    _assert_refusal(team_lane.list_lanes(root, now=105), "queue_io_unavailable", "list",
                    next_action=_STATUS_REFTABLE)
    assert reads == []
    assert team_lane.status(root, "north", now=105)["lane"]["lease_state"] == "absent"
    _assert_refusal(team_lane.status(root, "unconfigured", now=105), "lane_absent", "status")
    assert reads == []
    assert (_aegis_bytes(root), _refs(root)) == before


def test_writer_admission_and_restart(writer_brief_case):
    root, evidence, _, _, revision, _, authorize, render = writer_brief_case
    evidence.chmod(0o700)
    profile = root / ".aegis" / "team" / "profile.json"
    original_profile = json.loads(profile.read_text(encoding="utf-8"))

    def configure(limit):
        profile.write_text(json.dumps({**original_profile,
            "run_config": {"limits": {"writers_max": limit}}}), encoding="utf-8")

    digest = authorize()
    brief = render(digest)
    assert brief["status"] == "done"
    args = dict(claim_revision=revision, writer_round=2, artifact_root=evidence,
                round_path="current.json", round_sha256=digest, attempt="round-two-a",
                brief_sha256=sha256(brief["brief"].encode()).hexdigest(), host="primary", now=101)

    def writer(**changes):
        return team_lane.writer(root, "south", **{**args, **changes})

    def refuse(reason, **changes):
        report = writer(**changes)
        assert report["refused"] is True and report["reason"] == reason, report
        assert report["next_action"] and "launch" not in report
        return report

    before = sorted(evidence.iterdir())
    refuse("claim_mismatch", claim_revision="a" * 64)
    refuse("claim_mismatch", now=130)
    refuse("brief_artifact_unavailable", round_path="absent.json")
    refuse("evidence_changed", round_sha256="a" * 64)
    refuse("brief_mismatch", brief_sha256="b" * 64)
    refuse("profile_unavailable", host="unbound")
    refuse("invalid_arguments", attempt="signed\nvalue")
    refuse("runtime_unavailable", artifact_root=root)
    configure(2)
    item = _item("WORK-2", "Revise the source", ["src/**"])
    item.update(brief_paths=["src/main.py"], hold_until=[{"kind": "lease_free", "paths": ["notes/**"]}])
    other = team_queue.add(root, item, now=100)
    north = _claim(root, "WORK-2", other["item"]["revision"], "north")
    assert not north["refused"]
    configure(1)
    _assert_refusal(refuse("capacity_full"), "capacity_full", "writer",
                    next_action="Wait for writer capacity or reconcile outstanding writer attempts.")
    unreadable = team.LANES_REF + "/west"
    oid = gitsafe.write_blob(root, b"not a lease\n")
    assert gitsafe.update_ref(root, unreadable, oid, None) is None
    _assert_refusal(refuse("capacity_full"), "capacity_full", "writer",
                    next_action="Run aegis team list --json and ask the coordinator to check unreadable leases.")
    assert gitsafe.update_ref(root, unreadable, None, oid) is None
    assert sorted(evidence.iterdir()) == before
    configure(2)

    _writer_control(root, "south", args)
    workspace = (_aegis_bytes(root), _refs(root))
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = [job.result(timeout=15) for job in (pool.submit(writer), pool.submit(writer))]
    assert sum(result.get("launch") is True for result in results) == 1
    assert all(result.get("launch") is True or result["reason"] in ("writer_busy", "writer_pending")
               for result in results)
    refuse("writer_pending")
    refuse("writer_pending", attempt="round-two-b")
    refuse("handoff_unavailable", transition="recover")
    refuse("attempt_mismatch", transition="recover", attempt="round-two-b")

    handoff = evidence / "handoffs" / "second.md"
    handoff.write_bytes(b"Writer left evidence.\n")
    (evidence / "current.json").unlink()
    recovered = writer(transition="recover", now=132)
    assert recovered["status"] == "hold" and recovered["reason"] == "writer_pending"
    assert recovered["handoff"] == "handoffs/second.md"
    assert recovered["handoff_sha256"] == sha256(handoff.read_bytes()).hexdigest()
    assert writer(transition="red")["reason"] == "writer_red"
    assert writer(transition="recover")["reason"] == "writer_red"
    refuse("writer_red", transition="success")
    refuse("writer_red")
    assert (_aegis_bytes(root), _refs(root)) == workspace

    north_revision = north["item"]["revision"]
    north_digest = authorize(item_id="WORK-2", lane="north", number=1, claim_revision=north_revision,
                             writes=["src/main.py"], prior=None, handoff="handoffs/north.md")
    north_args = {**args, "claim_revision": north_revision, "writer_round": 1, "round_sha256": north_digest}
    north_brief = team_lane.brief(root, "north", **{key: north_args[key] for key in (
        "claim_revision", "writer_round", "artifact_root", "round_path", "round_sha256", "now")})
    assert north_brief["status"] == "done", north_brief
    north_args.update(brief_sha256=sha256(north_brief["brief"].encode()).hexdigest(), attempt="north-one")
    _writer_control(root, "north", north_args)
    _assert_writer_success_and_hold(root, evidence, north_args)


def _assert_writer_success_and_hold(root, evidence, args):
    def writer(**changes):
        return team_lane.writer(root, "north", **{**args, **changes})

    covering = team.claim(root, "east", ["notes/**"], owner="keeper", now=101)
    held = writer()
    assert held["refused"] is True and held["reason"] == "writer_held"
    team.release(root, "east", covering.oid)
    workspace = (_aegis_bytes(root), _refs(root))
    lock = root / ".aegis" / "state" / "lock"
    lock_mode = lock.stat().st_mode
    grant = writer()
    assert grant["launch"] is True and grant["attempt_key"] == _writer_key("north", args)
    content = _encoded(args, lane="north")
    assert json.loads(content) == dict(receipt=_receipt(grant["attempt_key"], 1), text="First result.\n")
    assert writer(transition="success")["reason"] == "handoff_unavailable"

    directory = evidence / "handoffs"
    backup = evidence / "saved-handoffs"
    directory.rename(backup)
    directory.mkdir()
    handoff = directory / "north.md"
    handoff.write_bytes(content)
    assert writer(transition="success")["reason"] == "handoff_unavailable"
    handoff.unlink()
    directory.rmdir()
    symlink_or_skip(backup, directory, target_is_directory=True)
    (backup / "north.md").write_bytes(content)
    assert writer(transition="recover")["reason"] == "handoff_unavailable"
    directory.unlink()
    backup.rename(directory)
    with handoff.open("wb") as stream:
        stream.truncate(1024 * 1024)
    assert writer(transition="success")["reason"] == "handoff_unavailable"
    handoff.write_bytes(content.replace(b'"writer_round":1', b'"writer_round":true'))
    _assert_refusal(writer(transition="success"), "handoff_unavailable", "writer", next_action=_ENCODE)
    handoff.write_bytes(content)
    expected = sha256(handoff.read_bytes()).hexdigest()
    result = writer(transition="success")
    assert result["status"] == "done" and result["handoff_sha256"] == expected
    assert result == writer(transition="success") == writer(transition="recover")
    assert writer(attempt="duplicate-north")["reason"] == "writer_round_consumed"
    assert result["phase_receipt"] == _receipt(grant["attempt_key"], 1)
    assert result["next_brief"] == _instruction(grant["attempt_key"], 1)
    handoff.write_bytes(_encoded(args, "Changed.", "north"))
    assert writer(transition="recover")["reason"] == "handoff_unavailable"
    assert (_aegis_bytes(root), _refs(root)) == workspace
    assert lock.stat().st_mode == lock_mode


def test_writer_admission_unsupported_platform(tmp_path, monkeypatch):
    monkeypatch.setattr(team_lane, "descriptor_supported", lambda: False)
    report = team_lane.writer(tmp_path / "absent", "south", claim_revision="a" * 64,
                              writer_round=2, artifact_root=tmp_path / "evidence", round_path="round.json",
                              round_sha256="b" * 64, attempt="round-two-a", brief_sha256="c" * 64,
                              host="primary", now=101)
    _assert_refusal(report, "unsupported_platform", "writer")
    assert list(tmp_path.iterdir()) == []


def _writer_input(root, base, revision, digest, *, lane="south", number=2, attempt="trial", now=101):
    args = dict(claim_revision=revision, writer_round=number, artifact_root=base,
                round_path="current.json", round_sha256=digest, now=now)
    rendered = team_lane.brief(root, lane, **args)
    assert rendered["status"] == "done", rendered
    return dict(args, brief_sha256=sha256(rendered["brief"].encode()).hexdigest(), attempt=attempt, host="primary")


def _writer_key(lane, args):
    values = [str(args["artifact_root"]), lane, *(args[name] for name in (
        "claim_revision", "writer_round", "round_path", "round_sha256", "brief_sha256", "attempt", "host"))]
    return sha256(json.dumps(values, separators=(",", ":")).encode("ascii")).hexdigest()


def _writer_store(root):
    return Path.home() / ".aegis" / "lane-writers" / sha256(os.fsencode(root)).hexdigest()


def _writer_control(root, lane, args, *, stops=None):
    store = _writer_store(root)
    store.mkdir(mode=0o700, parents=True, exist_ok=True)
    control = store / ".lane-writer-control.json"
    data = json.loads(control.read_bytes()) if control.exists() else {"rounds": {}, "stops": {}}
    data["rounds"][lane] = _writer_key(lane, args)
    if stops:
        data["stops"].update(stops)
    control.touch(mode=0o600, exist_ok=True)
    control.write_text(json.dumps(data), encoding="utf-8")


@pytest.fixture
def writer_recheck(writer_brief_case):
    root, base, _, _, revision, _, authorize, _ = writer_brief_case
    base.chmod(0o700)
    args = _writer_input(root, base, revision, authorize())
    _writer_control(root, "south", args)
    return root, base, args, authorize


_ENCODE = "Write the encoded handoff of this attempt to its admitted location and submit success again."
_RESTORE = "Restore the matching handoff in the runtime directory and retry recovery."
_UNUSED = "Use an unused handoff location for admission."
_BLOCKED = "Ask the coordinator to reconcile the blocking attempt."
_PENDING = "Recover this attempt and reconcile the writer outcome before another launch."
_RED = "Recover the handoff and ask the coordinator to reconcile the failed attempt."
_RUNTIME = "Check the owner’s external writer state and the private artifact root."


def _receipt(key, number=2):
    return dict(attempt_key=key, writer_round=number, completed_phase="writer", next_phase="qualification")


def _instruction(key, number=2):
    return f"Qualify writer round {number} for attempt {key}. Run the admitted checks and record their results."


def _encoded(args, text="First result.\n", lane="south"):
    return team_lane_journal.encode_handoff(_writer_key(lane, args), args["writer_round"], text)


def test_writer_encoder():
    encode = team_lane_journal.encode_handoff
    key = "a" * 64
    for number, text in [(1, ""), (2, "café\n東京"), (1000000, "done")]:
        data = encode(key, number, text)
        expected = {"receipt": _receipt(key, number), "text": text}
        assert data == json.dumps(expected, ensure_ascii=False, separators=(",", ":")).encode()
        assert json.loads(data) == expected
    room = team_profile.MAX_BYTES - len(encode(key, 2, ""))
    full = "é" + "x" * (room - 2)
    assert len(encode(key, 2, full)) == team_profile.MAX_BYTES
    for bad in [(key + "\n", 2, ""), ("Z" * 64, 2, ""), (None, 2, ""),
                (key, True, ""), (key, 1.0, ""), (key, 0, ""), (key, 1000001, ""),
                (key, 2, []), (key, 2, "\ud800"), (key, 2, full + "x"), (key, 2, "x" * (team_profile.MAX_BYTES + 1))]:
        with pytest.raises(team_lane_journal.JournalRefusal, match=r"^handoff_unavailable$") as caught:
            encode(*bad)
        assert caught.value.reason == "handoff_unavailable"


def _observe_publications(monkeypatch, *, fault=None):
    publish = team_lane_journal.publish
    published = []
    failures = [fault] if fault else []

    def record(owner, journal, rows):
        when = failures.pop() if failures else None
        if when == "before":
            raise OSError("before publication")
        publish(owner, journal, rows)
        published.append(rows)
        if when == "after":
            raise OSError("after publication")

    monkeypatch.setattr(team_lane_journal, "publish", record)
    return published


@pytest.fixture
def admitted(writer_recheck):
    root, base, args, _ = writer_recheck
    key = _writer_key("south", args)
    grant = team_lane.writer(root, "south", **args)
    assert grant["launch"] is True and grant["attempt_key"] == key

    def call(transition="success", **changes):
        return team_lane.writer(root, "south", transition=transition, **{**args, **changes})

    return call, key, base / "handoffs/second.md", _writer_store(root) / team_lane_journal.STATE_FILE


def test_checked_writer_prose(admitted, monkeypatch):
    call, key, path, journal = admitted
    control = journal.with_name(".lane-writer-control.json")
    published = _observe_publications(monkeypatch)
    path.write_bytes(b"{}")
    _assert_refusal(call(), "handoff_unavailable", "writer", next_action=_ENCODE)
    assert not published
    prose = '  "café"\nsecond\\line\n'
    raw = team_lane_journal.encode_handoff(key, 2, prose)
    assert raw == (
        '{"receipt":{"attempt_key":"' + key + '","writer_round":2,"completed_phase":"writer",'
        '"next_phase":"qualification"},"text":"  \\"café\\"\\nsecond\\\\line\\n"}'
    ).encode()
    path.write_bytes(raw)
    done = call()
    saved = journal.read_bytes(), control.read_bytes(), raw
    recovered = call("recover")
    assert recovered == done and recovered["phase_receipt"] == _receipt(key)
    assert team_lane_journal.checked_handoff_text(
        raw, writer=recovered, attempt_key=key, writer_round=2) == prose
    assert len(published) == 1
    assert (journal.read_bytes(), control.read_bytes(), path.read_bytes()) == saved


def test_declarations_require_current_claim(admitted, writer_recheck):
    from aegis_core import team_delivery_handoff as codec

    call, key, path, journal = admitted
    root, base, args, authorize = writer_recheck
    landing = {"registries": []}
    record = dict(version=1, prose="", requested_tests=["checks/a"], host_reruns=[],
                  registry_proposals=[], message_paragraphs=[])
    raw = codec.encode_declarations(key, args["writer_round"], record, landing=landing)
    path.write_bytes(raw)
    done = call()
    saved = journal.read_bytes()

    def read(current, number):
        before = _aegis_bytes(root), _refs(root), journal.read_bytes()
        recovered = call("recover")
        assert recovered == done and recovered["outcome"] == "done"
        inputs = dict(writer=recovered, attempt_key=current, writer_round=number, landing=landing)
        if current == key:
            assert codec.read_declarations(raw, **inputs).requested_tests == ("checks/a",)
        else:
            with pytest.raises(team_lane_journal.JournalRefusal) as caught:
                codec.read_declarations(raw, **inputs)
            assert str(caught.value) == caught.value.reason == "handoff_mismatch"
            assert caught.value.next_action == "Recover the completed writer attempt."
        assert (_aegis_bytes(root), _refs(root), journal.read_bytes()) == before
        assert path.read_bytes() == raw

    read(key, args["writer_round"])
    released = team_queue.release(root, "WORK-1", expect=args["claim_revision"], lane="south", now=102)
    assert released["refused"] is False, released
    read(None, args["writer_round"])
    assert journal.read_bytes() == saved
    claimed = _claim(root, "WORK-1", released["item"]["revision"], "south", now=103)
    assert claimed["refused"] is False, claimed
    revision = claimed["item"]["revision"]
    digest = authorize(claim_revision=revision, number=3, handoff="handoffs/later.md")
    later = _writer_input(root, base, revision, digest, number=3, now=103)
    _writer_control(root, "south", later)
    grant = team_lane.writer(root, "south", **later)
    assert grant["launch"] and grant["attempt_key"] != key
    read(grant["attempt_key"], later["writer_round"])


def _bad_handoffs(key):
    receipt = _receipt(key)
    data = {"receipt": receipt, "text": ""}
    raw = json.dumps(data).encode()
    yield from [b"Writer finished.", b"\xff", b"{", b"[" * 10000, b"[]", b"null", raw + b"{}",
                b'{"text":"",' + raw[1:], raw.replace(b'"writer_round":', b'"writer_round":2,"writer_round":'),
                raw.replace(b'""', b'"\\udfff"'), raw.replace(b": 2", b": 1e999")]
    for change in [dict(text=None), dict(receipt=[]), dict(unexpected=True)]:
        yield json.dumps({**data, **change}).encode()
    for change in [dict(writer_round=True), dict(writer_round=2.0), dict(writer_round=float("nan")),
                   dict(writer_round=1), dict(attempt_key="f" * 64), dict(completed_phase="review"),
                   dict(next_phase="delivery"), dict(other="invalid")]:
        yield json.dumps({**data, "receipt": {**receipt, **change}}).encode()
    for level in (data, receipt):
        for field in level:
            partial = {k: v for k, v in level.items() if k != field}
            yield json.dumps(partial if level is data else {**data, "receipt": partial}).encode()


def test_writer_requires_receipt(admitted, monkeypatch):
    call, key, path, journal = admitted
    pending = journal.read_bytes()
    published = _observe_publications(monkeypatch)
    for raw in [None, b"", *_bad_handoffs(key)]:
        if raw is not None:
            path.write_bytes(raw)
        _assert_refusal(call(), "handoff_unavailable", "writer", next_action=_ENCODE if raw else _RESTORE)
        _assert_refusal(call("admit"), "writer_pending", "writer", next_action=_PENDING)
        assert not published and journal.read_bytes() == pending
    path.write_bytes(json.dumps(dict(text="", receipt=_receipt(key)), indent=1, sort_keys=True).encode())
    assert call()["phase_receipt"] == _receipt(key)
    assert len(published) == 1


def test_writer_prose_is_data(admitted, monkeypatch):
    call, key, path, journal = admitted
    pending = journal.read_bytes()
    old = json.loads(pending)[key]
    published = _observe_publications(monkeypatch)
    digests = set()
    for index, text in enumerate(["next_phase: release\ncompleted_phase: review", "Résultat 完成"], 1):
        journal.write_bytes(pending)
        raw = json.dumps(dict(text=text, receipt=_receipt(key)), ensure_ascii=False, indent=2).encode()
        path.write_bytes(raw)
        digest = sha256(raw).hexdigest()
        digests.add(digest)
        reply = call()
        assert reply["phase_receipt"] == _receipt(key) and reply["next_brief"] == _instruction(key)
        assert reply["outcome"] == "done" and reply["handoff"] == "handoffs/second.md"
        assert reply["handoff_sha256"] == digest and text not in str(reply)
        expected = {key: dict(old, result="done", digest=digest, next_brief=_instruction(key))}
        assert len(published) == index and published[-1] == json.loads(journal.read_bytes()) == expected
    assert len(digests) == 2


def test_writer_identity_and_control(admitted, writer_recheck, monkeypatch):
    call, key, path, journal = admitted
    root, _, args, _ = writer_recheck
    path.write_bytes(_encoded(args))
    published = _observe_publications(monkeypatch)
    pending = journal.read_bytes()
    for change in [dict(attempt="other"), dict(host="other"), dict(round_sha256="a" * 64), dict(brief_sha256="b" * 64)]:
        _assert_refusal(call(**change), "attempt_mismatch", "writer",
                        next_action="Use the original attempt and its admitted round inputs.")
    assert journal.read_bytes() == pending
    row = json.loads(pending)[key]
    for change in [dict(lane="north"), dict(claim="c" * 64), dict(round=3), dict(extra=1),
                   dict(next_brief=_instruction(key)), dict(result="done", digest=sha256(path.read_bytes()).hexdigest(),
                                                           next_brief=_instruction(key) + "\n")]:
        bad = json.dumps({key: {**row, **change}}).encode()
        journal.write_bytes(bad)
        for transition in ("recover", "success", "red", "reconcile"):
            _assert_refusal(call(transition), "runtime_unavailable", "writer", next_action=_RUNTIME)
            assert journal.read_bytes() == bad
    journal.write_bytes(pending)
    _writer_control(root, "south", dict(args, attempt="other"))
    _assert_refusal(call(), "round_mismatch", "writer",
                    next_action="Use the round authorized for the current claim and its identified prior round.")
    assert journal.read_bytes() == pending and not published
    _writer_control(root, "south", args)
    assert call()["outcome"] == "done" and len(published) == 1


def test_writer_replay(admitted, writer_recheck, monkeypatch):
    call, key, path, journal = admitted
    root, base, args, authorize = writer_recheck
    control = journal.with_name(".lane-writer-control.json")
    raw = _encoded(args)
    path.write_bytes(raw)
    published = _observe_publications(monkeypatch)
    before = _aegis_bytes(root), _refs(root), control.read_bytes()
    done = call()
    saved = journal.read_bytes()
    assert done["next_brief"] == _instruction(key) and done == call() == call("recover")
    assert len(published) == 1 and journal.read_bytes() == saved
    assert before == (_aegis_bytes(root), _refs(root), control.read_bytes())
    for transition in ("red", "reconcile"):
        _assert_resolved_writer_refused(root, args, transition)
    digest = authorize(number=3, handoff="handoffs/next.md")
    later = _writer_input(root, base, args["claim_revision"], digest, number=3)
    _writer_control(root, "south", later)
    assert team_lane.writer(root, "south", **later)["launch"]
    reused = journal.read_bytes()
    assert json.loads(reused)[key] == json.loads(saved)[key]
    for transition in ("success", "recover"):
        reply = call(transition, now=151)
        assert reply["checked_at"] != done["checked_at"]
        assert reply == dict(done, checked_at=reply["checked_at"])
        path.write_bytes(_encoded(args, "Only prose changed."))
        _assert_refusal(call(transition), "handoff_unavailable", "writer", next_action=_RESTORE)
        path.write_bytes(raw)
        assert call(transition) == done
    assert len(published) == 2 and journal.read_bytes() == reused


@pytest.mark.parametrize("fault", ["before", "after"])
def test_writer_interrupted_publish(admitted, monkeypatch, fault):
    call, key, path, journal = admitted
    path.write_bytes(team_lane_journal.encode_handoff(key, 2, ""))
    pending = journal.read_bytes()
    published = _observe_publications(monkeypatch, fault=fault)
    _assert_refusal(call(), "runtime_unavailable", "writer", next_action=_RUNTIME)
    observed = journal.read_bytes()
    if fault == "before":
        assert observed == pending and not published
    else:
        assert json.loads(observed)[key]["next_brief"] == _instruction(key)
        assert published == [json.loads(observed)]
    done = call()
    assert done["outcome"] == "done" and done == call() == call("recover")
    assert published == [json.loads(journal.read_bytes())]
    assert published[0][key]["next_brief"] == done["next_brief"] == _instruction(key)


def test_writer_concurrent_success(admitted, monkeypatch):
    import fcntl
    from aegis_core.storage_confined import open_directory

    call, key, path, journal = admitted
    path.write_bytes(team_lane_journal.encode_handoff(key, 2, ""))
    pending = journal.read_bytes()
    published = _observe_publications(monkeypatch)
    with open_directory(None, journal.parent) as owner:
        fcntl.flock(owner.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _assert_refusal(call(), "writer_busy", "writer",
                        next_action="Wait for the current writer transition to finish and check the attempt.")
        assert not published and journal.read_bytes() == pending
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = [job.result(timeout=15) for job in (pool.submit(call), pool.submit(call))]
    assert any(r.get("outcome") == "done" for r in results)
    replies = [call() if r.get("reason") == "writer_busy" else r for r in results]
    assert replies[0] == replies[1] == call("recover")
    assert published == [json.loads(journal.read_bytes())]
    assert published[0][key]["next_brief"] == _instruction(key)


def test_writer_receipt_cannot_clear_hold(admitted, writer_recheck, monkeypatch):
    call, key, path, journal = admitted
    root, _, args, _ = writer_recheck
    raw = _encoded(args)
    path.write_bytes(raw)
    published = _observe_publications(monkeypatch)
    for status, advice in [("pending", _PENDING), ("red", _RED)]:
        if status == "red":
            held = call("red")
            assert held == call("red") and held["outcome"] == "red"
            assert held["refused"] is True and held["status"] == "hold" and held["exit_code"] == 1
            assert held["reason"] == "writer_red" and held["next_action"] == advice
            assert not {"launch", "phase_receipt", "next_brief"} & held.keys()
            _assert_refusal(call(), "writer_red", "writer", next_action=_RED)
        saved = journal.read_bytes()
        reason = "writer_" + status
        result = call("recover")
        assert result["refused"] is True and result["status"] == "hold" and result["exit_code"] == 1
        assert result["reason"] == reason and result["next_action"] == advice and result["outcome"] == status
        assert result["handoff"] == "handoffs/second.md" and result["handoff_sha256"] == sha256(raw).hexdigest()
        assert not {"launch", "phase_receipt", "next_brief"} & result.keys()
        _assert_refusal(call("admit"), reason, "writer", next_action=advice)
        _assert_refusal(call("admit", host="other"), reason, "writer", next_action=_BLOCKED)
        _assert_refusal(call("reconcile"), "writer_proof_unavailable", "writer",
                        next_action="Ask the coordinator for terminal evidence for this exact attempt.")
        assert journal.read_bytes() == saved and len(published) == int(status == "red")
    _attest_unstarted(root, args)
    _assert_reconciled(root, args)
    _assert_resolved_writer_refused(root, args, "recover")
    path.parents[1].rename(path.parents[1].with_name("displaced"))
    _assert_resolved_writer_refused(root, args, "recover")
    assert [rows[key]["result"] for rows in published] == ["red", "resolved"]


def test_writer_old_done_and_replay_validation(admitted, monkeypatch):
    call, key, path, journal = admitted
    published = _observe_publications(monkeypatch)
    row = json.loads(journal.read_bytes())[key]
    for raw in [b"Old prose", team_lane_journal.encode_handoff(key, 2, "")]:
        digest = sha256(raw).hexdigest()
        old = dict(row, result="done", digest=digest)
        saved = json.dumps({key: old}).encode()
        journal.write_bytes(saved)
        path.write_bytes(raw)
        reply = call()
        assert reply == call("recover") and reply["outcome"] == "done" and reply["status"] == "done"
        assert reply["handoff"] == row["handoff"] and reply["handoff_sha256"] == digest
        assert set(reply) == (REFUSAL_KEYS - {"reason", "next_action"}) | {"outcome", "handoff", "handoff_sha256"}
        path.write_bytes(raw + b" ")
        for transition in ("success", "recover"):
            _assert_refusal(call(transition), "handoff_unavailable", "writer", next_action=_RESTORE)
        assert not published and journal.read_bytes() == saved
    # Even matching digest and instruction cannot turn unrelated bytes into a receipt.
    path.write_bytes(b"Old prose")
    old.update(digest=sha256(path.read_bytes()).hexdigest(), next_brief=_instruction(key))
    journal.write_bytes(json.dumps({key: old}).encode())
    for transition in ("success", "recover"):
        _assert_refusal(call(transition), "handoff_unavailable", "writer", next_action=_RESTORE)
    assert not published


def test_writer_reserved_handoff(admitted, writer_recheck):
    call, _, path, journal = admitted
    root, base, args, authorize = writer_recheck
    path.write_bytes(_encoded(args))
    assert call()["outcome"] == "done"
    saved = journal.read_bytes()
    path.unlink()
    later = _writer_input(root, base, args["claim_revision"], authorize(number=3), number=3)
    _writer_control(root, "south", later)
    _assert_refusal(team_lane.writer(root, "south", **later), "handoff_unavailable", "writer", next_action=_UNUSED)
    assert journal.read_bytes() == saved and not path.exists()


def test_writer_checks_evidence_site(admitted, monkeypatch):
    call, key, path, journal = admitted
    raw = team_lane_journal.encode_handoff(key, 2, "")
    exact = raw.replace(b'""', b'"' + b"x" * (team_profile.MAX_BYTES - len(raw)) + b'"')
    saved = journal.read_bytes()
    published = _observe_publications(monkeypatch)
    displaced = path.parent.rename(path.parent.with_name("saved"))
    path.parent.mkdir()
    path.write_bytes(raw)
    _assert_refusal(call(), "handoff_unavailable", "writer", next_action=_RESTORE)
    path.unlink()
    path.parent.rmdir()
    displaced.rename(path.parent)
    path.write_bytes(raw)
    alias = path.with_name("alias")
    os.link(path, alias)
    _assert_refusal(call(), "handoff_unavailable", "writer", next_action=_RESTORE)
    alias.unlink()
    path.write_bytes(exact + b" ")
    _assert_refusal(call(), "handoff_unavailable", "writer", next_action=_RESTORE)
    assert journal.read_bytes() == saved and not published
    path.write_bytes(exact)
    assert call()["handoff_sha256"] == sha256(exact).hexdigest() and len(published) == 1


def test_writer_existing_handoff(writer_recheck):
    root, base, args, _ = writer_recheck
    path = base / "handoffs/second.md"
    path.write_bytes(b"Existing notes")
    _assert_refusal(team_lane.writer(root, "south", **args), "handoff_unavailable", "writer", next_action=_UNUSED)
    assert path.read_bytes() == b"Existing notes"
    path.unlink()
    assert team_lane.writer(root, "south", **args)["launch"]
    _assert_refusal(team_lane.writer(root, "south", **args, transition="recover"),
                    "handoff_unavailable", "writer", next_action=_RESTORE)


def test_writer_unreadable_lease(writer_recheck):
    root, _, args, _ = writer_recheck
    oid = gitsafe.write_blob(root, b"not a lease\n")
    assert gitsafe.update_ref(root, team.LANES_REF + "/west", oid, None) is None
    _assert_refusal(team_lane.writer(root, "south", **args), "capacity_full", "writer",
                    next_action="Run aegis team list --json and ask the coordinator to check unreadable leases.")
    assert not (_writer_store(root) / team_lane_journal.STATE_FILE).exists()


def test_writer_boundary_blocks_only_new_launch(writer_recheck):
    root, _, args, _ = writer_recheck
    path = root / ".aegis/team/profile.json"
    journal = _writer_store(root) / ".lane-writers.json"
    original = path.read_bytes()
    restricted = json.loads(original)
    restricted["policy"]["write_boundary"] = {"unproven_writers": []}
    path.write_text(json.dumps(restricted), encoding="utf-8")
    for _ in range(2):
        _assert_refusal(team_lane.writer(root, "south", **args), "writer_unproven", "writer")
        assert not journal.exists()
    path.write_bytes(original)
    assert team_lane.writer(root, "south", **args)["launch"] is True
    before = journal.read_bytes()
    (args["artifact_root"] / "handoffs/second.md").write_bytes(b"Writer left evidence.\n")
    path.write_text(json.dumps(restricted), encoding="utf-8")
    recovery = team_lane.writer(root, "south", transition="recover", **args)
    assert recovery["status"] == "hold" and recovery["reason"] == "writer_pending"
    assert "launch" not in recovery and journal.read_bytes() == before


def test_writer_recheck_configured_lane(writer_recheck):
    root, _, args, _ = writer_recheck
    config = root / ".aegis" / "team.json"
    data = json.loads(config.read_bytes())
    del data["lanes"]["south"]
    config.write_text(json.dumps(data), encoding="utf-8")
    assert team_lane.writer(root, "south", **args).get("reason") == "writer_held"


def test_writer_recheck_checkout_handoff(writer_recheck, tmp_path):
    root, base, args, authorize = writer_recheck
    tmp_path.chmod(0o700)
    digest = authorize(handoff=f"{root.name}/handoff.md")
    for name in ("current.json", "chosen.md", "first.md"):
        shutil.copyfile(base / name, tmp_path / name)
    inside = _writer_input(root, tmp_path, args["claim_revision"], digest)
    _writer_control(root, "south", inside)
    assert team_lane.writer(root, "south", **inside).get("reason") == "handoff_unavailable"


def test_writer_recheck_alternate_root_keeps_pending(writer_recheck, tmp_path):
    root, base, args, _ = writer_recheck
    assert team_lane.writer(root, "south", **args)["launch"]
    alternate = tmp_path / "other-evidence"
    shutil.copytree(base, alternate, ignore=shutil.ignore_patterns(".lane-writers.json"))
    substitute = _writer_input(root, alternate, args["claim_revision"], args["round_sha256"])
    _writer_control(root, "south", substitute)
    journal = _writer_store(root) / team_lane_journal.STATE_FILE
    for reason in ("writer_pending", "writer_red"):
        if reason == "writer_red":
            assert team_lane.writer(root, "south", **args, transition="red")["reason"] == reason
        saved = journal.read_bytes()
        _assert_refusal(team_lane.writer(root, "south", **substitute), reason, "writer", next_action=_BLOCKED)
        assert journal.read_bytes() == saved


def test_writer_recheck_superseded_round(writer_recheck):
    root, base, args, authorize = writer_recheck
    old = base / "current.json"
    previous = old.read_bytes()
    new = _writer_input(root, base, args["claim_revision"], authorize(number=3), number=3)
    _writer_control(root, "south", new)
    old.write_bytes(previous)
    assert team_lane.writer(root, "south", **args).get("reason") == "round_mismatch"


@pytest.mark.parametrize("decision", ["hold", "stopped", "wrong-host"])
def test_writer_recheck_attempt_route(writer_recheck, decision):
    root, _, args, _ = writer_recheck
    route = dict(attempt=args["attempt"], session="run-one", role="writer",
                 decision="route" if decision == "wrong-host" else decision, reservation=None,
                 stop=None, proposal=None, configured_weight="unknown", measurement="unknown", execution="unknown")
    if decision == "stopped":
        route["stop"] = {"type": "operator", "disposition": "stopped"}
    elif decision == "wrong-host":
        route.update(proposal=dict(tier="other", host="other", model="other", family="other"),
                     configured_weight=1, measurement={"credits_left": 10})
    record = team_queue.route(root, "WORK-1", expect=args["claim_revision"], attempt=args["attempt"],
                              decision=route, now=101)
    assert not record["refused"], record
    assert team_lane.writer(root, "south", **args).get("reason") == "writer_held"


def test_writer_recheck_rollback_on_lease_drift(writer_recheck, monkeypatch):
    root, _, args, _ = writer_recheck
    publish = team_lane_journal.publish
    covering = []

    def change_lease(*parameters, **options):
        result = publish(*parameters, **options)
        if not covering:
            covering.append(team.claim(root, "east", ["notes/**"], owner="keeper", now=101))
        return result

    monkeypatch.setattr(team_lane_journal, "publish", change_lease)
    assert team_lane.writer(root, "south", **args).get("reason") == "evidence_changed"
    assert not (_writer_store(root) / ".lane-writers.json").exists()
    team.release(root, "east", covering[0].oid)
    assert team_lane.writer(root, "south", **args)["launch"]


def test_writer_recheck_rollback_keeps_the_earlier_attempt(writer_recheck, monkeypatch):
    root, base, args, authorize = writer_recheck
    journal = _writer_store(root) / ".lane-writers.json"
    assert team_lane.writer(root, "south", **args)["launch"]
    raw = journal.read_bytes()
    rows = json.loads(raw)
    assert raw == json.dumps(rows, separators=(",", ":")).encode("ascii")
    assert list(rows[_writer_key("south", args)]) == [
        "lane", "item", "claim", "round", "writes", "handoff", "site", "result", "digest", "proof",
    ]
    (base / "handoffs" / "second.md").write_bytes(_encoded(args))
    finished = team_lane.writer(root, "south", **args, transition="success")
    assert finished["outcome"] == "done"
    original = json.dumps(json.loads(journal.read_bytes()), indent=1).encode("ascii")
    journal.write_bytes(original)

    digest = authorize(number=3, handoff="handoffs/next.md")
    next_args = _writer_input(root, base, args["claim_revision"], digest, number=3, attempt="next-trial")
    _writer_control(root, "south", next_args)
    publish = team_lane_journal.publish
    published = []
    covering = []

    def change_lease(*parameters, **options):
        result = publish(*parameters, **options)
        if not covering:
            published.append(journal.read_bytes())
            covering.append(team.claim(root, "east", ["notes/**"], owner="keeper", now=101))
        return result

    monkeypatch.setattr(team_lane_journal, "publish", change_lease)
    assert team_lane.writer(root, "south", **next_args).get("reason") == "evidence_changed"
    assert len(json.loads(published[0])) == 2
    assert journal.read_bytes() == original
    assert team_lane.writer(root, "south", **args, transition="recover") == finished
    team.release(root, "east", covering[0].oid)
    assert team_lane.writer(root, "south", **next_args)["launch"]


@pytest.mark.parametrize("same_item", [True, False])
def test_writer_recheck_cross_lane_item(writer_recheck, same_item):
    root, base, args, authorize = writer_recheck
    assert team_lane.writer(root, "south", **args)["launch"]
    profile = root / ".aegis" / "team" / "profile.json"
    settings = json.loads(profile.read_bytes())
    settings["run_config"] = {"limits": {"writers_max": 2}}
    profile.write_text(json.dumps(settings), encoding="utf-8")
    identifier = "WORK-1" if same_item else "WORK-2"
    if same_item:
        added = team_queue.list(root, now=131)["items"][0]
    else:
        item = _item(identifier, "Write the guide", ["docs/**"])
        added = team_queue.add(root, {**item, "brief_paths": ["docs/guide.md"]}, now=131)["item"]
    claimed = _claim(root, identifier, added["revision"], "north", now=131)
    assert not claimed["refused"], claimed
    revision = claimed["item"]["revision"]
    digest = authorize(item_id=identifier, lane="north", claim_revision=revision, number=3, handoff="handoffs/later.md")
    new = _writer_input(root, base, revision, digest, lane="north", number=3, now=132)
    _writer_control(root, "north", new)
    journal = _writer_store(root) / team_lane_journal.STATE_FILE
    for reason in ("writer_pending", "writer_red"):
        if reason == "writer_red":
            assert team_lane.writer(root, "south", **args, transition="red")["reason"] == reason
        saved = journal.read_bytes()
        _assert_refusal(team_lane.writer(root, "north", **new), reason, "writer", next_action=_BLOCKED)
        assert journal.read_bytes() == saved


def test_writer_recheck_reconcile(writer_recheck):
    root, _, args, _ = writer_recheck
    assert team_lane.writer(root, "south", **args)["launch"]
    reconcile = dict(args, transition="reconcile")
    assert team_lane.writer(root, "south", **reconcile)["reason"] == "writer_proof_unavailable"
    key = _writer_key("south", args)
    _writer_control(root, "south", args, stops={key: {"status": "never_started"}})
    result = team_lane.writer(root, "south", **reconcile)
    assert result["outcome"] == "resolved"
    assert result == team_lane.writer(root, "south", **reconcile)
    assert team_lane.writer(root, "south", **args)["reason"] == "writer_round_consumed"


def test_writer_recheck_long_locator(writer_recheck):
    root, base, args, authorize = writer_recheck
    locator = "handoffs/" + "quarterly-review-" * 7 + ".md"
    args = _writer_input(root, base, args["claim_revision"], authorize(handoff=locator))
    _writer_control(root, "south", args)
    assert team_lane.writer(root, "south", **args)["launch"]
    (base / locator).write_bytes(b"Review outcome.\n")
    (base / "current.json").unlink()
    assert team_lane.writer(root, "south", **args, transition="recover")["handoff"] == locator


def test_writer_recheck_live_stop_proof(writer_recheck):
    from aegis_core import kernel_identity

    if not kernel_identity.descriptor_supported():
        pytest.skip("requires kernel process identity")
    root, _, args, _ = writer_recheck
    assert team_lane.writer(root, "south", **args)["launch"]
    current = kernel_identity.process_identity(os.getpid())
    assert current is not None
    proof = dict(status="stopped", scope=kernel_identity.scope(), **current)
    _writer_control(root, "south", args, stops={_writer_key("south", args): proof})
    refused = team_lane.writer(root, "south", **args, transition="reconcile")
    assert refused["reason"] == "writer_proof_unavailable"
    assert team_lane.writer(root, "south", **args)["reason"] == "writer_pending"


def test_writer_recheck_keeps_completed_attempt_after_lane_reuse(writer_recheck):
    root, base, args, authorize = writer_recheck
    assert team_lane.writer(root, "south", **args)["launch"]
    (base / "handoffs" / "second.md").write_bytes(_encoded(args))
    finished = team_lane.writer(root, "south", **args, transition="success")
    assert finished["status"] == "done"
    digest = authorize(number=3, handoff="handoffs/next.md")
    next_args = _writer_input(root, base, args["claim_revision"], digest, number=3, attempt="next-trial")
    _writer_control(root, "south", next_args)
    assert team_lane.writer(root, "south", **next_args)["launch"]
    assert team_lane.writer(root, "south", **args, transition="recover") == finished


@pytest.mark.parametrize("prior", [227, 255, 256])
def test_writer_recheck_journal_limits(writer_recheck, prior):
    root, _, args, _ = writer_recheck
    journal = _writer_store(root) / ".lane-writers.json"
    state = {format(i, "064x"): dict(lane="north", item="OTHER", claim="a" * 64, round=1,
             writes=["src/notes.md"], handoff=f"handoffs/result-{i}.md", site=[1, 2, 3, 4, 5, 6],
             result="done", digest="b" * 64, proof=None) for i in range(prior)}
    before = json.dumps(state).encode()
    journal.touch(mode=0o600)
    journal.write_bytes(before)
    result = team_lane.writer(root, "south", **args)
    if prior == 256:
        assert result.get("reason") == "runtime_unavailable"
        assert journal.read_bytes() == before
    else:
        assert result["launch"]
        assert len(json.loads(journal.read_bytes())) == prior + 1
        assert team_lane.writer(root, "south", **args)["reason"] == "writer_pending"


def _disposable_writer_case(writer_brief_case, topology):
    root, base, _, _, revision, _, authorize, _ = writer_brief_case
    base.chmod(0o700)
    digest = authorize()
    if topology == "linked":
        command = ["git", "-C", str(root)]
        subprocess.run([*command, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                        "commit", "-qm", "fixture", "--allow-empty"], check=True, timeout=20)
        linked = root.parent / "linked"
        subprocess.run([*command, "worktree", "add", "-q", "--detach", str(linked), "HEAD"], check=True, timeout=20)
        for directory in (".aegis", "docs", "checks"):
            shutil.copytree(root / directory, linked / directory)
        root = linked
    elif topology == "nested":
        root = root.rename(base / "checkout")
    args = _writer_input(root, base, revision, digest)
    _writer_control(root, "south", args)
    return root, base, args


def test_recovery_after_lost_reply_survives_checkout_recreation(writer_brief_case):
    root, base, args = _disposable_writer_case(writer_brief_case, "ordinary")
    assert team_lane.writer(root, "south", **args)["launch"]
    content = b"Result from the admitted attempt.\n"
    (base / "handoffs" / "second.md").write_bytes(content)
    shutil.rmtree(root)
    _init_git(root)
    result = team_lane.writer(root, "south", **args, transition="recover")
    assert result.get("handoff") == "handoffs/second.md", result
    assert result["handoff_sha256"] == sha256(content).hexdigest()
    assert result["reason"] == "writer_pending"


def test_writer_finishes_without_checkout(admitted, writer_recheck):
    call, key, path, journal = admitted
    root, _, args, _ = writer_recheck
    path.write_bytes(_encoded(args))
    root.rename(root.with_name("lost-checkout"))
    done = call(now=151)
    assert done["next_brief"] == _instruction(key) and done == call("recover", now=151)
    assert not root.exists() and json.loads(journal.read_bytes())[key]["result"] == "done"


def test_journal_never_lives_under_checkout_git_dir(writer_brief_case):
    root, _, args = _disposable_writer_case(writer_brief_case, "ordinary")
    assert team_lane.writer(root, "south", **args)["launch"]
    assert not (root / ".git" / ".lane-writers.json").exists()
    assert not (root / ".git" / ".lane-writer-control.json").exists()
    assert (_writer_store(root) / ".lane-writers.json").is_file()
    assert (_writer_store(root) / ".lane-writer-control.json").is_file()


def _attest_unstarted(root, args):
    _writer_control(root, "south", args, stops={_writer_key("south", args): {"status": "never_started"}})


def _assert_reconciled(root, args):
    result = team_lane.writer(root, "south", **args, transition="reconcile")
    assert result.get("outcome") == "resolved", result
    assert team_lane.writer(root, "south", **args, transition="reconcile") == result


def test_never_started_receipt_reconciles_after_artifact_dir_removed(writer_brief_case):
    root, base, args = _disposable_writer_case(writer_brief_case, "ordinary")
    assert team_lane.writer(root, "south", **args)["launch"]
    successor = base.with_name("successor-evidence")
    shutil.copytree(base, successor)
    next_args = _writer_input(root, successor, args["claim_revision"], args["round_sha256"], attempt="next")
    _writer_control(root, "south", next_args)
    shutil.rmtree(base)
    assert team_lane.writer(root, "south", **next_args)["reason"] == "writer_pending"
    _attest_unstarted(root, next_args)
    assert team_lane.writer(root, "south", **args, transition="reconcile")["reason"] == "writer_proof_unavailable"
    _attest_unstarted(root, args)
    _assert_reconciled(root, args)
    _writer_control(root, "south", next_args)
    assert team_lane.writer(root, "south", **next_args)["launch"]


def test_never_started_receipt_reconciles_after_artifact_dir_recreated(writer_brief_case):
    root, base, args = _disposable_writer_case(writer_brief_case, "ordinary")
    assert team_lane.writer(root, "south", **args)["launch"]
    base.rename(base.with_name("displaced-evidence"))
    base.mkdir(mode=0o755)
    _attest_unstarted(root, args)
    _assert_reconciled(root, args)
    assert base.stat().st_mode & 0o777 == 0o755
    assert list(base.iterdir()) == []


def test_writer_runtime_stopped_receipt_without_artifacts(writer_brief_case, monkeypatch):
    root, base, args = _disposable_writer_case(writer_brief_case, "ordinary")
    assert team_lane.writer(root, "south", **args)["launch"]
    scope = {"boot_id": "a" * 32, "pid_namespace": "pid:[42]"}
    observed = []

    def original_absent(pid):
        observed.append(pid)
        return None

    kernel = SimpleNamespace(scope=lambda: scope, process_identity=original_absent,
                             IdentityError=team_lane_journal.kernel_identity.IdentityError)
    monkeypatch.setattr(team_lane_journal, "kernel_identity", kernel)
    shutil.rmtree(base)
    proof = {"status": "stopped", "pid": 42, "start_ticks": 100, "scope": scope}
    _writer_control(root, "south", args, stops={_writer_key("south", args): proof})
    _assert_reconciled(root, args)
    assert observed == [42]


def test_writer_runtime_binding_refuses_symlink(writer_brief_case):
    root, _, args = _disposable_writer_case(writer_brief_case, "ordinary")
    store = _writer_store(root)
    moved = store.rename(store.with_name("displaced-writer-store"))
    symlink_or_skip(moved, store, target_is_directory=True)
    result = team_lane.writer(root, "south", **args)
    assert result["reason"] == "runtime_unavailable"
    assert not (moved / ".lane-writers.json").exists()
    store.unlink()
    moved.rename(store)
    assert team_lane.writer(root, "south", **args)["launch"]


def test_writer_runtime_binding_refuses_disposable_ancestor(writer_brief_case):
    root, base, args = _disposable_writer_case(writer_brief_case, "ordinary")
    ancestor = root.parent
    ancestor.chmod(0o700)
    for name in ("current.json", "chosen.md", "first.md"):
        shutil.copyfile(base / name, ancestor / name)
    (ancestor / "handoffs").mkdir()
    incoming = _writer_input(root, ancestor, args["claim_revision"], args["round_sha256"])
    _writer_control(root, "south", incoming)
    result = team_lane.writer(root, "south", **incoming)
    assert result.get("reason") == "runtime_unavailable", result
    assert not (_writer_store(root) / ".lane-writers.json").exists()


@pytest.mark.parametrize("topology", ["ordinary", "linked", "nested"])
@pytest.mark.parametrize("cleanup", ["remove-checkout", "recreate-checkout", "remove-artifacts", "recreate-artifacts"])
@pytest.mark.parametrize("started", [False, True], ids=["before-start", "after-start"])
def test_writer_runtime_disposal_matrix(writer_brief_case, topology, cleanup, started):
    root, base, args = _disposable_writer_case(writer_brief_case, topology)
    assert team_lane.writer(root, "south", **args)["launch"]
    content = b"An admitted writer left this handoff.\n"
    if started:
        (base / "handoffs" / "second.md").write_bytes(content)
    else:
        _attest_unstarted(root, args)
    removed = root if cleanup.endswith("checkout") else base
    removed.rename(removed.with_name(removed.name + "-displaced"))
    if cleanup.startswith("recreate"):
        if removed == root:
            _init_git(root)
        else:
            base.mkdir(mode=0o755)
    if not started:
        _assert_reconciled(root, args)
    else:
        result = team_lane.writer(root, "south", **args, transition="recover")
        if removed == root:
            assert result.get("handoff_sha256") == sha256(content).hexdigest(), result
            assert result["reason"] == "writer_pending"
        else:
            assert result["reason"] == "handoff_unavailable"


@pytest.mark.parametrize("topology", ["ordinary", "linked", "nested"])
@pytest.mark.parametrize("mode", [0o111, 0o511], ids=["0111", "0511"])
@pytest.mark.parametrize("started", [False, True], ids=["before-start", "after-start"])
@pytest.mark.parametrize("transition", ["recover", "success", "red"])
def test_writer_recreated_checkout_mode(writer_brief_case, topology, mode, started, transition):
    if mode == 0o111 and os.geteuid() == 0:
        pytest.skip("root can read an execute-only checkout")
    root, base, args = _disposable_writer_case(writer_brief_case, topology)
    assert team_lane.writer(root, "south", **args)["launch"]
    content = b"External result after a lost reply.\n"
    if started and transition == "success":
        content = _encoded(args)
    if started:
        (base / "handoffs" / "second.md").write_bytes(content)
    root.rename(root.with_name(root.name + "-displaced"))
    _init_git(root)
    original_mode = root.stat().st_mode & 0o777
    try:
        root.chmod(mode)
        result = team_lane.writer(root, "south", **args, transition=transition)
        if transition == "red":
            assert result.get("reason") == "writer_red", result
            assert result["status"] == "hold" and result["outcome"] == "red"
        elif not started:
            assert result.get("reason") == "handoff_unavailable", result
            assert result["refused"] is True
        else:
            assert result.get("handoff") == "handoffs/second.md", result
            assert result["handoff_sha256"] == sha256(content).hexdigest()
            if transition == "recover":
                assert result["status"] == "hold" and result["reason"] == "writer_pending"
            else:
                assert result["status"] == "done" and result["outcome"] == "done"
                assert result["next_brief"] == _instruction(_writer_key("south", args))
                assert team_lane.writer(root, "south", **args, transition="recover") == result
        if not started:
            _attest_unstarted(root, args)
            _assert_reconciled(root, args)
    finally:
        root.chmod(original_mode)


@pytest.mark.parametrize("transition", ["recover", "success", "red"])
def test_writer_checkout_symlink_after_admission(writer_brief_case, transition):
    root, base, args = _disposable_writer_case(writer_brief_case, "ordinary")
    assert team_lane.writer(root, "south", **args)["launch"]
    (base / "handoffs" / "second.md").write_bytes(b"External result.\n")
    moved = root.rename(root.with_name("displaced"))
    symlink_or_skip(moved, root, target_is_directory=True)
    result = team_lane.writer(root, "south", **args, transition=transition)
    assert result.get("reason") == "runtime_unavailable", result
    assert result["refused"] is True
    root.unlink()
    moved.rename(root)
    assert team_lane.writer(root, "south", **args, transition="recover")["reason"] == "writer_pending"


def _assert_resolved_writer_refused(root, args, transition):
    journal = _writer_store(root) / ".lane-writers.json"
    original = journal.stat()
    before = journal.read_bytes()
    result = team_lane.writer(root, "south", **args, transition=transition)
    assert result.get("reason") == "writer_round_consumed", result
    _assert_refusal(result, "writer_round_consumed", "writer",
                    next_action="Use a new authorized round or recover the existing handoff.")
    assert os.path.samestat(original, journal.stat())
    assert journal.read_bytes() == before


def test_resolved_writer_rejects_red_handoff(writer_recheck, monkeypatch):
    root, base, args, _ = writer_recheck
    assert team_lane.writer(root, "south", **args)["launch"]
    handoff = base / "handoffs" / "second.md"
    content = b"Partial result from a failed writer.\n"
    handoff.write_bytes(content)
    assert team_lane.writer(root, "south", **args, transition="red")["reason"] == "writer_red"
    scope = {"boot_id": "a" * 32, "pid_namespace": "pid:[42]"}
    kernel = SimpleNamespace(scope=lambda: scope, process_identity=lambda pid: None,
                             IdentityError=team_lane_journal.kernel_identity.IdentityError)
    monkeypatch.setattr(team_lane_journal, "kernel_identity", kernel)
    proof = {"status": "stopped", "pid": 42, "start_ticks": 100, "scope": scope}
    _writer_control(root, "south", args, stops={_writer_key("south", args): proof})
    _assert_reconciled(root, args)
    _assert_resolved_writer_refused(root, args, "recover")
    assert handoff.read_bytes() == content


def test_resolved_writer_rejects_later_handoff(writer_recheck):
    root, base, args, _ = writer_recheck
    assert team_lane.writer(root, "south", **args)["launch"]
    _attest_unstarted(root, args)
    _assert_reconciled(root, args)
    handoff = base / "handoffs" / "second.md"
    content = b"Written after reconciliation.\n"
    handoff.write_bytes(content)
    _assert_resolved_writer_refused(root, args, "recover")
    assert handoff.read_bytes() == content


@pytest.mark.parametrize("transition", ["recover", "success", "red"])
@pytest.mark.parametrize("cleanup", ["removed", "recreated"])
def test_resolved_writer_after_artifact_cleanup(writer_recheck, cleanup, transition):
    root, base, args, _ = writer_recheck
    assert team_lane.writer(root, "south", **args)["launch"]
    _attest_unstarted(root, args)
    _assert_reconciled(root, args)
    base.rename(base.with_name("displaced-evidence"))
    if cleanup == "recreated":
        base.mkdir(mode=0o755)
    _assert_resolved_writer_refused(root, args, transition)
    if cleanup == "recreated":
        assert list(base.iterdir()) == []
    else:
        assert not base.exists()
