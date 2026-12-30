# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Citation answers distinguish exact words, missing words and unavailable evidence."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import shutil
from types import SimpleNamespace

import pytest

from aegis_core import team_citations as citations, team_source
from tests.helpers_team_git import owned_commit, owned_git, state


needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
SCHEMA = "aegis.team.citations/v1"
DATA = b"keep for 90 days\n"
LONG = b"x" * 4095 + b"y" + b"z" * 904 + b"\nend"
PAGE = (b"x" * 2000 + b"\n") * 200


def cite(data=DATA, **fields):
    source = {} if "commit" in fields else {"sha256": sha256(data).hexdigest()}
    return {**source, "path": "notes", "first_line": 1, "last_line": 1,
            "quote": "90 days", "claim": "Keep for a year.", **fields}


def raw(*items, **overrides):
    return json.dumps({"schema": SCHEMA, "citations": items, **overrides}).encode()


def header(answer):
    assert answer["schema"] == "aegis.team.citations.check/v1"
    assert answer["source"] == "aegis team citations" and answer["scope"] == {}
    assert answer["checked_at"] and answer["aegis_version"]


def refused(answer, reason="invalid_request", number=None):
    header(answer)
    assert answer["refused"] is True and answer["status"] == "refused"
    assert answer["exit_code"] == 2 and "rows" not in answer
    assert answer["reason"] == reason and answer["citation"] == number and answer["next_action"]


def checked(repo, items, reasons, snapshots=()):
    document = raw(*items)
    answer = citations.check(repo, document, snapshots=snapshots)
    header(answer)
    assert answer["refused"] is False
    assert answer["status"] == ("findings" if any(reasons) else "clean")
    assert answer["exit_code"] == int(any(reasons))
    assert answer["list_sha256"] == sha256(document).hexdigest()
    assert answer["total"] == len(answer["rows"]) == len(items) == len(reasons)
    counts = {"yes": 0, "no": 0, "unreadable": 0}
    for i, (row, item, reason) in enumerate(zip(answer["rows"], items, reasons), 1):
        found = "unreadable" if reason else "yes"
        if reason in ("unknown_path", "line_out_of_range", "quote_not_in_lines"):
            found = "no"
        counts[found] += 1
        action = row["next_action"]
        if reason in ("line_out_of_range", "quote_not_in_lines", "snapshot_missing",
                      "range_too_large", "line_too_long"):
            assert action
        elif reason:
            assert action == team_source.SourceRefusal(reason).next_action
        else:
            assert action is None
        assert row == {"number": i, "source": "commit" if "commit" in item else "snapshot",
                       "found": found, "reason": reason, "next_action": action, "supports": "not_judged"}
    assert answer["counts"] == counts
    return answer


@pytest.mark.parametrize("document", [
    "{}", b"\xff", b'{"schema":', raw(cite()).replace(b'"path":', b'"path":"x","path":'),
    raw(cite(path=[])), raw(cite(path="x" * 8193)), raw(cite(first_line=10**20)),
    b"[]", raw(cite(), extra=True), raw(citations=None), raw(), raw(*[cite()] * 101),
    raw(cite(quote=float("nan"))), raw(cite()).replace(b'1,', b'1e999,', 1),
    json.dumps({"schema": SCHEMA}).encode(),
], ids=["type", "encoding", "cut", "duplicate", "depth", "string", "atom", "array", "extra",
        "null", "empty", "count", "nan", "infinite", "missing"])
def test_bad_document(document):
    refused(citations.check(None, document))


@pytest.mark.parametrize("document", [b"{}", raw(cite(), schema="other")])
def test_schema(document):
    refused(citations.check(None, document), "unknown_schema")


@pytest.mark.parametrize("field", [*cite(), "commit"])
def test_required_fields(field):
    item = cite(commit="a" * 40) if field == "commit" else cite()
    del item[field]
    refused(citations.check(None, raw(cite(), item)), number=2)
    item[field] = None
    refused(citations.check(None, raw(cite(), item)), number=2)


@pytest.mark.parametrize("item", [
    None, cite(extra=1), cite(commit="a" * 40, sha256="b" * 64), cite(first_line=True),
    cite(last_line=True), cite(first_line=0), cite(last_line=0), cite(first_line=2),
    cite(last_line=201), cite(first_line=1.0), cite(last_line="2"),
])
def test_bad_form(item):
    refused(citations.check(None, raw(cite(), item, cite(quote=""))), number=2)


@pytest.mark.parametrize("field", ["quote", "claim"])
@pytest.mark.parametrize("value", ["", " \t\n", "\ufffd", "too long"], ids=["empty", "blank", "damage", "long"])
def test_bad_text(field, value):
    if value == "too long":
        value = "q" * (4097 if field == "quote" else 1025)
    refused(citations.check(None, raw(cite(), cite(**{field: value}))), "invalid_text", 2)


@pytest.mark.parametrize("copies", [DATA, ["text"], [DATA] * 101, (DATA + b"x",)],
                         ids=["container", "entry", "count", "size"])
def test_bad_snapshots(monkeypatch, copies):
    monkeypatch.setattr(team_source, "MAX_BLOB_BYTES", len(DATA))
    refused(citations.check(None, raw(cite()), snapshots=copies))


def test_exact_limits(monkeypatch):
    data = b"x" * 4096 + b"\n" * 200
    item = cite(data, quote="x" * 4096, claim="y" * 1024, path="p" * 1024, last_line=200)
    items = [item] * 100
    document = raw(*items)
    monkeypatch.setattr(citations, "MAX_LIST_BYTES", len(document))
    refused(citations.check(None, document + b" "))
    checked(None, items, [None] * 100, [data] * 100)


def test_no_echo():
    marker = "hidden-sample"
    item = cite(marker.encode(), path=marker, quote=marker, claim=marker)
    for result in [checked(None, [item], [None], [marker.encode()]),
                   checked(None, [item], ["snapshot_missing"]),
                   citations.check(None, raw(item, **{marker: 1}))]:
        assert marker not in json.dumps(result)


@pytest.mark.parametrize("digest", ["", "0" * 65, sha256(DATA).hexdigest().upper()])
def test_snapshot_identity(digest):
    checked(None, [cite(sha256=digest), cite()], ["snapshot_missing", None], [DATA])


@pytest.mark.parametrize("path", ["../x", "/outside", "", "p" * 1025])
def test_path_before_snapshot_lookup(path):
    checked(None, [cite(path=path)], ["invalid_path"])


@pytest.mark.parametrize("data,quote,reason", [
    (DATA, "90  days", "quote_not_in_lines"), (DATA, "90 DAYS", "quote_not_in_lines"),
    ("café".encode(), "café", None), ("café".encode(), "cafe\u0301", "quote_not_in_lines"),
    (b"a\rb", "a\nb", "quote_not_in_lines"), (b"a\r\r\n", "a\r", None),
    (b"x" * 7999 + b"\0", "x", "binary_file"), (b"x" * 8000 + b"\0", "x", None),
], ids=["spaces", "case", "accent", "normalization", "cr", "one-cr", "binary", "after-prefix"])
def test_exact_words(data, quote, reason):
    checked(None, [cite(data, quote=quote)], [reason], (data,))


def test_snapshot_unabridged():
    checked(None, [cite(LONG, quote="yzz"), cite(LONG, quote="y\nend", last_line=2),
                   cite(PAGE, last_line=200, quote="x")], [None, "quote_not_in_lines", None], [LONG, PAGE])


def test_last_line_outside():
    checked(None, [cite(last_line=2)], ["line_out_of_range"], [DATA])


def test_large_line_number():
    checked(None, [cite(first_line=10**19, last_line=10**19)], ["line_out_of_range"], [DATA])


@pytest.mark.parametrize("source", ["snapshot", pytest.param("commit", marks=needs_git)])
@pytest.mark.parametrize("ending", [b"\n", b"\r\n", b""], ids=["lf", "crlf", "unterminated"])
def test_source_lines(tmp_path, source, ending):
    sep = ending or b"\n"
    files = {"notes": sep.join([b"first", b"second", b"90 days"]) + ending,
             "binary": b"90 days\0" + ending, "damaged": b"90 days\xff" + ending, "empty": b""}
    origin = {}
    if source == "commit":
        owned_git(tmp_path, "init", "-q")
        owned_git(tmp_path, "config", "core.autocrlf", "false")
        for path, content in files.items():
            origin["commit"] = owned_commit(tmp_path, path, content)
    items = [cite(**origin, first_line=3, last_line=3), cite(**origin),
             cite(**origin, quote="first\nsecond", last_line=2),
             cite(**origin, quote="second\r\n90", first_line=2, last_line=3),
             cite(**origin, first_line=4, last_line=4), cite(**origin, last_line=4),
             cite(**origin, path="../x")]
    items.extend(cite(files[p], path=p, **origin) for p in ("binary", "damaged", "empty"))
    if source == "snapshot":
        for item in items[:7]:
            item["sha256"] = sha256(files["notes"]).hexdigest()
    checked(tmp_path if origin else None, items,
            [None, "quote_not_in_lines", None, None, "line_out_of_range", "line_out_of_range",
             "invalid_path", "binary_file", None, "line_out_of_range"], list(files.values()))


def install_reader(monkeypatch, show):
    monkeypatch.setattr(team_source.SourceViews, "__init__", lambda self, repo: None)
    monkeypatch.setattr(team_source.SourceViews, "show", show)


@pytest.mark.parametrize("cut,total,reason", [(True, 2, "line_too_long"), (False, 2, "range_too_large"),
                                              (True, 1, "line_out_of_range")], ids=["cut", "short", "end"])
def test_incomplete_page(monkeypatch, cut, total, reason):
    def show(self, args):
        return {"lines": ["x" * 4095 + "y", "end"] if cut else ["y"],
                "cut_lines": [1] if cut else [], "total_lines": total}
    install_reader(monkeypatch, show)
    checked(None, [cite(commit="a" * 40, last_line=2, quote="y\nend" if cut else "y")], [reason])


def test_timeout(monkeypatch):
    calls = []

    def show(self, args):
        calls.append(args)
        raise team_source.SourceRefusal("source_timeout")

    install_reader(monkeypatch, show)
    item = cite(commit="a" * 40)
    checked(None, [item, cite(), item, item], ["source_timeout", None, "source_timeout", "source_timeout"], [DATA])
    assert len(calls) == 1


def test_open_failure(monkeypatch):
    opened = []

    def fail(self, repo):
        opened.append(repo)
        raise team_source.SourceRefusal("source_partial_clone")

    monkeypatch.setattr(team_source.SourceViews, "__init__", fail)
    item = cite(commit="a" * 40)
    checked(None, [cite(), dict(item, path="../x")], [None, "invalid_path"], [DATA])
    assert not opened
    checked("root", [item, dict(item, path="z/.."), item, cite()],
            ["source_partial_clone", "invalid_path", "source_partial_clone", None], [DATA])
    assert opened == ["root"]


def test_order_and_read_failure(monkeypatch):
    calls = []

    def show(self, args):
        calls.append((args["commit"], args["path"], args["start_line"], args["max_lines"]))
        if args["path"] == "a":
            raise team_source.SourceRefusal("source_git_failed")
        return {"lines": ["90 days"], "cut_lines": [], "total_lines": 2}

    install_reader(monkeypatch, show)
    a, b = "a" * 40, "b" * 40
    item = cite(commit=a, path="b")
    checked(None, [item, cite(commit=a, path="a"), dict(item, first_line=2, last_line=2, quote="absent"),
                   cite(commit=b, path="b")], [None, "source_git_failed", "quote_not_in_lines", None])
    assert calls == [(a, "a", 1, 1), (a, "b", 1, 1), (a, "b", 2, 1), (b, "b", 1, 1)]


@needs_git
def test_mixed(tmp_path):
    owned_git(tmp_path, "init", "-q")
    (tmp_path / "folder").mkdir()
    owned_commit(tmp_path, "folder/binary", b"\0")
    item = cite(commit=owned_commit(tmp_path, "notes", DATA))
    checked(tmp_path, [dict(item, commit="0" * 40), dict(item, path="../x"), dict(item, path="folder/binary"),
                       dict(item, path="missing"), item, dict(item, path="folder")],
            ["unknown_commit", "invalid_path", "binary_file", "unknown_path", None, "unknown_path"])


@needs_git
@pytest.mark.parametrize("oid", ["HEAD", "a" * 64, "A" * 40, ""])
def test_invalid_commit(tmp_path, oid):
    owned_git(tmp_path, "init", "-q")
    checked(tmp_path, [cite(commit=oid)], ["invalid_commit"])


@needs_git
@pytest.mark.parametrize("root,reason", [(".", "source_repository"), ("missing", "source_git_failed"),
                                         ("relative", "source_repository")])
def test_bad_repository(tmp_path, root, reason):
    repo = root if root == "relative" else tmp_path / root
    checked(repo, [cite(commit="a" * 40)] * 2, [reason] * 2)


@needs_git
@pytest.mark.parametrize("data,quote,last,reason", [(LONG, "y\nend", 2, "line_too_long"),
                                                     (PAGE, "x", 200, "range_too_large")], ids=["cut", "short"])
def test_reader_limits(tmp_path, data, quote, last, reason):
    owned_git(tmp_path, "init", "-q")
    item = cite(commit=owned_commit(tmp_path, "notes", data), last_line=last, quote=quote)
    items, reasons = [item], [reason]
    if data == PAGE:
        items.append(dict(item, last_line=2))
        reasons.append(None)
    checked(tmp_path, items, reasons)


@needs_git
def test_committed_link(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (tmp_path / "target").write_bytes(DATA)
    owned_git(repo, "init", "-q")
    blob = owned_git(repo, "hash-object", "-w", "--stdin", data=b"../target").decode().strip()
    owned_git(repo, "update-index", "--add", "--cacheinfo", "120000", blob, "link")
    item = cite(commit=owned_commit(repo, "notes", DATA), path="link")
    checked(repo, [item, dict(item, quote="../target")], ["quote_not_in_lines", None])


@needs_git
def test_repeat_after_changes_and_deletion(tmp_path):
    owned_git(tmp_path, "init", "-q")
    item = cite(commit=owned_commit(tmp_path, "notes", DATA))

    def read():
        return checked(tmp_path, [item, dict(item, quote="new text")], [None, "quote_not_in_lines"])

    initial = read()
    (tmp_path / "notes").write_bytes(b"new text")
    changed = read()
    (tmp_path / "notes").unlink()
    repo = SimpleNamespace(repo=tmp_path)
    before = state(repo)
    with ThreadPoolExecutor(max_workers=2) as pool:
        answers = [pool.submit(read) for _ in range(2)]
        for answer in [changed, *(task.result(timeout=60) for task in answers)]:
            for key in ("rows", "counts", "list_sha256"):
                assert answer[key] == initial[key]
    assert state(repo) == before
