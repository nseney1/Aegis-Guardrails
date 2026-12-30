# SPDX-License-Identifier: LicenseRef-Aegis-Source-Available-1.0
"""Check whether quoted words occur in a commit or a supplied snapshot.

A yes means the words stand there. It proves nothing about the claim.
A snapshot path is only a label whose accuracy cannot be checked.
SHA-256 repository object ids give invalid_commit until the reader supports them.
The reader also reports unknown_path for a folder, a submodule, or a missing
or damaged object on the way to a file. These rows count as no.
A committed symbolic link supplies its target text and is never followed.
"""
from hashlib import sha256
from io import BytesIO
from itertools import islice

from aegis_core import primitives, team_source

__all__ = ["check", "MAX_LIST_BYTES", "MAX_CITATIONS", "MAX_SNAPSHOTS", "MAX_LINES",
           "MAX_QUOTE_CHARS", "MAX_CLAIM_CHARS"]

MAX_LIST_BYTES = 4_194_304
MAX_CITATIONS = 100
MAX_SNAPSHOTS = 100
MAX_LINES = 200
MAX_QUOTE_CHARS = 4096
MAX_CLAIM_CHARS = 1024

_FIELDS = {"path", "first_line", "last_line", "quote", "claim"}
_NO = {"quote_not_in_lines", "line_out_of_range", "unknown_path"}
_NEXT = {
    "unknown_schema": "Use the aegis.team.citations/v1 schema.",
    "invalid_request": "Supply a bounded citation list and valid snapshot bytes.",
    "invalid_text": "Supply nonblank quotes and claims within their limits without replacement characters.",
    "line_out_of_range": "Choose lines present in the cited file.",
    "line_too_long": "Choose lines that the reader can show in full.",
    "range_too_large": "Cite a shorter range that fits on one page.",
    "quote_not_in_lines": "Check the exact words and the cited line numbers.",
    "snapshot_missing": "Supply the saved source bytes matching the cited SHA-256.",
}


def _form_error(item):
    if type(item) is not dict:
        return "invalid_request"
    key = "commit" if "commit" in item else "sha256"
    if item.keys() != _FIELDS | {key}:
        return "invalid_request"
    if any(type(item[field]) is not str for field in (key, "path", "quote", "claim")):
        return "invalid_request"
    first, last = item["first_line"], item["last_line"]
    if type(first) is not int or type(last) is not int or not 1 <= first <= last < first + MAX_LINES:
        return "invalid_request"
    for field, limit in (("quote", MAX_QUOTE_CHARS), ("claim", MAX_CLAIM_CHARS)):
        text = item[field]
        if len(text) > limit or not text.strip() or "\ufffd" in text:
            return "invalid_text"
    return None


def _snapshot_page(data, first, last):
    if b"\0" in data[:8000]:
        raise team_source.SourceRefusal("binary_file")
    total = data.count(b"\n") + int(bool(data) and not data.endswith(b"\n"))
    lines = []
    # LF cannot occur inside a UTF-8 sequence. Decode only the bounded range,
    # without allocating a list for every newline in the blob.
    if last <= total:
        with BytesIO(data) as stream:
            lines = [line.removesuffix(b"\n").decode("utf-8", "replace")
                     for line in islice(stream, first - 1, last)]
    return {"total_lines": total, "lines": lines, "cut_lines": []}


def _compare(item, page):
    first, last = item["first_line"], item["last_line"]
    if last > page["total_lines"]:
        return "line_out_of_range"
    if page["cut_lines"]:
        return "line_too_long"
    if len(page["lines"]) < last - first + 1:
        return "range_too_large"
    text = "\n".join(line.removesuffix("\r") for line in page["lines"])
    if item["quote"].replace("\r\n", "\n") not in text:
        return "quote_not_in_lines"
    return None


def _row(number, source, reason, action=None):
    found = "yes" if reason is None else ("no" if reason in _NO else "unreadable")
    return {"number": number, "source": source, "found": found, "reason": reason,
            "next_action": action or _NEXT.get(reason), "supports": "not_judged"}


def _rows(repository, items, saved):
    reader = stopped = None
    rows = [None] * len(items)
    order = sorted(range(len(items)), key=lambda i: (items[i].get("commit", ""), items[i]["path"]))
    for index in order:
        item = items[index]
        source = "commit" if "commit" in item else "snapshot"
        number = index + 1
        first, last = item["first_line"], item["last_line"]
        try:
            path = team_source.relative_path(item["path"])
            if source == "snapshot":
                data = saved.get(item["sha256"])
                if data is None:
                    rows[index] = _row(number, source, "snapshot_missing")
                    continue
                page = _snapshot_page(data, first, last)
            else:
                if stopped is not None:
                    rows[index] = _row(number, source, *stopped)
                    continue
                try:
                    if reader is None:
                        reader = team_source.SourceViews(repository)
                    page = reader.show({"commit": item["commit"], "path": path,
                                        "start_line": first, "max_lines": last - first + 1})
                except team_source.SourceRefusal as error:
                    if reader is None or error.reason == "source_timeout":
                        stopped = (error.reason, error.next_action)
                    raise
        except team_source.SourceRefusal as error:
            if error.reason == "page_out_of_range":
                rows[index] = _row(number, source, "line_out_of_range")
            else:
                rows[index] = _row(number, source, error.reason, error.next_action)
        else:
            rows[index] = _row(number, source, _compare(item, page))
    return rows


def check(repository, raw, *, snapshots=()):
    """Check a complete JSON list against local Git objects and caller-supplied bytes."""
    head = primitives.envelope("aegis team citations", {}, schema="aegis.team.citations.check/v1")

    def refuse(reason="invalid_request", number=None):
        return dict(head, refused=True, status="refused", exit_code=2, reason=reason,
                    next_action=_NEXT[reason], citation=number)

    if type(raw) is not bytes or type(snapshots) not in (list, tuple) or len(snapshots) > MAX_SNAPSHOTS:
        return refuse()
    copies = snapshots[:MAX_SNAPSHOTS + 1]
    if len(copies) > MAX_SNAPSHOTS or any(
            type(data) is not bytes or len(data) > team_source.MAX_BLOB_BYTES for data in copies):
        return refuse()
    try:
        text = primitives.json_preflight(raw, max_bytes=MAX_LIST_BYTES, max_depth=3, max_nodes=2000,
                                         max_items=MAX_CITATIONS, max_string=8192, max_atom=20)
        document = primitives.strict_loads(text)
    except ValueError:
        return refuse()
    if type(document) is not dict:
        return refuse()
    if document.get("schema") != "aegis.team.citations/v1":
        return refuse("unknown_schema")
    items = document.get("citations")
    if document.keys() != {"schema", "citations"} or type(items) is not list or not items:
        return refuse()
    for number, item in enumerate(items, 1):
        reason = _form_error(item)
        if reason:
            return refuse(reason, number)

    saved = {sha256(data).hexdigest(): data for data in copies}
    rows = _rows(repository, items, saved)
    counts = {"yes": 0, "no": 0, "unreadable": 0}
    for row in rows:
        counts[row["found"]] += 1
    clean = counts["yes"] == len(rows)
    return dict(head, refused=False, status="clean" if clean else "findings", exit_code=0 if clean else 1,
                list_sha256=sha256(raw).hexdigest(), total=len(rows), counts=counts, rows=rows)
