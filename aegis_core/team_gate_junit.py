# SPDX-License-Identifier: Apache-2.0
"""Bounded JUnit counts and evidence that the whole report was understood."""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Optional
import xml.etree.ElementTree as ElementTree

__all__ = ["JunitReport", "MAX_JUNIT_BYTES", "read_junit"]

MAX_JUNIT_BYTES = 4 * 1024 * 1024
_MAX_XML_ELEMENTS = 65536
_MAX_XML_DEPTH = 64
_NONNEG_INT = re.compile(r"[0-9]{1,12}\Z")
_MAX_COUNTER = 999_999_999_999
_XML_DECLARATION = re.compile(r"<!DOCTYPE|<!ENTITY", re.IGNORECASE)
_COUNTERS = ("tests", "failures", "errors", "skipped")
_OUTCOMES = {"failure": "failures", "error": "errors", "skipped": "skipped"}
_SUITES = ("testsuite", "testsuites")
_REQUIRED_PARENTS = {
    **dict.fromkeys(_SUITES, (None, *_SUITES)),
    "testcase": ("testsuite",),
    **dict.fromkeys(_OUTCOMES, ("testcase",)),
}
_METADATA_PARENTS = {
    "properties": _SUITES, "property": ("properties",),
    "system-out": ("testsuite",), "system-err": ("testsuite",),
}
_SUITE_ATTRS = {*_COUNTERS, "name", "time", "timestamp"}
_ATTRIBUTES = {
    "testsuites": _SUITE_ATTRS,
    "testsuite": _SUITE_ATTRS | {"hostname", "id", "package", "file"},
    "testcase": {"name", "classname", "time", "timestamp", "file", "line"},
    **dict.fromkeys(_OUTCOMES, {"message", "type"}),
    "properties": set(), "property": {"name", "value"}, "system-out": set(), "system-err": set(),
}
_TEXT = {*_OUTCOMES, "property", "system-out", "system-err"}


@dataclass(frozen=True)
class JunitReport:
    counts: Optional[dict]
    problem: Optional[str]
    closed: bool = False

    @property
    def adverse(self) -> bool:
        return self.counts is not None and self.counts["failed"] + self.counts["errors"] > 0


class _Problem(ValueError):
    """Carry a fixed problem code, never report content."""


class _BoundedXml(ElementTree.TreeBuilder):
    def __init__(self):
        super().__init__()
        self.tags, self.elements, self.closed = [], 0, True

    def start(self, tag, attrs):
        self.elements += 1
        if self.elements > _MAX_XML_ELEMENTS or len(self.tags) >= _MAX_XML_DEPTH:
            raise _Problem("limit_exceeded")
        parent = self.tags[-1] if self.tags else None
        if tag.startswith("{") or (parent == "testcase" and tag not in _OUTCOMES):
            raise _Problem("invalid_receipt")
        if tag in _REQUIRED_PARENTS and parent not in _REQUIRED_PARENTS[tag]:
            raise _Problem("invalid_receipt")
        if tag not in _ATTRIBUTES or not attrs.keys() <= _ATTRIBUTES[tag]:
            self.closed = False
        if tag in _METADATA_PARENTS and parent not in _METADATA_PARENTS[tag]:
            self.closed = False
        self.tags.append(tag)
        return super().start(tag, attrs)

    def end(self, tag):
        self.tags.pop()
        return super().end(tag)

    def suite_counts(self, suite):
        observed, descendants = dict.fromkeys(_COUNTERS, 0), False
        for child in suite:
            if child.tag in _SUITES:
                descendants = True
                for attr, count in self.suite_counts(child).items():
                    observed[attr] += count
            elif child.tag == "testcase":
                descendants = True
                observed["tests"] += 1
                if len(child) > 1:
                    raise _Problem("invalid_receipt")
                if len(child):
                    observed[_OUTCOMES[child[0].tag]] += 1
        for attr in _COUNTERS:
            raw = suite.get(attr)
            if raw is None:
                if not descendants:
                    self.closed = False
                continue
            if not _NONNEG_INT.fullmatch(raw):
                raise _Problem("invalid_receipt")
            count = int(raw)
            if descendants and count != observed[attr]:
                raise _Problem("invalid_receipt")
            observed[attr] = count
        if any(count > _MAX_COUNTER for count in observed.values()):
            raise _Problem("invalid_receipt")
        if sum(observed[attr] for attr in _COUNTERS[1:]) > observed["tests"]:
            raise _Problem("invalid_receipt")
        return observed


def _closed_text(root):
    # A child's tail belongs to its parent. Only XML whitespace is ignorable.
    for element in root.iter():
        if element.tag not in _TEXT:
            if element.text and element.text.strip(" \t\n\r"):
                return False
            if any(child.tail and child.tail.strip(" \t\n\r") for child in element):
                return False
    return True


def read_junit(raw: bytes) -> JunitReport:
    """Reconcile all counters, retaining partial evidence without certifying totals."""
    if type(raw) is not bytes:
        return JunitReport(None, "invalid_receipt")
    if len(raw) > MAX_JUNIT_BYTES:
        return JunitReport(None, "oversized_junit")
    try:
        content = raw.decode("utf-8")
    except UnicodeError:
        return JunitReport(None, "non_utf8_junit")
    if _XML_DECLARATION.search(content):
        return JunitReport(None, "unsafe_xml_declaration")
    builder = _BoundedXml()
    try:
        root = ElementTree.fromstring(content, parser=ElementTree.XMLParser(target=builder))
        if root.tag not in _SUITES:
            raise _Problem("invalid_receipt")
        sums = builder.suite_counts(root)
    except _Problem as error:
        return JunitReport(None, str(error))
    except (ElementTree.ParseError, ValueError, RecursionError, LookupError):
        return JunitReport(None, "malformed_junit_xml")
    passed = sums["tests"] - sum(sums[attr] for attr in _COUNTERS[1:])
    counts = {"total": sums["tests"], "passed": passed, "failed": sums["failures"],
              "errors": sums["errors"], "skipped": sums["skipped"]}
    return JunitReport(counts, None, builder.closed and _closed_text(root))
