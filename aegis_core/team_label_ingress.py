"""Bounded shape checks for opaque labels, and the default label those checks admit."""
from __future__ import annotations

import re
from string import ascii_lowercase

__all__ = ["OPAQUE_LABEL", "admitted_default_label", "is_opaque_label"]

OPAQUE_LABEL = "opaque_label"
_MAX_LABEL_CHARS = 4096
_TOKEN_MIN = 20
_HEX_SPAN = re.compile(r"[0-9A-Fa-f._-]+")
_HEX_JOINERS = str.maketrans("", "", "._-")
_FLAT_ATOM = re.compile(r"[A-Za-z0-9+]+")


def is_opaque_label(value: object) -> bool:
    """Detect a long hex span or flat ASCII atom in a bounded label."""
    if not isinstance(value, str) or not _TOKEN_MIN <= str.__len__(value) <= _MAX_LABEL_CHARS:
        return False
    for match in _HEX_SPAN.finditer(value):
        if match.end() - match.start() >= _TOKEN_MIN and len(match.group().translate(_HEX_JOINERS)) >= _TOKEN_MIN:
            return True
    for match in _FLAT_ATOM.finditer(value):
        if match.end() - match.start() < _TOKEN_MIN:
            continue
        atom = match.group().lower()
        # A uniform nonhex letter spelling is a supported label.
        if atom[0] not in ascii_lowercase or atom.count(atom[0]) != len(atom):
            return True
    return False


def _label_bound(limit: object) -> int:
    """The cut used before a part is judged. Above the check's ceiling a part would pass unjudged."""
    if type(limit) is int and 1 <= limit <= _MAX_LABEL_CHARS:
        return limit
    return _MAX_LABEL_CHARS


def _bounded_part(value: object, fallback: str, bound: int) -> str:
    if not isinstance(value, str):
        return fallback[:bound]
    return value[:bound]


def _prefix_join(user: str, host: str, bound: int) -> str:
    """``user@host`` of at most ``bound`` characters, without copying a host past that cut."""
    user = user[:bound]
    room = bound - str.__len__(user) - 1
    if room < 0:
        return user
    if room == 0:
        return user + "@"
    return user + "@" + host[:room]


def _mark_refused(value: str) -> bytearray:
    """Mark every character of every refused run of both shapes on this one string."""
    marks = bytearray(str.__len__(value))
    for match in _HEX_SPAN.finditer(value):
        start, end = match.start(), match.end()
        if end - start >= _TOKEN_MIN and len(match.group().translate(_HEX_JOINERS)) >= _TOKEN_MIN:
            marks[start:end] = b"\x01" * (end - start)
    for match in _FLAT_ATOM.finditer(value):
        start, end = match.start(), match.end()
        if end - start < _TOKEN_MIN:
            continue
        atom = match.group().lower()
        if atom[0] not in ascii_lowercase or atom.count(atom[0]) != len(atom):
            marks[start:end] = b"\x01" * (end - start)
    return marks


def _replace_marked(value: str, marks: bytearray) -> str:
    pieces: list[str] = []
    index = 0
    size = str.__len__(value)
    while index < size:
        if marks[index]:
            while index < size and marks[index]:
                index += 1
            pieces.append("-")
            continue
        start = index
        while index < size and not marks[index]:
            index += 1
        pieces.append(value[start:index])
    return "".join(pieces)


def _strip_refused(value: str) -> str:
    """Replace every refused run with one dash until the part is admitted. A dash can join the next run."""
    while is_opaque_label(value):
        shortened = _replace_marked(value, _mark_refused(value))
        if str.__len__(shortened) >= str.__len__(value):
            return ""
        value = shortened
    return value


def _admit_part(value: str, fallback: str, *, host: bool) -> str:
    if host and is_opaque_label(value):
        value = value.split(".", 1)[0]
    if is_opaque_label(value):
        value = _strip_refused(value).strip("._-")
    if value == "":
        return fallback
    return value


def admitted_default_label(user: object, host: object, limit: object) -> str:
    """``<user>@<hostname>`` cut to ``limit``. A join the check admits is unchanged.

    Otherwise each part is judged on its own. A refused host is judged from its first
    DNS label. Characters of a refused run are not kept. A part that shortening leaves
    empty becomes ``unknown`` or ``localhost``. The same parts always return the same text.
    """
    bound = _label_bound(limit)
    user_text = _bounded_part(user, "unknown", bound)
    host_text = _bounded_part(host, "localhost", bound)
    joined = _prefix_join(user_text, host_text, bound)
    if not is_opaque_label(joined):
        return joined
    return _prefix_join(
        _admit_part(user_text, "unknown", host=False),
        _admit_part(host_text, "localhost", host=True),
        bound,
    )
