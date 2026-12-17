"""Bounded shape checks for opaque labels supplied to Teams writers."""
from __future__ import annotations

import re
from string import ascii_lowercase

__all__ = ["OPAQUE_LABEL", "is_opaque_label"]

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
