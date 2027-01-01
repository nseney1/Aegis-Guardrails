# SPDX-License-Identifier: Apache-2.0
"""Measure compact queue encodings before serialization."""

__all__ = ["serialized_size"]


def serialized_size(value, remaining, require):
    """Count ensure_ascii compact JSON bytes before allocating serialized output."""
    if type(value) is str:
        size = 2
        for char in value:
            code = ord(char)
            size += (2 if char in '\\"\b\f\n\r\t' else 6 if code < 32 or 127 <= code <= 65535
                     else 12 if code > 65535 else 1)
            require(size <= remaining, "queue_size_limit")
    elif type(value) is dict:
        size = 2 + max(0, len(value) - 1)
        for key, entry in value.items():
            size += serialized_size(key, remaining - size, require) + 1
            size += serialized_size(entry, remaining - size, require)
    elif type(value) is list:
        size = 2 + max(0, len(value) - 1)
        for entry in value:
            size += serialized_size(entry, remaining - size, require)
    else:
        size = len(str(value)) if type(value) in (int, float) else 4 if value is None or value is True else 5
    require(size <= remaining, "queue_size_limit")
    return size
