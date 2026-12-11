"""Shared manifest parsing and bounded diagnostic retention for review copies.

Verification counts every problem and keeps the ordered visible prefix. Dynamic
diagnostics are rendered even past the prefix. Scaffold details rendered during
the walk can be inserted later, after the summaries.
"""
from __future__ import annotations

import json

__all__ = ["ProblemPrefix", "strict_json"]


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate")
            result[key] = value
        return result

    def nonfinite(_value):
        raise ValueError("nonfinite")

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=nonfinite)


class ProblemPrefix:
    """Count every diagnostic and retain only an ordered prefix of rendered text."""

    def __init__(self, limit, render, proof):
        if type(limit) is not int or limit < 0:
            raise ValueError("limit")
        self.limit = limit
        self._render = render
        self._proof = proof
        self.kept = []
        self.count = 0

    def add(self, text, *, proved=False):
        self.count += 1
        if len(self.kept) < self.limit:
            self.kept.append(self._render(text))
            return
        if proved and self._proof(text):
            return
        self._render(text)

    def add_rendered(self, _text, rendered):
        """Count a scaffold detail already rendered during the walk."""
        self.count += 1
        if len(self.kept) < self.limit:
            self.kept.append(rendered)

    def observe_past_cap(self, text):
        """Count a diagnostic that cannot fit even before later summaries."""
        self.count += 1
        self._render(text)
