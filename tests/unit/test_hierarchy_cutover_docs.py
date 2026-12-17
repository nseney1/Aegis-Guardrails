"""Check the cutover plan's initiative mapping and retirement guidance."""

from pathlib import Path

import pytest


def test_cutover_mapping_distinguishes_the_live_initiative_from_history():
    document = (Path(__file__).resolve().parents[2] / "docs" / "hierarchy-six-team-cutover.md").read_text(encoding="utf-8")
    runtime_row = next(line for line in document.splitlines() if line.startswith("| Aegis Runtime |"))
    assert "`aegis-live` (live initiative)" in runtime_row
    assert "`aegis47-live` (read-only history)" in runtime_row


@pytest.mark.parametrize("guidance", [
    "version-free initiative names",
    "fresh provision",
    "read-only history marker",
])
def test_cutover_documents_initiative_naming_and_retirement(guidance):
    document = (Path(__file__).resolve().parents[2] / "docs" / "hierarchy-six-team-cutover.md").read_text(encoding="utf-8")
    assert guidance in document
