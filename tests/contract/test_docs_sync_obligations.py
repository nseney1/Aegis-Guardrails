"""Keep the named ProtocolClient summary bound to its ownership contract."""
from pathlib import Path
import re

import pytest


ROOT = Path(__file__).resolve().parents[2]
ROW = "`aegis_core.team_native_wire.ProtocolClient`"
TARGET = "hierarchy-host-authority.md#public-source-interface"
HTML_COMMENT = re.compile(r"<!--.*?(?:-->|\Z)", re.DOTALL)
OBLIGATIONS = {
    "cancellation through client.close()": r"cancel through `client\.close\(\)`|blocked wait notices `close\(\)`",
    "process-owner reaping": r"caller owns and reaps the process|process owner separately reaps",
    "required quiescence": r"proves? any required quiescence",
}


def _missing_obligations(statement):
    statement = " ".join(statement.split())
    return [f"{ROW}: missing {name}" for name, pattern in OBLIGATIONS.items()
            if not re.search(pattern, statement)]


def _mask_comment(match):
    return re.sub(r"[^\n]", " ", match.group())


def _problems(architecture, authority):
    architecture = HTML_COMMENT.sub(_mask_comment, architecture)
    authority = HTML_COMMENT.sub(_mask_comment, authority)
    rows = [line for line in architecture.splitlines() if line.startswith(f"- {ROW} ")]
    if len(rows) != 1:
        return [f"{ROW}: expected one architecture row"]

    row, = rows
    if not re.search(r"\[[^\[\]]+\]\(" + re.escape(TARGET) + r"\)", row):
        return _missing_obligations(row)

    _, heading, section = authority.partition("\n## Public source interface\n")
    public = section.partition("\n## ")[0]
    statement = re.search(r"^- `ProtocolClient\(reader, writer, [^\n]*\n(?:  [^\n]+\n)*",
                          public, re.MULTILINE)
    if not heading or statement is None:
        return [f"{ROW}: missing contract target {TARGET}"]
    return _missing_obligations(statement.group())


def test_protocol_client_summary_preserves_ownership_obligations():
    architecture = (ROOT / "docs/architecture.md").read_text(encoding="utf-8")
    authority = (ROOT / "docs/hierarchy-host-authority.md").read_text(encoding="utf-8")
    cancellation = "cancel through `client.close()`"
    reaping = "The caller owns and reaps the process"
    quiescence = "and proves any required quiescence."
    inline = f"- {ROW} {reaping} {quiescence} To stop a blocked operation, {cancellation}."
    linked = f"- {ROW} See the [ownership contract]({TARGET})."

    assert _problems(inline, authority) == []
    assert _problems(linked, authority) == []
    assert _problems(linked, authority.replace("## Public source interface", "## Other")) == [
        f"{ROW}: missing contract target {TARGET}"]

    unrelated = "\n" + inline.replace(ROW, "`OtherClient`", 1)
    for removed, name in ((cancellation, "cancellation through client.close()"),
                          (reaping, "process-owner reaping"),
                          (quiescence, "required quiescence")):
        assert _problems(inline.replace(removed, "") + unrelated, authority) == [
            f"{ROW}: missing {name}"]
    assert _problems(unrelated, authority) == [f"{ROW}: expected one architecture row"]
    assert _problems(linked, authority.replace("blocked wait notices `close()`", "blocked wait exits")) == [
        f"{ROW}: missing cancellation through client.close()"]
    assert _problems(linked, authority.replace("process owner separately reaps", "process owner tracks")) == [
        f"{ROW}: missing process-owner reaping"]
    assert _problems(architecture, authority) == []


@pytest.fixture
def ownership_docs():
    architecture = (ROOT / "docs/architecture.md").read_text(encoding="utf-8")
    authority = (ROOT / "docs/hierarchy-host-authority.md").read_text(encoding="utf-8")
    row = next(line for line in architecture.splitlines() if line.startswith(f"- {ROW} "))
    return architecture, authority, row


def test_protocol_client_summary_rejects_commented_link(ownership_docs):
    architecture, authority, row = ownership_docs
    link = f"[ownership contract]({TARGET})"
    commented = row.replace(link, f"<!-- {link} -->")
    assert _problems(architecture.replace(row, commented), authority) == [
        f"{ROW}: missing cancellation through client.close()",
        f"{ROW}: missing process-owner reaping",
        f"{ROW}: missing required quiescence",
    ]


def test_protocol_client_summary_rejects_commented_inline_obligation(ownership_docs):
    architecture, authority, row = ownership_docs
    shortened = (f"- {ROW} The caller owns and reaps the process and proves any required quiescence. "
                 "<!-- To stop a blocked operation, cancel through `client.close()`. -->")
    assert _problems(architecture.replace(row, shortened), authority) == [
        f"{ROW}: missing cancellation through client.close()",
    ]


def test_protocol_client_summary_rejects_commented_authority_obligation(ownership_docs):
    architecture, authority, _ = ownership_docs
    obligation = "process owner separately reaps"
    shortened = authority.replace(obligation, f"<!-- {obligation} -->")
    assert _problems(architecture, shortened) == [f"{ROW}: missing process-owner reaping"]


def test_protocol_client_summary_rejects_commented_row(ownership_docs):
    architecture, authority, row = ownership_docs
    assert _problems(architecture.replace(row, f"<!--\n{row}\n-->"), authority) == [
        f"{ROW}: expected one architecture row",
    ]


def _inline_summary(cancellation):
    return (f"- {ROW} The caller owns and reaps the process and proves any required quiescence. "
            f"To stop a blocked operation, {cancellation}.")


def test_comment_split_link_is_not_a_contract_link(ownership_docs):
    architecture, authority, row = ownership_docs
    link = f"[ownership contract]({TARGET})"
    split_link = row.replace(link, f"[ownership contract]<!-- gap -->({TARGET})")
    assert _problems(architecture.replace(row, split_link), authority) == [
        f"{ROW}: missing cancellation through client.close()",
        f"{ROW}: missing process-owner reaping",
        f"{ROW}: missing required quiescence",
    ]


def test_comment_split_row_code_span_is_not_an_obligation(ownership_docs):
    architecture, authority, row = ownership_docs
    split_span = _inline_summary("cancel through `client.<!--gap-->close()`")
    assert _problems(architecture.replace(row, split_span), authority) == [
        f"{ROW}: missing cancellation through client.close()",
    ]


def test_comment_split_authority_code_span_is_not_an_obligation(ownership_docs):
    architecture, authority, _ = ownership_docs
    split_span = authority.replace("blocked wait notices `close()`", "blocked wait notices `clo<!--gap-->se()`")
    assert _problems(architecture, split_span) == [f"{ROW}: missing cancellation through client.close()"]


@pytest.mark.parametrize("variant", range(5), ids=[
    "link-gap", "inside-code-span", "split-word", "multiline", "unterminated",
])
@pytest.mark.parametrize("surface, variants", [
    pytest.param("architecture-link", (
        f"[ownership contract]<!-- gap -->({TARGET})",
        f"`[ownership contract]<!-- gap -->({TARGET})`",
        f"[ownership contract]({TARGET.replace('source', 'sou<!--gap-->rce')})",
        f"[ownership contract]<!-- gap\n-->({TARGET})",
        f"[ownership contract]<!-- ({TARGET})",
    ), id="architecture-link"),
    pytest.param("architecture-code-span", (
        f"cancel through [`client.close()`]<!-- gap -->({TARGET})",
        "cancel through `client.<!--gap-->close()`",
        "can<!--gap-->cel through `client.close()`",
        "cancel through `client.<!-- gap\n-->close()`",
        "cancel through `client.<!--close()`",
    ), id="architecture-code-span"),
    pytest.param("authority-code-span", (
        "blocked wait notices [`close()`]<!-- gap -->(#public-source-interface)",
        "blocked wait notices `clo<!--gap-->se()`",
        "blocked wait not<!--gap-->ices `close()`",
        "blocked wait notices `clo<!-- gap\n-->  se()`",
        "blocked wait notices `clo<!--se()`",
    ), id="authority-code-span"),
    pytest.param("authority-heading", (
        "## [Public source interface]<!-- gap -->(#public-source-interface)",
        "## `Public source inter<!--gap-->face`",
        "## Public source inter<!--gap-->face",
        "<!-- heading gap\n-->## Public source interface",
        "## Public source inter<!--face",
    ), id="authority-heading"),
])
def test_comment_masking_preserves_evidence_boundaries(ownership_docs, surface, variants, variant):
    architecture, authority, row = ownership_docs
    replacement = variants[variant]
    missing_cancellation = [f"{ROW}: missing cancellation through client.close()"]
    missing_all = missing_cancellation + [
        f"{ROW}: missing process-owner reaping",
        f"{ROW}: missing required quiescence",
    ]

    if surface == "architecture-link":
        split_link = row.replace(f"[ownership contract]({TARGET})", replacement)
        architecture = architecture.replace(row, split_link)
        expected = missing_all
    elif surface == "architecture-code-span":
        architecture = architecture.replace(row, _inline_summary(replacement))
        expected = missing_cancellation
    elif surface == "authority-code-span":
        authority = authority.replace("blocked wait notices `close()`", replacement)
        expected = missing_all if variant == 4 else missing_cancellation
    else:
        authority = authority.replace("## Public source interface", replacement)
        expected = [f"{ROW}: missing contract target {TARGET}"]

    assert _problems(architecture, authority) == expected
