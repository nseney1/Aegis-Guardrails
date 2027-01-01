# SPDX-License-Identifier: Apache-2.0
"""Validate lane labels and writer paths for display and recording."""
from __future__ import annotations

import re

from aegis_core import primitives, team_queue
from aegis_core.redaction import redact_command_secrets

__all__ = ["MAX_FIELD", "MAX_TEXT", "display_field", "has_line_break", "path_parts", "stable_lane"]

MAX_TEXT = 80
MAX_FIELD = 4096
_LINE_BREAKS = re.compile(r"[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]")
_ORDINARY_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .,!_/@()-]*")
_CREDENTIAL_CONTEXT = re.compile(
    r"(?:basic|bearer|digest|negotiate|ntlm|dpop|oauth2|gnap|hoba|aws4-hmac-sha256|"
    r"scram-sha-(?:1|256|512)|password|passwd|pwd|passphrase|secret|token|credential|"
    r"authorization|auth|(?:api|access|private|client|shared|signing|session|master)"
    r"[ _-]*key(?:lite)?)(?![A-Za-z0-9])",
    re.IGNORECASE,
)
# Search for fixed provider prefixes anywhere, including when the tail is empty.
_PARTIAL_CREDENTIAL = re.compile(
    r"eyJ|AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA|ABIA|ghp_|gho_|ghu_|ghs_|ghr_|"
    r"github_pat_|glpat-|gldt-|glrt-|glsoat-|gloas-|"
    r"sk_live_|sk_test_|rk_live_|rk_test_|pk_live_|pk_test_|whsec_|sk-|"
    r"AIza|xoxa-|xoxb-|xoxc-|xoxd-|xoxe-|xoxp-|xoxr-|xoxs-|xapp-|npm_|pypi-|"
    r"shpat_|shpca_|shppa_|shpss_|dop_v1_|doo_v1_|dor_v1_|-----BEGIN",
)
_DOTTED_CREDENTIAL = re.compile(r"SG\.|hv[sbr]\.")
_sanitize = primitives.sanitize_display


def display_field(value, limit=MAX_TEXT):
    """Canonicalize, redact, then truncate one field. Multi-line text is omitted."""
    if type(value) is not str or len(value) > MAX_FIELD or has_line_break(value):
        return None
    if type(limit) is not int or not 4 <= limit <= MAX_TEXT:
        limit = MAX_TEXT
    clean = _sanitize(value, max_len=None)
    if type(clean) is not str or len(clean) > MAX_FIELD or has_line_break(clean):
        return None
    try:
        clean.encode("utf-8")
    except UnicodeError:
        return None
    approved = _ordinary_label(value) and (value == clean or _ordinary_label(clean))
    redacted = clean if approved else "[REDACTED]"
    return redacted if len(redacted) <= limit else redacted[:limit - 3] + "..."


def _ordinary_label(value):
    """Allow simple labels. Assignment, URL, quoted and escaped syntax stays private."""
    return not value or (_ORDINARY_LABEL.fullmatch(value) is not None
                         and _CREDENTIAL_CONTEXT.search(value) is None
                         and _PARTIAL_CREDENTIAL.search(value) is None
                         and _DOTTED_CREDENTIAL.search(value) is None
                         and redact_command_secrets(value) == value)


def has_line_break(value):
    return _LINE_BREAKS.search(value) is not None


def stable_lane(name):
    return team_queue.valid_lane(name) and display_field(name) == name


def path_parts(value, *, locator=False):
    if (type(value) is not str or not 0 < len(value) <= MAX_FIELD or
            re.fullmatch(r"[A-Za-z0-9_. /-]+", value) is None or _sanitize(value, max_len=None) != value or
            redact_command_secrets(value) != value or locator and any(pattern.search(value) for pattern in
            (_PARTIAL_CREDENTIAL, _CREDENTIAL_CONTEXT, _DOTTED_CREDENTIAL))):
        return ()
    parts = value.split("/")
    return tuple(parts) if len(parts) < team_queue.MAX_FIELDS and all(
        0 < len(part) <= 255 and part.strip() == part and part not in (".", "..") and
        not part.startswith("-") and not part.endswith(".") for part in parts) else ()
