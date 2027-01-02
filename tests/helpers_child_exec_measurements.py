"""Collect and format bounded child-exec measurements for tests and hosted capture."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from itertools import islice
import os
import re
import struct
import sys
from typing import Any, List, Optional, Tuple, Union
import unicodedata

from aegis_core.primitives import redact_display_secrets
from aegis_core.redaction_patterns import (
    CONTROL_RE,
    SECRET_REDACTIONS,
    UNFINISHED_SECRET_RE,
    RedactionRefusal,
)


__all__ = (
    "ENV_NAME_MARKERS",
    "FAMILIES",
    "LIMIT_UPPER_BOUND",
    "MAX_ARGV_ELEMENTS",
    "MAX_ENV_ENTRIES",
    "MAX_RAW_VAR_NAME_CHARS",
    "MAX_REPORTED_ARGV_ELEMENTS",
    "MAX_SINGLE_ITEM_BYTES",
    "MAX_SINGLE_ITEM_CHARS",
    "MAX_SUMMARY_BYTES",
    "MAX_SUMMARY_ROWS",
    "MAX_VAR_NAME_CHARS",
    "REFUSAL_CODES",
    "ExecBoundaryMeasurement",
    "ExecMeasurementError",
    "collect_boundary_metrics",
    "format_step_summary_metrics",
    "sanitize_env_variable_name",
    "validate_measurement_row",
    "validate_prebuilt_env_name",
)


FAMILIES: Tuple[str, ...] = (
    "reviewed_isolated",
    "mutation_tester",
    "regression_snapshot",
)
ENV_NAME_MARKERS = frozenset({
    "NONE",
    "REDACTED_ENV_NAME",
    "INVALID_ENV_NAME",
    "OVERSIZE_ENV_NAME",
})
REFUSAL_CODES = frozenset({
    "capture_incomplete",
    "capture_unsupported",
    "invalid_family",
    "invalid_context",
    "argv_type",
    "argv_count_limit",
    "env_type",
    "env_count_limit",
    "item_type",
    "item_size_limit",
    "codec_error",
    "multiline_var_name",
    "summary_rows_limit",
    "summary_size_limit",
})

MAX_ARGV_ELEMENTS = 4096
MAX_ENV_ENTRIES = 4096
MAX_REPORTED_ARGV_ELEMENTS = 48
MAX_SINGLE_ITEM_CHARS = 4 * 1024 * 1024
MAX_SINGLE_ITEM_BYTES = 4 * 1024 * 1024
MAX_RAW_VAR_NAME_CHARS = 4096
MAX_VAR_NAME_CHARS = 64
MAX_SUMMARY_ROWS = 64
MAX_SUMMARY_BYTES = 16 * 1024
_ENCODE_CHUNK_CHARS = 65536
LIMIT_UPPER_BOUND = 1 << 62
_NB_LOOKBEHIND = "(?<![A-Za-z0-9])"
_TEXT_AND_BINARY_SCALARS = (str, bytes, bytearray, memoryview)

_MULTILINE_SEPARATORS: Tuple[str, ...] = (
    "\n", "\r", "\x00", "\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029",
)


def _build_raw_multiline_byte_separators() -> Tuple[bytes, ...]:
    seen: List[bytes] = []
    for sep in _MULTILINE_SEPARATORS:
        utf8_b = sep.encode("utf-8")
        if utf8_b not in seen:
            seen.append(utf8_b)
        try:
            fs_b = os.fsencode(sep)
        except (UnicodeError, ValueError):
            fs_b = b""
        if fs_b and fs_b not in seen:
            seen.append(fs_b)
    return tuple(seen)


_RAW_MULTILINE_BYTE_SEPARATORS = _build_raw_multiline_byte_separators()
_SAFE_VAR_NAME_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_().-]{0,63}\Z")
_FULL_VAR_NAME_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_().-]*\Z")


def _compile_shared_credential_detectors() -> Tuple[Tuple[re.Pattern[str], ...], re.Pattern[str]]:
    complete_patterns = tuple(
        re.compile(pattern.pattern.replace(_NB_LOOKBEHIND, ""), pattern.flags)
        for pattern, _hook, _text in SECRET_REDACTIONS
    )
    unfinished_src = UNFINISHED_SECRET_RE.pattern.replace(_NB_LOOKBEHIND, "")
    if not unfinished_src.endswith(r"\Z"):
        raise RuntimeError("unexpected UNFINISHED_SECRET_RE anchor shape")
    unfinished_anywhere = re.compile(unfinished_src[:-2], UNFINISHED_SECRET_RE.flags)
    return complete_patterns, unfinished_anywhere


_RELAXED_COMPLETE_SECRET_RES, _UNFINISHED_ANYWHERE_RE = _compile_shared_credential_detectors()


class ExecMeasurementError(ValueError):
    """Structured refusal with a closed code and no echoed untrusted text."""

    def __init__(self, code: Any) -> None:
        resolved = code if type(code) is str and code in REFUSAL_CODES else "invalid_context"
        super().__init__(resolved)
        self.code = resolved


@dataclass(frozen=True)
class ExecBoundaryMeasurement:
    """Sizes are filesystem-encoded bytes, with -1 for unavailable limits or status.

    An errno of 0 means the boundary returned. An errno of -1 means
    the boundary raised without a numeric OS errno.
    """

    family: str
    py_ver: int
    in_worker: int
    error_errno: int
    child_rc: int
    argv_count: int
    argv_element_lengths: Tuple[int, ...]
    argv_omitted_count: int
    argv_max_bytes: int
    argv_bytes: int
    argv_cstr_bytes: int
    env_count: int
    env_bytes: int
    env_cstr_bytes: int
    execve_payload_bytes: int
    longest_env_name: str
    longest_env_value_bytes: int
    longest_env_entry_bytes: int
    arg_max_bytes: int
    stack_soft_bytes: int
    stack_hard_bytes: int


def _has_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _filesystem_atom(value: Any) -> Union[str, bytes]:
    """Resolve exact filesystem atoms and refuse subclass behavior at either boundary."""
    kind = type(value)
    if kind is str or kind is bytes:
        return value
    if issubclass(kind, (*_TEXT_AND_BINARY_SCALARS, int, float, complex)):
        raise ExecMeasurementError("item_type")
    try:
        raw = os.fspath(value)
    except UnicodeError:
        raise ExecMeasurementError("codec_error") from None
    except Exception:
        raise ExecMeasurementError("item_type") from None
    if type(raw) is not str and type(raw) is not bytes:
        raise ExecMeasurementError("item_type")
    return raw


def _bounded_batch(
    value: Any,
    container_type: type,
    *,
    limit: int,
    type_code: str,
    limit_code: str,
    allow_empty: bool = True,
) -> Tuple[Any, ...]:
    """Check the declared and observed size before any member is measured or rendered."""
    kind = type(value)
    if issubclass(kind, _TEXT_AND_BINARY_SCALARS) or not issubclass(kind, container_type):
        raise ExecMeasurementError(type_code)
    try:
        declared = len(value)
    except OverflowError:
        raise ExecMeasurementError(limit_code) from None
    except Exception:
        raise ExecMeasurementError(type_code) from None
    if declared > limit:
        raise ExecMeasurementError(limit_code)
    try:
        batch = tuple(islice(value, limit + 1))
    except Exception:
        raise ExecMeasurementError(type_code) from None
    if len(batch) > limit or (not allow_empty and not batch):
        raise ExecMeasurementError(limit_code)
    if len(batch) != declared:
        raise ExecMeasurementError(type_code)
    return batch


def _measure_fs_item(
    value: Any,
    *,
    env_key: bool = False,
) -> Tuple[int, str]:
    """Enforce pre-allocation size and filesystem codec closure at argv/key/value seams."""
    raw = _filesystem_atom(value)
    if type(raw) is bytes:
        if env_key and any(sep in raw for sep in _RAW_MULTILINE_BYTE_SEPARATORS):
            raise ExecMeasurementError("multiline_var_name")
        if len(raw) > MAX_SINGLE_ITEM_BYTES:
            raise ExecMeasurementError("item_size_limit")
        try:
            decoded = os.fsdecode(raw)
        except (UnicodeError, ValueError):
            raise ExecMeasurementError("codec_error") from None
        if _has_surrogate(decoded):
            raise ExecMeasurementError("codec_error")
        if env_key and any(sep in decoded for sep in _MULTILINE_SEPARATORS):
            raise ExecMeasurementError("multiline_var_name")
        return len(raw), (decoded if env_key else "")
    if env_key and any(sep in raw for sep in _MULTILINE_SEPARATORS):
        raise ExecMeasurementError("multiline_var_name")
    if len(raw) > MAX_SINGLE_ITEM_CHARS:
        raise ExecMeasurementError("item_size_limit")
    total = 0
    for offset in range(0, len(raw), _ENCODE_CHUNK_CHARS):
        piece = raw[offset:offset + _ENCODE_CHUNK_CHARS]
        if _has_surrogate(piece):
            raise ExecMeasurementError("codec_error")
        try:
            encoded = os.fsencode(piece)
        except (UnicodeError, ValueError):
            raise ExecMeasurementError("codec_error") from None
        total += len(encoded)
        if total > MAX_SINGLE_ITEM_BYTES:
            raise ExecMeasurementError("item_size_limit")
    return total, (raw if env_key else "")


def _matches_any_credential_family(text: str) -> bool:
    if _UNFINISHED_ANYWHERE_RE.search(text) is not None:
        return True
    return any(pattern.search(text) is not None for pattern in _RELAXED_COMPLETE_SECRET_RES)


def _contains_secret_or_unfinished(canonical: str, *, limit: int) -> bool:
    replacements: List[Any] = []
    try:
        redacted = redact_display_secrets(
            canonical,
            limit=limit,
            on_replacements=replacements.append,
        )
    except RedactionRefusal:
        return True
    if replacements or redacted != canonical:
        return True
    if _matches_any_credential_family(canonical):
        return True
    if CONTROL_RE.search(canonical) is not None:
        stripped = CONTROL_RE.sub("", canonical)
        if stripped and _matches_any_credential_family(stripped):
            return True
    return False


def sanitize_env_variable_name(raw_name: Any, *, refuse_multiline: bool = True) -> str:
    """Enforce strict multiline refusal, codec closure, full-identifier redaction, then truncation."""
    if refuse_multiline is not True:
        raise ExecMeasurementError("invalid_context")
    if type(raw_name) is not str:
        raise ExecMeasurementError("item_type")
    _measure_fs_item(raw_name, env_key=True)
    if len(raw_name) > MAX_RAW_VAR_NAME_CHARS:
        return "OVERSIZE_ENV_NAME"

    canonical = unicodedata.normalize("NFC", raw_name)
    if any(sep in canonical for sep in _MULTILINE_SEPARATORS):
        raise ExecMeasurementError("multiline_var_name")
    if len(canonical) > MAX_RAW_VAR_NAME_CHARS:
        return "OVERSIZE_ENV_NAME"
    if not canonical:
        return "INVALID_ENV_NAME"
    if _contains_secret_or_unfinished(canonical, limit=MAX_RAW_VAR_NAME_CHARS):
        return "REDACTED_ENV_NAME"
    if "=" in canonical or CONTROL_RE.search(canonical) is not None:
        return "INVALID_ENV_NAME"
    if not _FULL_VAR_NAME_RE.fullmatch(canonical):
        return "INVALID_ENV_NAME"
    truncated = canonical[:MAX_VAR_NAME_CHARS]
    if _contains_secret_or_unfinished(truncated, limit=MAX_VAR_NAME_CHARS):
        return "REDACTED_ENV_NAME"
    if not _SAFE_VAR_NAME_RE.fullmatch(truncated):
        return "INVALID_ENV_NAME"
    return truncated


def validate_prebuilt_env_name(name: Any) -> str:
    """Refuse any prebuilt variable name that is not already canonical, safe, redacted and bounded."""
    sanitized = sanitize_env_variable_name(name, refuse_multiline=True)
    if sanitized != name or not _SAFE_VAR_NAME_RE.fullmatch(sanitized):
        raise ExecMeasurementError("invalid_context")
    return sanitized


def _require_exact_integers(values: Sequence[Any]) -> None:
    if any(type(value) is not int for value in values):
        raise ExecMeasurementError("item_type")


def _validate_observation_metadata(
    family: str,
    py_ver: int,
    in_worker: int,
    error_errno: int,
    child_rc: int,
    limits: Tuple[int, int, int],
) -> None:
    if type(family) is not str or family not in FAMILIES:
        raise ExecMeasurementError("invalid_family")
    if (
        not 300 <= py_ver <= 9999
        or in_worker not in (0, 1)
        or not -1 <= error_errno <= 65535
        or not -2147483648 <= child_rc <= 4294967295
        or (error_errno != 0 and child_rc == 0)
    ):
        raise ExecMeasurementError("invalid_context")

    arg_max, stack_soft, stack_hard = limits
    if (
        (arg_max != -1 and not 1 <= arg_max <= LIMIT_UPPER_BOUND)
        or not -1 <= stack_soft <= LIMIT_UPPER_BOUND
        or not -1 <= stack_hard <= LIMIT_UPPER_BOUND
        or (stack_soft >= 0 and stack_hard >= 0 and stack_soft > stack_hard)
    ):
        raise ExecMeasurementError("invalid_context")


def validate_measurement_row(row: Any) -> ExecBoundaryMeasurement:
    """Validate row shape, types, domains, bounded name policy and size/count invariants."""
    return _validate_measurement_row(row, name_is_sanitized=False)


def _validate_measurement_row(row: Any, *, name_is_sanitized: bool) -> ExecBoundaryMeasurement:
    if type(row) is not ExecBoundaryMeasurement:
        raise ExecMeasurementError("item_type")
    if type(row.argv_element_lengths) is not tuple:
        raise ExecMeasurementError("item_type")
    if len(row.argv_element_lengths) > MAX_REPORTED_ARGV_ELEMENTS:
        raise ExecMeasurementError("argv_count_limit")
    limits = (row.arg_max_bytes, row.stack_soft_bytes, row.stack_hard_bytes)
    scalar_ints = (
        row.py_ver,
        row.in_worker,
        row.error_errno,
        row.child_rc,
        row.argv_count,
        row.argv_omitted_count,
        row.argv_max_bytes,
        row.argv_bytes,
        row.argv_cstr_bytes,
        row.env_count,
        row.env_bytes,
        row.env_cstr_bytes,
        row.execve_payload_bytes,
        row.longest_env_value_bytes,
        row.longest_env_entry_bytes,
        *limits,
    )
    _require_exact_integers(scalar_ints)
    _require_exact_integers(row.argv_element_lengths)
    _validate_observation_metadata(row.family, row.py_ver, row.in_worker, row.error_errno, row.child_rc, limits)
    safe_var = row.longest_env_name
    if not name_is_sanitized:
        safe_var = validate_prebuilt_env_name(safe_var)

    if row.argv_count < 0:
        raise ExecMeasurementError("invalid_context")
    if row.argv_count > MAX_ARGV_ELEMENTS:
        raise ExecMeasurementError("argv_count_limit")
    expected_reported = min(row.argv_count, MAX_REPORTED_ARGV_ELEMENTS)
    if len(row.argv_element_lengths) != expected_reported:
        raise ExecMeasurementError("invalid_context")
    if row.argv_omitted_count != row.argv_count - expected_reported:
        raise ExecMeasurementError("invalid_context")
    for elem_len in row.argv_element_lengths:
        if elem_len < 0:
            raise ExecMeasurementError("invalid_context")
        if elem_len > MAX_SINGLE_ITEM_BYTES:
            raise ExecMeasurementError("item_size_limit")

    if row.argv_count == 0:
        if (
            row.argv_element_lengths != ()
            or row.argv_omitted_count != 0
            or row.argv_max_bytes != 0
            or row.argv_bytes != 0
            or row.argv_cstr_bytes != 0
        ):
            raise ExecMeasurementError("invalid_context")
    else:
        reported_sum = sum(row.argv_element_lengths)
        reported_max = max(row.argv_element_lengths)
        if row.argv_max_bytes < reported_max or row.argv_max_bytes > MAX_SINGLE_ITEM_BYTES:
            raise ExecMeasurementError("invalid_context")
        if row.argv_omitted_count == 0:
            if row.argv_bytes != reported_sum or row.argv_max_bytes != reported_max:
                raise ExecMeasurementError("invalid_context")
        else:
            max_possible = reported_sum + row.argv_omitted_count * row.argv_max_bytes
            min_possible = reported_sum + (row.argv_max_bytes if row.argv_max_bytes > reported_max else 0)
            if not min_possible <= row.argv_bytes <= max_possible:
                raise ExecMeasurementError("invalid_context")
        if row.argv_cstr_bytes != row.argv_bytes + row.argv_count:
            raise ExecMeasurementError("invalid_context")

    _validate_env_totals(row, safe_var)

    valid_payloads = tuple(
        row.argv_cstr_bytes + row.env_cstr_bytes + (row.argv_count + row.env_count + 2) * ptr_bytes
        for ptr_bytes in (4, 8)
    )
    if row.execve_payload_bytes not in valid_payloads:
        raise ExecMeasurementError("invalid_context")

    return row


def _validate_env_totals(row: ExecBoundaryMeasurement, safe_var: str) -> None:
    if row.env_count < 0:
        raise ExecMeasurementError("invalid_context")
    if row.env_count > MAX_ENV_ENTRIES:
        raise ExecMeasurementError("env_count_limit")
    if row.env_count == 0:
        if (
            safe_var != "NONE"
            or row.env_bytes != 0
            or row.env_cstr_bytes != 0
            or row.longest_env_value_bytes != 0
            or row.longest_env_entry_bytes != 0
        ):
            raise ExecMeasurementError("invalid_context")
    else:
        if not 0 <= row.longest_env_value_bytes <= MAX_SINGLE_ITEM_BYTES:
            raise ExecMeasurementError("invalid_context")
        key_bytes = row.longest_env_entry_bytes - row.longest_env_value_bytes - 1
        if not 0 <= key_bytes <= MAX_SINGLE_ITEM_BYTES:
            raise ExecMeasurementError("invalid_context")
        if safe_var not in ENV_NAME_MARKERS and key_bytes < len(safe_var):
            raise ExecMeasurementError("invalid_context")
        min_env_bytes = row.longest_env_entry_bytes + row.env_count - 1
        max_env_bytes = row.env_count * row.longest_env_entry_bytes
        if not min_env_bytes <= row.env_bytes <= max_env_bytes:
            raise ExecMeasurementError("invalid_context")
        if row.env_cstr_bytes != row.env_bytes + row.env_count:
            raise ExecMeasurementError("invalid_context")


def collect_boundary_metrics(
    family: str,
    argv: Sequence[Any],
    env: Optional[Mapping[Any, Any]],
    *,
    in_worker: int,
    error_errno: int = 0,
    child_rc: int = 0,
    py_ver: Optional[int] = None,
    limits: Optional[Tuple[int, int, int]] = None,
) -> ExecBoundaryMeasurement:
    """Collect and validate bounded numeric metrics and sanitized longest variable name."""
    supplied_limits = (-1, -1, -1) if limits is None else limits
    if type(supplied_limits) is not tuple or len(supplied_limits) != 3:
        raise ExecMeasurementError("invalid_context")
    version_num = (
        sys.version_info[0] * 100 + sys.version_info[1] if py_ver is None else py_ver
    )
    _require_exact_integers((version_num, in_worker, error_errno, child_rc, *supplied_limits))
    _validate_observation_metadata(family, version_num, in_worker, error_errno, child_rc, supplied_limits)
    arg_max, stack_soft, stack_hard = supplied_limits
    argv_items = _bounded_batch(
        argv, Sequence, limit=MAX_ARGV_ELEMENTS, type_code="argv_type", limit_code="argv_count_limit",
    )
    env_keys = _bounded_batch(
        env, Mapping, limit=MAX_ENV_ENTRIES, type_code="env_type", limit_code="env_count_limit",
    )

    reported: List[int] = []
    argv_max = 0
    argv_bytes = 0
    argv_count = len(argv_items)
    for index, element in enumerate(argv_items):
        elem_len, _ = _measure_fs_item(element)
        if index < MAX_REPORTED_ARGV_ELEMENTS:
            reported.append(elem_len)
        if elem_len > argv_max:
            argv_max = elem_len
        argv_bytes += elem_len
    argv_cstr_bytes = argv_bytes + argv_count
    omitted = argv_count - len(reported)

    env_bytes = 0
    longest_sizes = (0, 0)
    longest_keys: List[str] = []
    env_count = len(env_keys)
    for key in env_keys:
        key_len, key_text = _measure_fs_item(key, env_key=True)
        try:
            val = env[key]
        except Exception:
            raise ExecMeasurementError("env_type") from None
        val_len, _ = _measure_fs_item(val)
        entry_len = key_len + 1 + val_len
        env_bytes += entry_len
        sizes = (entry_len, val_len)
        if sizes > longest_sizes:
            longest_sizes = sizes
            longest_keys.clear()
        if sizes == longest_sizes:
            # Keep oversized names as their fixed label so ties cannot retain
            # a full decoded copy of each filesystem-sized key.
            longest_keys.append(key_text if len(key_text) <= MAX_RAW_VAR_NAME_CHARS else "OVERSIZE_ENV_NAME")
    env_cstr_bytes = env_bytes + env_count
    longest_entry_bytes, longest_val_bytes = longest_sizes
    longest_name = max((sanitize_env_variable_name(name) for name in longest_keys), default="NONE")

    ptr_size = struct.calcsize("P")
    execve_payload = argv_cstr_bytes + env_cstr_bytes + (argv_count + env_count + 2) * ptr_size

    row = ExecBoundaryMeasurement(
        family=family,
        py_ver=version_num,
        in_worker=in_worker,
        error_errno=error_errno,
        child_rc=child_rc,
        argv_count=argv_count,
        argv_element_lengths=tuple(reported),
        argv_omitted_count=omitted,
        argv_max_bytes=argv_max,
        argv_bytes=argv_bytes,
        argv_cstr_bytes=argv_cstr_bytes,
        env_count=env_count,
        env_bytes=env_bytes,
        env_cstr_bytes=env_cstr_bytes,
        execve_payload_bytes=execve_payload,
        longest_env_name=longest_name,
        longest_env_value_bytes=longest_val_bytes,
        longest_env_entry_bytes=longest_entry_bytes,
        arg_max_bytes=arg_max,
        stack_soft_bytes=stack_soft,
        stack_hard_bytes=stack_hard,
    )
    return _validate_measurement_row(row, name_is_sanitized=True)


_SUMMARY_COLUMNS: Tuple[str, ...] = (
    "family",
    "py_ver",
    "in_worker",
    "error_errno",
    "child_rc",
    "argv_count",
    "argv_max_bytes",
    "argv_bytes",
    "argv_cstr_bytes",
    "env_count",
    "env_bytes",
    "env_cstr_bytes",
    "execve_payload_bytes",
    "longest_env_name",
    "longest_env_value_bytes",
    "longest_env_entry_bytes",
    "arg_max_bytes",
    "stack_soft_bytes",
    "stack_hard_bytes",
    "argv_omitted_count",
    "argv_element_lengths",
)


def format_step_summary_metrics(rows: Sequence[ExecBoundaryMeasurement]) -> str:
    """Validate every row and format numeric metrics, family and sanitized name as Markdown."""
    batch = _bounded_batch(
        rows, Sequence, limit=MAX_SUMMARY_ROWS, type_code="item_type",
        limit_code="summary_rows_limit", allow_empty=False,
    )
    lines = [
        "### Hosted Child Exec Measurements",
        "",
        "| " + " | ".join(_SUMMARY_COLUMNS) + " |",
        "| "
        + " | ".join(
            "---" if name in ("family", "longest_env_name", "argv_element_lengths") else "---:"
            for name in _SUMMARY_COLUMNS
        )
        + " |",
    ]
    size = sum(len(line) + 1 for line in lines)
    for raw_row in batch:
        row = validate_measurement_row(raw_row)
        lengths_text = (
            ",".join(str(val) for val in row.argv_element_lengths)
            if row.argv_element_lengths
            else "-1"
        )
        spans = (
            row.family,
            str(row.py_ver),
            str(row.in_worker),
            str(row.error_errno),
            str(row.child_rc),
            str(row.argv_count),
            str(row.argv_max_bytes),
            str(row.argv_bytes),
            str(row.argv_cstr_bytes),
            str(row.env_count),
            str(row.env_bytes),
            str(row.env_cstr_bytes),
            str(row.execve_payload_bytes),
            row.longest_env_name,
            str(row.longest_env_value_bytes),
            str(row.longest_env_entry_bytes),
            str(row.arg_max_bytes),
            str(row.stack_soft_bytes),
            str(row.stack_hard_bytes),
            str(row.argv_omitted_count),
            lengths_text,
        )
        line = "| " + " | ".join(spans) + " |"
        size += len(line) + 1  # Every rendered field is ASCII.
        if size > MAX_SUMMARY_BYTES:
            raise ExecMeasurementError("summary_size_limit")
        lines.append(line)
    return "\n".join(lines) + "\n"
